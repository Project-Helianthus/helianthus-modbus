package modbus

import (
	"bytes"
	"context"
	"errors"
	"io"
	"time"
)

const (
	maxRTUActivationEchoToken   = 16
	maxRTUActivationEchoes      = 16
	maxRTUActivationEchoCapture = 4096
	maxRTUActivationEchoWindow  = 60 * time.Second
	activationEchoClockEpoch    = "system-monotonic-v1"

	rtuActivationEchoConfirmed    = "confirmed"
	rtuActivationEchoLimitReached = "echo_limit_reached"
	rtuActivationEchoWindowEnded  = "window_ended"
	rtuActivationEchoCancelled    = "cancelled"
	rtuActivationEchoReadFault    = "read_fault"
	rtuActivationEchoWriteFault   = "write_fault"
)

// RTUActivationEchoConfig is the opt-in activation exchange. Every field is
// required. The zero value is invalid and transmits nothing.
type RTUActivationEchoConfig struct {
	// Admission is the upstream fail-closed decision consulted before each echo.
	Admission RTUActivationEchoAdmission
	// Greeting is the opaque sequence the responder repeats. It carries no vendor meaning.
	Greeting []byte
	// Confirmation is the opaque sequence that ends the exchange. It carries no vendor meaning.
	Confirmation []byte
	// Refusal is the opaque sequence that starts another attempt. It carries no vendor meaning.
	Refusal []byte
	// MaxEchoes bounds writes from one through sixteen. It is not a device retry count.
	MaxEchoes int
	// TurnaroundBudget is the host-side limit from the last greeting byte to the write.
	// It is not wire timing and not a device fact.
	TurnaroundBudget time.Duration
	// Window bounds the exchange. It is not a device echo window.
	Window time.Duration
	// MaxCapture bounds retained raw bytes from one through 4096.
	MaxCapture int
}

// RTUActivationEchoAdmission is an upstream-owned, fail-closed decision.
// The callback runs without the endpoint mutex while the exchange holds
// single-flight ownership, so it may inspect evidence getters. The endpoint
// rechecks the generation before writing. Callback time is caller-owned and
// is not bounded by Window.
type RTUActivationEchoAdmission interface {
	// AdmitRTUActivationEcho decides whether upstream authorizes this echo.
	// False prevents the write.
	AdmitRTUActivationEcho(RTUActivationEchoAdmissionRequest) bool
}

// RTUActivationEchoAdmissionRequest is one echo candidate. Greeting is an
// independent copy; changing it does not change the bytes written.
type RTUActivationEchoAdmissionRequest struct {
	// Endpoint identifies the configured transport owner and carries no vendor meaning.
	Endpoint string
	// Generation identifies the endpoint lifecycle that owns this attempt.
	Generation uint64
	// Greeting contains a copy of the configured greeting.
	Greeting []byte
	// Index is the zero-based position of this admission among echoes of the exchange.
	Index int
}

// RTUActivationEchoEventKind names one host-side observation.
type RTUActivationEchoEventKind string

const (
	// RTUActivationEchoEventGreeting records a configured greeting.
	RTUActivationEchoEventGreeting RTUActivationEchoEventKind = "greeting"
	// RTUActivationEchoEventEcho records a write of that greeting.
	RTUActivationEchoEventEcho RTUActivationEchoEventKind = "echo"
	// RTUActivationEchoEventLateSkipped records a greeting that was not written because the host-side turnaround exceeded its budget.
	RTUActivationEchoEventLateSkipped RTUActivationEchoEventKind = "echo_late_skipped"
	// RTUActivationEchoEventDenied records a greeting admission rejected.
	RTUActivationEchoEventDenied RTUActivationEchoEventKind = "echo_denied"
	// RTUActivationEchoEventConfirmation records the configured confirmation.
	RTUActivationEchoEventConfirmation RTUActivationEchoEventKind = "confirmation"
	// RTUActivationEchoEventRefusal records the configured refusal.
	RTUActivationEchoEventRefusal RTUActivationEchoEventKind = "refusal"
)

// RTUActivationEchoEvent is one ordered observation. Offset, Turnaround, and
// WriteDuration are host-side values, not wire timing, and no duration is a
// device fact.
type RTUActivationEchoEvent struct {
	// Kind classifies the observation.
	Kind RTUActivationEchoEventKind
	// Offset is the stream monotonic offset of the event's last byte, or of the write sample when no byte was written.
	Offset time.Duration
	// Turnaround is the host-side interval from the last greeting byte to the pre-write sample.
	Turnaround time.Duration
	// WriteDuration is the host-side interval from that sample until the write returns. It is zero when nothing was written.
	WriteDuration time.Duration
}

// RTUActivationEchoEvidence is the host-side receipt of one activation-echo
// exchange. Offsets, turnaround, and write duration are host-side values,
// not wire timing, and no duration is a device fact.
type RTUActivationEchoEvidence struct {
	// Endpoint identifies the configured transport owner and carries no vendor meaning.
	Endpoint string
	// Generation identifies the endpoint lifecycle that ran the exchange.
	Generation uint64
	// ClockEpoch identifies the monotonic timestamp domain of this receipt.
	ClockEpoch string
	// Events retains observations in arrival order.
	Events []RTUActivationEchoEvent
	// Capture retains received bytes up to MaxCapture, including bytes that were not a configured sequence.
	Capture []byte
	// CaptureTruncated reports that received bytes were dropped from Capture after it reached MaxCapture.
	CaptureTruncated bool
	// LoopedBackBytes counts bytes of this exchange's own transmission read back from the interface.
	LoopedBackBytes int
	// TerminalOutcome records how the exchange ended.
	TerminalOutcome string
	// Current is true only for a confirmation in the endpoint's current open, unfenced generation.
	Current bool
}

func (ev RTUActivationEchoEvidence) copy() RTUActivationEchoEvidence {
	ev.Capture = cloneBytes(ev.Capture)
	if ev.Events != nil {
		ev.Events = append([]RTUActivationEchoEvent(nil), ev.Events...)
	}
	return ev
}

// activationEchoReceipt stores the latest receipt in front of read admission
// so the endpoint keeps it for the life of that endpoint.
type activationEchoReceipt struct {
	next     RTUReadAdmission
	evidence RTUActivationEchoEvidence
	have     bool
}

func (r *activationEchoReceipt) AdmitRTURead(request RTUReadAdmissionRequest) bool {
	if r == nil || r.next == nil {
		return false
	}
	return r.next.AdmitRTURead(request)
}

func (e *RTUProductionEndpoint) activationEchoCarrierLocked() *activationEchoReceipt {
	if carrier, ok := e.admission.(*activationEchoReceipt); ok {
		return carrier
	}
	carrier := &activationEchoReceipt{next: e.admission}
	e.admission = carrier
	return carrier
}

func validateRTUActivationEchoConfig(config RTUActivationEchoConfig) error {
	ok := config.Admission != nil && activationEchoTokenOK(config.Greeting) && activationEchoTokenOK(config.Confirmation) && activationEchoTokenOK(config.Refusal)
	ok = ok && config.MaxEchoes >= 1 && config.MaxEchoes <= maxRTUActivationEchoes && config.TurnaroundBudget > 0
	ok = ok && config.Window > 0 && config.Window <= maxRTUActivationEchoWindow && config.MaxCapture >= 1 && config.MaxCapture <= maxRTUActivationEchoCapture
	if !ok {
		return protocolError(ErrorInvalidRequest, 0, 0, "rtu_activation_echo_config", -1)
	}
	return nil
}

func activationEchoTokenOK(token []byte) bool {
	return len(token) >= 1 && len(token) <= maxRTUActivationEchoToken
}

func copyRTUActivationEchoConfig(config RTUActivationEchoConfig) RTUActivationEchoConfig {
	config.Greeting = cloneBytes(config.Greeting)
	config.Confirmation = cloneBytes(config.Confirmation)
	config.Refusal = cloneBytes(config.Refusal)
	return config
}

// ExchangeActivationEcho listens for a configured greeting and writes that same byte sequence back, once per admitted echo.
// It shares the read path's single-flight slot, generation, and fence. A write fault or short write fences the generation.
// Cancellation or a read fault while nothing has been written does not. The only bytes written are exact copies of Greeting.
func (e *RTUProductionEndpoint) ExchangeActivationEcho(ctx context.Context, config RTUActivationEchoConfig) (RTUActivationEchoEvidence, error) {
	if e == nil || ctx == nil {
		return RTUActivationEchoEvidence{}, errRTUSessionState
	}
	if err := validateRTUActivationEchoConfig(config); err != nil {
		return RTUActivationEchoEvidence{}, err
	}
	config = copyRTUActivationEchoConfig(config)
	e.mu.Lock()
	if e.closed || e.fenced || e.inflight {
		e.mu.Unlock()
		return RTUActivationEchoEvidence{}, errRTUSessionState
	}
	e.inflight = true
	evidence := RTUActivationEchoEvidence{
		Endpoint:   e.endpoint,
		Generation: e.generation,
		ClockEpoch: activationEchoClockEpoch,
	}
	e.activationEchoCarrierLocked()
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		e.inflight = false
		e.mu.Unlock()
	}()
	return e.runActivationEcho(ctx, config, evidence)
}

func (e *RTUProductionEndpoint) runActivationEcho(ctx context.Context, config RTUActivationEchoConfig, evidence RTUActivationEchoEvidence) (RTUActivationEchoEvidence, error) {
	listen, stop := context.WithTimeout(ctx, config.Window)
	defer stop()
	scan := &activationEchoScan{
		greeting:     config.Greeting,
		confirmation: config.Confirmation,
		refusal:      config.Refusal,
		maxCapture:   config.MaxCapture,
	}
	index := 0
	for {
		value, offset, err := e.stream.ReadRTUByte(listen)
		if err != nil {
			return e.stopActivationEcho(ctx, evidence, scan, config.MaxEchoes, err)
		}
		for _, hit := range scan.feed(value, offset) {
			scan.note(hit)
			if hit.kind == RTUActivationEchoEventConfirmation {
				return e.finishActivationEcho(evidence, scan, rtuActivationEchoConfirmed, false), nil
			}
			if hit.kind != RTUActivationEchoEventGreeting || scan.echoes >= config.MaxEchoes {
				continue
			}
			writeFault, callErr := e.performActivationEcho(listen, config, scan, evidence.Generation, hit.offset, &index)
			if callErr != nil {
				return e.failActivationEcho(ctx, evidence, scan, config.MaxEchoes, writeFault, callErr)
			}
		}
	}
}

func (e *RTUProductionEndpoint) performActivationEcho(ctx context.Context, config RTUActivationEchoConfig, scan *activationEchoScan, generation uint64, lastOffset time.Duration, index *int) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	request := RTUActivationEchoAdmissionRequest{
		Endpoint:   e.endpoint,
		Generation: generation,
		Greeting:   cloneBytes(config.Greeting),
		Index:      *index,
	}
	*index++
	if !config.Admission.AdmitRTUActivationEcho(request) {
		scan.events = append(scan.events, RTUActivationEchoEvent{Kind: RTUActivationEchoEventDenied, Offset: lastOffset})
		return false, nil
	}
	if !e.activationGenerationOpen(generation) {
		return false, errRTUSessionState
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	before := e.stream.RTUOffset()
	turnaround := before - lastOffset
	if turnaround < 0 || turnaround > config.TurnaroundBudget {
		scan.events = append(scan.events, RTUActivationEchoEvent{
			Kind: RTUActivationEchoEventLateSkipped, Offset: before, Turnaround: turnaround,
		})
		return false, nil
	}
	written, err := e.stream.WriteRTU(ctx, config.Greeting)
	after := e.stream.RTUOffset()
	if err != nil || written != len(config.Greeting) {
		if err == nil {
			err = io.ErrShortWrite
		}
		return true, err
	}
	scan.events = append(scan.events, RTUActivationEchoEvent{
		Kind: RTUActivationEchoEventEcho, Offset: after, Turnaround: turnaround, WriteDuration: after - before,
	})
	scan.echoes++
	scan.armLoopback(config.Greeting)
	return false, nil
}

func (e *RTUProductionEndpoint) activationGenerationOpen(generation uint64) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return !e.closed && !e.fenced && e.generation == generation
}

func (e *RTUProductionEndpoint) failActivationEcho(ctx context.Context, evidence RTUActivationEchoEvidence, scan *activationEchoScan, maxEchoes int, writeFault bool, err error) (RTUActivationEchoEvidence, error) {
	if writeFault {
		return e.finishActivationEcho(evidence, scan, rtuActivationEchoWriteFault, true), err
	}
	if errors.Is(err, errRTUSessionState) {
		return e.finishActivationEcho(evidence, scan, rtuActivationEchoCancelled, scan.echoes > 0), err
	}
	return e.stopActivationEcho(ctx, evidence, scan, maxEchoes, err)
}

func (e *RTUProductionEndpoint) stopActivationEcho(ctx context.Context, evidence RTUActivationEchoEvidence, scan *activationEchoScan, maxEchoes int, err error) (RTUActivationEchoEvidence, error) {
	outcome, fence := activationEchoStop(ctx, err, scan.echoes, maxEchoes)
	return e.finishActivationEcho(evidence, scan, outcome, fence), activationEchoCause(ctx, err)
}

func activationEchoStop(parent context.Context, err error, echoes, maxEchoes int) (string, bool) {
	wrote := echoes > 0
	if errors.Is(parent.Err(), context.Canceled) || errors.Is(err, context.Canceled) {
		return rtuActivationEchoCancelled, wrote
	}
	if errors.Is(err, context.DeadlineExceeded) {
		if wrote && echoes >= maxEchoes {
			return rtuActivationEchoLimitReached, true
		}
		return rtuActivationEchoWindowEnded, wrote
	}
	return rtuActivationEchoReadFault, wrote
}

func activationEchoCause(parent context.Context, err error) error {
	if errors.Is(parent.Err(), context.Canceled) || errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	return err
}

func (e *RTUProductionEndpoint) finishActivationEcho(evidence RTUActivationEchoEvidence, scan *activationEchoScan, outcome string, fence bool) RTUActivationEchoEvidence {
	evidence.Events = append([]RTUActivationEchoEvent(nil), scan.events...)
	evidence.Capture = cloneBytes(scan.capture)
	evidence.CaptureTruncated = scan.truncated
	evidence.LoopedBackBytes = scan.looped
	evidence.TerminalOutcome = outcome
	e.mu.Lock()
	defer e.mu.Unlock()
	if fence && !e.closed {
		e.fenceLocked()
	}
	evidence.Current = outcome == rtuActivationEchoConfirmed && !fence && !e.closed && !e.fenced && evidence.Generation == e.generation
	carrier := e.activationEchoCarrierLocked()
	carrier.evidence = evidence.copy()
	carrier.have = true
	return evidence.copy()
}

// LastActivationEchoEvidence returns a copy of the latest activation-echo
// receipt. Current stays true only when that receipt confirmed the endpoint's
// current open, unfenced generation. Offsets and durations in the receipt are
// host-side values, not wire timing, and no duration is a device fact.
func (e *RTUProductionEndpoint) LastActivationEchoEvidence() (RTUActivationEchoEvidence, bool) {
	if e == nil {
		return RTUActivationEchoEvidence{}, false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	carrier, ok := e.admission.(*activationEchoReceipt)
	if !ok || !carrier.have {
		return RTUActivationEchoEvidence{}, false
	}
	evidence := carrier.evidence.copy()
	evidence.Current = evidence.Current && evidence.Generation == e.generation && !e.closed && !e.fenced
	return evidence, true
}

type activationEchoHit struct {
	kind   RTUActivationEchoEventKind
	offset time.Duration
}

type activationEchoByte struct {
	value  byte
	offset time.Duration
	fresh  bool
}

type activationEchoScan struct {
	greeting     []byte
	confirmation []byte
	refusal      []byte
	recent       []byte
	capture      []byte
	maxCapture   int
	truncated    bool
	loopExpect   []byte
	loopHave     []byte
	loopOff      []time.Duration
	looped       int
	events       []RTUActivationEchoEvent
	echoes       int
}

func (s *activationEchoScan) note(hit activationEchoHit) {
	s.events = append(s.events, RTUActivationEchoEvent{Kind: hit.kind, Offset: hit.offset})
}

func (s *activationEchoScan) keep(value byte) {
	if len(s.capture) < s.maxCapture {
		s.capture = append(s.capture, value)
		return
	}
	s.truncated = true
}

func (s *activationEchoScan) armLoopback(greeting []byte) {
	s.loopExpect = cloneBytes(greeting)
	s.loopHave = nil
	s.loopOff = nil
}

func (s *activationEchoScan) feed(value byte, offset time.Duration) []activationEchoHit {
	queue := []activationEchoByte{{value: value, offset: offset, fresh: true}}
	var hits []activationEchoHit
	for len(queue) > 0 {
		item := queue[0]
		queue = queue[1:]
		if s.loopExpect != nil {
			if item.value == s.loopExpect[len(s.loopHave)] {
				s.acceptLoopback(item)
				continue
			}
			queue = append(s.failLoopback(item), queue...)
			continue
		}
		if item.fresh {
			s.keep(item.value)
		}
		if hit, ok := s.observe(item.value, item.offset); ok {
			hits = append(hits, hit)
		}
	}
	return hits
}

func (s *activationEchoScan) acceptLoopback(item activationEchoByte) {
	if item.fresh {
		s.keep(item.value)
	}
	s.loopHave = append(s.loopHave, item.value)
	s.loopOff = append(s.loopOff, item.offset)
	s.looped++
	if len(s.loopHave) == len(s.loopExpect) {
		s.loopExpect = nil
		s.loopHave = nil
		s.loopOff = nil
	}
}

func (s *activationEchoScan) failLoopback(item activationEchoByte) []activationEchoByte {
	replay := make([]activationEchoByte, 0, len(s.loopHave)+1)
	for index, held := range s.loopHave {
		replay = append(replay, activationEchoByte{value: held, offset: s.loopOff[index], fresh: false})
	}
	replay = append(replay, item)
	s.looped -= len(s.loopHave)
	s.loopExpect = nil
	s.loopHave = nil
	s.loopOff = nil
	return replay
}

func (s *activationEchoScan) observe(value byte, offset time.Duration) (activationEchoHit, bool) {
	s.recent = append(s.recent, value)
	if len(s.recent) > maxRTUActivationEchoToken {
		s.recent = s.recent[1:]
	}
	kind, ok := activationEchoLongest(s.recent, s.greeting, s.confirmation, s.refusal)
	if !ok {
		return activationEchoHit{}, false
	}
	s.recent = nil
	return activationEchoHit{kind: kind, offset: offset}, true
}

func activationEchoLongest(recent, greeting, confirmation, refusal []byte) (RTUActivationEchoEventKind, bool) {
	kind := RTUActivationEchoEventKind("")
	size := 0
	rank := 0
	consider := func(token []byte, candidate RTUActivationEchoEventKind, priority int) {
		length := len(token)
		if length == 0 || len(recent) < length || !bytes.Equal(recent[len(recent)-length:], token) {
			return
		}
		if length > size || (length == size && priority > rank) {
			kind = candidate
			size = length
			rank = priority
		}
	}
	consider(greeting, RTUActivationEchoEventGreeting, 1)
	consider(refusal, RTUActivationEchoEventRefusal, 2)
	consider(confirmation, RTUActivationEchoEventConfirmation, 3)
	return kind, size > 0
}
