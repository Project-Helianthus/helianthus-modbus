package modbus

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"
)

// maxRTUProductionPrivateResponses is the transport ceiling on correlated
// normal frames one private-function exchange may collect. It is a resource
// bound, not a device or vendor fact; the endpoint configuration selects a
// value from 1 through this ceiling.
const maxRTUProductionPrivateResponses = 8

// RTUPrivateFunctionConfig opts one production endpoint into the generic
// private-function exchange. The zero value disables it. Admission and
// MaxResponses are set together or not at all.
type RTUPrivateFunctionConfig struct {
	// Admission supplies the required upstream fail-closed decision before any send.
	Admission RTUPrivateFunctionAdmission
	// MaxResponses bounds correlated normal frames from one through eight when enabled.
	MaxResponses int
}

func validateRTUPrivateFunctionConfig(config RTUPrivateFunctionConfig) error {
	if config.Admission == nil && config.MaxResponses == 0 {
		return nil
	}
	if config.Admission == nil || config.MaxResponses < 1 || config.MaxResponses > maxRTUProductionPrivateResponses {
		return protocolError(ErrorInvalidRequest, 0, 0, "rtu_private_function_config", -1)
	}
	return nil
}

// RTUPrivateFunctionAdmission is an upstream-owned, fail-closed decision for
// one private-function request. The registry that owns profile selection and
// operation qualification must admit only operations it has qualified for
// this endpoint and unit. The transport cannot tell whether a private
// operation changes device state; that classification belongs upstream.
// Like RTUReadAdmission, the callback runs without the endpoint mutex while
// reserving single-flight ownership. It may inspect either evidence getter;
// the endpoint rechecks the admitted generation before sending. Its execution
// time is caller-owned and is not bounded by ResponseTimeout.
type RTUPrivateFunctionAdmission interface {
	// AdmitRTUPrivateFunction decides whether upstream authorizes this exact candidate; false
	// prevents sending.
	AdmitRTUPrivateFunction(RTUPrivateFunctionAdmissionRequest) bool
}

// RTUPrivateFunctionAdmissionRequest describes one candidate exchange. Payload
// is an independent copy; changing it does not change the bytes sent.
type RTUPrivateFunctionAdmissionRequest struct {
	// Endpoint identifies the configured transport owner; it carries no vendor meaning.
	Endpoint string
	// Generation identifies the endpoint lifecycle that admitted the exchange.
	Generation uint64
	// UnitID retains the addressed unit byte for correlation and admission.
	UnitID byte
	// Function identifies the request function without interpreting register contents.
	Function PrivateFunctionCode
	// Payload contains a copy of opaque request bytes; admission cannot change the transmitted
	// request through it.
	Payload []byte
}

// RTUPrivateFunctionDisposition is a caller-owned classification of one
// correlated normal response frame. The zero value is invalid.
type RTUPrivateFunctionDisposition uint8

const (
	// RTUPrivateFunctionContinue keeps the exchange open for another frame.
	RTUPrivateFunctionContinue RTUPrivateFunctionDisposition = iota + 1
	// RTUPrivateFunctionTerminal completes the exchange successfully.
	RTUPrivateFunctionTerminal
)

// RTUPrivateFunctionResponseClassifier is supplied by the codec the registry
// selected for the operation. The transport calls it only for frames that
// already passed RTU integrity, unit, and function correlation, and never
// interprets the payload itself.
type RTUPrivateFunctionResponseClassifier interface {
	// ClassifyRTUPrivateFunctionResponse classifies a correlated opaque frame as continue or
	// terminal; an error fences the exchange.
	ClassifyRTUPrivateFunctionResponse(RTUPrivateFunctionResponseADU) (RTUPrivateFunctionDisposition, error)
}

var errRTUPrivateFunctionClassifier = errors.New("rtu private-function classifier panicked")

// RTUPrivateFunctionEvidence is an immutable-by-value terminal receipt for one
// private-function exchange. ResponseADUs holds received transmissions in
// arrival order, including skipped bytes, exceptions, and partial or damaged
// frames. It is nil when no response byte arrived. IntegrityValid reports that
// at least one frame starting with the addressed unit was retained and every
// such frame passed RTU integrity and function correlation, including any
// correlated exception. Skipped transmissions do not affect that result.
// SkippedFrames counts the transmissions of other units that the exchange read to
// their end and passed over.
type RTUPrivateFunctionEvidence struct {
	// Endpoint identifies the configured transport owner; it carries no vendor meaning.
	Endpoint string
	// Generation identifies the endpoint lifecycle that admitted the exchange.
	Generation uint64
	// RequestID identifies the operation within its owning endpoint.
	RequestID uint64
	// UnitID retains the addressed unit byte for correlation and admission.
	UnitID byte
	// Function identifies the request function without interpreting register contents.
	Function PrivateFunctionCode
	// RequestADU retains the exact outgoing frame bytes.
	RequestADU []byte
	// ResponseADUs retains received transmissions in arrival order, including skipped bytes
	// and any partial or failing final frame.
	ResponseADUs [][]byte
	// SkippedFrames is the number of transmissions of other units passed over.
	SkippedFrames int
	// SentAt is the stream-relative monotonic offset at send, expressed as a duration.
	SentAt time.Duration
	// ReceivedAt is the monotonic completion offset when populated, expressed as a duration.
	ReceivedAt time.Duration
	// IntegrityValid reports successful integrity and correlation checks, not device qualification.
	IntegrityValid bool
	// TerminalOutcome records the terminal result rather than granting further use.
	TerminalOutcome string
	// Current is derived from success in the current open, unfenced endpoint generation.
	Current bool
	// ReceiptWall is the wall-clock receipt observation; it does not establish monotonic order.
	ReceiptWall time.Time
	// ClockEpoch identifies the monotonic timestamp domain of this receipt.
	ClockEpoch string
}

func (e RTUPrivateFunctionEvidence) copy() RTUPrivateFunctionEvidence {
	e.RequestADU = cloneBytes(e.RequestADU)
	if e.ResponseADUs != nil {
		frames := make([][]byte, len(e.ResponseADUs))
		for index, frame := range e.ResponseADUs {
			frames[index] = cloneBytes(frame)
		}
		e.ResponseADUs = frames
	}
	return e
}

// productionPrivateFunctionCode reports whether a code lies in the Modbus
// user-defined function-code ranges 65-72 and 100-110 (Modbus Application
// Protocol Specification V1.1b3, section 5). Public function codes, including
// FC03/FC04 and every write function, never use this exchange.
func productionPrivateFunctionCode(code PrivateFunctionCode) bool {
	value := code.Byte()
	return (value >= 65 && value <= 72) || (value >= 100 && value <= 110)
}

// ExchangePrivateFunction performs exactly one send attempt of one admitted
// private-function request and collects correlated response frames.
//
// Without a classifier the first correlated normal frame is terminal. With a
// classifier, each correlated normal frame is passed to it in order until it
// returns RTUPrivateFunctionTerminal; reaching the configured MaxResponses
// without a terminal frame is a fenced "response_bound" fault. Each correlated
// frame must complete within the response timeout measured from the send or,
// for the next frame, after classification of the previous frame returns.
// Skipped transmissions share that wait. The response phase is bounded by
// MaxResponses response timeouts plus caller classification time.
//
// A transmission of the addressed unit may pause between bytes for the host
// allowance that FC03/FC04 reads have, max(t1.5, 20ms) unless
// InterCharacterSafety is set, while its CRC is not yet valid; once it is, the
// inter-frame silence ends the frame.
//
// A correlated exception is terminal evidence and does not fence. Before the
// write and while awaiting a response, a transmission starting with a byte
// other than the addressed unit is skipped through the inter-frame gap and
// retained in arrival order up to MaxRTUADUSize per transmission. An oversized
// transmission faults the exchange. The pre-write listen uses the configured
// response timeout and ends sooner after one quiet character time or upon
// holding the addressed unit's first byte for the response read.
// A write fault, timeout,
// cancellation, read fault, malformed frame, CRC failure, function mismatch
// for this unit, classifier fault, or response-count overrun fences the
// generation; Recover must complete before a successor exchange. Responses are
// returned only on success; every other outcome returns nil responses and
// retains the received frames in evidence only.
func (e *RTUProductionEndpoint) ExchangePrivateFunction(
	ctx context.Context,
	unit byte,
	request PrivateFunctionRequest,
	policy PrivateFunctionResponsePolicy,
	classifier RTUPrivateFunctionResponseClassifier,
) ([]RTUPrivateFunctionResponseADU, RTUPrivateFunctionEvidence, error) {
	if e == nil || ctx == nil {
		return nil, RTUPrivateFunctionEvidence{}, errRTUSessionState
	}
	function := request.FunctionCode()
	if !productionPrivateFunctionCode(function) || policy.MaxAttempts() != 1 {
		return nil, RTUPrivateFunctionEvidence{}, protocolError(ErrorInvalidRequest, FunctionCode(function.Byte()), 0, "rtu_private_function_admission", -1)
	}
	frame, err := EncodeRTUPrivateFunctionADU(unit, request)
	if err != nil {
		return nil, RTUPrivateFunctionEvidence{}, err
	}
	e.mu.Lock()
	if e.closed || e.fenced || e.inflight {
		e.mu.Unlock()
		return nil, RTUPrivateFunctionEvidence{}, errRTUSessionState
	}
	admission := e.private.Admission
	maxResponses := e.private.MaxResponses
	candidate := RTUPrivateFunctionAdmissionRequest{Endpoint: e.endpoint, Generation: e.generation, UnitID: unit, Function: function, Payload: request.Payload()}
	if admission == nil {
		e.mu.Unlock()
		return nil, RTUPrivateFunctionEvidence{}, protocolError(ErrorInvalidRequest, FunctionCode(function.Byte()), 0, "rtu_private_function_admission", -1)
	}
	e.inflight = true
	e.mu.Unlock()
	defer func() { e.mu.Lock(); e.inflight = false; e.mu.Unlock() }()
	if !admission.AdmitRTUPrivateFunction(candidate) {
		return nil, RTUPrivateFunctionEvidence{}, protocolError(ErrorInvalidRequest, FunctionCode(function.Byte()), 0, "rtu_private_function_admission", -1)
	}
	e.mu.Lock()
	if e.closed || e.fenced || e.generation != candidate.Generation {
		e.mu.Unlock()
		return nil, RTUPrivateFunctionEvidence{}, errRTUSessionState
	}
	e.nextID++
	evidence := RTUPrivateFunctionEvidence{Endpoint: e.endpoint, Generation: e.generation, RequestID: e.nextID, UnitID: unit, Function: function, RequestADU: cloneBytes(frame), SentAt: e.stream.RTUOffset(), ClockEpoch: "system-monotonic-v1"}
	e.mu.Unlock()

	held, skipErr := e.skipBufferedForeignUnits(ctx, unit, &evidence.SkippedFrames, evidence.retainTransmission)
	if skipErr != nil {
		return nil, e.finishPrivate(evidence, false, "transport_fault", true), skipErr
	}
	evidence.SentAt = e.stream.RTUOffset()
	written, writeErr := e.stream.WriteRTU(ctx, frame)
	if writeErr != nil || written != len(frame) {
		if writeErr == nil {
			writeErr = io.ErrShortWrite
		}
		return nil, e.finishPrivate(evidence, false, "write_fault", true), writeErr
	}

	responses := make([]RTUPrivateFunctionResponseADU, 0, maxResponses)
	for {
		raw, readErr := e.waitPrivateResponse(ctx, unit, &held, &evidence)
		if readErr != nil {
			integrity := len(raw) == 0 && len(responses) > 0
			return nil, e.finishPrivate(evidence, integrity, "transport_fault", true), readErr
		}
		response, decodeErr := DecodeRTUPrivateFunctionResponseADU(unit, request, raw)
		if decodeErr != nil {
			var pe *ProtocolError
			if errors.As(decodeErr, &pe) && pe.Kind == ErrorExceptionResponse {
				return nil, e.finishPrivate(evidence, true, "exception", false), decodeErr
			}
			return nil, e.finishPrivate(evidence, false, "transport_fault", true), decodeErr
		}
		responses = append(responses, response)
		disposition := RTUPrivateFunctionTerminal
		if classifier != nil {
			var classifyErr error
			disposition, classifyErr = classifyRTUPrivateFunctionResponse(classifier, response)
			if classifyErr == nil && disposition != RTUPrivateFunctionContinue && disposition != RTUPrivateFunctionTerminal {
				classifyErr = protocolError(ErrorInvalidRequest, FunctionCode(function.Byte()), 0, "rtu_private_function_disposition", int(disposition))
			}
			if classifyErr != nil {
				return nil, e.finishPrivate(evidence, true, "classifier_fault", true), classifyErr
			}
		}
		if disposition == RTUPrivateFunctionTerminal {
			// Cancellation observed after the last frame (for example during
			// caller classification) never publishes success: the frames stay
			// evidence and the generation is fenced.
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, e.finishPrivate(evidence, true, "transport_fault", true), ctxErr
			}
			return responses, e.finishPrivate(evidence, true, "success", false), nil
		}
		if len(responses) >= maxResponses {
			return nil, e.finishPrivate(evidence, true, "response_bound", true), protocolError(ErrorMalformedResponse, FunctionCode(function.Byte()), 0, "rtu_private_function_response_count", len(responses))
		}
	}
}

// classifyRTUPrivateFunctionResponse contains a caller classifier panic so the
// exchange still fences its generation and releases single-flight ownership.
func classifyRTUPrivateFunctionResponse(
	classifier RTUPrivateFunctionResponseClassifier,
	response RTUPrivateFunctionResponseADU,
) (disposition RTUPrivateFunctionDisposition, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			disposition = 0
			err = fmt.Errorf("%w: %v", errRTUPrivateFunctionClassifier, recovered)
		}
	}()
	return classifier.ClassifyRTUPrivateFunctionResponse(response)
}

// rtuHeldByte is the first byte of a transmission already read from the stream.
type rtuHeldByte struct {
	ready  bool
	value  byte
	offset time.Duration
	// retained marks a byte that is already the last evidence entry.
	retained bool
}

func (e *RTUProductionEndpoint) waitPrivateResponse(ctx context.Context, unit byte, held *rtuHeldByte, evidence *RTUPrivateFunctionEvidence) ([]byte, error) {
	wait, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	for {
		if held.retained {
			// The transmission read next starts with this byte.
			evidence.ResponseADUs = evidence.ResponseADUs[:len(evidence.ResponseADUs)-1]
			held.retained = false
		}
		raw, wall, err := e.readPrivateFrame(wait, unit, held)
		evidence.retainTransmission(raw, wall)
		if held.ready {
			// Kept now: the exchange may end before this byte's transmission is read.
			evidence.retainTransmission([]byte{held.value}, wall)
			held.retained = true
		}
		if len(raw) == 0 || raw[0] == unit {
			return raw, err
		}
		if err != nil {
			return nil, err
		}
		evidence.SkippedFrames++
	}
}

// skipBufferedForeignUnits listens through foreign transmissions before a
// request is sent; reads, writes and private functions share it. One quiet
// character time or the addressed unit's first byte ends the listen. The listen
// has one response timeout, however many transmissions it skips. retain, when
// set, receives the bytes of each transmission.
func (e *RTUProductionEndpoint) skipBufferedForeignUnits(ctx context.Context, unit byte, skipped *int, retain func([]byte, time.Time)) (rtuHeldByte, error) {
	listen, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	var held rtuHeldByte
	for {
		if !held.ready {
			probe, cancelProbe := context.WithTimeout(listen, e.timing.CharacterTime())
			value, offset, err := e.stream.ReadRTUByte(probe)
			cancelProbe()
			if errors.Is(err, context.DeadlineExceeded) {
				return rtuHeldByte{}, listen.Err()
			}
			if err != nil {
				return rtuHeldByte{}, err
			}
			held = rtuHeldByte{ready: true, value: value, offset: offset}
		}
		if held.value == unit {
			return held, nil
		}
		raw, wall, err := e.readPrivateFrame(listen, unit, &held)
		if retain != nil {
			retain(raw, wall)
		}
		if err == nil {
			*skipped++
			err = listen.Err()
		}
		if err != nil {
			return rtuHeldByte{}, err
		}
	}
}

// readPrivateFrame reads one transmission through the inter-frame gap. Only
// transmissions starting with the addressed unit go through the RTU decoder.
// Receipt offsets are the times the host read the bytes, so such a
// transmission has the host allowance between bytes until its CRC is valid; a
// private function has no known length, so a valid CRC followed by the
// inter-frame silence ends it.
func (e *RTUProductionEndpoint) readPrivateFrame(ctx context.Context, unit byte, held *rtuHeldByte) ([]byte, time.Time, error) {
	var raw []byte
	var decoder *RTUFrameDecoder
	var receiptWall time.Time
	var lastOffset time.Duration
	complete := false // the addressed unit's bytes so far have a valid CRC
	for {
		var v byte
		var offset time.Duration
		var readErr error
		if held.ready {
			v, offset = held.value, held.offset
			held.ready = false
		} else {
			if len(raw) != 0 && decoder == nil {
				if err := ctx.Err(); err != nil {
					return raw, receiptWall, err
				}
			}
			readCtx := ctx
			cancelRead := func() {}
			if len(raw) != 0 {
				silence := e.timing.InterFrame()
				if decoder != nil && !complete {
					silence = max(silence, e.timing.readInterCharacter)
				}
				readCtx, cancelRead = context.WithTimeout(ctx, silence)
			}
			v, offset, readErr = e.stream.ReadRTUByte(readCtx)
			cancelRead()
		}
		if readErr == nil {
			if len(raw) != 0 && (decoder == nil || complete) && offset-lastOffset >= e.timing.InterFrame() {
				*held = rtuHeldByte{ready: true, value: v, offset: offset}
				return raw, receiptWall, nil
			}
			if decoder == nil && len(raw) == MaxRTUADUSize {
				return raw, receiptWall, protocolError(ErrorInvalidRange, 0, 0, "rtu_buffer", -1)
			}
			raw = append(raw, v)
			lastOffset = offset
			if len(raw) == 1 {
				receiptWall = time.Now()
				if v == unit {
					timing := e.timing
					timing.interCharacter = timing.readInterCharacter
					var err error
					decoder, err = NewRTUFrameDecoder(timing)
					if err != nil {
						return raw, receiptWall, err
					}
				}
			}
			if decoder != nil {
				if err := decoder.FeedByte(offset, v); err != nil {
					return raw, receiptWall, err
				}
				_, err := decodeRTUADU(raw)
				complete = err == nil
			}
			continue
		}
		if !errors.Is(readErr, context.DeadlineExceeded) {
			return raw, receiptWall, readErr
		}
		if ctx.Err() != nil {
			return raw, receiptWall, ctx.Err()
		}
		if len(raw) == 0 {
			continue
		}
		if decoder != nil {
			_, readErr = decoder.EndFrame(offset)
			return raw, receiptWall, readErr
		}
		return raw, receiptWall, nil
	}
}

func (e *RTUPrivateFunctionEvidence) retainTransmission(raw []byte, wall time.Time) {
	if len(raw) == 0 {
		return
	}
	if e.ReceiptWall.IsZero() {
		e.ReceiptWall = wall
	}
	e.ResponseADUs = append(e.ResponseADUs, raw)
}

func (e *RTUProductionEndpoint) finishPrivate(ev RTUPrivateFunctionEvidence, integrity bool, outcome string, fence bool) RTUPrivateFunctionEvidence {
	e.mu.Lock()
	defer e.mu.Unlock()
	ev.IntegrityValid = integrity
	ev.TerminalOutcome = outcome
	ev.ReceivedAt = e.stream.RTUOffset()
	ev.Current = outcome == "success" && !fence && !e.closed && !e.fenced
	if fence {
		e.fenceLocked()
	}
	e.lastPrivate = ev.copy()
	e.haveLastPrivate = true
	return ev.copy()
}

// LastPrivateFunctionEvidence returns a copy of the latest private-function
// receipt. It is historical and cannot be rebound to a successor exchange.
// Current is derived from the live lifecycle: it stays true only while the
// receipt's generation is still the endpoint's unfenced, unclosed generation.
func (e *RTUProductionEndpoint) LastPrivateFunctionEvidence() (RTUPrivateFunctionEvidence, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	evidence := e.lastPrivate.copy()
	evidence.Current = evidence.Current && evidence.Generation == e.generation && !e.closed && !e.fenced
	return evidence, e.haveLastPrivate
}
