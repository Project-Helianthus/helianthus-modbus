package modbus

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"reflect"
	"sync"
	"testing"
	"time"
)

// privateProductionStream replays RTU response frames separated by line
// silence. Each segment is delivered byte by byte at 1 ms offsets; once a
// segment is exhausted the next read blocks until its context ends, advances
// the monotonic offset by 10 ms (more than t3.5 at 9600 baud), and only then
// exposes the following segment.
type privateProductionStream struct {
	mu            sync.Mutex
	segments      [][]byte
	offset        time.Duration
	writes        [][]byte
	queuedAtWrite [][]byte
	short         bool
	requested     bool
}

func (s *privateProductionStream) WriteRTU(_ context.Context, b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	queued := make([][]byte, 0, len(s.segments))
	for _, segment := range s.segments {
		if len(segment) == 0 {
			continue
		}
		queued = append(queued, cloneBytes(segment))
	}
	s.queuedAtWrite = queued
	s.writes = append(s.writes, cloneBytes(b))
	s.requested = true
	if s.short {
		return 1, nil
	}
	return len(b), nil
}

func (s *privateProductionStream) ReadRTUByte(ctx context.Context) (byte, time.Duration, error) {
	s.mu.Lock()
	held := len(s.segments) > 0 && !s.requested && scriptedRegisterReply(s.segments[0])
	if !held && len(s.segments) > 0 && len(s.segments[0]) > 0 {
		b := s.segments[0][0]
		s.segments[0] = s.segments[0][1:]
		s.offset += time.Millisecond
		offset := s.offset
		s.mu.Unlock()
		return b, offset, nil
	}
	s.mu.Unlock()
	<-ctx.Done()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !held && len(s.segments) > 0 {
		s.segments = s.segments[1:]
	}
	s.offset += 10 * time.Millisecond
	return 0, s.offset, ctx.Err()
}

func (s *privateProductionStream) RTUOffset() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.offset
}

func (s *privateProductionStream) queue(segments ...[]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.segments, s.requested = nil, false
	for _, segment := range segments {
		s.segments = append(s.segments, cloneBytes(segment))
	}
}

func (s *privateProductionStream) writeCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.writes)
}

type privateProductionAdmission struct {
	mu        sync.Mutex
	admit     bool
	requests  []RTUPrivateFunctionAdmissionRequest
	mutatePay bool
}

func (a *privateProductionAdmission) AdmitRTUPrivateFunction(request RTUPrivateFunctionAdmissionRequest) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.requests = append(a.requests, request)
	if a.mutatePay && len(request.Payload) > 0 {
		request.Payload[0] ^= 0xff
	}
	return a.admit
}

// privateClassifierFunc is a test-local caller-owned classifier.
type privateClassifierFunc func(RTUPrivateFunctionResponseADU) (RTUPrivateFunctionDisposition, error)

func (f privateClassifierFunc) ClassifyRTUPrivateFunctionResponse(response RTUPrivateFunctionResponseADU) (RTUPrivateFunctionDisposition, error) {
	return f(response)
}

// echoThenTerminal treats a byte-exact echo of the request payload as an
// intermediate frame and anything else as terminal. It models a caller codec;
// the transport itself never inspects payload meaning.
func echoThenTerminal(request PrivateFunctionRequest) privateClassifierFunc {
	return func(response RTUPrivateFunctionResponseADU) (RTUPrivateFunctionDisposition, error) {
		if bytes.Equal(response.Payload(), request.Payload()) {
			return RTUPrivateFunctionContinue, nil
		}
		return RTUPrivateFunctionTerminal, nil
	}
}

func privateProductionTiming(t *testing.T) RTUTiming {
	t.Helper()
	timing, err := NewRTUTiming(RTUTimingConfig{Baud: 9600, DataBits: 8, Parity: RTUParityEven, StopBits: 1, MaxResponseLatency: 20 * time.Millisecond, MaxQuiescence: 24 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	return timing
}

func privateProductionConfig(t *testing.T, private RTUPrivateFunctionConfig) RTUProductionConfig {
	t.Helper()
	timing := privateProductionTiming(t)
	return RTUProductionConfig{Endpoint: "rtu-a", Serial: RTUSerialConfig{Path: "configured", Baud: 9600, DataBits: 8, Parity: RTUParityEven, StopBits: 1}, Timing: timing, ResponseTimeout: productionTestContextBudget(timing.MaxResponseLatency(), timing), Enabled: true, Admission: productionAdmission(true), PrivateFunction: private}
}

func privateProductionEndpoint(t *testing.T, stream RTUByteStream, admission RTUPrivateFunctionAdmission, maxResponses int) *RTUProductionEndpoint {
	t.Helper()
	e, err := newRTUProductionEndpoint(privateProductionConfig(t, RTUPrivateFunctionConfig{Admission: admission, MaxResponses: maxResponses}), stream)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func privateProductionRequest(t *testing.T, code byte, payload []byte) PrivateFunctionRequest {
	t.Helper()
	function, err := NewPrivateFunctionCode(code)
	if err != nil {
		t.Fatal(err)
	}
	request, err := NewPrivateFunctionRequest(function, payload)
	if err != nil {
		t.Fatal(err)
	}
	return request
}

func privateProductionFrame(t *testing.T, unit byte, function byte, payload []byte) []byte {
	t.Helper()
	frame, err := encodeRTUADU(unit, append([]byte{function}, payload...))
	if err != nil {
		t.Fatal(err)
	}
	return frame
}

const privateProductionCode = 0x64

var privateProductionPayload = []byte{0x04, 0x32, 0x02, 0x0a, 0x00}

func assertPrivateFenced(t *testing.T, e *RTUProductionEndpoint, stream *privateProductionStream, request PrivateFunctionRequest) {
	t.Helper()
	before := stream.writeCount()
	if _, _, err := e.ExchangePrivateFunction(context.Background(), 1, request, DefaultPrivateFunctionResponsePolicy(), nil); !errors.Is(err, errRTUSessionState) {
		t.Fatalf("fenced endpoint admitted successor exchange: %v", err)
	}
	if stream.writeCount() != before {
		t.Fatal("fenced endpoint wrote a successor request")
	}
}

func TestRTUProductionPrivateFunctionRetainsCorrelatedMultiFrameEvidence(t *testing.T) {
	request := privateProductionRequest(t, privateProductionCode, privateProductionPayload)
	echo := privateProductionFrame(t, 1, privateProductionCode, privateProductionPayload)
	terminal := privateProductionFrame(t, 1, privateProductionCode, []byte{0x06, 0x32, 0x04, 0x12, 0x02, 0x08, 0x01})
	stream := &privateProductionStream{}
	stream.queue(echo, terminal)
	admission := &privateProductionAdmission{admit: true, mutatePay: true}
	e := privateProductionEndpoint(t, stream, admission, 8)

	responses, evidence, err := e.ExchangePrivateFunction(context.Background(), 1, request, DefaultPrivateFunctionResponsePolicy(), echoThenTerminal(request))
	if err != nil {
		t.Fatal(err)
	}
	if len(responses) != 2 || !bytes.Equal(responses[0].Bytes(), echo) || !bytes.Equal(responses[1].Bytes(), terminal) {
		t.Fatalf("responses = %#v", responses)
	}
	wantRequest, err := EncodeRTUPrivateFunctionADU(1, request)
	if err != nil {
		t.Fatal(err)
	}
	if len(stream.writes) != 1 || !bytes.Equal(stream.writes[0], wantRequest) {
		t.Fatalf("writes = %x, want one %x", stream.writes, wantRequest)
	}
	if len(admission.requests) != 1 {
		t.Fatalf("admission calls = %d", len(admission.requests))
	}
	candidate := admission.requests[0]
	if candidate.Endpoint != "rtu-a" || candidate.Generation != 1 || candidate.UnitID != 1 || candidate.Function.Byte() != privateProductionCode {
		t.Fatalf("admission candidate = %#v", candidate)
	}
	if !evidence.Current || !evidence.IntegrityValid || evidence.TerminalOutcome != "success" || evidence.Generation != 1 || evidence.RequestID != 1 || evidence.UnitID != 1 || evidence.Function.Byte() != privateProductionCode || evidence.Endpoint != "rtu-a" || evidence.ClockEpoch != "system-monotonic-v1" {
		t.Fatalf("evidence = %#v", evidence)
	}
	if !bytes.Equal(evidence.RequestADU, wantRequest) || len(evidence.ResponseADUs) != 2 || !bytes.Equal(evidence.ResponseADUs[0], echo) || !bytes.Equal(evidence.ResponseADUs[1], terminal) {
		t.Fatalf("evidence ADUs = %x / %x", evidence.RequestADU, evidence.ResponseADUs)
	}
	if evidence.ReceiptWall.IsZero() || evidence.ReceivedAt <= evidence.SentAt {
		t.Fatalf("receipt bounds = wall %v sent %v received %v", evidence.ReceiptWall, evidence.SentAt, evidence.ReceivedAt)
	}
	evidence.RequestADU[0] = 9
	evidence.ResponseADUs[0][0] = 9
	evidence.ResponseADUs[1] = nil
	again, ok := e.LastPrivateFunctionEvidence()
	if !ok || again.RequestADU[0] == 9 || again.ResponseADUs[0][0] == 9 || again.ResponseADUs[1] == nil {
		t.Fatal("private-function evidence aliased endpoint state")
	}
	if _, ok := e.LastEvidence(); ok {
		t.Fatal("private-function exchange fabricated FC03/FC04 read evidence")
	}
}

func TestRTUProductionPrivateFunctionWithoutClassifierAcceptsExactlyOneFrame(t *testing.T) {
	request := privateProductionRequest(t, privateProductionCode, privateProductionPayload)
	terminal := privateProductionFrame(t, 1, privateProductionCode, []byte{0x01})
	stream := &privateProductionStream{}
	stream.queue(terminal)
	e := privateProductionEndpoint(t, stream, &privateProductionAdmission{admit: true}, 1)
	responses, evidence, err := e.ExchangePrivateFunction(context.Background(), 1, request, DefaultPrivateFunctionResponsePolicy(), nil)
	if err != nil || len(responses) != 1 || !bytes.Equal(responses[0].Payload(), []byte{0x01}) || !evidence.Current || len(evidence.ResponseADUs) != 1 {
		t.Fatalf("single frame = %v %#v %#v", err, responses, evidence)
	}
}

func TestRTUProductionPrivateFunctionRejectsUnadmittedOrUnqualifiedBeforeWrite(t *testing.T) {
	request := privateProductionRequest(t, privateProductionCode, privateProductionPayload)
	replayPolicy, err := NewPrivateFunctionResponsePolicy(2, true)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name      string
		admission RTUPrivateFunctionAdmission
		max       int
		unit      byte
		request   PrivateFunctionRequest
		policy    PrivateFunctionResponsePolicy
	}{
		{name: "disabled", unit: 1, request: request, policy: DefaultPrivateFunctionResponsePolicy()},
		{name: "denied", admission: &privateProductionAdmission{}, max: 1, unit: 1, request: request, policy: DefaultPrivateFunctionResponsePolicy()},
		{name: "standard read code", admission: &privateProductionAdmission{admit: true}, max: 1, unit: 1, request: privateProductionRequest(t, byte(FunctionReadHoldingRegisters), []byte{0, 0, 0, 1}), policy: DefaultPrivateFunctionResponsePolicy()},
		{name: "standard non-read code", admission: &privateProductionAdmission{admit: true}, max: 1, unit: 1, request: privateProductionRequest(t, 0x06, []byte{0, 0, 0, 1}), policy: DefaultPrivateFunctionResponsePolicy()},
		{name: "between user-defined ranges", admission: &privateProductionAdmission{admit: true}, max: 1, unit: 1, request: privateProductionRequest(t, 0x49, nil), policy: DefaultPrivateFunctionResponsePolicy()},
		{name: "above user-defined ranges", admission: &privateProductionAdmission{admit: true}, max: 1, unit: 1, request: privateProductionRequest(t, 0x6f, nil), policy: DefaultPrivateFunctionResponsePolicy()},
		{name: "replay policy", admission: &privateProductionAdmission{admit: true}, max: 1, unit: 1, request: request, policy: replayPolicy},
		{name: "zero policy", admission: &privateProductionAdmission{admit: true}, max: 1, unit: 1, request: request},
		{name: "broadcast unit", admission: &privateProductionAdmission{admit: true}, max: 1, unit: 0, request: request, policy: DefaultPrivateFunctionResponsePolicy()},
		{name: "zero request", admission: &privateProductionAdmission{admit: true}, max: 1, unit: 1, policy: DefaultPrivateFunctionResponsePolicy()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stream := &privateProductionStream{}
			e := privateProductionEndpoint(t, stream, tc.admission, tc.max)
			responses, evidence, err := e.ExchangePrivateFunction(context.Background(), tc.unit, tc.request, tc.policy, nil)
			if err == nil || responses != nil || evidence.RequestADU != nil {
				t.Fatalf("NO_SEND case = %v %#v %#v", err, responses, evidence)
			}
			if stream.writeCount() != 0 {
				t.Fatalf("writes = %d, want 0", stream.writeCount())
			}
			if _, ok := e.LastPrivateFunctionEvidence(); ok {
				t.Fatal("NO_SEND fabricated exchange evidence")
			}
			// A rejected exchange neither fences nor consumes the generation.
			readRequest := rtuReadRequest(t, FunctionReadHoldingRegisters)
			stream.queue(productionReadResponse(t, 1, readRequest, []uint16{1, 2, 3}))
			if _, ev, err := e.Read(context.Background(), 1, readRequest); err != nil || ev.Generation != 1 || !ev.Current {
				t.Fatalf("read after NO_SEND = %v %#v", err, ev)
			}
		})
	}
}

func TestRTUProductionPrivateFunctionRejectsInvalidOptInConfig(t *testing.T) {
	admission := &privateProductionAdmission{admit: true}
	for _, private := range []RTUPrivateFunctionConfig{
		{Admission: admission},
		{Admission: admission, MaxResponses: -1},
		{Admission: admission, MaxResponses: 9},
		{MaxResponses: 1},
	} {
		stream := &privateProductionStream{}
		if _, err := newRTUProductionEndpoint(privateProductionConfig(t, private), stream); err == nil {
			t.Fatalf("private-function config %#v accepted", private)
		}
		if stream.writeCount() != 0 {
			t.Fatal("invalid config wrote")
		}
	}
	for _, max := range []int{1, 8} {
		if _, err := newRTUProductionEndpoint(privateProductionConfig(t, RTUPrivateFunctionConfig{Admission: admission, MaxResponses: max}), &privateProductionStream{}); err != nil {
			t.Fatalf("bound %d rejected: %v", max, err)
		}
	}
}

func TestRTUProductionPrivateFunctionExceptionDoesNotFenceButShortWriteDoes(t *testing.T) {
	request := privateProductionRequest(t, privateProductionCode, privateProductionPayload)
	echo := privateProductionFrame(t, 1, privateProductionCode, privateProductionPayload)
	exception := privateProductionFrame(t, 1, privateProductionCode|0x80, []byte{0x04})
	stream := &privateProductionStream{}
	stream.queue(echo, exception)
	e := privateProductionEndpoint(t, stream, &privateProductionAdmission{admit: true}, 8)
	responses, evidence, err := e.ExchangePrivateFunction(context.Background(), 1, request, DefaultPrivateFunctionResponsePolicy(), echoThenTerminal(request))
	var pe *ProtocolError
	if !errors.As(err, &pe) || pe.Kind != ErrorExceptionResponse || pe.ExceptionCode != 0x04 || responses != nil {
		t.Fatalf("exception = %v %#v", err, responses)
	}
	if evidence.Current || !evidence.IntegrityValid || evidence.TerminalOutcome != "exception" || evidence.Generation != 1 || len(evidence.ResponseADUs) != 2 || !bytes.Equal(evidence.ResponseADUs[1], exception) || evidence.ReceiptWall.IsZero() {
		t.Fatalf("exception evidence = %#v", evidence)
	}

	stream.short = true
	_, evidence, err = e.ExchangePrivateFunction(context.Background(), 1, request, DefaultPrivateFunctionResponsePolicy(), nil)
	if !errors.Is(err, io.ErrShortWrite) || evidence.Generation != 1 || evidence.TerminalOutcome != "write_fault" || evidence.ResponseADUs != nil || !evidence.ReceiptWall.IsZero() || evidence.Current {
		t.Fatalf("short write = %v %#v", err, evidence)
	}
	assertPrivateFenced(t, e, stream, request)
	stream.short = false
	if err := e.Recover(context.Background()); err != nil {
		t.Fatalf("recover: %v", err)
	}
	stream.queue(privateProductionFrame(t, 1, privateProductionCode, []byte{0x01}))
	_, evidence, err = e.ExchangePrivateFunction(context.Background(), 1, request, DefaultPrivateFunctionResponsePolicy(), nil)
	if err != nil || evidence.Generation != 2 || !evidence.Current {
		t.Fatalf("successor = %v %#v", err, evidence)
	}
}

func TestRTUProductionPrivateFunctionMalformedAndCRCFramesRemainTerminalEvidence(t *testing.T) {
	request := privateProductionRequest(t, privateProductionCode, privateProductionPayload)
	badCRC := privateProductionFrame(t, 1, privateProductionCode, []byte{0x01})
	badCRC[len(badCRC)-1] ^= 0xff
	cases := map[string][]byte{
		"crc":                      badCRC,
		"function mismatch":        privateProductionFrame(t, 1, 0x65, []byte{0x01}),
		"exception length":         privateProductionFrame(t, 1, privateProductionCode|0x80, []byte{0x04, 0x00}),
		"wrong-function exception": privateProductionFrame(t, 1, 0x65|0x80, []byte{0x04}),
		"truncated frame":          {1, privateProductionCode},
		"standard read code":       productionReadResponse(t, 1, rtuReadRequest(t, FunctionReadHoldingRegisters), []uint16{1, 2, 3}),
	}
	for name, frame := range cases {
		t.Run(name, func(t *testing.T) {
			stream := &privateProductionStream{}
			stream.queue(frame)
			e := privateProductionEndpoint(t, stream, &privateProductionAdmission{admit: true}, 1)
			responses, evidence, err := e.ExchangePrivateFunction(context.Background(), 1, request, DefaultPrivateFunctionResponsePolicy(), nil)
			var pe *ProtocolError
			if !errors.As(err, &pe) || responses != nil || evidence.Current || evidence.IntegrityValid || evidence.TerminalOutcome != "transport_fault" || evidence.ReceiptWall.IsZero() {
				t.Fatalf("terminal frame %x = %v %#v", frame, err, evidence)
			}
			if len(evidence.ResponseADUs) != 1 || !bytes.Equal(evidence.ResponseADUs[0], frame) {
				t.Fatalf("retained frame = %x, want %x", evidence.ResponseADUs, frame)
			}
			assertPrivateFenced(t, e, stream, request)
			if err := e.Recover(context.Background()); err != nil {
				t.Fatal(err)
			}
			stream.queue(privateProductionFrame(t, 1, privateProductionCode, []byte{0x06}))
			_, next, err := e.ExchangePrivateFunction(context.Background(), 1, request, DefaultPrivateFunctionResponsePolicy(), nil)
			if err != nil || !next.Current || next.Generation != evidence.Generation+1 || stream.writeCount() != 2 {
				t.Fatalf("recovered exchange = %v %#v, writes = %d", err, next, stream.writeCount())
			}
		})
	}
}

func TestRTUProductionPrivateFunctionCancellationFencesAndPartialFramesRetainEvidence(t *testing.T) {
	request := privateProductionRequest(t, privateProductionCode, privateProductionPayload)
	stream := &privateProductionStream{}
	stream.queue([]byte{1, privateProductionCode, 2})
	e := privateProductionEndpoint(t, stream, &privateProductionAdmission{admit: true}, 1)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	responses, evidence, err := e.ExchangePrivateFunction(ctx, 1, request, DefaultPrivateFunctionResponsePolicy(), nil)
	if !errors.Is(err, context.Canceled) || responses != nil || evidence.Current || len(evidence.ResponseADUs) != 1 || !bytes.Equal(evidence.ResponseADUs[0], []byte{1, privateProductionCode, 2}) {
		t.Fatalf("cancel = %v %#v", err, evidence)
	}
	assertPrivateFenced(t, e, stream, request)
}

func TestRTUProductionPrivateFunctionNoByteTimeoutFencesWithoutFabricatedReceipt(t *testing.T) {
	request := privateProductionRequest(t, privateProductionCode, privateProductionPayload)
	stream := &privateProductionStream{}
	e := privateProductionEndpoint(t, stream, &privateProductionAdmission{admit: true}, 1)
	responses, evidence, err := e.ExchangePrivateFunction(context.Background(), 1, request, DefaultPrivateFunctionResponsePolicy(), nil)
	if !errors.Is(err, context.DeadlineExceeded) || responses != nil || evidence.Current || evidence.ResponseADUs != nil || !evidence.ReceiptWall.IsZero() || evidence.TerminalOutcome != "transport_fault" || stream.writeCount() != 1 {
		t.Fatalf("timeout = %v %#v writes %d", err, evidence, stream.writeCount())
	}
	assertPrivateFenced(t, e, stream, request)
}

func TestRTUProductionPrivateFunctionIntermediateTimeoutRetainsEarlierFrames(t *testing.T) {
	request := privateProductionRequest(t, privateProductionCode, privateProductionPayload)
	echo := privateProductionFrame(t, 1, privateProductionCode, privateProductionPayload)
	stream := &privateProductionStream{}
	stream.queue(echo)
	e := privateProductionEndpoint(t, stream, &privateProductionAdmission{admit: true}, 8)
	started := time.Now()
	responses, evidence, err := e.ExchangePrivateFunction(context.Background(), 1, request, DefaultPrivateFunctionResponsePolicy(), echoThenTerminal(request))
	if !errors.Is(err, context.DeadlineExceeded) || responses != nil || evidence.Current || !evidence.IntegrityValid || evidence.TerminalOutcome != "transport_fault" {
		t.Fatalf("intermediate timeout = %v %#v", err, evidence)
	}
	if len(evidence.ResponseADUs) != 1 || !bytes.Equal(evidence.ResponseADUs[0], echo) || evidence.ReceiptWall.IsZero() {
		t.Fatalf("intermediate evidence = %#v", evidence)
	}
	// Two frame windows, plus the configured host/recovery allowance and margin.
	if elapsed := time.Since(started); elapsed > productionTestContextBudget(2*e.timeout, e.timing) {
		t.Fatalf("intermediate timeout unbounded: %s", elapsed)
	}
	assertPrivateFenced(t, e, stream, request)
}

func TestRTUProductionPrivateFunctionResponseBoundFencesAndRecoveryDiscardsExcessFrame(t *testing.T) {
	request := privateProductionRequest(t, privateProductionCode, privateProductionPayload)
	echo := privateProductionFrame(t, 1, privateProductionCode, privateProductionPayload)
	stream := &privateProductionStream{}
	stream.queue(echo, echo, echo)
	e := privateProductionEndpoint(t, stream, &privateProductionAdmission{admit: true}, 2)
	responses, evidence, err := e.ExchangePrivateFunction(context.Background(), 1, request, DefaultPrivateFunctionResponsePolicy(), echoThenTerminal(request))
	var pe *ProtocolError
	if !errors.As(err, &pe) || pe.Kind != ErrorMalformedResponse || responses != nil || evidence.Current || evidence.TerminalOutcome != "response_bound" || len(evidence.ResponseADUs) != 2 {
		t.Fatalf("response bound = %v %#v", err, evidence)
	}
	assertPrivateFenced(t, e, stream, request)
	// The third same-shape frame belongs to the retired generation. Recovery
	// consumes it before the successor generation admits a request.
	if err := e.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	terminal := privateProductionFrame(t, 1, privateProductionCode, []byte{0x02})
	stream.queue(terminal)
	responses, evidence, err = e.ExchangePrivateFunction(context.Background(), 1, request, DefaultPrivateFunctionResponsePolicy(), echoThenTerminal(request))
	if err != nil || evidence.Generation != 2 || len(responses) != 1 || !bytes.Equal(responses[0].Bytes(), terminal) {
		t.Fatalf("successor = %v %#v %#v", err, responses, evidence)
	}
}

func TestRTUProductionPrivateFunctionClassifierFaultFences(t *testing.T) {
	request := privateProductionRequest(t, privateProductionCode, privateProductionPayload)
	classifierErr := errors.New("caller codec rejected frame")
	cases := map[string]privateClassifierFunc{
		"error": func(RTUPrivateFunctionResponseADU) (RTUPrivateFunctionDisposition, error) {
			return RTUPrivateFunctionTerminal, classifierErr
		},
		"invalid disposition": func(RTUPrivateFunctionResponseADU) (RTUPrivateFunctionDisposition, error) {
			return 0, nil
		},
		"panic": func(RTUPrivateFunctionResponseADU) (RTUPrivateFunctionDisposition, error) {
			panic("caller codec panic")
		},
	}
	for name, classifier := range cases {
		t.Run(name, func(t *testing.T) {
			frame := privateProductionFrame(t, 1, privateProductionCode, []byte{0x01})
			stream := &privateProductionStream{}
			stream.queue(frame)
			e := privateProductionEndpoint(t, stream, &privateProductionAdmission{admit: true}, 2)
			responses, evidence, err := e.ExchangePrivateFunction(context.Background(), 1, request, DefaultPrivateFunctionResponsePolicy(), classifier)
			if err == nil || responses != nil || evidence.Current || !evidence.IntegrityValid || evidence.TerminalOutcome != "classifier_fault" || len(evidence.ResponseADUs) != 1 {
				t.Fatalf("classifier fault = %v %#v", err, evidence)
			}
			if name == "error" && !errors.Is(err, classifierErr) {
				t.Fatalf("classifier error lost: %v", err)
			}
			e.mu.Lock()
			inflight := e.inflight
			e.mu.Unlock()
			if inflight {
				t.Fatal("classifier fault leaked single-flight ownership")
			}
			assertPrivateFenced(t, e, stream, request)
		})
	}
}

func TestRTUProductionPrivateFunctionSharesSingleFlightGenerationAndCorrelation(t *testing.T) {
	request := privateProductionRequest(t, privateProductionCode, privateProductionPayload)
	readRequest := rtuReadRequest(t, FunctionReadHoldingRegisters)
	stream := &privateProductionStream{}
	e := privateProductionEndpoint(t, stream, &privateProductionAdmission{admit: true}, 1)

	e.mu.Lock()
	e.inflight = true
	e.mu.Unlock()
	if _, _, err := e.ExchangePrivateFunction(context.Background(), 1, request, DefaultPrivateFunctionResponsePolicy(), nil); !errors.Is(err, errRTUSessionState) {
		t.Fatalf("exchange during in-flight read = %v", err)
	}
	if stream.writeCount() != 0 {
		t.Fatal("exchange wrote while another exchange owned the stream")
	}
	e.mu.Lock()
	e.inflight = false
	e.mu.Unlock()

	stream.queue(productionReadResponse(t, 1, readRequest, []uint16{7, 7, 7}))
	_, readEvidence, err := e.Read(context.Background(), 1, readRequest)
	if err != nil || readEvidence.RequestID != 1 {
		t.Fatalf("read = %v %#v", err, readEvidence)
	}
	stream.queue(privateProductionFrame(t, 1, privateProductionCode, []byte{0x01}))
	_, privateEvidence, err := e.ExchangePrivateFunction(context.Background(), 1, request, DefaultPrivateFunctionResponsePolicy(), nil)
	if err != nil || privateEvidence.RequestID != 2 || privateEvidence.Generation != 1 {
		t.Fatalf("private = %v %#v", err, privateEvidence)
	}
	lastRead, ok := e.LastEvidence()
	if !ok || lastRead.RequestID != 1 || lastRead.Words[0] != 7 {
		t.Fatalf("private exchange rewrote read evidence: %#v", lastRead)
	}

	// A private-function fault fences the shared generation for FC03/FC04 too.
	_, _, err = e.ExchangePrivateFunction(context.Background(), 1, request, DefaultPrivateFunctionResponsePolicy(), nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timeout = %v", err)
	}
	if _, _, err := e.Read(context.Background(), 1, readRequest); !errors.Is(err, errRTUSessionState) {
		t.Fatalf("read after private fence = %v", err)
	}
	if err := e.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	stream.queue(productionReadResponse(t, 1, readRequest, []uint16{8, 8, 8}))
	_, readEvidence, err = e.Read(context.Background(), 1, readRequest)
	if err != nil || readEvidence.Generation != 2 || !readEvidence.Current {
		t.Fatalf("read successor = %v %#v", err, readEvidence)
	}

	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.ExchangePrivateFunction(context.Background(), 1, request, DefaultPrivateFunctionResponsePolicy(), nil); !errors.Is(err, errRTUSessionState) {
		t.Fatalf("exchange after close = %v", err)
	}
}

func TestRTUProductionPrivateFunctionCancellationDuringClassificationFences(t *testing.T) {
	request := privateProductionRequest(t, privateProductionCode, privateProductionPayload)
	frame := privateProductionFrame(t, 1, privateProductionCode, []byte{0x01})
	stream := &privateProductionStream{}
	stream.queue(frame)
	e := privateProductionEndpoint(t, stream, &privateProductionAdmission{admit: true}, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cancelling := privateClassifierFunc(func(RTUPrivateFunctionResponseADU) (RTUPrivateFunctionDisposition, error) {
		cancel()
		return RTUPrivateFunctionTerminal, nil
	})
	responses, evidence, err := e.ExchangePrivateFunction(ctx, 1, request, DefaultPrivateFunctionResponsePolicy(), cancelling)
	if !errors.Is(err, context.Canceled) || responses != nil || evidence.Current || evidence.TerminalOutcome != "transport_fault" {
		t.Fatalf("cancel during classification = %v %#v %#v", err, responses, evidence)
	}
	if len(evidence.ResponseADUs) != 1 || !bytes.Equal(evidence.ResponseADUs[0], frame) || !evidence.IntegrityValid || evidence.ReceiptWall.IsZero() {
		t.Fatalf("cancelled exchange lost frame evidence: %#v", evidence)
	}
	if last, ok := e.LastPrivateFunctionEvidence(); !ok || last.Current {
		t.Fatalf("stored evidence current after cancellation: %#v", last)
	}
	assertPrivateFenced(t, e, stream, request)
}

func TestRTUProductionPrivateFunctionEvidenceRetiresWithGeneration(t *testing.T) {
	request := privateProductionRequest(t, privateProductionCode, privateProductionPayload)
	frame := privateProductionFrame(t, 1, privateProductionCode, []byte{0x01})

	t.Run("read fault and recover", func(t *testing.T) {
		stream := &privateProductionStream{}
		stream.queue(frame)
		e := privateProductionEndpoint(t, stream, &privateProductionAdmission{admit: true}, 1)
		ctx, cancel := context.WithTimeout(context.Background(), productionTestContextBudget(e.timeout, e.timing))
		defer cancel()
		if _, evidence, err := e.ExchangePrivateFunction(ctx, 1, request, DefaultPrivateFunctionResponsePolicy(), nil); err != nil || !evidence.Current {
			t.Fatalf("exchange = %v %#v", err, evidence)
		}
		if last, ok := e.LastPrivateFunctionEvidence(); !ok || !last.Current || last.Generation != 1 {
			t.Fatalf("fresh evidence = %#v", last)
		}
		// An FC03 timeout fences generation one.
		if _, _, err := e.Read(ctx, 1, rtuReadRequest(t, FunctionReadHoldingRegisters)); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("read timeout = %v", err)
		}
		if last, ok := e.LastPrivateFunctionEvidence(); !ok || last.Current {
			t.Fatalf("evidence current while fenced: %#v", last)
		}
		if err := e.Recover(ctx); err != nil {
			t.Fatal(err)
		}
		last, ok := e.LastPrivateFunctionEvidence()
		if !ok || last.Current || last.Generation != 1 || last.TerminalOutcome != "success" || len(last.ResponseADUs) != 1 || !bytes.Equal(last.ResponseADUs[0], frame) {
			t.Fatalf("retired-generation evidence after recover: %#v", last)
		}
	})

	t.Run("close", func(t *testing.T) {
		stream := &privateProductionStream{}
		stream.queue(frame)
		e := privateProductionEndpoint(t, stream, &privateProductionAdmission{admit: true}, 1)
		if _, _, err := e.ExchangePrivateFunction(context.Background(), 1, request, DefaultPrivateFunctionResponsePolicy(), nil); err != nil {
			t.Fatal(err)
		}
		if err := e.Close(); err != nil {
			t.Fatal(err)
		}
		last, ok := e.LastPrivateFunctionEvidence()
		if !ok || last.Current || last.Generation != 1 || last.TerminalOutcome != "success" || len(last.ResponseADUs) != 1 {
			t.Fatalf("evidence after close: %#v", last)
		}
	})
}

func TestRTUProductionPrivateFunctionSkipsBufferedForeignUnitsBeforeWrite(t *testing.T) {
	request := privateProductionRequest(t, privateProductionCode, privateProductionPayload)
	foreignA := privateProductionFrame(t, 2, privateProductionCode, []byte{0x11})
	foreignB := privateProductionFrame(t, 2, privateProductionCode, []byte{0x22, 0x33})
	reply := privateProductionFrame(t, 1, privateProductionCode, []byte{0x44})
	stream := &privateProductionStream{}
	stream.queue(foreignA, foreignB, reply)
	endpoint := privateProductionEndpoint(t, stream, &privateProductionAdmission{admit: true}, 1)
	responses, evidence, err := endpoint.ExchangePrivateFunction(context.Background(), 1, request, DefaultPrivateFunctionResponsePolicy(), nil)
	stream.mu.Lock()
	queued := make([][]byte, len(stream.queuedAtWrite))
	for i, frame := range stream.queuedAtWrite {
		queued[i] = cloneBytes(frame)
	}
	stream.mu.Unlock()
	stillQueued := false
	for _, segment := range queued {
		if bytes.Equal(segment, foreignA) || bytes.Equal(segment, foreignB) {
			stillQueued = true
		}
	}
	if stillQueued {
		t.Fatalf("wrote before skipping foreign frames: %x", queued)
	}
	remaining := bytes.Join(queued, nil)
	if !bytes.Equal(remaining, reply) && !bytes.Equal(remaining, reply[1:]) {
		t.Fatalf("correlated frame consumed before the write: %x", remaining)
	}
	if err != nil || !evidence.Current || !evidence.IntegrityValid || evidence.TerminalOutcome != "success" || evidence.Generation != 1 || stream.writeCount() != 1 {
		t.Fatalf("exchange = %v %#v writes %d", err, evidence, stream.writeCount())
	}
	if len(responses) != 1 || !bytes.Equal(responses[0].Bytes(), reply) || !bytes.Equal(responses[0].Payload(), []byte{0x44}) {
		t.Fatalf("responses = %#v", responses)
	}
	if len(evidence.ResponseADUs) != 3 || !bytes.Equal(evidence.ResponseADUs[0], foreignA) || !bytes.Equal(evidence.ResponseADUs[1], foreignB) || !bytes.Equal(evidence.ResponseADUs[2], reply) {
		t.Fatalf("skipped evidence = %x", evidence.ResponseADUs)
	}
	kept := append([]byte(nil), evidence.ResponseADUs[0]...)
	kept[0] ^= 0xff
	stored, ok := endpoint.LastPrivateFunctionEvidence()
	if !ok || !bytes.Equal(stored.ResponseADUs[0], foreignA) || !bytes.Equal(stored.ResponseADUs[1], foreignB) || !bytes.Equal(stored.ResponseADUs[2], reply) {
		t.Fatalf("stored skipped evidence = %#v", stored)
	}
	stream.queue(reply)
	if _, next, nextErr := endpoint.ExchangePrivateFunction(context.Background(), 1, request, DefaultPrivateFunctionResponsePolicy(), nil); nextErr != nil || !next.Current || next.Generation != 1 {
		t.Fatalf("successor = %v %#v", nextErr, next)
	}
}

func TestRTUProductionPrivateFunctionKeepsWaitingPastForeignUnit(t *testing.T) {
	request := privateProductionRequest(t, privateProductionCode, privateProductionPayload)
	echo := privateProductionFrame(t, 1, privateProductionCode, privateProductionPayload)
	foreign := privateProductionFrame(t, 2, 0x65, []byte{0x55, 0x66})
	terminal := privateProductionFrame(t, 1, privateProductionCode, []byte{0x06})
	stream := &privateProductionStream{}
	stream.queue(echo, foreign, terminal)
	endpoint := privateProductionEndpoint(t, stream, &privateProductionAdmission{admit: true}, 4)
	responses, evidence, err := endpoint.ExchangePrivateFunction(context.Background(), 1, request, DefaultPrivateFunctionResponsePolicy(), echoThenTerminal(request))
	if err != nil || !evidence.Current || !evidence.IntegrityValid || evidence.TerminalOutcome != "success" || evidence.Generation != 1 {
		t.Fatalf("exchange = %v %#v", err, evidence)
	}
	if len(responses) != 2 || !bytes.Equal(responses[0].Bytes(), echo) || !bytes.Equal(responses[1].Bytes(), terminal) {
		t.Fatalf("responses = %#v", responses)
	}
	if len(evidence.ResponseADUs) != 3 || !bytes.Equal(evidence.ResponseADUs[0], echo) || !bytes.Equal(evidence.ResponseADUs[1], foreign) || !bytes.Equal(evidence.ResponseADUs[2], terminal) {
		t.Fatalf("evidence = %x", evidence.ResponseADUs)
	}
	if stream.writeCount() != 1 {
		t.Fatalf("writes = %d", stream.writeCount())
	}
	stream.queue(terminal)
	if _, _, nextErr := endpoint.ExchangePrivateFunction(context.Background(), 1, request, DefaultPrivateFunctionResponsePolicy(), nil); nextErr != nil {
		t.Fatalf("successor fenced: %v", nextErr)
	}
}

func TestRTUProductionPrivateFunctionDropsDamagedForeignFrames(t *testing.T) {
	const unit = 16
	request := privateProductionRequest(t, privateProductionCode, privateProductionPayload)
	echo := privateProductionFrame(t, unit, privateProductionCode, privateProductionPayload)
	terminal := privateProductionFrame(t, unit, privateProductionCode, []byte{0x06})
	for _, shape := range []string{"whole", "cut short", "wrong CRC", "two joined", "start-up probe"} {
		t.Run(shape, func(t *testing.T) {
			foreign := func(offset byte) []byte {
				frame := privateProductionFrame(t, 1, byte(FunctionReadHoldingRegisters), []byte{0, offset, 0, 1})
				switch shape {
				case "cut short":
					return frame[:3]
				case "wrong CRC":
					frame[len(frame)-1] ^= 0xff
				case "two joined":
					return append(frame, terminal...)
				case "start-up probe":
					return []byte{0x54, 0x45, 0x53, 0x4c, 0x41, 0x00}
				}
				return frame
			}
			for _, placement := range []string{"before write", "inside wait", "after terminal"} {
				if shape == "start-up probe" && placement != "inside wait" {
					continue
				}
				t.Run(placement, func(t *testing.T) {
					frame := foreign(0x15)
					before, during := foreign(0x11), foreign(0x22)
					stream := &privateProductionStream{}
					endpoint := privateProductionEndpoint(t, stream, &privateProductionAdmission{admit: true}, 2)
					check := func(wantWrites int, wantFrames ...[]byte) {
						t.Helper()
						responses, evidence, err := endpoint.ExchangePrivateFunction(context.Background(), unit, request, DefaultPrivateFunctionResponsePolicy(), echoThenTerminal(request))
						if err != nil || evidence.TerminalOutcome != "success" || !evidence.Current || !evidence.IntegrityValid || evidence.Generation != 1 || endpoint.generation != 1 || endpoint.fenced || stream.writeCount() != wantWrites {
							t.Fatalf("exchange = %v, outcome = %s, generation = %d, fenced = %t, writes = %d", err, evidence.TerminalOutcome, endpoint.generation, endpoint.fenced, stream.writeCount())
						}
						if len(responses) != 2 || !bytes.Equal(responses[0].Bytes(), echo) || !bytes.Equal(responses[1].Bytes(), terminal) {
							t.Fatalf("correlated responses = %#v", responses)
						}
						if !reflect.DeepEqual(evidence.ResponseADUs, wantFrames) {
							t.Fatalf("evidence = %x, want %x", evidence.ResponseADUs, wantFrames)
						}
					}
					switch placement {
					case "before write":
						stream.queue(before, echo, during, terminal)
						check(1, before, echo, during, terminal)
						if got := stream.queuedAtWrite[0]; !bytes.Equal(got, echo[1:]) {
							t.Fatalf("write started with %x queued, want %x", got, echo[1:])
						}
					case "inside wait":
						stream.queue(echo, frame, terminal)
						check(1, echo, frame, terminal)
					case "after terminal":
						stream.queue(echo, terminal, frame, echo, terminal)
						check(1, echo, terminal)
						check(2, frame, echo, terminal)
					}
				})
			}
		})
	}
}

func TestPrivateForeignTransmissionSizeBound(t *testing.T) {
	request := privateProductionRequest(t, privateProductionCode, privateProductionPayload)
	reply := privateProductionFrame(t, 1, privateProductionCode, []byte{0x06})
	foreign := bytes.Repeat([]byte{2}, MaxRTUADUSize+1)
	for _, tt := range []struct {
		name       string
		beforeSend bool
		oversized  bool
		wantWrites int
	}{
		{"at limit", true, false, 1},
		{"oversized before write", true, true, 0},
		{"oversized inside wait", false, true, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			stream := &privateProductionStream{}
			switch {
			case !tt.beforeSend:
				stream.queue(nil, foreign, reply)
			case tt.oversized:
				stream.queue(foreign, reply)
			default:
				stream.queue(foreign[:MaxRTUADUSize], reply)
			}
			endpoint := privateProductionEndpoint(t, stream, &privateProductionAdmission{admit: true}, 1)

			_, evidence, err := endpoint.ExchangePrivateFunction(context.Background(), 1, request, DefaultPrivateFunctionResponsePolicy(), nil)
			if got := stream.writeCount(); got != tt.wantWrites {
				t.Errorf("writes = %d, want %d", got, tt.wantWrites)
			}
			wantFrames := [][]byte{foreign[:MaxRTUADUSize]}
			if tt.oversized {
				var protocolErr *ProtocolError
				if !errors.As(err, &protocolErr) || protocolErr.Kind != ErrorInvalidRange || protocolErr.Field != "rtu_buffer" || evidence.TerminalOutcome != "transport_fault" || !endpoint.fenced {
					t.Errorf("oversized transmission: error = %v, outcome = %s, fenced = %t", err, evidence.TerminalOutcome, endpoint.fenced)
				}
			} else {
				wantFrames = append(wantFrames, reply)
				if err != nil || evidence.TerminalOutcome != "success" || endpoint.fenced {
					t.Errorf("transmission at limit: error = %v, outcome = %s, fenced = %t", err, evidence.TerminalOutcome, endpoint.fenced)
				}
			}
			if !reflect.DeepEqual(evidence.ResponseADUs, wantFrames) {
				t.Errorf("retained transmissions = %x, want %x", evidence.ResponseADUs, wantFrames)
			}
		})
	}
}

func TestPrivateForeignListenUsesResponseTimeout(t *testing.T) {
	request := privateProductionRequest(t, privateProductionCode, privateProductionPayload)
	config := privateProductionConfig(t, RTUPrivateFunctionConfig{Admission: &privateProductionAdmission{admit: true}, MaxResponses: 1})
	config.Timing.interFrame = 2 * config.ResponseTimeout
	stream := &privateProductionStream{}
	foreign := []byte{2, 3}
	stream.queue(foreign)
	endpoint, err := newRTUProductionEndpoint(config, stream)
	if err != nil {
		t.Fatal(err)
	}

	_, evidence, err := endpoint.ExchangePrivateFunction(context.Background(), 1, request, DefaultPrivateFunctionResponsePolicy(), nil)
	if !errors.Is(err, context.DeadlineExceeded) || evidence.TerminalOutcome != "transport_fault" || !endpoint.fenced || stream.writeCount() != 0 {
		t.Fatalf("exchange = %v, outcome = %s, fenced = %t, writes = %d", err, evidence.TerminalOutcome, endpoint.fenced, stream.writeCount())
	}
	if !reflect.DeepEqual(evidence.ResponseADUs, [][]byte{foreign}) {
		t.Fatalf("retained transmissions = %x, want %x", evidence.ResponseADUs, foreign)
	}
}

// pausedReplyStream delivers scripted bytes after the request on a virtual
// receipt timeline. silence[i] separates byte i from the byte before it. A
// buffered stream models a host that paused after the bytes had arrived: each
// read returns at once and only the offsets show the pause. Otherwise the bytes
// arrive late, and a read whose wait is shorter than the remaining silence
// expires, without real sleeps. The wait is measured from the previous return,
// so scheduling delay can only lengthen it.
type pausedReplyStream struct {
	configuredGapStream // supplies RTUOffset and the offset it reports
	buffered            bool
	silence             []time.Duration
	lastByte            time.Duration
	returned            time.Time
	writes              int
}

const pausedReplyCharacter = 100 * time.Microsecond

// pausedReplyArrivals names the two ways a host pause reaches the endpoint.
var pausedReplyArrivals = map[string]bool{"late": false, "buffered": true}

// pausedReply joins frames back to back on the virtual timeline.
func pausedReply(frames ...[]byte) *pausedReplyStream {
	stream := &pausedReplyStream{configuredGapStream: configuredGapStream{frame: bytes.Join(frames, nil)}}
	for range stream.frame {
		stream.silence = append(stream.silence, pausedReplyCharacter)
	}
	return stream
}

func (s *pausedReplyStream) WriteRTU(_ context.Context, frame []byte) (int, error) {
	s.writes++
	s.returned = time.Now()
	return len(frame), nil
}

func (s *pausedReplyStream) ReadRTUByte(ctx context.Context) (byte, time.Duration, error) {
	deadline, bounded := ctx.Deadline()
	if s.writes == 0 || !bounded {
		<-ctx.Done()
		return 0, s.offset, ctx.Err()
	}
	wait := deadline.Sub(s.returned)
	if s.index == len(s.frame) {
		<-ctx.Done()
		s.offset, s.returned = s.offset+wait, time.Now()
		return 0, s.offset, ctx.Err()
	}
	if !s.buffered && s.silence[s.index] > wait {
		s.silence[s.index] -= wait
		s.offset, s.returned = s.offset+wait, time.Now()
		return 0, s.offset, context.DeadlineExceeded
	}
	s.offset += s.silence[s.index]
	s.lastByte, s.returned = s.offset, time.Now()
	s.index++
	return s.frame[s.index-1], s.offset, nil
}

func pausedReplyEndpoint(t *testing.T, stream RTUByteStream, baud uint32, safety time.Duration) *RTUProductionEndpoint {
	t.Helper()
	config := privateProductionConfig(t, RTUPrivateFunctionConfig{Admission: &privateProductionAdmission{admit: true}, MaxResponses: 2})
	timingConfig := RTUTimingConfig{Baud: baud, DataBits: 8, Parity: RTUParityEven, StopBits: 1, MaxResponseLatency: time.Second, MaxQuiescence: time.Second + time.Millisecond}
	if safety != 0 {
		timingConfig.InterCharacterSafety = safety
		timingConfig.InterFrameSafety = safety + time.Millisecond
	}
	timing, err := NewRTUTiming(timingConfig)
	if err != nil {
		t.Fatal(err)
	}
	config.Timing, config.Serial.Baud, config.ResponseTimeout = timing, baud, time.Second
	endpoint, err := newRTUProductionEndpoint(config, stream)
	if err != nil {
		t.Fatal(err)
	}
	return endpoint
}

func TestPrivateReplySurvivesHostPause(t *testing.T) {
	request := privateProductionRequest(t, privateProductionCode, privateProductionPayload)
	reply := privateProductionFrame(t, 1, privateProductionCode, []byte{0x06, 0x32, 0x04, 0x12, 0x02, 0x08, 0x01})
	// A private function has no known length, so a prefix with a valid CRC
	// followed by silence is a whole frame. The fixture has none.
	for end := 1; end < len(reply); end++ {
		if _, err := decodeRTUADU(reply[:end]); err == nil {
			t.Fatalf("fixture %x has a CRC-valid prefix of %d bytes", reply, end)
		}
	}
	pauses := []time.Duration{time.Millisecond, 5 * time.Millisecond, 15 * time.Millisecond}
	// Each plan lists the pauses of one reply by the byte they precede.
	var plans []map[int]time.Duration
	for position := 1; position < len(reply); position++ {
		all := map[int]time.Duration{}
		for i, pause := range pauses {
			plans = append(plans, map[int]time.Duration{position: pause})
			all[1+(position-1+i)%(len(reply)-1)] = pause
		}
		plans = append(plans, all)
	}
	for _, baud := range []uint32{9600, 115200} {
		for arrival, buffered := range pausedReplyArrivals {
			for _, plan := range plans {
				t.Run(fmt.Sprintf("%d/%s/%v", baud, arrival, plan), func(t *testing.T) {
					stream := pausedReply(reply)
					stream.buffered = buffered
					for position, pause := range plan {
						stream.silence[position] = pause
					}
					endpoint := pausedReplyEndpoint(t, stream, baud, 0)
					responses, evidence, err := endpoint.ExchangePrivateFunction(context.Background(), 1, request, DefaultPrivateFunctionResponsePolicy(), nil)
					if err != nil || endpoint.fenced || stream.writes != 1 || !evidence.Current || !evidence.IntegrityValid || evidence.TerminalOutcome != "success" {
						t.Fatalf("exchange = %v %#v", err, evidence)
					}
					if len(responses) != 1 || !bytes.Equal(responses[0].Bytes(), reply) || !reflect.DeepEqual(evidence.ResponseADUs, [][]byte{reply}) {
						t.Fatalf("responses = %#v, evidence = %x", responses, evidence.ResponseADUs)
					}
				})
			}
		}
	}
}

func TestPrivateReplyPairStaysTwoFrames(t *testing.T) {
	request := privateProductionRequest(t, privateProductionCode, privateProductionPayload)
	echo := privateProductionFrame(t, 1, privateProductionCode, privateProductionPayload)
	terminal := privateProductionFrame(t, 1, privateProductionCode, []byte{0x06, 0x32, 0x04})
	interFrame := pausedReplyEndpoint(t, pausedReply(), 115200, 0).timing.InterFrame()
	for _, boundary := range []time.Duration{interFrame, 5 * time.Millisecond, 15 * time.Millisecond, 30 * time.Millisecond} {
		for arrival, buffered := range pausedReplyArrivals {
			t.Run(arrival+"/"+boundary.String(), func(t *testing.T) {
				stream := pausedReply(echo, terminal)
				stream.buffered = buffered
				stream.silence[len(echo)] = boundary
				stream.silence[2] = 5 * time.Millisecond
				stream.silence[len(echo)+2] = 5 * time.Millisecond
				endpoint := pausedReplyEndpoint(t, stream, 115200, 0)
				responses, evidence, err := endpoint.ExchangePrivateFunction(context.Background(), 1, request, DefaultPrivateFunctionResponsePolicy(), echoThenTerminal(request))
				if err != nil || endpoint.fenced || evidence.TerminalOutcome != "success" {
					t.Fatalf("exchange = %v %#v", err, evidence)
				}
				if len(responses) != 2 || !bytes.Equal(responses[0].Bytes(), echo) || !bytes.Equal(responses[1].Bytes(), terminal) || !reflect.DeepEqual(evidence.ResponseADUs, [][]byte{echo, terminal}) {
					t.Fatalf("responses = %#v, evidence = %x", responses, evidence.ResponseADUs)
				}
			})
		}
	}
}

// A valid CRC is followed by the inter-frame silence only, not by the host
// allowance. A byte already read when that silence ends the terminal reply
// stays in the evidence, although no transmission is read for it.
func TestPrivateReplyValidCRCEndsAtInterFrame(t *testing.T) {
	request := privateProductionRequest(t, privateProductionCode, privateProductionPayload)
	terminal := privateProductionFrame(t, 1, privateProductionCode, []byte{0x06})
	later := privateProductionFrame(t, 1, privateProductionCode, []byte{0x07})
	stream := pausedReply(terminal, later)
	stream.buffered, stream.silence[len(terminal)] = true, 5*time.Millisecond
	endpoint := pausedReplyEndpoint(t, stream, 115200, 0)
	responses, evidence, err := endpoint.ExchangePrivateFunction(context.Background(), 1, request, DefaultPrivateFunctionResponsePolicy(), nil)
	if err != nil || len(responses) != 1 || !bytes.Equal(responses[0].Bytes(), terminal) || !reflect.DeepEqual(evidence.ResponseADUs, [][]byte{terminal, later[:1]}) {
		t.Fatalf("exchange = %v %#v %x", err, responses, evidence.ResponseADUs)
	}
	// Scheduling delay can only lengthen a measured wait, so the shortest of a
	// few exchanges is the one the endpoint asked for.
	shortest := time.Duration(1<<63 - 1)
	for range 5 {
		stream = pausedReply(terminal)
		endpoint = pausedReplyEndpoint(t, stream, 115200, 0)
		if _, _, err := endpoint.ExchangePrivateFunction(context.Background(), 1, request, DefaultPrivateFunctionResponsePolicy(), nil); err != nil {
			t.Fatal(err)
		}
		shortest = min(shortest, stream.offset-stream.lastByte)
	}
	if shortest < endpoint.timing.InterFrame() || shortest >= endpoint.timing.readInterCharacter {
		t.Fatalf("silence waited = %s", shortest)
	}
}

// Damaged and cut-short replies keep their error and end within the host
// allowance. A pause beyond the allowance, or beyond an explicit
// InterCharacterSafety, still faults. An empty field expects success.
func TestPrivateReplyFaultsWithinHostAllowance(t *testing.T) {
	request := privateProductionRequest(t, privateProductionCode, privateProductionPayload)
	reply := privateProductionFrame(t, 1, privateProductionCode, []byte{0x06, 0x32, 0x04})
	damaged := cloneBytes(reply)
	damaged[len(damaged)-1] ^= 0xff
	const paused = 3 // the byte that each pause precedes
	for _, tc := range []struct {
		name, field   string
		frame         []byte
		safety, pause time.Duration
		retained      []byte
	}{
		{name: "wrong CRC", field: "crc16", frame: damaged, retained: damaged},
		{name: "cut after unit", field: "rtu_adu_length", frame: reply[:1], retained: reply[:1]},
		{name: "cut after three bytes", field: "rtu_adu_length", frame: reply[:3], retained: reply[:3]},
		{name: "cut before last byte", field: "crc16", frame: reply[:len(reply)-1], retained: reply[:len(reply)-1]},
		{name: "default allowance exceeded", field: "rtu_inter_character_gap", frame: reply, pause: 300 * time.Millisecond, retained: reply[:paused+1]},
		{name: "default allowance exceeded by little", field: "rtu_inter_character_gap", frame: reply, pause: 21 * time.Millisecond, retained: reply[:paused+1]},
		{name: "explicit safety exceeded", field: "rtu_inter_character_gap", frame: reply, safety: 2 * time.Millisecond, pause: 5 * time.Millisecond, retained: reply[:paused+1]},
		{name: "explicit safety kept", frame: reply, safety: 30 * time.Millisecond, pause: 25 * time.Millisecond, retained: reply},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stream := pausedReply(tc.frame)
			if tc.pause != 0 {
				// Buffered bytes make the receipt offsets alone decide.
				stream.buffered, stream.silence[paused] = true, tc.pause
			}
			endpoint := pausedReplyEndpoint(t, stream, 115200, tc.safety)
			_, evidence, err := endpoint.ExchangePrivateFunction(context.Background(), 1, request, DefaultPrivateFunctionResponsePolicy(), nil)
			if !reflect.DeepEqual(evidence.ResponseADUs, [][]byte{tc.retained}) {
				t.Fatalf("evidence = %x, want %x (%v)", evidence.ResponseADUs, tc.retained, err)
			}
			if tc.field == "" {
				if err != nil || endpoint.fenced {
					t.Fatalf("exchange = %v %#v", err, evidence)
				}
				return
			}
			var protocolErr *ProtocolError
			if !errors.As(err, &protocolErr) || protocolErr.Field != tc.field || !endpoint.fenced || evidence.IntegrityValid || evidence.TerminalOutcome != "transport_fault" {
				t.Fatalf("exchange = %v %#v", err, evidence)
			}
			// The upper bound leaves room for host scheduling only.
			allowance := endpoint.timing.readInterCharacter
			if waited := stream.offset - stream.lastByte; tc.pause == 0 && (waited < allowance || waited > allowance+200*time.Millisecond) {
				t.Fatalf("silence waited = %s, allowance = %s", waited, allowance)
			}
		})
	}
}

// Another unit's frame is still split at the inter-frame silence. When the rest
// starts with the addressed unit's byte it is read as a damaged reply: the
// exchange faults and fences, and a reply that follows inside the host
// allowance is retained with it.
func TestPrivateReplyPausedForeignFrameRestFaults(t *testing.T) {
	request := privateProductionRequest(t, privateProductionCode, privateProductionPayload)
	foreign := privateProductionFrame(t, 2, privateProductionCode, []byte{0x55, 0x01, 0x66})
	reply := privateProductionFrame(t, 1, privateProductionCode, []byte{0x06})
	const split = 3 // foreign[split] is the addressed unit's byte
	joined := append(cloneBytes(foreign[split:]), reply...)
	// A reply inside the allowance is joined to the rest; a later one is not read.
	for before, want := range map[time.Duration][][]byte{
		5 * time.Millisecond:   {foreign[:split], joined},
		300 * time.Millisecond: {foreign[:split], foreign[split:]},
	} {
		stream := pausedReply(foreign, reply)
		stream.silence[split] = 5 * time.Millisecond
		stream.silence[len(foreign)] = before
		endpoint := pausedReplyEndpoint(t, stream, 115200, 0)
		responses, evidence, err := endpoint.ExchangePrivateFunction(context.Background(), 1, request, DefaultPrivateFunctionResponsePolicy(), nil)
		var protocolErr *ProtocolError
		if !errors.As(err, &protocolErr) || protocolErr.Field != "crc16" || responses != nil || !endpoint.fenced || evidence.TerminalOutcome != "transport_fault" {
			t.Fatalf("reply after %s: exchange = %v %#v", before, err, evidence)
		}
		if !reflect.DeepEqual(evidence.ResponseADUs, want) {
			t.Fatalf("reply after %s: evidence = %x, want %x", before, evidence.ResponseADUs, want)
		}
	}
}
