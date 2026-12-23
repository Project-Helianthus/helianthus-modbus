package modbus

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"
)

// activationEchoStep is the scripted clock advance for one delivered byte.
// activationEchoGap is the advance when a read ends because its context ended.
const (
	activationEchoStep = time.Millisecond
	activationEchoGap  = 10 * time.Millisecond
)

// activationEchoStream is a scripted peer. It never opens a serial device.
type activationEchoStream struct {
	mu         sync.Mutex
	pending    []byte
	offset     time.Duration
	writes     [][]byte
	writeErr   error
	short      int
	jump       time.Duration
	jumps      int
	reads      int
	parked     int
	readErr    error
	failAfter  int
	blockWrite <-chan struct{}
	entered    chan struct{}
	signaled   bool
	answer     []byte // follows the next write, as a reply follows its request
}

func newActivationEchoStream() *activationEchoStream {
	return &activationEchoStream{failAfter: -1, entered: make(chan struct{})}
}

func (s *activationEchoStream) push(chunk []byte) {
	s.mu.Lock()
	s.pending = append(s.pending, chunk...)
	s.mu.Unlock()
}

func (s *activationEchoStream) writeCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.writes)
}

func (s *activationEchoStream) readCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reads
}

func (s *activationEchoStream) parkCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.parked
}

func (s *activationEchoStream) snapshotWrites() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([][]byte, len(s.writes))
	for i, write := range s.writes {
		out[i] = append([]byte(nil), write...)
	}
	return out
}

func (s *activationEchoStream) signal() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.signaled {
		s.signaled = true
		close(s.entered)
	}
}

func (s *activationEchoStream) ReadRTUByte(ctx context.Context) (byte, time.Duration, error) {
	for {
		s.mu.Lock()
		if s.readErr != nil && s.failAfter >= 0 && s.reads >= s.failAfter {
			s.offset += activationEchoGap
			offset := s.offset
			err := s.readErr
			s.mu.Unlock()
			return 0, offset, err
		}
		if len(s.pending) > 0 {
			value := s.pending[0]
			s.pending = s.pending[1:]
			s.offset += activationEchoStep
			s.reads++
			offset := s.offset
			s.mu.Unlock()
			return value, offset, nil
		}
		if err := ctx.Err(); err != nil {
			s.offset += activationEchoGap
			offset := s.offset
			s.mu.Unlock()
			return 0, offset, err
		}
		s.parked++
		s.mu.Unlock()
		timer := time.NewTimer(activationEchoStep)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
}

func (s *activationEchoStream) WriteRTU(ctx context.Context, frame []byte) (int, error) {
	s.signal()
	if s.blockWrite != nil {
		select {
		case <-s.blockWrite:
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writes = append(s.writes, append([]byte(nil), frame...))
	s.pending = append(s.pending, s.answer...)
	s.answer = nil
	if s.writeErr != nil {
		return 0, s.writeErr
	}
	count := len(frame)
	if s.short > 0 && s.short < count {
		count = s.short
	}
	s.offset += activationEchoStep
	return count, nil
}

func (s *activationEchoStream) RTUOffset() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.jumps > 0 {
		s.offset += s.jump
		s.jumps--
	}
	return s.offset
}

type activationEchoGate struct {
	mu                 sync.Mutex
	allow              bool
	mutate             bool
	aliased            bool
	requests           []RTUActivationEchoAdmissionRequest
	callerGreeting     []byte
	callerConfirmation []byte
	callerRefusal      []byte
	originalFirst      byte
}

func newActivationEchoGate(allow bool) *activationEchoGate {
	return &activationEchoGate{allow: allow}
}

func (g *activationEchoGate) AdmitRTUActivationEcho(request RTUActivationEchoAdmissionRequest) bool {
	g.mu.Lock()
	stored := request
	stored.Greeting = append([]byte(nil), request.Greeting...)
	g.requests = append(g.requests, stored)
	allow := g.allow
	mutate := g.mutate
	callerGreeting := g.callerGreeting
	callerConfirmation := g.callerConfirmation
	callerRefusal := g.callerRefusal
	originalFirst := g.originalFirst
	g.mu.Unlock()
	if mutate && len(request.Greeting) > 0 {
		request.Greeting[0] ^= 0xff
	}
	if len(callerGreeting) > 0 {
		shared := len(request.Greeting) > 0 && &request.Greeting[0] == &callerGreeting[0]
		if shared || callerGreeting[0] != originalFirst {
			g.aliased = true
		}
		callerGreeting[0] = 0
		if len(callerConfirmation) > 0 {
			callerConfirmation[0] = 0
		}
		if len(callerRefusal) > 0 {
			callerRefusal[0] = 0
		}
	}
	return allow
}

func (g *activationEchoGate) snapshot() []RTUActivationEchoAdmissionRequest {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]RTUActivationEchoAdmissionRequest, len(g.requests))
	for i, request := range g.requests {
		out[i] = request
		out[i].Greeting = append([]byte(nil), request.Greeting...)
	}
	return out
}

func activationEchoEndpoint(t *testing.T, stream RTUByteStream, label string) *RTUProductionEndpoint {
	t.Helper()
	config := privateProductionConfig(t, RTUPrivateFunctionConfig{})
	if label != "" {
		config.Endpoint = label
	}
	endpoint, err := newRTUProductionEndpoint(config, stream)
	if err != nil {
		t.Fatal(err)
	}
	return endpoint
}

func activationEchoConfig(gate RTUActivationEchoAdmission, greeting, confirmation, refusal []byte) RTUActivationEchoConfig {
	return RTUActivationEchoConfig{
		Admission:        gate,
		Greeting:         greeting,
		Confirmation:     confirmation,
		Refusal:          refusal,
		MaxEchoes:        4,
		TurnaroundBudget: time.Second,
		Window:           time.Second,
		MaxCapture:       256,
	}
}

func activationEchoTokens() (greeting, confirmation, refusal []byte) {
	return []byte{0x21, 0x22, 0x23}, []byte{0x31, 0x32}, []byte{0x41, 0x42}
}

func requireActivationEchoWrites(t *testing.T, stream *activationEchoStream, greeting []byte) {
	t.Helper()
	for index, write := range stream.snapshotWrites() {
		if !bytes.Equal(write, greeting) {
			t.Fatalf("write %d = %x, greeting = %x", index, write, greeting)
		}
	}
}

func waitActivationEcho(t *testing.T, stream *activationEchoStream, gate *activationEchoGate, writes, reads, admissions int, parked bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		gotAdmissions := 0
		if gate != nil {
			gotAdmissions = len(gate.snapshot())
		}
		if (writes < 0 || stream.writeCount() >= writes) && (reads < 0 || stream.readCount() >= reads) && (admissions < 0 || gotAdmissions >= admissions) && (!parked || stream.parkCount() > 0) {
			return
		}
		time.Sleep(activationEchoStep)
	}
	t.Fatal("timed out waiting for the scripted exchange")
}

type activationEchoResult struct {
	evidence RTUActivationEchoEvidence
	err      error
}

func activationEchoDrive(endpoint *RTUProductionEndpoint, ctx context.Context, config RTUActivationEchoConfig, done chan activationEchoResult) {
	evidence, err := endpoint.ExchangeActivationEcho(ctx, config)
	done <- activationEchoResult{evidence: evidence, err: err}
}

func joinActivationEcho(t *testing.T, done <-chan activationEchoResult) activationEchoResult {
	t.Helper()
	select {
	case result := <-done:
		return result
	case <-time.After(3 * time.Second):
		t.Fatal("exchange did not return")
	}
	return activationEchoResult{}
}

func activationEchoFind(events []RTUActivationEchoEvent, kind RTUActivationEchoEventKind) (RTUActivationEchoEvent, bool) {
	for _, event := range events {
		if event.Kind == kind {
			return event, true
		}
	}
	return RTUActivationEchoEvent{}, false
}

func activationEchoDriveRead(endpoint *RTUProductionEndpoint, ctx context.Context, request ReadRegistersRequest, done chan error) {
	_, _, err := endpoint.Read(ctx, 1, request)
	done <- err
}

func TestRTUActivationEchoWritesGreetingOnce(t *testing.T) {
	greeting, confirmation, refusal := activationEchoTokens()
	stream := newActivationEchoStream()
	stream.push(greeting)
	gate := newActivationEchoGate(true)
	endpoint := activationEchoEndpoint(t, stream, "rtu-a")
	config := activationEchoConfig(gate, greeting, confirmation, refusal)
	done := make(chan activationEchoResult, 1)
	go activationEchoDrive(endpoint, context.Background(), config, done)
	waitActivationEcho(t, stream, nil, 1, -1, -1, false)
	if stream.readCount() != len(greeting) {
		t.Fatalf("reads before confirmation = %d, want %d", stream.readCount(), len(greeting))
	}
	stream.push(confirmation)
	result := joinActivationEcho(t, done)
	if result.err != nil {
		t.Fatal(result.err)
	}
	requireActivationEchoWrites(t, stream, greeting)
	if stream.writeCount() != 1 || result.evidence.TerminalOutcome != rtuActivationEchoConfirmed || !result.evidence.Current {
		t.Fatalf("outcome %q current %v writes %d", result.evidence.TerminalOutcome, result.evidence.Current, stream.writeCount())
	}
	echo, ok := activationEchoFind(result.evidence.Events, RTUActivationEchoEventEcho)
	if !ok || echo.Turnaround != 0 || echo.WriteDuration != activationEchoStep {
		t.Fatalf("echo event = %#v", echo)
	}
	want := []RTUActivationEchoEventKind{RTUActivationEchoEventGreeting, RTUActivationEchoEventEcho, RTUActivationEchoEventConfirmation}
	if len(result.evidence.Events) != len(want) {
		t.Fatalf("events = %#v", result.evidence.Events)
	}
	for index := range want {
		if result.evidence.Events[index].Kind != want[index] {
			t.Fatalf("events = %#v", result.evidence.Events)
		}
	}
	last, ok := endpoint.LastActivationEchoEvidence()
	if !ok || !last.Current || last.TerminalOutcome != rtuActivationEchoConfirmed {
		t.Fatalf("last = %#v present %v", last, ok)
	}
	request := rtuReadRequest(t, FunctionReadHoldingRegisters)
	stream.answer = productionReadResponse(t, 1, request, []uint16{7, 8, 9})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, readEvidence, readErr := endpoint.Read(ctx, 1, request)
	if readErr != nil || !readEvidence.Current {
		t.Fatalf("read after echo = %v current %v", readErr, readEvidence.Current)
	}
}

func TestRTUActivationEchoRefusalThenConfirmation(t *testing.T) {
	greeting, confirmation, refusal := activationEchoTokens()
	stream := newActivationEchoStream()
	stream.push(greeting)
	stream.push(refusal)
	stream.push(greeting)
	stream.push(confirmation)
	gate := newActivationEchoGate(true)
	endpoint := activationEchoEndpoint(t, stream, "rtu-a")
	evidence, err := endpoint.ExchangeActivationEcho(context.Background(), activationEchoConfig(gate, greeting, confirmation, refusal))
	if err != nil {
		t.Fatal(err)
	}
	requireActivationEchoWrites(t, stream, greeting)
	if stream.writeCount() != 2 || evidence.TerminalOutcome != rtuActivationEchoConfirmed || !evidence.Current {
		t.Fatalf("writes %d outcome %q", stream.writeCount(), evidence.TerminalOutcome)
	}
	requests := gate.snapshot()
	if len(requests) != 2 || requests[0].Index != 0 || requests[1].Index != 1 {
		t.Fatalf("indexes = %#v", requests)
	}
	if _, ok := activationEchoFind(evidence.Events, RTUActivationEchoEventRefusal); !ok {
		t.Fatalf("events = %#v", evidence.Events)
	}
}

func TestRTUActivationEchoAdmissionDenial(t *testing.T) {
	greeting, confirmation, refusal := activationEchoTokens()
	stream := newActivationEchoStream()
	stream.push(greeting)
	gate := newActivationEchoGate(false)
	endpoint := activationEchoEndpoint(t, stream, "rtu-a")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan activationEchoResult, 1)
	go activationEchoDrive(endpoint, ctx, activationEchoConfig(gate, greeting, confirmation, refusal), done)
	waitActivationEcho(t, stream, gate, -1, -1, 1, true)
	if stream.writeCount() != 0 {
		t.Fatal("denied admission wrote")
	}
	cancel()
	result := joinActivationEcho(t, done)
	if !errors.Is(result.err, context.Canceled) || result.evidence.TerminalOutcome != rtuActivationEchoCancelled || endpoint.fenced {
		t.Fatalf("denial result = %v outcome %q fenced %v", result.err, result.evidence.TerminalOutcome, endpoint.fenced)
	}
	if _, ok := activationEchoFind(result.evidence.Events, RTUActivationEchoEventDenied); !ok {
		t.Fatalf("events = %#v", result.evidence.Events)
	}
	requireActivationEchoWrites(t, stream, greeting)
}

func TestRTUActivationEchoRejectsUnusableConfiguration(t *testing.T) {
	greeting, confirmation, refusal := activationEchoTokens()
	gate := newActivationEchoGate(true)
	names := []string{
		"zero", "nil admission", "empty greeting", "empty confirmation", "empty refusal",
		"long greeting", "long confirmation", "long refusal", "no echoes", "too many echoes",
		"budget", "negative budget", "window", "long window", "capture", "huge capture",
	}
	for _, name := range names {
		stream := newActivationEchoStream()
		stream.push(greeting)
		endpoint := activationEchoEndpoint(t, stream, "rtu-a")
		cfg := activationEchoConfig(gate, append([]byte(nil), greeting...), append([]byte(nil), confirmation...), append([]byte(nil), refusal...))
		switch name {
		case "zero":
			cfg = RTUActivationEchoConfig{}
		case "nil admission":
			cfg.Admission = nil
		case "empty greeting":
			cfg.Greeting = nil
		case "empty confirmation":
			cfg.Confirmation = []byte{}
		case "empty refusal":
			cfg.Refusal = nil
		case "long greeting":
			cfg.Greeting = bytes.Repeat([]byte{0x21}, 17)
		case "long confirmation":
			cfg.Confirmation = bytes.Repeat([]byte{0x31}, 17)
		case "long refusal":
			cfg.Refusal = bytes.Repeat([]byte{0x41}, 17)
		case "no echoes":
			cfg.MaxEchoes = 0
		case "too many echoes":
			cfg.MaxEchoes = 17
		case "budget":
			cfg.TurnaroundBudget = 0
		case "negative budget":
			cfg.TurnaroundBudget = -time.Nanosecond
		case "window":
			cfg.Window = 0
		case "long window":
			cfg.Window = 60*time.Second + time.Nanosecond
		case "capture":
			cfg.MaxCapture = 0
		case "huge capture":
			cfg.MaxCapture = 4097
		default:
			t.Fatal(name)
		}
		if _, err := endpoint.ExchangeActivationEcho(context.Background(), cfg); err == nil {
			t.Fatalf("%s was admitted", name)
		}
		if stream.readCount() != 0 || stream.writeCount() != 0 || endpoint.fenced {
			t.Fatalf("%s reads %d writes %d fenced %v", name, stream.readCount(), stream.writeCount(), endpoint.fenced)
		}
	}
	stream := newActivationEchoStream()
	endpoint := activationEchoEndpoint(t, stream, "rtu-a")
	valid := activationEchoConfig(gate, greeting, confirmation, refusal)
	var absent context.Context
	if _, err := endpoint.ExchangeActivationEcho(absent, valid); err == nil || stream.readCount() != 0 {
		t.Fatal("nil context was admitted")
	}
	if _, err := (*RTUProductionEndpoint)(nil).ExchangeActivationEcho(context.Background(), valid); err == nil {
		t.Fatal("nil endpoint was admitted")
	}
	if err := endpoint.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := endpoint.ExchangeActivationEcho(context.Background(), valid); !errors.Is(err, errRTUSessionState) || stream.readCount() != 0 {
		t.Fatalf("closed endpoint error = %v reads %d", err, stream.readCount())
	}
}

func TestRTUActivationEchoAcceptsBounds(t *testing.T) {
	cases := []struct {
		name    string
		length  int
		echoes  int
		budget  time.Duration
		window  time.Duration
		capture int
		jump    time.Duration
	}{
		{name: "minimum", length: 1, echoes: 1, budget: time.Nanosecond, window: time.Second, capture: 1},
		{name: "maximum", length: 16, echoes: 16, budget: time.Second, window: 60 * time.Second, capture: 4096},
		{name: "budget edge", length: 1, echoes: 1, budget: 5 * time.Millisecond, window: time.Second, capture: 8, jump: 5 * time.Millisecond},
	}
	for _, tc := range cases {
		greeting := make([]byte, tc.length)
		confirmation := make([]byte, tc.length)
		refusal := make([]byte, tc.length)
		for index := 0; index < tc.length; index++ {
			greeting[index] = 0x10 + byte(index)
			confirmation[index] = 0x40 + byte(index)
			refusal[index] = 0x80 + byte(index)
		}
		stream := newActivationEchoStream()
		if tc.jump > 0 {
			stream.jump = tc.jump
			stream.jumps = 1
		}
		stream.push(greeting)
		stream.push(confirmation)
		gate := newActivationEchoGate(true)
		endpoint := activationEchoEndpoint(t, stream, "rtu-a")
		config := activationEchoConfig(gate, greeting, confirmation, refusal)
		config.MaxEchoes = tc.echoes
		config.TurnaroundBudget = tc.budget
		config.Window = tc.window
		config.MaxCapture = tc.capture
		evidence, err := endpoint.ExchangeActivationEcho(context.Background(), config)
		if err != nil || evidence.TerminalOutcome != rtuActivationEchoConfirmed {
			t.Fatalf("%s = %v outcome %q", tc.name, err, evidence.TerminalOutcome)
		}
		requireActivationEchoWrites(t, stream, greeting)
		if stream.writeCount() != 1 {
			t.Fatalf("%s writes = %d", tc.name, stream.writeCount())
		}
		echo, ok := activationEchoFind(evidence.Events, RTUActivationEchoEventEcho)
		if !ok || echo.Turnaround != tc.jump {
			t.Fatalf("%s turnaround = %s, jump %s", tc.name, echo.Turnaround, tc.jump)
		}
		if tc.capture == 1 && (!evidence.CaptureTruncated || len(evidence.Capture) != 1) {
			t.Fatalf("%s capture = %d truncated %v", tc.name, len(evidence.Capture), evidence.CaptureTruncated)
		}
		if tc.capture != 1 && evidence.CaptureTruncated {
			t.Fatalf("%s capture truncated inside its bound", tc.name)
		}
	}
}

func TestRTUActivationEchoSkipsLateTurnaround(t *testing.T) {
	greeting, confirmation, refusal := activationEchoTokens()
	stream := newActivationEchoStream()
	budget := 5 * time.Millisecond
	stream.jump = budget + time.Nanosecond
	stream.jumps = 1
	stream.push(greeting)
	stream.push(confirmation)
	gate := newActivationEchoGate(true)
	endpoint := activationEchoEndpoint(t, stream, "rtu-a")
	config := activationEchoConfig(gate, greeting, confirmation, refusal)
	config.TurnaroundBudget = budget
	evidence, err := endpoint.ExchangeActivationEcho(context.Background(), config)
	if err != nil || evidence.TerminalOutcome != rtuActivationEchoConfirmed || endpoint.fenced {
		t.Fatalf("late = %v outcome %q fenced %v", err, evidence.TerminalOutcome, endpoint.fenced)
	}
	requireActivationEchoWrites(t, stream, greeting)
	if stream.writeCount() != 0 || len(gate.snapshot()) != 1 {
		t.Fatalf("writes %d admissions %d", stream.writeCount(), len(gate.snapshot()))
	}
	late, ok := activationEchoFind(evidence.Events, RTUActivationEchoEventLateSkipped)
	if !ok || late.Turnaround <= budget || late.WriteDuration != 0 {
		t.Fatalf("late event = %#v", late)
	}
}

func TestRTUActivationEchoSkipsUnmatchedBytes(t *testing.T) {
	greeting, confirmation, refusal := activationEchoTokens()
	stream := newActivationEchoStream()
	stream.push([]byte{0x01, 0x02, 0x03, 0x04})
	stream.push(greeting[:len(greeting)-1])
	stream.push([]byte{0x09})
	stream.push(append([]byte{0x20}, greeting...))
	stream.push(confirmation)
	gate := newActivationEchoGate(true)
	endpoint := activationEchoEndpoint(t, stream, "rtu-a")
	evidence, err := endpoint.ExchangeActivationEcho(context.Background(), activationEchoConfig(gate, greeting, confirmation, refusal))
	if err != nil || evidence.TerminalOutcome != rtuActivationEchoConfirmed {
		t.Fatalf("unmatched = %v outcome %q", err, evidence.TerminalOutcome)
	}
	requireActivationEchoWrites(t, stream, greeting)
	if stream.writeCount() != 1 || !bytes.Contains(evidence.Capture, []byte{0x01, 0x02, 0x03, 0x04}) {
		t.Fatalf("writes %d capture %x", stream.writeCount(), evidence.Capture)
	}
}

func TestRTUActivationEchoSplitGreeting(t *testing.T) {
	greeting, confirmation, refusal := activationEchoTokens()
	stream := newActivationEchoStream()
	stream.push(greeting[:len(greeting)-1])
	gate := newActivationEchoGate(true)
	endpoint := activationEchoEndpoint(t, stream, "rtu-a")
	done := make(chan activationEchoResult, 1)
	go activationEchoDrive(endpoint, context.Background(), activationEchoConfig(gate, greeting, confirmation, refusal), done)
	waitActivationEcho(t, stream, nil, -1, -1, -1, true)
	if stream.writeCount() != 0 {
		t.Fatal("partial greeting was answered")
	}
	stream.push(greeting[len(greeting)-1:])
	waitActivationEcho(t, stream, nil, 1, -1, -1, false)
	stream.push(confirmation)
	result := joinActivationEcho(t, done)
	if result.err != nil || result.evidence.TerminalOutcome != rtuActivationEchoConfirmed {
		t.Fatalf("split = %v outcome %q", result.err, result.evidence.TerminalOutcome)
	}
	requireActivationEchoWrites(t, stream, greeting)
}

func TestRTUActivationEchoLoopback(t *testing.T) {
	greeting, confirmation, refusal := activationEchoTokens()
	stream := newActivationEchoStream()
	stream.push(greeting)
	stream.push(greeting)
	stream.push(greeting)
	stream.push(confirmation)
	gate := newActivationEchoGate(true)
	endpoint := activationEchoEndpoint(t, stream, "rtu-a")
	evidence, err := endpoint.ExchangeActivationEcho(context.Background(), activationEchoConfig(gate, greeting, confirmation, refusal))
	if err != nil || evidence.TerminalOutcome != rtuActivationEchoConfirmed {
		t.Fatalf("loopback = %v outcome %q", err, evidence.TerminalOutcome)
	}
	requireActivationEchoWrites(t, stream, greeting)
	if stream.writeCount() != 2 || evidence.LoopedBackBytes != len(greeting) {
		t.Fatalf("writes %d looped %d", stream.writeCount(), evidence.LoopedBackBytes)
	}
}

func TestRTUActivationEchoLimitKeepsListening(t *testing.T) {
	greeting, confirmation, refusal := activationEchoTokens()
	stream := newActivationEchoStream()
	stream.push(greeting)
	gate := newActivationEchoGate(true)
	endpoint := activationEchoEndpoint(t, stream, "rtu-a")
	config := activationEchoConfig(gate, greeting, confirmation, refusal)
	config.MaxEchoes = 1
	done := make(chan activationEchoResult, 1)
	go activationEchoDrive(endpoint, context.Background(), config, done)
	waitActivationEcho(t, stream, nil, 1, -1, -1, false)
	stream.push([]byte{0x01})
	stream.push(greeting)
	waitActivationEcho(t, stream, nil, 1, 2*len(greeting)+1, -1, true)
	if stream.writeCount() != 1 {
		t.Fatalf("writes after limit = %d", stream.writeCount())
	}
	stream.push(confirmation)
	result := joinActivationEcho(t, done)
	if result.err != nil || result.evidence.TerminalOutcome != rtuActivationEchoConfirmed || endpoint.fenced {
		t.Fatalf("limit = %v outcome %q fenced %v", result.err, result.evidence.TerminalOutcome, endpoint.fenced)
	}
	requireActivationEchoWrites(t, stream, greeting)
	if len(gate.snapshot()) != 1 {
		t.Fatalf("admissions after limit = %d", len(gate.snapshot()))
	}
}

func TestRTUActivationEchoWriteFaultsFence(t *testing.T) {
	greeting, confirmation, refusal := activationEchoTokens()
	faults := []struct {
		name  string
		short int
		err   error
	}{
		{name: "error", err: io.ErrClosedPipe},
		{name: "short", short: 1, err: io.ErrShortWrite},
	}
	for _, fault := range faults {
		stream := newActivationEchoStream()
		stream.writeErr = fault.err
		if fault.short > 0 {
			stream.writeErr = nil
			stream.short = fault.short
		}
		stream.push(greeting)
		gate := newActivationEchoGate(true)
		endpoint := activationEchoEndpoint(t, stream, "rtu-a")
		config := activationEchoConfig(gate, greeting, confirmation, refusal)
		evidence, err := endpoint.ExchangeActivationEcho(context.Background(), config)
		if !errors.Is(err, fault.err) || evidence.TerminalOutcome != rtuActivationEchoWriteFault || !endpoint.fenced {
			t.Fatalf("%s = %v outcome %q fenced %v", fault.name, err, evidence.TerminalOutcome, endpoint.fenced)
		}
		requireActivationEchoWrites(t, stream, greeting)
		before := stream.writeCount()
		if before != 1 {
			t.Fatalf("%s writes = %d", fault.name, before)
		}
		if _, err := endpoint.ExchangeActivationEcho(context.Background(), config); !errors.Is(err, errRTUSessionState) || stream.writeCount() != before {
			t.Fatalf("%s successor = %v writes %d", fault.name, err, stream.writeCount())
		}
	}
}

func TestRTUActivationEchoCancellation(t *testing.T) {
	greeting, confirmation, refusal := activationEchoTokens()
	stream := newActivationEchoStream()
	gate := newActivationEchoGate(true)
	endpoint := activationEchoEndpoint(t, stream, "rtu-a")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan activationEchoResult, 1)
	go activationEchoDrive(endpoint, ctx, activationEchoConfig(gate, greeting, confirmation, refusal), done)
	waitActivationEcho(t, stream, nil, -1, -1, -1, true)
	cancel()
	result := joinActivationEcho(t, done)
	if !errors.Is(result.err, context.Canceled) || result.evidence.TerminalOutcome != rtuActivationEchoCancelled || endpoint.fenced || stream.writeCount() != 0 {
		t.Fatalf("cancel = %v outcome %q fenced %v writes %d", result.err, result.evidence.TerminalOutcome, endpoint.fenced, stream.writeCount())
	}
	stream = newActivationEchoStream()
	stream.push(greeting)
	gate = newActivationEchoGate(true)
	endpoint = activationEchoEndpoint(t, stream, "rtu-a")
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	done = make(chan activationEchoResult, 1)
	go activationEchoDrive(endpoint, ctx, activationEchoConfig(gate, greeting, confirmation, refusal), done)
	waitActivationEcho(t, stream, nil, 1, -1, -1, false)
	cancel()
	result = joinActivationEcho(t, done)
	if !errors.Is(result.err, context.Canceled) || result.evidence.TerminalOutcome != rtuActivationEchoCancelled || !endpoint.fenced {
		t.Fatalf("cancel after echo = %v outcome %q fenced %v", result.err, result.evidence.TerminalOutcome, endpoint.fenced)
	}
	requireActivationEchoWrites(t, stream, greeting)
}

func TestRTUActivationEchoReadFault(t *testing.T) {
	greeting, confirmation, refusal := activationEchoTokens()
	stream := newActivationEchoStream()
	stream.readErr = io.ErrUnexpectedEOF
	stream.failAfter = 0
	gate := newActivationEchoGate(true)
	endpoint := activationEchoEndpoint(t, stream, "rtu-a")
	evidence, err := endpoint.ExchangeActivationEcho(context.Background(), activationEchoConfig(gate, greeting, confirmation, refusal))
	if !errors.Is(err, io.ErrUnexpectedEOF) || evidence.TerminalOutcome != rtuActivationEchoReadFault || endpoint.fenced || stream.writeCount() != 0 {
		t.Fatalf("read fault = %v outcome %q fenced %v", err, evidence.TerminalOutcome, endpoint.fenced)
	}
	stream = newActivationEchoStream()
	stream.readErr = io.ErrUnexpectedEOF
	stream.failAfter = len(greeting)
	stream.push(greeting)
	endpoint = activationEchoEndpoint(t, stream, "rtu-a")
	evidence, err = endpoint.ExchangeActivationEcho(context.Background(), activationEchoConfig(gate, greeting, confirmation, refusal))
	if !errors.Is(err, io.ErrUnexpectedEOF) || evidence.TerminalOutcome != rtuActivationEchoReadFault || !endpoint.fenced {
		t.Fatalf("read fault after echo = %v outcome %q fenced %v", err, evidence.TerminalOutcome, endpoint.fenced)
	}
	requireActivationEchoWrites(t, stream, greeting)
}

func TestRTUActivationEchoWindow(t *testing.T) {
	greeting, confirmation, refusal := activationEchoTokens()
	stream := newActivationEchoStream()
	gate := newActivationEchoGate(true)
	endpoint := activationEchoEndpoint(t, stream, "rtu-a")
	config := activationEchoConfig(gate, greeting, confirmation, refusal)
	config.Window = 30 * time.Millisecond
	evidence, err := endpoint.ExchangeActivationEcho(context.Background(), config)
	if !errors.Is(err, context.DeadlineExceeded) || evidence.TerminalOutcome != rtuActivationEchoWindowEnded || endpoint.fenced || stream.writeCount() != 0 {
		t.Fatalf("window = %v outcome %q fenced %v", err, evidence.TerminalOutcome, endpoint.fenced)
	}
	stream = newActivationEchoStream()
	stream.push(greeting)
	endpoint = activationEchoEndpoint(t, stream, "rtu-a")
	config = activationEchoConfig(gate, greeting, confirmation, refusal)
	config.MaxEchoes = 4
	config.Window = 30 * time.Millisecond
	evidence, err = endpoint.ExchangeActivationEcho(context.Background(), config)
	if !errors.Is(err, context.DeadlineExceeded) || evidence.TerminalOutcome != rtuActivationEchoWindowEnded || !endpoint.fenced {
		t.Fatalf("window after echo = %v outcome %q fenced %v", err, evidence.TerminalOutcome, endpoint.fenced)
	}
	requireActivationEchoWrites(t, stream, greeting)
	stream = newActivationEchoStream()
	stream.push(greeting)
	endpoint = activationEchoEndpoint(t, stream, "rtu-a")
	config = activationEchoConfig(gate, greeting, confirmation, refusal)
	config.MaxEchoes = 1
	config.Window = 30 * time.Millisecond
	evidence, err = endpoint.ExchangeActivationEcho(context.Background(), config)
	if !errors.Is(err, context.DeadlineExceeded) || evidence.TerminalOutcome != rtuActivationEchoLimitReached || !endpoint.fenced {
		t.Fatalf("limit window = %v outcome %q fenced %v", err, evidence.TerminalOutcome, endpoint.fenced)
	}
	requireActivationEchoWrites(t, stream, greeting)
}

func TestRTUActivationEchoSingleFlight(t *testing.T) {
	greeting, confirmation, refusal := activationEchoTokens()
	request := rtuReadRequest(t, FunctionReadHoldingRegisters)
	stream := newActivationEchoStream()
	gate := newActivationEchoGate(true)
	endpoint := activationEchoEndpoint(t, stream, "rtu-a")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan activationEchoResult, 1)
	go activationEchoDrive(endpoint, ctx, activationEchoConfig(gate, greeting, confirmation, refusal), done)
	waitActivationEcho(t, stream, nil, -1, -1, -1, true)
	readCtx, readCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer readCancel()
	_, _, err := endpoint.Read(readCtx, 1, request)
	if !errors.Is(err, errRTUSessionState) {
		t.Fatalf("concurrent read = %v", err)
	}
	cancel()
	joinActivationEcho(t, done)
	stream = newActivationEchoStream()
	release := make(chan struct{})
	stream.blockWrite = release
	endpoint = activationEchoEndpoint(t, stream, "rtu-a")
	readCtx, readCancel = context.WithCancel(context.Background())
	defer readCancel()
	readDone := make(chan error, 1)
	go activationEchoDriveRead(endpoint, readCtx, request, readDone)
	select {
	case <-stream.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("read did not reach the stream")
	}
	_, err = endpoint.ExchangeActivationEcho(context.Background(), activationEchoConfig(newActivationEchoGate(true), greeting, confirmation, refusal))
	if !errors.Is(err, errRTUSessionState) {
		t.Fatalf("concurrent echo = %v", err)
	}
	close(release)
	readCancel()
	select {
	case <-readDone:
	case <-time.After(3 * time.Second):
		t.Fatal("read did not return")
	}
	for _, write := range stream.snapshotWrites() {
		if bytes.Equal(write, greeting) {
			t.Fatalf("echo wrote during a read: %x", write)
		}
	}
}

func TestRTUActivationEchoEvidenceIsolation(t *testing.T) {
	greeting, confirmation, refusal := activationEchoTokens()
	originalGreeting := append([]byte(nil), greeting...)
	originalConfirmation := append([]byte(nil), confirmation...)
	originalRefusal := append([]byte(nil), refusal...)
	stream := newActivationEchoStream()
	stream.push(greeting)
	stream.push(refusal)
	stream.push(confirmation)
	gate := newActivationEchoGate(true)
	gate.mutate = true
	gate.callerGreeting = greeting
	gate.callerConfirmation = confirmation
	gate.callerRefusal = refusal
	gate.originalFirst = greeting[0]
	endpoint := activationEchoEndpoint(t, stream, "node-alpha")
	evidence, err := endpoint.ExchangeActivationEcho(context.Background(), activationEchoConfig(gate, greeting, confirmation, refusal))
	if err != nil || evidence.TerminalOutcome != rtuActivationEchoConfirmed || gate.aliased {
		t.Fatalf("isolation = %v outcome %q aliased %v events %#v", err, evidence.TerminalOutcome, gate.aliased, evidence.Events)
	}
	requireActivationEchoWrites(t, stream, originalGreeting)
	if len(evidence.Capture) == 0 || len(evidence.Events) == 0 {
		t.Fatal("missing evidence slices")
	}
	evidence.Capture[0] ^= 0xff
	evidence.Events[0].Kind = "mutated"
	evidence.Events = nil
	last, ok := endpoint.LastActivationEchoEvidence()
	if !ok || last.Endpoint != "node-alpha" || !bytes.Contains(last.Capture, originalGreeting) || last.Events[0].Kind == "mutated" {
		t.Fatalf("stored evidence changed %#v", last)
	}
	keptCapture := append([]byte(nil), last.Capture...)
	keptKind := last.Events[0].Kind
	last.Capture[0] ^= 0xff
	last.Events[0].Kind = "mutated"
	again, ok := endpoint.LastActivationEchoEvidence()
	if !ok || !bytes.Equal(again.Capture, keptCapture) || again.Events[0].Kind != keptKind {
		t.Fatal("last evidence shares storage")
	}
	if again.TerminalOutcome != rtuActivationEchoConfirmed || again.ClockEpoch != activationEchoClockEpoch {
		t.Fatalf("again = %#v", again)
	}
	if err := endpoint.Close(); err != nil {
		t.Fatal(err)
	}
	closed, ok := endpoint.LastActivationEchoEvidence()
	if !ok || closed.Current || closed.TerminalOutcome != rtuActivationEchoConfirmed {
		t.Fatalf("closed evidence = %#v present %v", closed, ok)
	}
	requests := gate.snapshot()
	if len(requests) != 1 || bytes.Equal(requests[0].Greeting, greeting) || !bytes.Equal(requests[0].Greeting, originalGreeting) {
		t.Fatalf("admission greeting = %x caller %x", requests[0].Greeting, greeting)
	}
	if bytes.Equal(confirmation, originalConfirmation) || bytes.Equal(refusal, originalRefusal) {
		t.Fatal("caller sequences were not independent of the exchange")
	}
}

// TestRTUActivationEchoAdmissionIdentity varies every admission-request field.
// Endpoint rejects a receipt labeled for another endpoint. Generation rejects a
// fenced generation that stays in place after Recover. Greeting rejects a
// request buffer shared with the configured greeting: the admission mutates the
// request byte and the write must still equal the original sequence. Index
// rejects one index repeated for two admissions of the same exchange.
func TestRTUActivationEchoAdmissionIdentity(t *testing.T) {
	greeting := []byte{0x10, 0x21, 0x32, 0x43}
	confirmation := []byte{0x51, 0x62}
	refusal := []byte{0x73, 0x84, 0x95}
	original := append([]byte(nil), greeting...)
	stream := newActivationEchoStream()
	stream.writeErr = io.ErrClosedPipe
	stream.push(greeting)
	gate := newActivationEchoGate(true)
	gate.mutate = true
	endpoint := activationEchoEndpoint(t, stream, "node-alpha")
	config := activationEchoConfig(gate, greeting, confirmation, refusal)
	if _, err := endpoint.ExchangeActivationEcho(context.Background(), config); !errors.Is(err, io.ErrClosedPipe) || !endpoint.fenced {
		t.Fatalf("prime fault = %v fenced %v", err, endpoint.fenced)
	}
	requireActivationEchoWrites(t, stream, original)
	first := gate.snapshot()
	if len(first) != 1 || first[0].Endpoint != "node-alpha" || first[0].Generation != 1 || first[0].Index != 0 || !bytes.Equal(first[0].Greeting, original) {
		t.Fatalf("first admission = %#v greeting %x", first, first[0].Greeting)
	}
	stream.writeErr = nil
	ctx, cancel := context.WithTimeout(context.Background(), productionTestContextBudget(endpoint.timeout, endpoint.timing))
	defer cancel()
	if err := endpoint.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	stream.push(greeting)
	stream.push(refusal)
	stream.push(greeting)
	stream.push(confirmation)
	evidence, err := endpoint.ExchangeActivationEcho(context.Background(), config)
	if err != nil || evidence.Generation != 2 || evidence.TerminalOutcome != rtuActivationEchoConfirmed {
		t.Fatalf("recovered = %v generation %d outcome %q", err, evidence.Generation, evidence.TerminalOutcome)
	}
	requireActivationEchoWrites(t, stream, original)
	requests := gate.snapshot()
	if len(requests) != 3 {
		t.Fatalf("admissions = %d", len(requests))
	}
	for index, request := range requests[1:] {
		if request.Endpoint != "node-alpha" || request.Generation != 2 || request.Index != index || !bytes.Equal(request.Greeting, original) {
			t.Fatalf("admission %d = endpoint %q generation %d index %d greeting %x", index, request.Endpoint, request.Generation, request.Index, request.Greeting)
		}
	}
	if requests[1].Index == requests[2].Index || requests[1].Generation == first[0].Generation {
		t.Fatal("admission identity did not vary generation and index")
	}
}

func TestRTUActivationEchoWritesEqualGreeting(t *testing.T) {
	greeting, confirmation, refusal := activationEchoTokens()
	scripts := []struct {
		name   string
		bytes  []byte
		writes int
	}{
		{name: "confirmation", bytes: append(append([]byte{}, greeting...), confirmation...), writes: 1},
		{name: "refusal", bytes: append(append(append(append([]byte{}, greeting...), refusal...), greeting...), confirmation...), writes: 2},
		{name: "shifted", bytes: append(append(append([]byte{0x01, 0x02}, greeting[:2]...), 0x09, 0x20), append(greeting, confirmation...)...), writes: 1},
		{name: "loopback", bytes: append(append(append([]byte{}, greeting...), greeting...), confirmation...), writes: 1},
	}
	for _, script := range scripts {
		stream := newActivationEchoStream()
		stream.push(script.bytes)
		gate := newActivationEchoGate(true)
		endpoint := activationEchoEndpoint(t, stream, "rtu-a")
		evidence, err := endpoint.ExchangeActivationEcho(context.Background(), activationEchoConfig(gate, greeting, confirmation, refusal))
		if err != nil || evidence.TerminalOutcome != rtuActivationEchoConfirmed {
			t.Fatalf("%s = %v outcome %q events %#v", script.name, err, evidence.TerminalOutcome, evidence.Events)
		}
		requireActivationEchoWrites(t, stream, greeting)
		if stream.writeCount() != script.writes {
			t.Fatalf("%s writes = %d, want %d", script.name, stream.writeCount(), script.writes)
		}
	}
}
