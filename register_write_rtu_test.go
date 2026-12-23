package modbus

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"testing"
	"time"
)

func TestRegisterWriteRTUVectors(t *testing.T) {
	for _, vector := range registerWriteVectors(t) {
		vector := vector
		t.Run(vector.Name, func(t *testing.T) {
			registerWriteOneRTU(t, vector)
		})
	}
}

func registerWriteOneRTU(t *testing.T, vector registerWriteVector) {
	t.Helper()
	stream := &productionStream{bytes: registerWriteDecode(t, vector.Ack.RTU)}
	endpoint := productionEndpoint(t, stream)
	address, value, quantity, coils, registers := registerWriteInputs(t, vector)
	want := registerWriteAdmissionWant(vector, endpoint.endpoint, endpoint.generation, address, quantity, value, coils, registers)
	echoAddress, echoSecond, err := registerWriteCallRTU(t, endpoint, vector, address, value, coils, registers, registerWriteAdmit(t, want))
	if err != nil {
		t.Fatal(err)
	}
	request := registerWriteDecode(t, vector.Request.RTU)
	if len(stream.writes) != 1 || !bytes.Equal(stream.writes[0], request) {
		t.Fatalf("writes %x want %x", stream.writes, request)
	}
	wantAddress, wantSecond := registerWriteEcho(t, vector.Ack.PDU)
	if echoAddress != wantAddress || echoSecond != wantSecond || endpoint.fenced || endpoint.generation != 1 {
		t.Fatalf("ack %d %d fenced %v generation %d", echoAddress, echoSecond, endpoint.fenced, endpoint.generation)
	}
}

func registerWriteCallRTU(t *testing.T, endpoint *RTUProductionEndpoint, vector registerWriteVector, address, value uint16, coils []bool, registers []uint16, admission RegisterWriteAdmission) (uint16, uint16, error) {
	t.Helper()
	ctx, cancel := registerWriteContext()
	defer cancel()
	switch vector.Function {
	case 5:
		ack, err := endpoint.WriteSingleCoil(ctx, vector.Unit, address, value, admission)
		return ack.Address, ack.Value, err
	case 6:
		ack, err := endpoint.WriteSingleRegister(ctx, vector.Unit, address, value, admission)
		return ack.Address, ack.Value, err
	case 15:
		ack, err := endpoint.WriteMultipleCoils(ctx, vector.Unit, address, coils, admission)
		return ack.Address, ack.Quantity, err
	case 16:
		ack, err := endpoint.WriteMultipleRegisters(ctx, vector.Unit, address, registers, admission)
		return ack.Address, ack.Quantity, err
	default:
		t.Fatalf("function %d", vector.Function)
		return 0, 0, nil
	}
}

func TestRegisterWriteRTURefusedAdmissionSendsNothing(t *testing.T) {
	stream := &productionStream{}
	endpoint := productionEndpoint(t, stream)
	_, err := endpoint.WriteSingleCoil(context.Background(), 17, 1, 0xFF00, func(RegisterWriteAdmissionRequest) bool { return false })
	var protocolErr *ProtocolError
	if !errors.As(err, &protocolErr) || protocolErr.Kind != ErrorInvalidRequest || len(stream.writes) != 0 {
		t.Fatalf("err=%v writes=%d", err, len(stream.writes))
	}
}

func TestRegisterWriteRTUArgumentErrorsSendNothing(t *testing.T) {
	stream := &productionStream{}
	endpoint := productionEndpoint(t, stream)
	admit := func(RegisterWriteAdmissionRequest) bool { return true }
	checks := []error{
		callRTU(func() error {
			_, err := endpoint.WriteSingleCoil(context.Background(), 17, 1, 1, admit)
			return err
		}),
		callRTU(func() error {
			_, err := endpoint.WriteMultipleCoils(context.Background(), 17, 1, nil, admit)
			return err
		}),
		callRTU(func() error {
			_, err := endpoint.WriteMultipleCoils(context.Background(), 17, 1, make([]bool, 1969), admit)
			return err
		}),
		callRTU(func() error {
			_, err := endpoint.WriteMultipleRegisters(context.Background(), 17, 1, nil, admit)
			return err
		}),
		callRTU(func() error {
			_, err := endpoint.WriteMultipleRegisters(context.Background(), 17, 1, make([]uint16, 124), admit)
			return err
		}),
	}
	for _, err := range checks {
		var protocolErr *ProtocolError
		if !errors.As(err, &protocolErr) || protocolErr.Kind != ErrorInvalidRequest {
			t.Fatalf("err=%v", err)
		}
	}
	if len(stream.writes) != 0 {
		t.Fatalf("writes=%d", len(stream.writes))
	}
}

func callRTU(fn func() error) error { return fn() }

func TestRegisterWriteRTUExceptionKeepsGeneration(t *testing.T) {
	frames := []struct {
		function int
		frame    string
	}{
		{5, "118502c294"},
		{6, "118602c264"},
		{15, "118f02c434"},
		{16, "119002cc04"},
	}
	for _, frame := range frames {
		frame := frame
		t.Run(frame.frame, func(t *testing.T) {
			registerWriteRTUException(t, frame.function, registerWriteDecode(t, frame.frame))
		})
	}
}

func registerWriteRTUException(t *testing.T, function int, frame []byte) {
	t.Helper()
	stream := &registerWriteGateStream{release: make(chan struct{}), entered: make(chan struct{})}
	endpoint := productionEndpoint(t, stream)
	generation := endpoint.generation
	done := make(chan registerWriteCallResult, 1)
	go func() {
		address, second, err := registerWriteCallRTUFunction(endpoint, function)
		done <- registerWriteCallResult{address, second, err}
	}()
	select {
	case <-stream.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("rtu write did not start")
	}
	readDone := make(chan error, 1)
	go func() {
		_, _, err := endpoint.Read(context.Background(), 1, rtuReadRequest(t, FunctionReadHoldingRegisters))
		readDone <- err
	}()
	select {
	case err := <-readDone:
		if !errors.Is(err, errRTUSessionState) || len(stream.frames()) != 1 {
			t.Fatalf("overlap err=%v writes=%d", err, len(stream.frames()))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("overlapping read did not return")
	}
	stream.bytes = append([]byte(nil), frame...)
	close(stream.release)
	result := registerWriteWaitCall(t, done)
	var protocolErr *ProtocolError
	if !errors.As(result.err, &protocolErr) || protocolErr.Kind != ErrorExceptionResponse || protocolErr.ExceptionCode != 2 || result.address != 0 || result.second != 0 || endpoint.fenced || endpoint.generation != generation {
		t.Fatalf("result=%+v fenced=%v generation=%d", result, endpoint.fenced, endpoint.generation)
	}
	readRequest := rtuReadRequest(t, FunctionReadHoldingRegisters)
	stream.bytes = productionReadResponse(t, 1, readRequest, []uint16{7, 8, 9})
	if _, evidence, err := endpoint.Read(context.Background(), 1, readRequest); err != nil || evidence.Generation != generation || len(stream.frames()) != 2 {
		t.Fatalf("successor err=%v generation=%d writes=%d", err, evidence.Generation, len(stream.frames()))
	}
}

func registerWriteCallRTUFunction(endpoint *RTUProductionEndpoint, function int) (uint16, uint16, error) {
	ctx, cancel := registerWriteContext()
	defer cancel()
	admit := func(RegisterWriteAdmissionRequest) bool { return true }
	switch function {
	case 5:
		ack, err := endpoint.WriteSingleCoil(ctx, 17, 1, 0xFF00, admit)
		return ack.Address, ack.Value, err
	case 6:
		ack, err := endpoint.WriteSingleRegister(ctx, 17, 1, 3, admit)
		return ack.Address, ack.Value, err
	case 15:
		ack, err := endpoint.WriteMultipleCoils(ctx, 17, 1, []bool{true}, admit)
		return ack.Address, ack.Quantity, err
	default:
		ack, err := endpoint.WriteMultipleRegisters(ctx, 17, 1, []uint16{3}, admit)
		return ack.Address, ack.Quantity, err
	}
}

type registerWriteGateStream struct {
	mu      sync.Mutex
	writes  [][]byte
	bytes   []byte
	offset  time.Duration
	release chan struct{}
	entered chan struct{}
	once    sync.Once
	unsent  bool
	silent  bool
	// requested holds the scripted reply back until the request is written.
	requested bool
}

func (stream *registerWriteGateStream) WriteRTU(ctx context.Context, frame []byte) (int, error) {
	if stream.unsent {
		return 0, context.DeadlineExceeded
	}
	stream.mu.Lock()
	stream.writes = append(stream.writes, append([]byte(nil), frame...))
	stream.requested = true
	stream.mu.Unlock()
	if stream.entered != nil {
		stream.once.Do(func() { close(stream.entered) })
	}
	if stream.release != nil {
		select {
		case <-stream.release:
		case <-ctx.Done():
			return len(frame), ctx.Err()
		}
	}
	return len(frame), nil
}

func (stream *registerWriteGateStream) ReadRTUByte(ctx context.Context) (byte, time.Duration, error) {
	stream.mu.Lock()
	defer stream.mu.Unlock()
	if stream.silent || !stream.requested || len(stream.bytes) == 0 {
		stream.mu.Unlock()
		<-ctx.Done()
		stream.mu.Lock()
		stream.offset += 10 * time.Millisecond
		return 0, stream.offset, ctx.Err()
	}
	value := stream.bytes[0]
	stream.bytes = stream.bytes[1:]
	stream.requested = len(stream.bytes) > 0
	stream.offset += time.Millisecond
	return value, stream.offset, nil
}

func (stream *registerWriteGateStream) RTUOffset() time.Duration {
	stream.mu.Lock()
	defer stream.mu.Unlock()
	return stream.offset
}

func (stream *registerWriteGateStream) frames() [][]byte {
	stream.mu.Lock()
	defer stream.mu.Unlock()
	return append([][]byte(nil), stream.writes...)
}

func TestRegisterWriteRTUProvenUnsentKeepsGeneration(t *testing.T) {
	stream := &registerWriteGateStream{unsent: true}
	endpoint := productionEndpoint(t, stream)
	_, err := endpoint.WriteSingleRegister(context.Background(), 17, 1, 3, func(RegisterWriteAdmissionRequest) bool { return true })
	if !IsRegisterWriteUnsent(err) || endpoint.fenced || endpoint.generation != 1 || len(stream.frames()) != 0 {
		t.Fatalf("err=%v fenced=%v writes=%d", err, endpoint.fenced, len(stream.frames()))
	}
	successor := &productionStream{bytes: registerWriteDecode(t, "1106000100039a9b")}
	endpoint.stream = successor
	ack, err := endpoint.WriteSingleRegister(context.Background(), 17, 1, 3, func(RegisterWriteAdmissionRequest) bool { return true })
	if err != nil || ack.Address != 1 || ack.Value != 3 || endpoint.fenced || endpoint.generation != 1 || len(successor.writes) != 1 {
		t.Fatalf("ack=%+v err=%v fenced=%v", ack, err, endpoint.fenced)
	}
}

func TestRegisterWriteRTULostReplyRetiresGeneration(t *testing.T) {
	stream := &registerWriteGateStream{silent: true}
	endpoint := productionEndpoint(t, stream)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, err := endpoint.WriteSingleCoil(ctx, 17, 9, 0x0000, func(RegisterWriteAdmissionRequest) bool { return true })
	if !IsRegisterWriteIndeterminate(err) || !endpoint.fenced || len(stream.frames()) != 1 {
		t.Fatalf("err=%v fenced=%v writes=%d", err, endpoint.fenced, len(stream.frames()))
	}
	if _, _, err = endpoint.Read(context.Background(), 1, rtuReadRequest(t, FunctionReadHoldingRegisters)); !errors.Is(err, errRTUSessionState) || len(stream.frames()) != 1 {
		t.Fatalf("next=%v writes=%d", err, len(stream.frames()))
	}
}

func TestRegisterWriteSkipsForeignFrames(t *testing.T) {
	foreign := foreignTraffic(t)
	stream := &sharedLineStream{}
	endpoint := productionEndpoint(t, stream)
	for index, tc := range []struct {
		function int
		reply    []byte
		outcome  string
	}{
		{5, rtuTestFrame(17, 5, 0, 1, 0xFF, 0), "success"},
		{6, rtuTestFrame(17, 6, 0, 1, 0, 3), "success"},
		{15, rtuTestFrame(17, 15, 0, 1, 0, 1), "success"},
		{16, rtuTestFrame(17, 16, 0, 1, 0, 1), "success"},
		{6, rtuTestFrame(17, 0x86, 2), "exception"},
	} {
		// One foreign frame is arriving at the start and index+1 precede the reply.
		after := append([][]byte(nil), foreign...)[:min(index+1, len(foreign))]
		*stream = sharedLineStream{present: foreign[:1], after: append(after, tc.reply)}
		_, _, err := registerWriteCallRTUFunction(endpoint, tc.function)
		var protocolErr *ProtocolError
		if (tc.outcome == "success") != (err == nil) || err != nil && (!errors.As(err, &protocolErr) || protocolErr.Kind != ErrorExceptionResponse) {
			t.Fatalf("function %d = %v", tc.function, err)
		}
		if endpoint.fenced || endpoint.generation != 1 || len(stream.writes) != 1 || stream.unreadAtWrite != 0 {
			t.Fatalf("function %d fenced %t writes %d unread %d", tc.function, endpoint.fenced, len(stream.writes), stream.unreadAtWrite)
		}
		written, ok := endpoint.LastWriteEvidence()
		want := RTUWriteEvidence{Endpoint: "rtu-a", Generation: 1, RequestID: uint64(index + 1), UnitID: 17, Function: FunctionCode(tc.function), RequestADU: stream.writes[0], SkippedFrames: len(after) + 1, TerminalOutcome: tc.outcome}
		if !ok || !reflect.DeepEqual(written, want) {
			t.Fatalf("function %d evidence = %#v, want %#v", tc.function, written, want)
		}
		written.RequestADU[0] ^= 0xff
		if stored, _ := endpoint.LastWriteEvidence(); stored.RequestADU[0] != 17 {
			t.Fatal("write evidence aliased")
		}
	}
}

// Every identity field of the write receipt follows its own write.
func TestRegisterWriteEvidenceFollowsEndpointGenerationAndUnit(t *testing.T) {
	stream := &sharedLineStream{}
	endpoint := productionEndpoint(t, stream)
	endpoint.endpoint = "rtu-b"
	if _, ok := endpoint.LastWriteEvidence(); ok {
		t.Fatal("write evidence before any write")
	}
	admit := func(RegisterWriteAdmissionRequest) bool { return true }
	if _, err := endpoint.WriteSingleRegister(context.Background(), 5, 1, 3, admit); !IsRegisterWriteIndeterminate(err) {
		t.Fatalf("unanswered write = %v", err)
	}
	if err := endpoint.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	*stream = sharedLineStream{after: [][]byte{rtuTestFrame(9, 6, 0, 2, 0, 4)}}
	if _, err := endpoint.WriteSingleRegister(context.Background(), 9, 2, 4, admit); err != nil {
		t.Fatal(err)
	}
	written, ok := endpoint.LastWriteEvidence()
	want := RTUWriteEvidence{Endpoint: "rtu-b", Generation: 2, RequestID: 2, UnitID: 9, Function: FunctionWriteSingleRegister, RequestADU: rtuTestFrame(9, 6, 0, 2, 0, 4), TerminalOutcome: "success"}
	if !ok || !reflect.DeepEqual(written, want) {
		t.Fatalf("evidence = %#v, want %#v", written, want)
	}
}

// scriptedRegisterReply reports whether segment is a register read reply. A
// responder sends one only after its request, so the stream holds it until then.
func scriptedRegisterReply(segment []byte) bool {
	if len(segment) < 5 || (segment[1] != byte(FunctionReadHoldingRegisters) && segment[1] != byte(FunctionReadInputRegisters)) {
		return false
	}
	_, err := decodeRTUADU(segment)
	return err == nil && len(segment) == 5+int(segment[2])
}

// sharedLineStream scripts one serial pair. present holds the transmissions that
// are on the line when an exchange starts and after those that follow the
// request. Silence follows each transmission unless joined is set; then only the
// receipt offsets separate them, as when the host reads them after a pause.
// repeat, once repeatFrom requests are written, keeps the line from falling idle.
type sharedLineStream struct {
	present, after [][]byte
	joined         bool
	repeat         []byte
	repeatFrom     int

	started       bool
	queue         [][]byte
	offset        time.Duration
	writes        [][]byte
	unreadAtWrite int
}

func (s *sharedLineStream) start() {
	if !s.started {
		s.started = true
		for _, transmission := range s.present {
			s.queue = append(s.queue, cloneBytes(transmission))
		}
	}
}

func (s *sharedLineStream) WriteRTU(_ context.Context, frame []byte) (int, error) {
	s.start()
	s.writes = append(s.writes, cloneBytes(frame))
	s.unreadAtWrite = len(bytes.Join(s.queue, nil))
	for _, transmission := range s.after {
		s.queue = append(s.queue, cloneBytes(transmission))
	}
	return len(frame), nil
}

func (s *sharedLineStream) ReadRTUByte(ctx context.Context) (byte, time.Duration, error) {
	s.start()
	if len(s.queue) == 0 && s.repeat != nil && len(s.writes) >= s.repeatFrom && ctx.Err() == nil {
		time.Sleep(time.Millisecond)
		s.offset += 10 * time.Millisecond
		s.queue = [][]byte{cloneBytes(s.repeat)}
	}
	if len(s.queue) > 0 && len(s.queue[0]) > 0 {
		value := s.queue[0][0]
		s.queue[0] = s.queue[0][1:]
		s.offset += time.Millisecond
		offset := s.offset
		if len(s.queue[0]) == 0 && (s.joined || s.repeat != nil) {
			s.queue = s.queue[1:]
			s.offset += 10 * time.Millisecond
		}
		return value, offset, nil
	}
	<-ctx.Done()
	if len(s.queue) > 0 {
		s.queue = s.queue[1:]
	}
	s.offset += 10 * time.Millisecond
	return 0, s.offset, ctx.Err()
}

func (s *sharedLineStream) RTUOffset() time.Duration { return s.offset }

// foreignTraffic is what two other devices say on the pair: a register request,
// its reply, a private-function frame and a broadcast.
func foreignTraffic(t *testing.T) [][]byte {
	t.Helper()
	return [][]byte{
		rtuTestFrame(2, 3, 0, 0x10, 0, 2),
		rtuTestFrame(2, 3, 4, 0, 1, 0, 2),
		rtuTestFrame(247, privateProductionCode, 0x55),
		rtuTestFrame(0, 6, 0, 1, 0, 3),
	}
}

func TestRegisterReadSkipsForeignFrames(t *testing.T) {
	foreign := foreignTraffic(t)
	for _, function := range []FunctionCode{FunctionReadHoldingRegisters, FunctionReadInputRegisters} {
		request := rtuReadRequest(t, function)
		reply := productionReadResponse(t, 1, request, []uint16{7, 8, 9})
		for name, line := range map[string]sharedLineStream{
			"one before the answer":    {after: [][]byte{foreign[0], reply}},
			"several before the reply": {after: append(append([][]byte(nil), foreign...), reply)},
			"arriving at the start":    {present: foreign[:2], after: [][]byte{foreign[2], reply}},
			"read after a host pause":  {present: foreign[:2], after: [][]byte{foreign[2], foreign[3], reply}, joined: true},
		} {
			t.Run(fmt.Sprintf("FC%02d/%s", function, name), func(t *testing.T) {
				stream := line
				want := len(stream.present) + len(stream.after) - 1
				e := productionEndpoint(t, &stream)
				response, evidence, err := e.Read(context.Background(), 1, request)
				if err != nil || e.fenced || e.generation != 1 || !evidence.Current || !evidence.IntegrityValid || evidence.TerminalOutcome != "success" {
					t.Fatalf("read = %v %#v", err, evidence)
				}
				if !reflect.DeepEqual(response.Words, []uint16{7, 8, 9}) || !bytes.Equal(evidence.ResponseADU, reply) {
					t.Fatalf("answer = %v %x", response.Words, evidence.ResponseADU)
				}
				if len(stream.writes) != 1 || stream.unreadAtWrite != 0 {
					t.Fatalf("writes = %d with %d bytes unread", len(stream.writes), stream.unreadAtWrite)
				}
				stored, ok := e.LastEvidence()
				if !ok || evidence.SkippedFrames != want || stored.SkippedFrames != want {
					t.Fatalf("skipped = %d, stored %d, want %d", evidence.SkippedFrames, stored.SkippedFrames, want)
				}
			})
		}
	}
}

func TestRegisterExchangeSendsNothingOnBusyLine(t *testing.T) {
	request := rtuReadRequest(t, FunctionReadHoldingRegisters)
	busy := foreignTraffic(t)[0]
	stream := &sharedLineStream{repeat: busy}
	e := productionEndpoint(t, stream)
	started := time.Now()
	_, evidence, err := e.Read(context.Background(), 1, request)
	if !errors.Is(err, context.DeadlineExceeded) || !e.fenced || len(stream.writes) != 0 || evidence.TerminalOutcome != "transport_fault" {
		t.Fatalf("read = %v writes %d %#v", err, len(stream.writes), evidence)
	}
	// The timeout may cut the latest foreign frame.
	if evidence.SkippedFrames == 0 || len(evidence.ResponseADU) == 0 || !bytes.HasPrefix(busy, evidence.ResponseADU) || time.Since(started) > 3*e.timeout {
		t.Fatalf("after %s: skipped %d, kept %x", time.Since(started), evidence.SkippedFrames, evidence.ResponseADU)
	}

	stream = &sharedLineStream{repeat: busy}
	e = productionEndpoint(t, stream)
	_, err = e.WriteSingleRegister(context.Background(), 17, 1, 3, func(RegisterWriteAdmissionRequest) bool { return true })
	if !IsRegisterWriteUnsent(err) || IsRegisterWriteIndeterminate(err) || !errors.Is(err, context.DeadlineExceeded) || !e.fenced || len(stream.writes) != 0 {
		t.Fatalf("write = %v writes %d", err, len(stream.writes))
	}
	if written, ok := e.LastWriteEvidence(); !ok || written.SkippedFrames == 0 || written.TerminalOutcome != "transport_fault" {
		t.Fatalf("write evidence = %#v", written)
	}
}

// A caller that ends its own context during the listen has sent nothing. A write
// keeps its generation, as for any write proven unsent; a read is fenced, as the
// private-function exchange is.
func TestRegisterExchangeCancelledWhileListening(t *testing.T) {
	for _, path := range []string{"read", "write"} {
		t.Run(path, func(t *testing.T) {
			stream := &sharedLineStream{repeat: foreignTraffic(t)[0]}
			e := productionEndpoint(t, stream)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
			defer cancel()
			var err error
			if path == "read" {
				_, _, err = e.Read(ctx, 1, rtuReadRequest(t, FunctionReadHoldingRegisters))
			} else {
				_, err = e.WriteSingleRegister(ctx, 17, 1, 3, func(RegisterWriteAdmissionRequest) bool { return true })
			}
			if !errors.Is(err, context.DeadlineExceeded) || e.fenced != (path == "read") || len(stream.writes) != 0 || IsRegisterWriteUnsent(err) != (path == "write") {
				t.Fatalf("%s = %v fenced %t writes %d", path, err, e.fenced, len(stream.writes))
			}
		})
	}
}

func TestRegisterForeignOnlyAnswerTimesOutAsSilentLine(t *testing.T) {
	busy := foreignTraffic(t)[1]
	for name, repeat := range map[string][]byte{"silent": nil, "foreign only": busy} {
		t.Run(name, func(t *testing.T) {
			stream := &sharedLineStream{repeat: repeat, repeatFrom: 1}
			e := productionEndpoint(t, stream)
			started := time.Now()
			_, evidence, err := e.Read(context.Background(), 1, rtuReadRequest(t, FunctionReadHoldingRegisters))
			if !errors.Is(err, context.DeadlineExceeded) || !e.fenced || len(stream.writes) != 1 || evidence.TerminalOutcome != "transport_fault" || evidence.IntegrityValid {
				t.Fatalf("read = %v writes %d %#v", err, len(stream.writes), evidence)
			}
			kept := (len(evidence.ResponseADU) > 0) == (repeat != nil) && bytes.HasPrefix(repeat, evidence.ResponseADU)
			if time.Since(started) > 3*e.timeout || (evidence.SkippedFrames > 0) != (repeat != nil) || !kept {
				t.Fatalf("after %s: skipped %d, kept %x", time.Since(started), evidence.SkippedFrames, evidence.ResponseADU)
			}

			stream = &sharedLineStream{repeat: repeat, repeatFrom: 1}
			e = productionEndpoint(t, stream)
			_, err = e.WriteSingleRegister(context.Background(), 17, 1, 3, func(RegisterWriteAdmissionRequest) bool { return true })
			written, ok := e.LastWriteEvidence()
			if !IsRegisterWriteIndeterminate(err) || IsRegisterWriteUnsent(err) || !e.fenced || len(stream.writes) != 1 {
				t.Fatalf("write = %v writes %d", err, len(stream.writes))
			}
			if !ok || written.TerminalOutcome != "transport_fault" || (written.SkippedFrames > 0) != (repeat != nil) {
				t.Fatalf("write evidence = %#v", written)
			}
		})
	}
}

func TestRegisterExchangeNeverTakesWaitingBytesAsAnswer(t *testing.T) {
	request := rtuReadRequest(t, FunctionReadHoldingRegisters)
	foreign := foreignTraffic(t)[0]
	answer := productionReadResponse(t, 1, request, []uint16{7, 8, 9})
	echo := rtuTestFrame(1, 6, 0, 1, 0, 3)
	for name, tc := range map[string]struct {
		read, write [][]byte
		skipped     int
	}{
		"whole answer":             {[][]byte{answer}, [][]byte{echo}, 0},
		"first byte only":          {[][]byte{answer[:1]}, [][]byte{echo[:1]}, 0},
		"behind a foreign frame":   {[][]byte{foreign, answer}, [][]byte{foreign, echo}, 1},
		"rest of a paused frame":   {[][]byte{foreign[:2], {1, 2}}, [][]byte{foreign[:2], {1, 2}}, 1},
		"an exception of the past": {[][]byte{productionException(t, 1, request.Function())}, [][]byte{productionException(t, 1, FunctionWriteSingleRegister)}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			stream := &sharedLineStream{present: tc.read, after: [][]byte{answer}}
			e := productionEndpoint(t, stream)
			response, evidence, err := e.Read(context.Background(), 1, request)
			if !errors.Is(err, errRTUSessionState) || !e.fenced || len(stream.writes) != 0 || response.Words != nil {
				t.Fatalf("read = %v writes %d %v", err, len(stream.writes), response.Words)
			}
			if evidence.Current || evidence.IntegrityValid || evidence.TerminalOutcome != "transport_fault" || evidence.SkippedFrames != tc.skipped || !bytes.Equal(evidence.ResponseADU, []byte{1}) {
				t.Fatalf("read evidence = %#v", evidence)
			}

			stream = &sharedLineStream{present: tc.write, after: [][]byte{echo}}
			e = productionEndpoint(t, stream)
			ack, err := e.WriteSingleRegister(context.Background(), 1, 1, 3, func(RegisterWriteAdmissionRequest) bool { return true })
			if !IsRegisterWriteUnsent(err) || !errors.Is(err, errRTUSessionState) || !e.fenced || len(stream.writes) != 0 || ack != (WriteSingleRegisterAcknowledgement{}) {
				t.Fatalf("write = %v writes %d %#v", err, len(stream.writes), ack)
			}
			if written, ok := e.LastWriteEvidence(); !ok || written.SkippedFrames != tc.skipped || written.TerminalOutcome != "transport_fault" {
				t.Fatalf("write evidence = %#v", written)
			}
		})
	}
}

// Damaged, over-long and paused frames of another unit behave as they do in the
// private-function exchange.
func TestRegisterReadDamagedForeignFrames(t *testing.T) {
	request := rtuReadRequest(t, FunctionReadHoldingRegisters)
	reply := productionReadResponse(t, 1, request, []uint16{7, 8, 9})
	foreign := foreignTraffic(t)[1]
	damaged := cloneBytes(foreign)
	damaged[len(damaged)-1] ^= 0xff
	long := bytes.Repeat([]byte{2}, MaxRTUADUSize+1)
	// The rest of this paused frame starts with the addressed unit's byte.
	paused := rtuTestFrame(2, 3, 2, 1, 0x55)
	for name, tc := range map[string]struct {
		frames  [][]byte
		skipped int
		field   string
	}{
		"cut short":                  {[][]byte{foreign[:3]}, 1, ""},
		"wrong CRC":                  {[][]byte{damaged}, 1, ""},
		"at the size bound":          {[][]byte{long[:MaxRTUADUSize]}, 1, ""},
		"paused":                     {[][]byte{foreign[:2], foreign[2:]}, 2, ""},
		"longer than a frame can be": {[][]byte{long}, 0, "rtu_buffer"},
		"paused before a unit byte":  {[][]byte{paused[:3], paused[3:]}, 1, "function_code"},
	} {
		for _, placement := range []string{"before send", "after send"} {
			t.Run(name+"/"+placement, func(t *testing.T) {
				stream := &sharedLineStream{after: append(append([][]byte(nil), tc.frames...), reply)}
				writes, field := 1, tc.field
				if placement == "before send" {
					stream = &sharedLineStream{present: tc.frames, after: [][]byte{reply}}
					if field != "" {
						writes = 0
					}
				}
				e := productionEndpoint(t, stream)
				_, evidence, err := e.Read(context.Background(), 1, request)
				if len(stream.writes) != writes || evidence.SkippedFrames != tc.skipped {
					t.Fatalf("writes = %d, skipped = %d, err = %v", len(stream.writes), evidence.SkippedFrames, err)
				}
				if field == "" {
					if err != nil || e.fenced || !bytes.Equal(evidence.ResponseADU, reply) {
						t.Fatalf("read = %v %#v", err, evidence)
					}
					return
				}
				var protocolErr *ProtocolError
				// A unit byte that waits before the send ends the exchange there.
				stray := placement == "before send" && field == "function_code"
				if stray && !errors.Is(err, errRTUSessionState) || !stray && (!errors.As(err, &protocolErr) || protocolErr.Field != field) || !e.fenced {
					t.Fatalf("read = %v %#v", err, evidence)
				}
			})
		}
	}
}
