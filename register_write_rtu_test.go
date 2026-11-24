package modbus

import (
	"bytes"
	"context"
	"errors"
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
}

func (stream *registerWriteGateStream) WriteRTU(ctx context.Context, frame []byte) (int, error) {
	if stream.unsent {
		return 0, context.DeadlineExceeded
	}
	stream.mu.Lock()
	stream.writes = append(stream.writes, append([]byte(nil), frame...))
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
	if stream.silent || len(stream.bytes) == 0 {
		stream.mu.Unlock()
		<-ctx.Done()
		stream.mu.Lock()
		stream.offset += 10 * time.Millisecond
		return 0, stream.offset, ctx.Err()
	}
	value := stream.bytes[0]
	stream.bytes = stream.bytes[1:]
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
