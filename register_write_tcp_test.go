package modbus

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"reflect"
	"sync"
	"testing"
	"time"
)

func TestRegisterWriteTCPVectors(t *testing.T) {
	for _, vector := range registerWriteVectors(t) {
		vector := vector
		t.Run(vector.Name, func(t *testing.T) {
			registerWriteOneTCP(t, vector)
		})
	}
}

func registerWriteOneTCP(t *testing.T, vector registerWriteVector) {
	t.Helper()
	endpoint := registerWriteNewTCP(t, nil)
	client, server := net.Pipe()
	t.Cleanup(func() { _ = server.Close() })
	handle := registerWriteOpen(t, endpoint, client)
	registerWritePinTransaction(endpoint, handle, vector.Transaction)
	address, value, quantity, coils, registers := registerWriteInputs(t, vector)
	want := registerWriteAdmissionWant(vector, endpoint.config.Endpoint, handle.Generation(), address, quantity, value, coils, registers)
	request := registerWriteDecode(t, vector.Request.TCP)
	ack := registerWriteDecode(t, vector.Ack.TCP)
	captured := registerWriteCaptureTCP(server, len(request), ack)
	echoAddress, echoSecond, err := registerWriteCallTCP(t, endpoint, handle, vector, address, value, coils, registers, registerWriteAdmit(t, want))
	if err != nil {
		t.Fatal(err)
	}
	got := registerWriteWaitCapture(t, captured)
	if !bytes.Equal(got, request) {
		t.Fatalf("request %x want %x", got, request)
	}
	wantAddress, wantSecond := registerWriteEcho(t, vector.Ack.PDU)
	if echoAddress != wantAddress || echoSecond != wantSecond {
		t.Fatalf("acknowledgement address=%d second=%d want %d %d", echoAddress, echoSecond, wantAddress, wantSecond)
	}
	registerWriteExpectNoExtra(t, server)
}

func registerWriteInputs(t *testing.T, vector registerWriteVector) (uint16, uint16, uint16, []bool, []uint16) {
	t.Helper()
	switch vector.Function {
	case 5, 6:
		address, value := vector.single(t)
		return address, value, 1, nil, nil
	case 15:
		address, coils := vector.coils(t)
		return address, 0, uint16(len(coils)), coils, nil
	case 16:
		address, registers := vector.registers(t)
		return address, 0, uint16(len(registers)), nil, registers
	default:
		t.Fatalf("function %d", vector.Function)
		return 0, 0, 0, nil, nil
	}
}

func registerWriteCallTCP(t *testing.T, endpoint *TCPEndpoint, handle TCPConnectionHandle, vector registerWriteVector, address, value uint16, coils []bool, registers []uint16, admission RegisterWriteAdmission) (uint16, uint16, error) {
	t.Helper()
	ctx, cancel := registerWriteContext()
	defer cancel()
	switch vector.Function {
	case 5:
		ack, err := endpoint.WriteSingleCoil(ctx, handle, vector.Unit, address, value, admission)
		return ack.Address, ack.Value, err
	case 6:
		ack, err := endpoint.WriteSingleRegister(ctx, handle, vector.Unit, address, value, admission)
		return ack.Address, ack.Value, err
	case 15:
		ack, err := endpoint.WriteMultipleCoils(ctx, handle, vector.Unit, address, coils, admission)
		return ack.Address, ack.Quantity, err
	case 16:
		ack, err := endpoint.WriteMultipleRegisters(ctx, handle, vector.Unit, address, registers, admission)
		return ack.Address, ack.Quantity, err
	default:
		t.Fatalf("function %d", vector.Function)
		return 0, 0, nil
	}
}

func registerWriteCaptureTCP(peer net.Conn, n int, response []byte) <-chan []byte {
	done := make(chan []byte, 1)
	go func() {
		buf := make([]byte, n)
		if _, err := io.ReadFull(peer, buf); err != nil {
			done <- nil
			return
		}
		if response != nil {
			_, _ = peer.Write(response)
		}
		done <- buf
	}()
	return done
}

func registerWriteWaitCapture(t *testing.T, captured <-chan []byte) []byte {
	t.Helper()
	select {
	case got := <-captured:
		if got == nil {
			t.Fatal("peer read failed")
		}
		return got
	case <-time.After(5 * time.Second):
		t.Fatal("peer did not observe the request")
		return nil
	}
}

func registerWriteExpectNoExtra(t *testing.T, peer net.Conn) {
	t.Helper()
	_ = peer.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	extra := make([]byte, 1)
	n, _ := peer.Read(extra)
	if n != 0 {
		t.Fatalf("extra send %x", extra[:n])
	}
}

func TestRegisterWriteAdmissionIdentityFields(t *testing.T) {
	endpoint := registerWriteNewTCP(t, nil)
	counter := &registerWriteCountConn{}
	client, _ := net.Pipe()
	counter.Conn = client
	handle := registerWriteOpen(t, endpoint, counter)
	ctx, cancel := registerWriteContext()
	defer cancel()
	registerWriteSetGeneration(endpoint, &handle, 9)
	registerWriteExpectAdmission(t, endpoint.config.Endpoint, 9, 0x21, FunctionWriteSingleCoil, 0x0010, 1, 0x0000, nil, nil, func(admit RegisterWriteAdmission) error {
		_, err := endpoint.WriteSingleCoil(ctx, handle, 0x21, 0x0010, 0x0000, admit)
		return err
	})
	registerWriteSetGeneration(endpoint, &handle, 4)
	registers := []uint16{7, 8}
	registerWriteExpectAdmission(t, endpoint.config.Endpoint, 4, 0x22, FunctionWriteMultipleRegisters, 0x0020, 2, 0, nil, []uint16{7, 8}, func(admit RegisterWriteAdmission) error {
		_, err := endpoint.WriteMultipleRegisters(ctx, handle, 0x22, 0x0020, registers, admit)
		return err
	}, registers)
	stream := &productionStream{}
	rtu := productionEndpoint(t, stream)
	rtu.generation = 3
	coils := []bool{true, false, false}
	registerWriteExpectAdmission(t, rtu.endpoint, 3, 0x23, FunctionWriteMultipleCoils, 0x0030, 3, 0, []bool{true, false, false}, nil, func(admit RegisterWriteAdmission) error {
		_, err := rtu.WriteMultipleCoils(ctx, 0x23, 0x0030, coils, admit)
		return err
	}, coils)
	rtu.generation = 8
	registerWriteExpectAdmission(t, rtu.endpoint, 8, 0x24, FunctionWriteSingleRegister, 0x0040, 1, 0x0005, nil, nil, func(admit RegisterWriteAdmission) error {
		_, err := rtu.WriteSingleRegister(ctx, 0x24, 0x0040, 0x0005, admit)
		return err
	})
	if counter.writes != 0 || len(stream.writes) != 0 {
		t.Fatalf("tcp writes=%d rtu writes=%d", counter.writes, len(stream.writes))
	}
}

func registerWriteSetGeneration(endpoint *TCPEndpoint, handle *TCPConnectionHandle, generation uint64) {
	endpoint.mu.Lock()
	endpoint.connections[handle.connectionID].handle.generation = generation
	endpoint.mu.Unlock()
	handle.generation = generation
}

func registerWriteExpectAdmission(t *testing.T, endpoint string, generation uint64, unit byte, function FunctionCode, address, quantity, value uint16, coils []bool, registers []uint16, call func(RegisterWriteAdmission) error, aliased ...any) {
	t.Helper()
	var got RegisterWriteAdmissionRequest
	err := call(func(request RegisterWriteAdmissionRequest) bool {
		for _, item := range aliased {
			switch value := item.(type) {
			case []bool:
				value[0] = !value[0]
			case []uint16:
				value[0] = value[0] + 1
			}
		}
		got = request
		return false
	})
	var protocolErr *ProtocolError
	if !errors.As(err, &protocolErr) || protocolErr.Kind != ErrorInvalidRequest || got.Endpoint != endpoint || got.Generation != generation || got.UnitID != unit || got.Function != function || got.Address != address || got.Quantity != quantity || got.Value != value || !reflect.DeepEqual(got.Coils, coils) || !reflect.DeepEqual(got.Registers, registers) {
		t.Fatalf("err=%v got endpoint=%q generation=%d unit=%d function=%d address=%d quantity=%d value=%#x coils=%v registers=%v", err, got.Endpoint, got.Generation, got.UnitID, got.Function, got.Address, got.Quantity, got.Value, got.Coils, got.Registers)
	}
}

func TestRegisterWriteTCPRefusedAdmissionSendsNothing(t *testing.T) {
	endpoint := registerWriteNewTCP(t, nil)
	counter := &registerWriteCountConn{}
	client, _ := net.Pipe()
	counter.Conn = client
	handle := registerWriteOpen(t, endpoint, counter)
	ctx, cancel := registerWriteContext()
	defer cancel()
	_, err := endpoint.WriteSingleRegister(ctx, handle, 17, 1, 3, func(RegisterWriteAdmissionRequest) bool { return false })
	var protocolErr *ProtocolError
	if !errors.As(err, &protocolErr) || protocolErr.Kind != ErrorInvalidRequest || counter.writes != 0 {
		t.Fatalf("err=%v writes=%d", err, counter.writes)
	}
}

func TestRegisterWriteTCPArgumentErrorsSendNothing(t *testing.T) {
	endpoint := registerWriteNewTCP(t, nil)
	counter := &registerWriteCountConn{}
	client, _ := net.Pipe()
	counter.Conn = client
	handle := registerWriteOpen(t, endpoint, counter)
	ctx, cancel := registerWriteContext()
	defer cancel()
	admit := func(RegisterWriteAdmissionRequest) bool { return true }
	checks := []struct {
		name string
		call func() error
	}{
		{"coil value", func() error {
			_, err := endpoint.WriteSingleCoil(ctx, handle, 17, 1, 1, admit)
			return err
		}},
		{"coil quantity zero", func() error {
			_, err := endpoint.WriteMultipleCoils(ctx, handle, 17, 1, nil, admit)
			return err
		}},
		{"coil quantity 1969", func() error {
			_, err := endpoint.WriteMultipleCoils(ctx, handle, 17, 1, make([]bool, 1969), admit)
			return err
		}},
		{"register quantity zero", func() error {
			_, err := endpoint.WriteMultipleRegisters(ctx, handle, 17, 1, nil, admit)
			return err
		}},
		{"register quantity 124", func() error {
			_, err := endpoint.WriteMultipleRegisters(ctx, handle, 17, 1, make([]uint16, 124), admit)
			return err
		}},
	}
	for _, check := range checks {
		err := check.call()
		var protocolErr *ProtocolError
		if !errors.As(err, &protocolErr) || protocolErr.Kind != ErrorInvalidRequest {
			t.Fatalf("%s err=%v", check.name, err)
		}
	}
	if counter.writes != 0 {
		t.Fatalf("writes=%d", counter.writes)
	}
}

func TestRegisterWriteTCPEventSinkReentryRefusedBeforeOwnership(t *testing.T) {
	type write func(context.Context, *TCPEndpoint, TCPConnectionHandle, RegisterWriteAdmission) error
	writes := map[string]write{
		"single coil": func(ctx context.Context, endpoint *TCPEndpoint, handle TCPConnectionHandle, admit RegisterWriteAdmission) error {
			_, err := endpoint.WriteSingleCoil(ctx, handle, 17, 1, 0xff00, admit)
			return err
		},
		"single register": func(ctx context.Context, endpoint *TCPEndpoint, handle TCPConnectionHandle, admit RegisterWriteAdmission) error {
			_, err := endpoint.WriteSingleRegister(ctx, handle, 17, 1, 3, admit)
			return err
		},
		"multiple coils": func(ctx context.Context, endpoint *TCPEndpoint, handle TCPConnectionHandle, admit RegisterWriteAdmission) error {
			_, err := endpoint.WriteMultipleCoils(ctx, handle, 17, 1, []bool{true}, admit)
			return err
		},
		"multiple registers": func(ctx context.Context, endpoint *TCPEndpoint, handle TCPConnectionHandle, admit RegisterWriteAdmission) error {
			_, err := endpoint.WriteMultipleRegisters(ctx, handle, 17, 1, []uint16{3}, admit)
			return err
		},
	}
	for name, nested := range writes {
		t.Run(name, func(t *testing.T) {
			registerWriteTCPReentry(t, nested)
		})
	}
}

// registerWriteTCPReentry calls nested from the event sink while an outer write
// owns the endpoint. The nested context is bounded so that a wait for ownership
// fails the test instead of hanging it.
func registerWriteTCPReentry(t *testing.T, nested func(context.Context, *TCPEndpoint, TCPConnectionHandle, RegisterWriteAdmission) error) {
	t.Helper()
	var endpoint *TCPEndpoint
	var handle TCPConnectionHandle
	var once sync.Once
	var nestedErr error
	nestedAdmissions := 0
	sink := &recordingTCPEventSink{hook: func(event TCPTransportEvent) {
		if event.Kind != TCPEventWriteInvocation {
			return
		}
		once.Do(func() {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			nestedErr = nested(ctx, endpoint, handle, func(RegisterWriteAdmissionRequest) bool {
				nestedAdmissions++
				return true
			})
		})
	}}
	endpoint = registerWriteNewTCP(t, sink)
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	conn := &registerWriteCountConn{Conn: client}
	handle = registerWriteOpen(t, endpoint, conn)
	generation := handle.Generation()
	go func() {
		buf := make([]byte, 12)
		if _, err := io.ReadFull(server, buf); err != nil {
			return
		}
		_, _ = server.Write(buf)
	}()
	ctx, cancel := registerWriteContext()
	defer cancel()
	_, err := endpoint.WriteSingleRegister(ctx, handle, 17, 1, 3, func(RegisterWriteAdmissionRequest) bool { return true })
	var protocolErr *ProtocolError
	if !errors.As(nestedErr, &protocolErr) || protocolErr.Kind != ErrorInvalidRequest || protocolErr.Field != "event_sink_reentry" {
		t.Fatalf("nested err=%v", nestedErr)
	}
	if err != nil || nestedAdmissions != 0 || conn.count() != 1 || handle.Generation() != generation || endpoint.writeRecovery {
		t.Fatalf("outer err=%v nested admissions=%d writes=%d recovery=%v", err, nestedAdmissions, conn.count(), endpoint.writeRecovery)
	}
}

type registerWriteCountConn struct {
	net.Conn
	mu     sync.Mutex
	writes int
}

func (conn *registerWriteCountConn) Write(frame []byte) (int, error) {
	conn.mu.Lock()
	conn.writes++
	conn.mu.Unlock()
	if conn.Conn == nil {
		return len(frame), nil
	}
	return conn.Conn.Write(frame)
}

func (conn *registerWriteCountConn) Unwrap() net.Conn { return conn.Conn }

func (*registerWriteCountConn) modbusTCPTrustedDecorator() {}

func (conn *registerWriteCountConn) count() int {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return conn.writes
}
