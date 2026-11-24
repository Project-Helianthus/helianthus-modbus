package modbus

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"
)

func TestRegisterWriteTCPExceptionKeepsGeneration(t *testing.T) {
	frames := []struct {
		function int
		frame    []byte
	}{
		{5, []byte{0x00, 0x01, 0x00, 0x00, 0x00, 0x03, 0x11, 0x85, 0x02}},
		{6, []byte{0x00, 0x01, 0x00, 0x00, 0x00, 0x03, 0x11, 0x86, 0x02}},
		{15, []byte{0x00, 0x01, 0x00, 0x00, 0x00, 0x03, 0x11, 0x8f, 0x02}},
		{16, []byte{0x00, 0x01, 0x00, 0x00, 0x00, 0x03, 0x11, 0x90, 0x02}},
	}
	for _, frame := range frames {
		frame := frame
		t.Run(strconv.Itoa(frame.function), func(t *testing.T) {
			registerWriteTCPException(t, frame.function, frame.frame)
		})
	}
}

func registerWriteTCPException(t *testing.T, function int, frame []byte) {
	t.Helper()
	endpoint := registerWriteNewTCP(t, nil)
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	handle := registerWriteOpen(t, endpoint, client)
	registerWritePinTransaction(endpoint, handle, 1)
	generation := handle.Generation()
	held := make(chan struct{})
	release := make(chan struct{})
	go registerWriteHoldHeader(server, held, release, frame)
	done := make(chan registerWriteCallResult, 1)
	go func() {
		address, second, err := registerWriteCallFunction(endpoint, handle, function)
		done <- registerWriteCallResult{address, second, err}
	}()
	select {
	case <-held:
	case <-time.After(3 * time.Second):
		t.Fatal("write did not reach the connection")
	}
	if _, err := endpoint.EnqueueRead(endpointPlan(t, handle, 30*time.Second, 7, 4)); err != nil {
		t.Fatal(err)
	}
	dispatched := make(chan TCPDispatch, 1)
	go func() {
		dispatch, ok := endpoint.Dispatch()
		if !ok {
			dispatch = TCPDispatch{}
		}
		dispatched <- dispatch
	}()
	select {
	case <-dispatched:
		t.Fatal("read dispatched while the write was in flight")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	result := registerWriteWaitCall(t, done)
	var protocolErr *ProtocolError
	if !errors.As(result.err, &protocolErr) || protocolErr.Kind != ErrorExceptionResponse || protocolErr.ExceptionCode != 2 || result.address != 0 || result.second != 0 || endpoint.writeRecovery || handle.Generation() != generation {
		t.Fatalf("result=%+v recovery=%v generation=%d", result, endpoint.writeRecovery, handle.Generation())
	}
	dispatch := registerWriteWaitDispatch(t, dispatched)
	registerWriteFinishRead(t, endpoint, handle, server, dispatch, generation)
}

type registerWriteCallResult struct {
	address uint16
	second  uint16
	err     error
}

func registerWriteCallFunction(endpoint *TCPEndpoint, handle TCPConnectionHandle, function int) (uint16, uint16, error) {
	ctx, cancel := registerWriteContext()
	defer cancel()
	admit := func(RegisterWriteAdmissionRequest) bool { return true }
	switch function {
	case 5:
		ack, err := endpoint.WriteSingleCoil(ctx, handle, 17, 1, 0xFF00, admit)
		return ack.Address, ack.Value, err
	case 6:
		ack, err := endpoint.WriteSingleRegister(ctx, handle, 17, 1, 3, admit)
		return ack.Address, ack.Value, err
	case 15:
		ack, err := endpoint.WriteMultipleCoils(ctx, handle, 17, 1, []bool{true}, admit)
		return ack.Address, ack.Quantity, err
	default:
		ack, err := endpoint.WriteMultipleRegisters(ctx, handle, 17, 1, []uint16{3}, admit)
		return ack.Address, ack.Quantity, err
	}
}

func registerWriteHoldHeader(peer net.Conn, held chan struct{}, release chan struct{}, response []byte) {
	header := make([]byte, 6)
	if _, err := io.ReadFull(peer, header); err != nil {
		return
	}
	length := int(header[4])<<8 | int(header[5])
	if _, err := io.ReadFull(peer, make([]byte, length)); err != nil {
		return
	}
	close(held)
	<-release
	_, _ = peer.Write(response)
}

func registerWriteWaitCall(t *testing.T, done <-chan registerWriteCallResult) registerWriteCallResult {
	t.Helper()
	select {
	case result := <-done:
		return result
	case <-time.After(5 * time.Second):
		t.Fatal("write did not finish")
		return registerWriteCallResult{}
	}
}

func registerWriteWaitDispatch(t *testing.T, dispatched <-chan TCPDispatch) TCPDispatch {
	t.Helper()
	select {
	case dispatch := <-dispatched:
		if dispatch.requestID == 0 {
			t.Fatal("read was not dispatched after the exception")
		}
		return dispatch
	case <-time.After(3 * time.Second):
		t.Fatal("read stayed held after the exception")
		return TCPDispatch{}
	}
}

func registerWriteFinishRead(t *testing.T, endpoint *TCPEndpoint, handle TCPConnectionHandle, peer net.Conn, dispatch TCPDispatch, generation uint64) {
	t.Helper()
	read := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 12)
		if _, err := io.ReadFull(peer, buf); err != nil {
			read <- nil
			return
		}
		_, _ = peer.Write(endpointResponse(buf, 1, 9))
		read <- buf
	}()
	ctx, cancel := registerWriteContext()
	defer cancel()
	if _, err := endpoint.Write(ctx, dispatch); err != nil {
		t.Fatal(err)
	}
	if _, err := endpoint.Read(ctx, handle); err != nil {
		t.Fatal(err)
	}
	if handle.Generation() != generation || endpoint.writeRecovery {
		t.Fatalf("generation %d recovery %v", handle.Generation(), endpoint.writeRecovery)
	}
	if got := <-read; got == nil {
		t.Fatal("read was not sent")
	}
}

func TestRegisterWriteTCPProvenUnsentKeepsGeneration(t *testing.T) {
	endpoint := registerWriteNewTCP(t, nil)
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	conn := &registerWriteZeroOnceConn{Conn: client}
	handle := registerWriteOpen(t, endpoint, conn)
	generation := handle.Generation()
	ctx, cancel := registerWriteContext()
	defer cancel()
	_, err := endpoint.WriteSingleRegister(ctx, handle, 17, 1, 3, func(RegisterWriteAdmissionRequest) bool { return true })
	if !IsRegisterWriteUnsent(err) || endpoint.writeRecovery || handle.Generation() != generation || conn.count() != 0 {
		t.Fatalf("err=%v recovery=%v writes=%d", err, endpoint.writeRecovery, conn.count())
	}
	go func() {
		buf := make([]byte, 12)
		if _, err := io.ReadFull(server, buf); err != nil {
			return
		}
		_, _ = server.Write(buf)
	}()
	ack, err := endpoint.WriteSingleRegister(ctx, handle, 17, 1, 3, func(RegisterWriteAdmissionRequest) bool { return true })
	if err != nil || ack.Address != 1 || ack.Value != 3 || handle.Generation() != generation || endpoint.writeRecovery || conn.count() != 1 {
		t.Fatalf("ack=%+v err=%v writes=%d recovery=%v", ack, err, conn.count(), endpoint.writeRecovery)
	}
}

type registerWriteZeroOnceConn struct {
	net.Conn
	once   sync.Once
	mu     sync.Mutex
	writes int
}

func (conn *registerWriteZeroOnceConn) Write(frame []byte) (int, error) {
	zero := false
	conn.once.Do(func() { zero = true })
	if zero {
		return 0, provableZeroTestError{}
	}
	conn.mu.Lock()
	conn.writes++
	conn.mu.Unlock()
	return conn.Conn.Write(frame)
}

func (conn *registerWriteZeroOnceConn) Unwrap() net.Conn { return conn.Conn }

func (*registerWriteZeroOnceConn) modbusTCPTrustedDecorator() {}

func (conn *registerWriteZeroOnceConn) count() int {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return conn.writes
}

func TestRegisterWriteTCPLostReplyRetiresGeneration(t *testing.T) {
	endpoint := registerWriteNewTCP(t, nil)
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	conn := &registerWriteCountConn{Conn: client}
	handle := registerWriteOpen(t, endpoint, conn)
	registerWritePinTransaction(endpoint, handle, 1)
	go func() {
		buf := make([]byte, 12)
		_, _ = io.ReadFull(server, buf)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, err := endpoint.WriteSingleRegister(ctx, handle, 17, 1, 3, func(RegisterWriteAdmissionRequest) bool { return true })
	if !IsRegisterWriteIndeterminate(err) || !endpoint.writeRecovery || conn.count() != 1 {
		t.Fatalf("err=%v recovery=%v writes=%d", err, endpoint.writeRecovery, conn.count())
	}
	again, cancelAgain := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancelAgain()
	_, err = endpoint.WriteSingleRegister(again, handle, 17, 1, 3, func(RegisterWriteAdmissionRequest) bool { return true })
	if err == nil || IsRegisterWriteUnsent(err) || conn.count() != 1 {
		t.Fatalf("next=%v writes=%d", err, conn.count())
	}
}

func TestRegisterWriteTCPSendDeadlineRaceRetiresGeneration(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	cancellation := make(chan struct{})
	var once sync.Once
	sink := &recordingTCPEventSink{hook: func(event TCPTransportEvent) {
		if event.Kind == TCPEventCallerCancellation {
			once.Do(func() { close(cancellation) })
		}
	}}
	endpoint := registerWriteNewTCP(t, sink)
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
		select {
		case <-release:
		default:
			close(release)
		}
	})
	conn := &registerWriteRaceConn{Conn: client, started: started, release: release}
	handle := registerWriteOpen(t, endpoint, conn)
	go func() {
		buf := make([]byte, 12)
		_, _ = io.ReadFull(server, buf)
	}()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := endpoint.WriteSingleRegister(ctx, handle, 17, 1, 3, func(RegisterWriteAdmissionRequest) bool { return true })
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("write did not start")
	}
	cancel()
	select {
	case <-cancellation:
	case <-time.After(2 * time.Second):
		t.Fatal("cancellation did not linearize")
	}
	close(release)
	select {
	case err := <-done:
		if !IsRegisterWriteIndeterminate(err) || IsRegisterWriteUnsent(err) || !endpoint.writeRecovery || conn.count() != 1 {
			t.Fatalf("err=%v recovery=%v writes=%d", err, endpoint.writeRecovery, conn.count())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("raced write did not finish")
	}
	again, cancelAgain := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancelAgain()
	_, err := endpoint.WriteSingleRegister(again, handle, 17, 4, 5, func(RegisterWriteAdmissionRequest) bool { return true })
	if err == nil || IsRegisterWriteUnsent(err) || conn.count() != 1 {
		t.Fatalf("next=%v writes=%d", err, conn.count())
	}
}

type registerWriteRaceConn struct {
	net.Conn
	started chan struct{}
	release chan struct{}
	mu      sync.Mutex
	writes  int
}

func (conn *registerWriteRaceConn) Write(frame []byte) (int, error) {
	n, err := conn.Conn.Write(frame)
	conn.mu.Lock()
	conn.writes++
	first := conn.writes == 1
	conn.mu.Unlock()
	if first {
		close(conn.started)
		<-conn.release
	}
	return n, err
}

func (conn *registerWriteRaceConn) Unwrap() net.Conn { return conn.Conn }

func (*registerWriteRaceConn) modbusTCPTrustedDecorator() {}

func (conn *registerWriteRaceConn) count() int {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return conn.writes
}

func TestRegisterWriteTCPSplitAcknowledgement(t *testing.T) {
	endpoint := registerWriteNewTCP(t, nil)
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	handle := registerWriteOpen(t, endpoint, client)
	registerWritePinTransaction(endpoint, handle, 1)
	generation := handle.Generation()
	ack := registerWriteExampleEcho(t)
	errc := make(chan error, 1)
	go func() { errc <- registerWriteSendSplitEcho(server, ack) }()
	ctx, cancel := registerWriteContext()
	defer cancel()
	got, err := endpoint.WriteSingleRegister(ctx, handle, 17, 1, 3, func(RegisterWriteAdmissionRequest) bool { return true })
	if err != nil || got.Address != 1 || got.Value != 3 || endpoint.writeRecovery || handle.Generation() != generation {
		t.Fatalf("ack=%+v err=%v recovery=%v generation=%d", got, err, endpoint.writeRecovery, handle.Generation())
	}
	if splitErr := <-errc; splitErr != nil {
		t.Fatal(splitErr)
	}
}

func registerWriteExampleEcho(t *testing.T) []byte {
	t.Helper()
	for _, vector := range registerWriteVectors(t) {
		if vector.Function != 6 {
			continue
		}
		address, value := registerWriteEcho(t, vector.Ack.PDU)
		if address != 1 || value != 3 {
			continue
		}
		ack := registerWriteDecode(t, vector.Ack.TCP)
		if len(ack) <= 6 {
			t.Fatalf("acknowledgement length %d", len(ack))
		}
		return ack
	}
	t.Fatal("missing function 6 acknowledgement")
	return nil
}

func registerWriteSendSplitEcho(peer net.Conn, ack []byte) error {
	header := make([]byte, 6)
	if _, err := io.ReadFull(peer, header); err != nil {
		return err
	}
	length := int(header[4])<<8 | int(header[5])
	if _, err := io.ReadFull(peer, make([]byte, length)); err != nil {
		return err
	}
	if _, err := peer.Write(ack[:6]); err != nil {
		return err
	}
	_, err := peer.Write(ack[6:])
	return err
}
