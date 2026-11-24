package modbus

import (
	"errors"
	"net"
	"testing"
	"time"
)

func TestRegisterWriteTCPLostReplyRetiresGeneration(t *testing.T) {
	clock := &virtualTCPClock{}
	config := endpointConfigForTest(clock, nil)
	config.MaxResponseDeadline = time.Second
	endpoint, err := NewTCPEndpoint(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = endpoint.Close() })
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	conn := &registerWriteCountConn{Conn: client}
	handle := registerWriteOpen(t, endpoint, conn)
	registerWritePinTransaction(endpoint, handle, 1)
	captured := registerWriteCaptureTCP(server, 12, nil)
	ctx, cancel := registerWriteContext()
	defer cancel()
	writeDone := make(chan error, 1)
	go func() {
		_, err := endpoint.WriteSingleRegister(ctx, handle, 17, 1, 3, func(RegisterWriteAdmissionRequest) bool { return true })
		writeDone <- err
	}()
	registerWriteWaitCapture(t, captured)
	waitForActiveReadDeadline(t, endpoint, handle, config.MaxResponseDeadline)
	request, err := endpoint.EnqueueRead(endpointPlan(t, handle, 30*time.Second, 7, 4))
	if err != nil {
		t.Fatal(err)
	}
	dispatched := make(chan bool, 1)
	go func() {
		_, ok := endpoint.Dispatch()
		dispatched <- ok
	}()
	select {
	case <-dispatched:
		t.Fatal("waiting read escaped dispatch exclusion before the write deadline")
	case <-time.After(100 * time.Millisecond):
	}
	clock.Advance(config.MaxResponseDeadline)
	writeErr := registerWriteWaitErr(t, writeDone)
	select {
	case ok := <-dispatched:
		if ok {
			t.Fatal("waiting read dispatched on the retired generation before recovery")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("waiting dispatch did not observe the write fence")
	}
	if !IsRegisterWriteIndeterminate(writeErr) || !endpoint.Snapshot().ReconnectRequired || conn.count() != 1 {
		t.Fatalf("err=%v snapshot=%+v writes=%d", writeErr, endpoint.Snapshot(), conn.count())
	}
	again, cancelAgain := registerWriteContext()
	defer cancelAgain()
	_, err = endpoint.WriteSingleRegister(again, handle, 17, 1, 3, func(RegisterWriteAdmissionRequest) bool { return true })
	if err == nil || IsRegisterWriteUnsent(err) || conn.count() != 1 {
		t.Fatalf("next=%v writes=%d", err, conn.count())
	}
	registerWriteRecoverWaitingRead(t, endpoint, handle, request)
	if got := conn.count(); got != 1 {
		t.Fatalf("retired connection write calls after recovery=%d, want 1", got)
	}
}

func registerWriteRecoverWaitingRead(t *testing.T, endpoint *TCPEndpoint, retired TCPConnectionHandle, request TCPRequestHandle) {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	conn := &registerWriteCountConn{Conn: client}
	var protocolErr *ProtocolError
	if _, err := endpoint.openTestConnection(conn); !errors.As(err, &protocolErr) || protocolErr.Field != "reconnect_backoff" {
		t.Fatalf("open before reconnect backoff: %v", err)
	}
	ctx, cancel := registerWriteContext()
	defer cancel()
	if err := endpoint.WaitReconnect(ctx, request, &endpointDelayWaiter{}); err != nil {
		t.Fatalf("waiting read could not enter ordinary recovery: %v", err)
	}
	handle := registerWriteOpen(t, endpoint, conn)
	if handle.ConnectionID() == retired.ConnectionID() || handle.Generation() == retired.Generation() {
		t.Fatalf("recovered connection %d/%d reused retired identity %d/%d", handle.ConnectionID(), handle.Generation(), retired.ConnectionID(), retired.Generation())
	}
	if err := endpoint.Retry(request, handle); err != nil {
		t.Fatalf("waiting read could not reenter queue: %v", err)
	}
	dispatch, ok := endpoint.Dispatch()
	if !ok || dispatch.RequestID() != request.RequestID() {
		t.Fatalf("recovered dispatch ready=%v request=%d, want %d", ok, dispatch.RequestID(), request.RequestID())
	}
	registerWriteFinishRead(t, endpoint, handle, server, dispatch, handle.Generation())
	if got := conn.count(); got != 1 {
		t.Fatalf("recovered connection write calls=%d, want just the read", got)
	}
}
