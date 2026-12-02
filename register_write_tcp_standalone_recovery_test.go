package modbus

import (
	"errors"
	"net"
	"testing"
	"time"
)

func TestRegisterWriteTCPRecoveryWithoutQueuedRead(t *testing.T) {
	clock := &virtualTCPClock{}
	cfg := endpointConfigForTest(clock, nil)
	endpoint, err := NewTCPEndpoint(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = endpoint.Close() })
	client, server := net.Pipe()
	t.Cleanup(func() { _ = server.Close() })
	conn := &registerWriteCountConn{Conn: client}
	before := registerWriteOpen(t, endpoint, conn)
	captured := registerWriteCaptureTCP(server, 15, nil)
	ctx, cancel := registerWriteContext()
	defer cancel()
	writeDone := make(chan error, 1)
	go func() {
		_, err := endpoint.WriteMultipleRegisters(ctx, before, 17, 1, []uint16{3}, func(RegisterWriteAdmissionRequest) bool { return true })
		writeDone <- err
	}()
	registerWriteWaitCapture(t, captured)
	_ = server.Close()
	if err := registerWriteWaitErr(t, writeDone); !IsRegisterWriteIndeterminate(err) || conn.count() != 1 {
		t.Fatalf("standalone write should remain indeterminate after one send: %v, writes %d", err, conn.count())
	}

	replacement, peer := net.Pipe()
	t.Cleanup(func() { _ = peer.Close() })
	nextConn := &registerWriteCountConn{Conn: replacement}
	var protocolErr *ProtocolError
	if _, err := endpoint.openTestConnection(nextConn); !errors.As(err, &protocolErr) || protocolErr.Field != "reconnect_backoff" {
		t.Fatalf("old write did not establish the owned recovery requirement: %v", err)
	}
	waiter := &endpointDelayWaiter{}
	if err := endpoint.WaitReconnect(ctx, TCPRequestHandle{}, waiter); err != nil {
		t.Fatalf("could not wait for the standalone write recovery: %v", err)
	}
	if len(waiter.delays) != 1 || waiter.delays[0] != cfg.Backoff.Floor {
		t.Fatalf("waits %v, want the configured first backoff %v", waiter.delays, cfg.Backoff.Floor)
	}
	after := registerWriteOpen(t, endpoint, nextConn)
	if after.Generation() <= before.Generation() {
		t.Fatalf("replacement generation %d after %d", after.Generation(), before.Generation())
	}
	request, err := endpoint.EnqueueRead(endpointPlan(t, after, 30*time.Second, 7, 4))
	if err != nil {
		t.Fatal(err)
	}
	dispatch, ok := endpoint.Dispatch()
	if !ok || dispatch.RequestID() != request.RequestID() {
		t.Fatal("only the new read should be dispatched on the replacement")
	}
	registerWriteFinishRead(t, endpoint, after, peer, dispatch, after.Generation())
	if conn.count() != 1 || nextConn.count() != 1 {
		t.Fatalf("old socket writes %d and replacement writes %d, want one each", conn.count(), nextConn.count())
	}
}
