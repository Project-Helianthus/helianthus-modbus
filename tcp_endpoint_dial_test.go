package modbus

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

type endpointDialer interface {
	DialConnection(context.Context, time.Duration) (TCPConnectionHandle, error)
}

func configuredDialEndpoint(t *testing.T) (*net.TCPListener, *TCPEndpoint, endpointDialer) {
	t.Helper()
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	if err := listener.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	config := endpointConfigForTest(&virtualTCPClock{}, nil)
	config.Endpoint = "tcp://" + listener.Addr().String()
	config.PoolLimits.MaxConnections = 1
	endpoint, err := NewTCPEndpoint(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = endpoint.Close() })
	dialer, ok := any(endpoint).(endpointDialer)
	if !ok {
		t.Fatal("configured endpoint cannot dial its own remote")
	}
	return listener, endpoint, dialer
}

func TestTCPEndpointDialConnectionServesRead(t *testing.T) {
	listener, endpoint, dialer := configuredDialEndpoint(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	connection, err := dialer.DialConnection(ctx, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peer.Close() }()
	if err := peer.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	request, err := endpoint.EnqueueRead(endpointPlan(t, connection, time.Second, 1, 10))
	if err != nil {
		t.Fatal(err)
	}
	dispatch, ok := endpoint.Dispatch()
	if !ok {
		t.Fatal("read was not dispatched")
	}
	sent := endpointWriteOne(t, endpoint, dispatch, peer)
	written := endpointSendFrame(peer, endpointResponse(sent, 1, 0x1234))
	batch, err := endpoint.Read(ctx, connection)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	if len(batch.Responses) != 1 || batch.Responses[0].PhysicalRequestID() != request.RequestID() ||
		len(batch.Responses[0].Words()) != 1 || batch.Responses[0].Words()[0] != 0x1234 {
		t.Fatalf("unexpected typed response: %+v", batch)
	}
}

func TestTCPEndpointDialConnectionClosesRejectedConnection(t *testing.T) {
	listener, endpoint, dialer := configuredDialEndpoint(t)
	if _, err := dialer.DialConnection(context.Background(), time.Second); err != nil {
		t.Fatal(err)
	}
	first, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Close() }()

	if _, err := dialer.DialConnection(context.Background(), time.Second); err == nil {
		t.Fatal("dial unexpectedly attached past pool capacity")
	}
	extra, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = extra.Close() }()
	if err := extra.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := extra.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("rejected connection was not closed: %v", err)
	}
	if got := endpoint.Snapshot().Resources.ActiveConnections; got != 1 {
		t.Fatalf("active owned connections = %d, want 1", got)
	}
}

func TestTCPEndpointDialConnectionUsesCallerCancellation(t *testing.T) {
	_, endpoint, dialer := configuredDialEndpoint(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := dialer.DialConnection(ctx, time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("dial error = %v, want caller cancellation", err)
	}
	if got := endpoint.Snapshot().Resources.ActiveConnections; got != 0 {
		t.Fatalf("active owned connections = %d, want 0", got)
	}
}
