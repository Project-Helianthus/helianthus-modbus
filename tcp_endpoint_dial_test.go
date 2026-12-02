package modbus

import (
	"context"
	"errors"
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

func TestTCPEndpointDialConnectionRefusesFullPoolBeforeDial(t *testing.T) {
	listener, endpoint, dialer := configuredDialEndpoint(t)
	if _, err := dialer.DialConnection(context.Background(), time.Second); err != nil {
		t.Fatal(err)
	}
	first, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Close() }()

	_, err = dialer.DialConnection(context.Background(), time.Second)
	requireDialRefusal(t, listener, err, "connections")
	if got := endpoint.Snapshot().Resources.ActiveConnections; got != 1 {
		t.Fatalf("active owned connections = %d, want 1", got)
	}
}

func TestTCPEndpointDialConnectionReservesPoolBeforeDial(t *testing.T) {
	listener, endpoint, dialer := configuredDialEndpoint(t)
	reserved, err := endpoint.reserveDial()
	if err != nil {
		t.Fatal(err)
	}
	defer endpoint.finishDial(reserved)
	_, err = dialer.DialConnection(context.Background(), time.Second)
	requireDialRefusal(t, listener, err, "connections")
}

func TestTCPEndpointDialConnectionRespectsBackoffBeforeDial(t *testing.T) {
	listener, endpoint, dialer := configuredDialEndpoint(t)
	endpoint.markReconnectRequired()
	_, err := dialer.DialConnection(context.Background(), time.Second)
	requireDialRefusal(t, listener, err, "reconnect_backoff")
}

func TestTCPEndpointDialConnectionRespectsRemoteOwnerBeforeDial(t *testing.T) {
	listener, endpoint, _ := configuredDialEndpoint(t)
	reserved, err := endpoint.reserveDial()
	if err != nil {
		t.Fatal(err)
	}
	defer endpoint.finishDial(reserved)
	other, err := NewTCPEndpoint(endpoint.config)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	_, err = other.DialConnection(context.Background(), time.Second)
	requireDialRefusal(t, listener, err, "endpoint_already_owned")
}

func requireDialRefusal(t *testing.T, listener *net.TCPListener, err error, field string) {
	t.Helper()
	var protocolErr *ProtocolError
	if !errors.As(err, &protocolErr) || protocolErr.Field != field {
		t.Fatalf("dial error = %v, want protocol field %s", err, field)
	}
	if err := listener.SetDeadline(time.Now().Add(25 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	conn, err := listener.AcceptTCP()
	if err == nil {
		_ = conn.Close()
		t.Fatal("refused dial reached the listener")
	}
	var timeout net.Error
	if !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatalf("listener errored instead of timing out: %v", err)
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
