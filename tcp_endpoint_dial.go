package modbus

import (
	"context"
	"errors"
	"net"
	"time"
)

// DialConnection dials the endpoint's configured remote and attaches the socket
// through OpenConnection. Timeout limits dialing and may be shortened by ctx.
// If attachment fails, the new socket is closed before returning.
func (endpoint *TCPEndpoint) DialConnection(ctx context.Context, timeout time.Duration) (TCPConnectionHandle, error) {
	if endpoint == nil || ctx == nil || timeout <= 0 {
		return TCPConnectionHandle{}, invalidEndpointConfig()
	}
	if endpoint.eventSinkCallbackActive() {
		return TCPConnectionHandle{}, eventSinkReentryError()
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := dialCtx.Err(); err != nil {
		return TCPConnectionHandle{}, err
	}
	dial, err := endpoint.reserveDial()
	if err != nil {
		return TCPConnectionHandle{}, err
	}
	defer endpoint.finishDial(dial)

	var dialer net.Dialer
	conn, err := dialer.DialContext(dialCtx, "tcp", endpoint.remoteEndpoint)
	if err != nil {
		if ctxErr := dialCtx.Err(); ctxErr != nil {
			return TCPConnectionHandle{}, ctxErr
		}
		var dialErr *net.OpError
		if errors.As(err, &dialErr) {
			return TCPConnectionHandle{}, dialErr.Err
		}
		return TCPConnectionHandle{}, err
	}
	if err := dialCtx.Err(); err != nil {
		_ = conn.Close()
		return TCPConnectionHandle{}, err
	}

	handle, err := endpoint.openConnection(conn, dial)
	if err != nil {
		_ = conn.Close()
		return TCPConnectionHandle{}, err
	}
	return handle, nil
}

type tcpDialReservation struct {
	consumed bool
}

func (endpoint *TCPEndpoint) connectionAdmissionLocked() error {
	if endpoint.closed {
		return invalidEndpointConfig()
	}
	if endpoint.reconnectRequired && !endpoint.reconnectReady {
		return protocolError(ErrorInvalidRequest, 0, 0, "reconnect_backoff", -1)
	}
	return nil
}

func (endpoint *TCPEndpoint) hasConnectionSlotLocked() bool {
	return endpoint.pool.ActiveConnections()+endpoint.pendingDials < endpoint.config.PoolLimits.MaxConnections
}

func noTCPConnectionSlot() error {
	return protocolError(ErrorInvalidRange, 0, 0, "connections", -1)
}

func (endpoint *TCPEndpoint) reserveDial() (*tcpDialReservation, error) {
	endpoint.mu.Lock()
	defer endpoint.mu.Unlock()
	if err := endpoint.connectionAdmissionLocked(); err != nil {
		return nil, err
	}
	if !endpoint.hasConnectionSlotLocked() {
		return nil, noTCPConnectionSlot()
	}
	claimed, err := endpoint.claimConfiguredRemote()
	if err != nil {
		return nil, err
	}
	if claimed {
		endpoint.provisionalRemote = true
	}
	endpoint.pendingDials++
	return new(tcpDialReservation), nil
}

func (endpoint *TCPEndpoint) finishDial(dial *tcpDialReservation) {
	endpoint.mu.Lock()
	defer endpoint.mu.Unlock()
	if !dial.consumed {
		endpoint.pendingDials--
	}
	if endpoint.pendingDials == 0 && endpoint.provisionalRemote {
		endpoint.releaseRemoteClaim()
		endpoint.provisionalRemote = false
	}
}
