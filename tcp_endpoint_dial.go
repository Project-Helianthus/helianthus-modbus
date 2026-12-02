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
	endpoint.mu.Lock()
	closed := endpoint.closed
	endpoint.mu.Unlock()
	if closed {
		return TCPConnectionHandle{}, invalidEndpointConfig()
	}

	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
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

	handle, err := endpoint.OpenConnection(conn)
	if err != nil {
		_ = conn.Close()
		return TCPConnectionHandle{}, err
	}
	return handle, nil
}
