package modbus

import (
	"context"
	"errors"
	"math"
	"sync"
	"time"
)

func (endpoint *TCPEndpoint) exchangeReady() *sync.Cond {
	endpoint.exchangeOnce.Do(func() {
		endpoint.exchangeCond = sync.NewCond(&endpoint.mu)
	})
	return endpoint.exchangeCond
}

func (endpoint *TCPEndpoint) finishReconnectLocked() bool {
	reconnected := endpoint.reconnectRequired
	if endpoint.reconnectRequired {
		endpoint.reconnectRequired = false
		endpoint.reconnectReady = false
		endpoint.writeRecovery = false
	}
	return reconnected
}

func (endpoint *TCPEndpoint) deleteRequestLocked(requestID uint64) {
	request := endpoint.requests[requestID]
	if request == nil {
		return
	}
	delete(endpoint.requests, requestID)
	endpoint.timeline.forgetEnqueue(requestID)
	if request.physicalRequestID != 0 {
		delete(endpoint.physical, endpointPhysicalKey{
			connectionID:      request.connectionID,
			physicalRequestID: request.physicalRequestID,
		})
	}
	if endpoint.exchangeCond != nil {
		endpoint.exchangeCond.Broadcast()
	}
}

func (endpoint *TCPEndpoint) readAwaitingReplyLocked() bool {
	for _, request := range endpoint.requests {
		if len(request.registerWrite) > 0 {
			continue
		}
		if request.phase == endpointRequestWriting || request.phase == endpointRequestWaiting {
			return true
		}
	}
	return false
}

func (endpoint *TCPEndpoint) beginRegisterWrite(ctx context.Context) error {
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			endpoint.mu.Lock()
			if endpoint.exchangeCond != nil {
				endpoint.exchangeCond.Broadcast()
			}
			endpoint.mu.Unlock()
		case <-stop:
		}
	}()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		endpoint.scheduleMu.Lock()
		endpoint.mu.Lock()
		cond := endpoint.exchangeReady()
		if endpoint.closed || endpoint.writeRecovery {
			endpoint.mu.Unlock()
			endpoint.scheduleMu.Unlock()
			return registerWriteGeneration()
		}
		if !endpoint.registerWriteActive && !endpoint.readAwaitingReplyLocked() {
			endpoint.registerWriteActive = true
			endpoint.mu.Unlock()
			endpoint.scheduleMu.Unlock()
			return nil
		}
		endpoint.mu.Unlock()
		endpoint.scheduleMu.Unlock()
		endpoint.mu.Lock()
		if ctx.Err() == nil && (endpoint.registerWriteActive || endpoint.readAwaitingReplyLocked() || endpoint.writeRecovery) {
			cond.Wait()
		}
		endpoint.mu.Unlock()
	}
}

func (endpoint *TCPEndpoint) endRegisterWrite() {
	endpoint.mu.Lock()
	endpoint.registerWriteActive = false
	if endpoint.exchangeCond != nil {
		endpoint.exchangeCond.Broadcast()
	}
	endpoint.mu.Unlock()
}

func (endpoint *TCPEndpoint) retireRegisterWrite(connectionID uint64) {
	endpoint.mu.Lock()
	endpoint.registerWriteActive = false
	endpoint.writeRecovery = true
	connection := endpoint.connections[connectionID]
	if endpoint.exchangeCond != nil {
		endpoint.exchangeCond.Broadcast()
	}
	endpoint.mu.Unlock()
	endpoint.markReconnectRequired()
	if connection != nil && connection.transport != nil {
		_, _ = connection.transport.closeTerminal()
	}
	endpoint.dropConnection(connectionID)
}

func (endpoint *TCPEndpoint) waitIdleWriteLocked(ctx context.Context) error {
	if !endpoint.registerWriteActive && !endpoint.writeRecovery {
		return nil
	}
	if endpoint.writeRecovery {
		return registerWriteGeneration()
	}
	cond := endpoint.exchangeReady()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			endpoint.mu.Lock()
			cond.Broadcast()
			endpoint.mu.Unlock()
		case <-stop:
		}
	}()
	for endpoint.registerWriteActive && !endpoint.writeRecovery {
		if err := ctx.Err(); err != nil {
			return err
		}
		cond.Wait()
	}
	if endpoint.writeRecovery {
		return registerWriteGeneration()
	}
	return ctx.Err()
}

func (endpoint *TCPEndpoint) operationDeadline(now time.Duration) (time.Duration, bool) {
	limit := endpoint.config.MaxResponseDeadline
	if now < 0 || limit <= 0 || limit > time.Duration(math.MaxInt64)-now {
		return 0, false
	}
	return now + limit, true
}

func (endpoint *TCPEndpoint) snapshotRegisterWrite(connection TCPConnectionHandle) (string, uint64, bool) {
	endpoint.mu.Lock()
	defer endpoint.mu.Unlock()
	if _, ok := endpoint.connectionLocked(connection); !ok || endpoint.closed || endpoint.writeRecovery {
		return "", 0, false
	}
	return endpoint.config.Endpoint, connection.generation, true
}

func (endpoint *TCPEndpoint) stageRegisterWrite(
	connection TCPConnectionHandle,
	generation uint64,
	unit byte,
	pdu []byte,
) (TCPDispatch, error) {
	deadline, ok := endpoint.operationDeadline(endpoint.config.Clock.Now())
	if !ok {
		return TCPDispatch{}, protocolError(ErrorInvalidRequest, 0, 0, "operation_deadline", -1)
	}
	endpoint.mu.Lock()
	defer endpoint.mu.Unlock()
	conn, found := endpoint.connectionLocked(connection)
	if !found || conn.handle.generation != generation || endpoint.writeRecovery {
		return TCPDispatch{}, invalidConnectionHandle()
	}
	if endpoint.nextRequestID == 0 || endpoint.nextDispatchID == 0 {
		return TCPDispatch{}, protocolError(ErrorInvalidRange, 0, 0, "request_identity", -1)
	}
	requestID := endpoint.nextRequestID
	endpoint.nextRequestID++
	dispatchID := endpoint.nextDispatchID
	endpoint.nextDispatchID++
	endpoint.requests[requestID] = &endpointRequest{
		handle: TCPRequestHandle{
			endpoint:       endpoint,
			requestID:      requestID,
			deadlineOffset: deadline,
		},
		connectionID:        conn.handle.connectionID,
		transportGeneration: conn.handle.generation,
		unitID:              unit,
		operationDeadline:   deadline,
		phase:               endpointRequestDispatched,
		dispatchID:          dispatchID,
		registerWrite:       append([]byte(nil), pdu...),
	}
	return TCPDispatch{endpoint: endpoint, dispatchID: dispatchID, requestID: requestID}, nil
}

func (endpoint *TCPEndpoint) readRegisterWrite(
	ctx context.Context,
	connection TCPConnectionHandle,
	requestPDU []byte,
) ([]byte, error) {
	function := FunctionCode(requestPDU[0])
	for {
		if err := ctx.Err(); err != nil {
			return nil, registerWriteReadError(err)
		}
		// One socket read can stop inside an ADU. The decoder keeps that
		// fragment and the batch is empty, so read again under the same deadline.
		batch, err := endpoint.Read(ctx, connection)
		for _, response := range batch.Responses {
			reply, replyErr := registerWriteResponsePDU(function, requestPDU, response)
			if replyErr != nil || reply != nil {
				return reply, replyErr
			}
		}
		if err != nil {
			return nil, registerWriteReadError(err)
		}
	}
}

func registerWriteResponsePDU(function FunctionCode, requestPDU []byte, response WireResponse) ([]byte, error) {
	raw := response.Bytes()
	if len(raw) < 8 {
		return nil, nil
	}
	pdu := raw[7:]
	if len(pdu) >= 2 && pdu[0] == byte(function)|0x80 && response.Outcome() == WireProtocolException {
		protocolErr := protocolError(ErrorExceptionResponse, function, FunctionCode(pdu[0]), "exception_code", 1)
		protocolErr.ExceptionCode = pdu[1]
		return nil, protocolErr
	}
	if response.Outcome() == WireSuccessfulData && bytesEqual(pdu, expectedWriteEcho(requestPDU)) {
		return append([]byte(nil), pdu...), nil
	}
	return nil, nil
}

func registerWriteReadError(err error) error {
	var protocolErr *ProtocolError
	if errors.As(err, &protocolErr) && protocolErr.Kind == ErrorExceptionResponse {
		return err
	}
	return errRegisterWriteIndeterminate
}
