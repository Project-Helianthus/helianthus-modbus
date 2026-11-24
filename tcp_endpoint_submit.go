package modbus

import (
	"context"
	"errors"
)

func (endpoint *TCPEndpoint) writePrepared(
	ctx context.Context,
	dispatch TCPDispatch,
) (OwnerTransition, error) {
	if endpoint == nil || ctx == nil {
		return OwnerTransition{}, invalidEndpointConfig()
	}
	if endpoint.eventSinkCallbackActive() {
		return OwnerTransition{}, eventSinkReentryError()
	}
	if !endpoint.timelineAvailable() {
		endpoint.disable("event_sequence_exhausted")
		return OwnerTransition{}, invalidEndpointConfig()
	}
	request, connection, writeContext, writeCancel, err := endpoint.claimPreparedWrite(ctx, dispatch)
	if err != nil {
		return OwnerTransition{}, err
	}
	defer func() {
		writeCancel()
		close(request.writeDone)
	}()
	return endpoint.runPreparedWrite(writeContext, request, connection)
}

func (endpoint *TCPEndpoint) claimPreparedWrite(
	ctx context.Context,
	dispatch TCPDispatch,
) (*endpointRequest, *endpointConnection, context.Context, context.CancelFunc, error) {
	endpoint.mu.Lock()
	request, _, ok := endpoint.dispatchLocked(dispatch)
	if !ok {
		endpoint.mu.Unlock()
		return nil, nil, nil, nil, protocolError(ErrorInvalidRequest, 0, 0, "tcp_dispatch", -1)
	}
	if err := endpoint.holdReadForWriteLocked(ctx, request); err != nil {
		return nil, nil, nil, nil, err
	}
	request, connection, ok := endpoint.dispatchLocked(dispatch)
	if !ok {
		endpoint.mu.Unlock()
		return nil, nil, nil, nil, protocolError(ErrorInvalidRequest, 0, 0, "tcp_dispatch", -1)
	}
	writeContext, writeCancel := context.WithCancel(ctx)
	request.phase = endpointRequestWriting
	request.writeCancel = writeCancel
	request.writeDone = make(chan struct{})
	endpoint.mu.Unlock()
	return request, connection, writeContext, writeCancel, nil
}

func (endpoint *TCPEndpoint) holdReadForWriteLocked(ctx context.Context, request *endpointRequest) error {
	if len(request.registerWrite) > 0 {
		return nil
	}
	if err := endpoint.waitIdleWriteLocked(ctx); err != nil {
		endpoint.removeRequestLocked(request.handle.requestID)
		endpoint.mu.Unlock()
		_ = endpoint.failRequest(request)
		setTCPRequestLifecycle(request.handle, tcpRequestTerminal)
		return err
	}
	return nil
}

func (endpoint *TCPEndpoint) runPreparedWrite(
	ctx context.Context,
	request *endpointRequest,
	connection *endpointConnection,
) (OwnerTransition, error) {
	owner := connection.lease.ownerForEndpoint()
	if owner == nil {
		_ = endpoint.failRequest(request)
		endpoint.finishRequestRetryable(request.handle.requestID, true)
		return OwnerTransition{}, invalidConnectionHandle()
	}
	reservation, err := reservePreparedRequest(owner, request)
	if err != nil {
		return endpoint.failPreparedReserve(connection, owner, request, err)
	}
	if err := endpoint.bindPreparedReservation(owner, request, reservation); err != nil {
		return OwnerTransition{}, err
	}
	writeFields, err := endpoint.publishPreparedWrite(owner, request, reservation)
	if err != nil {
		return OwnerTransition{}, err
	}
	transition, err := invokePreparedWrite(ctx, connection, request, reservation, writeFields)
	return endpoint.completePreparedWrite(connection, owner, request, reservation, transition, err)
}

func reservePreparedRequest(owner *TCPConnectionOwner, request *endpointRequest) (TCPReservation, error) {
	if len(request.registerWrite) > 0 {
		return owner.reserveRegisterWriteUntil(request.unitID, request.registerWrite, request.operationDeadline)
	}
	if request.isDeviceID() {
		return owner.reserveDeviceIDUntil(request.unitID, request.deviceID, request.deviceIDDecoding, request.operationDeadline)
	}
	return owner.reserveReadUntil(request.unitID, request.group.PhysicalRequest(), request.operationDeadline)
}

func (endpoint *TCPEndpoint) failPreparedReserve(
	connection *endpointConnection,
	owner *TCPConnectionOwner,
	request *endpointRequest,
	err error,
) (OwnerTransition, error) {
	_ = endpoint.failRequest(request)
	if owner.Closed() {
		transition, closeErr := connection.transport.closeTerminal()
		endpoint.finishRequestRetryable(request.handle.requestID, true)
		endpoint.dropConnection(request.connectionID)
		return transition, errors.Join(err, closeErr)
	}
	endpoint.finishRequestRetryable(request.handle.requestID, false)
	return OwnerTransition{}, err
}

func (endpoint *TCPEndpoint) bindPreparedReservation(
	owner *TCPConnectionOwner,
	request *endpointRequest,
	reservation TCPReservation,
) error {
	if request.group == nil {
		return nil
	}
	if err := request.group.BindReservation(reservation); err != nil {
		_ = owner.CancelBeforeWrite(reservation)
		_ = endpoint.failRequest(request)
		endpoint.finishRequestRetryable(request.handle.requestID, false)
		return err
	}
	return nil
}

func (endpoint *TCPEndpoint) publishPreparedWrite(
	owner *TCPConnectionOwner,
	request *endpointRequest,
	reservation TCPReservation,
) (tcpEventFields, error) {
	endpoint.mu.Lock()
	current := endpoint.requests[request.handle.requestID]
	if current != request {
		endpoint.mu.Unlock()
		_ = owner.CancelBeforeWrite(reservation)
		_ = endpoint.failRequest(request)
		return tcpEventFields{}, protocolError(ErrorInvalidRequest, 0, 0, "tcp_request_state", -1)
	}
	request.physicalRequestID = reservation.PhysicalRequestID()
	request.transactionID = reservation.TransactionID()
	endpoint.physical[endpointPhysicalKey{
		connectionID:      request.connectionID,
		physicalRequestID: request.physicalRequestID,
	}] = request.handle.requestID
	writeFields := endpoint.requestEventFieldsLocked(request)
	endpoint.mu.Unlock()
	return writeFields, nil
}

func invokePreparedWrite(
	ctx context.Context,
	connection *endpointConnection,
	request *endpointRequest,
	reservation TCPReservation,
	writeFields tcpEventFields,
) (OwnerTransition, error) {
	if len(request.registerWrite) > 0 || request.isDeviceID() {
		return connection.transport.writeReservationUntil(ctx, reservation, request.operationDeadline, request.handle.requestID)
	}
	return connection.transport.writeCoalescedUntil(ctx, request.group, request.operationDeadline, writeFields)
}

func (endpoint *TCPEndpoint) completePreparedWrite(
	connection *endpointConnection,
	owner *TCPConnectionOwner,
	request *endpointRequest,
	reservation TCPReservation,
	transition OwnerTransition,
	err error,
) (OwnerTransition, error) {
	if !endpoint.timelineAvailable() {
		endpoint.disable("event_sequence_exhausted")
		return transition, errors.Join(err, eventSequenceError())
	}
	if endpoint.afterWrite != nil {
		endpoint.afterWrite()
	}
	endpoint.mu.Lock()
	current := endpoint.requests[request.handle.requestID]
	if current != request {
		endpoint.mu.Unlock()
		if transition.CloseConnection() {
			endpoint.setRequestRetryState(request.handle, tcpRequestTerminal, true)
			endpoint.dropConnection(request.connectionID)
		}
		return transition, err
	}
	if err != nil {
		return endpoint.abandonPreparedWrite(request, transition, err)
	}
	return endpoint.acceptPreparedWrite(connection, owner, request, reservation, transition)
}

func (endpoint *TCPEndpoint) abandonPreparedWrite(
	request *endpointRequest,
	transition OwnerTransition,
	err error,
) (OwnerTransition, error) {
	abandonedAfterWrite := fullTransmitAbandonment(err)
	abandonmentFields := endpoint.requestEventFieldsLocked(request)
	if abandonedAfterWrite && request.physicalRequestID != 0 {
		endpoint.retiredPhysical[endpointPhysicalKey{
			connectionID:      request.connectionID,
			physicalRequestID: request.physicalRequestID,
		}] = abandonmentFields
	}
	endpoint.removeRequestLocked(request.handle.requestID)
	endpoint.mu.Unlock()
	err = errors.Join(err, endpoint.failRequest(request))
	if retryableTransportFailure(err) && endpoint.config.Clock.Now() < request.operationDeadline {
		endpoint.setRequestRetryState(request.handle, tcpRequestRetryable, transition.CloseConnection())
	} else {
		endpoint.setRequestRetryState(request.handle, tcpRequestTerminal, transition.CloseConnection())
	}
	if abandonedAfterWrite {
		abandonmentFields.Detail = "tcp_response_wait_tombstone"
		endpoint.timeline.record(TCPEventQuarantineTransition, abandonmentFields)
	}
	if transition.CloseConnection() {
		endpoint.dropConnection(request.connectionID)
	}
	return transition, err
}

func (endpoint *TCPEndpoint) acceptPreparedWrite(
	connection *endpointConnection,
	owner *TCPConnectionOwner,
	request *endpointRequest,
	reservation TCPReservation,
	transition OwnerTransition,
) (OwnerTransition, error) {
	responseDeadline, ok := owner.responseDeadline(reservation)
	if !ok {
		endpoint.removeRequestLocked(request.handle.requestID)
		endpoint.mu.Unlock()
		_ = endpoint.failRequest(request)
		closeTransition, closeErr := connection.transport.closeTerminal()
		transition = mergeOwnerTransitions(transition, closeTransition)
		endpoint.dropConnection(request.connectionID)
		return transition, errors.Join(protocolError(ErrorInvalidRequest, 0, 0, "response_deadline", -1), closeErr)
	}
	request.responseDeadline = responseDeadline
	request.phase = endpointRequestWaiting
	request.writeCancel = nil
	endpoint.mu.Unlock()
	connection.transport.requestEarlierReadDeadline(responseDeadline)
	return transition, nil
}
