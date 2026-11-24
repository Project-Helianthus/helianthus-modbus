package modbus

import (
	"context"
	"errors"
)

// Write sends one endpoint-owned dispatch using the caller context and immutable deadlines. It
// records transmission certainty, returns required owner transitions on failure, and rejects
// stale or reused dispatches.
func (endpoint *TCPEndpoint) Write(
	ctx context.Context,
	dispatch TCPDispatch,
) (OwnerTransition, error) {
	return endpoint.writePrepared(ctx, dispatch)
}

func retryableTransportFailure(err error) bool {
	if err == nil ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var writeErr *TransportWriteError
	return errors.As(err, &writeErr) &&
		writeErr.Result != TransmitComplete
}

func fullTransmitAbandonment(err error) bool {
	if err == nil {
		return false
	}
	var writeErr *TransportWriteError
	if !errors.As(err, &writeErr) ||
		(writeErr.Result != TransmitComplete &&
			writeErr.Result != TransmitCancellationRace) {
		return false
	}
	if errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var protocolErr *ProtocolError
	return errors.As(err, &protocolErr) &&
		protocolErr.Field == "operation_deadline"
}

func (endpoint *TCPEndpoint) markReconnectRequired() {
	if endpoint == nil {
		return
	}
	endpoint.mu.Lock()
	if !endpoint.closed {
		endpoint.reconnectRequired = true
		endpoint.reconnectReady = false
	}
	endpoint.mu.Unlock()
}

func (endpoint *TCPEndpoint) dispatchLocked(
	dispatch TCPDispatch,
) (*endpointRequest, *endpointConnection, bool) {
	if dispatch.endpoint != endpoint ||
		dispatch.dispatchID == 0 ||
		dispatch.requestID == 0 {
		return nil, nil, false
	}
	request := endpoint.requests[dispatch.requestID]
	if request == nil ||
		request.phase != endpointRequestDispatched ||
		request.dispatchID != dispatch.dispatchID {
		return nil, nil, false
	}
	connection := endpoint.connections[request.connectionID]
	if connection == nil ||
		connection.handle.generation != request.transportGeneration {
		return nil, nil, false
	}
	return request, connection, true
}

func deviceIDSegmentsWithinLimits(
	segments []DeviceIDSegment,
	limits DeviceIDLimits,
) bool {
	if len(segments) == 0 || len(segments) > limits.MaxSegments {
		return false
	}
	objects := 0
	valueBytes := 0
	for _, segment := range segments {
		for _, object := range segment.Objects() {
			objects++
			if objects > limits.MaxObjects ||
				len(object.Value) > limits.MaxValueBytes-valueBytes {
				return false
			}
			valueBytes += len(object.Value)
		}
	}
	return true
}

func (endpoint *TCPEndpoint) requeueDeviceIDContinuation(
	request *endpointRequest,
	next DeviceIDRequest,
) error {
	endpoint.scheduleMu.Lock()
	defer endpoint.scheduleMu.Unlock()
	if err := endpoint.scheduler.Complete(
		request.handle.requestID,
	); err != nil {
		return err
	}
	if err := endpoint.scheduler.Enqueue(ScheduledRequest{
		RequestID: request.handle.requestID,
		Key: AdmissionKey{
			AuthorizationScope: request.authorizationScope,
			UnitID:             request.unitID,
		},
		DeadlineOffset: int64(request.operationDeadline),
	}); err != nil {
		return err
	}
	endpoint.mu.Lock()
	if endpoint.requests[request.handle.requestID] != request ||
		endpoint.connections[request.connectionID] == nil {
		endpoint.mu.Unlock()
		endpoint.scheduler.CancelQueued(request.handle.requestID)
		return context.Canceled
	}
	delete(endpoint.physical, endpointPhysicalKey{
		connectionID:      request.connectionID,
		physicalRequestID: request.physicalRequestID,
	})
	request.deviceID = next
	request.phase = endpointRequestQueued
	request.dispatchID = 0
	request.physicalRequestID = 0
	request.transactionID = 0
	request.responseDeadline = 0
	endpoint.mu.Unlock()
	return nil
}

func (endpoint *TCPEndpoint) acceptDeviceIDResponse(
	request *endpointRequest,
	response WireResponse,
) (*TCPDeviceIDCompletion, bool, error) {
	endpoint.mu.Lock()
	current := endpoint.requests[request.handle.requestID]
	endpoint.mu.Unlock()
	if current != request {
		return nil, false, context.Canceled
	}
	if request.deviceIDDecoding == DeviceIDDecodingTolerant {
		return endpoint.acceptTolerantDeviceIDResponse(request, response)
	}
	segment, ok := response.DeviceIDSegment()
	if !ok {
		return nil, false, protocolError(
			ErrorInvalidRequest,
			FunctionEncapsulatedInterface,
			0,
			"device_id_segment",
			-1,
		)
	}
	request.deviceIDSegments = append(
		request.deviceIDSegments,
		segment,
	)
	if !deviceIDSegmentsWithinLimits(
		request.deviceIDSegments,
		request.deviceIDLimits,
	) {
		return nil, false, protocolError(
			ErrorInvalidRange,
			FunctionEncapsulatedInterface,
			0,
			"aggregate_limit",
			-1,
		)
	}
	if segment.MoreFollows() {
		next, err := NextDeviceIDRequest(segment)
		if err != nil {
			return nil, false, err
		}
		if err := endpoint.requeueDeviceIDContinuation(
			request,
			next,
		); err != nil {
			return nil, false, err
		}
		return nil, true, nil
	}

	var result DeviceIDResult
	var err error
	if request.deviceIDInitial.Access() == DeviceIDIndividual {
		result = DeviceIDResult{
			Conformity: segment.Conformity(),
			Objects:    segment.Objects(),
			Segments:   append([]DeviceIDSegment(nil), segment),
		}
	} else if request.deviceIDInitial.extended {
		result, err = AggregateExtendedDeviceIDStream(
			request.deviceIDInitial,
			request.deviceIDSegments,
			request.deviceIDLimits,
		)
	} else {
		result, err = AggregateDeviceID(
			request.deviceIDInitial,
			request.deviceIDSegments,
			request.deviceIDLimits,
		)
	}
	if err != nil {
		return nil, false, err
	}
	if err := endpoint.failRequest(request); err != nil {
		return nil, false, err
	}
	return &TCPDeviceIDCompletion{
		RequestID: request.handle.requestID,
		Result:    result,
	}, false, nil
}

// acceptTolerantDeviceIDResponse folds one tolerant page into the request's
// traversal. It requeues the continuation while the traversal expects one
// and otherwise publishes the traversal, complete or stopped at a bound.
func (endpoint *TCPEndpoint) acceptTolerantDeviceIDResponse(
	request *endpointRequest,
	response WireResponse,
) (*TCPDeviceIDCompletion, bool, error) {
	page, ok := response.DeviceIDPage()
	if !ok {
		return nil, false, protocolError(
			ErrorInvalidRequest,
			FunctionEncapsulatedInterface,
			0,
			"device_id_page",
			-1,
		)
	}
	if request.deviceIDTraversal == nil {
		traversal, err := newDeviceIDTolerantTraversal(
			request.deviceIDInitial,
			request.deviceIDLimits,
		)
		if err != nil {
			return nil, false, err
		}
		request.deviceIDTraversal = traversal
	}
	traversal := request.deviceIDTraversal
	if err := traversal.add(page); err != nil {
		return nil, false, err
	}
	if !traversal.closed {
		if err := endpoint.requeueDeviceIDContinuation(
			request,
			traversal.expected,
		); err != nil {
			return nil, false, err
		}
		return nil, true, nil
	}
	result, err := traversal.finish()
	if err != nil {
		return nil, false, err
	}
	if err := endpoint.failRequest(request); err != nil {
		return nil, false, err
	}
	return &TCPDeviceIDCompletion{
		RequestID: request.handle.requestID,
		Decoding:  DeviceIDDecodingTolerant,
		Tolerant:  result,
	}, false, nil
}

// Read consumes one socket chunk, correlates frames, and replays exact views.
