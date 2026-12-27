package modbus

import (
	"context"
	"encoding/hex"
	"errors"
	"math"
	"time"
)

// TransactionDisposition is the state that a received transaction identifier
// had on its connection when the transport examined the frame. It never binds
// the frame to a request, and a later change does not alter it.
type TransactionDisposition string

const (
	// TransactionActive names a request in flight whose write was invoked and whose reply is awaited.
	TransactionActive TransactionDisposition = "active"
	// TransactionAbandoned names a request given up after its write, whose record is still held.
	TransactionAbandoned TransactionDisposition = "abandoned"
	// TransactionRetired names a request that was completed or ended with its connection.
	TransactionRetired TransactionDisposition = "retired"
	// TransactionStaleGeneration marks a frame of another generation; its identifier is not looked up.
	TransactionStaleGeneration TransactionDisposition = "stale_generation"
	// TransactionUnknown means that this generation has no record of a sent request.
	TransactionUnknown TransactionDisposition = "unknown"
)

// transactionSet holds one bit for each transaction identifier.
type transactionSet [1 << 16 / 64]uint64

// retireTransaction ends an in-flight request. The identifier of a request that
// was never written is not recorded.
func (owner *TCPConnectionOwner) retireTransaction(request *ownedRequest) {
	delete(owner.inFlight, request.transactionID)
	if request.state != requestReserved {
		owner.recordRetired(request.transactionID)
	}
}

func (owner *TCPConnectionOwner) recordRetired(transactionID uint16) {
	if owner.retiredTransactions == nil {
		owner.retiredTransactions = new(transactionSet)
	}
	owner.retiredTransactions[transactionID/64] |= 1 << (transactionID % 64)
}

// discardTombstones drops the abandoned requests of a connection that ends.
// Their identifiers stay recorded as retired for a frame that was already read.
func (owner *TCPConnectionOwner) discardTombstones() {
	for transactionID := range owner.tombstones {
		owner.recordRetired(transactionID)
	}
	if owner.closingTombstone != nil {
		owner.recordRetired(owner.closingTombstone.transactionID)
	}
	owner.tombstones = make(map[uint16]ownedRequest)
	owner.closingTombstone = nil
}

// terminalFrameError ends a connection whose wire response identifiers are used
// up. It carries the examined frame to the one read that received it.
type terminalFrameError struct {
	error
	frame WireResponse
}

func (err *terminalFrameError) Unwrap() error { return err.error }

// appendTerminalFrame adds the frame that ended this read. The transport ends on
// that error without returning the frame.
func appendTerminalFrame(responses []WireResponse, readErr error) []WireResponse {
	var terminal *terminalFrameError
	if errors.As(readErr, &terminal) {
		responses = append(responses, terminal.frame)
	}
	return responses
}

func (owner *TCPConnectionOwner) describeTransaction(
	provenance *DiagnosticFrameProvenance,
	adu TCPADU,
) {
	if len(adu.raw) == 0 {
		return
	}
	provenance.TransactionID = adu.transactionID
	provenance.TransactionIDPresent = true
	if provenance.ReceivedTransportGeneration != owner.generation {
		provenance.TransactionDisposition = TransactionStaleGeneration
		return
	}
	disposition, request := owner.recordedTransaction(adu.transactionID)
	provenance.TransactionDisposition = disposition
	if request != nil {
		provenance.RequestedUnitID = request.unitID
		provenance.RequestedFunction = request.function
	}
}

func (owner *TCPConnectionOwner) recordedTransaction(
	transactionID uint16,
) (TransactionDisposition, *ownedRequest) {
	request := owner.inFlight[transactionID]
	if request != nil && request.state != requestReserved {
		if owner.closed {
			return TransactionRetired, request
		}
		return TransactionActive, request
	}
	if tombstone, ok := owner.tombstones[transactionID]; ok {
		return TransactionAbandoned, &tombstone
	}
	closing := owner.closingTombstone
	if closing != nil && closing.transactionID == transactionID {
		return TransactionAbandoned, closing
	}
	retired := owner.retiredTransactions
	if retired != nil && retired[transactionID/64]&(1<<(transactionID%64)) != 0 {
		return TransactionRetired, nil
	}
	return TransactionUnknown, nil
}

// Read receives and correlates frames for one live connection under bounded deadlines.
// Successful views and frame evidence may accompany an error; callers must retain those partial
// results. Event-sink reentry and invalid handles are rejected.
func (endpoint *TCPEndpoint) Read(
	ctx context.Context,
	handle TCPConnectionHandle,
) (TCPReadBatch, error) {
	if endpoint == nil || ctx == nil {
		return TCPReadBatch{}, invalidEndpointConfig()
	}
	if endpoint.eventSinkCallbackActive() {
		return TCPReadBatch{}, eventSinkReentryError()
	}
	if !endpoint.timelineAvailable() {
		endpoint.disable("event_sequence_exhausted")
		return TCPReadBatch{}, invalidEndpointConfig()
	}
	endpoint.mu.Lock()
	connection, ok := endpoint.connectionLocked(handle)
	if !ok {
		endpoint.mu.Unlock()
		return TCPReadBatch{}, invalidConnectionHandle()
	}
	owner := connection.lease.ownerForEndpoint()
	now := endpoint.config.Clock.Now()
	endpoint.mu.Unlock()
	abandonedBeforeRead, preTransition, preErr :=
		owner.abandonExpired(now)
	var expirationErr error
	for _, reservation := range abandonedBeforeRead {
		if request := endpoint.requestForPhysical(
			handle.connectionID,
			reservation.PhysicalRequestID(),
		); request != nil {
			endpoint.timeline.record(
				TCPEventResponseTimerFire,
				endpoint.requestEventFields(request),
			)
		}
		expirationErr = errors.Join(
			expirationErr,
			endpoint.failPhysical(
				handle.connectionID,
				reservation.PhysicalRequestID(),
				TCPEventQuarantineTransition,
			),
		)
	}
	if preTransition.CloseConnection() {
		_, closeErr := connection.transport.closeTerminal()
		endpoint.dropConnection(handle.connectionID)
		return TCPReadBatch{}, errors.Join(
			preErr,
			expirationErr,
			closeErr,
		)
	}
	endpoint.mu.Lock()
	deadline, ok := endpoint.earliestWaitingDeadlineLocked(
		handle.connectionID,
	)
	endpoint.mu.Unlock()
	if !ok {
		if owner.hasTombstones() {
			if endpoint.config.MaxResponseDeadline >
				time.Duration(math.MaxInt64)-now {
				return TCPReadBatch{}, protocolError(
					ErrorInvalidRange,
					0,
					0,
					"operation_deadline",
					-1,
				)
			}
			deadline = now + endpoint.config.MaxResponseDeadline
		} else if len(abandonedBeforeRead) > 0 {
			return TCPReadBatch{}, errors.Join(
				context.DeadlineExceeded,
				preErr,
				expirationErr,
			)
		} else {
			return TCPReadBatch{}, protocolError(
				ErrorInvalidRequest,
				0,
				0,
				"response_wait",
				-1,
			)
		}
	}
	var responses []WireResponse
	var transition OwnerTransition
	var abandoned []TCPReservation
	var readErr error
	var rearmErr error
	for {
		currentResponses, currentTransition, currentAbandoned, currentErr :=
			connection.transport.readResponsesUntil(ctx, deadline)
		responses = appendTerminalFrame(append(responses, currentResponses...), currentErr)
		transition = mergeOwnerTransitions(transition, currentTransition)
		if !errors.Is(currentErr, errReadDeadlineRearmed) {
			abandoned = append(abandoned, currentAbandoned...)
			readErr = errors.Join(rearmErr, currentErr)
			break
		}
		for _, reservation := range currentAbandoned {
			rearmErr = errors.Join(
				rearmErr,
				endpoint.failPhysical(
					handle.connectionID,
					reservation.PhysicalRequestID(),
					TCPEventQuarantineTransition,
				),
			)
		}
		if len(currentAbandoned) > 0 {
			readErr = errors.Join(rearmErr, context.DeadlineExceeded)
			break
		}
		endpoint.mu.Lock()
		deadline, ok = endpoint.earliestWaitingDeadlineLocked(
			handle.connectionID,
		)
		endpoint.mu.Unlock()
		if !ok {
			now = endpoint.config.Clock.Now()
			if owner.hasTombstones() &&
				endpoint.config.MaxResponseDeadline <=
					time.Duration(math.MaxInt64)-now {
				deadline = now + endpoint.config.MaxResponseDeadline
				continue
			}
			readErr = errors.Join(rearmErr, context.DeadlineExceeded)
			break
		}
	}
	if !endpoint.timelineAvailable() {
		endpoint.disable("event_sequence_exhausted")
		return TCPReadBatch{}, errors.Join(readErr, eventSequenceError())
	}
	batch := TCPReadBatch{
		Responses: append([]WireResponse(nil), responses...),
	}
	var replayErr error
	for _, reservation := range abandoned {
		replayErr = errors.Join(
			replayErr,
			endpoint.failPhysical(
				handle.connectionID,
				reservation.PhysicalRequestID(),
				TCPEventQuarantineTransition,
			),
		)
	}
	for _, response := range responses {
		provenance := response.Provenance()
		diagnostic := response.DiagnosticProvenance()
		unitID := provenance.UnitID
		receivedFunction := provenance.ReceivedFunction
		if response.DiagnosticFrameID() != 0 {
			unitID = diagnostic.UnitID
			receivedFunction = diagnostic.ReceivedFunction
		}
		request := endpoint.requestForPhysical(
			handle.connectionID,
			response.PhysicalRequestID(),
		)
		retiredResponse := false
		fields := tcpEventFields{
			ConnectionID:        handle.connectionID,
			TransportGeneration: handle.generation,
			PhysicalRequestID:   response.PhysicalRequestID(),
			UnitID:              unitID,
			WireResponseID:      response.WireResponseID(),
			DiagnosticFrameID:   response.DiagnosticFrameID(),
			TransactionID:       diagnostic.TransactionID,
			RequestedFunction:   provenance.RequestedFunction,
			ReceivedFunction:    receivedFunction,
			LogicalTable:        provenance.Table,
			PhysicalOffset:      provenance.Offset,
			PhysicalQuantity:    provenance.Quantity,
			RawADUHex:           hex.EncodeToString(response.Bytes()),
			WireOutcome:         response.Outcome(),
		}
		if request != nil {
			requestFields := endpoint.requestEventFields(request)
			requestFields.WireResponseID = response.WireResponseID()
			requestFields.DiagnosticFrameID = response.DiagnosticFrameID()
			requestFields.ReceivedFunction =
				provenance.ReceivedFunction
			requestFields.RawADUHex =
				hex.EncodeToString(response.Bytes())
			requestFields.WireOutcome = response.Outcome()
			fields = requestFields
		} else if retiredFields, retired := endpoint.takeRetiredPhysicalFields(
			handle.connectionID,
			response.PhysicalRequestID(),
		); retired {
			retiredResponse = true
			retiredFields.WireResponseID = response.WireResponseID()
			retiredFields.DiagnosticFrameID = response.DiagnosticFrameID()
			retiredFields.ReceivedFunction =
				provenance.ReceivedFunction
			retiredFields.RawADUHex =
				hex.EncodeToString(response.Bytes())
			retiredFields.WireOutcome = response.Outcome()
			fields = retiredFields
		}
		if response.OversizePDU() {
			fields.Detail = tcpOversizePDUDetail
		}
		if endpoint.beforeOutcome != nil {
			endpoint.beforeOutcome()
		}
		endpoint.outcomeMu.Lock()
		endpoint.timeline.record(TCPEventResponseReceive, fields)
		if !endpoint.timelineAvailable() {
			endpoint.outcomeMu.Unlock()
			endpoint.disable("event_sequence_exhausted")
			return batch, errors.Join(
				preErr,
				expirationErr,
				readErr,
				replayErr,
				eventSequenceError(),
			)
		}
		if response.WireResponseID() != 0 &&
			(response.Outcome() == WireSuccessfulData ||
				response.Outcome() == WireProtocolException) {
			endpoint.backoff.ValidCorrelatedResponse()
		}
		if request == nil {
			if response.Deliverable() && !retiredResponse {
				replayErr = errors.Join(
					replayErr,
					protocolError(
						ErrorInvalidRequest,
						0,
						0,
						"endpoint_response_identity",
						-1,
					),
				)
			}
			endpoint.outcomeMu.Unlock()
			continue
		}
		switch response.Outcome() {
		case WireSuccessfulData:
			if !response.Deliverable() {
				endpoint.outcomeMu.Unlock()
				continue
			}
			if request.isDeviceID() {
				completion, continued, err :=
					endpoint.acceptDeviceIDResponse(request, response)
				replayErr = errors.Join(replayErr, err)
				if err != nil {
					replayErr = errors.Join(
						replayErr,
						endpoint.failRequest(request),
					)
				}
				if continued {
					endpoint.outcomeMu.Unlock()
					continue
				}
				if completion != nil {
					batch.DeviceIDs = append(
						batch.DeviceIDs,
						*completion,
					)
				}
			} else {
				views, err :=
					endpoint.replayOwnedResponse(request, response)
				batch.Views = append(batch.Views, views...)
				replayErr = errors.Join(replayErr, err)
			}
		case WireProtocolException, WireMalformedResponse:
			if request.isDeviceID() {
				replayErr = errors.Join(
					replayErr,
					endpoint.failRequest(request),
				)
			} else {
				replayErr = errors.Join(
					replayErr,
					endpoint.failOwnedResponse(request, response),
				)
			}
		}
		endpoint.finishRequest(request.handle.requestID)
		endpoint.outcomeMu.Unlock()
	}
	if transition.CloseConnection() {
		endpoint.dropConnection(handle.connectionID)
	}
	return batch, errors.Join(preErr, expirationErr, readErr, replayErr)
}

func (endpoint *TCPEndpoint) earliestWaitingDeadlineLocked(
	connectionID uint64,
) (time.Duration, bool) {
	var earliest time.Duration
	for _, request := range endpoint.requests {
		if request.connectionID != connectionID ||
			(request.phase != endpointRequestWaiting &&
				request.phase != endpointRequestWriting) {
			continue
		}
		deadline := request.responseDeadline
		if deadline <= 0 {
			deadline = request.handle.deadlineOffset
		}
		if earliest == 0 || deadline < earliest {
			earliest = deadline
		}
	}
	return earliest, earliest > 0
}

func (endpoint *TCPEndpoint) takeRetiredPhysicalFields(
	connectionID uint64,
	physicalRequestID uint64,
) (tcpEventFields, bool) {
	endpoint.mu.Lock()
	defer endpoint.mu.Unlock()
	key := endpointPhysicalKey{
		connectionID:      connectionID,
		physicalRequestID: physicalRequestID,
	}
	fields, ok := endpoint.retiredPhysical[key]
	if ok {
		delete(endpoint.retiredPhysical, key)
	}
	return fields, ok
}

func (endpoint *TCPEndpoint) requestForPhysical(
	connectionID uint64,
	physicalRequestID uint64,
) *endpointRequest {
	endpoint.mu.Lock()
	defer endpoint.mu.Unlock()
	requestID := endpoint.physical[endpointPhysicalKey{
		connectionID:      connectionID,
		physicalRequestID: physicalRequestID,
	}]
	return endpoint.requests[requestID]
}

func (endpoint *TCPEndpoint) failPhysical(
	connectionID uint64,
	physicalRequestID uint64,
	kind TCPTransportEventKind,
) error {
	endpoint.mu.Lock()
	key := endpointPhysicalKey{
		connectionID:      connectionID,
		physicalRequestID: physicalRequestID,
	}
	requestID := endpoint.physical[key]
	request := endpoint.requests[requestID]
	if request != nil {
		endpoint.removeRequestLocked(requestID)
	}
	endpoint.mu.Unlock()
	if request == nil {
		return nil
	}
	setTCPRequestLifecycle(request.handle, tcpRequestTerminal)
	fields := endpoint.requestEventFields(request)
	endpoint.mu.Lock()
	endpoint.retiredPhysical[endpointPhysicalKey{
		connectionID:      connectionID,
		physicalRequestID: physicalRequestID,
	}] = fields
	endpoint.mu.Unlock()
	if kind == TCPEventQuarantineTransition {
		fields.Detail = "tcp_response_wait_tombstone"
	}
	endpoint.timeline.record(kind, fields)
	return endpoint.failRequest(request)
}
