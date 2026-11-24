package modbus

import "time"

func (endpoint *TCPEndpoint) dispatchReady() (TCPDispatch, bool) {
	if endpoint.eventSinkCallbackActive() {
		return TCPDispatch{}, false
	}
	if !endpoint.timelineAvailable() {
		endpoint.disable("event_sequence_exhausted")
		return TCPDispatch{}, false
	}
	for {
		if !endpoint.dispatchIdentityOpen() {
			endpoint.disable("dispatch_identity_exhausted")
			return TCPDispatch{}, false
		}
		now := endpoint.config.Clock.Now()
		endpoint.scheduleMu.Lock()
		stop, released := endpoint.pauseForRegisterWrite()
		if released {
			if stop {
				return TCPDispatch{}, false
			}
			continue
		}
		if stop {
			endpoint.scheduleMu.Unlock()
			return TCPDispatch{}, false
		}
		dispatch, ok := endpoint.dispatchScheduled(now)
		if ok || dispatch.stopped {
			return dispatch.value, dispatch.ready
		}
	}
}

func (endpoint *TCPEndpoint) dispatchIdentityOpen() bool {
	endpoint.mu.Lock()
	open := endpoint.nextDispatchID != 0
	endpoint.mu.Unlock()
	return open
}

func (endpoint *TCPEndpoint) pauseForRegisterWrite() (stop bool, released bool) {
	endpoint.mu.Lock()
	if endpoint.writeRecovery {
		endpoint.mu.Unlock()
		return true, false
	}
	if !endpoint.registerWriteActive {
		endpoint.mu.Unlock()
		return false, false
	}
	cond := endpoint.exchangeReady()
	endpoint.mu.Unlock()
	endpoint.scheduleMu.Unlock()
	endpoint.mu.Lock()
	for endpoint.registerWriteActive && !endpoint.writeRecovery {
		cond.Wait()
	}
	stop = endpoint.writeRecovery
	endpoint.mu.Unlock()
	return stop, true
}

type scheduledDispatch struct {
	value   TCPDispatch
	ready   bool
	stopped bool
}

func (endpoint *TCPEndpoint) dispatchScheduled(now time.Duration) (scheduledDispatch, bool) {
	scheduled, ok := endpoint.scheduler.Dispatch(int64(now))
	expiredFields := endpoint.pruneExpired(now)
	if !ok {
		endpoint.scheduleMu.Unlock()
		endpoint.recordRequestTimerFires(expiredFields)
		if len(expiredFields) > 0 {
			return scheduledDispatch{}, false
		}
		return scheduledDispatch{stopped: true}, true
	}
	return endpoint.acceptScheduled(now, scheduled, expiredFields)
}

func (endpoint *TCPEndpoint) acceptScheduled(
	now time.Duration,
	scheduled ScheduledRequest,
	expiredFields []tcpEventFields,
) (scheduledDispatch, bool) {
	endpoint.mu.Lock()
	request := endpoint.requests[scheduled.RequestID]
	if request == nil ||
		request.phase != endpointRequestQueued ||
		request.operationDeadline <= now {
		return endpoint.rejectScheduled(request, expiredFields, true)
	}
	connection := endpoint.connections[request.connectionID]
	if connection == nil ||
		connection.handle.generation != request.transportGeneration {
		return endpoint.rejectScheduled(request, expiredFields, false)
	}
	dispatchID := endpoint.nextDispatchID
	endpoint.nextDispatchID++
	request.phase = endpointRequestDispatched
	request.dispatchID = dispatchID
	fields := endpoint.requestEventFieldsLocked(request)
	endpoint.mu.Unlock()
	endpoint.scheduleMu.Unlock()
	endpoint.recordRequestTimerFires(expiredFields)
	endpoint.timeline.record(TCPEventQueueService, fields)
	if !endpoint.timelineAvailable() {
		endpoint.disable("event_sequence_exhausted")
		return scheduledDispatch{stopped: true}, true
	}
	return scheduledDispatch{
		value: TCPDispatch{
			endpoint:   endpoint,
			dispatchID: dispatchID,
			requestID:  scheduled.RequestID,
		},
		ready: true,
	}, true
}

func (endpoint *TCPEndpoint) rejectScheduled(
	request *endpointRequest,
	expiredFields []tcpEventFields,
	terminal bool,
) (scheduledDispatch, bool) {
	if request != nil {
		endpoint.removeRequestLocked(request.handle.requestID)
	}
	endpoint.mu.Unlock()
	endpoint.scheduleMu.Unlock()
	endpoint.recordRequestTimerFires(expiredFields)
	if request == nil {
		return scheduledDispatch{}, false
	}
	if terminal {
		setTCPRequestLifecycle(request.handle, tcpRequestTerminal)
	} else {
		endpoint.setRequestRetryState(request.handle, tcpRequestRetryable, true)
	}
	_ = endpoint.failRequestSchedulingLocked(request)
	return scheduledDispatch{}, false
}
