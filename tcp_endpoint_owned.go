package modbus

func (endpoint *TCPEndpoint) replayOwnedResponse(request *endpointRequest, response WireResponse) ([]LogicalReadView, error) {
	if request == nil || len(request.registerWrite) > 0 {
		return nil, nil
	}
	return request.group.ReplaySuccessfulResponse(response)
}

func (endpoint *TCPEndpoint) failOwnedResponse(request *endpointRequest, response WireResponse) error {
	if request == nil || len(request.registerWrite) > 0 {
		return nil
	}
	return request.group.Fail(response)
}
