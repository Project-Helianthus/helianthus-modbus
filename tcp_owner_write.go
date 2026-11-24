package modbus

import "time"

func reservationFunction(kind requestKind, read ReadRegistersRequest) FunctionCode {
	switch kind {
	case requestDeviceID:
		return FunctionEncapsulatedInterface
	case requestRead:
		return read.Function()
	default:
		return 0
	}
}

func registerWriteExpiryCloses(request *ownedRequest) bool {
	return request != nil && request.kind == requestRegisterWrite
}

func (owner *TCPConnectionOwner) reserveRegisterWriteUntil(
	unitID byte,
	pdu []byte,
	deadlineOffset time.Duration,
) (TCPReservation, error) {
	if len(pdu) == 0 {
		return TCPReservation{}, protocolError(ErrorInvalidRequest, 0, 0, "register_write", -1)
	}
	if owner == nil {
		return TCPReservation{}, invalidOwner()
	}
	owner.mu.Lock()
	defer owner.mu.Unlock()
	reservation, err := owner.reserve(
		unitID,
		requestRegisterWrite,
		ReadRegistersRequest{},
		DeviceIDRequest{},
		DeviceIDDecodingStrict,
		deadlineOffset,
	)
	if err != nil {
		return TCPReservation{}, err
	}
	owned := owner.inFlight[reservation.transactionID]
	owned.function = FunctionCode(pdu[0])
	owned.registerPDU = append([]byte(nil), pdu...)
	return reservation, nil
}

func encodeOwnedReservation(request *ownedRequest) ([]byte, reservationWireIdentity, error) {
	identity := wireIdentityFor(request)
	switch request.kind {
	case requestRead:
		adu, err := EncodeTCPReadADU(request.transactionID, request.unitID, request.read)
		return adu, identity, err
	case requestDeviceID:
		adu, err := EncodeTCPDeviceIDAccessADU(request.transactionID, request.unitID, request.deviceID)
		return adu, identity, err
	case requestRegisterWrite:
		adu, err := encodePreparedTCPWrite(request.transactionID, request.unitID, request.registerPDU)
		return adu, identity, err
	default:
		return nil, identity, protocolError(ErrorMalformedResponse, request.function, 0, "request_kind", -1)
	}
}

func applyOwnedProvenance(provenance *WireProvenance, request ownedRequest) {
	switch request.kind {
	case requestRead:
		provenance.Table = request.read.Table()
		provenance.Offset = request.read.Offset()
		provenance.Quantity = request.read.Quantity()
	case requestDeviceID:
		provenance.DeviceIDAccess = request.deviceID.Access()
		provenance.DeviceIDObjectID = request.deviceID.ObjectID()
	case requestRegisterWrite:
		if len(request.registerPDU) >= 3 {
			provenance.Offset = uint16(request.registerPDU[1])<<8 | uint16(request.registerPDU[2])
		}
	}
}

func validateExtraOwnedResponse(request ownedRequest, pdu []byte) (decodedOwnedResponse, error) {
	if request.kind != requestRegisterWrite {
		return decodedOwnedResponse{}, protocolError(ErrorMalformedResponse, request.function, 0, "request_kind", -1)
	}
	if len(pdu) == 0 {
		return decodedOwnedResponse{}, protocolError(ErrorMalformedResponse, request.function, 0, "function", 0)
	}
	received := FunctionCode(pdu[0])
	if received == request.function|0x80 {
		if len(pdu) != 2 {
			return decodedOwnedResponse{}, protocolError(ErrorMalformedResponse, request.function, received, "exception_length", len(pdu))
		}
		err := protocolError(ErrorExceptionResponse, request.function, received, "exception_code", 1)
		err.ExceptionCode = pdu[1]
		return decodedOwnedResponse{}, err
	}
	if !bytesEqual(pdu, expectedWriteEcho(request.registerPDU)) {
		return decodedOwnedResponse{}, protocolError(ErrorMalformedResponse, request.function, received, "write_echo", 0)
	}
	return decodedOwnedResponse{}, nil
}

func bytesEqual(left, right []byte) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}
