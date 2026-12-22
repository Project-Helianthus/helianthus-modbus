package modbus

import (
	"context"
	"errors"
)

// WriteSingleCoil writes one coil on the configured TCP endpoint.
func (endpoint *TCPEndpoint) WriteSingleCoil(
	ctx context.Context,
	connection TCPConnectionHandle,
	unit byte,
	address uint16,
	value uint16,
	admission RegisterWriteAdmission,
) (WriteSingleCoilAcknowledgement, error) {
	pdu, err := writeSingleCoilPDU(address, value)
	if err != nil {
		return WriteSingleCoilAcknowledgement{}, err
	}
	reply, err := endpoint.exchangeRegisterWrite(ctx, connection, unit, pdu, admission, func(name string, generation uint64) RegisterWriteAdmissionRequest {
		return admissionForSingle(name, generation, unit, FunctionWriteSingleCoil, address, value)
	})
	if err != nil {
		return WriteSingleCoilAcknowledgement{}, err
	}
	echoAddress, echoValue, err := decodeSingleAcknowledgement(reply)
	if err != nil {
		return WriteSingleCoilAcknowledgement{}, err
	}
	return WriteSingleCoilAcknowledgement{Address: echoAddress, Value: echoValue}, nil
}

// WriteSingleRegister writes one register on the configured TCP endpoint.
func (endpoint *TCPEndpoint) WriteSingleRegister(
	ctx context.Context,
	connection TCPConnectionHandle,
	unit byte,
	address uint16,
	value uint16,
	admission RegisterWriteAdmission,
) (WriteSingleRegisterAcknowledgement, error) {
	pdu, err := writeSingleRegisterPDU(address, value)
	if err != nil {
		return WriteSingleRegisterAcknowledgement{}, err
	}
	reply, err := endpoint.exchangeRegisterWrite(ctx, connection, unit, pdu, admission, func(name string, generation uint64) RegisterWriteAdmissionRequest {
		return admissionForSingle(name, generation, unit, FunctionWriteSingleRegister, address, value)
	})
	if err != nil {
		return WriteSingleRegisterAcknowledgement{}, err
	}
	echoAddress, echoValue, err := decodeSingleAcknowledgement(reply)
	if err != nil {
		return WriteSingleRegisterAcknowledgement{}, err
	}
	return WriteSingleRegisterAcknowledgement{Address: echoAddress, Value: echoValue}, nil
}

// WriteMultipleCoils writes consecutive coils on the configured TCP endpoint.
func (endpoint *TCPEndpoint) WriteMultipleCoils(
	ctx context.Context,
	connection TCPConnectionHandle,
	unit byte,
	address uint16,
	coils []bool,
	admission RegisterWriteAdmission,
) (WriteMultipleCoilsAcknowledgement, error) {
	pdu, err := writeMultipleCoilsPDU(address, coils)
	if err != nil {
		return WriteMultipleCoilsAcknowledgement{}, err
	}
	copied := append([]bool(nil), coils...)
	reply, err := endpoint.exchangeRegisterWrite(ctx, connection, unit, pdu, admission, func(name string, generation uint64) RegisterWriteAdmissionRequest {
		return admissionForCoils(name, generation, unit, address, copied)
	})
	if err != nil {
		return WriteMultipleCoilsAcknowledgement{}, err
	}
	echoAddress, quantity, err := decodeQuantityAcknowledgement(reply)
	if err != nil {
		return WriteMultipleCoilsAcknowledgement{}, err
	}
	return WriteMultipleCoilsAcknowledgement{Address: echoAddress, Quantity: quantity}, nil
}

// WriteMultipleRegisters writes consecutive registers on the configured TCP endpoint.
func (endpoint *TCPEndpoint) WriteMultipleRegisters(
	ctx context.Context,
	connection TCPConnectionHandle,
	unit byte,
	address uint16,
	registers []uint16,
	admission RegisterWriteAdmission,
) (WriteMultipleRegistersAcknowledgement, error) {
	pdu, err := writeMultipleRegistersPDU(address, registers)
	if err != nil {
		return WriteMultipleRegistersAcknowledgement{}, err
	}
	copied := append([]uint16(nil), registers...)
	reply, err := endpoint.exchangeRegisterWrite(ctx, connection, unit, pdu, admission, func(name string, generation uint64) RegisterWriteAdmissionRequest {
		return admissionForRegisters(name, generation, unit, address, copied)
	})
	if err != nil {
		return WriteMultipleRegistersAcknowledgement{}, err
	}
	echoAddress, quantity, err := decodeQuantityAcknowledgement(reply)
	if err != nil {
		return WriteMultipleRegistersAcknowledgement{}, err
	}
	return WriteMultipleRegistersAcknowledgement{Address: echoAddress, Quantity: quantity}, nil
}

func (endpoint *TCPEndpoint) exchangeRegisterWrite(
	ctx context.Context,
	connection TCPConnectionHandle,
	unit byte,
	pdu []byte,
	admission RegisterWriteAdmission,
	describe func(string, uint64) RegisterWriteAdmissionRequest,
) ([]byte, error) {
	if endpoint == nil || ctx == nil {
		return nil, invalidEndpointConfig()
	}
	if admission == nil {
		return nil, registerWriteNotAdmitted(FunctionCode(pdu[0]))
	}
	if err := ctx.Err(); err != nil {
		return nil, errRegisterWriteUnsent
	}
	// A sink's own caller holds the ownership or the read that this write would
	// wait for, so the wait could never end.
	if endpoint.eventSinkCallbackActive() {
		return nil, eventSinkReentryError()
	}
	if err := endpoint.beginRegisterWrite(ctx); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, errRegisterWriteUnsent
		}
		return nil, err
	}
	retired := false
	defer func() {
		if !retired {
			endpoint.endRegisterWrite()
		}
	}()
	name, generation, ok := endpoint.snapshotRegisterWrite(connection)
	if !ok {
		return nil, invalidConnectionHandle()
	}
	if !admission(describe(name, generation)) {
		return nil, registerWriteNotAdmitted(FunctionCode(pdu[0]))
	}
	dispatch, handle, err := endpoint.stageRegisterWrite(connection, generation, unit, pdu)
	if err != nil {
		return nil, err
	}
	_, writeErr := endpoint.writePrepared(ctx, dispatch)
	sendErr, fence := classifyRegisterWriteSend(writeErr)
	if sendErr != nil {
		if fence {
			retired = true
			endpoint.retireRegisterWrite(connection.connectionID, handle)
			return nil, errRegisterWriteIndeterminate
		}
		return nil, sendErr
	}
	reply, readErr := endpoint.readRegisterWrite(ctx, connection, pdu)
	if readErr != nil {
		var protocolErr *ProtocolError
		if errors.As(readErr, &protocolErr) && protocolErr.Kind == ErrorExceptionResponse {
			return nil, readErr
		}
		retired = true
		endpoint.retireRegisterWrite(connection.connectionID, handle)
		return nil, errRegisterWriteIndeterminate
	}
	return reply, nil
}

func classifyRegisterWriteSend(err error) (error, bool) {
	if err == nil {
		return nil, false
	}
	var writeErr *TransportWriteError
	if errors.As(err, &writeErr) {
		if writeErr.Result == TransmitProvableZero {
			return errRegisterWriteUnsent, false
		}
		return errRegisterWriteIndeterminate, true
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return errRegisterWriteUnsent, false
	}
	return err, false
}
