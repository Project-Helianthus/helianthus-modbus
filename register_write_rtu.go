package modbus

import (
	"context"
	"errors"
	"fmt"
)

// RTUWriteEvidence is an immutable-by-value terminal receipt of one admitted
// register or coil write that reached the listen before its send.
type RTUWriteEvidence struct {
	// Endpoint identifies the configured transport owner; it carries no vendor meaning.
	Endpoint string
	// Generation identifies the endpoint lifecycle that admitted the write.
	Generation uint64
	// RequestID identifies the operation within its owning endpoint.
	RequestID uint64
	// UnitID retains the addressed unit byte.
	UnitID byte
	// Function identifies the write function.
	Function FunctionCode
	// RequestADU retains the exact request frame; TerminalOutcome and the returned
	// error tell whether it was sent.
	RequestADU []byte
	// SkippedFrames is the number of transmissions of other units passed over.
	SkippedFrames int
	// TerminalOutcome is "success", "exception", "write_fault" or "transport_fault".
	TerminalOutcome string
}

func (e RTUWriteEvidence) copy() RTUWriteEvidence {
	e.RequestADU = cloneBytes(e.RequestADU)
	return e
}

// LastWriteEvidence returns a copy of the latest write receipt. It is historical
// and cannot be rebound to a successor write.
func (e *RTUProductionEndpoint) LastWriteEvidence() (RTUWriteEvidence, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lastWrite.copy(), e.haveLastWrite
}

// WriteSingleCoil writes one coil on the configured RTU endpoint.
func (e *RTUProductionEndpoint) WriteSingleCoil(
	ctx context.Context,
	unit byte,
	address uint16,
	value uint16,
	admission RegisterWriteAdmission,
) (WriteSingleCoilAcknowledgement, error) {
	pdu, err := writeSingleCoilPDU(address, value)
	if err != nil {
		return WriteSingleCoilAcknowledgement{}, err
	}
	reply, err := e.exchangeRegisterWrite(ctx, unit, pdu, admission, func(name string, generation uint64) RegisterWriteAdmissionRequest {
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

// WriteSingleRegister writes one register on the configured RTU endpoint.
func (e *RTUProductionEndpoint) WriteSingleRegister(
	ctx context.Context,
	unit byte,
	address uint16,
	value uint16,
	admission RegisterWriteAdmission,
) (WriteSingleRegisterAcknowledgement, error) {
	pdu, err := writeSingleRegisterPDU(address, value)
	if err != nil {
		return WriteSingleRegisterAcknowledgement{}, err
	}
	reply, err := e.exchangeRegisterWrite(ctx, unit, pdu, admission, func(name string, generation uint64) RegisterWriteAdmissionRequest {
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

// WriteMultipleCoils writes consecutive coils on the configured RTU endpoint.
func (e *RTUProductionEndpoint) WriteMultipleCoils(
	ctx context.Context,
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
	reply, err := e.exchangeRegisterWrite(ctx, unit, pdu, admission, func(name string, generation uint64) RegisterWriteAdmissionRequest {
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

// WriteMultipleRegisters writes consecutive registers on the configured RTU endpoint.
func (e *RTUProductionEndpoint) WriteMultipleRegisters(
	ctx context.Context,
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
	reply, err := e.exchangeRegisterWrite(ctx, unit, pdu, admission, func(name string, generation uint64) RegisterWriteAdmissionRequest {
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

func (e *RTUProductionEndpoint) exchangeRegisterWrite(
	ctx context.Context,
	unit byte,
	pdu []byte,
	admission RegisterWriteAdmission,
	describe func(string, uint64) RegisterWriteAdmissionRequest,
) ([]byte, error) {
	if e == nil || ctx == nil {
		return nil, errRTUSessionState
	}
	frame, err := encodeRTUADU(unit, pdu)
	if err != nil {
		return nil, err
	}
	if admission == nil {
		return nil, registerWriteNotAdmitted(FunctionCode(pdu[0]))
	}
	if err := ctx.Err(); err != nil {
		return nil, errRegisterWriteUnsent
	}
	name, generation, err := e.beginRTURegisterWrite()
	if err != nil {
		return nil, err
	}
	defer func() {
		e.mu.Lock()
		e.inflight = false
		e.mu.Unlock()
	}()
	if !admission(describe(name, generation)) {
		return nil, registerWriteNotAdmitted(FunctionCode(pdu[0]))
	}
	if err := e.recheckRTURegisterWrite(generation); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, errRegisterWriteUnsent
	}
	return e.finishRTURegisterWrite(ctx, unit, pdu, frame)
}

func (e *RTUProductionEndpoint) beginRTURegisterWrite() (string, uint64, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || e.fenced || e.inflight {
		return "", 0, errRTUSessionState
	}
	e.inflight = true
	return e.endpoint, e.generation, nil
}

func (e *RTUProductionEndpoint) recheckRTURegisterWrite(generation uint64) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || e.fenced || e.generation != generation {
		return errRTUSessionState
	}
	return nil
}

// finishRTURegisterWrite sends the request once, on an idle line, and waits for
// its answer past transmissions of other units.
func (e *RTUProductionEndpoint) finishRTURegisterWrite(ctx context.Context, unit byte, pdu, frame []byte) ([]byte, error) {
	evidence := e.newRTUWriteEvidence(unit, FunctionCode(pdu[0]), frame)
	if _, err := e.listenBeforeRegisterRequest(ctx, unit, &evidence.SkippedFrames); err != nil {
		// A write that the caller ended before the send keeps its generation.
		e.finishWrite(evidence, "transport_fault", ctx.Err() == nil)
		return nil, fmt.Errorf("%w: %w", errRegisterWriteUnsent, err)
	}
	written, writeErr := e.stream.WriteRTU(ctx, frame)
	if writeErr != nil || written != len(frame) {
		if written == 0 && (errors.Is(writeErr, context.Canceled) || errors.Is(writeErr, context.DeadlineExceeded)) {
			e.finishWrite(evidence, "write_fault", false)
			return nil, errRegisterWriteUnsent
		}
		e.finishWrite(evidence, "write_fault", true)
		return nil, errRegisterWriteIndeterminate
	}
	raw, _, _, err := e.receiveAcceptedFrame(ctx, unit, FunctionCode(pdu[0]), &evidence.SkippedFrames, func(raw []byte) (int, error) {
		return rtuWriteResponseLength(FunctionCode(pdu[0]), raw)
	})
	if err != nil {
		e.finishWrite(evidence, "transport_fault", true)
		return nil, errRegisterWriteIndeterminate
	}
	reply, replyErr := correlateRTUWriteReply(unit, pdu, raw)
	if replyErr != nil {
		var protocolErr *ProtocolError
		if errors.As(replyErr, &protocolErr) && protocolErr.Kind == ErrorExceptionResponse {
			e.finishWrite(evidence, "exception", false)
			return nil, replyErr
		}
		e.finishWrite(evidence, "transport_fault", true)
		return nil, errRegisterWriteIndeterminate
	}
	e.finishWrite(evidence, "success", false)
	return reply, nil
}

func (e *RTUProductionEndpoint) newRTUWriteEvidence(unit byte, function FunctionCode, frame []byte) RTUWriteEvidence {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.nextID++
	return RTUWriteEvidence{Endpoint: e.endpoint, Generation: e.generation, RequestID: e.nextID, UnitID: unit, Function: function, RequestADU: cloneBytes(frame)}
}

func (e *RTUProductionEndpoint) finishWrite(evidence RTUWriteEvidence, outcome string, fence bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	evidence.TerminalOutcome = outcome
	if fence {
		e.fenceLocked()
	}
	e.lastWrite = evidence.copy()
	e.haveLastWrite = true
}

func rtuWriteResponseLength(function FunctionCode, raw []byte) (int, error) {
	if len(raw) < 2 {
		return 0, nil
	}
	length := 5
	switch raw[1] {
	case byte(function) | 0x80:
	case byte(function):
		length = 8
	default:
		return 0, protocolError(ErrorMalformedResponse, function, 0, "function_code", 1)
	}
	if len(raw) > length {
		return 0, protocolError(ErrorMalformedResponse, function, 0, "rtu_read_response_length", len(raw))
	}
	return length, nil
}

func correlateRTUWriteReply(unit byte, requestPDU, frame []byte) ([]byte, error) {
	if len(frame) < 5 || frame[0] != unit {
		return nil, protocolError(ErrorMalformedResponse, FunctionCode(requestPDU[0]), 0, "unit_id", 0)
	}
	reply := frame[1 : len(frame)-2]
	if len(reply) >= 2 && reply[0] == requestPDU[0]|0x80 {
		err := protocolError(ErrorExceptionResponse, FunctionCode(requestPDU[0]), FunctionCode(reply[0]), "exception_code", 1)
		err.ExceptionCode = reply[1]
		return nil, err
	}
	if !bytesEqual(reply, expectedWriteEcho(requestPDU)) {
		return nil, protocolError(ErrorMalformedResponse, FunctionCode(requestPDU[0]), FunctionCode(reply[0]), "write_echo", 0)
	}
	return append([]byte(nil), reply...), nil
}
