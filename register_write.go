package modbus

import "errors"

const (
	// FunctionWriteSingleCoil selects Modbus function 5.
	FunctionWriteSingleCoil FunctionCode = 5
	// FunctionWriteSingleRegister selects Modbus function 6.
	FunctionWriteSingleRegister FunctionCode = 6
	// FunctionWriteMultipleCoils selects Modbus function 15.
	FunctionWriteMultipleCoils FunctionCode = 15
	// FunctionWriteMultipleRegisters selects Modbus function 16.
	FunctionWriteMultipleRegisters FunctionCode = 16
)

var errRegisterWriteUnsent = errors.New("register write sent no byte")

var errRegisterWriteIndeterminate = errors.New("register write has no correlated terminal reply")

// IsRegisterWriteUnsent reports that no byte of the write reached the connection.
func IsRegisterWriteUnsent(err error) bool {
	return errors.Is(err, errRegisterWriteUnsent)
}

// IsRegisterWriteIndeterminate reports that the write may have been sent and no correlated terminal reply arrived.
func IsRegisterWriteIndeterminate(err error) bool {
	return errors.Is(err, errRegisterWriteIndeterminate)
}

// RegisterWriteAdmission admits one write. A false result sends nothing.
type RegisterWriteAdmission func(RegisterWriteAdmissionRequest) bool

// RegisterWriteAdmissionRequest is the operation presented to admission.
type RegisterWriteAdmissionRequest struct {
	// Endpoint is the configured endpoint name.
	Endpoint string
	// Generation is the endpoint generation captured for this attempt.
	Generation uint64
	// UnitID is the addressed unit.
	UnitID byte
	// Function is the write function code.
	Function FunctionCode
	// Address is the starting address.
	Address uint16
	// Quantity is the number of coils or registers.
	Quantity uint16
	// Value is the single coil or register value.
	Value uint16
	// Coils is a copy of a multiple-coil payload.
	Coils []bool
	// Registers is a copy of a multiple-register payload.
	Registers []uint16
}

// WriteSingleCoilAcknowledgement is the function 5 echo.
type WriteSingleCoilAcknowledgement struct {
	// Address is the echoed coil address.
	Address uint16
	// Value is the echoed coil value.
	Value uint16
}

// WriteSingleRegisterAcknowledgement is the function 6 echo.
type WriteSingleRegisterAcknowledgement struct {
	// Address is the echoed register address.
	Address uint16
	// Value is the echoed register value.
	Value uint16
}

// WriteMultipleCoilsAcknowledgement is the function 15 echo.
type WriteMultipleCoilsAcknowledgement struct {
	// Address is the echoed starting address.
	Address uint16
	// Quantity is the echoed quantity.
	Quantity uint16
}

// WriteMultipleRegistersAcknowledgement is the function 16 echo.
type WriteMultipleRegistersAcknowledgement struct {
	// Address is the echoed starting address.
	Address uint16
	// Quantity is the echoed quantity.
	Quantity uint16
}

// EncodeTCPWriteSingleCoilADU encodes one function 5 request.
func EncodeTCPWriteSingleCoilADU(transactionID uint16, unitID byte, address, value uint16) ([]byte, error) {
	pdu, err := writeSingleCoilPDU(address, value)
	if err != nil {
		return nil, err
	}
	return encodeTCPADU(transactionID, unitID, pdu)
}

// EncodeTCPWriteSingleRegisterADU encodes one function 6 request.
func EncodeTCPWriteSingleRegisterADU(transactionID uint16, unitID byte, address, value uint16) ([]byte, error) {
	pdu, err := writeSingleRegisterPDU(address, value)
	if err != nil {
		return nil, err
	}
	return encodeTCPADU(transactionID, unitID, pdu)
}

// EncodeTCPWriteMultipleCoilsADU encodes one function 15 request.
func EncodeTCPWriteMultipleCoilsADU(transactionID uint16, unitID byte, address uint16, coils []bool) ([]byte, error) {
	pdu, err := writeMultipleCoilsPDU(address, coils)
	if err != nil {
		return nil, err
	}
	return encodeTCPADU(transactionID, unitID, pdu)
}

// EncodeTCPWriteMultipleRegistersADU encodes one function 16 request.
func EncodeTCPWriteMultipleRegistersADU(transactionID uint16, unitID byte, address uint16, registers []uint16) ([]byte, error) {
	pdu, err := writeMultipleRegistersPDU(address, registers)
	if err != nil {
		return nil, err
	}
	return encodeTCPADU(transactionID, unitID, pdu)
}

// EncodeRTUWriteSingleCoilADU encodes one function 5 RTU request.
func EncodeRTUWriteSingleCoilADU(unitID byte, address, value uint16) ([]byte, error) {
	pdu, err := writeSingleCoilPDU(address, value)
	if err != nil {
		return nil, err
	}
	return encodeRTUADU(unitID, pdu)
}

// EncodeRTUWriteSingleRegisterADU encodes one function 6 RTU request.
func EncodeRTUWriteSingleRegisterADU(unitID byte, address, value uint16) ([]byte, error) {
	pdu, err := writeSingleRegisterPDU(address, value)
	if err != nil {
		return nil, err
	}
	return encodeRTUADU(unitID, pdu)
}

// EncodeRTUWriteMultipleCoilsADU encodes one function 15 RTU request.
func EncodeRTUWriteMultipleCoilsADU(unitID byte, address uint16, coils []bool) ([]byte, error) {
	pdu, err := writeMultipleCoilsPDU(address, coils)
	if err != nil {
		return nil, err
	}
	return encodeRTUADU(unitID, pdu)
}

// EncodeRTUWriteMultipleRegistersADU encodes one function 16 RTU request.
func EncodeRTUWriteMultipleRegistersADU(unitID byte, address uint16, registers []uint16) ([]byte, error) {
	pdu, err := writeMultipleRegistersPDU(address, registers)
	if err != nil {
		return nil, err
	}
	return encodeRTUADU(unitID, pdu)
}

func encodePreparedTCPWrite(transactionID uint16, unitID byte, pdu []byte) ([]byte, error) {
	if len(pdu) == 0 {
		return nil, protocolError(ErrorInvalidRequest, 0, 0, "register_write", -1)
	}
	return encodeTCPADU(transactionID, unitID, pdu)
}

func writeSingleCoilPDU(address, value uint16) ([]byte, error) {
	if value != 0x0000 && value != 0xFF00 {
		return nil, protocolError(ErrorInvalidRequest, FunctionWriteSingleCoil, 0, "coil_value", -1)
	}
	return []byte{byte(FunctionWriteSingleCoil), byte(address >> 8), byte(address), byte(value >> 8), byte(value)}, nil
}

func writeSingleRegisterPDU(address, value uint16) ([]byte, error) {
	return []byte{byte(FunctionWriteSingleRegister), byte(address >> 8), byte(address), byte(value >> 8), byte(value)}, nil
}

func writeMultipleCoilsPDU(address uint16, coils []bool) ([]byte, error) {
	if len(coils) < 1 || len(coils) > 1968 {
		return nil, protocolError(ErrorInvalidRequest, FunctionWriteMultipleCoils, 0, "coil_quantity", -1)
	}
	packed := packCoils(coils)
	pdu := []byte{
		byte(FunctionWriteMultipleCoils),
		byte(address >> 8),
		byte(address),
		byte(len(coils) >> 8),
		byte(len(coils)),
		byte(len(packed)),
	}
	return append(pdu, packed...), nil
}

func writeMultipleRegistersPDU(address uint16, registers []uint16) ([]byte, error) {
	if len(registers) < 1 || len(registers) > 123 {
		return nil, protocolError(ErrorInvalidRequest, FunctionWriteMultipleRegisters, 0, "register_quantity", -1)
	}
	pdu := []byte{
		byte(FunctionWriteMultipleRegisters),
		byte(address >> 8),
		byte(address),
		byte(len(registers) >> 8),
		byte(len(registers)),
		byte(len(registers) * 2),
	}
	for _, value := range registers {
		pdu = append(pdu, byte(value>>8), byte(value))
	}
	return pdu, nil
}

func packCoils(coils []bool) []byte {
	packed := make([]byte, (len(coils)+7)/8)
	for index, coil := range coils {
		if coil {
			packed[index/8] |= 1 << (index % 8)
		}
	}
	return packed
}

func expectedWriteEcho(requestPDU []byte) []byte {
	if len(requestPDU) == 0 {
		return nil
	}
	switch FunctionCode(requestPDU[0]) {
	case FunctionWriteMultipleCoils, FunctionWriteMultipleRegisters:
		if len(requestPDU) < 5 {
			return nil
		}
		return append([]byte(nil), requestPDU[:5]...)
	default:
		return append([]byte(nil), requestPDU...)
	}
}

func admissionForSingle(endpoint string, generation uint64, unit byte, function FunctionCode, address, value uint16) RegisterWriteAdmissionRequest {
	return RegisterWriteAdmissionRequest{
		Endpoint:   endpoint,
		Generation: generation,
		UnitID:     unit,
		Function:   function,
		Address:    address,
		Quantity:   1,
		Value:      value,
	}
}

func admissionForCoils(endpoint string, generation uint64, unit byte, address uint16, coils []bool) RegisterWriteAdmissionRequest {
	return RegisterWriteAdmissionRequest{
		Endpoint:   endpoint,
		Generation: generation,
		UnitID:     unit,
		Function:   FunctionWriteMultipleCoils,
		Address:    address,
		Quantity:   uint16(len(coils)),
		Coils:      append([]bool(nil), coils...),
	}
}

func admissionForRegisters(endpoint string, generation uint64, unit byte, address uint16, registers []uint16) RegisterWriteAdmissionRequest {
	return RegisterWriteAdmissionRequest{
		Endpoint:   endpoint,
		Generation: generation,
		UnitID:     unit,
		Function:   FunctionWriteMultipleRegisters,
		Address:    address,
		Quantity:   uint16(len(registers)),
		Registers:  append([]uint16(nil), registers...),
	}
}

func decodeSingleAcknowledgement(pdu []byte) (uint16, uint16, error) {
	if len(pdu) != 5 {
		return 0, 0, protocolError(ErrorMalformedResponse, 0, 0, "write_echo", len(pdu))
	}
	address := uint16(pdu[1])<<8 | uint16(pdu[2])
	value := uint16(pdu[3])<<8 | uint16(pdu[4])
	return address, value, nil
}

func decodeQuantityAcknowledgement(pdu []byte) (uint16, uint16, error) {
	if len(pdu) != 5 {
		return 0, 0, protocolError(ErrorMalformedResponse, 0, 0, "write_echo", len(pdu))
	}
	address := uint16(pdu[1])<<8 | uint16(pdu[2])
	quantity := uint16(pdu[3])<<8 | uint16(pdu[4])
	return address, quantity, nil
}

func registerWriteNotAdmitted(function FunctionCode) error {
	return protocolError(ErrorInvalidRequest, function, 0, "register_write_admission", -1)
}

func registerWriteGeneration() error {
	return protocolError(ErrorInvalidRequest, 0, 0, "register_write_generation", -1)
}
