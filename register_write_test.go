package modbus

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"reflect"
	"testing"
	"time"
)

type registerWriteVectorFile struct {
	Cases []registerWriteVector `json:"cases"`
}

type registerWriteVector struct {
	Name        string           `json:"case"`
	Function    int              `json:"function_code"`
	Unit        byte             `json:"unit_id"`
	Transaction uint16           `json:"transaction_id"`
	Input       json.RawMessage  `json:"input"`
	Request     registerWriteHex `json:"request"`
	Ack         registerWriteHex `json:"acknowledgement"`
}

type registerWriteHex struct {
	PDU string `json:"pdu_hex"`
	TCP string `json:"tcp_adu_hex"`
	RTU string `json:"rtu_adu_hex"`
}

func registerWriteVectors(t *testing.T) []registerWriteVector {
	t.Helper()
	raw, err := os.ReadFile("session/testdata/modbus-register-writes.json")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	const mergedRevisionTree = "cd178f164aa2051887cc79e4a0fe4b7287e138d4"
	t.Logf("register-write fixture session/testdata/modbus-register-writes.json sha256=%x merged_revision_tree=%s", sum, mergedRevisionTree)
	var file registerWriteVectorFile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Cases) == 0 {
		t.Fatal("published register-write fixture has no cases")
	}
	names := make([]string, 0, len(file.Cases))
	for _, vector := range file.Cases {
		names = append(names, vector.Name)
	}
	t.Logf("register-write cases %v", names)
	return file.Cases
}

func registerWriteDecode(t *testing.T, text string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (vector registerWriteVector) coils(t *testing.T) (uint16, []bool) {
	t.Helper()
	var input struct {
		Start    uint16          `json:"start_address"`
		Quantity int             `json:"quantity"`
		Coils    json.RawMessage `json:"coils_first_to_last"`
		Pattern  *string         `json:"coil_pattern"`
	}
	if err := json.Unmarshal(vector.Input, &input); err != nil {
		t.Fatal(err)
	}
	if input.Pattern != nil && *input.Pattern == "coil i is on when i is even" {
		coils := make([]bool, input.Quantity)
		for index := range coils {
			coils[index] = index%2 == 0
		}
		return input.Start, coils
	}
	var flags []int
	if err := json.Unmarshal(input.Coils, &flags); err != nil {
		t.Fatal(err)
	}
	coils := make([]bool, len(flags))
	for index, flag := range flags {
		coils[index] = flag != 0
	}
	return input.Start, coils
}

func (vector registerWriteVector) registers(t *testing.T) (uint16, []uint16) {
	t.Helper()
	var input struct {
		Start    uint16          `json:"start_address"`
		Quantity int             `json:"quantity"`
		Values   json.RawMessage `json:"values"`
		Pattern  *string         `json:"value_pattern"`
	}
	if err := json.Unmarshal(vector.Input, &input); err != nil {
		t.Fatal(err)
	}
	if input.Pattern != nil && *input.Pattern == "register i holds i" {
		values := make([]uint16, input.Quantity)
		for index := range values {
			values[index] = uint16(index)
		}
		return input.Start, values
	}
	var numbers []int
	if err := json.Unmarshal(input.Values, &numbers); err != nil {
		t.Fatal(err)
	}
	values := make([]uint16, len(numbers))
	for index, number := range numbers {
		values[index] = uint16(number)
	}
	return input.Start, values
}

func (vector registerWriteVector) single(t *testing.T) (uint16, uint16) {
	t.Helper()
	var input struct {
		CoilAddress     *uint16 `json:"coil_address"`
		CoilOn          *bool   `json:"coil_on"`
		RegisterAddress *uint16 `json:"register_address"`
		Value           *uint16 `json:"value"`
	}
	if err := json.Unmarshal(vector.Input, &input); err != nil {
		t.Fatal(err)
	}
	if input.CoilAddress != nil && input.CoilOn != nil {
		value := uint16(0x0000)
		if *input.CoilOn {
			value = 0xFF00
		}
		return *input.CoilAddress, value
	}
	if input.RegisterAddress == nil || input.Value == nil {
		t.Fatalf("single input for %s", vector.Name)
	}
	return *input.RegisterAddress, *input.Value
}

func registerWriteEcho(t *testing.T, text string) (uint16, uint16) {
	t.Helper()
	pdu := registerWriteDecode(t, text)
	if len(pdu) != 5 {
		t.Fatalf("acknowledgement pdu %x", pdu)
	}
	return uint16(pdu[1])<<8 | uint16(pdu[2]), uint16(pdu[3])<<8 | uint16(pdu[4])
}

func registerWriteAdmissionWant(vector registerWriteVector, endpoint string, generation uint64, address uint16, quantity uint16, value uint16, coils []bool, registers []uint16) RegisterWriteAdmissionRequest {
	return RegisterWriteAdmissionRequest{
		Endpoint:   endpoint,
		Generation: generation,
		UnitID:     vector.Unit,
		Function:   FunctionCode(vector.Function),
		Address:    address,
		Quantity:   quantity,
		Value:      value,
		Coils:      append([]bool(nil), coils...),
		Registers:  append([]uint16(nil), registers...),
	}
}

func registerWriteAdmit(t *testing.T, want RegisterWriteAdmissionRequest) RegisterWriteAdmission {
	t.Helper()
	return func(got RegisterWriteAdmissionRequest) bool {
		if got.Endpoint != want.Endpoint || got.Generation != want.Generation || got.UnitID != want.UnitID || got.Function != want.Function || got.Address != want.Address || got.Quantity != want.Quantity || got.Value != want.Value || !reflect.DeepEqual(got.Coils, want.Coils) || !reflect.DeepEqual(got.Registers, want.Registers) {
			t.Errorf("admission endpoint=%q generation=%d unit=%d function=%d address=%d quantity=%d value=%#x coils=%v registers=%v", got.Endpoint, got.Generation, got.UnitID, got.Function, got.Address, got.Quantity, got.Value, got.Coils, got.Registers)
		}
		return true
	}
}

func registerWritePinTransaction(endpoint *TCPEndpoint, handle TCPConnectionHandle, id uint16) {
	owner := endpoint.connections[handle.connectionID].lease.ownerForEndpoint()
	owner.mu.Lock()
	owner.nextTransactionID = id
	owner.mu.Unlock()
}

func registerWriteNewTCP(t *testing.T, sink TCPTransportEventSink) *TCPEndpoint {
	t.Helper()
	endpoint, err := NewTCPEndpoint(endpointConfigForTest(&virtualTCPClock{}, sink))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = endpoint.Close() })
	return endpoint
}

func registerWriteOpen(t *testing.T, endpoint *TCPEndpoint, conn net.Conn) TCPConnectionHandle {
	t.Helper()
	handle, err := endpoint.openTestConnection(conn)
	if err != nil {
		t.Fatal(err)
	}
	return handle
}

func registerWriteContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 5*time.Second)
}
