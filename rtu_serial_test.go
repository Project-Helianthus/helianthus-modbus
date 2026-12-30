package modbus

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"sync"
	"testing"
	"time"
)

func TestRTUSerialConfigRejectsImplicitOrInvalidFormats(t *testing.T) {
	valid := RTUSerialConfig{
		Path:     "/configured/rtu",
		Baud:     115200,
		DataBits: 8,
		Parity:   RTUParityNone,
		StopBits: 1,
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	for _, invalid := range []RTUSerialConfig{
		{},
		{Path: valid.Path, Baud: valid.Baud, DataBits: 7, Parity: valid.Parity, StopBits: valid.StopBits},
		{Path: valid.Path, Baud: valid.Baud, DataBits: valid.DataBits, Parity: RTUParity("invalid"), StopBits: valid.StopBits},
		{Path: valid.Path, Baud: valid.Baud, DataBits: valid.DataBits, Parity: valid.Parity, StopBits: 3},
	} {
		if err := invalid.Validate(); err == nil {
			t.Fatalf("invalid config accepted: %#v", invalid)
		}
	}
}

func TestRTUSerialStreamReportsOffsetsAndPreservesByteExchange(t *testing.T) {
	now := time.Unix(0, 0)
	backend := &fakeRTUSerialBackend{reads: []serialRead{{value: 0x7e}}}
	stream, err := newRTUSerialStream(backend, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(3 * time.Millisecond)
	value, offset, err := stream.ReadRTUByte(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if value != 0x7e || offset != 3*time.Millisecond {
		t.Fatalf("read = (%#x, %s), want (0x7e, 3ms)", value, offset)
	}
	if got := stream.RTUOffset(); got != 3*time.Millisecond {
		t.Fatalf("RTUOffset = %s, want 3ms", got)
	}
	if written, err := stream.WriteRTU(context.Background(), []byte{0x10, 0x64, 0, 0, 0}); err != nil || written != 5 {
		t.Fatalf("WriteRTU = (%d, %v), want (5, nil)", written, err)
	}
	if got := backend.writes; len(got) != 1 || string(got[0]) != string([]byte{0x10, 0x64, 0, 0, 0}) {
		t.Fatalf("writes = %#v", got)
	}
}

func TestRTUSerialStreamPassesCancellationAndClosesOnce(t *testing.T) {
	backend := &fakeRTUSerialBackend{readBlock: true}
	stream, err := newRTUSerialStream(backend, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := stream.ReadRTUByte(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("ReadRTUByte error = %v, want context cancellation", err)
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	if backend.closes != 1 {
		t.Fatalf("Close calls = %d, want 1", backend.closes)
	}
	if _, err := stream.WriteRTU(context.Background(), []byte{1}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("closed WriteRTU error = %v, want io.ErrClosedPipe", err)
	}
}

func TestRTUSerialStreamCarriesOpaquePrivateFunctionExchange(t *testing.T) {
	now := time.Unix(0, 0)
	request := newSessionPrivateFunctionRequest(t, 0x64, []byte{0})
	response := makePrivateFunctionRTUFrame(t, 0x10, request.FunctionCode(), []byte{0})
	reads := make([]serialRead, len(response))
	for index, value := range response {
		reads[index] = serialRead{value: value}
	}
	backend := &fakeRTUSerialBackend{
		reads:     reads,
		onTimeout: func() { now = now.Add(3 * time.Millisecond) },
	}
	stream, err := newRTUSerialStream(backend, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	session, err := NewRTUSession(RTUSessionConfig{
		Stream: stream, Timing: rtuTestTiming(t, 115200), Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	responses, err := session.Exchange(context.Background(), 0x10, request, DefaultPrivateFunctionResponsePolicy())
	if err != nil {
		t.Fatal(err)
	}
	if len(responses) != 1 || string(responses[0].Payload()) != string([]byte{0}) {
		t.Fatalf("responses = %#v", responses)
	}
	if len(backend.writes) != 1 {
		t.Fatalf("writes = %#v", backend.writes)
	}
}

func TestRTUSerialStreamShortWriteQuarantinesPrivateFunctionSession(t *testing.T) {
	backend := &fakeRTUSerialBackend{writeN: 1}
	stream, err := newRTUSerialStream(backend, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	session, err := NewRTUSession(RTUSessionConfig{
		Stream: stream, Timing: rtuTestTiming(t, 115200), Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	request := newSessionPrivateFunctionRequest(t, 0x65, nil)
	if _, err := session.Exchange(context.Background(), 0x10, request, DefaultPrivateFunctionResponsePolicy()); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short write error = %v, want io.ErrShortWrite", err)
	}
	if _, err := session.Exchange(context.Background(), 0x10, request, DefaultPrivateFunctionResponsePolicy()); err == nil {
		t.Fatal("quarantined successor accepted")
	}
	if len(backend.writes) != 1 {
		t.Fatalf("writes = %#v", backend.writes)
	}
}

func TestRegisterReadSerialObservations(t *testing.T) {
	for _, tc := range []struct {
		name, field string
		function    FunctionCode
		unit        byte
	}{
		{"continuous", "", FunctionReadHoldingRegisters, 7},
		{"consumer pause", "", FunctionReadInputRegisters, 11},
		{"separate timely observation", "", FunctionReadInputRegisters, 7},
		{"separate late observation", "rtu_inter_character_gap", FunctionReadHoldingRegisters, 11},
		{"wrong byte count", "byte_count", FunctionReadInputRegisters, 7},
		{"wrong CRC", "crc16", FunctionReadInputRegisters, 11},
		{"truncated", "rtu_read_response_length", FunctionReadHoldingRegisters, 7},
		{"trailing byte", "rtu_read_response_length", FunctionReadInputRegisters, 7},
		{"cancel after observation", "", FunctionReadHoldingRegisters, 11},
	} {
		t.Run(tc.name, func(t *testing.T) {
			address, quantity := uint16(9), uint16(29)
			if tc.function == FunctionReadHoldingRegisters {
				address, quantity = 0x1227, 17
			}
			words := make([]uint16, quantity)
			for i := range words {
				words[i] = uint16(2*i + int(tc.unit))
			}
			request, err := NewReadRegistersRequest(tc.function, address, quantity)
			if err != nil {
				t.Fatal(err)
			}
			requestADU := rtuTestFrame(tc.unit, byte(tc.function), byte(address>>8), byte(address), byte(quantity>>8), byte(quantity))
			backend := &serialObservationBackend{now: time.Unix(1, 0), reply: productionReadResponse(t, tc.unit, request, words)}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var wantEvidence []byte
			switch tc.name {
			case "consumer pause":
				backend.afterBody = func() { backend.now = backend.now.Add(rtuHostInterCharacter + time.Nanosecond) }
			case "separate timely observation":
				backend.splitBody = true
				backend.afterBody = func() { backend.now = backend.now.Add(time.Millisecond) }
			case "separate late observation":
				backend.splitBody = true
				backend.afterBody = func() { backend.now = backend.now.Add(rtuHostInterCharacter + time.Nanosecond) }
			case "wrong byte count":
				backend.reply[2]--
				wantEvidence = backend.reply[:3]
			case "wrong CRC":
				backend.reply[len(backend.reply)-1] ^= 1
			case "truncated":
				backend.reply = backend.reply[:len(backend.reply)-1]
			case "trailing byte":
				backend.reply = append(backend.reply, 0x5a)
			case "cancel after observation":
				backend.afterBody = cancel
			}
			stream, err := newRTUSerialStream(backend, backend.sample)
			if err != nil {
				t.Fatal(err)
			}
			endpoint := chunkedReadEndpoint(t, stream, 0)
			response, ev, err := endpoint.Read(ctx, tc.unit, request)
			if len(backend.writes) != 1 || !bytes.Equal(backend.writes[0], requestADU) {
				t.Fatalf("writes = %x, want one request %x", backend.writes, requestADU)
			}
			if tc.field == "" && tc.name != "cancel after observation" {
				if err != nil || !ev.Current || !ev.IntegrityValid || endpoint.fenced || !slices.Equal(response.Words, words) {
					t.Fatalf("read = %v, evidence bytes = %d, outcome = %s", err, len(ev.ResponseADU), ev.TerminalOutcome)
				}
			} else {
				if tc.name == "cancel after observation" {
					if !errors.Is(err, context.Canceled) {
						t.Fatalf("read = %v, want cancellation", err)
					}
				} else {
					var protocol *ProtocolError
					if !errors.As(err, &protocol) || protocol.Field != tc.field {
						t.Fatalf("read = %v, want %s", err, tc.field)
					}
				}
				if ev.Current || ev.IntegrityValid || !endpoint.fenced || ev.TerminalOutcome != "transport_fault" {
					t.Fatalf("read fault did not fence: %+v", ev)
				}
			}
			if wantEvidence == nil {
				wantEvidence = backend.reply
			}
			if !bytes.Equal(ev.ResponseADU, wantEvidence) {
				t.Fatalf("evidence bytes = %d, want %d", len(ev.ResponseADU), len(wantEvidence))
			}
			if backend.read != len(wantEvidence) {
				t.Fatalf("consumed %d bytes, want %d", backend.read, len(wantEvidence))
			}
			wantBodyCapacity := 2*len(words) + 2 // register bytes and CRC, excluding the header
			if tc.name == "wrong byte count" {
				wantBodyCapacity = 0
			}
			if backend.bodyCapacity != wantBodyCapacity {
				t.Fatalf("first body read capacity = %d, want %d", backend.bodyCapacity, wantBodyCapacity)
			}
		})
	}
}

type serialObservationBackend struct {
	fakeRTUSerialBackend
	now          time.Time
	reply        []byte
	read         int
	bodyCapacity int
	splitBody    bool
	afterBody    func()
}

func (backend *serialObservationBackend) receive(ctx context.Context, data []byte) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if len(backend.writes) == 0 || backend.read == len(backend.reply) {
		backend.now = backend.now.Add(rtuHostInterCharacter)
		return 0, context.DeadlineExceeded
	}
	if backend.read == 3 {
		backend.bodyCapacity = len(data)
		if backend.splitBody {
			data = data[:1]
		}
	}
	n := copy(data, backend.reply[backend.read:])
	backend.read += n
	return n, nil
}

func (backend *serialObservationBackend) sample() time.Time {
	now := backend.now
	if backend.read > 3 && backend.afterBody != nil {
		backend.afterBody()
		backend.afterBody = nil
	}
	return now
}

type serialRead struct {
	value byte
	err   error
}

type fakeRTUSerialBackend struct {
	mu        sync.Mutex
	reads     []serialRead
	readBlock bool
	onTimeout func()
	writes    [][]byte
	writeN    int
	closes    int
}

func (backend *fakeRTUSerialBackend) receive(ctx context.Context, data []byte) (int, error) {
	backend.mu.Lock()
	if len(backend.reads) != 0 {
		read := backend.reads[0]
		backend.reads = backend.reads[1:]
		backend.mu.Unlock()
		if read.err != nil {
			return 0, read.err
		}
		data[0] = read.value
		return 1, nil
	}
	block := backend.readBlock
	backend.mu.Unlock()
	if block {
		<-ctx.Done()
		return 0, ctx.Err()
	}
	<-ctx.Done()
	backend.mu.Lock()
	if backend.onTimeout != nil {
		backend.onTimeout()
	}
	backend.mu.Unlock()
	return 0, ctx.Err()
}

func (backend *fakeRTUSerialBackend) Write(ctx context.Context, frame []byte) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	backend.writes = append(backend.writes, append([]byte(nil), frame...))
	if backend.writeN != 0 {
		return backend.writeN, nil
	}
	return len(frame), nil
}

func (backend *fakeRTUSerialBackend) Close() error {
	backend.mu.Lock()
	defer backend.mu.Unlock()
	backend.closes++
	return nil
}
