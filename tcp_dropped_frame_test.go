package modbus

import (
	"context"
	"errors"
	"net"
	"reflect"
	"sync"
	"testing"
	"time"
)

func waitingTestReservation(
	t *testing.T,
	owner *TCPConnectionOwner,
	unitID byte,
) TCPReservation {
	t.Helper()
	request, err := NewReadRegistersRequest(FunctionReadHoldingRegisters, 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	reservation, err := owner.ReserveRead(unitID, request)
	if err != nil {
		t.Fatal(err)
	}
	if err := owner.MarkWriteInvoked(reservation); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.RecordTransmit(reservation, TransmitComplete); err != nil {
		t.Fatal(err)
	}
	return reservation
}

func correlateTestReply(
	t *testing.T,
	owner *TCPConnectionOwner,
	transactionID uint16,
	unitID byte,
	function FunctionCode,
) WireResponse {
	t.Helper()
	response, err := owner.Correlate(
		1,
		testTCPFrame(t, transactionID, unitID, []byte{byte(function), 2, 0, 1}),
	)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func requireDroppedFrame(
	t *testing.T,
	response WireResponse,
	want DiagnosticFrameProvenance,
) {
	t.Helper()
	if got := response.DiagnosticProvenance(); got != want {
		t.Fatalf("diagnostic provenance = %#v, want %#v", got, want)
	}
	if response.Outcome() != WireDroppedUncorrelated ||
		response.Deliverable() ||
		response.DiagnosticFrameID() == 0 ||
		response.WireResponseID() != 0 ||
		response.PhysicalRequestID() != 0 ||
		response.Provenance() != (WireProvenance{}) ||
		response.Words() != nil {
		t.Fatalf("dropped frame claimed a request: %#v", response)
	}
	if _, ok := response.DeviceIDSegment(); ok {
		t.Fatal("dropped frame carries a device identity segment")
	}
	if _, ok := response.DeviceIDPage(); ok {
		t.Fatal("dropped frame carries a device identity page")
	}
}

// droppedTestFrame is the provenance of a frame dropped on generation one. A
// zero requestedUnit means that no request is recorded.
func droppedTestFrame(
	transactionID uint16,
	unitID byte,
	function FunctionCode,
	disposition TransactionDisposition,
	requestedUnit byte,
) DiagnosticFrameProvenance {
	want := DiagnosticFrameProvenance{
		Endpoint:                    "tcp://192.0.2.10:502",
		ReceivedTransportGeneration: 1,
		ActiveTransportGeneration:   1,
		UnitID:                      unitID,
		ReceivedFunction:            function,
		TransactionID:               transactionID,
		TransactionIDPresent:        true,
		TransactionDisposition:      disposition,
	}
	if requestedUnit != 0 {
		want.RequestedUnitID = requestedUnit
		want.RequestedFunction = FunctionReadHoldingRegisters
	}
	return want
}

func TestDroppedFrameReportsLiveTransactionUntilItsReply(t *testing.T) {
	for _, transactionID := range []uint16{0, 0x1234} {
		owner := newTestConnectionOwner(t, 2, 2)
		owner.nextTransactionID = transactionID
		reservation := waitingTestReservation(t, owner, 3)
		if reservation.TransactionID() != transactionID {
			t.Fatalf("transaction = %d", reservation.TransactionID())
		}
		for _, frame := range []struct {
			offset        uint16
			unitID        byte
			function      FunctionCode
			disposition   TransactionDisposition
			requestedUnit byte
		}{
			{0, 4, FunctionReadHoldingRegisters, TransactionActive, 3},
			{0, 3, FunctionReadInputRegisters, TransactionActive, 3},
			{0, 4, FunctionReadHoldingRegisters | 0x80, TransactionActive, 3},
			{7, 3, FunctionReadHoldingRegisters, TransactionUnknown, 0},
		} {
			received := transactionID + frame.offset
			requireDroppedFrame(
				t,
				correlateTestReply(t, owner, received, frame.unitID, frame.function),
				droppedTestFrame(received, frame.unitID, frame.function,
					frame.disposition, frame.requestedUnit),
			)
		}
		reply := correlateTestReply(
			t, owner, transactionID, 3, FunctionReadHoldingRegisters,
		)
		if reply.Outcome() != WireSuccessfulData || !reply.Deliverable() ||
			reply.PhysicalRequestID() != reservation.PhysicalRequestID() ||
			reply.DiagnosticProvenance() != (DiagnosticFrameProvenance{}) {
			t.Fatalf("legitimate reply = %#v", reply)
		}
		requireDroppedFrame(
			t,
			correlateTestReply(t, owner, transactionID, 3, FunctionReadHoldingRegisters),
			droppedTestFrame(transactionID, 3, FunctionReadHoldingRegisters,
				TransactionRetired, 0),
		)
	}
}

func TestDroppedFrameReportsAbandonedTransaction(t *testing.T) {
	abandon := map[string]func(*TCPConnectionOwner, TCPReservation) error{
		"timeout": func(owner *TCPConnectionOwner, reservation TCPReservation) error {
			return owner.AbandonResponseWait(reservation, AbandonTimeout)
		},
		"cancellation": func(owner *TCPConnectionOwner, reservation TCPReservation) error {
			return owner.AbandonResponseWait(reservation, AbandonCancellation)
		},
		"expiry": func(owner *TCPConnectionOwner, reservation TCPReservation) error {
			owner.inFlight[reservation.TransactionID()].deadlineOffset = time.Second
			_, _, err := owner.abandonExpired(time.Second)
			return err
		},
	}
	for name, abandonRequest := range abandon {
		t.Run(name, func(t *testing.T) {
			owner := newTestConnectionOwner(t, 2, 1)
			abandoned := waitingTestReservation(t, owner, 3)
			if err := abandonRequest(owner, abandoned); err != nil {
				t.Fatal(err)
			}
			live := waitingTestReservation(t, owner, 5)
			requireDroppedFrame(
				t,
				correlateTestReply(t, owner, abandoned.TransactionID(), 4,
					FunctionReadHoldingRegisters),
				droppedTestFrame(abandoned.TransactionID(), 4,
					FunctionReadHoldingRegisters, TransactionAbandoned, 3),
			)
			late := correlateTestReply(
				t, owner, abandoned.TransactionID(), 3, FunctionReadHoldingRegisters,
			)
			if late.Outcome() != WireLateAfterAbandonment || late.Deliverable() ||
				late.PhysicalRequestID() != abandoned.PhysicalRequestID() {
				t.Fatalf("late reply = %#v", late)
			}
			reply := correlateTestReply(
				t, owner, live.TransactionID(), 5, FunctionReadHoldingRegisters,
			)
			if !reply.Deliverable() ||
				reply.PhysicalRequestID() != live.PhysicalRequestID() {
				t.Fatalf("live reply = %#v", reply)
			}
		})
	}
}

func TestDroppedFrameReportsTransactionsOfClosedOwner(t *testing.T) {
	owner := newTestConnectionOwner(t, 3, 1)
	first := waitingTestReservation(t, owner, 3)
	if err := owner.AbandonResponseWait(first, AbandonTimeout); err != nil {
		t.Fatal(err)
	}
	closing := waitingTestReservation(t, owner, 5)
	sibling := waitingTestReservation(t, owner, 6)
	request, _ := NewReadRegistersRequest(FunctionReadHoldingRegisters, 0, 1)
	unsent, err := owner.ReserveRead(7, request)
	if err != nil {
		t.Fatal(err)
	}
	// The tombstone table is full, so this closes the owner.
	_, err = owner.AbandonAfterWrite(closing, AbandonTimeout)
	_ = requireProtocolError(t, err, ErrorInvalidRange)
	for _, test := range []struct {
		transactionID uint16
		disposition   TransactionDisposition
		requestedUnit byte
	}{
		{closing.TransactionID(), TransactionAbandoned, 5},
		{sibling.TransactionID(), TransactionRetired, 0},
		{unsent.TransactionID(), TransactionUnknown, 0},
	} {
		requireDroppedFrame(
			t,
			correlateTestReply(t, owner, test.transactionID, 9,
				FunctionReadHoldingRegisters),
			droppedTestFrame(test.transactionID, 9, FunctionReadHoldingRegisters,
				test.disposition, test.requestedUnit),
		)
	}
}

func TestDroppedFrameReportsAbandonedTransactionAfterCleanup(t *testing.T) {
	cleanups := map[string]func(*TCPConnectionOwner){
		"close":  (*TCPConnectionOwner).Close,
		"retire": (*TCPConnectionOwner).retire,
		"transport loss": func(owner *TCPConnectionOwner) {
			owner.loseTransport(nil)
		},
	}
	for name, cleanup := range cleanups {
		t.Run(name, func(t *testing.T) {
			owner := newTestConnectionOwner(t, 2, 1)
			held := waitingTestReservation(t, owner, 3)
			if err := owner.AbandonResponseWait(held, AbandonCancellation); err != nil {
				t.Fatal(err)
			}
			closing := waitingTestReservation(t, owner, 5)
			// The tombstone table is full, so this one is held apart.
			_, err := owner.AbandonAfterWrite(closing, AbandonTimeout)
			_ = requireProtocolError(t, err, ErrorInvalidRange)
			cleanup(owner)
			for _, transactionID := range []uint16{
				held.TransactionID(), closing.TransactionID(),
			} {
				requireDroppedFrame(
					t,
					correlateTestReply(t, owner, transactionID, 3,
						FunctionReadHoldingRegisters),
					droppedTestFrame(transactionID, 3, FunctionReadHoldingRegisters,
						TransactionRetired, 0),
				)
			}
			requireDroppedFrame(
				t,
				correlateTestReply(t, owner, 7, 3, FunctionReadHoldingRegisters),
				droppedTestFrame(7, 3, FunctionReadHoldingRegisters,
					TransactionUnknown, 0),
			)
		})
	}
}

func TestDroppedFrameSeparatesUnsentAndEarlyTransactions(t *testing.T) {
	owner := newTestConnectionOwner(t, 2, 1)
	request, _ := NewReadRegistersRequest(FunctionReadHoldingRegisters, 0, 1)
	reservation, _ := owner.ReserveRead(3, request)
	requireState := func(want TransactionDisposition, requestedUnit byte) {
		t.Helper()
		requireDroppedFrame(
			t,
			correlateTestReply(t, owner, 0, 4, FunctionReadHoldingRegisters),
			droppedTestFrame(0, 4, FunctionReadHoldingRegisters, want, requestedUnit),
		)
	}
	requireState(TransactionUnknown, 0)
	if err := owner.MarkWriteInvoked(reservation); err != nil {
		t.Fatal(err)
	}
	requireState(TransactionActive, 3)
	early := correlateTestReply(t, owner, 0, 3, FunctionReadHoldingRegisters)
	if !early.Deliverable() {
		t.Fatalf("early reply = %#v", early)
	}
	requireState(TransactionRetired, 0)
	if _, err := owner.RecordTransmit(reservation, TransmitComplete); err != nil {
		t.Fatal(err)
	}
}

func TestDroppedFrameReportsStaleGeneration(t *testing.T) {
	owner := newTestConnectionOwner(t, 1, 1)
	completed := waitingTestReservation(t, owner, 3)
	if reply := correlateTestReply(
		t, owner, completed.TransactionID(), 3, FunctionReadHoldingRegisters,
	); !reply.Deliverable() {
		t.Fatalf("reply = %#v", reply)
	}
	owner.Close()
	if generation := owner.Reconnect(); generation != 2 {
		t.Fatalf("generation = %d", generation)
	}
	frame := testTCPFrame(t, 0, 3, []byte{3, 2, 0, 1})
	dropped, err := owner.Correlate(2, frame)
	if err != nil {
		t.Fatal(err)
	}
	want := droppedTestFrame(0, 3, FunctionReadHoldingRegisters, TransactionUnknown, 0)
	want.ReceivedTransportGeneration = 2
	want.ActiveTransportGeneration = 2
	requireDroppedFrame(t, dropped, want)

	live := waitingTestReservation(t, owner, 3)
	if live.TransactionID() != 0 {
		t.Fatalf("transaction = %d", live.TransactionID())
	}
	want = droppedTestFrame(0, 3, FunctionReadHoldingRegisters,
		TransactionStaleGeneration, 0)
	want.ActiveTransportGeneration = 2
	requireDroppedFrame(
		t,
		correlateTestReply(t, owner, 0, 3, FunctionReadHoldingRegisters),
		want,
	)
	reply, err := owner.Correlate(2, frame)
	if err != nil || !reply.Deliverable() ||
		reply.PhysicalRequestID() != live.PhysicalRequestID() {
		t.Fatalf("reply = %#v, %v", reply, err)
	}
}

func TestDiagnosticWithoutTransactionIdentifierStaysAbsent(t *testing.T) {
	owner := newTestConnectionOwner(t, 1, 1)
	live := waitingTestReservation(t, owner, 3)
	if live.TransactionID() != 0 {
		t.Fatalf("transaction = %d", live.TransactionID())
	}
	dropped, err := owner.Correlate(1, TCPADU{})
	if err != nil {
		t.Fatal(err)
	}
	requireDroppedFrame(t, dropped, DiagnosticFrameProvenance{
		Endpoint:                    "tcp://192.0.2.10:502",
		ReceivedTransportGeneration: 1,
		ActiveTransportGeneration:   1,
	})
}

func TestWireIdentityExhaustionKeepsTransactionStateAtReceipt(t *testing.T) {
	owner := newTestConnectionOwner(t, 1, 1)
	live := waitingTestReservation(t, owner, 3)
	owner.nextWireResponseID = 0
	for _, want := range []TransactionDisposition{
		TransactionActive,
		TransactionRetired,
	} {
		dropped, err := owner.Correlate(
			1,
			testTCPFrame(t, live.TransactionID(), 4, []byte{3, 2, 0, 1}),
		)
		_ = requireProtocolError(t, err, ErrorInvalidRange)
		requireDroppedFrame(t, dropped, droppedTestFrame(
			live.TransactionID(), 4, FunctionReadHoldingRegisters, want, 3,
		))
		if !owner.Closed() {
			t.Fatal("wire identity exhaustion kept the owner open")
		}
	}
}

func readTestBatch(
	t *testing.T,
	endpoint *TCPEndpoint,
	connection TCPConnectionHandle,
	peer net.Conn,
	frame []byte,
) (TCPReadBatch, error) {
	t.Helper()
	sent := endpointSendFrame(peer, frame)
	batch, readErr := endpoint.Read(context.Background(), connection)
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	if len(batch.Responses) != 1 {
		t.Fatalf("responses = %#v, %v", batch.Responses, readErr)
	}
	return batch, readErr
}

func requireDroppedBatch(
	t *testing.T,
	batch TCPReadBatch,
	want DiagnosticFrameProvenance,
) {
	t.Helper()
	requireDroppedFrame(t, batch.Responses[0], want)
	if len(batch.Views) != 0 || len(batch.DeviceIDs) != 0 {
		t.Fatalf("dropped frame published a result: %#v", batch)
	}
}

func TestReceiveBatchReportsDroppedTransactionState(t *testing.T) {
	clock := &virtualTCPClock{}
	sink := &recordingTCPEventSink{}
	endpoint, err := NewTCPEndpoint(endpointConfigForTest(clock, sink))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = endpoint.Close() }()
	client, peer := net.Pipe()
	defer func() { _ = peer.Close() }()
	connection, err := endpoint.openTestConnection(client)
	if err != nil {
		t.Fatal(err)
	}
	send := func(timeout time.Duration, identity uint64) (TCPRequestHandle, []byte) {
		t.Helper()
		request, err := endpoint.EnqueueRead(
			endpointPlan(t, connection, timeout, identity, uint16(identity*10)),
		)
		if err != nil {
			t.Fatal(err)
		}
		dispatch, ok := endpoint.Dispatch()
		if !ok {
			t.Fatal("dispatch missing")
		}
		return request, endpointWriteOne(t, endpoint, dispatch, peer)
	}
	expect := func(
		frame []byte,
		disposition TransactionDisposition,
		requestedUnit byte,
	) {
		t.Helper()
		batch, err := readTestBatch(t, endpoint, connection, peer, frame)
		if err != nil {
			t.Fatal(err)
		}
		transactionID := uint16(frame[0])<<8 | uint16(frame[1])
		want := droppedTestFrame(
			transactionID, frame[6], FunctionCode(frame[7]), disposition, requestedUnit,
		)
		want.ConnectionID = connection.ConnectionID()
		want.ReceivedTransportGeneration = connection.Generation()
		want.ActiveTransportGeneration = connection.Generation()
		requireDroppedBatch(t, batch, want)
		events := sink.snapshot()
		event := events[len(events)-1]
		if event.Kind != TCPEventResponseReceive ||
			event.DiagnosticFrameID != batch.Responses[0].DiagnosticFrameID() ||
			event.TransactionID != transactionID ||
			event.RequestID != 0 || event.PhysicalRequestID != 0 ||
			event.WireOutcome != WireDroppedUncorrelated {
			t.Fatalf("receive event = %#v", event)
		}
	}
	deliver := func(wire []byte, word uint16) {
		t.Helper()
		batch, err := readTestBatch(
			t, endpoint, connection, peer, endpointResponse(wire, 1, word),
		)
		if err != nil || len(batch.Views) != 1 ||
			!batch.Responses[0].Deliverable() ||
			!reflect.DeepEqual(batch.Responses[0].Words(), []uint16{word}) {
			t.Fatalf("legitimate reply = %#v, %v", batch, err)
		}
	}

	_, first := send(20*time.Second, 1)
	_, second := send(20*time.Second, 2)
	if first[1] != 0 || second[1] != 1 {
		t.Fatalf("transactions = %x, %x", first[:2], second[:2])
	}
	for _, wire := range [][]byte{first, second} {
		expect(endpointResponse(wire, 2, 0x5678), TransactionActive, 1)
		wrongFunction := endpointResponse(wire, 1, 0x5678)
		wrongFunction[7] = byte(FunctionReadInputRegisters)
		expect(wrongFunction, TransactionActive, 1)
	}
	expect(endpointResponse([]byte{0x7f, 0xff}, 1, 0x5678), TransactionUnknown, 0)
	deliver(first, 0x1111)
	expect(endpointResponse(first, 2, 0x5678), TransactionRetired, 0)

	cancelled, third := send(20*time.Second, 3)
	if err := endpoint.Cancel(cancelled); err != nil {
		t.Fatal(err)
	}
	expect(endpointResponse(third, 2, 0x5678), TransactionAbandoned, 1)

	_, fourth := send(time.Second, 4)
	clock.Advance(time.Second)
	batch, err := readTestBatch(
		t, endpoint, connection, peer, endpointResponse(fourth, 2, 0x5678),
	)
	if err != nil && !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if got := batch.Responses[0].DiagnosticProvenance(); got.TransactionDisposition != TransactionAbandoned ||
		len(batch.Views) != 0 {
		t.Fatalf("expired transaction = %#v", batch)
	}
	deliver(second, 0x2222)
}

func TestReceiveBatchKeepsFrameThatExhaustsWireIdentity(t *testing.T) {
	sink := &recordingTCPEventSink{}
	endpoint, err := NewTCPEndpoint(endpointConfigForTest(&virtualTCPClock{}, sink))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = endpoint.Close() }()
	client, peer := net.Pipe()
	defer func() { _ = peer.Close() }()
	connection, err := endpoint.openTestConnection(client)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := endpoint.EnqueueRead(
		endpointPlan(t, connection, 20*time.Second, 1, 10),
	); err != nil {
		t.Fatal(err)
	}
	dispatch, ok := endpoint.Dispatch()
	if !ok {
		t.Fatal("dispatch missing")
	}
	wire := endpointWriteOne(t, endpoint, dispatch, peer)
	endpoint.mu.Lock()
	live, ok := endpoint.connectionLocked(connection)
	endpoint.mu.Unlock()
	if !ok {
		t.Fatal("connection missing")
	}
	owner := live.lease.ownerForEndpoint()
	owner.mu.Lock()
	owner.nextWireResponseID = 0
	owner.mu.Unlock()

	batch, readErr := readTestBatch(
		t, endpoint, connection, peer, endpointResponse(wire, 2, 0x5678),
	)
	var protocolErr *ProtocolError
	if !errors.As(readErr, &protocolErr) || protocolErr.Field != "wire_response_id" {
		t.Fatalf("read error = %v", readErr)
	}
	want := droppedTestFrame(0, 2, FunctionReadHoldingRegisters, TransactionActive, 1)
	want.ConnectionID = connection.ConnectionID()
	want.ReceivedTransportGeneration = connection.Generation()
	want.ActiveTransportGeneration = connection.Generation()
	requireDroppedBatch(t, batch, want)
	received := 0
	for _, event := range sink.snapshot() {
		if event.Kind != TCPEventResponseReceive {
			continue
		}
		received++
		if event.DiagnosticFrameID != batch.Responses[0].DiagnosticFrameID() ||
			event.WireOutcome != WireDroppedUncorrelated ||
			event.RequestID != 0 || event.PhysicalRequestID != 0 {
			t.Fatalf("receive event = %#v", event)
		}
	}
	if received != 1 || !owner.Closed() {
		t.Fatalf("receive events = %d, closed = %t", received, owner.Closed())
	}
}

type pausedCloseConn struct {
	net.Conn
	closing chan struct{}
	release chan struct{}
	once    sync.Once
}

func (conn *pausedCloseConn) Unwrap() net.Conn { return conn.Conn }

func (*pausedCloseConn) modbusTCPTrustedDecorator() {}

func (conn *pausedCloseConn) Close() error {
	conn.once.Do(func() {
		close(conn.closing)
		<-conn.release
	})
	return conn.Conn.Close()
}

func TestCanceledReadLeavesTerminalFrameToItsOwnRead(t *testing.T) {
	endpoint, err := NewTCPEndpoint(endpointConfigForTest(&virtualTCPClock{}, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = endpoint.Close() }()
	client, peer := net.Pipe()
	defer func() { _ = peer.Close() }()
	paused := &pausedCloseConn{
		Conn:    client,
		closing: make(chan struct{}),
		release: make(chan struct{}),
	}
	release := sync.OnceFunc(func() { close(paused.release) })
	defer release()
	connection, err := endpoint.openTestConnection(paused)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := endpoint.EnqueueRead(
		endpointPlan(t, connection, 20*time.Second, 1, 10),
	); err != nil {
		t.Fatal(err)
	}
	dispatch, ok := endpoint.Dispatch()
	if !ok {
		t.Fatal("dispatch missing")
	}
	wire := endpointWriteOne(t, endpoint, dispatch, peer)
	endpoint.mu.Lock()
	owner := endpoint.connections[connection.ConnectionID()].lease.ownerForEndpoint()
	endpoint.mu.Unlock()
	owner.mu.Lock()
	owner.nextWireResponseID = 0
	owner.mu.Unlock()

	type readResult struct {
		batch TCPReadBatch
		err   error
	}
	first := make(chan readResult, 1)
	go func() {
		batch, err := endpoint.Read(context.Background(), connection)
		first <- readResult{batch: batch, err: err}
	}()
	if err := <-endpointSendFrame(peer, endpointResponse(wire, 2, 0x5678)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-paused.closing:
	case <-time.After(5 * time.Second):
		t.Fatal("first read did not close the socket")
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	batch, err := endpoint.Read(canceled, connection)
	if !errors.Is(err, context.Canceled) || len(batch.Responses) != 0 {
		t.Fatalf("canceled read = %#v, %v", batch, err)
	}
	release()
	result := <-first
	if protocolErr := requireProtocolError(t, result.err, ErrorInvalidRange); protocolErr.Field != "wire_response_id" {
		t.Fatalf("first read error = %v", result.err)
	}
	if len(result.batch.Responses) != 1 {
		t.Fatalf("first read lost its frame: %#v", result.batch)
	}
	want := droppedTestFrame(0, 2, FunctionReadHoldingRegisters, TransactionActive, 1)
	want.ConnectionID = connection.ConnectionID()
	want.ReceivedTransportGeneration = connection.Generation()
	want.ActiveTransportGeneration = connection.Generation()
	requireDroppedBatch(t, result.batch, want)
}

func TestReconnectedSocketDoesNotInheritTransactionState(t *testing.T) {
	endpoint, err := NewTCPEndpoint(endpointConfigForTest(&virtualTCPClock{}, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = endpoint.Close() }()
	var identity uint64
	open := func(requests int) (TCPConnectionHandle, net.Conn, [][]byte) {
		t.Helper()
		client, peer := net.Pipe()
		connection, err := endpoint.openTestConnection(client)
		if err != nil {
			t.Fatal(err)
		}
		var wires [][]byte
		for range requests {
			identity++
			if _, err := endpoint.EnqueueRead(endpointPlan(
				t, connection, 10*time.Second, identity, uint16(identity*10),
			)); err != nil {
				t.Fatal(err)
			}
			dispatch, ok := endpoint.Dispatch()
			if !ok {
				t.Fatal("dispatch missing")
			}
			wires = append(wires, endpointWriteOne(t, endpoint, dispatch, peer))
		}
		return connection, peer, wires
	}

	before, beforePeer, wires := open(2)
	defer func() { _ = beforePeer.Close() }()
	for _, wire := range wires {
		batch, err := readTestBatch(
			t, endpoint, before, beforePeer, endpointResponse(wire, 1, 0x1111),
		)
		if err != nil || len(batch.Views) != 1 {
			t.Fatalf("reply = %#v, %v", batch, err)
		}
	}
	after, afterPeer, current := open(1)
	defer func() { _ = afterPeer.Close() }()
	if before.Generation() == after.Generation() || wires[1][1] != 1 {
		t.Fatalf("generation = %d, wires = %x", after.Generation(), wires)
	}
	// Only the earlier socket used transaction one.
	batch, err := readTestBatch(
		t, endpoint, after, afterPeer, endpointResponse(wires[1], 1, 0x5678),
	)
	if err != nil {
		t.Fatal(err)
	}
	want := droppedTestFrame(1, 1, FunctionReadHoldingRegisters, TransactionUnknown, 0)
	want.ConnectionID = after.ConnectionID()
	want.ReceivedTransportGeneration = after.Generation()
	want.ActiveTransportGeneration = after.Generation()
	requireDroppedBatch(t, batch, want)
	batch, err = readTestBatch(
		t, endpoint, after, afterPeer, endpointResponse(current[0], 1, 0x2222),
	)
	if err != nil || len(batch.Views) != 1 {
		t.Fatalf("reply = %#v, %v", batch, err)
	}
}
