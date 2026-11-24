package modbus

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestRegisterWriteTCPReadHoldsWrite(t *testing.T) {
	endpoint := registerWriteNewTCP(t, nil)
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	handle := registerWriteOpen(t, endpoint, client)
	generation := handle.Generation()
	if _, err := endpoint.EnqueueRead(endpointPlan(t, handle, 30*time.Second, 1, 0)); err != nil {
		t.Fatal(err)
	}
	dispatch, ok := endpoint.Dispatch()
	if !ok {
		t.Fatal("read was not dispatched")
	}
	request := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 12)
		if _, err := io.ReadFull(server, buf); err != nil {
			request <- nil
			return
		}
		request <- append([]byte(nil), buf...)
	}()
	if _, err := endpoint.Write(context.Background(), dispatch); err != nil {
		t.Fatal(err)
	}
	readRequest := <-request
	if readRequest == nil {
		t.Fatal("read request missing")
	}
	writeDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_, err := endpoint.WriteSingleRegister(ctx, handle, 17, 1, 3, func(RegisterWriteAdmissionRequest) bool { return true })
		writeDone <- err
	}()
	if registerWritePeek(server) {
		t.Fatal("write was sent while a read awaited its reply")
	}
	writeRequest := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 12)
		if _, err := io.ReadFull(server, buf); err != nil {
			writeRequest <- nil
			return
		}
		_, _ = server.Write(buf)
		writeRequest <- buf
	}()
	go func() {
		_, _ = server.Write(endpointResponse(readRequest, 1, 4))
	}()
	if _, err := endpoint.Read(context.Background(), handle); err != nil {
		t.Fatal(err)
	}
	if err := registerWriteWaitErr(t, writeDone); err != nil || handle.Generation() != generation || endpoint.writeRecovery {
		t.Fatalf("write=%v generation=%d recovery=%v", err, handle.Generation(), endpoint.writeRecovery)
	}
	if got := <-writeRequest; got == nil {
		t.Fatal("held write was not sent after the read reply")
	}
}

func TestRegisterWriteTCPWriteHoldsRead(t *testing.T) {
	registerWriteTCPWriteHolds(t, false)
}

func TestRegisterWriteTCPOtherConnectionReadHoldsWrite(t *testing.T) {
	endpoint := registerWriteNewTCP(t, nil)
	readClient, readServer := net.Pipe()
	writeClient, writeServer := net.Pipe()
	t.Cleanup(func() {
		_ = readClient.Close()
		_ = readServer.Close()
		_ = writeClient.Close()
		_ = writeServer.Close()
	})
	readHandle := registerWriteOpen(t, endpoint, readClient)
	writeHandle := registerWriteOpen(t, endpoint, writeClient)
	generation := writeHandle.Generation()
	if _, err := endpoint.EnqueueRead(endpointPlan(t, readHandle, 30*time.Second, 1, 2)); err != nil {
		t.Fatal(err)
	}
	dispatch, ok := endpoint.Dispatch()
	if !ok {
		t.Fatal("read was not dispatched")
	}
	request := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 12)
		if _, err := io.ReadFull(readServer, buf); err != nil {
			request <- nil
			return
		}
		request <- append([]byte(nil), buf...)
	}()
	if _, err := endpoint.Write(context.Background(), dispatch); err != nil {
		t.Fatal(err)
	}
	readRequest := <-request
	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_, err := endpoint.WriteSingleRegister(ctx, writeHandle, 17, 8, 9, func(RegisterWriteAdmissionRequest) bool { return true })
		done <- err
	}()
	if registerWritePeek(writeServer) {
		t.Fatal("write on the other connection was sent while a read awaited its reply")
	}
	go func() {
		buf := make([]byte, 12)
		if _, err := io.ReadFull(writeServer, buf); err != nil {
			return
		}
		_, _ = writeServer.Write(buf)
	}()
	go func() {
		_, _ = readServer.Write(endpointResponse(readRequest, 1, 4))
	}()
	if _, err := endpoint.Read(context.Background(), readHandle); err != nil {
		t.Fatal(err)
	}
	if err := registerWriteWaitErr(t, done); err != nil || writeHandle.Generation() != generation || endpoint.writeRecovery {
		t.Fatalf("write=%v generation=%d recovery=%v", err, writeHandle.Generation(), endpoint.writeRecovery)
	}
}

func TestRegisterWriteTCPOtherConnectionWriteHoldsRead(t *testing.T) {
	registerWriteTCPWriteHolds(t, true)
}

func registerWriteTCPWriteHolds(t *testing.T, otherConnection bool) {
	t.Helper()
	started := make(chan struct{})
	release := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	endpoint := registerWriteNewTCP(t, nil)
	writeClient, writeServer := net.Pipe()
	readClient, readServer := writeClient, writeServer
	if otherConnection {
		readClient, readServer = net.Pipe()
	}
	t.Cleanup(func() {
		_ = writeClient.Close()
		_ = writeServer.Close()
		if otherConnection {
			_ = readClient.Close()
			_ = readServer.Close()
		}
	})
	race := &registerWriteRaceConn{Conn: writeClient, started: started, release: release}
	writeHandle := registerWriteOpen(t, endpoint, race)
	readHandle := writeHandle
	if otherConnection {
		readHandle = registerWriteOpen(t, endpoint, readClient)
	}
	generation := readHandle.Generation()
	registerWritePinTransaction(endpoint, writeHandle, 1)
	ack := registerWriteDecode(t, "000100000006110600010003")
	go func() {
		buf := make([]byte, 12)
		_, _ = io.ReadFull(writeServer, buf)
		_, _ = writeServer.Write(ack)
		if !otherConnection {
			buf = make([]byte, 12)
			_, _ = io.ReadFull(writeServer, buf)
			_, _ = writeServer.Write(endpointResponse(buf, 1, 6))
		}
	}()
	if otherConnection {
		go func() {
			buf := make([]byte, 12)
			_, _ = io.ReadFull(readServer, buf)
			_, _ = readServer.Write(endpointResponse(buf, 1, 6))
		}()
	}
	writeDone := make(chan error, 1)
	go func() {
		_, err := endpoint.WriteSingleRegister(context.Background(), writeHandle, 17, 1, 3, func(RegisterWriteAdmissionRequest) bool { return true })
		writeDone <- err
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("write did not start")
	}
	if _, err := endpoint.EnqueueRead(endpointPlan(t, readHandle, 30*time.Second, 3, 5)); err != nil {
		t.Fatal(err)
	}
	dispatched := make(chan TCPDispatch, 1)
	go func() {
		dispatch, ok := endpoint.Dispatch()
		if !ok {
			dispatch = TCPDispatch{}
		}
		dispatched <- dispatch
	}()
	select {
	case <-dispatched:
		t.Fatal("read was dispatched while a write was in flight")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if err := registerWriteWaitErr(t, writeDone); err != nil {
		t.Fatal(err)
	}
	dispatch := registerWriteWaitDispatch(t, dispatched)
	ctx, cancel := registerWriteContext()
	defer cancel()
	if _, err := endpoint.Write(ctx, dispatch); err != nil {
		t.Fatal(err)
	}
	if _, err := endpoint.Read(ctx, readHandle); err != nil {
		t.Fatal(err)
	}
	if readHandle.Generation() != generation || endpoint.writeRecovery {
		t.Fatalf("generation=%d recovery=%v", readHandle.Generation(), endpoint.writeRecovery)
	}
}

func TestRegisterWriteTCPReadsStayConcurrent(t *testing.T) {
	endpoint := registerWriteNewTCP(t, nil)
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	handle := registerWriteOpen(t, endpoint, client)
	if _, err := endpoint.EnqueueRead(endpointPlan(t, handle, 30*time.Second, 1, 0)); err != nil {
		t.Fatal(err)
	}
	if _, err := endpoint.EnqueueRead(endpointPlan(t, handle, 30*time.Second, 2, 1)); err != nil {
		t.Fatal(err)
	}
	first, ok := endpoint.Dispatch()
	if !ok {
		t.Fatal("first read was not dispatched")
	}
	second, ok := endpoint.Dispatch()
	if !ok {
		t.Fatal("second read was not dispatched")
	}
	frames := make(chan []byte, 2)
	go func() {
		for count := 0; count < 2; count++ {
			buf := make([]byte, 12)
			if _, err := io.ReadFull(server, buf); err != nil {
				frames <- nil
				return
			}
			frames <- append([]byte(nil), buf...)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := endpoint.Write(ctx, first); err != nil {
		t.Fatal(err)
	}
	if _, err := endpoint.Write(ctx, second); err != nil {
		t.Fatal(err)
	}
	var requests [][]byte
	for count := 0; count < 2; count++ {
		select {
		case frame := <-frames:
			if frame == nil {
				t.Fatal("concurrent read was not sent")
			}
			requests = append(requests, frame)
		case <-time.After(3 * time.Second):
			t.Fatal("second read was not in flight with the first")
		}
	}
	readDone := make(chan error, 2)
	for count := 0; count < 2; count++ {
		go func() {
			_, err := endpoint.Read(context.Background(), handle)
			readDone <- err
		}()
	}
	for _, request := range requests {
		if _, err := server.Write(endpointResponse(request, 1, 1)); err != nil {
			t.Fatal(err)
		}
	}
	for count := 0; count < 2; count++ {
		if err := <-readDone; err != nil {
			t.Fatal(err)
		}
	}
}

func registerWritePeek(peer net.Conn) bool {
	_ = peer.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	defer func() { _ = peer.SetReadDeadline(time.Time{}) }()
	extra := make([]byte, 1)
	n, _ := peer.Read(extra)
	return n != 0
}

func registerWriteWaitErr(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(4 * time.Second):
		t.Fatal("operation stayed blocked")
		return context.DeadlineExceeded
	}
}
