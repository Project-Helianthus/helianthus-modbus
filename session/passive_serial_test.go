package session

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"
)

func TestPassiveSerialRedactsPathAndPreservesCause(t *testing.T) {
	cause := errors.New("synthetic open failure")
	err := redactPassiveSerialError(&fs.PathError{Op: "open", Path: "synthetic-device", Err: cause})
	if err == nil || strings.Contains(err.Error(), "synthetic-device") {
		t.Fatalf("path remained in %v", err)
	}
	if !errors.Is(err, cause) {
		t.Fatalf("cause = %v", err)
	}
	if !strings.Contains(err.Error(), "serial open") {
		t.Fatalf("redacted text = %v", err)
	}
	if got := redactPassiveSerialError(context.Canceled); !errors.Is(got, context.Canceled) || got.Error() != context.Canceled.Error() {
		t.Fatalf("context error = %v", got)
	}
	if redactPassiveSerialError(nil) != nil {
		t.Fatal("nil error was replaced")
	}
}

func TestPassiveSerialReceivesPipeBytes(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Close() }()
	source := &passiveSerial{file: reader}
	defer func() { _ = source.Close() }()
	payload := []byte{0x11, 0x22, 0x33}
	if _, err := writer.Write(payload); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for index, want := range payload {
		got, err := source.ReceiveByte(ctx)
		if err != nil || got != want {
			t.Fatalf("byte %d = %#x, %v", index, got, err)
		}
	}
	stopped, stop := context.WithCancel(context.Background())
	stop()
	if _, err := source.ReceiveByte(stopped); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled receive = %v", err)
	}
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}
	quiet, quietCancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer quietCancel()
	if _, err := source.ReceiveByte(quiet); err == nil {
		t.Fatal("receive after close returned a byte")
	}
}
