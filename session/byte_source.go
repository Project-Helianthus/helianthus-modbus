package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sync"
	"time"
)

// ByteSource is a receive-only byte stream. It has no write method.
type ByteSource interface {
	// ReceiveByte returns the next received byte.
	ReceiveByte(ctx context.Context) (byte, error)
	// Close releases the byte source.
	Close() error
}

func passiveRate(baud uint32) bool {
	return baud == 9600 || baud == 115200
}

func passiveRateRejected() error {
	return errors.New("receive-only serial rate rejected")
}

type passiveSerial struct {
	file      *os.File
	closeOnce sync.Once
	closeErr  error
}

func (serial *passiveSerial) ReceiveByte(ctx context.Context) (byte, error) {
	var buffer [1]byte
	for {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		deadline := time.Now().Add(10 * time.Millisecond)
		if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
			deadline = end
		}
		if err := serial.file.SetReadDeadline(deadline); err != nil {
			return 0, redactPassiveSerialError(err)
		}
		read, err := serial.file.Read(buffer[:])
		if read == 1 {
			return buffer[0], nil
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			continue
		}
		if err == nil {
			err = io.EOF
		}
		return 0, redactPassiveSerialError(err)
	}
}

func (serial *passiveSerial) Close() error {
	serial.closeOnce.Do(func() { serial.closeErr = serial.file.Close() })
	return serial.closeErr
}

func redactPassiveSerialError(err error) error {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return fmt.Errorf("serial %s: %w", pathErr.Op, pathErr.Err)
	}
	return err
}
