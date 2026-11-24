//go:build linux

package session

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestOpenPassiveSerialRecordsDonorSettings(t *testing.T) {
	for _, baud := range []uint32{115200, 9600} {
		t.Run(rateName(baud), func(t *testing.T) {
			source := openRecordedPassive(t, baud, nil, nil, nil)
			if source.err != nil || source.stream == nil {
				t.Fatalf("open error = %v", source.err)
			}
			defer func() {
				if err := source.stream.Close(); err != nil {
					t.Errorf("close byte source: %v", err)
				}
			}()
			writer := source.writer
			payload := []byte{0x41, 0x42}
			if _, err := writer.Write(payload); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			for index, want := range payload {
				got, err := source.stream.ReceiveByte(ctx)
				if err != nil || got != want {
					t.Fatalf("byte %d = %#x, %v", index, got, err)
				}
			}
			calls := strings.Join(source.calls, " ")
			if calls != "open TCGETS TCSETS TCGETS flush" {
				t.Fatalf("calls = %s", calls)
			}
			if source.flags != syscall.O_RDONLY|syscall.O_NOCTTY|syscall.O_NONBLOCK|syscall.O_CLOEXEC {
				t.Fatalf("flags = %#x", source.flags)
			}
			speed := uint32(syscall.B115200)
			if baud == 9600 {
				speed = uint32(syscall.B9600)
			}
			if source.updates != 1 || source.cflag != speed|syscall.CS8|syscall.CREAD|syscall.CLOCAL ||
				source.iflag != 0 || source.oflag != 0 || source.lflag != 0 || source.vmin != 1 || source.vtime != 0 {
				t.Fatalf("settings baud %d cflag %#x iflag %#x oflag %#x lflag %#x vmin %d vtime %d updates %d", baud, source.cflag, source.iflag, source.oflag, source.lflag, source.vmin, source.vtime, source.updates)
			}
		})
	}
}

func TestOpenPassiveSerialRejectsOtherRate(t *testing.T) {
	previous := passiveSerialSystem
	t.Cleanup(func() { passiveSerialSystem = previous })
	opens := 0
	passiveSerialSystem.open = func(string, int, uint32) (int, error) {
		opens++
		return 0, errors.New("open was called")
	}
	source, err := OpenPassiveSerial("synthetic-device", 4800)
	if source != nil || err == nil || err.Error() != "receive-only serial rate rejected" || opens != 0 {
		t.Fatalf("source %v opens %d error %v", source, opens, err)
	}
}

func TestOpenPassiveSerialConfigurationFailures(t *testing.T) {
	flushFailure := errors.New("synthetic flush failure")
	setFailure := errors.New("synthetic update failure")
	applied := "open TCGETS TCSETS TCGETS flush"
	notApplied := "open TCGETS TCSETS TCGETS close"
	cases := []struct {
		name     string
		readBack func(*syscall.Termios)
		setErr   error
		flushErr error
		want     string
		wantErr  error
		failed   bool
	}{
		{name: "applied", want: applied},
		{name: "update fails", setErr: setFailure, want: "open TCGETS TCSETS close", wantErr: setFailure},
		{name: "echo remains", readBack: func(termios *syscall.Termios) { termios.Lflag |= syscall.ECHO }, want: notApplied, failed: true},
		{name: "input flow control remains", readBack: func(termios *syscall.Termios) { termios.Iflag |= syscall.IXOFF }, want: notApplied, failed: true},
		{name: "baud coerced", readBack: func(termios *syscall.Termios) {
			termios.Cflag = termios.Cflag&^uint32(syscall.B115200) | uint32(syscall.B9600)
		}, want: notApplied, failed: true},
		{name: "character size coerced", readBack: func(termios *syscall.Termios) { termios.Cflag = termios.Cflag&^syscall.CSIZE | syscall.CS7 }, want: notApplied, failed: true},
		{name: "parity enabled", readBack: func(termios *syscall.Termios) { termios.Cflag |= syscall.PARENB }, want: notApplied, failed: true},
		{name: "odd parity enabled", readBack: func(termios *syscall.Termios) { termios.Cflag |= syscall.PARODD }, want: notApplied, failed: true},
		{name: "two stop bits", readBack: func(termios *syscall.Termios) { termios.Cflag |= syscall.CSTOPB }, want: notApplied, failed: true},
		{name: "receiver disabled", readBack: func(termios *syscall.Termios) { termios.Cflag &^= syscall.CREAD }, want: notApplied, failed: true},
		{name: "local mode disabled", readBack: func(termios *syscall.Termios) { termios.Cflag &^= syscall.CLOCAL }, want: notApplied, failed: true},
		{name: "hardware flow control enabled", readBack: func(termios *syscall.Termios) { termios.Cflag |= unix.CRTSCTS }, want: notApplied, failed: true},
		{name: "canonical mode enabled", readBack: func(termios *syscall.Termios) { termios.Lflag |= syscall.ICANON }, want: notApplied, failed: true},
		{name: "signals enabled", readBack: func(termios *syscall.Termios) { termios.Lflag |= syscall.ISIG }, want: notApplied, failed: true},
		{name: "output processing enabled", readBack: func(termios *syscall.Termios) { termios.Oflag |= syscall.OPOST }, want: notApplied, failed: true},
		{name: "input translation enabled", readBack: func(termios *syscall.Termios) { termios.Iflag |= syscall.ICRNL }, want: notApplied, failed: true},
		{name: "minimum read coerced", readBack: func(termios *syscall.Termios) { termios.Cc[syscall.VMIN] = 0 }, want: notApplied, failed: true},
		{name: "read timeout coerced", readBack: func(termios *syscall.Termios) { termios.Cc[syscall.VTIME] = 1 }, want: notApplied, failed: true},
		{name: "flush fails", flushErr: flushFailure, want: applied + " close", wantErr: flushFailure},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opened := openRecordedPassive(t, 115200, tc.readBack, tc.setErr, tc.flushErr)
			err := opened.err
			switch {
			case tc.wantErr != nil && !errors.Is(err, tc.wantErr):
				t.Fatalf("error = %v, want %v", err, tc.wantErr)
			case tc.failed && (err == nil || err.Error() != "receive-only serial settings could not be applied"):
				t.Fatalf("unapplied settings error = %v", err)
			case tc.wantErr == nil && !tc.failed && err != nil:
				t.Fatalf("unexpected error %v", err)
			}
			if strings.Join(opened.calls, " ") != tc.want {
				t.Fatalf("calls = %v, want %s", opened.calls, tc.want)
			}
			if opened.stream != nil {
				if err := opened.stream.Close(); err != nil {
					t.Errorf("close byte source: %v", err)
				}
			}
		})
	}
}

func TestOpenPassiveSerialRedactsOpenPath(t *testing.T) {
	previous := passiveSerialSystem
	t.Cleanup(func() { passiveSerialSystem = previous })
	cause := errors.New("synthetic open failure")
	passiveSerialSystem.open = func(string, int, uint32) (int, error) {
		return 0, &fs.PathError{Op: "open", Path: "synthetic-device", Err: cause}
	}
	source, err := OpenPassiveSerial("synthetic-device", 115200)
	if source != nil || !errors.Is(err, cause) || strings.Contains(err.Error(), "synthetic-device") {
		t.Fatalf("source %v error %v", source, err)
	}
}

type recordedPassive struct {
	stream  ByteSource
	writer  *os.File
	err     error
	calls   []string
	flags   int
	updates int
	cflag   uint32
	iflag   uint32
	oflag   uint32
	lflag   uint32
	vmin    uint8
	vtime   uint8
}

func openRecordedPassive(t *testing.T, baud uint32, readBack func(*syscall.Termios), setErr, flushErr error) *recordedPassive {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := reader.Close(); err != nil {
			t.Errorf("close reader: %v", err)
		}
		if err := writer.Close(); err != nil {
			t.Errorf("close writer: %v", err)
		}
	})
	dup, err := duplicatePipeReader(reader)
	if err != nil {
		t.Fatal(err)
	}
	record := &recordedPassive{writer: writer}
	previous := passiveSerialSystem
	t.Cleanup(func() { passiveSerialSystem = previous })
	gets := 0
	var requested syscall.Termios
	passiveSerialSystem.open = func(_ string, flags int, _ uint32) (int, error) {
		record.calls = append(record.calls, "open")
		record.flags = flags
		// syscall.Open applies O_NONBLOCK before os.NewFile sees the descriptor.
		// A blocking descriptor is not pollable, so SetReadDeadline fails.
		if flags&syscall.O_NONBLOCK != 0 {
			if err := syscall.SetNonblock(dup, true); err != nil {
				_ = syscall.Close(dup)
				return -1, err
			}
		}
		return dup, nil
	}
	passiveSerialSystem.close = func(fd int) error {
		record.calls = append(record.calls, "close")
		return syscall.Close(fd)
	}
	passiveSerialSystem.termios = func(_ int, request uintptr, termios *syscall.Termios) error {
		switch request {
		case syscall.TCGETS:
			record.calls = append(record.calls, "TCGETS")
			gets++
			*termios = syscall.Termios{Iflag: syscall.IXOFF, Lflag: syscall.ECHO}
			if gets == 2 {
				*termios = requested
				if readBack != nil {
					readBack(termios)
				}
			}
		case syscall.TCSETS:
			record.calls = append(record.calls, "TCSETS")
			record.updates++
			requested = *termios
			record.cflag = termios.Cflag
			record.iflag = termios.Iflag
			record.oflag = termios.Oflag
			record.lflag = termios.Lflag
			record.vmin = termios.Cc[syscall.VMIN]
			record.vtime = termios.Cc[syscall.VTIME]
			return setErr
		default:
			t.Fatalf("unexpected ioctl %d", request)
		}
		return nil
	}
	passiveSerialSystem.flush = func(int) error {
		record.calls = append(record.calls, "flush")
		return flushErr
	}
	stream, err := OpenPassiveSerial("synthetic-device", baud)
	record.stream = stream
	record.err = err
	if err != nil && stream == nil {
		return record
	}
	return record
}

func rateName(baud uint32) string {
	if baud == 9600 {
		return "legacy"
	}
	return "observation"
}

// duplicatePipeReader duplicates the pipe read end without File.Fd.
// File.Fd clears O_NONBLOCK, and os.NewFile arms read deadlines only when
// the descriptor is already non-blocking.
func duplicatePipeReader(file *os.File) (int, error) {
	raw, err := file.SyscallConn()
	if err != nil {
		return 0, err
	}
	var dup int
	var dupErr error
	if err := raw.Control(func(fd uintptr) {
		dup, dupErr = syscall.Dup(int(fd))
	}); err != nil {
		return 0, err
	}
	return dup, dupErr
}
