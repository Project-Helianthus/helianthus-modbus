//go:build linux

package session

import (
	"errors"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// User space cannot set terminal attributes before open. Until that one update
// returns, the port still has the attributes its driver kept, and an inherited
// echo or software flow-control setting can transmit for bytes that arrive in
// that window. The opener keeps the descriptor receive-only, applies one
// termios update, checks the read-back, and flushes both queues. It does not
// prove that nothing was transmitted inside the window.

type passiveSerialOps struct {
	open    func(path string, flags int, perm uint32) (int, error)
	termios func(fd int, request uintptr, termios *syscall.Termios) error
	flush   func(fd int) error
	close   func(fd int) error
}

var passiveSerialSystem = passiveSerialOps{
	open:    syscall.Open,
	termios: passiveTermios,
	flush:   passiveFlushQueues,
	close:   syscall.Close,
}

// OpenPassiveSerial opens path receive-only at 9600 or 115200 and returns a byte source.
func OpenPassiveSerial(path string, baud uint32) (ByteSource, error) {
	speed, ok := passiveSpeed(baud)
	if !ok {
		return nil, passiveRateRejected()
	}
	fd, err := passiveSerialSystem.open(path, syscall.O_RDONLY|syscall.O_NOCTTY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, redactPassiveSerialError(err)
	}
	if err := configurePassiveSerial(fd, speed, passiveSerialSystem); err != nil {
		_ = passiveSerialSystem.close(fd)
		return nil, redactPassiveSerialError(err)
	}
	return &passiveSerial{file: os.NewFile(uintptr(fd), path)}, nil
}

func passiveSpeed(baud uint32) (uint32, bool) {
	switch baud {
	case 9600:
		return uint32(syscall.B9600), true
	case 115200:
		return uint32(syscall.B115200), true
	default:
		return 0, false
	}
}

func configurePassiveSerial(fd int, speed uint32, ops passiveSerialOps) error {
	var termios syscall.Termios
	if err := ops.termios(fd, syscall.TCGETS, &termios); err != nil {
		return err
	}
	termios.Iflag = 0
	termios.Oflag = 0
	termios.Lflag = 0
	termios.Cflag = speed | syscall.CS8 | syscall.CREAD | syscall.CLOCAL
	termios.Cc[syscall.VMIN] = 1
	termios.Cc[syscall.VTIME] = 0
	if err := ops.termios(fd, syscall.TCSETS, &termios); err != nil {
		return err
	}
	var check syscall.Termios
	if err := ops.termios(fd, syscall.TCGETS, &check); err != nil {
		return err
	}
	if check.Iflag != termios.Iflag || check.Oflag != termios.Oflag ||
		check.Lflag != termios.Lflag || check.Cflag != termios.Cflag ||
		check.Cc[syscall.VMIN] != termios.Cc[syscall.VMIN] ||
		check.Cc[syscall.VTIME] != termios.Cc[syscall.VTIME] {
		return errors.New("receive-only serial settings could not be applied")
	}
	return ops.flush(fd)
}

func passiveFlushQueues(fd int) error {
	return unix.IoctlSetInt(fd, unix.TCFLSH, unix.TCIOFLUSH)
}

func passiveTermios(fd int, request uintptr, termios *syscall.Termios) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), request, uintptr(unsafe.Pointer(termios)))
	if errno != 0 {
		return errno
	}
	return nil
}
