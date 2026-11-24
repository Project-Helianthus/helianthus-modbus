//go:build !linux

package session

import "errors"

func passiveRate(baud uint32) bool {
	return baud == 9600 || baud == 115200
}

// OpenPassiveSerial opens nothing on this operating system.
func OpenPassiveSerial(path string, baud uint32) (ByteSource, error) {
	if !passiveRate(baud) {
		return nil, passiveRateRejected()
	}
	_ = path
	return nil, errors.New("receive-only serial observation requires Linux")
}
