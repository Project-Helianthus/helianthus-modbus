//go:build !linux

package session

import "errors"

// OpenPassiveSerial opens nothing on this operating system.
func OpenPassiveSerial(path string, baud uint32) (ByteSource, error) {
	if !passiveRate(baud) {
		return nil, passiveRateRejected()
	}
	_ = path
	return nil, errors.New("receive-only serial observation requires Linux")
}
