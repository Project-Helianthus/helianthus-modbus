//go:build !linux

package session

import (
	"strings"
	"testing"
)

func TestOpenPassiveSerialRequiresLinux(t *testing.T) {
	for _, path := range []string{"", "synthetic-device"} {
		for _, baud := range []uint32{9600, 115200} {
			source, err := OpenPassiveSerial(path, baud)
			if source != nil || err == nil || err.Error() != "receive-only serial observation requires Linux" {
				t.Fatalf("path %q baud %d source %v error %v", path, baud, source, err)
			}
			if path != "" && strings.Contains(err.Error(), path) {
				t.Fatalf("error leaked path %q in %v", path, err)
			}
		}
	}
	source, err := OpenPassiveSerial("synthetic-device", 4800)
	if source != nil || err == nil || err.Error() != "receive-only serial rate rejected" {
		t.Fatalf("rejected rate source %v error %v", source, err)
	}
	if strings.Contains(err.Error(), "synthetic-device") {
		t.Fatalf("rejected rate leaked path %v", err)
	}
}
