package scripts

import (
	"bytes"
	"os"
	"testing"
)

// TestIaCToolsLockEmbedded proves obligation (ir): the binary carries the
// lock of the repository, byte for byte.
func TestIaCToolsLockEmbedded(t *testing.T) {
	b, err := os.ReadFile("iac-tools.lock.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(IaCToolsLock) == 0 || !bytes.Equal(IaCToolsLock, b) {
		t.Fatalf("embedded lock (%d bytes) differs from iac-tools.lock.json (%d bytes)", len(IaCToolsLock), len(b))
	}
}
