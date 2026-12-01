// Package scripts embeds the lock of the IaC toolchain (ADR 0014 D15,
// obligation (ir)): rempart check uses the lock compiled into the binary,
// never a file or a variable of the host (T162, T173).
package scripts

import _ "embed"

// IaCToolsLock is scripts/iac-tools.lock.json, byte for byte.
//
//go:embed iac-tools.lock.json
var IaCToolsLock []byte
