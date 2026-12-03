// Command rempart is the Rempart command-line interface.
//
// Subcommand design (M1-T04): rempart design [--json | --cidr-only]
// [--superblock CIDR] [--reserve CIDR]... [--growth N] <ir.json>.
// Subcommand threat (M2-T04): rempart threat model <graph.json> and
// rempart threat diff <before.json> <after.json>.
// Subcommand check (M3-T03, ADR 0014 D6): rempart check [--module]
// [--static] [--json] <dossier>.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/amezianechayer/rempart/internal/validate/toolexec"
)

const name = "rempart"

// Exit codes, stable (docs/04-INTERFACE.md section 8).
const (
	exitOK      = 0
	exitRefused = 1
	exitUsage   = 2
)

const usage = "usage: rempart design [--json | --cidr-only] [--superblock CIDR] [--reserve CIDR]... [--growth N] <ir.json> | rempart design --digest <ir.json>"

func main() {
	// First statement (ADR 0015 D4, rule toolexec-helper-first): a tool run
	// re-executes this binary as the isolation helper.
	toolexec.MaybeHelper()
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run is the testable entry point: 0 success, 1 refused, 2 usage.
func run(args []string, stdout, stderr io.Writer) int {
	switch {
	case len(args) > 0 && args[0] == "proof":
		return runProof(args[1:], stdout, stderr)
	case len(args) > 0 && args[0] == "design":
		return runDesign(args[1:], stdout, stderr)
	case len(args) > 0 && args[0] == "threat":
		return runThreat(args[1:], stdout, stderr)
	case len(args) > 0 && args[0] == "check":
		return runCheckCommand(args[1:], stdout, stderr)
	}
	_, _ = fmt.Fprintln(stderr, name+": "+usage+"\n"+threatUsage+"\n"+checkUsage+"\n"+proofUsage)
	return exitUsage
}
