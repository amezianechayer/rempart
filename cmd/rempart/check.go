package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/amezianechayer/rempart/internal/policy"
	"github.com/amezianechayer/rempart/internal/policy/adapters/opa"
	vdomain "github.com/amezianechayer/rempart/internal/validate/domain"

	"github.com/amezianechayer/rempart/internal/validate"
	"github.com/amezianechayer/rempart/internal/validate/toolexec"
	"github.com/amezianechayer/rempart/scripts"
)

// checkUsage is the usage of rempart check (ADR 0014 D6).
const checkUsage = "usage: rempart check [--module] [--static] [--json] <dossier>"

// Bounds of a tool run of rempart check.
const (
	checkToolTimeout = 10 * time.Minute
	checkMaxOutput   = 32 << 20
)

// checkIsolation is the isolation probe given to the chain, nil for the real
// one (a test injects a refusing probe, ADR 0015 verification 12).
var checkIsolation func(context.Context) toolexec.Isolation

// runCheckCommand is rempart check: the static gate alone (--static) or the whole
// chain, on a bundle (manifest required) or an internal module (--module).
// Exit 0 when no finding blocks, 1 otherwise, 2 on a usage error. The
// toolchain is the one of scripts/iac-tools.lock.json, embedded, in
// the cache of scripts/iac-tools.sh (REMPART_IAC_CACHE): when it does not
// load, the chain runs without any tool and fails closed (TOOL_MISSING). The
// lock is the one compiled into the binary (obligation (ir)).
func runCheckCommand(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("check", flag.ContinueOnError)
	fl.SetOutput(io.Discard)
	module := fl.Bool("module", false, "an internal module, not a bundle")
	static := fl.Bool("static", false, "the static gate only")
	asJSON := fl.Bool("json", false, "the report in JSON")
	if err := fl.Parse(args); err != nil || fl.NArg() != 1 {
		_, _ = fmt.Fprintln(stderr, name+": "+checkUsage)
		return exitUsage
	}
	dir := fl.Arg(0)
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		_, _ = fmt.Fprintln(stderr, name+": not a directory: "+checkUsage)
		return exitUsage
	}
	mode := validate.ModeBundle
	if *module {
		mode = validate.ModeModule
	}
	// os.Root: no path and no link of the tree leads out of it (T172).
	root, err := os.OpenRoot(dir)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, name+": not a directory: "+checkUsage)
		return exitUsage
	}
	defer func() { _ = root.Close() }()
	tree := root.FS()
	var report vdomain.Report
	if *static {
		report = validate.StaticReport(validate.Static(tree, mode))
	} else {
		tc := loadCheckToolchain(stderr)
		defer func() { _ = tc.Close() }()
		// The iac pack judges the plan (ADR 0014 D9); the owner tag is the
		// one Rempart renders in every bundle (default_tags).
		pack, err := opa.NewIaC()
		if err != nil {
			_, _ = fmt.Fprintln(stderr, name+": iac policy pack not loaded")
			return exitRefused
		}
		r, err := validate.Run(context.Background(), tc, tree, validate.Options{
			Mode: mode, Timeout: checkToolTimeout, MaxOutputBytes: checkMaxOutput,
			Policy: pack, IaCContext: policy.IaCContext{RequiredTags: []string{"owner"}},
			Isolation: checkIsolation,
		})
		if err != nil {
			_, _ = fmt.Fprintln(stderr, name+": check failed") // fixed text: an error may name a path of the tree
			return exitRefused
		}
		report = r
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return exitRefused
		}
	} else {
		writeCheckSummary(stdout, report)
	}
	if !report.OK {
		return exitRefused
	}
	return exitOK
}

// loadCheckToolchain loads the toolchain of the embedded lock (obligation
// (ir)), nil when it does not load (the chain then fails closed).
func loadCheckToolchain(stderr io.Writer) *validate.Toolchain {
	cache := os.Getenv("REMPART_IAC_CACHE")
	if cache == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil
		}
		cache = filepath.Join(home, ".cache", "rempart", "iac-tools")
	}
	tc, err := validate.LoadToolchain(scripts.IaCToolsLock, cache)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, name+": toolchain not loaded (make -f Makefile iac-tools): every tool is missing")
		return nil
	}
	return tc
}

// writeCheckSummary writes the report for a terminal: every text field of a
// finding is already escaped (no control or bidirectional character).
func writeCheckSummary(w io.Writer, r vdomain.Report) {
	verdict := "ok"
	switch {
	case !r.OK && !r.Complete:
		verdict = "refused (incomplete: a required stage was not evaluated)"
	case !r.OK:
		verdict = "refused"
	}
	_, _ = fmt.Fprintf(w, "%s: %d findings (%d omitted), score %d\n", verdict, len(r.Findings)+r.Omitted, r.Omitted, r.Score)
	for _, s := range r.Stages {
		root := ""
		if s.Root != "" {
			root = " (" + s.Root + ")"
		}
		_, _ = fmt.Fprintf(w, "  stage %s%s: %s\n", s.Stage, root, s.Status)
	}
	for _, f := range r.Findings {
		_, _ = fmt.Fprintf(w, "  %s %s %s %s:%d %s\n", f.Severity, f.Code, f.Source, f.File, f.Line, f.Resource)
	}
}
