package z3

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/amezianechayer/rempart/internal/validate/toolexec"
	"github.com/amezianechayer/rempart/internal/verify/smt"
)

// The fake Z3 is this test binary itself (ADR 0015 D12), copied read-only
// and hashed, run through toolexec under the full isolation. Its behavior is
// chosen by the first line of the obligation ("; fake:<mode>").

func TestMain(m *testing.M) {
	toolexec.MaybeHelper()
	if len(os.Args) > 1 && (os.Args[1] == "-version" || os.Args[1] == "-smt2") {
		os.Exit(fakeZ3(os.Args[1:]))
	}
	os.Exit(m.Run())
}

func fakeZ3(args []string) int {
	if args[0] == "-version" {
		fmt.Println("Z3 version 5.4.1 - 64 bit - build hashcode fake")
		return 0
	}
	data, err := os.ReadFile(args[len(args)-1]) //nolint:gosec // G304,G703: the fake tool reads the obligation file it was given.
	if err != nil {
		fmt.Println("(error \"no obligation\")")
		return 1
	}
	first, _, _ := strings.Cut(string(data), "\n")
	mode := strings.TrimPrefix(first, "; fake:")
	if seq, ok := strings.CutPrefix(mode, "seq:"); ok {
		return fakeSequence(string(data), strings.Split(seq, ","))
	}
	if seq, ok := strings.CutPrefix(mode, "flip:"); ok {
		// The second run (with get-value) answers the opposite results.
		results := strings.Split(seq, ",")
		if strings.Contains(string(data), "(get-value") {
			for i, r := range results {
				results[i] = map[string]string{"sat": "unsat", "unsat": "sat"}[r]
			}
		}
		return fakeSequence(string(data), results)
	}
	switch mode {
	case "sat", "unsat", "unknown":
		fmt.Println(mode)
	case "values":
		fmt.Println("sat")
		if bytes.Contains(data, []byte("(get-value (x0))")) {
			fmt.Println("((x0 #x0000002a))")
		}
	case "corrupt":
		fmt.Println("sat")
		fmt.Println("hello")
	case "big":
		_, _ = io.WriteString(os.Stdout, strings.Repeat("unknown\n", 1<<16))
	case "sleep":
		time.Sleep(30 * time.Second)
		fmt.Println("sat")
	case "exit":
		fmt.Println("sat")
		return 3
	default:
		fmt.Println("(error \"unknown mode\")")
	}
	return 0
}

// fakeSequence answers each check-sat with the next result, and each
// get-value with a block giving every asked identifier the value #x0000002a.
func fakeSequence(text string, results []string) int {
	i := 0
	for _, line := range strings.Split(text, "\n") {
		switch {
		case line == "(check-sat)":
			if i < len(results) {
				fmt.Println(results[i])
			}
			i++
		case strings.HasPrefix(line, "(get-value ("):
			names := strings.Fields(strings.TrimSuffix(strings.TrimPrefix(line, "(get-value ("), "))"))
			for k, n := range names {
				open, closing := " (", ")"
				if k == 0 {
					open = "(("
				}
				if k == len(names)-1 {
					closing = "))"
				}
				fmt.Println(open + n + " #x0000002a" + closing)
			}
		}
	}
	return 0
}

// rawValues inserts, in a raw text of the tests, the get-value of a check
// right after it, as Obligation.WithValues does for a sealed obligation.
func rawValues(text []byte) func([][]string) ([]byte, error) {
	return func(want [][]string) ([]byte, error) {
		var b strings.Builder
		c := 0
		for _, line := range strings.SplitAfter(string(text), "\n") {
			b.WriteString(line)
			if line == "(check-sat)\n" {
				if c < len(want) && want[c] != nil {
					gv, err := smt.GetValue(want[c])
					if err != nil {
						return nil, err
					}
					b.Write(gv)
				}
				c++
			}
		}
		return []byte(b.String()), nil
	}
}

// requireIsolation skips without the full isolation, and fails instead
// when REMPART_REQUIRE_SANDBOX=1 (ADR 0015 D12).
func requireIsolation(t *testing.T) {
	t.Helper()
	if iso := toolexec.Probe(context.Background()); iso.Level != toolexec.LevelFull {
		if os.Getenv("REMPART_REQUIRE_SANDBOX") == "1" {
			t.Fatalf("isolation unavailable (%s) and REMPART_REQUIRE_SANDBOX=1", iso.Reason)
		}
		t.Skipf("isolation unavailable: %s", iso.Reason)
	}
}

// fakeTool copies the test binary, read-only, into a private directory.
func fakeTool(t *testing.T, version string) (toolexec.Tool, toolexec.PrivateDir) {
	t.Helper()
	dir, err := toolexec.NewPrivateDir()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dir.Remove() })
	self, err := os.ReadFile(os.Args[0]) //nolint:gosec // G304,G703: the test binary copies itself as the fake tool.
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir.Path(), "z3")
	if err := os.WriteFile(p, self, 0o500); err != nil { //nolint:gosec // G306: the fake tool is executable by its owner.
		t.Fatal(err)
	}
	sum := sha256.Sum256(self)
	return toolexec.Tool{Name: "z3", Version: version, Path: p, SHA256: hex.EncodeToString(sum[:])}, dir
}

var limits = smt.Limits{Timeout: 5 * time.Second, MemoryMiB: 256, MaxInputBytes: 1 << 20, MaxOutputBytes: 1 << 16}

func newFake(t *testing.T) *Z3 {
	t.Helper()
	requireIsolation(t)
	tool, dir := fakeTool(t, "5.4.1")
	z, err := newFromTool(context.Background(), tool, []toolexec.PrivateDir{dir})
	if err != nil {
		t.Fatalf("newFromTool: %v", err)
	}
	return z
}

// script is a raw text for the fake tool: it goes through the unexported
// check, never through the port, which takes a sealed obligation (jr).
func script(mode string) []byte {
	return []byte("; fake:" + mode + "\n(set-logic QF_BV)\n(declare-const x0 (_ BitVec 32))\n(check-sat)\n")
}

// TestZ3AdapterMissingBinary: a missing binary is a solver error.
func TestZ3AdapterMissingBinary(t *testing.T) {
	requireIsolation(t)
	_, dir := fakeTool(t, "5.4.1")
	tool := toolexec.Tool{Name: "z3", Version: "5.4.1", Path: filepath.Join(dir.Path(), "absent"), SHA256: strings.Repeat("a", 64)}
	if _, err := newFromTool(context.Background(), tool, []toolexec.PrivateDir{dir}); !errors.Is(err, smt.ErrSolver) {
		t.Errorf("missing binary: %v, want ErrSolver", err)
	}
}

// TestZ3AdapterWrongVersion: a binary that answers another version than the
// lock is refused for every obligation (ADR 0017 D5).
func TestZ3AdapterWrongVersion(t *testing.T) {
	requireIsolation(t)
	tool, dir := fakeTool(t, "5.4.0")
	if _, err := newFromTool(context.Background(), tool, []toolexec.PrivateDir{dir}); !errors.Is(err, smt.ErrSolver) {
		t.Errorf("wrong version: %v, want ErrSolver", err)
	}
}

// TestZ3AdapterCorruptOutput: any output that is not exactly what was asked,
// or an exit code other than 0, is a solver error, never a result.
func TestZ3AdapterCorruptOutput(t *testing.T) {
	z := newFake(t)
	for _, mode := range []string{"corrupt", "exit", "nope"} {
		out, err := z.check(context.Background(), script(mode), 1, rawValues(script(mode)), nil, limits)
		if !errors.Is(err, smt.ErrSolver) || len(out.Results) != 0 {
			t.Errorf("%s: %+v %v, want ErrSolver and no result", mode, out, err)
		}
	}
}

// TestZ3AdapterOutputTooLarge: an output over its bound, and an obligation
// over its bound, are solver errors.
func TestZ3AdapterOutputTooLarge(t *testing.T) {
	z := newFake(t)
	if _, err := z.check(context.Background(), script("big"), 1, rawValues(script("big")), nil, limits); !errors.Is(err, smt.ErrSolver) {
		t.Errorf("output too large: %v, want ErrSolver", err)
	}
	small := limits
	small.MaxInputBytes = 16
	if _, err := z.check(context.Background(), script("sat"), 1, rawValues(script("sat")), nil, small); !errors.Is(err, smt.ErrSolver) {
		t.Errorf("obligation too large: %v, want ErrSolver", err)
	}
}

// TestZ3AdapterChecksum: a binary whose hash is not the one of the lock is
// refused before any run.
func TestZ3AdapterChecksum(t *testing.T) {
	requireIsolation(t)
	tool, dir := fakeTool(t, "5.4.1")
	tool.SHA256 = strings.Repeat("0", 64)
	if _, err := newFromTool(context.Background(), tool, []toolexec.PrivateDir{dir}); !errors.Is(err, smt.ErrSolver) {
		t.Errorf("wrong checksum: %v, want ErrSolver", err)
	}
}

// TestZ3AdapterNominal: results read strictly, values asked by a second run
// after sat only, a run killed at its delay is ErrTimeout, the solver
// identified.
func TestZ3AdapterNominal(t *testing.T) {
	z := newFake(t)
	for _, mode := range []string{"sat", "unsat", "unknown"} {
		out, err := z.check(context.Background(), script(mode), 1, rawValues(script(mode)), nil, limits)
		if err != nil || len(out.Results) != 1 || string(out.Results[0]) != mode {
			t.Errorf("%s: %+v %v", mode, out, err)
		}
	}
	out, err := z.check(context.Background(), script("values"), 1, rawValues(script("values")), [][]string{{"x0"}}, limits)
	if err != nil || out.Results[0] != smt.ResultSat || out.Values[0]["x0"] != "#x0000002a" {
		t.Errorf("values: %+v %v, want sat and x0 = #x0000002a", out, err)
	}
	if out, err := z.check(context.Background(), script("unsat"), 1, rawValues(script("unsat")), [][]string{{"x0"}}, limits); err != nil || out.Results[0] != smt.ResultUnsat || out.Values[0] != nil {
		t.Errorf("values asked on unsat: %+v %v, want unsat without values", out, err)
	}
	short := limits
	short.Timeout = time.Second
	if _, err := z.check(context.Background(), script("sleep"), 1, rawValues(script("sleep")), nil, short); !errors.Is(err, smt.ErrTimeout) {
		t.Errorf("sleep: %v, want ErrTimeout", err)
	}
	// Obligation (jr): the port takes a sealed obligation; the zero one,
	// which no Script produced, is refused before any run.
	// Values per check: asked after the sat checks only, by a second run
	// whose results must agree with the first.
	multi := []byte("; fake:seq:sat,unsat,sat\n(check-sat)\n(check-sat)\n(check-sat)\n")
	want := [][]string{{"x0"}, {"x0"}, {"x0", "x1"}}
	if out, err := z.check(context.Background(), multi, 3, rawValues(multi), want, limits); err != nil ||
		len(out.Results) != 3 || out.Results[1] != smt.ResultUnsat || out.Values[0]["x0"] != "#x0000002a" ||
		out.Values[1] != nil || out.Values[2]["x1"] != "#x0000002a" {
		t.Errorf("values per check: %+v %v", out, err)
	}
	flip := []byte("; fake:flip:sat,unsat\n(check-sat)\n(check-sat)\n")
	if _, err := z.check(context.Background(), flip, 2, rawValues(flip), [][]string{{"x0"}, nil}, limits); !errors.Is(err, smt.ErrSolver) {
		t.Errorf("second run disagreeing: %v, want ErrSolver", err)
	}
	if _, err := z.check(context.Background(), multi, 3, rawValues(multi), [][]string{{"x0"}}, limits); !errors.Is(err, smt.ErrSolver) {
		t.Errorf("values for fewer checks than the obligation: %v, want ErrSolver", err)
	}
	if _, err := z.Check(context.Background(), smt.Obligation{}, nil, limits); !errors.Is(err, smt.ErrSolver) {
		t.Errorf("zero obligation: %v, want ErrSolver", err)
	}
	if info := z.Info(); info.Name != "z3" || info.Version != "5.4.1" || len(info.SHA256) != 64 {
		t.Errorf("info %+v", info)
	}
}
