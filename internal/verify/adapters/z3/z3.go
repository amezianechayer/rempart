// Package z3 runs the pinned Z3 binary through toolexec, under the full
// isolation of ADR 0015, and reads its output strictly (ADR 0017 D5). It is
// the only package under internal/verify that imports internal/validate and
// toolexec (rule verify-adapters).
package z3

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/amezianechayer/rempart/internal/validate"
	"github.com/amezianechayer/rempart/internal/validate/toolexec"
	"github.com/amezianechayer/rempart/internal/verify/smt"
)

// Bounds of a run outside the limits of an obligation.
const (
	obligationFile = "obligation.smt2"
	versionTimeout = 10 * time.Second
	maxStderr      = 64 << 10
	// grace is the delay toolexec adds to the timeout of the solver, so that
	// Z3 reports its own timeout before being killed.
	grace = 2 * time.Second
)

// Z3 is the solver of a checked toolchain.
type Z3 struct {
	tool  toolexec.Tool
	roots []toolexec.PrivateDir
}

var _ smt.Solver = (*Z3)(nil)

// New takes z3 from the toolchain (loaded by validate.LoadTools) and checks
// that the binary answers the version of the lock: any other version is a
// solver error for every obligation.
func New(ctx context.Context, tc *validate.Toolchain) (*Z3, error) {
	tool, ok := tc.Tool("z3")
	if !ok {
		return nil, fmt.Errorf("%w: z3 not in the toolchain", smt.ErrSolver)
	}
	return newFromTool(ctx, tool, tc.ReadOnlyRoots())
}

func newFromTool(ctx context.Context, tool toolexec.Tool, roots []toolexec.PrivateDir) (*Z3, error) {
	z := &Z3{tool: tool, roots: roots}
	res, err := z.run(ctx, nil, []string{"-version"}, versionTimeout, 4<<10)
	if err != nil {
		return nil, err
	}
	want := "Z3 version " + tool.Version + " - 64 bit - build hashcode "
	line := string(res.Stdout)
	if !strings.HasPrefix(line, want) || strings.Count(line, "\n") != 1 || !strings.HasSuffix(line, "\n") {
		return nil, fmt.Errorf("%w: z3 version other than the lock", smt.ErrSolver)
	}
	return z, nil
}

// Info identifies the solver: name, version and SHA-256 of the binary.
func (z *Z3) Info() smt.SolverInfo {
	return smt.SolverInfo{Name: "z3", Version: z.tool.Version, SHA256: z.tool.SHA256}
}

// run runs z3 once in a new workspace holding the obligation (when given).
func (z *Z3) run(ctx context.Context, obligation []byte, args []string, timeout time.Duration, maxStdout int) (toolexec.Result, error) {
	ws, err := toolexec.NewWorkspace()
	if err != nil {
		return toolexec.Result{}, fmt.Errorf("%w: workspace", smt.ErrSolver)
	}
	defer func() { _ = ws.Close() }()
	if obligation != nil {
		if err := ws.WriteFile(obligationFile, obligation); err != nil {
			return toolexec.Result{}, fmt.Errorf("%w: obligation file", smt.ErrSolver)
		}
	}
	res, err := toolexec.Run(ctx, toolexec.Spec{
		Tool: z.tool, Args: args, Workspace: ws, ReadOnly: z.roots,
		Timeout: timeout, MaxStdout: int64(maxStdout), MaxStderr: maxStderr,
	})
	switch {
	case errors.Is(err, toolexec.ErrTimeout):
		return toolexec.Result{}, smt.ErrTimeout
	case err != nil:
		// Isolation unavailable, checksum mismatch, output over its bound,
		// missing binary, killed: never a result. The category is fixed text,
		// for diagnosis.
		return toolexec.Result{}, fmt.Errorf("%w: run refused or failed (%s)", smt.ErrSolver, runFailure(err))
	case res.ExitCode != 0:
		return toolexec.Result{}, fmt.Errorf("%w: exit code %d", smt.ErrSolver, res.ExitCode)
	}
	return res, nil
}

// Check runs a sealed obligation: z3 -smt2 -T -memory under isolation, output
// read strictly. wantValues has one entry per check-sat (or is nil); values
// are asked by a second run, only at the checks the first run found sat,
// right after them inside their scope, and the second run must give the same
// results. The number of check-sat comes from the obligation, never from a
// search in its text (obligation (jr)).
func (z *Z3) Check(ctx context.Context, o smt.Obligation, wantValues [][]string, l smt.Limits) (smt.Outcome, error) {
	withValues := func(want [][]string) ([]byte, error) {
		v, err := o.WithValues(want)
		if err != nil {
			return nil, err
		}
		return v.Text(), nil
	}
	return z.check(ctx, o.Text(), o.Checks(), withValues, wantValues, l)
}

// check runs a text whose number of check-sat is known; withValues renders
// it with get-value commands. Only Check (sealed obligations) and the tests
// of this package call it.
func (z *Z3) check(ctx context.Context, script []byte, checks int, withValues func([][]string) ([]byte, error), wantValues [][]string, l smt.Limits) (smt.Outcome, error) {
	switch {
	case l.Timeout <= 0 || l.MemoryMiB <= 0 || l.MaxInputBytes <= 0 || l.MaxOutputBytes <= 0:
		return smt.Outcome{}, fmt.Errorf("%w: limits", smt.ErrSolver)
	case len(script) == 0 || len(script) > l.MaxInputBytes:
		return smt.Outcome{}, fmt.Errorf("%w: obligation size", smt.ErrSolver)
	case checks <= 0 || (wantValues != nil && len(wantValues) != checks):
		return smt.Outcome{}, fmt.Errorf("%w: values for another number of checks", smt.ErrSolver)
	}
	secs := int((l.Timeout + time.Second - 1) / time.Second)
	args := []string{"-smt2", "-T:" + strconv.Itoa(secs), "-memory:" + strconv.Itoa(l.MemoryMiB), obligationFile}
	res, err := z.run(ctx, script, args, l.Timeout+grace, l.MaxOutputBytes)
	if err != nil {
		return smt.Outcome{}, err
	}
	out, err := smt.ParseOutcome(res.Stdout, checks, nil)
	if err != nil {
		return smt.Outcome{}, err
	}
	asked := make([][]string, len(out.Results))
	asking := false
	for i, r := range out.Results {
		if r == smt.ResultSat && i < len(wantValues) && wantValues[i] != nil {
			asked[i], asking = wantValues[i], true
		}
	}
	if !asking {
		return out, nil
	}
	text, err := withValues(asked)
	if err != nil {
		return smt.Outcome{}, err
	}
	if len(text) > l.MaxInputBytes {
		return smt.Outcome{}, fmt.Errorf("%w: obligation size", smt.ErrSolver)
	}
	res, err = z.run(ctx, text, args, l.Timeout+grace, l.MaxOutputBytes)
	if err != nil {
		return smt.Outcome{}, err
	}
	withVals, err := smt.ParseOutcome(res.Stdout, checks, asked)
	if err != nil {
		return smt.Outcome{}, err
	}
	if !slices.Equal(withVals.Results, out.Results) {
		return smt.Outcome{}, fmt.Errorf("%w: second run disagrees", smt.ErrSolver)
	}
	return withVals, nil
}

// stepRe reads the code of the failed step of the isolation helper.
var stepRe = regexp.MustCompile(`\(step '([a-z0-9])'\)`)

// runFailure names the category of a failed run, from a closed list.
func runFailure(err error) string {
	for _, c := range []struct {
		err  error
		name string
	}{
		{toolexec.ErrIsolationUnavailable, "isolation unavailable"},
		{toolexec.ErrIsolationSetup, "isolation setup"},
		{toolexec.ErrChecksum, "checksum"},
		{toolexec.ErrOutputTooLarge, "output over its bound"},
		{toolexec.ErrKilled, "killed"},
		{toolexec.ErrSpec, "spec"},
		{context.Canceled, "canceled"},
	} {
		if errors.Is(err, c.err) {
			if m := stepRe.FindStringSubmatch(err.Error()); m != nil && c.name == "isolation setup" {
				return c.name + " step " + m[1]
			}
			return c.name
		}
	}
	return "start or wait"
}
