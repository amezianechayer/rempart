// Package smt writes SMT-LIB2 obligations deterministically and reads the
// output of a solver strictly (ADR 0017 D5, D7). It knows no solver: the
// adapter (internal/verify/adapters/z3) runs one. Nothing of a plan reaches
// the text but generated identifiers and literals; an output that is not
// exactly what was asked is an error, never a result.
package smt

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Result is the answer of the solver to one check-sat.
type Result string

// Results of a check-sat. The zero Result is none of them: only ResultUnsat
// can lead to a verified invariant (P2), and only when it was read.
const (
	ResultSat     Result = "sat"
	ResultUnsat   Result = "unsat"
	ResultUnknown Result = "unknown"
	ResultTimeout Result = "timeout"
)

// Outcome is the strict reading of one run: one Result per check-sat, in
// order, and, for a check asked with values, the values of the generated
// identifiers it named (nil otherwise).
type Outcome struct {
	Results []Result
	Values  []map[string]string
}

// Limits bound one run of the solver (ADR 0017 D5).
type Limits struct {
	Timeout                       time.Duration
	MemoryMiB                     int
	MaxInputBytes, MaxOutputBytes int
}

// SolverInfo identifies the solver of an outcome (it enters every RPA).
type SolverInfo struct{ Name, Version, SHA256 string }

// Obligation is a rendered script, sealed: only Script.Obligation produces
// one, so no text outside the closed grammar of Script (echo, set-info,
// quoted symbols, strings) ever reaches the solver through the port
// (obligation (jr), T210). The zero Obligation has no check and is refused.
type Obligation struct {
	text   []byte
	checks int
	ends   []int // offset after each check-sat line
}

// Text returns a copy of the text of the obligation (nil for the zero one).
func (o Obligation) Text() []byte {
	if o.text == nil {
		return nil
	}
	return bytes.Clone(o.text)
}

// Checks returns the number of check-sat commands of the obligation.
func (o Obligation) Checks() int { return o.checks }

// Solver runs an obligation. wantValues has one entry per check-sat: nil, or
// the generated identifiers whose values are asked when that check is sat.
//
// A timeout has two forms, both read as TIMEOUT (obligation (jx)): the solver
// reports its own delay (a nil error and ResultTimeout in Outcome), or the run
// is stopped at the delay and its grace (ErrTimeout). Every other failure is
// ErrSolver; an unknown, a timeout or an error is never a sat or an unsat.
type Solver interface {
	Check(ctx context.Context, o Obligation, wantValues [][]string, l Limits) (Outcome, error)
	Info() SolverInfo
}

// Errors of a run. Fixed messages: never an output of the solver.
var (
	// ErrTimeout: the run exceeded its delay.
	ErrTimeout = errors.New("smt: solver timeout")
	// ErrSolver: the solver is missing, refused, failed, or its output is not
	// exactly what was asked.
	ErrSolver = errors.New("smt: solver error")
)

// Logic is the declared logic of a script, in a closed list.
type Logic string

// Logics of the obligations (ADR 0017 D5).
const (
	LogicQFBV Logic = "QF_BV"
	LogicQFS  Logic = "QF_S"
	LogicALL  Logic = "ALL"
)

var (
	logics = []Logic{LogicQFBV, LogicQFS, LogicALL}
	// identRe is the grammar of a generated identifier: lowercase, digits,
	// underscores, never a keyword, nothing a plan could bring.
	identRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	// keywords are the reserved words and predefined names of SMT-LIB 2 and
	// Z3 a lowercase identifier could collide with (obligation (jw)).
	keywords = []string{
		"true", "false", "and", "or", "not", "xor", "ite", "distinct", "let", "forall", "exists", "match", "as", "par",
		"assert", "push", "pop", "pi", "e", "exp", "abs", "div", "mod", "rem", "to_real", "to_int", "is_int",
		"concat", "extract", "repeat", "zero_extend", "sign_extend", "rotate_left", "rotate_right",
		"bvnot", "bvand", "bvor", "bvxor", "bvnand", "bvnor", "bvxnor", "bvcomp", "bvneg", "bvadd", "bvsub", "bvmul",
		"bvudiv", "bvurem", "bvsdiv", "bvsrem", "bvsmod", "bvshl", "bvlshr", "bvashr",
		"bvult", "bvule", "bvugt", "bvuge", "bvslt", "bvsle", "bvsgt", "bvsge",
		"bv2nat", "bv2int", "int2bv", "nat2bv", "select", "store", "const", "map", "default", "root_obj",
	}
	// ops is the closed list of operators with their arity (-1: two or more).
	ops = map[string]int{
		"and": -1, "or": -1, "not": 1, "=>": 2, "=": 2, "distinct": -1, "ite": 3,
		"bvule": 2, "bvult": 2, "bvuge": 2, "bvugt": 2, "bvand": 2, "bvor": 2, "bvnot": 1,
	}
	bvValueRe = regexp.MustCompile(`^(#x[0-9a-f]+|#b[01]+|\(_ bv[0-9]+ [0-9]+\)|true|false)$`)
)

// Expr is an expression of the closed vocabulary.
type Expr struct {
	kind int // 0 symbol, 1 literal, 2 application
	name string
	text string
	args []Expr
	bad  error
}

// Sym is a declared identifier.
func Sym(name string) Expr { return Expr{kind: 0, name: name} }

// Bool is a Boolean literal.
func Bool(b bool) Expr {
	if b {
		return Expr{kind: 1, text: "true"}
	}
	return Expr{kind: 1, text: "false"}
}

// BV is a bit-vector literal of width bits, written in hexadecimal when the
// width is a multiple of 4, in binary otherwise.
func BV(value uint64, width int) Expr {
	if width < 1 || width > 64 || (width < 64 && value>>uint(width) != 0) {
		return Expr{bad: fmt.Errorf("%w: bit-vector literal out of its width", ErrSolver)}
	}
	if width%4 == 0 {
		return Expr{kind: 1, text: fmt.Sprintf("#x%0*x", width/4, value)}
	}
	return Expr{kind: 1, text: fmt.Sprintf("#b%0*b", width, value)}
}

// App applies an operator of the closed list.
func App(op string, args ...Expr) Expr { return Expr{kind: 2, name: op, args: args} }

// And, Or, Not, Eq, ULE and ULT are App of their operator.
func And(args ...Expr) Expr { return App("and", args...) }
func Or(args ...Expr) Expr  { return App("or", args...) }
func Not(a Expr) Expr       { return App("not", a) }
func Eq(a, b Expr) Expr     { return App("=", a, b) }
func ULE(a, b Expr) Expr    { return App("bvule", a, b) }
func ULT(a, b Expr) Expr    { return App("bvult", a, b) }

// BV128 is a 128-bit literal (an address with its family): hi then lo.
func BV128(hi, lo uint64) Expr {
	return Expr{kind: 1, text: fmt.Sprintf("#x%016x%016x", hi, lo)}
}

// maxScopeDepth bounds the scopes: one per target, never nested.
const maxScopeDepth = 1

// Script is an obligation being written: declarations, then commands in
// order (assertions, scopes, check-sat).
type Script struct {
	logic  Logic
	decls  map[string]string // name -> sort
	cmds   []string
	depth  int
	checks int
}

// NewScript starts a script in logic.
func NewScript(logic Logic) *Script {
	return &Script{logic: logic, decls: map[string]string{}}
}

func (s *Script) declare(name, sort string) error {
	if !identRe.MatchString(name) || slices.Contains(keywords, name) {
		return fmt.Errorf("%w: identifier outside the generated grammar", ErrSolver)
	}
	if _, dup := s.decls[name]; dup {
		return fmt.Errorf("%w: identifier declared twice", ErrSolver)
	}
	s.decls[name] = sort
	return nil
}

// DeclareBool declares a Boolean constant.
func (s *Script) DeclareBool(name string) error { return s.declare(name, "Bool") }

// DeclareBV declares a bit-vector constant of width bits (1 to 128).
func (s *Script) DeclareBV(name string, width int) error {
	if width < 1 || width > 128 {
		return fmt.Errorf("%w: bit-vector width", ErrSolver)
	}
	return s.declare(name, fmt.Sprintf("(_ BitVec %d)", width))
}

func (s *Script) render(e Expr, b *strings.Builder) error {
	if e.bad != nil {
		return e.bad
	}
	switch e.kind {
	case 0:
		if _, ok := s.decls[e.name]; !ok {
			return fmt.Errorf("%w: undeclared identifier", ErrSolver)
		}
		b.WriteString(e.name)
	case 1:
		b.WriteString(e.text)
	default:
		arity, ok := ops[e.name]
		if !ok {
			return fmt.Errorf("%w: operator outside the closed list", ErrSolver)
		}
		if (arity == -1 && len(e.args) < 2) || (arity >= 0 && len(e.args) != arity) {
			return fmt.Errorf("%w: operator arity", ErrSolver)
		}
		b.WriteString("(" + e.name)
		for _, a := range e.args {
			b.WriteByte(' ')
			if err := s.render(a, b); err != nil {
				return err
			}
		}
		b.WriteByte(')')
	}
	return nil
}

// Assert adds an assertion; its symbols must already be declared.
func (s *Script) Assert(e Expr) error {
	var b strings.Builder
	if err := s.render(e, &b); err != nil {
		return err
	}
	s.cmds = append(s.cmds, "(assert "+b.String()+")")
	return nil
}

// Push opens the scope of one target (one level only).
func (s *Script) Push() error {
	if s.depth >= maxScopeDepth {
		return fmt.Errorf("%w: nested scope", ErrSolver)
	}
	s.depth++
	s.cmds = append(s.cmds, "(push 1)")
	return nil
}

// Pop closes the open scope.
func (s *Script) Pop() error {
	if s.depth == 0 {
		return fmt.Errorf("%w: pop without scope", ErrSolver)
	}
	s.depth--
	s.cmds = append(s.cmds, "(pop 1)")
	return nil
}

// CheckSat adds a check-sat.
func (s *Script) CheckSat() {
	s.checks++
	s.cmds = append(s.cmds, checkSat)
}

const checkSat = "(check-sat)"

// Checks is the number of check-sat of the script.
func (s *Script) Checks() int { return s.checks }

// Bytes renders the obligation: fixed options (models, null random seed),
// the logic, the declarations sorted by name, then the commands in order.
// The same obligation is the same text.
func (s *Script) Bytes() ([]byte, error) {
	if !slices.Contains(logics, s.logic) {
		return nil, fmt.Errorf("%w: logic outside the closed list", ErrSolver)
	}
	if s.checks == 0 {
		return nil, fmt.Errorf("%w: script without check-sat", ErrSolver)
	}
	if s.depth != 0 {
		return nil, fmt.Errorf("%w: unbalanced scope", ErrSolver)
	}
	var b bytes.Buffer
	b.WriteString("(set-option :produce-models true)\n(set-option :random-seed 0)\n")
	b.WriteString("(set-logic " + string(s.logic) + ")\n")
	names := make([]string, 0, len(s.decls))
	for n := range s.decls {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		b.WriteString("(declare-const " + n + " " + s.decls[n] + ")\n")
	}
	for _, c := range s.cmds {
		b.WriteString(c + "\n")
	}
	return b.Bytes(), nil
}

// Obligation renders the script (Bytes) and seals it with its number of
// check-sat commands.
func (s *Script) Obligation() (Obligation, error) {
	b, err := s.Bytes()
	if err != nil {
		return Obligation{}, err
	}
	return seal(b, s.checks), nil
}

// seal records the end of each check-sat line of a rendered text.
func seal(text []byte, checks int) Obligation {
	o := Obligation{text: text, checks: checks}
	line := []byte(checkSat + "\n")
	for i := 0; i+len(line) <= len(text); {
		if (i == 0 || text[i-1] == '\n') && bytes.HasPrefix(text[i:], line) {
			o.ends = append(o.ends, i+len(line))
			i += len(line)
			continue
		}
		next := bytes.IndexByte(text[i:], '\n')
		if next < 0 {
			break
		}
		i += next + 1
	}
	return o
}

// WithValues is the obligation with the get-value of want[i] right after
// its i-th check-sat (inside its scope), for the checks whose entry is not
// nil; sealed again, with the same checks.
func (o Obligation) WithValues(want [][]string) (Obligation, error) {
	if o.checks == 0 || len(want) != o.checks || len(o.ends) != o.checks {
		return Obligation{}, fmt.Errorf("%w: values for another number of checks", ErrSolver)
	}
	var b bytes.Buffer
	prev := 0
	for i, end := range o.ends {
		b.Write(o.text[prev:end])
		prev = end
		if want[i] == nil {
			continue
		}
		gv, err := GetValue(want[i])
		if err != nil {
			return Obligation{}, err
		}
		b.Write(gv)
	}
	b.Write(o.text[prev:])
	return seal(b.Bytes(), o.checks), nil
}

// GetValue renders the get-value command of names, for a second run of a
// sat obligation (an unsat run would print an error line).
func GetValue(names []string) ([]byte, error) {
	if len(names) == 0 {
		return nil, fmt.Errorf("%w: get-value without identifier", ErrSolver)
	}
	for _, n := range names {
		if !identRe.MatchString(n) || slices.Contains(keywords, n) {
			return nil, fmt.Errorf("%w: identifier outside the generated grammar", ErrSolver)
		}
	}
	return []byte("(get-value (" + strings.Join(names, " ") + "))\n"), nil
}

// ParseOutcome reads stdout strictly: exactly checks lines among sat, unsat,
// unknown and timeout, each followed, when wantValues asks it for that check,
// by the get-value block of exactly those identifiers in order, allowed after
// a sat result only. Any other byte is ErrSolver, and the outcome is then
// empty.
func ParseOutcome(stdout []byte, checks int, wantValues [][]string) (Outcome, error) {
	fail := func(what string) (Outcome, error) {
		return Outcome{}, fmt.Errorf("%w: %s", ErrSolver, what)
	}
	if checks < 1 || (wantValues != nil && len(wantValues) != checks) {
		return fail("unexpected number of checks")
	}
	if len(stdout) == 0 || stdout[len(stdout)-1] != '\n' || bytes.ContainsAny(stdout, "\r\x00") {
		return fail("malformed output")
	}
	lines := strings.Split(string(stdout[:len(stdout)-1]), "\n")
	out := Outcome{Values: make([]map[string]string, checks)}
	i := 0
	for c := range checks {
		if i >= len(lines) {
			return fail("missing result")
		}
		r := Result(lines[i])
		i++
		switch r {
		case ResultSat, ResultUnsat, ResultUnknown, ResultTimeout:
		default:
			return fail("unexpected line")
		}
		out.Results = append(out.Results, r)
		if wantValues == nil || wantValues[c] == nil {
			continue
		}
		if r != ResultSat {
			return fail("values asked after a result other than sat")
		}
		vals, n, err := parseValues(lines[i:], wantValues[c])
		if err != nil {
			return Outcome{}, err
		}
		out.Values[c] = vals
		i += n
	}
	if i != len(lines) {
		return fail("extra output")
	}
	return out, nil
}

// parseValues reads the get-value block at the start of lines: one pair per
// line, the first opening the block, the last closing it.
func parseValues(lines []string, want []string) (map[string]string, int, error) {
	fail := func(what string) (map[string]string, int, error) {
		return nil, 0, fmt.Errorf("%w: %s", ErrSolver, what)
	}
	if len(lines) < len(want) {
		return fail("values block too short")
	}
	vals := map[string]string{}
	for k, name := range want {
		line := lines[k]
		prefix := " ("
		if k == 0 {
			prefix = "(("
		}
		suffix := ")"
		if k == len(want)-1 {
			suffix = "))"
		}
		body, ok := strings.CutPrefix(line, prefix)
		if !ok {
			return fail("values block opening")
		}
		body, ok = strings.CutSuffix(body, suffix)
		if !ok {
			return fail("values block closing")
		}
		sym, val, ok := strings.Cut(body, " ")
		if !ok || sym != name || !bvValueRe.MatchString(val) {
			return fail("value of an unexpected identifier or form")
		}
		vals[name] = val
	}
	return vals, len(want), nil
}
