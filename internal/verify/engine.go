package verify

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/amezianechayer/rempart/internal/graph/reach"
	"github.com/amezianechayer/rempart/internal/plan"
	"github.com/amezianechayer/rempart/internal/verify/smt"
)

// Engine, statuses and counterexamples (ADR 0017 D7, D8). The result of the
// solver is never the authorization decision (D14).

// Status is the status of a target, an invariant or a verification.
type Status string

// Statuses (D8).
const (
	StatusVerified    Status = "VERIFIED"
	StatusViolated    Status = "VIOLATED"
	StatusUnknown     Status = "UNKNOWN"
	StatusUnsupported Status = "UNSUPPORTED"
	StatusTimeout     Status = "TIMEOUT"
	StatusError       Status = "ERROR"
)

// statusOrder is the closed order of D8, worst first.
var statusOrder = []Status{StatusViolated, StatusError, StatusTimeout, StatusUnknown, StatusUnsupported, StatusVerified}

// Worst is the worst of two statuses in the order of D8; a status outside
// the order is an ERROR.
func Worst(a, b Status) Status {
	ia, ib := slices.Index(statusOrder, a), slices.Index(statusOrder, b)
	if ia < 0 || ib < 0 {
		return StatusError
	}
	return statusOrder[min(ia, ib)]
}

// Assumptions of every report (D4, D7).
const (
	AssumptionPriorState = "reference state: the prior state of the plan"
	AssumptionPivot      = "transitive paths assume every intermediate node can pivot"
	// AssumptionAssociations: an association managed outside the plan is not
	// seen (second pass of the review of M3P P2a; the observed state, M5).
	AssumptionAssociations = "route table associations: those of the plan only"
	// Review of M3P P2b (T230 to T232).
	// AssumptionConfiguredReferences: a value unknown at plan time read from
	// the configuration (R or R.<identifier> only) is that of R: the static
	// guard admits only a literal or a bare reference in these attributes
	// (checkConfiguredReferences), the plan being produced by Rempart from a
	// root it accepted (D2). A Deny bound this way is read absent all the same.
	AssumptionConfiguredReferences = "references read from the configuration: bare references of a root accepted by the static guard"
	// AssumptionDenyApplied: a Deny of the plan is in force with the Allow it
	// covers (apply is not atomic; the authorization of P4 decides).
	AssumptionDenyApplied = "IAM Deny statements of the plan are applied with the plan"
	// AssumptionIdentityRights: the rights of an identity are those the plan
	// shows (policies, attachments, groups managed elsewhere are not seen).
	AssumptionIdentityRights = "IAM identity rights: those the plan shows"
)

// Fixed reasons of a status other than VERIFIED and VIOLATED.
const (
	ReasonRestrictive     = "restrictive construction outside the model"
	ReasonAdditive        = "additive construction outside the model: not proven"
	ReasonKind            = "kind of invariant not modeled yet"
	ReasonIncoherent      = "incoherent model (anti-vacuity)"
	ReasonBound           = "unfolding over its bound"
	ReasonSolver          = "solver error"
	ReasonTimeout         = "solver timeout"
	ReasonUnknown         = "solver unknown"
	ReasonWitness         = "witness not confirmed by reach"
	ReasonNetworkTooWide  = "network too large for the lowering"
	ReasonEncoding        = "network outside the encoding"
	ReasonIAMLimit        = "IAM model exceeds its bound or grammar"
	ReasonBudget          = "verification over its budget"
	ReasonSelectionAbsent = "selected address absent from the plan"
)

// ErrPartialPlan: a plan marked incomplete is never verified.
var ErrPartialPlan = errors.New("verify: plan marked incomplete")

// selectionAbsent reports whether an address the invariant selects is in
// neither snapshot (by address or previous address).
func selectionAbsent(inv Invariant, prior, candidate plan.Snapshot) bool {
	sel := inv.selection()
	if sel == nil {
		return false
	}
	for _, a := range sel.Addresses {
		found := false
		for _, s := range []plan.Snapshot{prior, candidate} {
			found = found || slices.ContainsFunc(s.Resources, func(r plan.ResourceFacts) bool { return r.Address == a || r.PreviousAddress == a })
		}
		if !found {
			return true
		}
	}
	return false
}

// Bounds of one verification (D5).
const (
	maxObligations = 2000
	verifyBudget   = 120 * time.Second
)

// Obligation is the obligation of one invariant on the candidate snapshot.
type Obligation struct {
	ID          string
	InvariantID string
	Targets     []string
	Text        []byte
	SHA256      string
}

// WitnessHop is one hop of a counterexample and the facts that permit it.
type WitnessHop struct {
	Src, Dst string
	Because  []plan.Provenance
}

// Witness is a counterexample in resource addresses: the path from
// internet, the facts of each hop, the unknown values it uses.
type Witness struct {
	PolicyAddress, PolicyAttribute, Action string
	StatementIndex                         int
	Path                                   []string
	Hops                                   []WitnessHop
	UsesUnknown                            bool
	Unknowns                               []Atom
}

// TargetResult is the status of one target.
type TargetResult struct {
	Address string
	Status  Status
	Witness *Witness
}

// InvariantResult is the status of one invariant: the worst of its targets
// (VERIFIED with no target).
type InvariantResult struct {
	ID      string
	Version int
	Kind    Kind
	Status  Status
	Reason  string
	Targets []TargetResult
}

// ModelCompilerVersion identifies the fact tables and encoding templates
// fingerprinted by TestModelCompilerVersion (ADR 0017 D7).
const ModelCompilerVersion = "rempart-formal/2"

// Report is the result of a verification.
type Report struct {
	ModelCompilerVersion string
	Status               Status
	InvariantSetSHA256   string
	Solver               smt.SolverInfo
	Assumptions          []string
	Coverage             Coverage
	Invariants           []InvariantResult
	Obligations          []Obligation
}

// Engine verifies plans with a solver.
type Engine struct {
	iamMutation iamMutation
	solver      smt.Solver
	limits      smt.Limits
}

// ErrEngine: an engine without solver or with limits outside their domain.
var ErrEngine = errors.New("verify: invalid engine")

// NewEngine returns an engine of solver s, each obligation bounded by l.
func NewEngine(s smt.Solver, l smt.Limits) (*Engine, error) {
	if s == nil || l.Timeout <= 0 || l.MemoryMiB <= 0 || l.MaxInputBytes <= 0 || l.MaxOutputBytes <= 0 {
		return nil, ErrEngine
	}
	return &Engine{solver: s, limits: l}, nil
}

// compiled is the obligation of one invariant, or its status without one.
type compiled struct {
	iam      *iamModel
	inv      Invariant
	targets  []string // all targets, sorted
	verified []string // targets absent from the candidate network
	enc      *encoded
	ob       *Obligation
	status   Status // set when no obligation is run
	reason   string
}

func (c *compiled) setObligation(e encoded) {
	text := e.obligation.Text()
	c.enc = &e
	c.ob = &Obligation{ID: c.inv.ID + "@candidate", InvariantID: c.inv.ID, Targets: e.targets, Text: text, SHA256: hexSum(text)}
}

func compileAll(set InvariantSet, prior, candidate plan.Snapshot, n Network, nerr error, mutation iamMutation) []compiled {
	nodes := map[string]bool{}
	for _, x := range n.Nodes {
		nodes[x] = true
	}
	var out []compiled
	for _, inv := range set.Approved {
		c := compiled{inv: inv, targets: targets(inv, prior, candidate)}
		switch {
		case inv.Kind != KindNoReach && inv.Kind != KindNoPrivilege && inv.Kind != KindTrustClosed:
			c.status, c.reason = StatusUnsupported, ReasonKind
		case selectionAbsent(inv, prior, candidate):
			c.status, c.reason = StatusUnsupported, ReasonSelectionAbsent
		case len(c.targets) == 0:
			c.status = StatusVerified
		case inv.Kind == KindNoPrivilege || inv.Kind == KindTrustClosed:
			compileIAM(&c, prior, candidate, mutation)
		case nerr != nil:
			c.status, c.reason = StatusError, ReasonNetworkTooWide
		case len(n.Coverage.Restrictive) > 0:
			c.status, c.reason = StatusUnsupported, ReasonRestrictive
		default:
			var in []string
			for _, x := range c.targets {
				if nodes[x] {
					in = append(in, x)
				} else {
					c.verified = append(c.verified, x) // not in the candidate: never exposed
				}
			}
			if len(in) == 0 {
				c.status = StatusVerified
				break
			}
			e, err := encodeNetwork(n, in, inv.Params.Paths)
			if err != nil {
				c.status, c.reason = StatusError, ReasonEncoding
				break
			}
			c.setObligation(e)
		}
		out = append(out, c)
	}
	return out
}

// Compile returns the obligations of the approved invariants of set on the
// candidate snapshot, and the coverage of its lowering.
func Compile(set InvariantSet, prior, candidate plan.Snapshot) ([]Obligation, Coverage, error) {
	n, err := LowerNetwork(candidate)
	if err != nil {
		return nil, Coverage{}, err
	}
	var out []Obligation
	for _, c := range compileAll(set, prior, candidate, n, nil, iamMutation{}) {
		if c.iam != nil {
			mergeCoverage(&n.Coverage, c.iam.coverage)
		}
		if c.ob != nil {
			out = append(out, *c.ob)
		}
	}
	return out, n.Coverage, nil
}

// Verify checks the approved invariants of set on the transition of p.
func (e *Engine) Verify(ctx context.Context, p plan.Plan, set InvariantSet) (Report, error) {
	if p.Complete != nil && !*p.Complete {
		return Report{}, ErrPartialPlan
	}
	prior, candidate, err := plan.Transition(p)
	if err != nil {
		return Report{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, verifyBudget)
	defer cancel()
	n, nerr := LowerNetwork(candidate)
	r := Report{
		Status: StatusVerified, ModelCompilerVersion: ModelCompilerVersion, InvariantSetSHA256: set.SHA256(), Solver: e.solver.Info(),
		Assumptions: []string{
			AssumptionPriorState, AssumptionPivot, AssumptionAssociations,
			AssumptionConfiguredReferences, AssumptionDenyApplied, AssumptionIdentityRights,
		}, Coverage: n.Coverage,
		Invariants: []InvariantResult{}, Obligations: []Obligation{},
	}
	cs := compileAll(set, prior, candidate, n, nerr, e.iamMutation)
	count := 0
	for _, c := range cs {
		if c.ob != nil {
			count++
		}
	}
	for _, c := range cs {
		if c.iam != nil {
			mergeCoverage(&r.Coverage, c.iam.coverage)
		}
		res := InvariantResult{ID: c.inv.ID, Version: c.inv.Version, Kind: c.inv.Kind, Status: StatusVerified, Targets: []TargetResult{}}
		switch {
		case c.ob == nil:
			for _, x := range c.targets {
				st := c.status
				if slices.Contains(c.verified, x) {
					st = StatusVerified
				}
				res.Targets = append(res.Targets, TargetResult{Address: x, Status: st})
			}
			res.Reason = c.reason
		case count > maxObligations || ctx.Err() != nil:
			for _, x := range c.targets {
				res.Targets = append(res.Targets, TargetResult{Address: x, Status: StatusError})
			}
			res.Reason = ReasonBudget
		default:
			r.Obligations = append(r.Obligations, *c.ob)
			res.Targets, res.Reason = e.run(ctx, c, n)
		}
		for _, tr := range res.Targets {
			res.Status = Worst(res.Status, tr.Status)
		}
		if c.ob == nil && (len(res.Targets) == 0 || c.reason == ReasonSelectionAbsent) && c.status != "" {
			// A kind not modeled stays unsupported, even without a target.
			res.Status = c.status
		}
		if res.Status == StatusVerified && res.Reason != "" && len(res.Targets) > 0 {
			res.Reason = ""
		}
		r.Invariants = append(r.Invariants, res)
		r.Status = Worst(r.Status, res.Status)
	}
	return r, nil
}

// all gives every target of c the same status.
func all(c compiled, st Status) []TargetResult {
	out := make([]TargetResult, 0, len(c.targets))
	for _, x := range c.targets {
		s := st
		if slices.Contains(c.verified, x) {
			s = StatusVerified
		}
		out = append(out, TargetResult{Address: x, Status: s})
	}
	return out
}

func statusOfResult(r smt.Result) (Status, string) {
	switch r {
	case smt.ResultUnsat:
		return StatusVerified, ""
	case smt.ResultSat:
		return StatusViolated, ""
	case smt.ResultUnknown:
		return StatusUnknown, ReasonUnknown
	case smt.ResultTimeout:
		return StatusTimeout, ReasonTimeout
	}
	return StatusError, ReasonSolver
}

// run solves the obligation of c and maps its outcome to target statuses.
func (e *Engine) run(ctx context.Context, c compiled, n Network) ([]TargetResult, string) {
	enc := c.enc
	checks := enc.obligation.Checks()
	var names []string
	for k := range enc.atoms {
		names = append(names, "a"+strconv.Itoa(k))
	}
	want := make([][]string, checks)
	if len(names) > 0 {
		for i := range enc.targets {
			if c.iam == nil {
				want[enc.firstTarget+i] = names
				continue
			}
			for _, ch := range c.iam.target[enc.targets[i]].choices {
				want[enc.firstTarget+i] = append(want[enc.firstTarget+i], ch.name)
			}
		}
	}
	out, err := e.solver.Check(ctx, enc.obligation, want, e.limits)
	switch {
	case errors.Is(err, smt.ErrTimeout):
		return all(c, StatusTimeout), ReasonTimeout
	case err != nil || len(out.Results) != checks:
		return all(c, StatusError), ReasonSolver
	}
	// Anti-vacuity: the model must be satisfiable before any conclusion.
	if c.iam == nil || !e.iamMutation.ignoreAntiVacuity {
		switch out.Results[0] {
		case smt.ResultSat:
		case smt.ResultUnsat:
			return all(c, StatusError), ReasonIncoherent
		default:
			st, reason := statusOfResult(out.Results[0])
			return all(c, st), reason
		}
	}
	if enc.depthCheck >= 0 {
		switch out.Results[enc.depthCheck] {
		case smt.ResultUnsat:
		case smt.ResultSat:
			return all(c, StatusError), ReasonBound
		default:
			st, reason := statusOfResult(out.Results[enc.depthCheck])
			return all(c, st), reason
		}
	}
	direct := slices.Contains(c.inv.Params.Paths, pathDirect)
	transitive := slices.Contains(c.inv.Params.Paths, pathTransitive)
	results := all(c, StatusVerified)
	reason := ""
	for i, x := range enc.targets {
		k := slices.IndexFunc(results, func(t TargetResult) bool { return t.Address == x })
		st, why := statusOfResult(out.Results[enc.firstTarget+i])
		if st == StatusViolated {
			if len(out.Values) <= enc.firstTarget+i {
				return all(c, StatusError), ReasonSolver
			}
			values := out.Values[enc.firstTarget+i]
			var w *Witness
			var ok bool
			if c.iam != nil {
				w, ok = c.iam.witness(x, values)
			} else {
				w, ok = witness(n, enc, values, x, direct, transitive)
			}
			if !ok {
				st, why = StatusError, ReasonWitness
			} else {
				results[k].Witness = w
			}
		}
		if st == StatusVerified && ((c.iam == nil && len(n.Coverage.Additive) > 0) || (c.iam != nil && c.iam.target[x].additive)) {
			st, why = StatusUnsupported, ReasonAdditive
		}
		results[k].Status = st
		if why != "" && reason == "" {
			reason = why
		}
	}
	return results, reason
}

// witness reads the assignment of the atoms and confirms the exposure of x,
// on the paths the invariant asks only, with reach on the rules it enables;
// ok is false when it does not.
func witness(n Network, enc *encoded, values map[string]string, x string, direct, transitive bool) (*Witness, bool) {
	assign := map[string]bool{}
	for k, id := range enc.atoms {
		v, ok := values["a"+strconv.Itoa(k)]
		switch {
		case !ok:
			return nil, false
		case v == "true":
			assign[id] = true
		case v != "false":
			return nil, false
		}
	}
	res, err := reach.Compute(n.Under(assign), reach.DefaultLimits)
	if err != nil {
		return nil, false
	}
	var path []string
	if direct && slices.ContainsFunc(res.Hops, func(h reach.Hop) bool { return h.Src == reach.Internet && h.Dst == x }) {
		path = []string{reach.Internet, x}
	} else if i := slices.IndexFunc(res.FromInternet, func(p reach.Path) bool { return p.Target == x }); transitive && i >= 0 {
		path = slices.Clone(res.FromInternet[i].Nodes)
	}
	if len(path) < 2 {
		return nil, false
	}
	w := &Witness{Path: path}
	used := map[string]bool{}
	for j := 0; j+1 < len(path); j++ {
		hop := WitnessHop{Src: path[j], Dst: path[j+1]}
		for _, r := range n.Rules {
			if r.Rule.Src != hop.Src || r.Rule.Dst != hop.Dst || slices.ContainsFunc(r.Guard, func(a string) bool { return !assign[a] }) {
				continue
			}
			hop.Because = append(hop.Because, r.Because...)
			for _, a := range r.Guard {
				used[a] = true
			}
		}
		slices.SortFunc(hop.Because, cmpProvenance)
		hop.Because = slices.Compact(hop.Because)
		w.Hops = append(w.Hops, hop)
	}
	for _, a := range n.Atoms {
		if used[a.ID] {
			w.Unknowns = append(w.Unknowns, a)
		}
	}
	w.UsesUnknown = len(w.Unknowns) > 0
	return w, true
}
