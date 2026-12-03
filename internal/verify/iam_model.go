package verify

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/amezianechayer/rempart/internal/plan"
	"github.com/amezianechayer/rempart/internal/verify/iam"
	"github.com/amezianechayer/rempart/internal/verify/smt"
)

type iamMutation struct{ ignoreAntiVacuity, dropBindings bool }

type iamChoice struct {
	name   string
	active bool
	w      Witness
}

type iamTarget struct {
	choices  []iamChoice
	additive bool
}

type iamModel struct {
	target       map[string]*iamTarget
	coverage     Coverage
	inconsistent bool
	work         int
}

func (m *iamModel) charge(n int) error {
	if n > 50000-m.work {
		return iam.ErrLimit
	}
	m.work += n
	return nil
}

func (m *iamModel) gap(t *iamTarget, address, reason string, additive bool) {
	g := Gap{Address: address, Class: plan.ClassUnsupportedRestrictive, Reason: reason}
	dst := &m.coverage.Restrictive
	if additive {
		t.additive = true
		g.Class = plan.ClassUnsupportedAdditive
		dst = &m.coverage.Additive
	}
	if !slices.Contains(*dst, g) {
		*dst = append(*dst, g)
	}
}

func mergeCoverage(base *Coverage, other Coverage) {
	for _, p := range []struct {
		dst *[]Gap
		src []Gap
	}{{&base.Additive, other.Additive}, {&base.Restrictive, other.Restrictive}} {
		if len(p.src) == 0 {
			continue
		}
		*p.dst = append(slices.Clone(*p.dst), p.src...)
		slices.SortFunc(*p.dst, func(a, b Gap) int {
			return cmp.Or(strings.Compare(a.Address, b.Address), strings.Compare(a.Reason, b.Reason))
		})
		*p.dst = slices.Compact(*p.dst)
	}
}

// A binding either certainly addresses the target, certainly addresses another
// identity, or may address the target. An uncertain Deny never removes a word.
// A binding read from the configuration (a value unknown at plan time) may
// transform the reference: its Deny statements are uncertain (denyFree,
// T230), its Allow statements follow the stated assumption.
type iamBinding struct {
	doc      plan.IAMDocument
	active   bool
	free     []Atom
	denyFree []Atom
}

func configuredAtom(from plan.Provenance, configured bool) []Atom {
	if !configured {
		return nil
	}
	return []Atom{iamUnknown(from, "IAM binding read from the configuration")}
}

func iamUnknown(p plan.Provenance, meaning string) Atom {
	return Atom{ID: strings.Join([]string{meaning, p.Address, p.Attr, string(p.Side)}, "|"), From: p, Meaning: meaning}
}

func (m *iamModel) bindings(t *iamTarget, inv Invariant, target plan.ResourceFacts, rs []plan.ResourceFacts, index map[string]plan.ResourceFacts) []iamBinding {
	var out []iamBinding
	add := func(docs []plan.IAMDocument, active bool, free, denyFree []Atom) {
		for _, d := range docs {
			if !d.Status.Known() {
				if active {
					m.gap(t, d.From.Address, "IAM policy document unknown or outside the model", false)
				}
				continue
			}
			out = append(out, iamBinding{doc: d, active: active, free: free, denyFree: denyFree})
		}
	}
	if target.IAM == nil {
		m.gap(t, target.Address, "missing IAM identity facts", false)
		return nil
	}
	if inv.Kind == KindTrustClosed {
		add([]plan.IAMDocument{target.IAM.Trust}, true, nil, nil)
		return out
	}
	boundary := target.IAM.Boundary
	if boundary.Value || boundary.Status.Free() || boundary.Status == plan.StatusUnsupported {
		m.gap(t, target.Address, "permission boundary", false)
	}
	for _, r := range rs {
		f := r.IAM
		if f == nil {
			if r.ResourcePolicy.Status != plan.StatusAbsent && kmsActions(inv) {
				// A key policy may grant the identity the kms actions of the
				// invariant (T228), only those (T237).
				m.gap(t, r.Address, "resource policy outside the model", true)
			}
			class, listed := plan.TypeClassOf(r.Type)
			if !listed || strings.HasPrefix(r.Type, "aws_iam_") && class == plan.ClassUnsupportedRestrictive {
				m.gap(t, r.Address, "unmodeled restrictive IAM resource", false)
			}
			if strings.HasPrefix(r.Type, "aws_iam_") && class == plan.ClassUnsupportedAdditive {
				m.gap(t, r.Address, "unmodeled additive IAM resource", true)
			}
			continue
		}
		switch r.Type {
		case "aws_iam_role", "aws_iam_user":
			active := target.Address == r.Address
			add(f.Documents, active, nil, nil)
			for _, addr := range f.Managed.Addresses {
				p := index[addr]
				if p.IAM != nil {
					add(p.IAM.Documents, active, nil, configuredAtom(f.Managed.From, f.Managed.Configured))
				} else if active {
					m.gap(t, r.Address, "managed policy missing", true)
				}
			}
			if active && f.ExternalManaged {
				m.gap(t, r.Address, "managed policy outside the snapshot", true)
			}
		case "aws_iam_user_policy", "aws_iam_role_policy", "aws_iam_user_policy_attachment", "aws_iam_role_policy_attachment":
			kind := strings.TrimSuffix(strings.TrimSuffix(r.Type, "_attachment"), "_policy")
			if kind != target.Type {
				continue
			}
			active := f.Principal.Address == target.Address
			var free []Atom
			if !f.Principal.Status.Known() {
				active = true
				free = []Atom{iamUnknown(f.Principal.From, "IAM policy attachment target")}
			}
			denyFree := configuredAtom(f.Principal.From, f.Principal.Configured)
			if strings.HasSuffix(r.Type, "_attachment") {
				p := index[f.Policy.Address]
				if f.Policy.Status.Known() && p.IAM != nil {
					add(p.IAM.Documents, active, free, slices.Concat(denyFree, configuredAtom(f.Policy.From, f.Policy.Configured)))
				} else if active {
					m.gap(t, r.Address, "managed policy outside the snapshot", true)
				}
			} else {
				add(f.Documents, active, free, denyFree)
			}
		}
	}
	return out
}

// kmsActions reports whether an action of the invariant is a kms action; a
// bound reached is read as yes.
func kmsActions(inv Invariant) bool {
	w, err := iam.ActionWitness(inv.Params.Actions, iam.Patterns{Globs: []string{"kms:*"}}, nil)
	return err != nil || w != ""
}

func patterns(positive, negative []string) iam.Patterns {
	if negative != nil {
		return iam.Patterns{Globs: negative, Except: true}
	}
	return iam.Patterns{Globs: positive}
}

func permission(s plan.IAMStatement) iam.Permission {
	return iam.Permission{Actions: patterns(s.Action, s.NotAction), Resources: patterns(s.Resource, s.NotResource)}
}

func scopeRole(r plan.ResourceFacts) (iam.Role, []Atom, bool) {
	f := r.IAM
	if f == nil || r.Type != "aws_iam_role" || f.ARN.Status == plan.StatusUnsupported {
		return iam.Role{}, nil, false
	}
	if f.ARN.Status.Known() {
		return iam.Role{ARN: f.ARN.Value}, nil, true
	}
	if f.Name.Status == plan.StatusUnsupported || f.Path.Status == plan.StatusUnsupported {
		return iam.Role{}, nil, false
	}
	u := []Atom{iamUnknown(f.ARN.From, "escalation role ARN")}
	return iam.Role{Name: f.Name.Value, Path: f.Path.Value}, u, true
}

type iamScope struct {
	role    iam.Role
	unknown []Atom
}

func privilegeAction(inv Invariant, s plan.IAMStatement, denies []iam.Permission, scopes []iamScope) (string, []Atom, error) {
	allow := permission(s)
	if len(scopes) == 0 {
		w, err := iam.PermissionWitness(inv.Params.Actions, allow, denies, nil)
		return w, nil, err
	}
	escalations := iam.Patterns{Globs: []string{"iam:passrole", "sts:assumerole"}}
	all := iam.Patterns{Globs: []string{"*"}}
	// The rest of the action vocabulary has no role-target restriction.
	ds := append(slices.Clone(denies), iam.Permission{Actions: escalations, Resources: all})
	best, err := iam.PermissionWitness(inv.Params.Actions, allow, ds, nil)
	if err != nil {
		return "", nil, err
	}
	var used []Atom
	ds[len(ds)-1].Actions.Except = true
	for _, scope := range scopes {
		w, err := iam.PermissionWitness(inv.Params.Actions, allow, ds, &scope.role)
		if err != nil {
			return "", nil, err
		}
		if w != "" && (best == "" || len(w) < len(best) || len(w) == len(best) && w < best) {
			best, used = w, scope.unknown
		}
	}
	return best, used, nil
}

func trustOpen(s plan.IAMStatement, p Params) bool {
	if len(s.NotPrincipal) > 0 {
		// Excluding a finite set leaves other accounts. The universal AWS
		// principal excludes all, in either of its accepted spellings.
		return !slices.ContainsFunc(s.NotPrincipal, func(v plan.IAMPrincipal) bool { return v.Kind == "all" })
	}
	for _, principal := range s.Principal {
		switch principal.Kind {
		case "account":
			if !slices.Contains(p.AllowedAccounts, principal.Value) {
				return true
			}
		case "identity":
			parts := strings.SplitN(principal.Value, ":", 6)
			if len(parts) != 6 || !slices.Contains(p.AllowedAccounts, parts[4]) {
				return true
			}
		case "service":
			if !slices.Contains(p.AllowedServices, principal.Value) {
				return true
			}
		default:
			return true
		}
	}
	return false
}

func identityCoherent(r plan.ResourceFacts) bool {
	f := r.IAM
	if f == nil || !f.ARN.Status.Known() {
		return true
	}
	_, suffix, ok := strings.Cut(f.ARN.Value, ":"+strings.TrimPrefix(r.Type, "aws_iam_")+"/")
	if !ok {
		return false
	}
	last := strings.LastIndexByte(suffix, '/')
	return (!f.Name.Status.Known() || suffix[last+1:] == f.Name.Value) && (!f.Path.Status.Known() || "/"+suffix[:last+1] == f.Path.Value)
}

func (m *iamModel) lowerTarget(t *iamTarget, inv Invariant, bs []iamBinding, scopes []iamScope, selection []Atom) error {
	var denies []iam.Permission
	var uncertain []uncertainDeny
	for _, b := range bs {
		if err := m.charge(len(b.doc.Statements)); err != nil {
			return err
		}
		if inv.Kind != KindNoPrivilege || !b.active {
			continue
		}
		for _, s := range b.doc.Statements {
			if s.Effect == "Deny" && !s.HasCondition {
				if free := slices.Concat(b.free, b.denyFree); len(free) > 0 {
					uncertain = append(uncertain, uncertainDeny{permission(s), free})
				} else {
					denies = append(denies, permission(s))
				}
			}
		}
	}
	for _, b := range bs {
		for i, s := range b.doc.Statements {
			var w string
			var u []Atom
			var err error
			switch {
			case inv.Kind == KindTrustClosed:
				if s.Effect != "Allow" || !trustOpen(s, inv.Params) {
					continue
				}
				if len(s.Resource)+len(s.NotResource) > 0 {
					m.gap(t, b.doc.From.Address, "resource clause on role trust", false)
					continue
				}
				w, err = iam.ActionWitness([]string{"sts:assumerole*"}, patterns(s.Action, s.NotAction), nil)
			case s.HasCondition && b.active:
				w, u, err = privilegeAction(inv, s, nil, scopes)
			case s.Effect == "Allow":
				if err := m.charge((len(denies) + 1) * (len(scopes) + 1)); err != nil {
					return err
				}
				w, u, err = privilegeAction(inv, s, denies, scopes)
			default:
				continue
			}
			if err != nil {
				return err
			}
			if w == "" {
				continue
			}
			if s.HasCondition {
				if b.active {
					m.gap(t, b.doc.From.Address, "condition on relevant statement", false)
				}
				continue
			}
			unknowns := slices.Concat(selection, b.free, u)
			if b.active && inv.Kind == KindNoPrivilege && len(uncertain) > 0 {
				ignored, err := m.ignoredDenies(inv, w, s, denies, uncertain, scopes)
				if err != nil {
					return err
				}
				for _, atom := range ignored {
					if !slices.Contains(unknowns, atom) {
						unknowns = append(unknowns, atom)
					}
				}
			}
			t.choices = append(t.choices, iamChoice{active: b.active, w: Witness{PolicyAddress: b.doc.From.Address, PolicyAttribute: b.doc.From.Attr, StatementIndex: i, Action: w, UsesUnknown: len(unknowns) > 0, Unknowns: unknowns}})
		}
	}
	return nil
}

type uncertainDeny struct {
	permission iam.Permission
	free       []Atom
}

// D7 omits a Deny with an uncertain binding. Record that assumption when
// the Deny could cover this action on a resource still open to the Allow.
func (m *iamModel) ignoredDenies(inv Invariant, action string, allow plan.IAMStatement, known []iam.Permission, uncertain []uncertainDeny, scopes []iamScope) ([]Atom, error) {
	inv.Params.Actions = []string{action}
	var out []Atom
	for _, d := range uncertain {
		if err := m.charge((len(known) + 1) * (len(scopes) + 1)); err != nil {
			return nil, err
		}
		hit, err := iam.ActionWitness(inv.Params.Actions, d.permission.Actions, nil)
		if err != nil {
			return nil, err
		}
		if hit == "" {
			continue
		}
		outside := d.permission.Resources
		outside.Except = !outside.Except
		block := iam.Permission{Actions: iam.Patterns{Globs: []string{"*"}}, Resources: outside}
		hit, _, err = privilegeAction(inv, allow, append(slices.Clone(known), block), scopes)
		if err != nil {
			return nil, err
		}
		if hit != "" {
			out = append(out, d.free...)
		}
	}
	return out, nil
}

func compileIAM(c *compiled, prior, candidate plan.Snapshot, mutation iamMutation) {
	m := &iamModel{target: map[string]*iamTarget{}}
	c.iam = m
	index := map[string]plan.ResourceFacts{}
	for _, r := range candidate.Resources {
		index[r.Address] = r
		if !identityCoherent(r) {
			m.inconsistent = true
		}
	}
	var scopes []iamScope
	for _, addr := range c.inv.Params.EscalationTargets {
		role, u, ok := scopeRole(index[addr])
		if !ok {
			c.status, c.reason = StatusUnsupported, ReasonSelectionAbsent
			return
		}
		scopes = append(scopes, iamScope{role, u})
	}
	// A target selected with a known criterion on either side is definite.
	definite := map[string]bool{}
	for _, snap := range []plan.Snapshot{prior, candidate} {
		for _, r := range snap.Resources {
			if r.Tags.Status.Free() {
				r.Tags = plan.Tags{Status: plan.StatusAbsent}
			}
			if selects(c.inv.selection(), kindTypes[c.inv.Kind], r) {
				definite[r.Address] = true
			}
		}
	}
	var selected []string
	for _, addr := range c.targets {
		r, ok := index[addr]
		if !ok {
			c.verified = append(c.verified, addr)
			continue
		}
		if err := m.charge(len(candidate.Resources)); err != nil {
			c.status, c.reason = StatusError, ReasonIAMLimit
			return
		}
		t := &iamTarget{}
		m.target[addr] = t
		selected = append(selected, addr)
		bs := m.bindings(t, c.inv, r, candidate.Resources, index)
		var sel []Atom
		if !definite[addr] {
			sel = []Atom{iamUnknown(r.Tags.From, "IAM principal tag selection")}
		}
		if err := m.lowerTarget(t, c.inv, bs, scopes, sel); err != nil {
			c.status, c.reason = StatusError, ReasonIAMLimit
			return
		}
	}
	if len(m.coverage.Restrictive) > 0 {
		c.status, c.reason = StatusUnsupported, ReasonRestrictive
		return
	}
	if len(selected) == 0 {
		c.status = StatusVerified
		return
	}
	e, err := m.encode(selected, mutation)
	if err != nil {
		c.status, c.reason = StatusError, ReasonIAMLimit
		return
	}
	c.setObligation(e)
}

func (m *iamModel) encode(targets []string, mutation iamMutation) (encoded, error) {
	s := smt.NewScript(smt.LogicQFBV)
	e := encoded{firstTarget: 1, depthCheck: -1, targets: targets}
	if m.inconsistent {
		if err := s.Assert(smt.Bool(false)); err != nil {
			return e, err
		}
	}
	for _, addr := range targets {
		for i := range m.target[addr].choices {
			ch := &m.target[addr].choices[i]
			ch.name = "a" + strconv.Itoa(len(e.atoms))
			e.atoms = append(e.atoms, ch.name)
			if err := s.DeclareBool(ch.name); err != nil {
				return e, err
			}
			if (!ch.active || !ch.w.UsesUnknown) && !mutation.dropBindings {
				if err := s.Assert(smt.Eq(smt.Sym(ch.name), smt.Bool(ch.active))); err != nil {
					return e, err
				}
			}
		}
	}
	s.CheckSat()
	for _, addr := range targets {
		if err := s.Push(); err != nil {
			return e, err
		}
		var terms []smt.Expr
		for _, ch := range m.target[addr].choices {
			terms = append(terms, smt.Sym(ch.name))
		}
		if err := s.Assert(orOf(terms)); err != nil {
			return e, err
		}
		s.CheckSat()
		if err := s.Pop(); err != nil {
			return e, err
		}
	}
	var err error
	e.obligation, err = s.Obligation()
	return e, err
}

func (m *iamModel) witness(addr string, v map[string]string) (*Witness, bool) {
	var best *Witness
	for _, ch := range m.target[addr].choices {
		switch v[ch.name] {
		case "false":
			continue
		case "true":
			if !ch.active {
				return nil, false
			}
			if best == nil || len(ch.w.Action) < len(best.Action) || len(ch.w.Action) == len(best.Action) && ch.w.Action < best.Action {
				w := ch.w
				best = &w
			}
		default:
			return nil, false
		}
	}
	return best, best != nil
}
