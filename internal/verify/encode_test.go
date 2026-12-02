package verify

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/amezianechayer/rempart/internal/graph/reach"
	"github.com/amezianechayer/rempart/internal/plan"
)

// SMT encoding of reach (ADR 0017 D7, cycle 5 of
// docs/plans/M3P-P2a-formal-model.md).

func sampleNetwork() Network {
	atom := func(id string) Atom {
		return Atom{ID: id, Meaning: "public_ip", From: plan.Provenance{Address: "aws_instance.web", Attr: "associate_public_ip_address", Side: plan.SideCandidate}}
	}
	return Network{
		Nodes: []string{"aws_db_instance.orders", "aws_instance.web"},
		Rules: []GuardedRule{
			{Line: LineN1, Rule: reach.Rule{Action: reach.Allow, Src: reach.Internet, Dst: "aws_instance.web", Proto: reach.TCP, Ports: reach.PortRange{From: 22, To: 22}, Sources: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}}, Guard: []string{"public_ip|aws_instance.web|associate_public_ip_address|candidate"}},
			{Line: LineN3, Rule: reach.Rule{Action: reach.Allow, Src: "aws_instance.web", Dst: "aws_db_instance.orders", Proto: reach.TCP, Ports: reach.PortRange{From: 5432, To: 5432}}},
			{Line: LineN1, Rule: reach.Rule{Action: reach.Allow, Src: reach.Internet, Dst: "aws_instance.web", Proto: reach.UDP, Ports: reach.PortRange{From: 1, To: 65535}, Sources: []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")}}, Guard: []string{"ports|aws_security_group.web|ingress|candidate|x"}},
			{Rule: reach.Rule{Action: reach.Deny, Src: reach.Any, Dst: "aws_db_instance.orders", Proto: reach.UDP, Ports: reach.PortRange{From: 1, To: 65535}}},
		},
		Atoms: []Atom{atom("ports|aws_security_group.web|ingress|candidate|x"), atom("public_ip|aws_instance.web|associate_public_ip_address|candidate")},
	}
}

func encode(t *testing.T, n Network, targets, paths []string) encoded {
	t.Helper()
	e, err := encodeNetwork(n, targets, paths)
	if err != nil {
		t.Fatalf("encodeNetwork: %v", err)
	}
	return e
}

// TestEncodeDeterministic proves D7 of ADR 0017: the obligation is the same
// text whatever the order of nodes, rules, atoms and targets; atoms are
// numbered after sorting; the checks are the anti-vacuity, the bound of the
// unfolding when transitive paths are asked, then one scope per target.
func TestEncodeDeterministic(t *testing.T) {
	n := sampleNetwork()
	targets := []string{"aws_db_instance.orders", "aws_instance.web"}
	paths := []string{"direct", "transitive"}
	a := encode(t, n, targets, paths)

	shuffled := n
	shuffled.Nodes = []string{n.Nodes[1], n.Nodes[0]}
	shuffled.Rules = slices.Clone(n.Rules)
	slices.Reverse(shuffled.Rules)
	shuffled.Atoms = []Atom{n.Atoms[1], n.Atoms[0]}
	b := encode(t, shuffled, []string{targets[1], targets[0]}, []string{"transitive", "direct"})
	if string(a.obligation.Text()) != string(b.obligation.Text()) {
		t.Fatalf("order changes the obligation:\n%s\n---\n%s", a.obligation.Text(), b.obligation.Text())
	}
	if !slices.Equal(a.atoms, []string{n.Atoms[0].ID, n.Atoms[1].ID}) || !slices.Equal(a.targets, targets) {
		t.Errorf("atoms %q targets %q, want them sorted", a.atoms, a.targets)
	}
	if a.obligation.Checks() != 2+len(targets) || a.depthCheck != 1 || a.firstTarget != 2 {
		t.Errorf("checks %d, depth check %d, first target %d", a.obligation.Checks(), a.depthCheck, a.firstTarget)
	}
	direct := encode(t, n, targets, []string{"direct"})
	if direct.obligation.Checks() != 1+len(targets) || direct.depthCheck != -1 || direct.firstTarget != 1 {
		t.Errorf("direct only: checks %d, depth check %d, first target %d", direct.obligation.Checks(), direct.depthCheck, direct.firstTarget)
	}
	if text := string(a.obligation.Text()); !strings.HasPrefix(text, "(set-option :produce-models true)\n(set-option :random-seed 0)\n(set-logic QF_BV)\n") ||
		strings.Count(text, "(push 1)") != len(targets)+1 || strings.Count(text, "(pop 1)") != len(targets)+1 {
		t.Errorf("structure:\n%s", text)
	}
	for _, bad := range [][]string{{"aws_instance.nope"}, {}} {
		if _, err := encodeNetwork(n, bad, paths); err == nil {
			t.Errorf("targets %q accepted", bad)
		}
	}
	if _, err := encodeNetwork(n, targets, []string{"lateral"}); err == nil {
		t.Error("unknown path accepted")
	}
}

var declRe = regexp.MustCompile(`\(declare-const ([^ ]+) `)

// TestObligationHasNoPlanText proves D7 of ADR 0017 and T210: the text of
// an obligation carries no string of the plan (address, atom, provenance),
// only generated identifiers (a<k> for atoms, r<k> for the others), the
// operators of the closed list and literals.
func TestObligationHasNoPlanText(t *testing.T) {
	e := encode(t, sampleNetwork(), []string{"aws_db_instance.orders", "aws_instance.web"}, []string{"direct", "transitive"})
	text := string(e.obligation.Text())
	for _, banned := range []string{"aws", "orders", "web", "|", "\"", "candidate", "public_ip", "internet", "*"} {
		if strings.Contains(text, banned) {
			t.Errorf("obligation carries %q", banned)
		}
	}
	decls := declRe.FindAllStringSubmatch(text, -1)
	if len(decls) == 0 {
		t.Fatal("no declaration")
	}
	ident := regexp.MustCompile(`^[ar][0-9]+$`)
	for _, d := range decls {
		if !ident.MatchString(d[1]) {
			t.Errorf("identifier %q outside a<k> and r<k>", d[1])
		}
	}
	allowed := regexp.MustCompile(`^(set-option|:produce-models|:random-seed|set-logic|QF_BV|declare-const|Bool|_|BitVec|assert|push|pop|check-sat|` +
		`and|or|not|=|=>|bvule|bvand|true|false|[0-9]+|#x[0-9a-f]+|[ar][0-9]+)$`)
	for _, tok := range strings.FieldsFunc(text, func(r rune) bool { return r == ' ' || r == '\n' || r == '(' || r == ')' }) {
		if !allowed.MatchString(tok) {
			t.Errorf("token %q outside the vocabulary of the encoding", tok)
		}
	}
}
