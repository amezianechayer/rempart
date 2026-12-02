package verify

import (
	"context"
	"errors"
	"slices"
	"testing"

	"pgregory.net/rapid"

	"github.com/amezianechayer/rempart/internal/plan"
)

// Findings of the security review of M3P P2a (docs/STATUS.md, 2026-12-02).

// TestLoweringUnresolvedGroups: a group outside the plan (an identifier that
// resolves to nothing) or the default group of the VPC (no group at all)
// carries an open rule guarded by an atom: never a silent closed instance
// (first high finding).
func TestLoweringUnresolvedGroups(t *testing.T) {
	for name, groups := range map[string]plan.Refs{
		"unmanaged": {Status: plan.StatusUnknown},
		"partial":   {Status: plan.StatusUnknown, Addresses: []string{"aws_security_group.closed"}},
		"default":   {Status: plan.StatusAbsent},
	} {
		t.Run(name, func(t *testing.T) {
			rs := slices.DeleteFunc(publicVPC("a"), func(r plan.ResourceFacts) bool { return r.Type == "aws_security_group" })
			rs = append(rs,
				node("aws_security_group.closed", "aws_security_group", func(n *plan.NetworkFacts) {
					n.VPC, n.Ingress, n.IngressStatus = kref("aws_vpc.a"), nil, plan.StatusKnown
				}),
				node("aws_instance.web", "aws_instance", func(n *plan.NetworkFacts) {
					n.Subnet, n.SecurityGroups, n.PublicIP = kref("aws_subnet.a"), groups, kbool(true)
				}))
			n := lower(t, snap(rs...))
			if !exposed(t, n.Concrete(), "aws_instance.web") {
				t.Error("an instance in a group outside the plan is closed in the widest model")
			}
			if exposed(t, n.Under(map[string]bool{}), "aws_instance.web") {
				t.Error("exposed without any unknown value")
			}
		})
	}
}

// TestLoweringUnreadIsAdditive: an attribute of a modeled type the model
// does not read is an additive gap (third high finding).
func TestLoweringUnreadIsAdditive(t *testing.T) {
	rs := append(publicVPC("a"), node("aws_instance.web", "aws_instance", func(n *plan.NetworkFacts) {
		n.Subnet, n.SecurityGroups, n.PublicIP = kref("aws_subnet.a"), krefs("aws_security_group.a"), kbool(false)
		n.Unread = []string{"network_interface"}
	}))
	n := lower(t, snap(rs...))
	if !slices.ContainsFunc(n.Coverage.Additive, func(g Gap) bool { return g.Address == "aws_instance.web" && g.Reason != "" }) {
		t.Errorf("additive coverage %+v, want the instance", n.Coverage.Additive)
	}
}

// TestFreeMainAssociationKeepsAlternative: a main association whose VPC is
// unknown never hides the unresolved main table of a VPC (fourth high
// finding).
func TestFreeMainAssociationKeepsAlternative(t *testing.T) {
	rs := slices.DeleteFunc(publicVPC("a"), func(r plan.ResourceFacts) bool { return r.Type == "aws_route_table_association" })
	rs = append(rs,
		node("aws_route_table.iso", "aws_route_table", func(n *plan.NetworkFacts) {
			n.VPC, n.Routes, n.RoutesStatus = kref("aws_vpc.other"), nil, plan.StatusKnown
		}),
		node("aws_main_route_table_association.m", "aws_main_route_table_association", func(n *plan.NetworkFacts) {
			n.VPC, n.RouteTable = uref(), kref("aws_route_table.iso")
		}),
		instance("aws_instance.web", "aws_subnet.a", "aws_security_group.a", kbool(true)))
	if !exposed(t, lower(t, snap(rs...)).Concrete(), "aws_instance.web") {
		t.Error("a free main association hid the unresolved main table")
	}
}

// TestLoweringAddResourceMonotone (rapid): adding a resource whose facts
// are unknown never removes a hop of the widest model (fourth high finding,
// T2xx non-monotony).
func TestLoweringAddResourceMonotone(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		s := drawSnapshot(t)
		n, err := LowerNetwork(s)
		if err != nil {
			t.Fatalf("LowerNetwork: %v", err)
		}
		before := hopsOf(t, n.Concrete())
		tables := []string{"aws_route_table.t0", "aws_route_table.t1"}
		var extra plan.ResourceFacts
		switch rapid.IntRange(0, 3).Draw(t, "kind") {
		case 0:
			extra = node("aws_main_route_table_association.x", "aws_main_route_table_association", func(n *plan.NetworkFacts) {
				n.VPC, n.RouteTable = uref(), drawRef(t, "x_table", tables...)
			})
		case 1:
			extra = node("aws_route_table_association.x", "aws_route_table_association", func(n *plan.NetworkFacts) {
				n.Subnet, n.RouteTable = uref(), drawRef(t, "x_table", tables...)
			})
		case 2:
			extra = node("aws_eip.x", "aws_eip", func(n *plan.NetworkFacts) { n.Instance = uref() })
		default:
			extra = node("aws_security_group_rule.x", "aws_security_group_rule", func(n *plan.NetworkFacts) {
				n.SecurityGroup, n.Ingress, n.IngressStatus = uref(), nil, plan.StatusUnknown
			})
		}
		more := plan.Snapshot{Side: s.Side, Resources: append(slices.Clone(s.Resources), extra)}
		slices.SortFunc(more.Resources, func(a, b plan.ResourceFacts) int {
			switch {
			case a.Address < b.Address:
				return -1
			case a.Address > b.Address:
				return 1
			}
			return 0
		})
		m, err := LowerNetwork(more)
		if err != nil {
			t.Fatalf("LowerNetwork with %s: %v", extra.Address, err)
		}
		if !covers(before, hopsOf(t, m.Concrete())) {
			t.Fatalf("adding %s removed a hop", extra.Address)
		}
	})
}

// TestTargetsFollowMovedAddress: a selection by address follows
// previous_address; an address selected on neither side makes the
// invariant UNSUPPORTED, never VERIFIED (medium finding, vacuity of
// selection).
func TestTargetsFollowMovedAddress(t *testing.T) {
	raw := []byte(`{"schema_version":"1","tenant_id":"acme","invariants":[{"id":"INV-NET-005","version":1,"kind":"no_reach","status":"approved","params":{"targets":{"addresses":["aws_instance.old"]},"paths":["direct"]}}]}`)
	set, err := LoadInvariants(raw)
	if err != nil {
		t.Fatal(err)
	}
	moved := res("aws_instance.new", "aws_instance", known())
	moved.PreviousAddress = "aws_instance.old"
	cand := plan.Snapshot{Side: plan.SideCandidate, Resources: []plan.ResourceFacts{moved}}
	if got := targets(set.Approved[0], plan.Snapshot{Side: plan.SidePrior}, cand); !slices.Equal(got, []string{"aws_instance.new"}) {
		t.Errorf("targets %q, want the moved instance", got)
	}
	s := &fakeSolver{}
	r := verifyWith(t, s, "01", set) // aws_instance.old is in neither snapshot
	if r.Invariants[0].Status != StatusUnsupported || r.Invariants[0].Reason != ReasonSelectionAbsent || s.calls != 0 {
		t.Errorf("absent selection: %+v, %d calls; want UNSUPPORTED without solver", r.Invariants[0], s.calls)
	}
}

// TestVerifyRefusesPartialPlan: a plan marked incomplete is never verified
// (low finding).
func TestVerifyRefusesPartialPlan(t *testing.T) {
	p := scenarioPlan(t, "01")
	f := false
	p.Complete = &f
	e, err := NewEngine(&fakeSolver{}, testLimits)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Verify(context.Background(), p, scenarioInvariants(t, "01")); !errors.Is(err, ErrPartialPlan) {
		t.Errorf("Verify of a partial plan: %v, want ErrPartialPlan", err)
	}
}
