package plan

import (
	"slices"
	"testing"
)

// TestPlanConfigured proves obligation (jd): a resource carries the sorted
// names of the top-level attributes and blocks its configuration writes (the
// keys of its expressions, a dynamic block never among them), nil when the
// plan has no configuration for it.
func TestPlanConfigured(t *testing.T) {
	p, err := Decode(marshal(t, probePlan(t)))
	if err != nil {
		t.Fatal(err)
	}
	byAddr := map[string]Resource{}
	for _, r := range p.Resources {
		byAddr[r.Address] = r
	}
	if got := byAddr["aws_iam_role.eks"].Configured; !slices.Equal(got, []string{"assume_role_policy", "name"}) {
		t.Errorf("aws_iam_role.eks configured %q, want [assume_role_policy name]", got)
	}
	if got := byAddr["aws_vpc.v"].Configured; got == nil || !slices.IsSorted(got) || !slices.Contains(got, "cidr_block") {
		t.Errorf("aws_vpc.v configured %q, want sorted, with cidr_block", got)
	}

	// No configuration for the resource: nil (unknown), never empty.
	m := probePlan(t)
	cfg, _ := m["configuration"].(map[string]any)
	cfg["root_module"] = map[string]any{"resources": []any{}}
	p, err = Decode(marshal(t, m))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range p.Resources {
		if r.Configured != nil {
			t.Fatalf("%s configured %q without configuration, want nil", r.Address, r.Configured)
		}
	}

	// A resource of a module with an instance key: matched by its
	// configuration address.
	m = probePlan(t)
	r := change0(m)
	r["module_address"], r["index"], r["address"] = "module.net[0]", 0, "module.net[0].aws_eks_cluster.c[0]"
	cfg, _ = m["configuration"].(map[string]any)
	cfg["root_module"] = map[string]any{
		"resources": []any{},
		"module_calls": map[string]any{"net": map[string]any{
			"source": "./modules/net",
			"module": map[string]any{"resources": []any{map[string]any{
				"address": "aws_eks_cluster.c", "mode": "managed", "type": "aws_eks_cluster", "name": "c",
				"expressions": map[string]any{"name": map[string]any{"constant_value": "c"}, "role_arn": map[string]any{"references": []any{"aws_iam_role.eks.arn"}}},
			}}},
		}},
	}
	p, err = Decode(marshal(t, m))
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range p.Resources {
		if x.Address == "module.net[0].aws_eks_cluster.c[0]" && !slices.Equal(x.Configured, []string{"name", "role_arn"}) {
			t.Errorf("module resource configured %q, want [name role_arn]", x.Configured)
		}
	}
}
