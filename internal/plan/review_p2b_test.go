package plan

import "testing"

// Review of M3P P2b (security-reviewer, 2026-12-03): findings 1 to 3.

func createChange(addr, typ, name string, after, unknown map[string]any) map[string]any {
	if unknown == nil {
		unknown = map[string]any{}
	}
	return map[string]any{
		"address": addr, "mode": "managed", "type": typ, "name": name,
		"provider_name": "registry.opentofu.org/hashicorp/aws",
		"change":        map[string]any{"actions": []any{"create"}, "before": nil, "after": after, "after_unknown": unknown},
	}
}

func createPlan(cfg map[string]any, changes ...map[string]any) map[string]any {
	rcs := make([]any, 0, len(changes))
	for _, c := range changes {
		rcs = append(rcs, c)
	}
	m := map[string]any{"format_version": "1.2", "resource_changes": rcs}
	if cfg != nil {
		m["configuration"] = cfg
	}
	return m
}

func candidateOf(t *testing.T, m map[string]any) Snapshot {
	t.Helper()
	_, cand, err := Transition(decodeT(t, m))
	if err != nil {
		t.Fatal(err)
	}
	return cand
}

// TestTagsAllUnknownIsUnknown (finding 2, T229): effective tags computed at
// apply are unknown, never the tags written in the resource.
func TestTagsAllUnknownIsUnknown(t *testing.T) {
	cases := []struct {
		after   map[string]any
		unknown map[string]any
		want    Status
	}{
		{map[string]any{"name": "actor", "tags": map[string]any{"Name": "actor"}}, map[string]any{"tags_all": true}, StatusUnknown},
		{map[string]any{"name": "actor", "tags": map[string]any{"Name": "actor"}, "tags_all": nil}, map[string]any{"tags_all": true}, StatusUnknown},
		{map[string]any{"name": "actor", "tags": map[string]any{"Name": "actor"}}, nil, StatusKnown},
		{map[string]any{"name": "actor", "tags_all": map[string]any{"tier": "admin"}}, nil, StatusKnown},
	}
	for i, c := range cases {
		cand := candidateOf(t, createPlan(nil, createChange("aws_iam_role.actor", "aws_iam_role", "actor", c.after, c.unknown)))
		f, _ := factsOf(cand, "aws_iam_role.actor")
		if f.Tags.Status != c.want {
			t.Errorf("case %d: tags %+v, want %v", i, f.Tags, c.want)
		}
	}
}

// TestConfiguredBindingMarked (finding 3, T230): a reference resolved by the
// configuration, the value being unknown at plan time, says so; a value
// known at plan time does not.
func TestConfiguredBindingMarked(t *testing.T) {
	role := createChange("aws_iam_role.actor", "aws_iam_role", "actor", map[string]any{"name_prefix": "actor-"}, map[string]any{"name": true, "arn": true, "id": true})
	attach := createChange("aws_iam_role_policy_attachment.a", "aws_iam_role_policy_attachment", "a", map[string]any{}, map[string]any{"role": true, "policy_arn": true})
	pol := createChange("aws_iam_policy.p", "aws_iam_policy", "p", map[string]any{"name": "p", "policy": `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}`}, map[string]any{"arn": true, "id": true})
	cfg := map[string]any{"root_module": map[string]any{"resources": []any{
		map[string]any{"address": "aws_iam_role.actor", "expressions": map[string]any{"name_prefix": map[string]any{"constant_value": "actor-"}}},
		map[string]any{"address": "aws_iam_policy.p", "expressions": map[string]any{"name": map[string]any{"constant_value": "p"}}},
		map[string]any{"address": "aws_iam_role_policy_attachment.a", "expressions": map[string]any{
			"role":       map[string]any{"references": []any{"aws_iam_role.actor.name", "aws_iam_role.actor"}},
			"policy_arn": map[string]any{"references": []any{"aws_iam_policy.p.arn", "aws_iam_policy.p"}},
		}},
	}}}
	cand := candidateOf(t, createPlan(cfg, role, attach, pol))
	f, _ := factsOf(cand, "aws_iam_role_policy_attachment.a")
	if f.IAM == nil || f.IAM.Principal.Status != StatusKnown || f.IAM.Principal.Address != "aws_iam_role.actor" || !f.IAM.Principal.Configured {
		t.Fatalf("principal %+v, want known by configuration", f.IAM)
	}
	if f.IAM.Policy.Status != StatusKnown || !f.IAM.Policy.Configured {
		t.Errorf("policy %+v, want known by configuration", f.IAM.Policy)
	}
	// A value known at plan time is not read from the configuration.
	known := createChange("aws_iam_role.actor", "aws_iam_role", "actor", map[string]any{"name": "actor"}, nil)
	direct := createChange("aws_iam_role_policy.d", "aws_iam_role_policy", "d", map[string]any{"role": "actor", "policy": `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}`}, nil)
	g, _ := factsOf(candidateOf(t, createPlan(nil, known, direct)), "aws_iam_role_policy.d")
	if g.IAM == nil || g.IAM.Principal.Status != StatusKnown || g.IAM.Principal.Configured {
		t.Errorf("principal %+v, want known from the plan value", g.IAM)
	}
}

// TestKMSKeyPolicyFact (finding 1, T228): the policy of a KMS key is a
// resource policy fact: present, unknown or absent.
func TestKMSKeyPolicyFact(t *testing.T) {
	doc := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:role/actor"},"Action":"kms:*","Resource":"*"}]}`
	cases := []struct {
		after   map[string]any
		unknown map[string]any
		want    Status
	}{
		{map[string]any{"policy": doc}, nil, StatusKnown},
		{map[string]any{}, map[string]any{"policy": true}, StatusUnknown},
		{map[string]any{"policy": nil}, nil, StatusAbsent},
		{map[string]any{"policy": ""}, nil, StatusAbsent},
	}
	for i, c := range cases {
		cand := candidateOf(t, createPlan(nil, createChange("aws_kms_key.k", "aws_kms_key", "k", c.after, c.unknown)))
		f, _ := factsOf(cand, "aws_kms_key.k")
		if f.ResourcePolicy.Status != c.want || f.ResourcePolicy.From.Attr != "policy" {
			t.Errorf("case %d: resource policy %+v, want %v", i, f.ResourcePolicy, c.want)
		}
	}
	// Types without a resource policy carry none.
	cand := candidateOf(t, createPlan(nil, createChange("aws_iam_role.actor", "aws_iam_role", "actor", map[string]any{"name": "actor"}, nil)))
	if f, _ := factsOf(cand, "aws_iam_role.actor"); f.ResourcePolicy.Status != StatusAbsent {
		t.Errorf("role resource policy %+v, want absent", f.ResourcePolicy)
	}
}

// TestPartialConfiguredListMarked (second pass, finding 1, T234): unknown
// elements of a list matched by the configuration mark the list Configured.
func TestPartialConfiguredListMarked(t *testing.T) {
	keepARN := "arn:aws:iam::123456789012:policy/keep"
	keep := createChange("aws_iam_policy.keep", "aws_iam_policy", "keep", map[string]any{"name": "keep", "arn": keepARN}, nil)
	d := createChange("aws_iam_policy.d", "aws_iam_policy", "d", map[string]any{"name": "d"}, map[string]any{"arn": true, "id": true})
	role := createChange("aws_iam_role.actor", "aws_iam_role", "actor", map[string]any{"name": "actor", "managed_policy_arns": []any{keepARN, nil}},
		map[string]any{"managed_policy_arns": []any{false, true}})
	cfg := map[string]any{"root_module": map[string]any{"resources": []any{
		map[string]any{"address": "aws_iam_role.actor", "expressions": map[string]any{
			"managed_policy_arns": map[string]any{"references": []any{"aws_iam_policy.keep.arn", "aws_iam_policy.keep", "aws_iam_policy.d.arn", "aws_iam_policy.d"}},
		}},
	}}}
	f, _ := factsOf(candidateOf(t, createPlan(cfg, keep, d, role)), "aws_iam_role.actor")
	if f.IAM == nil || f.IAM.Managed.Status != StatusKnown || len(f.IAM.Managed.Addresses) != 2 || !f.IAM.Managed.Configured {
		t.Errorf("managed %+v, want both policies, read from the configuration", f.IAM)
	}
}

// TestConfiguredNeedsIdentifierForm (third pass, T238): the configuration
// resolves R only when the attribute references R.<identifier>; a splat
// lists R alone and resolves nothing.
func TestConfiguredNeedsIdentifierForm(t *testing.T) {
	cases := []struct {
		refs  []any
		known bool
	}{
		{[]any{"aws_security_group.decoy"}, false},
		{[]any{"aws_security_group.decoy.id", "aws_security_group.decoy"}, true},
		{[]any{"aws_security_group.decoy.id", "aws_security_group.decoy", "aws_security_group.other"}, false},
	}
	for i, c := range cases {
		sg := func(name string) map[string]any {
			return createChange("aws_security_group."+name, "aws_security_group", name, map[string]any{"name": name, "ingress": []any{}, "egress": []any{}}, map[string]any{"id": true})
		}
		db := createChange("aws_db_instance.orders", "aws_db_instance", "orders", map[string]any{"publicly_accessible": true}, map[string]any{"vpc_security_group_ids": true})
		cfg := map[string]any{"root_module": map[string]any{"resources": []any{
			map[string]any{"address": "aws_db_instance.orders", "expressions": map[string]any{
				"vpc_security_group_ids": map[string]any{"references": c.refs},
			}},
		}}}
		f, _ := factsOf(candidateOf(t, createPlan(cfg, sg("decoy"), sg("other"), db)), "aws_db_instance.orders")
		if got := f.Network.SecurityGroups.Status == StatusKnown; got != c.known {
			t.Errorf("case %d %q: groups %+v, want known %v", i, c.refs, f.Network.SecurityGroups, c.known)
		}
	}
}
