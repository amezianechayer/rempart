//go:build integration

package verify

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/amezianechayer/rempart/internal/plan"
)

// Review of M3P P2b (security-reviewer, 2026-12-03): the three false
// VERIFIED reproduced on the real Z3, findings 1 to 3.

const (
	p2bTrust    = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"Service":"ec2.amazonaws.com"}}]}`
	p2bAllowAll = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`
	p2bDenyAll  = `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}`
	p2bInvKMS   = `{"id":"INV-IAM-001","version":1,"kind":"no_privilege","status":"approved","params":{"principals":{"addresses":["aws_iam_role.actor"]},"actions":["kms:Decrypt"]}}`
	p2bInvTag   = `{"id":"INV-IAM-001","version":1,"kind":"no_privilege","status":"approved","params":{"principals":{"tag":{"key":"tier","value":"admin"}},"actions":["iam:PassRole"]}}`
)

func p2bChange(addr, typ, name string, after, unknown map[string]any) map[string]any {
	if unknown == nil {
		unknown = map[string]any{}
	}
	return map[string]any{
		"address": addr, "mode": "managed", "type": typ, "name": name,
		"provider_name": "registry.opentofu.org/hashicorp/aws",
		"change":        map[string]any{"actions": []string{"create"}, "before": nil, "after": after, "after_unknown": unknown},
	}
}

func p2bRole(name string, extra, unknown map[string]any) map[string]any {
	after := map[string]any{
		"name": name, "path": "/", "arn": "arn:aws:iam::123456789012:role/" + name, "id": name,
		"assume_role_policy": p2bTrust, "inline_policy": []any{}, "managed_policy_arns": []any{}, "permissions_boundary": nil,
		"tags": map[string]any{}, "tags_all": map[string]any{},
	}
	for k, v := range extra {
		after[k] = v
		if v == nil {
			delete(after, k)
		}
	}
	return p2bChange("aws_iam_role."+name, "aws_iam_role", name, after, unknown)
}

func p2bVerify(t *testing.T, inv string, cfg map[string]any, changes ...map[string]any) Report {
	t.Helper()
	m := map[string]any{"format_version": "1.2", "terraform_version": "1.10.0", "resource_changes": changes}
	if cfg != nil {
		m["configuration"] = cfg
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	p, err := plan.Decode(raw)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	set, err := LoadInvariants([]byte(`{"schema_version":"1","tenant_id":"acme","invariants":[` + inv + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewEngine(realSolver(t), testLimits)
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.Verify(t.Context(), p, set)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// TestKMSKeyPolicyNeverVerifies (finding 1, T228): a key policy of the plan
// that may grant the selected role an action is never ignored.
func TestKMSKeyPolicyNeverVerifies(t *testing.T) {
	key := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:role/actor"},"Action":"kms:*","Resource":"*"}]}`
	for _, after := range []map[string]any{{"policy": key}, {}} {
		var unknown map[string]any
		if len(after) == 0 {
			unknown = map[string]any{"policy": true}
		}
		r := p2bVerify(t, p2bInvKMS, nil, p2bRole("actor", nil, nil), p2bChange("aws_kms_key.k", "aws_kms_key", "k", after, unknown))
		if r.Status == StatusVerified || !slices.ContainsFunc(r.Coverage.Additive, func(g Gap) bool { return g.Address == "aws_kms_key.k" }) {
			t.Errorf("policy %v: report %s, coverage %+v; want a gap on the key, never VERIFIED", after, r.Status, r.Coverage)
		}
	}
	// The key policy does not touch the network invariants.
	r := p2bVerify(t, `{"id":"INV-NET-001","version":1,"kind":"no_reach","status":"approved","params":{"targets":{"types":["aws_db_instance"]},"paths":["direct"]}}`,
		nil, p2bChange("aws_kms_key.k", "aws_kms_key", "k", map[string]any{"policy": key}, nil))
	if slices.ContainsFunc(r.Coverage.Additive, func(g Gap) bool { return g.Address == "aws_kms_key.k" }) {
		t.Errorf("network coverage %+v carries the key", r.Coverage)
	}
}

// TestTagsAllUnknownNeverHidesTarget (finding 2, T229): an identity whose
// effective tags are computed at apply may be selected.
func TestTagsAllUnknownNeverHidesTarget(t *testing.T) {
	ro := p2bRole("actor", map[string]any{
		"inline_policy": []any{map[string]any{"name": "x", "policy": p2bAllowAll}},
		"tags":          map[string]any{"Name": "actor"}, "tags_all": nil,
	}, map[string]any{"tags_all": true})
	r := p2bVerify(t, p2bInvTag, nil, ro)
	if r.Status != StatusViolated {
		t.Fatalf("report %s %+v, want VIOLATED with an unknown selection", r.Status, r.Invariants)
	}
	if w := r.Invariants[0].Targets[0].Witness; w == nil || !w.UsesUnknown {
		t.Errorf("witness %+v, want unknown values used", w)
	}
}

// TestConfiguredDenyNeverRemovesAllow (finding 3, T230): a Deny bound to the
// target only by the configuration (an interpolated name, unknown at plan
// time) is read absent; the Allow it would remove stays a violation.
func TestConfiguredDenyNeverRemovesAllow(t *testing.T) {
	ro := p2bRole("actor", map[string]any{"name": nil, "arn": nil, "id": nil, "inline_policy": []any{map[string]any{"name": "x", "policy": p2bAllowAll}}},
		map[string]any{"name": true, "arn": true, "id": true})
	deny := p2bChange("aws_iam_role_policy.d", "aws_iam_role_policy", "d", map[string]any{"policy": p2bDenyAll}, map[string]any{"role": true})
	cfg := map[string]any{"root_module": map[string]any{"resources": []any{
		map[string]any{"address": "aws_iam_role.actor", "expressions": map[string]any{"name_prefix": map[string]any{"constant_value": "actor-"}, "inline_policy": []any{}}},
		map[string]any{"address": "aws_iam_role_policy.d", "expressions": map[string]any{
			"role":   map[string]any{"references": []any{"aws_iam_role.actor.name", "aws_iam_role.actor"}},
			"policy": map[string]any{"constant_value": p2bDenyAll},
		}},
	}}}
	r := p2bVerify(t, p2bInvKMS, cfg, ro, deny)
	if r.Status != StatusViolated {
		t.Fatalf("report %s %+v, want VIOLATED", r.Status, r.Invariants)
	}
	w := r.Invariants[0].Targets[0].Witness
	if w == nil || !w.UsesUnknown || !slices.ContainsFunc(w.Unknowns, func(a Atom) bool { return a.From.Address == "aws_iam_role_policy.d" }) {
		t.Errorf("witness %+v, want the ignored Deny named", w)
	}
}

// TestIAMAssumptionsStated (findings 3 to 5, T230 to T232): what the model
// assumes about IAM is stated in every report.
func TestIAMAssumptionsStated(t *testing.T) {
	r := p2bVerify(t, p2bInvKMS, nil, p2bRole("actor", nil, nil))
	for _, a := range []string{AssumptionConfiguredReferences, AssumptionDenyApplied, AssumptionIdentityRights} {
		if !slices.Contains(r.Assumptions, a) {
			t.Errorf("assumptions %q without %q", r.Assumptions, a)
		}
	}
}

// Second pass of the review of P2b.

// TestPartialManagedListDenyNeverRemovesAllow (finding 1, T234): an unknown
// element of managed_policy_arns matched by the configuration is a binding
// read from the configuration: its Deny is read absent.
func TestPartialManagedListDenyNeverRemovesAllow(t *testing.T) {
	keepARN := "arn:aws:iam::123456789012:policy/keep"
	keepVals := map[string]any{"name": "keep", "arn": keepARN, "id": keepARN, "policy": `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`}
	keep := map[string]any{
		"address": "aws_iam_policy.keep", "mode": "managed", "type": "aws_iam_policy", "name": "keep",
		"provider_name": "registry.opentofu.org/hashicorp/aws",
		"change":        map[string]any{"actions": []string{"no-op"}, "before": keepVals, "after": keepVals, "after_unknown": map[string]any{}},
	}
	deny := p2bChange("aws_iam_policy.d", "aws_iam_policy", "d", map[string]any{"name": "d", "policy": p2bDenyAll}, map[string]any{"arn": true, "id": true})
	ro := p2bRole("actor", map[string]any{
		"inline_policy":       []any{map[string]any{"name": "x", "policy": p2bAllowAll}},
		"managed_policy_arns": []any{keepARN, nil},
	}, map[string]any{"managed_policy_arns": []any{false, true}})
	m := map[string]any{
		"format_version": "1.2", "terraform_version": "1.10.0",
		"prior_state": map[string]any{"format_version": "1.0", "terraform_version": "1.10.0", "values": map[string]any{"root_module": map[string]any{"resources": []any{
			map[string]any{"address": "aws_iam_policy.keep", "mode": "managed", "type": "aws_iam_policy", "name": "keep", "provider_name": "registry.opentofu.org/hashicorp/aws", "schema_version": 0, "sensitive_values": map[string]any{}, "values": keepVals},
		}}}},
		"resource_changes": []any{keep, deny, ro},
		"configuration": map[string]any{"root_module": map[string]any{"resources": []any{
			map[string]any{"address": "aws_iam_role.actor", "expressions": map[string]any{
				"name":                map[string]any{"constant_value": "actor"},
				"managed_policy_arns": map[string]any{"references": []any{"aws_iam_policy.keep.arn", "aws_iam_policy.keep", "aws_iam_policy.d.arn", "aws_iam_policy.d"}},
			}},
		}}},
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	p, err := plan.Decode(raw)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	set, err := LoadInvariants([]byte(`{"schema_version":"1","tenant_id":"acme","invariants":[` + p2bInvKMS + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewEngine(realSolver(t), testLimits)
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.Verify(t.Context(), p, set)
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != StatusViolated {
		t.Errorf("report %s %+v, want VIOLATED", r.Status, r.Invariants)
	}
}

// TestKMSKeyGapOnlyForKMSActions (low finding, T237): a key policy is a gap
// only for the invariants whose actions meet kms:*.
func TestKMSKeyGapOnlyForKMSActions(t *testing.T) {
	key := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":"kms:*","Resource":"*"}]}`
	r := p2bVerify(t, p2bInvTag, nil, p2bRole("actor", map[string]any{"tags": map[string]any{"tier": "admin"}, "tags_all": map[string]any{"tier": "admin"}}, nil),
		p2bChange("aws_kms_key.k", "aws_kms_key", "k", map[string]any{"policy": key}, nil))
	if r.Status != StatusVerified {
		t.Errorf("report %s, coverage %+v; want VERIFIED for iam:PassRole beside a key", r.Status, r.Coverage)
	}
}
