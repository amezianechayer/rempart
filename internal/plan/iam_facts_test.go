package plan

import (
	"slices"
	"strings"
	"testing"
)

const (
	identityPolicy = `{"Statement":{"Effect":"Allow","Action":"iam:PassRole","Resource":"arn:aws:iam::123456789012:role/app"}}`
	trustPolicy    = `{"Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"arn:aws:iam::123456789012:root","Service":"ec2.amazonaws.com"}}}`
)

func TestIAMSnapshotFacts(t *testing.T) {
	resource := func(typ, name string, after map[string]any) Resource {
		return Resource{Type: typ, Address: typ + "." + name, Mode: ModeManaged, After: after}
	}
	role := resource("aws_iam_role", "app", map[string]any{"name": "app", "arn": "arn:aws:iam::123456789012:role/app", "path": "/", "assume_role_policy": trustPolicy, "permissions_boundary": "arn:aws:iam::123456789012:policy/b", "inline_policy": []any{map[string]any{"name": "x", "policy": identityPolicy}}, "managed_policy_arns": []any{"arn:aws:iam::aws:policy/ReadOnlyAccess"}})
	user := resource("aws_iam_user", "reader", map[string]any{"name": "reader"})
	policy := resource("aws_iam_policy", "document", map[string]any{"arn": "arn:aws:iam::123456789012:policy/read", "policy": identityPolicy})
	rows := []Resource{role, user, policy}
	for _, k := range []string{"user", "role"} {
		target, name := role, "app"
		if k == "user" {
			target, name = user, "reader"
		}
		inline := resource("aws_iam_"+k+"_policy", "inline", map[string]any{k: name, "policy": identityPolicy})
		binding := resource("aws_iam_"+k+"_policy_attachment", "direct", map[string]any{})
		binding.AfterUnknown = map[string]any{k: true, "policy_arn": true}
		binding.ReferenceForms = map[string][]string{k: {target.Address + ".name", target.Address}, "policy_arn": {policy.Address + ".arn", policy.Address}}
		rows = append(rows, inline, binding)
	}
	prior, candidate, err := Transition(Plan{PriorState: []Resource{user, role}, Resources: rows})
	if err != nil {
		t.Fatal(err)
	}
	get := func(s Snapshot, addr string) *IAMFacts {
		t.Helper()
		f, ok := factsOf(s, addr)
		if !ok || f.IAM == nil {
			t.Fatalf("missing IAM facts for %s", addr)
		}
		return f.IAM
	}
	for _, snap := range []Snapshot{prior, candidate} {
		r := get(snap, role.Address)
		if !r.ARN.Status.Known() || r.Name.Value != "app" || r.Path.Value != "/" || !r.Boundary.Value || !r.ExternalManaged || len(r.Documents) != 1 || r.Documents[0].From.Side != snap.Side || !r.Documents[0].Status.Known() || !r.Trust.Status.Known() {
			t.Fatalf("role facts: %+v", r)
		}
		stmt := r.Trust.Statements[0]
		if len(stmt.Principal) != 2 || !slices.Contains(stmt.Principal, IAMPrincipal{Kind: "account", Value: "123456789012"}) || !slices.Contains(stmt.Principal, IAMPrincipal{Kind: "service", Value: "ec2.amazonaws.com"}) {
			t.Fatalf("principals: %+v", stmt.Principal)
		}
	}
	for _, k := range []string{"user", "role"} {
		target := role.Address
		if k == "user" {
			target = user.Address
		}
		in := get(candidate, "aws_iam_"+k+"_policy.inline")
		link := get(candidate, "aws_iam_"+k+"_policy_attachment.direct")
		if !in.Principal.Status.Known() || in.Principal.Address != target || len(in.Documents) != 1 || !slices.Equal(in.Documents[0].Statements[0].Action, []string{"iam:passrole"}) || !link.Policy.Status.Known() || link.Policy.Address != policy.Address || !link.Principal.Status.Known() || link.Principal.Address != target {
			t.Fatalf("%s inline %+v, link %+v", k, in, link)
		}
	}
	if len(get(candidate, policy.Address).Documents) != 1 {
		t.Fatal("missing standalone policy document")
	}
}

func TestIAMUnsupportedFactsRemainExplicit(t *testing.T) {
	for _, c := range []struct {
		doc       string
		want      Status
		condition bool
	}{
		{strings.Replace(identityPolicy, "iam:PassRole", "iam:Bad!Token", 1), StatusUnsupported, false},
		{strings.Replace(identityPolicy, "arn:aws:iam::123456789012:role/app", "${aws:username}", 1), StatusUnsupported, false},
		{strings.Replace(identityPolicy, `"Resource":`, `"Condition":{"StringEquals":{"tag":"untrusted"}},"Resource":`, 1), StatusKnown, true},
	} {
		r := Resource{Type: "aws_iam_policy", Address: "aws_iam_policy.p", After: map[string]any{"policy": c.doc}}
		f := snapshot(SideCandidate, []Resource{r}).Resources[0].IAM
		if f == nil || len(f.Documents) != 1 || f.Documents[0].Status != c.want {
			t.Fatalf("policy fact: %+v", f)
		}
		if c.condition && !f.Documents[0].Statements[0].HasCondition {
			t.Fatal("lost condition")
		}
		if c.want != StatusKnown && len(f.Documents[0].Statements) != 0 {
			t.Fatal("partial policy")
		}
	}
	b := Resource{Type: "aws_iam_role_policy_attachment", Address: "aws_iam_role_policy_attachment.b", After: map[string]any{}, AfterUnknown: map[string]any{"policy_arn": true, "role": true}, ReferenceForms: map[string][]string{"policy_arn": {"aws_iam_policy.p.arn", "local.rewritten"}}}
	i := snapshot(SideCandidate, []Resource{b}).Resources[0].IAM
	if i == nil || !i.Policy.Status.Free() || !i.Principal.Status.Free() {
		t.Fatalf("indirect binding: %+v", i)
	}
}

func TestIAMUnknownPoliciesAndLocalPrincipal(t *testing.T) {
	role := Resource{Address: "aws_iam_role.local", Type: "aws_iam_role", After: map[string]any{"name": "local"}, AfterUnknown: map[string]any{"inline_policy": true, "managed_policy_arns": true}, Configured: []string{"name"}}
	inline := Resource{Address: "aws_iam_role_policy.x", Type: "aws_iam_role_policy", After: map[string]any{"role": "local", "policy": identityPolicy}}
	s := snapshot(SideCandidate, []Resource{role, inline})
	f := s.Resources[0].IAM
	if len(f.Documents) != 1 || f.Documents[0].Status != StatusUnknown || !f.ExternalManaged {
		t.Errorf("unknown policies lost: %+v", f)
	}
	ref := s.Resources[1].IAM.Principal
	if ref.Status != StatusKnown || ref.Address != role.Address {
		t.Errorf("valid IAM name local: %+v", ref)
	}
}
