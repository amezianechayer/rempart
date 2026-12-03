package verify

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/amezianechayer/rempart/internal/plan"
)

func TestIAMCompileScenarios(t *testing.T) {
	for _, name := range []string{"03", "04", "05", "13"} {
		p := scenarioPlan(t, name)
		prior, cand, err := plan.Transition(p)
		if err != nil {
			t.Fatal(err)
		}
		set := scenarioInvariants(t, name)
		obs, _, err := Compile(set, prior, cand)
		if err != nil || len(obs) != len(set.Approved) {
			t.Fatalf("%s: %d obligations, %v", name, len(obs), err)
		}
		for _, o := range obs {
			text := string(o.Text)
			if !strings.Contains(text, "(set-logic QF_BV)") || strings.Count(text, "(check-sat)") != 1+len(o.Targets) || strings.Contains(text, "arn:") || strings.Contains(text, "aws_iam") || strings.Contains(text, "str.in_re") || strings.Contains(text, "PassRole") {
				t.Fatalf("%s, wrong obligation: %s", name, text)
			}
		}
		again, _, err := Compile(set, prior, cand)
		if err != nil || !bytes.Equal(again[0].Text, obs[0].Text) {
			t.Errorf("unstable compilation: %v", err)
		}
	}
}

func TestIAMCoverageByPrincipal(t *testing.T) {
	for _, tc := range []struct {
		name, addr string
		restrict   bool
		change     func(*plan.Resource)
	}{
		{"boundary", "aws_iam_role.actor", true, func(r *plan.Resource) { r.After["permissions_boundary"] = "arn:aws:iam::123456789012:policy/b" }},
		{"condition", "aws_iam_policy.grant", true, func(r *plan.Resource) {
			v, _ := r.After["policy"].(string)
			r.After["policy"] = strings.Replace(v, `"Sid":"UntrustedIdentifier"`, `"Condition":{"Bool":{"aws:SecureTransport":"true"}},"Sid":"UntrustedIdentifier"`, 1)
		}},
		{"managed ARN", "aws_iam_role_policy_attachment.grant", false, func(r *plan.Resource) { r.After["policy_arn"] = "arn:aws:iam::aws:policy/ReadOnlyAccess" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := scenarioPlan(t, "04")
			for i := range p.Resources {
				if p.Resources[i].Address == tc.addr {
					tc.change(&p.Resources[i])
				}
			}
			a, b, err := plan.Transition(p)
			if err != nil {
				t.Fatal(err)
			}
			obs, cov, err := Compile(onlyInvariant(scenarioInvariants(t, "04"), "INV-IAM-001"), a, b)
			gaps := cov.Additive
			if tc.restrict {
				gaps = cov.Restrictive
			}
			if err != nil || (tc.restrict && len(obs) != 0) || !slices.ContainsFunc(gaps, func(g Gap) bool { return g.Address == tc.addr && g.Reason != "" }) {
				t.Errorf("%v: obligations %d, coverage %+v", err, len(obs), cov)
			}
		})
	}
}

// These assertions exercise the lowering and witness metadata without a
// solver. The tagged scenario tests independently check the final verdict.
func TestIAMKnownAndUnknownDeny(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		unknown                bool
		action, resource       string
		violation, usesUnknown bool
	}{
		{"known covering", false, "iam:PassRole", "*", false, false},
		{"unknown covering", true, "iam:PassRole", "*", true, true},
		{"known disjoint", false, "iam:PassRole", "arn:aws:iam::123456789012:role/other", true, false},
		{"unrelated action", true, "s3:GetObject", "*", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := scenarioPlan(t, "04")
			d := plan.Resource{Address: "aws_iam_role_policy.restriction", Type: "aws_iam_role_policy", Mode: plan.ModeManaged, After: map[string]any{"role": "actor", "policy": `{"Statement":{"Effect":"Deny","Action":"` + tc.action + `","Resource":"` + tc.resource + `"}}`}}
			if tc.unknown {
				d.AfterUnknown = map[string]any{"role": true}
			}
			p.Resources = append(p.Resources, d)
			a, b, err := plan.Transition(p)
			if err != nil {
				t.Fatal(err)
			}
			inv := onlyInvariant(scenarioInvariants(t, "04"), "INV-IAM-001").Approved[0]
			c := compiled{inv: inv, targets: targets(inv, a, b)}
			compileIAM(&c, a, b, iamMutation{})
			if c.ob == nil {
				t.Fatalf("missing obligation: %v", c.reason)
			}
			var witness *Witness
			for i := range c.iam.target["aws_iam_role.actor"].choices {
				ch := &c.iam.target["aws_iam_role.actor"].choices[i]
				if ch.active {
					witness = &ch.w
					break
				}
			}
			if (witness != nil) != tc.violation {
				t.Fatalf("unexpected witness: %+v", witness)
			}
			if witness != nil && (witness.Action != "iam:passrole" || witness.UsesUnknown != tc.usesUnknown || tc.usesUnknown && !slices.ContainsFunc(witness.Unknowns, func(a Atom) bool { return a.From.Address == d.Address && a.From.Attr == "role" })) {
				t.Fatalf("incorrect witness provenance: %+v", witness)
			}
		})
	}
}

func TestTrustClosedPrincipalGrammar(t *testing.T) {
	params := Params{AllowedAccounts: []string{"123456789012"}, AllowedServices: []string{"ec2.amazonaws.com"}}
	for _, tc := range []struct {
		p              plan.IAMPrincipal
		negative, want bool
	}{
		{plan.IAMPrincipal{Kind: "account", Value: "123456789012"}, false, false},
		{plan.IAMPrincipal{Kind: "identity", Value: "arn:aws:iam::123456789012:role/prod/app"}, false, false},
		{plan.IAMPrincipal{Kind: "identity", Value: "arn:aws:iam::999999999999:user/app"}, false, true},
		{plan.IAMPrincipal{Kind: "service", Value: "ec2.amazonaws.com"}, false, false},
		{plan.IAMPrincipal{Kind: "service", Value: "lambda.amazonaws.com"}, false, true},
		{plan.IAMPrincipal{Kind: "all", Value: "*"}, false, true},
		{plan.IAMPrincipal{Kind: "all", Value: "*"}, true, false},
		{plan.IAMPrincipal{Kind: "account", Value: "123456789012"}, true, true},
	} {
		s := plan.IAMStatement{Principal: []plan.IAMPrincipal{tc.p}}
		if tc.negative {
			s.NotPrincipal, s.Principal = s.Principal, nil
		}
		if trustOpen(s, params) != tc.want {
			t.Errorf("%+v, expected open %v", tc, tc.want)
		}
	}
}
