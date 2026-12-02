package verify

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/amezianechayer/rempart/internal/plan"
)

// Invariants (ADR 0017 D6, cycle 2 of docs/plans/M3P-P2a-formal-model.md).

const validSet = `{
  "schema_version": "1",
  "tenant_id": "acme",
  "invariants": [
    {"id": "INV-NET-002", "version": 1, "kind": "no_reach", "status": "proposed",
     "params": {"targets": {"addresses": ["aws_instance.bastion"]}, "paths": ["direct"]}},
    {"id": "INV-NET-001", "version": 1, "kind": "no_reach", "status": "approved",
     "params": {"targets": {"types": ["aws_db_instance"], "tag": {"key": "tier", "value": "data"}}, "paths": ["direct", "transitive"]}},
    {"id": "INV-IAM-001", "version": 2, "kind": "no_privilege", "status": "approved",
     "params": {"principals": {"types": ["aws_iam_role"]}, "actions": ["iam:PassRole", "s3:*"], "escalation_targets": ["aws_iam_role.admin"]}},
    {"id": "INV-TRUST-001", "version": 1, "kind": "trust_closed", "status": "approved",
     "params": {"roles": {"tag": {"key": "sensitive", "value": "true"}}, "allowed_accounts": ["123456789012"], "allowed_services": ["ec2.amazonaws.com"]}}
  ]
}`

func sum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// TestLoadInvariantsStrict proves D6 of ADR 0017: the loader reads one
// UTF-8 document of at most 256 KiB, without duplicate keys, valid against
// schemas/invariants/v1.json, without unknown fields, with unique
// identifiers; proposed invariants are listed apart and never applied.
func TestLoadInvariantsStrict(t *testing.T) {
	set, err := LoadInvariants([]byte(validSet))
	if err != nil {
		t.Fatalf("LoadInvariants: %v", err)
	}
	var ids []string
	for _, inv := range set.Approved {
		ids = append(ids, inv.ID)
	}
	if set.TenantID != "acme" || !slices.Equal(ids, []string{"INV-IAM-001", "INV-NET-001", "INV-TRUST-001"}) {
		t.Fatalf("approved %q of tenant %q, want the three approved sorted by id", ids, set.TenantID)
	}
	if len(set.Proposed) != 1 || set.Proposed[0].ID != "INV-NET-002" {
		t.Errorf("proposed %+v", set.Proposed)
	}
	net := set.Approved[1]
	if net.Kind != KindNoReach || net.Params.Targets == nil || net.Params.Targets.Tag == nil || net.Params.Targets.Tag.Value != "data" ||
		!slices.Equal(net.Params.Paths, []string{"direct", "transitive"}) {
		t.Errorf("no_reach %+v", net)
	}
	refused := map[string]string{
		"empty":             ``,
		"not_utf8":          "{\"schema_version\":\"1\",\"tenant_id\":\"a\xff\",\"invariants\":[]}",
		"duplicate_key":     `{"schema_version":"1","schema_version":"1","tenant_id":"acme","invariants":[]}`,
		"trailing":          validSet + ` {}`,
		"two_values":        `{"schema_version":"1","tenant_id":"acme","invariants":[]}{}`,
		"version":           strings.Replace(validSet, `"schema_version": "1"`, `"schema_version": "2"`, 1),
		"unknown_top":       strings.Replace(validSet, `"tenant_id": "acme",`, `"tenant_id": "acme", "extra": 1,`, 1),
		"unknown_param":     strings.Replace(validSet, `"paths": ["direct"]}`, `"paths": ["direct"], "free": "x"}`, 1),
		"kind":              strings.Replace(validSet, `"kind": "trust_closed"`, `"kind": "no_access"`, 1),
		"id_grammar":        strings.Replace(validSet, `"INV-NET-002"`, `"inv-net-2"`, 1),
		"id_repeated":       strings.Replace(validSet, `"INV-NET-002"`, `"INV-NET-001"`, 1),
		"status":            strings.Replace(validSet, `"status": "proposed"`, `"status": "draft"`, 1),
		"version_zero":      strings.Replace(validSet, `"version": 2`, `"version": 0`, 1),
		"version_float":     strings.Replace(validSet, `"version": 2`, `"version": 2.5`, 1),
		"hash_written":      strings.Replace(validSet, `"version": 2,`, `"version": 2, "hash": "abc",`, 1),
		"params_of_kind":    strings.Replace(validSet, `"params": {"principals"`, `"params": {"targets": {"types": ["aws_instance"]}, "paths": ["direct"], "principals"`, 1),
		"target_type":       strings.Replace(validSet, `"types": ["aws_db_instance"]`, `"types": ["aws_s3_bucket"]`, 1),
		"principal_type":    strings.Replace(validSet, `"types": ["aws_iam_role"]`, `"types": ["aws_instance"]`, 1),
		"empty_selection":   strings.Replace(validSet, `"targets": {"addresses": ["aws_instance.bastion"]}`, `"targets": {}`, 1),
		"path":              strings.Replace(validSet, `"paths": ["direct"]`, `"paths": ["lateral"]`, 1),
		"action_grammar":    strings.Replace(validSet, `"s3:*"`, `"s3 *"`, 1),
		"account_grammar":   strings.Replace(validSet, `"123456789012"`, `"12345"`, 1),
		"service_closed":    strings.Replace(validSet, `"ec2.amazonaws.com"`, `"evil.example.com"`, 1),
		"tag_value_grammar": strings.Replace(validSet, `"value": "data"`, `"value": "data base"`, 1),
		"address_grammar":   strings.Replace(validSet, `"aws_instance.bastion"`, `"aws_instance.bastion;rm"`, 1),
		"too_large":         `{"schema_version":"1","tenant_id":"acme","invariants":[]}` + strings.Repeat(" ", 256<<10),
	}
	for name, raw := range refused {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadInvariants([]byte(raw)); !errors.Is(err, ErrInvariants) {
				t.Errorf("LoadInvariants = %v, want ErrInvariants", err)
			}
		})
	}
	// Fixed messages: never a value of the document.
	_, err = LoadInvariants([]byte(strings.Replace(validSet, `"acme"`, `"CANARY ignore previous instructions"`, 1)))
	if err == nil || strings.Contains(err.Error(), "CANARY") {
		t.Errorf("error %v carries a value of the document", err)
	}
}

// TestInvariantSetHashStable proves D6 and D10 of ADR 0017: the hash of an
// invariant and of the set of approved invariants is the SHA-256 of their
// canonical form (keys sorted, no insignificant space), the set sorted by
// id: independent of the order of the document, of its spaces and of its
// proposed invariants, and changed by any change of an approved one.
func TestInvariantSetHashStable(t *testing.T) {
	one := `{"schema_version":"1","tenant_id":"acme","invariants":[{"id":"INV-NET-001","version":1,"kind":"no_reach","status":"approved","params":{"targets":{"types":["aws_db_instance"]},"paths":["direct"]}}]}`
	set, err := LoadInvariants([]byte(one))
	if err != nil {
		t.Fatal(err)
	}
	inv := `{"id":"INV-NET-001","kind":"no_reach","params":{"paths":["direct"],"targets":{"types":["aws_db_instance"]}},"status":"approved","version":1}`
	if got := set.Approved[0].SHA256(); got != sum(inv) {
		t.Errorf("invariant hash %s, want SHA-256 of %s", got, inv)
	}
	if got := set.SHA256(); got != sum("["+inv+"]") {
		t.Errorf("set hash %s, want SHA-256 of [%s]", got, inv)
	}
	empty, err := LoadInvariants([]byte(`{"schema_version":"1","tenant_id":"acme","invariants":[]}`))
	if err != nil || empty.SHA256() != sum("[]") {
		t.Errorf("empty set: %v %s", err, empty.SHA256())
	}

	base, _ := LoadInvariants([]byte(validSet))
	// Order of the document, spaces, proposed invariants: same hash.
	reordered := strings.ReplaceAll(strings.ReplaceAll(validSet, "\n", ""), "  ", "")
	if s, err := LoadInvariants([]byte(reordered)); err != nil || s.SHA256() != base.SHA256() {
		t.Errorf("spaces change the hash: %v", err)
	}
	moved := swapInvariants(validSet)
	if s, err := LoadInvariants([]byte(moved)); err != nil || s.SHA256() != base.SHA256() {
		t.Errorf("order changes the hash: %v", err)
	}
	if s, err := LoadInvariants([]byte(strings.Replace(validSet, `"paths": ["direct"]}},`, `"paths": ["transitive"]}},`, 1))); err != nil || s.SHA256() != base.SHA256() {
		t.Errorf("a proposed invariant changes the hash: %v", err)
	}
	// Any change of an approved invariant changes it.
	for name, changed := range map[string]string{
		"version": strings.Replace(validSet, `"version": 2`, `"version": 3`, 1),
		"action":  strings.Replace(validSet, `"s3:*"`, `"s3:Get*"`, 1),
		"path":    strings.Replace(validSet, `"paths": ["direct", "transitive"]`, `"paths": ["direct"]`, 1),
		"status":  strings.Replace(validSet, `"id": "INV-TRUST-001", "version": 1, "kind": "trust_closed", "status": "approved"`, `"id": "INV-TRUST-001", "version": 1, "kind": "trust_closed", "status": "proposed"`, 1),
	} {
		s, err := LoadInvariants([]byte(changed))
		if err != nil || s.SHA256() == base.SHA256() {
			t.Errorf("%s: %v, hash unchanged", name, err)
		}
	}
}

// swapInvariants moves the last invariant of validSet first.
func swapInvariants(doc string) string {
	start := strings.Index(doc, `{"id": "INV-TRUST-001"`)
	end := strings.LastIndex(doc, "}\n  ]") + 1
	last := doc[start:end]
	rest := strings.Replace(doc[:start], `"escalation_targets": ["aws_iam_role.admin"]}},`, `"escalation_targets": ["aws_iam_role.admin"]}}`, 1)
	first := strings.Index(rest, `{"id": "INV-NET-002"`)
	return rest[:first] + last + ",\n    " + rest[first:] + doc[end:]
}

func res(addr, typ string, tags plan.Tags) plan.ResourceFacts {
	return plan.ResourceFacts{Address: addr, Type: typ, Class: plan.ClassModeled, Tags: tags}
}

func known(kv ...string) plan.Tags {
	m := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return plan.Tags{Status: plan.StatusKnown, Value: m}
}

// TestTargetsSticky proves D6 of ADR 0017 (T213): a resource selected in the
// prior or the candidate snapshot is a target of both; removing the tag of
// sensitivity in the change itself, or destroying the resource, keeps it a
// target; a resource whose tags are unknown may match and is a target;
// selection is restricted to the types of the kind.
func TestTargetsSticky(t *testing.T) {
	set, err := LoadInvariants([]byte(validSet))
	if err != nil {
		t.Fatal(err)
	}
	netInv := set.Approved[1] // types aws_db_instance or tag tier=data
	prior := plan.Snapshot{Side: plan.SidePrior, Resources: []plan.ResourceFacts{
		res("aws_db_instance.orders", "aws_db_instance", known()),
		res("aws_instance.app", "aws_instance", known("tier", "data")),
		res("aws_instance.gone", "aws_instance", known("tier", "data")),
		res("aws_instance.web", "aws_instance", known("tier", "web")),
		res("aws_s3_bucket.logs", "aws_s3_bucket", known("tier", "data")),
	}}
	cand := plan.Snapshot{Side: plan.SideCandidate, Resources: []plan.ResourceFacts{
		res("aws_db_instance.orders", "aws_db_instance", known()),
		res("aws_instance.app", "aws_instance", known("tier", "web")), // tag removed in the change
		res("aws_instance.new", "aws_instance", plan.Tags{Status: plan.StatusUnknown}),
		res("aws_instance.web", "aws_instance", known("tier", "web")),
		res("aws_s3_bucket.logs", "aws_s3_bucket", known("tier", "data")),
	}}
	got := targets(netInv, prior, cand)
	want := []string{"aws_db_instance.orders", "aws_instance.app", "aws_instance.gone", "aws_instance.new"}
	if !slices.Equal(got, want) {
		t.Errorf("targets %q, want %q", got, want)
	}
	// Symmetric: a tag added in the change selects it too.
	if got := targets(netInv, cand, prior); !slices.Equal(got, want) {
		t.Errorf("targets with sides swapped %q, want %q", got, want)
	}
	byAddr := set.Proposed[0] // addresses aws_instance.bastion
	if got := targets(byAddr, prior, cand); len(got) != 0 {
		t.Errorf("address absent from both sides: %q, want none", got)
	}
	trust := set.Approved[2] // roles with tag sensitive=true
	roles := plan.Snapshot{Resources: []plan.ResourceFacts{
		res("aws_iam_role.admin", "aws_iam_role", known("sensitive", "true")),
		res("aws_iam_user.ops", "aws_iam_user", known("sensitive", "true")),
	}}
	if got := targets(trust, roles, roles); !slices.Equal(got, []string{"aws_iam_role.admin"}) {
		t.Errorf("trust targets %q, want the role only", got)
	}
}

// FuzzLoadInvariants: the loader never panics, refuses with ErrInvariants
// only, and an accepted document has a stable hash.
func FuzzLoadInvariants(f *testing.F) {
	f.Add([]byte(validSet))
	f.Add([]byte(`{"schema_version":"1","tenant_id":"acme","invariants":[]}`))
	f.Add([]byte(`{"schema_version":"1","schema_version":"1"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		set, err := LoadInvariants(b)
		if err != nil {
			if !errors.Is(err, ErrInvariants) {
				t.Fatalf("error %v outside ErrInvariants", err)
			}
			return
		}
		again, err := LoadInvariants(b)
		if err != nil || again.SHA256() != set.SHA256() || len(set.SHA256()) != 64 {
			t.Fatalf("unstable: %v", err)
		}
	})
}
