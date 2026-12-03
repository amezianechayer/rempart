package evidence

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/amezianechayer/rempart/schemas"
)

// sampleRPA is a complete RPA of the closed grammar (ADR 0017 D9).
func sampleRPA() RPA {
	sha := strings.Repeat("ab", 32)
	return RPA{
		ProofID: "3f1c2b6e-8d4a-4c1e-9b2a-7e5d6c4b3a21", SchemaVersion: "1", EvidenceType: EvidenceTypeRPA,
		TenantID: "0b6f2a8e-3c4d-4e5f-8a9b-1c2d3e4f5a6b", CloudAccountID: "123456789012", ChangeID: "chg-2026-12-03.001",
		PrincipalID: "user:alice", AgentID: "agent:l3",
		PlanSHA256: sha, PlanJSONSHA256: sha, PriorStateSHA256: sha, CandidateStateSHA256: sha,
		InvariantSetSHA256: sha, ObligationsSHA256: sha, ModelCompilerVersion: "rempart-formal/2",
		Solver: SolverRef{Name: "z3", Version: "4.15.4", SHA256: sha},
		Results: []InvariantRecord{
			{
				InvariantID: "INV-NET-001", InvariantVersion: 1, Status: "VIOLATED", DurationMS: 12,
				Targets: []TargetRecord{{
					Address: "aws_db_instance.orders", Status: "VIOLATED",
					Counterexample: &Counterexample{
						Path:        []string{"internet", "aws_db_instance.orders"},
						Facts:       []FactRef{{Address: "aws_security_group.db", Attribute: "ingress", Side: "candidate"}},
						UsesUnknown: true,
						Unknowns:    []FactRef{{Address: "aws_db_instance.orders", Attribute: "publicly_accessible", Side: "candidate"}},
					},
				}},
			},
			{
				InvariantID: "INV-IAM-001", InvariantVersion: 2, Status: "VIOLATED", DurationMS: 3,
				Targets: []TargetRecord{{
					Address: "aws_iam_role.actor", Status: "VIOLATED",
					Counterexample: &Counterexample{
						Policy: "aws_iam_role_policy.p", Facts: []FactRef{{Address: "aws_iam_role_policy.p", Attribute: "inline_policy[0].policy", Side: "candidate"}},
						StatementIndex: new(0), Action: "iam:passrole", Path: []string{}, Unknowns: []FactRef{},
					},
				}},
			},
			{InvariantID: "INV-NET-002", InvariantVersion: 1, Status: "UNSUPPORTED", Reason: "restrictive", DurationMS: 0, Targets: []TargetRecord{}},
		},
		Aggregate: "VIOLATED", DecisionHint: "refused",
		Coverage: CoverageRecord{
			Modeled:     []string{"aws_db_instance.orders", "aws_iam_role.actor"},
			Irrelevant:  []string{"aws_kms_alias.a"},
			Additive:    []GapRecord{{Address: "aws_lb.front", Reason: "additive_construction"}},
			Restrictive: []GapRecord{{Address: "aws_network_acl.private", Reason: "restrictive_construction"}},
		},
		Assumptions: []string{"prior_state", "pivot", "associations"},
		Unsupported: []UnsupportedRecord{{InvariantID: "INV-NET-002", Reason: "restrictive"}},
		IssuedAt:    "2026-12-03T10:00:00Z", ExpiresAt: "2026-12-03T11:00:00Z",
		Nonce:     "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
		Signature: SignatureRecord{Alg: "ed25519", KeyID: "rempart-rpa-0b6f2a8e-3c4d-4e5f-8a9b-1c2d3e4f5a6b:v1", Value: strings.Repeat("A", 86)},
	}
}

func rpaJSON(t *testing.T, r RPA) map[string]any {
	t.Helper()
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// TestRPASchemaStrict (D9): the sample is valid; any property added, any
// required property removed, any value outside its grammar is refused.
func TestRPASchemaStrict(t *testing.T) {
	if err := ValidateRPA(mustJSON(t, rpaJSON(t, sampleRPA()))); err != nil {
		t.Fatalf("sample refused: %v", err)
	}
	full := rpaJSON(t, sampleRPA())
	for k := range full {
		if k == "agent_id" {
			continue
		}
		m := rpaJSON(t, sampleRPA())
		delete(m, k)
		if err := ValidateRPA(mustJSON(t, m)); !errors.Is(err, ErrRPAInvalid) {
			t.Errorf("without %s: %v, want ErrRPAInvalid", k, err)
		}
	}
	m := rpaJSON(t, sampleRPA())
	delete(m, "agent_id")
	if err := ValidateRPA(mustJSON(t, m)); err != nil {
		t.Errorf("agent_id is optional: %v", err)
	}
	bad := map[string]func(m map[string]any){
		"extra":            func(m map[string]any) { m["note"] = "free" },
		"evidence_type":    func(m map[string]any) { m["evidence_type"] = "bundle" },
		"schema_version":   func(m map[string]any) { m["schema_version"] = "2" },
		"proof_id_v1":      func(m map[string]any) { m["proof_id"] = "3f1c2b6e-8d4a-1c1e-9b2a-7e5d6c4b3a21" },
		"sha_upper":        func(m map[string]any) { m["plan_sha256"] = strings.Repeat("AB", 32) },
		"float_duration":   func(m map[string]any) { obj(list(m["results"])[0])["duration_ms"] = 1.5 },
		"status":           func(m map[string]any) { m["aggregate"] = "OK" },
		"hint":             func(m map[string]any) { m["decision_hint"] = "approved" },
		"assumption":       func(m map[string]any) { m["assumptions"] = []any{"anything goes"} },
		"certificate":      func(m map[string]any) { m["proof_certificate"] = map[string]any{} },
		"alg":              func(m map[string]any) { obj(m["signature"])["alg"] = "rsa" },
		"timestamp_offset": func(m map[string]any) { m["issued_at"] = "2026-12-03T10:00:00+01:00" },
		"nonce_short":      func(m map[string]any) { m["nonce"] = "AAEC" },
		"address_space":    func(m map[string]any) { obj(m["coverage"])["modeled"] = []any{"aws db"} },
		"reason_text":      func(m map[string]any) { obj(list(m["unsupported"])[0])["reason"] = "Free text." },
		"target_extra": func(m map[string]any) {
			obj(list(obj(list(m["results"])[0])["targets"])[0])["note"] = "x"
		},
		"fact_side": func(m map[string]any) {
			ce := obj(obj(list(obj(list(m["results"])[0])["targets"])[0])["counterexample"])
			obj(list(ce["facts"])[0])["side"] = "after"
		},
	}
	for name, mutate := range bad {
		m := rpaJSON(t, sampleRPA())
		mutate(m)
		if err := ValidateRPA(mustJSON(t, m)); !errors.Is(err, ErrRPAInvalid) {
			t.Errorf("%s: %v, want ErrRPAInvalid", name, err)
		}
	}
	// Bounded and strict reading: duplicate keys and oversized input.
	dup := []byte(`{"proof_id":"a","proof_id":"b"}`)
	if err := ValidateRPA(dup); !errors.Is(err, ErrRPAInvalid) {
		t.Errorf("duplicate keys: %v", err)
	}
	if err := ValidateRPA(bytes.Repeat([]byte(" "), MaxRPABytes+1)); !errors.Is(err, ErrRPAInvalid) {
		t.Errorf("oversized: %v", err)
	}
}

// obj and list read a decoded JSON value of a known shape (nil otherwise).
func obj(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func list(v any) []any {
	l, _ := v.([]any)
	return l
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestRPASerializationStable (D10): the canonical form of an RPA is stable,
// survives decoding, and the Go type and the schema name the same fields.
func TestRPASerializationStable(t *testing.T) {
	a, err := CanonicalOf(sampleRPA())
	if err != nil {
		t.Fatal(err)
	}
	b, err := CanonicalOf(sampleRPA())
	if err != nil || !bytes.Equal(a, b) {
		t.Fatalf("two renderings differ: %v", err)
	}
	var back RPA
	if err := json.Unmarshal(a, &back); err != nil {
		t.Fatal(err)
	}
	c, err := CanonicalOf(back)
	if err != nil || !bytes.Equal(a, c) {
		t.Fatalf("decode then canonical differs: %v\n%s\n%s", err, a, c)
	}
	// The payload signed is the canonical form without the signature.
	p, err := SigningPayload(sampleRPA())
	if err != nil || bytes.Contains(p, []byte(`"signature"`)) {
		t.Errorf("payload %s, %v", p, err)
	}
	other := sampleRPA()
	other.Signature.Value = strings.Repeat("B", 86)
	q, err := SigningPayload(other)
	if err != nil || !bytes.Equal(p, q) {
		t.Errorf("payload depends on the signature value: %v", err)
	}
	// Go fields and schema properties match, at every level.
	var schema map[string]any
	raw, err := schemas.FS.ReadFile(schemas.RPA)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	compare := func(name string, typ reflect.Type, props map[string]any) {
		var fields []string
		for i := range typ.NumField() {
			tag := strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]
			fields = append(fields, tag)
		}
		var keys []string
		for k := range props {
			keys = append(keys, k)
		}
		sort.Strings(fields)
		sort.Strings(keys)
		if !slices.Equal(fields, keys) {
			t.Errorf("%s: Go fields %q, schema properties %q", name, fields, keys)
		}
	}
	defs, _ := schema["$defs"].(map[string]any)
	props := func(def string) map[string]any {
		d, _ := defs[def].(map[string]any)
		p, _ := d["properties"].(map[string]any)
		return p
	}
	top, _ := schema["properties"].(map[string]any)
	compare("rpa", reflect.TypeFor[RPA](), top)
	compare("solver", reflect.TypeFor[SolverRef](), props("solver"))
	compare("result", reflect.TypeFor[InvariantRecord](), props("result"))
	compare("target", reflect.TypeFor[TargetRecord](), props("target"))
	compare("counterexample", reflect.TypeFor[Counterexample](), props("counterexample"))
	compare("fact", reflect.TypeFor[FactRef](), props("fact"))
	compare("coverage", reflect.TypeFor[CoverageRecord](), props("coverage"))
	compare("gap", reflect.TypeFor[GapRecord](), props("gap"))
	compare("unsupported", reflect.TypeFor[UnsupportedRecord](), props("unsupported"))
	compare("signature", reflect.TypeFor[SignatureRecord](), props("signature"))
}

// TestRPAHasNoFreeText (D9, T214): every string of the schema is bound by a
// pattern, an enumeration or a constant; no free text can enter an RPA.
func TestRPAHasNoFreeText(t *testing.T) {
	raw, err := schemas.FS.ReadFile(schemas.RPA)
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	defs, _ := schema["$defs"].(map[string]any)
	strs := 0
	var walk func(path string, node any)
	walk = func(path string, node any) {
		m, ok := node.(map[string]any)
		if !ok {
			return
		}
		if ref, ok := m["$ref"].(string); ok {
			name := strings.TrimPrefix(ref, "#/$defs/")
			if _, ok := defs[name]; !ok {
				t.Errorf("%s: unknown reference %s", path, ref)
			}
			return
		}
		if m["type"] == "string" || (m["type"] == nil && m["enum"] == nil && m["const"] == nil && m["properties"] == nil && m["items"] == nil && m["anyOf"] == nil && m["oneOf"] == nil) {
			strs++
			_, p := m["pattern"]
			_, e := m["enum"]
			_, c := m["const"]
			if !p && !e && !c {
				t.Errorf("%s: string without pattern, enum or const", path)
			}
			if p {
				pattern, _ := m["pattern"].(string)
				if ml, ok := m["maxLength"]; !ok && !strings.HasSuffix(pattern, "}$") {
					t.Errorf("%s: unbounded pattern without maxLength (%v)", path, ml)
				}
			}
		}
		if m["type"] == "object" && m["additionalProperties"] != false {
			t.Errorf("%s: object open to extra properties", path)
		}
		if m["type"] == "array" {
			if _, ok := m["maxItems"]; !ok {
				t.Errorf("%s: array without maxItems", path)
			}
		}
		for _, k := range []string{"properties"} {
			if ps, ok := m[k].(map[string]any); ok {
				for name, p := range ps {
					walk(path+"."+name, p)
				}
			}
		}
		for _, k := range []string{"items"} {
			walk(path+"[]", m[k])
		}
		for _, k := range []string{"anyOf", "oneOf"} {
			if alts, ok := m[k].([]any); ok {
				for i, a := range alts {
					walk(path+"|"+string(rune('0'+i)), a)
				}
			}
		}
	}
	walk("rpa", schema)
	for name, d := range defs {
		walk("$defs."+name, d)
	}
	if strs < 16 {
		t.Errorf("only %d string nodes seen: the walk misses the schema", strs)
	}
}
