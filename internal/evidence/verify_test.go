package evidence

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/amezianechayer/rempart/internal/plan"
	"github.com/amezianechayer/rempart/internal/tenancy"
	"github.com/amezianechayer/rempart/internal/verify"
	"github.com/amezianechayer/rempart/internal/verify/smt"
)

// Issue and Verify of an RPA (ADR 0017 D9, D11, D12), with the ephemeral
// signer of the demonstration and a trust store that admits it.

const tenantID = "0b6f2a8e-3c4d-4e5f-8a9b-1c2d3e4f5a6b"

var t0 = time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)

const planJSON = `{"format_version":"1.2","resource_changes":[{"address":"aws_db_instance.orders","mode":"managed","type":"aws_db_instance","name":"orders",` +
	`"provider_name":"registry.opentofu.org/hashicorp/aws","change":{"actions":["create"],"before":null,"after":{"publicly_accessible":false},"after_unknown":{}}}]}`

const invariantsJSON = `{"schema_version":"1","tenant_id":"` + tenantID + `","invariants":[{"id":"INV-NET-001","version":1,"kind":"no_reach","status":"approved","params":{"targets":{"types":["aws_db_instance"]},"paths":["direct"]}}]}`

type fixture struct {
	in     IssueInput
	signer *EphemeralSigner
	opts   VerifyOptions
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	p, err := plan.Decode([]byte(planJSON))
	if err != nil {
		t.Fatal(err)
	}
	prior, cand, err := plan.Transition(p)
	if err != nil {
		t.Fatal(err)
	}
	set, err := verify.LoadInvariants([]byte(invariantsJSON))
	if err != nil {
		t.Fatal(err)
	}
	obligation := []byte("(set-logic QF_BV)\n(check-sat)\n")
	report := verify.Report{
		ModelCompilerVersion: verify.ModelCompilerVersion, Status: verify.StatusVerified, InvariantSetSHA256: set.SHA256(),
		Solver:      smt.SolverInfo{Name: "z3", Version: "4.15.4", SHA256: strings.Repeat("cd", 32)},
		Assumptions: []string{verify.AssumptionPriorState, verify.AssumptionPivot, verify.AssumptionAssociations},
		Invariants: []verify.InvariantResult{{
			ID: "INV-NET-001", Version: 1, Kind: verify.KindNoReach, Status: verify.StatusVerified,
			Targets: []verify.TargetResult{{Address: "aws_db_instance.orders", Status: verify.StatusVerified}},
		}},
		Obligations: []verify.Obligation{{InvariantID: "INV-NET-001", Text: obligation, SHA256: sha256Hex(obligation)}},
	}
	materials := Materials{
		Plan: []byte("plan-file-bytes"), PlanJSON: []byte(planJSON), Prior: prior, Candidate: cand,
		Invariants: set, Obligations: [][]byte{obligation},
	}
	signer, err := NewEphemeralSigner()
	if err != nil {
		t.Fatal(err)
	}
	tenant, err := tenancy.ParseID(tenantID)
	if err != nil {
		t.Fatal(err)
	}
	in := IssueInput{
		Report: report, Materials: materials, TenantID: tenant, CloudAccountID: "123456789012",
		ChangeID: "chg-1", PrincipalID: "user:alice", Now: t0, TTL: time.Hour,
	}
	opts := VerifyOptions{
		Tenant:      tenant,
		Trust:       TrustStore{Keys: []TrustedKey{{KeyID: signer.KeyID(), Public: signer.PublicKey()}}, AllowEphemeral: true},
		Revocations: Revocations{FetchedAt: t0},
		Now:         t0.Add(time.Minute), Materials: materials,
		Compilers: []string{verify.ModelCompilerVersion}, Solvers: []SolverRef{{Name: "z3", Version: "4.15.4"}},
	}
	return fixture{in: in, signer: signer, opts: opts}
}

func (f fixture) issue(t *testing.T) []byte {
	t.Helper()
	_, raw, err := Issue(t.Context(), f.in, f.signer)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	return raw
}

func TestRPAIssueVerifyRoundTrip(t *testing.T) {
	f := newFixture(t)
	raw := f.issue(t)
	r, err := Verify(raw, f.opts)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if r.Aggregate != "VERIFIED" || r.DecisionHint != "verified" || r.ProofCertificate != nil || r.TenantID != tenantID ||
		r.ExpiresAt != "2026-12-03T11:00:00Z" || len(r.Results) != 1 || r.Results[0].Targets[0].Address != "aws_db_instance.orders" {
		t.Errorf("RPA %+v", r)
	}
	if !strings.HasPrefix(r.Signature.KeyID, "ephemeral-") {
		t.Errorf("key id %q", r.Signature.KeyID)
	}
	// Two issues differ by proof_id and nonce only.
	other := f.issue(t)
	if bytes.Equal(raw, other) {
		t.Error("two RPA identical: proof_id and nonce not fresh")
	}
}

// TestRPATamperAnyField: changing any leaf of a signed RPA is refused, by the
// schema or by the signature, never accepted.
func TestRPATamperAnyField(t *testing.T) {
	f := newFixture(t)
	raw := f.issue(t)
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var paths [][]any
	var walk func(v any, path []any)
	walk = func(v any, path []any) {
		switch x := v.(type) {
		case map[string]any:
			for k, e := range x {
				walk(e, append(append([]any{}, path...), k))
			}
		case []any:
			for i, e := range x {
				walk(e, append(append([]any{}, path...), i))
			}
		default:
			paths = append(paths, path)
		}
	}
	walk(doc, nil)
	if len(paths) < 25 {
		t.Fatalf("only %d leaves", len(paths))
	}
	for _, path := range paths {
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		setLeaf(m, path)
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(b, f.opts); err == nil {
			t.Errorf("tampered %v accepted", path)
		}
	}
}

// setLeaf changes the leaf at path to another value of the same JSON type.
func setLeaf(v any, path []any) {
	for i, step := range path {
		last := i == len(path)-1
		switch s := step.(type) {
		case string:
			m, _ := v.(map[string]any)
			if last {
				m[s] = mutated(m[s])
				return
			}
			v = m[s]
		case int:
			l, _ := v.([]any)
			if last {
				l[s] = mutated(l[s])
				return
			}
			v = l[s]
		}
	}
}

func mutated(v any) any {
	switch x := v.(type) {
	case string:
		if x == "" {
			return "a"
		}
		b := []byte(x)
		if b[len(b)-1] == 'a' {
			b[len(b)-1] = 'b'
		} else {
			b[len(b)-1] = 'a'
		}
		return string(b)
	case float64:
		return x + 1
	case bool:
		return !x
	case nil:
		return "x"
	}
	return v
}

// TestScenario06ModifiedAttestationRefused (scenario 6 of M3P): a VIOLATED
// RPA rewritten as VERIFIED is refused, the signature covering the payload.
func TestScenario06ModifiedAttestationRefused(t *testing.T) {
	f := newFixture(t)
	f.in.Report.Status = verify.StatusViolated
	f.in.Report.Invariants[0].Status = verify.StatusViolated
	f.in.Report.Invariants[0].Targets[0].Status = verify.StatusViolated
	raw := f.issue(t)
	if _, err := Verify(raw, f.opts); err != nil {
		t.Fatalf("genuine RPA refused: %v", err)
	}
	forged := bytes.ReplaceAll(raw, []byte(`"VIOLATED"`), []byte(`"VERIFIED"`))
	forged = bytes.ReplaceAll(forged, []byte(`"refused"`), []byte(`"verified"`))
	if _, err := Verify(forged, f.opts); !errors.Is(err, ErrSignature) {
		t.Errorf("forged RPA: %v, want ErrSignature", err)
	}
	// Bytes received are never verified as such: a different but equivalent
	// encoding of a genuine RPA still verifies (the payload is recomputed).
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	pretty, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(pretty, f.opts); err != nil {
		t.Errorf("re-encoded genuine RPA refused: %v", err)
	}
}

// TestScenario07ExpiredAttestationRefused (scenario 7): expired, issued in
// the future, or issued with a lifetime over 24 h.
func TestScenario07ExpiredAttestationRefused(t *testing.T) {
	f := newFixture(t)
	raw := f.issue(t)
	f.opts.Now = t0.Add(time.Hour + time.Second)
	if _, err := Verify(raw, f.opts); !errors.Is(err, ErrExpired) {
		t.Errorf("expired: %v, want ErrExpired", err)
	}
	f.opts.Now = t0.Add(-61 * time.Second)
	if _, err := Verify(raw, f.opts); !errors.Is(err, ErrNotYetValid) {
		t.Errorf("from the future: %v, want ErrNotYetValid", err)
	}
	f.in.TTL = 24*time.Hour + time.Second
	if _, _, err := Issue(t.Context(), f.in, f.signer); err == nil {
		t.Error("lifetime over 24 h issued")
	}
	f.in.TTL = 0
	if _, _, err := Issue(t.Context(), f.in, f.signer); err == nil {
		t.Error("lifetime zero issued")
	}
}

// TestRPARevokedKeyRefused: a revoked key, an unknown key, a key of another
// tenant.
func TestRPARevokedKeyRefused(t *testing.T) {
	f := newFixture(t)
	raw := f.issue(t)
	f.opts.Revocations.Keys = []string{f.signer.KeyID()}
	if _, err := Verify(raw, f.opts); !errors.Is(err, ErrRevoked) {
		t.Errorf("revoked key: %v, want ErrRevoked", err)
	}
	f.opts.Revocations.Keys = nil
	f.opts.Trust.Keys = nil
	if _, err := Verify(raw, f.opts); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("unknown key: %v, want ErrUnknownKey", err)
	}
	g := newFixture(t)
	g.opts.Tenant = "1b6f2a8e-3c4d-4e5f-8a9b-1c2d3e4f5a6b"
	if _, err := Verify(raw, g.opts); err == nil {
		t.Error("RPA of another tenant accepted")
	}
}

// TestRPARevokedProofRefused: a revoked proof_id, and a revocation list
// older than 5 minutes.
func TestRPARevokedProofRefused(t *testing.T) {
	f := newFixture(t)
	r, raw, err := Issue(t.Context(), f.in, f.signer)
	if err != nil {
		t.Fatal(err)
	}
	f.opts.Revocations.Proofs = []string{r.ProofID}
	if _, err := Verify(raw, f.opts); !errors.Is(err, ErrRevoked) {
		t.Errorf("revoked proof: %v, want ErrRevoked", err)
	}
	f.opts.Revocations = Revocations{FetchedAt: f.opts.Now.Add(-5*time.Minute - time.Second)}
	if _, err := Verify(raw, f.opts); !errors.Is(err, ErrRevocationStale) {
		t.Errorf("stale list: %v, want ErrRevocationStale", err)
	}
}

// TestRPAUnknownSchemaRefused: another schema version, or bytes outside the
// schema, are refused before any key is looked up.
func TestRPAUnknownSchemaRefused(t *testing.T) {
	f := newFixture(t)
	raw := f.issue(t)
	for _, bad := range [][]byte{
		bytes.Replace(raw, []byte(`"schema_version":"1"`), []byte(`"schema_version":"2"`), 1),
		bytes.Replace(raw, []byte(`{`), []byte(`{"extra":1,`), 1),
		[]byte(`[]`), []byte("\xff"),
	} {
		if _, err := Verify(bad, f.opts); !errors.Is(err, ErrRPAInvalid) {
			t.Errorf("%.40s: %v, want ErrRPAInvalid", bad, err)
		}
	}
}

// TestRPAKeyRotationOverlap (D11): after a rotation, the former version is
// accepted until the rotation plus the longest lifetime (24 h), then
// refused.
func TestRPAKeyRotationOverlap(t *testing.T) {
	f := newFixture(t)
	f.in.TTL = 24 * time.Hour
	raw := f.issue(t)
	rotated := t0.Add(time.Hour)
	f.opts.Trust.Keys[0].RetiredAt = rotated
	f.opts.Revocations.FetchedAt = rotated.Add(23 * time.Hour)
	f.opts.Now = rotated.Add(23 * time.Hour)
	if _, err := Verify(raw, f.opts); err != nil {
		t.Errorf("within the overlap: %v", err)
	}
	f.opts.Now = rotated.Add(24*time.Hour + time.Second)
	f.opts.Revocations.FetchedAt = f.opts.Now
	if _, err := Verify(raw, f.opts); !errors.Is(err, ErrUnknownKey) && !errors.Is(err, ErrExpired) {
		t.Errorf("after the overlap: %v, want refused", err)
	}
	// A key retired before the RPA was issued never signs it.
	f.opts.Trust.Keys[0].RetiredAt = t0.Add(-time.Second)
	f.opts.Now = t0.Add(time.Minute)
	f.opts.Revocations.FetchedAt = f.opts.Now
	if _, err := Verify(raw, f.opts); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("issued after the rotation: %v, want ErrUnknownKey", err)
	}
}

// TestRPAVerifierRecomputesHashes (D12, step 4): every hash is recomputed
// from the materials; none is read from the RPA as such.
func TestRPAVerifierRecomputesHashes(t *testing.T) {
	f := newFixture(t)
	raw := f.issue(t)
	other, err := verify.LoadInvariants([]byte(strings.Replace(invariantsJSON, `"version":1`, `"version":2`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(m *Materials){
		"plan":        func(m *Materials) { m.Plan = []byte("another plan") },
		"plan_json":   func(m *Materials) { m.PlanJSON = append([]byte(" "), m.PlanJSON...) },
		"prior":       func(m *Materials) { m.Prior = m.Candidate },
		"candidate":   func(m *Materials) { m.Candidate = m.Prior },
		"invariants":  func(m *Materials) { m.Invariants = other },
		"obligations": func(m *Materials) { m.Obligations = [][]byte{[]byte("(check-sat)\n")} },
		"no_obligation": func(m *Materials) {
			m.Obligations = nil
		},
	}
	for name, change := range cases {
		o := f.opts
		change(&o.Materials)
		if _, err := Verify(raw, o); !errors.Is(err, ErrMaterials) {
			t.Errorf("%s: %v, want ErrMaterials", name, err)
		}
	}
	// Incompatible compiler or solver version.
	o := f.opts
	o.Compilers = []string{"rempart-formal/1"}
	if _, err := Verify(raw, o); !errors.Is(err, ErrIncompatible) {
		t.Errorf("compiler: %v, want ErrIncompatible", err)
	}
	o = f.opts
	o.Solvers = []SolverRef{{Name: "z3", Version: "4.13.0"}}
	if _, err := Verify(raw, o); !errors.Is(err, ErrIncompatible) {
		t.Errorf("solver: %v, want ErrIncompatible", err)
	}
	// Issue refuses a report whose set hash is not the one of the materials.
	f.in.Report.InvariantSetSHA256 = strings.Repeat("0", 64)
	if _, _, err := Issue(t.Context(), f.in, f.signer); !errors.Is(err, ErrMaterials) {
		t.Errorf("Issue with another set: %v, want ErrMaterials", err)
	}
}

// TestEphemeralKeyNeverTrusted (D11, T216): a trust store that does not
// admit ephemeral keys (the runner's) refuses them, even with their public
// key listed.
func TestEphemeralKeyNeverTrusted(t *testing.T) {
	f := newFixture(t)
	raw := f.issue(t)
	f.opts.Trust.AllowEphemeral = false
	if _, err := Verify(raw, f.opts); !errors.Is(err, ErrEphemeralKey) {
		t.Errorf("ephemeral key: %v, want ErrEphemeralKey", err)
	}
	pub := f.signer.PublicKey()
	if len(pub) != ed25519.PublicKeySize {
		t.Errorf("public key of %d bytes", len(pub))
	}
}

// The report and its materials may agree while belonging to another tenant.
func TestRPAInvariantTenantBinding(t *testing.T) {
	f := newFixture(t)
	raw := f.issue(t)
	f.in.Materials.Invariants.TenantID = "9a7e280e-ef81-4a14-8f66-3af601d8f6df"
	f.in.Report.InvariantSetSHA256 = f.in.Materials.Invariants.SHA256()
	if _, raw, err := Issue(t.Context(), f.in, f.signer); !errors.Is(err, ErrMaterials) || len(raw) != 0 {
		t.Errorf("Issue accepted foreign invariants or returned the wrong error: %v", err)
	}
	f.opts.Materials = f.in.Materials
	if _, err := Verify(raw, f.opts); !errors.Is(err, ErrMaterials) {
		t.Errorf("Verify accepted foreign invariants or returned the wrong error: %v", err)
	}
}
