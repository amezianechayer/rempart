package evidence

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/amezianechayer/rempart/internal/plan"
	"github.com/amezianechayer/rempart/internal/secrets/ports"
	"github.com/amezianechayer/rempart/internal/tenancy"
	"github.com/amezianechayer/rempart/internal/verify"
)

// Bounds of D9: an RPA lives one hour by default, 24 hours at most.
const (
	DefaultTTL = time.Hour
	MaxTTL     = 24 * time.Hour
	timeLayout = "2006-01-02T15:04:05Z"
)

// Errors of Issue and Verify (D12): fixed messages, never the input.
var (
	ErrMaterials       = errors.New("evidence: hash does not match the materials")
	ErrUnknownKey      = errors.New("evidence: key unknown, retired or of another tenant")
	ErrEphemeralKey    = errors.New("evidence: ephemeral key not trusted")
	ErrSignature       = errors.New("evidence: signature does not verify")
	ErrNotYetValid     = errors.New("evidence: issued in the future")
	ErrExpired         = errors.New("evidence: expired")
	ErrRevoked         = errors.New("evidence: proof or key revoked")
	ErrRevocationStale = errors.New("evidence: revocation list older than 5 minutes")
	ErrIncompatible    = errors.New("evidence: compiler or solver version not compatible")
	ErrIssue           = errors.New("evidence: RPA not issued")
)

// Materials are what an RPA hashes: the plan file, its JSON derivation
// (D2), the two snapshots of typed facts, the invariant set and the texts of
// the obligations, in the order of the report.
type Materials struct {
	Plan, PlanJSON   []byte
	Prior, Candidate plan.Snapshot
	Invariants       verify.InvariantSet
	Obligations      [][]byte
}

// IssueInput is a verification report, its materials and its context.
type IssueInput struct {
	Report                                         verify.Report
	Materials                                      Materials
	TenantID                                       tenancy.ID
	CloudAccountID, ChangeID, PrincipalID, AgentID string
	Now                                            time.Time
	TTL                                            time.Duration
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// hashes are the six hashes of D9, recomputed from the materials.
type hashes struct{ plan, planJSON, prior, candidate, set, obligations string }

func materialHashes(m Materials, tenant tenancy.ID) (hashes, error) {
	if m.Invariants.TenantID != string(tenant) {
		return hashes{}, fmt.Errorf("%w: invariant tenant", ErrMaterials)
	}
	prior, err := CanonicalOf(m.Prior)
	if err != nil {
		return hashes{}, fmt.Errorf("%w: prior snapshot", ErrMaterials)
	}
	cand, err := CanonicalOf(m.Candidate)
	if err != nil {
		return hashes{}, fmt.Errorf("%w: candidate snapshot", ErrMaterials)
	}
	sums := make([]any, 0, len(m.Obligations))
	for _, o := range m.Obligations {
		sums = append(sums, sha256Hex(o))
	}
	obl, err := Canonical(sums)
	if err != nil {
		return hashes{}, fmt.Errorf("%w: obligations", ErrMaterials)
	}
	return hashes{
		plan: sha256Hex(m.Plan), planJSON: sha256Hex(m.PlanJSON), prior: sha256Hex(prior), candidate: sha256Hex(cand),
		set: m.Invariants.SHA256(), obligations: sha256Hex(obl),
	}, nil
}

// reasonCodes and assumptionCodes are the closed lists of codes of D9.
var reasonCodes = map[string]string{
	verify.ReasonRestrictive: "restrictive", verify.ReasonAdditive: "additive", verify.ReasonKind: "kind",
	verify.ReasonIncoherent: "incoherent", verify.ReasonBound: "bound", verify.ReasonSolver: "solver",
	verify.ReasonTimeout: "timeout", verify.ReasonUnknown: "unknown", verify.ReasonWitness: "witness",
	verify.ReasonNetworkTooWide: "network_too_wide", verify.ReasonEncoding: "encoding", verify.ReasonIAMLimit: "iam_limit",
	verify.ReasonBudget: "budget", verify.ReasonSelectionAbsent: "selection_absent",
}

var assumptionCodes = map[string]string{
	verify.AssumptionPriorState: "prior_state", verify.AssumptionPivot: "pivot", verify.AssumptionAssociations: "associations",
	verify.AssumptionConfiguredReferences: "configured_references", verify.AssumptionDenyApplied: "deny_applied",
	verify.AssumptionIdentityRights: "identity_rights",
}

func factOf(p plan.Provenance) FactRef {
	return FactRef{Address: p.Address, Attribute: p.Attr, Side: string(p.Side)}
}

func counterexample(w *verify.Witness) *Counterexample {
	if w == nil {
		return nil
	}
	ce := &Counterexample{Path: slices.Clone(w.Path), Facts: []FactRef{}, UsesUnknown: w.UsesUnknown, Unknowns: []FactRef{}}
	if ce.Path == nil {
		ce.Path = []string{}
	}
	for _, h := range w.Hops {
		for _, b := range h.Because {
			if f := factOf(b); !slices.Contains(ce.Facts, f) {
				ce.Facts = append(ce.Facts, f)
			}
		}
	}
	if w.PolicyAddress != "" {
		ce.Policy, ce.Action = w.PolicyAddress, w.Action
		ce.StatementIndex = new(w.StatementIndex)
		ce.Facts = append(ce.Facts, FactRef{Address: w.PolicyAddress, Attribute: w.PolicyAttribute, Side: string(plan.SideCandidate)})
	}
	for _, a := range w.Unknowns {
		if f := factOf(a.From); !slices.Contains(ce.Unknowns, f) {
			ce.Unknowns = append(ce.Unknowns, f)
		}
	}
	return ce
}

func reasonCode(reason string) (string, error) {
	if reason == "" {
		return "", nil
	}
	c, ok := reasonCodes[reason]
	if !ok {
		return "", fmt.Errorf("%w: reason outside the closed list", ErrIssue)
	}
	return c, nil
}

func gaps(gs []verify.Gap, code string) []GapRecord {
	out := []GapRecord{}
	for _, g := range gs {
		if r := (GapRecord{Address: g.Address, Reason: code}); !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	return out
}

// newID returns a UUID v4 and a nonce of 32 bytes in unpadded base64url.
func newID() (string, string, error) {
	var b [16 + 32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", "", fmt.Errorf("%w: random", ErrIssue)
	}
	u := b[:16]
	u[6] = u[6]&0x0f | 0x40
	u[8] = u[8]&0x3f | 0x80
	h := hex.EncodeToString(u)
	id := h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
	return id, base64.RawURLEncoding.EncodeToString(b[16:]), nil
}

// Issue builds the RPA of a verification report, hashes its materials, signs
// its canonical form (without the signature) and returns it with its
// canonical bytes, checked against the schema. It refuses a report whose
// invariant set or obligations are not those of the materials.
func Issue(ctx context.Context, in IssueInput, s ports.Signer) (RPA, []byte, error) {
	if in.TTL <= 0 || in.TTL > MaxTTL {
		return RPA{}, nil, fmt.Errorf("%w: lifetime outside (0, 24 h]", ErrIssue)
	}
	if _, err := tenancy.ParseID(string(in.TenantID)); err != nil {
		return RPA{}, nil, fmt.Errorf("%w: tenant", ErrIssue)
	}
	h, err := materialHashes(in.Materials, in.TenantID)
	if err != nil {
		return RPA{}, nil, err
	}
	rep := in.Report
	if rep.InvariantSetSHA256 != h.set || len(rep.Obligations) != len(in.Materials.Obligations) {
		return RPA{}, nil, fmt.Errorf("%w: report of another set or other obligations", ErrMaterials)
	}
	for i, o := range rep.Obligations {
		if o.SHA256 != sha256Hex(in.Materials.Obligations[i]) {
			return RPA{}, nil, fmt.Errorf("%w: obligation text", ErrMaterials)
		}
	}
	id, nonce, err := newID()
	if err != nil {
		return RPA{}, nil, err
	}
	issued := in.Now.UTC().Truncate(time.Second)
	r := RPA{
		ProofID: id, SchemaVersion: "1", EvidenceType: EvidenceTypeRPA, TenantID: string(in.TenantID),
		CloudAccountID: in.CloudAccountID, ChangeID: in.ChangeID, PrincipalID: in.PrincipalID, AgentID: in.AgentID,
		PlanSHA256: h.plan, PlanJSONSHA256: h.planJSON, PriorStateSHA256: h.prior, CandidateStateSHA256: h.candidate,
		InvariantSetSHA256: h.set, ObligationsSHA256: h.obligations, ModelCompilerVersion: rep.ModelCompilerVersion,
		Solver:  SolverRef{Name: rep.Solver.Name, Version: rep.Solver.Version, SHA256: rep.Solver.SHA256},
		Results: []InvariantRecord{}, Aggregate: string(rep.Status), DecisionHint: "refused",
		Coverage: CoverageRecord{
			Modeled: []string{}, Irrelevant: []string{},
			Additive: gaps(rep.Coverage.Additive, "additive_construction"), Restrictive: gaps(rep.Coverage.Restrictive, "restrictive_construction"),
		},
		Assumptions: []string{}, Unsupported: []UnsupportedRecord{},
		IssuedAt: issued.Format(timeLayout), ExpiresAt: issued.Add(in.TTL).Format(timeLayout), Nonce: nonce,
	}
	if rep.Status == verify.StatusVerified {
		r.DecisionHint = "verified"
	}
	for _, f := range in.Materials.Candidate.Resources {
		switch f.Class {
		case plan.ClassModeled:
			r.Coverage.Modeled = append(r.Coverage.Modeled, f.Address)
		case plan.ClassIrrelevant:
			r.Coverage.Irrelevant = append(r.Coverage.Irrelevant, f.Address)
		}
	}
	for _, a := range rep.Assumptions {
		c, ok := assumptionCodes[a]
		if !ok {
			return RPA{}, nil, fmt.Errorf("%w: assumption outside the closed list", ErrIssue)
		}
		r.Assumptions = append(r.Assumptions, c)
	}
	for _, inv := range rep.Invariants {
		code, err := reasonCode(inv.Reason)
		if err != nil {
			return RPA{}, nil, err
		}
		rec := InvariantRecord{InvariantID: inv.ID, InvariantVersion: inv.Version, Status: string(inv.Status), Reason: code, Targets: []TargetRecord{}}
		for _, tg := range inv.Targets {
			rec.Targets = append(rec.Targets, TargetRecord{Address: tg.Address, Status: string(tg.Status), Counterexample: counterexample(tg.Witness)})
		}
		r.Results = append(r.Results, rec)
		if inv.Status == verify.StatusUnsupported {
			r.Unsupported = append(r.Unsupported, UnsupportedRecord{InvariantID: inv.ID, Reason: code})
		}
	}
	payload, err := SigningPayload(r)
	if err != nil {
		return RPA{}, nil, fmt.Errorf("%w: payload", ErrIssue)
	}
	sig, err := s.Sign(ctx, in.TenantID, payload)
	if err != nil || sig.Alg != "ed25519" || len(sig.Value) != ed25519.SignatureSize {
		return RPA{}, nil, fmt.Errorf("%w: signature", ErrIssue)
	}
	r.Signature = SignatureRecord{Alg: sig.Alg, KeyID: sig.KeyID, Value: base64.RawURLEncoding.EncodeToString(sig.Value)}
	raw, err := CanonicalOf(r)
	if err != nil {
		return RPA{}, nil, fmt.Errorf("%w: canonical form", ErrIssue)
	}
	if err := ValidateRPA(raw); err != nil {
		return RPA{}, nil, fmt.Errorf("%w: %w", ErrIssue, err)
	}
	return r, raw, nil
}

// EphemeralSigner is the signer of the demonstration (D11): a key generated
// in memory at start, never written, its key_id prefixed "ephemeral-". The
// runner never trusts it (TrustStore.AllowEphemeral, T216).
type EphemeralSigner struct {
	priv  ed25519.PrivateKey
	keyID string
}

var _ ports.Signer = (*EphemeralSigner)(nil)

// NewEphemeralSigner generates the key with crypto/rand.
func NewEphemeralSigner() (*EphemeralSigner, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("%w: ephemeral key", ErrIssue)
	}
	sum := sha256.Sum256(pub)
	return &EphemeralSigner{priv: priv, keyID: "ephemeral-" + hex.EncodeToString(sum[:8])}, nil
}

// KeyID is the identifier of the ephemeral key.
func (e *EphemeralSigner) KeyID() string { return e.keyID }

// PublicKey is its public key.
func (e *EphemeralSigner) PublicKey() ed25519.PublicKey {
	pub, _ := e.priv.Public().(ed25519.PublicKey)
	return pub
}

// Sign signs payload for any valid tenant.
func (e *EphemeralSigner) Sign(_ context.Context, tenant tenancy.ID, payload []byte) (ports.Signature, error) {
	if _, err := tenancy.ParseID(string(tenant)); err != nil {
		return ports.Signature{}, fmt.Errorf("%w: tenant", ErrIssue)
	}
	return ports.Signature{Alg: "ed25519", KeyID: e.keyID, Value: ed25519.Sign(e.priv, payload)}, nil
}
