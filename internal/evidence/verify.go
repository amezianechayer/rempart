package evidence

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/amezianechayer/rempart/internal/tenancy"
)

// Bounds of the verifier (D12).
const (
	maxClockSkew    = 60 * time.Second
	revocationFresh = 5 * time.Minute
)

// TrustedKey is a version of the RPA key of the tenant. A retired version
// (RetiredAt set, after a rotation) still verifies the RPA issued before its
// retirement, until RetiredAt plus MaxTTL (D11).
type TrustedKey struct {
	KeyID     string
	Public    ed25519.PublicKey
	RetiredAt time.Time
}

// TrustStore holds the keys a verifier trusts for one tenant. Only the
// demonstration admits ephemeral keys; the runner never does (T216).
type TrustStore struct {
	Keys           []TrustedKey
	AllowEphemeral bool
}

// Revocations is the revocation list of the tenant, fetched at FetchedAt.
type Revocations struct {
	FetchedAt time.Time
	Proofs    []string
	Keys      []string
}

// VerifyOptions are the context of a verification: tenant, trust, clock,
// materials and the compatible compiler and solver versions.
type VerifyOptions struct {
	Tenant      tenancy.ID
	Trust       TrustStore
	Revocations Revocations
	Now         time.Time
	Materials   Materials
	Compilers   []string
	Solvers     []SolverRef
}

// Verify checks an RPA in the order of D12: strict reading and schema; key
// of the tenant and signature over the recomputed canonical form (never the
// bytes received); validity window, revocation list fresh, revocations;
// every hash recomputed from the materials; compatible versions. Each
// failure is a typed error with a fixed message.
func Verify(raw []byte, o VerifyOptions) (RPA, error) {
	if err := ValidateRPA(raw); err != nil {
		return RPA{}, err
	}
	var r RPA
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return RPA{}, fmt.Errorf("%w: decoding", ErrRPAInvalid)
	}
	issued, err1 := time.Parse(time.RFC3339, r.IssuedAt)
	expires, err2 := time.Parse(time.RFC3339, r.ExpiresAt)
	if err1 != nil || err2 != nil || !expires.After(issued) || expires.Sub(issued) > MaxTTL {
		return RPA{}, fmt.Errorf("%w: validity window", ErrRPAInvalid)
	}
	// Step 2: key of the tenant, signature.
	if r.TenantID != string(o.Tenant) {
		return RPA{}, fmt.Errorf("%w: tenant", ErrUnknownKey)
	}
	if strings.HasPrefix(r.Signature.KeyID, "ephemeral-") && !o.Trust.AllowEphemeral {
		return RPA{}, ErrEphemeralKey
	}
	i := slices.IndexFunc(o.Trust.Keys, func(k TrustedKey) bool { return k.KeyID == r.Signature.KeyID })
	if i < 0 {
		return RPA{}, ErrUnknownKey
	}
	key := o.Trust.Keys[i]
	if !key.RetiredAt.IsZero() && (!issued.Before(key.RetiredAt) || o.Now.After(key.RetiredAt.Add(MaxTTL))) {
		return RPA{}, fmt.Errorf("%w: retired", ErrUnknownKey)
	}
	sig, err := base64.RawURLEncoding.DecodeString(r.Signature.Value)
	if err != nil || len(key.Public) != ed25519.PublicKeySize {
		return RPA{}, ErrSignature
	}
	payload, err := SigningPayload(r)
	if err != nil || !ed25519.Verify(key.Public, payload, sig) {
		return RPA{}, ErrSignature
	}
	// Step 3: validity window, revocations.
	if issued.After(o.Now.Add(maxClockSkew)) {
		return RPA{}, ErrNotYetValid
	}
	if o.Now.After(expires) {
		return RPA{}, ErrExpired
	}
	if o.Now.Sub(o.Revocations.FetchedAt) > revocationFresh {
		return RPA{}, ErrRevocationStale
	}
	if slices.Contains(o.Revocations.Keys, r.Signature.KeyID) || slices.Contains(o.Revocations.Proofs, r.ProofID) {
		return RPA{}, ErrRevoked
	}
	// Step 4: hashes recomputed from the materials.
	h, err := materialHashes(o.Materials, o.Tenant)
	if err != nil {
		return RPA{}, err
	}
	for _, p := range [][2]string{
		{r.PlanSHA256, h.plan},
		{r.PlanJSONSHA256, h.planJSON},
		{r.PriorStateSHA256, h.prior},
		{r.CandidateStateSHA256, h.candidate},
		{r.InvariantSetSHA256, h.set},
		{r.ObligationsSHA256, h.obligations},
	} {
		if p[0] != p[1] {
			return RPA{}, ErrMaterials
		}
	}
	// Step 5: compatible versions.
	if !slices.Contains(o.Compilers, r.ModelCompilerVersion) ||
		!slices.ContainsFunc(o.Solvers, func(s SolverRef) bool { return s.Name == r.Solver.Name && s.Version == r.Solver.Version }) {
		return RPA{}, ErrIncompatible
	}
	return r, nil
}
