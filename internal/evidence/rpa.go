package evidence

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/amezianechayer/rempart/schemas"
)

// EvidenceTypeRPA is the constant evidence_type of an RPA (ADR 0017 D9).
const EvidenceTypeRPA = "signed_verification_attestation"

// MaxRPABytes bounds an RPA read by ValidateRPA (D12, step 1: 64 KiB).
const MaxRPABytes = 64 << 10

// ErrRPAInvalid: the bytes are not an RPA of schema v1 (size, UTF-8,
// duplicate key, schema). The message is fixed: it never quotes the input.
var ErrRPAInvalid = errors.New("evidence: invalid RPA")

// RPA is the Rempart Proof Artifact (schemas/evidence/rpa/v1.json). It
// attests that a verification took place with a solver, a model and its
// results; it is neither a mathematical proof nor an independently
// checkable certificate (T214): ProofCertificate is always null in M3P.
// Every string is bound by the closed grammars of the schema.
type RPA struct {
	ProofID              string              `json:"proof_id"`
	SchemaVersion        string              `json:"schema_version"`
	EvidenceType         string              `json:"evidence_type"`
	TenantID             string              `json:"tenant_id"`
	CloudAccountID       string              `json:"cloud_account_id"`
	ChangeID             string              `json:"change_id"`
	PrincipalID          string              `json:"principal_id"`
	AgentID              string              `json:"agent_id,omitempty"`
	PlanSHA256           string              `json:"plan_sha256"`
	PlanJSONSHA256       string              `json:"plan_json_sha256"`
	PriorStateSHA256     string              `json:"prior_state_sha256"`
	CandidateStateSHA256 string              `json:"candidate_state_sha256"`
	InvariantSetSHA256   string              `json:"invariant_set_sha256"`
	ObligationsSHA256    string              `json:"obligations_sha256"`
	ModelCompilerVersion string              `json:"model_compiler_version"`
	Solver               SolverRef           `json:"solver"`
	Results              []InvariantRecord   `json:"results"`
	Aggregate            string              `json:"aggregate"`
	DecisionHint         string              `json:"decision_hint"`
	Coverage             CoverageRecord      `json:"coverage"`
	Assumptions          []string            `json:"assumptions"`
	Unsupported          []UnsupportedRecord `json:"unsupported"`
	IssuedAt             string              `json:"issued_at"`
	ExpiresAt            string              `json:"expires_at"`
	Nonce                string              `json:"nonce"`
	ProofCertificate     *struct{}           `json:"proof_certificate"`
	Signature            SignatureRecord     `json:"signature"`
}

// SolverRef identifies the solver: name, version and SHA-256 of the binary.
type SolverRef struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

// InvariantRecord is the result of one invariant.
type InvariantRecord struct {
	InvariantID      string         `json:"invariant_id"`
	InvariantVersion int            `json:"invariant_version"`
	Status           string         `json:"status"`
	Reason           string         `json:"reason,omitempty"`
	DurationMS       int64          `json:"duration_ms"`
	Targets          []TargetRecord `json:"targets"`
}

// TargetRecord is the status of one target, with its counterexample when
// violated.
type TargetRecord struct {
	Address        string          `json:"address"`
	Status         string          `json:"status"`
	Counterexample *Counterexample `json:"counterexample,omitempty"`
}

// Counterexample is a witness in resource addresses: a network path and the
// facts of its hops, or an IAM policy statement and a concrete action.
type Counterexample struct {
	Path           []string  `json:"path"`
	Facts          []FactRef `json:"facts"`
	UsesUnknown    bool      `json:"uses_unknown"`
	Unknowns       []FactRef `json:"unknowns"`
	Policy         string    `json:"policy,omitempty"`
	StatementIndex *int      `json:"statement_index,omitempty"`
	Action         string    `json:"action,omitempty"`
}

// FactRef is the provenance of a fact: address, attribute, side.
type FactRef struct {
	Address   string `json:"address"`
	Attribute string `json:"attribute"`
	Side      string `json:"side"`
}

// CoverageRecord lists what the model read and what it could not.
type CoverageRecord struct {
	Modeled     []string    `json:"modeled"`
	Irrelevant  []string    `json:"irrelevant"`
	Additive    []GapRecord `json:"additive"`
	Restrictive []GapRecord `json:"restrictive"`
}

// GapRecord is a construction outside the model, with a reason code.
type GapRecord struct {
	Address string `json:"address"`
	Reason  string `json:"reason"`
}

// UnsupportedRecord names an invariant UNSUPPORTED and its reason code.
type UnsupportedRecord struct {
	InvariantID string `json:"invariant_id"`
	Reason      string `json:"reason"`
}

// SignatureRecord is the signature object of the evidence bundle (alg,
// key_id, value), value in unpadded base64url.
type SignatureRecord struct {
	Alg   string `json:"alg"`
	KeyID string `json:"key_id"`
	Value string `json:"value"`
}

// ValidateRPA reads raw strictly: at most MaxRPABytes, UTF-8, no duplicate
// key, one JSON value, valid against schema v1.
func ValidateRPA(raw []byte) error {
	if len(raw) > MaxRPABytes {
		return fmt.Errorf("%w: over %d bytes", ErrRPAInvalid, MaxRPABytes)
	}
	if _, err := CanonicalJSON(raw); err != nil {
		return fmt.Errorf("%w: not in the canonical subset", ErrRPAInvalid)
	}
	sch, err := schemas.Compile(schemas.RPA)
	if err != nil {
		return fmt.Errorf("%w: schema", ErrRPAInvalid)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("%w: decoding", ErrRPAInvalid)
	}
	if err := sch.Validate(doc); err != nil {
		return fmt.Errorf("%w: outside the schema", ErrRPAInvalid)
	}
	return nil
}

// SigningPayload is the canonical form of the RPA without its signature:
// the bytes signed and verified (D11, D12), always recomputed, never the
// bytes received.
func SigningPayload(r RPA) ([]byte, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, fmt.Errorf("%w: encoding", ErrNotCanonical)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("%w: decoding", ErrNotCanonical)
	}
	delete(m, "signature")
	return Canonical(m)
}
