package verify

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"unicode/utf8"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/amezianechayer/rempart/internal/plan"
	"github.com/amezianechayer/rempart/schemas"
)

// Invariants of a tenant (ADR 0017 D6): closed vocabulary, strict loader,
// hash recomputed, never written. Only approved invariants apply.

// MaxInvariantsBytes bounds an invariants document.
const MaxInvariantsBytes = 256 << 10

const maxJSONDepth = 32

// ErrInvariants is a document outside the closed form. Fixed reasons:
// never a value of the document.
var ErrInvariants = errors.New("verify: invalid invariants")

func invErr(reason string) error { return fmt.Errorf("%w: %s", ErrInvariants, reason) }

// Kind is the form of an invariant.
type Kind string

// Kinds of invariant (D6).
const (
	KindNoReach     Kind = "no_reach"
	KindNoPrivilege Kind = "no_privilege"
	KindTrustClosed Kind = "trust_closed"
)

// Status values of an invariant.
const (
	statusApproved = "approved"
	statusProposed = "proposed"
)

// Tag selects resources by one tag, key and value in a closed grammar.
type Tag struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// Selection is the union of its criteria, restricted to the types of the
// kind.
type Selection struct {
	Types     []string `json:"types,omitempty"`
	Addresses []string `json:"addresses,omitempty"`
	Tag       *Tag     `json:"tag,omitempty"`
}

// Params are the parameters of an invariant; only those of its kind are set.
type Params struct {
	Targets           *Selection `json:"targets,omitempty"`
	Paths             []string   `json:"paths,omitempty"`
	Principals        *Selection `json:"principals,omitempty"`
	Actions           []string   `json:"actions,omitempty"`
	EscalationTargets []string   `json:"escalation_targets,omitempty"`
	Roles             *Selection `json:"roles,omitempty"`
	AllowedAccounts   []string   `json:"allowed_accounts,omitempty"`
	AllowedServices   []string   `json:"allowed_services,omitempty"`
}

// Invariant is one invariant of the set.
type Invariant struct {
	ID      string `json:"id"`
	Version int    `json:"version"`
	Kind    Kind   `json:"kind"`
	Status  string `json:"status"`
	Params  Params `json:"params"`
}

// InvariantSet is a loaded document: approved invariants (applied) and
// proposed ones (listed, never applied), each sorted by id.
type InvariantSet struct {
	TenantID string
	Approved []Invariant
	Proposed []Invariant
}

type invariantsDoc struct {
	SchemaVersion string      `json:"schema_version"`
	TenantID      string      `json:"tenant_id"`
	Invariants    []Invariant `json:"invariants"`
}

// LoadInvariants reads an invariants document: one UTF-8 JSON value of at
// most MaxInvariantsBytes, without duplicate key, valid against
// schemas/invariants/v1.json, without unknown field, identifiers unique.
func LoadInvariants(raw []byte) (InvariantSet, error) {
	if len(raw) == 0 || len(raw) > MaxInvariantsBytes {
		return InvariantSet{}, invErr("empty or over its bound")
	}
	if !utf8.Valid(raw) {
		return InvariantSet{}, invErr("not UTF-8")
	}
	if err := checkJSON(raw); err != nil {
		return InvariantSet{}, err
	}
	sch, err := schemas.Compile(schemas.Invariants)
	if err != nil {
		return InvariantSet{}, invErr("schema unavailable")
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return InvariantSet{}, invErr("not JSON")
	}
	if sch.Validate(inst) != nil {
		return InvariantSet{}, invErr("outside the schema")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var doc invariantsDoc
	if dec.Decode(&doc) != nil {
		return InvariantSet{}, invErr("fields")
	}
	set := InvariantSet{TenantID: doc.TenantID, Approved: []Invariant{}, Proposed: []Invariant{}}
	seen := map[string]bool{}
	for _, inv := range doc.Invariants {
		if seen[inv.ID] {
			return InvariantSet{}, invErr("identifier repeated")
		}
		seen[inv.ID] = true
		switch inv.Status {
		case statusApproved:
			set.Approved = append(set.Approved, inv)
		case statusProposed:
			set.Proposed = append(set.Proposed, inv)
		default:
			return InvariantSet{}, invErr("status")
		}
	}
	byID := func(a, b Invariant) int {
		switch {
		case a.ID < b.ID:
			return -1
		case a.ID > b.ID:
			return 1
		}
		return 0
	}
	slices.SortFunc(set.Approved, byID)
	slices.SortFunc(set.Proposed, byID)
	return set, nil
}

// checkJSON walks raw once: a single JSON value, depth bounded, no
// duplicate key in any object (the control of internal/plan, copied).
func checkJSON(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	type frame struct {
		object, key bool
		keys        map[string]bool
	}
	var stack []*frame
	values := 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return invErr("malformed JSON")
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		} else if values++; values > 1 {
			return invErr("data after the document")
		}
		if d, ok := tok.(json.Delim); ok {
			if d == '{' || d == '[' {
				if len(stack) >= maxJSONDepth {
					return invErr("nested too deep")
				}
				stack = append(stack, &frame{object: d == '{', key: d == '{', keys: map[string]bool{}})
				continue
			}
			stack = stack[:len(stack)-1]
			if len(stack) > 0 && stack[len(stack)-1].object {
				stack[len(stack)-1].key = true
			}
			continue
		}
		if top != nil && top.object {
			if s, ok := tok.(string); ok && top.key {
				if top.keys[s] {
					return invErr("duplicate key")
				}
				top.keys[s] = true
				top.key = false
				continue
			}
			top.key = true
		}
	}
	if values != 1 {
		return invErr("not a single JSON value")
	}
	return nil
}

// canonical renders v in the canonical form of D10 for the closed subset of
// the invariants (ASCII strings of closed grammars, integers, objects,
// arrays): object keys sorted, no insignificant space, no HTML escaping.
// On this subset it is the output of RFC 8785.
func canonical(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic("verify: canonical form of a loaded invariant: " + err.Error())
	}
	var generic any
	if err := json.Unmarshal(b, &generic); err != nil {
		panic("verify: canonical form of a loaded invariant: " + err.Error())
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(generic); err != nil {
		panic("verify: canonical form of a loaded invariant: " + err.Error())
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

func hexSum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// SHA256 is the hash of the canonical form of the invariant.
func (inv Invariant) SHA256() string { return hexSum(canonical(inv)) }

// SHA256 is invariant_set_sha256: the hash of the canonical form of the
// approved invariants, sorted by id.
func (s InvariantSet) SHA256() string {
	approved := s.Approved
	if approved == nil {
		approved = []Invariant{}
	}
	return hexSum(canonical(approved))
}

// kindTypes are the resource types an invariant of each kind selects.
var kindTypes = map[Kind][]string{
	KindNoReach:     {"aws_db_instance", "aws_instance"},
	KindNoPrivilege: {"aws_iam_role", "aws_iam_user"},
	KindTrustClosed: {"aws_iam_role"},
}

func (inv Invariant) selection() *Selection {
	switch inv.Kind {
	case KindNoReach:
		return inv.Params.Targets
	case KindNoPrivilege:
		return inv.Params.Principals
	case KindTrustClosed:
		return inv.Params.Roles
	}
	return nil
}

// selects reports whether r is selected by sel among types; tags unknown or
// stale may match (T213).
func selects(sel *Selection, types []string, r plan.ResourceFacts) bool {
	if sel == nil || !slices.Contains(types, r.Type) {
		return false
	}
	if slices.Contains(sel.Types, r.Type) || slices.Contains(sel.Addresses, r.Address) ||
		(r.PreviousAddress != "" && slices.Contains(sel.Addresses, r.PreviousAddress)) {
		return true
	}
	if sel.Tag == nil {
		return false
	}
	if r.Tags.Status.Free() {
		return true
	}
	v, ok := r.Tags.Value[sel.Tag.Key]
	return r.Tags.Status.Known() && ok && v == sel.Tag.Value
}

// targets returns, sorted, the addresses selected by inv in the prior or the
// candidate snapshot: a target of one side is a target of both (T213).
func targets(inv Invariant, prior, candidate plan.Snapshot) []string {
	sel, types := inv.selection(), kindTypes[inv.Kind]
	var out []string
	for _, s := range []plan.Snapshot{prior, candidate} {
		for _, r := range s.Resources {
			if selects(sel, types, r) {
				out = append(out, r.Address)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
