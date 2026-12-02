package plan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// Decoding of the JSON of tofu show (ADR 0014 D8): strict, bounded, never a
// free reading of a tool output. Only resource_changes is read in full; the
// other top-level keys are admitted by name and bounded, never interpreted.

// Bounds of a plan.
const (
	MaxBytes     = 32 << 20
	MaxResources = 10000
	maxDepth     = 64
	// maxModuleAddress bounds a module address (its grammar is moduleRe).
	maxModuleAddress = 1024
)

// ErrPlanInvalid is a plan outside the closed form. Fixed reasons: never a
// value of the plan.
var ErrPlanInvalid = errors.New("plan: invalid plan")

func invalid(reason string) error { return fmt.Errorf("%w: %s", ErrPlanInvalid, reason) }

// Mode is the mode of a resource.
type Mode string

// Modes of a resource.
const (
	ModeManaged Mode = "managed"
	ModeData    Mode = "data"
)

// Action is one action of a change.
type Action string

// Actions of a change.
const (
	ActionNoOp   Action = "no-op"
	ActionCreate Action = "create"
	ActionRead   Action = "read"
	ActionUpdate Action = "update"
	ActionDelete Action = "delete"
)

// Plan is a decoded plan: its resources sorted by address.
type Plan struct {
	FormatVersion string
	TofuVersion   string
	Resources     []Resource
	// PriorState are the resources of prior_state, sorted by address: After
	// holds their values, Actions are nil. Nil when the plan has none.
	PriorState []Resource
	// Complete is the complete flag of the plan (nil when absent): a plan
	// marked incomplete is never verified formally.
	Complete *bool
}

// Resource is one change of the plan. After and AfterUnknown are decoded
// with json.Number for numbers; nil when the plan has none.
type Resource struct {
	Address       string
	ModuleAddress string
	Mode          Mode
	Type          string
	Name          string
	ProviderName  string
	Deposed       string
	Actions       []Action
	// Before is the prior object of the change (nil for a creation), equal
	// to the object of the same address in PriorState (ADR 0017 D3).
	Before       map[string]any
	After        map[string]any
	AfterUnknown map[string]any
	// References maps a top-level attribute to the addresses of the
	// resources it references, from configuration (decision 1 of the plan
	// of M3-T03b): sorted, without attribute or instance key.
	References map[string][]string
	// Indirect lists the sorted top-level attributes whose configuration
	// also references a local, a module output, each or a data source: their
	// value is never read from the references of the configuration (review
	// of M3P P2a).
	Indirect []string
	// ReferenceForms maps a top-level attribute to every reference of its
	// configuration, as written (variables, locals, attributes included):
	// the allow-list reading of an unknown value (second pass of the review
	// of M3P P2a).
	ReferenceForms map[string][]string
	// PreviousAddress is the address of the resource before a moved block
	// (empty when it did not move).
	PreviousAddress string
	// Configured lists the sorted top-level attributes and blocks the
	// configuration of the resource writes (obligation (jd)); nil when the
	// plan has no configuration for it (unknown, read the least safe way).
	Configured []string
}

var (
	formatVersions = []string{"1.0", "1.1", "1.2"}
	topKeys        = []string{
		"applyable", "checks", "complete", "configuration", "errored", "format_version", "output_changes",
		"planned_values", "prior_state", "relevant_attributes", "resource_changes", "resource_drift",
		"terraform_version", "timestamp", "variables",
	}
	resourceKeys = []string{"action_reason", "address", "change", "deposed", "index", "mode", "module_address", "name", "previous_address", "provider_name", "type"}
	changeKeys   = []string{
		"actions", "after", "after_identity", "after_sensitive", "after_unknown", "before", "before_identity",
		"before_sensitive", "generated_config", "importing", "replace_paths",
	}
	actionSets = [][]Action{
		{ActionNoOp},
		{ActionCreate},
		{ActionRead},
		{ActionUpdate},
		{ActionDelete},
		{ActionDelete, ActionCreate},
		{ActionCreate, ActionDelete},
	}
	typeRe     = regexp.MustCompile(`^[a-z][a-z0-9_]{0,127}$`)
	nameRe     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,127}$`)
	moduleRe   = regexp.MustCompile(`^module\.[A-Za-z_][A-Za-z0-9_-]*(\[[^\[\]]+\])?(\.module\.[A-Za-z_][A-Za-z0-9_-]*(\[[^\[\]]+\])?)*$`)
	providerRe = regexp.MustCompile(`^registry\.opentofu\.org/[a-z0-9-]{1,64}/[a-z0-9-]{1,64}$`)
	versionRe  = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]{1,64})?$`)
	deposedRe  = regexp.MustCompile(`^[0-9a-f]{8}$`)
	previousRe = regexp.MustCompile(`^[A-Za-z0-9_.\[\]"-]{1,512}$`)
)

// Decode reads the JSON of tofu show -json of a plan.
func Decode(b []byte) (Plan, error) {
	if len(b) == 0 || len(b) > MaxBytes {
		return Plan{}, invalid("empty or over its bound")
	}
	if !utf8.Valid(b) {
		return Plan{}, invalid("not UTF-8")
	}
	if err := checkTokens(b); err != nil {
		return Plan{}, err
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(b, &top); err != nil {
		return Plan{}, invalid("not an object")
	}
	if err := closedKeys(top, topKeys); err != nil {
		return Plan{}, err
	}
	var p Plan
	if json.Unmarshal(top["format_version"], &p.FormatVersion) != nil || !slices.Contains(formatVersions, p.FormatVersion) {
		return Plan{}, invalid("format_version outside the allow-list")
	}
	if raw, ok := top["terraform_version"]; ok && (json.Unmarshal(raw, &p.TofuVersion) != nil || !versionRe.MatchString(p.TofuVersion)) {
		return Plan{}, invalid("terraform_version")
	}
	if raw, ok := top["complete"]; ok {
		var complete bool
		if json.Unmarshal(raw, &complete) != nil {
			return Plan{}, invalid("complete")
		}
		p.Complete = &complete
	}
	if raw, ok := top["errored"]; ok {
		var errored bool
		if json.Unmarshal(raw, &errored) != nil || errored {
			return Plan{}, invalid("errored plan")
		}
	}
	var changes []json.RawMessage
	if raw, ok := top["resource_changes"]; !ok || json.Unmarshal(raw, &changes) != nil || changes == nil && string(raw) != "[]" {
		return Plan{}, invalid("resource_changes not an array")
	}
	if len(changes) > MaxResources {
		return Plan{}, invalid("too many resources")
	}
	refs, err := configReferences(top["configuration"])
	if err != nil {
		return Plan{}, err
	}
	seen := map[string]bool{}
	for _, raw := range changes {
		r, err := decodeResource(raw)
		if err != nil {
			return Plan{}, err
		}
		if e, ok := refs[configAddress(r)]; ok {
			r.References, r.Configured, r.Indirect, r.ReferenceForms = e.refs, e.configured, e.indirect, e.forms
			if r.Configured == nil {
				r.Configured = []string{}
			}
		}
		key := r.Address + "\x00" + r.Deposed
		if seen[key] {
			return Plan{}, invalid("address repeated")
		}
		seen[key] = true
		p.Resources = append(p.Resources, r)
	}
	slices.SortFunc(p.Resources, func(a, b Resource) int {
		if c := strings.Compare(a.Address, b.Address); c != 0 {
			return c
		}
		return strings.Compare(a.Deposed, b.Deposed)
	})
	if raw, ok := top["prior_state"]; ok && string(raw) != "null" {
		if p.PriorState, err = decodeState(raw); err != nil {
			return Plan{}, err
		}
	}
	if err := checkPrior(p); err != nil {
		return Plan{}, err
	}
	return p, nil
}

// decodeResource reads one entry of resource_changes.
func decodeResource(raw json.RawMessage) (Resource, error) {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return Resource{}, invalid("resource not an object")
	}
	if err := closedKeys(m, resourceKeys); err != nil {
		return Resource{}, err
	}
	var r Resource
	if raw, ok := m["module_address"]; ok && (json.Unmarshal(raw, &r.ModuleAddress) != nil || len(r.ModuleAddress) > maxModuleAddress || !moduleRe.MatchString(r.ModuleAddress)) {
		return Resource{}, invalid("module address")
	}
	if err := identity(m, &r); err != nil {
		return Resource{}, err
	}
	if raw, ok := m["deposed"]; ok && (json.Unmarshal(raw, &r.Deposed) != nil || !deposedRe.MatchString(r.Deposed)) {
		return Resource{}, invalid("deposed key")
	}
	if raw, ok := m["previous_address"]; ok && (json.Unmarshal(raw, &r.PreviousAddress) != nil || !previousRe.MatchString(r.PreviousAddress)) {
		return Resource{}, invalid("previous address")
	}
	var change map[string]json.RawMessage
	if json.Unmarshal(m["change"], &change) != nil || change == nil {
		return Resource{}, invalid("change not an object")
	}
	if err := closedKeys(change, changeKeys); err != nil {
		return Resource{}, err
	}
	var actions []string
	if json.Unmarshal(change["actions"], &actions) != nil {
		return Resource{}, invalid("actions")
	}
	for _, a := range actions {
		r.Actions = append(r.Actions, Action(a))
	}
	if !slices.ContainsFunc(actionSets, func(s []Action) bool { return slices.Equal(s, r.Actions) }) {
		return Resource{}, invalid("actions outside the closed set")
	}
	var err error
	if r.Before, err = optionalObject(change["before"]); err != nil {
		return Resource{}, err
	}
	if r.After, err = optionalObject(change["after"]); err != nil {
		return Resource{}, err
	}
	if r.AfterUnknown, err = optionalObject(change["after_unknown"]); err != nil {
		return Resource{}, err
	}
	return r, nil
}

// identity reads the address, mode, type, name, provider and index of a
// resource of a plan or a state, r.ModuleAddress already set, and refuses an
// address inconsistent with them.
func identity(m map[string]json.RawMessage, r *Resource) error {
	var mode string
	for key, dst := range map[string]*string{"address": &r.Address, "mode": &mode, "type": &r.Type, "name": &r.Name, "provider_name": &r.ProviderName} {
		if json.Unmarshal(m[key], dst) != nil || *dst == "" {
			return invalid("resource field " + key)
		}
	}
	r.Mode = Mode(mode)
	switch {
	case r.Mode != ModeManaged && r.Mode != ModeData:
		return invalid("resource mode")
	case !typeRe.MatchString(r.Type) || !nameRe.MatchString(r.Name):
		return invalid("resource type or name")
	case !providerRe.MatchString(r.ProviderName):
		return invalid("resource provider")
	}
	want := r.Type + "." + r.Name
	if r.Mode == ModeData {
		want = "data." + want
	}
	if r.ModuleAddress != "" {
		want = r.ModuleAddress + "." + want
	}
	if raw, ok := m["index"]; ok {
		idx, err := indexSuffix(raw)
		if err != nil {
			return err
		}
		want += idx
	}
	if r.Address != want {
		return invalid("address inconsistent with module, mode, type, name and index")
	}
	return nil
}

// indexSuffix is the address suffix of an index: [n] or ["key"].
func indexSuffix(raw json.RawMessage) (string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return "", invalid("index")
	}
	switch x := v.(type) {
	case json.Number:
		if _, err := x.Int64(); err != nil || strings.HasPrefix(x.String(), "-") {
			return "", invalid("index")
		}
		return "[" + x.String() + "]", nil
	case string:
		q, err := json.Marshal(x)
		if err != nil || len(x) > 256 {
			return "", invalid("index")
		}
		return "[" + string(q) + "]", nil
	}
	return "", invalid("index")
}

// optionalObject decodes an object (numbers as json.Number), nil for an
// absent value or null; anything else is refused.
func optionalObject(raw json.RawMessage) (map[string]any, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if dec.Decode(&m) != nil || m == nil {
		return nil, invalid("change value not an object")
	}
	return m, nil
}

// closedKeys refuses a key outside keys.
func closedKeys(m map[string]json.RawMessage, keys []string) error {
	for k := range m {
		if !slices.Contains(keys, k) {
			return invalid("key outside the closed list")
		}
	}
	return nil
}

// checkTokens walks b once: a single JSON value, depth at most maxDepth, no
// duplicate key in any object, nothing after the value.
func checkTokens(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	type frame struct {
		object bool
		keys   map[string]bool
		key    bool // the next string token of an object is a key
	}
	var stack []*frame
	values := 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return invalid("malformed JSON")
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if top == nil {
			if values++; values > 1 {
				return invalid("data after the plan")
			}
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{', '[':
				if top != nil && top.object {
					top.key = true
				}
				if len(stack) >= maxDepth {
					return invalid("nested too deep")
				}
				stack = append(stack, &frame{object: t == '{', keys: map[string]bool{}, key: t == '{'})
			default:
				stack = stack[:len(stack)-1]
				if len(stack) > 0 && stack[len(stack)-1].object {
					stack[len(stack)-1].key = true
				}
			}
		case string:
			if top != nil && top.object && top.key {
				if top.keys[t] {
					return invalid("duplicate key")
				}
				top.keys[t] = true
				top.key = false
				continue
			}
			if top != nil && top.object {
				top.key = true
			}
		default:
			if top != nil && top.object {
				top.key = true
			}
		}
	}
	if values != 1 {
		return invalid("not a single JSON value")
	}
	return nil
}
