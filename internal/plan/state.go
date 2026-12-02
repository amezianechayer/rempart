package plan

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"unicode/utf8"
)

// Reading of a state (ADR 0017 D3): prior_state of a plan and the output of
// tofu show -json of a state share one strict reader. A prior resource is a
// Resource whose After holds its values and whose Actions are nil.

var (
	stateFormats      = []string{"1.0"}
	stateKeys         = []string{"format_version", "terraform_version", "values"}
	stateValuesKeys   = []string{"checks", "outputs", "root_module"}
	rootModuleKeys    = []string{"child_modules", "resources"}
	childModuleKeys   = []string{"address", "child_modules", "resources"}
	stateResourceKeys = []string{
		"address", "depends_on", "deposed_key", "identity", "identity_schema_version", "index", "mode", "name",
		"provider_name", "schema_version", "sensitive_values", "tainted", "type", "values",
	}
)

// DecodeState reads the JSON of tofu show -json of a state: its resources,
// sorted by address, with the bounds of a plan.
func DecodeState(b []byte) ([]Resource, error) {
	if len(b) == 0 || len(b) > MaxBytes {
		return nil, invalid("empty or over its bound")
	}
	if !utf8.Valid(b) {
		return nil, invalid("not UTF-8")
	}
	if err := checkTokens(b); err != nil {
		return nil, err
	}
	return decodeState(b)
}

// decodeState reads a state object already checked by checkTokens.
func decodeState(raw json.RawMessage) ([]Resource, error) {
	var top map[string]json.RawMessage
	if json.Unmarshal(raw, &top) != nil || top == nil {
		return nil, invalid("state not an object")
	}
	if err := closedKeys(top, stateKeys); err != nil {
		return nil, err
	}
	var format string
	if json.Unmarshal(top["format_version"], &format) != nil || !slices.Contains(stateFormats, format) {
		return nil, invalid("state format_version outside the allow-list")
	}
	if v, ok := top["terraform_version"]; ok {
		var version string
		if json.Unmarshal(v, &version) != nil || !versionRe.MatchString(version) {
			return nil, invalid("state terraform_version")
		}
	}
	out := []Resource{}
	if v, ok := top["values"]; ok {
		var values map[string]json.RawMessage
		if json.Unmarshal(v, &values) != nil || values == nil {
			return nil, invalid("state values not an object")
		}
		if err := closedKeys(values, stateValuesKeys); err != nil {
			return nil, err
		}
		if rm, ok := values["root_module"]; ok {
			var err error
			if out, err = stateModule(rm, "", rootModuleKeys, out); err != nil {
				return nil, err
			}
		}
	}
	seen := map[string]bool{}
	for _, r := range out {
		key := r.Address + "\x00" + r.Deposed
		if seen[key] {
			return nil, invalid("prior address repeated")
		}
		seen[key] = true
	}
	slices.SortFunc(out, func(a, b Resource) int {
		if c := strings.Compare(a.Address, b.Address); c != 0 {
			return c
		}
		return strings.Compare(a.Deposed, b.Deposed)
	})
	return out, nil
}

// stateModule appends the resources of one module and of its children.
func stateModule(raw json.RawMessage, address string, keys []string, out []Resource) ([]Resource, error) {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil || m == nil {
		return nil, invalid("state module not an object")
	}
	if err := closedKeys(m, keys); err != nil {
		return nil, err
	}
	if address != "" {
		var got string
		if json.Unmarshal(m["address"], &got) != nil || got != address {
			return nil, invalid("state module address")
		}
	}
	if v, ok := m["resources"]; ok {
		var rs []json.RawMessage
		if json.Unmarshal(v, &rs) != nil {
			return nil, invalid("state resources not an array")
		}
		for _, r := range rs {
			res, err := stateResource(r, address)
			if err != nil {
				return nil, err
			}
			if out = append(out, res); len(out) > MaxResources {
				return nil, invalid("too many prior resources")
			}
		}
	}
	if v, ok := m["child_modules"]; ok {
		var children []json.RawMessage
		if json.Unmarshal(v, &children) != nil {
			return nil, invalid("state child modules not an array")
		}
		for _, c := range children {
			var head struct {
				Address string `json:"address"`
			}
			if json.Unmarshal(c, &head) != nil || len(head.Address) > maxModuleAddress || !moduleRe.MatchString(head.Address) ||
				(address != "" && !strings.HasPrefix(head.Address, address+".module.")) ||
				(address == "" && strings.Contains(strings.TrimPrefix(head.Address, "module."), ".module.")) {
				return nil, invalid("state child module address")
			}
			var err error
			if out, err = stateModule(c, head.Address, childModuleKeys, out); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// stateResource reads one resource of a state module.
func stateResource(raw json.RawMessage, module string) (Resource, error) {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil || m == nil {
		return Resource{}, invalid("prior resource not an object")
	}
	if err := closedKeys(m, stateResourceKeys); err != nil {
		return Resource{}, err
	}
	r := Resource{ModuleAddress: module}
	if err := identity(m, &r); err != nil {
		return Resource{}, err
	}
	if raw, ok := m["deposed_key"]; ok && (json.Unmarshal(raw, &r.Deposed) != nil || !deposedRe.MatchString(r.Deposed)) {
		return Resource{}, invalid("prior deposed key")
	}
	values, err := optionalObject(m["values"])
	if err != nil || values == nil {
		return Resource{}, invalid("prior values not an object")
	}
	r.After = values
	return r, nil
}

// checkPrior proves D3: the before of every change other than a creation or
// a read equals the prior object of the same address; a creation has none.
func checkPrior(p Plan) error {
	prior := map[string]Resource{}
	for _, r := range p.PriorState {
		prior[r.Address+"\x00"+r.Deposed] = r
	}
	for _, r := range p.Resources {
		switch {
		case slices.Equal(r.Actions, []Action{ActionRead}):
		case slices.Equal(r.Actions, []Action{ActionCreate}):
			if r.Before != nil {
				return invalid("creation with a prior object")
			}
		default:
			o, ok := prior[r.Address+"\x00"+r.Deposed]
			if !ok || r.Before == nil || !reflect.DeepEqual(r.Before, o.After) {
				return invalid("before differs from the prior state")
			}
		}
	}
	return nil
}
