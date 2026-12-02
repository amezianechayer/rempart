package plan

import (
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// References between resources (decision 1 of the plan of M3-T03b): read
// from the references lists of configuration only, never from a value.

var (
	// resourceRefRe is a reference to a resource, as OpenTofu lists it next
	// to its attribute forms: type.name or data.type.name.
	resourceRefRe = regexp.MustCompile(`^(data\.)?[a-z][a-z0-9_]{0,127}\.[A-Za-z_][A-Za-z0-9_-]{0,127}$`)
	// notResource are the prefixes of references that name no resource.
	notResource = []string{"var.", "local.", "module.", "path.", "each.", "count.", "self.", "terraform."}
	// indirectRefs stand for values the references list does not name.
	indirectRefs = []string{"local.", "module.", "each.", "data."}
	callNameRe   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,127}$`)
	instanceRe   = regexp.MustCompile(`\[[^\[\]]*\]`)
)

const maxModuleDepth = 16

type configModule struct {
	Resources   []configResource      `json:"resources"`
	ModuleCalls map[string]configCall `json:"module_calls"`
}

type configCall struct {
	Module *configModule `json:"module"`
}

type configResource struct {
	Address     string                     `json:"address"`
	Expressions map[string]json.RawMessage `json:"expressions"`
}

// configReferences maps the configuration address of each resource (module
// path without instance keys, then type.name) to its references by
// top-level attribute.
func configReferences(raw json.RawMessage) (map[string]configEntry, error) {
	out := map[string]configEntry{}
	if len(raw) == 0 {
		return out, nil
	}
	var cfg struct {
		RootModule *configModule `json:"root_module"`
	}
	if json.Unmarshal(raw, &cfg) != nil {
		return nil, invalid("configuration")
	}
	if cfg.RootModule == nil {
		return out, nil
	}
	if err := walkModule(*cfg.RootModule, "", 0, out); err != nil {
		return nil, err
	}
	return out, nil
}

// configEntry is what the configuration of a resource tells: the resources
// each attribute references, and the attributes and blocks it writes
// (obligation (jd): a dynamic block is never among them, the static gate
// refuses one for the rule lists the iac pack reads).
type configEntry struct {
	refs       map[string][]string
	configured []string
	indirect   []string
	forms      map[string][]string
}

func walkModule(m configModule, prefix string, depth int, out map[string]configEntry) error {
	if depth > maxModuleDepth {
		return invalid("modules nested too deep")
	}
	for _, r := range m.Resources {
		if !resourceRefRe.MatchString(r.Address) {
			return invalid("configuration resource address")
		}
		refs := map[string][]string{}
		forms := map[string][]string{}
		var indirect []string
		for attr, expr := range r.Expressions {
			set := map[string]bool{}
			through := false
			if err := collect(expr, prefix, set, &through, 0); err != nil {
				return err
			}
			if f := referenceForms(expr); len(f) > 0 {
				forms[attr] = f
			}
			if len(set) > 0 {
				refs[attr] = slices.Sorted(maps.Keys(set))
			}
			if through {
				indirect = append(indirect, attr)
			}
		}
		slices.Sort(indirect)
		out[prefix+r.Address] = configEntry{refs: refs, configured: slices.Sorted(maps.Keys(r.Expressions)), indirect: indirect, forms: forms}
	}
	for name, call := range m.ModuleCalls {
		if !callNameRe.MatchString(name) {
			return invalid("module call name")
		}
		if call.Module == nil {
			continue
		}
		if err := walkModule(*call.Module, prefix+"module."+name+".", depth+1, out); err != nil {
			return err
		}
	}
	return nil
}

// collect gathers, anywhere in an expression, the resource references of
// its references lists.
// A reference through a local, a module output, each or a data source sets
// *through: the resources it stands for are not in the list.
func collect(raw json.RawMessage, prefix string, set map[string]bool, through *bool, depth int) error {
	if depth > maxDepth {
		return invalid("expression nested too deep")
	}
	trimmed := strings.TrimSpace(string(raw))
	switch {
	case strings.HasPrefix(trimmed, "["):
		var items []json.RawMessage
		if json.Unmarshal(raw, &items) != nil {
			return invalid("expression")
		}
		for _, it := range items {
			if err := collect(it, prefix, set, through, depth+1); err != nil {
				return err
			}
		}
	case strings.HasPrefix(trimmed, "{"):
		var obj map[string]json.RawMessage
		if json.Unmarshal(raw, &obj) != nil {
			return invalid("expression")
		}
		for k, v := range obj {
			if k == "constant_value" {
				continue
			}
			if k == "references" {
				var refs []string
				if json.Unmarshal(v, &refs) != nil {
					return invalid("references not strings")
				}
				for _, ref := range refs {
					if slices.ContainsFunc(indirectRefs, func(p string) bool { return strings.HasPrefix(ref, p) }) {
						*through = true
					}
					if resourceRefRe.MatchString(ref) && !slices.ContainsFunc(notResource, func(p string) bool { return strings.HasPrefix(ref, p) }) {
						set[prefix+ref] = true
					}
				}
				continue
			}
			if err := collect(v, prefix, set, through, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// referenceForms returns, sorted, every string of the references lists of
// an expression, whatever it names (bounded by the depth of the plan).
func referenceForms(raw json.RawMessage) []string {
	set := map[string]bool{}
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		if depth > maxDepth {
			return
		}
		switch x := v.(type) {
		case []any:
			for _, e := range x {
				walk(e, depth+1)
			}
		case map[string]any:
			for k, e := range x {
				if k == "references" {
					if l, ok := e.([]any); ok {
						for _, r := range l {
							if s, ok := r.(string); ok {
								set[s] = true
							}
						}
					}
					continue
				}
				if k != "constant_value" {
					walk(e, depth+1)
				}
			}
		}
	}
	var v any
	if json.Unmarshal(raw, &v) == nil {
		walk(v, 0)
	}
	return slices.Sorted(maps.Keys(set))
}

// configAddress is the configuration address of a resource of the plan: its
// module path without instance keys, then (data.)type.name.
func configAddress(r Resource) string {
	addr := r.Type + "." + r.Name
	if r.Mode == ModeData {
		addr = "data." + addr
	}
	if r.ModuleAddress != "" {
		addr = instanceRe.ReplaceAllString(r.ModuleAddress, "") + "." + addr
	}
	return addr
}
