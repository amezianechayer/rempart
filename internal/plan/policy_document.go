package plan

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"unicode/utf8"
)

// PolicyDocument retains ordered statements. On error there are no statements;
// only Wildcards, the historical IaC pack projection, remains meaningful.
type PolicyDocument struct {
	Statements             []PolicyStatement
	anyAction, anyResource bool
}

// Wildcards returns the two facts consumed by the IaC pack, including its
// established behavior for unreadable documents and non-string list members.
func (p PolicyDocument) Wildcards() (action, resource bool) { return p.anyAction, p.anyResource }

// PolicyStatement retains polarity and list order. Sid and Id are never
// needed for authorization or provenance. The statement index is its identity.
type PolicyStatement struct {
	Effect                                   string
	Action, NotAction, Resource, NotResource []string
	Principal, NotPrincipal                  map[string][]string
	Condition                                map[string]map[string][]ConditionValue
}

// ConditionValue preserves the JSON scalar type. Conditions are evidence of
// unsupported semantics, never evaluated by the IAM model.
type ConditionValue struct {
	Kind, Value string
}

var errPolicyDocument = errors.New("plan: invalid IAM policy document")

// ParsePolicyDocument uses exact JSON keys and the token checks of the plan
// decoder. No caller receives a prefix of a partially decoded policy.
func ParsePolicyDocument(raw string) (PolicyDocument, error) {
	unreadable := PolicyDocument{anyAction: true, anyResource: true}
	if len(raw) > MaxBytes || !utf8.ValidString(raw) || checkTokens([]byte(raw)) != nil {
		return unreadable, errPolicyDocument
	}
	var root map[string]any
	d := json.NewDecoder(strings.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&root); err != nil || !onlyPolicyKeys(root, "Version", "Id", "Statement") {
		return unreadable, errPolicyDocument
	}
	v, present := root["Statement"]
	if !present {
		return unreadable, errPolicyDocument
	}
	rows, ok := v.([]any)
	if !ok {
		rows = []any{v}
	}
	var doc PolicyDocument
	valid := len(rows) > 0 && optionalString(root, "Version") && optionalString(root, "Id")
	for _, row := range rows {
		m, isObject := row.(map[string]any)
		if (!isObject && row != nil) || !onlyPolicyKeys(m, "Sid", "Effect", "Principal", "NotPrincipal", "Action", "NotAction", "Resource", "NotResource", "Condition") {
			return unreadable, errPolicyDocument
		}
		s, complete := policyStatement(m)
		if s.Effect == "Allow" {
			_, notAction := m["NotAction"]
			_, notResource := m["NotResource"]
			doc.anyAction = doc.anyAction || notAction || slices.Contains(s.Action, "*") || slices.Contains(s.Action, "*:*")
			doc.anyResource = doc.anyResource || notResource || slices.Contains(s.Resource, "*")
		}
		valid = valid && complete
		doc.Statements = append(doc.Statements, s)
	}
	if !valid {
		doc.Statements = nil
		return doc, errPolicyDocument
	}
	return doc, nil
}

func onlyPolicyKeys(m map[string]any, keys ...string) bool {
	for k := range m {
		if !slices.Contains(keys, k) {
			return false
		}
	}
	return true
}

func optionalString(m map[string]any, k string) bool {
	v, present := m[k]
	_, ok := v.(string)
	return !present || ok
}

// Read every string for compatibility with the wildcard projection. The
// formal reader also requires the entire list to be well-typed and nonempty.
func policyStrings(v any) ([]string, bool) {
	ss := StringsIn(v)
	if len(ss) == 0 || slices.Contains(ss, "") {
		return ss, false
	}
	a, ok := v.([]any)
	return ss, !ok || len(a) == len(ss)
}

func policyStatement(m map[string]any) (PolicyStatement, bool) {
	s := PolicyStatement{}
	s.Effect, _ = m["Effect"].(string)
	valid := (s.Effect == "Allow" || s.Effect == "Deny") && optionalString(m, "Sid")
	for key, dst := range map[string]*[]string{"Action": &s.Action, "NotAction": &s.NotAction, "Resource": &s.Resource, "NotResource": &s.NotResource} {
		if v, present := m[key]; present {
			ss, ok := policyStrings(v)
			*dst = ss
			valid = valid && ok
		}
	}
	for key, dst := range map[string]*map[string][]string{"Principal": &s.Principal, "NotPrincipal": &s.NotPrincipal} {
		if v, present := m[key]; present {
			p, ok := policyPrincipal(v)
			*dst = p
			valid = valid && ok
		}
	}
	if v, present := m["Condition"]; present {
		c, ok := policyCondition(v)
		s.Condition = c
		valid = valid && ok
	}
	return s, valid && (s.Action == nil) != (s.NotAction == nil) && (s.Resource == nil || s.NotResource == nil) && (s.Principal == nil || s.NotPrincipal == nil)
}

func policyPrincipal(v any) (map[string][]string, bool) {
	if v == "*" {
		return map[string][]string{"AWS": {"*"}}, true
	}
	m, ok := v.(map[string]any)
	if !ok || len(m) == 0 || !onlyPolicyKeys(m, "AWS", "Service", "Federated", "CanonicalUser") {
		return nil, false
	}
	out := make(map[string][]string, len(m))
	for k, value := range m {
		ss, ok := policyStrings(value)
		if !ok {
			return nil, false
		}
		out[k] = ss
	}
	return out, true
}

func policyCondition(v any) (map[string]map[string][]ConditionValue, bool) {
	m, ok := v.(map[string]any)
	if !ok || len(m) == 0 {
		return nil, false
	}
	out := make(map[string]map[string][]ConditionValue, len(m))
	for op, body := range m {
		fields, ok := body.(map[string]any)
		if op == "" || !ok || len(fields) == 0 {
			return nil, false
		}
		out[op] = make(map[string][]ConditionValue, len(fields))
		for key, value := range fields {
			values, ok := value.([]any)
			if !ok {
				values = []any{value}
			}
			if key == "" || len(values) == 0 {
				return nil, false
			}
			for _, x := range values {
				var scalar ConditionValue
				switch t := x.(type) {
				case string:
					scalar = ConditionValue{"string", t}
				case json.Number:
					scalar = ConditionValue{"number", t.String()}
				case bool:
					scalar = ConditionValue{"boolean", "false"}
					if t {
						scalar.Value = "true"
					}
				default:
					return nil, false
				}
				out[op][key] = append(out[op][key], scalar)
			}
		}
	}
	return out, true
}
