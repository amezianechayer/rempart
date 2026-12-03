package plan

import (
	"maps"
	"slices"
	"strconv"
	"strings"
)

// IAMFacts describes either an identity, a policy or its binding. References
// always name resources of this snapshot. External managed policy content is
// a coverage gap, including for policies on the IaC pack's safe list.
type IAMFacts struct {
	Name, Path, ARN   Text
	Boundary          Bool
	Principal, Policy Ref
	Managed           Refs
	ExternalManaged   bool
	Documents         []IAMDocument
	Trust             IAMDocument
}

type IAMPrincipal struct{ Kind, Value string }

// IAMStatement contains only closed-grammar values. The Condition body and
// Sid never become facts, obligation text or counterexamples.
type IAMStatement struct {
	Effect                                   string
	Action, NotAction, Resource, NotResource []string
	Principal, NotPrincipal                  []IAMPrincipal
	HasCondition                             bool
}

type IAMDocument struct {
	Status     Status
	From       Provenance
	Statements []IAMStatement
}

func (ix index) iam(r Resource) *IAMFacts {
	if !strings.HasPrefix(r.Type, "aws_iam_") {
		return nil
	}
	f := &IAMFacts{}
	switch r.Type {
	case "aws_iam_role", "aws_iam_user":
		kind := strings.TrimPrefix(r.Type, "aws_iam_")
		f.Name = ix.iamText(r, "name", iamName)
		f.Path = ix.iamText(r, "path", iamPath)
		f.ARN = ix.iamText(r, "arn", func(s string) bool { return iamEntityARN(s, kind) })
		f.Boundary = Bool{Status: StatusAbsent, From: ix.from(r, "permissions_boundary")}
		if UnknownAt(r, "permissions_boundary") {
			f.Boundary.Status = StatusUnknown
		} else if v := r.After["permissions_boundary"]; v != nil && v != "" {
			f.Boundary.Status, f.Boundary.Value = StatusKnown, true
		}
		if kind == "role" {
			f.Trust = ix.document(r, "assume_role_policy", true)
		}
		f.Documents = ix.inlineIAM(r)
		f.Managed = ix.refs(r, "managed_policy_arns", []string{"aws_iam_policy"}, "arn")
		f.ExternalManaged = f.Managed.Status != StatusKnown && f.Managed.Status != StatusAbsent
	case "aws_iam_policy":
		f.Documents = []IAMDocument{ix.document(r, "policy", false)}
	case "aws_iam_user_policy", "aws_iam_role_policy", "aws_iam_user_policy_attachment", "aws_iam_role_policy_attachment":
		kind := "role"
		if strings.HasPrefix(r.Type, "aws_iam_user_") {
			kind = "user"
		}
		f.Principal = ix.iamPrincipalRef(r, kind)
		if strings.HasSuffix(r.Type, "_attachment") {
			f.Policy = ix.ref(r, "policy_arn", []string{"aws_iam_policy"}, "arn")
			f.ExternalManaged = !f.Policy.Status.Known()
		} else {
			f.Documents = []IAMDocument{ix.document(r, "policy", false)}
		}
	default:
		return nil
	}
	return f
}

// A role or user may legitimately be named "local". Route-target
// sentinels do not participate in name resolution.
func (ix index) iamPrincipalRef(r Resource, kind string) Ref {
	types := []string{"aws_iam_" + kind}
	if UnknownAt(r, kind) {
		return ix.ref(r, kind, types, "name")
	}
	ref := Ref{From: ix.from(r, kind), Status: StatusUnsupported}
	name, ok := r.After[kind].(string)
	if !ok || !iamName(name) {
		return ref
	}
	ref.Status = StatusUnknown
	if got := ix.lookup(types, "name", name); len(got) == 1 {
		ref.Status, ref.Address = StatusKnown, got[0]
	}
	return ref
}

func (ix index) iamText(r Resource, attr string, valid func(string) bool) Text {
	t := Text{Status: StatusAbsent, From: ix.from(r, attr)}
	switch {
	case UnknownAt(r, attr):
		t.Status = StatusUnknown
	case r.After[attr] != nil:
		t.Status = StatusUnsupported
		if s, ok := r.After[attr].(string); ok && valid(s) {
			t.Status, t.Value = StatusKnown, s
		}
	}
	return t
}

func (ix index) document(r Resource, attr string, trust bool) IAMDocument {
	return typedDocument(ix.from(r, attr), r.After[attr], UnknownAt(r, attr), trust)
}

func (ix index) inlineIAM(r Resource) []IAMDocument {
	const attr = "inline_policy"
	from := ix.from(r, attr)
	if UnknownAt(r, attr) {
		return []IAMDocument{{From: from, Status: StatusUnknown}}
	}
	v := r.After[attr]
	if v == nil {
		return nil
	}
	list, ok := v.([]any)
	if !ok {
		return []IAMDocument{{From: from, Status: StatusUnsupported}}
	}
	var out []IAMDocument
	for i, entry := range list {
		block, _ := entry.(map[string]any)
		from.Attr = attr + "[" + strconv.Itoa(i) + "].policy"
		out = append(out, typedDocument(from, block["policy"], false, false))
	}
	return out
}

func typedDocument(from Provenance, v any, unknown, trust bool) IAMDocument {
	d := IAMDocument{From: from, Status: StatusUnsupported}
	if unknown {
		d.Status = StatusUnknown
		return d
	}
	if v == nil {
		d.Status = StatusAbsent
		return d
	}
	raw, ok := v.(string)
	if !ok {
		return d
	}
	p, err := ParsePolicyDocument(raw)
	if err != nil {
		return d
	}
	for _, s := range p.Statements {
		stmt, ok := iamStatement(s, trust)
		if !ok {
			d.Statements = nil
			return d
		}
		d.Statements = append(d.Statements, stmt)
	}
	d.Status = StatusKnown
	return d
}

func iamStatement(s PolicyStatement, trust bool) (IAMStatement, bool) {
	o := IAMStatement{Effect: s.Effect, HasCondition: s.Condition != nil, Resource: s.Resource, NotResource: s.NotResource}
	if trust != (s.Principal != nil || s.NotPrincipal != nil) || (!trust && s.Resource == nil && s.NotResource == nil) {
		return o, false
	}
	for _, list := range [][]string{s.Resource, s.NotResource} {
		for _, r := range list {
			if !ValidIAMResourcePattern(r) {
				return o, false
			}
		}
	}
	for _, pair := range []struct {
		src []string
		dst *[]string
	}{{s.Action, &o.Action}, {s.NotAction, &o.NotAction}} {
		for _, p := range pair.src {
			if !ValidIAMActionPattern(p) {
				return o, false
			}
			*pair.dst = append(*pair.dst, strings.ToLower(p))
		}
	}
	for _, pair := range []struct {
		src map[string][]string
		dst *[]IAMPrincipal
	}{{s.Principal, &o.Principal}, {s.NotPrincipal, &o.NotPrincipal}} {
		for _, k := range slices.Sorted(maps.Keys(pair.src)) {
			for _, v := range pair.src[k] {
				p, ok := iamPrincipal(k, v)
				if !ok {
					return o, false
				}
				*pair.dst = append(*pair.dst, p)
			}
		}
	}
	return o, true
}
