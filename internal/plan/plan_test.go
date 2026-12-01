package plan

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// probePlan is the output of tofu show -json on the offline plan of the AWS
// probe root (OpenTofu 1.13.2, format_version 1.2).
func probePlan(t *testing.T) map[string]any {
	t.Helper()
	b, err := os.ReadFile("testdata/aws-probe.json")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func marshal(t *testing.T, m any) []byte {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func changeOf(m map[string]any) map[string]any {
	c, _ := change0(m)["change"].(map[string]any)
	return c
}

func change0(m map[string]any) map[string]any {
	rc, _ := m["resource_changes"].([]any)
	r, _ := rc[0].(map[string]any)
	return r
}

// TestPlanDecodeStrict proves D8 of ADR 0014: plan.Decode reads the JSON of
// tofu show strictly (closed keys at each level it reads, format_version in
// an allow-list, actions and modes in a closed set, addresses unique and
// consistent with module, mode, type, name and index), bounded (bytes, depth,
// resources), and refuses duplicate keys, trailing data and an errored plan.
func TestPlanDecodeStrict(t *testing.T) {
	p, err := Decode(marshal(t, probePlan(t)))
	if err != nil {
		t.Fatalf("Decode of the probe plan: %v", err)
	}
	var addrs []string
	for _, r := range p.Resources {
		addrs = append(addrs, r.Address)
	}
	want := []string{"aws_eks_cluster.c", "aws_iam_role.eks", "aws_iam_user.injected", "aws_kms_key.k", "aws_security_group.sg", "aws_subnet.a", "aws_subnet.b", "aws_vpc.v"}
	if p.FormatVersion != "1.2" || !slices.Equal(addrs, want) {
		t.Fatalf("Decode = format %q, addresses %q; want 1.2 and %q", p.FormatVersion, addrs, want)
	}
	eks := p.Resources[0]
	if eks.Type != "aws_eks_cluster" || eks.Name != "c" || eks.Mode != ModeManaged || !slices.Equal(eks.Actions, []Action{ActionCreate}) ||
		eks.ProviderName != "registry.opentofu.org/hashicorp/aws" || eks.After["name"] != "probe" {
		t.Errorf("aws_eks_cluster.c = %+v", eks)
	}
	if _, ok := eks.AfterUnknown["arn"]; !ok {
		t.Errorf("after_unknown of aws_eks_cluster.c lacks arn: %v", eks.AfterUnknown)
	}

	refused := map[string]func(m map[string]any){
		"format_old":          func(m map[string]any) { m["format_version"] = "0.2" },
		"format_major":        func(m map[string]any) { m["format_version"] = "2.0" },
		"format_missing":      func(m map[string]any) { delete(m, "format_version") },
		"unknown_top_key":     func(m map[string]any) { m["backdoor"] = true },
		"errored":             func(m map[string]any) { m["errored"] = true },
		"no_resource_changes": func(m map[string]any) { delete(m, "resource_changes") },
		"resource_changes_object": func(m map[string]any) {
			m["resource_changes"] = map[string]any{}
		},
		"unknown_resource_key": func(m map[string]any) { change0(m)["extra"] = 1 },
		"unknown_change_key":   func(m map[string]any) { changeOf(m)["extra"] = 1 },
		"action_unknown":       func(m map[string]any) { changeOf(m)["actions"] = []any{"explode"} },
		"actions_empty":        func(m map[string]any) { changeOf(m)["actions"] = []any{} },
		"actions_pair_invalid": func(m map[string]any) { changeOf(m)["actions"] = []any{"create", "update"} },
		"mode_unknown":         func(m map[string]any) { change0(m)["mode"] = "ephemeral" },
		"after_not_object":     func(m map[string]any) { changeOf(m)["after"] = "x" },
		"address_empty":        func(m map[string]any) { change0(m)["address"] = "" },
		"address_inconsistent": func(m map[string]any) { change0(m)["address"] = "aws_eks_cluster.other" },
		"address_other_module": func(m map[string]any) { change0(m)["address"] = "module.x.aws_eks_cluster.c" },
		"type_invalid":         func(m map[string]any) { change0(m)["type"] = "AWS EKS" },
		"duplicate_address": func(m map[string]any) {
			rc, _ := m["resource_changes"].([]any)
			m["resource_changes"] = append(rc, rc[0])
		},
		"provider_invalid": func(m map[string]any) { change0(m)["provider_name"] = "evil.example/x/y z" },
	}
	for name, mutate := range refused {
		t.Run(name, func(t *testing.T) {
			m := probePlan(t)
			mutate(m)
			if _, err := Decode(marshal(t, m)); !errors.Is(err, ErrPlanInvalid) {
				t.Fatalf("Decode = %v, want ErrPlanInvalid", err)
			}
		})
	}
	raw := map[string][]byte{
		"trailing_data":  append(marshal(t, probePlan(t)), []byte(" {}")...),
		"not_object":     []byte(`[]`),
		"duplicate_key":  []byte(`{"format_version":"1.2","format_version":"1.2","resource_changes":[]}`),
		"too_deep":       []byte(`{"format_version":"1.2","resource_changes":[],"planned_values":` + strings.Repeat("[", 200) + strings.Repeat("]", 200) + `}`),
		"too_large":      append([]byte(`{"format_version":"1.2","resource_changes":[],"timestamp":"`), append([]byte(strings.Repeat("a", MaxBytes)), []byte(`"}`)...)...),
		"invalid_json":   []byte(`{"format_version":"1.2",`),
		"invalid_utf8":   []byte("{\"format_version\":\"1.2\",\"resource_changes\":[],\"timestamp\":\"\xff\"}"),
		"too_many":       tooMany(t),
		"empty_document": nil,
	}
	for name, b := range raw {
		t.Run(name, func(t *testing.T) {
			if _, err := Decode(b); !errors.Is(err, ErrPlanInvalid) {
				t.Fatalf("Decode = %v, want ErrPlanInvalid", err)
			}
		})
	}
	t.Run("empty_plan", func(t *testing.T) {
		p, err := Decode([]byte(`{"format_version":"1.2","terraform_version":"1.13.2","resource_changes":[],"errored":false}`))
		if err != nil || len(p.Resources) != 0 {
			t.Fatalf("Decode of a plan without change = %+v, %v; want an empty plan", p, err)
		}
	})
	t.Run("module_and_index", func(t *testing.T) {
		m := probePlan(t)
		r := change0(m)
		r["module_address"] = "module.net"
		r["index"] = 0
		r["address"] = "module.net.aws_eks_cluster.c[0]"
		p, err := Decode(marshal(t, m))
		if err != nil {
			t.Fatalf("Decode = %v, want a resource of a module with an index", err)
		}
		if p.Resources[len(p.Resources)-1].Address != "module.net.aws_eks_cluster.c[0]" {
			t.Errorf("addresses %+v", p.Resources)
		}
	})
}

// tooMany is a plan of MaxResources+1 changes.
func tooMany(t *testing.T) []byte {
	t.Helper()
	var rc []any
	for i := range MaxResources + 1 {
		rc = append(rc, map[string]any{
			"address": "aws_vpc.v[" + itoa(i) + "]", "mode": "managed", "type": "aws_vpc", "name": "v", "index": i,
			"provider_name": "registry.opentofu.org/hashicorp/aws",
			"change":        map[string]any{"actions": []any{"create"}, "after": map[string]any{}, "after_unknown": map[string]any{}},
		})
	}
	return marshal(t, map[string]any{"format_version": "1.2", "resource_changes": rc})
}

func itoa(i int) string { return strconv.Itoa(i) }

// TestPlanReferences proves decision 1 of the plan of M3-T03b: each resource
// carries, by top-level attribute, the addresses of the resources it
// references, read from the references lists of configuration only (root
// module and module calls, prefixed by the module path), never from a value;
// variables, locals, module outputs and paths are not resources.
func TestPlanReferences(t *testing.T) {
	p, err := Decode(marshal(t, probePlan(t)))
	if err != nil {
		t.Fatal(err)
	}
	byAddr := map[string]Resource{}
	for _, r := range p.Resources {
		byAddr[r.Address] = r
	}
	eks := byAddr["aws_eks_cluster.c"].References
	for attr, want := range map[string][]string{
		"role_arn":          {"aws_iam_role.eks"},
		"vpc_config":        {"aws_subnet.a", "aws_subnet.b"},
		"encryption_config": {"aws_kms_key.k"},
	} {
		if !slices.Equal(eks[attr], want) {
			t.Errorf("aws_eks_cluster.c %s = %q, want %q", attr, eks[attr], want)
		}
	}
	if got := byAddr["aws_subnet.a"].References["vpc_id"]; !slices.Equal(got, []string{"aws_vpc.v"}) {
		t.Errorf("aws_subnet.a vpc_id = %q, want aws_vpc.v", got)
	}
	if refs := byAddr["aws_vpc.v"].References; len(refs) != 0 {
		t.Errorf("aws_vpc.v references %v, want none", refs)
	}

	// A module call, with an instance key: the references inside the module
	// are prefixed by its path; non-resource references are dropped.
	m := probePlan(t)
	r := change0(m)
	r["module_address"], r["index"], r["address"] = "module.net[0]", 0, "module.net[0].aws_eks_cluster.c[0]"
	cfg, _ := m["configuration"].(map[string]any)
	cfg["root_module"] = map[string]any{
		"resources": []any{},
		"module_calls": map[string]any{"net": map[string]any{
			"source": "./modules/net",
			"module": map[string]any{"resources": []any{map[string]any{
				"address": "aws_eks_cluster.c", "mode": "managed", "type": "aws_eks_cluster", "name": "c",
				"expressions": map[string]any{
					"role_arn":   map[string]any{"references": []any{"aws_iam_role.eks.arn", "aws_iam_role.eks"}},
					"name":       map[string]any{"references": []any{"var.name", "local.x", "module.child.out", "path.module", "each.key", "count.index"}},
					"vpc_config": []any{map[string]any{"subnet_ids": map[string]any{"references": []any{"data.aws_subnet.s.id", "data.aws_subnet.s"}}}},
				},
			}}},
		}},
	}
	p, err = Decode(marshal(t, m))
	if err != nil {
		t.Fatalf("Decode with a module call: %v", err)
	}
	var mod Resource
	for _, x := range p.Resources {
		if x.Address == "module.net[0].aws_eks_cluster.c[0]" {
			mod = x
		}
	}
	if !slices.Equal(mod.References["role_arn"], []string{"module.net.aws_iam_role.eks"}) ||
		!slices.Equal(mod.References["vpc_config"], []string{"module.net.data.aws_subnet.s"}) || len(mod.References["name"]) != 0 {
		t.Errorf("module resource references %v", mod.References)
	}

	for name, mutate := range map[string]func(m map[string]any){
		"configuration_not_object": func(m map[string]any) { m["configuration"] = []any{} },
		"resources_not_array": func(m map[string]any) {
			cfg, _ := m["configuration"].(map[string]any)
			cfg["root_module"] = map[string]any{"resources": map[string]any{}}
		},
		"reference_not_string": func(m map[string]any) {
			cfg, _ := m["configuration"].(map[string]any)
			cfg["root_module"] = map[string]any{"resources": []any{map[string]any{
				"address": "aws_vpc.v", "mode": "managed", "type": "aws_vpc", "name": "v",
				"expressions": map[string]any{"x": map[string]any{"references": []any{1}}},
			}}}
		},
		"module_name_invalid": func(m map[string]any) {
			cfg, _ := m["configuration"].(map[string]any)
			cfg["root_module"] = map[string]any{"module_calls": map[string]any{"a b": map[string]any{"module": map[string]any{}}}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := probePlan(t)
			mutate(m)
			if _, err := Decode(marshal(t, m)); !errors.Is(err, ErrPlanInvalid) {
				t.Fatalf("Decode = %v, want ErrPlanInvalid", err)
			}
		})
	}
}
