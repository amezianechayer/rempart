package plan

import (
	"errors"
	"reflect"
	"testing"
)

// Prior state and before (ADR 0017 D3, cycle 1 of
// docs/plans/M3P-P2a-formal-model.md).

const awsProvider = "registry.opentofu.org/hashicorp/aws"

func stateRes(addr, typ, name string, values map[string]any) map[string]any {
	return map[string]any{
		"address": addr, "mode": "managed", "type": typ, "name": name, "provider_name": awsProvider,
		"schema_version": 1, "values": values, "sensitive_values": map[string]any{},
	}
}

func changeRes(addr, module, typ, name string, actions []string, before, after map[string]any) map[string]any {
	c := map[string]any{"actions": actions, "before": before, "after": after, "after_unknown": map[string]any{}}
	r := map[string]any{"address": addr, "mode": "managed", "type": typ, "name": name, "provider_name": awsProvider, "change": c}
	if module != "" {
		r["module_address"] = module
	}
	return r
}

func vpcValues(cidr string) map[string]any {
	return map[string]any{"cidr_block": cidr, "id": "vpc-1", "tags": map[string]any{"owner": "net"}}
}

func subnetValues() map[string]any {
	return map[string]any{"cidr_block": "10.0.1.0/24", "id": "subnet-1", "vpc_id": "vpc-1"}
}

func priorState() map[string]any {
	return map[string]any{
		"format_version": "1.0", "terraform_version": "1.13.2",
		"values": map[string]any{
			"outputs": map[string]any{},
			"root_module": map[string]any{
				"resources": []any{stateRes("aws_vpc.main", "aws_vpc", "main", vpcValues("10.0.0.0/16"))},
				"child_modules": []any{map[string]any{
					"address":   "module.net",
					"resources": []any{stateRes("module.net.aws_subnet.a", "aws_subnet", "a", subnetValues())},
				}},
			},
		},
	}
}

// transitionPlan: an update of the VPC, a no-op of the subnet of a child
// module, a creation of an instance.
func transitionPlan() map[string]any {
	return map[string]any{
		"format_version": "1.2", "terraform_version": "1.13.2",
		"prior_state": priorState(),
		"resource_changes": []any{
			changeRes("aws_vpc.main", "", "aws_vpc", "main", []string{"update"}, vpcValues("10.0.0.0/16"), vpcValues("10.1.0.0/16")),
			changeRes("module.net.aws_subnet.a", "module.net", "aws_subnet", "a", []string{"no-op"}, subnetValues(), subnetValues()),
			changeRes("aws_instance.web", "", "aws_instance", "web", []string{"create"}, nil, map[string]any{"ami": "ami-1"}),
		},
	}
}

func rcAt(m map[string]any, i int) map[string]any {
	rc, _ := m["resource_changes"].([]any)
	r, _ := rc[i].(map[string]any)
	return r
}

func rootResources(m map[string]any) []any {
	ps, _ := m["prior_state"].(map[string]any)
	v, _ := ps["values"].(map[string]any)
	rm, _ := v["root_module"].(map[string]any)
	rs, _ := rm["resources"].([]any)
	return rs
}

func setRootResources(m map[string]any, rs []any) {
	ps, _ := m["prior_state"].(map[string]any)
	v, _ := ps["values"].(map[string]any)
	rm, _ := v["root_module"].(map[string]any)
	rm["resources"] = rs
}

// TestPlanDecodePriorState proves D3 of ADR 0017: the decoder reads before
// and prior_state (root and child modules) with the same strict reader, sorts
// the prior resources by address, and refuses a plan whose before of a change
// other than a creation differs from the prior object of the same address.
func TestPlanDecodePriorState(t *testing.T) {
	p, err := Decode(marshal(t, transitionPlan()))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	var prior []string
	for _, r := range p.PriorState {
		prior = append(prior, r.Address)
		if r.Mode != ModeManaged || r.ProviderName != awsProvider || r.Actions != nil {
			t.Errorf("prior %s: mode %q provider %q actions %v", r.Address, r.Mode, r.ProviderName, r.Actions)
		}
	}
	if !reflect.DeepEqual(prior, []string{"aws_vpc.main", "module.net.aws_subnet.a"}) {
		t.Fatalf("prior state %q, want the VPC then the subnet of module.net", prior)
	}
	if p.PriorState[1].ModuleAddress != "module.net" || p.PriorState[0].After["cidr_block"] != "10.0.0.0/16" {
		t.Errorf("prior values %+v", p.PriorState)
	}
	byAddr := map[string]Resource{}
	for _, r := range p.Resources {
		byAddr[r.Address] = r
	}
	if byAddr["aws_vpc.main"].Before["cidr_block"] != "10.0.0.0/16" || byAddr["aws_vpc.main"].After["cidr_block"] != "10.1.0.0/16" {
		t.Errorf("update: before %v after %v", byAddr["aws_vpc.main"].Before, byAddr["aws_vpc.main"].After)
	}
	if byAddr["aws_instance.web"].Before != nil {
		t.Errorf("creation with a before: %v", byAddr["aws_instance.web"].Before)
	}

	// A plan without prior state is a plan of creations only.
	fresh := transitionPlan()
	delete(fresh, "prior_state")
	fresh["resource_changes"] = []any{rcAt(fresh, 2)}
	if p, err := Decode(marshal(t, fresh)); err != nil || p.PriorState != nil {
		t.Errorf("fresh plan: %+v %v, want no prior state", p.PriorState, err)
	}

	refused := map[string]func(m map[string]any){
		"before_differs": func(m map[string]any) {
			c, _ := rcAt(m, 0)["change"].(map[string]any)
			c["before"] = vpcValues("10.9.0.0/16")
		},
		"noop_before_differs": func(m map[string]any) {
			c, _ := rcAt(m, 1)["change"].(map[string]any)
			c["before"] = map[string]any{"cidr_block": "10.0.1.0/24", "id": "subnet-1", "vpc_id": "vpc-2"}
		},
		"update_without_prior_object": func(m map[string]any) { setRootResources(m, []any{}) },
		"update_without_prior_state":  func(m map[string]any) { delete(m, "prior_state") },
		"creation_with_before": func(m map[string]any) {
			c, _ := rcAt(m, 2)["change"].(map[string]any)
			c["before"] = map[string]any{"ami": "ami-0"}
		},
		"update_without_before": func(m map[string]any) {
			c, _ := rcAt(m, 0)["change"].(map[string]any)
			c["before"] = nil
		},
		"prior_address_repeated": func(m map[string]any) {
			setRootResources(m, append(rootResources(m), stateRes("aws_vpc.main", "aws_vpc", "main", vpcValues("10.0.0.0/16"))))
		},
		"prior_key_outside_list": func(m map[string]any) {
			r, _ := rootResources(m)[0].(map[string]any)
			r["evil"] = true
		},
		"prior_address_outside_module": func(m map[string]any) {
			ps, _ := m["prior_state"].(map[string]any)
			v, _ := ps["values"].(map[string]any)
			rm, _ := v["root_module"].(map[string]any)
			cm, _ := rm["child_modules"].([]any)
			mod, _ := cm[0].(map[string]any)
			mod["resources"] = []any{stateRes("aws_subnet.a", "aws_subnet", "a", subnetValues())}
		},
		"prior_values_key_outside_list": func(m map[string]any) {
			ps, _ := m["prior_state"].(map[string]any)
			v, _ := ps["values"].(map[string]any)
			v["evil"] = map[string]any{}
		},
		"prior_values_not_object": func(m map[string]any) {
			r, _ := rootResources(m)[0].(map[string]any)
			r["values"] = []any{}
		},
		"prior_state_format": func(m map[string]any) {
			ps, _ := m["prior_state"].(map[string]any)
			ps["format_version"] = "9.9"
		},
	}
	for name, mutate := range refused {
		t.Run(name, func(t *testing.T) {
			m := transitionPlan()
			mutate(m)
			if _, err := Decode(marshal(t, m)); !errors.Is(err, ErrPlanInvalid) {
				t.Errorf("Decode = %v, want ErrPlanInvalid", err)
			}
		})
	}
}

// TestDecodeState proves D3 of ADR 0017: the output of tofu show -json of a
// state is read by the reader of prior_state (the runner will use it), with
// the same bounds and token checks.
func TestDecodeState(t *testing.T) {
	st := priorState()
	rs, err := DecodeState(marshal(t, st))
	if err != nil || len(rs) != 2 || rs[0].Address != "aws_vpc.main" || rs[1].Address != "module.net.aws_subnet.a" {
		t.Fatalf("DecodeState = %+v %v", rs, err)
	}
	for name, raw := range map[string][]byte{
		"duplicate_key": []byte(`{"format_version":"1.0","format_version":"1.0","values":{"root_module":{}}}`),
		"trailing":      append(marshal(t, st), []byte(" {}")...),
		"not_utf8":      []byte("{\"format_version\":\"1.0\",\"values\":{\"root_module\":{\"resources\":[]}},\"terraform_version\":\"\xff\"}"),
		"empty":         nil,
		"key_outside":   []byte(`{"format_version":"1.0","values":{"root_module":{}},"evil":1}`),
	} {
		if _, err := DecodeState(raw); !errors.Is(err, ErrPlanInvalid) {
			t.Errorf("%s: %v, want ErrPlanInvalid", name, err)
		}
	}
	if rs, err := DecodeState([]byte(`{"format_version":"1.0"}`)); err != nil || len(rs) != 0 {
		t.Errorf("empty state: %v %v, want no resource", rs, err)
	}
}
