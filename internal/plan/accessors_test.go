package plan

import (
	"encoding/json"
	"reflect"
	"testing"
)

// TestAccessorsShared proves D3 of ADR 0017: the readers of plan values move
// from internal/policy to internal/plan, exported, with the same semantics
// (unknown leaves of after_unknown through lists, a written attribute, a
// three-valued boolean, canonical CIDRs read the least safe way, a port
// range that is every port when absent or out of bounds).
func TestAccessorsShared(t *testing.T) {
	r := Resource{
		After: map[string]any{
			"on": true, "off": false, "ingress": []any{map[string]any{"from_port": json.Number("443"), "to_port": json.Number("443")}},
			"names": []any{"a", json.Number("1"), "b"},
		},
		AfterUnknown: map[string]any{"maybe": true, "ingress": []any{map[string]any{"cidr_blocks": true}}},
		Configured:   []string{"ingress"},
	}
	if !UnknownAt(r, "maybe") || UnknownAt(r, "on") || !UnknownAt(r, "ingress") {
		t.Error("UnknownAt")
	}
	if !UnknownPath(r.AfterUnknown, "ingress", "cidr_blocks") || UnknownPath(r.AfterUnknown, "ingress", "from_port") {
		t.Error("UnknownPath through a list")
	}
	if !WrittenUnknown(r, "ingress") {
		t.Error("WrittenUnknown of a written attribute")
	}
	notWritten := r
	notWritten.Configured = []string{}
	if WrittenUnknown(notWritten, "ingress") {
		t.Error("WrittenUnknown of an attribute the configuration does not write")
	}
	noConfig := r
	noConfig.Configured = nil
	if !WrittenUnknown(noConfig, "ingress") {
		t.Error("WrittenUnknown without configuration is the least safe reading")
	}
	if BoolAt(r, "on") != TriYes || BoolAt(r, "off") != TriNo || BoolAt(r, "maybe") != TriUnknown || BoolAt(r, "absent") != TriUnknown {
		t.Error("BoolAt")
	}
	if len(ListAt(r, "ingress")) != 1 || ListAt(r, "on") != nil {
		t.Error("ListAt")
	}
	if got := StringsIn(r.After["names"]); !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Errorf("StringsIn = %q", got)
	}
	if got := StringsIn("x"); !reflect.DeepEqual(got, []string{"x"}) {
		t.Errorf("StringsIn of a string = %q", got)
	}
	if got := CIDRs([]string{"10.0.0.1/8", "192.0.2.7", "2001:db8::1/32", "not a cidr"}); !reflect.DeepEqual(got, []string{"10.0.0.0/8", "192.0.2.7/32", "2001:db8::/32", "0.0.0.0/0"}) {
		t.Errorf("CIDRs = %q", got)
	}
	m, _ := ListAt(r, "ingress")[0].(map[string]any)
	if f, to := PortRange(m, "from_port", "to_port"); f != 443 || to != 443 {
		t.Errorf("PortRange = %d-%d", f, to)
	}
	for _, c := range []map[string]any{
		{},
		{"from_port": json.Number("0"), "to_port": json.Number("0")},
		{"from_port": json.Number("10"), "to_port": json.Number("5")},
		{"from_port": json.Number("-1"), "to_port": json.Number("5")},
		{"from_port": json.Number("1"), "to_port": json.Number("70000")},
	} {
		if f, to := PortRange(c, "from_port", "to_port"); f != 0 || to != 65535 {
			t.Errorf("PortRange(%v) = %d-%d, want every port", c, f, to)
		}
	}
}
