package policy_test

import (
	"testing"

	"github.com/amezianechayer/rempart/internal/plan"
	"github.com/amezianechayer/rempart/internal/policy"
)

// TestIaCDBInstanceExtractor proves D3 of ADR 0017: aws_db_instance has an
// extractor (kind managed_db); its public IP comes from publicly_accessible
// read the least safe way (absent or unknown is public), its encryption from
// storage_encrypted (only a known true is encrypted). No Rego control is
// added: the input stays consistent with its schema.
func TestIaCDBInstanceExtractor(t *testing.T) {
	db := func(name string, after map[string]any, unknown ...string) plan.Resource {
		r := res("aws_db_instance."+name, "aws_db_instance", after)
		r.AfterUnknown = map[string]any{}
		for _, a := range unknown {
			r.AfterUnknown[a] = true
		}
		return r
	}
	p := plan.Plan{FormatVersion: "1.2", Resources: []plan.Resource{
		db("private", map[string]any{"publicly_accessible": false, "storage_encrypted": true}),
		db("public", map[string]any{"publicly_accessible": true, "storage_encrypted": false}),
		db("unknown", map[string]any{}, "publicly_accessible", "storage_encrypted"),
		db("absent", map[string]any{}),
	}}
	in, err := policy.NewIaCInput(p, goodContext())
	if err != nil {
		t.Fatalf("NewIaCInput: %v", err)
	}
	if err := in.Check(); err != nil {
		t.Fatalf("Check: %v", err)
	}
	got := byAddress(in)
	want := map[string][2]bool{ // public IP, encrypted
		"aws_db_instance.private": {false, true},
		"aws_db_instance.public":  {true, false},
		"aws_db_instance.unknown": {true, false},
		"aws_db_instance.absent":  {true, false},
	}
	for addr, w := range want {
		r, ok := got[addr]
		if !ok {
			t.Fatalf("%s missing", addr)
		}
		if r.Kind != "managed_db" || r.Cloud != "aws" || !r.Taggable {
			t.Errorf("%s: kind %q cloud %q taggable %v", addr, r.Kind, r.Cloud, r.Taggable)
		}
		if r.PublicIP == nil || *r.PublicIP != w[0] || r.Encrypted == nil || *r.Encrypted != w[1] {
			t.Errorf("%s: public_ip %v encrypted %v, want %v", addr, r.PublicIP, r.Encrypted, w)
		}
	}
	found := false
	for _, k := range policy.IaCKinds() {
		found = found || k == "managed_db"
	}
	if !found {
		t.Error("managed_db missing from IaCKinds")
	}
}
