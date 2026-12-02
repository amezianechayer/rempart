package policy_test

import (
	"testing"

	"github.com/amezianechayer/rempart/internal/plan"
	"github.com/amezianechayer/rempart/internal/policy"
)

func rootEBS(dev string, enc any) map[string]any {
	return map[string]any{"device_name": dev, "ebs": []any{map[string]any{"encrypted": enc}}}
}

// nodeGroupOf returns the node group of a plan made of tmpl and group.
func nodeGroupOf(t *testing.T, tmpl, group plan.Resource) policy.IaCResource {
	t.Helper()
	in, err := policy.NewIaCInput(plan.Plan{FormatVersion: "1.2", Resources: []plan.Resource{tmpl, group}}, policy.IaCContext{})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range in.Resources {
		if r.Type == "aws_eks_node_group" {
			return r
		}
	}
	t.Fatal("no node group")
	return policy.IaCResource{}
}

// TestIaCNodeGroupInheritanceExact proves the fix of the high finding of the
// review of (jd) (jf) (jj): a node group takes the encryption of a launch
// template of the plan only when the template it runs is that one, at its
// latest version: id and version both unknown with the template created in
// the plan, or both equal to the known values of the template; a literal id,
// a decoy in version, or another version gives a group not encrypted.
func TestIaCNodeGroupInheritanceExact(t *testing.T) {
	newTmpl := unknown(res("aws_launch_template.enc", "aws_launch_template", map[string]any{"block_device_mappings": []any{rootEBS("/dev/xvda", "true")}, "network_interfaces": []any{map[string]any{"associate_public_ip_address": "false"}}}), "id", "latest_version")
	oldTmpl := res("aws_launch_template.enc", "aws_launch_template", map[string]any{"id": "lt-0abc", "latest_version": 3, "block_device_mappings": []any{rootEBS("/dev/xvda", "true")}, "network_interfaces": []any{map[string]any{"associate_public_ip_address": "false"}}})
	group := func(lt map[string]any, unknownKeys ...string) plan.Resource {
		g := res("aws_eks_node_group.n", "aws_eks_node_group", map[string]any{"launch_template": []any{lt}})
		au := map[string]any{}
		for _, k := range unknownKeys {
			au[k] = true
		}
		if len(au) > 0 {
			g.AfterUnknown = map[string]any{"launch_template": []any{au}}
		}
		g.References = map[string][]string{"launch_template": {"aws_launch_template.enc"}}
		return g
	}
	cases := map[string]struct {
		tmpl, group plan.Resource
		want        bool
	}{
		"created_in_plan":        {newTmpl, group(map[string]any{}, "id", "version"), true},
		"existing_exact":         {oldTmpl, group(map[string]any{"id": "lt-0abc", "version": "3"}), true},
		"literal_id_decoy":       {newTmpl, group(map[string]any{"id": "lt-0legacyplain"}, "version"), false},
		"existing_other_id":      {oldTmpl, group(map[string]any{"id": "lt-0legacyplain", "version": "3"}), false},
		"existing_old_version":   {oldTmpl, group(map[string]any{"id": "lt-0abc", "version": "1"}), false},
		"new_tmpl_known_version": {newTmpl, group(map[string]any{"version": "1"}, "id"), false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r := nodeGroupOf(t, c.tmpl, c.group)
			if got := isTrue(r.Encrypted); got != c.want {
				t.Errorf("encrypted %v, want %v (%+v)", got, c.want, r)
			}
		})
	}
}

// TestIaCLaunchTemplateCoverage proves the two medium findings of the same
// review: a launch template is encrypted only when a mapping of a root
// device name is encrypted (and every mapping is); without an interface the
// public address depends on the subnet, read public.
func TestIaCLaunchTemplateCoverage(t *testing.T) {
	nic := []any{map[string]any{"associate_public_ip_address": "false"}}
	if r := one(t, res("aws_launch_template.t", "aws_launch_template", map[string]any{"block_device_mappings": []any{rootEBS("/dev/sdz", "true")}, "network_interfaces": nic})); r.Encrypted == nil || *r.Encrypted {
		t.Errorf("data volume only, root of the image undeclared: %+v, want not encrypted", r)
	}
	for _, dev := range []string{"/dev/xvda", "/dev/sda1"} {
		if r := one(t, res("aws_launch_template.t", "aws_launch_template", map[string]any{"block_device_mappings": []any{rootEBS(dev, "true"), rootEBS("/dev/sdz", "true")}, "network_interfaces": nic})); !isTrue(r.Encrypted) {
			t.Errorf("root %s and data encrypted: %+v, want encrypted", dev, r)
		}
	}
	if r := one(t, res("aws_launch_template.t", "aws_launch_template", map[string]any{"block_device_mappings": []any{rootEBS("/dev/xvda", "true")}})); !isTrue(r.PublicIP) {
		t.Errorf("template without interface: %+v, want public (subnet decides)", r)
	}
}
