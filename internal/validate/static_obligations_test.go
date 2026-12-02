package validate

import "testing"

// TestStaticGateDynamicRuleLists proves the static side of obligation (jd):
// a dynamic block never appears in the configuration of the plan, so a rule
// list written as a dynamic block would read as computed (empty); the gate
// refuses it for the rule lists the iac pack reads.
func TestStaticGateDynamicRuleLists(t *testing.T) {
	dyn := func(typ, block string) map[string]string {
		return map[string]string{"infra/x.tf": "resource \"" + typ + "\" \"r\" {\n  name = \"r\"\n  dynamic \"" + block + "\" {\n    for_each = var.items\n    content {\n      from_port = 1\n    }\n  }\n}\n"}
	}
	for name, extra := range map[string]map[string]string{
		"iam_inline_policy": dyn("aws_iam_role", "inline_policy"),
		"sg_ingress":        dyn("aws_security_group", "ingress"),
		"sg_egress":         dyn("aws_security_group", "egress"),
		"nsg_security_rule": dyn("azurerm_network_security_group", "security_rule"),
	} {
		t.Run(name, func(t *testing.T) {
			if _, findings := Judge(bundleFS(with(goodBundle(), extra)), ModeBundle); len(find(findings, CodeStaticBlock)) == 0 {
				t.Errorf("findings %+v, want STATIC_BLOCK for a dynamic rule list", findings)
			}
		})
	}
	t.Run("other_dynamic_admitted", func(t *testing.T) {
		if _, findings := Judge(bundleFS(with(goodBundle(), dyn("aws_launch_template", "block_device_mappings"))), ModeBundle); len(find(findings, CodeStaticBlock)) != 0 {
			t.Errorf("findings %+v, want a dynamic block outside the rule lists admitted", findings)
		}
	})
}

// TestStaticGateHelmProviderV3 proves obligation (jj): in the helm provider
// 3.x, kubernetes is an attribute whose object has keys in a closed list
// (host, cluster_ca_certificate); the block form, a kubeconfig of the host
// or any other key is refused.
func TestStaticGateHelmProviderV3(t *testing.T) {
	provider := func(body string) map[string]string {
		return map[string]string{"infra/helm.tf": "provider \"helm\" {\n" + body + "}\n"}
	}
	refused := map[string]map[string]string{
		"block_form":  provider("  kubernetes {\n    host = var.host\n  }\n"),
		"config_path": provider("  kubernetes = {\n    config_path = \"~/.kube/config\"\n  }\n"),
		"token":       provider("  kubernetes = {\n    host  = var.host\n    token = var.token\n  }\n"),
		"exec":        provider("  kubernetes = {\n    host = var.host\n    exec = {\n      command = \"aws\"\n    }\n  }\n"),
		"not_object":  provider("  kubernetes = var.k8s\n"),
		"other_attr":  provider("  kubernetes = {\n    host = var.host\n  }\n  registries = []\n"),
	}
	for name, extra := range refused {
		t.Run(name, func(t *testing.T) {
			if _, findings := Judge(bundleFS(with(goodBundle(), extra)), ModeBundle); len(find(findings, CodeStaticAttribute)) == 0 {
				t.Errorf("findings %+v, want STATIC_ATTRIBUTE", findings)
			}
		})
	}
	t.Run("admitted", func(t *testing.T) {
		extra := provider("  kubernetes = {\n    host                   = var.host\n    cluster_ca_certificate = var.ca\n  }\n")
		if _, findings := Judge(bundleFS(with(goodBundle(), extra)), ModeBundle); len(findings) != 0 {
			t.Errorf("findings %+v, want the 3.x attribute form admitted", findings)
		}
	})
}
