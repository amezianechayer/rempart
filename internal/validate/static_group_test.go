package validate

import "testing"

// TestStaticGateRuleGroupForm proves the fix of the high finding of the third
// pass of the review of M3-T03b: the attribute that attaches a firewall rule
// to its group is a bare reference to a group of the right type, a variable
// or a literal; any other form (conditional, local, data source, index,
// function) could aim the applied value at another group than the one the
// pack reads.
func TestStaticGateRuleGroupForm(t *testing.T) {
	rule := func(typ, attr, expr string) map[string]string {
		return map[string]string{"infra/x.tf": "resource \"" + typ + "\" \"r\" {\n  " + attr + " = " + expr + "\n}\n"}
	}
	refused := map[string]map[string]string{
		"conditional_local": rule("aws_vpc_security_group_ingress_rule", "security_group_id", `aws_security_group.lb.id != "" ? local.db_sg : ""`),
		"data_decoy":        rule("aws_vpc_security_group_ingress_rule", "security_group_id", `data.aws_iam_policy_document.d.json != "" ? local.sg : ""`),
		"local":             rule("aws_security_group_rule", "security_group_id", `local.sg`),
		"wrong_type":        rule("aws_security_group_rule", "security_group_id", `aws_vpc.v.id`),
		"wrong_attribute":   rule("aws_vpc_security_group_ingress_rule", "security_group_id", `aws_security_group.lb.arn`),
		"index":             rule("aws_vpc_security_group_ingress_rule", "security_group_id", `aws_security_group.lb[0].id`),
		"function":          rule("aws_vpc_security_group_ingress_rule", "security_group_id", `lower(aws_security_group.lb.id)`),
		"template":          rule("aws_vpc_security_group_ingress_rule", "security_group_id", `"${aws_security_group.lb.id}"`),
		"azure_conditional": rule("azurerm_network_security_rule", "network_security_group_name", `azurerm_network_security_group.n.name != "" ? local.n : ""`),
		"azure_wrong_attr":  rule("azurerm_network_security_rule", "network_security_group_name", `azurerm_network_security_group.n.id`),
	}
	for name, extra := range refused {
		t.Run(name, func(t *testing.T) {
			if _, findings := Judge(bundleFS(with(goodBundle(), extra)), ModeBundle); len(find(findings, CodeStaticAttribute)) == 0 {
				t.Errorf("findings %+v, want STATIC_ATTRIBUTE for the attachment of a rule", findings)
			}
		})
	}
	admitted := map[string]map[string]string{
		"bare_aws":      rule("aws_vpc_security_group_ingress_rule", "security_group_id", `aws_security_group.lb.id`),
		"bare_aws_rule": rule("aws_security_group_rule", "security_group_id", `aws_security_group.lb.id`),
		"variable":      rule("aws_vpc_security_group_ingress_rule", "security_group_id", `var.sg_id`),
		"literal":       rule("aws_vpc_security_group_ingress_rule", "security_group_id", `"sg-0123456789abcdef0"`),
		"bare_azure":    rule("azurerm_network_security_rule", "network_security_group_name", `azurerm_network_security_group.n.name`),
	}
	for name, extra := range admitted {
		t.Run(name, func(t *testing.T) {
			if _, findings := Judge(bundleFS(with(goodBundle(), extra)), ModeBundle); len(find(findings, CodeStaticAttribute)) != 0 {
				t.Errorf("findings %+v, want the attachment admitted", findings)
			}
		})
	}
}
