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

// TestStaticGateNodeGroupLaunchTemplate proves the static side of the fix of
// the high finding of the review of (jd) (jf) (jj): the launch_template block
// of an aws_eks_node_group is a bare id and latest_version of one launch
// template of the configuration, so the template the pack reads is the
// template the nodes run.
func TestStaticGateNodeGroupLaunchTemplate(t *testing.T) {
	group := func(body string) map[string]string {
		return map[string]string{"infra/x.tf": "resource \"aws_eks_node_group\" \"n\" {\n  launch_template {\n" + body + "  }\n}\n"}
	}
	refused := map[string]map[string]string{
		"literal_id":       group("    id      = \"lt-0legacyplain\"\n    version = aws_launch_template.enc.latest_version\n"),
		"conditional_id":   group("    id      = var.legacy ? var.legacy_id : aws_launch_template.enc.id\n    version = aws_launch_template.enc.latest_version\n"),
		"default_version":  group("    id      = aws_launch_template.enc.id\n    version = aws_launch_template.enc.default_version\n"),
		"literal_version":  group("    id      = aws_launch_template.enc.id\n    version = \"1\"\n"),
		"other_template":   group("    id      = aws_launch_template.enc.id\n    version = aws_launch_template.other.latest_version\n"),
		"by_name":          group("    name    = \"legacy\"\n    version = aws_launch_template.enc.latest_version\n"),
		"missing_version":  group("    id = aws_launch_template.enc.id\n"),
		"wrong_type":       group("    id      = aws_instance.i.id\n    version = aws_instance.i.latest_version\n"),
		"dynamic_template": {"infra/x.tf": "resource \"aws_eks_node_group\" \"n\" {\n  dynamic \"launch_template\" {\n    for_each = var.lt\n    content {\n      id = aws_launch_template.enc.id\n    }\n  }\n}\n"},
	}
	for name, extra := range refused {
		t.Run(name, func(t *testing.T) {
			_, findings := Judge(bundleFS(with(goodBundle(), extra)), ModeBundle)
			if len(find(findings, CodeStaticAttribute))+len(find(findings, CodeStaticBlock)) == 0 {
				t.Errorf("findings %+v, want the launch_template form refused", findings)
			}
		})
	}
	t.Run("admitted", func(t *testing.T) {
		extra := group("    id      = aws_launch_template.enc.id\n    version = aws_launch_template.enc.latest_version\n")
		if _, findings := Judge(bundleFS(with(goodBundle(), extra)), ModeBundle); len(findings) != 0 {
			t.Errorf("findings %+v, want the bare form admitted", findings)
		}
	})
}

// TestStaticGateConfiguredReferences proves the change of approach of the
// second pass of the review of M3P P2b (T230, T234, T235): an attribute the
// formal model may read from the configuration holds a literal or a bare
// reference, never an expression that transforms the reference, so a value
// unknown at plan time read from the configuration is the value of the
// resource named.
func TestStaticGateConfiguredReferences(t *testing.T) {
	res := func(typ, body string) map[string]string {
		return map[string]string{"infra/x.tf": "resource \"" + typ + "\" \"x\" {\n" + body + "}\n"}
	}
	refused := map[string]map[string]string{
		"replace_role":       res("aws_iam_role_policy", "  role = replace(aws_iam_role.other.name, aws_iam_role.other.name, \"actor\")\n"),
		"replace_policy_arn": res("aws_iam_role_policy_attachment", "  role       = aws_iam_role.r.name\n  policy_arn = replace(aws_iam_policy.h.arn, aws_iam_policy.h.arn, \"arn:aws:iam::aws:policy/AdministratorAccess\")\n"),
		"interpolated_user":  res("aws_iam_user_policy", "  user = \"${aws_iam_user.u.name}-x\"\n"),
		"managed_element":    res("aws_iam_role", "  managed_policy_arns = [aws_iam_policy.keep.arn, replace(aws_iam_policy.d.arn, \"d\", \"x\")]\n"),
		"managed_call":       res("aws_iam_role", "  managed_policy_arns = concat([aws_iam_policy.a.arn], [aws_iam_policy.b.arn])\n"),
		"conditional_vpc":    res("aws_subnet", "  vpc_id = var.legacy ? aws_vpc.a.id : aws_vpc.b.id\n"),
		"format_subnet":      res("aws_instance", "  subnet_id = format(\"%s\", aws_subnet.p.id)\n"),
		"for_groups":         res("aws_instance", "  vpc_security_group_ids = [for g in aws_security_group.all : g.id]\n"),
		"source_group":       res("aws_vpc_security_group_ingress_rule", "  referenced_security_group_id = lower(aws_security_group.s.id)\n"),
		// Third pass (T238): a splat, whatever follows it.
		"splat_tags":       res("aws_db_instance", "  vpc_security_group_ids = aws_security_group.decoy[*].tags.real\n"),
		"splat_index":      res("aws_db_instance", "  vpc_security_group_ids = aws_security_group.decoy[*].tags[\"k\"]\n"),
		"legacy_splat":     res("aws_iam_role", "  managed_policy_arns = aws_iam_policy.decoy.*.tags.real\n"),
		"splat_identifier": res("aws_db_subnet_group", "  subnet_ids = aws_subnet.p[*].id\n"),
		// Fourth pass (T240): a literal beside a reference leaves no trace in
		// the references of the plan, the model would read the reference only.
		"mixed_managed": res("aws_iam_role", "  managed_policy_arns = [\"arn:aws:iam::aws:policy/AdministratorAccess\", aws_iam_policy.d.arn]\n"),
		"mixed_groups":  res("aws_db_instance", "  vpc_security_group_ids = [\"sg-0open\", aws_security_group.a.id]\n"),
	}
	for name, extra := range refused {
		t.Run(name, func(t *testing.T) {
			_, findings := Judge(bundleFS(with(goodBundle(), extra)), ModeBundle)
			if len(find(findings, CodeStaticAttribute)) == 0 {
				t.Errorf("findings %+v, want the transformed reference refused", findings)
			}
		})
	}
	admitted := map[string]map[string]string{
		"bare_role":      res("aws_iam_role_policy", "  role = aws_iam_role.r.name\n"),
		"wrapped_role":   res("aws_iam_role_policy", "  role = \"${aws_iam_role.r.name}\"\n"),
		"literal_arn":    res("aws_iam_role_policy_attachment", "  role       = \"actor\"\n  policy_arn = \"arn:aws:iam::aws:policy/ReadOnlyAccess\"\n"),
		"managed_list":   res("aws_iam_role", "  managed_policy_arns = [aws_iam_policy.a.arn, aws_iam_policy.b.arn]\n"),
		"literal_list":   res("aws_iam_role", "  managed_policy_arns = [\"arn:aws:iam::aws:policy/ReadOnlyAccess\"]\n"),
		"variable":       res("aws_subnet", "  vpc_id = var.vpc_id\n"),
		"subnet_list":    res("aws_db_subnet_group", "  subnet_ids = [aws_subnet.a.id, aws_subnet.b.id]\n"),
		"indexed_subnet": res("aws_instance", "  subnet_id = aws_subnet.p[0].id\n"),
	}
	for name, extra := range admitted {
		t.Run("admitted_"+name, func(t *testing.T) {
			if _, findings := Judge(bundleFS(with(goodBundle(), extra)), ModeBundle); len(findings) != 0 {
				t.Errorf("findings %+v, want the bare form admitted", findings)
			}
		})
	}
}
