package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/amezianechayer/rempart/internal/plan"
)

// Input of the iac pack (ADR 0014 D9, decision 2 of docs/plans/M3-T03b):
// typed facts per resource of a plan, never the plan itself, never free text.

// ErrIaCInput is a plan or a context NewIaCInput cannot turn into facts.
// Fixed reasons: never a value of the plan.
var ErrIaCInput = errors.New("policy: invalid iac input")

func iacErr(reason string) error { return fmt.Errorf("%w: %s", ErrIaCInput, reason) }

// IaCContext are the facts of the graph the plan does not carry: the
// security groups of an exposed load balancer, the sources admitted to the
// API of a cluster, the required tag keys.
type IaCContext struct {
	ExposedLBSecurityGroups []string `json:"exposed_lb_security_groups"`
	APISources              []string `json:"api_sources"`
	RequiredTags            []string `json:"required_tags"`
}

// IaCInput is the whole input of the iac pack, serialized to
// schemas/policy/iac-input-v1.json.
type IaCInput struct {
	Version   string        `json:"version"`
	Context   IaCContext    `json:"context"`
	Resources []IaCResource `json:"resources"`
}

// IngressRule is one inbound rule: sources as CIDR, a port range, a protocol
// (tcp, udp, icmp, all).
type IngressRule struct {
	CIDRs    []string `json:"cidrs"`
	FromPort int      `json:"from_port"`
	ToPort   int      `json:"to_port"`
	Protocol string   `json:"protocol"`
	// Internet is computed in Go (review of M3-T03b): a public source as
	// wide as the threshold or wider, or public sources of one group whose
	// union covers the whole Internet.
	Internet bool `json:"internet"`
}

// IaCResource are the facts of one resource. A fact absent from the plan, or
// unknown at plan time, takes its least safe value.
type IaCResource struct {
	Address               string              `json:"address"`
	Type                  string              `json:"type"`
	Kind                  string              `json:"kind"`
	Cloud                 string              `json:"cloud"`
	Refs                  map[string][]string `json:"refs"`
	Taggable              bool                `json:"taggable"`
	TagKeys               []string            `json:"tag_keys"`
	Ingress               []IngressRule       `json:"ingress"`
	PublicEndpoint        *bool               `json:"public_endpoint,omitempty"`
	PublicCIDRs           []string            `json:"public_cidrs,omitempty"`
	AuditLog              *bool               `json:"audit_log,omitempty"`
	LocalAccountsDisabled *bool               `json:"local_accounts_disabled,omitempty"`
	Encrypted             *bool               `json:"encrypted,omitempty"`
	KeyRotation           *bool               `json:"key_rotation,omitempty"`
	PublicIP              *bool               `json:"public_ip,omitempty"`
	AllowAnyAction        *bool               `json:"allow_any_action,omitempty"`
	AllowAnyResource      *bool               `json:"allow_any_resource,omitempty"`
}

var (
	addressRe = regexp.MustCompile(`^[A-Za-z0-9_.\[\]"-]{1,512}$`)
	tagKeyRe  = regexp.MustCompile(`^[A-Za-z0-9_.:/=+@-]{1,128}$`)
	attrRe    = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	anyIPv4   = "0.0.0.0/0"
	anyIPv6   = "::/0"
)

// extractor turns the facts of one type.
type extractor struct {
	kind, cloud string
	taggable    bool
	facts       func(r plan.Resource, out *IaCResource)
}

func b(v bool) *bool { return &v }

// extractors is the closed list of the types of the modules of M3 (ADR 0014
// D9): a type outside it refuses the plan.
var extractors = map[string]extractor{
	// AWS network
	"aws_vpc":                             {kind: "network", cloud: "aws", taggable: true},
	"aws_subnet":                          {kind: "subnet", cloud: "aws", taggable: true},
	"aws_internet_gateway":                {kind: "gateway", cloud: "aws", taggable: true},
	"aws_nat_gateway":                     {kind: "gateway", cloud: "aws", taggable: true},
	"aws_route_table":                     {kind: "route_table", cloud: "aws", taggable: true},
	"aws_route_table_association":         {kind: "assoc", cloud: "aws"},
	"aws_route":                           {kind: "route", cloud: "aws"},
	"aws_eip":                             {kind: "public_ip", cloud: "aws", taggable: true, facts: func(_ plan.Resource, o *IaCResource) { o.PublicIP = b(true) }},
	"aws_security_group":                  {kind: "firewall", cloud: "aws", taggable: true, facts: awsSecurityGroup},
	"aws_vpc_security_group_ingress_rule": {kind: "firewall_rule", cloud: "aws", taggable: true, facts: awsIngressRule},
	"aws_vpc_security_group_egress_rule":  {kind: "firewall_rule", cloud: "aws", taggable: true},
	"aws_security_group_rule":             {kind: "firewall_rule", cloud: "aws", facts: awsSecurityGroupRule},
	"aws_flow_log":                        {kind: "flow_log", cloud: "aws", taggable: true},
	"aws_vpn_gateway":                     {kind: "vpn", cloud: "aws", taggable: true},
	"aws_customer_gateway":                {kind: "vpn", cloud: "aws", taggable: true},
	"aws_vpn_connection":                  {kind: "vpn", cloud: "aws", taggable: true},
	"aws_vpn_gateway_route_propagation":   {kind: "vpn", cloud: "aws"},
	"aws_lb":                              {kind: "lb", cloud: "aws", taggable: true},
	"aws_lb_listener":                     {kind: "lb_listener", cloud: "aws", taggable: true},
	"aws_lb_target_group":                 {kind: "lb_target", cloud: "aws", taggable: true},
	"aws_lb_target_group_attachment":      {kind: "assoc", cloud: "aws"},
	// AWS keys, logs, identities, compute
	"aws_kms_key":                       {kind: "key", cloud: "aws", taggable: true, facts: func(r plan.Resource, o *IaCResource) { o.KeyRotation = b(boolAt(r, "enable_key_rotation") == yes) }},
	"aws_kms_alias":                     {kind: "key_alias", cloud: "aws"},
	"aws_cloudwatch_log_group":          {kind: "log_group", cloud: "aws", taggable: true},
	"aws_iam_role":                      {kind: "iam_role", cloud: "aws", taggable: true, facts: awsIAMRole},
	"aws_iam_policy":                    {kind: "iam_policy", cloud: "aws", taggable: true, facts: awsIAMPolicy},
	"aws_iam_role_policy":               {kind: "iam_policy", cloud: "aws", facts: awsIAMPolicy},
	"aws_iam_role_policy_attachment":    {kind: "iam_attachment", cloud: "aws", facts: awsAttachment},
	"aws_iam_instance_profile":          {kind: "iam_role", cloud: "aws", taggable: true},
	"aws_iam_openid_connect_provider":   {kind: "iam_provider", cloud: "aws", taggable: true},
	"aws_iam_user":                      {kind: "iam_user", cloud: "aws", taggable: true},
	"aws_eks_cluster":                   {kind: "cluster", cloud: "aws", taggable: true, facts: awsEKS},
	"aws_eks_node_group":                {kind: "node_pool", cloud: "aws", taggable: true, facts: awsNodeGroup},
	"aws_eks_addon":                     {kind: "cluster_addon", cloud: "aws", taggable: true},
	"aws_eks_access_entry":              {kind: "cluster_access", cloud: "aws", taggable: true},
	"aws_eks_access_policy_association": {kind: "cluster_access", cloud: "aws"},
	"aws_instance":                      {kind: "vm", cloud: "aws", taggable: true, facts: awsInstance},
	"aws_ebs_volume":                    {kind: "disk", cloud: "aws", taggable: true, facts: func(r plan.Resource, o *IaCResource) { o.Encrypted = b(boolAt(r, "encrypted") == yes) }},
	"aws_launch_template":               {kind: "vm_template", cloud: "aws", taggable: true, facts: awsLaunchTemplate},
	// Azure
	"azurerm_resource_group":                            {kind: "group", cloud: "azure", taggable: true},
	"azurerm_virtual_network":                           {kind: "network", cloud: "azure", taggable: true},
	"azurerm_subnet":                                    {kind: "subnet", cloud: "azure"},
	"azurerm_network_security_group":                    {kind: "firewall", cloud: "azure", taggable: true, facts: azureNSG},
	"azurerm_network_security_rule":                     {kind: "firewall_rule", cloud: "azure", facts: azureNSGRule},
	"azurerm_subnet_network_security_group_association": {kind: "assoc", cloud: "azure"},
	"azurerm_network_watcher":                           {kind: "flow_log_host", cloud: "azure", taggable: true},
	"azurerm_network_watcher_flow_log":                  {kind: "flow_log", cloud: "azure", taggable: true},
	"azurerm_public_ip":                                 {kind: "public_ip", cloud: "azure", taggable: true, facts: func(_ plan.Resource, o *IaCResource) { o.PublicIP = b(true) }},
	"azurerm_network_interface":                         {kind: "nic", cloud: "azure", taggable: true, facts: azureNIC},
	"azurerm_linux_virtual_machine":                     {kind: "vm", cloud: "azure", taggable: true, facts: func(_ plan.Resource, o *IaCResource) { o.Encrypted = b(true); o.PublicIP = b(false) }},
	"azurerm_managed_disk":                              {kind: "disk", cloud: "azure", taggable: true, facts: func(_ plan.Resource, o *IaCResource) { o.Encrypted = b(true) }},
	"azurerm_kubernetes_cluster":                        {kind: "cluster", cloud: "azure", taggable: true, facts: azureAKS},
	"azurerm_kubernetes_cluster_node_pool":              {kind: "node_pool", cloud: "azure", taggable: true, facts: azureNodePool},
	"azurerm_key_vault":                                 {kind: "key_vault", cloud: "azure", taggable: true},
	"azurerm_key_vault_key":                             {kind: "key", cloud: "azure", taggable: true, facts: func(r plan.Resource, o *IaCResource) { o.KeyRotation = b(len(listAt(r, "rotation_policy")) > 0) }},
	"azurerm_log_analytics_workspace":                   {kind: "log_group", cloud: "azure", taggable: true},
	"azurerm_monitor_diagnostic_setting":                {kind: "diagnostic", cloud: "azure", facts: azureDiagnostic},
	"azurerm_user_assigned_identity":                    {kind: "iam_role", cloud: "azure", taggable: true},
	"azurerm_role_assignment":                           {kind: "iam_attachment", cloud: "azure", facts: azureRoleAssignment},
	"azurerm_virtual_network_gateway":                   {kind: "vpn", cloud: "azure", taggable: true},
	"azurerm_local_network_gateway":                     {kind: "vpn", cloud: "azure", taggable: true},
	"azurerm_virtual_network_gateway_connection":        {kind: "vpn", cloud: "azure", taggable: true},
	// Kubernetes, through helm
	"helm_release": {kind: "release", cloud: "kubernetes"},
}

// IaCKinds is the closed list of the kinds of the extractors, sorted.
func IaCKinds() []string {
	set := map[string]bool{}
	for _, e := range extractors {
		set[e.kind] = true
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// NewIaCInput turns a decoded plan and its context into the input of the
// iac pack. Resources of mode data and deposed objects are skipped (they
// create nothing); every other resource needs an extractor.
func NewIaCInput(p plan.Plan, c IaCContext) (IaCInput, error) {
	ctx, err := checkIaCContext(c)
	if err != nil {
		return IaCInput{}, err
	}
	in := IaCInput{Version: "1", Context: ctx, Resources: []IaCResource{}}
	for _, r := range p.Resources {
		if r.Mode != plan.ModeManaged || r.Deposed != "" || slices.Equal(r.Actions, []plan.Action{plan.ActionDelete}) {
			continue
		}
		e, ok := extractors[r.Type]
		if !ok {
			return IaCInput{}, iacErr("resource type without extractor")
		}
		if !addressRe.MatchString(r.Address) {
			return IaCInput{}, iacErr("resource address")
		}
		out := IaCResource{Address: r.Address, Type: r.Type, Kind: e.kind, Cloud: e.cloud, Taggable: e.taggable, Refs: map[string][]string{}, TagKeys: []string{}, Ingress: []IngressRule{}}
		for attr, refs := range r.References {
			if !attrRe.MatchString(attr) {
				continue
			}
			var keep []string
			for _, a := range refs {
				if addressRe.MatchString(a) {
					keep = append(keep, a)
				}
			}
			if len(keep) > 0 {
				out.Refs[attr] = keep
			}
		}
		if e.taggable {
			out.TagKeys = tagKeys(r)
		}
		if e.facts != nil {
			e.facts(r, &out)
		}
		for i := range out.Ingress {
			slices.Sort(out.Ingress[i].CIDRs)
			out.Ingress[i].CIDRs = slices.Compact(out.Ingress[i].CIDRs)
		}
		in.Resources = append(in.Resources, out)
	}
	unknownARN := map[string]bool{}
	for _, r := range p.Resources {
		if r.Type == "aws_iam_role_policy_attachment" && unknownAt(r, "policy_arn") {
			unknownARN[r.Address] = true
		}
	}
	inheritAttachedPolicies(in.Resources, unknownARN)
	inheritNodeGroupEncryption(in.Resources, p.Resources)
	markInternet(in.Resources)
	return in, nil
}

func checkIaCContext(c IaCContext) (IaCContext, error) {
	out := IaCContext{ExposedLBSecurityGroups: []string{}, APISources: []string{}, RequiredTags: []string{}}
	for _, a := range c.ExposedLBSecurityGroups {
		if !addressRe.MatchString(a) {
			return IaCContext{}, iacErr("context address")
		}
		out.ExposedLBSecurityGroups = append(out.ExposedLBSecurityGroups, a)
	}
	for _, s := range c.APISources {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return IaCContext{}, iacErr("context CIDR")
		}
		out.APISources = append(out.APISources, p.Masked().String())
	}
	for _, k := range c.RequiredTags {
		if !tagKeyRe.MatchString(k) {
			return IaCContext{}, iacErr("context tag key")
		}
		out.RequiredTags = append(out.RequiredTags, k)
	}
	for _, l := range [][]string{out.ExposedLBSecurityGroups, out.APISources, out.RequiredTags} {
		slices.Sort(l)
	}
	out.ExposedLBSecurityGroups = slices.Compact(out.ExposedLBSecurityGroups)
	out.APISources = slices.Compact(out.APISources)
	out.RequiredTags = slices.Compact(out.RequiredTags)
	return out, nil
}

// tri is a value of the plan: known true, known false, or absent or unknown.
type tri int

const (
	unknown tri = iota
	yes
	no
)

// unknownAt reports whether any part of the attribute is unknown at plan
// time (after_unknown mirrors the value: a true leaf is unknown).
func unknownAt(r plan.Resource, attr string) bool {
	return unknownPath(r.AfterUnknown, attr)
}

// writtenUnknown is unknownAt for a rule list the provider also computes
// from separate resources (obligation (jd)): unknown and not written by the
// configuration, it is that computed value, empty here (the separate
// resources are judged on their own); written, or with an unknown
// configuration, the least safe reading.
func writtenUnknown(r plan.Resource, attr string) bool {
	return unknownAt(r, attr) && (r.Configured == nil || slices.Contains(r.Configured, attr))
}

// unknownPath follows path in an after_unknown tree, through every element
// of a list, and reports whether a true leaf lies at or under it.
func unknownPath(v any, path ...string) bool {
	switch x := v.(type) {
	case bool:
		return x
	case []any:
		return slices.ContainsFunc(x, func(e any) bool { return unknownPath(e, path...) })
	case map[string]any:
		if len(path) == 0 {
			for _, e := range x {
				if unknownPath(e) {
					return true
				}
			}
			return false
		}
		return unknownPath(x[path[0]], path[1:]...)
	}
	return false
}

func boolAt(r plan.Resource, attr string) tri {
	if unknownAt(r, attr) {
		return unknown
	}
	switch r.After[attr] {
	case true:
		return yes
	case false:
		return no
	}
	return unknown
}

func boolIn(m map[string]any, attr string) tri {
	switch m[attr] {
	case true:
		return yes
	case false:
		return no
	}
	return unknown
}

func listAt(r plan.Resource, attr string) []any {
	l, _ := r.After[attr].([]any)
	return l
}

func firstObject(r plan.Resource, attr string) map[string]any {
	l := listAt(r, attr)
	if len(l) == 0 {
		return nil
	}
	m, _ := l[0].(map[string]any)
	return m
}

func stringsIn(v any) []string {
	var out []string
	switch x := v.(type) {
	case []any:
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
	case string:
		out = append(out, x)
	}
	return out
}

func intIn(m map[string]any, attr string) (int, bool) {
	switch x := m[attr].(type) {
	case json.Number:
		n, err := strconv.Atoi(x.String())
		return n, err == nil
	case float64:
		return int(x), x == float64(int(x))
	}
	return 0, false
}

// tagKeys are the keys of tags_all (default tags included) or of tags; keys
// outside the grammar are dropped, values never read.
func tagKeys(r plan.Resource) []string {
	tags, ok := r.After["tags_all"].(map[string]any)
	if !ok || unknownAt(r, "tags_all") {
		tags, _ = r.After["tags"].(map[string]any)
	}
	keys := []string{}
	for k := range tags {
		if tagKeyRe.MatchString(k) {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	return keys
}

// cidrs canonicalizes CIDR sources; a source outside the grammar becomes
// the whole Internet (least safe).
func cidrs(raw []string) []string {
	out := []string{}
	for _, s := range raw {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked().String())
			continue
		}
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()).String())
			continue
		}
		out = append(out, anyIPv4)
	}
	return out
}

func protocolOf(p string) string {
	switch strings.ToLower(p) {
	case "tcp", "6":
		return "tcp"
	case "udp", "17":
		return "udp"
	case "icmp", "1", "icmpv6", "58":
		return "icmp"
	}
	return "all"
}

// portRange reads from_port and to_port; absent or unknown is every port.
func portRange(m map[string]any, from, to string) (int, int) {
	f, okF := intIn(m, from)
	t, okT := intIn(m, to)
	if !okF || !okT || f < 0 || t > 65535 || f > t {
		return 0, 65535
	}
	if f == 0 && t == 0 {
		return 0, 65535 // protocol -1 or all ports
	}
	return f, t
}

func awsSecurityGroup(r plan.Resource, o *IaCResource) {
	if writtenUnknown(r, "ingress") {
		o.Ingress = []IngressRule{{CIDRs: []string{anyIPv4}, FromPort: 0, ToPort: 65535, Protocol: "all"}}
		return
	}
	for _, x := range listAt(r, "ingress") {
		m, _ := x.(map[string]any)
		src := append(stringsIn(m["cidr_blocks"]), stringsIn(m["ipv6_cidr_blocks"])...)
		if len(src) == 0 {
			continue // security groups or prefix lists only: no Internet source
		}
		f, t := portRange(m, "from_port", "to_port")
		proto, _ := m["protocol"].(string)
		o.Ingress = append(o.Ingress, IngressRule{CIDRs: cidrs(src), FromPort: f, ToPort: t, Protocol: protocolOf(proto)})
	}
}

func awsIngressRule(r plan.Resource, o *IaCResource) {
	m := r.After
	var src []string
	for _, attr := range []string{"cidr_ipv4", "cidr_ipv6"} {
		if unknownAt(r, attr) {
			src = append(src, map[string]string{"cidr_ipv4": anyIPv4, "cidr_ipv6": anyIPv6}[attr])
		} else if s, ok := m[attr].(string); ok && s != "" {
			src = append(src, s)
		}
	}
	if len(src) == 0 {
		return
	}
	f, t := portRange(m, "from_port", "to_port")
	proto, _ := m["ip_protocol"].(string)
	o.Ingress = append(o.Ingress, IngressRule{CIDRs: cidrs(src), FromPort: f, ToPort: t, Protocol: protocolOf(proto)})
}

func awsSecurityGroupRule(r plan.Resource, o *IaCResource) {
	// Only a known egress drops the rule: an unknown type is an ingress
	// (review of M3-T03b, least safe).
	if typ, _ := r.After["type"].(string); typ == "egress" && !unknownAt(r, "type") {
		return
	}
	src := append(stringsIn(r.After["cidr_blocks"]), stringsIn(r.After["ipv6_cidr_blocks"])...)
	if unknownAt(r, "cidr_blocks") {
		src = append(src, anyIPv4)
	}
	if unknownAt(r, "ipv6_cidr_blocks") {
		src = append(src, anyIPv6)
	}
	if len(src) == 0 {
		return
	}
	f, t := portRange(r.After, "from_port", "to_port")
	proto, _ := r.After["protocol"].(string)
	o.Ingress = append(o.Ingress, IngressRule{CIDRs: cidrs(src), FromPort: f, ToPort: t, Protocol: protocolOf(proto)})
}

func awsEKS(r plan.Resource, o *IaCResource) {
	vpc := firstObject(r, "vpc_config")
	public := unknownPath(r.AfterUnknown, "vpc_config", "endpoint_public_access") || vpc == nil || boolIn(vpc, "endpoint_public_access") != no
	o.PublicEndpoint = b(public)
	if public {
		src := stringsIn(vpc["public_access_cidrs"])
		if unknownPath(r.AfterUnknown, "vpc_config", "public_access_cidrs") || len(src) == 0 {
			src = []string{anyIPv4}
		}
		o.PublicCIDRs = cidrs(src)
	}
	audit := !unknownAt(r, "enabled_cluster_log_types") && slices.Contains(stringsIn(r.After["enabled_cluster_log_types"]), "audit")
	o.AuditLog = b(audit)
}

// stringBool reads a boolean the AWS provider stores as a string in launch
// templates ("true", "false"), or as a boolean.
func stringBool(v any) tri {
	switch v {
	case true, "true":
		return yes
	case false, "false":
		return no
	}
	return unknown
}

// rootDevices are the root device names of the AMIs the modules use (review
// of (jd) (jf) (jj), T195). The root is not yet derived from the image
// actually run (ami_type, image_id): obligation (jp), before M3-T05.
var rootDevices = []string{"/dev/xvda", "/dev/sda1"}

// awsLaunchTemplate (obligation (jf), review of (jd) (jf) (jj)): encrypted
// only when a mapping of a root device name is an EBS volume and every
// mapping is an EBS volume known encrypted; public when there is no
// interface (the subnet decides), or when an interface asks for a public
// address or does not say so.
func awsLaunchTemplate(r plan.Resource, o *IaCResource) {
	maps := listAt(r, "block_device_mappings")
	encrypted := !unknownPath(r.AfterUnknown, "block_device_mappings", "ebs", "encrypted")
	root := false
	for _, x := range maps {
		m, _ := x.(map[string]any)
		dev, _ := m["device_name"].(string)
		if slices.Contains(rootDevices, dev) && !unknownPath(r.AfterUnknown, "block_device_mappings", "device_name") {
			root = true
		}
		ebs, _ := m["ebs"].([]any)
		if len(ebs) == 0 {
			encrypted = false
			continue
		}
		for _, e := range ebs {
			em, _ := e.(map[string]any)
			if stringBool(em["encrypted"]) != yes {
				encrypted = false
			}
		}
	}
	o.Encrypted = b(encrypted && root)
	// Without an interface the public address is the choice of the subnet,
	// which the pack does not read: public (review of (jd) (jf) (jj), T195).
	nics := listAt(r, "network_interfaces")
	public := len(nics) == 0 || unknownPath(r.AfterUnknown, "network_interfaces", "associate_public_ip_address")
	for _, x := range nics {
		m, _ := x.(map[string]any)
		if stringBool(m["associate_public_ip_address"]) != no {
			public = true
		}
	}
	o.PublicIP = b(public)
}

// awsNodeGroup (obligation (jf)): remote access without a source group
// opens SSH to the whole Internet (EKS opens port 22 to 0.0.0.0/0), unknown
// remote access too; encrypted only through an encrypted launch template of
// the plan (inheritNodeGroupEncryption).
func awsNodeGroup(r plan.Resource, o *IaCResource) {
	ssh := []IngressRule{{CIDRs: []string{anyIPv4}, FromPort: 22, ToPort: 22, Protocol: "tcp"}}
	switch ra := firstObject(r, "remote_access"); {
	case unknownAt(r, "remote_access"):
		o.Ingress = ssh
	case ra != nil && len(stringsIn(ra["source_security_group_ids"])) == 0:
		o.Ingress = ssh
	}
	o.Encrypted = b(false)
}

// azureNodePool (obligation (jf)): encrypted with host encryption.
func azureNodePool(r plan.Resource, o *IaCResource) {
	o.Encrypted = b(boolAt(r, "host_encryption_enabled") == yes)
}

// inheritNodeGroupEncryption gives a node group the encryption of the
// launch template of the plan it runs, at its latest version (review of
// (jd) (jf) (jj), T193 and T194): the single reference of launch_template
// designates that template, and the id and version of the group are those of
// the template, both unknown (created by the plan) or both known and equal.
// The static gate fixes the form (id and latest_version of one template).
// This check alone does not suffice: with id and version both unknown it
// cannot tell which template each one comes from, so it relies on the gate
// (T193). Any path to NewIaCInput that skips Judge reopens T193.
func inheritNodeGroupEncryption(rs []IaCResource, ps []plan.Resource) {
	byAddr := map[string]IaCResource{}
	for _, r := range rs {
		byAddr[r.Address] = r
	}
	byPlan := map[string]plan.Resource{}
	for _, r := range ps {
		if r.Deposed == "" {
			byPlan[r.Address] = r
		}
	}
	for i, r := range rs {
		refs := r.Refs["launch_template"]
		if r.Type != "aws_eks_node_group" || len(refs) != 1 {
			continue
		}
		t, ok := byAddr[refs[0]]
		if !ok || t.Type != "aws_launch_template" || t.Encrypted == nil {
			continue
		}
		g, tp := byPlan[r.Address], byPlan[refs[0]]
		lt := firstObject(g, "launch_template")
		if lt == nil {
			continue
		}
		if sameValue(lt["id"], unknownPath(g.AfterUnknown, "launch_template", "id"), tp.After["id"], unknownAt(tp, "id")) &&
			sameValue(lt["version"], unknownPath(g.AfterUnknown, "launch_template", "version"), tp.After["latest_version"], unknownAt(tp, "latest_version")) {
			rs[i].Encrypted = b(*t.Encrypted)
		}
	}
}

// sameValue reports whether two plan values are the same: both unknown, or
// both known, non-empty and equal in their text form (a version is a string
// in a node group and a number in a launch template).
func sameValue(a any, aUnknown bool, c any, cUnknown bool) bool {
	if aUnknown || cUnknown {
		return aUnknown && cUnknown
	}
	if a == nil || c == nil {
		return false
	}
	x, y := fmt.Sprint(a), fmt.Sprint(c)
	return x != "" && x == y
}

func awsInstance(r plan.Resource, o *IaCResource) {
	o.PublicIP = b(boolAt(r, "associate_public_ip_address") != no)
	root := firstObject(r, "root_block_device")
	encrypted := !unknownPath(r.AfterUnknown, "root_block_device", "encrypted") && root != nil && boolIn(root, "encrypted") == yes
	// Every additional volume too (review of M3-T03b).
	if unknownPath(r.AfterUnknown, "ebs_block_device", "encrypted") {
		encrypted = false
	}
	for _, x := range listAt(r, "ebs_block_device") {
		if m, _ := x.(map[string]any); boolIn(m, "encrypted") != yes {
			encrypted = false
		}
	}
	o.Encrypted = b(encrypted)
}

// policyWildcards reduces an IAM policy document to two facts: an Allow on
// any action, an Allow on any resource. A document unknown or unreadable is
// both (least safe).
func policyWildcards(doc string, known bool) (anyAction, anyResource bool) {
	if !known || duplicateKeys(doc) {
		return true, true
	}
	// Exact keys (review of M3-T03b): Go decodes struct fields without case,
	// the last key winning; a map keeps every key as written.
	var d map[string]json.RawMessage
	if json.Unmarshal([]byte(doc), &d) != nil {
		return true, true
	}
	for k := range d {
		if k != "Version" && k != "Id" && k != "Statement" {
			return true, true
		}
	}
	var stmts []map[string]any
	if json.Unmarshal(d["Statement"], &stmts) != nil {
		var one map[string]any
		if json.Unmarshal(d["Statement"], &one) != nil {
			return true, true
		}
		stmts = []map[string]any{one}
	}
	for _, s := range stmts {
		for k := range s {
			if !slices.Contains(statementKeys, k) {
				return true, true
			}
		}
		if s["Effect"] != "Allow" {
			continue
		}
		if _, ok := s["NotAction"]; ok || slices.ContainsFunc(stringsIn(s["Action"]), func(a string) bool { return a == "*" || a == "*:*" }) {
			anyAction = true
		}
		if _, ok := s["NotResource"]; ok || slices.Contains(stringsIn(s["Resource"]), "*") {
			anyResource = true
		}
	}
	return anyAction, anyResource
}

func awsIAMPolicy(r plan.Resource, o *IaCResource) {
	doc, ok := r.After["policy"].(string)
	a, res := policyWildcards(doc, ok && !unknownAt(r, "policy"))
	o.AllowAnyAction, o.AllowAnyResource = b(a), b(res)
}

func awsIAMRole(r plan.Resource, o *IaCResource) {
	anyA, anyR := false, false
	if writtenUnknown(r, "inline_policy") {
		anyA, anyR = true, true
	}
	for _, x := range listAt(r, "inline_policy") {
		m, _ := x.(map[string]any)
		doc, ok := m["policy"].(string)
		a, res := policyWildcards(doc, ok)
		anyA, anyR = anyA || a, anyR || res
	}
	// Managed policies attached by ARN (review of M3-T03b).
	if writtenUnknown(r, "managed_policy_arns") {
		anyA, anyR = true, true
	}
	for _, arn := range stringsIn(r.After["managed_policy_arns"]) {
		if !slices.Contains(safeManagedPolicies, arn) {
			anyA, anyR = true, true
		}
	}
	o.AllowAnyAction, o.AllowAnyResource = b(anyA), b(anyR)
}

// duplicateKeys reports whether a JSON document repeats a key in one of its
// objects, at any level: the pack and the cloud service could read different
// occurrences (second pass of the review of M3-T03b). A document that does
// not decode counts as repeating.
func duplicateKeys(doc string) bool {
	type frame struct {
		obj       bool
		keys      map[string]bool
		expectKey bool
	}
	dec := json.NewDecoder(strings.NewReader(doc))
	var stack []*frame
	valueDone := func() {
		if len(stack) > 0 && stack[len(stack)-1].obj {
			stack[len(stack)-1].expectKey = true
		}
	}
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return len(stack) != 0
		}
		if err != nil {
			return true
		}
		if n := len(stack); n > 0 && stack[n-1].obj && stack[n-1].expectKey {
			if d, ok := tok.(json.Delim); ok && d == '}' {
				stack = stack[:n-1]
				valueDone()
				continue
			}
			k, ok := tok.(string)
			if !ok || stack[n-1].keys[k] {
				return true
			}
			stack[n-1].keys[k], stack[n-1].expectKey = true, false
			continue
		}
		switch tok {
		case json.Delim('{'):
			stack = append(stack, &frame{obj: true, keys: map[string]bool{}, expectKey: true})
			continue
		case json.Delim('['):
			stack = append(stack, &frame{})
			continue
		case json.Delim(']'):
			stack = stack[:len(stack)-1]
		}
		valueDone()
	}
}

// statementKeys are the keys of a statement of an IAM policy document.
var statementKeys = []string{"Sid", "Effect", "Principal", "NotPrincipal", "Action", "NotAction", "Resource", "NotResource", "Condition"}

// safeManagedPolicies is the closed list of the AWS managed policies the
// modules of M3 attach (EKS cluster and nodes, registry read, SSM): any
// other attached policy is the least safe (review of M3-T03b).
var safeManagedPolicies = []string{
	"arn:aws:iam::aws:policy/AmazonEKSClusterPolicy",
	"arn:aws:iam::aws:policy/AmazonEKSVPCResourceController",
	"arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy",
	"arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy",
	"arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly",
	"arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore",
}

// safeAzureRoles is the closed list of the Azure built-in roles the modules
// of M3 assign.
var safeAzureRoles = []string{"AcrPull", "Reader", "Monitoring Metrics Publisher"}

// awsAttachment: an ARN known and in the closed list is safe; a direct
// reference to a policy of the plan takes its facts (inheritAttachedPolicies);
// anything else is the least safe.
func awsAttachment(r plan.Resource, o *IaCResource) {
	arn, ok := r.After["policy_arn"].(string)
	safe := ok && !unknownAt(r, "policy_arn") && slices.Contains(safeManagedPolicies, arn)
	o.AllowAnyAction, o.AllowAnyResource = b(!safe), b(!safe)
}

func azureRoleAssignment(r plan.Resource, o *IaCResource) {
	name, ok := r.After["role_definition_name"].(string)
	safe := ok && !unknownAt(r, "role_definition_name") && slices.Contains(safeAzureRoles, name)
	o.AllowAnyAction, o.AllowAnyResource = b(!safe), b(!safe)
}

// inheritAttachedPolicies gives an attachment whose policy_arn references
// exactly one aws_iam_policy of the plan the facts of that policy.
// Only an ARN unknown at plan time is inherited: a known ARN keeps the
// verdict of the closed list (second pass of the review of M3-T03b).
func inheritAttachedPolicies(rs []IaCResource, unknownARN map[string]bool) {
	byAddr := map[string]IaCResource{}
	for _, r := range rs {
		byAddr[r.Address] = r
	}
	for i, r := range rs {
		refs := r.Refs["policy_arn"]
		if r.Type != "aws_iam_role_policy_attachment" || len(refs) != 1 || !unknownARN[r.Address] {
			continue
		}
		if p, ok := byAddr[refs[0]]; ok && p.Type == "aws_iam_policy" && p.AllowAnyAction != nil && p.AllowAnyResource != nil {
			rs[i].AllowAnyAction, rs[i].AllowAnyResource = b(*p.AllowAnyAction), b(*p.AllowAnyResource)
		}
	}
}

// azurePrefixes maps Azure sources to CIDR: Internet, * and Any are the
// whole Internet; the private service tags are dropped; any other tag is the
// whole Internet (least safe).
func azurePrefixes(raw []string) []string {
	var out []string
	for _, s := range raw {
		switch s {
		case "*", "Internet", "Any", "any":
			out = append(out, anyIPv4)
		case "VirtualNetwork", "AzureLoadBalancer":
		default:
			out = append(out, s)
		}
	}
	return cidrs(out)
}

func azurePorts(m map[string]any) [][2]int {
	ranges := stringsIn(m["destination_port_range"])
	ranges = append(ranges, stringsIn(m["destination_port_ranges"])...)
	if len(ranges) == 0 {
		return [][2]int{{0, 65535}}
	}
	var out [][2]int
	for _, p := range ranges {
		if p == "*" || p == "" {
			out = append(out, [2]int{0, 65535})
			continue
		}
		lo, hi, isRange := strings.Cut(p, "-")
		f, err1 := strconv.Atoi(lo)
		t := f
		var err2 error
		if isRange {
			t, err2 = strconv.Atoi(hi)
		}
		if err1 != nil || err2 != nil || f < 0 || t > 65535 || f > t {
			out = append(out, [2]int{0, 65535})
			continue
		}
		out = append(out, [2]int{f, t})
	}
	return out
}

// azureRule reads an inbound rule; a direction or an access unknown at plan
// time is Inbound and Allow (review of M3-T03b, least safe).
func azureRule(m map[string]any, directionUnknown, accessUnknown bool) []IngressRule {
	// Only a known Outbound or a known Deny drops the rule, in any case
	// (second pass of the review of M3-T03b).
	dir, _ := m["direction"].(string)
	access, _ := m["access"].(string)
	if (!directionUnknown && strings.EqualFold(dir, "Outbound")) || (!accessUnknown && strings.EqualFold(access, "Deny")) {
		return nil
	}
	src := stringsIn(m["source_address_prefix"])
	src = append(src, stringsIn(m["source_address_prefixes"])...)
	c := azurePrefixes(src)
	if len(c) == 0 {
		return nil
	}
	proto, _ := m["protocol"].(string)
	var out []IngressRule
	for _, pr := range azurePorts(m) {
		out = append(out, IngressRule{CIDRs: c, FromPort: pr[0], ToPort: pr[1], Protocol: protocolOf(proto)})
	}
	return out
}

func azureNSGRule(r plan.Resource, o *IaCResource) {
	if unknownAt(r, "source_address_prefix") || unknownAt(r, "source_address_prefixes") {
		o.Ingress = []IngressRule{{CIDRs: []string{anyIPv4}, FromPort: 0, ToPort: 65535, Protocol: "all"}}
		return
	}
	o.Ingress = append(o.Ingress, azureRule(r.After, unknownAt(r, "direction"), unknownAt(r, "access"))...)
}

func azureNSG(r plan.Resource, o *IaCResource) {
	if writtenUnknown(r, "security_rule") {
		o.Ingress = []IngressRule{{CIDRs: []string{anyIPv4}, FromPort: 0, ToPort: 65535, Protocol: "all"}}
		return
	}
	for _, x := range listAt(r, "security_rule") {
		m, _ := x.(map[string]any)
		o.Ingress = append(o.Ingress, azureRule(m, false, false)...)
	}
}

func azureNIC(r plan.Resource, o *IaCResource) {
	public := unknownAt(r, "ip_configuration") || len(r.References["ip_configuration"]) > 0 && slices.ContainsFunc(r.References["ip_configuration"], func(a string) bool {
		return strings.Contains(a, "azurerm_public_ip.")
	})
	for _, x := range listAt(r, "ip_configuration") {
		m, _ := x.(map[string]any)
		if id, ok := m["public_ip_address_id"].(string); ok && id != "" {
			public = true
		}
	}
	o.PublicIP = b(public)
}

func azureAKS(r plan.Resource, o *IaCResource) {
	o.LocalAccountsDisabled = b(boolAt(r, "local_account_disabled") == yes)
	public := boolAt(r, "private_cluster_enabled") != yes
	o.PublicEndpoint = b(public)
	if public {
		var src []string
		if prof := firstObject(r, "api_server_access_profile"); prof != nil && !unknownAt(r, "api_server_access_profile") {
			src = stringsIn(prof["authorized_ip_ranges"])
		}
		if len(src) == 0 {
			src = []string{anyIPv4}
		}
		o.PublicCIDRs = cidrs(src)
	}
}

// azureDiagnostic: audit_log when an enabled log category is a Kubernetes
// audit category (the cluster joins it through refs).
func azureDiagnostic(r plan.Resource, o *IaCResource) {
	audit := false
	for _, x := range listAt(r, "enabled_log") {
		m, _ := x.(map[string]any)
		if c, _ := m["category"].(string); c == "kube-audit" || c == "kube-audit-admin" {
			audit = true
		}
	}
	o.AuditLog = b(audit && !unknownAt(r, "enabled_log"))
}

// factKinds are the kinds that may carry each optional fact.
var factKinds = map[string][]string{
	"ingress":                 {"firewall", "firewall_rule", "node_pool"},
	"public_endpoint":         {"cluster"},
	"public_cidrs":            {"cluster"},
	"local_accounts_disabled": {"cluster"},
	"audit_log":               {"cluster", "diagnostic"},
	"encrypted":               {"vm", "disk", "vm_template", "node_pool"},
	"key_rotation":            {"key"},
	"public_ip":               {"vm", "nic", "public_ip", "vm_template"},
	"allow_any_action":        {"iam_policy", "iam_role", "iam_attachment"},
	"allow_any_resource":      {"iam_policy", "iam_role", "iam_attachment"},
}

// Check refuses an input NewIaCInput cannot produce (obligation (hp), T160):
// every resource consistent with the extractor of its type (kind, cloud,
// taggability, facts of its kind only), every string in its grammar,
// addresses unique.
func (in IaCInput) Check() error {
	if in.Version != "1" {
		return iacErr("version")
	}
	if _, err := checkIaCContext(in.Context); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, r := range in.Resources {
		e, ok := extractors[r.Type]
		switch {
		case !ok:
			return iacErr("resource type without extractor")
		case !addressRe.MatchString(r.Address) || seen[r.Address]:
			return iacErr("resource address invalid or repeated")
		case r.Kind != e.kind || r.Cloud != e.cloud || r.Taggable != e.taggable:
			return iacErr("resource kind, cloud or taggability against its type")
		case !r.Taggable && len(r.TagKeys) > 0:
			return iacErr("tag keys on a resource without tags")
		}
		seen[r.Address] = true
		for _, k := range r.TagKeys {
			if !tagKeyRe.MatchString(k) {
				return iacErr("tag key")
			}
		}
		for attr, refs := range r.Refs {
			if !attrRe.MatchString(attr) {
				return iacErr("reference attribute")
			}
			for _, a := range refs {
				if !addressRe.MatchString(a) {
					return iacErr("reference address")
				}
			}
		}
		for _, rule := range r.Ingress {
			if rule.FromPort < 0 || rule.ToPort > 65535 || rule.FromPort > rule.ToPort || !slices.Contains([]string{"all", "icmp", "tcp", "udp"}, rule.Protocol) {
				return iacErr("ingress rule")
			}
			for _, c := range rule.CIDRs {
				if p, err := netip.ParsePrefix(c); err != nil || p.Masked().String() != c {
					return iacErr("ingress CIDR")
				}
			}
		}
		for _, c := range r.PublicCIDRs {
			if p, err := netip.ParsePrefix(c); err != nil || p.Masked().String() != c {
				return iacErr("public CIDR")
			}
		}
		present := map[string]bool{
			"ingress": len(r.Ingress) > 0, "public_endpoint": r.PublicEndpoint != nil, "public_cidrs": len(r.PublicCIDRs) > 0,
			"local_accounts_disabled": r.LocalAccountsDisabled != nil, "audit_log": r.AuditLog != nil, "encrypted": r.Encrypted != nil,
			"key_rotation": r.KeyRotation != nil, "public_ip": r.PublicIP != nil,
			"allow_any_action": r.AllowAnyAction != nil, "allow_any_resource": r.AllowAnyResource != nil,
		}
		for fact, on := range present {
			if on && !slices.Contains(factKinds[fact], r.Kind) {
				return iacErr("fact outside the kind of the resource")
			}
		}
	}
	// The fact internet is recomputed (second pass of the review of
	// M3-T03b): a forged input never passes this barrier.
	if !internetConsistent(in.Resources) {
		return iacErr("internet fact against its sources")
	}
	return nil
}
