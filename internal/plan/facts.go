package plan

import "net/netip"

// Typed facts of a snapshot, for the formal model only (ADR 0017 D3). A
// fact has one of five statuses and the provenance it was read from; a value
// outside its closed grammar is unsupported, never a free string.

// Status is the status of a fact.
type Status uint8

// Statuses of a fact. StatusStale exists for the observed state (M5) and is
// produced by no code in M3P; it reads as unknown.
const (
	StatusKnown Status = iota + 1
	StatusUnknown
	StatusAbsent
	StatusUnsupported
	StatusStale
)

// Known reports a value known at plan time.
func (s Status) Known() bool { return s == StatusKnown }

// Free reports a value the solver may choose: unknown, or stale.
func (s Status) Free() bool { return s == StatusUnknown || s == StatusStale }

// Side is the snapshot a fact belongs to.
type Side string

// Sides of a transition.
const (
	SidePrior     Side = "prior"
	SideCandidate Side = "candidate"
)

// Provenance is where a fact was read: resource address, top-level
// attribute, side.
type Provenance struct {
	Address, Attr string
	Side          Side
}

// Bool is a boolean fact.
type Bool struct {
	Status Status
	Value  bool
	From   Provenance
}

// Prefixes is a fact made of canonical prefixes (masked), sorted.
type Prefixes struct {
	Status Status
	Value  []netip.Prefix
	From   Provenance
}

// Ref is a reference to a resource of the same snapshot.
type Ref struct {
	Status  Status
	Address string
	From    Provenance
	// Configured: the value is unknown at plan time and Address is read from
	// the references of the configuration (D3, assumption of the report).
	Configured bool
}

// Refs is a list of references. Unknown, Addresses holds those resolved.
type Refs struct {
	Status    Status
	Addresses []string
	From      Provenance
	// Configured: as for Ref.
	Configured bool
}

// Text is a value in a closed grammar (protocol, ARN, action, account).
type Text struct {
	Status Status
	Value  string
	From   Provenance
}

// Ports is a port range, both ends included.
type Ports struct {
	Status    Status
	Low, High int
	From      Provenance
}

// Tags are the tags of a resource whose key and value match the closed
// grammar of target selection (ADR 0017 D6); the others are dropped.
type Tags struct {
	Status Status
	Value  map[string]string
	From   Provenance
}

// Route is one route: destination, target gateway. IPv6 is an additive
// construction outside the model (D7).
type Route struct {
	Destination Prefixes
	Target      Ref
	IPv6        bool
}

// Rule is one inbound rule of a security group. IPv6 sources and prefix
// lists are additive constructions outside the model (D7).
type Rule struct {
	Protocol    Text // tcp, udp, icmp, all
	Ports       Ports
	Sources     Prefixes // IPv4 and IPv6 CIDR sources
	SourceGroup Ref
	Self        Bool
	IPv6        bool
	PrefixList  bool
	From        Provenance
}

// NetworkFacts are the network facts of a resource; a field that does not
// apply to its type is absent.
type NetworkFacts struct {
	VPC            Ref  // subnet, route tables, gateway, group, main association
	Subnet         Ref  // association, instance
	RouteTable     Ref  // associations, route
	SecurityGroup  Ref  // rule resources
	SubnetGroup    Ref  // database
	Instance       Ref  // elastic IP
	Gateway        Ref  // route (aws_route)
	SecurityGroups Refs // instance, database
	Subnets        Refs // database subnet group
	PublicIP       Bool // instance, database
	PublicAddress  Bool // instance: a refreshed public_ip, known non-empty
	PublicOnLaunch Bool // subnet
	Routes         []Route
	RoutesStatus   Status
	Ingress        []Rule
	IngressStatus  Status
	// Unread lists, sorted, the attributes of the resource that could open a
	// flow and that the model does not read (additive, D7).
	Unread []string
}

// TypeClass is the class of a resource type for the formal model.
type TypeClass string

// Classes of a type (D3, D7).
const (
	ClassModeled                TypeClass = "modeled"
	ClassIrrelevant             TypeClass = "irrelevant"
	ClassUnsupportedAdditive    TypeClass = "unsupported_additive"
	ClassUnsupportedRestrictive TypeClass = "unsupported_restrictive"
)

// Snapshot is the prior or candidate infrastructure of a plan, sorted by
// address.
type Snapshot struct {
	Side      Side
	Resources []ResourceFacts
}

// ResourceFacts are the facts of one resource.
type ResourceFacts struct {
	Address, Type string
	// PreviousAddress is the address before a moved block (candidate).
	PreviousAddress string
	Class           TypeClass
	Tags            Tags
	Network         *NetworkFacts
	IAM             *IAMFacts
	// ResourcePolicy is the presence of a resource policy that may grant an
	// identity rights (aws_kms_key), absent for other types (T228).
	ResourcePolicy Text
}

// typeClasses is the exhaustive table of D3: every type the model reads.
var typeClasses = map[string]TypeClass{
	// Modeled network (D4).
	"aws_vpc": ClassModeled, "aws_subnet": ClassModeled, "aws_route_table": ClassModeled, "aws_route": ClassModeled,
	"aws_route_table_association": ClassModeled, "aws_main_route_table_association": ClassModeled,
	"aws_default_route_table": ClassModeled, "aws_internet_gateway": ClassModeled, "aws_security_group": ClassModeled,
	"aws_vpc_security_group_ingress_rule": ClassModeled, "aws_security_group_rule": ClassModeled,
	"aws_instance": ClassModeled, "aws_eip": ClassModeled, "aws_db_instance": ClassModeled, "aws_db_subnet_group": ClassModeled,
	// Modeled IAM (D7, facts in P2b).
	"aws_iam_role": ClassModeled, "aws_iam_user": ClassModeled, "aws_iam_policy": ClassModeled,
	"aws_iam_role_policy": ClassModeled, "aws_iam_role_policy_attachment": ClassModeled,
	"aws_iam_user_policy": ClassModeled, "aws_iam_user_policy_attachment": ClassModeled,
	// Restrictive constructions (could close a path or remove a right).
	"aws_network_acl": ClassUnsupportedRestrictive, "aws_network_acl_rule": ClassUnsupportedRestrictive,
	"aws_network_acl_association": ClassUnsupportedRestrictive, "aws_default_network_acl": ClassUnsupportedRestrictive,
	"aws_iam_role_policies_exclusive": ClassUnsupportedRestrictive,
	// Additive constructions (can only open).
	"aws_lb": ClassUnsupportedAdditive, "aws_lb_listener": ClassUnsupportedAdditive, "aws_lb_target_group": ClassUnsupportedAdditive,
	"aws_lb_target_group_attachment": ClassUnsupportedAdditive, "aws_vpc_peering_connection": ClassUnsupportedAdditive,
	"aws_ec2_transit_gateway": ClassUnsupportedAdditive, "aws_ec2_transit_gateway_vpc_attachment": ClassUnsupportedAdditive,
	"aws_vpc_endpoint": ClassUnsupportedAdditive, "aws_network_interface": ClassUnsupportedAdditive,
	"aws_network_interface_attachment": ClassUnsupportedAdditive, "aws_eip_association": ClassUnsupportedAdditive,
	"aws_internet_gateway_attachment": ClassUnsupportedAdditive, "aws_egress_only_internet_gateway": ClassUnsupportedAdditive,
	"aws_vpn_gateway": ClassUnsupportedAdditive, "aws_customer_gateway": ClassUnsupportedAdditive,
	"aws_vpn_connection": ClassUnsupportedAdditive, "aws_vpn_gateway_route_propagation": ClassUnsupportedAdditive,
	"aws_eks_cluster": ClassUnsupportedAdditive, "aws_eks_node_group": ClassUnsupportedAdditive,
	"aws_launch_template": ClassUnsupportedAdditive, "aws_iam_group": ClassUnsupportedAdditive,
	"aws_iam_group_membership": ClassUnsupportedAdditive, "aws_iam_user_group_membership": ClassUnsupportedAdditive,
	"aws_iam_group_policy": ClassUnsupportedAdditive, "aws_iam_group_policy_attachment": ClassUnsupportedAdditive,
	"aws_iam_policy_attachment": ClassUnsupportedAdditive, "aws_iam_openid_connect_provider": ClassUnsupportedAdditive,
	"aws_eks_access_entry": ClassUnsupportedAdditive, "aws_eks_access_policy_association": ClassUnsupportedAdditive,
	// Irrelevant to every invariant of the MVP.
	"aws_kms_key": ClassIrrelevant, "aws_kms_alias": ClassIrrelevant, "aws_cloudwatch_log_group": ClassIrrelevant,
	"aws_flow_log": ClassIrrelevant, "aws_vpc_security_group_egress_rule": ClassIrrelevant, "aws_nat_gateway": ClassIrrelevant,
	"aws_ebs_volume": ClassIrrelevant, "aws_eks_addon": ClassIrrelevant, "aws_iam_instance_profile": ClassIrrelevant,
	// Other clouds: no invariant of the MVP reads them.
	"azurerm_resource_group": ClassIrrelevant, "azurerm_virtual_network": ClassIrrelevant, "azurerm_subnet": ClassIrrelevant,
	"azurerm_network_security_group": ClassIrrelevant, "azurerm_network_security_rule": ClassIrrelevant,
	"azurerm_subnet_network_security_group_association": ClassIrrelevant, "azurerm_network_watcher": ClassIrrelevant,
	"azurerm_network_watcher_flow_log": ClassIrrelevant, "azurerm_public_ip": ClassIrrelevant,
	"azurerm_network_interface": ClassIrrelevant, "azurerm_linux_virtual_machine": ClassIrrelevant,
	"azurerm_managed_disk": ClassIrrelevant, "azurerm_kubernetes_cluster": ClassIrrelevant,
	"azurerm_kubernetes_cluster_node_pool": ClassIrrelevant, "azurerm_key_vault": ClassIrrelevant,
	"azurerm_key_vault_key": ClassIrrelevant, "azurerm_log_analytics_workspace": ClassIrrelevant,
	"azurerm_monitor_diagnostic_setting": ClassIrrelevant, "azurerm_user_assigned_identity": ClassIrrelevant,
	"azurerm_role_assignment": ClassIrrelevant, "azurerm_virtual_network_gateway": ClassIrrelevant,
	"azurerm_local_network_gateway": ClassIrrelevant, "azurerm_virtual_network_gateway_connection": ClassIrrelevant,
	"helm_release": ClassIrrelevant,
}

// TypeClassOf returns the class of a type and whether the table lists it; a
// type outside the table is unsupported restrictive.
func TypeClassOf(typ string) (TypeClass, bool) {
	c, ok := typeClasses[typ]
	if !ok {
		return ClassUnsupportedRestrictive, false
	}
	return c, true
}
