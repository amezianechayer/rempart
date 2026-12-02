package rempart.iac.compute

import data.rempart.iac.lib

# METADATA
# title: Machine virtuelle avec une adresse IP publique
# custom:
#   control_id: IAC-006
#   severity: high
#   remediation: make_private
#   frameworks: {}
deny contains f if {
	some vm in input.resources
	vm.kind in {"vm", "vm_template", "managed_db"}
	public(vm)
	meta := rego.metadata.rule()
	f := {"control_id": meta.custom.control_id, "resource": vm.address}
}

# public(vm): its own fact, an interface it references, or a public address
# that references it.
public(vm) if not vm.public_ip == false

public(vm) if {
	some refs in vm.refs
	some a in refs
	nic := lib.resources[a]
	nic.kind == "nic"
	not nic.public_ip == false
}

public(vm) if {
	some ip in input.resources
	ip.kind == "public_ip"
	lib.referenced(ip, vm.address)
}
