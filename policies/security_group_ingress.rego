# Guardrail: security groups must not expose SSH or RDP to the whole internet.
# Maps to CIS AWS Foundations v5.0.0 5.3, 5.4 / NIST CSF 2.0 PR.IR-01 (see docs/CONTROL_MAPPING.md).
#
# Ingress rules are read from every place Terraform can declare them, then judged by one
# rule: if a rule allows 0.0.0.0/0 (or ::/0) to reach port 22 (SSH) or 3389 (RDP), deny.
#   - inline `ingress` blocks on aws_security_group and aws_default_security_group
#   - aws_security_group_rule (type = "ingress")
#   - aws_vpc_security_group_ingress_rule
# Protocol "-1" (all traffic) covers every port. Only tcp, udp and all-traffic rules are
# checked against ports; other protocols (e.g. icmp) have no TCP/UDP port to expose.
#
# Known limitations:
#   - Odd world-CIDR spellings such as "::0/0" are not recognised.
#   - A world range split into halves (e.g. 0.0.0.0/1 + 128.0.0.0/1) is not recognised.
#   - Unknown/computed values (ports or CIDRs only known after apply) are not evaluated.
#   - Other admin ports (e.g. 5432, 3306) and a rule open to the world on all ports of a
#     non-admin service are out of scope.
#   - Prefix lists, referenced security groups and non-world wide CIDRs (e.g. /8) are ignored.
#   - Rules in aws_security_group_rule/aws_vpc_security_group_ingress_rule are judged on
#     their own; they are not merged with the group they attach to.
package pagar.security_group.ingress

import data.pagar.lib.plan

# Administrative ports that must never be open to the world.
restricted_ports := {22, 3389}

# CIDRs that mean "the entire internet" -> the CIS requirement covering each.
open_cidrs := {"0.0.0.0/0": "5.3", "::/0": "5.4"}

deny contains msg if {
	some rule in _ingress_rules
	world := _world_cidrs(rule.cidrs)
	count(world) > 0
	some port in restricted_ports
	_covers_port(rule, port)
	msg := sprintf(
		"Security group rule %q allows %s to port %d (CIS %s / NIST PR.IR-01)",
		[rule.address, concat(", ", sort(world)), port, concat(", ", sort(_cis_numbers(world)))],
	)
}

# --- normalising every rule type into {address, protocol, from_port, to_port, cidrs} ---

_ingress_rules contains rule if {
	some resource in plan.resources
	resource.type in {"aws_security_group", "aws_default_security_group"}
	some inline in _list(object.get(resource.values, "ingress", null))
	rule := {
		"address": resource.address,
		"protocol": object.get(inline, "protocol", null),
		"from_port": object.get(inline, "from_port", null),
		"to_port": object.get(inline, "to_port", null),
		"cidrs": _cidrs(object.get(inline, "cidr_blocks", null), object.get(inline, "ipv6_cidr_blocks", null)),
	}
}

_ingress_rules contains rule if {
	some resource in plan.resources
	resource.type == "aws_security_group_rule"
	resource.values.type == "ingress"
	rule := {
		"address": resource.address,
		"protocol": object.get(resource.values, "protocol", null),
		"from_port": object.get(resource.values, "from_port", null),
		"to_port": object.get(resource.values, "to_port", null),
		"cidrs": _cidrs(object.get(resource.values, "cidr_blocks", null), object.get(resource.values, "ipv6_cidr_blocks", null)),
	}
}

# The singular cidr_ipv4/cidr_ipv6 attributes hold one string (or null) each.
_ingress_rules contains rule if {
	some resource in plan.resources
	resource.type == "aws_vpc_security_group_ingress_rule"
	rule := {
		"address": resource.address,
		"protocol": object.get(resource.values, "ip_protocol", null),
		"from_port": object.get(resource.values, "from_port", null),
		"to_port": object.get(resource.values, "to_port", null),
		"cidrs": _cidrs(
			[object.get(resource.values, "cidr_ipv4", null)],
			[object.get(resource.values, "cidr_ipv6", null)],
		),
	}
}

# --- shared helpers ---

# A missing or null list becomes [] so later lookups never go undefined.
_list(value) := value if is_array(value)

_list(value) := [] if value == null

# Both CIDR lists joined, with nulls (absent lists or absent singular CIDRs) dropped.
_cidrs(ipv4, ipv6) := [cidr |
	some cidr in array.concat(_list(ipv4), _list(ipv6))
	is_string(cidr)
]

# The "whole internet" CIDRs present in a rule. The ONE place world-openness is decided.
_world_cidrs(cidrs) := {cidr |
	some cidr in cidrs
	open_cidrs[cidr]
}

_cis_numbers(world) := {open_cidrs[cidr] | some cidr in world}

# Canonical protocol name: tcp, udp or all. Anything else (icmp, null, ...) is undefined.
_protocol(raw) := "tcp" if lower(sprintf("%v", [raw])) in {"tcp", "6"}

_protocol(raw) := "udp" if lower(sprintf("%v", [raw])) in {"udp", "17"}

_protocol(raw) := "all" if lower(sprintf("%v", [raw])) in {"-1", "all"}

# All-traffic rules cover every port; their from/to ports are 0/0 or null and meaningless.
_covers_port(rule, _) if _protocol(rule.protocol) == "all"

_covers_port(rule, port) if {
	_protocol(rule.protocol) in {"tcp", "udp"}
	rule.from_port <= port
	rule.to_port >= port
}
