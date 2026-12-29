# Unit tests for the security-group ingress guardrail.
package pagar.security_group.ingress_test

import data.pagar.security_group.ingress

plan(resources) := {"planned_values": {"root_module": {"resources": resources}}}

sg(address, ingress_rules) := {
	"address": address,
	"type": "aws_security_group",
	"mode": "managed",
	"name": "x",
	"values": {"ingress": ingress_rules},
}

# Passes: SSH open only to a private CIDR.
test_allow_ssh_from_private_cidr if {
	rule := {"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["10.0.0.0/8"]}
	result := ingress.deny with input as plan([sg("aws_security_group.ok", [rule])])
	count(result) == 0
}

# Fails: SSH open to the world.
test_deny_ssh_open_to_world if {
	rule := {"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}
	result := ingress.deny with input as plan([sg("aws_security_group.bad", [rule])])
	count(result) == 1
}

# Fails: RDP open to the world.
test_deny_rdp_open_to_world if {
	rule := {"from_port": 3389, "to_port": 3389, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}
	result := ingress.deny with input as plan([sg("aws_security_group.bad", [rule])])
	count(result) == 1
}

# Fails: a wide port range (0-65535) that contains SSH, open to the world.
test_deny_wide_range_contains_ssh if {
	rule := {"from_port": 0, "to_port": 65535, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}
	result := ingress.deny with input as plan([sg("aws_security_group.bad", [rule])])

	# Range contains both 22 and 3389 -> two denials.
	count(result) == 2
}

# Fails: IPv6 ::/0 to SSH.
test_deny_ipv6_open_to_world if {
	rule := {"from_port": 22, "to_port": 22, "protocol": "tcp", "ipv6_cidr_blocks": ["::/0"]}
	result := ingress.deny with input as plan([sg("aws_security_group.bad", [rule])])
	count(result) == 1
}

# Passes: open to the world, but on a non-admin port (443).
test_allow_https_open_to_world if {
	rule := {"from_port": 443, "to_port": 443, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}
	result := ingress.deny with input as plan([sg("aws_security_group.web", [rule])])
	count(result) == 0
}

# Both IPv4 and IPv6 world on the same port: one finding, naming both CIDRs.
test_deny_dual_stack_world_single_message if {
	rule := {"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"], "ipv6_cidr_blocks": ["::/0"]}
	result := ingress.deny with input as plan([sg("aws_security_group.bad", [rule])])
	count(result) == 1
	some msg in result
	contains(msg, "0.0.0.0/0")
	contains(msg, "::/0")
}

# --- protocol handling ---

# Fails: all traffic (protocol -1, ports 0/0) open to the world covers SSH and RDP.
test_deny_protocol_minus_one_open_to_world if {
	rule := {"from_port": 0, "to_port": 0, "protocol": "-1", "cidr_blocks": ["0.0.0.0/0"]}
	result := ingress.deny with input as plan([sg("aws_security_group.bad", [rule])])
	count(result) == 2
}

# Fails: protocol "all" is an alias for -1.
test_deny_protocol_all_open_to_world if {
	rule := {"from_port": 0, "to_port": 0, "protocol": "all", "cidr_blocks": ["0.0.0.0/0"]}
	result := ingress.deny with input as plan([sg("aws_security_group.bad", [rule])])
	count(result) == 2
}

# Passes: all traffic but only from a private CIDR.
test_allow_protocol_minus_one_private_cidr if {
	rule := {"from_port": 0, "to_port": 0, "protocol": "-1", "cidr_blocks": ["10.0.0.0/8"]}
	result := ingress.deny with input as plan([sg("aws_security_group.ok", [rule])])
	count(result) == 0
}

# Fails: numeric protocol 6 means tcp.
test_deny_numeric_protocol_6_is_tcp if {
	rule := {"from_port": 22, "to_port": 22, "protocol": "6", "cidr_blocks": ["0.0.0.0/0"]}
	result := ingress.deny with input as plan([sg("aws_security_group.bad", [rule])])
	count(result) == 1
}

# Fails: numeric protocol 17 means udp (ports still apply).
test_deny_numeric_protocol_17_is_udp if {
	rule := {"from_port": 22, "to_port": 22, "protocol": "17", "cidr_blocks": ["0.0.0.0/0"]}
	result := ingress.deny with input as plan([sg("aws_security_group.bad", [rule])])
	count(result) == 1
}

# Passes: ICMP "ports" are type/code, not TCP/UDP ports -> not a port-22 concern.
test_allow_icmp_on_port_22_numbers if {
	rule := {"from_port": 22, "to_port": 22, "protocol": "icmp", "cidr_blocks": ["0.0.0.0/0"]}
	result := ingress.deny with input as plan([sg("aws_security_group.ok", [rule])])
	count(result) == 0
}

# Passes: a protocol we do not model (numeric 1 = icmp) is not a port concern.
test_allow_numeric_icmp if {
	rule := {"from_port": 0, "to_port": 65535, "protocol": "1", "cidr_blocks": ["0.0.0.0/0"]}
	result := ingress.deny with input as plan([sg("aws_security_group.ok", [rule])])
	count(result) == 0
}

# Passes: a rule with no protocol is ignored rather than crashing.
test_allow_missing_protocol if {
	rule := {"from_port": 22, "to_port": 22, "cidr_blocks": ["0.0.0.0/0"]}
	result := ingress.deny with input as plan([sg("aws_security_group.ok", [rule])])
	count(result) == 0
}

# --- null-safe CIDR lists ---

# Fails: null cidr_blocks must not hide an open IPv6 CIDR.
test_deny_null_cidr_blocks_with_open_ipv6 if {
	rule := {"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": null, "ipv6_cidr_blocks": ["::/0"]}
	result := ingress.deny with input as plan([sg("aws_security_group.bad", [rule])])
	count(result) == 1
}

# Fails: null ipv6_cidr_blocks must not hide an open IPv4 CIDR.
test_deny_null_ipv6_with_open_ipv4 if {
	rule := {"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"], "ipv6_cidr_blocks": null}
	result := ingress.deny with input as plan([sg("aws_security_group.bad", [rule])])
	count(result) == 1
}

# Passes: both CIDR lists null -> nothing open.
test_allow_both_cidr_lists_null if {
	rule := {"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": null, "ipv6_cidr_blocks": null}
	result := ingress.deny with input as plan([sg("aws_security_group.ok", [rule])])
	count(result) == 0
}

# Passes: a security group whose ingress is null.
test_allow_null_ingress if {
	result := ingress.deny with input as plan([sg("aws_security_group.ok", null)])
	count(result) == 0
}

# --- standalone and default resources ---

standalone(type, address, values) := {"address": address, "type": type, "mode": "managed", "name": "x", "values": values}

test_deny_default_security_group_inline_ingress if {
	rule := {"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}
	r := standalone("aws_default_security_group", "aws_default_security_group.d", {"ingress": [rule]})
	result := ingress.deny with input as plan([r])
	count(result) == 1
}

test_deny_security_group_rule_ingress_open if {
	r := standalone("aws_security_group_rule", "aws_security_group_rule.ssh", {
		"type": "ingress",
		"from_port": 22,
		"to_port": 22,
		"protocol": "tcp",
		"cidr_blocks": ["0.0.0.0/0"],
		"ipv6_cidr_blocks": null,
	})
	result := ingress.deny with input as plan([r])
	count(result) == 1
}

test_deny_security_group_rule_ipv6_only if {
	r := standalone("aws_security_group_rule", "aws_security_group_rule.ssh6", {
		"type": "ingress",
		"from_port": 22,
		"to_port": 22,
		"protocol": "tcp",
		"cidr_blocks": null,
		"ipv6_cidr_blocks": ["::/0"],
	})
	result := ingress.deny with input as plan([r])
	count(result) == 1
}

test_allow_security_group_rule_egress_open if {
	r := standalone("aws_security_group_rule", "aws_security_group_rule.out", {
		"type": "egress",
		"from_port": 22,
		"to_port": 22,
		"protocol": "tcp",
		"cidr_blocks": ["0.0.0.0/0"],
	})
	result := ingress.deny with input as plan([r])
	count(result) == 0
}

test_allow_security_group_rule_private_cidr if {
	r := standalone("aws_security_group_rule", "aws_security_group_rule.ok", {
		"type": "ingress",
		"from_port": 22,
		"to_port": 22,
		"protocol": "tcp",
		"cidr_blocks": ["10.0.0.0/8"],
	})
	result := ingress.deny with input as plan([r])
	count(result) == 0
}

test_deny_vpc_ingress_rule_rdp_open if {
	r := standalone("aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_ingress_rule.rdp", {
		"cidr_ipv4": "0.0.0.0/0",
		"cidr_ipv6": null,
		"from_port": 3389,
		"to_port": 3389,
		"ip_protocol": "tcp",
	})
	result := ingress.deny with input as plan([r])
	count(result) == 1
}

test_deny_vpc_ingress_rule_ipv6_open if {
	r := standalone("aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_ingress_rule.v6", {
		"cidr_ipv4": null,
		"cidr_ipv6": "::/0",
		"from_port": 22,
		"to_port": 22,
		"ip_protocol": "tcp",
	})
	result := ingress.deny with input as plan([r])
	count(result) == 1
}

# ip_protocol "-1" has null ports in the plan, yet covers everything.
test_deny_vpc_ingress_rule_all_traffic_null_ports if {
	r := standalone("aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_ingress_rule.all", {
		"cidr_ipv4": "0.0.0.0/0",
		"cidr_ipv6": null,
		"from_port": null,
		"to_port": null,
		"ip_protocol": "-1",
	})
	result := ingress.deny with input as plan([r])
	count(result) == 2
}

test_allow_vpc_ingress_rule_private_cidr if {
	r := standalone("aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_ingress_rule.ok", {
		"cidr_ipv4": "10.0.0.0/8",
		"cidr_ipv6": null,
		"from_port": 22,
		"to_port": 22,
		"ip_protocol": "tcp",
	})
	result := ingress.deny with input as plan([r])
	count(result) == 0
}

# Referencing another security group (no CIDR at all) is not world-open.
test_allow_vpc_ingress_rule_referenced_sg if {
	r := standalone("aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_ingress_rule.sg", {
		"cidr_ipv4": null,
		"cidr_ipv6": null,
		"from_port": 22,
		"to_port": 22,
		"ip_protocol": "tcp",
		"referenced_security_group_id": "sg-123",
	})
	result := ingress.deny with input as plan([r])
	count(result) == 0
}

# --- child modules ---

test_deny_security_group_in_child_module if {
	rule := {"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}
	p := {"planned_values": {"root_module": {"child_modules": [{"resources": [sg("module.m.aws_security_group.bad", [rule])]}]}}}
	result := ingress.deny with input as p
	count(result) == 1
}

test_deny_standalone_rule_in_nested_child_module if {
	r := standalone("aws_security_group_rule", "module.a.module.b.aws_security_group_rule.x", {
		"type": "ingress",
		"from_port": 22,
		"to_port": 22,
		"protocol": "tcp",
		"cidr_blocks": ["0.0.0.0/0"],
	})
	p := {"planned_values": {"root_module": {"child_modules": [{"child_modules": [{"resources": [r]}]}]}}}
	result := ingress.deny with input as p
	count(result) == 1
}
