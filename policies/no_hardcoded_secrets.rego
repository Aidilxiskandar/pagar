# Guardrail: no passwords, keys or tokens written directly in Terraform source.
# Maps to CIS AWS Foundations 1.x / NIST CSF 2.0 PR.DS (exact numbers in Phase 3).
#
# Unlike every other guardrail, this one reads raw .tf / .tfvars files (`conftest --parser
# hcl2`), not plan JSON. In a plan, variables are already resolved, so a password supplied
# safely at run time looks the same as one typed into the code. Plan JSON is ignored here.
#
# A value is reported when any of these is true:
#   1. Its argument, variable or output has a sensitive name and the value is a literal.
#   2. A sensitive name is given a quoted literal inside an expression or embedded text,
#      e.g. jsonencode({ password = "..." }).
#   3. It contains a recognisable secret format, whatever it is called.
#
# Messages give the location only, never the value, because CI logs may be public.
#
# Known limitations:
#   - A secret under an innocent name (e.g. `value` on aws_ssm_parameter) in no known format
#     is missed, as is an unquoted one inside a script (`export DB_PASSWORD=...`).
#   - A literal mixed with a reference ("abc-${var.x}") or used as a fallback
#     (`var.x != null ? var.x : "..."`) is missed.
#   - A sensitive name holding a harmless literal, such as the name of a secret, is reported.
#   - Only the files given to Conftest are read. Git history is not scanned.
package pagar.secrets.hardcoded

_sensitive_words := `(password|passwd|passphrase|secret|token|secret_?key|access_?key|api_?key|private_?key|secret_?string)(_wo)?`

_sensitive_name := sprintf(`(?i)%s$`, [_sensitive_words])

# `name = "literal"` or `"name": "literal"` inside a longer string.
_embedded_assignment := sprintf(`(?i)%s"?\s*[=:]\s*"[^"$]+"`, [_sensitive_words])

_known_formats := {
	`\b(AKIA|ASIA)[A-Z0-9]{16}\b`, # AWS access key ID
	`-----BEGIN ([A-Z]+ )*PRIVATE KEY-----`,
	`\bgh[pousr]_[A-Za-z0-9]{36,}`, # GitHub token
	`\bgithub_pat_[A-Za-z0-9_]{36,}`,
}

# Lets a provider plan offline with fake keys. Accepted on provider blocks only.
_offline_placeholder := "test"

deny contains msg if {
	not input.planned_values
	some path in _secret_paths
	msg := sprintf("%s holds a hardcoded secret (CIS 1.x / NIST PR.DS)", [_location(path)])
}

_secret_paths contains path if {
	walk(input, [path, value])
	_is_literal(value)
	regex.match(_sensitive_name, _setting_name(path))
	not _is_offline_placeholder(path, value)
}

_secret_paths contains path if {
	walk(input, [path, value])
	is_string(value)
	some pattern in (_known_formats | {_embedded_assignment})
	regex.match(pattern, value)
}

_is_literal(value) if is_number(value)

_is_literal(value) if {
	is_string(value)
	value != ""
	not contains(value, "${")
}

_is_offline_placeholder(path, value) if {
	path[0] == "provider"
	value == _offline_placeholder
}

# A variable's default and an output's value are named by their block: ["variable", <name>, 0, "default"].
_setting_name(path) := path[1] if _is_named_by_block(path)

_setting_name(path) := name if {
	not _is_named_by_block(path)
	names := [segment | some segment in path; is_string(segment)]
	name := names[count(names) - 1]
}

_is_named_by_block(["variable", _, _, "default"])

_is_named_by_block(["output", _, _, "value"])

# ["resource", "aws_db_instance", "main", 0, "password"] -> resource.aws_db_instance.main[0].password
_location(path) := trim_prefix(concat("", [_segment(segment) | some segment in path]), ".")

_segment(segment) := sprintf("[%d]", [segment]) if is_number(segment)

_segment(segment) := sprintf(".%s", [segment]) if is_string(segment)
