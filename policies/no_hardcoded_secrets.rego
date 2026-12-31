# Guardrail: no passwords, keys or tokens written directly in Terraform source.
# Maps to NIST CSF 2.0 PR.AA-01 (see docs/CONTROL_MAPPING.md).
#
# Unlike every other guardrail, this one reads raw .tf / .tfvars files (`conftest --parser
# hcl2`), not plan JSON. In a plan, variables are already resolved, so a password supplied
# safely at run time looks the same as one typed into the code. Plan JSON is ignored here.
#
# A value is reported when any of these is true:
#   1. It is a literal, and its argument, variable, output or enclosing map has a sensitive name.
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
#   - Names ending in a word like "name", "id" or "arn" are taken to describe a secret, not
#     hold one, so a secret typed into one is missed.
#   - In a list of blocks or objects, only the innermost names are considered.
#   - A sensitive name holding a harmless literal, such as the name of a secret, is reported.
#   - Only the files given to Conftest are read. Git history is not scanned.
package pagar.secrets.hardcoded

# A sensitive word, optionally plural, ending the name or followed by a separator or digit.
_sensitive_word := `(?i)(password|passwd|pwd|passphrase|secret|token|credential|access_?key|api_?key|private_?key)s?`

_sensitive_name := concat("", [_sensitive_word, `([_-]|[0-9]|$)`])

_ends_with_sensitive_word := concat("", [_sensitive_word, `$`])

# Names ending in one of these describe a secret (its ID, its length, ...) and do not hold it.
_harmless_endings := {
	"age", "algorithm", "arn", "arns", "count", "day", "days", "description", "encryption", "endpoint", "engine", "expression", "file", "files", "format",
	"header", "host", "hour", "id", "ids", "length", "limit", "minute", "name", "names", "parameter", "path", "policy", "port", "prefix", "region", "rotation", "schedule", "second",
	"source", "stage", "stages", "status", "strategy", "ttl", "type", "units", "uri", "url", "user", "username",
	"validity", "version", "versions",
}

# Instance metadata setting ("required" / "optional"), not a token.
_harmless_names := {"http_tokens"}

# `name = "value"` or `"name": "value"` inside a longer string; captures the name and value.
# Quotes may be escaped (`\"`), as in jsonencode("{\"name\": \"value\"}").
_embedded_assignment := `([A-Za-z0-9_-]+)\\?"?\s*[=:]\s*\\?"([^"]+)"`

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
	msg := sprintf("%s holds a hardcoded secret (NIST PR.AA-01)", [_location(path)])
}

# 1. A literal under a sensitive name.
_secret_paths contains path if {
	walk(input, [path, value])
	_is_literal(value)
	names := _setting_names(path)
	not _is_harmless(names[count(names) - 1])
	_any_sensitive(names, value)
	not _is_offline_placeholder(path, value)
}

# 2. A sensitive name given a literal inside a longer string.
_secret_paths contains path if {
	walk(input, [path, text])
	is_string(text)
	some [_, name, quoted] in regex.find_all_string_submatch_n(_embedded_assignment, text, -1)
	value := trim_right(quoted, `\`) # the escape before a closing \"
	_is_literal(value)
	not _is_harmless(name)
	_is_sensitive(name, value)
}

# 3. A recognisable secret format.
_secret_paths contains path if {
	walk(input, [path, value])
	is_string(value)
	some pattern in _known_formats
	regex.match(pattern, value)
}

# The value's own name.
_any_sensitive(names, value) if _is_sensitive(names[count(names) - 1], value)

# An enclosing map, which must end in the word: `api_tokens = { prod = "..." }` holds secrets,
# `secrets_manager_access = { effect = "Allow" }` does not.
_any_sensitive(names, _) if {
	some name in array.slice(names, 0, count(names) - 1)
	regex.match(_ends_with_sensitive_word, name)
}

_is_sensitive(name, value) if {
	is_string(value)
	regex.match(_sensitive_name, _snake_case(name))
}

# Numbers are usually settings (password_reuse_prevention = 24), so the match is stricter.
_is_sensitive(name, value) if {
	is_number(value)
	regex.match(_ends_with_sensitive_word, name)
}

_is_harmless(name) if name in _harmless_names

_is_harmless(name) if {
	words := regex.split(`[_-]`, lower(_snake_case(name)))
	words[count(words) - 1] in _harmless_endings
}

# dbPasswordProd -> db_Password_Prod
_snake_case(name) := regex.replace(name, `([a-z0-9])([A-Z])`, "${1}_${2}")

_is_literal(value) if is_number(value)

_is_literal(value) if {
	is_string(value)
	value != ""
	not contains(value, "${")
	not regex.match(`^arn:aws[a-z-]*:`, value) # points at a secret, does not hold it
}

_is_offline_placeholder(path, value) if {
	path[0] == "provider"
	value == _offline_placeholder
}

# The names that describe a value, outermost first: any maps it sits in, then its own name.
# A list index does not end the chain at the tail (`passwords = ["..."]`), but earlier ones mark a
# block, and names outside the block (labels, block types) say nothing about the value.
_setting_names(path) := _names_in_block(path) if not _is_named_by_block(path)

# A variable's default and an output's value go by the name of their block:
# ["variable", <name>, 0, "default"] -> <name>.
_setting_names(path) := array.concat([path[1]], names) if {
	_is_named_by_block(path)
	names := [name | some i, name in _names_in_block(path); not _is_placeholder_name(path, i)]
}

_is_placeholder_name(path, 0) if _block_start(path) == 3

_names_in_block(path) := array.slice(path, _block_start(path), _last_name(path) + 1)

_last_name(path) := max([i | some i, segment in path; is_string(segment)])

_block_start(path) := max(starts | {0}) if {
	starts := {start | some i, segment in path; is_number(segment); i < _last_name(path); start := i + 1}
}

_is_named_by_block(path) if {
	path[0] == "variable"
	path[3] == "default"
}

_is_named_by_block(path) if {
	path[0] == "output"
	path[3] == "value"
}

# ["resource", "aws_db_instance", "main", 0, "password"] -> resource.aws_db_instance.main[0].password
_location(path) := trim_prefix(concat("", [_segment(segment) | some segment in path]), ".")

_segment(segment) := sprintf("[%d]", [segment]) if is_number(segment)

_segment(segment) := sprintf(".%s", [segment]) if is_string(segment)
