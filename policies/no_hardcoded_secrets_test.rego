# Unit tests for the hardcoded secrets guardrail.
# Fixtures are shaped like `conftest parse --parser hcl2` output, not plan JSON.
# Every secret below is made up. Realistic formats are assembled from parts so that secret
# scanners do not mistake this file for a leak.
package pagar.secrets.hardcoded_test

import data.pagar.secrets.hardcoded

denials(tf) := result if {
	result := hardcoded.deny with input as tf
}

db(attributes) := {"resource": {"aws_db_instance": {"main": [attributes]}}}

aws_provider(attributes) := {"provider": {"aws": [attributes]}}

fake_access_key_id := concat("", ["AKIA", "ABCDEFGHIJKLMNOP"])

# --- Secrets in arguments with a sensitive name ---

test_deny_literal_password if {
	result := denials(db({"password": "made-up"}))
	count(result) == 1
	some msg in result
	contains(msg, "resource.aws_db_instance.main[0].password")
}

test_message_never_shows_the_secret if {
	every msg in denials(db({"password": "made-up"})) {
		not contains(msg, "made-up")
	}
}

test_deny_every_sensitive_name if {
	every name in [
		"password", "master_password", "DB_PASSWORD", "dbPassword", "password_wo", "passphrase",
		"client_secret", "secret_key", "access_key", "api_key", "private_key", "auth_token",
		"secret_string",
	] {
		count(denials(db({name: "made-up"}))) == 1
	}
}

test_deny_numeric_password if {
	count(denials(db({"password": 12345678}))) == 1
}

test_deny_secret_inside_list if {
	count(denials(db({"auth_token": ["made-up"]}))) == 1
}

test_deny_nested_block if {
	count(denials(db({"connection": [{"password": "made-up"}]}))) == 1
}

test_deny_module_argument if {
	count(denials({"module": {"db": [{"source": "./db", "db_password": "made-up"}]}})) == 1
}

test_deny_local if {
	count(denials({"locals": [{"api_token": "made-up"}]})) == 1
}

test_deny_tfvars_value if {
	count(denials({"db_password": "made-up"})) == 1
}

test_deny_each_provider_block if {
	tf := {"provider": {"aws": [{"secret_key": "made-up"}, {"secret_key": "made-up"}]}}
	count(denials(tf)) == 2
}

# --- Variables and outputs carry the name on the block, not the argument ---

test_deny_variable_default if {
	result := denials({"variable": {"db_password": [{"default": "made-up", "type": "${string}"}]}})
	count(result) == 1
	some msg in result
	contains(msg, "variable.db_password")
}

test_deny_output_value if {
	count(denials({"output": {"db_password": [{"value": "made-up"}]}})) == 1
}

test_allow_variable_without_default if {
	tf := {"variable": {"db_password": [{"type": "${string}", "sensitive": true, "description": "Set at run time"}]}}
	count(denials(tf)) == 0
}

# --- Secrets inside expressions and embedded text ---

test_deny_secret_inside_jsonencode if {
	tf := db({"settings": `${jsonencode({ username = "u", password = "made-up" })}`})
	count(denials(tf)) == 1
}

test_deny_secret_inside_embedded_json if {
	count(denials(db({"settings": `{"password": "made-up"}`}))) == 1
}

test_allow_reference_inside_jsonencode if {
	every text in [
		`${jsonencode({ password = var.db_password })}`,
		`${jsonencode({ password = "${var.db_password}" })}`,
		`${var.db_password == "" ? 1 : 0}`,
	] {
		count(denials(db({"settings": text}))) == 0
	}
}

# --- Recognisable secret formats, whatever the argument is called ---

test_deny_known_formats_anywhere if {
	every secret in [
		fake_access_key_id,
		concat("", ["ASIA", "ABCDEFGHIJKLMNOP"]),
		concat("", ["-----BEGIN RSA ", "PRIVATE KEY-----"]),
		concat("", ["-----BEGIN ", "PRIVATE KEY-----"]),
		concat("", ["ghp", "_abcdefghijklmnopqrstuvwxyz0123456789"]),
	] {
		count(denials(db({"description": sprintf("note: %s", [secret])}))) == 1
	}
}

# --- Values that are not secrets ---

test_allow_references if {
	every value in ["${var.db_password}", "${random_password.db.result}", "${file(\"key.pem\")}"] {
		count(denials(db({"password": value}))) == 0
	}
}

test_allow_harmless_values if {
	every attributes in [
		{"password": ""},
		{"password": null},
		{"manage_master_user_password": true},
		{"username": "pagar"},
		{"http_tokens": "required"},
		{"password_length": 20},
		{"secret_name": "app/db"},
	] {
		count(denials(db(attributes))) == 0
	}
}

# --- The offline placeholder ---

test_allow_placeholder_provider_keys if {
	count(denials(aws_provider({"access_key": "test", "secret_key": "test"}))) == 0
}

test_deny_real_looking_provider_keys if {
	count(denials(aws_provider({"access_key": fake_access_key_id, "secret_key": "test"}))) == 1
	count(denials(aws_provider({"secret_key": "test1"}))) == 1
}

# The placeholder is only accepted on a provider: "test" is a bad but usable password.
test_deny_placeholder_outside_provider if {
	count(denials(db({"password": "test"}))) == 1
}

# --- Plan JSON ---

# A password passed in properly through a variable is still in the plan in plain text.
test_ignores_plan_json if {
	tf := {"planned_values": {"root_module": {"resources": [{"values": {"password": "made-up"}}]}}}
	count(denials(tf)) == 0
}
