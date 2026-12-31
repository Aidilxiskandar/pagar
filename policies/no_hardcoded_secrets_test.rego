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

# --- Names that are plural, suffixed or wrap a collection ---

test_deny_plural_and_suffixed_names if {
	every name in [
		"passwords", "api_tokens", "credentials", "db_password_prod", "password_1", "secret-backup", "private_key_pem",
	] {
		count(denials(db({name: "made-up"}))) == 1
	}
}

test_deny_secret_inside_map if {
	every value in [{"prod": "made-up"}, {"prod": ["made-up"]}, {"prod": {"db": "made-up"}}] {
		count(denials({"locals": [{"api_tokens": value}]})) == 1
	}
}

test_deny_variable_with_collection_default if {
	every value in [["made-up"], {"prod": "made-up"}, {"prod": {"main": "made-up"}}] {
		count(denials({"variable": {"db_password": [{"default": value}]}})) == 1
	}
}

test_deny_embedded_secret_containing_dollar_sign if {
	count(denials(db({"settings": `${jsonencode({ password = "ma$de-up$" })}`}))) == 1
}

# Settings about a secret, not the secret itself.
test_allow_settings_about_secrets if {
	every attributes in [
		{"http_tokens": "optional"},
		{"master_user_secret_kms_key_id": "alias/db"},
		{"secret_arn": "arn:aws:secretsmanager:x"},
		{"password_policy": "strict"},
		{"auth_token_update_strategy": "ROTATE"},
		{"access_token_validity": 60},
		{"password_reuse_prevention": 24},
		{"shared_credentials_files": ["~/.aws/credentials"]},
		{"tokenizer": "standard"},
		{"settings": `{"token_type": "Bearer"}`},
	] {
		count(denials(db(attributes))) == 0
	}
}

test_allow_harmless_keys_in_sensitive_map if {
	tf := {"variable": {"db_credentials": [{"default": {"username": "pagar", "host": "db.internal"}}]}}
	count(denials(tf)) == 0
}

# A resource called "db_password" does not make its other arguments secret.
test_allow_sensitive_block_label if {
	tf := {"resource": {"aws_secretsmanager_secret": {"db_password": [{"description": "app", "tags": {"Team": "web"}}]}}}
	count(denials(tf)) == 0
}

# Same for a nested block, which holds settings rather than secret values.
test_allow_settings_in_sensitive_block if {
	count(denials(db({"secret": [{"optional": "yes"}]}))) == 0
}

# --- Cases found by scanning public Terraform modules (terraform-aws-modules) ---

test_deny_secrets_as_written_in_public_modules if {
	every attributes in [
		{"auth_token": "Made-Up-Token-123!"},
		{"password_wo": "MadeUpPassword"},
		{"default_user": {"passwords": ["made-up-password"]}},
		{"users": {"curly": {"authentication_mode": {"passwords": ["made-up-password"]}}}},
	] {
		count(denials({"module": {"db": [attributes]}})) == 1
	}
}

test_allow_settings_as_written_in_public_modules if {
	every attributes in [
		{"policy_statements": {"secrets_manager_get_value": {"effect": "Allow", "actions": ["secretsmanager:GetSecretValue"]}}},
		{"master_user_password_rotation_schedule_expression": "rate(15 days)"},
		{"repositoryCredentials": {"credentialsParameter": "arn:aws:secretsmanager:eu-west-1:123456789012:secret:x"}},
		{"secret": "arn:aws-cn:secretsmanager:cn-north-1:123456789012:secret:x"},
		{"tokens_per_minute": "100"},
	] {
		count(denials({"module": {"db": [attributes]}})) == 0
	}
}

test_deny_camel_case_and_short_names if {
	every name in ["dbPasswordProd", "apiKeyBackup", "pwd", "DB_PWD"] {
		count(denials(db({name: "made-up"}))) == 1
	}
}

test_deny_secret_inside_escaped_json if {
	count(denials(db({"settings": `${jsonencode("{\"password\": \"made-up\"}")}`}))) == 1
}

test_allow_empty_secret_inside_escaped_json if {
	count(denials(db({"settings": `${jsonencode("{\"password\": \"\"}")}`}))) == 0
}

# The block's own name decides here, exactly as an argument's name would.
test_variable_name_treated_like_argument_name if {
	count(denials({"variable": {"db_password_prod": [{"default": "made-up"}]}})) == 1
	count(denials({"variable": {"password_policy": [{"default": "strict"}]}})) == 0
}
