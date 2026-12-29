#!/usr/bin/env bash
# Generate Terraform plan JSON for an example stack so Conftest can evaluate it.
# No real AWS account is touched — the example providers plan offline.
#
# Usage: scripts/plan.sh examples/good
set -euo pipefail

dir="${1:?usage: scripts/plan.sh <terraform-dir>}"

cd "$dir"
terraform init -backend=false -input=false >/dev/null
terraform plan -out=tfplan -input=false >/dev/null
terraform show -json tfplan >plan.json
echo "wrote ${dir%/}/plan.json"
