# Pagar example: the SECURE reference stack. Passes every guardrail.
# No real AWS account is touched — the provider is configured to plan offline.

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "ap-southeast-1"
  # Fake placeholder keys: nothing is ever created, the plan runs fully offline.
  access_key                  = "test"
  secret_key                  = "test"
  skip_region_validation      = true
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}

resource "aws_s3_bucket" "data" {
  bucket = "pagar-example-good-data"
}

# Public access fully blocked (all four flags true).
resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Encryption at rest is set explicitly.
resource "aws_s3_bucket_server_side_encryption_configuration" "data" {
  bucket = aws_s3_bucket.data.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# Old object versions are kept, so overwrites and deletes can be undone.
resource "aws_s3_bucket_versioning" "data" {
  bucket = aws_s3_bucket.data.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_security_group" "web" {
  name        = "pagar-example-good-web"
  description = "Web tier"

  # HTTPS open to the world is fine (not an admin port).
  ingress {
    description = "HTTPS from anywhere"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # SSH restricted to the internal network only.
  ingress {
    description = "SSH from the internal network only"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}

# Standalone rule resources, restricted to the internal network.
resource "aws_security_group" "internal" {
  name        = "pagar-example-good-internal"
  description = "Internal tier"
}

resource "aws_security_group_rule" "ssh_internal" {
  type              = "ingress"
  security_group_id = aws_security_group.internal.id
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["10.0.0.0/8"]
}

resource "aws_vpc_security_group_ingress_rule" "rdp_internal" {
  security_group_id = aws_security_group.internal.id
  from_port         = 3389
  to_port           = 3389
  ip_protocol       = "tcp"
  cidr_ipv4         = "10.0.0.0/8"
}

# All traffic is fine when it only comes from the internal network.
resource "aws_vpc_security_group_ingress_rule" "all_internal" {
  security_group_id = aws_security_group.internal.id
  ip_protocol       = "-1"
  cidr_ipv4         = "10.0.0.0/8"
}

# IAM access limited to one action on one bucket. The bucket ARN is unknown until apply, so
# this also exercises the policy-document path of the IAM guardrail.
data "aws_iam_policy_document" "read_data" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.data.arn}/*"]
  }
}

resource "aws_iam_policy" "read_data" {
  name   = "pagar-example-good-read-data"
  policy = data.aws_iam_policy_document.read_data.json
}
