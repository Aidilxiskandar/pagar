# Pagar example: the INSECURE stack. Each planted violation is caught by a guardrail.
# This doubles as the answer key — see VIOLATIONS.md.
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
  bucket = "pagar-example-bad-data"
}

# VIOLATION 1 (s3_public_access): block_public_acls is false, so the bucket's ACLs
# can still make objects public.
resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = false
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# VIOLATION 2 (security_group_ingress): SSH open to the entire internet.
resource "aws_security_group" "admin" {
  name        = "pagar-example-bad-admin"
  description = "Admin tier"

  ingress {
    description = "SSH from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# VIOLATION 3 (s3_public_access): a bucket with no public access block at all.
resource "aws_s3_bucket" "logs" {
  bucket = "pagar-example-bad-logs"
}

# VIOLATION 4 (security_group_ingress): all traffic (protocol -1) open to the internet.
# Terraform plans this as from_port 0, to_port 0, protocol "-1" — it covers SSH and RDP.
resource "aws_security_group" "wide_open" {
  name        = "pagar-example-bad-wide-open"
  description = "Everything from anywhere"

  ingress {
    description = "All traffic from anywhere"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# A group with no inline rules, used as the target of the standalone rules below.
resource "aws_security_group" "standalone_target" {
  name        = "pagar-example-bad-standalone"
  description = "Rules attached separately"
}

# VIOLATION 5 (security_group_ingress): standalone rule resource, SSH open to the internet.
resource "aws_security_group_rule" "ssh_from_anywhere" {
  type              = "ingress"
  security_group_id = aws_security_group.standalone_target.id
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
}

# VIOLATION 6 (security_group_ingress): newer standalone rule resource, RDP open to the internet.
resource "aws_vpc_security_group_ingress_rule" "rdp_from_anywhere" {
  security_group_id = aws_security_group.standalone_target.id
  from_port         = 3389
  to_port           = 3389
  ip_protocol       = "tcp"
  cidr_ipv4         = "0.0.0.0/0"
}

# The data bucket is encrypted, so its only encryption/versioning mistake is violation 7.
resource "aws_s3_bucket_server_side_encryption_configuration" "data" {
  bucket = aws_s3_bucket.data.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# VIOLATION 7 (s3_encryption): versioning is suspended, so overwrites and deletes are permanent.
resource "aws_s3_bucket_versioning" "data" {
  bucket = aws_s3_bucket.data.id

  versioning_configuration {
    status = "Suspended"
  }
}

# VIOLATION 8 (s3_encryption): the logs bucket is versioned but has no encryption configuration.
resource "aws_s3_bucket_versioning" "logs" {
  bucket = aws_s3_bucket.logs.id

  versioning_configuration {
    status = "Enabled"
  }
}

# VIOLATION 9 (iam_wildcard): full admin, every action on every resource.
resource "aws_iam_policy" "admin" {
  name = "pagar-example-bad-admin"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}

# VIOLATION 10 (rds_encryption): storage_encrypted is left out, so storage is not encrypted.
resource "aws_db_instance" "unencrypted" {
  identifier                  = "pagar-example-bad-unencrypted"
  engine                      = "postgres"
  instance_class              = "db.t3.micro"
  allocated_storage           = 20
  username                    = "pagar"
  manage_master_user_password = true
  skip_final_snapshot         = true
  publicly_accessible         = false
}

# VIOLATION 11 (rds_encryption): encrypted, but given a public address.
resource "aws_db_instance" "public" {
  identifier                  = "pagar-example-bad-public"
  engine                      = "postgres"
  instance_class              = "db.t3.micro"
  allocated_storage           = 20
  username                    = "pagar"
  manage_master_user_password = true
  skip_final_snapshot         = true
  storage_encrypted           = true
  publicly_accessible         = true
}

# VIOLATION 12 (ebs_encryption): encryption is left out.
resource "aws_ebs_volume" "data" {
  availability_zone = "ap-southeast-1a"
  size              = 10
}

# VIOLATION 13 (ebs_encryption): the instance's root disk is explicitly unencrypted.
resource "aws_instance" "web" {
  ami           = "ami-12345678" # placeholder
  instance_type = "t3.micro"

  root_block_device {
    encrypted = false
  }
}

# VIOLATION 14 (cloudtrail_multiregion): only records activity in one region.
resource "aws_cloudtrail" "single_region" {
  name           = "pagar-example-bad-single-region"
  s3_bucket_name = aws_s3_bucket.logs.id
}

# VIOLATION 15 (cloudtrail_multiregion): covers every region, but logging is switched off.
resource "aws_cloudtrail" "switched_off" {
  name                  = "pagar-example-bad-switched-off"
  s3_bucket_name        = aws_s3_bucket.logs.id
  is_multi_region_trail = true
  enable_logging        = false
}

# VIOLATION 16 (iam_admin_attachment): full admin through AWS's own managed policy.
resource "aws_iam_role_policy_attachment" "admin" {
  role       = "pagar-example-bad-app"
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

# VIOLATION 17 (no_hardcoded_secrets): the database password is written in the code. This one
# is found by scanning this file, not the plan. The value is made up.
resource "aws_db_instance" "hardcoded_password" {
  identifier          = "pagar-example-bad-hardcoded-password"
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  allocated_storage   = 20
  username            = "pagar"
  password            = "not-a-real-password"
  skip_final_snapshot = true
  storage_encrypted   = true
  publicly_accessible = false
}
