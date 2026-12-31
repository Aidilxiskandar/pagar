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

# Database: encrypted, and reachable only from inside the network.
resource "aws_db_instance" "data" {
  identifier                  = "pagar-example-good-data"
  engine                      = "postgres"
  instance_class              = "db.t3.micro"
  allocated_storage           = 20
  username                    = "pagar"
  manage_master_user_password = true
  skip_final_snapshot         = true
  storage_encrypted           = true
  publicly_accessible         = false
}

resource "aws_ebs_volume" "data" {
  availability_zone = "ap-southeast-1a"
  size              = 10
  encrypted         = true
}

# The root disk is declared so that its encryption is visible in the plan.
resource "aws_instance" "web" {
  ami           = "ami-12345678" # placeholder
  instance_type = "t3.micro"

  root_block_device {
    encrypted = true
  }
}

# Launch templates take `encrypted` as a string, so this also exercises that form.
resource "aws_launch_template" "web" {
  name = "pagar-example-good-web"

  block_device_mappings {
    device_name = "/dev/sda1"

    ebs {
      encrypted = true
    }
  }
}

# Audit log for every region. A real deployment also needs a bucket policy for CloudTrail.
resource "aws_cloudtrail" "main" {
  name                  = "pagar-example-good-trail"
  s3_bucket_name        = aws_s3_bucket.data.id
  is_multi_region_trail = true
  enable_logging        = true
}

# An AWS-managed policy with limited access is fine.
resource "aws_iam_role_policy_attachment" "read_only" {
  role       = "pagar-example-good-auditor"
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}
