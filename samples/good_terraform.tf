# ============================================================
# GOOD Terraform sample — secure, fully compliant configuration
# Upload this file to verify 0 findings and a Risk Score of 0.
# Every rule in this scanner should PASS on this file.
# ============================================================

# S3-001 PASS: bucket has no public ACL ("private" ACL is safe)
# S3-002 PASS: encryption covered by linked aws_s3_bucket_server_side_encryption_configuration
resource "aws_s3_bucket" "private_bucket" {
  bucket = "my-private-secure-bucket"
}

resource "aws_s3_bucket_acl" "private_bucket_acl" {
  bucket = aws_s3_bucket.private_bucket.id
  acl    = "private"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "private_bucket_sse" {
  bucket = aws_s3_bucket.private_bucket.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "private_bucket_block" {
  bucket                  = aws_s3_bucket.private_bucket.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# SG-001 PASS: SSH is restricted to corporate VPN range, not 0.0.0.0/0
# SG-002 PASS: no RDP rule at all
# SG-003 PASS: no all-ports / all-protocol rule open to internet
resource "aws_security_group" "restricted_sg" {
  name        = "restricted-sg"
  description = "HTTPS from internet; SSH from corporate IP only"

  ingress {
    description = "HTTPS from anywhere"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "SSH from corporate VPN only"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# IAM-001 PASS: Action is a specific list, not "*"
# IAM-002 PASS: Resource is a specific ARN, not "*"
resource "aws_iam_policy" "scoped_s3_policy" {
  name        = "scoped-s3-read-policy"
  description = "Read-only access to a specific S3 bucket"
  policy      = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"s3:GetObject\",\"s3:ListBucket\"],\"Resource\":[\"arn:aws:s3:::my-private-secure-bucket\",\"arn:aws:s3:::my-private-secure-bucket/*\"]}]}"
}

# RDS-001 PASS: publicly_accessible is false
# SEC-001 PASS: password is a variable reference, not a hardcoded literal
resource "aws_db_instance" "private_rds" {
  identifier          = "secure-database"
  engine              = "mysql"
  engine_version      = "8.0"
  instance_class      = "db.t3.micro"
  allocated_storage   = 20
  publicly_accessible = false
  username            = "admin"
  password            = var.db_master_password
  skip_final_snapshot = false
  storage_encrypted   = true
}

# EBS-001 PASS: encrypted is true
resource "aws_ebs_volume" "encrypted_volume" {
  availability_zone = "us-east-1a"
  size              = 100
  encrypted         = true
  kms_key_id        = "arn:aws:kms:us-east-1:123456789012:key/mrk-abc123"

  tags = {
    Name = "secure-data-volume"
  }
}

# SEC-001 PASS: variable name looks like a secret but has NO default value
# (password is injected at runtime from AWS Secrets Manager)
variable "db_master_password" {
  description = "Database master password — injected from AWS Secrets Manager at runtime."
  type        = string
  sensitive   = true
}
