# ============================================================
# RISKY Terraform sample — intentionally vulnerable
# Upload this file to trigger all 10 security rules.
# Expected result: Risk Score ~100, CRITICAL + HIGH findings.
# ============================================================

# S3-001: Public bucket via ACL
resource "aws_s3_bucket" "public_bucket" {
  bucket = "my-totally-public-bucket"
  acl    = "public-read"
}

# S3-002: S3 bucket with no encryption
resource "aws_s3_bucket" "unencrypted_bucket" {
  bucket = "my-unencrypted-bucket"
}

# SG-001 + SG-002 + SG-003: SSH, RDP, and all-ports open
resource "aws_security_group" "wide_open_sg" {
  name        = "wide-open-sg"
  description = "Dangerously permissive security group"

  ingress {
    description = "SSH from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "RDP from anywhere"
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "All traffic from anywhere"
    from_port   = 0
    to_port     = 65535
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# IAM-001 + IAM-002: Wildcard action and resource
resource "aws_iam_policy" "admin_wildcard_policy" {
  name        = "admin-wildcard-policy"
  description = "Overly permissive IAM policy"
  policy      = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}]}"
}

# RDS-001: Publicly accessible RDS
resource "aws_db_instance" "public_rds" {
  identifier          = "prod-database"
  engine              = "mysql"
  engine_version      = "8.0"
  instance_class      = "db.t3.micro"
  allocated_storage   = 20
  publicly_accessible = true
  username            = "admin"
  password            = "SuperSecret123!"
  skip_final_snapshot = true
}

# EBS-001: Encryption disabled
resource "aws_ebs_volume" "unencrypted_volume" {
  availability_zone = "us-east-1a"
  size              = 100
  encrypted         = false

  tags = {
    Name = "prod-data-volume"
  }
}

# SEC-001: Hardcoded API key in variable default
variable "third_party_api_key" {
  description = "API key for third-party service"
  default     = "sk-live-abc123XYZ789hardcodedsecret"
}

# SEC-001: Hardcoded database password in variable default
variable "db_password" {
  description = "Database password"
  default     = "HardcodedP@ssw0rd!"
}
