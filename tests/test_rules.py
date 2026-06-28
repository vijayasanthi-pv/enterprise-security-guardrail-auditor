import pytest
from app.parsers.base import NormalizedResource
from app.rules.s3_rules import S3PublicBucketRule, S3EncryptionMissingRule
from app.rules.sg_rules import SSHOpenRule, RDPOpenRule, AllPortsOpenRule
from app.rules.iam_rules import IAMWildcardActionRule, IAMWildcardResourceRule
from app.rules.rds_rules import RDSPubliclyAccessibleRule
from app.rules.ebs_rules import EBSEncryptionDisabledRule
from app.rules.secrets_rules import HardcodedSecretsRule


def _res(rtype, name, props, source="terraform"):
    return NormalizedResource(rtype, name, "test.tf", source, props)


# ── S3 ────────────────────────────────────────────────────────────────────────

def test_s3_public_bucket_terraform_fires():
    r = _res("aws_s3_bucket", "bucket", {"bucket": "x", "acl": "public-read"})
    assert S3PublicBucketRule().check(r) is not None

def test_s3_public_bucket_private_no_fire():
    r = _res("aws_s3_bucket", "bucket", {"bucket": "x", "acl": "private"})
    assert S3PublicBucketRule().check(r) is None

def test_s3_public_bucket_cloudformation_fires():
    r = _res("AWS::S3::Bucket", "Bucket", {"AccessControl": "PublicRead"}, "cloudformation")
    assert S3PublicBucketRule().check(r) is not None

def test_s3_encryption_missing_cf_fires():
    r = _res("AWS::S3::Bucket", "Bucket", {"BucketName": "x"}, "cloudformation")
    assert S3EncryptionMissingRule().check(r) is not None

def test_s3_encryption_present_cf_no_fire():
    r = _res("AWS::S3::Bucket", "Bucket",
             {"BucketEncryption": {"ServerSideEncryptionConfiguration": []}}, "cloudformation")
    assert S3EncryptionMissingRule().check(r) is None


# ── Security Groups ───────────────────────────────────────────────────────────

def test_ssh_open_fires():
    r = _res("aws_security_group", "sg", {
        "ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]
    })
    assert SSHOpenRule().check(r) is not None

def test_ssh_restricted_no_fire():
    r = _res("aws_security_group", "sg", {
        "ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["10.0.0.0/8"]}]
    })
    assert SSHOpenRule().check(r) is None

def test_rdp_open_fires():
    r = _res("aws_security_group", "sg", {
        "ingress": [{"from_port": 3389, "to_port": 3389, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]
    })
    assert RDPOpenRule().check(r) is not None

def test_all_ports_open_fires():
    r = _res("aws_security_group", "sg", {
        "ingress": [{"from_port": 0, "to_port": 65535, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]
    })
    assert AllPortsOpenRule().check(r) is not None

def test_sg_cloudformation_ssh_fires():
    r = _res("AWS::EC2::SecurityGroup", "SG", {
        "SecurityGroupIngress": [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "CidrIp": "0.0.0.0/0"}]
    }, "cloudformation")
    assert SSHOpenRule().check(r) is not None


# ── IAM ───────────────────────────────────────────────────────────────────────

def test_iam_wildcard_action_fires():
    policy = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}'
    r = _res("aws_iam_policy", "policy", {"policy": policy})
    assert IAMWildcardActionRule().check(r) is not None

def test_iam_wildcard_resource_fires():
    policy = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}'
    r = _res("aws_iam_policy", "policy", {"policy": policy})
    assert IAMWildcardResourceRule().check(r) is not None

def test_iam_scoped_no_fire():
    policy = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::bucket/*"]}]}'
    r = _res("aws_iam_policy", "policy", {"policy": policy})
    assert IAMWildcardActionRule().check(r) is None
    assert IAMWildcardResourceRule().check(r) is None

def test_iam_cf_wildcard_fires():
    r = _res("AWS::IAM::Policy", "Policy", {
        "PolicyDocument": {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
        }
    }, "cloudformation")
    assert IAMWildcardActionRule().check(r) is not None


# ── RDS ───────────────────────────────────────────────────────────────────────

def test_rds_public_fires():
    r = _res("aws_db_instance", "db", {"publicly_accessible": True})
    assert RDSPubliclyAccessibleRule().check(r) is not None

def test_rds_private_no_fire():
    r = _res("aws_db_instance", "db", {"publicly_accessible": False})
    assert RDSPubliclyAccessibleRule().check(r) is None

def test_rds_cf_public_fires():
    r = _res("AWS::RDS::DBInstance", "DB", {"PubliclyAccessible": True}, "cloudformation")
    assert RDSPubliclyAccessibleRule().check(r) is not None


# ── EBS ───────────────────────────────────────────────────────────────────────

def test_ebs_unencrypted_fires():
    r = _res("aws_ebs_volume", "vol", {"size": 100, "encrypted": False})
    assert EBSEncryptionDisabledRule().check(r) is not None

def test_ebs_missing_encryption_fires():
    r = _res("aws_ebs_volume", "vol", {"size": 100})
    assert EBSEncryptionDisabledRule().check(r) is not None

def test_ebs_encrypted_no_fire():
    r = _res("aws_ebs_volume", "vol", {"size": 100, "encrypted": True})
    assert EBSEncryptionDisabledRule().check(r) is None

def test_ebs_cf_unencrypted_fires():
    r = _res("AWS::EC2::Volume", "Vol", {"Encrypted": False, "AvailabilityZone": "us-east-1a"}, "cloudformation")
    assert EBSEncryptionDisabledRule().check(r) is not None


# ── Secrets ───────────────────────────────────────────────────────────────────

def test_hardcoded_password_fires():
    r = _res("terraform_variable", "db_password", {"default": "SuperSecretPassword123"})
    assert HardcodedSecretsRule().check(r) is not None

def test_variable_reference_no_fire():
    r = _res("aws_db_instance", "db", {"password": "var.db_password"})
    assert HardcodedSecretsRule().check(r) is None

def test_short_value_no_fire():
    r = _res("terraform_variable", "token", {"default": "abc"})
    assert HardcodedSecretsRule().check(r) is None

def test_hardcoded_api_key_fires():
    r = _res("aws_lambda_function", "fn", {"environment": {"api_key": "sk-live-abcdefghij1234567890"}})
    assert HardcodedSecretsRule().check(r) is not None
