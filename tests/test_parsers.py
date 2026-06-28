import pytest
from app.parsers.terraform import TerraformParser
from app.parsers.cloudformation import CloudFormationParser

TF = TerraformParser()
CF = CloudFormationParser()


def test_terraform_parses_s3_bucket():
    hcl = '''
resource "aws_s3_bucket" "example" {
  bucket = "my-bucket"
  acl    = "public-read"
}
'''
    resources = TF.parse(hcl, "test.tf")
    assert any(r.resource_type == "aws_s3_bucket" for r in resources)
    bucket = next(r for r in resources if r.resource_type == "aws_s3_bucket")
    assert bucket.properties.get("acl") == "public-read"
    assert bucket.source == "terraform"


def test_terraform_parses_variable():
    hcl = '''
variable "db_password" {
  default = "supersecret"
}
'''
    resources = TF.parse(hcl, "vars.tf")
    var = next((r for r in resources if r.resource_type == "terraform_variable"), None)
    assert var is not None
    assert var.properties.get("default") == "supersecret"


def test_terraform_invalid_hcl():
    with pytest.raises(ValueError, match="Failed to parse Terraform"):
        TF.parse("this is not valid HCL !!!##", "bad.tf")


def test_cloudformation_parses_yaml():
    yaml_content = """
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  MyBucket:
    Type: AWS::S3::Bucket
    Properties:
      AccessControl: PublicRead
"""
    resources = CF.parse(yaml_content, "template.yaml")
    assert len(resources) == 1
    r = resources[0]
    assert r.resource_type == "AWS::S3::Bucket"
    assert r.resource_name == "MyBucket"
    assert r.properties["AccessControl"] == "PublicRead"
    assert r.source == "cloudformation"


def test_cloudformation_parses_json():
    import json
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "MyVolume": {
                "Type": "AWS::EC2::Volume",
                "Properties": {"Encrypted": False, "AvailabilityZone": "us-east-1a", "Size": 20}
            }
        }
    }
    resources = CF.parse(json.dumps(template), "template.json")
    assert len(resources) == 1
    assert resources[0].resource_type == "AWS::EC2::Volume"


def test_cloudformation_empty_resources():
    yaml_content = 'AWSTemplateFormatVersion: "2010-09-09"\nResources: {}\n'
    resources = CF.parse(yaml_content, "empty.yaml")
    assert resources == []
