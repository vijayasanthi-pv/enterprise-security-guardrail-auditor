from typing import Optional
from app.parsers.base import NormalizedResource
from app.rules.base import BaseRule, RuleFinding

_TF_S3 = {"aws_s3_bucket", "aws_s3_bucket_acl"}
_CF_S3 = "AWS::S3::Bucket"

_PUBLIC_ACLS = {"public-read", "public-read-write", "public"}
_CF_PUBLIC_ACLS = {"PublicRead", "PublicReadWrite", "AuthenticatedRead"}


class S3PublicBucketRule(BaseRule):
    rule_id = "S3-001"
    title = "S3 Bucket Publicly Accessible via ACL"
    description = "The S3 bucket has a public ACL, making its contents accessible to anyone on the internet."
    severity = "CRITICAL"
    remediation = (
        "Set the bucket ACL to 'private' and enable S3 Block Public Access settings. "
        "Use bucket policies to grant specific, least-privilege access."
    )

    def check(self, resource: NormalizedResource) -> Optional[RuleFinding]:
        props = resource.properties

        if resource.resource_type in _TF_S3:
            acl = str(props.get("acl", "")).lower()
            if acl in _PUBLIC_ACLS:
                return self._finding(resource)

        elif resource.resource_type == _CF_S3:
            acl = str(props.get("AccessControl", ""))
            if acl in _CF_PUBLIC_ACLS:
                return self._finding(resource)

        return None


class S3EncryptionMissingRule(BaseRule):
    rule_id = "S3-002"
    title = "S3 Bucket Encryption Not Configured"
    description = "The S3 bucket does not have server-side encryption enabled, leaving stored data unencrypted at rest."
    severity = "HIGH"
    remediation = (
        "Enable server-side encryption using AES-256 or AWS KMS. "
        "In Terraform: add an aws_s3_bucket_server_side_encryption_configuration resource. "
        "In CloudFormation: add a BucketEncryption property."
    )

    def check(self, resource: NormalizedResource) -> Optional[RuleFinding]:
        props = resource.properties

        if resource.resource_type == "aws_s3_bucket":
            # Encryption is typically a separate resource, but flag if explicit
            # encryption block is present and empty, or check for known flag
            if "server_side_encryption_configuration" in props:
                sse = props["server_side_encryption_configuration"]
                if not sse:
                    return self._finding(resource)
            # If no encryption field at all on a bucket that also sets acl/bucket name, flag it
            has_bucket_config = "bucket" in props or "acl" in props
            has_encryption = bool(props.get("server_side_encryption_configuration"))
            if has_bucket_config and not has_encryption:
                return self._finding(resource)

        elif resource.resource_type == _CF_S3:
            if "BucketEncryption" not in props:
                return self._finding(resource)

        return None
