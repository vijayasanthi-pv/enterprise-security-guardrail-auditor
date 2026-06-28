from typing import Optional
from app.parsers.base import NormalizedResource
from app.rules.base import BaseRule, RuleFinding


class EBSEncryptionDisabledRule(BaseRule):
    rule_id = "EBS-001"
    title = "EBS Volume Encryption Disabled"
    description = (
        "The EBS volume does not have encryption enabled. "
        "Unencrypted volumes expose data at rest to anyone with physical or API access."
    )
    severity = "HIGH"
    remediation = (
        "Set encrypted = true on all EBS volumes. "
        "Enable EBS encryption by default in your AWS account to automatically encrypt new volumes. "
        "Use a KMS CMK for additional control."
    )

    def check(self, resource: NormalizedResource) -> Optional[RuleFinding]:
        props = resource.properties

        if resource.resource_type == "aws_ebs_volume":
            encrypted = props.get("encrypted")
            # Flag if explicitly false or if key is absent (default is unencrypted)
            if encrypted is None or str(encrypted).lower() == "false":
                return self._finding(resource)

        elif resource.resource_type == "AWS::EC2::Volume":
            encrypted = props.get("Encrypted")
            if encrypted is None or str(encrypted).lower() == "false":
                return self._finding(resource)

        return None
