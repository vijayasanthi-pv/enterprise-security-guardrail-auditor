from typing import Optional
from app.parsers.base import NormalizedResource
from app.rules.base import BaseRule, RuleFinding


class RDSPubliclyAccessibleRule(BaseRule):
    rule_id = "RDS-001"
    title = "RDS Instance is Publicly Accessible"
    description = (
        "The RDS database instance has publicly_accessible set to true, "
        "meaning its endpoint is resolvable and reachable from the public internet."
    )
    severity = "CRITICAL"
    remediation = (
        "Set publicly_accessible to false. Place the RDS instance inside a private subnet "
        "and use a VPN, bastion host, or AWS PrivateLink for secure access."
    )

    def check(self, resource: NormalizedResource) -> Optional[RuleFinding]:
        props = resource.properties

        if resource.resource_type == "aws_db_instance":
            if str(props.get("publicly_accessible", "false")).lower() == "true":
                return self._finding(resource)

        elif resource.resource_type == "AWS::RDS::DBInstance":
            if str(props.get("PubliclyAccessible", "false")).lower() == "true":
                return self._finding(resource)

        return None
