import json
from typing import Optional
from app.parsers.base import NormalizedResource
from app.rules.base import BaseRule, RuleFinding

_TF_IAM = {"aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy"}
_CF_IAM = {"AWS::IAM::Policy", "AWS::IAM::ManagedPolicy", "AWS::IAM::Role"}


def _get_statements(resource: NormalizedResource) -> list[dict]:
    props = resource.properties

    if resource.resource_type in _TF_IAM:
        policy_raw = props.get("policy", "")
        if isinstance(policy_raw, str):
            try:
                policy_doc = json.loads(policy_raw)
                return policy_doc.get("Statement", [])
            except (json.JSONDecodeError, AttributeError):
                # Fallback: search raw string for wildcards
                return [{"_raw": policy_raw}]
        if isinstance(policy_raw, dict):
            return policy_raw.get("Statement", [])

    elif resource.resource_type in _CF_IAM:
        policy_doc = props.get("PolicyDocument") or props.get("AssumeRolePolicyDocument", {})
        if isinstance(policy_doc, dict):
            return policy_doc.get("Statement", [])

    return []


def _wildcard_in_field(statements: list, field: str) -> bool:
    for stmt in statements:
        if "_raw" in stmt:
            # String-level check as fallback
            return f'"{field}": "*"' in stmt["_raw"] or f'"{field}":"*"' in stmt["_raw"]
        val = stmt.get(field, "")
        if val == "*":
            return True
        if isinstance(val, list) and "*" in val:
            return True
    return False


class IAMWildcardActionRule(BaseRule):
    rule_id = "IAM-001"
    title = "IAM Policy Grants Wildcard Action (*)"
    description = "An IAM policy statement uses Action: '*', granting all AWS API actions to the principal."
    severity = "HIGH"
    remediation = (
        "Replace Action: '*' with the specific AWS actions required by the workload. "
        "Follow the principle of least privilege and restrict permissions to only what is necessary."
    )

    def check(self, resource: NormalizedResource) -> Optional[RuleFinding]:
        if resource.resource_type not in _TF_IAM | _CF_IAM:
            return None
        stmts = _get_statements(resource)
        if _wildcard_in_field(stmts, "Action"):
            return self._finding(resource)
        return None


class IAMWildcardResourceRule(BaseRule):
    rule_id = "IAM-002"
    title = "IAM Policy Grants Wildcard Resource (*)"
    description = "An IAM policy statement uses Resource: '*', applying permissions to all AWS resources."
    severity = "HIGH"
    remediation = (
        "Replace Resource: '*' with the specific ARN(s) of the resources the principal needs to access. "
        "Scope down permissions to individual resource ARNs where possible."
    )

    def check(self, resource: NormalizedResource) -> Optional[RuleFinding]:
        if resource.resource_type not in _TF_IAM | _CF_IAM:
            return None
        stmts = _get_statements(resource)
        if _wildcard_in_field(stmts, "Resource"):
            return self._finding(resource)
        return None
