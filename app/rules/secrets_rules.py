import re
from typing import Optional
from app.parsers.base import NormalizedResource
from app.rules.base import BaseRule, RuleFinding

# Field names likely to contain secrets
_SECRET_FIELD_PATTERN = re.compile(
    r"(password|passwd|secret|api[_-]?key|access[_-]?key|private[_-]?key|token|credential|auth)",
    re.IGNORECASE,
)

# Patterns that indicate the value is NOT hardcoded (it's a reference)
_REFERENCE_PATTERN = re.compile(
    r"^\$\{|^var\.|^data\.|^local\.|^!Ref|^!Sub|^!GetAtt",
    re.IGNORECASE,
)

_MIN_SECRET_LENGTH = 6


def _looks_like_hardcoded(value) -> bool:
    # Non-string values (dicts = intrinsic functions like !Ref, !Sub; lists; bools) are not hardcoded literals.
    if not isinstance(value, str):
        return False
    if len(value) < _MIN_SECRET_LENGTH:
        return False
    if _REFERENCE_PATTERN.match(value.strip()):
        return False
    # Skip obvious placeholders
    if value.lower() in {"changeme", "placeholder", "example", "your-secret", "xxxxx", ""}:
        return False
    return True


def _scan_dict(d: dict, path: str = "") -> list[str]:
    """Recursively search a dict for fields with hardcoded secret-like values."""
    hits = []
    if not isinstance(d, dict):
        return hits
    for key, val in d.items():
        if _SECRET_FIELD_PATTERN.search(str(key)):
            # Pass val directly — _looks_like_hardcoded returns False for non-strings,
            # so dicts (CloudFormation !Ref / !Sub intrinsic functions) are never flagged.
            if _looks_like_hardcoded(val):
                hits.append(f"{path}.{key}" if path else key)
        if isinstance(val, dict):
            hits.extend(_scan_dict(val, f"{path}.{key}" if path else key))
        elif isinstance(val, list):
            for i, item in enumerate(val):
                hits.extend(_scan_dict(item, f"{path}.{key}[{i}]" if path else f"{key}[{i}]"))
    return hits


class HardcodedSecretsRule(BaseRule):
    rule_id = "SEC-001"
    title = "Hardcoded Secret Detected in IaC Configuration"
    description = (
        "A field with a name that suggests it contains a secret (password, key, token, etc.) "
        "has a hardcoded literal value. Hardcoded secrets in source code or IaC files can be "
        "accidentally committed to version control and exposed."
    )
    severity = "CRITICAL"
    remediation = (
        "Remove hardcoded secrets. Use AWS Secrets Manager, AWS Parameter Store (SecureString), "
        "or HashiCorp Vault to inject secrets at runtime. "
        "For Terraform, use data sources to retrieve secrets dynamically."
    )

    def check(self, resource: NormalizedResource) -> Optional[RuleFinding]:
        hits = _scan_dict(resource.properties)

        # For terraform_variable resources, also check if the variable NAME looks
        # like a secret and its default value is a hardcoded literal.
        if resource.resource_type == "terraform_variable":
            if _SECRET_FIELD_PATTERN.search(resource.resource_name):
                default_val = resource.properties.get("default", "")
                if _looks_like_hardcoded(str(default_val)):
                    hits.append(f"variable '{resource.resource_name}' default")

        if hits:
            finding = self._finding(resource)
            finding.description = (
                f"{self.description} Affected field(s): {', '.join(hits[:5])}."
            )
            return finding
        return None
