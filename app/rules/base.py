from dataclasses import dataclass
from typing import Optional
from abc import ABC, abstractmethod
from app.parsers.base import NormalizedResource


@dataclass
class RuleFinding:
    rule_id: str
    severity: str       # CRITICAL | HIGH | MEDIUM | LOW
    title: str
    description: str
    file_name: str
    resource_name: str
    resource_type: str
    remediation: str


class BaseRule(ABC):
    rule_id: str
    title: str
    description: str
    severity: str
    remediation: str

    @abstractmethod
    def check(self, resource: NormalizedResource) -> Optional[RuleFinding]:
        """Return a RuleFinding if the resource violates this rule, else None."""

    def _finding(self, resource: NormalizedResource) -> RuleFinding:
        return RuleFinding(
            rule_id=self.rule_id,
            severity=self.severity,
            title=self.title,
            description=self.description,
            file_name=resource.file_name,
            resource_name=resource.resource_name,
            resource_type=resource.resource_type,
            remediation=self.remediation,
        )
