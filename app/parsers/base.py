from dataclasses import dataclass, field
from abc import ABC, abstractmethod


@dataclass
class NormalizedResource:
    resource_type: str
    resource_name: str
    file_name: str
    source: str                          # "terraform" | "cloudformation"
    properties: dict = field(default_factory=dict)
    raw: dict = field(default_factory=dict)


class BaseParser(ABC):
    @abstractmethod
    def parse(self, content: str, file_name: str) -> list[NormalizedResource]:
        """Parse raw file content and return normalized resources."""
