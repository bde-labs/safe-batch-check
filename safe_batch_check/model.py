from dataclasses import dataclass, field
from typing import List


@dataclass(frozen=True)
class Finding:
    location: str
    check_id: str
    severity: str
    message: str


@dataclass
class Report:
    findings: List[Finding] = field(default_factory=list)
    transactions: int = 0

    def add(self, location: str, check_id: str, severity: str, message: str) -> None:
        self.findings.append(Finding(location, check_id, severity, message))

    @property
    def has_error(self) -> bool:
        return any(item.severity == 'error' for item in self.findings)

    def count(self, severity: str) -> int:
        return sum(item.severity == severity for item in self.findings)
