
from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class Finding:
    check_id: str
    title: str
    severity: str
    endpoint: str
    evidence: str
    recommendation: str

    confidence: str = "MEDIUM"
    impact: str = "Potential security impact requires review."
    cwe: str | None = None
    references: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
