from app.rules.base import RuleFinding

_WEIGHTS = {"CRITICAL": 25, "HIGH": 10, "MEDIUM": 5, "LOW": 1}


def calculate_risk_score(findings: list[RuleFinding]) -> float:
    """
    Weighted sum of findings by severity, capped at 100.
    CRITICAL=25, HIGH=10, MEDIUM=5, LOW=1
    """
    total = sum(_WEIGHTS.get(f.severity, 0) for f in findings)
    return min(100.0, float(total))


def count_by_severity(findings: list[RuleFinding]) -> dict[str, int]:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        if f.severity in counts:
            counts[f.severity] += 1
    return counts
