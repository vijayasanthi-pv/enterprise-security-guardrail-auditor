from app.engine.scoring import calculate_risk_score, count_by_severity
from app.rules.base import RuleFinding


def _finding(severity):
    return RuleFinding("R-001", severity, "T", "D", "f.tf", "res", "type", "Fix.")


def test_empty_findings_zero_score():
    assert calculate_risk_score([]) == 0.0


def test_single_critical():
    assert calculate_risk_score([_finding("CRITICAL")]) == 25.0


def test_four_critical_caps_at_100():
    findings = [_finding("CRITICAL")] * 4
    assert calculate_risk_score(findings) == 100.0


def test_five_critical_still_100():
    findings = [_finding("CRITICAL")] * 5
    assert calculate_risk_score(findings) == 100.0


def test_mixed_severities():
    findings = [
        _finding("CRITICAL"),   # 25
        _finding("HIGH"),        # 10
        _finding("MEDIUM"),      # 5
        _finding("LOW"),         # 1
    ]
    assert calculate_risk_score(findings) == 41.0


def test_count_by_severity():
    findings = [_finding("CRITICAL"), _finding("CRITICAL"), _finding("HIGH"), _finding("LOW")]
    counts = count_by_severity(findings)
    assert counts["CRITICAL"] == 2
    assert counts["HIGH"] == 1
    assert counts["MEDIUM"] == 0
    assert counts["LOW"] == 1
