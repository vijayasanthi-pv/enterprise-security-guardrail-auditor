import re
from sqlalchemy.orm import Session
from app.parsers.terraform import TerraformParser
from app.parsers.cloudformation import CloudFormationParser
from app.rules import ALL_RULES
from app.engine.scoring import calculate_risk_score, count_by_severity
from app.models.scan import Scan
from app.models.finding import Finding


def _buckets_with_linked_sse(resources) -> set:
    """Return aws_s3_bucket resource names that have a separate SSE resource pointing to them."""
    covered = set()
    for res in resources:
        if res.resource_type == "aws_s3_bucket_server_side_encryption_configuration":
            bucket_ref = str(res.properties.get("bucket", ""))
            # Reference is "${aws_s3_bucket.NAME.id}" or "aws_s3_bucket.NAME.id"
            m = re.search(r'aws_s3_bucket\.(\w+)', bucket_ref)
            if m:
                covered.add(m.group(1))
    return covered


def _detect_type(file_name: str) -> str:
    name = file_name.lower()
    if name.endswith(".tf"):
        return "terraform"
    if name.endswith((".yaml", ".yml", ".json")):
        return "cloudformation"
    raise ValueError(f"Unsupported file type: '{file_name}'. Expected .tf, .yaml, .yml, or .json")


def run_scan(file_name: str, content: str, db: Session) -> Scan:
    file_type = _detect_type(file_name)

    if file_type == "terraform":
        parser = TerraformParser()
    else:
        parser = CloudFormationParser()

    resources = parser.parse(content, file_name)

    # Cross-resource index: Terraform S3 buckets covered by a linked SSE resource
    sse_covered = _buckets_with_linked_sse(resources) if file_type == "terraform" else set()

    rule_findings = []
    for resource in resources:
        for rule in ALL_RULES:
            finding = rule.check(resource)
            if finding:
                rule_findings.append(finding)

    # Suppress S3-002 false positives where a separate SSE resource covers the bucket
    rule_findings = [
        f for f in rule_findings
        if not (f.rule_id == "S3-002"
                and f.resource_type == "aws_s3_bucket"
                and f.resource_name in sse_covered)
    ]

    score = calculate_risk_score(rule_findings)
    counts = count_by_severity(rule_findings)

    scan = Scan(
        file_name=file_name,
        file_type=file_type,
        status="completed",
        risk_score=score,
        total_findings=len(rule_findings),
        critical_count=counts["CRITICAL"],
        high_count=counts["HIGH"],
        medium_count=counts["MEDIUM"],
        low_count=counts["LOW"],
    )
    db.add(scan)
    db.flush()  # get scan.id without committing

    for rf in rule_findings:
        db.add(Finding(
            scan_id=scan.id,
            rule_id=rf.rule_id,
            severity=rf.severity,
            title=rf.title,
            description=rf.description,
            file_name=rf.file_name,
            resource_name=rf.resource_name,
            resource_type=rf.resource_type,
            remediation=rf.remediation,
        ))

    db.commit()
    db.refresh(scan)
    return scan
