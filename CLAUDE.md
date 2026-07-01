# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

```bash
# Activate virtual environment (Windows)
venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Run the server (with hot reload)
uvicorn app.main:app --reload

# Run all tests
pytest tests/ -v

# Run a single test file
pytest tests/test_parsers.py -v

# Run a single test by name
pytest tests/test_parsers.py::test_terraform_parses_s3_bucket -v
```

The SQLite database (`guardrail_auditor.db`) is auto-created on first startup via `Base.metadata.create_all()` in `app/main.py`.

## Architecture

### Request Flow

Upload → `POST /api/scans/upload` → `run_scan()` in `app/engine/scanner.py` → parser → rules → scoring → SQLite → returns `ScanDetail`

### Core Abstractions

**`NormalizedResource`** (`app/parsers/base.py`) — the universal intermediate representation. Both parsers convert their native formats (HCL2 / YAML/JSON) into a list of `NormalizedResource` objects with `resource_type`, `resource_name`, `file_name`, `source`, `properties`, and `raw`. Rules only ever operate on this type.

**`BaseRule`** (`app/rules/base.py`) — abstract base class all 10 rules extend. Each rule implements `check(resource: NormalizedResource) -> Optional[RuleFinding]`. Rules return `None` for no violation or call `self._finding(resource)` to produce a `RuleFinding`.

**`ALL_RULES`** (`app/rules/__init__.py`) — the single registry list that `run_scan()` iterates. Adding a new rule requires: (1) implementing `BaseRule` in a rule file, (2) importing and appending it here.

### Scanner Engine (`app/engine/scanner.py`)

`run_scan()` does the following in order:
1. Detects file type by extension (`.tf` → Terraform, `.yaml/.yml/.json` → CloudFormation)
2. Parses content into `NormalizedResource` list
3. Builds a cross-resource index (`sse_covered`) to resolve Terraform's separate `aws_s3_bucket_server_side_encryption_configuration` resources — this suppresses S3-002 false positives when encryption is configured via a linked resource rather than inline
4. Runs every rule against every resource
5. Post-filters to suppress S3-002 for SSE-covered buckets
6. Calculates risk score (`min(100, CRITICAL×25 + HIGH×10 + MEDIUM×5 + LOW×1)`)
7. Persists `Scan` + `Finding` rows and returns the hydrated `Scan` ORM object

### Rule Coverage

| Rule ID | File | Resource Types Checked |
|---|---|---|
| S3-001 | `s3_rules.py` | `aws_s3_bucket`, `aws_s3_bucket_acl`, `AWS::S3::Bucket` |
| S3-002 | `s3_rules.py` | `aws_s3_bucket`, `AWS::S3::Bucket` |
| SG-001/002/003 | `sg_rules.py` | `aws_security_group`, `AWS::EC2::SecurityGroup` |
| IAM-001/002 | `iam_rules.py` | `aws_iam_policy`, `AWS::IAM::Policy`, `AWS::IAM::Role` |
| RDS-001 | `rds_rules.py` | `aws_db_instance`, `AWS::RDS::DBInstance` |
| EBS-001 | `ebs_rules.py` | `aws_ebs_volume`, `AWS::EC2::Volume` |
| SEC-001 | `secrets_rules.py` | `terraform_variable` (Terraform only) |

### Data Layer

SQLAlchemy with SQLite. Two ORM models in `app/models/`: `Scan` (summary + aggregates) and `Finding` (one row per violation, FK to `Scan`). Pydantic schemas in `app/schemas/` mirror these for request/response validation.

### Dashboard

A separate router (`app/api/dashboard.py`) serves the Jinja2 HTML template at `/dashboard`. The dashboard uses Chart.js from CDN and calls the `/api/stats` endpoint for aggregate data. The `GET /api/stats` endpoint is defined on the dashboard router, not the scans router.

## Adding a New Rule

1. Create or add to a rule file in `app/rules/` — extend `BaseRule`, set class-level `rule_id`, `title`, `description`, `severity`, `remediation`, implement `check()`
2. Import and add to `ALL_RULES` in `app/rules/__init__.py`
3. Both Terraform and CloudFormation resource types can be handled in the same `check()` method by branching on `resource.source` or `resource.resource_type`

## Known Compatibility Notes

- `python-hcl2` v4+ returns resource property values differently from earlier versions — the Terraform parser accounts for this
- `starlette` 1.x changed the `TemplateResponse` API; the dashboard router uses the current positional-arg form
