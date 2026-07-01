# Enterprise Security Guardrail Auditor — Architecture & Design Plan

> Retrospective record of the MVP architecture as implemented. This documents the design
> decisions behind the completed build (Turns 1–5, see `prompts.md`), not a future roadmap.

## 1. Goal

An API-first tool that ingests Terraform (`.tf`) and CloudFormation (`.yaml`/`.yml`/`.json`)
files, evaluates them against a fixed security-rule baseline, computes a risk score, and
renders results on a visual dashboard — runnable entirely locally on a free stack.

## 2. Design Constraints

- **No manual file edits** — all code generated and modified by Claude Code only.
- **MVP-first** — no abstractions beyond what the current rule set and two IaC formats need.
- **Free/local stack** — SQLite instead of a hosted database, Chart.js via CDN instead of a
  frontend build pipeline, Jinja2 server-rendered dashboard instead of a JS framework.
- **Stateless per-scan** — each upload is parsed and evaluated in memory; nothing is read from
  the filesystem or scans a directory. This was a deliberate fix in Turn 4 after the dashboard's
  aggregate stats were mistaken for per-file results.

## 3. Stack

| Layer | Technology | Why |
|---|---|---|
| Backend | FastAPI | Async-friendly, built-in OpenAPI docs (`/docs`), minimal boilerplate |
| Database | SQLite via SQLAlchemy | Zero-config, file-based, sufficient for single-instance MVP |
| Terraform parsing | `python-hcl2` | Only mature HCL2 parser for Python; v8 output shape required a compatibility shim |
| CloudFormation parsing | PyYAML with a custom `SafeLoader` subclass | Stock `yaml.safe_load` cannot resolve CFN intrinsic tags (`!Ref`, `!Sub`, etc.) |
| Dashboard | Jinja2 + Chart.js (CDN) | Visual output without a frontend build step |
| Testing | pytest + httpx | Standard FastAPI test stack |

## 4. Core Abstractions

### `NormalizedResource` (`app/parsers/base.py`)
The universal intermediate representation. Both parsers translate their native format into a
list of `NormalizedResource(resource_type, resource_name, file_name, source, properties, raw)`.
Rules never see raw HCL2/YAML — only this normalized shape. This is what let both Terraform and
CloudFormation reuse the same 10 rules instead of needing per-format rule variants.

### `BaseRule` (`app/rules/base.py`)
Abstract base class for every rule. Each rule sets `rule_id`, `title`, `description`, `severity`,
`remediation` as class attributes and implements `check(resource) -> Optional[RuleFinding]`.
Returning `None` means no violation; calling `self._finding(resource)` reports one. This keeps
each rule a single, independently testable unit.

### `ALL_RULES` (`app/rules/__init__.py`)
A flat registry list that `run_scan()` iterates over. Adding a rule is a two-step, additive
operation (new file + one import), which was chosen over auto-discovery/decorators to keep rule
registration explicit and greppable.

### Scanner Engine (`app/engine/scanner.py`)
`run_scan()` pipeline:
1. Detect file type by extension (`.tf` → Terraform, `.yaml/.yml/.json` → CloudFormation).
2. Parse into `NormalizedResource` list.
3. Build a cross-resource index (`sse_covered`) resolving Terraform's split
   `aws_s3_bucket_server_side_encryption_configuration` resources back to their bucket, so
   encryption configured via a linked resource isn't flagged as missing (Turn 3 fix).
4. Run every rule in `ALL_RULES` against every resource.
5. Post-filter to suppress S3-002 for SSE-covered buckets.
6. Score: `min(100, CRITICAL×25 + HIGH×10 + MEDIUM×5 + LOW×1)`.
7. Persist `Scan` + `Finding` rows; return the hydrated `Scan` ORM object.

This is a synchronous, single-pass pipeline by design — no queueing or async workers, since a
single IaC file scan is fast and the target is local/single-user use.

## 5. Rule Coverage (10 rules, 7 files)

| Rule ID | File | Severity | Resource Types |
|---|---|---|---|
| S3-001 | `s3_rules.py` | CRITICAL | Public ACL on `aws_s3_bucket` / `AWS::S3::Bucket` |
| S3-002 | `s3_rules.py` | HIGH | Missing encryption on `aws_s3_bucket` / `AWS::S3::Bucket` |
| SG-001 | `sg_rules.py` | CRITICAL | SSH (22) open to `0.0.0.0/0` |
| SG-002 | `sg_rules.py` | CRITICAL | RDP (3389) open to `0.0.0.0/0` |
| SG-003 | `sg_rules.py` | CRITICAL | All ports open to the internet |
| IAM-001 | `iam_rules.py` | HIGH | Wildcard `Action: "*"` |
| IAM-002 | `iam_rules.py` | HIGH | Wildcard `Resource: "*"` |
| RDS-001 | `rds_rules.py` | CRITICAL | Publicly accessible RDS instance |
| EBS-001 | `ebs_rules.py` | HIGH | Unencrypted EBS volume |
| SEC-001 | `secrets_rules.py` | CRITICAL | Hardcoded secret in a Terraform variable default |

Rules operate purely on `NormalizedResource`; format-specific branching (when needed) happens
inside `check()` via `resource.source` or `resource.resource_type`, not via separate rule classes.

## 6. Data Layer

Two ORM models under `app/models/`:
- `Scan` — one row per upload: filename, risk score, severity counts, timestamp.
- `Finding` — one row per rule violation, FK to `Scan`.

Pydantic schemas in `app/schemas/` mirror these 1:1 for request/response validation — kept as a
thin parallel structure rather than trying to derive one from the other, to keep API contracts
independent of ORM internals.

## 7. API Surface

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/api/scans/upload` | Upload + scan a `.tf`/`.yaml`/`.yml`/`.json` file |
| GET | `/api/scans` | List all scans |
| GET | `/api/scans/{id}` | Scan detail with findings |
| DELETE | `/api/scans/{id}` | Delete a scan |
| GET | `/api/stats` | Aggregate stats for the dashboard (on the dashboard router, not scans router) |
| GET | `/dashboard` | Jinja2 HTML dashboard |
| GET | `/health` | Health check |
| GET | `/docs` | Swagger UI |

## 8. Notable Fixes That Shaped the Design

- **Turn 3 — S3-002 false positive:** rules evaluated resources in isolation and couldn't see
  that encryption was configured via a *separate linked* Terraform resource. Fixed by adding a
  cross-resource index in the scanner rather than making rules resource-graph-aware individually.
- **Turn 4 — "scanning everything" confusion:** the scanner was already upload-only; the real
  issue was the dashboard conflating per-scan results with all-time aggregates. Fixed with a
  dedicated "Last Scan Result" panel instead of changing scan semantics.
- **Turn 5 — CFN intrinsic tags:** `yaml.safe_load` has no notion of `!Ref`/`!Sub`/etc. Fixed
  with a `SafeLoader` subclass registering constructors for all 15 CFN intrinsic tags, converting
  them to dict form (`{"Ref": "Foo"}`) so rules can pattern-match consistently. This also
  required SEC-001 to stop coercing dict values to `str()` before secret-detection, which had
  been producing false positives on intrinsic-function dicts.

## 9. Compatibility Notes Baked Into the Code

- `python-hcl2` v4+ changed how resource property values are returned; the Terraform parser
  accounts for this directly rather than pinning an old version.
- `starlette` 1.x changed the `TemplateResponse` signature; the dashboard router uses the
  current positional-arg form rather than the deprecated kwarg form.

## 10. Status at Time of Writing

MVP complete, 47/47 tests passing (`pytest tests/ -v`), smoke-tested against the four sample
files in `samples/` (good/risky × Terraform/CloudFormation).
