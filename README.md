# Enterprise Security Guardrail Auditor

A Python-based, API-first tool that audits Terraform and CloudFormation IaC files against a security baseline and renders a visual Risk Score dashboard.

## Stack

| Layer | Technology |
|---|---|
| Backend | FastAPI |
| Database | SQLite (via SQLAlchemy) |
| IaC Parsing | python-hcl2 (Terraform), PyYAML (CloudFormation) |
| Dashboard | Jinja2 + Chart.js (CDN) |
| Testing | pytest + httpx |

## Detected Security Risks

| Rule ID | Severity | Risk |
|---|---|---|
| S3-001 | CRITICAL | S3 bucket publicly accessible via ACL |
| S3-002 | HIGH | S3 bucket encryption not configured |
| SG-001 | CRITICAL | SSH port 22 open to 0.0.0.0/0 |
| SG-002 | CRITICAL | RDP port 3389 open to 0.0.0.0/0 |
| SG-003 | CRITICAL | Security group allows all ports from internet |
| IAM-001 | HIGH | IAM policy uses wildcard Action "*" |
| IAM-002 | HIGH | IAM policy uses wildcard Resource "*" |
| RDS-001 | CRITICAL | RDS instance is publicly accessible |
| EBS-001 | HIGH | EBS volume encryption disabled |
| SEC-001 | CRITICAL | Hardcoded secret in IaC configuration |

## Risk Score Formula

```
Score = min(100, CRITICAL×25 + HIGH×10 + MEDIUM×5 + LOW×1)
```

## Quick Start

### 1. Create and activate a virtual environment

```bash
python -m venv venv
# Windows
venv\Scripts\activate
# macOS / Linux
source venv/bin/activate
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Run the server

```bash
uvicorn app.main:app --reload
```

### 4. Open the dashboard

```
http://localhost:8000/dashboard
```

### 5. Run the tests

```bash
pytest tests/ -v
```

## Demo: Testing the Scanner

Use the two sample files in `samples/` to verify the scanner rules end-to-end.

### Expected Results

| File | Purpose | Expected Risk Score | Expected Findings |
|---|---|---|---|
| `samples/good_terraform.tf` | Fully compliant — passes all 10 rules | **0** | **0 findings** |
| `samples/risky_terraform.tf` | Intentionally vulnerable — triggers all 10 rules | **~100** | **10 findings (CRITICAL + HIGH)** |

### Step-by-Step Demo

1. Start the server: `uvicorn app.main:app --reload`
2. Open `http://localhost:8000/dashboard`
3. Click **"Run Scan"** and select `samples/good_terraform.tf`
   - The **Last Scan Result** panel appears at the top showing the scanned filename
   - You should see: Risk Score **0**, all severity counts **0**, and the message "No findings — this file is fully compliant!"
4. Click **"Run Scan"** again and select `samples/risky_terraform.tf`
   - The **Last Scan Result** panel updates to show the new file
   - You should see: Risk Score **100**, with CRITICAL and HIGH findings for every vulnerable resource

> **Note on aggregate stats:** The stat cards and charts below the Last Scan panel show **aggregate totals across all scans in the database**. If you have scanned both files, the aggregate will show findings from both. Always look at the **Last Scan Result** panel to see results for the specific file you just uploaded.

### What Each Finding Means

When `risky_terraform.tf` is scanned, you will see findings for these intentionally insecure resources:

| Resource | Rule | Finding |
|---|---|---|
| `aws_s3_bucket.public_bucket` | S3-001 | Public ACL `public-read` exposes all objects |
| `aws_s3_bucket.unencrypted_bucket` | S3-002 | No server-side encryption configured |
| `aws_security_group.wide_open_sg` | SG-001 | SSH (port 22) open to 0.0.0.0/0 |
| `aws_security_group.wide_open_sg` | SG-002 | RDP (port 3389) open to 0.0.0.0/0 |
| `aws_security_group.wide_open_sg` | SG-003 | All ports (0–65535) open to internet |
| `aws_iam_policy.admin_wildcard_policy` | IAM-001 | Action: "*" grants all API calls |
| `aws_iam_policy.admin_wildcard_policy` | IAM-002 | Resource: "*" applies to all AWS resources |
| `aws_db_instance.public_rds` | RDS-001 | RDS endpoint is publicly accessible |
| `aws_ebs_volume.unencrypted_volume` | EBS-001 | EBS volume is unencrypted at rest |
| `variable.third_party_api_key` / `variable.db_password` | SEC-001 | Hardcoded secrets in variable defaults |

## API Reference

| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/scans/upload` | Upload and scan a `.tf`, `.yaml`, `.yml`, or `.json` file |
| GET | `/api/scans` | List all scans |
| GET | `/api/scans/{id}` | Get scan details with all findings |
| DELETE | `/api/scans/{id}` | Delete a scan |
| GET | `/api/stats` | Dashboard statistics (scores, severity counts, buckets) |
| GET | `/dashboard` | Visual HTML dashboard |
| GET | `/health` | Health check |
| GET | `/docs` | Interactive API docs (Swagger UI) |

## Sample Files

Located in `samples/`:

| File | Purpose |
|---|---|
| `good_terraform.tf` | Clean configuration — expect score **0** and zero findings |
| `risky_terraform.tf` | Intentionally vulnerable — expect score **~100** with CRITICAL/HIGH findings |
| `bad_cloudformation.yaml` | Triggers all CF-applicable rules |
| `good_cloudformation.yaml` | Secure CF baseline — expect score 0 |

## How Scanning Works

The scanner processes **only the uploaded file content** — it never reads from the filesystem or scans a directory. Each upload runs an isolated scan:

1. File is uploaded via `POST /api/scans/upload`
2. Content is parsed in-memory (Terraform HCL2 or CloudFormation YAML)
3. All 10 rules are evaluated against each resource in that file only
4. Findings are stored in SQLite with a scan record
5. The dashboard returns the scan result directly in the API response

## Project Structure

```
app/
├── main.py              FastAPI app entry point
├── config.py            App settings
├── database.py          SQLAlchemy engine + session
├── models/              ORM models (Scan, Finding)
├── schemas/             Pydantic schemas
├── parsers/             Terraform + CloudFormation parsers
├── rules/               10 security rule modules
├── engine/              Scanner orchestrator + scoring
├── api/                 REST API routes + dashboard route
└── templates/           Jinja2 dashboard HTML
samples/                 Test IaC files
tests/                   pytest test suite
```
