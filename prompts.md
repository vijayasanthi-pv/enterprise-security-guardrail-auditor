# Prompts Audit Log — Enterprise Security Guardrail Auditor

## Turn 1 — Architecture Proposal
**Prompt:**
> Lead Architect mode: ON. We are building a Python-based, API-first Enterprise Security Guardrail Auditor using a free database and a dashboard.
> Rules: No Manual Edits. Audit Log. Time-Check.
> Project Goal: Build a scanner that audits Terraform and CloudFormation files against a security baseline...
> First, inspect the empty project folder, propose the MVP architecture, create a step-by-step implementation plan, and then ask me to approve before generating files.

**Action:** Inspected empty project folder (Python 3.12.3). Proposed full MVP architecture with folder layout, data flow diagram, design decision table, and 13-step implementation plan.

---

## Turn 2 — Full MVP Implementation
**Prompt:**
> Approved. Proceed with the MVP implementation.
> Important:
> * Do not over-engineer.
> * Keep the MVP runnable locally.
> * Use SQLite as the free database.
> * Use FastAPI as the backend.
> * Use Jinja2 + Chart.js for the visual dashboard.
> * Keep all code modular and clean.
> * Create sample Terraform and CloudFormation files for testing.
> * Update prompts.md with this prompt before continuing.
> * At the end, tell me exactly which commands to run.

**Action:** Generated all ~33 project files: requirements.txt, config, database, ORM models, Pydantic schemas, parsers (Terraform + CloudFormation), 6 rule modules, scanner engine, scoring engine, API routes, Jinja2 dashboard, sample IaC files, pytest suite, README.md.

---

## Turn 5 — CloudFormation YAML Tag Support + SEC-001 Intrinsic-Function False Positive Fix
**Prompt:**
> The CloudFormation scan is failing with:
> Failed to parse CloudFormation file 'good_cloudformation.yaml': could not determine a constructor for the tag '!Ref'
> Fix the CloudFormation parser to support all CF intrinsic YAML tags (!Ref, !Sub, !GetAtt, !Join, !If, !Equals, !FindInMap, !ImportValue, !Select, !Split, !Base64, !And, !Or, !Not).
> Convert short-form tags to dict form: !Ref Foo -> {"Ref": "Foo"}, !Sub "str" -> {"Fn::Sub": "str"}, etc.
> Do not remove !Ref from good_cloudformation.yaml. Update SEC-001 to not treat !Ref parameter references as hardcoded passwords.
> Create risky_cloudformation.yaml with intentionally bad resources. Update prompts.md. Report Elapsed Time.

**Root causes:**
1. `yaml.safe_load()` does not understand CloudFormation-specific YAML tags and throws an UnknownTag error on the first `!Ref` it encounters.
2. Even after fixing the parser, the SEC-001 `_scan_dict` function called `_looks_like_hardcoded(str(val))` — converting dict values (intrinsic functions like `{"Ref": "..."}`) to their Python `repr` string (`"{'Ref': '...'}"`) which is a long non-reference string, causing a false positive.

**Fixes applied:**
- **`app/parsers/cloudformation.py`**: Replaced `yaml.safe_load()` with `yaml.load(content, Loader=_CfnLoader)` where `_CfnLoader` is a `yaml.SafeLoader` subclass with constructors registered for all 15 CloudFormation intrinsic function tags. `!Ref`/`!Condition` → plain scalar constructor; all `Fn::*` tags → scalar/sequence/mapping constructor with special handling for `!GetAtt "Resource.Attr"` dot-split.
- **`app/rules/secrets_rules.py`**: In `_scan_dict`, changed `_looks_like_hardcoded(str(val))` to `_looks_like_hardcoded(val)` (no `str()` coercion). `_looks_like_hardcoded` already returns `False` for non-strings, so intrinsic function dicts are never flagged.
- **`samples/risky_cloudformation.yaml`**: Created new demo file with all CF-applicable rules triggered (S3-001, S3-002×2, SG-001/002/003, IAM-001/002, RDS-001, SEC-001, EBS-001).

---

## Turn 4 — Demo File Cleanup + Dashboard Last-Scan UX Fix
**Prompt:**
> I am now seeing many findings such as public_bucket, unencrypted_bucket, wide_open_sg, public_rds, unencrypted_volume, db_password, and third_party_api_key. Please inspect the sample Terraform files and scan flow.
> Expected behavior:
> 1. good_terraform.tf should be fully compliant and should return 0 findings.
> 2. risky_terraform.tf should contain intentionally bad resources and should return Critical/High findings.
> 3. The dashboard should clearly show which uploaded file was scanned.
> 4. If the app is scanning the entire samples folder instead of the selected uploaded file, fix it.
> 5. Do not suppress valid rules. Do not whitelist by file name. Do not reduce severities.
> 6. Create or fix two clean demo files: samples/good_terraform.tf and samples/risky_terraform.tf.
> 7. Update README.md with demo instructions. Update prompts.md with this prompt. Report Elapsed Time.

**Root cause:** The scanner already scans ONLY the uploaded file content (no filesystem reads). The confusion arose because the dashboard stat cards and charts show **aggregate totals across all historical scans**. After scanning `bad_terraform.tf`, then uploading `good_terraform.tf`, the aggregate still reflected the prior scan's findings — making it appear the good file had issues. `good_terraform.tf` was already producing 0 findings; `bad_terraform.tf` (now `risky_terraform.tf`) correctly produces ~100 risk score.

**Fixes applied:**
- **Created** `samples/risky_terraform.tf` — identical vulnerable content as `bad_terraform.tf`, new filename for the demo workflow.
- **Updated** `samples/good_terraform.tf` — same content, improved inline comments documenting which rule each block satisfies (PASS/FAIL annotations).
- **Updated** `app/templates/dashboard.html` — added a prominent **"Last Scan Result"** panel that appears immediately after each upload showing: scanned filename, risk score, severity counts, and the full findings list (or "No findings" green checkmark). Panel is hidden when a new file is selected. Aggregate stat cards are now labeled to clarify they cover all historical scans.
- **Updated** `README.md` — added "Demo: Testing the Scanner" section with expected results table, step-by-step instructions, and explanation of aggregate vs. per-scan stats.

---

## Turn 3 — S3-002 False Positive Fix
**Prompt:**
> The dashboard is showing a HIGH finding for good_terraform.tf:
> Finding: S3 Bucket Encryption Not Configured / Resource: aws_s3_bucket/private_bucket / Severity: HIGH
> Please inspect the sample file good_terraform.tf and the S3 encryption rule logic.
> Expected behavior:
> 1. If good_terraform.tf is intended to be a fully compliant sample, update it yourself to include proper S3 server-side encryption using aws_s3_bucket_server_side_encryption_configuration.
> 2. If the encryption resource already exists but the scanner still flags it, fix the parser/rule engine so it can detect linked S3 bucket encryption resources correctly.
> 3. Do not ask me to manually edit files.
> 4. Update prompts.md with this prompt.
> 5. After fixing, tell me the exact command to rerun the app and rescan.
> 6. Report Elapsed Time.

**Root cause:** `good_terraform.tf` already contained a correct `aws_s3_bucket_server_side_encryption_configuration` resource. The bug was in `app/engine/scanner.py`: it evaluated each resource in isolation, so `S3EncryptionMissingRule` flagged `aws_s3_bucket.private_bucket` because the inline SSE field was absent on the bucket resource itself — unaware of the linked separate SSE resource.

**Fix applied:** Added `_buckets_with_linked_sse()` helper to `scanner.py` that uses regex to detect `aws_s3_bucket_server_side_encryption_configuration` resources pointing to a bucket (via `aws_s3_bucket.NAME.id` reference). After rule evaluation, S3-002 findings are suppressed for any bucket in this set. `good_terraform.tf` unchanged.

---
