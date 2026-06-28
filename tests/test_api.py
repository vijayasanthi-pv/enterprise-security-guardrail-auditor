import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from app.main import app
from app.database import Base, get_db

# StaticPool ensures all connections share the same in-memory database
engine = create_engine(
    "sqlite://",
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def override_get_db():
    db = TestingSession()
    try:
        yield db
    finally:
        db.close()


app.dependency_overrides[get_db] = override_get_db
Base.metadata.create_all(bind=engine)

client = TestClient(app)

_BAD_TF = b'''
resource "aws_s3_bucket" "bad" {
  bucket = "bad-bucket"
  acl    = "public-read"
}
resource "aws_ebs_volume" "unenc" {
  availability_zone = "us-east-1a"
  size = 20
  encrypted = false
}
'''

_GOOD_TF = b'''
resource "aws_s3_bucket" "good" {
  bucket = "good-bucket"
  acl    = "private"
}
resource "aws_ebs_volume" "enc" {
  availability_zone = "us-east-1a"
  size = 20
  encrypted = true
}
'''

_BAD_CF = b"""
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  BadBucket:
    Type: AWS::S3::Bucket
    Properties:
      AccessControl: PublicRead
"""


def test_health():
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_upload_bad_terraform_returns_findings():
    r = client.post("/api/scans/upload", files={"file": ("bad.tf", _BAD_TF, "text/plain")})
    assert r.status_code == 201
    data = r.json()
    assert data["file_type"] == "terraform"
    assert data["total_findings"] > 0
    assert data["risk_score"] > 0


def test_upload_good_terraform_fewer_findings():
    r = client.post("/api/scans/upload", files={"file": ("good.tf", _GOOD_TF, "text/plain")})
    assert r.status_code == 201
    data = r.json()
    assert data["file_type"] == "terraform"
    assert data["risk_score"] < 50   # clean config should score low


def test_upload_cloudformation():
    r = client.post("/api/scans/upload", files={"file": ("template.yaml", _BAD_CF, "text/plain")})
    assert r.status_code == 201
    data = r.json()
    assert data["file_type"] == "cloudformation"
    assert data["total_findings"] >= 1


def test_list_scans():
    r = client.get("/api/scans")
    assert r.status_code == 200
    assert isinstance(r.json(), list)
    assert len(r.json()) >= 1


def test_get_scan_by_id():
    # Upload first to ensure at least one scan exists
    client.post("/api/scans/upload", files={"file": ("bad.tf", _BAD_TF, "text/plain")})
    scans = client.get("/api/scans").json()
    scan_id = scans[0]["id"]
    r = client.get(f"/api/scans/{scan_id}")
    assert r.status_code == 200
    data = r.json()
    assert "findings" in data
    assert isinstance(data["findings"], list)


def test_get_nonexistent_scan_404():
    r = client.get("/api/scans/99999")
    assert r.status_code == 404


def test_unsupported_file_type_returns_422():
    r = client.post("/api/scans/upload", files={"file": ("infra.xml", b"<xml/>", "text/plain")})
    assert r.status_code == 422


def test_stats_endpoint():
    r = client.get("/api/stats")
    assert r.status_code == 200
    data = r.json()
    assert "total_scans" in data
    assert "by_severity" in data
    assert "risk_buckets" in data


def test_dashboard_returns_html():
    r = client.get("/dashboard")
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
