"""Tests for Prowler/Trivy format detection and findings loaders."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sec_remediate.loader import detect, load_findings, load_prowler, load_trivy

FIXTURES = Path(__file__).parent / "fixtures"


def test_detect_prowler_file_and_data() -> None:
    fixture = FIXTURES / "prowler" / "s3_public.json"
    assert detect(fixture) == "prowler"
    assert detect(json.loads(fixture.read_text(encoding="utf-8"))) == "prowler"


def test_detect_trivy_file_and_data() -> None:
    fixture = FIXTURES / "trivy" / "s3_public.json"
    assert detect(fixture) == "trivy"
    assert detect(json.loads(fixture.read_text(encoding="utf-8"))) == "trivy"


def test_detect_unknown_format_raises(tmp_path: Path) -> None:
    bad_file = tmp_path / "unknown.json"
    bad_file.write_text('{"unexpected": true}', encoding="utf-8")
    with pytest.raises(ValueError, match="Unable to detect findings format"):
        detect(bad_file)


def test_load_prowler_filters_pass_and_normalizes_fields() -> None:
    findings = load_prowler(FIXTURES / "prowler" / "s3_public.json")
    assert len(findings) == 2

    first, second = findings
    assert first.source == "prowler"
    assert first.check_id == "s3_bucket_level_public_access_block"
    assert first.severity == "HIGH"
    assert first.resource_id == "example-public-assets"
    assert first.resource_type == "AwsS3Bucket"
    assert first.region == "us-east-1"
    assert "Block Public Access" in first.guidance
    assert first.raw["Status"] == "FAIL"

    assert second.check_id == "s3_bucket_default_encryption"
    assert second.severity == "MEDIUM"
    assert second.resource_id == "example-app-logs"


def test_load_prowler_skips_muted_fail(tmp_path: Path) -> None:
    payload = [
        {
            "CheckID": "s3_bucket_level_public_access_block",
            "Status": "FAIL",
            "Muted": True,
            "Severity": "high",
            "ResourceId": "example-muted-bucket",
            "Region": "us-east-1",
        },
        {
            "CheckID": "s3_bucket_level_public_access_block",
            "Status": "FAIL",
            "Muted": False,
            "Severity": "high",
            "ResourceId": "example-active-bucket",
            "Region": "us-east-1",
        },
    ]
    path = tmp_path / "muted.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    findings = load_prowler(path)
    assert [f.resource_id for f in findings] == ["example-active-bucket"]


def test_load_prowler_ocsf_format(tmp_path: Path) -> None:
    payload = [
        {
            "status_code": "FAIL",
            "status": "New",
            "status_id": 1,
            "severity": "High",
            "metadata": {"event_code": "ec2_ebs_default_encryption"},
            "finding_info": {"title": "EBS default encryption is enabled"},
            "remediation": {"desc": "Enable EBS encryption by default."},
            "resources": [
                {
                    "uid": "example-account-ebs",
                    "type": "AwsEc2Volume",
                    "region": "eu-west-1",
                }
            ],
        },
        {
            "status_code": "PASS",
            "status": "New",
            "status_id": 1,
            "severity": "High",
            "metadata": {"event_code": "ec2_ebs_default_encryption"},
            "resources": [{"uid": "example-account-ebs-ok", "region": "eu-west-1"}],
        },
    ]
    path = tmp_path / "ocsf.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    fmt, findings = load_findings(path, fmt="auto")
    assert fmt == "prowler"
    assert len(findings) == 1
    assert findings[0].check_id == "ec2_ebs_default_encryption"
    assert findings[0].resource_id == "example-account-ebs"
    assert findings[0].region == "eu-west-1"
    assert findings[0].severity == "HIGH"


def test_load_trivy_findings_filters_pass() -> None:
    findings = load_trivy(FIXTURES / "trivy" / "s3_public.json")
    assert len(findings) == 1

    finding = findings[0]
    assert finding.source == "trivy"
    assert finding.check_id == "AVD-AWS-0086"
    assert finding.severity == "HIGH"
    assert finding.resource_id == "aws_s3_bucket.example_public_uploads"
    assert finding.resource_type == "aws_s3_bucket"
    assert finding.raw["Status"] == "FAIL"


def test_load_trivy_misconfigurations_key_supported(tmp_path: Path) -> None:
    payload = {
        "SchemaVersion": 2,
        "Results": [
            {
                "Target": "infra/ec2.tf",
                "MisconfSummary": {"Successes": 0, "Failures": 1},
                "Misconfigurations": [
                    {
                        "ID": "AVD-AWS-0028",
                        "Title": "aws_instance should activate session tokens for IMDS",
                        "Resolution": "Enable HTTP token requirement for IMDS",
                        "Severity": "HIGH",
                        "Status": "FAIL",
                        "CauseMetadata": {
                            "Resource": "aws_instance.example_web",
                            "Provider": "AWS",
                            "Service": "ec2",
                        },
                    }
                ],
            }
        ],
    }
    path = tmp_path / "trivy_misconf.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    fmt, findings = load_findings(path, fmt="auto")
    assert fmt == "trivy"
    assert len(findings) == 1
    assert findings[0].check_id == "AVD-AWS-0028"
    assert findings[0].resource_id == "aws_instance.example_web"
    assert findings[0].resource_type == "aws_instance"
