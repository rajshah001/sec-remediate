"""End-to-end CLI tests for sec-remediate."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from sec_remediate.cli import app

FIXTURES = Path(__file__).parent / "fixtures"
runner = CliRunner()


def test_cli_e2e_prowler_s3_public_outputs_files_markdown_and_json(tmp_path: Path) -> None:
    out_dir = tmp_path / "out"
    result = runner.invoke(
        app,
        [
            "plan",
            "--findings",
            str(FIXTURES / "prowler" / "s3_public.json"),
            "--out",
            str(out_dir),
        ],
    )
    assert result.exit_code == 0, result.output

    pab_file = (
        out_dir / "patches" / "s3_bucket_level_public_access_block" / "example_public_assets.tf"
    )
    sse_file = out_dir / "patches" / "s3_bucket_default_encryption" / "example_app_logs.tf"
    locked_file = (
        out_dir / "patches" / "s3_bucket_level_public_access_block" / "example_locked_archive.tf"
    )
    md_file = out_dir / "REMEDIATION_PLAN.md"
    json_file = out_dir / "plan.json"

    assert pab_file.is_file()
    assert sse_file.is_file()
    assert not locked_file.exists()  # PASS finding must not generate a snippet
    assert md_file.is_file()
    assert json_file.is_file()

    pab_content = pab_file.read_text(encoding="utf-8")
    assert 'resource "aws_s3_bucket_public_access_block" "example_public_assets"' in pab_content
    assert 'bucket                  = "example-public-assets"' in pab_content

    sse_content = sse_file.read_text(encoding="utf-8")
    assert (
        'resource "aws_s3_bucket_server_side_encryption_configuration" "example_app_logs"'
        in sse_content
    )
    assert 'sse_algorithm = "AES256"' in sse_content

    md_text = md_file.read_text(encoding="utf-8")
    assert "| Finding | Rule | Mode | Severity | Generated File | Rationale |" in md_text
    assert "`patches/s3_bucket_level_public_access_block/example_public_assets.tf`" in md_text
    assert "`patches/s3_bucket_default_encryption/example_app_logs.tf`" in md_text
    assert "example-locked-archive" not in md_text

    plan_data = json.loads(json_file.read_text(encoding="utf-8"))
    assert plan_data["source_format"] == "prowler"
    assert plan_data["summary"]["total_fail_findings"] == 2
    assert plan_data["summary"]["matched_findings"] == 2
    assert [item["generated_file"] for item in plan_data["items"]] == [
        "patches/s3_bucket_level_public_access_block/example_public_assets.tf",
        "patches/s3_bucket_default_encryption/example_app_logs.tf",
    ]


def test_cli_e2e_severity_filter_restricts_generated_patches(tmp_path: Path) -> None:
    out_dir = tmp_path / "filtered"
    result = runner.invoke(
        app,
        [
            "plan",
            "--findings",
            str(FIXTURES / "prowler" / "s3_public.json"),
            "--out",
            str(out_dir),
            "--severity",
            "CRITICAL,HIGH",
        ],
    )
    assert result.exit_code == 0, result.output

    assert (
        out_dir / "patches" / "s3_bucket_level_public_access_block" / "example_public_assets.tf"
    ).is_file()
    assert not (
        out_dir / "patches" / "s3_bucket_default_encryption" / "example_app_logs.tf"
    ).exists()

    plan_data = json.loads((out_dir / "plan.json").read_text(encoding="utf-8"))
    assert plan_data["severity_filter"] == ["CRITICAL", "HIGH"]
    assert plan_data["summary"]["filtered_fail_findings"] == 1
    assert plan_data["summary"]["matched_findings"] == 1


def test_cli_e2e_trivy_s3_public_auto_and_explicit_format(tmp_path: Path) -> None:
    out_dir = tmp_path / "trivy-out"
    result = runner.invoke(
        app,
        [
            "plan",
            "--findings",
            str(FIXTURES / "trivy" / "s3_public.json"),
            "--format",
            "trivy",
            "--out",
            str(out_dir),
        ],
    )
    assert result.exit_code == 0, result.output

    snippet = out_dir / "patches" / "AVD-AWS-0086" / "aws_s3_bucket_example_public_uploads.tf"
    assert snippet.is_file()
    content = snippet.read_text(encoding="utf-8")
    assert 'resource "aws_s3_bucket_public_access_block"' in content
    assert "aws_s3_bucket.example_public_uploads.id" in content

    md_text = (out_dir / "REMEDIATION_PLAN.md").read_text(encoding="utf-8")
    assert "`AVD-AWS-0086`" in md_text
    assert "`patches/AVD-AWS-0086/aws_s3_bucket_example_public_uploads.tf`" in md_text
    assert "example_private_archive" not in md_text


def test_cli_e2e_prowler_sg_open_advisory_output(tmp_path: Path) -> None:
    out_dir = tmp_path / "sg-out"
    result = runner.invoke(
        app,
        [
            "plan",
            "--findings",
            str(FIXTURES / "prowler" / "sg_open.json"),
            "--format",
            "prowler",
            "--out",
            str(out_dir),
        ],
    )
    assert result.exit_code == 0, result.output

    snippet = (
        out_dir
        / "patches"
        / "ec2_securitygroup_allow_ingress_from_internet_to_high_risk_tcp_ports"
        / "sg_00000000000000001.tf"
    )
    assert snippet.is_file()
    assert "ADVISORY ONLY" in snippet.read_text(encoding="utf-8")

    plan_data = json.loads((out_dir / "plan.json").read_text(encoding="utf-8"))
    assert plan_data["summary"]["advisory_count"] == 1
    assert plan_data["summary"]["auto_patch_count"] == 0


def test_cli_e2e_invalid_severity_exits_nonzero(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        [
            "plan",
            "--findings",
            str(FIXTURES / "prowler" / "s3_public.json"),
            "--out",
            str(tmp_path / "bad"),
            "--severity",
            "SEVERE",
        ],
    )
    assert result.exit_code != 0
    assert "Unsupported severity" in result.output


def test_cli_e2e_byte_for_byte_deterministic_across_runs(tmp_path: Path) -> None:
    out_1 = tmp_path / "run1"
    out_2 = tmp_path / "run2"

    for out_dir in (out_1, out_2):
        res = runner.invoke(
            app,
            [
                "plan",
                "--findings",
                str(FIXTURES / "prowler" / "s3_public.json"),
                "--out",
                str(out_dir),
            ],
        )
        assert res.exit_code == 0

    for rel in (
        "REMEDIATION_PLAN.md",
        "plan.json",
        "patches/s3_bucket_level_public_access_block/example_public_assets.tf",
        "patches/s3_bucket_default_encryption/example_app_logs.tf",
    ):
        assert (out_1 / rel).read_bytes() == (out_2 / rel).read_bytes()
