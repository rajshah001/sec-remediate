"""Tests for rule matching, severity filtering, and patch generation."""

from __future__ import annotations

from pathlib import Path

from sec_remediate.models import Finding
from sec_remediate.patcher import filter_by_severity, generate_patches
from sec_remediate.rules import RULES, match_rule


def _finding(
    *,
    source: str = "prowler",
    check_id: str,
    severity: str = "HIGH",
    resource_id: str = "example-resource",
    resource_type: str = "AwsS3Bucket",
    region: str = "us-east-1",
    title: str = "Synthetic test finding",
    guidance: str = "Fix the misconfiguration.",
) -> Finding:
    return Finding(
        source=source,
        check_id=check_id,
        severity=severity,
        resource_id=resource_id,
        resource_type=resource_type,
        region=region,
        title=title,
        guidance=guidance,
        raw={},
    )


def test_rule_table_capped_at_six_and_unique_check_ids() -> None:
    assert len(RULES) <= 6
    check_ids = [rule.check_id for rule in RULES]
    assert len(check_ids) == len(set(check_ids))


def test_match_rule_all_six_verified_rules_and_trivy_short_id() -> None:
    expected = [
        ("prowler", "s3_bucket_level_public_access_block", "auto-patch"),
        ("prowler", "s3_bucket_default_encryption", "auto-patch"),
        ("prowler", "ec2_ebs_default_encryption", "auto-patch"),
        (
            "prowler",
            "ec2_securitygroup_allow_ingress_from_internet_to_high_risk_tcp_ports",
            "advisory",
        ),
        ("trivy", "AVD-AWS-0086", "auto-patch"),
        ("trivy", "AVD-AWS-0028", "advisory"),
    ]
    for source, check_id, mode in expected:
        rule = match_rule(_finding(source=source, check_id=check_id))
        assert rule is not None
        assert rule.check_id == check_id
        assert rule.mode == mode

    # Newer Trivy builds may emit short AWS-XXXX IDs without AVD- prefix
    short_trivy = match_rule(_finding(source="trivy", check_id="AWS-0086"))
    assert short_trivy is not None
    assert short_trivy.check_id == "AVD-AWS-0086"


def test_match_rule_returns_none_for_unknown_check() -> None:
    assert match_rule(_finding(check_id="nonexistent_check_id")) is None


def test_severity_filter_selects_requested_levels() -> None:
    findings = [
        _finding(check_id="s3_bucket_level_public_access_block", severity="CRITICAL"),
        _finding(check_id="s3_bucket_level_public_access_block", severity="HIGH"),
        _finding(check_id="s3_bucket_default_encryption", severity="MEDIUM"),
        _finding(check_id="s3_bucket_default_encryption", severity="LOW"),
    ]
    filtered = filter_by_severity(findings, ["CRITICAL", "HIGH"])
    assert [f.severity for f in filtered] == ["CRITICAL", "HIGH"]
    assert len(filter_by_severity(findings, None)) == 4


def test_generate_patches_handles_colliding_resource_names_and_determinism(tmp_path: Path) -> None:
    findings = [
        _finding(check_id="s3_bucket_level_public_access_block", resource_id="prod-data"),
        _finding(check_id="s3_bucket_level_public_access_block", resource_id="prod_data"),
    ]
    out_a = tmp_path / "run_a"
    out_b = tmp_path / "run_b"

    plan_a = generate_patches(findings, out_a, source_format="prowler")
    plan_b = generate_patches(list(reversed(findings)), out_b, source_format="prowler")

    assert len(plan_a.patches) == 2
    assert [p.relative_path for p in plan_a.patches] == [p.relative_path for p in plan_b.patches]
    assert plan_a.patches[0].safe_name != plan_a.patches[1].safe_name
    for patch in plan_a.patches:
        assert (out_a / patch.relative_path).is_file()


def test_generate_patches_ebs_default_encryption_multi_region(tmp_path: Path) -> None:
    findings = [
        _finding(
            check_id="ec2_ebs_default_encryption",
            resource_id="example-account",
            resource_type="AwsEc2Volume",
            region="us-east-1",
        ),
        _finding(
            check_id="ec2_ebs_default_encryption",
            resource_id="example-account",
            resource_type="AwsEc2Volume",
            region="eu-west-1",
        ),
    ]
    plan = generate_patches(findings, tmp_path, source_format="prowler")
    assert len(plan.patches) == 2
    paths = {p.relative_path for p in plan.patches}
    assert paths == {
        "patches/ec2_ebs_default_encryption/example_account_eu_west_1.tf",
        "patches/ec2_ebs_default_encryption/example_account_us_east_1.tf",
    }
    for patch in plan.patches:
        assert 'resource "aws_ebs_encryption_by_default"' in patch.content
        assert "enabled = true" in patch.content


def test_generate_patches_advisory_sg_and_imdsv2_snippets(tmp_path: Path) -> None:
    sg_finding = _finding(
        source="prowler",
        check_id="ec2_securitygroup_allow_ingress_from_internet_to_high_risk_tcp_ports",
        resource_id="sg-00000000000000001",
        resource_type="AwsEc2SecurityGroup",
        region="us-west-2",
    )
    imds_finding = _finding(
        source="trivy",
        check_id="AVD-AWS-0028",
        resource_id="aws_instance.example_web",
        resource_type="aws_instance",
        region="",
    )

    sg_plan = generate_patches([sg_finding], tmp_path / "sg", source_format="prowler")
    assert len(sg_plan.patches) == 1
    assert sg_plan.patches[0].mode == "advisory"
    assert "ADVISORY ONLY" in sg_plan.patches[0].content
    assert "aws_vpc_security_group_ingress_rule" in sg_plan.patches[0].content

    imds_plan = generate_patches([imds_finding], tmp_path / "imds", source_format="trivy")
    assert len(imds_plan.patches) == 1
    assert imds_plan.patches[0].mode == "advisory"
    assert "metadata_options" in imds_plan.patches[0].content
    assert 'http_tokens                 = "required"' in imds_plan.patches[0].content
