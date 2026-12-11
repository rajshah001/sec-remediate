"""Ordered remediation rule registry with verified Prowler and Trivy check IDs."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass

from sec_remediate.hcl import (
    extract_s3_bucket_name,
    hcl_comment,
    hcl_escape,
    parse_terraform_address,
)
from sec_remediate.models import Finding

PatchBuilder = Callable[[Finding, str], str]


@dataclass(frozen=True)
class Rule:
    """Single deterministic rule mapping a scanner check ID to a Terraform snippet."""

    check_id: str
    resource_kind: str
    severity: str
    patch_builder: PatchBuilder
    rationale: str
    source: str = "prowler"
    mode: str = "auto-patch"


def _header_lines(finding: Finding, check_id: str, mode_banner: str) -> list[str]:
    severity = finding.severity if finding.severity != "UNKNOWN" else "UNKNOWN"
    lines = [
        f"# {mode_banner}",
        (
            f"# Source: {hcl_comment(finding.source)} | "
            f"Check: {hcl_comment(check_id)} | "
            f"Severity: {hcl_comment(severity)}"
        ),
        f"# Resource: {hcl_comment(finding.resource_id)}",
    ]
    if finding.region:
        lines.append(f"# Region: {hcl_comment(finding.region)}")
    return lines


def _build_s3_public_access_block(finding: Finding, safe_name: str) -> str:
    bucket_name = extract_s3_bucket_name(finding.resource_id)
    header = _header_lines(
        finding,
        "s3_bucket_level_public_access_block",
        "Managed by sec-remediate (auto-patch)",
    )
    header.extend(
        [
            "# Review before applying. If a public access block already exists on this",
            "# bucket, import it into Terraform state before running apply.",
        ]
    )
    body = [
        "",
        f'resource "aws_s3_bucket_public_access_block" "{safe_name}" {{',
        f'  bucket                  = "{hcl_escape(bucket_name)}"',
        "  block_public_acls       = true",
        "  block_public_policy     = true",
        "  ignore_public_acls      = true",
        "  restrict_public_buckets = true",
        "}",
        "",
    ]
    return "\n".join(header + body)


def _build_s3_default_encryption(finding: Finding, safe_name: str) -> str:
    bucket_name = extract_s3_bucket_name(finding.resource_id)
    header = _header_lines(
        finding,
        "s3_bucket_default_encryption",
        "Managed by sec-remediate (auto-patch)",
    )
    header.extend(
        [
            "# Review before applying. Switch sse_algorithm to \"aws:kms\" with a",
            "# kms_master_key_id if your policy requires customer-managed KMS keys.",
        ]
    )
    body = [
        "",
        f'resource "aws_s3_bucket_server_side_encryption_configuration" "{safe_name}" {{',
        f'  bucket = "{hcl_escape(bucket_name)}"',
        "",
        "  rule {",
        "    apply_server_side_encryption_by_default {",
        '      sse_algorithm = "AES256"',
        "    }",
        "  }",
        "}",
        "",
    ]
    return "\n".join(header + body)


def _build_ebs_default_encryption(finding: Finding, safe_name: str) -> str:
    header = _header_lines(
        finding,
        "ec2_ebs_default_encryption",
        "Managed by sec-remediate (auto-patch)",
    )
    header.extend(
        [
            "# Account- and region-scoped setting. Confirm your AWS provider targets",
            "# the affected region before applying.",
        ]
    )
    body = [
        "",
        f'resource "aws_ebs_encryption_by_default" "{safe_name}" {{',
        "  enabled = true",
        "}",
        "",
    ]
    return "\n".join(header + body)


def _build_sg_ingress_advisory(finding: Finding, safe_name: str) -> str:
    sg_id = finding.resource_id.strip()
    header = _header_lines(
        finding,
        "ec2_securitygroup_allow_ingress_from_internet_to_high_risk_tcp_ports",
        "ADVISORY ONLY - MANUAL REVIEW REQUIRED BEFORE APPLY",
    )
    header.extend(
        [
            "# Why advisory: Restricting 0.0.0.0/0 or ::/0 ingress requires selecting",
            "# approved source CIDRs and removing existing broad rules without breaking",
            "# legitimate traffic.",
            "#",
            "# Remove the internet-open ingress rule on the affected security group,",
            "# then replace it with a scoped rule similar to:",
            "#",
            f'# resource "aws_vpc_security_group_ingress_rule" "{safe_name}" {{',
            f'#   security_group_id = "{hcl_escape(sg_id)}"',
            '#   description       = "Restrict high-risk TCP port to approved internal CIDR"',
            '#   cidr_ipv4         = "10.0.0.0/8" # Replace with approved source CIDR',
            "#   from_port         = 8080         # Replace with required port",
            "#   to_port           = 8080         # Replace with required port",
            '#   ip_protocol       = "tcp"',
            "# }",
            "",
        ]
    )
    return "\n".join(header)


def _build_trivy_s3_public_access_block(finding: Finding, safe_name: str) -> str:
    parsed = parse_terraform_address(finding.resource_id)
    if parsed and parsed[0] == "aws_s3_bucket":
        bucket_value = parsed[1]
        colocation_note = (
            f"# Tip: When placing this next to aws_s3_bucket.{hcl_comment(parsed[1])}, "
            f"replace the bucket string with aws_s3_bucket.{hcl_comment(parsed[1])}.id."
        )
    else:
        bucket_value = extract_s3_bucket_name(finding.resource_id)
        colocation_note = (
            "# Review before applying. Replace the bucket value with a resource reference "
            "if the bucket is managed in the same Terraform module."
        )

    header = _header_lines(
        finding,
        "AVD-AWS-0086",
        "Managed by sec-remediate (auto-patch)",
    )
    header.append(colocation_note)
    body = [
        "",
        f'resource "aws_s3_bucket_public_access_block" "{safe_name}" {{',
        f'  bucket                  = "{hcl_escape(bucket_value)}"',
        "  block_public_acls       = true",
        "  block_public_policy     = true",
        "  ignore_public_acls      = true",
        "  restrict_public_buckets = true",
        "}",
        "",
    ]
    return "\n".join(header + body)


def _build_ec2_imdsv2_advisory(finding: Finding, safe_name: str) -> str:
    header = _header_lines(
        finding,
        "AVD-AWS-0028",
        "ADVISORY ONLY - DO NOT APPLY AS A NEW RESOURCE",
    )
    header.extend(
        [
            "# Why advisory: Terraform configures metadata_options inline inside the",
            "# existing aws_instance resource block rather than as a standalone resource.",
            "# Merge the block below into the flagged instance after verifying workloads",
            "# and agents support IMDSv2 session tokens.",
            "#",
            f'# resource "aws_instance" "{safe_name}" {{',
            "#   # Keep existing ami, instance_type, subnet_id, and other arguments.",
            "#",
            "#   metadata_options {",
            '#     http_endpoint               = "enabled"',
            '#     http_tokens                 = "required"',
            "#     http_put_response_hop_limit = 1",
            "#   }",
            "# }",
            "",
        ]
    )
    return "\n".join(header)


RULES: tuple[Rule, ...] = (
    Rule(
        check_id="s3_bucket_level_public_access_block",
        resource_kind="aws_s3_bucket_public_access_block",
        severity="HIGH",
        patch_builder=_build_s3_public_access_block,
        rationale=(
            "Attach a standalone aws_s3_bucket_public_access_block enabling all four "
            "public access block flags without editing the existing bucket resource."
        ),
        source="prowler",
        mode="auto-patch",
    ),
    Rule(
        check_id="s3_bucket_default_encryption",
        resource_kind="aws_s3_bucket_server_side_encryption_configuration",
        severity="MEDIUM",
        patch_builder=_build_s3_default_encryption,
        rationale=(
            "Attach a standalone aws_s3_bucket_server_side_encryption_configuration "
            "enforcing AES256 default server-side encryption in Terraform state."
        ),
        source="prowler",
        mode="auto-patch",
    ),
    Rule(
        check_id="ec2_ebs_default_encryption",
        resource_kind="aws_ebs_encryption_by_default",
        severity="HIGH",
        patch_builder=_build_ebs_default_encryption,
        rationale=(
            "Enable account- and region-level default encryption for new EBS volumes "
            "and snapshots via aws_ebs_encryption_by_default."
        ),
        source="prowler",
        mode="auto-patch",
    ),
    Rule(
        check_id="ec2_securitygroup_allow_ingress_from_internet_to_high_risk_tcp_ports",
        resource_kind="aws_vpc_security_group_ingress_rule",
        severity="HIGH",
        patch_builder=_build_sg_ingress_advisory,
        rationale=(
            "Advisory snippet: replacing 0.0.0.0/0 ingress rules requires selecting "
            "approved source CIDRs and removing broad rules without causing an outage."
        ),
        source="prowler",
        mode="advisory",
    ),
    Rule(
        check_id="AVD-AWS-0086",
        resource_kind="aws_s3_bucket_public_access_block",
        severity="HIGH",
        patch_builder=_build_trivy_s3_public_access_block,
        rationale=(
            "Attach a standalone aws_s3_bucket_public_access_block blocking public ACLs "
            "and public bucket policies for the flagged S3 bucket."
        ),
        source="trivy",
        mode="auto-patch",
    ),
    Rule(
        check_id="AVD-AWS-0028",
        resource_kind="aws_instance",
        severity="HIGH",
        patch_builder=_build_ec2_imdsv2_advisory,
        rationale=(
            "Advisory snippet: metadata_options must be merged into the existing "
            "aws_instance block after confirming workloads support IMDSv2 tokens."
        ),
        source="trivy",
        mode="advisory",
    ),
)


def _canonical_check_id(finding: Finding) -> str:
    check_id = finding.check_id.strip()
    if finding.source == "trivy" and check_id.upper().startswith("AWS-"):
        return f"AVD-{check_id.upper()}"
    return check_id


def match_rule(finding: Finding, rules: Sequence[Rule] = RULES) -> Rule | None:
    """Return the first matching Rule for a finding, or None if unmatched."""
    target_id = _canonical_check_id(finding)
    for rule in rules:
        if rule.check_id == finding.check_id or rule.check_id == target_id:
            return rule
    return None


def get_rule(check_id: str, rules: Sequence[Rule] = RULES) -> Rule | None:
    """Look up a rule by its canonical check ID."""
    for rule in rules:
        if rule.check_id == check_id:
            return rule
    return None
