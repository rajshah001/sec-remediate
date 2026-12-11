"""Render review-ready Terraform remediation snippets into <out>/patches/<check_id>/."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from sec_remediate.hcl import allocate_safe_names
from sec_remediate.models import (
    SEVERITY_ORDER,
    Finding,
    GeneratedPatch,
    PlanResult,
    normalize_severity,
)
from sec_remediate.rules import RULES, Rule, match_rule


def filter_by_severity(
    findings: Sequence[Finding],
    severities: Sequence[str] | None,
) -> list[Finding]:
    """Filter findings to those matching any requested severity level."""
    if not severities:
        return list(findings)
    allowed = {normalize_severity(s) for s in severities}
    return [f for f in findings if normalize_severity(f.severity) in allowed]


def _naming_input(finding: Finding, rule: Rule) -> str:
    """Build the deterministic identifier seed used to derive a Terraform resource name."""
    if (
        rule.check_id == "ec2_ebs_default_encryption"
        and finding.region
        and finding.region.lower() not in finding.resource_id.lower()
    ):
        return f"{finding.resource_id}_{finding.region}"
    return finding.resource_id


def generate_patches(
    findings: Sequence[Finding],
    out_dir: Path | str,
    *,
    source_format: str,
    severity_filter: Sequence[str] | None = None,
    rules: Sequence[Rule] = RULES,
) -> PlanResult:
    """Match findings against rules, render .tf snippets, and write them under out_dir."""
    total_fail = len(findings)
    normalized_filter = tuple(normalize_severity(s) for s in (severity_filter or ()))
    filtered = filter_by_severity(findings, normalized_filter)

    rule_order = {rule.check_id: idx for idx, rule in enumerate(rules)}

    matched_pairs: list[tuple[Finding, Rule]] = []
    unmatched: list[Finding] = []
    seen_keys: set[tuple[str, str, str]] = set()

    for finding in filtered:
        rule = match_rule(finding, rules=rules)
        if rule is None:
            unmatched.append(finding)
            continue
        dedupe_key = (rule.check_id, finding.resource_id, finding.region)
        if dedupe_key in seen_keys:
            continue
        seen_keys.add(dedupe_key)
        matched_pairs.append((finding, rule))

    def _sort_key(pair: tuple[Finding, Rule]) -> tuple[int, int, str, str]:
        finding, rule = pair
        eff_sev = finding.severity if finding.severity != "UNKNOWN" else rule.severity
        return (
            SEVERITY_ORDER.get(eff_sev, 99),
            rule_order.get(rule.check_id, 999),
            finding.resource_id,
            finding.region,
        )

    matched_pairs.sort(key=_sort_key)
    unmatched.sort(
        key=lambda f: (
            SEVERITY_ORDER.get(f.severity, 99),
            f.check_id,
            f.resource_id,
            f.region,
        )
    )

    # Pre-allocate collision-safe names independently per rule check_id bucket
    seeds_by_check: dict[str, list[str]] = {}
    for finding, rule in matched_pairs:
        seeds_by_check.setdefault(rule.check_id, []).append(_naming_input(finding, rule))

    name_maps: dict[str, dict[str, str]] = {
        check_id: allocate_safe_names(seeds) for check_id, seeds in seeds_by_check.items()
    }

    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    generated: list[GeneratedPatch] = []
    for finding, rule in matched_pairs:
        seed = _naming_input(finding, rule)
        safe_name = name_maps[rule.check_id][seed]
        effective_severity = finding.severity if finding.severity != "UNKNOWN" else rule.severity
        content = rule.patch_builder(finding, safe_name)
        relative_path = f"patches/{rule.check_id}/{safe_name}.tf"

        target_file = out_path / "patches" / rule.check_id / f"{safe_name}.tf"
        target_file.parent.mkdir(parents=True, exist_ok=True)
        target_file.write_text(content, encoding="utf-8")

        generated.append(
            GeneratedPatch(
                finding=finding,
                rule_id=rule.check_id,
                resource_kind=rule.resource_kind,
                mode=rule.mode,
                severity=effective_severity,
                rationale=rule.rationale,
                safe_name=safe_name,
                relative_path=relative_path,
                content=content,
            )
        )

    return PlanResult(
        source_format=source_format,
        severity_filter=normalized_filter,
        total_fail_findings=total_fail,
        filtered_fail_findings=len(filtered),
        patches=generated,
        unmatched=unmatched,
    )
