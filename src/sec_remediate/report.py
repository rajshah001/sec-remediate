"""Write deterministic Markdown (REMEDIATION_PLAN.md) and JSON (plan.json) reports."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sec_remediate.models import PlanResult


def _md_cell(value: str) -> str:
    """Escape pipes and collapse line breaks for safe Markdown table cells."""
    collapsed = " ".join(value.replace("\r", "\n").splitlines()).strip()
    return collapsed.replace("|", "\\|")


def render_markdown(plan: PlanResult) -> str:
    """Render a deterministic Markdown remediation plan."""
    auto_count = sum(1 for p in plan.patches if p.mode == "auto-patch")
    advisory_count = sum(1 for p in plan.patches if p.mode == "advisory")
    severity_desc = ", ".join(plan.severity_filter) if plan.severity_filter else "ALL"

    lines: list[str] = [
        "# Remediation Plan",
        "",
        f"- **Source format:** `{plan.source_format}`",
        f"- **Severity filter:** `{severity_desc}`",
        f"- **FAIL findings evaluated:** {plan.filtered_fail_findings} "
        f"(of {plan.total_fail_findings} total FAIL findings)",
        f"- **Generated snippets:** {len(plan.patches)} "
        f"({auto_count} auto-patch, {advisory_count} advisory)",
        f"- **Unmatched findings:** {len(plan.unmatched)}",
        "",
    ]

    if not plan.patches:
        lines.append("No matching findings for the active rules and severity filter.")
        lines.append("")
    else:
        lines.extend(
            [
                "| Finding | Rule | Mode | Severity | Generated File | Rationale |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for patch in plan.patches:
            resource_cell = _md_cell(patch.finding.resource_id)
            title_cell = _md_cell(patch.finding.title)
            finding_label = f"`{resource_cell}` ({title_cell})"
            lines.append(
                "| "
                + " | ".join(
                    [
                        finding_label,
                        f"`{_md_cell(patch.rule_id)}`",
                        _md_cell(patch.mode),
                        _md_cell(patch.severity),
                        f"`{_md_cell(patch.relative_path)}`",
                        _md_cell(patch.rationale),
                    ]
                )
                + " |"
            )
        lines.append("")

    if plan.unmatched:
        lines.extend(
            [
                "## Unmatched Findings",
                "",
                "These FAIL findings did not match any rule in the current MVP rule table:",
                "",
                "| Check ID | Resource | Severity | Title |",
                "| --- | --- | --- | --- |",
            ]
        )
        for finding in plan.unmatched:
            lines.append(
                "| "
                + " | ".join(
                    [
                        f"`{_md_cell(finding.check_id)}`",
                        f"`{_md_cell(finding.resource_id)}`",
                        _md_cell(finding.severity),
                        _md_cell(finding.title),
                    ]
                )
                + " |"
            )
        lines.append("")

    return "\n".join(lines)


def render_json(plan: PlanResult) -> dict[str, Any]:
    """Build a deterministic JSON-serializable representation of the remediation plan."""
    auto_count = sum(1 for p in plan.patches if p.mode == "auto-patch")
    advisory_count = sum(1 for p in plan.patches if p.mode == "advisory")

    return {
        "schema_version": "1.0",
        "source_format": plan.source_format,
        "severity_filter": list(plan.severity_filter),
        "summary": {
            "total_fail_findings": plan.total_fail_findings,
            "filtered_fail_findings": plan.filtered_fail_findings,
            "matched_findings": len(plan.patches),
            "unmatched_findings": len(plan.unmatched),
            "auto_patch_count": auto_count,
            "advisory_count": advisory_count,
        },
        "items": [
            {
                "source": patch.finding.source,
                "check_id": patch.finding.check_id,
                "rule_id": patch.rule_id,
                "resource_id": patch.finding.resource_id,
                "resource_type": patch.finding.resource_type,
                "resource_kind": patch.resource_kind,
                "region": patch.finding.region,
                "severity": patch.severity,
                "mode": patch.mode,
                "title": patch.finding.title,
                "safe_name": patch.safe_name,
                "generated_file": patch.relative_path,
                "rationale": patch.rationale,
            }
            for patch in plan.patches
        ],
        "unmatched": [
            {
                "source": finding.source,
                "check_id": finding.check_id,
                "resource_id": finding.resource_id,
                "resource_type": finding.resource_type,
                "region": finding.region,
                "severity": finding.severity,
                "title": finding.title,
            }
            for finding in plan.unmatched
        ],
    }


def write_reports(plan: PlanResult, out_dir: Path | str) -> tuple[Path, Path]:
    """Write REMEDIATION_PLAN.md and plan.json into out_dir."""
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    md_path = out_path / "REMEDIATION_PLAN.md"
    json_path = out_path / "plan.json"

    md_path.write_text(render_markdown(plan), encoding="utf-8")
    json_path.write_text(
        json.dumps(render_json(plan), indent=2) + "\n",
        encoding="utf-8",
    )
    return md_path, json_path
