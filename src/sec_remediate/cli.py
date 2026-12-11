"""Typer CLI entrypoint for sec-remediate."""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from sec_remediate.loader import load_findings
from sec_remediate.models import VALID_SEVERITIES
from sec_remediate.patcher import generate_patches
from sec_remediate.report import write_reports

app = typer.Typer(
    name="sec-remediate",
    help=(
        "Generate review-ready Terraform remediation snippets and a Markdown plan "
        "from Prowler or Trivy JSON findings."
    ),
    no_args_is_help=True,
)

console = Console()
err_console = Console(stderr=True)


class InputFormat(StrEnum):
    """Supported input format flags."""

    AUTO = "auto"
    PROWLER = "prowler"
    TRIVY = "trivy"


def _parse_severity_filter(raw: str | None) -> tuple[str, ...]:
    if raw is None or not raw.strip():
        return ()
    tokens = [part.strip().upper() for part in raw.split(",") if part.strip()]
    invalid = [token for token in tokens if token not in VALID_SEVERITIES]
    if invalid:
        allowed = ", ".join(VALID_SEVERITIES)
        raise typer.BadParameter(
            f"Unsupported severity value(s): {', '.join(invalid)}. Choose from: {allowed}."
        )
    # Preserve canonical unique ordering
    seen: set[str] = set()
    ordered: list[str] = []
    for token in tokens:
        if token not in seen:
            seen.add(token)
            ordered.append(token)
    return tuple(ordered)


@app.callback()
def main() -> None:
    """Offline Terraform remediation planner for cloud security findings."""


@app.command("plan")
def plan(
    findings: Annotated[
        Path,
        typer.Option(
            "--findings",
            exists=True,
            file_okay=True,
            dir_okay=False,
            readable=True,
            help="Path to Prowler or Trivy JSON findings file.",
        ),
    ],
    out: Annotated[
        Path,
        typer.Option(
            "--out",
            file_okay=False,
            dir_okay=True,
            help="Output directory for patches, REMEDIATION_PLAN.md, and plan.json.",
        ),
    ],
    input_format: Annotated[
        InputFormat,
        typer.Option(
            "--format",
            case_sensitive=False,
            help="Input JSON format: auto, prowler, or trivy.",
        ),
    ] = InputFormat.AUTO,
    severity: Annotated[
        str | None,
        typer.Option(
            "--severity",
            help="Comma-separated severity filter, e.g. CRITICAL,HIGH.",
        ),
    ] = None,
) -> None:
    """Read findings JSON and generate Terraform remediation snippets and reports."""
    severity_filter = _parse_severity_filter(severity)

    try:
        resolved_format, loaded_findings = load_findings(findings, fmt=input_format.value)
    except ValueError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    result = generate_patches(
        loaded_findings,
        out,
        source_format=resolved_format,
        severity_filter=severity_filter,
    )
    md_path, json_path = write_reports(result, out)

    auto_count = sum(1 for p in result.patches if p.mode == "auto-patch")
    advisory_count = sum(1 for p in result.patches if p.mode == "advisory")

    console.print(
        f"Format: [bold]{result.source_format}[/bold] | "
        f"FAIL findings evaluated: [bold]{result.filtered_fail_findings}[/bold] "
        f"(total FAIL: {result.total_fail_findings}) | "
        f"Patches: [bold]{len(result.patches)}[/bold] "
        f"({auto_count} auto-patch, {advisory_count} advisory) | "
        f"Unmatched: [bold]{len(result.unmatched)}[/bold]"
    )

    if result.patches:
        table = Table(title="Generated Remediation Snippets")
        table.add_column("Severity", style="bold", no_wrap=True)
        table.add_column("Mode", no_wrap=True)
        table.add_column("Rule", overflow="fold")
        table.add_column("Resource", overflow="fold")
        table.add_column("Generated File", overflow="fold")
        for patch in result.patches:
            table.add_row(
                patch.severity,
                patch.mode,
                patch.rule_id,
                patch.finding.resource_id,
                patch.relative_path,
            )
        console.print(table)
    else:
        console.print("No snippets generated for the active rules and severity filter.")

    console.print(f"Markdown plan: {md_path}")
    console.print(f"JSON plan:     {json_path}")
