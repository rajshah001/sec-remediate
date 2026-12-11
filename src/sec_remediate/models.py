"""Normalized data models for findings, generated patches, and remediation plans."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

VALID_SEVERITIES: tuple[str, ...] = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")

SEVERITY_ORDER: dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
    "UNKNOWN": 5,
}


def normalize_severity(value: str | None) -> str:
    """Normalize scanner severity strings into canonical uppercase levels."""
    if not value:
        return "UNKNOWN"
    upper = value.strip().upper()
    if upper in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}:
        return upper
    if upper == "INFORMATIONAL":
        return "INFO"
    return "UNKNOWN"


@dataclass(frozen=True)
class Finding:
    """Normalized representation of a single effective FAIL scanner finding."""

    source: str
    check_id: str
    severity: str
    resource_id: str
    resource_type: str
    region: str
    title: str
    guidance: str
    raw: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)


@dataclass(frozen=True)
class GeneratedPatch:
    """A single generated Terraform snippet linked to its source finding and rule."""

    finding: Finding
    rule_id: str
    resource_kind: str
    mode: str
    severity: str
    rationale: str
    safe_name: str
    relative_path: str
    content: str


@dataclass(frozen=True)
class PlanResult:
    """Outcome of running rule matching and patch rendering across a set of findings."""

    source_format: str
    severity_filter: tuple[str, ...]
    total_fail_findings: int
    filtered_fail_findings: int
    patches: list[GeneratedPatch]
    unmatched: list[Finding]
