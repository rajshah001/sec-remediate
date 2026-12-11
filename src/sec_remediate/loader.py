"""Loaders and format detection for Prowler and Trivy JSON findings."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sec_remediate.hcl import parse_terraform_address
from sec_remediate.models import Finding, normalize_severity

_PROWLER_MARKER_KEYS = {
    "CheckID",
    "check_id",
    "Status",
    "status",
    "status_code",
    "ResourceId",
    "ResourceArn",
    "metadata",
    "finding_info",
}


def _read_json(path: Path | str) -> Any:
    file_path = Path(path)
    try:
        raw_text = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"Failed to read findings file '{file_path}': {exc}") from exc
    try:
        return json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in findings file '{file_path}': {exc}") from exc


def detect(source: Path | str | Any) -> str:
    """Detect whether JSON input is 'prowler' or 'trivy' format.

    Accepts either a file path (`Path` or `str`) or an already-parsed JSON object.
    """
    data = _read_json(source) if isinstance(source, (str, Path)) else source

    if isinstance(data, list):
        if not data:
            return "prowler"
        first = data[0]
        if isinstance(first, dict) and (_PROWLER_MARKER_KEYS & set(first.keys())):
            return "prowler"
        raise ValueError(
            "JSON list does not contain recognizable Prowler finding objects."
        )

    if isinstance(data, dict) and isinstance(data.get("Results"), list):
        return "trivy"

    raise ValueError(
        "Unable to detect findings format; expected a Prowler JSON list or a Trivy "
        "JSON object containing 'Results'."
    )


def _is_prowler_effective_fail(entry: dict[str, Any]) -> bool:
    """Return True only when a Prowler finding has an effective (unmuted) FAIL status."""
    if "Status" in entry or ("status" in entry and "status_code" not in entry):
        status = str(entry.get("Status") or entry.get("status") or "").strip().upper()
        muted = bool(entry.get("Muted", False) or entry.get("muted", False))
        return status == "FAIL" and not muted

    # Prowler v4+ OCSF JSON list format
    if "status_code" in entry:
        status_code = str(entry.get("status_code") or "").strip().upper()
        status_label = str(entry.get("status") or "").strip().upper()
        status_id = entry.get("status_id")
        return status_code == "FAIL" and status_label != "SUPPRESSED" and status_id != 3

    return False


def _extract_prowler_guidance(entry: dict[str, Any]) -> str:
    remediation = entry.get("Remediation")
    if isinstance(remediation, dict):
        recommendation = remediation.get("Recommendation")
        if isinstance(recommendation, dict) and recommendation.get("Text"):
            return str(recommendation["Text"]).strip()
        if isinstance(recommendation, str) and recommendation.strip():
            return recommendation.strip()
    ocsf_rem = entry.get("remediation")
    if isinstance(ocsf_rem, dict) and ocsf_rem.get("desc"):
        return str(ocsf_rem["desc"]).strip()
    return str(
        entry.get("StatusExtended")
        or entry.get("status_detail")
        or entry.get("message")
        or ""
    ).strip()


def _parse_prowler_entry(entry: dict[str, Any]) -> Finding | None:
    if not _is_prowler_effective_fail(entry):
        return None

    # Support both standard Prowler flat JSON and Prowler OCSF JSON objects
    metadata = entry.get("metadata") if isinstance(entry.get("metadata"), dict) else {}
    finding_info = (
        entry.get("finding_info") if isinstance(entry.get("finding_info"), dict) else {}
    )
    resources = entry.get("resources") if isinstance(entry.get("resources"), list) else []
    first_resource = resources[0] if resources and isinstance(resources[0], dict) else {}

    check_id = str(
        entry.get("CheckID")
        or entry.get("check_id")
        or metadata.get("event_code")
        or ""
    ).strip()
    if not check_id:
        return None

    resource_id = str(
        entry.get("ResourceId")
        or entry.get("ResourceName")
        or entry.get("ResourceArn")
        or first_resource.get("uid")
        or first_resource.get("name")
        or ""
    ).strip()
    if not resource_id:
        return None

    resource_type = str(
        entry.get("ResourceType")
        or first_resource.get("type")
        or entry.get("ServiceName")
        or "aws_resource"
    ).strip()

    cloud = entry.get("cloud") if isinstance(entry.get("cloud"), dict) else {}
    region = str(
        entry.get("Region") or first_resource.get("region") or cloud.get("region") or ""
    ).strip()

    severity = normalize_severity(
        str(entry.get("Severity") or entry.get("severity") or "")
    )
    title = str(
        entry.get("CheckTitle")
        or finding_info.get("title")
        or entry.get("StatusExtended")
        or check_id
    ).strip()
    guidance = _extract_prowler_guidance(entry)

    return Finding(
        source="prowler",
        check_id=check_id,
        severity=severity,
        resource_id=resource_id,
        resource_type=resource_type,
        region=region,
        title=title,
        guidance=guidance,
        raw=dict(entry),
    )


def load_prowler(path: Path | str) -> list[Finding]:
    """Load effective FAIL findings from a Prowler JSON report."""
    data = _read_json(path)
    if not isinstance(data, list):
        raise ValueError("Expected Prowler JSON to be a top-level list of finding objects.")

    findings: list[Finding] = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        parsed = _parse_prowler_entry(entry)
        if parsed is not None:
            findings.append(parsed)
    return findings


def _parse_trivy_item(item: dict[str, Any], target: str, result_type: str) -> Finding | None:
    status = str(item.get("Status") or "").strip().upper()
    if status != "FAIL":
        return None

    check_id = str(item.get("AVDID") or item.get("ID") or "").strip()
    if not check_id:
        return None

    cause = item.get("CauseMetadata") if isinstance(item.get("CauseMetadata"), dict) else {}
    resource_id = str(
        cause.get("Resource") or item.get("Resource") or target or ""
    ).strip()
    if not resource_id:
        return None

    parsed_addr = parse_terraform_address(resource_id)
    if parsed_addr is not None:
        resource_type = parsed_addr[0]
    else:
        provider = str(cause.get("Provider") or "").strip().lower()
        service = str(cause.get("Service") or "").strip().lower()
        if provider and service:
            resource_type = f"{provider}_{service}"
        else:
            resource_type = str(item.get("Type") or result_type or "terraform").strip()

    region = str(item.get("Region") or cause.get("Region") or "").strip()
    severity = normalize_severity(str(item.get("Severity") or ""))
    title = str(item.get("Title") or item.get("Message") or check_id).strip()
    guidance = str(
        item.get("Resolution") or item.get("Description") or item.get("Message") or ""
    ).strip()

    return Finding(
        source="trivy",
        check_id=check_id,
        severity=severity,
        resource_id=resource_id,
        resource_type=resource_type,
        region=region,
        title=title,
        guidance=guidance,
        raw=dict(item),
    )


def load_trivy(path: Path | str) -> list[Finding]:
    """Load effective FAIL findings from a Trivy JSON report.

    Supports Trivy `Results[]` entries using either `Findings[]` or `Misconfigurations[]`.
    """
    data = _read_json(path)
    if not isinstance(data, dict) or not isinstance(data.get("Results"), list):
        raise ValueError("Expected Trivy JSON to be an object containing a 'Results' list.")

    findings: list[Finding] = []
    for result in data["Results"]:
        if not isinstance(result, dict):
            continue
        target = str(result.get("Target") or "").strip()
        result_type = str(result.get("Type") or "").strip()

        raw_items: list[Any] = []
        for key in ("Findings", "Misconfigurations"):
            bucket = result.get(key)
            if isinstance(bucket, list):
                raw_items.extend(bucket)

        for item in raw_items:
            if not isinstance(item, dict):
                continue
            parsed = _parse_trivy_item(item, target=target, result_type=result_type)
            if parsed is not None:
                findings.append(parsed)

    return findings


def load_findings(path: Path | str, fmt: str = "auto") -> tuple[str, list[Finding]]:
    """Load findings using explicit or auto-detected format."""
    normalized_fmt = fmt.strip().lower()
    if normalized_fmt == "auto":
        resolved = detect(path)
    elif normalized_fmt in {"prowler", "trivy"}:
        resolved = normalized_fmt
    else:
        raise ValueError(f"Unsupported format '{fmt}'; expected auto, prowler, or trivy.")

    if resolved == "prowler":
        return resolved, load_prowler(path)
    return resolved, load_trivy(path)
