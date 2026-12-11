"""Helpers for safe Terraform identifiers and HCL string/comment rendering."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence

MAX_NAME_LENGTH = 60
HASH_LENGTH = 8

_NON_IDENT_RE = re.compile(r"[^a-z0-9_]+")
_MULTI_UNDERSCORE_RE = re.compile(r"_+")
_S3_ARN_RE = re.compile(r"^arn:[^:]+:s3:::([^/]+)(?:/.*)?$")
_TF_ADDRESS_RE = re.compile(r"^([a-z][a-z0-9_]*)\.([a-zA-Z_][a-zA-Z0-9_-]*)$")


def _base_slug(resource_id: str) -> str:
    """Convert an arbitrary resource identifier into a lowercase Terraform slug."""
    cleaned = _NON_IDENT_RE.sub("_", resource_id.strip().lower())
    cleaned = _MULTI_UNDERSCORE_RE.sub("_", cleaned).strip("_")
    if not cleaned:
        return "resource"
    if cleaned[0].isdigit():
        return f"r_{cleaned}"
    return cleaned


def _stable_hash(value: str, length: int = HASH_LENGTH) -> str:
    """Return a deterministic lowercase hex digest prefix for value."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:length]


def _with_hash_suffix(base: str, digest: str, max_length: int) -> str:
    """Append _<digest> to base while keeping total length <= max_length."""
    prefix_limit = max_length - 1 - len(digest)
    if prefix_limit < 1:
        raise ValueError(f"max_length ({max_length}) is too small for hash suffix")
    prefix = base[:prefix_limit].rstrip("_")
    if not prefix:
        prefix = "r"
    return f"{prefix}_{digest}"


def safe_resource_name(
    resource_id: str,
    existing: set[str] | None = None,
    max_length: int = MAX_NAME_LENGTH,
) -> str:
    """Derive a safe Terraform resource name from a resource ID.

    Guarantees:
    - Lowercase alphanumerics and underscores only (`[a-z_][a-z0-9_]*`).
    - At most `max_length` characters (default 60).
    - Deterministic hash suffix when truncated or colliding with `existing`.
    """
    if max_length < 12:
        raise ValueError("max_length must be at least 12 characters")

    base = _base_slug(resource_id)
    if len(base) > max_length:
        candidate = _with_hash_suffix(base, _stable_hash(resource_id, HASH_LENGTH), max_length)
    else:
        candidate = base

    if existing is None or candidate not in existing:
        return candidate

    candidate = _with_hash_suffix(base, _stable_hash(resource_id, HASH_LENGTH), max_length)
    counter = 1
    while candidate in existing:
        digest = _stable_hash(f"{resource_id}#{counter}", HASH_LENGTH)
        candidate = _with_hash_suffix(base, digest, max_length)
        counter += 1
    return candidate


def allocate_safe_names(
    resource_ids: Sequence[str],
    max_length: int = MAX_NAME_LENGTH,
) -> dict[str, str]:
    """Deterministically assign collision-free Terraform names for a batch of resource IDs.

    This allocation is independent of input order: if two distinct resource IDs sanitize
    to the same base slug, both receive stable hash suffixes derived from their original IDs.
    """
    if max_length < 12:
        raise ValueError("max_length must be at least 12 characters")

    unique_ids = sorted(set(resource_ids))
    initial: dict[str, str] = {}
    groups: dict[str, list[str]] = {}

    for rid in unique_ids:
        base = _base_slug(rid)
        if len(base) > max_length:
            cand = _with_hash_suffix(base, _stable_hash(rid, HASH_LENGTH), max_length)
        else:
            cand = base
        initial[rid] = cand
        groups.setdefault(cand, []).append(rid)

    allocated: dict[str, str] = {}
    used: set[str] = set()

    for rid in unique_ids:
        cand = initial[rid]
        if len(groups[cand]) == 1 and cand not in used:
            allocated[rid] = cand
            used.add(cand)

    for rid in unique_ids:
        if rid in allocated:
            continue
        base = _base_slug(rid)
        cand = _with_hash_suffix(base, _stable_hash(rid, HASH_LENGTH), max_length)
        counter = 1
        while cand in used:
            digest = _stable_hash(f"{rid}#{counter}", HASH_LENGTH)
            cand = _with_hash_suffix(base, digest, max_length)
            counter += 1
        allocated[rid] = cand
        used.add(cand)

    return allocated


def hcl_escape(value: str) -> str:
    """Escape a string for safe interpolation inside HCL double quotes."""
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\r", "\\r")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )
    escaped = escaped.replace("${", "$${").replace("%{", "%%{")
    return escaped


def hcl_comment(value: str) -> str:
    """Sanitize a value for single-line HCL comments (prevents newline injection)."""
    return " ".join(value.replace("\r", "\n").splitlines()).strip()


def extract_s3_bucket_name(resource_id: str) -> str:
    """Extract a bucket name from an S3 ARN, or return the stripped resource_id."""
    stripped = resource_id.strip()
    match = _S3_ARN_RE.match(stripped)
    if match:
        return match.group(1)
    return stripped


def parse_terraform_address(resource_id: str) -> tuple[str, str] | None:
    """Parse `<resource_type>.<local_name>` if resource_id is a Terraform address."""
    match = _TF_ADDRESS_RE.match(resource_id.strip())
    if not match:
        return None
    return match.group(1), match.group(2)
