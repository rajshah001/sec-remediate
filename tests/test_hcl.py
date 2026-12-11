"""Tests for Terraform identifier sanitization, collision hashing, and HCL escaping."""

from __future__ import annotations

import re

from sec_remediate.hcl import (
    MAX_NAME_LENGTH,
    allocate_safe_names,
    extract_s3_bucket_name,
    hcl_comment,
    hcl_escape,
    safe_resource_name,
)

VALID_TF_IDENT_RE = re.compile(r"^[a-z_][a-z0-9_]*$")


def test_safe_resource_name_sanitizes_punctuation_and_case() -> None:
    name = safe_resource_name("My.Prod/S3-Bucket!!2026")
    assert name == "my_prod_s3_bucket_2026"
    assert VALID_TF_IDENT_RE.match(name)


def test_safe_resource_name_prefixes_leading_digit_and_handles_empty() -> None:
    numeric = safe_resource_name("123-logs-bucket")
    assert numeric == "r_123_logs_bucket"
    assert VALID_TF_IDENT_RE.match(numeric)

    blank = safe_resource_name("///---")
    assert blank == "resource"
    assert VALID_TF_IDENT_RE.match(blank)


def test_safe_resource_name_enforces_max_60_chars_with_stable_hash() -> None:
    long_id_a = "example-" + ("very-long-bucket-segment-" * 4) + "alpha"
    long_id_b = "example-" + ("very-long-bucket-segment-" * 4) + "beta"

    name_a_first = safe_resource_name(long_id_a)
    name_a_second = safe_resource_name(long_id_a)
    name_b = safe_resource_name(long_id_b)

    assert len(name_a_first) <= MAX_NAME_LENGTH
    assert len(name_b) <= MAX_NAME_LENGTH
    assert name_a_first == name_a_second
    assert name_a_first != name_b
    assert VALID_TF_IDENT_RE.match(name_a_first)
    assert VALID_TF_IDENT_RE.match(name_b)


def test_safe_resource_name_collision_with_existing_set() -> None:
    first = safe_resource_name("example-bucket")
    second = safe_resource_name("example_bucket", existing={first})

    assert first == "example_bucket"
    assert second != first
    assert second.startswith("example_bucket_")
    assert len(second) <= MAX_NAME_LENGTH
    assert VALID_TF_IDENT_RE.match(second)
    # Hash suffix must be deterministic across repeated calls
    assert second == safe_resource_name("example_bucket", existing={first})


def test_allocate_safe_names_is_order_independent_on_collision() -> None:
    forward = allocate_safe_names(["prod-logs", "prod_logs", "unique-bucket"])
    reverse = allocate_safe_names(["unique-bucket", "prod_logs", "prod-logs"])

    assert forward == reverse
    assert forward["unique-bucket"] == "unique_bucket"
    assert forward["prod-logs"] != forward["prod_logs"]
    assert forward["prod-logs"].startswith("prod_logs_")
    assert forward["prod_logs"].startswith("prod_logs_")
    assert len(set(forward.values())) == 3


def test_hcl_escape_and_comment_neutralize_injection() -> None:
    escaped = hcl_escape('bucket"name\\${var.secret}%{if true}\nnext')
    assert '\\"' in escaped
    assert "\\\\" in escaped
    assert "$${var.secret}" in escaped
    assert "%%{if true}" in escaped
    assert "\n" not in escaped

    comment = hcl_comment('first line\nresource "null_resource" "bad" {}')
    assert "\n" not in comment
    assert comment == 'first line resource "null_resource" "bad" {}'


def test_extract_s3_bucket_name_from_arn_and_plain_name() -> None:
    assert extract_s3_bucket_name("arn:aws:s3:::example-public-assets") == "example-public-assets"
    assert (
        extract_s3_bucket_name("arn:aws:s3:::example-public-assets/prefix/obj.txt")
        == "example-public-assets"
    )
    assert extract_s3_bucket_name("example-plain-bucket") == "example-plain-bucket"
