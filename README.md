# sec-remediate

`sec-remediate` is a Python 3.11+ offline CLI that reads Prowler or Trivy JSON scan findings, keeps only effective `FAIL` entries, and produces deterministic, review-ready Terraform/OpenTofu remediation snippets alongside a Markdown plan (`REMEDIATION_PLAN.md`) and machine-readable summary (`plan.json`). It never edits existing `.tf` files, never invokes `terraform apply` or `tofu apply`, and never calls any cloud API.

## Install

Requires Python 3.11+ and `uv` (or `pip`).

```bash
uv venv
uv pip install -e '.[dev]'
```

Run tests and lint checks:

```bash
.venv/bin/python -m pytest -q
.venv/bin/ruff check . && .venv/bin/ruff format --check .
```

## Usage

### Prowler findings (auto-detected)

```console
$ .venv/bin/sec-remediate plan \
    --findings tests/fixtures/prowler/s3_public.json \
    --out /tmp/sec-remediate-out
Format: prowler | FAIL findings evaluated: 2 (total FAIL: 2) | Patches: 2 (2 auto-patch, 0 advisory) | Unmatched: 0
                                                                Generated Remediation Snippets
┏━━━━━━━━━━┳━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Severity ┃ Mode       ┃ Rule                                ┃ Resource              ┃ Generated File                                                       ┃
┡━━━━━━━━━━╇━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ HIGH     │ auto-patch │ s3_bucket_level_public_access_block │ example-public-assets │ patches/s3_bucket_level_public_access_block/example_public_assets.tf │
│ MEDIUM   │ auto-patch │ s3_bucket_default_encryption        │ example-app-logs      │ patches/s3_bucket_default_encryption/example_app_logs.tf             │
└──────────┴────────────┴─────────────────────────────────────┴───────────────────────┴──────────────────────────────────────────────────────────────────────┘
Markdown plan: /tmp/sec-remediate-out/REMEDIATION_PLAN.md
JSON plan:     /tmp/sec-remediate-out/plan.json
```

The `PASS` entry in `tests/fixtures/prowler/s3_public.json` (`example-locked-archive`) is filtered out automatically. Generated snippet example (`/tmp/sec-remediate-out/patches/s3_bucket_level_public_access_block/example_public_assets.tf`):

```hcl
# Managed by sec-remediate (auto-patch)
# Source: prowler | Check: s3_bucket_level_public_access_block | Severity: HIGH
# Resource: example-public-assets
# Region: us-east-1
# Review before applying. If a public access block already exists on this
# bucket, import it into Terraform state before running apply.

resource "aws_s3_bucket_public_access_block" "example_public_assets" {
  bucket                  = "example-public-assets"
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
```

### Severity filtering

```console
$ .venv/bin/sec-remediate plan \
    --findings tests/fixtures/prowler/s3_public.json \
    --out /tmp/sec-remediate-high \
    --severity CRITICAL,HIGH
Format: prowler | FAIL findings evaluated: 1 (total FAIL: 2) | Patches: 1 (1 auto-patch, 0 advisory) | Unmatched: 0
                                                                Generated Remediation Snippets
┏━━━━━━━━━━┳━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Severity ┃ Mode       ┃ Rule                                ┃ Resource              ┃ Generated File                                                       ┃
┡━━━━━━━━━━╇━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ HIGH     │ auto-patch │ s3_bucket_level_public_access_block │ example-public-assets │ patches/s3_bucket_level_public_access_block/example_public_assets.tf │
└──────────┴────────────┴─────────────────────────────────────┴───────────────────────┴──────────────────────────────────────────────────────────────────────┘
Markdown plan: /tmp/sec-remediate-high/REMEDIATION_PLAN.md
JSON plan:     /tmp/sec-remediate-high/plan.json
```

### Trivy findings

```console
$ .venv/bin/sec-remediate plan \
    --findings tests/fixtures/trivy/s3_public.json \
    --out /tmp/sec-remediate-trivy
Format: trivy | FAIL findings evaluated: 1 (total FAIL: 1) | Patches: 1 (1 auto-patch, 0 advisory) | Unmatched: 0
                                                        Generated Remediation Snippets
┏━━━━━━━━━━┳━━━━━━━━━━━━┳━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Severity ┃ Mode       ┃ Rule         ┃ Resource                             ┃ Generated File                                               ┃
┡━━━━━━━━━━╇━━━━━━━━━━━━╇━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ HIGH     │ auto-patch │ AVD-AWS-0086 │ aws_s3_bucket.example_public_uploads │ patches/AVD-AWS-0086/aws_s3_bucket_example_public_uploads.tf │
└──────────┴────────────┴──────────────┴──────────────────────────────────────┴──────────────────────────────────────────────────────────────┘
Markdown plan: /tmp/sec-remediate-trivy/REMEDIATION_PLAN.md
JSON plan:     /tmp/sec-remediate-trivy/plan.json
```

Pass `--format auto|prowler|trivy` to override format detection.

## Rule Table

All check IDs below are verified against upstream `prowler-cloud/prowler` and `aquasecurity/trivy-checks`:

| Source | Check ID | Resource Kind | Default Severity | Mode | Why auto-patch or advisory |
| --- | --- | --- | --- | --- | --- |
| `prowler` | `s3_bucket_level_public_access_block` | `aws_s3_bucket_public_access_block` | `HIGH` | `auto-patch` | Standalone additive resource targeting the bucket by name; does not modify the existing `aws_s3_bucket` block. |
| `prowler` | `s3_bucket_default_encryption` | `aws_s3_bucket_server_side_encryption_configuration` | `MEDIUM` | `auto-patch` | Standalone additive resource enforcing `AES256` in Terraform state without mutating the `aws_s3_bucket` block. (Note: Prowler marks this check deprecated upstream because AWS enabled SSE-S3 by default, but existing reports still emit it.) |
| `prowler` | `ec2_ebs_default_encryption` | `aws_ebs_encryption_by_default` | `HIGH` | `auto-patch` | Standalone account- and region-scoped resource (`enabled = true`) that encrypts new volumes without altering existing volumes. |
| `prowler` | `ec2_securitygroup_allow_ingress_from_internet_to_high_risk_tcp_ports` | `aws_vpc_security_group_ingress_rule` | `HIGH` | `advisory` | Restricting `0.0.0.0/0` or `::/0` ingress requires choosing approved CIDRs and removing existing broad rules without causing an outage, so the snippet is commented for manual review. |
| `trivy` | `AVD-AWS-0086` | `aws_s3_bucket_public_access_block` | `HIGH` | `auto-patch` | Standalone additive `aws_s3_bucket_public_access_block` resource blocking public ACLs and policies (matches both `AVD-AWS-0086` and short `AWS-0086`). |
| `trivy` | `AVD-AWS-0028` | `aws_instance` | `HIGH` | `advisory` | Terraform configures `metadata_options` inline on `aws_instance` rather than as a standalone resource, and workloads must be verified for IMDSv2 compatibility before enforcing `http_tokens = "required"`. |

## Honest Limits

- **Review-ready, not blind drop-in changes:** Generated `.tf` files are starting points for human review. Check bucket policies, KMS key requirements, region targeting, and approved CIDRs before merging.
- **Derived resource names:** Terraform local names are derived deterministically from finding resource IDs (lowercase alphanumerics and underscores, max 60 characters, with a stable SHA-256 suffix on truncation or name collisions). They are not matched against existing Terraform state addresses.
- **No HCL AST editing:** `sec-remediate` never parses or rewrites your existing `.tf` files. Fixes that require editing an existing resource block (`AVD-AWS-0028` `metadata_options`) or removing an existing ingress rule (`ec2_securitygroup_allow_ingress_from_internet_to_high_risk_tcp_ports`) are emitted as commented advisory snippets so they cannot accidentally create duplicate resources.
- **No automatic apply and no cloud API calls:** The CLI is strictly offline and deterministic. If a target resource (such as an existing S3 public access block or SSE configuration) already exists in AWS, import it into state before running `tofu apply` / `terraform apply`.
- **Focused MVP rule set:** Six rules are implemented in this MVP. Unmatched `FAIL` findings are listed in `REMEDIATION_PLAN.md` and `plan.json` under unmatched findings rather than silently discarded.

## `tofu validate` Checklist

Run these steps on the generated output directory before merging snippets into a Terraform/OpenTofu repository:

1. **Verify HCL formatting offline:**
   ```bash
   tofu fmt -check -diff -recursive /tmp/sec-remediate-out/patches
   ```
2. **Stage snippets in a scratch validation directory with an AWS provider block:**
   ```bash
   mkdir -p /tmp/sec-remediate-validate
   for f in /tmp/sec-remediate-out/patches/*/*.tf; do
     rule=$(basename "$(dirname "$f")")
     cp "$f" "/tmp/sec-remediate-validate/${rule}_$(basename "$f")"
   done
   cat <<'EOF' > /tmp/sec-remediate-validate/versions.tf
   terraform {
     required_providers {
       aws = {
         source  = "hashicorp/aws"
         version = ">= 5.0"
       }
     }
   }
   EOF
   ```
3. **Initialize providers without a remote backend and validate:**
   ```bash
   tofu -chdir=/tmp/sec-remediate-validate init -backend=false
   tofu -chdir=/tmp/sec-remediate-validate validate
   ```
4. **Manual review before integrating into your root module:**
   - For `auto-patch` Trivy S3 snippets colocated with the original `aws_s3_bucket.<name>`, switch `bucket = "..."` to `bucket = aws_s3_bucket.<name>.id`.
   - For `advisory` snippets (commented HCL), merge `metadata_options` or scoped `aws_vpc_security_group_ingress_rule` changes manually into the existing module.
   - Check `REMEDIATION_PLAN.md` for any existing cloud resources that need `tofu import` prior to `tofu plan`.
   - Run `tofu plan` in your target module and verify zero unexpected replacements or destroys.
