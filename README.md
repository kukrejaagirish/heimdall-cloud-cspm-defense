# HEIMDALL v1.0.0 — Autonomous Multi-Cloud CSPM, Misconfiguration & Terraform IaC Drift Defense Engine

**Author:** Mr. Girish Ramesh Kukreja — Cybersecurity Researcher  
**Repository:** `kukrejaagirish/heimdall-cloud-cspm-defense`  
**Standards:** CIS AWS/Azure/GCP Foundations Benchmark · RBI Cloud Security Guidelines · Terraform IaC Governance

HEIMDALL is a deterministic, zero-dependency Python Cloud Security Posture Management (CSPM) engine that audits multi-cloud storage buckets, hunts wildcard IAM & stale static credentials, detects out-of-band Terraform IaC drift in live cloud environments, and enforces CI/CD compliance gates.

---

## Core Architecture

| Engine | Control Domain | Key Capabilities |
| :--- | :--- | :--- |
| **`CloudStorageAuditor`** | AWS S3, Azure Blob, GCP GCS | Flags public bucket exposure (`CIS-CLOUD-2.1.5`), missing Customer-Managed KMS Keys (`RBI-CLOUD-ENC-01`), and disabled server access logging (`CIS-CLOUD-3.6`). |
| **`CloudIAMAuditor`** | Multi-Cloud IAM & Keys | Detects wildcard `*:*` administrator policies (`CIS-IAM-1.16`), console principals missing hardware MFA (`CIS-IAM-1.10`), and stale static keys > 90 days (`CIS-IAM-1.14`). |
| **`TerraformDriftSentinel`** | Live Cloud vs. IaC State | Identifies out-of-band console mutations against approved Terraform state (e.g., RDS Security Group widened to `0.0.0.0/0:5432` or TLS downgrade). |
| **`HeimdallScorecard`** | Executive CSPM & CI/CD Gate | Computes a 0–100 Multi-Cloud Posture Score, assigns CIS/RBI compliance grades (`A+` to `D`), and outputs `PASS` / `BLOCKED` deployment gates. |

---

## Live Operational Terminal Captures

### 1. CLI Overview & Multi-Cloud Posture Summary
<a href="docs/images/01_heimdall_cli_overview.svg"><img src="docs/images/01_heimdall_cli_overview.svg" width="900" alt="HEIMDALL CLI Overview" /></a>

### 2. Cloud Storage & KMS CMK Encryption Audit
<a href="docs/images/02_cloud_storage_kms_audit.svg"><img src="docs/images/02_cloud_storage_kms_audit.svg" width="900" alt="Cloud Storage & KMS Audit" /></a>

### 3. Wildcard IAM & Out-of-Band Terraform IaC Drift Sentinel
<a href="docs/images/03_iam_and_terraform_drift.svg"><img src="docs/images/03_iam_and_terraform_drift.svg" width="900" alt="IAM and Terraform Drift" /></a>

### 4. CIS / RBI Cloud Compliance Scorecard & Unit Test Suite
<a href="docs/images/04_cspm_executive_scorecard.svg"><img src="docs/images/04_cspm_executive_scorecard.svg" width="900" alt="CSPM Executive Scorecard" /></a>

---

## Quick Start

```bash
git clone https://github.com/kukrejaagirish/heimdall-cloud-cspm-defense.git
cd heimdall-cloud-cspm-defense

# Run the full Multi-Cloud CSPM & IaC Drift audit
python3 -m heimdall.cli --scenario scenarios/multi_cloud_infra.json

# Output machine-readable JSON for CI/CD policy gates
python3 -m heimdall.cli --scenario scenarios/multi_cloud_infra.json --json

# Run the automated unit test suite (6/6 tests)
PYTHONPATH=. python3 -m unittest discover -s tests -v
```
