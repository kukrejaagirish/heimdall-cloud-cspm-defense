from typing import List, Dict, Any


class CloudStorageAuditor:
    """Audits AWS S3, Azure Blob, and GCP Cloud Storage buckets for public exposure and encryption gaps."""

    def audit(self, buckets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        for b in buckets:
            name = b.get("name", "unknown-bucket")
            provider = b.get("provider", "AWS").upper()
            if b.get("public_access", False):
                findings.append({
                    "engine": "CloudStorageAuditor",
                    "control": "CIS-CLOUD-2.1.5",
                    "severity": "CRITICAL",
                    "resource": f"{provider}://{name}",
                    "title": f"Publicly Exposed Storage Bucket `{name}` ({provider})",
                    "detail": "Block Public Access is disabled or bucket ACL permits unauthenticated `AllUsers` read.",
                    "remediation": "Enable Account-level Block Public Access and restrict bucket policy to VPC Endpoint / IAM principals.",
                })
            if not b.get("kms_cmk_encrypted", True):
                findings.append({
                    "engine": "CloudStorageAuditor",
                    "control": "RBI-CLOUD-ENC-01",
                    "severity": "HIGH",
                    "resource": f"{provider}://{name}",
                    "title": f"Missing Customer-Managed KMS Key (CMK) on `{name}`",
                    "detail": "Bucket relies on default platform encryption without HSM-backed CMK rotation.",
                    "remediation": "Enforce KMS CMK encryption with automatic 90-day key rotation.",
                })
            if not b.get("access_logging", True):
                findings.append({
                    "engine": "CloudStorageAuditor",
                    "control": "CIS-CLOUD-3.6",
                    "severity": "MEDIUM",
                    "resource": f"{provider}://{name}",
                    "title": f"Server Access Logging Disabled on `{name}`",
                    "detail": "Object-level read/write audit trail is not forwarded to central SIEM.",
                    "remediation": "Enable S3/Blob access logging and CloudTrail data events.",
                })
        return findings
