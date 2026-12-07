from typing import List, Dict, Any


class TerraformDriftSentinel:
    """Detects out-of-band cloud configuration drift against approved Terraform IaC state."""

    def detect_drift(self, drift_records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        for rec in drift_records:
            res = rec.get("resource_id", "unknown-resource")
            expected = rec.get("tf_state")
            actual = rec.get("live_state")
            if expected != actual:
                sev = "CRITICAL" if rec.get("security_critical", False) else "HIGH"
                findings.append({
                    "engine": "TerraformDriftSentinel",
                    "control": "IAC-DRIFT-01",
                    "severity": sev,
                    "resource": res,
                    "title": f"Out-of-Band IaC Drift Detected on `{res}`",
                    "detail": f"Terraform state `{expected}` mutated in live cloud to `{actual}`.",
                    "remediation": "Run `terraform apply -refresh-only` review, revert manual console edit, and lock SCP.",
                })
        return findings
