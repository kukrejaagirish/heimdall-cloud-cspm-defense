from typing import List, Dict, Any


class CloudIAMAuditor:
    """Audits multi-cloud IAM roles, wildcard permissions, MFA enforcement, and key rotation."""

    MAX_KEY_AGE_DAYS = 90

    def audit(self, identities: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        for ident in identities:
            name = ident.get("name", "unknown-principal")
            if ident.get("wildcard_admin", False):
                findings.append({
                    "engine": "CloudIAMAuditor",
                    "control": "CIS-IAM-1.16",
                    "severity": "CRITICAL",
                    "resource": name,
                    "title": f"Wildcard `*:*` Administrator Policy Attached to `{name}`",
                    "detail": "Principal holds unrestricted `*:*` permissions across cloud control plane.",
                    "remediation": "Replace with least-privilege scoped IAM policy and Permission Boundaries.",
                })
            if ident.get("console_access", False) and not ident.get("mfa_enabled", True):
                findings.append({
                    "engine": "CloudIAMAuditor",
                    "control": "CIS-IAM-1.10",
                    "severity": "HIGH",
                    "resource": name,
                    "title": f"Console Principal `{name}` Missing Hardware MFA",
                    "detail": "Interactive cloud console login permitted without MFA enforcement.",
                    "remediation": "Enforce hardware FIDO2 MFA and deny API calls when `aws:MultiFactorAuthPresent` is false.",
                })
            key_age = ident.get("access_key_age_days", 0)
            if key_age > self.MAX_KEY_AGE_DAYS:
                findings.append({
                    "engine": "CloudIAMAuditor",
                    "control": "CIS-IAM-1.14",
                    "severity": "MEDIUM",
                    "resource": name,
                    "title": f"Stale Static Access Key ({key_age}d) on `{name}`",
                    "detail": f"Long-lived static credential exceeds {self.MAX_KEY_AGE_DAYS}-day rotation SLA.",
                    "remediation": "Migrate to short-lived OIDC / STS federated roles and revoke static keys.",
                })
        return findings
