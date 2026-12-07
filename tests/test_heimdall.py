import unittest
from heimdall.core import (
    CloudStorageAuditor,
    CloudIAMAuditor,
    TerraformDriftSentinel,
    HeimdallScorecard,
)
from heimdall.cli import run_cspm


class TestHeimdallEngine(unittest.TestCase):
    def test_storage_auditor_flags_public_and_unencrypted(self):
        auditor = CloudStorageAuditor()
        findings = auditor.audit([
            {"name": "b1", "provider": "AWS", "public_access": True, "kms_cmk_encrypted": False, "access_logging": False}
        ])
        self.assertEqual(len(findings), 3)
        self.assertEqual([f["severity"] for f in findings], ["CRITICAL", "HIGH", "MEDIUM"])

    def test_iam_auditor_flags_wildcard_mfa_and_stale_key(self):
        auditor = CloudIAMAuditor()
        findings = auditor.audit([
            {"name": "admin-bot", "wildcard_admin": True, "console_access": True, "mfa_enabled": False, "access_key_age_days": 120}
        ])
        self.assertEqual(len(findings), 3)
        self.assertEqual({f["severity"] for f in findings}, {"CRITICAL", "HIGH", "MEDIUM"})

    def test_iac_drift_sentinel_detects_out_of_band_mutation(self):
        sentinel = TerraformDriftSentinel()
        findings = sentinel.detect_drift([
            {"resource_id": "aws_sg.db", "tf_state": "10.0.0.0/8", "live_state": "0.0.0.0/0", "security_critical": True},
            {"resource_id": "aws_s3.ok", "tf_state": "private", "live_state": "private", "security_critical": False},
        ])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "CRITICAL")

    def test_scorecard_pass_and_blocked(self):
        sc = HeimdallScorecard()
        clean = sc.evaluate([])
        self.assertEqual(clean["score"], 100)
        self.assertEqual(clean["deployment_gate"], "PASS")

        blocked = sc.evaluate([{"severity": "CRITICAL"}, {"severity": "HIGH"}])
        self.assertEqual(blocked["score"], 68)
        self.assertEqual(blocked["deployment_gate"], "BLOCKED")

    def test_cli_end_to_end_scenario(self):
        report = run_cspm("scenarios/multi_cloud_infra.json")
        self.assertEqual(report["scorecard"]["deployment_gate"], "BLOCKED")
        self.assertGreaterEqual(report["scorecard"]["total_findings"], 7)

    def test_clean_bucket_produces_zero_findings(self):
        findings = CloudStorageAuditor().audit([
            {"name": "clean-vault", "provider": "GCP", "public_access": False, "kms_cmk_encrypted": True, "access_logging": True}
        ])
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
