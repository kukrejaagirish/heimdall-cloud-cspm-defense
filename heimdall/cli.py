import argparse
import json
from pathlib import Path
from typing import Any, Dict

from heimdall.core import (
    CloudStorageAuditor,
    CloudIAMAuditor,
    TerraformDriftSentinel,
    HeimdallScorecard,
)


def run_cspm(scenario_path: str) -> Dict[str, Any]:
    data = json.loads(Path(scenario_path).read_text(encoding="utf-8"))
    storage_findings = CloudStorageAuditor().audit(data.get("storage_buckets", []))
    iam_findings = CloudIAMAuditor().audit(data.get("iam_identities", []))
    drift_findings = TerraformDriftSentinel().detect_drift(data.get("iac_drift_records", []))

    all_findings = storage_findings + iam_findings + drift_findings
    scorecard = HeimdallScorecard().evaluate(all_findings)

    return {
        "organization": data.get("organization", "Multi-Cloud Environment"),
        "findings": all_findings,
        "scorecard": scorecard,
    }


def print_report(result: Dict[str, Any]) -> None:
    sc = result["scorecard"]
    print("=" * 72)
    print(" HEIMDALL v1.0.0 // MULTI-CLOUD CSPM & TERRAFORM IAC DRIFT DEFENSE")
    print(f" Target: {result['organization']}")
    print("=" * 72)
    print(f" Cloud Posture Score : {sc['score']}/100")
    print(f" Compliance Grade    : {sc['compliance_grade']}")
    print(f" Deployment Gate     : {sc['deployment_gate']}")
    print(f" Total Findings      : {sc['total_findings']} (CRIT={sc['severity_counts']['CRITICAL']}, HIGH={sc['severity_counts']['HIGH']}, MED={sc['severity_counts']['MEDIUM']})")
    print("-" * 72)
    for idx, f in enumerate(result["findings"], 1):
        print(f" [{idx:02d}] [{f['severity']}] {f['title']} ({f['control']})")
        print(f"      Resource: {f['resource']} | Engine: {f['engine']}")
        print(f"      Detail: {f['detail']}")
        print(f"      Fix: {f['remediation']}")
    print("=" * 72)


def main() -> None:
    parser = argparse.ArgumentParser(description="HEIMDALL Multi-Cloud CSPM & Terraform IaC Drift Defense Engine")
    parser.add_argument("--scenario", default="scenarios/multi_cloud_infra.json", help="Path to multi-cloud posture JSON")
    parser.add_argument("--json", action="store_true", help="Output raw JSON report")
    args = parser.parse_args()

    result = run_cspm(args.scenario)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print_report(result)


if __name__ == "__main__":
    main()
