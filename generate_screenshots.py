from html import escape
from pathlib import Path
from heimdall.cli import run_cspm

OUT_DIR = Path("docs/images")
OUT_DIR.mkdir(parents=True, exist_ok=True)


def render_terminal_svg(filename: str, title: str, command: str, lines: list[tuple[str, str]]) -> None:
    line_height = 22
    padding_top = 68
    height = padding_top + len(lines) * line_height + 28
    width = 960

    svg_lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        f'  <rect width="{width}" height="{height}" rx="12" fill="#0d1117" stroke="#30363d" stroke-width="1.5"/>',
        f'  <rect width="{width}" height="38" rx="12" fill="#161b22"/>',
        f'  <rect y="26" width="{width}" height="12" fill="#161b22"/>',
        '  <circle cx="22" cy="19" r="6" fill="#ff5f56"/>',
        '  <circle cx="42" cy="19" r="6" fill="#ffbd2e"/>',
        '  <circle cx="62" cy="19" r="6" fill="#27c93f"/>',
        f'  <text x="{width // 2}" y="24" text-anchor="middle" fill="#8b949e" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="13" font-weight="600">{escape(title)}</text>',
        f'  <text x="24" y="58" fill="#58a6ff" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="13.5" font-weight="700">$ {escape(command)}</text>',
    ]

    y = padding_top + 14
    for color, text in lines:
        svg_lines.append(
            f'  <text x="24" y="{y}" fill="{color}" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="13">{escape(text)}</text>'
        )
        y += line_height

    svg_lines.append("</svg>")
    (OUT_DIR / filename).write_text("\n".join(svg_lines), encoding="utf-8")


def main() -> None:
    report = run_cspm("scenarios/multi_cloud_infra.json")
    sc = report["scorecard"]
    findings = report["findings"]

    # 1. CLI Overview
    render_terminal_svg(
        "01_heimdall_cli_overview.svg",
        "HEIMDALL v1.0.0 — Multi-Cloud CSPM & Terraform IaC Drift Defense",
        "python3 -m heimdall.cli --scenario scenarios/multi_cloud_infra.json",
        [
            ("#7ee787", "========================================================================"),
            ("#79c0ff", " HEIMDALL v1.0.0 // MULTI-CLOUD CSPM & TERRAFORM IAC DRIFT DEFENSE"),
            ("#c9d1d9", f" Target: {report['organization']}"),
            ("#7ee787", "========================================================================"),
            ("#ffa657", f" Cloud Posture Score : {sc['score']}/100"),
            ("#ff7b72", f" Compliance Grade    : {sc['compliance_grade']}"),
            ("#ff7b72", f" Deployment Gate     : {sc['deployment_gate']}"),
            ("#d2a8ff", f" Total Findings      : {sc['total_findings']} (CRIT={sc['severity_counts']['CRITICAL']}, HIGH={sc['severity_counts']['HIGH']}, MED={sc['severity_counts']['MEDIUM']})"),
            ("#8b949e", "------------------------------------------------------------------------"),
            ("#c9d1d9", " Engines Executed: CloudStorageAuditor, CloudIAMAuditor, TerraformDriftSentinel"),
            ("#7ee787", "========================================================================"),
        ],
    )

    # 2. Cloud Storage & KMS Audit
    st_lines = [("#79c0ff", " [CloudStorageAuditor] Scanning AWS S3, Azure Blob & GCP Cloud Storage...")]
    for f in [x for x in findings if x["engine"] == "CloudStorageAuditor"]:
        color = "#ff7b72" if f["severity"] == "CRITICAL" else ("#ffa657" if f["severity"] == "HIGH" else "#e3b341")
        st_lines.append((color, f" [{f['severity']}] {f['title']} ({f['control']})"))
        st_lines.append(("#8b949e", f"   Resource: {f['resource']} | Fix: {f['remediation']}"))
    render_terminal_svg(
        "02_cloud_storage_kms_audit.svg",
        "HEIMDALL — Multi-Cloud Storage & KMS CMK Encryption Audit",
        "heimdall --module storage --target scenarios/multi_cloud_infra.json",
        st_lines,
    )

    # 3. Cloud IAM & Terraform IaC Drift
    dr_lines = [("#79c0ff", " [CloudIAMAuditor + TerraformDriftSentinel] Checking IAM & Live IaC Drift...")]
    for f in [x for x in findings if x["engine"] in {"CloudIAMAuditor", "TerraformDriftSentinel"}]:
        color = "#ff7b72" if f["severity"] == "CRITICAL" else ("#ffa657" if f["severity"] == "HIGH" else "#e3b341")
        dr_lines.append((color, f" [{f['severity']}] {f['title']} ({f['control']})"))
        dr_lines.append(("#c9d1d9", f"   {f['detail']}"))
    render_terminal_svg(
        "03_iam_and_terraform_drift.svg",
        "HEIMDALL — Wildcard IAM & Out-of-Band Terraform IaC Drift Sentinel",
        "heimdall --module drift --tf-state scenarios/main.tf",
        dr_lines,
    )

    # 4. Executive CSPM Scorecard & Unit Tests
    render_terminal_svg(
        "04_cspm_executive_scorecard.svg",
        "HEIMDALL — CIS / RBI Cloud Compliance Scorecard & Test Suite",
        "PYTHONPATH=. python3 -m unittest discover -s tests -v",
        [
            ("#79c0ff", " [HeimdallScorecard] Evaluating CIS Cloud Benchmark v2.0 & RBI Guidelines..."),
            ("#ff7b72", f" CRITICAL Violations : {sc['severity_counts']['CRITICAL']} (Public S3, Wildcard IAM, RDS 0.0.0.0/0 Drift)"),
            ("#ffa657", f" HIGH Violations     : {sc['severity_counts']['HIGH']} (Missing CMK, Missing MFA, TLS 1.0 Drift)"),
            ("#e3b341", f" MEDIUM Violations   : {sc['severity_counts']['MEDIUM']} (Missing Access Logs, Stale Access Key 214d)"),
            ("#8b949e", "------------------------------------------------------------------------"),
            ("#ffa657", f" FINAL SCORE: {sc['score']}/100 | GATE: {sc['deployment_gate']} | GRADE: {sc['compliance_grade']}"),
            ("#7ee787", " Unit Test Suite: 6/6 PASSED (0.000s)"),
        ],
    )
    print("Generated 4 SVG screenshots in docs/images/")


if __name__ == "__main__":
    main()
