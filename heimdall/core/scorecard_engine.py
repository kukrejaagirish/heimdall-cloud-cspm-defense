from typing import List, Dict, Any


class HeimdallScorecard:
    """Computes Multi-Cloud CSPM Posture Score (0-100) and CIS/RBI compliance gate."""

    PENALTIES = {"CRITICAL": 20, "HIGH": 12, "MEDIUM": 6, "LOW": 2}

    def evaluate(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        penalty = 0
        for f in findings:
            sev = f.get("severity", "LOW").upper()
            counts[sev] = counts.get(sev, 0) + 1
            penalty += self.PENALTIES.get(sev, 2)

        score = max(0, 100 - penalty)
        if score >= 90:
            grade = "A+ (CIS & RBI CLOUD COMPLIANT)"
        elif score >= 75:
            grade = "B (MODERATE POSTURE DRIFT)"
        elif score >= 50:
            grade = "C (ELEVATED CLOUD EXPOSURE)"
        else:
            grade = "D (CRITICAL MULTI-CLOUD EXPOSURE)"

        return {
            "score": score,
            "compliance_grade": grade,
            "total_findings": len(findings),
            "severity_counts": counts,
            "deployment_gate": "PASS" if counts["CRITICAL"] == 0 and score >= 75 else "BLOCKED",
        }
