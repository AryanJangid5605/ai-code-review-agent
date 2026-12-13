"""
PR Summary Agent for AI Code Review & Security Analysis Agent.

Aggregates findings from analysis and security scanners, calculates composite risk scores,
and formats an executive GitHub/GitLab Pull Request code review summary.
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from models.findings import weighted_points, Finding, Severity, FindingCategory, SEVERITY_WEIGHTS
from agents.base_agent import BaseAgent

from typing import List, Dict, Any, Optional


class PRSummaryAgent(BaseAgent):
    """
    Agent responsible for compiling findings from all agents into a unified,
    executive-level PR review summary markdown document.
    """

    SYSTEM_PROMPT = (
        "You are a Lead Staff Software Engineer and PR Review Gatekeeper.\n"
        "Your task is to distill code quality and security scanner findings into a crisp, "
        "structured Pull Request review summary. You provide executive risk assessments, "
        "severity breakdown matrices, and prioritized remediation actions."
    )

    PR_SUMMARY_PROMPT_TEMPLATE = (
        "Generate a structured Markdown Pull Request review report for {language} code.\n\n"
        "Total Findings: {total_findings}\n"
        "Risk Score: {risk_score}\n\n"
        "Findings Data:\n"
        "{findings_summary}\n\n"
        "Report Sections Required:\n"
        "1. Executive Overview\n"
        "2. Severity Breakdown Table\n"
        "3. High & Critical Vulnerabilities Detail\n"
        "4. Actionable Recommendations List\n"
        "5. Final PR Decision (APPROVE / CHANGES REQUESTED / BLOCKED)"
    )

    def __init__(self, name: str = "PRSummaryAgent", description: str = "Compiles findings into a comprehensive PR review summary and risk assessment."):
        super().__init__(name=name, description=description)
        self.system_prompt = self.SYSTEM_PROMPT
        self.analysis_prompt_template = self.PR_SUMMARY_PROMPT_TEMPLATE

    def analyze(self, code: str, language: str, findings: Optional[List[Finding]] = None, **kwargs) -> List[Finding]:
        """
        Pass-through analysis implementation. The PRSummaryAgent compiles findings
        rather than producing new raw detections.

        Args:
            code (str): Source code under review.
            language (str): Programming language.
            findings (List[Finding], optional): Detected findings from upstream agents.
            **kwargs: Extra parameters.

        Returns:
            List[Finding]: Unmodified list of input findings.
        """
        return findings or []

    def _severity_breakdown(self, findings: List[Finding]) -> Dict[str, int]:
        """
        Counts findings partitioned by severity level.

        Args:
            findings (List[Finding]): List of findings to summarize.

        Returns:
            Dict[str, int]: Counts keyed by severity name, including 'TOTAL'.
        """
        breakdown = {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
            "INFO": 0,
            "TOTAL": len(findings)
        }

        for f in findings:
            sev_key = f.severity.value if isinstance(f.severity, Severity) else str(f.severity).upper()
            if sev_key in breakdown:
                breakdown[sev_key] += 1
            else:
                breakdown["INFO"] += 1

        return breakdown

    def _risk_score(self, findings: List[Finding]) -> float:
        """
        Calculates weighted composite risk score:
        - Critical: 10.0
        - High: 5.0
        - Medium: 2.0
        - Low: 0.5
        - Info: 0.0

        Args:
            findings (List[Finding]): Finding collection.

        Returns:
            float: Composite risk score.
        """
        return weighted_points(findings)

    def _format_finding(self, finding: Finding) -> str:
        """
        Formats an individual finding into a structured markdown block.

        Args:
            finding (Finding): The finding to format.

        Returns:
            str: Markdown formatted representation.
        """
        sev = finding.severity.value if isinstance(finding.severity, Severity) else str(finding.severity)
        line_str = f"Line {finding.line_number}" if finding.line_number else "Global / Multiple lines"
        cwe_str = f" | **CWE:** {finding.cwe_id}" if finding.cwe_id else ""
        owasp_str = f" | **OWASP:** {finding.owasp_category}" if finding.owasp_category else ""
        cat_str = finding.category.value if isinstance(finding.category, FindingCategory) else str(finding.category)

        out = [
            f"#### [{sev}] {finding.title} ({line_str})",
            f"- **Category:** `{cat_str}`{cwe_str}{owasp_str}",
            f"- **Description:** {finding.description}",
        ]

        if finding.recommendation:
            out.append(f"- **Recommendation:** {finding.recommendation}")

        if finding.fix_snippet:
            out.append("- **Suggested Fix:**")
            out.append("```")
            out.append(finding.fix_snippet)
            out.append("```")

        return "\n".join(out)

    def generate_summary(self, findings: List[Finding], code: str, language: str) -> str:
        """
        Creates a markdown PR review summary report.

        Includes:
        - Overview and PR status verdict
        - Severity breakdown table
        - Critical & High findings detail
        - Prioritized actionable recommendations
        - Overall risk assessment and score

        Args:
            findings (List[Finding]): List of findings to summarize.
            code (str): Source code analyzed.
            language (str): Target language.

        Returns:
            str: Complete Markdown PR review summary.
        """
        breakdown = self._severity_breakdown(findings)
        weighted_points = self._risk_score(findings)
        risk_score = min(10.0, weighted_points)
        prioritized = sorted(findings, key=lambda finding: (-SEVERITY_WEIGHTS[finding.severity], finding.line_number or 0))
        lines_count = len(code.splitlines()) if code else 0

        # Determine review verdict
        if breakdown["CRITICAL"] > 0 or breakdown["HIGH"] >= 2 or weighted_points >= 15.0:
            verdict = "❌ CHANGES REQUESTED (BLOCKED: Critical/High Risks Detected)"
            risk_tier = "CRITICAL / SEVERE"
        elif breakdown["HIGH"] > 0 or breakdown["MEDIUM"] >= 3 or risk_score >= 6.0:
            verdict = "⚠️ CHANGES REQUESTED (High or Multiple Moderate Risks)"
            risk_tier = "MODERATE TO HIGH"
        elif breakdown["MEDIUM"] > 0 or breakdown["LOW"] > 0:
            verdict = "Review findings before merge"
            risk_tier = "LOW RISK"
        else:
            verdict = "No actionable findings from static review"
            risk_tier = "CLEAN / MINIMAL RISK"

        md: List[str] = []

        # 1. Header & Overview
        md.append("# 🛡️ Automated Pull Request Review Summary")
        md.append("")
        md.append("## 1. Executive Overview")
        md.append(f"- **Language:** `{language.title()}`")
        md.append(f"- **Source Volume:** {lines_count} lines of code analyzed")
        md.append(f"- **Total Findings:** {breakdown['TOTAL']}")
        md.append(f"- **Overall risk score:** {risk_score:.1f} / 10")
        md.append(f"- **Review Status:** **{verdict}**")
        md.append("")

        # 2. Severity Breakdown Table
        md.append("## 2. Severity Breakdown")
        md.append("")
        md.append("| Severity | Count | Weight Factor | Subtotal Score |")
        md.append("| :--- | :---: | :---: | :---: |")
        for level, weight in SEVERITY_WEIGHTS.items():
            count = breakdown[level.value]
            md.append(f"| **{level.value.title()}** | {count} | {weight:.1f} | {count * weight:.1f} |")
        md.append(f"| **Total** | **{breakdown['TOTAL']}** | - | **{weighted_points}** |")
        md.append("")

        # 3. Critical & High Findings Detail
        crit_high = [f for f in findings if (
            f.severity in (Severity.CRITICAL, Severity.HIGH) or 
            str(f.severity).upper() in ("CRITICAL", "HIGH")
        )]

        md.append("## 3. High & Critical Findings Detail")
        md.append("")
        if crit_high:
            for idx, finding in enumerate(crit_high, 1):
                md.append(f"### {idx}. {finding.title}")
                md.append(self._format_finding(finding))
                md.append("")
        else:
            md.append("✅ *No Critical or High severity security vulnerabilities identified.*")
            md.append("")

        # 4. Actionable Recommendations List
        md.append("## 4. Prioritized Fix List")
        md.append("")
        actionable = [finding for finding in prioritized if finding.severity != Severity.INFO]
        for index, finding in enumerate(actionable, 1):
            location = f" at line {finding.line_number}" if finding.line_number else ""
            md.append(
                f"{index}. **{finding.severity.value} · {finding.title}**{location}. "
                f"{finding.recommendation}"
            )
        if not actionable:
            md.append("The static checks produced no actionable findings.")
        md.append("")

        # 5. Overall Risk Assessment
        md.append("## 5. Overall Risk Assessment")
        md.append("")
        md.append(f"- **Risk Classification:** `{risk_tier}`")
        md.append(f"- **Overall risk score:** {risk_score:.1f} / 10")
        md.append(f"- **Gate Decision:** {verdict}")
        md.append("")
        if actionable:
            md.append("Review the prioritized findings and run the project's tests before merging.")
        else:
            md.append("Run the project's tests to verify behavior before merging.")

        return "\n".join(md)
