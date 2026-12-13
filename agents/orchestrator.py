"""Run the code quality and security agents and assemble a review report."""

from concurrent.futures import ThreadPoolExecutor
from typing import Optional
from uuid import uuid4

from agents.code_analysis_agent import CodeAnalysisAgent
from agents.pr_summary_agent import PRSummaryAgent
from agents.remediation_agent import RemediationAgent
from agents.security_agent import SecurityAgent
from models.findings import ReviewReport, weighted_points


class AgentOrchestrator:
    def __init__(self):
        self.code_analysis_agent = CodeAnalysisAgent()
        self.security_agent = SecurityAgent()
        self.remediation_agent = RemediationAgent()
        self.pr_summary_agent = PRSummaryAgent()

    def run_pipeline(
        self,
        code: str,
        language: str = "python",
        *,
        submission_id: Optional[str] = None,
        filename: Optional[str] = None,
    ) -> ReviewReport:
        """Run independent checks concurrently, then merge and enrich their findings."""
        with ThreadPoolExecutor(max_workers=2) as executor:
            quality_task = executor.submit(self.code_analysis_agent.analyze, code, language)
            security_task = executor.submit(self.security_agent.analyze, code, language)
            quality_findings = quality_task.result()
            security_findings = security_task.result()

        combined = quality_findings + security_findings
        if filename:
            for finding in combined:
                finding.file_path = filename

        findings = self.remediation_agent.analyze(code, language, findings=combined)
        risk_score = min(10.0, weighted_points(findings))
        return ReviewReport(
            submission_id=submission_id or str(uuid4()),
            language=language,
            total_lines=len(code.splitlines()),
            findings=findings,
            summary=self.pr_summary_agent.generate_summary(findings, code, language),
            overall_risk_score=risk_score,
            metadata={
                "filename": filename,
                "code_findings_count": len(quality_findings),
                "security_findings_count": len(security_findings),
                "total_findings_count": len(findings),
            },
        )
