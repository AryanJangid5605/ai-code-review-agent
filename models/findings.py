"""Domain models for code review findings, severities, and analysis reports."""

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class Severity(str, Enum):
    """Severity levels for code review and security findings."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class FindingCategory(str, Enum):
    """Categorization of code review and security findings."""

    CODE_SMELL = "CODE_SMELL"
    SECURITY_VULNERABILITY = "SECURITY_VULNERABILITY"
    DESIGN_ISSUE = "DESIGN_ISSUE"
    BEST_PRACTICE = "BEST_PRACTICE"
    COMPLEXITY = "COMPLEXITY"
    OTHER = "OTHER"
    PERFORMANCE = "PERFORMANCE"


SEVERITY_WEIGHTS = {
    Severity.CRITICAL: 10.0,
    Severity.HIGH: 5.0,
    Severity.MEDIUM: 2.0,
    Severity.LOW: 0.5,
    Severity.INFO: 0.0,
}


def weighted_points(findings):
    """Sum the same weights for the dashboard, rechecks and PR decision."""
    return sum((SEVERITY_WEIGHTS[item.severity] for item in findings), 0.0)


class SourceEvidence(BaseModel):
    """Inclusive, one-based Unicode character positions in the submitted source."""

    start_line: int = Field(ge=1)
    start_column: int = Field(ge=1)
    end_line: int = Field(ge=1)
    end_column: int = Field(ge=1)
    prefix: str
    masked_literal: Optional[str] = None
    highlighted_text: Optional[str] = None

    @property
    def display_text(self) -> str:
        return self.highlighted_text or self.masked_literal or ""

    @property
    def location(self) -> str:
        return f"L{self.start_line}:C{self.start_column}–L{self.end_line}:C{self.end_column}"


class Finding(BaseModel):
    """Represents an individual code review or security finding."""

    id: str = Field(default_factory=lambda: str(uuid.uuid4()), description="Unique finding identifier")
    title: str = Field(..., description="Short title describing the issue")
    rule_id: Optional[str] = None
    evidence: Optional[SourceEvidence] = None
    description: str = Field(..., description="Detailed explanation of the issue")
    severity: Severity = Field(..., description="Severity classification of the finding")
    category: FindingCategory = Field(..., description="Category classification of the finding")
    line_number: Optional[int] = Field(default=None, description="Starting line number in the source file, if applicable")
    code_snippet: Optional[str] = Field(default=None, description="Relevant source code snippet demonstrating the issue")
    recommendation: str = Field(..., description="Actionable recommendation to remediate the issue")
    cwe_id: Optional[str] = Field(default=None, description="Common Weakness Enumeration ID (e.g., CWE-89)")
    owasp_category: Optional[str] = Field(default=None, description="OWASP Top 10 category mapping")
    fix_snippet: Optional[str] = None
    file_path: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)
    confidence: float = Field(default=1.0, ge=0.0, le=1.0, description="Confidence score between 0.0 and 1.0")


def _get_current_utc_time() -> datetime:
    """Return timezone-aware current UTC datetime."""
    return datetime.now(timezone.utc)


class ReviewReport(BaseModel):
    """Represents a complete code review and security analysis report."""

    id: str = Field(default_factory=lambda: str(uuid.uuid4()), description="Unique report identifier")
    submission_id: str = Field(..., description="Identifier of the associated code submission")
    findings: List[Finding] = Field(default_factory=list, description="List of detected findings")
    summary: str = Field(default="", description="Executive summary of the review results")
    overall_risk_score: float = Field(default=0.0, ge=0.0, le=10.0, description="Overall calculated risk score (0.0 to 10.0)")
    timestamp: datetime = Field(default_factory=_get_current_utc_time, description="Timestamp of when the report was generated")
    language: str = Field(..., description="Programming language analyzed")
    total_lines: int = Field(default=0, ge=0, description="Total lines of code analyzed")

    metadata: Dict[str, Any] = Field(default_factory=dict)

    @property
    def code_health_score(self) -> float:
        return 10.0 - self.overall_risk_score

    @property
    def findings_by_severity(self) -> Dict[str, int]:
        """Return a mapping of each severity level to the number of findings detected."""
        counts: Dict[str, int] = {s.value: 0 for s in Severity}
        for finding in self.findings:
            sev_key = finding.severity.value if isinstance(finding.severity, Severity) else str(finding.severity)
            counts[sev_key] = counts.get(sev_key, 0) + 1
        return counts

    @property
    def gate_decision(self) -> str:
        marker = "**Gate Decision:**"
        return next((line.partition(marker)[2].strip() for line in self.summary.splitlines()
                     if line.startswith("- " + marker)), "Review required")

    def to_markdown(self) -> str:
        """Generate a comprehensive Markdown formatted report."""
        ts_str = (
            self.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")
            if hasattr(self.timestamp, "strftime")
            else str(self.timestamp)
        )

        lines: List[str] = [
            "# AI Code Review & Security Analysis Report",
            "",
            "## Overview",
            f"- **Report ID:** `{self.id}`",
            f"- **Submission ID:** `{self.submission_id}`",
            f"- **Generated At:** {ts_str}",
            f"- **Target Language:** {self.language.capitalize()}",
            f"- **Total Lines of Code:** {self.total_lines}",
            f"- **Code Health:** {self.code_health_score:.1f} / 10",
            f"- **Overall Risk Score:** {self.overall_risk_score:.1f} / 10.0",
            "",
            "## Executive Summary",
            self.summary if self.summary else "No executive summary provided.",
            "",
            "## Findings Summary",
            "| Severity | Count |",
            "| :--- | :--- |",
        ]

        breakdown = self.findings_by_severity
        for sev in Severity:
            lines.append(f"| **{sev.value}** | {breakdown.get(sev.value, 0)} |")
        lines.append(f"| **Total Findings** | **{len(self.findings)}** |")
        lines.append("")

        lines.append("## Detailed Findings")
        if not self.findings:
            lines.append("No security vulnerabilities or code quality issues were identified. Great job!")
            lines.append("")
        else:
            for index, finding in enumerate(self.findings, start=1):
                sev_val = finding.severity.value if isinstance(finding.severity, Severity) else str(finding.severity)
                cat_val = finding.category.value if isinstance(finding.category, FindingCategory) else str(finding.category)

                lines.append(f"### {index}. [{sev_val}] {finding.title}")
                lines.append(f"- **Finding ID:** `{finding.id}`")
                if finding.rule_id and finding.evidence:
                    lines.append(f"- **Rule:** `{finding.rule_id}` · **Evidence:** {finding.evidence.location}")
                lines.append(f"- **Category:** {cat_val}")
                lines.append(f"- **Confidence:** {finding.confidence * 100:.0f}%")
                if finding.line_number is not None:
                    lines.append(f"- **Line Number:** {finding.line_number}")
                if finding.cwe_id:
                    lines.append(f"- **CWE ID:** `{finding.cwe_id}`")
                if finding.owasp_category:
                    lines.append(f"- **OWASP Category:** {finding.owasp_category}")
                lines.append("")

                lines.append("**Description:**")
                lines.append(finding.description)
                lines.append("")

                if finding.code_snippet:
                    lines.append("**Code Snippet:**")
                    lines.append(f"```{self.language.lower()}")
                    lines.append(finding.code_snippet.strip())
                    lines.append("```")
                    lines.append("")

                lines.append("**Recommendation:**")
                lines.append(finding.recommendation)
                if explanation := finding.metadata.get("remediation_explanation"):
                    lines.extend(["", "**Remediation guidance**", "", explanation])
                if finding.fix_snippet:
                    lines.extend(["", "**Example fix**", "", f"```{self.language}",
                                  finding.fix_snippet, "```"])
                if reference := finding.metadata.get("remediation_reference"):
                    lines.extend(["", f"**Reference** {reference}"])
                lines.append("")

        return "\n".join(lines)
