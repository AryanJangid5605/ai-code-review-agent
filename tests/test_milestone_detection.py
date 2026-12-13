"""Validate typed, located findings and the parallel review boundary."""

from pathlib import Path
from threading import Barrier

import pytest

from agents.orchestrator import AgentOrchestrator
from models.findings import FindingCategory, Severity
from submission.code_submit import CodeSubmitter


DEMO_DIR = Path(__file__).resolve().parents[1] / "demo"


@pytest.mark.parametrize(
    ("filename", "expected"),
    [
        ("python_review.py", {
            (4, FindingCategory.BEST_PRACTICE, Severity.LOW, None),
            (5, FindingCategory.CODE_SMELL, Severity.INFO, None),
            (6, FindingCategory.SECURITY_VULNERABILITY, Severity.CRITICAL, "CWE-798"),
            (11, FindingCategory.COMPLEXITY, Severity.MEDIUM, None),
            (15, FindingCategory.SECURITY_VULNERABILITY, Severity.HIGH, "CWE-352"),
        }),
        ("JavaReview.java", {
            (2, FindingCategory.SECURITY_VULNERABILITY, Severity.CRITICAL, "CWE-798"),
            (5, FindingCategory.CODE_SMELL, Severity.INFO, None),
            (8, FindingCategory.COMPLEXITY, Severity.MEDIUM, None),
            (17, FindingCategory.SECURITY_VULNERABILITY, Severity.HIGH, "CWE-327"),
        }),
        ("python_clean.py", set()),
        ("JavaClean.java", set()),
    ],
)
def test_fixture_findings(filename, expected):
    submission = CodeSubmitter().submit_file((DEMO_DIR / filename).read_bytes(), filename)
    assert submission.is_valid, submission.validation_errors
    report = AgentOrchestrator().run_pipeline(
        submission.source_code,
        submission.language,
        submission_id=submission.id,
        filename=filename,
    )
    actual = {
        (item.line_number, item.category, item.severity, item.cwe_id)
        for item in report.findings
    }
    assert actual == expected
    assert len(report.findings) == len(expected)
    assert report.submission_id == submission.id
    assert all(item.file_path == filename for item in report.findings)
    assert all(item.owasp_category for item in report.findings if item.cwe_id)


def test_quality_and_security_start_before_either_finishes(monkeypatch):
    orchestrator = AgentOrchestrator()
    both_started = Barrier(2, timeout=5)

    def analyze(code, language):
        both_started.wait()
        return []

    monkeypatch.setattr(orchestrator.code_analysis_agent, "analyze", analyze)
    monkeypatch.setattr(orchestrator.security_agent, "analyze", analyze)
    assert orchestrator.run_pipeline("print(1)").findings == []
