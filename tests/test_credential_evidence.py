import pytest

from agents.orchestrator import AgentOrchestrator


@pytest.mark.parametrize(("language", "source"), [
    ("python", 'def configure():\n\tpassword = "synthetic-value"\n\treturn password\n'),
    ("java", 'class Config {\r\n  String café = "", password =\r\n    "synthetic-value";\r\n}'),
    ("python", 'café = "☕"; pwd = "synthetic-value"\n'),
])
def test_password_evidence_tracks_original_literal_and_masks_exports(language, source):
    checker = AgentOrchestrator()
    literal = '"synthetic-value"'
    for text in (source, "\n" + source):
        report = checker.run_pipeline(text, language)
        finding, = [f for f in report.findings if f.rule_id == "SEC-CRED-001"]
        span = finding.evidence
        line = text.splitlines()[span.start_line - 1]
        assert span.start_line == span.end_line
        assert line[span.start_column - 1:span.end_column] == literal
        for export in (report.to_markdown(), report.model_dump_json()):
            assert "SEC-CRED-001" in export and "[REDACTED]" in export
            assert "synthetic-value" not in export


def test_environment_lookup_has_no_password_literal_evidence():
    report = AgentOrchestrator().run_pipeline('import os\npassword = os.environ["DB_PASSWORD"]')
    assert not any(f.rule_id == "SEC-CRED-001" for f in report.findings)
