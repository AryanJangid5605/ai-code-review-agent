"""Regression coverage for the final demo, report and retrieval paths."""
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

from pydantic import SecretStr
from streamlit.errors import StreamlitSecretNotFoundError

from streamlit.testing.v1 import AppTest

from knowledge_base.rag_pipeline import rank_passages
from ui.chat_interface import _gemini_api_key, _local_search, generate_gemini_response
from ui import chat_interface
from ui.review_pdf import review_pdf


def test_gemini_key_prefers_streamlit_secrets_and_supports_local_settings(monkeypatch):
    settings = SimpleNamespace(
        GEMINI_API_KEY=SecretStr("local-placeholder"),
        GOOGLE_API_KEY=SecretStr("google-placeholder"),
    )
    monkeypatch.setattr(chat_interface.st, "secrets", {"GEMINI_API_KEY": " hosted-placeholder "})
    assert _gemini_api_key(settings) == "hosted-placeholder"

    missing_secrets = MagicMock()
    missing_secrets.get.side_effect = StreamlitSecretNotFoundError("No secrets file")
    monkeypatch.setattr(chat_interface.st, "secrets", missing_secrets)
    assert _gemini_api_key(settings) == "local-placeholder"
    settings.GEMINI_API_KEY = SecretStr("")
    assert _gemini_api_key(settings) == "google-placeholder"


def test_demo_samples_and_reports():
    project = Path(__file__).resolve().parents[1]
    app = AppTest.from_file(str(project / "app.py"), default_timeout=45).run()
    expected = {"python_clean.py": (0, 0), "python_review.py": (5, 10),
                "JavaReview.java": (4, 10), "JavaClean.java": (0, 0)}
    for index, (name, (count, risk)) in enumerate(expected.items()):
        selector = next(widget for widget in app.radio if widget.label == "Choose a review sample")
        selector.set_value(selector.options[index])
        next(button for button in app.button if button.label == "Review sample").click().run()
        assert not app.exception and not app.error
        report = app.session_state.report
        assert report.metadata["filename"] == name
        assert len(report.findings) == count
        assert report.overall_risk_score == risk
        assert f"{risk:.1f} / 10" in report.summary
        assert report.gate_decision != "Review required"
        assert report.code_health_score == 10 - risk
        assert all(f.recommendation for f in report.findings)
        security = [f for f in report.findings if f.category.value == "SECURITY_VULNERABILITY"]
        expected_rules = {
            "python_review.py": {"SEC-CSRF-001", "SEC-CRED-001"},
            "JavaReview.java": {"SEC-CRYPTO-001", "SEC-CRED-001"},
        }
        assert {f.rule_id for f in security} == expected_rules.get(name, set())
        for finding in security:
            assert any(finding.rule_id in item.value and finding.evidence.location in item.value
                       for item in app.caption)
            assert finding.rule_id in report.to_markdown()
        if name == "python_review.py":
            examples = [f.fix_snippet for f in report.findings]
            assert "if enabled and available and ready and allowed:\n    return password" in examples
            assert any("APP_PASSWORD" in (example or "") for example in examples)
        pdf = review_pdf(report)
        assert pdf.startswith(b"%PDF-") and pdf.rstrip().endswith(b"%%EOF")


def test_retrieval_prefers_matching_language_and_skips_empty_headings():
    items = [
        {"text": "### Principles", "metadata": {}, "score": 1.0},
        {"text": "Use Java prepared statements for SQL injection prevention.", "metadata": {}, "score": .7},
        {"text": "Use bound SQL parameters for injection prevention in Python.",
         "metadata": {"source": "secure_coding_python.md"}, "score": .69},
    ]
    assert rank_passages("Python SQL injection", items + items, 4) == [items[2], items[1]]


def test_configured_model_skips_discovery_and_retries_outage():
    client = MagicMock()
    generate = client.models.generate_content
    generate.return_value = SimpleNamespace(text="answer")
    assert generate_gemini_response(client, "question", "models/gemini-3.5-flash-lite").text == "answer"
    client.models.list.assert_not_called()
    client.models.list.return_value = [
        SimpleNamespace(name="models/gemini-3.5-flash", supported_actions=["generateContent"])
    ]
    generate.side_effect = [TimeoutError(), SimpleNamespace(text="recovered")]
    assert generate_gemini_response(client, "question", "gemini-3.5-flash-lite").text == "recovered"
    assert generate.call_args.kwargs["model"] == "gemini-3.5-flash"

def test_local_retrieval_during_warmup():
    cases = [
        ("How do I avoid hardcoded passwords in Java?", "hardcode"),
        ("How do I prevent SQL injection in Python?", "sql"),
        ("What should I use instead of MD5 in Java?", "md5"),
        ("How to reduce deep nesting?", "nesting"),
    ]
    for question, term in cases:
        assert any(term in result["text"].lower() for result in _local_search(question))
