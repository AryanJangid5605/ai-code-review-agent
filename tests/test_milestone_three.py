"""Test remediation, prioritization, report display, and follow-up context."""

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from google import genai
from pydantic import SecretStr
from streamlit.testing.v1 import AppTest


PROJECT = Path(__file__).resolve().parents[1]


def test_review_to_grounded_follow_up():
    app = AppTest.from_file(str(PROJECT / "app.py"), default_timeout=60).run()
    source = "def collect(values=[]):\n    return values\n\npassword = 'fictional-demo-placeholder'\n"
    app.text_area(key="code_paste_textarea").set_value(source)
    app.selectbox(key="code_paste_language").select("Python")
    app.button(key="btn_analyze_code").click().run()
    assert not app.exception and not app.error
    report = app.session_state.report
    assert report.overall_risk_score == 10 and report.code_health_score == 0
    assert any(metric.label == "Code health" for metric in app.metric)
    assert any(expander.label == "Pull request review summary" for expander in app.expander)
    assert any("Example fix" in markdown.value for markdown in app.markdown)
    fix_list = report.summary.split("Prioritized Fix List", 1)[1]
    assert fix_list.index("CRITICAL") < fix_list.index("MEDIUM")
    assert "10.0 / 10" in report.summary
    assert "Example fix" in report.to_markdown()

    navigation = app.radio[0]
    navigation.set_value(navigation.options[2]).run()
    selector = next(widget for widget in app.selectbox if widget.label == "Finding to discuss")
    selected = next(finding for finding in report.findings if finding.cwe_id == "CWE-798")
    selector.set_value(selected.id).run()
    context = [{
        "text": "Load credentials from a secret manager.",
        "metadata": {"source": "secure_coding_python.md", "section": "Secrets Management"},
    }]
    settings = SimpleNamespace(
        GEMINI_API_KEY=SecretStr("test-key"), GOOGLE_API_KEY=SecretStr(""), GEMINI_MODEL=""
    )
    with (
        patch("ui.chat_interface.RAGPipeline") as rag,
        patch("ui.chat_interface.get_settings", return_value=settings),
        patch.object(genai, "Client", return_value=MagicMock()),
        patch("ui.chat_interface.generate_gemini_response") as generate,
    ):
        rag.return_value.query.return_value = context
        generate.return_value.text = "Load the credential from a secret manager [1]."
        app.chat_input[0].set_value("How do I fix this?").run()
        app.chat_input[0].set_value("Why does that work?").run()
        assert not app.exception
        prompt = generate.call_args.args[1]
        assert "How do I fix this?" in prompt
        assert "CWE-798" in prompt
        assert "fictional-demo-placeholder" not in prompt
        assert "secure_coding_python.md" in app.session_state.chat_history[-1]["content"]
        assert "CWE-798" in rag.return_value.query.call_args.args[0]

        generate.side_effect = TimeoutError()
        with patch("ui.chat_interface.retrieve_chat_context", side_effect=TimeoutError):
            app.chat_input[0].set_value("Can you explain that again?").run()
        assert not app.exception
        assert any("knowledge base took too long" in item.value for item in app.warning)
        assert "Gemini did not respond" in app.session_state.chat_history[-1]["content"]
        assert "From the local review" in app.session_state.chat_history[-1]["content"]
