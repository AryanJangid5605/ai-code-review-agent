"""Exercise the public Streamlit paste workflow."""

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

from streamlit.testing.v1 import AppTest


PROJECT = Path(__file__).resolve().parents[1]


def test_remediation_agent_approval_rechecks_without_changing_the_original(monkeypatch):
    from google import genai
    from ui import repair

    monkeypatch.setattr(repair, "_gemini_api_key", lambda _: "test-placeholder")
    monkeypatch.setattr(genai, "Client", MagicMock())
    response = MagicMock(side_effect=[
        SimpleNamespace(text=action)
        for _ in range(3) for action in ("INSPECT_REPAIR", "PROPOSE_REPAIR")
    ])
    monkeypatch.setattr(repair, "generate_gemini_response", response)
    app, source = _review_java_for_agent()
    original = app.session_state.report.model_dump()
    assert any("SEC-CRED-001" in item.value for item in app.caption)
    assert any("<mark>" in item.proto.body and "[REDACTED]" in item.proto.body for item in app.get("html"))

    _click(app, "Plan a repair")
    proposal = app.session_state.repair_proposal
    assert proposal.origin == "Gemini"
    assert "SHA-256" in proposal.revised
    assert app.session_state.repair_editor == source
    assert app.session_state.repair_verified is None
    assert app.session_state.report.model_dump() == original

    _click(app, "Dismiss proposal")
    assert app.session_state.repair_proposal is None
    assert app.session_state.repair_editor == source

    _click(app, "Plan a repair")
    app.text_area(key="repair_editor").set_value(source + "\n").run()
    assert app.session_state.repair_proposal is None
    assert not any(button.label == "Approve repair and recheck" for button in app.button)
    _click(app, "Plan a repair")
    _click(app, "Approve repair and recheck")

    assert not app.exception and not app.error
    revised, checked = app.session_state.repair_verified
    assert 'getInstance("SHA-256")' in revised
    assert checked.overall_risk_score == 0
    assert app.session_state.repair_editor == revised
    assert app.session_state.submission.source_code == source
    assert app.session_state.report.model_dump() == original
    assert app.session_state.repair_proposal is None
    assert response.call_count == 6
    assert any(button.proto.label == "Download revised source" for button in app.get("download_button"))


def test_remediation_agent_fallback_recheck_failure_keeps_the_editor(monkeypatch):
    from ui import repair

    monkeypatch.setattr(repair, "_gemini_api_key", lambda _: "")
    app, source = _review_java_for_agent()
    _click(app, "Plan a repair")
    assert app.session_state.repair_proposal.origin == "Static fallback"
    monkeypatch.setattr(repair, "AgentOrchestrator", MagicMock(
        side_effect=RuntimeError("Synthetic checker failure")
    ))
    _click(app, "Approve repair and recheck")
    assert not app.exception and app.error
    assert app.session_state.repair_editor == source
    assert app.session_state.repair_verified is None
    assert app.session_state.report.overall_risk_score == 10
    assert not any(button.proto.label == "Download revised source" for button in app.get("download_button"))


def _review_java_for_agent():
    source = (PROJECT / "demo" / "JavaReview.java").read_text(encoding="utf-8")
    app = AppTest.from_file(str(PROJECT / "app.py"), default_timeout=60).run()
    app.text_area(key="code_paste_textarea").set_value(source)
    app.selectbox(key="code_paste_language").select("Java")
    app.button(key="btn_analyze_code").click().run()
    return app, source


def _click(app, label):
    next(button for button in app.button if button.label == label).click().run()


def test_webhook_dashboard_repair_and_recheck():
    source = """import hashlib, hmac, sqlite3, pickle, json

class Processor:
    def manifest(self, resp, raw):
        if resp.headers.get("Content-Type") == "application/x-python-pickle":
            return pickle.loads(raw)
        return json.loads(raw.decode("utf-8"))

    def verify_signature(self, raw_body, provided_sig):
        expected = hmac.new(self.secret, raw_body, hashlib.sha256).hexdigest()
        return expected == provided_sig

    def balance(self, from_user):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute(
            f"SELECT balance FROM wallets WHERE user = '{from_user}'"
        )
        return cursor.fetchone()
"""
    app = AppTest.from_file(str(PROJECT / "app.py"), default_timeout=60).run()
    app.text_area(key="code_paste_textarea").set_value(source)
    app.button(key="btn_analyze_code").click().run()
    issues = app.session_state.report.findings
    assert sorted(f.cwe_id for f in issues if f.cwe_id) == ["CWE-208", "CWE-502", "CWE-89"]
    assert any("raise ValueError" in (f.fix_snippet or "") for f in issues if f.cwe_id == "CWE-502")
    assert any("wallets WHERE user = ?" in (f.fix_snippet or "") for f in issues)
    for label in ("Apply automatic fixes", "Recheck revised code", "Apply automatic fixes"):
        next(button for button in app.button if button.label == label).click().run()
        assert not app.exception and not app.error
        revised, report = app.session_state.repair_verified
        assert "hmac.compare_digest(expected, provided_sig)" in revised
        assert "cursor.execute('SELECT balance FROM wallets WHERE user = ?', (from_user,))" in revised
        assert "pickle.loads(" not in revised and "return json.loads(" in revised
        assert "raise ValueError" in revised
        assert not report.findings and report.overall_risk_score == 0
        assert app.session_state.submission.source_code == source
        assert app.session_state.repair_editor == revised


def test_java_demo_automatic_repair_updates_and_rescans_copy():
    app = AppTest.from_file(str(PROJECT / "app.py"), default_timeout=60).run()
    source = (PROJECT / "demo" / "JavaReview.java").read_text(encoding="utf-8")
    app.text_area(key="code_paste_textarea").set_value(source)
    app.selectbox(key="code_paste_language").select("Java")
    app.button(key="btn_analyze_code").click().run()
    assert app.session_state.report.overall_risk_score == 10
    next(button for button in app.button if button.label == "Apply automatic fixes").click().run()
    assert not app.exception and not app.error
    revised, report = app.session_state.repair_verified
    assert 'System.getenv("DB_PASSWORD")' in revised
    assert 'getInstance("SHA-256")' in revised
    assert "enabled && available && ready" in revised
    assert report.overall_risk_score == 0
    assert report.findings_by_severity["INFO"] == 1
    assert app.session_state.submission.source_code == source
    assert app.get("download_button")


def test_sqlite_fix_clears_security_finding_in_revised_report():
    app = AppTest.from_file(str(PROJECT / "app.py"), default_timeout=60).run()
    source = """import sqlite3

def get_user_orders(user_id):
    conn = sqlite3.connect("store.db")
    cursor = conn.cursor()
    # Bug 5: Database query needs review
    query = f"SELECT * FROM orders WHERE user_id = '{user_id}'"
    cursor.execute(query)
    return cursor.fetchall()
"""
    app.text_area(key="code_paste_textarea").set_value(source)
    app.selectbox(key="code_paste_language").select("Python")
    app.button(key="btn_analyze_code").click().run()
    assert any(item.cwe_id == "CWE-89" for item in app.session_state.report.findings)

    next(button for button in app.button if button.label == "Apply automatic fixes").click().run()
    assert not app.exception and not app.error
    candidate, report = app.session_state.repair_verified
    assert 'cursor.execute(query, (user_id,))' in candidate
    assert not any(item.cwe_id == "CWE-89" for item in report.findings)
    assert any("Technical Debt Marker" in item.title for item in report.findings)
    assert app.session_state.submission.source_code == source
    assert app.get("download_button")
    assert report.overall_risk_score == 0
    assert report.findings_by_severity["MEDIUM"] == 0

    app.text_area(key="code_paste_textarea").set_value(candidate)
    app.button(key="btn_analyze_code").click().run()
    assert not app.exception and not app.error
    resubmitted = app.session_state.report
    assert resubmitted.overall_risk_score == report.overall_risk_score
    assert resubmitted.findings_by_severity == report.findings_by_severity


def test_paste_starts_review_and_invalid_code_clears_results():
    app = AppTest.from_file(str(PROJECT / "app.py"), default_timeout=60).run()
    assert not app.exception

    code = (PROJECT / "demo" / "python_review.py").read_text(encoding="utf-8")
    app.text_area(key="code_paste_textarea").set_value(code)
    app.selectbox(key="code_paste_language").select("Python")
    app.button(key="btn_analyze_code").click().run()
    assert not app.exception and not app.error
    assert len(app.session_state.report.findings) == 5

    app.text_area(key="code_paste_textarea").set_value("def broken(")
    app.button(key="btn_analyze_code").click().run()
    assert not app.exception and app.error
    assert app.session_state.report is None


def test_automatic_fix_rechecks_copy_and_edits_invalidate_download():
    app = AppTest.from_file(str(PROJECT / "app.py"), default_timeout=60).run()
    original = "def greet(name)  # greet\n    return name\n"
    app.text_area(key="code_paste_textarea").set_value(original)
    app.selectbox(key="code_paste_language").select("Python")
    app.button(key="btn_analyze_code").click().run()
    assert app.error and app.session_state.submission.source_code == original

    next(button for button in app.button if button.label == "Apply automatic fixes").click().run()
    repaired = "def greet(name):  # greet\n    return name\n"
    assert not app.exception and not app.error
    assert app.text_area(key="repair_editor").value == repaired
    assert app.get("download_button")
    assert app.session_state.submission.source_code == original

    app.text_area(key="repair_editor").set_value("def broken(").run()
    assert not app.get("download_button")
    next(button for button in app.button if button.label == "Recheck revised code").click().run()
    assert not app.exception and app.error
    assert not app.get("download_button")

def test_uploaded_python_demo_applies_supported_security_fixes():
    source = (PROJECT / "demo" / "python_review.py").read_bytes()
    app = AppTest.from_file(str(PROJECT / "app.py"), default_timeout=60).run()
    app.file_uploader(key="code_file_uploader").upload("python_review.py", source)
    app.button(key="btn_analyze_upload").click().run()
    assert app.session_state.report.overall_risk_score == 10
    next(button for button in app.button if button.label == "Apply automatic fixes").click().run()
    assert not app.exception and not app.error
    revised, report = app.session_state.repair_verified
    assert '["APP_PASSWORD"]' in revised and "WTF_CSRF_ENABLED = True" in revised
    assert report.overall_risk_score == 2.5
    assert app.text_area(key="repair_editor").value == revised

    java = (PROJECT / "demo" / "JavaReview.java").read_bytes()
    app.file_uploader(key="code_file_uploader").upload("JavaReview.java", java)
    app.button(key="btn_analyze_upload").click().run()
    assert app.session_state.submission.filename == "JavaReview.java"
    assert app.session_state.report.overall_risk_score == 10
    assert app.session_state.repair_verified is None
    next(button for button in app.button if button.label == "Apply automatic fixes").click().run()
    labels = ("Download revised source", "Revised review PDF")
    before = {button.proto.label: button.proto.id for button in app.get("download_button")
              if button.proto.label in labels}
    next(button for button in app.button if button.label == "Recheck revised code").click().run()
    revised, report = app.session_state.repair_verified
    assert 'getInstance("SHA-256")' in revised
    assert report.overall_risk_score == 0
    assert app.session_state.repair_pdf.startswith(b"%PDF-")
    downloads = [button for button in app.get("download_button")
                 if button.proto.label in labels]
    assert tuple(button.proto.label for button in downloads) == labels
    assert {button.proto.label: button.proto.id for button in downloads} == before
    assert downloads[0].proto.id != downloads[1].proto.id
    assert all(button.proto.ignore_rerun for button in downloads)
