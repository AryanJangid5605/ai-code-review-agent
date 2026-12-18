"""Preview, edit, verify, and download a revised copy of a submission."""

from difflib import unified_diff
from pathlib import PurePath

import streamlit as st

from agents.orchestrator import AgentOrchestrator
from agents.repair_planner import plan_repair
from config import get_settings
from models.findings import ReviewReport
from models.submission import CodeSubmission
from submission.source_repair import repair_source
from ui.results_display import show_evidence
from ui.chat_interface import _gemini_api_key, generate_gemini_response
from ui.review_pdf import review_pdf
from submission.syntax_validator import SyntaxValidator, parse_java


def render_repair(submission: CodeSubmission, report: ReviewReport | None = None) -> None:
    st.subheader("Repair and recheck code", divider=True)
    st.caption("Apply supported fixes to a copy or edit it using the review findings. "
               "Choose Recheck revised code to validate and scan the current text.")

    if st.session_state.get("repair_submission_id") != submission.id:
        st.session_state.repair_submission_id = submission.id
        st.session_state.repair_source = submission.source_code
        st.session_state.repair_editor = submission.source_code
        st.session_state.repair_verified = None
        st.session_state.repair_pdf = None
        st.session_state.repair_proposal = None
        st.session_state.approved_repair = None
    if "repair_editor" not in st.session_state:
        st.session_state.repair_editor = st.session_state.repair_source

    if report is not None and report.submission_id == submission.id:
        _render_repair_agent(submission, report)

    applied = st.button("Apply automatic fixes")
    changes = []
    if applied:
        current = st.session_state.repair_editor
        repaired, changes = repair_source(current, submission.language)
        if changes:
            st.session_state.repair_proposal = None
            st.session_state.approved_repair = None
            st.session_state.repair_editor = repaired
            st.session_state.repair_source = repaired
        _verify(submission, repaired)

    candidate = st.text_area(
        "Revised source", key="repair_editor", height=240, on_change=_remember_copy
    )
    if st.button("Recheck revised code"):
        _verify(submission, candidate)

    if candidate != submission.source_code and st.session_state.repair_verified is None:
        st.badge("Edited copy · recheck required", icon=":material/edit_note:")
    if candidate != submission.source_code:
        diff = unified_diff(
            submission.source_code.splitlines(),
            candidate.splitlines(),
            fromfile="submitted",
            tofile="revised",
            lineterm="",
        )
        with st.expander("View changes"):
            st.code("\n".join(diff), language="diff", wrap_lines=True)

    verified = st.session_state.repair_verified
    if verified is not None and verified[0] == candidate:
        report = verified[1]
        if candidate != submission.source_code:
            # Keep the two file types in separate slots as verification feedback changes.
            source_column, pdf_column = st.columns(2)
            source_column.download_button(
                "Download revised source", verified[0], key="download_revised_source",
                file_name=_download_name(submission, verified[0]), mime="text/plain",
                on_click="ignore", width="stretch",
            )
            pdf = st.session_state.get("repair_pdf")
            if pdf is not None:
                pdf_column.download_button(
                    "Revised review PDF", pdf, key="download_revised_pdf",
                    file_name="revised-review.pdf", mime="application/pdf",
                    on_click="ignore", width="stretch",
                )
        marker_count = sum(
            finding.title.startswith("Technical Debt Marker:") for finding in report.findings
        )
        issue_count = len(report.findings) - marker_count
        if issue_count:
            st.warning(
                f"Syntax passed. Static review flagged {issue_count} code issue(s)."
            )
        else:
            st.success("Syntax passed. Static review flagged no code issues.")
        if marker_count:
            st.info(f"Found {marker_count} comment marker(s). Check whether the behavior they describe still needs attention.")
        st.badge(f"Rechecked risk score · {report.overall_risk_score:.1f} / 10", icon=":material/fact_check:")
        with st.expander("Findings in revised code"):
            if not report.findings:
                st.caption("No findings from this scan.")
            for finding in report.findings:
                location = f" at line {finding.line_number}" if finding.line_number else ""
                st.text(f"{finding.severity.value} · {finding.title}{location}")
                if finding.evidence:
                    show_evidence(finding)
                st.caption(finding.recommendation)
    if applied:
        for change in changes:
            st.success(change)
        if not changes:
            st.info("No further automatic edits matched this copy. Review any remaining findings above.")


def _remember_copy() -> None:
    st.session_state.repair_source = st.session_state.repair_editor
    st.session_state.repair_verified = None
    st.session_state.repair_pdf = None
    st.session_state.repair_proposal = None
    st.session_state.approved_repair = None


def _request_repair_plan(source: str, report: ReviewReport):
    """Use the same configured Gemini provider as chat."""
    settings = get_settings()
    key = _gemini_api_key(settings)
    if not key:
        return plan_repair(source, report, None)
    from google import genai
    from google.genai import types

    options = types.HttpOptions(timeout=12_000, retry_options=types.HttpRetryOptions(attempts=1))
    with genai.Client(api_key=key, vertexai=False, http_options=options) as client:
        return plan_repair(
            source, report,
            lambda prompt: generate_gemini_response(client, prompt, settings.GEMINI_MODEL).text or "",
        )


def _render_repair_agent(submission: CodeSubmission, report: ReviewReport) -> None:
    if st.session_state.get("approved_repair") and st.session_state.repair_verified:
        checked = st.session_state.repair_verified[1]
        st.success(f"Approved copy rechecked. Original static risk {report.overall_risk_score:.1f} "
                   f"→ {checked.overall_risk_score:.1f} on the approved copy, out of 10.")
    with st.expander("Remediation agent"):
        st.caption("Preview a batch of supported repairs. Gemini receives only the language "
                   "and aggregate counts. Approval runs an independent static recheck.")
        if st.button("Plan a repair"):
            source = st.session_state.repair_editor
            with st.spinner("Checking which repairs are available…"):
                try:
                    proposal, message = _request_repair_plan(source, report)
                except Exception:
                    proposal, message = plan_repair(source, report, None)
            st.session_state.repair_proposal = proposal
            if message:
                st.info(message)
        proposal = st.session_state.get("repair_proposal")
        if proposal is None or proposal.base != st.session_state.repair_editor:
            return
        st.caption(f"Proposed by {proposal.origin}. Review every change before approving.")
        for change in proposal.changes:
            st.text(change)
        st.code("\n".join(unified_diff(
            proposal.base.splitlines(), proposal.revised.splitlines(),
            fromfile="current copy", tofile="proposed copy", lineterm="",
        )), language="diff", wrap_lines=True)
        approve, dismiss = st.columns(2)
        if approve.button("Approve repair and recheck"):
            st.session_state.repair_proposal = None
            if _verify(submission, proposal.revised):
                st.session_state.repair_editor = proposal.revised
                st.session_state.repair_source = proposal.revised
                st.session_state.approved_repair = True
                st.rerun()
        elif dismiss.button("Dismiss proposal"):
            st.session_state.repair_proposal = None
            st.rerun()


def _download_name(submission: CodeSubmission, candidate: str) -> str:
    if submission.filename:
        return PurePath(submission.filename).name
    if submission.language == "java":
        for declaration in parse_java(candidate).named_children:
            name = declaration.child_by_field_name("name")
            modifiers = next((child for child in declaration.children if child.type == "modifiers"), None)
            if name is not None and modifiers and any(child.type == "public" for child in modifiers.children):
                return f"{name.text.decode('utf-8')}.java"
        return "Revised.java"
    return "revised.py"


def _verify(submission: CodeSubmission, candidate: str) -> bool:
    st.session_state.repair_verified = None
    st.session_state.repair_pdf = None
    valid, errors = SyntaxValidator().validate(candidate, submission.language)
    if not valid:
        for error in errors:
            st.error(error)
        return False
    try:
        report = AgentOrchestrator().run_pipeline(
            candidate, submission.language, submission_id=submission.id, filename=_download_name(submission, candidate)
        )
    except Exception as error:
        st.error(f"Static review failed: {error}")
        return False
    st.session_state.repair_verified = (candidate, report)
    if candidate != submission.source_code:
        try:
            st.session_state.repair_pdf = review_pdf(report)
        except Exception:
            st.warning("The revised PDF could not be prepared. The revised source is still available.")
    return True
