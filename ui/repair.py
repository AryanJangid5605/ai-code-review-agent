"""Preview, edit, verify, and download a revised copy of a submission."""

from difflib import unified_diff
from pathlib import PurePath

import streamlit as st

from agents.orchestrator import AgentOrchestrator
from models.submission import CodeSubmission
from submission.source_repair import repair_source
from ui.review_pdf import review_pdf
from submission.syntax_validator import SyntaxValidator, parse_java


def render_repair(submission: CodeSubmission) -> None:
    st.subheader("Repair and recheck code", divider=True)
    st.caption("Apply supported fixes to a copy or edit it using the review findings. "
               "Choose Recheck revised code to validate and scan the current text.")

    if st.session_state.get("repair_submission_id") != submission.id:
        st.session_state.repair_submission_id = submission.id
        st.session_state.repair_source = submission.source_code
        st.session_state.repair_editor = submission.source_code
        st.session_state.repair_verified = None
        st.session_state.repair_pdf = None
    if "repair_editor" not in st.session_state:
        st.session_state.repair_editor = st.session_state.repair_source

    applied = st.button("Apply automatic fixes")
    changes = []
    if applied:
        current = st.session_state.repair_editor
        repaired, changes = repair_source(current, submission.language)
        if changes:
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


def _verify(submission: CodeSubmission, candidate: str) -> None:
    st.session_state.repair_verified = None
    st.session_state.repair_pdf = None
    valid, errors = SyntaxValidator().validate(candidate, submission.language)
    if not valid:
        for error in errors:
            st.error(error)
        return
    try:
        report = AgentOrchestrator().run_pipeline(
            candidate, submission.language, submission_id=submission.id, filename=_download_name(submission, candidate)
        )
    except Exception as error:
        st.error(f"Static review failed: {error}")
        return
    st.session_state.repair_verified = (candidate, report)
    if candidate != submission.source_code:
        try:
            st.session_state.repair_pdf = review_pdf(report)
        except Exception:
            st.warning("The revised PDF could not be prepared. The revised source is still available.")
