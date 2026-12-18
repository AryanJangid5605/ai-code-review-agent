"""Review presentation. All scores, examples and references come from the existing report."""
import difflib
from html import escape
import streamlit as st

from models.findings import Severity
from ui.portal import discuss, pdf_report, preview_report

ICONS = {"CRITICAL":"✖", "HIGH":"▲", "MEDIUM":"◆", "LOW":"▽", "INFO":"ⓘ"}


def agent(finding):
    return "Security scan" if finding.category.value == "SECURITY_VULNERABILITY" else "Code analysis"


def show_evidence(finding):
    span = finding.evidence
    st.caption(f"{finding.rule_id} · Evidence at {span.location} · One-based, inclusive columns")
    st.html(f"<pre><code>{escape(span.prefix)}<mark>{escape(span.display_text)}</mark></code></pre>")


def finding_card(report, finding):
    severity = finding.severity.value
    location = finding.file_path or f"Pasted {report.language}"
    if finding.line_number:
        location += f" · line {finding.line_number}"
    with st.expander(f"{ICONS[severity]} {severity.title()} · {finding.title}"):
        st.html(f'<i class="sev-marker" data-sev="{severity.lower()}" aria-hidden="true"></i>')
        st.badge(f"{ICONS[severity]} {severity.title()}")
        st.caption(f"{location} · {agent(finding)} · Confidence {finding.confidence:.0%}")
        issue, fix, evidence = st.tabs(["Issue", "Fix", "Why this works"])
        with issue:
            st.write(finding.description)
            source = finding.code_snippet
            if not source and finding.line_number and st.session_state.get("submission"):
                lines = st.session_state.submission.source_code.splitlines()
                if 0 < finding.line_number <= len(lines):
                    source = lines[finding.line_number - 1]
            if finding.evidence:
                show_evidence(finding)
            elif source:
                st.code(source, language=report.language, line_numbers=True, wrap_lines=True)
            st.caption(" · ".join(filter(None, [finding.category.value, finding.cwe_id, finding.owasp_category])))
        with fix:
            st.write(finding.recommendation)
            if finding.fix_snippet:
                st.markdown("**Example fix**")
                st.code(finding.fix_snippet, language=report.language, wrap_lines=True)
                if source:
                    delta = difflib.unified_diff(source.splitlines(), finding.fix_snippet.splitlines(),
                                                 fromfile="Flagged excerpt", tofile="Suggested example", lineterm="")
                    st.code("\n".join(delta), language="diff", wrap_lines=True)
        with evidence:
            st.markdown(finding.metadata.get("remediation_explanation") or finding.recommendation)
            if reference := finding.metadata.get("remediation_reference"):
                st.caption(f"Knowledge base reference · {reference}")
            st.button("Ask about this", key=f"ask_{finding.id}", on_click=discuss, args=(report.id, finding))


def render_results(report):
    counts = report.findings_by_severity
    percent = round(report.code_health_score * 10)
    color = "low" if percent >= 70 else "medium" if percent >= 40 else "critical"
    st.header("Review overview")
    source = report.metadata.get("filename") or f"Pasted {report.language.title()}"
    st.text(f"{source}  ·  {report.total_lines} lines  ·  Original submission")
    ring, health, risk, total = st.columns(4)
    ring.html(f'<div class="health-ring" role="meter" aria-label="Code health" aria-valuemin="0" aria-valuemax="100" aria-valuenow="{percent}" style="--fill:{percent}%;--zone:var(--{color})"><b>{percent}%</b></div>')
    health.metric("Code health", f"{report.code_health_score:.1f} / 10")
    risk.metric("Risk score", f"{report.overall_risk_score:.1f} / 10")
    total.metric("Total findings", len(report.findings))
    for column, (level, count) in zip(st.columns(5), counts.items()):
        column.html(f'<div class="sev-card" data-sev="{level.lower()}" data-count="{count}" style="--tone:var(--{level.lower()})"><span>{ICONS[level]} {level.title()}</span><strong>{count}</strong><progress value="{count}" max="{max(len(report.findings),1)}" aria-label="{level.title()} findings"></progress></div>')
    st.caption("Informational findings contribute zero points to the risk score.")
    st.subheader("Findings")
    search = st.text_input("Search findings", placeholder="Search by rule ID, title, description, or OWASP reference")
    a,b,c,d = st.columns(4)
    level = a.selectbox("Severity", ["All", *counts])
    owner = b.selectbox("Agent", ["All", "Code analysis", "Security scan"])
    category = c.selectbox("Category", ["All", *sorted({f.category.value for f in report.findings})])
    order = d.selectbox("Sort by", ["Severity", "Line number", "Title"])
    rank = list(Severity)
    prioritized = sorted(report.findings, key=lambda f:(rank.index(f.severity), f.line_number or 0))
    visible = [f for f in prioritized if level in ("All",f.severity.value) and owner in ("All",agent(f))
               and category in ("All", f.category.value)
               and search.casefold() in f"{f.title} {f.description} {f.owasp_category or ''} {f.rule_id or ''}".casefold()]
    if order == "Line number":
        visible.sort(key=lambda f:f.line_number or 0)
    elif order == "Title":
        visible.sort(key=lambda f:f.title.casefold())
    if not visible:
        st.info("No findings match these filters." if report.findings else "The configured checks found no issues.")
    for finding in visible:
        finding_card(report, finding)
    with st.expander("Pull request review summary"):
        verdict = report.gate_decision
        if verdict:
            st.badge(verdict, icon=":material/rate_review:")
        st.markdown(report.summary)
        actionable = [f for f in prioritized if f.severity != Severity.INFO]
        if actionable:
            st.markdown("**Fix checklist**")
            for f in actionable:
                st.checkbox(f"{f.severity.value} · {f.title}", key=f"todo_{f.id}")
        st.download_button("Download PR summary", report.summary, "pr_review_summary.md")
    st.subheader("Export report", divider=True)
    st.caption("Original submission · Includes all findings, regardless of the active filters.")
    with st.container(horizontal=True):
        if st.button("Preview report", icon=":material/preview:"):
            preview_report(report)
        st.download_button("PDF", lambda: pdf_report(report), "review.pdf", "application/pdf", on_click="ignore")
        st.download_button("Markdown", report.to_markdown, "review.md", "text/markdown")
        st.download_button("JSON", lambda: report.model_dump_json(indent=2), "review.json", "application/json")
