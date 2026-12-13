"""Presentation components for the review workspace."""
from xml.sax.saxutils import escape
import streamlit as st

from ui.review_pdf import document, paragraph, review_pdf


def pdf_report(markdown):
    """Accept structured reviews and retain the text export for existing callers."""
    if isinstance(markdown, str):
        return document("Review", [paragraph(line) for line in markdown.splitlines() if line.strip()])
    return review_pdf(markdown)


@st.dialog("Report preview", width="large")
def preview_report(markdown):
    st.markdown(markdown if isinstance(markdown, str) else markdown.to_markdown())
    st.download_button("Download PDF", lambda: pdf_report(markdown), "review.pdf", "application/pdf",
                       on_click="ignore")


def pipeline(status, report=None):
    steps = ("Code analysis", "Security scan", "Remediation", "PR summary")
    traces = [[] for _ in steps]
    if report is not None:
        for index, key in enumerate(("code_findings_count", "security_findings_count")):
            if key in report.metadata:
                traces[index].append(f"{report.metadata[key]} findings recorded")
        traces[2].append(f"{sum(bool(f.fix_snippet) for f in report.findings)} findings include example fixes")
        traces[3].append(f"{report.total_lines} lines reviewed")
        if report.summary:
            traces[3].append("PR summary available")

    st.caption("Code analysis and security scan run in parallel, followed by remediation and PR summary.")
    icons = {"Done": "✓", "Running": "◉", "Idle": "○", "Queued": "◷", "Unconfirmed": "?"}
    nodes = []
    for index, label in enumerate(steps):
        state = status if status != "Running" or index < 2 else "Queued"
        if state == "Failed":
            state = "Unconfirmed"
        lines = "\n".join(f"[{number:02}] › {escape(detail)}"
                          for number, detail in enumerate(traces[index], 1))
        nodes.append(
            f'<details class="pipeline-node" data-state="{state.lower()}">'
            f'<summary>{label}<small>{icons[state]} {state}</small></summary>'
            f'<pre aria-label="Recorded activity">{lines or "Awaiting report evidence."}</pre></details>'
        )

    # The branch spans both scan rows and lines up with the two downstream nodes.
    st.html("""
    <style>
    .agent-flow{display:grid;grid-template-columns:minmax(0,1fr) 40px minmax(0,1fr) 32px minmax(0,1fr);
      grid-template-rows:auto auto;gap:8px 0;align-items:center}
    .agent-flow details{padding:12px;min-width:0}
    .agent-flow summary{cursor:pointer;font-weight:650}
    .agent-flow small{display:block;color:var(--secondary);font:12px var(--mono);margin-top:6px}
    .agent-flow pre{white-space:pre-wrap;background:var(--elevated);color:var(--ink);padding:8px;font:13px/1.5 var(--mono)}
    .agent-flow details:nth-of-type(1){grid-area:1/1}
    .agent-flow details:nth-of-type(2){grid-area:2/1}
    .agent-flow details:nth-of-type(3){grid-area:1/3/3/4}
    .agent-flow details:nth-of-type(4){grid-area:1/5/3/6}
    .agent-flow svg{width:100%;height:100%;min-height:48px;grid-area:1/2/3/3;overflow:visible}
    .agent-flow svg:last-child{grid-column:4}
    .agent-flow path{fill:none;stroke:var(--accent);stroke-width:1.5;stroke-dasharray:4 4;vector-effect:non-scaling-stroke}
    .agent-flow:has([data-state="running"]) path{animation:flow-dash 1s linear infinite}
    @keyframes flow-dash{to{stroke-dashoffset:-16}}
    @media(max-width:767px){.agent-flow{display:flex;flex-direction:column;align-items:stretch}.agent-flow svg{display:none}}
    @media(prefers-reduced-motion:reduce){.agent-flow path{animation:none!important}}
    </style>
    <div class="agent-flow" role="group" aria-label="Review pipeline">""" + "".join(nodes) + """
    <svg aria-hidden="true" viewBox="0 0 40 100" preserveAspectRatio="none"><path d="M0 25H17V75H0 M17 50H40"/></svg>
    <svg aria-hidden="true" viewBox="0 0 32 100" preserveAspectRatio="none"><path d="M0 50H32"/></svg></div>""")


def new_review():
    for key in list(st.session_state):
        if key != "kb_initialized":
            del st.session_state[key]
    st.session_state.portal_page = "Code Analysis"


def discuss(report_id, finding):
    st.session_state.portal_page = "Chat Assistant"
    st.session_state[f"chat_finding_{report_id}"] = finding.id
    st.session_state.assistant_prompt = f"Explain {finding.title} and show a safer example."
