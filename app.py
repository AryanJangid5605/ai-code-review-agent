"""
AI Code Review & Security Analysis Agent — Main Application

A Streamlit-based developer portal for automated code quality and security analysis.
Run with: streamlit run app.py
"""

import streamlit as st
import os
import sys
from pathlib import Path

# Ensure project root is on path
sys.path.insert(0, os.path.dirname(__file__))

from ui.code_input import render_code_input
from ui.repair import render_repair
from ui.results_display import render_results
from ui.chat_interface import render_chat_interface, chat_knowledge_base
from agents.orchestrator import AgentOrchestrator
from knowledge_base.rag_pipeline import RAGPipeline


# ───────────────────────── Page Configuration ─────────────────────────

st.set_page_config(
    page_title="AI Code Review & Security Analysis Agent",
    page_icon=":material/policy:",
    layout="wide",
    initial_sidebar_state="auto",
)

# ───────────────────────── Custom CSS ─────────────────────────

from ui.portal import new_review, pipeline as render_pipeline

st.html(Path(__file__).parent / "ui" / "portal.css")

# ───────────────────────── Session State Initialization ─────────────────────────

if "submission" not in st.session_state:
    st.session_state.submission = None
if "report" not in st.session_state:
    st.session_state.report = None
if "kb_initialized" not in st.session_state:
    st.session_state.kb_initialized = False


# ───────────────────────── Sidebar ─────────────────────────

with st.container(horizontal=True, vertical_alignment="center", key="navigation_bar"):
    st.html('<div class="review-brand"><span>&lt;/&gt;</span> Code Review Agent</div>')
    page = st.radio("Navigation", ["Code Analysis", "Knowledge Base", "Chat Assistant", "About"],
                    horizontal=True, key="portal_page", label_visibility="collapsed")
    st.html(Path(__file__).parent / "ui" / "appearance.html", unsafe_allow_javascript=True)
    st.button("New review", icon=":material/add:", on_click=new_review)

if page == "Code Analysis":
    st.html("""
    <section class="review-hero">
      <div class="hero-copy">
        <h1>Code review workspace</h1>
        <p>Scan Python or Java for security risks and review suggested fixes.</p>
      </div>
      <div class="review-stack" aria-hidden="true"><i></i><i></i><i></i><b>✓</b></div>
    </section>""")

    # Render code input and get submission
    with st.container(key="submission_panel"):
        submission = render_code_input()

    if submission is not None:
        st.session_state.submission = submission
        st.session_state.chat_history = []
        st.session_state.chat_sources = []

    st.subheader("Agent pipeline")
    tracker = st.empty()
    with tracker.container():
        render_pipeline("Running" if submission and submission.is_valid else
                        "Done" if st.session_state.report else "Idle", st.session_state.report)
    if submission is not None and submission.is_valid:
        st.markdown("---")
        with st.spinner("🔄 Running multi-agent analysis pipeline..."):
            progress_bar = st.progress(0, text="Initializing agents...")

            try:
                orchestrator = AgentOrchestrator()
                progress_bar.progress(20, text="Running code quality and security checks...")

                report = orchestrator.run_pipeline(
                    st.session_state.submission.source_code,
                    st.session_state.submission.language,
                    submission_id=st.session_state.submission.id,
                    filename=st.session_state.submission.filename,
                )
                progress_bar.progress(100, text="Analysis complete!")

                st.session_state.report = report
                with tracker.container():
                    render_pipeline("Done", report)

                st.success(
                    f"✅ Analysis complete! Found **{len(report.findings)} findings** "
                    f"with risk score **{report.overall_risk_score:.1f}**"
                )
            except Exception as e:
                with tracker.container():
                    render_pipeline("Failed")
                st.error(f"❌ Analysis failed: {e}")

    if st.session_state.submission and st.button("Clear review"):
        st.session_state.submission = None
        st.session_state.report = None
        st.session_state.chat_history = []
        st.session_state.chat_sources = []
        st.rerun()

    # Display results
    if st.session_state.report:
        st.markdown("---")
        render_results(st.session_state.report)

    if st.session_state.submission and st.session_state.submission.source_code.strip():
        render_repair(st.session_state.submission, st.session_state.report)


# ───────────────────────── Knowledge Base Page ─────────────────────────

elif page == "Knowledge Base":
    st.title("Knowledge base")
    st.markdown(
        "Build and manage the secure coding knowledge base. This indexes OWASP guidelines, "
        "secure coding standards, and best practice documents for RAG-powered retrieval."
    )
    st.markdown("---")

    pipeline = chat_knowledge_base(RAGPipeline)

    # Status and build controls
    col1, col2, col3 = st.columns(3)

    with col1:
        is_init = pipeline.is_initialized()
        st.metric("Status", "✅ Ready" if is_init else "⚠️ Not Built")

    with col2:
        if is_init:
            try:
                stats = pipeline.vector_store.get_collection_stats()
                st.metric("Chunks Indexed", stats.get("count", 0))
            except Exception:
                st.metric("Chunks Indexed", "Unknown")
        else:
            st.metric("Chunks Indexed", 0)

    with col3:
        docs_dir = os.path.join(os.path.dirname(__file__), "knowledge_base", "documents")
        doc_files = [f for f in os.listdir(docs_dir) if f.endswith(".md")] if os.path.exists(docs_dir) else []
        st.metric("Source Documents", len(doc_files))

    st.markdown("---")

    # Build / Rebuild buttons
    col_build, col_rebuild = st.columns(2)
    with col_build:
        if st.button("🔨 Build Knowledge Base", type="primary", width="stretch"):
            with st.spinner("Building knowledge base... This may take a few minutes on first run."):
                try:
                    stats = pipeline.build_knowledge_base(docs_dir)
                    st.session_state.kb_initialized = True
                    st.success(f"✅ Knowledge base built successfully!")
                    st.json(stats)
                except Exception as e:
                    st.error(f"❌ Error building knowledge base: {e}")
                    st.exception(e)

    with col_rebuild:
        if st.button("🔄 Rebuild (Clear & Re-index)", width="stretch"):
            with st.spinner("Rebuilding knowledge base..."):
                try:
                    pipeline.vector_store.delete_collection()
                    stats = pipeline.build_knowledge_base(docs_dir)
                    st.session_state.kb_initialized = True
                    st.success("✅ Knowledge base rebuilt!")
                    st.json(stats)
                except Exception as e:
                    st.error(f"❌ Error rebuilding: {e}")

    st.markdown("---")

    # Document browser
    st.subheader("📄 Source Documents")
    if doc_files:
        selected_doc = st.selectbox("Select a document to preview:", doc_files)
        if selected_doc:
            doc_path = os.path.join(docs_dir, selected_doc)
            with open(doc_path, "r", encoding="utf-8") as f:
                content = f.read()
            with st.expander(f"📖 {selected_doc}", expanded=True):
                st.markdown(content[:3000] + ("..." if len(content) > 3000 else ""))
                st.caption(f"Total length: {len(content):,} characters")

    st.markdown("---")

    # Test query
    st.subheader("🔎 Test Query")
    test_query = st.text_input(
        "Ask a question about secure coding:",
        placeholder="e.g., How to prevent SQL injection in Python?"
    )
    if test_query and pipeline.is_initialized():
        with st.spinner("Searching knowledge base..."):
            results = pipeline.query(test_query)
            if results:
                for i, result in enumerate(results):
                    score = result.get("score", result.get("distance", "N/A"))
                    with st.expander(f"Result {i + 1} — Score: {score}"):
                        st.markdown(result.get("text", "No content"))
                        meta = result.get("metadata", {})
                        st.caption(
                            f"Source: {meta.get('source', 'Unknown')} | "
                            f"Section: {meta.get('section', 'N/A')}"
                        )
            else:
                st.info("No results found. Try a different query.")
    elif test_query:
        st.warning("⚠️ Knowledge base not built yet. Click 'Build Knowledge Base' first.")


# ───────────────────────── Chat Assistant Page ─────────────────────────

elif page == "Chat Assistant":
    st.title("Secure coding assistant")
    st.markdown(
        "Ask questions about secure coding practices, OWASP guidelines, code quality, "
        "and vulnerability remediation. Answers are grounded in the indexed knowledge base."
    )
    st.markdown("---")

    pipeline = chat_knowledge_base(RAGPipeline)
    if not pipeline.is_initialized():
        st.warning(
            "⚠️ The knowledge base has not been built yet. "
            "Go to **Knowledge Base** and click **Build Knowledge Base** first "
            "for the best experience. You can still chat, but answers won't be grounded."
        )

    render_chat_interface(st.session_state.report)


# ───────────────────────── About Page ─────────────────────────

elif page == "About":
    st.title("About the project")
    st.markdown("---")

    st.markdown("""
    ## AI Code Review & Security Analysis Agent

    An intelligent multi-agent platform that automatically analyzes source code for
    quality issues, security vulnerabilities, and best practice violations.

    ### 🏗️ Architecture

    The platform uses a **multi-agent pipeline** where specialized agents collaborate
    to provide comprehensive code analysis:

    | Agent | Responsibility |
    |-------|---------------|
    | 🔍 **Code Analysis Agent** | Reviews code structure, identifies code smells, design anti-patterns, and complexity issues |
    | 🛡️ **Security Vulnerability Agent** | Scans for OWASP-standard vulnerabilities (SQL Injection, XSS, CSRF, hardcoded secrets, etc.) |
    | 🔧 **Remediation Agent** | Generates specific fix recommendations with corrected code examples |
    | 📋 **PR Summary Agent** | Compiles all findings into a structured, human-readable review summary |
    | 💬 **Conversational Assistant** | RAG-powered Q&A grounded in secure coding knowledge base |

    ### 🛠️ Tech Stack

    | Component | Technology |
    |-----------|-----------|
    | **Frontend** | Streamlit |
    | **Vector DB** | ChromaDB |
    | **Embeddings** | sentence-transformers (all-MiniLM-L6-v2) |
    | **LLM** | Google Gemini |
    | **Data Models** | Pydantic |
    | **Syntax Validation** | Python compile-time checks + Tree-sitter Java |

    ### 📋 Milestones

    - ✅ **Milestone 1** — System architecture, code submission, knowledge base + RAG pipeline
    - ✅ **Milestone 2** — Parallel code quality and security analysis with unified findings
    - ✅ **Milestone 3** — Remediation examples, PR summary, code health, and grounded follow-up chat
    - ✅ **Milestone 4** — PDF assessment, remediation roadmap, retrieval tuning and end-to-end validation

    ### 📄 License

    This project is for educational and development purposes.
    """)

    st.markdown("---")
    st.caption("Built with ❤️ using Streamlit, ChromaDB, and Google Gemini")
