from io import BytesIO
from pathlib import Path
import streamlit as st
from typing import Optional

from submission.language_detector import LanguageDetector
from models.submission import CodeSubmission
from submission.code_submit import CodeSubmitter


def _submit_code(*, code=None, language=None, uploaded_file=None) -> Optional[CodeSubmission]:
    """Validate pasted text or an uploaded file through the submission module."""
    st.session_state.submission = None
    st.session_state.report = None
    submitter = CodeSubmitter()
    try:
        if uploaded_file is None:
            submission = submitter.submit_code(code, language)
        else:
            submission = submitter.submit_file(uploaded_file.getvalue(), uploaded_file.name)
    except ValueError as error:
        st.error(f"Validation error: {error}")
        return None

    if not submission.is_valid:
        for error in submission.validation_errors:
            st.error(error)
    else:
        st.badge("Syntax validated", icon=":material/check_circle:", color="green")
    return submission


def render_code_input() -> Optional[CodeSubmission]:
    """
    Renders the code submission interface with Paste Code and Upload File tabs.
    Returns CodeSubmission object if submitted/present, else None.
    """
    if "submission" not in st.session_state:
        st.session_state["submission"] = None

    example_code = (
        "import os\n\n"
        "def load_setting(name):\n"
        "    return os.environ.get(name)\n"
    )
    tab_paste, tab_upload, tab_demo = st.tabs(["Paste Code", "Upload File", "Demo samples"])
    new_submission: Optional[CodeSubmission] = None

    with tab_paste:
        code_input = st.text_area(
            "Enter or paste code:",
            height=260,
            label_visibility="collapsed",
            placeholder=example_code,
            key="code_paste_textarea"
        )
        controls, action = st.columns([3, 2], vertical_alignment="bottom")
        language = controls.selectbox(
            "Language",
            options=["Auto-detect", "Python", "Java"],
            key="code_paste_language"
        )
        if code_input.strip():
            detected = LanguageDetector().detect(code_input) if language == "Auto-detect" else language.lower()
            st.badge(f"{detected.title()} · {len(code_input.splitlines())} lines", icon=":material/code:")
            with st.expander("Line-numbered source"):
                st.code(code_input, language=detected, line_numbers=True)
        analyze_paste_button = action.button("Run analysis", width="stretch", key="btn_analyze_code", type="primary", icon=":material/play_arrow:")

        if analyze_paste_button:
            new_submission = _submit_code(code=code_input, language=language)

    with tab_upload:
        # Submit the completed upload and analysis request together.
        with st.form("upload_analysis", border=False, enter_to_submit=False):
            uploaded_file = st.file_uploader(
                "Upload source file (.py or .java):",
                type=["py", "java"],
                key="code_file_uploader",
                help="Select a Python (.py) or Java (.java) file from your system",
            )
            analyze_upload_button = st.form_submit_button(
                "Analyze Uploaded File", key="btn_analyze_upload",
                type="primary", icon=":material/play_arrow:",
            )

        detected_lang = "Auto-detect"
        if uploaded_file is not None:
            filename = uploaded_file.name
            size_bytes = uploaded_file.size
            if filename.endswith(".py"):
                detected_lang = "Python"
            elif filename.endswith(".java"):
                detected_lang = "Java"

            # Display file info after upload
            st.markdown("#### Uploaded source")
            col1, col2, col3 = st.columns(3)
            with col1:
                st.metric("Filename", filename)
            with col2:
                size_str = f"{size_bytes / 1024:.2f} KB" if size_bytes >= 1024 else f"{size_bytes} B"
                st.metric("Size", size_str)
            with col3:
                st.metric("Language", detected_lang)

        if analyze_upload_button:
            if uploaded_file is None:
                st.error("Validation error: Please upload a file before analyzing.")
            else:
                new_submission = _submit_code(uploaded_file=uploaded_file)

    with tab_demo:
        samples = {
            "Python · Clean baseline": "python_clean.py",
            "Python · Configuration and complexity": "python_review.py",
            "Java · Credentials and hashing": "JavaReview.java",
            "Java · Clean baseline": "JavaClean.java",
        }
        choice = st.radio("Choose a review sample", list(samples), horizontal=True)
        filename = samples[choice]
        source = (Path(__file__).resolve().parents[1] / "demo" / filename).read_text(encoding="utf-8")
        st.code(source, language="java" if filename.endswith(".java") else "python",
                line_numbers=True, height=235)
        if st.button("Review sample", type="primary", icon=":material/play_arrow:"):
            sample = BytesIO(source.encode("utf-8"))
            sample.name = filename
            new_submission = _submit_code(uploaded_file=sample)

    return new_submission
