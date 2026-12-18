# AI Code Review & Security Analysis Agent

[![Open live demo on Streamlit](https://img.shields.io/badge/Live%20demo-Streamlit-FF4B4B?logo=streamlit&logoColor=white)](https://aryan-code-review-agent.streamlit.app/)
[![Review languages](https://img.shields.io/badge/Review-Python%20%2B%20Java-2563EB)](#try-a-sample)
[![License](https://img.shields.io/badge/License-MIT-16A34A)](LICENSE)

A Streamlit workspace for reviewing **Python and Java**. Paste code or upload a file to get line-level security and quality findings, a pull request review summary, and suggested fixes. Apply supported repairs to a copy, inspect the diff, and scan the revised source before downloading it.

[Open the live demo](https://aryan-code-review-agent.streamlit.app/) · [Quick start](#quick-start) · [Try a sample](#try-a-sample) · [How it works](#how-it-works) · [Deploy your own copy](#deploy-on-streamlit-community-cloud)

![Review dashboard showing the Java demo's code health, risk score, severity breakdown, and four findings](docs/review-dashboard.png)

## What you can do

| Feature | What you get |
| --- | --- |
| **Review source** | Syntax checks, security and maintainability findings, line numbers, severity, and CWE or OWASP references where applicable. |
| **Repair and recheck** | Automatic edits for supported patterns, a diff, an editable copy, and a fresh static review of the revision. |
| **Share a review** | A pull request summary and exports in PDF, Markdown, and JSON. |
| **Ask about a finding** | Secure coding guidance from the bundled knowledge base, with optional Gemini responses and retrieved source references. |

## Quick start

Use Python **3.13** to match the project's tested environment. Open PowerShell and run:

```powershell
git clone https://github.com/AryanJangid5605/ai-code-review-agent.git
Set-Location ai-code-review-agent
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run app.py
```

On macOS or Linux, use `python3.13 -m venv .venv` and replace `.\.venv\Scripts\python.exe` with `.venv/bin/python`. Open the local URL printed in the terminal.

### Optional Gemini setup

Code analysis, repair, and report exports work without an API key. To enable Gemini responses, create an ignored `.env` file in the project root, set the following value, and restart Streamlit.

```dotenv
GEMINI_API_KEY=your_key_here
```

Set `GEMINI_MODEL` only if you want to select a model explicitly. In **Knowledge Base**, select **Build Knowledge Base** to enable vector search over the bundled guides. The first build may download the MiniLM model. Chat can also search the local Markdown guides when the vector index is unavailable.

## Try a sample

1. Open **Code Analysis → Demo samples**, select **Java · Credentials and hashing**, and click **Review sample**.
2. Expand the **Hardcoded Password** finding to see its evidence and suggested fix.
3. Scroll to **Repair and recheck code** and click **Apply automatic fixes**. Open **View changes** to see how the sample reads its password from the environment, flattens the nested checks, and replaces MD5 with SHA-256.
4. Click **Recheck revised code**, then download the revised source or review PDF.

| Bundled example | Original findings | Risk before → after repair |
| --- | ---: | ---: |
| [Python clean baseline](demo/python_clean.py) | 0 | 0 → 0 |
| [Python configuration and complexity](demo/python_review.py) | 5 | 10 → 2.5 |
| [Java clean baseline](demo/JavaClean.java) | 0 | 0 → 0 |
| [Java credentials and hashing](demo/JavaReview.java) | 4 | 10 → 0 |

In the repaired Java sample, one informational comment marker remains and contributes zero points. The application reads the demo password from `DB_PASSWORD` at runtime. The Python demo's repaired credential reads `APP_PASSWORD`.

In **Findings → Hardcoded Password in Source Code → Issue**, rule `SEC-CRED-001` highlights the masked password literal and gives its exact original line and columns (one-based, inclusive of both quotes). Search findings by this ID across Python and Java reviews. The file coordinates and redacted excerpt also appear in the original report exports. This pattern matches quoted values of four or more characters assigned to password-like names. A match alone cannot establish whether a credential is active.

### Supported repairs

The Python repair engine recognizes patterns such as mutable defaults, SQLite f-string queries with bindable values, HMAC signature comparisons, and explicitly selected pickle response decoders. For the last pattern, it rejects pickle and preserves the existing JSON path. Some syntax repairs are also available, such as adding a missing Python colon or Java semicolon. Review the diff and run the source project's tests before using revised code.

## How it works

```mermaid
flowchart LR
    A["Paste or upload source"] --> B["Detect language and check syntax"]
    B --> C["Code Analysis Agent"]
    B --> D["Security Agent"]
    C --> E["Remediation Agent"]
    D --> E
    E --> F["PR Summary Agent"]
    F --> G["Review dashboard and exports"]
    G --> H["Repair a copy and recheck"]
```

The two scanners run in parallel. The review combines their findings and weights them by severity to produce a risk score capped at 10. Code health is 10 minus risk. An empty review means the current static rules reported zero findings. Runtime behavior still needs the source project's own tests.

| Path | Responsibility |
| --- | --- |
| [`app.py`](app.py) and [`ui/`](ui/) | Dashboard, findings, chat, and report exports |
| [`agents/`](agents/) | Analysis, remediation, and PR summaries |
| [`submission/`](submission/) | Input validation and source repairs |
| [`knowledge_base/`](knowledge_base/) | Markdown guides, MiniLM embeddings, and ChromaDB retrieval |
| [`tests/`](tests/) | Scanner, repair, retrieval, and dashboard regression tests |

## Deploy on Streamlit Community Cloud

1. Sign in to [Streamlit Community Cloud](https://share.streamlit.io/) and choose **Create app**.
2. Select `AryanJangid5605/ai-code-review-agent`, branch `main`, and main file `app.py`. Choose Python **3.13** in **Advanced settings**.
3. For Gemini chat, add `GEMINI_API_KEY = "your_key_here"` in the **Secrets** field in Advanced settings. The cloud deployment installs dependencies from [`requirements.txt`](requirements.txt).
4. Click **Deploy**. Once the app loads, copy its `streamlit.app` URL and set it as your GitHub repository's **About → Website**. [Streamlit deployment guide](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/deploy)

## Remediation agent

After analysis, open **Repair and recheck code → Remediation agent** to preview a batch of supported fixes. Approve the diff to validate and statically recheck the proposed copy. See the [four-agent implementation plan](docs/agent-workflow.md).

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

The suite covers submission validation, expected findings on the bundled samples, repair and recheck, report exports, retrieval, and chat provider errors.

## License

Released under the [MIT License](LICENSE).
