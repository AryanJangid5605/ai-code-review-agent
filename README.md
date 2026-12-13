# AI Code Review & Security Analysis Agent

Developers paste or upload Python and Java code and receive a single review with location-specific security and quality findings. The Streamlit portal validates input before starting the review. The scanners inspect source text locally.

## Final demonstration

Open **Code Analysis → Demo samples**. Select a sample and press **Review sample**. Use the three stops below for a four-minute walkthrough. The [project report](demo/output/Project-report.pdf) includes the evaluation and a speaking guide.

| Sample | Show in the portal | Expected result |
| --- | --- | --- |
| Python · Clean baseline | Show the empty findings list and explain the health scale. | 0 findings, 0 risk, 10 health |
| Python · Configuration and complexity | Expand the password finding and its Fix tab. Show the PR verdict, then apply automatic fixes. | 5 findings, risk 10 → 2.5. Nesting, naming and an informational marker remain. |
| Java · Credentials and hashing | Download the original PDF. Apply automatic fixes, inspect View changes and download the revised PDF. | 4 findings, risk 10 → 0. One informational marker remains. |
| Java · Clean baseline | Use as a second negative control. | 0 findings, 0 risk, 10 health |

On Java's original password finding, select **Why this works → Ask about this**. Ask “Why was line 2 marked Critical, and how can I verify the fix?” Open **Retrieval trace** to show the answer origin and retrieved passages. The original overview continues to describe the submitted file. The revised score appears beside the copy.

## Run and present

From the project folder on Windows:

```powershell
$env:HF_HOME = Join-Path $PWD ".model-cache"
.\.venv\Scripts\python.exe -m streamlit run app.py
```

For a fresh setup, use Python 3.11 or newer, run `python -m venv .venv`, then run `.\.venv\Scripts\python.exe -m pip install -r requirements.txt`.

For **Chat Assistant**, fill in `GEMINI_API_KEY` in the project-root `.env` file and restart Streamlit. The app uses a configured model directly and discovers available Gemini text models when needed. Set `GEMINI_MODEL` only if you want to prefer a specific available model.

1. In **Code Analysis**, paste [python_review.py](demo/python_review.py) and choose **Run analysis**. The fixture yields five findings, including the synthetic hardcoded credential on line 6 and the CSRF setting on line 15.
2. In **Upload File**, submit [JavaReview.java](demo/JavaReview.java). This yields four findings, including the synthetic credential on line 2 and the weak hash on line 17.
3. In **Knowledge Base**, build the index if the status is **Not Built**. Search for *How can Python prevent SQL injection?* and open a result to show its source and section. The MiniLM model downloads on first use if it is missing locally.
4. To demonstrate syntax rejection, paste `def broken(` and choose **Python**, then select **Run analysis**.

The [presentation](demo/output/Milestones%201%20and%202.pptx) includes speaker notes. Use the [validation tests](tests/test_milestone_detection.py) to reproduce the sample results.

## Repair and recheck code

Submit a source file or paste code, then open **Repair and recheck code** below the review. **Apply automatic fixes** can add a parser-confirmed missing Python colon or Java semicolon and remove certain unreachable Python no-ops. The app rechecks the changes and shows a diff and remaining findings.

For Python, the repair tool also recognizes direct SQLite `execute(f"...")` calls on known connections or cursors. It binds complete values using `?` placeholders. Dynamic table names, partial string patterns and unknown drivers need manual review. Comparisons between an HMAC digest and a supplied signature variable use `hmac.compare_digest` with a type check. The recheck scans the revised text without running it.

If a Python response handler checks a pickle content type and directly returns `pickle.loads(raw)`, automatic repair replaces that return with a `ValueError`. The existing JSON path stays intact. Producers that send pickle must switch to JSON. Other pickle use, such as loading a saved file, needs a format migration decision and stays available for manual review.

Try pasting this example with **Python** selected:

```python
def greet(name)
    return f"Hello, {name}"
```

You can also edit **Revised source** to apply a recommendation manually, then choose **Recheck revised code**. Once verification passes, choose **Download revised source**. The copy is checked for syntax and static findings. Runtime behavior, Java compilation, and application tests need the source project's own environment.

## Milestone 1 · Weeks 1–2

### Research and design

- **OWASP and secure coding.** OWASP Top 10 (2021) is the project's risk taxonomy. Explicit CWE identifiers make detected weakness types easier to check. Parameterized queries separate input values from SQL structure. Framework CSRF controls protect browser-authenticated state changes. [OWASP Top 10](https://top10.owasp.org/2021/) · [SQL Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html) · [CSRF Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- **Code smells and design.** Long routines, duplicate logic, and deep nesting make changes harder to review. Extracting cohesive helpers reduces the amount of logic readers must hold in mind. Python naming checks use conventions documented in PEP 8. [Extract Function](https://refactoring.com/catalog/extractFunction.html) · [PEP 8](https://peps.python.org/pep-0008/)
- **Retrieval-augmented generation.** RAG supplies retrieved evidence to a generator. Here the knowledge-base module builds a source-attributed retrieval layer that can supply that evidence. [Lewis et al., Retrieval-Augmented Generation](https://arxiv.org/abs/2005.11401)

### Application flow

```text
Streamlit paste or upload
          |
          v
CodeSubmitter -> language detection and syntax parsing -> CodeSubmission
          |
          +--------------------------+
          v                          v
Code Analysis Agent            Security Agent
          |                          |
          +------------+-------------+
                       v
        Unified findings -> Remediation -> PR Summary -> ReviewReport

Markdown sources -> section chunks -> MiniLM embeddings -> ChromaDB
Developer query  -> MiniLM embedding -> similarity search -> source passages
```

- `CodeSubmission` tracks the submission ID, source, language, input method, filename, and syntax errors. Paste supports explicit language selection or auto-detection. Upload accepts UTF-8 `.py` and `.java` files up to 5 MiB. Python compiles source for validation and Java uses Tree-sitter grammar parsing.
- `Finding` carries category, severity, line location, applicable CWE and OWASP references, and remediation guidance. `ReviewReport` links findings to the submission and includes a severity breakdown and Markdown representation.
- The [knowledge corpus](knowledge_base/documents) includes OWASP guidance, Python and Java secure coding, code smells, and design patterns. The chunker preserves source and heading metadata. MiniLM encodes chunks and questions in the same vector space, and ChromaDB persists the index and returns similar chunks with source metadata.

The local index contains 386 chunks from five documents. The demo query returned the Python secure coding guide's SQL injection prevention section among its top three results.

## Milestone 2 · Weeks 3–4

The **Code Analysis Agent** detects style and naming issues, code smells, deep nesting, high branch counts, long methods, and duplicated blocks. It assigns per-finding severity by rule.

The **Security Agent** flags potential injection and XSS, hardcoded credentials, weak cryptography, unsafe deserialization, path traversal, authentication issues, and explicit CSRF opt-outs. Findings include line, severity, and applicable CWE and OWASP Top 10 (2021) classification. Framework and runtime context still require review.

The **orchestrator** submits both scanners to a two-worker executor. It merges results in stable order and passes them to the Remediation and PR Summary agents. The developer sees one report with a severity distribution and a weighted risk score capped at 10.

## Milestone 3 · Weeks 5–6

1. **Remediation.** Open a finding to see the recommendation, an example where the rule has language-specific guidance, and its knowledge base reference. Example fixes may need the project's framework and input contracts.
2. **Pull request review.** Open the summary to see the overview, severity breakdown, and fix list ordered from highest to lowest severity. Download the summary as Markdown or export the full review.
3. **Findings dashboard.** Inspect severity, category, line, and remediation for findings. Code health is ten minus the capped risk score. Both the main dashboard and PR summary use the same risk scale.
4. **Grounded follow-up.** Open Chat Assistant, select a finding from the current report, and ask about it. Retrieval uses the question, selected finding, and prior question. Gemini receives the selected finding metadata, recent messages, and numbered source passages. The app displays the retrieved sources with the answer.

### Validation evidence

| Labeled fixture | Expected findings | Matched | Unexpected |
| --- | ---: | ---: | ---: |
| Python review | 5 | 5 | 0 |
| Java review | 4 | 4 | 0 |
| Python clean control | 0 | 0 | 0 |
| Java clean control | 0 | 0 | 0 |

The fixture test matches line, category, severity, and CWE when applicable. It verifies that findings preserve the uploaded filename and the report preserves the submission ID. A barrier test checks that both scanners start before either can finish. These fixtures cover selected rules and controls. Broader precision and recall require a larger independent benchmark.

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```


## Milestone 4 · Technical guide

### Execution and scoring

The entry point is `app.py`. `ui/code_input.py` sends pasted text, uploaded bytes and bundled examples to `CodeSubmitter`. Invalid source stops before the agent pipeline. The revision editor works on a session-local copy. Editing invalidates the previous verification. Recheck runs the parser and the orchestrator again. A new submission clears the prior chat context.

`agents/orchestrator.py` merges the two scanners' results before remediation and summary generation. `models/findings.py` defines Critical 10, High 5, Medium 2, Low 0.5 and Info 0. Risk equals the sum capped at 10. Health equals 10 minus risk. The PR gate can use uncapped points and severity counts to distinguish profiles with identical capped scores. A critical finding, two high findings or at least 15 points blocks merge. Other high findings, three medium findings or risk of at least 6 request changes. Other scored issues require review.

### Chat and retrieval

The indexed corpus lives in `chroma_db`. Keep the application working directory at the repository root. Model imports are lazy. Cached local weights are tried first. A vector query retrieves up to four times the requested passage count. Reranking gives priority to matching terms and relevant language guides, removes duplicate text and rejects heading-only fragments. The displayed similarity belongs to the original vector search. During a slow model load or busy retrieval, chat searches local Markdown chunks after a four-second wait or immediately when busy. The model can then answer using those sources. The assistant also supports local guidance when Gemini is unavailable.

Set `GEMINI_API_KEY` and optionally `GEMINI_MODEL` in the ignored root `.env` and restart after changes. The assistant sends the question, recent conversation, selected finding fields and retrieved passages to Gemini. Keep private material out of chat. Each provider call uses a 12-second timeout. A transient error can trigger one alternative model. HTTP 429 reports quota guidance. Local analysis and PDF export work independently of these calls.

### Reporting and verification

`ui/review_pdf.py` builds a paginated A4 report from the review object. Original and revised exports are generated on demand. Dashboard filters affect displayed findings only. The report includes severity weights, health, verdict, priority order, remediation, examples and available references. Review Markdown and JSON for sensitive snippets before sharing.

Run `.\.venv\Scripts\python.exe -m pytest -q` from the project root. The suite covers validation, fixture findings, repairs, score agreement, export generation, retrieval ranking and provider failures. Use **Knowledge Base → Test Query** to check retrieval on the real index. Try “How do I prevent SQL injection in Python?” and inspect the Python guide. Live provider checks require working credentials and quota.

### Limits

Static rules can miss business-logic defects and can produce false positives. Use the source project's compiler and tests for behavioral validation. Automatic fixes cover recognized patterns only. Python's repaired password example requires `APP_PASSWORD`; the Java example reads `DB_PASSWORD`. Set these in the runtime of the reviewed program, separately from the portal's Gemini configuration. Confirm hash compatibility before migrating existing data.
