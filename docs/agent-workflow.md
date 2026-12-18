# Phased agent workflow

The static pipeline remains the source of truth for findings, severity, risk, and the merge verdict. AI decisions are recorded separately and reference the static review that informed them.

| Phase | Agent or work | Deliverable and acceptance check |
| --- | --- | --- |
| 1 | Remediation agent | Gemini can request a preview from the existing repair engine or defer to manual review. The developer reviews the full diff and approves the batch. The editor only receives the approved copy after syntax validation and a static recheck. Test rejection, stale proposals, provider failures, and recheck failures. |
| 2 | Shared finding evidence and Security agent | Introduce stable rule IDs and source ranges. Let the model inspect selected, redacted evidence and retrieve relevant OWASP guidance. Keep uncertain observations advisory. Verify that missing or invalid model output leaves all static outcomes intact. |
| 3 | Code Analysis agent | Give the model bounded access to structural context for selected maintainability findings. Let it recommend a refactor or ask for review. Validate references and test that it cannot alter checker measurements. |
| 4 | PR Summary agent and pilot | Summarize structured before-and-after reports and prioritize remaining work. Integrate the deterministic checker with a PR status in a pilot repository. Require one validated blocking rule and test both failure and recovery through a sample PR. |

## Phase 1 in the dashboard

Analyze a Python or Java file, open **Repair and recheck code → Remediation agent**, and choose **Plan a repair**. The first model decision can request the read-only repair tool. If it finds supported edits, a second decision can recommend the batch or defer. The model receives the source language, aggregate finding counts, and the number of proposed edits. The patch is generated locally. If Gemini is unavailable or returns an invalid action, a supported proposal is labeled **Static fallback**.

Review the diff and choose **Approve repair and recheck** or **Dismiss proposal**. Editing the copy or starting a new submission clears the proposal. The proposal can include several existing automatic repairs from the same file, so approve the batch after inspecting all changes. The scan report describes what the checker found on the revised copy. The app validates source without running it.

The initial release records the proposal and its origin in the session. Persistent logs, cross-revision matching, individual repair selection, and a repository-wide merge policy are future work.
