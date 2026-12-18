"""Let Gemini choose a bounded repair action without granting write access."""

import json
from collections.abc import Callable
from dataclasses import dataclass

from models.findings import ReviewReport
from submission.source_repair import repair_source


@dataclass(frozen=True)
class RepairProposal:
    base: str
    revised: str
    changes: tuple[str, ...]
    origin: str


def plan_repair(
    source: str, report: ReviewReport, decide: Callable[[str], str] | None
) -> tuple[RepairProposal | None, str]:
    """Give the model one read-only tool and accept only the listed actions."""
    # Keep source, diffs, filenames, secrets and free-text findings local.
    context = json.dumps({
        "language": report.language,
        "finding_counts": report.findings_by_severity,
    })
    origin = "Gemini" if decide else "Static fallback"

    def choose(instruction: str, allowed: set[str]) -> str | None:
        if decide is None:
            return None
        try:
            action = decide(f"{instruction}\nReview metadata: {context}").strip()
        except Exception:
            return None
        return action if action in allowed else None

    action = choose(
        "Choose the next step for defensive code remediation. "
        "Emit exactly INSPECT_REPAIR to check the local repair tool, "
        "or MANUAL_REVIEW if you would defer to a human.",
        {"INSPECT_REPAIR", "MANUAL_REVIEW"},
    )
    if action == "MANUAL_REVIEW":
        return None, "Gemini recommended manual review."
    if action is None:
        origin = "Static fallback"

    revised, changes = repair_source(source, report.language)
    if not changes or revised == source:
        return None, "The repair tool found no supported edits. Review the findings manually."

    if origin == "Gemini":
        action = choose(
            f"The local repair tool prepared a batch of {len(changes)} syntax-checked edits. "
            "Their effect on findings will be measured by an independent static recheck after approval. "
            "Emit exactly PROPOSE_REPAIR to show the batch to the user, or MANUAL_REVIEW to defer.",
            {"PROPOSE_REPAIR", "MANUAL_REVIEW"},
        )
        if action == "MANUAL_REVIEW":
            return None, "Gemini recommended manual review after checking for supported repairs."
        if action is None:
            origin = "Static fallback"

    return RepairProposal(source, revised, tuple(changes), origin), ""
