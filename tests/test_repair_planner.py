from unittest.mock import MagicMock

import pytest

from agents.repair_planner import plan_repair
from models.findings import ReviewReport


PYTHON_SAMPLE = "def configure():\n    password = 'fictional-local-password'\n    return password\n"
REPORT = ReviewReport(submission_id="demo", language="python", metadata={"filename": "private.py"})


def test_planner_uses_bounded_actions_and_keeps_source_local():
    decide = MagicMock(side_effect=["INSPECT_REPAIR", "PROPOSE_REPAIR"])
    proposal, _ = plan_repair(PYTHON_SAMPLE, REPORT, decide)
    assert proposal and proposal.origin == "Gemini"
    assert proposal.base == PYTHON_SAMPLE and "APP_PASSWORD" in proposal.revised
    assert decide.call_count == 2
    for call in decide.call_args_list:
        prompt = call.args[0]
        for private in ("fictional-local-password", "private.py", "APP_PASSWORD"):
            assert private not in prompt


@pytest.mark.parametrize("actions", [
    ["MANUAL_REVIEW"], ["INSPECT_REPAIR", "MANUAL_REVIEW"],
])
def test_agent_can_defer(actions):
    proposal, message = plan_repair(PYTHON_SAMPLE, REPORT, MagicMock(side_effect=actions))
    assert proposal is None and "manual review" in message


@pytest.mark.parametrize("actions", [
    [TimeoutError()], ["RUN_COMMAND"], ["INSPECT_REPAIR", "PROPOSE_REPAIR\nadditional output"],
])
def test_provider_failure_and_invalid_actions_use_static_fallback(actions):
    proposal, _ = plan_repair(PYTHON_SAMPLE, REPORT, MagicMock(side_effect=actions))
    assert proposal and proposal.origin == "Static fallback"
    assert "APP_PASSWORD" in proposal.revised


def test_agent_cannot_propose_an_unsupported_edit():
    decide = MagicMock(return_value="INSPECT_REPAIR")
    proposal, message = plan_repair("pass\n", REPORT, decide)
    assert proposal is None and "no supported edits" in message
    assert decide.call_count == 1
