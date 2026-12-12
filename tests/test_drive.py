"""The orchestrator must not stop at the end of a turn while background subagents are still working."""

import asyncio
from collections import deque

from claude_agent_sdk import ResultMessage, TaskNotificationMessage, TaskStartedMessage, TaskUpdatedMessage

from agentswarmguard import scanner
from agentswarmguard.orchestrator import drive
from agentswarmguard.state import FindingState


def result(cost=0.1):
    return ResultMessage(subtype="success", duration_ms=1, duration_api_ms=1, is_error=False, num_turns=1,
                         session_id="s", total_cost_usd=cost)


def started(task_id):
    return TaskStartedMessage(subtype="task_started", data={}, task_id=task_id, description="triage",
                              uuid="u", session_id="s")


def finished(task_id):
    return TaskNotificationMessage(subtype="task_notification", data={}, task_id=task_id, status="completed",
                                   output_file="", summary="verdict ready", uuid="u", session_id="s")


class FakeClient:
    """Plays back a script; callables in it change state the way tool calls would."""

    def __init__(self, script, follow_ups=()):
        self.queue = deque(script)
        self.follow_ups = deque(follow_ups)
        self.queries = []

    async def query(self, text):
        self.queries.append(text)
        if self.follow_ups:
            self.queue.extend(self.follow_ups.popleft())

    async def receive_messages(self):
        while self.queue:
            item = self.queue.popleft()
            if callable(item):
                item()
                continue
            yield item


def state():
    finding = scanner.Finding("F1", "javasecurity:S5146", "critical", "CWE-601", "A.java", 1, "m")
    return FindingState(finding=finding, branch="b")


def test_waits_for_background_triage_before_stopping():
    st = state()

    def record():
        st.outcome = "fixed_pr_opened"

    # turn 1 ends while triage runs in the background (the failed WebGoat run); the session then
    # starts turn 2 when triage finishes, and the coordinator records an outcome
    client = FakeClient([started("t1"), result(0.06), finished("t1"), record, result(0.9)])
    run = asyncio.run(drive(client, st))
    assert st.outcome == "fixed_pr_opened"
    assert client.queries == []          # no nudge needed
    assert run["turns"] == 2 and run["cost"] == 0.9


def test_terminal_task_update_also_clears_a_task():
    st = state()
    update = TaskUpdatedMessage(subtype="task_updated", data={}, task_id="t1", patch={"status": "killed"})
    client = FakeClient([started("t1"), result(), update, lambda: setattr(st, "outcome", "deferred_to_human"), result()])
    asyncio.run(drive(client, st))
    assert st.outcome == "deferred_to_human"


def test_nudges_when_a_turn_ends_without_an_outcome():
    st = state()
    client = FakeClient([result()], follow_ups=[[lambda: setattr(st, "outcome", "fixed_pr_opened"), result()]])
    asyncio.run(drive(client, st))
    assert st.outcome == "fixed_pr_opened" and len(client.queries) == 1


def test_gives_up_after_two_nudges():
    st = state()
    client = FakeClient([result()], follow_ups=[[result()], [result()], [result()]])
    run = asyncio.run(drive(client, st))
    assert st.outcome is None and len(client.queries) == 2 and run["turns"] == 3
