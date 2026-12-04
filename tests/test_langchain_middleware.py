"""LangChain middleware gate. The SDK subclass test runs when langchain is installed."""

from __future__ import annotations

from typing import Any

import pytest

from regulated_ai_governance.audit import GovernanceAuditRecord
from regulated_ai_governance.integrations.langchain import (
    GovernanceAgentMiddleware,
    governance_tool_decision,
)
from regulated_ai_governance.policy import ActionPolicy


class _Request:
    def __init__(self, name: str, call_id: str = "call-1") -> None:
        self.tool_call = {"name": name, "id": call_id, "args": {}}


def _policy() -> ActionPolicy:
    return ActionPolicy(allowed_actions={"read_record"}, require_all_allowed=True)


def test_governance_tool_decision_audits_denial_without_running_handler() -> None:
    records: list[GovernanceAuditRecord] = []
    from regulated_ai_governance.agent_guard import GovernedActionGuard

    guard = GovernedActionGuard(
        policy=_policy(),
        regulation="FERPA",
        actor_id="stu-1",
        audit_sink=records.append,
        raise_on_deny=False,
    )
    denial = governance_tool_decision(guard, "export_record", {"tool_call_id": "call-1"})
    assert denial is not None
    assert "export_record" in denial
    assert len(records) == 1
    assert records[0].permitted is False
    assert records[0].action_name == "export_record"


def test_wrap_tool_call_returns_tool_message_and_skips_handler() -> None:
    langchain = pytest.importorskip("langchain")
    assert langchain is not None
    from langchain.agents.middleware import AgentMiddleware
    from langchain.messages import ToolMessage

    records: list[GovernanceAuditRecord] = []
    middleware = GovernanceAgentMiddleware(
        policy=_policy(),
        regulation="FERPA",
        actor_id="stu-1",
        audit_sink=records.append,
    )
    called = {"handler": False}

    def handler(request: Any) -> str:
        called["handler"] = True
        return "ran"

    denied = middleware.wrap_tool_call(_Request("export_record"), handler)
    assert isinstance(denied, ToolMessage)
    assert denied.status == "error"
    assert called["handler"] is False
    assert records and records[-1].permitted is False

    allowed = middleware.wrap_tool_call(_Request("read_record", "call-2"), handler)
    assert allowed == "ran"
    assert called["handler"] is True
    assert records[-1].permitted is True

    native = middleware.as_native()
    assert isinstance(native, AgentMiddleware)


def test_before_model_jumps_when_model_action_is_denied() -> None:
    pytest.importorskip("langchain")
    from langchain.messages import AIMessage

    middleware = GovernanceAgentMiddleware(
        policy=_policy(),
        model_action="model_invocation",
    )
    update = middleware.before_model({}, None)
    assert update is not None
    assert update["jump_to"] == "end"
    assert isinstance(update["messages"][0], AIMessage)

    open_middleware = GovernanceAgentMiddleware(policy=_policy(), model_action=None)
    assert open_middleware.before_model({}, None) is None
