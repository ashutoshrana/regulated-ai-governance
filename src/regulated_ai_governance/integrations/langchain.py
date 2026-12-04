"""
LangChain integration — ``FERPAComplianceCallbackHandler`` and
``GovernanceCallbackHandler``.

Provides two LangChain callback handler classes for regulated AI environments:

1. ``FERPAComplianceCallbackHandler``
   Intercepts retrieval results and applies identity-scoped FERPA filtering
   before retrieved documents reach the LLM context window.  Produces a
   ``GovernanceAuditRecord`` for each retrieval event (34 CFR § 99.32).

2. ``GovernanceCallbackHandler``
   Intercepts ``on_tool_start`` events and evaluates each tool invocation
   against an ``ActionPolicy`` before execution proceeds.  This implements
   the "policy-before-execution" principle from ADR-0001: the governance
   check runs synchronously inside the callback so the LangChain chain
   cannot proceed to tool execution without a valid policy decision.
   Produces a ``GovernanceAuditRecord`` for every tool invocation event,
   whether permitted or denied.

Installation:
    pip install regulated-ai-governance[langchain]

Usage — FERPA retrieval filter::

    from regulated_ai_governance.integrations.langchain import (
        FERPAComplianceCallbackHandler,
    )

    audit_log = []
    handler = FERPAComplianceCallbackHandler(
        student_id="stu-alice",
        institution_id="univ-east",
        allowed_categories={"academic_record", "financial_record"},
        audit_sink=audit_log.append,
    )
    retriever = vector_store.as_retriever(callbacks=[handler])
    docs = retriever.invoke("What is my enrollment status?")

Usage — tool-level governance::

    from regulated_ai_governance.integrations.langchain import (
        GovernanceCallbackHandler,
    )
    from regulated_ai_governance.policy import ActionPolicy

    policy = ActionPolicy(allowed_actions={"search_catalog", "read_transcript"})
    gov_handler = GovernanceCallbackHandler(
        policy=policy,
        regulation="FERPA",
        actor_id="stu-alice",
        audit_sink=audit_log.append,
    )
    # Pass gov_handler to a LangChain agent or chain via callbacks=[gov_handler]
    # The handler raises PermissionError before any denied tool executes.
"""

from __future__ import annotations

import inspect
import logging
import uuid
from collections.abc import Callable, Sequence
from typing import Any

try:
    from langchain_core.callbacks import BaseCallbackHandler
    from langchain_core.documents import Document
except ImportError as exc:
    raise ImportError(
        "langchain-core is required for this integration. "
        "Install it with: pip install regulated-ai-governance[langchain]"
    ) from exc

from regulated_ai_governance.agent_guard import GovernedActionGuard
from regulated_ai_governance.audit import GovernanceAuditRecord
from regulated_ai_governance.policy import ActionPolicy

logger = logging.getLogger(__name__)


class FERPAComplianceCallbackHandler(BaseCallbackHandler):
    """
    LangChain callback handler that enforces FERPA identity boundaries on
    retrieval results before they enter the LLM context window.

    Integrates with LangChain's callback system by intercepting
    ``on_retriever_end`` events. For each retrieval result:

    1. Applies an identity pre-filter (``student_id`` + ``institution_id`` match).
    2. Applies a category authorization filter (if ``allowed_categories`` is set).
    3. Returns only the authorized subset to the chain.
    4. Emits a ``GovernanceAuditRecord`` to the ``audit_sink``.

    **FERPA compliance note:** ``student_id`` and ``institution_id`` must
    originate from the authenticated session token — not from the request body
    or query. The ``audit_sink`` should write to a durable, student-accessible
    store as required by 34 CFR § 99.32.

    :param student_id: Authenticated student identifier from the session.
    :param institution_id: Authenticated institution identifier from the session.
    :param allowed_categories: Optional set of permitted document category values.
        Omitted, None and empty collections deny private categories.
    :param unrestricted_categories: Explicit trusted wildcard; identity checks remain.
    :param audit_sink: Callable that receives a ``GovernanceAuditRecord`` for
        each retrieval event. Wire to a durable compliance log store.
    :param student_id_field: Metadata field name for the student identifier.
    :param institution_id_field: Metadata field name for the institution identifier.
    :param category_field: Metadata field name for the document category.
    :param raise_on_empty: If True, raise ``PermissionError`` when all documents
        are filtered out. Defaults to False.
    """

    raise_error = True
    run_inline = True

    def __init__(
        self,
        student_id: str,
        institution_id: str,
        allowed_categories: set[str] | None = None,
        audit_sink: Callable[[GovernanceAuditRecord], None] | None = None,
        student_id_field: str = "student_id",
        institution_id_field: str = "institution_id",
        category_field: str = "category",
        raise_on_empty: bool = False,
        require_audit: bool = False,
        unrestricted_categories: bool = False,
    ) -> None:
        super().__init__()
        self.student_id = student_id
        self.institution_id = institution_id
        if not isinstance(unrestricted_categories, bool):
            raise ValueError("unrestricted_categories must be a bool")
        self.unrestricted_categories = unrestricted_categories
        self.allowed_categories = allowed_categories
        self.audit_sink = audit_sink
        self._audit_guard = GovernedActionGuard(
            ActionPolicy(allowed_actions={"retrieval"}),
            regulation="FERPA",
            actor_id=f"{student_id}@{institution_id}",
            audit_sink=audit_sink,
            require_audit=require_audit,
        )
        self.student_id_field = student_id_field
        self.institution_id_field = institution_id_field
        self.category_field = category_field
        self.raise_on_empty = raise_on_empty

    def _apply_identity_filter(self, documents: list[Document]) -> list[Document]:
        """Layer 1: filter by student_id + institution_id."""
        return [
            doc
            for doc in documents
            if (
                doc.metadata.get(self.student_id_field) == self.student_id
                and doc.metadata.get(self.institution_id_field) == self.institution_id
            )
        ]

    def _apply_category_filter(self, documents: list[Document]) -> list[Document]:
        """Layer 2: filter by allowed_categories."""
        if self.unrestricted_categories:
            return documents
        return [doc for doc in documents if doc.metadata.get(self.category_field) in (self.allowed_categories or set())]

    def on_retriever_end(
        self,
        documents: Sequence[Document],
        *,
        run_id: uuid.UUID,
        parent_run_id: uuid.UUID | None = None,
        **kwargs: Any,
    ) -> list[Document]:
        """
        Intercept retrieval results and apply FERPA identity filtering.

        Called by the LangChain callback system immediately after a retriever
        returns results. The supplied result list is filtered in place because LangChain ignores
        callback return values. Retrieval has already happened; attach a
        GovernanceCallbackHandler to enforce the retrieval action beforehand.

        :param documents: Raw documents returned by the retriever.
        :param run_id: LangChain run identifier for this retrieval event.
        :param parent_run_id: Parent run identifier.
        :returns: Filtered list of authorized documents.
        :raises PermissionError: If ``raise_on_empty=True`` and all documents
            are filtered out.
        """
        if not isinstance(documents, list):
            raise TypeError("FERPA result filtering requires a mutable document list")
        raw_count = len(documents)

        # Two-layer enforcement
        after_identity = self._apply_identity_filter(documents)
        authorized = self._apply_category_filter(after_identity)

        # Emit audit record (34 CFR § 99.32)
        if self.audit_sink is not None:
            record = GovernanceAuditRecord(
                regulation="FERPA",
                actor_id=f"{self.student_id}@{self.institution_id}",
                action_name="retrieval",
                permitted=True,
                context={
                    "documents_in_store": raw_count,
                    "after_identity_filter": len(after_identity),
                    "after_category_filter": len(authorized),
                    "run_id": str(run_id),
                    "parent_run_id": str(parent_run_id) if parent_run_id else None,
                    "student_id": self.student_id,
                    "institution_id": self.institution_id,
                    "allowed_categories": sorted(self.allowed_categories or set()),
                    "unrestricted_categories": self.unrestricted_categories,
                },
            )
            self._audit_guard.guard("retrieval", lambda: None, context=dict(record.context))

        if self.raise_on_empty and not authorized:
            raise PermissionError(
                f"FERPAComplianceCallbackHandler: all {raw_count} retrieved documents "
                "were filtered out by the requested identity/category scope. "
                "Verify that the document store contains records for this identity."
            )

        documents[:] = authorized
        return authorized


class GovernanceCallbackHandler(BaseCallbackHandler):
    """
    LangChain callback handler that enforces ``ActionPolicy`` governance on
    every tool invocation before execution proceeds.

    Implements the "policy-before-execution" principle from ADR-0001:
    ``on_tool_start`` is called synchronously by LangChain before the tool
    function runs, so raising ``PermissionError`` here prevents execution.

    For every tool invocation event, a ``GovernanceAuditRecord`` is emitted
    to the ``audit_sink`` whether the action is permitted or denied.

    Regulation citations for common frameworks:
    - FERPA § 99.31(a)(1): access control for school official tools
    - HIPAA § 164.312(a)(1): access controls for PHI-touching tools
    - GLBA § 314.4(c): access controls for customer financial data tools
    - SOC 2 CC6.1: logical access controls for agent-invoked operations

    :param policy: ``ActionPolicy`` defining which tool names are permitted.
        Tool names are matched against ``allowed_actions`` and ``denied_actions``.
    :param regulation: Regulation name written to each ``GovernanceAuditRecord``
        (e.g. ``"FERPA"``, ``"HIPAA"``, ``"GLBA"``).
    :param actor_id: Authenticated principal identifier. Must originate from
        the verified session, not user input.
    :param audit_sink: Optional callable receiving each ``GovernanceAuditRecord``.
        Wire to a durable compliance log store.
    :param tool_name_field: Key in the serialised tool dict whose value is
        used as the action name for policy evaluation. Default: ``"name"``.
    :param block_on_escalation: If ``True`` (default), escalated tools are
        blocked even if the policy would otherwise permit them.
    """

    raise_error = True
    run_inline = True

    def __init__(
        self,
        policy: ActionPolicy,
        regulation: str = "FERPA",
        actor_id: str = "unknown",
        audit_sink: Callable[[GovernanceAuditRecord], None] | None = None,
        tool_name_field: str = "name",
        block_on_escalation: bool = True,
        require_audit: bool = False,
    ) -> None:
        super().__init__()
        self.regulation = regulation
        self.actor_id = actor_id
        self._audit_sink = audit_sink
        self._guard = GovernedActionGuard(
            policy=policy,
            regulation=regulation,
            actor_id=actor_id,
            audit_sink=audit_sink,
            require_audit=require_audit,
            block_on_escalation=block_on_escalation,
            raise_on_deny=True,
        )
        self.tool_name_field = tool_name_field

    def on_tool_start(
        self,
        serialized: dict[str, Any],
        input_str: str,
        *,
        run_id: uuid.UUID,
        parent_run_id: uuid.UUID | None = None,
        **kwargs: Any,
    ) -> None:
        """
        Intercept tool invocations and evaluate against ``ActionPolicy``.

        Called by the LangChain callback system synchronously before the tool
        function executes.  Raising ``PermissionError`` here prevents execution.

        :param serialized: LangChain serialised tool description dict.  The
            tool name is read from ``serialized[self.tool_name_field]``.
        :param input_str: Raw string input to the tool (for audit context).
        :param run_id: LangChain run identifier for this tool invocation.
        :param parent_run_id: Parent run identifier.
        :raises PermissionError: If the tool name is not permitted by the policy.
        """
        tool_name = serialized.get(self.tool_name_field, "unknown_tool")
        try:
            self._guard.guard(
                tool_name,
                lambda: None,
                context={
                    "run_id": str(run_id),
                    "parent_run_id": str(parent_run_id) if parent_run_id else None,
                    "input": input_str,
                },
            )
        except PermissionError as exc:
            raise PermissionError(
                f"Tool '{tool_name}' blocked for actor '{self.actor_id}' under {self.regulation}: {exc}"
            ) from exc

    def on_retriever_start(
        self,
        serialized: dict[str, Any] | None,
        query: str,
        *,
        run_id: uuid.UUID,
        parent_run_id: uuid.UUID | None = None,
        **kwargs: Any,
    ) -> None:
        """Check the retrieval action before the retriever reads any documents."""
        self._guard.guard(
            "retrieval",
            lambda: None,
            context={"query": query, "run_id": str(run_id)},
        )

    def on_tool_end(self, output: str, *, run_id: uuid.UUID, **kwargs: Any) -> None:
        """No-op: tool end event."""

    def on_tool_error(self, error: BaseException | KeyboardInterrupt, *, run_id: uuid.UUID, **kwargs: Any) -> None:
        """No-op: tool error event."""


def _tool_call_field(request: Any, field_name: str, default: str) -> str:
    tool_call = getattr(request, "tool_call", None)
    if isinstance(tool_call, dict):
        value = tool_call.get(field_name, default)
    else:
        value = getattr(tool_call, field_name, default)
    return str(value if value is not None else default)


def governance_tool_decision(
    guard: GovernedActionGuard,
    tool_name: str,
    context: dict[str, Any] | None = None,
) -> str | None:
    """Audit *tool_name* and return a denial message, or None when it may run."""
    sentinel = object()
    result = guard.guard(tool_name, lambda: sentinel, context=context)
    if result is sentinel:
        return None
    return str(result)


class GovernanceAgentMiddleware:
    """LangChain 1.x middleware that gates tool calls before they run.

    ``wrap_tool_call`` writes the audit record and, on denial, returns a
    ``ToolMessage`` instead of calling the tool. ``before_model`` does the
    same for ``model_action`` when that name is set. Escalation that blocks
    is a denial message. Resume after a human decision belongs to LangChain's
    ``HumanInTheLoopMiddleware`` plus a checkpointer; this middleware does not
    interrupt a graph or store a pause.

    The callback handler remains for runners that still use
    ``BaseCallbackHandler``. LangChain 1.x agent loops intercept in middleware.
    ``as_native()`` subclasses ``langchain.agents.middleware.AgentMiddleware``
    and requires the ``langchain`` package (Python 3.11+, langchain-core 1.8+).
    The ``langchain`` extra still installs only ``langchain-core`` so the
    callback handler's minimum stays in place.
    """

    def __init__(
        self,
        policy: ActionPolicy,
        regulation: str = "FERPA",
        actor_id: str = "unknown",
        audit_sink: Callable[[GovernanceAuditRecord], None] | None = None,
        block_on_escalation: bool = True,
        require_audit: bool = False,
        model_action: str | None = None,
    ) -> None:
        self.model_action = model_action
        self._guard = GovernedActionGuard(
            policy=policy,
            regulation=regulation,
            actor_id=actor_id,
            audit_sink=audit_sink,
            require_audit=require_audit,
            block_on_escalation=block_on_escalation,
            raise_on_deny=False,
        )

    def _denial_message(self, request: Any) -> Any | None:
        from langchain.messages import ToolMessage

        denial = governance_tool_decision(
            self._guard,
            _tool_call_field(request, "name", "unknown_tool"),
            {"tool_call_id": _tool_call_field(request, "id", "")},
        )
        if denial is None:
            return None
        return ToolMessage(
            content=denial,
            tool_call_id=_tool_call_field(request, "id", ""),
            status="error",
        )

    def wrap_tool_call(self, request: Any, handler: Callable[..., Any]) -> Any:
        """Return a denial ``ToolMessage`` or the handler result."""
        denied = self._denial_message(request)
        if denied is not None:
            return denied
        return handler(request)

    async def awrap_tool_call(self, request: Any, handler: Callable[..., Any]) -> Any:
        """Async form of ``wrap_tool_call``."""
        denied = self._denial_message(request)
        if denied is not None:
            return denied
        result = handler(request)
        if inspect.isawaitable(result):
            return await result
        return result

    def before_model(self, state: Any, runtime: Any) -> dict[str, Any] | None:
        """Gate ``model_action`` before the model call when that name is set."""
        _ = (state, runtime)
        if not self.model_action:
            return None
        denial = governance_tool_decision(self._guard, self.model_action, {"hook": "before_model"})
        if denial is None:
            return None
        from langchain.messages import AIMessage

        return {"messages": [AIMessage(content=denial)], "jump_to": "end"}

    async def abefore_model(self, state: Any, runtime: Any) -> dict[str, Any] | None:
        """Async form of ``before_model``. The policy check itself is synchronous."""
        return self.before_model(state, runtime)

    def as_native(self) -> Any:
        """Return an ``AgentMiddleware`` subclass that delegates to this instance."""
        try:
            from langchain.agents.middleware import AgentMiddleware
        except ImportError as exc:
            raise ImportError(
                "LangChain AgentMiddleware requires the langchain package on Python 3.11+ "
                "(langchain-core>=1.8). Install with: pip install 'langchain>=1.2,<2'. "
                "The langchain extra installs langchain-core only, for the callback handler."
            ) from exc

        parent = self

        class _NativeGovernanceMiddleware(AgentMiddleware):
            def wrap_tool_call(self, request: Any, handler: Callable[..., Any]) -> Any:
                return parent.wrap_tool_call(request, handler)

            async def awrap_tool_call(self, request: Any, handler: Callable[..., Any]) -> Any:
                return await parent.awrap_tool_call(request, handler)

            def before_model(self, state: Any, runtime: Any) -> dict[str, Any] | None:
                return parent.before_model(state, runtime)

            async def abefore_model(self, state: Any, runtime: Any) -> dict[str, Any] | None:
                return await parent.abefore_model(state, runtime)

        return _NativeGovernanceMiddleware()
