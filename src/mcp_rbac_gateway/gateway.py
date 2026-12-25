"""The :class:`Sentinel` facade that ties policy, scanner, HITL and audit together.

Both transports (the MCP proxy and the Python decorator) go through the same
two calls, so a rule behaves identically no matter how a tool is reached:

1. :meth:`Sentinel.check_call` - before the tool runs:
   policy -> input redaction -> (optional) input injection scan ->
   rate/loop limits -> approval.
2. :meth:`Sentinel.check_result` (or :meth:`Sentinel.check_result_async`) - after
   the tool returns: output redaction -> prompt-injection scoring -> optional
   classifier escalation for gray-zone scores.

:meth:`Sentinel.record` then writes the outcome to the audit trail.
"""

from __future__ import annotations

import contextvars
import logging
import os
import time
from collections.abc import Awaitable, Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from typing import TYPE_CHECKING, Any, Literal, TypeVar, overload

from pydantic import BaseModel, Field

from .approvals import ApprovalRequest, ApprovalResponse, ApprovalStatus
from .audit import AuditEvent, AuditLog
from .config import SentinelConfig, load_config
from .context import CallContext, current_call_context
from .hitl import (
    ApprovalBroker,
    ApprovalConflict,
    ApprovalGate,
    Approver,
    approver_from_config,
    store_from_config,
)
from .limiter import CallLimiter
from .mcp import RequestMeta, TaskRegistry, TaskStore, param_header_map, task_store_from_config
from .models import AuditDecision, CallVerdict, Finding, PolicyAction, ScanResult, ToolDenial
from .pins import ToolPins, definition_digest
from .policy import PolicyEngine, match_any
from .scanner import CLASSIFIER_ERROR_DETECTOR, InjectionClassifier, Scanner
from .sync import run_sync

if TYPE_CHECKING:  # pragma: no cover
    from .proxy import OnBlock

__all__ = [
    "DefinitionProblem",
    "ResultCheck",
    "Sentinel",
    "ToolBlockedError",
    "agent_context",
    "current_agent",
]

logger = logging.getLogger("mcp_rbac_gateway")
T = TypeVar("T")

_current_agent: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "mcp_rbac_gateway_agent", default=None
)


def current_agent() -> str | None:
    """The agent identity bound with :func:`agent_context`, if any."""
    return _current_agent.get()


@contextmanager
def agent_context(agent_id: str) -> Iterator[None]:
    """Bind an agent identity to every guarded call made inside the block.

    Works across ``await`` and in worker threads started with
    ``asyncio.to_thread`` / LangGraph's executor, because it uses ``contextvars``.
    """
    token = _current_agent.set(agent_id)
    try:
        yield
    finally:
        _current_agent.reset(token)


class ToolBlockedError(PermissionError):
    """Raised by guarded functions when the gateway blocks a call."""

    def __init__(self, verdict: CallVerdict | None, reason: str, decision: AuditDecision):
        super().__init__(f"[mcp-rbac-gateway] {decision.value}: {reason}")
        self.verdict = verdict
        self.reason = reason
        self.decision = decision

    def denial(self, tool: str | None = None, request_id: str | None = None) -> ToolDenial:
        """This block as a :class:`ToolDenial` for the model."""
        return ToolDenial.build(
            tool or (self.verdict.tool if self.verdict else "unknown"),
            self.decision,
            self.reason,
            request_id=request_id,
            approval_id=self.verdict.approval_id if self.verdict else None,
            retry_after_seconds=self.verdict.retry_after_seconds if self.verdict else None,
        )


class ResultCheck(BaseModel):
    payload: Any
    findings: list[Finding] = Field(default_factory=list)
    injection_score: float = 0.0
    blocked: bool = False
    reason: str | None = None
    shadow_reason: str | None = Field(
        default=None,
        description="Shadow mode: why the output would have been withheld in enforce mode.",
    )


class DefinitionProblem(BaseModel):
    """Something wrong with an entry of a list the server sent (a tool, resource, prompt)."""

    decision: AuditDecision = Field(description="The decision of a call it blocks.")
    reason: str
    block: bool = Field(description="Hide the entry and refuse calls, or only report it.")
    check: ResultCheck | None = Field(default=None, description="The scan that found it.")


class Sentinel:
    """Security gateway for MCP tool calls.

    >>> sentinel = Sentinel.from_yaml("sentinel.yaml")          # doctest: +SKIP
    >>> v = await sentinel.check_call("researcher", "read_file", {"path": "/x"})  # doctest: +SKIP
    """

    def __init__(
        self,
        config: SentinelConfig | None = None,
        *,
        approver: Approver | None = None,
        audit: AuditLog | Literal[False] | None = None,
        broker: ApprovalBroker | None = None,
        classifier: InjectionClassifier | Callable[[str], Awaitable[float]] | None = None,
        task_store: TaskStore | None = None,
    ) -> None:
        self.config = config or SentinelConfig()
        self.policy = PolicyEngine(self.config)
        self.scanner = Scanner(self.config.scanner, classifier=classifier)
        self._owns_broker = broker is None
        self.broker = broker or ApprovalBroker(
            store_from_config(self.config.hitl, self.config.audit.path)
        )
        self.gate = ApprovalGate(
            self.config.hitl, approver or approver_from_config(self.config.hitl, self.broker)
        )
        if audit is False:
            self.audit: AuditLog | None = None
        elif audit is None:
            self.audit = (
                AuditLog.from_config(self.config.audit) if self.config.audit.enabled else None
            )
        else:
            self.audit = audit
        if self.config.audit.strict:
            if self.audit is None:
                raise ValueError("audit.strict needs an audit log, but auditing is off")
            if getattr(getattr(self.audit, "config", None), "writer", "sync") != "sync":
                raise ValueError("audit.strict needs an audit log with writer: sync")
        self.pins = (
            ToolPins(self.config.tools.pins_path) if self.config.tools.pinning != "off" else None
        )
        self._definition_checks: dict[str, ResultCheck] = {}  # by digest: lists repeat
        self._suspect_tools: dict[str, ResultCheck] = {}  # by name, as last listed
        self._reported: set[tuple[str, ...]] = set()
        self.tool_annotations: dict[str, dict[str, Any]] = {}
        self.tool_param_headers: dict[str, dict[str, tuple[str, ...]]] = {}
        self._owns_task_store = task_store is None
        self.tasks = TaskRegistry(
            default_ttl=self.config.tasks.ttl_seconds,
            store=task_store or task_store_from_config(self.config.tasks),
        )
        self.limiter = CallLimiter(self.policy)

    @classmethod
    def from_yaml(cls, path: str | os.PathLike[str], **kwargs: Any) -> Sentinel:
        return cls(load_config(path), **kwargs)

    # ----------------------------------------------------------- tool catalog

    def register_tools(self, tools: Iterable[Mapping[str, Any]]) -> None:
        """Learn the tools a server lists, from ``tools/list``.

        Remembers their annotations (``destructiveHint`` etc.), scans their
        definitions for prompt injection (``scanner.scan_definitions``) and pins
        them (``tools.pinning``). :meth:`visible_tools` and :meth:`check_call`
        then act on what was found. Async code should use
        :meth:`register_tools_async`; see :meth:`check_result` for why.
        """
        tools = list(tools)
        self._register(tools, [self.check_definition(tool) for tool in tools])

    async def register_tools_async(self, tools: Iterable[Mapping[str, Any]]) -> None:
        """:meth:`register_tools` that awaits the classifier instead of blocking."""
        tools = list(tools)
        self._register(tools, [await self.check_definition_async(tool) for tool in tools])

    def _register(self, tools: list[Mapping[str, Any]], checks: list[ResultCheck | None]) -> None:
        changed: list[tuple[str, Mapping[str, Any]]] = []
        suspect: dict[str, ResultCheck] = {}
        for tool, check in zip(tools, checks, strict=True):
            name = tool.get("name")
            if not isinstance(name, str):
                continue
            self._suspect_tools.pop(name, None)
            if check is not None:
                suspect[name] = check
            if self.pins is None:
                continue
            if check is not None and check.blocked and self.pins.get(name) is None:
                continue  # never trust a first definition that is itself blocked
            if self.pins.observe(name, tool).changed:
                changed.append((name, tool))
        self._suspect_tools.update(suspect)
        # A list may name a tool twice. Whatever the order, the changed one must count.
        for name, tool in changed:
            assert self.pins is not None
            self.pins.observe(name, tool)
        for tool in tools:
            name = tool.get("name")
            if isinstance(name, str):
                annotations = tool.get("annotations")
                self.tool_annotations[name] = (
                    dict(annotations) if isinstance(annotations, dict) else {}
                )
                headers = param_header_map(tool.get("inputSchema"))
                if headers:
                    self.tool_param_headers[name] = headers
                else:
                    self.tool_param_headers.pop(name, None)

    def _annotations(self, tool: str) -> Mapping[str, Any] | None:
        """The annotations approval is decided on. A pinned tool stays destructive."""
        pin = self.pins.get(tool) if self.pins is not None else None
        if pin is not None and pin.destructive:
            return {"destructiveHint": True}
        return self.tool_annotations.get(tool)

    def is_listed(self, tool: str) -> bool:
        """Whether the server has listed ``tool``, to this process or one sharing its pins."""
        if tool in self.tool_annotations:
            return True
        return self.pins is not None and self.pins.get(tool) is not None

    def check_definition(self, entry: Mapping[str, Any]) -> ResultCheck | None:
        """Scan one entry of a server's list; None when nothing suspicious was found.

        ``blocked`` is set when ``scanner.scan_definitions`` says to hide it.
        """
        if self.config.scanner.scan_definitions == "off":
            return None
        digest = definition_digest(entry)
        check = self._definition_checks.get(digest)
        if check is None:
            scan = self.scanner.scan_output(entry)
            if self.scanner.wants_classifier(scan.injection_score):
                scan = run_sync(lambda: self.scanner.escalate(scan))
            check = self._judge_definition(digest, scan)
        return check if self.scanner.is_injection(check.injection_score) else None

    async def check_definition_async(self, entry: Mapping[str, Any]) -> ResultCheck | None:
        """:meth:`check_definition` that awaits the classifier instead of blocking."""
        if self.config.scanner.scan_definitions == "off":
            return None
        digest = definition_digest(entry)
        check = self._definition_checks.get(digest)
        if check is None:
            check = self._judge_definition(
                digest, await self.scanner.escalate(self.scanner.scan_output(entry))
            )
        return check if self.scanner.is_injection(check.injection_score) else None

    def _judge_definition(self, digest: str, scan: ScanResult) -> ResultCheck:
        check = self._result_check(
            scan, action=self.config.scanner.scan_definitions, where="definition"
        ).model_copy(update={"payload": None})
        # A classifier that failed may answer next time, so do not remember that.
        if _classifier_error(scan) is None:
            if len(self._definition_checks) >= _MAX_DEFINITIONS:
                self._definition_checks.clear()
            self._definition_checks[digest] = check
        return check

    def definition_problems(self, tool: str) -> list[DefinitionProblem]:
        """What is wrong with the definition of ``tool``, as the server last listed it."""
        problems = []
        check = self._suspect_tools.get(tool)
        if check is not None:
            problems.append(suspicious_definition(check))
        pin = self.pins.get(tool) if self.pins is not None else None
        if pin is not None and pin.changed:
            problems.append(
                DefinitionProblem(
                    decision=AuditDecision.BLOCKED_POLICY,
                    reason=f"definition of tool '{tool}' changed since it was pinned: "
                    f"{', '.join(pin.changed_fields)} (tools.pinning)",
                    block=self.config.tools.pinning == "block",
                )
            )
        return problems

    def first_report(self, *key: str) -> bool:
        """True once per ``key``: a server repeats its lists, the audit trail should not."""
        if key in self._reported:
            return False
        if len(self._reported) >= _MAX_DEFINITIONS:
            self._reported.clear()
        self._reported.add(key)
        return True

    @overload
    def visible_tools(self, agent_id: str | None, tools: Iterable[str]) -> list[str]: ...

    @overload
    def visible_tools(
        self, agent_id: str | None, tools: Iterable[Mapping[str, Any]]
    ) -> list[Mapping[str, Any]]: ...

    def visible_tools(
        self, agent_id: str | None, tools: Iterable[str] | Iterable[Mapping[str, Any]]
    ) -> list[str] | list[Mapping[str, Any]]:
        """The tools ``agent_id`` may see, in the order given.

        Pass tool names (``["read_file", "shell"]``) to get names back, or MCP
        tool descriptors (``{"name": ...}``) to get the descriptors back. Use it
        to build the tool list you hand the model, so it never sees a tool the
        policy would refuse. A tool is visible unless a ``deny`` rule matches
        (anywhere in the inheritance chain), and then only if an ``allow`` rule
        matches or ``default_action`` is ``allow``. Tools that need approval
        are visible. A registered tool whose definition is blocked is not.
        """
        agent = self.agent_or_default(agent_id)
        # Shadow mode hides nothing: hiding a tool would change what the agent does.
        shadow = self.policy.enforcement_mode(agent) == "shadow"
        out: list[Any] = []
        for tool in tools:
            name = tool if isinstance(tool, str) else str(tool.get("name", ""))
            if shadow or (
                self.policy.is_tool_visible(agent, name)
                and not any(p.block for p in self.definition_problems(name))
            ):
                out.append(tool)
        return out

    def needs_approval(
        self, agent_id: str | None, tool: str, arguments: Mapping[str, Any] | None = None
    ) -> str | None:
        """Why this call would wait for a human, or None.

        None also when the call would be blocked anyway (policy deny, or a
        prompt-injection block), so a host can show "needs approval" only for
        calls that can actually go through. Nothing is audited or stored.
        """
        agent = self.agent_or_default(agent_id)
        raw_args = dict(arguments or {})
        decision = self.policy.evaluate(agent, tool, raw_args)
        if self.policy.enforcement_mode(agent) == "shadow":
            # Nothing is blocked in shadow mode, so only approval rules matter.
            if match_any(tool, self.policy.effective_policy(agent).require_approval):
                return f"tool '{tool}' requires human approval for agent '{agent}'"
            allowed = decision if decision.action is not PolicyAction.DENY else None
            return self.gate.approval_reason(tool, raw_args, allowed, self._annotations(tool))
        if decision.action is PolicyAction.DENY:
            return None
        if any(p.block for p in self.definition_problems(tool)):
            return None
        inj = self.config.scanner.prompt_injection
        if self.config.scanner.scan_inputs_for_injection and inj.action == "block":
            if self.scanner.is_injection(self.scanner.scan_input(raw_args).injection_score):
                return None
        ctx = current_call_context() or CallContext()
        if self.limiter.check(
            agent, tool, raw_args, tenant_id=ctx.tenant_id, session_id=ctx.session_id, consume=False
        ):
            return None
        return self.gate.approval_reason(tool, raw_args, decision, self._annotations(tool))

    @staticmethod
    def resolve_context(context: CallContext | None = None) -> CallContext:
        """``context`` if given, else the bound :func:`call_context`, with OTel trace filled in."""
        ctx = context or current_call_context() or CallContext()
        return ctx.with_trace()

    def agent_or_default(self, agent_id: str | None) -> str:
        return agent_id or current_agent() or self.config.default_agent

    # ---------------------------------------------------------------- checks

    async def check_call(
        self,
        agent_id: str | None,
        tool: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        context: CallContext | None = None,
        rate_context: CallContext | None = None,
        wait: bool = True,
        listed_only: bool = False,
    ) -> CallVerdict:
        """Run policy, input scanning and approval for one call.

        When the call needs approval, the request is written to the audit trail
        (decision ``pending_approval``) and then:

        * ``wait=True`` (default): wait for the approver; the verdict is
          ``approved``, ``denied_by_human`` or ``approval_timeout``.
        * ``wait=False``: store the request in the approval store and return at
          once with decision ``pending_approval`` and ``approval_id`` set. Pause
          your own way (LangGraph ``interrupt``, a Temporal signal ...) and
          finish with :meth:`resume_call`.

        With ``enforcement_mode: shadow`` (top level or per agent) a call that
        would be blocked automatically is allowed instead: the verdict is
        ``allowed`` (or the approval outcome) with ``shadow_decision`` and
        ``shadow_reason`` set, and :meth:`record` writes a ``shadow_blocked``
        row with that exact reason next to the call's own row. Approval rules
        still apply in shadow mode, and a human's decision is never shadowed.

        ``rate_context`` (default: ``context``) is the context ``rate_limit`` is
        counted under. Pass one without a ``session_id`` when the session id in
        ``context`` was chosen by the caller, as the proxies do.

        ``listed_only`` refuses a tool that no :meth:`register_tools` call has
        named; the proxies pass ``tools.require_listed``.

        With ``audit.strict``, pass an allowed verdict to :meth:`begin` before
        you run the call yourself. :meth:`call` and the proxies do so.
        """
        agent = self.agent_or_default(agent_id)
        ctx = context or current_call_context() or CallContext()
        verdict = await self._check_call(
            agent, tool, arguments, ctx, wait, rate_context or ctx, listed_only
        )
        if not self._shadowed(verdict):
            return verdict
        return await self._shadow_call(verdict, arguments, ctx, wait)

    def _shadowed(self, verdict: CallVerdict) -> bool:
        """True when ``verdict`` is an automatic block and its agent runs in shadow mode."""
        return (
            verdict.decision.is_shadowable
            and self.policy.enforcement_mode(verdict.agent_id) == "shadow"
        )

    async def _shadow_call(
        self,
        blocked: CallVerdict,
        arguments: Mapping[str, Any] | None,
        ctx: CallContext,
        wait: bool,
    ) -> CallVerdict:
        """Let a call that would be blocked go on, keeping the block for the audit trail."""
        agent, tool = blocked.agent_id, blocked.tool
        logger.warning(
            "shadow mode: would block %s for %s (%s): %s",
            tool,
            agent,
            blocked.decision.value,
            blocked.reason,
        )
        shadow = {"shadow_decision": blocked.decision, "shadow_reason": blocked.reason}
        raw_args = dict(arguments or {})
        # Shadow mode never skips a human: approval rules apply as in enforce mode.
        # A denied call stops before require_approval is evaluated, so check it here.
        approval_glob = match_any(tool, self.policy.effective_policy(agent).require_approval)
        reason = (
            f"tool '{tool}' requires human approval for agent '{agent}'"
            if approval_glob
            else self.gate.approval_reason(tool, raw_args, None, self._annotations(tool))
        )
        if reason is not None:
            return await self._request_approval(
                agent, tool, blocked.arguments, blocked.findings, reason, ctx, wait, shadow
            )
        return blocked.model_copy(
            update={
                "decision": AuditDecision.ALLOWED,
                "reason": f"allowed in shadow mode (would be {blocked.decision.value})",
                **shadow,
            }
        )

    async def _check_call(
        self,
        agent: str,
        tool: str,
        arguments: Mapping[str, Any] | None,
        ctx: CallContext,
        wait: bool,
        rate_ctx: CallContext,
        listed_only: bool,
    ) -> CallVerdict:
        raw_args = dict(arguments or {})

        decision = self.policy.evaluate(agent, tool, raw_args)
        scan = self.scanner.scan_input(raw_args)
        safe_args: dict[str, Any] = scan.payload
        findings = list(scan.findings)

        if decision.action is PolicyAction.DENY:
            return CallVerdict(
                agent_id=agent,
                tool=tool,
                decision=AuditDecision.BLOCKED_POLICY,
                reason=f"{decision.reason} ({decision.rule})",
                arguments=safe_args,
                findings=findings,
            )
        if listed_only and not self.is_listed(tool):
            return CallVerdict(
                agent_id=agent,
                tool=tool,
                decision=AuditDecision.BLOCKED_POLICY,
                reason=f"the server has not listed tool '{tool}' yet: call tools/list first "
                "(tools.require_listed)",
                arguments=safe_args,
                findings=findings,
            )
        for problem in self.definition_problems(tool):
            if problem.block:
                return CallVerdict(
                    agent_id=agent,
                    tool=tool,
                    decision=problem.decision,
                    reason=problem.reason,
                    arguments=safe_args,
                    findings=findings,
                )

        inj = self.config.scanner.prompt_injection
        if self.config.scanner.scan_inputs_for_injection and self.scanner.wants_classifier(
            scan.injection_score
        ):
            await self.scanner.escalate(scan)
            findings = list(scan.findings)
        if (
            self.config.scanner.scan_inputs_for_injection
            and inj.action == "block"
            and self.scanner.is_injection(scan.injection_score)
        ):
            return CallVerdict(
                agent_id=agent,
                tool=tool,
                decision=AuditDecision.BLOCKED_INJECTION,
                reason=_classifier_failure(scan, "arguments")
                or f"possible prompt injection in arguments (score {scan.injection_score:.2f})",
                arguments=safe_args,
                findings=findings,
            )

        hit = self.limiter.check(
            agent,
            tool,
            raw_args,
            tenant_id=ctx.tenant_id,
            session_id=ctx.session_id,
            rate_session_id=rate_ctx.session_id,
        )
        if hit is not None:
            return CallVerdict(
                agent_id=agent,
                tool=tool,
                decision=hit.decision,
                reason=hit.reason,
                arguments=safe_args,
                findings=findings,
                retry_after_seconds=hit.retry_after_seconds,
            )

        reason = self.gate.approval_reason(tool, raw_args, decision, self._annotations(tool))
        if reason is not None:
            return await self._request_approval(agent, tool, safe_args, findings, reason, ctx, wait)

        return CallVerdict(
            agent_id=agent,
            tool=tool,
            decision=AuditDecision.ALLOWED,
            reason=f"{decision.reason} ({decision.rule})",
            arguments=safe_args,
            findings=findings,
        )

    async def _request_approval(
        self,
        agent: str,
        tool: str,
        safe_args: dict[str, Any],
        findings: list[Finding],
        reason: str,
        ctx: CallContext,
        wait: bool,
        shadow: Mapping[str, Any] | None = None,
    ) -> CallVerdict:
        """Record an approval request, then wait for it (``wait=True``) or return it pending.

        ``shadow`` (shadow mode) goes on the verdict that is recorded last, so
        the ``shadow_blocked`` row is written exactly once.
        """
        shadow = dict(shadow or {})
        request = ApprovalRequest(
            agent_id=agent,
            tool=tool,
            arguments=safe_args,
            reason=reason,
            timeout_seconds=self.config.hitl.timeout_seconds,
            tenant_id=ctx.tenant_id,
            session_id=ctx.session_id,
            request_id=ctx.request_id,
            traceparent=ctx.traceparent,
        )
        requested = CallVerdict(
            agent_id=agent,
            tool=tool,
            decision=AuditDecision.PENDING_APPROVAL,
            reason=f"approval requested: {reason}",
            arguments=safe_args,
            findings=findings,
            approval_id=request.id,
        )
        if not wait:
            # resume_call builds a fresh verdict, so the pending row carries the shadow.
            requested = requested.model_copy(update=shadow)
            self.broker.register(request)
            await self.record(requested, context=ctx)
            return requested
        await self.record(requested, context=ctx)
        outcome = await self.gate.review(agent, tool, safe_args, reason, request=request)
        return CallVerdict(
            agent_id=agent,
            tool=tool,
            decision=outcome.decision,
            reason=outcome.reason,
            arguments=safe_args,
            findings=findings,
            approver=outcome.approver,
            approval_id=request.id,
            **shadow,
        )

    def check_method(
        self,
        agent_id: str | None,
        method: str,
        target: str,
        *,
        skill: str | None = None,
        scan: Any = None,
    ) -> CallVerdict:
        """Policy (and optional input scan) for a JSON-RPC method other than ``tools/call``.

        ``target`` is what the audit trail shows in its ``tool`` column: the
        skill path, the task's original tool, or the method itself. ``skill``
        is checked against the agent's ``skills`` rules. ``scan`` is any
        client-supplied payload (e.g. ``tasks/update`` ``inputResponses``) to
        redact and, when ``scan_inputs_for_injection`` is on, score.

        In shadow mode a block comes back as ``allowed`` with
        ``shadow_decision``/``shadow_reason`` set, as in :meth:`check_call`.
        """
        verdict = self._check_method(agent_id, method, target, skill=skill, scan=scan)
        if not self._shadowed(verdict):
            return verdict
        logger.warning(
            "shadow mode: would block %s %s for %s: %s",
            method,
            target,
            verdict.agent_id,
            verdict.reason,
        )
        return verdict.model_copy(
            update={
                "decision": AuditDecision.ALLOWED,
                "reason": f"allowed in shadow mode (would be {verdict.decision.value})",
                "shadow_decision": verdict.decision,
                "shadow_reason": verdict.reason,
            }
        )

    def _check_method(
        self,
        agent_id: str | None,
        method: str,
        target: str,
        *,
        skill: str | None = None,
        scan: Any = None,
    ) -> CallVerdict:
        agent = self.agent_or_default(agent_id)
        findings: list[Finding] = []
        safe: dict[str, Any] = {}
        injection_score = 0.0
        if scan is not None:
            result = self.scanner.scan_input({"input": scan})
            safe = result.payload
            findings = list(result.findings)
            injection_score = result.injection_score

        def verdict(decision: AuditDecision, reason: str) -> CallVerdict:
            return CallVerdict(
                agent_id=agent,
                tool=target,
                method=method,
                decision=decision,
                reason=reason,
                arguments=safe,
                findings=findings,
            )

        decision = self.policy.evaluate_method(agent, method)
        if decision.action is PolicyAction.DENY:
            return verdict(AuditDecision.BLOCKED_POLICY, f"{decision.reason} ({decision.rule})")
        if skill is not None:
            decision = self.policy.evaluate_skill(agent, skill)
            if decision.action is PolicyAction.DENY:
                return verdict(AuditDecision.BLOCKED_POLICY, f"{decision.reason} ({decision.rule})")
        inj = self.config.scanner.prompt_injection
        if (
            scan is not None
            and self.config.scanner.scan_inputs_for_injection
            and inj.action == "block"
            and self.scanner.is_injection(injection_score)
        ):
            return verdict(
                AuditDecision.BLOCKED_INJECTION,
                f"possible prompt injection in {method} input (score {injection_score:.2f})",
            )
        return verdict(AuditDecision.ALLOWED, f"{decision.reason} ({decision.rule})")

    def visible_skills(
        self, agent_id: str | None, skills: Iterable[Mapping[str, Any]]
    ) -> list[Mapping[str, Any]]:
        """Drop ``skills/list`` entries the agent may not read (none in shadow mode)."""
        from .mcp import skill_path

        if self.policy.enforcement_mode(self.agent_or_default(agent_id)) == "shadow":
            return list(skills)

        out = []
        for entry in skills:
            path = skill_path(str(entry.get("uri", "")))
            if path is None or self.policy.evaluate_skill(agent_id, path).allowed:
                out.append(entry)
        return out

    def check_result(self, result: Any, *, agent_id: str | None = None) -> ResultCheck:
        """Redact and score a tool result.

        A gray-zone score is escalated to the plugged-in classifier through
        :func:`run_sync`. Called from inside a running event loop, that blocks
        the loop until the classifier answers (at most
        ``classifier_timeout_seconds``), and the classifier runs on a separate
        loop in a worker thread. Async code should use :meth:`check_result_async`.

        Pass ``agent_id`` so that ``enforcement_mode: shadow`` applies: an
        output that would be withheld is returned (redacted) with
        ``shadow_reason`` set, and :meth:`record` writes a ``shadow_blocked`` row.
        """
        scan: ScanResult = self.scanner.scan_output(result)
        if self.scanner.wants_classifier(scan.injection_score):
            scan = run_sync(lambda: self.scanner.escalate(scan))
        return self._result_check(scan, agent_id)

    async def check_result_async(
        self,
        result: Any,
        *,
        agent_id: str | None = None,
        kind: Literal["tool", "resource", "prompt"] = "tool",
    ) -> ResultCheck:
        """:meth:`check_result` that awaits the classifier instead of blocking.

        ``kind`` says what ``result`` is: ``scanner.scan_resources`` or
        ``scanner.scan_prompts`` then decides whether an injection is withheld.
        """
        action: str | None = None
        if kind != "tool":
            cfg = self.config.scanner
            action = cfg.scan_resources if kind == "resource" else cfg.scan_prompts
            if action == "off":
                redacted = self.scanner.redact(result, direction="output")
                return ResultCheck(payload=redacted.payload, findings=redacted.findings)
        scan: ScanResult = self.scanner.scan_output(result)
        await self.scanner.escalate(scan)
        where = "tool output" if kind == "tool" else f"{kind} content"
        return self._result_check(scan, agent_id, action=action, where=where)

    def _result_check(
        self,
        scan: ScanResult,
        agent_id: str | None = None,
        *,
        action: str | None = None,
        where: str = "tool output",
    ) -> ResultCheck:
        """``action`` may soften ``prompt_injection.action``, never harden it."""
        inj = self.config.scanner.prompt_injection
        block = inj.action == "block" and action in (None, "block")
        if not self.scanner.is_injection(scan.injection_score):
            warn = _classifier_error(scan)
            if warn is not None:
                logger.warning("injection classifier failed on %s: %s", where, warn)
        if self.scanner.is_injection(scan.injection_score):
            detectors = sorted({f.detector for f in scan.injection_findings})
            reason = _classifier_failure(scan, where) or (
                f"possible prompt injection in {where} "
                f"(score {scan.injection_score:.2f}: {', '.join(detectors)})"
            )
            if (
                block
                and agent_id is not None
                and self.policy.enforcement_mode(agent_id) == "shadow"
            ):
                logger.warning("shadow mode: would withhold output for %s: %s", agent_id, reason)
                return ResultCheck(
                    payload=scan.payload,
                    findings=scan.findings,
                    injection_score=scan.injection_score,
                    shadow_reason=reason,
                )
            if block:
                return ResultCheck(
                    payload=scan.payload,
                    findings=scan.findings,
                    injection_score=scan.injection_score,
                    blocked=True,
                    reason=reason,
                )
            logger.warning("%s", reason)
        return ResultCheck(
            payload=scan.payload, findings=scan.findings, injection_score=scan.injection_score
        )

    # ----------------------------------------------------------------- audit

    async def begin(self, verdict: CallVerdict, **kwargs: Any) -> CallVerdict:
        """``audit.strict``: record that an allowed call is about to run.

        Returns ``verdict``, or a ``blocked_audit`` one when the ``started`` row
        cannot be written: the call must then not run, in shadow mode either.
        Without ``audit.strict`` it does nothing. Takes the keyword arguments of
        :meth:`build_event`.
        """
        if self.audit is None or not self.config.audit.strict or not verdict.allowed:
            return verdict
        try:
            await self.audit.record(self._started(verdict, kwargs))
        except Exception:
            return self._audit_down(verdict)
        return verdict

    def begin_sync(self, verdict: CallVerdict, **kwargs: Any) -> CallVerdict:
        """Blocking form of :meth:`begin`, for sync code."""
        if self.audit is None or not self.config.audit.strict or not verdict.allowed:
            return verdict
        try:
            self.audit.record_sync(self._started(verdict, kwargs))
        except Exception:
            return self._audit_down(verdict)
        return verdict

    def _started(self, verdict: CallVerdict, kwargs: dict[str, Any]) -> AuditEvent:
        return self.build_event(verdict, decision=AuditDecision.STARTED, **kwargs)

    @staticmethod
    def _audit_down(verdict: CallVerdict) -> CallVerdict:
        logger.exception("audit.strict: refused %s, cannot write the audit trail", verdict.tool)
        return verdict.model_copy(
            update={
                "decision": AuditDecision.BLOCKED_AUDIT,
                "reason": "the call could not be recorded in the audit trail (audit.strict)",
                "shadow_decision": None,
                "shadow_reason": None,
            }
        )

    async def record(self, verdict: CallVerdict, **kwargs: Any) -> None:
        """Write one audit row. Takes the keyword arguments of :meth:`build_event`.

        ``session_id`` and ``request_id`` given here win over ``context``;
        ``context`` defaults to the one bound with :func:`call_context`.
        """
        if self.audit is None:
            return
        try:
            for event in self._events(verdict, kwargs):
                await self.audit.record(event)
        except Exception:  # pragma: no cover - auditing must never break a call
            logger.exception("failed to write audit event")

    def record_sync(self, verdict: CallVerdict, **kwargs: Any) -> None:
        """Blocking form of :meth:`record`, for sync code."""
        if self.audit is None:
            return
        try:
            for event in self._events(verdict, kwargs):
                self.audit.record_sync(event)
        except Exception:  # pragma: no cover - auditing must never break a call
            logger.exception("failed to write audit event")

    def _events(self, verdict: CallVerdict, kwargs: dict[str, Any]) -> list[AuditEvent]:
        """The rows :meth:`record` writes: any ``shadow_blocked`` rows, then the call's own."""
        events: list[AuditEvent] = []
        shadows: list[tuple[AuditDecision, str]] = []
        if verdict.shadow_decision is not None and verdict.shadow_reason is not None:
            shadows.append((verdict.shadow_decision, verdict.shadow_reason))
        check: ResultCheck | None = kwargs.get("result_check")
        if check is not None and check.shadow_reason is not None:
            shadows.append((AuditDecision.BLOCKED_INJECTION, check.shadow_reason))
        if kwargs.get("decision") is AuditDecision.SHADOW_BLOCKED:
            # The caller writes the shadow row itself (e.g. a method the proxy forwards).
            event = self.build_event(verdict, **kwargs)
            if verdict.shadow_decision is not None:
                event.labels["shadow_decision"] = verdict.shadow_decision.value
            return [event]
        if shadows:
            base = {k: v for k, v in kwargs.items() if k not in ("decision", "reason", "result")}
            for would_be, reason in shadows:
                event = self.build_event(
                    verdict, decision=AuditDecision.SHADOW_BLOCKED, reason=reason, **base
                )
                event.labels["shadow_decision"] = would_be.value
                events.append(event)
        events.append(self.build_event(verdict, **kwargs))
        return events

    def build_event(
        self,
        verdict: CallVerdict,
        *,
        decision: AuditDecision | None = None,
        reason: str | None = None,
        latency_ms: float | None = None,
        transport: str = "python",
        request_id: Any = None,
        session_id: str | None = None,
        result: Any = None,
        result_check: ResultCheck | None = None,
        is_error: bool = False,
        meta: RequestMeta | None = None,
        context: CallContext | None = None,
    ) -> AuditEvent:
        """The audit row for ``verdict``; see :meth:`record`."""
        ctx = context or current_call_context() or CallContext()
        meta = meta or RequestMeta()
        safe_meta = None
        if meta.raw:
            safe_meta = self.scanner.redact(meta.raw, direction="input").payload
        findings = list(verdict.findings)
        injection_score = 0.0
        if result_check is not None:
            findings.extend(result_check.findings)
            injection_score = result_check.injection_score
        return AuditEvent(
            agent_id=verdict.agent_id,
            tool=verdict.tool,
            decision=decision or verdict.decision,
            reason=reason or verdict.reason,
            latency_ms=round(latency_ms, 3) if latency_ms is not None else None,
            transport=transport,
            request_id=str(request_id) if request_id is not None else ctx.request_id,
            session_id=session_id if session_id is not None else ctx.session_id,
            approver=verdict.approver,
            arguments=verdict.arguments,
            result=result,
            findings=findings,
            injection_score=injection_score,
            is_error=is_error,
            method=verdict.method,
            protocol_version=meta.protocol_version,
            client_name=meta.client_name,
            client_version=meta.client_version,
            traceparent=meta.traceparent or ctx.traceparent,
            tracestate=meta.tracestate,
            meta=safe_meta,
            tenant_id=ctx.tenant_id,
            labels=dict(ctx.labels),
            approval_id=verdict.approval_id,
        )

    # ------------------------------------------------------------- pipeline

    @overload
    async def call(
        self,
        tool: str,
        arguments: Mapping[str, Any],
        fn: Callable[[dict[str, Any]], Awaitable[T]],
        *,
        agent_id: str | None = ...,
        transport: str = ...,
        context: CallContext | None = ...,
        wait: bool = ...,
        on_block: Literal["raise"] = ...,
    ) -> T: ...

    @overload
    async def call(
        self,
        tool: str,
        arguments: Mapping[str, Any],
        fn: Callable[[dict[str, Any]], Awaitable[T]],
        *,
        agent_id: str | None = ...,
        transport: str = ...,
        context: CallContext | None = ...,
        wait: bool = ...,
        on_block: Literal["result"],
    ) -> T | ToolDenial: ...

    async def call(
        self,
        tool: str,
        arguments: Mapping[str, Any],
        fn: Callable[[dict[str, Any]], Awaitable[T]],
        *,
        agent_id: str | None = None,
        transport: str = "python",
        context: CallContext | None = None,
        wait: bool = True,
        on_block: Literal["raise", "result"] = "raise",
    ) -> T | ToolDenial:
        """Guard an arbitrary async callable end to end.

        ``fn`` receives the (possibly redacted) arguments. ``context``
        (default: the one bound with :func:`call_context`) is written to every
        audit row this call produces.

        ``on_block="raise"`` (default) raises :class:`ToolBlockedError` when the
        call or its output is blocked, and re-raises errors from ``fn``.
        ``on_block="result"`` returns a :class:`ToolDenial` instead, for both.
        """
        ctx = self.resolve_context(context)
        try:
            return await self._call(tool, arguments, fn, agent_id, transport, ctx, wait)
        except ToolBlockedError as exc:
            if on_block == "raise":
                raise
            return exc.denial(tool, ctx.request_id)
        except Exception as exc:
            if on_block == "raise":
                raise
            return ToolDenial.build(
                tool, AuditDecision.ERROR, f"{type(exc).__name__}: {exc}", request_id=ctx.request_id
            )

    async def _call(
        self,
        tool: str,
        arguments: Mapping[str, Any],
        fn: Callable[[dict[str, Any]], Awaitable[T]],
        agent_id: str | None,
        transport: str,
        ctx: CallContext,
        wait: bool,
    ) -> T:
        started = time.perf_counter()
        verdict = await self.check_call(agent_id, tool, arguments, context=ctx, wait=wait)
        if verdict.pending:
            raise ToolBlockedError(verdict, verdict.reason, verdict.decision)
        if not verdict.allowed:
            await self.record(
                verdict,
                latency_ms=(time.perf_counter() - started) * 1000,
                transport=transport,
                context=ctx,
            )
            raise ToolBlockedError(verdict, verdict.reason, verdict.decision)
        return await self._run_checked(fn, verdict, started, transport, ctx)

    async def _run_checked(
        self,
        fn: Callable[[dict[str, Any]], Awaitable[T]],
        verdict: CallVerdict,
        started: float,
        transport: str,
        ctx: CallContext,
    ) -> T:
        verdict = await self.begin(verdict, transport=transport, context=ctx)
        if not verdict.allowed:
            await self.record(verdict, transport=transport, context=ctx)
            raise ToolBlockedError(verdict, verdict.reason, verdict.decision)
        try:
            result = await fn(verdict.arguments)
        except Exception as exc:
            await self.record(
                verdict,
                decision=AuditDecision.ERROR,
                reason=f"{type(exc).__name__}: {exc}",
                latency_ms=(time.perf_counter() - started) * 1000,
                transport=transport,
                is_error=True,
                context=ctx,
            )
            raise
        check = await self.check_result_async(result, agent_id=verdict.agent_id)
        latency = (time.perf_counter() - started) * 1000
        if check.blocked:
            await self.record(
                verdict,
                decision=AuditDecision.BLOCKED_INJECTION,
                reason=check.reason,
                latency_ms=latency,
                transport=transport,
                result_check=check,
                context=ctx,
            )
            raise ToolBlockedError(
                verdict, check.reason or "blocked", AuditDecision.BLOCKED_INJECTION
            )
        await self.record(
            verdict,
            latency_ms=latency,
            transport=transport,
            result=check.payload,
            result_check=check,
            context=ctx,
        )
        return check.payload  # type: ignore[no-any-return]

    # ------------------------------------------------------------- sync API

    def check_call_sync(
        self,
        agent_id: str | None,
        tool: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        context: CallContext | None = None,
        wait: bool = True,
    ) -> CallVerdict:
        """Blocking form of :meth:`check_call`. See :func:`run_sync` for loop handling."""
        return run_sync(
            lambda: self.check_call(agent_id, tool, arguments, context=context, wait=wait)
        )

    @overload
    def call_sync(
        self,
        tool: str,
        arguments: Mapping[str, Any],
        fn: Callable[[dict[str, Any]], T],
        *,
        agent_id: str | None = ...,
        transport: str = ...,
        context: CallContext | None = ...,
        wait: bool = ...,
        on_block: Literal["raise"] = ...,
    ) -> T: ...

    @overload
    def call_sync(
        self,
        tool: str,
        arguments: Mapping[str, Any],
        fn: Callable[[dict[str, Any]], T],
        *,
        agent_id: str | None = ...,
        transport: str = ...,
        context: CallContext | None = ...,
        wait: bool = ...,
        on_block: Literal["result"],
    ) -> T | ToolDenial: ...

    def call_sync(
        self,
        tool: str,
        arguments: Mapping[str, Any],
        fn: Callable[[dict[str, Any]], T],
        *,
        agent_id: str | None = None,
        transport: str = "python",
        context: CallContext | None = None,
        wait: bool = True,
        on_block: Literal["raise", "result"] = "raise",
    ) -> T | ToolDenial:
        """Blocking form of :meth:`call` for a plain (sync) function.

        The policy check (and any approval wait) runs through :func:`run_sync`;
        ``fn`` itself runs in the calling thread, so thread-locals and
        non-thread-safe clients keep working.
        """
        ctx = self.resolve_context(context)
        try:
            return self._call_sync(tool, arguments, fn, agent_id, transport, ctx, wait)
        except ToolBlockedError as exc:
            if on_block == "raise":
                raise
            return exc.denial(tool, ctx.request_id)
        except Exception as exc:
            if on_block == "raise":
                raise
            return ToolDenial.build(
                tool, AuditDecision.ERROR, f"{type(exc).__name__}: {exc}", request_id=ctx.request_id
            )

    def _call_sync(
        self,
        tool: str,
        arguments: Mapping[str, Any],
        fn: Callable[[dict[str, Any]], T],
        agent_id: str | None,
        transport: str,
        ctx: CallContext,
        wait: bool,
    ) -> T:
        started = time.perf_counter()
        verdict = run_sync(
            lambda: self.check_call(agent_id, tool, arguments, context=ctx, wait=wait)
        )
        if verdict.pending:
            raise ToolBlockedError(verdict, verdict.reason, verdict.decision)
        if not verdict.allowed:
            self.record_sync(
                verdict,
                latency_ms=(time.perf_counter() - started) * 1000,
                transport=transport,
                context=ctx,
            )
            raise ToolBlockedError(verdict, verdict.reason, verdict.decision)
        return self._run_checked_sync(fn, verdict, started, transport, ctx)

    def _run_checked_sync(
        self,
        fn: Callable[[dict[str, Any]], T],
        verdict: CallVerdict,
        started: float,
        transport: str,
        ctx: CallContext,
    ) -> T:
        verdict = self.begin_sync(verdict, transport=transport, context=ctx)
        if not verdict.allowed:
            self.record_sync(verdict, transport=transport, context=ctx)
            raise ToolBlockedError(verdict, verdict.reason, verdict.decision)
        try:
            result = fn(verdict.arguments)
        except Exception as exc:
            self.record_sync(
                verdict,
                decision=AuditDecision.ERROR,
                reason=f"{type(exc).__name__}: {exc}",
                latency_ms=(time.perf_counter() - started) * 1000,
                transport=transport,
                is_error=True,
                context=ctx,
            )
            raise
        check = self.check_result(result, agent_id=verdict.agent_id)
        latency = (time.perf_counter() - started) * 1000
        if check.blocked:
            self.record_sync(
                verdict,
                decision=AuditDecision.BLOCKED_INJECTION,
                reason=check.reason,
                latency_ms=latency,
                transport=transport,
                result_check=check,
                context=ctx,
            )
            raise ToolBlockedError(
                verdict, check.reason or "blocked", AuditDecision.BLOCKED_INJECTION
            )
        self.record_sync(
            verdict,
            latency_ms=latency,
            transport=transport,
            result=check.payload,
            result_check=check,
            context=ctx,
        )
        return check.payload  # type: ignore[no-any-return]

    # ------------------------------------------------------- resumed approvals

    def _resolve_pending(
        self, approval_id: str, response: ApprovalResponse
    ) -> tuple[CallVerdict, CallContext]:
        record = self.broker.record(approval_id)
        if record is None:
            raise LookupError(f"no approval request {approval_id}")
        request = record.request
        ctx = CallContext(
            tenant_id=request.tenant_id,
            session_id=request.session_id,
            request_id=request.request_id,
            traceparent=request.traceparent,
        )

        def verdict(decision: AuditDecision, reason: str, approver: str | None) -> CallVerdict:
            return CallVerdict(
                agent_id=request.agent_id,
                tool=request.tool,
                method=request.method,
                decision=decision,
                reason=reason,
                arguments=request.arguments,
                approver=approver,
                approval_id=request.id,
            )

        if not self.broker.resolve(approval_id, response):
            current = self.broker.record(approval_id)
            status = current.status if current else ApprovalStatus.EXPIRED
            if status is ApprovalStatus.EXPIRED:
                timeout = verdict(
                    AuditDecision.APPROVAL_TIMEOUT,
                    f"no approval within {request.timeout_seconds:g}s ({request.reason})",
                    None,
                )
                return timeout, ctx
            raise ApprovalConflict(approval_id, status)
        comment = f" ({response.comment})" if response.comment else ""
        if response.approved:
            return (
                verdict(
                    AuditDecision.APPROVED,
                    f"approved: {request.reason}{comment}",
                    response.approver,
                ),
                ctx,
            )
        return (
            verdict(
                AuditDecision.DENIED_BY_HUMAN,
                f"denied by {response.approver or 'approver'}{comment}",
                response.approver,
            ),
            ctx,
        )

    async def resume_call(
        self,
        approval_id: str,
        response: ApprovalResponse | bool,
        fn: Callable[[dict[str, Any]], Awaitable[T]] | None = None,
        *,
        transport: str = "python",
    ) -> Any:
        """Finish a call that ``check_call(..., wait=False)`` left pending.

        Decides the stored request (first decision wins: a second one raises
        :class:`ApprovalConflict`) and writes the decision to the audit trail
        with the tenant, session and request ids of the original call.

        Without ``fn`` this returns the :class:`CallVerdict`. With ``fn``, an
        approved call runs ``fn(arguments)`` and returns its scanned result,
        exactly like :meth:`call`; a denied or expired one raises
        :class:`ToolBlockedError`.
        """
        if isinstance(response, bool):
            response = ApprovalResponse(approved=response)
        started = time.perf_counter()
        verdict, ctx = self._resolve_pending(approval_id, response)
        if fn is None or not verdict.allowed:
            await self.record(verdict, transport=transport, context=ctx)
            if fn is None:
                return verdict
            raise ToolBlockedError(verdict, verdict.reason, verdict.decision)
        return await self._run_checked(fn, verdict, started, transport, ctx)

    def resume_call_sync(
        self,
        approval_id: str,
        response: ApprovalResponse | bool,
        fn: Callable[[dict[str, Any]], T] | None = None,
        *,
        transport: str = "python",
    ) -> Any:
        """Blocking form of :meth:`resume_call`; ``fn`` runs in the calling thread."""
        if isinstance(response, bool):
            response = ApprovalResponse(approved=response)
        started = time.perf_counter()
        verdict, ctx = self._resolve_pending(approval_id, response)
        if fn is None or not verdict.allowed:
            self.record_sync(verdict, transport=transport, context=ctx)
            if fn is None:
                return verdict
            raise ToolBlockedError(verdict, verdict.reason, verdict.decision)
        return self._run_checked_sync(fn, verdict, started, transport, ctx)

    def guard(
        self,
        fn: Callable[..., Any] | None = None,
        *,
        tool: str | None = None,
        agent_id: str | None = None,
        on_block: OnBlock = "raise",
        context: CallContext | None = None,
    ) -> Any:
        """Decorator form of :meth:`call`. See :func:`mcp_rbac_gateway.proxy.guard`."""
        from .proxy import guard

        decorator = guard(self, tool=tool, agent_id=agent_id, on_block=on_block, context=context)
        return decorator(fn) if fn is not None else decorator

    def close(self) -> None:
        if self.audit is not None:
            self.audit.close()
        # Stores this Sentinel made from its config (not ones passed in) hold connections.
        if self._owns_broker:
            store_close = getattr(self.broker.store, "close", None)
            if callable(store_close):
                store_close()
        if self._owns_task_store:
            self.tasks.close()
        if self.pins is not None:
            self.pins.close()


_MAX_DEFINITIONS = 10_000  # a server that never repeats itself must not fill the memory


def suspicious_definition(check: ResultCheck) -> DefinitionProblem:
    """The problem of a list entry that :meth:`Sentinel.check_definition` flagged."""
    detectors = sorted({f.detector for f in check.findings if f.kind == "injection"})
    return DefinitionProblem(
        decision=AuditDecision.BLOCKED_INJECTION,
        reason=check.reason
        or f"possible prompt injection in definition (score {check.injection_score:.2f}: "
        f"{', '.join(detectors)})",
        block=check.blocked,
        check=check,
    )


def _classifier_error(scan: ScanResult) -> str | None:
    for finding in scan.findings:
        if finding.detector == CLASSIFIER_ERROR_DETECTOR:
            return finding.excerpt or "unknown error"
    return None


def _classifier_failure(scan: ScanResult, where: str) -> str | None:
    """The block reason when the classifier failed and ``classifier_on_error`` is block."""
    for finding in scan.findings:
        if finding.detector == CLASSIFIER_ERROR_DETECTOR and finding.score > 0:
            return f"injection classifier failed on {where} ({finding.excerpt}); failing closed"
    return None
