"""MCP reverse proxy (stdio, Streamable HTTP, legacy SSE) and the ``@guard`` decorator.

The proxy speaks JSON-RPC 2.0 and only interprets the messages it needs to:

* ``tools/list`` responses are filtered so an agent never even *sees* tools it
  may not call, and tool annotations are cached (``destructiveHint``). Tool
  definitions are pinned and scanned for prompt injection; so are the entries
  of ``resources/list``, ``resources/templates/list`` and ``prompts/list``
  (scanned only).
* ``tools/call`` requests are checked by :meth:`Sentinel.check_call`. Blocked
  calls are answered by the proxy itself with an MCP tool error
  (``isError: true``), so the model gets a readable explanation and the
  upstream server never sees the call.
* ``tools/call`` responses are redacted and scanned for prompt injection.
* ``resources/read`` and ``prompts/get`` responses are redacted and scanned too.
* JSON-RPC errors, and replies that match no request the proxy saw, are redacted
  and scanned like tool results.
* Requests sent without an ``id`` and nested batches are refused: neither is valid
  MCP, and a server that ran them anyway would run them unchecked.

Everything else (initialize, notifications, pings, server-initiated requests
such as sampling) is passed through untouched.
"""

# NOTE: no `from __future__ import annotations` here: FastAPI resolves the
# endpoint annotations defined inside HttpProxy.build_app() at runtime.

import asyncio
import functools
import inspect
import json
import logging
import os
import sys
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal, TypeVar, cast
from urllib.parse import urljoin

from .context import CallContext, current_call_context
from .gateway import (
    DefinitionProblem,
    ResultCheck,
    Sentinel,
    ToolBlockedError,
    suspicious_definition,
)
from .mcp import (
    HEADER_MISMATCH,
    NAME_SOURCES,
    POLICY_DENIED,
    SUPPORTED_STATELESS_VERSIONS,
    TASK_METHODS,
    UNSUPPORTED_PROTOCOL_VERSION,
    RequestMeta,
    TaskRegistry,
    decode_header_value,
    expected_name,
    header_param_value,
    skill_path,
)
from .models import AuditDecision, CallVerdict, ToolDenial
from .pins import definition_digest

if TYPE_CHECKING:  # pragma: no cover
    from fastapi import FastAPI

__all__ = [
    "BLOCK_PREFIX",
    "AgentResolver",
    "ContextResolver",
    "DualHttpProxy",
    "HttpProxy",
    "MessageInterceptor",
    "OnBlock",
    "StatelessHttpProxy",
    "StdioProxy",
    "guard",
]

logger = logging.getLogger("mcp_rbac_gateway.proxy")

BLOCK_PREFIX = "[mcp-rbac-gateway]"
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
OnBlock = Literal["raise", "return", "result"]
F = TypeVar("F", bound=Callable[..., Any])

JSON = dict[str, Any]

#: ``agent_resolver(headers)``: the calling agent, None for the default; may be async.
AgentResolver = Callable[[Mapping[str, str]], "str | None | Awaitable[str | None]"]
#: ``context_resolver(headers, body)``: the request's context; may be async.
ContextResolver = Callable[[Mapping[str, str], Any], "CallContext | Awaitable[CallContext]"]


def _key(msg_id: Any) -> str:
    if isinstance(msg_id, float) and msg_id.is_integer():
        msg_id = int(msg_id)  # 1.0 and 1 are the same id to a JavaScript client
    return json.dumps(msg_id, sort_keys=True)


def tool_error_result(text: str, *, modern: bool = False) -> JSON:
    """An MCP ``CallToolResult`` with ``isError``; ``modern`` adds 2026-07-28 ``resultType``."""
    result: JSON = {"content": [{"type": "text", "text": text}], "isError": True}
    if modern:
        result["resultType"] = "complete"
    return result


@dataclass
class _PendingCall:
    verdict: CallVerdict
    started: float
    meta: RequestMeta = field(default_factory=RequestMeta)
    kind: Literal["tool", "task", "skill_content", "resource", "prompt"] = "tool"
    task_id: str | None = None


@dataclass
class Intercepted:
    """Result of inspecting a client->server message."""

    forward: Any | None = None  # message to send upstream
    respond: JSON | None = None  # message to send straight back to the client


# Lists other than tools/list and skills/list: the key their entries are under.
_ENTRY_LISTS = {
    "resources/list": "resources",
    "resources/templates/list": "resourceTemplates",
    "prompts/list": "prompts",
}
_TERMINAL_TASK_STATES = frozenset({"completed", "failed", "cancelled"})


@dataclass
class MessageInterceptor:
    """Transport-agnostic JSON-RPC inspection for one MCP session (or one stateless request).

    ``tasks`` is shared across interceptors so that a task created in one
    stateless HTTP request can be polled in the next.
    """

    sentinel: Sentinel
    agent_id: str | None = None
    transport: str = "stdio"
    session_id: str | None = None
    tasks: TaskRegistry | None = None
    context: CallContext | None = None
    """Request context put on every audit row (e.g. from ``context_resolver``)."""
    _calls: dict[str, _PendingCall] = field(default_factory=dict)
    _lists: set[str] = field(default_factory=set)
    _skill_lists: set[str] = field(default_factory=set)
    _entry_lists: dict[str, str] = field(default_factory=dict)
    _forwarded: set[str] = field(default_factory=set)

    def __post_init__(self) -> None:
        if self.tasks is None:
            self.tasks = self.sentinel.tasks

    @property
    def agent(self) -> str:
        return self.sentinel.agent_or_default(self.agent_id)

    # ---------------------------------------------------------- client side

    async def on_client_message(self, msg: Any) -> Intercepted:
        if not isinstance(msg, dict):
            return Intercepted(respond=_error(None, INVALID_REQUEST, "Invalid Request"))
        if "method" not in msg:
            return Intercepted(forward=msg)  # a response to a server-initiated request
        method = str(msg.get("method"))
        if "id" not in msg:
            if method.startswith("notifications/"):
                return Intercepted(forward=msg)
            return await self._refuse_without_id(msg, method)
        raw_params = msg.get("params")
        params: JSON = raw_params if isinstance(raw_params, dict) else {}
        meta = RequestMeta.from_params(params)
        if method == "tools/call":
            return await self._on_tool_call(msg, params, meta)
        if method in TASK_METHODS:
            return await self._on_task_request(msg, method, params, meta)
        if method in ("skills/get", "resources/read", "resources/directory/read"):
            uri = str(params.get("uri", ""))
            path = skill_path(uri)
            if path is not None:
                return await self._on_skill_read(msg, method, path, meta)

        verdict = self.sentinel.check_method(self.agent, method, method)
        if not verdict.allowed:
            return await self._refuse(msg, verdict, meta, time.perf_counter())
        if verdict.shadow_decision is not None:
            # Forwarded methods are not audited; the would-be block is.
            await self._record(
                verdict,
                time.perf_counter(),
                msg["id"],
                meta,
                decision=AuditDecision.SHADOW_BLOCKED,
                reason=verdict.shadow_reason,
            )
        key = _key(msg["id"])
        if method == "tools/list":
            self._lists.add(key)
        elif method == "skills/list":
            self._skill_lists.add(key)
        elif method in _ENTRY_LISTS:
            self._entry_lists[key] = method
        elif method in ("resources/read", "resources/directory/read", "prompts/get"):
            self._expect_content(key, verdict, params, meta)
        else:
            self._forwarded.add(key)
        return Intercepted(forward=msg)

    def _expect_content(
        self, key: str, verdict: CallVerdict, params: JSON, meta: RequestMeta
    ) -> None:
        """Remember a request whose answer is content the model will read."""
        prompt = verdict.method == "prompts/get"
        name = str(params.get("name" if prompt else "uri", ""))
        target = f"{'prompt' if prompt else 'resource'}:{name}"
        # Its shadow row, if any, was written when the request came in.
        update = {
            "tool": self.sentinel.scanner.redact_text(target)[0],
            "shadow_decision": None,
            "shadow_reason": None,
        }
        self._calls[key] = _PendingCall(
            verdict.model_copy(update=update),
            time.perf_counter(),
            meta,
            kind="prompt" if prompt else "resource",
        )

    async def _refuse_without_id(self, msg: JSON, method: str) -> Intercepted:
        """A request sent as a notification. Never forwarded, in shadow mode either."""
        params = msg.get("params")
        params = params if isinstance(params, dict) else {}
        arguments = params.get("arguments")
        scan = self.sentinel.scanner.scan_input(arguments if isinstance(arguments, dict) else {})
        verdict = CallVerdict(
            agent_id=self.agent,
            tool=str(params.get("name", "")) if method == "tools/call" else method,
            method=method,
            decision=AuditDecision.BLOCKED_POLICY,
            reason=f"{method} was sent without an id",
            arguments=scan.payload,
            findings=scan.findings,
        )
        await self._record(verdict, time.perf_counter(), None, RequestMeta.from_params(params))
        text = f"{BLOCK_PREFIX} Invalid Request: {method} needs an id"
        return Intercepted(respond=_error(None, INVALID_REQUEST, text))

    async def _on_tool_call(self, msg: JSON, params: JSON, meta: RequestMeta) -> Intercepted:
        tool = str(params.get("name", ""))
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            arguments = {"_": arguments}
        started = time.perf_counter()
        context = (self.context or CallContext()).merged(
            CallContext(
                session_id=self.session_id,
                request_id=str(msg["id"]),
                traceparent=meta.traceparent,
            )
        )
        verdict = await self.sentinel.check_call(
            self.agent,
            tool,
            arguments,
            context=context,
            # Not session_id: the client picks it, so it must not buy a new budget.
            rate_context=self.context or CallContext(),
            listed_only=self.sentinel.config.tools.require_listed,
        )
        verdict = await self._begin(verdict, msg["id"], meta)
        if not verdict.allowed:
            await self._record(verdict, started, msg["id"], meta)
            logger.info("blocked %s for %s: %s", tool, verdict.agent_id, verdict.reason)
            text = f"{BLOCK_PREFIX} Tool call blocked ({verdict.decision.value}): {verdict.reason}"
            return Intercepted(
                respond={
                    "jsonrpc": "2.0",
                    "id": msg["id"],
                    "result": tool_error_result(text, modern=meta.is_stateless),
                }
            )
        self._calls[_key(msg["id"])] = _PendingCall(verdict, started, meta)
        # Only `arguments` is rewritten; `_meta` (clientInfo, traceparent ...) and
        # every other field reach the server exactly as the client sent them.
        forwarded = dict(msg)
        forwarded["params"] = {**params, "arguments": verdict.arguments}
        return Intercepted(forward=forwarded)

    async def _on_task_request(
        self, msg: JSON, method: str, params: JSON, meta: RequestMeta
    ) -> Intercepted:
        started = time.perf_counter()
        task_id = str(params.get("taskId", ""))
        assert self.tasks is not None
        record = self.tasks.get(task_id)
        target = record.tool if record else f"task:{task_id}"
        scan = params.get("inputResponses") if method == "tasks/update" else None
        verdict = self.sentinel.check_method(self.agent, method, target, scan=scan)
        if verdict.allowed and self.sentinel.config.tasks.bind_to_agent:
            if record is None or record.agent_id != verdict.agent_id:
                # Same answer for "unknown" and "someone else's": don't leak which ids exist.
                verdict = verdict.model_copy(
                    update={
                        "decision": AuditDecision.BLOCKED_POLICY,
                        "reason": f"task '{task_id}' was not created by agent "
                        f"'{verdict.agent_id}' through this gateway (tasks.bind_to_agent)",
                    }
                )
                await self._record(verdict, started, msg["id"], meta)
                return Intercepted(
                    respond=_error(msg["id"], -32602, f"Unknown or expired taskId '{task_id}'")
                )
        if method not in ("tasks/get", "tasks/result"):  # those only fetch an outcome
            verdict = await self._begin(verdict, msg["id"], meta)
        if not verdict.allowed:
            return await self._refuse(msg, verdict, meta, started)
        forwarded = msg
        if scan is not None:
            forwarded = {
                **msg,
                "params": {**params, "inputResponses": verdict.arguments.get("input", scan)},
            }
        self._calls[_key(msg["id"])] = _PendingCall(
            verdict, started, meta, kind="task", task_id=task_id
        )
        return Intercepted(forward=forwarded)

    async def _on_skill_read(
        self, msg: JSON, method: str, path: str, meta: RequestMeta
    ) -> Intercepted:
        started = time.perf_counter()
        verdict = self.sentinel.check_method(
            self.agent, method, f"skill:{path}" if path else "skill:", skill=path
        )
        if method != "resources/directory/read":  # a listing: not audited
            verdict = await self._begin(verdict, msg["id"], meta)
        if not verdict.allowed:
            return await self._refuse(msg, verdict, meta, started)
        self._calls[_key(msg["id"])] = _PendingCall(
            verdict,
            started,
            meta,
            kind="resource" if method == "resources/directory/read" else "skill_content",
        )
        return Intercepted(forward=msg)

    async def _refuse(
        self, msg: JSON, verdict: CallVerdict, meta: RequestMeta, started: float
    ) -> Intercepted:
        await self._record(verdict, started, msg["id"], meta)
        logger.info("blocked %s for %s: %s", verdict.method, verdict.agent_id, verdict.reason)
        text = (
            f"{BLOCK_PREFIX} {verdict.method} blocked ({verdict.decision.value}): {verdict.reason}"
        )
        return Intercepted(respond=_error(msg["id"], POLICY_DENIED, text))

    async def _begin(self, verdict: CallVerdict, request_id: Any, meta: RequestMeta) -> CallVerdict:
        """Refuses the call when ``audit.strict`` is on and it cannot be recorded."""
        return await self.sentinel.begin(
            verdict,
            transport=self.transport,
            request_id=request_id,
            session_id=self.session_id,
            meta=meta,
            context=self.context or CallContext(),
        )

    async def _record(
        self, verdict: CallVerdict, started: float, request_id: Any, meta: RequestMeta, **kw: Any
    ) -> None:
        await self.sentinel.record(
            verdict,
            latency_ms=(time.perf_counter() - started) * 1000,
            transport=self.transport,
            request_id=request_id,
            session_id=self.session_id,
            meta=meta,
            context=self.context or CallContext(),
            **kw,
        )

    # ---------------------------------------------------------- server side

    async def on_server_message(self, msg: Any) -> Any:
        if not isinstance(msg, dict):
            return msg
        if "result" in msg or "error" in msg:
            return await self._on_response(msg)
        if "method" in msg:
            if msg.get("method") == "notifications/tasks" and isinstance(msg.get("params"), dict):
                return {**msg, "params": (await self._filter_task(msg["params"]))[0]}
        return msg  # other notifications and server->client requests

    async def _on_response(self, msg: JSON) -> JSON:
        # Exactly one of result and error, and no method: a client that is less strict
        # than the proxy must not find something in the message the proxy did not check.
        failed = msg.get("error") is not None
        drop = {"method", "params", "result" if failed else "error"}
        msg = {k: v for k, v in msg.items() if k not in drop}
        key = _key(msg.get("id"))
        if failed:
            for known in (self._lists, self._skill_lists, self._forwarded):
                known.discard(key)
            self._entry_lists.pop(key, None)
            return await self._finish_error(msg, self._calls.pop(key, None))
        if key in self._forwarded:
            self._forwarded.discard(key)
            return msg
        if key in self._lists:
            self._lists.discard(key)
            return await self._filter_tool_list(msg)
        if key in self._entry_lists:
            return await self._filter_entries(msg, self._entry_lists.pop(key))
        if key in self._skill_lists:
            self._skill_lists.discard(key)
            return self._filter_skill_list(msg)
        pending = self._calls.pop(key, None)
        if pending is None:
            return await self._finish_unmatched(msg)
        if pending.kind == "task":
            return await self._finish_task_request(msg, pending)
        if pending.kind == "skill_content":
            return await self._finish_skill_read(msg, pending)
        if pending.kind in ("resource", "prompt"):
            return await self._finish_content(msg, pending)
        return await self._finish_call(msg, pending)

    def _unmatched_verdict(self) -> CallVerdict:
        return CallVerdict(
            agent_id=self.agent,
            tool="unmatched response",
            method="response",
            arguments={},
            decision=AuditDecision.ALLOWED,
            reason="response to no request this gateway saw",
        )

    async def _finish_error(self, msg: JSON, pending: _PendingCall | None) -> JSON:
        """Redact and scan a JSON-RPC error; audit it if it answers a call or was withheld."""
        agent = pending.verdict.agent_id if pending else self.agent
        check = await self.sentinel.check_result_async(msg["error"], agent_id=agent)
        error = check.payload
        if check.blocked:
            code = error.get("code") if isinstance(error, dict) else None
            text = f"{BLOCK_PREFIX} Error message withheld: {check.reason}"
            error = {"code": code if isinstance(code, int) else -32603, "message": text}
        msg = {**msg, "error": error}
        if (
            check.blocked
            or check.shadow_reason is not None
            or (pending is not None and pending.kind in ("tool", "task"))
        ):
            shown = error if isinstance(error, dict) else {"message": error}
            await self._record(
                pending.verdict if pending else self._unmatched_verdict(),
                pending.started if pending else time.perf_counter(),
                msg.get("id"),
                pending.meta if pending else RequestMeta(),
                decision=AuditDecision.BLOCKED_INJECTION if check.blocked else AuditDecision.ERROR,
                reason=check.reason
                if check.blocked
                else f"upstream error {shown.get('code')}: {shown.get('message')}",
                result_check=check,
                is_error=True,
            )
        return msg

    async def _finish_unmatched(self, msg: JSON) -> JSON:
        """A reply to no known request, e.g. one redelivered on a new stream."""
        msg = self._filter_skill_list(await self._filter_tool_list(msg))
        for method in _ENTRY_LISTS:
            msg = await self._filter_entries(msg, method)
        check = await self.sentinel.check_result_async(msg.get("result"), agent_id=self.agent)
        if check.blocked or check.shadow_reason is not None:
            await self._record(
                self._unmatched_verdict(),
                time.perf_counter(),
                msg.get("id"),
                RequestMeta(),
                decision=AuditDecision.BLOCKED_INJECTION if check.blocked else None,
                reason=check.reason,
                result_check=check,
            )
        if check.blocked:
            text = f"{BLOCK_PREFIX} Output withheld: {check.reason}"
            result = msg.get("result")
            modern = isinstance(result, dict) and "resultType" in result
            return {**msg, "result": tool_error_result(text, modern=modern)}
        return {**msg, "result": check.payload}

    async def _filter_tool_list(self, msg: JSON) -> JSON:
        result = msg.get("result")
        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            return msg
        tools = [tool for tool in result["tools"] if isinstance(tool, dict)]
        await self.sentinel.register_tools_async(tools)
        visible = self.sentinel.visible_tools(self.agent, tools)
        for tool in tools:
            name = str(tool.get("name", ""))
            if self.sentinel.policy.is_tool_visible(self.agent, name):
                for problem in self.sentinel.definition_problems(name):
                    await self._report(problem, "tools/list", name, tool)
        hidden = len(tools) - len(visible)
        if hidden:
            logger.info("hid %d tool(s) from agent %s", hidden, self.agent)
        return {**msg, "result": {**result, "tools": visible}}

    async def _filter_entries(self, msg: JSON, method: str) -> JSON:
        """Scan a list of resources, resource templates or prompts; hide what is blocked."""
        result = msg.get("result")
        key = _ENTRY_LISTS[method]
        if not isinstance(result, dict) or not isinstance(result.get(key), list):
            return msg
        shadow = self.sentinel.policy.enforcement_mode(self.agent) == "shadow"
        kept = []
        for entry in result[key]:
            check = await self.sentinel.check_definition_async({"entry": entry})
            if check is not None:
                problem = suspicious_definition(check)
                name = entry.get("name") if isinstance(entry, dict) else None
                await self._report(problem, method, str(name), {"entry": entry})
                if problem.block and not shadow:
                    continue
            kept.append(entry)
        return {**msg, "result": {**result, key: kept}}

    async def _report(
        self, problem: DefinitionProblem, method: str, name: str, entry: JSON
    ) -> None:
        """Log and audit a suspicious or changed list entry, once."""
        digest = definition_digest(entry)
        if not self.sentinel.first_report(self.agent, method, name, digest, problem.reason):
            return
        shadow = problem.block and self.sentinel.policy.enforcement_mode(self.agent) == "shadow"
        logger.warning(
            "%s %s for %s: %s",
            "hid" if problem.block and not shadow else "suspicious",
            name,
            self.agent,
            problem.reason,
        )
        decision = problem.decision if problem.block else AuditDecision.ALLOWED
        if shadow:
            decision = AuditDecision.SHADOW_BLOCKED
        verdict = CallVerdict(
            agent_id=self.agent,
            tool=self.sentinel.scanner.redact_text(name)[0],
            method=method,
            decision=decision,
            reason=problem.reason,
            arguments={},
            shadow_decision=problem.decision if shadow else None,
        )
        await self._record(
            verdict,
            time.perf_counter(),
            None,
            RequestMeta(),
            decision=decision,
            result_check=problem.check,
        )

    def _filter_skill_list(self, msg: JSON) -> JSON:
        result = msg.get("result")
        if not isinstance(result, dict) or not isinstance(result.get("skills"), list):
            return msg
        skills = result["skills"]
        visible = self.sentinel.visible_skills(self.agent, skills)
        if len(visible) != len(skills):
            logger.info("hid %d skill(s) from agent %s", len(skills) - len(visible), self.agent)
        redacted = self.sentinel.scanner.redact({**result, "skills": visible}, direction="output")
        return {**msg, "result": redacted.payload}

    async def _filter_task(self, task: JSON) -> tuple[JSON, ResultCheck]:
        """Redact and injection-check a Task object (``tasks/get`` result or notification)."""
        check = await self.sentinel.check_result_async(task, agent_id=self.agent)
        payload = check.payload if isinstance(check.payload, dict) else task
        if check.blocked:
            text = f"{BLOCK_PREFIX} Task output withheld: {check.reason}"
            payload = {**payload, "statusMessage": text}
            if "result" in payload:
                payload["result"] = tool_error_result(text, modern=True)
            if "inputRequests" in payload:
                # An injected elicitation must not reach the user either.
                payload = {k: v for k, v in payload.items() if k != "inputRequests"}
                payload["status"] = "failed"
                payload["error"] = {"code": POLICY_DENIED, "message": text}
        return payload, check

    async def _finish_call(self, msg: JSON, pending: _PendingCall) -> JSON:
        verdict = pending.verdict
        result = msg.get("result")
        if isinstance(result, dict) and result.get("resultType") == "task":
            return await self._task_created(msg, result, pending)
        if isinstance(result, dict) and isinstance(result.get("task"), dict):
            # 2025-11-25 CreateTaskResult: the handle is nested under "task".
            nested = result["task"]
            if isinstance(nested.get("taskId"), str):
                assert self.tasks is not None
                self.tasks.add(nested["taskId"], verdict.agent_id, verdict.tool, nested.get("ttl"))
        check = await self.sentinel.check_result_async(result, agent_id=verdict.agent_id)
        if check.blocked:
            await self._record(
                verdict,
                pending.started,
                msg["id"],
                pending.meta,
                decision=AuditDecision.BLOCKED_INJECTION,
                reason=check.reason,
                result_check=check,
            )
            text = f"{BLOCK_PREFIX} Tool output withheld: {check.reason}"
            modern = pending.meta.is_stateless or (
                isinstance(result, dict) and "resultType" in result
            )
            return {**msg, "result": tool_error_result(text, modern=modern)}
        is_error = isinstance(result, dict) and bool(result.get("isError"))
        await self._record(
            verdict,
            pending.started,
            msg["id"],
            pending.meta,
            result=check.payload,
            result_check=check,
            is_error=is_error,
        )
        return {**msg, "result": check.payload}

    async def _task_created(self, msg: JSON, handle: JSON, pending: _PendingCall) -> JSON:
        """``tools/call`` answered with ``resultType: "task"`` (tasks extension)."""
        verdict = pending.verdict
        task_id = handle.get("taskId")
        payload, check = await self._filter_task(handle)
        if isinstance(task_id, str):
            assert self.tasks is not None
            self.tasks.add(task_id, verdict.agent_id, verdict.tool, handle.get("ttlMs"))
        await self._record(
            verdict,
            pending.started,
            msg["id"],
            pending.meta,
            reason=f"{verdict.reason}; task {task_id} created ({handle.get('status')})",
            result=payload,
            result_check=check,
        )
        return {**msg, "result": payload}

    async def _finish_task_request(self, msg: JSON, pending: _PendingCall) -> JSON:
        verdict = pending.verdict
        method = verdict.method
        result = msg.get("result")
        if method == "tasks/result" or not isinstance(result, dict):
            # The original tool's result, delivered late: same checks as a tool result.
            return await self._finish_call(msg, pending)
        if method != "tasks/get":
            await self._record(verdict, pending.started, msg["id"], pending.meta)
            return msg
        payload, check = await self._filter_task(result)
        status = payload.get("status")
        if check.blocked:
            await self._record(
                verdict,
                pending.started,
                msg["id"],
                pending.meta,
                decision=AuditDecision.BLOCKED_INJECTION,
                reason=check.reason,
                result_check=check,
            )
        elif (
            status in _TERMINAL_TASK_STATES
            or check.findings
            or verdict.shadow_decision is not None
            or check.shadow_reason is not None
        ):
            # Polls of a running task are not audited one by one; the final
            # state (and anything the scanner changed) is.
            inner = payload.get("result")
            is_error = status == "failed" or (
                isinstance(inner, dict) and bool(inner.get("isError"))
            )
            await self._record(
                verdict,
                pending.started,
                msg["id"],
                pending.meta,
                reason=f"task {pending.task_id} {status}",
                result=payload,
                result_check=check,
                is_error=is_error,
            )
        return {**msg, "result": payload}

    async def _finish_content(self, msg: JSON, pending: _PendingCall) -> JSON:
        """The answer to resources/read, resources/directory/read or prompts/get."""
        verdict = pending.verdict
        kind: Literal["resource", "prompt"] = "prompt" if pending.kind == "prompt" else "resource"
        check = await self.sentinel.check_result_async(
            msg.get("result"), agent_id=verdict.agent_id, kind=kind
        )
        # Ordinary reads are not audited; a suspicious one is, whatever is done about it.
        if check.blocked or self.sentinel.scanner.is_injection(check.injection_score):
            await self._record(
                verdict,
                pending.started,
                msg["id"],
                pending.meta,
                decision=AuditDecision.BLOCKED_INJECTION if check.blocked else None,
                reason=check.reason,
                result_check=check,
            )
        if check.blocked:
            text = f"{BLOCK_PREFIX} {kind.capitalize()} withheld: {check.reason}"
            return _error(msg["id"], POLICY_DENIED, text)
        return {**msg, "result": check.payload}

    async def _finish_skill_read(self, msg: JSON, pending: _PendingCall) -> JSON:
        verdict = pending.verdict
        check = await self.sentinel.check_result_async(msg.get("result"), agent_id=verdict.agent_id)
        if check.blocked:
            await self._record(
                verdict,
                pending.started,
                msg["id"],
                pending.meta,
                decision=AuditDecision.BLOCKED_INJECTION,
                reason=check.reason,
                result_check=check,
            )
            text = f"{BLOCK_PREFIX} Skill content withheld: {check.reason}"
            return _error(msg["id"], POLICY_DENIED, text)
        await self._record(verdict, pending.started, msg["id"], pending.meta, result_check=check)
        return {**msg, "result": check.payload}


def _error(msg_id: Any, code: int, message: str) -> JSON:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


# =========================================================================
# stdio
# =========================================================================


class StdioProxy:
    """Spawn an MCP server as a subprocess and proxy newline-delimited JSON-RPC."""

    def __init__(
        self,
        sentinel: Sentinel,
        command: list[str],
        *,
        agent_id: str | None = None,
        env: Mapping[str, str] | None = None,
        cwd: str | None = None,
    ) -> None:
        if not command:
            raise ValueError("upstream command is empty")
        self.sentinel = sentinel
        self.command = command
        self.env = {**os.environ, **(env or {})}
        self.cwd = cwd
        self.interceptor = MessageInterceptor(sentinel, agent_id=agent_id, transport="stdio")
        self._write_lock = asyncio.Lock()
        self.process: asyncio.subprocess.Process | None = None

    async def run(
        self,
        client_reader: asyncio.StreamReader | None = None,
        client_write: Callable[[bytes], Awaitable[None]] | None = None,
    ) -> int:
        """Run until the client closes stdin or the upstream exits. Returns the exit code."""
        reader = client_reader or await _stdin_reader()
        write = client_write or _stdout_writer()
        self.process = await asyncio.create_subprocess_exec(
            *self.command,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=None,  # inherit: server logs go to our stderr
            env=self.env,
            cwd=self.cwd,
            limit=2**24,
        )
        proc = self.process
        assert proc.stdin is not None and proc.stdout is not None
        upstream_in = proc.stdin
        upstream_out = proc.stdout
        tasks: set[asyncio.Task[None]] = set()

        async def to_client(msg: Any) -> None:
            data = (json.dumps(msg, ensure_ascii=False, separators=(",", ":")) + "\n").encode()
            async with self._write_lock:
                await write(data)

        async def to_upstream(msg: Any) -> None:
            # ASCII only: no line separator a server might split on survives unescaped.
            upstream_in.write((json.dumps(msg, separators=(",", ":")) + "\n").encode())
            await upstream_in.drain()

        async def handle_client(msg: Any) -> None:
            for item in msg if isinstance(msg, list) else [msg]:
                try:
                    outcome = await self.interceptor.on_client_message(item)
                except Exception as exc:  # never let one bad call kill the proxy
                    logger.exception("error while checking client message")
                    if isinstance(item, dict) and "id" in item:
                        await to_client(_internal_error(item["id"], exc))
                    continue
                if outcome.respond is not None:
                    await to_client(outcome.respond)
                if outcome.forward is not None:
                    await to_upstream(outcome.forward)

        async def pump_client() -> None:
            while True:
                line = await reader.readline()
                if not line:
                    break
                if not line.strip():
                    continue
                try:
                    msg = json.loads(line)
                except (ValueError, RecursionError):
                    # Never forwarded: the server may read it differently than we do.
                    logger.warning("refusing a line from the client that is not JSON")
                    await to_client(_error(None, PARSE_ERROR, "Parse error"))
                    continue
                is_call = isinstance(msg, dict) and msg.get("method") == "tools/call"
                if is_call:
                    # Run concurrently: an approval prompt must not stall pings etc.
                    task = asyncio.create_task(handle_client(msg))
                    tasks.add(task)
                    task.add_done_callback(tasks.discard)
                else:
                    await handle_client(msg)
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            upstream_in.close()

        async def pump_server() -> None:
            while True:
                line = await upstream_out.readline()
                if not line:
                    break
                if not line.strip():
                    continue
                try:
                    msg = json.loads(line)
                except (ValueError, RecursionError):
                    logger.warning("dropping non-JSON line from upstream stdout")
                    continue
                if isinstance(msg, list):
                    out = [await self.interceptor.on_server_message(m) for m in msg]
                    await to_client(out)
                else:
                    await to_client(await self.interceptor.on_server_message(msg))

        client_task = asyncio.create_task(pump_client())
        server_task = asyncio.create_task(pump_server())
        done, _ = await asyncio.wait(
            {client_task, server_task}, return_when=asyncio.FIRST_COMPLETED
        )
        if client_task in done:
            # Client hung up: give the server a moment to flush and exit.
            try:
                await asyncio.wait_for(server_task, timeout=5)
            except asyncio.TimeoutError:
                server_task.cancel()
        else:
            client_task.cancel()
        try:
            code = await asyncio.wait_for(proc.wait(), timeout=5)
        except asyncio.TimeoutError:
            proc.terminate()
            code = await proc.wait()
        for t in (client_task, server_task):
            if not t.done():
                t.cancel()
        return code


def _internal_error(msg_id: Any, exc: BaseException) -> JSON:
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32603, "message": f"{BLOCK_PREFIX} internal error: {exc}"},
    }


async def _stdin_reader() -> asyncio.StreamReader:
    loop = asyncio.get_running_loop()
    reader = asyncio.StreamReader(limit=2**24)
    protocol = asyncio.StreamReaderProtocol(reader)
    await loop.connect_read_pipe(lambda: protocol, sys.stdin)
    return reader


def _stdout_writer() -> Callable[[bytes], Awaitable[None]]:
    out = sys.stdout.buffer

    async def write(data: bytes) -> None:
        out.write(data)
        out.flush()

    return write


# =========================================================================
# HTTP: Streamable HTTP + legacy SSE
# =========================================================================

_HOP_BY_HOP = {
    "host",
    "content-length",
    "connection",
    "keep-alive",
    "transfer-encoding",
    "upgrade",
    "accept-encoding",
    "x-sentinel-token",
    "x-sentinel-agent",
}


def _parse_sse(buffer: str) -> tuple[list[tuple[str, str]], str]:
    """Split complete SSE events off ``buffer``. Returns ``([(event, data)], rest)``."""
    events: list[tuple[str, str]] = []
    # A lone CR also ends a line. One at the very end may be half of a CRLF: keep it.
    held = "\r" if buffer.endswith("\r") and not buffer.endswith(("\r\r", "\n\r")) else ""
    buffer = buffer[: len(buffer) - len(held)].replace("\r\n", "\n").replace("\r", "\n")
    while "\n\n" in buffer:
        raw, buffer = buffer.split("\n\n", 1)
        event, data_lines = "message", []
        for line in raw.split("\n"):
            if line.startswith(":"):
                continue
            name, _, value = line.partition(":")
            value = value[1:] if value.startswith(" ") else value
            if name == "event":
                event = value
            elif name == "data":
                data_lines.append(value)
        if data_lines or event != "message":
            events.append((event, "\n".join(data_lines)))
    return events, buffer + held


def _sse(event: str, data: str) -> bytes:
    lines = "".join(f"data: {line}\n" for line in data.split("\n"))
    return f"event: {event}\n{lines}\n".encode()


class HttpProxy:
    """A FastAPI app that fronts an HTTP MCP server.

    * **Streamable HTTP** (MCP 2025-03-26+): ``POST/GET/DELETE {path}`` are
      forwarded to ``upstream_url``; JSON and ``text/event-stream`` responses
      are both inspected.
    * **Legacy HTTP+SSE** (MCP 2024-11-05): ``GET /sse`` opens the upstream
      stream and rewrites its ``endpoint`` event so the client posts to
      ``/messages`` on the proxy instead.

    Agent identity comes from the ``X-Sentinel-Agent`` header. If any agent in
    the config defines ``token_env``, callers must also prove their identity
    with ``X-Sentinel-Token``; the header alone is then never trusted.

    Options for hosts:

    * ``agent_resolver(headers) -> agent | None`` replaces that lookup, e.g.
      to read the role from a claim of the caller's OAuth bearer token. None
      means ``default_agent``; raising :class:`PermissionError` answers 401.
      It may be async.
    * ``context_resolver(headers, body) -> CallContext`` is called once per
      request (``body`` is the parsed JSON-RPC message, or None on GET) and
      its result goes on every audit row the request writes: tenant, labels,
      session. Raising :class:`PermissionError` answers 401. It may be async.
    * The approval API (``/approvals``) is mounted only when it is protected:
      pass ``approval_token`` or ``approval_dependencies``, or
      ``allow_unauthenticated_approvals=True`` to mount it open on purpose.
      With ``hitl.mode`` ``webhook`` or ``api`` (calls wait for that API) and
      none of these, :meth:`build_app` raises instead of serving it open.
    * ``transport`` is the ``httpx`` transport used to reach the upstream.
      Pass ``httpx.ASGITransport(app=upstream_app)`` to run the proxy in front
      of an in-process ASGI app, for tests or a single-process deployment
      (``upstream_url`` is then any URL on that app, e.g.
      ``http://upstream/mcp``).
    """

    def __init__(
        self,
        sentinel: Sentinel,
        upstream_url: str,
        *,
        path: str = "/mcp",
        default_agent: str | None = None,
        headers: Mapping[str, str] | None = None,
        approval_token: str | None = None,
        timeout: float = 300.0,
        transport: Any = None,
        agent_resolver: AgentResolver | None = None,
        context_resolver: ContextResolver | None = None,
        approval_dependencies: Sequence[Any] = (),
        allow_unauthenticated_approvals: bool = False,
    ) -> None:
        self.sentinel = sentinel
        self.upstream_url = upstream_url
        self.path = path
        self.default_agent = default_agent
        self.headers = dict(headers or {})
        self.approval_token = approval_token
        self.timeout = timeout
        self._transport = transport  # httpx transport for the upstream (see class docs)
        self.agent_resolver = agent_resolver
        self.context_resolver = context_resolver
        self.approval_dependencies = list(approval_dependencies)
        self.allow_unauthenticated_approvals = allow_unauthenticated_approvals
        self._sse_sessions: dict[str, _SseSession] = {}
        self._tokens = {
            os.environ[a.token_env]: name
            for name, a in sentinel.config.agents.items()
            if a.token_env and os.environ.get(a.token_env)
        }
        self._auth_required = any(a.token_env for a in sentinel.config.agents.values())

    # ----------------------------------------------------------- identity

    def identify(self, headers: Mapping[str, str]) -> str | None:
        """Resolve the calling agent. Raises ``PermissionError`` on a bad token."""
        if self._auth_required:
            import hmac

            token = headers.get("x-sentinel-token")
            if token:
                for known, name in self._tokens.items():
                    if hmac.compare_digest(token, known):
                        return name
                raise PermissionError("invalid X-Sentinel-Token")
            # No token: fall back to the default (usually least-privileged) agent.
            return self.default_agent
        return headers.get("x-sentinel-agent") or self.default_agent

    async def resolve_agent(self, headers: Mapping[str, str]) -> str | None:
        """``agent_resolver`` if set, else :meth:`identify`. Raises ``PermissionError``."""
        if self.agent_resolver is None:
            return self.identify(headers)
        agent = self.agent_resolver(headers)
        if inspect.isawaitable(agent):
            agent = await agent
        return agent or self.default_agent

    async def resolve_context(self, headers: Mapping[str, str], body: Any) -> CallContext | None:
        """The request's :class:`CallContext` from ``context_resolver``, or None."""
        if self.context_resolver is None:
            return None
        ctx = self.context_resolver(headers, body)
        if inspect.isawaitable(ctx):
            ctx = await ctx
        return ctx

    def include_approvals(self, app: Any) -> bool:
        """Mount ``/approvals`` on ``app`` if it can be protected. Returns whether it was."""
        from .hitl import create_approval_router

        protected = bool(self.approval_token or self.approval_dependencies)
        if not protected and not self.allow_unauthenticated_approvals:
            if self.sentinel.config.hitl.enabled and self.sentinel.config.hitl.mode in (
                "webhook",
                "api",
            ):
                raise ValueError(
                    f"hitl.mode is {self.sentinel.config.hitl.mode!r}, so calls wait for the "
                    "approval API, but it has no auth: pass approval_token= or "
                    "approval_dependencies=, or allow_unauthenticated_approvals=True"
                )
            logger.info("approval API not mounted: no approval_token or approval_dependencies")
            return False
        app.include_router(
            create_approval_router(
                self.sentinel.broker,
                self.approval_token,
                dependencies=self.approval_dependencies,
                allow_unauthenticated=self.allow_unauthenticated_approvals,
            )
        )
        return True

    def _client(self) -> Any:
        import httpx

        return httpx.AsyncClient(timeout=self.timeout, transport=self._transport)

    def _forward_headers(self, incoming: Mapping[str, str]) -> dict[str, str]:
        # A configured header replaces the client's, whatever its case: sending both
        # would hand the client's credentials to the upstream.
        skip = _HOP_BY_HOP | {k.lower() for k in self.headers}
        out = {k: v for k, v in incoming.items() if k.lower() not in skip}
        out.update(self.headers)
        return out

    # ---------------------------------------------------------------- app

    def build_app(self, *, approvals: bool = True) -> "FastAPI":
        """The proxy as a FastAPI app. ``approvals=False`` never mounts ``/approvals``."""
        try:
            from fastapi import FastAPI, Request, Response
            from fastapi.responses import JSONResponse, StreamingResponse
        except ImportError as exc:  # pragma: no cover
            raise ImportError(
                "run: pip install 'mcp-rbac-gateway[server]' to use the HTTP proxy"
            ) from exc

        app = FastAPI(title="mcp-rbac-gateway", version=_version())
        if approvals:
            self.include_approvals(app)
        proxy = self

        @app.get("/healthz")
        async def healthz() -> dict[str, str]:
            return {"status": "ok"}

        @app.post(self.path)
        async def post_mcp(request: Request) -> Response:
            try:
                agent = await proxy.resolve_agent(request.headers)
            except PermissionError as exc:
                return JSONResponse({"error": str(exc)}, status_code=401)
            body = await request.body()
            try:
                payload = json.loads(body)
            except (ValueError, RecursionError):
                return JSONResponse(
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": "Parse error"},
                    },
                    status_code=400,
                )
            try:
                context = await proxy.resolve_context(request.headers, payload)
            except PermissionError as exc:
                return JSONResponse({"error": str(exc)}, status_code=401)
            session = request.headers.get("mcp-session-id")
            interceptor = MessageInterceptor(
                proxy.sentinel,
                agent_id=agent,
                transport="http",
                session_id=session,
                context=context,
            )
            items = payload if isinstance(payload, list) else [payload]
            forward: list[Any] = []
            local: list[JSON] = []
            for item in items:
                outcome = await interceptor.on_client_message(item)
                if outcome.respond is not None:
                    local.append(outcome.respond)
                if outcome.forward is not None:
                    forward.append(outcome.forward)

            if not forward:
                # Every request was answered by the gateway itself.
                if isinstance(payload, list):
                    return JSONResponse(local)
                return JSONResponse(local[0], status_code=_status(local[0]))

            upstream_body = forward if isinstance(payload, list) else forward[0]
            client = proxy._client()
            upstream_req = client.build_request(
                "POST",
                proxy.upstream_url,
                content=json.dumps(upstream_body).encode(),
                headers={
                    **proxy._forward_headers(request.headers),
                    "content-type": "application/json",
                },
            )
            upstream = await client.send(upstream_req, stream=True)
            passthrough = {
                k: v
                for k, v in upstream.headers.items()
                if k.lower() in {"mcp-session-id", "mcp-protocol-version"}
            }
            ctype = upstream.headers.get("content-type", "").lower()

            if ctype.startswith("text/event-stream"):

                async def stream() -> AsyncIterator[bytes]:
                    try:
                        for msg in local:
                            yield _sse("message", json.dumps(msg))
                        async for chunk in _filter_sse(upstream, interceptor):
                            yield chunk
                    finally:
                        await upstream.aclose()
                        await client.aclose()

                return StreamingResponse(
                    stream(),
                    status_code=upstream.status_code,
                    media_type="text/event-stream",
                    headers=passthrough,
                )

            raw = await upstream.aread()
            await upstream.aclose()
            await client.aclose()
            if not raw or not ctype.startswith("application/json"):
                if local:
                    return JSONResponse(
                        local if isinstance(payload, list) else local[0], headers=passthrough
                    )
                return Response(
                    raw,
                    status_code=upstream.status_code,
                    headers=passthrough,
                    media_type=ctype or None,
                )
            data = json.loads(raw)
            if isinstance(data, list):
                filtered: Any = [await interceptor.on_server_message(m) for m in data] + local
            else:
                filtered = await interceptor.on_server_message(data)
                if local:
                    filtered = [filtered, *local]
            return JSONResponse(filtered, status_code=upstream.status_code, headers=passthrough)

        @app.get(self.path)
        async def get_mcp(request: Request) -> Response:
            # Server-initiated stream: no tool calls originate here, but
            # responses may still arrive on it, so it is scanned too.
            try:
                agent = await proxy.resolve_agent(request.headers)
            except PermissionError as exc:
                return JSONResponse({"error": str(exc)}, status_code=401)
            try:
                context = await proxy.resolve_context(request.headers, None)
            except PermissionError as exc:
                return JSONResponse({"error": str(exc)}, status_code=401)
            interceptor = MessageInterceptor(
                proxy.sentinel, agent_id=agent, transport="http", context=context
            )
            client = proxy._client()
            req = client.build_request(
                "GET", proxy.upstream_url, headers=proxy._forward_headers(request.headers)
            )
            upstream = await client.send(req, stream=True)
            if not upstream.headers.get("content-type", "").lower().startswith("text/event-stream"):
                raw = await upstream.aread()
                await upstream.aclose()
                await client.aclose()
                return Response(raw, status_code=upstream.status_code)

            async def stream() -> AsyncIterator[bytes]:
                try:
                    async for chunk in _filter_sse(upstream, interceptor):
                        yield chunk
                finally:
                    await upstream.aclose()
                    await client.aclose()

            return StreamingResponse(stream(), media_type="text/event-stream")

        @app.delete(self.path)
        async def delete_mcp(request: Request) -> Response:
            async with proxy._client() as client:
                upstream = await client.delete(
                    proxy.upstream_url, headers=proxy._forward_headers(request.headers)
                )
            return Response(upstream.content, status_code=upstream.status_code)

        # ------------------------------------------------ legacy HTTP+SSE

        @app.get("/sse")
        async def legacy_sse(request: Request) -> Response:
            try:
                agent = await proxy.resolve_agent(request.headers)
            except PermissionError as exc:
                return JSONResponse({"error": str(exc)}, status_code=401)
            try:
                context = await proxy.resolve_context(request.headers, None)
            except PermissionError as exc:
                return JSONResponse({"error": str(exc)}, status_code=401)
            session = _SseSession(
                MessageInterceptor(proxy.sentinel, agent_id=agent, transport="sse", context=context)
            )
            client = proxy._client()
            req = client.build_request(
                "GET", proxy.upstream_url, headers=proxy._forward_headers(request.headers)
            )
            upstream = await client.send(req, stream=True)

            async def stream() -> AsyncIterator[bytes]:
                buffer = ""
                try:
                    async for text in upstream.aiter_text():
                        buffer += text
                        events, buffer = _parse_sse(buffer)
                        for event, data in events:
                            if event == "endpoint":
                                session.upstream_endpoint = urljoin(proxy.upstream_url, data)
                                session.interceptor.session_id = session.id
                                proxy._sse_sessions[session.id] = session
                                yield _sse("endpoint", f"/messages?session_id={session.id}")
                                continue
                            yield await _filter_event(event, data, session.interceptor)
                finally:
                    proxy._sse_sessions.pop(session.id, None)
                    await upstream.aclose()
                    await client.aclose()

            async def merged() -> AsyncIterator[bytes]:
                # Interleave upstream events with responses the gateway generates itself.
                queue: asyncio.Queue[bytes | None] = asyncio.Queue()

                async def pump() -> None:
                    try:
                        async for chunk in stream():
                            await queue.put(chunk)
                    finally:
                        await queue.put(None)

                session.push = lambda msg: queue.put_nowait(_sse("message", json.dumps(msg)))
                task = asyncio.create_task(pump())
                try:
                    while True:
                        chunk = await queue.get()
                        if chunk is None:
                            break
                        yield chunk
                finally:
                    task.cancel()

            return StreamingResponse(merged(), media_type="text/event-stream")

        @app.post("/messages")
        async def legacy_messages(request: Request, session_id: str) -> Response:
            session = proxy._sse_sessions.get(session_id)
            if session is None or session.upstream_endpoint is None:
                return JSONResponse({"error": "unknown session"}, status_code=404)
            try:
                payload = json.loads(await request.body())
            except (ValueError, RecursionError):
                return JSONResponse(_error(None, PARSE_ERROR, "Parse error"), status_code=400)
            # Knowing the session id is not proof of identity: check the caller again.
            try:
                agent = await proxy.resolve_agent(request.headers)
                context = await proxy.resolve_context(request.headers, payload)
            except PermissionError as exc:
                return JSONResponse({"error": str(exc)}, status_code=401)
            opened = session.interceptor
            verified = proxy._auth_required or proxy.agent_resolver is not None
            tenant = opened.context.tenant_id if opened.context else None
            if (verified and agent != opened.agent_id) or (
                tenant is not None and (context is None or context.tenant_id != tenant)
            ):
                return JSONResponse(
                    {"error": "this session was opened by another caller"}, status_code=403
                )
            forward: list[Any] = []
            for item in payload if isinstance(payload, list) else [payload]:
                outcome = await opened.on_client_message(item)
                if outcome.respond is not None and session.push is not None:
                    session.push(outcome.respond)
                if outcome.forward is not None:
                    forward.append(outcome.forward)
            if forward:
                async with proxy._client() as client:
                    upstream = await client.post(
                        session.upstream_endpoint,
                        json=forward if isinstance(payload, list) else forward[0],
                        headers=proxy._forward_headers(
                            {
                                k: v
                                for k, v in request.headers.items()
                                if k.lower() != "content-type"
                            }
                        ),
                    )
                return Response(upstream.content, status_code=upstream.status_code)
            return Response("Accepted", status_code=202)

        return app


class StatelessHttpProxy(HttpProxy):
    """Reverse proxy for the stateless Streamable HTTP transport (MCP 2026-07-28).

    Every ``POST {path}`` is one self-contained JSON-RPC message. There is no
    ``initialize`` handshake and no ``Mcp-Session-Id``: the protocol version,
    client info and trace context travel in each request's ``params._meta``.

    Before anything is forwarded the proxy checks the routing headers the
    spec requires (``MCP-Protocol-Version``, ``Mcp-Method`` and, where the
    method needs it, ``Mcp-Name``) against the body and answers ``400`` with
    JSON-RPC error ``-32020`` (HeaderMismatch) when they disagree. Policy is
    then decided on the body, so a load balancer that routes on headers and
    the gateway that enforces policy on the body can never be told different
    stories.

    ``GET`` and ``DELETE`` on the endpoint return ``405``, as the spec asks of
    servers that support only this revision. Use :class:`HttpProxy` (``serve``)
    for clients and servers on 2025-era protocol versions.
    """

    def __init__(
        self,
        sentinel: Sentinel,
        upstream_url: str,
        *,
        supported_versions: tuple[str, ...] = SUPPORTED_STATELESS_VERSIONS,
        **kwargs: Any,
    ) -> None:
        super().__init__(sentinel, upstream_url, **kwargs)
        self.supported_versions = supported_versions

    def check_headers(self, headers: Mapping[str, str], msg: JSON) -> JSON | None:
        """Validate routing headers against the body. Returns an error body or None."""
        msg_id = msg.get("id")
        method = str(msg.get("method"))
        raw_params = msg.get("params")
        params: JSON = raw_params if isinstance(raw_params, dict) else {}

        version = headers.get("mcp-protocol-version")
        if version not in self.supported_versions:
            what = f"'{version}'" if version else "missing"
            return _error_data(
                msg_id,
                UNSUPPORTED_PROTOCOL_VERSION,
                f"Unsupported protocol version: MCP-Protocol-Version header is {what}",
                {"supported": list(self.supported_versions), "requested": version},
            )
        meta = RequestMeta.from_params(params)
        if "id" in msg:
            if meta.protocol_version is None:
                return _error(
                    msg_id,
                    -32602,
                    "Invalid params: _meta['io.modelcontextprotocol/protocolVersion'] is required",
                )
            if meta.protocol_version != version:
                return _mismatch(msg_id, "MCP-Protocol-Version", version, meta.protocol_version)

        header_method = headers.get("mcp-method")
        if header_method is None:
            return _error(msg_id, HEADER_MISMATCH, "Header mismatch: Mcp-Method header is required")
        if header_method != method:
            return _mismatch(msg_id, "Mcp-Method", header_method, method)

        expected = expected_name(method, params)
        if method in NAME_SOURCES:
            header_name = headers.get("mcp-name")
            if header_name is None:
                return _error(
                    msg_id,
                    HEADER_MISMATCH,
                    f"Header mismatch: Mcp-Name header is required for {method}",
                )
            try:
                decoded = decode_header_value(header_name)
            except ValueError as exc:
                return _error(msg_id, HEADER_MISMATCH, f"Header mismatch: {exc}")
            if decoded != expected:
                return _mismatch(msg_id, "Mcp-Name", decoded, expected)
        return None

    def _stateless_headers(
        self, incoming: Mapping[str, str], original: JSON, forwarded: JSON
    ) -> dict[str, str]:
        out = {
            k: v
            for k, v in self._forward_headers(incoming).items()
            if k.lower() not in {"mcp-session-id", "last-event-id", "content-type"}
        }
        out["content-type"] = "application/json"
        if original.get("method") != "tools/call":
            return out
        params = forwarded.get("params") or {}
        before = (original.get("params") or {}).get("arguments")
        after = params.get("arguments")
        mapping = self.sentinel.tool_param_headers.get(str(params.get("name", "")))
        if not mapping or before == after or not isinstance(after, dict):
            return out
        # Redaction changed an argument the client mirrored into a header: keep
        # header and body consistent, or the server would reject the request.
        lowered = {k.lower(): k for k in out}
        for header, path in mapping.items():
            value = header_param_value(after, path)
            existing = lowered.get(header)
            if existing is not None:
                del out[existing]
            if value is not None:
                out[header] = value
        return out

    def build_app(self, *, approvals: bool = True) -> "FastAPI":
        """The proxy as a FastAPI app. ``approvals=False`` never mounts ``/approvals``."""
        try:
            from fastapi import FastAPI, Request, Response
            from fastapi.responses import JSONResponse, StreamingResponse
        except ImportError as exc:  # pragma: no cover
            raise ImportError(
                "run: pip install 'mcp-rbac-gateway[server]' to use the HTTP proxy"
            ) from exc

        app = FastAPI(title="mcp-rbac-gateway (stateless)", version=_version())
        if approvals:
            self.include_approvals(app)
        proxy = self

        def bad_request(body: JSON) -> Response:
            return JSONResponse(body, status_code=400)

        @app.get("/healthz")
        async def healthz() -> dict[str, str]:
            return {"status": "ok", "protocol": ",".join(proxy.supported_versions)}

        @app.post(self.path)
        async def post_mcp(request: Request) -> Response:
            try:
                agent = await proxy.resolve_agent(request.headers)
            except PermissionError as exc:
                return JSONResponse({"error": str(exc)}, status_code=401)
            try:
                msg = json.loads(await request.body())
            except (ValueError, RecursionError):
                return bad_request(_error(None, PARSE_ERROR, "Parse error"))
            if isinstance(msg, list):
                return bad_request(
                    _error(None, -32600, "Invalid Request: send one JSON-RPC message per POST")
                )
            if not isinstance(msg, dict) or not isinstance(msg.get("method"), str):
                return bad_request(
                    _error(
                        msg.get("id") if isinstance(msg, dict) else None,
                        -32600,
                        "Invalid Request: clients may only POST requests and notifications",
                    )
                )
            problem = proxy.check_headers(request.headers, msg)
            if problem is not None:
                logger.info("rejected %s: %s", msg.get("method"), problem["error"]["message"])
                return bad_request(problem)

            try:
                context = await proxy.resolve_context(request.headers, msg)
            except PermissionError as exc:
                return JSONResponse({"error": str(exc)}, status_code=401)
            interceptor = MessageInterceptor(
                proxy.sentinel, agent_id=agent, transport="http-stateless", context=context
            )
            try:
                outcome = await interceptor.on_client_message(msg)
            except Exception as exc:
                logger.exception("error while checking client message")
                return JSONResponse(_internal_error(msg.get("id"), exc))
            if outcome.respond is not None:
                return JSONResponse(outcome.respond, status_code=_status(outcome.respond))
            forwarded = cast(JSON, outcome.forward)

            import httpx

            long_lived = msg.get("method") == "subscriptions/listen"
            client = httpx.AsyncClient(
                timeout=httpx.Timeout(proxy.timeout, read=None if long_lived else proxy.timeout),
                transport=proxy._transport,
            )
            upstream_req = client.build_request(
                "POST",
                proxy.upstream_url,
                content=json.dumps(forwarded).encode(),
                headers=proxy._stateless_headers(request.headers, msg, forwarded),
            )
            upstream = await client.send(upstream_req, stream=True)
            ctype = upstream.headers.get("content-type", "").lower()
            passthrough = {
                k: v for k, v in upstream.headers.items() if k.lower() in {"x-accel-buffering"}
            }

            if ctype.startswith("text/event-stream"):

                async def stream() -> AsyncIterator[bytes]:
                    try:
                        async for chunk in _filter_sse(upstream, interceptor):
                            yield chunk
                    finally:
                        await upstream.aclose()
                        await client.aclose()

                passthrough.setdefault("x-accel-buffering", "no")
                return StreamingResponse(
                    stream(),
                    status_code=upstream.status_code,
                    media_type="text/event-stream",
                    headers=passthrough,
                )

            raw = await upstream.aread()
            await upstream.aclose()
            await client.aclose()
            if not raw or not ctype.startswith("application/json"):
                return Response(raw, status_code=upstream.status_code, media_type=ctype or None)
            data = json.loads(raw)
            filtered = await interceptor.on_server_message(data)
            return JSONResponse(filtered, status_code=upstream.status_code)

        @app.api_route(self.path, methods=["GET", "DELETE"])
        async def not_allowed() -> Response:
            return Response(status_code=405, headers={"allow": "POST"})

        return app


class DualHttpProxy(StatelessHttpProxy):
    """One endpoint for both protocol eras.

    A ``POST {path}`` whose ``MCP-Protocol-Version`` header names a stateless
    revision (2026-07-28) takes the :class:`StatelessHttpProxy` path, header
    checks included. Everything else takes the :class:`HttpProxy` path: a
    2025-era ``initialize`` (which has no version header yet), later
    requests in that session, ``GET``/``DELETE {path}`` and legacy ``/sse``.
    Policy, audit and resolvers are shared, so both eras are governed the same.
    Use it when the upstream server, like the MCP Python SDK 2.x, serves both
    eras on one URL.
    """

    def build_app(self, *, approvals: bool = True) -> "FastAPI":
        legacy = HttpProxy.build_app(self, approvals=approvals)
        stateless = StatelessHttpProxy.build_app(self, approvals=False)
        legacy.title = "mcp-rbac-gateway (dual-era)"
        legacy.add_middleware(
            _EraDispatch,
            stateless=stateless,
            path=self.path,
            versions=frozenset(self.supported_versions),
        )
        return legacy


class _EraDispatch:
    """ASGI middleware: send modern POSTs on the MCP path to the stateless app."""

    def __init__(self, app: Any, *, stateless: Any, path: str, versions: frozenset[str]) -> None:
        self.app = app
        self.stateless = stateless
        self.path = path
        self.versions = versions

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if (
            scope.get("type") == "http"
            and scope.get("method") == "POST"
            and scope.get("path") == self.path
        ):
            for key, value in scope.get("headers") or []:
                if key.lower() == b"mcp-protocol-version":
                    if value.decode("latin-1").strip() in self.versions:
                        await self.stateless(scope, receive, send)
                        return
                    break
        await self.app(scope, receive, send)


def _error_data(msg_id: Any, code: int, message: str, data: Any) -> JSON:
    body = _error(msg_id, code, message)
    body["error"]["data"] = data
    return body


def _status(reply: JSON) -> int:
    """HTTP status for a reply the gateway wrote: 400 when the message had no usable id."""
    return 400 if reply.get("id") is None and "error" in reply else 200


def _mismatch(msg_id: Any, header: str, header_value: Any, body_value: Any) -> JSON:
    return _error(
        msg_id,
        HEADER_MISMATCH,
        f"Header mismatch: {header} header value '{header_value}' does not match "
        f"body value '{body_value}'",
    )


@dataclass
class _SseSession:
    interceptor: MessageInterceptor
    id: str = field(default_factory=lambda: os.urandom(16).hex())
    upstream_endpoint: str | None = None
    push: Callable[[JSON], None] | None = None


async def _filter_event(event: str, data: str, interceptor: MessageInterceptor) -> bytes:
    if event != "message" or not data:
        return _sse(event, data)
    try:
        msg = json.loads(data)
    except json.JSONDecodeError:
        return _sse(event, data)
    if isinstance(msg, list):
        out: Any = [await interceptor.on_server_message(m) for m in msg]
    else:
        out = await interceptor.on_server_message(msg)
    return _sse(event, json.dumps(out, ensure_ascii=False))


async def _filter_sse(upstream: Any, interceptor: MessageInterceptor) -> AsyncIterator[bytes]:
    buffer = ""
    async for text in upstream.aiter_text():
        buffer += text
        events, buffer = _parse_sse(buffer)
        for event, data in events:
            yield await _filter_event(event, data, interceptor)
    # A stream that ends in a lone CR has a complete last event after all.
    for event, data in _parse_sse(buffer + "\n")[0] if buffer.endswith("\r") else []:
        yield await _filter_event(event, data, interceptor)


def _version() -> str:
    from . import __version__

    return __version__


# =========================================================================
# Decorator
# =========================================================================

_SKIP_PARAMS = {"self", "cls"}


def guard(
    sentinel: Sentinel,
    *,
    tool: str | None = None,
    agent_id: str | None = None,
    on_block: OnBlock = "raise",
    context: CallContext | None = None,
) -> Callable[[F], F]:
    """Protect a Python tool function with the full gateway pipeline.

    Works on ``async def`` and plain functions. Place it *under* framework
    decorators such as LangChain's ``@tool`` so the framework sees the guarded
    function::

        @tool
        @guard(sentinel, on_block="return")
        async def delete_file(path: str) -> str: ...

    Args:
        tool: Tool name used for policy matching (defaults to ``fn.__name__``).
        agent_id: Fixed agent identity. When omitted, the identity bound with
            :func:`mcp_rbac_gateway.agent_context` is used, then ``default_agent``.
        on_block: ``"raise"`` raises :class:`ToolBlockedError`; ``"return"``
            returns a ``"[mcp-rbac-gateway] ..."`` string the LLM can read and
            recover from; ``"result"`` returns a :class:`ToolDenial` (tool,
            decision, reason, retryable, hint, request_id) whose ``str()`` is
            prompt-safe, and also turns errors raised by the tool into one.
        context: Fixed :class:`CallContext` for every call. When omitted, the
            context bound with :func:`mcp_rbac_gateway.call_context` at call
            time is used.
    """

    def decorator(fn: F) -> F:
        name = tool or fn.__name__
        sig = inspect.signature(fn)

        def split(
            args: tuple[Any, ...], kwargs: dict[str, Any]
        ) -> tuple[dict[str, Any], dict[str, Any]]:
            bound = sig.bind(*args, **kwargs)
            bound.apply_defaults()
            hidden: dict[str, Any] = {}
            visible: dict[str, Any] = {}
            for pname, value in bound.arguments.items():
                kind = sig.parameters[pname].kind
                if pname in _SKIP_PARAMS:
                    hidden[pname] = value
                elif kind is inspect.Parameter.VAR_KEYWORD:
                    visible.update(value)
                elif kind is inspect.Parameter.VAR_POSITIONAL:
                    visible[pname] = list(value)
                else:
                    visible[pname] = value
            return hidden, visible

        def rebuild(
            hidden: dict[str, Any], safe: dict[str, Any]
        ) -> tuple[list[Any], dict[str, Any]]:
            merged = {**safe, **hidden}
            args: list[Any] = []
            kwargs: dict[str, Any] = {}
            consumed: set[str] = set()
            for pname, param in sig.parameters.items():
                if param.kind is inspect.Parameter.VAR_KEYWORD:
                    continue
                if pname not in merged:
                    continue
                consumed.add(pname)
                if param.kind is inspect.Parameter.POSITIONAL_ONLY:
                    args.append(merged[pname])
                elif param.kind is inspect.Parameter.VAR_POSITIONAL:
                    args.extend(merged[pname])
                else:
                    kwargs[pname] = merged[pname]
            for extra, value in merged.items():
                if extra not in consumed:
                    kwargs[extra] = value
            return args, kwargs

        def blocked(exc: ToolBlockedError) -> Any:
            if on_block == "raise":
                raise exc
            if on_block == "result":
                ctx = context or current_call_context()
                return exc.denial(name, ctx.request_id if ctx else None)
            return f"{BLOCK_PREFIX} Tool '{name}' blocked ({exc.decision.value}): {exc.reason}"

        def failed(exc: Exception) -> Any:
            if on_block != "result":
                raise exc
            ctx = context or current_call_context()
            return ToolDenial.build(
                name,
                AuditDecision.ERROR,
                f"{type(exc).__name__}: {exc}",
                request_id=ctx.request_id if ctx else None,
            )

        if inspect.iscoroutinefunction(fn):

            @functools.wraps(fn)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                hidden, visible = split(args, kwargs)

                async def run(safe: dict[str, Any]) -> Any:
                    a, k = rebuild(hidden, safe)
                    return await fn(*a, **k)

                try:
                    return await sentinel.call(
                        name, visible, run, agent_id=agent_id, context=context
                    )
                except ToolBlockedError as exc:
                    return blocked(exc)
                except Exception as exc:
                    return failed(exc)

            return cast(F, async_wrapper)

        @functools.wraps(fn)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            hidden, visible = split(args, kwargs)

            def run(safe: dict[str, Any]) -> Any:
                a, k = rebuild(hidden, safe)
                return fn(*a, **k)

            try:
                return sentinel.call_sync(name, visible, run, agent_id=agent_id, context=context)
            except ToolBlockedError as exc:
                return blocked(exc)
            except Exception as exc:
                return failed(exc)

        return cast(F, sync_wrapper)

    return decorator
