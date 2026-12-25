"""Per-agent rate limiting and runaway-loop detection.

:class:`CallLimiter` keeps two kinds of in-memory state, both scoped by tenant
so that one tenant can never use up another's budget:

* **Rate windows**, keyed by ``(tenant_id, session_id, agent_id, tool)``. Each
  is a sliding log of call times: a call is refused when ``calls`` calls were
  already admitted in the last ``window`` seconds, and the refusal says how
  long until the oldest of them leaves the window.
* **Repeat streaks**, keyed by ``(tenant_id, session_id)``, or by
  ``(tenant_id, agent_id)`` when the call has no session. Each remembers the
  fingerprint of the last admitted call (tool + canonical JSON of its raw
  arguments) and how many times in a row it was made. A call that would make
  the streak longer than ``max_consecutive_identical_calls`` is refused; any
  different call starts a new streak.

The proxies pass no session for rate windows unless a ``context_resolver`` set
one, because an MCP client can open a new session whenever it likes.

A refused call consumes nothing, so an agent that backs off gets its budget
back on schedule. A call is counted when it passes this check, which runs
after the policy and input-injection checks and before approval.

The state lives in one process. Several gateway processes behind a load
balancer each enforce the limit on their own share of the traffic.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from .models import AuditDecision
from .policy import PolicyEngine

__all__ = ["CallLimiter", "LimitHit", "canonical_arguments"]

_SAME: Any = object()  # default of rate_session_id: use session_id

_RateKey = tuple[str | None, str | None, str, str]
_StreakKey = tuple[str | None, str, str]


def canonical_arguments(arguments: Mapping[str, Any]) -> str:
    """Arguments as canonical JSON: sorted keys, no whitespace, non-JSON values as ``str``."""
    return json.dumps(
        arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str
    )


def _fingerprint(tool: str, arguments: Mapping[str, Any]) -> str:
    text = f"{tool}\x00{canonical_arguments(arguments)}"
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


@dataclass(frozen=True)
class LimitHit:
    """Why :meth:`CallLimiter.check` refused a call."""

    decision: AuditDecision
    reason: str
    retry_after_seconds: float | None = None


@dataclass
class _Streak:
    fingerprint: str
    count: int


class CallLimiter:
    """Enforces ``rate_limit`` and ``max_consecutive_identical_calls``.

    Thread-safe: one lock guards all state, and :meth:`check` never awaits, so
    concurrent coroutines and :func:`run_sync` worker threads see a consistent
    count. ``clock`` must be monotonic; tests pass a fake one. ``max_keys``
    bounds each map; the least recently used key is dropped beyond it.
    """

    def __init__(
        self,
        policy: PolicyEngine,
        *,
        clock: Callable[[], float] = time.monotonic,
        max_keys: int = 100_000,
    ) -> None:
        self.policy = policy
        self.clock = clock
        self.max_keys = max_keys
        self._lock = threading.Lock()
        self._windows: OrderedDict[_RateKey, deque[float]] = OrderedDict()
        self._streaks: OrderedDict[_StreakKey, _Streak] = OrderedDict()

    def check(
        self,
        agent_id: str,
        tool: str,
        arguments: Mapping[str, Any],
        *,
        tenant_id: str | None = None,
        session_id: str | None = None,
        rate_session_id: str | None = _SAME,
        consume: bool = True,
    ) -> LimitHit | None:
        """Admit (and count) the call, or say why it is refused.

        ``rate_session_id`` (default: ``session_id``) is the session rate windows
        are counted under. Pass None when the caller chose the session id itself:
        otherwise a new id would be a new budget.

        With ``consume=False`` nothing is counted: the answer is what a real
        call would get right now.
        """
        limits = self.policy.call_limits(agent_id, tool)
        if not limits.active:
            return None
        fingerprint = _fingerprint(tool, arguments) if limits.max_identical else ""
        streak_key: _StreakKey = (
            (tenant_id, "session", session_id) if session_id else (tenant_id, "agent", agent_id)
        )
        rate_key: _RateKey = (
            tenant_id,
            session_id if rate_session_id is _SAME else rate_session_id,
            agent_id,
            tool,
        )
        with self._lock:
            now = self.clock()
            count = 1
            if limits.max_identical is not None:
                streak = self._streaks.get(streak_key)
                if streak is not None and streak.fingerprint == fingerprint:
                    count = streak.count + 1
                if count > limits.max_identical:
                    return LimitHit(
                        AuditDecision.BLOCKED_LOOP,
                        f"tool '{tool}' was called with identical arguments "
                        f"{count - 1} times in a row; the limit is "
                        f"{limits.max_identical} ({limits.loop_rule})",
                    )
            window: deque[float] | None = None
            if limits.rate is not None:
                calls, seconds = limits.rate
                window = self._windows.get(rate_key)
                if window is not None:
                    while window and window[0] <= now - seconds:
                        window.popleft()
                    if len(window) >= calls:
                        retry = max(window[0] + seconds - now, 0.001)
                        return LimitHit(
                            AuditDecision.BLOCKED_RATE_LIMIT,
                            f"rate limit {limits.rate_text} for tool '{tool}' reached by "
                            f"agent '{agent_id}'; retry after {retry:.1f}s "
                            f"({limits.rate_rule})",
                            retry_after_seconds=retry,
                        )
            if not consume:
                return None
            if limits.rate is not None:
                if window is None:
                    window = self._windows[rate_key] = deque()
                window.append(now)
                self._touch(self._windows, rate_key)
            if limits.max_identical is not None:
                self._streaks[streak_key] = _Streak(fingerprint, count)
                self._touch(self._streaks, streak_key)
        return None

    def _touch(self, table: OrderedDict[Any, Any], key: Any) -> None:
        table.move_to_end(key)
        while len(table) > self.max_keys:
            table.popitem(last=False)

    def reset(self, *, tenant_id: str | None = None, session_id: str | None = None) -> None:
        """Forget counts for one tenant, one session, or (with no arguments) everything.

        Call it when a session ends so its state does not wait for LRU eviction.
        """
        with self._lock:
            if tenant_id is None and session_id is None:
                self._windows.clear()
                self._streaks.clear()
                return
            for rkey in [k for k in self._windows if _matches(k[0], k[1], tenant_id, session_id)]:
                del self._windows[rkey]
            for skey in [
                k
                for k in self._streaks
                if _matches(k[0], k[2] if k[1] == "session" else None, tenant_id, session_id)
            ]:
                del self._streaks[skey]


def _matches(
    tenant: str | None, session: str | None, tenant_id: str | None, session_id: str | None
) -> bool:
    if tenant_id is not None and tenant != tenant_id:
        return False
    return session_id is None or session == session_id
