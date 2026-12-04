"""Policy & RBAC engine.

Rules are evaluated in a fixed, easy-to-reason-about order:

1. **deny** - if any ``deny`` glob matches the tool name, the call is denied.
   Deny always wins, including over inherited ``allow`` rules.
2. **allow** - if any ``allow`` glob matches, the call may proceed.
   Otherwise ``default_action`` decides (``deny`` by default).
3. **arguments** - every constraint whose tool glob matches is checked against
   the raw (un-redacted) arguments. Any violation denies the call.
4. **require_approval** - if a ``require_approval`` glob matches, the call is
   allowed only after a human approves it (see :mod:`mcp_rbac_gateway.hitl`).

Other JSON-RPC methods (``tasks/*``, ``skills/*``, ``resources/read`` ...) go
through :meth:`PolicyEngine.evaluate_method`: ``methods.deny`` wins, then
``methods.allow``; a method no rule mentions is allowed, so adding the
``methods`` section never breaks an existing setup. Skills are additionally
checked by path with :meth:`PolicyEngine.evaluate_skill`, which follows
``default_action`` like tools do.

Agents that are not listed in the config are evaluated with the policy of
``default_agent``. If that agent is not defined either, only
``default_action`` applies.

Rate and loop limits (``rate_limit``, ``max_consecutive_identical_calls``) are
resolved here by :meth:`PolicyEngine.call_limits` and enforced by the stateful
:class:`mcp_rbac_gateway.limiter.CallLimiter`.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from functools import lru_cache
from typing import Any

from .config import (
    AgentPolicy,
    ArgumentConstraint,
    CallLimits,
    EnforcementMode,
    SentinelConfig,
    parse_rate_limit,
)
from .models import PolicyAction, PolicyDecision

__all__ = [
    "EffectivePolicy",
    "PolicyEngine",
    "ResolvedLimits",
    "as_text",
    "compile_regex",
    "match_any",
]


def match_any(name: str, patterns: Iterable[str]) -> str | None:
    """Return the first glob in ``patterns`` that matches ``name`` (case-sensitive)."""
    for pattern in patterns:
        if fnmatchcase(name, pattern):
            return pattern
    return None


@lru_cache(maxsize=1024)
def compile_regex(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)


def as_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)) or value is None:
        return json.dumps(value)
    return json.dumps(value, sort_keys=True, default=str)


@dataclass
class EffectivePolicy:
    """An agent's rules after inheritance has been flattened.

    Lists are concatenated along the inheritance chain (depth first). Since
    ``deny`` is checked before ``allow``, a deny anywhere in the chain wins:
    a child cannot re-allow a tool its parent denies.
    """

    agent_id: str
    chain: list[str] = field(default_factory=list)
    allow: list[str] = field(default_factory=list)
    deny: list[str] = field(default_factory=list)
    require_approval: list[str] = field(default_factory=list)
    arguments: list[tuple[str, dict[str, ArgumentConstraint]]] = field(default_factory=list)
    method_allow: list[str] = field(default_factory=list)
    method_deny: list[str] = field(default_factory=list)
    skill_allow: list[str] = field(default_factory=list)
    skill_deny: list[str] = field(default_factory=list)
    enforcement_mode: EnforcementMode | None = None
    """The first ``enforcement_mode`` set along the chain; None means the top-level one."""
    rate_limit: tuple[str, str] | None = None
    """``(value, rule)`` of the nearest agent in the chain that sets ``rate_limit``."""
    max_consecutive_identical_calls: tuple[int, str] | None = None
    tool_limits: list[tuple[str, str, CallLimits]] = field(default_factory=list)
    """``(source agent, tool glob, limits)`` in chain order."""


@dataclass(frozen=True)
class ResolvedLimits:
    """The rate and loop limits that apply to one ``(agent, tool)``.

    ``rate`` is ``(calls, window_seconds)``; None means no limit. Each ``*_rule``
    names the config key the limit came from, for audit reasons.
    """

    rate: tuple[int, float] | None = None
    rate_text: str | None = None
    rate_rule: str | None = None
    max_identical: int | None = None
    loop_rule: str | None = None

    @property
    def active(self) -> bool:
        return self.rate is not None or self.max_identical is not None


class PolicyEngine:
    """Evaluates tool calls against the ``agents`` section of a :class:`SentinelConfig`."""

    def __init__(self, config: SentinelConfig) -> None:
        self.config = config
        self._cache: dict[str, EffectivePolicy] = {}
        self._limits_cache: dict[tuple[str, str], ResolvedLimits] = {}

    def resolve_agent(self, agent_id: str | None) -> str:
        """Map an incoming identity to the name of the policy that governs it."""
        if agent_id and agent_id in self.config.agents:
            return agent_id
        return self.config.default_agent

    def effective_policy(self, agent_id: str | None) -> EffectivePolicy:
        name = self.resolve_agent(agent_id)
        cached = self._cache.get(name)
        if cached is not None:
            return cached
        policy = EffectivePolicy(agent_id=name)
        self._flatten(name, policy, seen=set())
        self._cache[name] = policy
        return policy

    def _flatten(self, name: str, out: EffectivePolicy, seen: set[str]) -> None:
        if name in seen:
            return
        seen.add(name)
        agent: AgentPolicy | None = self.config.agents.get(name)
        if agent is None:
            return
        out.chain.append(name)
        out.allow.extend(agent.allow)
        out.deny.extend(agent.deny)
        out.require_approval.extend(agent.require_approval)
        out.arguments.extend(agent.arguments.items())
        out.method_allow.extend(agent.methods.allow)
        out.method_deny.extend(agent.methods.deny)
        out.skill_allow.extend(agent.skills.allow)
        out.skill_deny.extend(agent.skills.deny)
        if out.enforcement_mode is None:
            out.enforcement_mode = agent.enforcement_mode
        if out.rate_limit is None and agent.rate_limit is not None:
            out.rate_limit = (agent.rate_limit, f"agents.{name}.rate_limit")
        if out.max_consecutive_identical_calls is None and (
            agent.max_consecutive_identical_calls is not None
        ):
            out.max_consecutive_identical_calls = (
                agent.max_consecutive_identical_calls,
                f"agents.{name}.max_consecutive_identical_calls",
            )
        out.tool_limits.extend((name, glob, lim) for glob, lim in agent.tool_limits.items())
        for parent in agent.inherits:
            self._flatten(parent, out, seen)

    def enforcement_mode(self, agent_id: str | None) -> EnforcementMode:
        """``enforce`` or ``shadow`` for this agent (per-agent override, else top level)."""
        return self.effective_policy(agent_id).enforcement_mode or self.config.enforcement_mode

    def call_limits(self, agent_id: str | None, tool: str) -> ResolvedLimits:
        """The rate and loop limits for ``tool`` under ``agent_id``'s policy.

        For each limit, the first ``arguments.<tool-glob>`` entry (nearest agent
        in the inheritance chain first) that matches ``tool`` and sets it wins;
        otherwise the agent-level value applies. ``rate_limit: unlimited`` and
        ``max_consecutive_identical_calls: 0`` switch a limit off.
        """
        name = self.resolve_agent(agent_id)
        cached = self._limits_cache.get((name, tool))
        if cached is not None:
            return cached
        policy = self.effective_policy(name)
        rate = policy.rate_limit
        loop = policy.max_consecutive_identical_calls
        rate_set = loop_set = False
        for source, glob, limits in policy.tool_limits:
            if not fnmatchcase(tool, glob):
                continue
            where = f"agents.{source}.arguments[{glob}]"
            if not rate_set and limits.rate_limit is not None:
                rate, rate_set = (limits.rate_limit, f"{where}.rate_limit"), True
            if not loop_set and limits.max_consecutive_identical_calls is not None:
                loop = (
                    limits.max_consecutive_identical_calls,
                    f"{where}.max_consecutive_identical_calls",
                )
                loop_set = True
        parsed = parse_rate_limit(rate[0]) if rate else None
        resolved = ResolvedLimits(
            rate=parsed,
            rate_text=rate[0] if rate and parsed else None,
            rate_rule=rate[1] if rate and parsed else None,
            max_identical=loop[0] if loop and loop[0] > 0 else None,
            loop_rule=loop[1] if loop and loop[0] > 0 else None,
        )
        if len(self._limits_cache) >= 4096:
            self._limits_cache.clear()
        self._limits_cache[(name, tool)] = resolved
        return resolved

    # ------------------------------------------------------------------ checks

    def is_tool_visible(self, agent_id: str | None, tool: str) -> bool:
        """Whether ``tool`` should appear in ``tools/list`` for this agent."""
        policy = self.effective_policy(agent_id)
        if match_any(tool, policy.deny):
            return False
        if match_any(tool, policy.allow):
            return True
        return self.config.default_action == "allow"

    def filter_tools(
        self, agent_id: str | None, tools: Iterable[Mapping[str, Any]]
    ) -> list[Mapping[str, Any]]:
        """Drop tool descriptors (``{"name": ...}``) the agent may never call."""
        return [t for t in tools if self.is_tool_visible(agent_id, str(t.get("name", "")))]

    def evaluate(
        self, agent_id: str | None, tool: str, arguments: Mapping[str, Any] | None = None
    ) -> PolicyDecision:
        """Decide whether ``agent_id`` may call ``tool`` with ``arguments``."""
        arguments = arguments or {}
        policy = self.effective_policy(agent_id)
        who = policy.agent_id

        denied_by = match_any(tool, policy.deny)
        if denied_by:
            return PolicyDecision(
                action=PolicyAction.DENY,
                reason=f"tool '{tool}' is denied for agent '{who}'",
                rule=f"agents.{who}.deny[{denied_by}]",
            )

        allowed_by = match_any(tool, policy.allow)
        if not allowed_by and self.config.default_action == "deny":
            return PolicyDecision(
                action=PolicyAction.DENY,
                reason=f"tool '{tool}' is not in the allowlist for agent '{who}'",
                rule="default_action",
            )

        violation = self._check_arguments(policy, tool, arguments)
        if violation is not None:
            return violation

        approval_by = match_any(tool, policy.require_approval)
        if approval_by:
            return PolicyDecision(
                action=PolicyAction.REQUIRE_APPROVAL,
                reason=f"tool '{tool}' requires human approval for agent '{who}'",
                rule=f"agents.{who}.require_approval[{approval_by}]",
            )

        return PolicyDecision(
            action=PolicyAction.ALLOW,
            reason="allowed by policy",
            rule=f"agents.{who}.allow[{allowed_by}]" if allowed_by else "default_action",
        )

    def evaluate_method(self, agent_id: str | None, method: str) -> PolicyDecision:
        """Decide whether the agent may send a non-``tools/call`` JSON-RPC request."""
        policy = self.effective_policy(agent_id)
        who = policy.agent_id
        denied_by = match_any(method, policy.method_deny)
        if denied_by:
            return PolicyDecision(
                action=PolicyAction.DENY,
                reason=f"method '{method}' is denied for agent '{who}'",
                rule=f"agents.{who}.methods.deny[{denied_by}]",
            )
        allowed_by = match_any(method, policy.method_allow)
        if policy.method_allow and not allowed_by:
            return PolicyDecision(
                action=PolicyAction.DENY,
                reason=f"method '{method}' is not in the methods allowlist for agent '{who}'",
                rule=f"agents.{who}.methods.allow",
            )
        return PolicyDecision(
            action=PolicyAction.ALLOW,
            reason="allowed by policy",
            rule=f"agents.{who}.methods.allow[{allowed_by}]" if allowed_by else "methods.default",
        )

    def evaluate_skill(self, agent_id: str | None, path: str) -> PolicyDecision:
        """Decide whether the agent may see or read the skill at ``path``.

        ``path`` is a skill path (``acme/pdf``) or a file inside one
        (``acme/pdf/scripts/run.py``). Globs are tried against the path and
        each of its parent directories, so ``skills.deny: ["acme/pdf"]``
        also covers every file of that skill.
        """
        policy = self.effective_policy(agent_id)
        who = policy.agent_id
        candidates = _ancestors(path)
        for candidate in candidates:
            denied_by = match_any(candidate, policy.skill_deny)
            if denied_by:
                return PolicyDecision(
                    action=PolicyAction.DENY,
                    reason=f"skill '{path}' is denied for agent '{who}'",
                    rule=f"agents.{who}.skills.deny[{denied_by}]",
                )
        for candidate in candidates:
            allowed_by = match_any(candidate, policy.skill_allow)
            if allowed_by:
                return PolicyDecision(
                    action=PolicyAction.ALLOW,
                    reason="allowed by policy",
                    rule=f"agents.{who}.skills.allow[{allowed_by}]",
                )
        if self.config.default_action == "deny":
            return PolicyDecision(
                action=PolicyAction.DENY,
                reason=f"skill '{path}' is not in the skills allowlist for agent '{who}'",
                rule="default_action",
            )
        return PolicyDecision(
            action=PolicyAction.ALLOW, reason="allowed by policy", rule="default_action"
        )

    def _check_arguments(
        self, policy: EffectivePolicy, tool: str, arguments: Mapping[str, Any]
    ) -> PolicyDecision | None:
        who = policy.agent_id
        for tool_glob, constraints in policy.arguments:
            if not fnmatchcase(tool, tool_glob):
                continue
            for arg_name, constraint in constraints.items():
                rule = f"agents.{who}.arguments[{tool_glob}].{arg_name}"
                problem = _violates(constraint, arg_name, arguments)
                if problem:
                    return PolicyDecision(
                        action=PolicyAction.DENY,
                        reason=f"argument '{arg_name}' of '{tool}' {problem}",
                        rule=rule,
                    )
        return None


def _violates(
    constraint: ArgumentConstraint, name: str, arguments: Mapping[str, Any]
) -> str | None:
    if name not in arguments:
        return "is required" if constraint.required else None
    value = arguments[name]
    text = as_text(value)
    if constraint.allowed_values is not None and value not in constraint.allowed_values:
        return f"must be one of {constraint.allowed_values!r}"
    if constraint.max_length is not None and len(text) > constraint.max_length:
        return f"exceeds max length {constraint.max_length}"
    if constraint.pattern is not None and not compile_regex(constraint.pattern).fullmatch(text):
        return f"does not match required pattern /{constraint.pattern}/"
    if constraint.deny_pattern is not None and compile_regex(constraint.deny_pattern).search(text):
        return f"matches forbidden pattern /{constraint.deny_pattern}/"
    return None


def _ancestors(path: str) -> list[str]:
    """``a/b/c`` -> ``["a/b/c", "a/b", "a"]``."""
    parts = [p for p in path.split("/") if p]
    return ["/".join(parts[:i]) for i in range(len(parts), 0, -1)] or [path]
