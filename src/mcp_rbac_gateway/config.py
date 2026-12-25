"""Typed configuration models for ``sentinel.yaml``.

Every section is optional, so the smallest valid config is an empty file.
Unknown keys are rejected so that typos (``alow:`` instead of ``allow:``)
fail loudly instead of silently weakening a policy.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

__all__ = [
    "ArgumentConstraint",
    "AgentPolicy",
    "ApprovalRule",
    "AuditConfig",
    "CallLimits",
    "CustomPattern",
    "EnforcementMode",
    "HitlConfig",
    "InjectionConfig",
    "NameRules",
    "ScannerConfig",
    "SentinelConfig",
    "TasksConfig",
    "ToolsConfig",
    "UpstreamConfig",
    "WebhookConfig",
    "load_config",
    "parse_rate_limit",
]


EnforcementMode = Literal["enforce", "shadow"]
"""``enforce`` blocks denied calls; ``shadow`` logs them as ``shadow_blocked`` and lets them run."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=False)


def _check_regex(value: str | None) -> str | None:
    if value is None:
        return None
    try:
        re.compile(value)
    except re.error as exc:  # pragma: no cover - message path tested via ValueError
        raise ValueError(f"invalid regular expression {value!r}: {exc}") from exc
    return value


class ArgumentConstraint(_Strict):
    """Constraints applied to a single tool argument.

    ``pattern`` must match (``re.fullmatch``) for the call to be allowed;
    ``deny_pattern`` must *not* match anywhere (``re.search``).
    """

    pattern: str | None = Field(default=None, description="Regex the value must fully match.")
    deny_pattern: str | None = Field(default=None, description="Regex that must not appear.")
    max_length: int | None = Field(default=None, ge=0)
    required: bool = False
    allowed_values: list[Any] | None = None

    _check = field_validator("pattern", "deny_pattern")(_check_regex)


_RATE_UNITS: dict[str, float] = {"s": 1.0, "m": 60.0, "h": 3600.0, "d": 86400.0}
_RATE_RE = re.compile(
    r"^(\d+)\s*/\s*(\d+(?:\.\d+)?)?\s*"
    r"(s|secs?|seconds?|m|mins?|minutes?|h|hrs?|hours?|d|days?)$"
)
UNLIMITED = "unlimited"


def parse_rate_limit(value: str) -> tuple[int, float] | None:
    """``"20/minute"`` -> ``(20, 60.0)``; ``"5/10s"`` -> ``(5, 10.0)``; ``"unlimited"`` -> None.

    The window is ``[<count>] <unit>`` where the unit is second, minute, hour
    or day (singular, plural or abbreviated: ``s``, ``sec``, ``m``, ``min``,
    ``h``, ``hr``, ``d``). Raises :class:`ValueError` for anything else.
    """
    text = value.strip().lower()
    if text == UNLIMITED:
        return None
    match = _RATE_RE.match(text)
    if match is None:
        raise ValueError(
            f"invalid rate_limit {value!r}: use '<calls>/<window>' such as '20/minute', "
            "'100/hour', '5/10s', or 'unlimited'"
        )
    calls = int(match.group(1))
    window = float(match.group(2) or 1) * _RATE_UNITS[match.group(3)[0]]
    if calls < 1 or window <= 0:
        raise ValueError(f"invalid rate_limit {value!r}: calls and window must be positive")
    return calls, window


def _check_rate(value: str | None) -> str | None:
    if value is not None:
        parse_rate_limit(value)
    return value


_LIMIT_KEYS = ("rate_limit", "max_consecutive_identical_calls")


class CallLimits(_Strict):
    """Rate and loop limits for the tools matching one ``arguments`` glob.

    Written in ``sentinel.yaml`` next to the argument constraints of that glob
    (``agents.<name>.arguments.<tool-glob>.rate_limit``); a scalar value under
    one of these two keys is a limit, a mapping is a constraint on an argument
    of that name.
    """

    rate_limit: str | None = Field(
        default=None,
        strict=True,
        description="Sliding-window limit such as '20/minute'; 'unlimited' lifts an "
        "agent-level limit for these tools.",
    )
    max_consecutive_identical_calls: int | None = Field(
        default=None,
        ge=0,
        strict=True,
        description="Block a call repeating the previous one (same tool and arguments) "
        "more than this many times in a row; 0 turns an agent-level limit off.",
    )

    _check = field_validator("rate_limit")(_check_rate)


class NameRules(_Strict):
    """Allow/deny globs for something other than tool names (methods, skills)."""

    allow: list[str] = Field(default_factory=list)
    deny: list[str] = Field(default_factory=list)

    @field_validator("allow", "deny", mode="before")
    @classmethod
    def _coerce_list(cls, value: Any) -> Any:
        if isinstance(value, str):
            return [value]
        return value


class AgentPolicy(_Strict):
    """RBAC policy for one agent identity."""

    description: str = ""
    inherits: list[str] = Field(default_factory=list, description="Agents to inherit rules from.")
    allow: list[str] = Field(default_factory=list, description="Glob patterns of allowed tools.")
    deny: list[str] = Field(default_factory=list, description="Glob patterns of denied tools.")
    require_approval: list[str] = Field(
        default_factory=list, description="Glob patterns of tools that need human approval."
    )
    arguments: dict[str, dict[str, ArgumentConstraint]] = Field(
        default_factory=dict,
        description="Map of tool glob -> argument name -> constraint.",
    )
    methods: NameRules = Field(
        default_factory=NameRules,
        description="Globs of JSON-RPC methods other than tools/call (e.g. 'tasks/*', "
        "'skills/get'). Deny wins; a method no rule mentions is allowed.",
    )
    skills: NameRules = Field(
        default_factory=NameRules,
        description="Globs of skill paths (skill://<path>/SKILL.md). A skill no rule "
        "mentions follows default_action.",
    )
    token_env: str | None = Field(
        default=None,
        description="Environment variable holding this agent's bearer token (HTTP proxy only).",
    )
    enforcement_mode: EnforcementMode | None = Field(
        default=None,
        description="Overrides the top-level enforcement_mode for this agent. Unset: the "
        "first value set along the inherits chain, else the top-level value.",
    )
    rate_limit: str | None = Field(
        default=None,
        strict=True,
        description="Sliding-window limit applied to each tool separately, per tenant, "
        "session and agent (e.g. '20/minute', '100/hour').",
    )
    max_consecutive_identical_calls: int | None = Field(
        default=None,
        ge=0,
        strict=True,
        description="Block a call that repeats the previous call of the session (same tool, "
        "same arguments) more than this many times in a row. 0 or unset: off.",
    )
    tool_limits: dict[str, CallLimits] = Field(
        default_factory=dict,
        description="Tool glob -> limits. Filled from the rate_limit and "
        "max_consecutive_identical_calls keys under arguments.<tool-glob>.",
    )

    _check = field_validator("rate_limit")(_check_rate)

    @field_validator("inherits", "allow", "deny", "require_approval", mode="before")
    @classmethod
    def _coerce_list(cls, value: Any) -> Any:
        if isinstance(value, str):
            return [value]
        return value

    @model_validator(mode="before")
    @classmethod
    def _split_tool_limits(cls, data: Any) -> Any:
        """Move scalar ``rate_limit`` / ``max_consecutive_identical_calls`` out of ``arguments``."""
        if not isinstance(data, dict) or not isinstance(data.get("arguments"), dict):
            return data
        arguments: dict[Any, Any] = {}
        limits: dict[Any, Any] = {}
        for glob, constraints in data["arguments"].items():
            if not isinstance(constraints, dict):
                arguments[glob] = constraints
                continue
            kept = {}
            for key, value in constraints.items():
                if key in _LIMIT_KEYS and not isinstance(value, dict):
                    limits.setdefault(glob, {})[key] = value
                else:
                    kept[key] = value
            arguments[glob] = kept
        if not limits:
            return data
        explicit = data.get("tool_limits") or {}
        if not isinstance(explicit, dict):
            return data  # let field validation report the type error
        for glob, values in explicit.items():
            if glob in limits and isinstance(values, dict):
                clash = set(limits[glob]) & set(values)
                if clash:
                    raise ValueError(
                        f"{sorted(clash)} for '{glob}' is set both under arguments and tool_limits"
                    )
                limits[glob] = {**values, **limits[glob]}
            else:
                limits[glob] = values
        return {**data, "arguments": arguments, "tool_limits": limits}


class CustomPattern(_Strict):
    name: str
    pattern: str
    replacement: str | None = None

    _check = field_validator("pattern")(_check_regex)


class InjectionConfig(_Strict):
    enabled: bool = True
    action: Literal["warn", "block"] = "block"
    threshold: float = Field(default=0.7, ge=0.0, le=1.0)
    extra_patterns: list[CustomPattern] = Field(default_factory=list)
    classifier_min_score: float = Field(
        default=0.30,
        ge=0.0,
        le=1.0,
        description="With a classifier plugged in: heuristic scores in "
        "[classifier_min_score, threshold) are escalated to it. 0.0 sends every payload.",
    )
    classifier_combine: Literal["max", "noisy_or"] = Field(
        default="max",
        description="How the classifier score joins the heuristic score: max(h, c), or "
        "noisy_or 1 - (1 - h)(1 - c).",
    )
    classifier_timeout_seconds: float = Field(
        default=5.0, gt=0, description="Longest one classifier call may take."
    )
    classifier_on_error: Literal["block", "warn"] = Field(
        default="block",
        description="When the classifier raises or times out: block scores the payload as a "
        "certain injection (fail closed); warn keeps the heuristic score and logs it.",
    )


DEFAULT_INPUT_DETECTORS: tuple[str, ...] = (
    "private_key",
    "aws_access_key",
    "aws_secret_key",
    "github_token",
    "slack_token",
    "stripe_key",
    "openai_key",
    "anthropic_key",
    "google_api_key",
    "jwt",
    "bearer_token",
    "generic_secret",
)


ScanMode = Literal["off", "warn", "block"]


def _yaml_off(value: Any) -> Any:
    """YAML reads a bare ``off`` as false."""
    return "off" if value is False else value


class ScannerConfig(_Strict):
    enabled: bool = True
    redact_inputs: bool = True
    redact_outputs: bool = True
    input_detectors: list[str] | None = Field(
        default=None,
        description="Detectors applied to tool arguments. Default: secrets only (no PII), "
        "so that legitimate arguments like an email recipient are not mangled.",
    )
    output_detectors: list[str] | None = Field(
        default=None, description="Detectors applied to tool results. Default: all built-ins."
    )
    custom_patterns: list[CustomPattern] = Field(default_factory=list)
    prompt_injection: InjectionConfig = Field(default_factory=InjectionConfig)
    scan_inputs_for_injection: bool = False
    scan_resources: ScanMode = Field(
        default="block",
        description="Prompt injection in what resources/read returns: block withholds it, warn "
        "logs and audits it. prompt_injection.action: warn turns block into warn.",
    )
    scan_prompts: ScanMode = Field(default="block", description="The same for prompts/get.")
    scan_definitions: ScanMode = Field(
        default="warn",
        description="The same for the tools, resources and prompts a server lists: block hides "
        "the entry, and refuses calls to a hidden tool.",
    )
    strip_invisible: bool = Field(
        default=True, description="Strip zero-width and Unicode tag characters from tool results."
    )

    _off = field_validator("scan_resources", "scan_prompts", "scan_definitions", mode="before")(
        _yaml_off
    )

    def resolved_input_detectors(self) -> list[str]:
        if self.input_detectors is not None:
            return list(self.input_detectors)
        return list(DEFAULT_INPUT_DETECTORS)


class ApprovalRule(_Strict):
    """Require approval when a tool matches *and* its arguments match ``when``."""

    tool: str = "*"
    when: dict[str, str] = Field(
        default_factory=dict, description="Argument name -> regex (re.search)."
    )
    reason: str | None = None

    @field_validator("when")
    @classmethod
    def _check_when(cls, value: dict[str, str]) -> dict[str, str]:
        for regex in value.values():
            _check_regex(regex)
        return value


class WebhookConfig(_Strict):
    url: str | None = Field(default=None, description="Where approval requests are POSTed.")
    headers: dict[str, str] = Field(default_factory=dict)
    callback_base_url: str | None = Field(
        default=None,
        description="Public base URL of the approval API, included in the webhook payload.",
    )
    token_env: str | None = Field(
        default=None, description="Env var with a shared secret required by the approval API."
    )


class HitlConfig(_Strict):
    enabled: bool = True
    mode: Literal["cli", "webhook", "api", "auto_approve", "auto_deny"] = Field(
        default="cli",
        description="Who decides: cli (terminal prompt), webhook (POST + approval API), api "
        "(approval API only), auto_approve, auto_deny. When your app mounts the approval "
        "router, use api or webhook; auto_deny never waits for it.",
    )
    store: Literal["memory", "sqlite", "redis", "postgres"] = Field(
        default="memory",
        description="Where pending approvals live. sqlite survives restarts and is shared by "
        "every process using the file. redis and postgres are shared by replicas on any host "
        "(install the redis or postgres extra and set store_url).",
    )
    store_path: str | None = Field(
        default=None, description="SQLite file for store: sqlite (default: audit.path)."
    )
    store_url: str | None = Field(
        default=None,
        description="store: redis or postgres: redis://... or postgresql://... "
        "(use ${VAR} to keep passwords out of the file).",
    )
    timeout_seconds: float = Field(default=300.0, gt=0)
    tools: list[str] = Field(
        default_factory=list, description="Tool globs that always need approval."
    )
    rules: list[ApprovalRule] = Field(default_factory=list)
    destructive_hint: bool = Field(
        default=True,
        description="Require approval for tools whose MCP annotations set destructiveHint.",
    )
    webhook: WebhookConfig = Field(default_factory=WebhookConfig)

    @model_validator(mode="after")
    def _store_url_required(self) -> HitlConfig:
        if self.store in ("redis", "postgres") and not self.store_url:
            raise ValueError(f"hitl.store: {self.store} needs hitl.store_url")
        return self


class AuditConfig(_Strict):
    enabled: bool = True
    path: str = ".sentinel/audit.db"
    log_arguments: bool = True
    log_results: bool = False
    max_payload_chars: int = Field(default=4000, ge=0)
    writer: Literal["sync", "batched"] = Field(
        default="sync",
        description="sync: one committed transaction per row (0.2 behaviour). batched: rows go "
        "to a bounded queue and a background thread writes them in batches.",
    )
    batch_size: int = Field(default=100, ge=1, description="batched: rows per transaction.")
    flush_interval_ms: float = Field(
        default=50.0, gt=0, description="batched: longest a row waits before being written."
    )
    queue_size: int = Field(
        default=10_000,
        ge=1,
        description="batched: rows that may wait. When full, writers block (rows are never "
        "dropped).",
    )
    tamper_evident: bool = Field(
        default=False,
        description="Hash-chain every row: row_hash covers the previous row's hash and the "
        "row's canonical fields, so a modified or deleted row breaks the chain. Check it with "
        "AuditLog.verify_chain() or `mcp-rbac-gateway verify-audit`.",
    )
    signing_key_env: str | None = Field(
        default=None,
        min_length=1,
        description="tamper_evident: name of the environment variable holding an HMAC-SHA256 "
        "key. Without it rows use plain SHA-256, which proves integrity only against edits "
        "that do not recompute the chain.",
    )
    strict: bool = Field(
        default=False,
        description="Write a started row before each call runs, and refuse the call when that "
        "row cannot be written. Needs writer: sync.",
    )

    @model_validator(mode="after")
    def _strict_needs_sync(self) -> AuditConfig:
        if self.strict and not self.enabled:
            raise ValueError("audit.strict needs audit.enabled: true")
        if self.strict and self.writer != "sync":
            raise ValueError("audit.strict needs audit.writer: sync")
        return self


class ToolsConfig(_Strict):
    """What the gateway demands of the tool list a server sends."""

    pinning: ScanMode = Field(
        default="warn",
        description="When a tool's definition differs from the first one seen: warn logs and "
        "audits it, block also hides the tool and refuses calls until it is accepted.",
    )
    pins_path: str | None = Field(
        default=None,
        description="SQLite file for the pins. Unset: they are kept in memory and a restart "
        "forgets them. Use one file per MCP server.",
    )
    require_listed: bool = Field(
        default=False,
        description="Proxies: refuse a call to a tool the server has not listed yet, because "
        "its annotations and definition are still unknown.",
    )

    _off = field_validator("pinning", mode="before")(_yaml_off)


class TasksConfig(_Strict):
    """Handling of the ``io.modelcontextprotocol/tasks`` extension."""

    bind_to_agent: bool = Field(
        default=True,
        description="Only the agent whose tools/call created a task may get, update or "
        "cancel it. Unknown task ids are refused.",
    )
    ttl_seconds: float = Field(
        default=3600.0, gt=0, description="How long the gateway remembers a task."
    )
    store: Literal["memory", "redis"] = Field(
        default="memory",
        description="Where task ownership lives. memory is per process; redis is shared by "
        "every replica, so tasks/get|update|cancel work without sticky routing.",
    )
    store_url: str | None = Field(default=None, description="store: redis: redis://...")

    @model_validator(mode="after")
    def _store_url_required(self) -> TasksConfig:
        if self.store == "redis" and not self.store_url:
            raise ValueError("tasks.store: redis needs tasks.store_url")
        return self


class UpstreamConfig(_Strict):
    """The real MCP server that the gateway protects."""

    command: list[str] | None = Field(default=None, description="stdio server command + args.")
    env: dict[str, str] = Field(default_factory=dict)
    cwd: str | None = None
    url: str | None = Field(default=None, description="Streamable HTTP / SSE endpoint URL.")
    headers: dict[str, str] = Field(default_factory=dict)

    @field_validator("command", mode="before")
    @classmethod
    def _split_command(cls, value: Any) -> Any:
        if isinstance(value, str):
            import shlex

            return shlex.split(value)
        return value


class SentinelConfig(_Strict):
    version: int = 1
    default_agent: str = "default"
    default_action: Literal["allow", "deny"] = Field(
        default="deny",
        description="What happens to a tool that no allow/deny rule mentions.",
    )
    enforcement_mode: EnforcementMode = Field(
        default="enforce",
        description="enforce: denied calls are blocked. shadow: calls that policy, the "
        "injection scanner or a rate limit would block are written to the audit trail as "
        "shadow_blocked and allowed to run. Use it to trial a new policy on live traffic.",
    )
    agents: dict[str, AgentPolicy] = Field(default_factory=dict)
    scanner: ScannerConfig = Field(default_factory=ScannerConfig)
    hitl: HitlConfig = Field(default_factory=HitlConfig)
    audit: AuditConfig = Field(default_factory=AuditConfig)
    tasks: TasksConfig = Field(default_factory=TasksConfig)
    tools: ToolsConfig = Field(default_factory=ToolsConfig)
    upstream: UpstreamConfig = Field(default_factory=UpstreamConfig)

    @model_validator(mode="after")
    def _check_inheritance(self) -> SentinelConfig:
        for name, agent in self.agents.items():
            for parent in agent.inherits:
                if parent not in self.agents:
                    raise ValueError(f"agent {name!r} inherits unknown agent {parent!r}")
        done: set[str] = set()

        def visit(name: str, path: tuple[str, ...]) -> None:
            if name in path:
                cycle = " -> ".join((*path[path.index(name) :], name))
                raise ValueError(f"agent inheritance cycle: {cycle}")
            if name in done:
                return
            for parent in self.agents[name].inherits:
                visit(parent, (*path, name))
            done.add(name)

        for agent_name in self.agents:
            visit(agent_name, ())
        return self

    @classmethod
    def from_yaml(cls, path: str | os.PathLike[str]) -> SentinelConfig:
        return load_config(path)

    @classmethod
    def from_yaml_string(cls, text: str) -> SentinelConfig:
        data = yaml.safe_load(text) or {}
        if not isinstance(data, dict):
            raise ValueError("config must be a YAML mapping")
        return cls.model_validate(_expand_env(data))


_ENV_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


def _expand_env(value: Any) -> Any:
    """Expand ``${VAR}`` and ``${VAR:-default}`` in every string of the config."""
    if isinstance(value, str):
        return _ENV_RE.sub(lambda m: os.environ.get(m.group(1), m.group(2) or ""), value)
    if isinstance(value, list):
        return [_expand_env(v) for v in value]
    if isinstance(value, dict):
        return {k: _expand_env(v) for k, v in value.items()}
    return value


def load_config(path: str | os.PathLike[str]) -> SentinelConfig:
    """Load and validate a ``sentinel.yaml`` file."""
    text = Path(path).read_text(encoding="utf-8")
    return SentinelConfig.from_yaml_string(text)
