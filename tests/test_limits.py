"""Per-agent rate limiting and runaway-loop detection."""

from __future__ import annotations

import asyncio
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from mcp_rbac_gateway import (
    AuditDecision,
    AuditLog,
    AutoApprover,
    CallLimiter,
    MessageInterceptor,
    PolicyEngine,
    Sentinel,
    SentinelConfig,
    ToolBlockedError,
    ToolDenial,
    call_context,
)
from mcp_rbac_gateway.config import AuditConfig, parse_rate_limit
from mcp_rbac_gateway.limiter import canonical_arguments

YAML = """
default_action: deny
agents:
  base:
    allow: ["*"]
    rate_limit: 3/minute
    max_consecutive_identical_calls: 2
  worker:
    inherits: [base]
    arguments:
      "search_*":
        rate_limit: 5/10s
        query: { max_length: 50 }
      "ping":
        rate_limit: unlimited
        max_consecutive_identical_calls: 0
  child:
    inherits: [worker]
    max_consecutive_identical_calls: 4
  free:
    allow: ["*"]
  denier:
    allow: ["*"]
    deny: ["forbidden"]
    rate_limit: 1/minute
hitl:
  mode: auto_approve
"""


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture
def cfg() -> SentinelConfig:
    return SentinelConfig.from_yaml_string(YAML)


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def limiter(cfg: SentinelConfig, clock: FakeClock) -> CallLimiter:
    return CallLimiter(PolicyEngine(cfg), clock=clock)


@pytest.fixture
def sentinel(cfg: SentinelConfig, clock: FakeClock) -> Sentinel:
    s = Sentinel(cfg, approver=AutoApprover(True), audit=False)
    s.limiter.clock = clock
    return s


def decision(hit: Any) -> AuditDecision | None:
    return hit.decision if hit is not None else None


# ------------------------------------------------------------------- config


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("20/minute", (20, 60.0)),
        ("100/hour", (100, 3600.0)),
        ("5/10s", (5, 10.0)),
        ("2 / 1.5 minutes", (2, 90.0)),
        ("1/day", (1, 86400.0)),
        ("7/hrs", (7, 3600.0)),
        (" UNLIMITED ", None),
    ],
)
def test_parse_rate_limit(text: str, expected: tuple[int, float] | None) -> None:
    assert parse_rate_limit(text) == expected


@pytest.mark.parametrize("text", ["", "20", "0/minute", "5/0s", "5/ms", "5/fortnight", "-1/s"])
def test_parse_rate_limit_rejects(text: str) -> None:
    with pytest.raises(ValueError):
        parse_rate_limit(text)


@pytest.mark.parametrize(
    "agent",
    [
        {"rate_limit": "lots/minute"},
        {"rate_limit": 20},
        {"max_consecutive_identical_calls": -1},
        {"max_consecutive_identical_calls": "3"},
        {"max_consecutive_identical_calls": True},
        {"arguments": {"t": {"rate_limit": "fast"}}},
        {"arguments": {"t": {"max_consecutive_identical_calls": 1.5}}},
        {"tool_limits": {"t": {"rate_limt": "1/s"}}},
        {
            "arguments": {"t": {"rate_limit": "1/s"}},
            "tool_limits": {"t": {"rate_limit": "2/s"}},
        },
    ],
)
def test_invalid_limits_fail_loudly(agent: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        SentinelConfig.model_validate({"agents": {"a": agent}})


def test_limit_keys_are_lifted_out_of_arguments(cfg: SentinelConfig) -> None:
    worker = cfg.agents["worker"]
    assert set(worker.arguments["search_*"]) == {"query"}
    assert worker.tool_limits["search_*"].rate_limit == "5/10s"
    assert worker.tool_limits["ping"].max_consecutive_identical_calls == 0
    # A mapping under a reserved name is still an argument constraint.
    cfg2 = SentinelConfig.model_validate(
        {"agents": {"a": {"arguments": {"t": {"rate_limit": {"max_length": 3}}}}}}
    )
    assert cfg2.agents["a"].arguments["t"]["rate_limit"].max_length == 3
    assert cfg2.agents["a"].tool_limits == {}


def test_limits_resolve_through_globs_and_inheritance(cfg: SentinelConfig) -> None:
    policy = PolicyEngine(cfg)
    base = policy.call_limits("worker", "read_file")
    assert base.rate == (3, 60.0) and base.rate_rule == "agents.base.rate_limit"
    assert base.max_identical == 2
    search = policy.call_limits("worker", "search_web")
    assert search.rate == (5, 10.0)
    assert search.rate_rule == "agents.worker.arguments[search_*].rate_limit"
    assert search.max_identical == 2  # glob sets only the rate, loop limit is inherited
    ping = policy.call_limits("worker", "ping")
    assert not ping.active  # unlimited / 0 switch both off
    child = policy.call_limits("child", "read_file")
    assert child.max_identical == 4
    assert child.loop_rule == "agents.child.max_consecutive_identical_calls"
    assert child.rate == (3, 60.0)
    assert not policy.call_limits("free", "anything").active


# ------------------------------------------------------------------ limiter


def test_rate_window_blocks_then_resets(limiter: CallLimiter, clock: FakeClock) -> None:
    for i in range(3):
        assert limiter.check("base", "read", {"i": i}) is None
        clock.advance(1)
    hit = limiter.check("base", "read", {"i": 99})
    assert decision(hit) is AuditDecision.BLOCKED_RATE_LIMIT
    assert hit is not None and hit.retry_after_seconds == pytest.approx(57.0)
    assert "3/minute" in hit.reason and "agents.base.rate_limit" in hit.reason
    clock.advance(57)  # the first call leaves the window
    assert limiter.check("base", "read", {"i": 100}) is None
    assert decision(limiter.check("base", "read", {"i": 101})) is AuditDecision.BLOCKED_RATE_LIMIT


def test_sliding_window_frees_one_slot_at_a_time(limiter: CallLimiter, clock: FakeClock) -> None:
    for i in range(3):
        assert limiter.check("worker", "search_a", {"i": i}) is None
    clock.advance(5)
    assert limiter.check("worker", "search_a", {"i": 3}) is None
    assert limiter.check("worker", "search_a", {"i": 4}) is None
    hit = limiter.check("worker", "search_a", {"i": 5})
    assert hit is not None and hit.retry_after_seconds == pytest.approx(5.0)
    clock.advance(5)  # the three first calls expire, the two later ones stay
    for i in range(3):
        assert limiter.check("worker", "search_a", {"i": 10 + i}) is None
    assert limiter.check("worker", "search_a", {"i": 20}) is not None


def test_refused_calls_consume_nothing(limiter: CallLimiter, clock: FakeClock) -> None:
    for i in range(3):
        limiter.check("base", "read", {"i": i})
    for i in range(10):
        assert limiter.check("base", "read", {"x": i}) is not None
    clock.advance(60)
    for i in range(3):
        assert limiter.check("base", "read", {"y": i}) is None


def test_counts_are_per_tool_session_agent_and_tenant(limiter: CallLimiter) -> None:
    for i in range(3):
        assert limiter.check("base", "read", {"i": i}) is None
    assert limiter.check("base", "read", {"i": 9}) is not None
    for i in range(3):
        assert limiter.check("base", "other_tool", {"i": i}) is None
        assert limiter.check("base", "read", {"i": i}, session_id="s2") is None
        assert limiter.check("base", "read", {"i": i}, tenant_id="t2") is None
        assert limiter.check("worker", "read", {"i": i}) is None
    assert limiter.check("base", "read", {"i": 9}, tenant_id="t2") is not None


def test_consecutive_identical_calls_trip_the_loop_breaker(limiter: CallLimiter) -> None:
    args = {"b": 1, "a": [1, 2]}
    assert limiter.check("child", "read", args, session_id="s") is None
    # Key order does not matter: the canonical JSON is the same.
    assert limiter.check("child", "read", {"a": [1, 2], "b": 1}, session_id="s") is None
    assert limiter.check("child", "read", args, session_id="s") is None
    hit = limiter.check("worker", "read", args, session_id="s")  # worker: limit 2
    assert decision(hit) is AuditDecision.BLOCKED_LOOP
    assert hit is not None and hit.retry_after_seconds is None
    assert "3 times in a row" in hit.reason and "limit is 2" in hit.reason


def test_loop_limit_allows_exactly_n_and_resets_on_change(limiter: CallLimiter) -> None:
    for _ in range(2):
        assert limiter.check("base", "read", {"q": 1}, session_id="s") is None
    assert decision(limiter.check("base", "read", {"q": 1}, session_id="s")) is (
        AuditDecision.BLOCKED_LOOP
    )
    # Still blocked: refusals do not move the streak.
    assert limiter.check("base", "read", {"q": 1}, session_id="s") is not None
    # Same arguments, other tool: a different call, so the streak restarts.
    assert limiter.check("base", "read2", {"q": 1}, session_id="s") is None
    assert limiter.check("base", "read", {"q": 1}, session_id="s") is None


def test_loop_streak_is_per_session_or_agent_and_tenant(limiter: CallLimiter) -> None:
    for _ in range(2):
        limiter.check("base", "read", {"q": 1})  # no session: keyed by agent
    assert limiter.check("base", "read", {"q": 1}) is not None
    assert limiter.check("free", "read", {"q": 1}) is None  # other agent, no limit
    assert limiter.check("worker", "read", {"q": 1}) is None  # other agent, own streak
    assert limiter.check("base", "read", {"q": 1}, tenant_id="t2") is None
    assert limiter.check("base", "read", {"q": 1}, session_id="fresh") is None


def test_session_streak_is_shared_by_agents_in_the_session(limiter: CallLimiter) -> None:
    assert limiter.check("base", "read", {"q": 1}, session_id="s") is None
    assert limiter.check("worker", "read", {"q": 1}, session_id="s") is None
    assert limiter.check("base", "read", {"q": 1}, session_id="s") is not None


def test_peek_does_not_count(limiter: CallLimiter) -> None:
    for _ in range(10):
        assert limiter.check("base", "read", {"q": 1}, consume=False) is None
    assert limiter.check("base", "read", {"q": 1}) is None


def test_reset_and_lru_bound(cfg: SentinelConfig, clock: FakeClock) -> None:
    limiter = CallLimiter(PolicyEngine(cfg), clock=clock, max_keys=2)
    for tenant in ("a", "b", "c"):
        for i in range(3):
            limiter.check("base", "read", {"i": i}, tenant_id=tenant)
    assert len(limiter._windows) == 2 and len(limiter._streaks) == 2
    assert limiter.check("base", "read", {"i": 9}, tenant_id="a") is None  # evicted
    assert limiter.check("base", "read", {"i": 9}, tenant_id="c") is not None
    limiter.reset(tenant_id="c")
    assert limiter.check("base", "read", {"i": 9}, tenant_id="c") is None
    limiter.reset()
    assert not limiter._windows and not limiter._streaks


def test_reset_by_session(limiter: CallLimiter) -> None:
    for _ in range(2):
        limiter.check("base", "read", {"q": 1}, session_id="s", tenant_id="t")
    limiter.reset(session_id="s")
    assert limiter.check("base", "read", {"q": 1}, session_id="s", tenant_id="t") is None


def test_canonical_arguments() -> None:
    assert canonical_arguments({"b": 1, "a": "é"}) == '{"a":"é","b":1}'
    assert canonical_arguments({"p": Path("/x")}) == '{"p":"/x"}'


# ------------------------------------------------------------------ gateway


async def test_check_call_returns_rate_limit_verdict(sentinel: Sentinel) -> None:
    for i in range(3):
        assert (await sentinel.check_call("base", "read", {"i": i})).allowed
    v = await sentinel.check_call("base", "read", {"i": 3})
    assert v.decision is AuditDecision.BLOCKED_RATE_LIMIT and not v.allowed
    assert v.retry_after_seconds == pytest.approx(60.0)


async def test_policy_denials_do_not_consume_budget(sentinel: Sentinel) -> None:
    for _ in range(5):
        v = await sentinel.check_call("denier", "forbidden", {})
        assert v.decision is AuditDecision.BLOCKED_POLICY
    assert (await sentinel.check_call("denier", "ok", {})).allowed


async def test_denials_for_the_model(sentinel: Sentinel) -> None:
    @sentinel.guard(agent_id="base", on_block="result")
    async def read(q: int) -> str:
        return f"r{q}"

    with call_context(session_id="conv"):
        assert await read(q=1) == "r1"
        assert await read(q=1) == "r1"
        loop = await read(q=1)
        assert isinstance(loop, ToolDenial)
        assert loop.decision is AuditDecision.BLOCKED_LOOP and loop.retryable is False
        assert loop.retry_after_seconds is None
        assert "Do not repeat it" in loop.hint
        assert await read(q=2) == "r2"
        rate = await read(q=3)
    assert isinstance(rate, ToolDenial)
    assert rate.decision is AuditDecision.BLOCKED_RATE_LIMIT and rate.retryable is True
    assert rate.retry_after_seconds == pytest.approx(60.0)
    text = rate.to_text()
    assert "retryable: true" in text and "retry_after_seconds: 60" in text
    assert "retry_after_seconds" in rate.hint

    # Rate windows are per session: the same calls outside "conv" have their own budget.
    assert await read(q=3) == "r3"
    with call_context(session_id="conv"), pytest.raises(ToolBlockedError) as exc:
        await sentinel.call("read", {"q": 4}, lambda a: asyncio.sleep(0), agent_id="base")
    assert exc.value.decision is AuditDecision.BLOCKED_RATE_LIMIT
    assert exc.value.denial().retry_after_seconds == pytest.approx(60.0)


async def test_blocks_are_audited(cfg: SentinelConfig, tmp_path: Path) -> None:
    log = AuditLog.from_config(AuditConfig(path=str(tmp_path / "a.db")))
    s = Sentinel(cfg, approver=AutoApprover(True), audit=log)

    async def run(a: dict[str, Any]) -> str:
        return "ok"

    with call_context(tenant_id="acme", session_id="s1"):
        for _ in range(3):
            await s.call("read", {"q": 1}, run, agent_id="base", on_block="result")
        for i in range(3):
            await s.call("read", {"q": i + 10}, run, agent_id="base", on_block="result")
    rows = log.query(tenant_id="acme")
    decisions = sorted(r.decision.value for r in rows)
    assert decisions.count("blocked_loop") == 1
    assert decisions.count("blocked_rate_limit") == 2
    assert decisions.count("allowed") == 3
    summary = log.summary()
    assert summary.agents[0].blocked == 3
    assert {r.decision for r in log.query(blocked_only=True)} == {
        AuditDecision.BLOCKED_LOOP,
        AuditDecision.BLOCKED_RATE_LIMIT,
    }
    s.close()


async def test_needs_approval_is_none_when_limited(cfg: SentinelConfig) -> None:
    cfg.agents["base"].require_approval = ["write"]
    s = Sentinel(cfg, approver=AutoApprover(True), audit=False)
    assert s.needs_approval("base", "write", {"q": 1}) is not None
    for i in range(3):
        await s.check_call("base", "write", {"q": i})
    assert s.needs_approval("base", "write", {"q": 9}) is None


async def test_proxy_uses_the_session_for_limits(sentinel: Sentinel) -> None:
    async def send(interceptor: MessageInterceptor, i: int) -> Any:
        msg = {
            "jsonrpc": "2.0",
            "id": i,
            "method": "tools/call",
            "params": {"name": "read", "arguments": {"q": 1}},
        }
        return await interceptor.on_client_message(msg)

    a = MessageInterceptor(sentinel, agent_id="base", session_id="A")
    b = MessageInterceptor(sentinel, agent_id="base", session_id="B")
    assert (await send(a, 1)).forward is not None
    assert (await send(a, 2)).forward is not None
    blocked = await send(a, 3)
    assert blocked.respond is not None
    text = blocked.respond["result"]["content"][0]["text"]
    assert "blocked_loop" in text
    assert (await send(b, 4)).forward is not None  # another session, own streak


# -------------------------------------------------------------- concurrency


async def test_concurrent_calls_admit_exactly_the_limit(sentinel: Sentinel) -> None:
    async def one(i: int) -> AuditDecision:
        await asyncio.sleep(0)
        return (await sentinel.check_call("base", "read", {"i": i})).decision

    results = await asyncio.gather(*(one(i) for i in range(50)))
    assert results.count(AuditDecision.ALLOWED) == 3
    assert results.count(AuditDecision.BLOCKED_RATE_LIMIT) == 47


async def test_concurrent_tenants_are_isolated(sentinel: Sentinel) -> None:
    async def one(tenant: str, i: int) -> tuple[str, AuditDecision]:
        with call_context(tenant_id=tenant, session_id="same-session-id"):
            await asyncio.sleep(0)
            v = await sentinel.check_call("worker", "search_docs", {"i": i})
        return tenant, v.decision

    tenants = ["acme", "globex", "initech"]
    results = await asyncio.gather(*(one(t, i) for t in tenants for i in range(20)))
    for tenant in tenants:
        allowed = [d for t, d in results if t == tenant and d is AuditDecision.ALLOWED]
        assert len(allowed) == 5


async def test_concurrent_identical_calls_hit_the_first_limit(sentinel: Sentinel) -> None:
    async def one() -> AuditDecision:
        with call_context(session_id="s"):
            await asyncio.sleep(0)
            return (await sentinel.check_call("free", "noop", {})).decision

    # "free" has no limits: nothing is ever blocked.
    assert set(await asyncio.gather(*(one() for _ in range(20)))) == {AuditDecision.ALLOWED}

    async def two() -> AuditDecision:
        with call_context(session_id="s"):
            await asyncio.sleep(0)
            return (await sentinel.check_call("child", "ping2", {"same": True})).decision

    results = await asyncio.gather(*(two() for _ in range(10)))
    assert results.count(AuditDecision.ALLOWED) == 3  # rate 3/minute wins before loop (4)
    assert results.count(AuditDecision.BLOCKED_RATE_LIMIT) == 7


def test_threads_admit_exactly_the_limit(cfg: SentinelConfig) -> None:
    limiter = CallLimiter(PolicyEngine(cfg))
    barrier = threading.Barrier(16)

    def one(i: int) -> bool:
        barrier.wait()
        return limiter.check("worker", "search_x", {"i": i}, tenant_id="t") is None

    with ThreadPoolExecutor(max_workers=16) as pool:
        admitted = list(pool.map(one, range(16)))
    assert admitted.count(True) == 5


def test_sync_api_is_limited(sentinel: Sentinel) -> None:
    results = [
        sentinel.call_sync("read", {"i": i}, lambda a: "ok", agent_id="base", on_block="result")
        for i in range(4)
    ]
    assert results[:3] == ["ok", "ok", "ok"]
    assert isinstance(results[3], ToolDenial)
    assert results[3].decision is AuditDecision.BLOCKED_RATE_LIMIT
