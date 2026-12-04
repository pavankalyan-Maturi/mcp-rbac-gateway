"""Redis and Postgres approval stores and the shared task store.

The unit tests run against in-memory fakes: ``fakeredis`` (which runs the real
Lua scripts and pub/sub) and a small SQLite-backed stand-in for a psycopg
pool. Set ``MCP_RBAC_GATEWAY_TEST_REDIS_URL`` and/or
``MCP_RBAC_GATEWAY_TEST_POSTGRES_DSN`` to run the same tests against real
servers too.
"""

from __future__ import annotations

import asyncio
import os
import sqlite3
import threading
import time
import uuid
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from mcp_rbac_gateway import (
    ApprovalBroker,
    ApprovalRequest,
    ApprovalResponse,
    ApprovalStatus,
    ApprovalStore,
    AutoApprover,
    RedisTaskStore,
    Sentinel,
    SentinelConfig,
    TaskRegistry,
)
from mcp_rbac_gateway.approvals import PostgresApprovalStore, RedisApprovalStore
from mcp_rbac_gateway.hitl import store_from_config
from mcp_rbac_gateway.mcp import MemoryTaskStore, TaskRecord, TaskStore
from mcp_rbac_gateway.proxy import MessageInterceptor

fakeredis = pytest.importorskip("fakeredis")
psycopg = pytest.importorskip("psycopg")

REDIS_URL = os.environ.get("MCP_RBAC_GATEWAY_TEST_REDIS_URL")
POSTGRES_DSN = os.environ.get("MCP_RBAC_GATEWAY_TEST_POSTGRES_DSN")


# ----------------------------------------------------------- Postgres fake


class _FakeNotifyBus:
    """Delivers pg_notify() payloads to fake LISTEN connections, across threads."""

    def __init__(self) -> None:
        self.listeners: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[str], str]] = []
        self.sent: list[tuple[str, str]] = []
        self.lock = threading.Lock()

    def notify(self, channel: str, payload: str) -> None:
        with self.lock:
            self.sent.append((channel, payload))
            targets = [(lp, q) for lp, q, ch in self.listeners if ch == channel]
        for loop, queue in targets:
            loop.call_soon_threadsafe(queue.put_nowait, payload)


class _FakeCursor:
    def __init__(self, cur: sqlite3.Cursor, rows: list[Any] | None = None) -> None:
        self._cur = cur
        self._rows = rows
        self.rowcount = cur.rowcount

    def fetchone(self) -> Any:
        return self._rows[0] if self._rows else self._cur.fetchone()

    def fetchall(self) -> list[Any]:
        return self._rows if self._rows is not None else self._cur.fetchall()


class _FakePgConnection:
    """Enough of a psycopg connection for PostgresApprovalStore, on top of SQLite."""

    def __init__(self, db: sqlite3.Connection, bus: _FakeNotifyBus) -> None:
        self.db = db
        self.bus = bus
        self.pending_notifies: list[tuple[str, str]] = []

    def execute(self, query: Any, params: Any = ()) -> _FakeCursor:
        text = query if isinstance(query, str) else query.as_string(None)
        params = list(params)
        if text.startswith("SELECT pg_notify"):
            self.pending_notifies.append((params[0], params[1]))  # delivered on commit
            return _FakeCursor(self.db.execute("SELECT 1"))
        text = text.replace("%s", "?").replace("DOUBLE PRECISION", "REAL")
        if text.lstrip().startswith("CREATE"):
            for statement in filter(str.strip, text.split(";")):
                self.db.execute(statement)
            return _FakeCursor(self.db.execute("SELECT 1"))
        cur = self.db.execute(text, params)
        if "RETURNING" in text:
            rows = cur.fetchall()
            return _FakeCursor(cur, rows)
        return _FakeCursor(cur)


class FakePgPool:
    """A psycopg_pool.ConnectionPool stand-in: one transaction per ``connection()``."""

    def __init__(self) -> None:
        self.db = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
        self.bus = _FakeNotifyBus()
        self.lock = threading.Lock()  # SQLite: one writer at a time, like row locks would

    @contextmanager
    def connection(self) -> Iterator[_FakePgConnection]:
        with self.lock:
            conn = _FakePgConnection(self.db, self.bus)
            self.db.execute("BEGIN IMMEDIATE")
            try:
                yield conn
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
            self.db.execute("COMMIT")
        for channel, payload in conn.pending_notifies:
            self.bus.notify(channel, payload)

    def close(self) -> None:
        self.db.close()


class _Notify:
    def __init__(self, payload: str) -> None:
        self.payload = payload


class _FakeAsyncListenConnection:
    def __init__(self, bus: _FakeNotifyBus) -> None:
        self.bus = bus
        self.queue: asyncio.Queue[str] = asyncio.Queue()
        self.entry: Any = None

    async def execute(self, query: Any) -> None:
        channel = query.as_string(None).split(" ", 1)[1].strip('"')
        self.entry = (asyncio.get_running_loop(), self.queue, channel)
        with self.bus.lock:
            self.bus.listeners.append(self.entry)

    async def notifies(self) -> AsyncIterator[_Notify]:
        while True:
            yield _Notify(await self.queue.get())

    async def close(self) -> None:
        with self.bus.lock:
            if self.entry in self.bus.listeners:
                self.bus.listeners.remove(self.entry)


def fake_postgres_store(pool: FakePgPool, monkeypatch: pytest.MonkeyPatch) -> PostgresApprovalStore:
    async def connect(dsn: str, autocommit: bool = False) -> _FakeAsyncListenConnection:
        return _FakeAsyncListenConnection(pool.bus)

    monkeypatch.setattr(psycopg.AsyncConnection, "connect", connect)
    return PostgresApprovalStore("postgresql://fake", pool=pool)


# ------------------------------------------------------------- fixtures

StoreFactory = Callable[[], Any]


def _redis_fake_factory() -> tuple[StoreFactory, Callable[[], None]]:
    server = fakeredis.FakeServer()
    prefix = f"t{uuid.uuid4().hex[:8]}"

    def make() -> RedisApprovalStore:
        return RedisApprovalStore(
            client=fakeredis.FakeRedis(server=server),
            async_client_factory=lambda: fakeredis.FakeAsyncRedis(server=server),
            prefix=prefix,
        )

    return make, lambda: None


def _redis_real_factory() -> tuple[StoreFactory, Callable[[], None]]:
    assert REDIS_URL
    prefix = f"t{uuid.uuid4().hex[:8]}"
    return lambda: RedisApprovalStore(REDIS_URL, prefix=prefix), lambda: None


def _postgres_real_factory() -> tuple[StoreFactory, Callable[[], None]]:
    assert POSTGRES_DSN
    table = f"t_{uuid.uuid4().hex[:8]}"

    def drop() -> None:
        with psycopg.connect(POSTGRES_DSN, autocommit=True) as conn:
            conn.execute(f'DROP TABLE IF EXISTS "{table}"')

    return lambda: PostgresApprovalStore(POSTGRES_DSN, table=table, channel=table, max_size=4), drop


BACKENDS = [
    "redis-fake",
    "postgres-fake",
    pytest.param("redis", marks=pytest.mark.skipif(not REDIS_URL, reason="no test Redis")),
    pytest.param("postgres", marks=pytest.mark.skipif(not POSTGRES_DSN, reason="no test Postgres")),
]


@pytest.fixture(params=BACKENDS)
def replicas(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    """A factory of stores that all share one backend, like gateway replicas do."""
    if request.param == "redis-fake":
        make, cleanup = _redis_fake_factory()
    elif request.param == "postgres-fake":
        pool = FakePgPool()
        make, cleanup = (lambda: fake_postgres_store(pool, monkeypatch)), pool.close
    elif request.param == "redis":
        make, cleanup = _redis_real_factory()
    else:
        make, cleanup = _postgres_real_factory()
    made: list[Any] = []

    def factory() -> Any:
        store = make()
        made.append(store)
        return store

    yield factory
    for store in made:
        if not isinstance(store.__dict__.get("pool"), FakePgPool):
            store.close()
        elif store._hub is not None:
            store._hub.close()
    cleanup()


def _request(tenant: str | None = None, timeout: float = 60.0, **kw: Any) -> ApprovalRequest:
    return ApprovalRequest(
        agent_id="ops",
        tool="delete_db",
        arguments={"name": "prod"},
        reason="needs approval",
        tenant_id=tenant,
        timeout_seconds=timeout,
        **kw,
    )


# ------------------------------------------------------ approval stores


def test_implements_the_protocol(replicas: Any) -> None:
    store = replicas()
    assert isinstance(store, ApprovalStore)
    assert callable(store.wait_for_change)


def test_put_get_and_list_pending_across_replicas(replicas: Any) -> None:
    a, b = replicas(), replicas()
    first = _request("acme", created_at=time.time() - 2)
    second = _request("globex", created_at=time.time() - 1)
    a.put(first)
    a.put(second)
    record = b.get(first.id)
    assert record is not None and record.status is ApprovalStatus.PENDING
    assert record.request == first
    assert [r.id for r in b.list_pending()] == [first.id, second.id]
    assert [r.id for r in b.list_pending("acme")] == [first.id]
    assert b.get("nope") is None


def test_resolve_is_first_writer_wins(replicas: Any) -> None:
    stores = [replicas() for _ in range(4)]
    request = _request()
    stores[0].put(request)
    barrier = threading.Barrier(8)
    wins: list[str] = []

    def decide(i: int) -> None:
        response = ApprovalResponse(approved=i % 2 == 0, approver=f"admin-{i}")
        barrier.wait()
        if stores[i % 4].resolve(request.id, response):
            wins.append(f"admin-{i}")

    threads = [threading.Thread(target=decide, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(wins) == 1
    record = stores[1].get(request.id)
    assert record is not None and record.response is not None
    assert record.response.approver == wins[0]
    expected = ApprovalStatus.APPROVED if record.response.approved else ApprovalStatus.DENIED
    assert record.status is expected
    assert stores[2].list_pending() == []
    assert not stores[3].resolve(request.id, ApprovalResponse(approved=True))


def test_expired_requests_cannot_be_resolved(replicas: Any) -> None:
    store = replicas()
    old = _request(timeout=1.0, created_at=time.time() - 5)
    live = _request()
    store.put(old)
    store.put(live)
    record = store.get(old.id)
    assert record is not None and record.status is ApprovalStatus.EXPIRED
    assert not store.resolve(old.id, ApprovalResponse(approved=True))
    assert [r.id for r in store.list_pending()] == [live.id]
    assert store.expire() == [old.id]
    assert store.expire() == []
    record = store.get(old.id)
    assert record is not None and record.status is ApprovalStatus.EXPIRED
    assert record.resolved_at is not None


async def test_wait_for_change_wakes_on_another_replicas_decision(replicas: Any) -> None:
    waiter, decider = replicas(), replicas()
    request = _request()
    waiter.put(request)
    await waiter.wait_for_change("warm-up", 0.2)  # start the listener
    started = time.monotonic()
    task = asyncio.create_task(waiter.wait_for_change(request.id, 10.0))
    await asyncio.sleep(0.05)
    assert not task.done()
    await asyncio.to_thread(decider.resolve, request.id, ApprovalResponse(approved=True))
    await asyncio.wait_for(task, 5.0)
    assert time.monotonic() - started < 3.0


async def test_wait_for_change_only_wakes_the_matching_request(replicas: Any) -> None:
    store = replicas()
    mine, other = _request(), _request()
    store.put(mine)
    store.put(other)
    await store.wait_for_change("warm-up", 0.2)
    task = asyncio.create_task(store.wait_for_change(mine.id, 10.0))
    await asyncio.sleep(0.05)
    await asyncio.to_thread(store.resolve, other.id, ApprovalResponse(approved=False))
    await asyncio.sleep(0.3)
    assert not task.done()
    await asyncio.to_thread(store.resolve, mine.id, ApprovalResponse(approved=True))
    await asyncio.wait_for(task, 5.0)


async def test_wait_for_change_times_out_quietly(replicas: Any) -> None:
    store = replicas()
    started = time.monotonic()
    await store.wait_for_change("nothing-happens", 0.2)
    assert 0.15 <= time.monotonic() - started < 2.0


async def test_expire_wakes_waiters(replicas: Any) -> None:
    store = replicas()
    request = _request(timeout=0.3)
    store.put(request)
    await store.wait_for_change("warm-up", 0.2)
    task = asyncio.create_task(store.wait_for_change(request.id, 10.0))
    await asyncio.sleep(0.4)
    assert await asyncio.to_thread(store.expire) == [request.id]
    await asyncio.wait_for(task, 5.0)


async def test_broker_wait_is_woken_without_polling(replicas: Any) -> None:
    # A poll interval far longer than the test: only a pub/sub or NOTIFY wakeup can finish it.
    waiting = ApprovalBroker(replicas(), poll_interval=30.0, max_poll_interval=30.0)
    deciding = ApprovalBroker(replicas())
    request = _request()
    waiting.register(request)
    await waiting.store.wait_for_change("warm-up", 0.2)  # type: ignore[attr-defined]
    task = asyncio.create_task(waiting.wait(request.id))
    await asyncio.sleep(0.1)
    assert deciding.resolve(request.id, ApprovalResponse(approved=True, approver="alice"))
    response = await asyncio.wait_for(task, 5.0)
    assert response.approved and response.approver == "alice"


def test_redis_store_without_async_client_still_works() -> None:
    server = fakeredis.FakeServer()
    store = RedisApprovalStore(client=fakeredis.FakeRedis(server=server))
    request = _request()
    store.put(request)

    async def wait() -> None:
        await store.wait_for_change(request.id, 0.05)  # falls back to sleeping

    asyncio.run(wait())
    assert store.resolve(request.id, ApprovalResponse(approved=True))


def test_postgres_notifies_only_the_winner(monkeypatch: pytest.MonkeyPatch) -> None:
    pool = FakePgPool()
    store = fake_postgres_store(pool, monkeypatch)
    request = _request()
    store.put(request)
    assert store.resolve(request.id, ApprovalResponse(approved=True))
    assert not store.resolve(request.id, ApprovalResponse(approved=False))
    assert pool.bus.sent == [(store.channel, request.id)]


def test_postgres_rolls_back_notify_with_the_transaction(monkeypatch: pytest.MonkeyPatch) -> None:
    pool = FakePgPool()
    store = fake_postgres_store(pool, monkeypatch)
    with pytest.raises(RuntimeError), pool.connection() as conn:
        conn.execute("SELECT pg_notify(%s, %s)", ("c", "x"))
        raise RuntimeError
    assert pool.bus.sent == []
    store.put(_request())  # the pool is still usable


# ------------------------------------------------------------ config


def test_config_requires_a_url_for_shared_stores() -> None:
    with pytest.raises(ValueError, match="store_url"):
        SentinelConfig.model_validate({"hitl": {"store": "redis"}})
    with pytest.raises(ValueError, match="store_url"):
        SentinelConfig.model_validate({"hitl": {"store": "postgres"}})
    with pytest.raises(ValueError, match="store_url"):
        SentinelConfig.model_validate({"tasks": {"store": "redis"}})


def test_store_from_config_builds_a_redis_store() -> None:
    cfg = SentinelConfig.model_validate(
        {"hitl": {"store": "redis", "store_url": "redis://localhost:1/0"}}
    )
    store = store_from_config(cfg.hitl, "unused.db")  # connects lazily
    assert isinstance(store, RedisApprovalStore)
    store.close()


def test_sentinel_builds_a_redis_task_store(tmp_path: Path) -> None:
    cfg = SentinelConfig.model_validate(
        {
            "tasks": {"store": "redis", "store_url": "redis://localhost:1/0"},
            "audit": {"path": str(tmp_path / "a.db")},
        }
    )
    sentinel = Sentinel(cfg)
    assert isinstance(sentinel.tasks.store, RedisTaskStore)
    sentinel.close()


# ------------------------------------------------------------ task store


@pytest.fixture(
    params=[
        "fake",
        pytest.param("real", marks=pytest.mark.skipif(not REDIS_URL, reason="no test Redis")),
    ]
)
def task_store_factory(request: pytest.FixtureRequest) -> Callable[[], TaskStore]:
    if request.param == "fake":
        server = fakeredis.FakeServer()
        return lambda: RedisTaskStore(client=fakeredis.FakeRedis(server=server))
    assert REDIS_URL
    prefix = f"t{uuid.uuid4().hex[:8]}"
    return lambda: RedisTaskStore(REDIS_URL, prefix=prefix)


def test_task_registry_defaults_to_memory() -> None:
    registry = TaskRegistry()
    assert isinstance(registry.store, MemoryTaskStore)
    registry.add("t1", "ops", "slow_job")
    assert len(registry) == 1
    registry.discard("t1")
    assert registry.get("t1") is None


def test_redis_task_store_round_trip_and_expiry(
    task_store_factory: Callable[[], TaskStore],
) -> None:
    a, b = task_store_factory(), task_store_factory()
    assert isinstance(a, TaskStore)
    a.put(TaskRecord("t1", "ops", "slow_job", expires=time.time() + 60))
    record = b.get("t1")
    assert record is not None and (record.agent_id, record.tool) == ("ops", "slow_job")
    a.put(TaskRecord("old", "ops", "slow_job", expires=time.time() - 1))
    assert b.get("old") is None
    b.delete("t1")
    assert a.get("t1") is None
    registry = TaskRegistry(store=b)
    with pytest.raises(TypeError):
        len(registry)


CONFIG = """
default_agent: guest
default_action: deny
agents:
  guest: { allow: ["slow_*"] }
  intruder: { allow: ["slow_*"] }
hitl: { mode: auto_approve }
audit: { enabled: false }
"""

TASK_META = {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}


def _replica(store: TaskStore) -> Sentinel:
    return Sentinel(
        SentinelConfig.from_yaml_string(CONFIG), approver=AutoApprover(True), task_store=store
    )


async def _create_task(replica: Sentinel, task_id: str) -> None:
    interceptor = MessageInterceptor(replica, agent_id="guest", transport="http")
    call = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "slow_job", "arguments": {}, "_meta": TASK_META},
    }
    out = await interceptor.on_client_message(call)
    assert out.forward is not None
    handle = {"resultType": "task", "taskId": task_id, "status": "working"}
    await interceptor.on_server_message({"jsonrpc": "2.0", "id": 1, "result": handle})


async def _task_request(replica: Sentinel, agent: str, method: str, task_id: str) -> Any:
    interceptor = MessageInterceptor(replica, agent_id=agent, transport="http")
    msg = {
        "jsonrpc": "2.0",
        "id": 2,
        "method": method,
        "params": {"taskId": task_id, "_meta": TASK_META},
    }
    return await interceptor.on_client_message(msg)


@pytest.mark.parametrize("method", ["tasks/get", "tasks/update", "tasks/cancel"])
async def test_task_ownership_works_across_replicas(
    task_store_factory: Callable[[], TaskStore], method: str
) -> None:
    replica_a = _replica(task_store_factory())
    replica_b = _replica(task_store_factory())
    await _create_task(replica_a, "task-42")

    # The owner reaches replica B (no sticky routing): allowed and attributed to the tool.
    allowed = await _task_request(replica_b, "guest", method, "task-42")
    assert allowed.forward is not None and allowed.respond is None
    record = replica_b.tasks.get("task-42")
    assert record is not None and record.tool == "slow_job"

    # Another agent, or an id nobody created, is refused on any replica.
    for agent, task_id in (("intruder", "task-42"), ("guest", "made-up")):
        refused = await _task_request(replica_b, agent, method, task_id)
        assert refused.forward is None
        assert refused.respond is not None and refused.respond["error"]["code"] == -32602


async def test_memory_task_store_is_per_replica() -> None:
    replica_a = _replica(MemoryTaskStore())
    replica_b = _replica(MemoryTaskStore())
    await _create_task(replica_a, "task-1")
    refused = await _task_request(replica_b, "guest", "tasks/get", "task-1")
    assert refused.forward is None


async def test_submitted_request_is_woken_by_another_replica(replicas: Any) -> None:
    # submit() (the api/webhook approvers' path) keeps a local future; a decision made on
    # another replica must still wake it through the store, not after the poll interval.
    waiting = ApprovalBroker(replicas(), poll_interval=30.0, max_poll_interval=30.0)
    deciding = ApprovalBroker(replicas())
    request = _request()
    waiting.submit(request)
    await waiting.store.wait_for_change("warm-up", 0.2)  # type: ignore[attr-defined]
    task = asyncio.create_task(waiting.wait(request.id))
    await asyncio.sleep(0.1)
    assert deciding.resolve(request.id, ApprovalResponse(approved=True, approver="bob"))
    response = await asyncio.wait_for(task, 5.0)
    assert response.approved and response.approver == "bob"


async def test_submitted_request_still_resolves_locally(replicas: Any) -> None:
    broker = ApprovalBroker(replicas(), poll_interval=30.0, max_poll_interval=30.0)
    request = _request()
    broker.submit(request)
    task = asyncio.create_task(broker.wait(request.id))
    await asyncio.sleep(0.05)
    assert broker.resolve(request.id, ApprovalResponse(approved=False, approver="carol"))
    response = await asyncio.wait_for(task, 5.0)
    assert not response.approved and response.approver == "carol"
