"""Approval requests and where pending ones are kept.

An :class:`ApprovalStore` holds pending approvals so that *any* process can
list and decide them, and a restart does not lose them:

* :class:`MemoryApprovalStore` - in-process (the 0.2 behaviour, the default).
* :class:`SqliteApprovalStore` - a table in a SQLite file (by default the
  audit database), shared by every gateway process on the machine or
  volume. WAL mode, atomic first-writer-wins decisions.
* :class:`RedisApprovalStore` - Redis hashes, shared by replicas on any
  host. Decisions are a Lua script (first writer wins), and waiters are woken
  through Redis pub/sub. Needs the ``redis`` extra.
* :class:`PostgresApprovalStore` - a Postgres table, shared by replicas on
  any host. Decisions are ``UPDATE ... WHERE status = 'pending'``, and waiters
  are woken through ``LISTEN/NOTIFY``. Needs the ``postgres`` extra.

The Redis and Postgres client libraries are imported only when one of those
stores is created, so the core install does not need them.

Writing your own store
----------------------
Implement the five methods of :class:`ApprovalStore`. ``resolve`` must be
atomic: of two concurrent calls for the same id, exactly one returns True
(in SQL: ``UPDATE ... SET status = ? WHERE id = ? AND status = 'pending'
AND expires_at > ?`` and check the row count). A store may also define
``async def wait_for_change(request_id, timeout) -> None`` that returns early
when the request may have changed (Postgres ``LISTEN/NOTIFY``, Redis
pub/sub). Waiters then use it instead of polling.
"""

from __future__ import annotations

import asyncio
import json
import logging
import sqlite3
import threading
import time
import uuid
import weakref
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from pydantic import BaseModel, Field

__all__ = [
    "ApprovalRecord",
    "ApprovalRequest",
    "ApprovalResponse",
    "ApprovalStatus",
    "ApprovalStore",
    "MemoryApprovalStore",
    "PostgresApprovalStore",
    "RedisApprovalStore",
    "SqliteApprovalStore",
]

logger = logging.getLogger("mcp_rbac_gateway.approvals")


class ApprovalRequest(BaseModel):
    id: str = Field(default_factory=lambda: uuid.uuid4().hex)
    agent_id: str
    tool: str
    arguments: dict[str, Any] = Field(description="Redacted arguments, safe to display.")
    reason: str
    created_at: float = Field(default_factory=time.time)
    timeout_seconds: float = 300.0
    tenant_id: str | None = None
    session_id: str | None = None
    request_id: str | None = Field(
        default=None, description="The tool-call id, as on the call's audit rows."
    )
    traceparent: str | None = None
    method: str = "tools/call"

    @property
    def expires_at(self) -> float:
        return self.created_at + self.timeout_seconds


class ApprovalResponse(BaseModel):
    approved: bool
    approver: str | None = None
    comment: str | None = None


class ApprovalStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"
    EXPIRED = "expired"


class ApprovalRecord(BaseModel):
    """A request plus its current state."""

    request: ApprovalRequest
    status: ApprovalStatus = ApprovalStatus.PENDING
    response: ApprovalResponse | None = None
    resolved_at: float | None = None

    def current(self, now: float | None = None) -> ApprovalRecord:
        """This record with ``expired`` applied if its deadline has passed."""
        now = time.time() if now is None else now
        if self.status is ApprovalStatus.PENDING and self.request.expires_at <= now:
            return self.model_copy(update={"status": ApprovalStatus.EXPIRED})
        return self


@runtime_checkable
class ApprovalStore(Protocol):
    def put(self, request: ApprovalRequest) -> None:
        """Store a new pending request."""

    def get(self, request_id: str) -> ApprovalRecord | None:
        """The request and its state (expired once past its deadline), or None."""

    def list_pending(self, scope: str | None = None) -> list[ApprovalRequest]:
        """Pending, unexpired requests, oldest first; ``scope`` filters by ``tenant_id``."""

    def resolve(self, request_id: str, response: ApprovalResponse) -> bool:
        """Decide a pending request. Atomic: only the first caller gets True."""

    def expire(self, now: float | None = None) -> list[str]:
        """Mark pending requests past their deadline as expired; returns their ids."""


def _status_for(response: ApprovalResponse) -> ApprovalStatus:
    return ApprovalStatus.APPROVED if response.approved else ApprovalStatus.DENIED


class MemoryApprovalStore:
    """Pending approvals in a dict. Lost on restart; visible to this process only.

    Decided and expired requests are kept for ``retention_seconds`` (so a late
    second decision gets a clear "already decided"), then dropped.
    """

    def __init__(self, retention_seconds: float = 3600.0) -> None:
        self.retention_seconds = retention_seconds
        self._records: dict[str, ApprovalRecord] = {}
        self._lock = threading.Lock()

    def put(self, request: ApprovalRequest) -> None:
        now = time.time()
        with self._lock:
            for key in [
                k
                for k, r in self._records.items()
                if (r.resolved_at or r.request.expires_at) + self.retention_seconds < now
            ]:
                del self._records[key]
            self._records[request.id] = ApprovalRecord(request=request)

    def get(self, request_id: str) -> ApprovalRecord | None:
        with self._lock:
            record = self._records.get(request_id)
        return record.current() if record else None

    def list_pending(self, scope: str | None = None) -> list[ApprovalRequest]:
        now = time.time()
        with self._lock:
            records = list(self._records.values())
        return [
            r.request
            for r in sorted(records, key=lambda r: r.request.created_at)
            if r.current(now).status is ApprovalStatus.PENDING
            and (scope is None or r.request.tenant_id == scope)
        ]

    def resolve(self, request_id: str, response: ApprovalResponse) -> bool:
        now = time.time()
        with self._lock:
            record = self._records.get(request_id)
            if record is None or record.current(now).status is not ApprovalStatus.PENDING:
                return False
            self._records[request_id] = record.model_copy(
                update={"status": _status_for(response), "response": response, "resolved_at": now}
            )
            return True

    def expire(self, now: float | None = None) -> list[str]:
        now = time.time() if now is None else now
        expired = []
        with self._lock:
            for key, record in self._records.items():
                if record.current(now).status is ApprovalStatus.EXPIRED and (
                    record.status is ApprovalStatus.PENDING
                ):
                    self._records[key] = record.model_copy(
                        update={"status": ApprovalStatus.EXPIRED, "resolved_at": now}
                    )
                    expired.append(key)
        return expired


_SCHEMA = """
CREATE TABLE IF NOT EXISTS approvals (
    id          TEXT PRIMARY KEY,
    tenant_id   TEXT,
    session_id  TEXT,
    request_id  TEXT,
    agent_id    TEXT NOT NULL,
    tool        TEXT NOT NULL,
    status      TEXT NOT NULL,
    request     TEXT NOT NULL,
    response    TEXT,
    created_at  REAL NOT NULL,
    expires_at  REAL NOT NULL,
    resolved_at REAL
);
CREATE INDEX IF NOT EXISTS idx_approvals_pending ON approvals (status, tenant_id, created_at);
"""


class SqliteApprovalStore:
    """Pending approvals in a SQLite table, shared by every process using the file.

    Usually the same file as the audit log. Decisions are a single conditional
    ``UPDATE``, so two replicas approving at once cannot both win.
    """

    def __init__(self, path: str | Path = ".sentinel/audit.db") -> None:
        self.path = Path(path)
        if str(self.path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(
            str(self.path), check_same_thread=False, timeout=10, isolation_level=None
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            if str(self.path) != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.executescript(_SCHEMA)

    def put(self, request: ApprovalRequest) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO approvals (id, tenant_id, session_id, request_id, agent_id, tool, "
                "status, request, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    request.id,
                    request.tenant_id,
                    request.session_id,
                    request.request_id,
                    request.agent_id,
                    request.tool,
                    ApprovalStatus.PENDING.value,
                    request.model_dump_json(),
                    request.created_at,
                    request.expires_at,
                ),
            )

    def get(self, request_id: str) -> ApprovalRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM approvals WHERE id = ?", (request_id,)
            ).fetchone()
        return self._record(row).current() if row else None

    def list_pending(self, scope: str | None = None) -> list[ApprovalRequest]:
        sql = "SELECT * FROM approvals WHERE status = 'pending' AND expires_at > ?"
        params: list[Any] = [time.time()]
        if scope is not None:
            sql += " AND tenant_id = ?"
            params.append(scope)
        with self._lock:
            rows = self._conn.execute(sql + " ORDER BY created_at", params).fetchall()
        return [ApprovalRequest.model_validate_json(r["request"]) for r in rows]

    def resolve(self, request_id: str, response: ApprovalResponse) -> bool:
        now = time.time()
        with self._lock:
            cur = self._conn.execute(
                "UPDATE approvals SET status = ?, response = ?, resolved_at = ? "
                "WHERE id = ? AND status = 'pending' AND expires_at > ?",
                (_status_for(response).value, response.model_dump_json(), now, request_id, now),
            )
            return cur.rowcount == 1

    def expire(self, now: float | None = None) -> list[str]:
        now = time.time() if now is None else now
        expired: list[str] = []
        with self._lock:
            ids = [
                r["id"]
                for r in self._conn.execute(
                    "SELECT id FROM approvals WHERE status = 'pending' AND expires_at <= ?", (now,)
                ).fetchall()
            ]
            for request_id in ids:
                cur = self._conn.execute(
                    "UPDATE approvals SET status = 'expired', resolved_at = ? "
                    "WHERE id = ? AND status = 'pending'",
                    (now, request_id),
                )
                if cur.rowcount == 1:
                    expired.append(request_id)
        return expired

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @staticmethod
    def _record(row: sqlite3.Row) -> ApprovalRecord:
        response = row["response"]
        return ApprovalRecord(
            request=ApprovalRequest.model_validate_json(row["request"]),
            status=ApprovalStatus(row["status"]),
            response=ApprovalResponse.model_validate(json.loads(response)) if response else None,
            resolved_at=row["resolved_at"],
        )


# ------------------------------------------------------------ change wakeups

Dispatch = Callable[[str], None]


@dataclass
class _LoopListener:
    task: asyncio.Task[None] | None = None
    waiters: dict[str, set[asyncio.Event]] = field(default_factory=dict)


class _ChangeHub:
    """Runs one change listener per event loop and wakes the waiters it names.

    ``listen(dispatch)`` subscribes to the backend (a Redis channel, a
    Postgres ``LISTEN``) and calls ``dispatch(request_id)`` for each change
    until it is cancelled. Waiters block on an :class:`asyncio.Event` for their
    request id, with a timeout, so a lost message or a broken connection only
    costs one poll interval: the broker re-reads the store after every wait.
    """

    def __init__(self, listen: Callable[[Dispatch], Awaitable[None]]) -> None:
        self._listen = listen
        self._loops: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, _LoopListener] = (
            weakref.WeakKeyDictionary()
        )
        self._lock = threading.Lock()

    async def wait(self, request_id: str, timeout: float) -> None:
        loop = asyncio.get_running_loop()
        with self._lock:
            state = self._loops.get(loop)
            if state is None:
                state = self._loops[loop] = _LoopListener()
        if state.task is None or state.task.done():
            state.task = loop.create_task(self._run(state))
        event = asyncio.Event()
        state.waiters.setdefault(request_id, set()).add(event)
        try:
            await asyncio.wait_for(event.wait(), timeout)
        except asyncio.TimeoutError:
            pass
        finally:
            waiters = state.waiters.get(request_id)
            if waiters is not None:
                waiters.discard(event)
                if not waiters:
                    del state.waiters[request_id]

    async def _run(self, state: _LoopListener) -> None:
        def dispatch(request_id: str) -> None:
            for event in state.waiters.get(request_id, ()):
                event.set()

        try:
            await self._listen(dispatch)
        except asyncio.CancelledError:
            raise
        except Exception:
            # Waiters fall back to their timeouts; the next wait() restarts us.
            logger.warning(
                "approval change listener failed; falling back to polling", exc_info=True
            )
            await asyncio.sleep(1.0)

    def close(self) -> None:
        """Stop the listeners (each on its own loop, if that loop is still running)."""
        with self._lock:
            states = list(self._loops.items())
            self._loops = weakref.WeakKeyDictionary()
        for loop, state in states:
            task = state.task
            if task is not None and not task.done() and not loop.is_closed():
                loop.call_soon_threadsafe(task.cancel)


def _payload_text(data: Any) -> str:
    return data.decode() if isinstance(data, (bytes, bytearray)) else str(data)


async def _aclose(obj: Any) -> None:
    close = getattr(obj, "aclose", None) or getattr(obj, "close", None)
    if close is not None:
        result = close()
        if asyncio.iscoroutine(result):
            await result


# --------------------------------------------------------------------- Redis

# KEYS[1] record hash, KEYS[2] pending zset.
# ARGV: status, response json, now, request id, channel.
_REDIS_RESOLVE = """
if redis.call('HGET', KEYS[1], 'status') ~= 'pending' then return 0 end
if tonumber(redis.call('HGET', KEYS[1], 'expires_at')) <= tonumber(ARGV[3]) then return 0 end
redis.call('HSET', KEYS[1], 'status', ARGV[1], 'response', ARGV[2], 'resolved_at', ARGV[3])
redis.call('ZREM', KEYS[2], ARGV[4])
redis.call('PUBLISH', ARGV[5], ARGV[4])
return 1
"""

# KEYS[1] pending zset. ARGV: now, record key prefix, channel.
_REDIS_EXPIRE = """
local out = {}
for _, id in ipairs(redis.call('ZRANGE', KEYS[1], 0, -1)) do
  local key = ARGV[2] .. id
  local status = redis.call('HGET', key, 'status')
  if status ~= 'pending' then
    redis.call('ZREM', KEYS[1], id)
  elseif tonumber(redis.call('HGET', key, 'expires_at')) <= tonumber(ARGV[1]) then
    redis.call('HSET', key, 'status', 'expired', 'resolved_at', ARGV[1])
    redis.call('ZREM', KEYS[1], id)
    redis.call('PUBLISH', ARGV[3], id)
    table.insert(out, id)
  end
end
return out
"""


class RedisApprovalStore:
    """Pending approvals in Redis, shared by gateway replicas on any host.

    Each request is a hash ``{prefix}:approval:<id>``; a sorted set
    ``{prefix}:pending`` indexes the pending ones by creation time. A Lua
    script makes ``resolve()`` atomic (first writer wins). Every change is
    published on ``{prefix}:approvals`` with the request id as the message,
    and :meth:`wait_for_change` wakes on it instead of polling.

    Keys carry the hash tag ``{prefix}`` so that, on Redis Cluster, they all
    live in one slot and the scripts may touch them together.

    Pass ``url`` (``redis://...``, ``rediss://...``), or your own ``client``
    (a sync ``redis.Redis``) plus ``async_client_factory`` (returns a new
    ``redis.asyncio.Redis``; one is made per event loop for pub/sub). Without
    an async client, waiters poll. Decided and expired requests are kept for
    ``retention_seconds`` after their deadline, then Redis drops them.

    Requires ``pip install "mcp-rbac-gateway[redis]"``.
    """

    def __init__(
        self,
        url: str | None = None,
        *,
        client: Any = None,
        async_client_factory: Callable[[], Any] | None = None,
        prefix: str = "mcp-rbac-gateway",
        retention_seconds: float = 3600.0,
    ) -> None:
        if client is None:
            if url is None:
                raise ValueError("RedisApprovalStore needs a url or a client")
            redis = _import_redis()
            client = redis.Redis.from_url(url)
            if async_client_factory is None:

                def async_client_factory() -> Any:
                    return redis.asyncio.Redis.from_url(url)

        self.client = client
        self.async_client_factory = async_client_factory
        self.retention_seconds = retention_seconds
        tag = "{" + prefix + "}"
        self._record_prefix = f"{tag}:approval:"
        self._pending_key = f"{tag}:pending"
        self.channel = f"{tag}:approvals"
        self._resolve = client.register_script(_REDIS_RESOLVE)
        self._expire = client.register_script(_REDIS_EXPIRE)
        self._hub = _ChangeHub(self._listen) if async_client_factory is not None else None

    def _key(self, request_id: str) -> str:
        return self._record_prefix + request_id

    def put(self, request: ApprovalRequest) -> None:
        key = self._key(request.id)
        fields = {
            "request": request.model_dump_json(),
            "status": ApprovalStatus.PENDING.value,
            "tenant_id": request.tenant_id or "",
            "created_at": repr(request.created_at),
            "expires_at": repr(request.expires_at),
        }
        pipe = self.client.pipeline(transaction=True)
        pipe.hset(key, mapping=fields)
        pipe.expireat(key, int(request.expires_at + self.retention_seconds) + 1)
        pipe.zadd(self._pending_key, {request.id: request.created_at})
        pipe.execute()

    def get(self, request_id: str) -> ApprovalRecord | None:
        data = self.client.hgetall(self._key(request_id))
        return self._record(data).current() if data else None

    def list_pending(self, scope: str | None = None) -> list[ApprovalRequest]:
        ids = self.client.zrange(self._pending_key, 0, -1)
        if not ids:
            return []
        pipe = self.client.pipeline(transaction=False)
        for request_id in ids:
            pipe.hgetall(self._key(_payload_text(request_id)))
        now = time.time()
        out: list[ApprovalRequest] = []
        for data in pipe.execute():
            if not data:
                continue  # dropped by Redis; expire() cleans the index
            record = self._record(data).current(now)
            if record.status is ApprovalStatus.PENDING and (
                scope is None or record.request.tenant_id == scope
            ):
                out.append(record.request)
        return out

    def resolve(self, request_id: str, response: ApprovalResponse) -> bool:
        result = self._resolve(
            keys=[self._key(request_id), self._pending_key],
            args=[
                _status_for(response).value,
                response.model_dump_json(),
                repr(time.time()),
                request_id,
                self.channel,
            ],
        )
        return int(result) == 1

    def expire(self, now: float | None = None) -> list[str]:
        now = time.time() if now is None else now
        ids = self._expire(
            keys=[self._pending_key], args=[repr(now), self._record_prefix, self.channel]
        )
        return [_payload_text(i) for i in ids]

    async def wait_for_change(self, request_id: str, timeout: float) -> None:
        """Return when a change to ``request_id`` is published, or after ``timeout``."""
        if self._hub is None:
            await asyncio.sleep(timeout)
        else:
            await self._hub.wait(request_id, timeout)

    async def _listen(self, dispatch: Dispatch) -> None:
        assert self.async_client_factory is not None
        client = self.async_client_factory()
        pubsub = client.pubsub()
        try:
            await pubsub.subscribe(self.channel)
            async for message in pubsub.listen():
                if message.get("type") == "message":
                    dispatch(_payload_text(message["data"]))
        finally:
            await _aclose(pubsub)
            await _aclose(client)

    def close(self) -> None:
        if self._hub is not None:
            self._hub.close()
        self.client.close()

    @staticmethod
    def _record(data: dict[Any, Any]) -> ApprovalRecord:
        fields = {_payload_text(k): _payload_text(v) for k, v in data.items()}
        response = fields.get("response")
        resolved_at = fields.get("resolved_at")
        return ApprovalRecord(
            request=ApprovalRequest.model_validate_json(fields["request"]),
            status=ApprovalStatus(fields["status"]),
            response=ApprovalResponse.model_validate_json(response) if response else None,
            resolved_at=float(resolved_at) if resolved_at else None,
        )


def _import_redis() -> Any:
    try:
        import redis
        import redis.asyncio
    except ImportError as exc:  # pragma: no cover - depends on the environment
        raise ImportError(
            'RedisApprovalStore needs the redis extra: pip install "mcp-rbac-gateway[redis]"'
        ) from exc
    return redis


# ------------------------------------------------------------------ Postgres

_PG_SCHEMA = """
CREATE TABLE IF NOT EXISTS {table} (
    id          TEXT PRIMARY KEY,
    tenant_id   TEXT,
    session_id  TEXT,
    request_id  TEXT,
    agent_id    TEXT NOT NULL,
    tool        TEXT NOT NULL,
    status      TEXT NOT NULL,
    request     TEXT NOT NULL,
    response    TEXT,
    created_at  DOUBLE PRECISION NOT NULL,
    expires_at  DOUBLE PRECISION NOT NULL,
    resolved_at DOUBLE PRECISION
);
CREATE INDEX IF NOT EXISTS {index} ON {table} (status, tenant_id, created_at);
"""


class PostgresApprovalStore:
    """Pending approvals in a Postgres table, shared by gateway replicas on any host.

    ``resolve()`` is one ``UPDATE ... WHERE id = %s AND status = 'pending'``,
    so of two replicas deciding at once exactly one wins. The winning
    transaction also runs ``pg_notify(channel, id)``; :meth:`wait_for_change`
    keeps one ``LISTEN`` connection per event loop and wakes the waiter for
    that id as soon as the decision commits.

    Pass ``dsn`` (``postgresql://user:pass@host/db``), or your own
    ``psycopg_pool.ConnectionPool`` as ``pool`` (``dsn`` is still needed for
    ``LISTEN``; without it waiters poll). The table is created on first use
    unless ``create_schema=False``.

    Requires ``pip install "mcp-rbac-gateway[postgres]"``.
    """

    def __init__(
        self,
        dsn: str | None = None,
        *,
        pool: Any = None,
        table: str = "mcp_rbac_gateway_approvals",
        channel: str = "mcp_rbac_gateway_approvals",
        create_schema: bool = True,
        min_size: int = 1,
        max_size: int = 10,
    ) -> None:
        psycopg, sql, pool_mod = _import_psycopg()
        if pool is None:
            if dsn is None:
                raise ValueError("PostgresApprovalStore needs a dsn or a pool")
            pool = pool_mod.ConnectionPool(dsn, min_size=min_size, max_size=max_size, open=True)
            self._owns_pool = True
        else:
            self._owns_pool = False
        self._psycopg = psycopg
        self.pool = pool
        self.dsn = dsn
        self.table = table
        self.channel = channel
        t = sql.Identifier(table)
        self._sql = {
            "insert": sql.SQL(
                "INSERT INTO {} (id, tenant_id, session_id, request_id, agent_id, tool, status, "
                "request, created_at, expires_at) "
                "VALUES (%s, %s, %s, %s, %s, %s, 'pending', %s, %s, %s)"
            ).format(t),
            "get": sql.SQL(
                "SELECT request, status, response, resolved_at FROM {} WHERE id = %s"
            ).format(t),
            "pending": sql.SQL(
                "SELECT request FROM {} WHERE status = 'pending' AND expires_at > %s"
            ).format(t),
            "resolve": sql.SQL(
                "UPDATE {} SET status = %s, response = %s, resolved_at = %s "
                "WHERE id = %s AND status = 'pending' AND expires_at > %s"
            ).format(t),
            "expire": sql.SQL(
                "UPDATE {} SET status = 'expired', resolved_at = %s "
                "WHERE status = 'pending' AND expires_at <= %s RETURNING id"
            ).format(t),
        }
        if create_schema:
            schema = sql.SQL(_PG_SCHEMA).format(
                table=t, index=sql.Identifier(f"{table}_pending_idx")
            )
            with self.pool.connection() as conn:
                conn.execute(schema)
        self._hub = _ChangeHub(self._listen) if dsn is not None else None

    def put(self, request: ApprovalRequest) -> None:
        with self.pool.connection() as conn:
            conn.execute(
                self._sql["insert"],
                (
                    request.id,
                    request.tenant_id,
                    request.session_id,
                    request.request_id,
                    request.agent_id,
                    request.tool,
                    request.model_dump_json(),
                    request.created_at,
                    request.expires_at,
                ),
            )

    def get(self, request_id: str) -> ApprovalRecord | None:
        with self.pool.connection() as conn:
            row = conn.execute(self._sql["get"], (request_id,)).fetchone()
        if row is None:
            return None
        request, status, response, resolved_at = row
        return ApprovalRecord(
            request=ApprovalRequest.model_validate_json(request),
            status=ApprovalStatus(status),
            response=ApprovalResponse.model_validate_json(response) if response else None,
            resolved_at=resolved_at,
        ).current()

    def list_pending(self, scope: str | None = None) -> list[ApprovalRequest]:
        query = self._sql["pending"]
        params: list[Any] = [time.time()]
        if scope is not None:
            query = query + self._psycopg.sql.SQL(" AND tenant_id = %s")
            params.append(scope)
        query = query + self._psycopg.sql.SQL(" ORDER BY created_at")
        with self.pool.connection() as conn:
            rows = conn.execute(query, params).fetchall()
        return [ApprovalRequest.model_validate_json(r[0]) for r in rows]

    def resolve(self, request_id: str, response: ApprovalResponse) -> bool:
        now = time.time()
        with self.pool.connection() as conn:
            cur = conn.execute(
                self._sql["resolve"],
                (_status_for(response).value, response.model_dump_json(), now, request_id, now),
            )
            won = bool(cur.rowcount == 1)
            if won:
                conn.execute("SELECT pg_notify(%s, %s)", (self.channel, request_id))
        return won

    def expire(self, now: float | None = None) -> list[str]:
        now = time.time() if now is None else now
        with self.pool.connection() as conn:
            ids = [r[0] for r in conn.execute(self._sql["expire"], (now, now)).fetchall()]
            for request_id in ids:
                conn.execute("SELECT pg_notify(%s, %s)", (self.channel, request_id))
        return ids

    async def wait_for_change(self, request_id: str, timeout: float) -> None:
        """Return when ``request_id`` is decided or expired (NOTIFY), or after ``timeout``."""
        if self._hub is None:
            await asyncio.sleep(timeout)
        else:
            await self._hub.wait(request_id, timeout)

    async def _listen(self, dispatch: Dispatch) -> None:
        assert self.dsn is not None
        conn = await self._psycopg.AsyncConnection.connect(self.dsn, autocommit=True)
        try:
            await conn.execute(
                self._psycopg.sql.SQL("LISTEN {}").format(
                    self._psycopg.sql.Identifier(self.channel)
                )
            )
            async for notify in conn.notifies():
                dispatch(notify.payload)
        finally:
            await conn.close()

    def close(self) -> None:
        if self._hub is not None:
            self._hub.close()
        if self._owns_pool:
            self.pool.close()


def _import_psycopg() -> tuple[Any, Any, Any]:
    try:
        import psycopg
        import psycopg_pool
        from psycopg import sql
    except ImportError as exc:  # pragma: no cover - depends on the environment
        raise ImportError(
            "PostgresApprovalStore needs the postgres extra: "
            'pip install "mcp-rbac-gateway[postgres]"'
        ) from exc
    return psycopg, sql, psycopg_pool
