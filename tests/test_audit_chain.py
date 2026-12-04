"""The optional tamper-evident hash chain (audit.tamper_evident, schema v4)."""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path

import pytest
from typer.testing import CliRunner

from mcp_rbac_gateway import AuditDecision, AuditEvent, AuditLog
from mcp_rbac_gateway.audit import GENESIS_HASH, SCHEMA_VERSION
from mcp_rbac_gateway.cli import app
from mcp_rbac_gateway.config import AuditConfig

runner = CliRunner()


def ev(i: int = 0, **kw: object) -> AuditEvent:
    base = {
        "agent_id": "a",
        "tool": "read_file",
        "decision": AuditDecision.ALLOWED,
        "arguments": {"path": f"/tmp/{i}"},
        "tenant_id": "acme",
    }
    return AuditEvent.model_validate({**base, **kw})


def chained(path: Path, **kw: object) -> AuditLog:
    return AuditLog(
        path, AuditConfig.model_validate({"path": str(path), "tamper_evident": True, **kw})
    )


def write(path: Path, n: int, **kw: object) -> None:
    with chained(path, **kw) as log:
        for i in range(n):
            log.record_sync(ev(i))


def sql(path: Path, statement: str, *params: object) -> None:
    conn = sqlite3.connect(path)
    conn.execute(statement, params)
    conn.commit()
    conn.close()


# ------------------------------------------------------------------ writing


def test_disabled_by_default_leaves_hashes_empty(tmp_path: Path) -> None:
    with AuditLog(tmp_path / "a.db") as log:
        log.record_sync(ev())
        [row] = log.query()
        assert row.row_hash is None and row.prev_hash is None
        result = log.verify_chain()
        assert result.ok and result.unchained_rows == 1 and result.verified_rows == 0


def test_rows_link_to_the_previous_row(tmp_path: Path) -> None:
    write(tmp_path / "a.db", 3)
    with AuditLog(tmp_path / "a.db") as log:
        first, second, third = reversed(log.query())
        assert first.prev_hash == GENESIS_HASH
        assert second.prev_hash == first.row_hash
        assert third.prev_hash == second.row_hash
        assert third.row_hash and third.row_hash.startswith("sha256:")
        result = log.verify_chain()
        assert result.ok and result.verified_rows == 3
        assert result.head_id == third.id and result.head_hash == third.row_hash


def test_chain_continues_across_reopen_and_processes(tmp_path: Path) -> None:
    path = tmp_path / "a.db"
    write(path, 2)
    write(path, 2)
    with chained(path) as one, chained(path) as two:  # two connections, one chain
        one.record_sync(ev(9))
        two.record_sync(ev(10))
        one.record_sync(ev(11))
        result = one.verify_chain()
    assert result.ok and result.verified_rows == 7


def test_concurrent_writers_build_one_chain(tmp_path: Path) -> None:
    path = tmp_path / "a.db"
    logs = [chained(path) for _ in range(3)]

    def work(log: AuditLog, k: int) -> None:
        for i in range(30):
            log.record_sync(ev(i, agent_id=f"w{k}"))

    threads = [threading.Thread(target=work, args=(log, k)) for k, log in enumerate(logs)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    result = logs[0].verify_chain()
    for log in logs:
        log.close()
    assert result.ok and result.verified_rows == 90


async def test_batched_writer_chains_rows(tmp_path: Path) -> None:
    path = tmp_path / "a.db"
    with chained(path, writer="batched", batch_size=7, flush_interval_ms=5) as log:
        for i in range(50):
            await log.record(ev(i))
        log.record_sync(ev(99))
        result = log.verify_chain()  # reads flush first
    assert result.ok and result.verified_rows == 51


def test_hmac_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "a.db"
    monkeypatch.setenv("AUDIT_KEY", "s3cret")
    write(path, 3, signing_key_env="AUDIT_KEY")
    with AuditLog(path) as log:
        assert all((e.row_hash or "").startswith("hmac-sha256:") for e in log.query())
        assert log.verify_chain(key="s3cret").ok
        wrong = log.verify_chain(key="other")
        assert not wrong.ok and wrong.first_bad_id == 1
        missing = log.verify_chain()
        assert not missing.ok and "no signing key" in missing.breaks[0].reason
    with chained(path, signing_key_env="AUDIT_KEY") as log:
        assert log.verify_chain().ok  # key taken from the config


def test_hmac_key_env_must_be_set(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AUDIT_KEY", raising=False)
    with pytest.raises(RuntimeError, match="AUDIT_KEY"):
        chained(tmp_path / "a.db", signing_key_env="AUDIT_KEY")


def test_plain_rows_fail_when_a_key_is_expected(tmp_path: Path) -> None:
    """An attacker cannot rewrite a signed chain as an unsigned one."""
    path = tmp_path / "a.db"
    write(path, 2)
    with AuditLog(path) as log:
        result = log.verify_chain(key="k")
    assert not result.ok and result.first_bad_id == 1


# ---------------------------------------------------------------- tampering


@pytest.mark.parametrize(
    ("column", "value"),
    [
        ("decision", "blocked_policy"),
        ("reason", "nothing to see"),
        ("agent_id", "someone-else"),
        ("arguments", '{"path": "/etc/passwd"}'),
        ("tenant_id", "other-tenant"),
        ("approval_id", "apr_1"),
        ("ts", 1.0),
    ],
)
def test_modified_row_is_caught_at_its_id(tmp_path: Path, column: str, value: object) -> None:
    path = tmp_path / "a.db"
    write(path, 5)
    sql(path, f"UPDATE events SET {column} = ? WHERE id = 3", value)
    with AuditLog(path) as log:
        result = log.verify_chain()
    assert not result.ok
    assert result.first_bad_id == 3
    assert [b.id for b in result.breaks] == [3]  # reported once, not for every later row
    assert "modified" in result.breaks[0].reason


def test_deleted_row_is_caught_at_the_next_id(tmp_path: Path) -> None:
    path = tmp_path / "a.db"
    write(path, 5)
    sql(path, "DELETE FROM events WHERE id = 3")
    with AuditLog(path) as log:
        result = log.verify_chain()
    assert not result.ok and result.first_bad_id == 4
    assert [b.id for b in result.breaks] == [4]
    assert "deleted" in result.breaks[0].reason


def test_deleted_first_row_is_caught(tmp_path: Path) -> None:
    path = tmp_path / "a.db"
    write(path, 3)
    sql(path, "DELETE FROM events WHERE id = 1")
    with AuditLog(path) as log:
        result = log.verify_chain()
    assert not result.ok and result.first_bad_id == 2


def test_recomputed_row_still_breaks_the_next_link(tmp_path: Path) -> None:
    """Editing a row and fixing its own hash only moves the break to the next row."""
    path = tmp_path / "a.db"
    write(path, 4)
    sql(path, "UPDATE events SET row_hash = 'sha256:' || hex(randomblob(32)) WHERE id = 2")
    with AuditLog(path) as log:
        result = log.verify_chain()
    assert [b.id for b in result.breaks] == [2, 3]


def test_unhashed_row_inside_the_chain_is_caught(tmp_path: Path) -> None:
    path = tmp_path / "a.db"
    write(path, 2)
    with AuditLog(path) as log:  # tamper_evident off: writes an unhashed row
        log.record_sync(ev())
    write(path, 1)
    with AuditLog(path) as log:
        result = log.verify_chain()
    assert not result.ok and result.first_bad_id == 3
    assert result.verified_rows == 3


# ---------------------------------------------------------------- migration

V3_SCHEMA = """
CREATE TABLE events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, agent_id TEXT NOT NULL,
    tool TEXT NOT NULL, decision TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '',
    latency_ms REAL, transport TEXT NOT NULL DEFAULT 'python', request_id TEXT,
    session_id TEXT, approver TEXT, arguments TEXT, result TEXT, findings TEXT,
    redactions INTEGER NOT NULL DEFAULT 0, injection_score REAL NOT NULL DEFAULT 0,
    is_error INTEGER NOT NULL DEFAULT 0, method TEXT NOT NULL DEFAULT 'tools/call',
    protocol_version TEXT, client_name TEXT, client_version TEXT, traceparent TEXT,
    tracestate TEXT, meta TEXT, tenant_id TEXT, labels TEXT, approval_id TEXT
);
INSERT INTO events (ts, agent_id, tool, decision, tenant_id)
VALUES (1700000000, 'old-agent', 'read_file', 'allowed', 'acme');
INSERT INTO events (ts, agent_id, tool, decision, tenant_id)
VALUES (1700000001, 'old-agent', 'rm', 'blocked_policy', 'acme');
PRAGMA user_version = 3;
"""


def test_migrates_a_v3_database(tmp_path: Path) -> None:
    path = tmp_path / "v3.db"
    conn = sqlite3.connect(path)
    conn.executescript(V3_SCHEMA)
    conn.close()
    with chained(path) as log:
        assert log.schema_version == SCHEMA_VERSION == 4
        old = log.query()
        assert [e.tool for e in old] == ["rm", "read_file"]
        assert all(e.row_hash is None for e in old)
        log.record_sync(ev())
        log.record_sync(ev(1))
        result = log.verify_chain()
    assert result.ok
    assert (result.unchained_rows, result.verified_rows, result.head_id) == (2, 2, 4)
    conn = sqlite3.connect(path)
    columns = {row[1] for row in conn.execute("PRAGMA table_info(events)")}
    conn.close()
    assert {"prev_hash", "row_hash"} <= columns
    with AuditLog(path) as log:  # reopening a v4 database is a no-op
        assert log.schema_version == 4 and log.count() == 4


# ---------------------------------------------------------------------- CLI


def test_cli_verify_audit(tmp_path: Path) -> None:
    path = tmp_path / "a.db"
    write(path, 3)
    ok = runner.invoke(app, ["verify-audit", "--db", str(path)])
    assert ok.exit_code == 0, ok.output
    assert "3 row(s) verified" in ok.output

    sql(path, "UPDATE events SET reason = 'edited' WHERE id = 2")
    bad = runner.invoke(app, ["verify-audit", "--db", str(path)])
    assert bad.exit_code == 1
    assert "row id 2" in bad.output

    as_json = runner.invoke(app, ["verify-audit", "--db", str(path), "--json"])
    assert as_json.exit_code == 1
    payload = json.loads(as_json.stdout)
    assert payload["ok"] is False and payload["first_bad_id"] == 2


def test_cli_verify_audit_with_config_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "a.db"
    monkeypatch.setenv("AUDIT_KEY", "k1")
    write(path, 2, signing_key_env="AUDIT_KEY")
    cfg = tmp_path / "sentinel.yaml"
    cfg.write_text(
        f"audit:\n  path: {path}\n  tamper_evident: true\n  signing_key_env: AUDIT_KEY\n"
    )
    assert runner.invoke(app, ["verify-audit", "-c", str(cfg)]).exit_code == 0
    assert runner.invoke(app, ["verify-audit", "--db", str(path)]).exit_code == 1  # no key
    monkeypatch.delenv("AUDIT_KEY")
    assert runner.invoke(app, ["verify-audit", "-c", str(cfg)]).exit_code == 2


def test_cli_verify_audit_nothing_to_verify(tmp_path: Path) -> None:
    path = tmp_path / "a.db"
    assert runner.invoke(app, ["verify-audit", "--db", str(path)]).exit_code == 2  # missing
    with AuditLog(path) as log:
        log.record_sync(ev())
    result = runner.invoke(app, ["verify-audit", "--db", str(path)])
    assert result.exit_code == 2 and "nothing to verify" in result.output
