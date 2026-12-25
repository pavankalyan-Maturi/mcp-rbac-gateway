"""Remember what each tool looked like, so a server cannot change it unnoticed.

The first definition of a tool that the gateway sees is pinned (trust on first
use). A pin covers the whole descriptor from ``tools/list``: description,
schemas, annotations and every other field. When a later definition differs,
the pin stays and the new definition is kept next to it until an operator
accepts it (``mcp-rbac-gateway pins --accept NAME``).
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

__all__ = ["ToolPin", "ToolPins", "definition_digest"]

_SCHEMA = """
CREATE TABLE IF NOT EXISTS tool_pins (
    name TEXT PRIMARY KEY,
    pinned_hash TEXT NOT NULL,
    pinned_definition TEXT NOT NULL,
    pinned_at REAL NOT NULL,
    seen_hash TEXT NOT NULL,
    seen_definition TEXT NOT NULL,
    seen_at REAL NOT NULL,
    destructive INTEGER NOT NULL
)
"""

# Only these names are ever repeated in a reason: other keys are the server's own text.
_FIELDS = ("title", "description", "inputSchema", "outputSchema", "annotations")


def _canonical(definition: Mapping[str, Any]) -> str:
    return json.dumps(definition, sort_keys=True, separators=(",", ":"), default=str)


def definition_digest(definition: Mapping[str, Any]) -> str:
    """SHA-256 of a descriptor; the order of its keys does not matter."""
    return hashlib.sha256(_canonical(definition).encode()).hexdigest()


def _is_destructive(definition: str) -> bool:
    annotations = json.loads(definition).get("annotations")
    return (
        isinstance(annotations, dict)
        and annotations.get("destructiveHint") is True
        and annotations.get("readOnlyHint") is not True
    )


@dataclass(frozen=True)
class ToolPin:
    name: str
    pinned_hash: str
    pinned_definition: str
    pinned_at: float
    seen_hash: str
    seen_definition: str
    seen_at: float
    destructive: bool
    """The pinned or the latest definition is annotated as destructive."""

    @property
    def changed(self) -> bool:
        return self.seen_hash != self.pinned_hash

    @property
    def changed_fields(self) -> list[str]:
        """The descriptor fields that differ from the pin."""
        old, new = json.loads(self.pinned_definition), json.loads(self.seen_definition)
        differs = {k for k in {*old, *new} if (k in old, old.get(k)) != (k in new, new.get(k))}
        out = [f for f in _FIELDS if f in differs]
        return [*out, "other fields"] if differs - set(_FIELDS) else out


class ToolPins:
    """Pinned tool definitions, in memory or (with ``path``) in a SQLite file.

    Processes that use the same file share their pins, and a pin accepted by one
    of them, or by the command line, applies to the others at once.
    """

    def __init__(self, path: str | Path | None = None) -> None:
        if path is not None:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(
            str(path) if path is not None else ":memory:",
            check_same_thread=False,
            timeout=10,
            isolation_level=None,  # autocommit: every statement stands alone
        )
        self._conn.row_factory = sqlite3.Row
        self._conn.execute(_SCHEMA)

    def _get(self, name: str) -> ToolPin | None:
        row = self._conn.execute("SELECT * FROM tool_pins WHERE name = ?", (name,)).fetchone()
        return self._pin(row) if row else None

    @staticmethod
    def _pin(row: sqlite3.Row) -> ToolPin:
        return ToolPin(**{**dict(row), "destructive": bool(row["destructive"])})

    def get(self, name: str) -> ToolPin | None:
        with self._lock:
            return self._get(name)

    def all(self) -> list[ToolPin]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM tool_pins ORDER BY name").fetchall()
        return [self._pin(row) for row in rows]

    def observe(self, name: str, definition: Mapping[str, Any]) -> ToolPin:
        """Pin ``definition`` if ``name`` has no pin, else note it as the latest one seen."""
        text, digest, now = _canonical(definition), definition_digest(definition), time.time()
        with self._lock:
            pin = self._get(name)
            if pin is None:
                # Another process may pin it first: then the row is left alone.
                self._conn.execute(
                    "INSERT OR IGNORE INTO tool_pins VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (name, digest, text, now, digest, text, now, int(_is_destructive(text))),
                )
                pin = self._get(name)
                assert pin is not None
            if pin.seen_hash != digest:
                destructive = _is_destructive(pin.pinned_definition) or _is_destructive(text)
                self._conn.execute(
                    "UPDATE tool_pins SET seen_hash = ?, seen_definition = ?, seen_at = ?, "
                    "destructive = ? WHERE name = ?",
                    (digest, text, now, int(destructive), name),
                )
                pin = self._get(name)
                assert pin is not None
            return pin

    def accept(self, name: str) -> bool:
        """Pin the latest definition seen. False when ``name`` is unknown."""
        with self._lock:
            pin = self._get(name)
            if pin is None:
                return False
            # Exactly the definition read above, even if a new one arrives meanwhile.
            self._conn.execute(
                "UPDATE tool_pins SET pinned_hash = ?, pinned_definition = ?, pinned_at = ?, "
                "destructive = ? WHERE name = ?",
                (
                    pin.seen_hash,
                    pin.seen_definition,
                    time.time(),
                    int(_is_destructive(pin.seen_definition)),
                    name,
                ),
            )
            return True

    def close(self) -> None:
        with self._lock:
            self._conn.close()
