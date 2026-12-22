"""SQLite approval queue for high-risk operations.

pending -> executing -> executed | failed; pending -> denied | expired.
executing at startup -> unknown (never re-run).
"""
from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import threading
import time
import uuid
import weakref
from contextlib import contextmanager
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from proxmox_mcp.security.sanitization import sanitize_string, sanitize_value

PENDING = "pending"
EXECUTING = "executing"
EXECUTED = "executed"
FAILED = "failed"
DENIED = "denied"
EXPIRED = "expired"
UNKNOWN = "unknown"
FINAL_STATES = frozenset({EXECUTED, FAILED, DENIED, EXPIRED, UNKNOWN})

SUMMARY_PREVIEW_CHARS = 600
MIN_PASSWORD_LENGTH = 12
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2**14, 8, 1


class ApprovalError(ValueError):
    """Safe to show the operator; ``key`` selects the translated text."""

    def __init__(self, message: str, *, key: str = "", **params: str) -> None:
        super().__init__(message)
        self.key = key
        self.params = params


class ApprovalPasswordError(ApprovalError):
    """Wrong approval password, or approvals are temporarily locked."""


def canonical_arguments(arguments: dict[str, Any]) -> str:
    try:
        return json.dumps(arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValueError("Tool arguments cannot be queued for approval") from exc


def request_digest(target: str, tool_name: str, canonical_args: str, display_summary: str) -> str:
    payload = json.dumps([target, tool_name, canonical_args, display_summary], separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _iso(timestamp: Optional[float]) -> Optional[str]:
    return None if timestamp is None else datetime.fromtimestamp(timestamp, timezone.utc).isoformat()


@dataclass(frozen=True)
class ApprovalRecord:
    operation_id: str
    target: str
    tool_name: str
    canonical_args: str
    display_summary: str
    digest: str
    nonce: str
    state: str
    created_at: float
    expires_at: float
    decided_at: Optional[float] = None
    finished_at: Optional[float] = None
    result_json: Optional[str] = None
    error: Optional[str] = None

    @property
    def arguments(self) -> dict[str, Any]:
        return dict(json.loads(self.canonical_args))

    def digest_matches(self) -> bool:
        expected = request_digest(self.target, self.tool_name, self.canonical_args, self.display_summary)
        return secrets.compare_digest(expected, self.digest)

    def public_view(self, now: float) -> dict[str, Any]:
        """MCP-facing view: no nonce, digest or raw arguments."""
        summary = self.display_summary
        if len(summary) > SUMMARY_PREVIEW_CHARS:
            summary = summary[:SUMMARY_PREVIEW_CHARS] + " [...]"
        return {
            "operation_id": self.operation_id,
            "target": self.target,
            "tool_name": self.tool_name,
            "summary": summary,
            "state": self.state,
            "created_at": _iso(self.created_at),
            "expires_in_seconds": max(0, int(self.expires_at - now)) if self.state == PENDING else 0,
            "finished_at": _iso(self.finished_at),
            "result": sanitize_value(json.loads(self.result_json)) if self.result_json else None,
            "error": sanitize_string(self.error) if self.error else None,
        }


class ApprovalStore:
    """Shared by all processes of a deployment."""

    def __init__(self, sqlite_path: str, *, clock: Callable[[], float] = time.time,
                 observer: Optional[Callable[[str, dict[str, Any]], None]] = None) -> None:
        self.sqlite_path = str(Path(sqlite_path).expanduser())
        Path(self.sqlite_path).parent.mkdir(parents=True, exist_ok=True)
        self._clock = clock
        self._observer = observer
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.sqlite_path, check_same_thread=False, timeout=30.0, isolation_level=None)
        self._finalizer = weakref.finalize(self, self._conn.close)
        self._conn.row_factory = sqlite3.Row
        try:
            self._conn.execute("PRAGMA busy_timeout = 5000")
            self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS approval_requests (
                    operation_id TEXT PRIMARY KEY,
                    target TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    canonical_args TEXT NOT NULL,
                    display_summary TEXT NOT NULL,
                    digest TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    state TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    decided_at REAL,
                    finished_at REAL,
                    result_json TEXT,
                    error TEXT
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_approval_state_created ON approval_requests (state, created_at DESC)"
            )
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        with self._lock:
            self._finalizer()

    @contextmanager
    def _transaction(self) -> Iterator[None]:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            self._conn.execute("COMMIT")

    def _expire_due(self) -> None:
        with self._transaction():
            self._conn.execute(
                "UPDATE approval_requests SET state = ?, decided_at = expires_at WHERE state = ? AND expires_at <= ?",
                (EXPIRED, PENDING, self._clock()),
            )

    def _notify(self, event: str, payload: dict[str, Any]) -> None:
        if self._observer is None:
            return
        try:
            self._observer(event, payload)
        except Exception:  # noqa: BLE001, S110 - a broken notifier must not block or fail an approval
            pass

    def submit(self, *, target: str, tool_name: str, arguments: dict[str, Any], display_summary: str,
               ttl_seconds: int) -> ApprovalRecord:
        canonical = canonical_arguments(arguments)
        # sanitize_string drops newlines, so sanitize per line.
        summary = "\n".join(sanitize_string(line) for line in display_summary.splitlines())
        now = self._clock()
        record = ApprovalRecord(
            operation_id=str(uuid.uuid4()),
            target=target,
            tool_name=tool_name,
            canonical_args=canonical,
            display_summary=summary,
            digest=request_digest(target, tool_name, canonical, summary),
            nonce=secrets.token_urlsafe(32),
            state=PENDING,
            created_at=now,
            expires_at=now + ttl_seconds,
        )
        with self._transaction():
            self._conn.execute(
                "INSERT INTO approval_requests (operation_id, target, tool_name, canonical_args, display_summary, "
                "digest, nonce, state, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (record.operation_id, target, tool_name, canonical, summary, record.digest, record.nonce,
                 PENDING, record.created_at, record.expires_at),
            )
        self._notify("submitted", {"operation_id": record.operation_id, "target": target,
                                   "tool_name": tool_name, "summary": summary,
                                   "expires_at": record.expires_at})
        return record

    def get(self, operation_id: str) -> Optional[ApprovalRecord]:
        self._expire_due()
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM approval_requests WHERE operation_id = ?", (operation_id,)
            ).fetchone()
        return ApprovalRecord(**dict(row)) if row is not None else None

    def list_requests(self, *, states: Optional[set[str]] = None, limit: int = 50) -> list[ApprovalRecord]:
        self._expire_due()
        query = "SELECT * FROM approval_requests"
        params: list[Any] = []
        if states:
            ordered = sorted(states)
            query += f" WHERE state IN ({','.join('?' for _ in ordered)})"
            params.extend(ordered)
        query += " ORDER BY created_at DESC LIMIT ?"
        params.append(max(1, min(int(limit), 500)))
        with self._lock:
            rows = self._conn.execute(query, params).fetchall()
        return [ApprovalRecord(**dict(row)) for row in rows]

    def claim(self, operation_id: str, nonce: str, *, approve: bool) -> ApprovalRecord:
        """Single use: pending -> executing (approve) or denied, atomically."""
        self._expire_due()
        target_state = EXECUTING if approve else DENIED
        with self._transaction():
            row = self._conn.execute(
                "SELECT nonce, state FROM approval_requests WHERE operation_id = ?", (operation_id,)
            ).fetchone()
            if row is None or not secrets.compare_digest(str(row["nonce"]), nonce):
                # Same message for both: do not reveal which IDs exist.
                raise ApprovalError("Unknown request or invalid approval form", key="invalid_form")
            if row["state"] != PENDING:
                raise ApprovalError(f"This request was already decided: {row['state']}", key="decided",
                                    state=str(row["state"]))
            now = self._clock()
            cursor = self._conn.execute(
                "UPDATE approval_requests SET state = ?, decided_at = ? "
                "WHERE operation_id = ? AND state = ? AND expires_at > ?",
                (target_state, now, operation_id, PENDING, now),
            )
            if cursor.rowcount != 1:
                raise ApprovalError("This request was already decided: expired", key="decided", state=EXPIRED)
            claimed = self._conn.execute(
                "SELECT * FROM approval_requests WHERE operation_id = ?", (operation_id,)
            ).fetchone()
        decided = ApprovalRecord(**dict(claimed))
        self._notify("decided", {"operation_id": operation_id, "target": decided.target,
                                 "tool_name": decided.tool_name, "state": decided.state})
        return decided

    def finish(self, operation_id: str, *, succeeded: bool, result: Any = None, error: Optional[str] = None) -> None:
        result_json = json.dumps(sanitize_value(result), sort_keys=True, default=str) if result is not None else None
        with self._transaction():
            self._conn.execute(
                "UPDATE approval_requests SET state = ?, finished_at = ?, result_json = ?, error = ? "
                "WHERE operation_id = ? AND state = ?",
                (EXECUTED if succeeded else FAILED, self._clock(), result_json,
                 sanitize_string(error) if error else None, operation_id, EXECUTING),
            )

    def recover_interrupted(self) -> int:
        """executing -> unknown after a crash; the operation may have had effects."""
        with self._transaction():
            cursor = self._conn.execute(
                "UPDATE approval_requests SET state = ?, finished_at = ?, error = ? WHERE state = ?",
                (UNKNOWN, self._clock(), "Interrupted while executing; verify the result in Proxmox", EXECUTING),
            )
        return int(cursor.rowcount)

    def prune(self, retention_days: int) -> int:
        cutoff = self._clock() - retention_days * 86400
        finals = sorted(FINAL_STATES)
        with self._transaction():
            cursor = self._conn.execute(
                f"DELETE FROM approval_requests WHERE state IN ({','.join('?' for _ in finals)}) AND created_at < ?",
                (*finals, cutoff),
            )
        return int(cursor.rowcount)


def hash_password(password: str, *, salt: Optional[bytes] = None) -> str:
    """Value for ``approval.password_hash``."""
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Approval password must be at least {MIN_PASSWORD_LENGTH} characters")
    salt = salt if salt is not None else secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=64)
    return f"scrypt:{_SCRYPT_N}:{_SCRYPT_R}:{_SCRYPT_P}:{salt.hex()}:{digest.hex()}"


class PasswordGate:
    """Password check with a global lockout (one operator; locking fails safe)."""

    def __init__(self, stored_hash: str, *, max_failures: int, lockout_seconds: int,
                 clock: Callable[[], float] = time.monotonic) -> None:
        try:
            scheme, n, r, p, salt, digest = stored_hash.strip().split(":")
            if scheme != "scrypt":
                raise ValueError("scheme")
            self._params = {"n": int(n), "r": int(r), "p": int(p)}
            self._salt = bytes.fromhex(salt)
            self._digest = bytes.fromhex(digest)
            self._derive("")  # surface unusable scrypt parameters at startup
        except ValueError as exc:
            raise ValueError("approval.password_hash is malformed") from exc
        self._max_failures = max_failures
        self._lockout_seconds = lockout_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._failures = 0
        self._locked_until = 0.0

    def _derive(self, password: str) -> bytes:
        return hashlib.scrypt(password.encode("utf-8"), salt=self._salt, dklen=64, maxmem=64 * 1024 * 1024,
                              **self._params)

    def check(self, password: str) -> None:
        # Serialized: keeps the counter exact and bounds scrypt memory.
        with self._lock:
            if self._clock() < self._locked_until:
                raise ApprovalPasswordError("Too many wrong passwords; try again later", key="locked")
            if secrets.compare_digest(self._derive(password), self._digest):
                self._failures = 0
                return
            self._failures += 1
            if self._failures >= self._max_failures:
                self._failures = 0
                self._locked_until = self._clock() + self._lockout_seconds
            raise ApprovalPasswordError("Wrong approval password", key="wrong_password")
