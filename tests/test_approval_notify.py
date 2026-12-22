"""Approval notifications: webhook payloads stay small, redacted and non-fatal."""

from __future__ import annotations

import json
import time
import urllib.error
import queue
import threading
from typing import Any

import pytest
from pydantic import ValidationError

from proxmox_mcp.config.models import ApprovalConfig
from proxmox_mcp.services import approval_notifier
from proxmox_mcp.services.approval_notifier import ApprovalNotifier
from proxmox_mcp.services.approvals import ApprovalStore, hash_password

OPERATOR_HASH = hash_password("correct horse battery", salt=bytes(16))
URL = "https://ntfy.example/approvals"


class Response:
    def __enter__(self) -> "Response":
        return self

    def __exit__(self, *exc: Any) -> bool:
        return False

    def read(self) -> bytes:
        return b""


def _flush(seen: list[Any], *, timeout: float = 5.0) -> Any:
    deadline = time.time() + timeout
    while not seen and time.time() < deadline:
        time.sleep(0.02)
    assert seen, "no notification was posted"
    return seen[0]


def test_disabled_notifier_does_nothing() -> None:
    notifier = ApprovalNotifier(url=None)
    notifier.publish("submitted", {"operation_id": "op-1"})
    assert notifier._worker is None
    notifier.close()


def test_webhook_payload_is_allowlisted_and_truncated() -> None:
    seen: list[Any] = []

    def opener(request: Any, *, timeout: float) -> Response:
        seen.append((request, timeout))
        return Response()

    notifier = ApprovalNotifier(url=URL, timeout_seconds=3, opener=opener)
    notifier.publish("batch_submitted", {
        "batch_id": "b-1",
        "operation_count": 3,
        "target": "lab",
        "state": "pending",
        "expires_at": 1234.0,
        "summary": "x" * 900,
        "nonce": "SECRET-NONCE",
        "digest": "deadbeef",
        "arguments": {"password": "hunter2"},
    })
    request, timeout = _flush(seen)
    body = json.loads(request.data.decode("utf-8"))
    assert request.full_url == URL
    assert request.get_method() == "POST"
    assert request.headers["Content-type"] == "application/json"
    assert timeout == 3
    assert body == {
        "event": "batch_submitted",
        "batch_id": "b-1",
        "operation_count": 3,
        "target": "lab",
        "state": "pending",
        "expires_at": 1234.0,
        "summary": "x" * 800 + " [...]",
    }
    text = json.dumps(body)
    for secret in ("SECRET-NONCE", "deadbeef", "hunter2", "arguments"):
        assert secret not in text
    notifier.close()


def test_post_failure_never_reaches_the_caller() -> None:
    def opener(request: Any, *, timeout: float) -> Response:
        raise urllib.error.URLError("connection refused")

    notifier = ApprovalNotifier(url=URL, opener=opener)
    notifier.publish("submitted", {"operation_id": "op-1"})
    deadline = time.time() + 5
    while notifier.dropped == 0 and time.time() < deadline:
        time.sleep(0.02)
    assert notifier.dropped == 1
    notifier.publish("decided", {"operation_id": "op-1"})  # still a no-throw path
    notifier.close()


def test_store_publishes_lifecycle_events(tmp_path: Any) -> None:
    events: list[tuple[str, dict[str, Any]]] = []

    def observe(event: str, payload: dict[str, Any]) -> None:
        events.append((event, payload))

    store = ApprovalStore(str(tmp_path / "approvals.sqlite3"), observer=observe)
    try:
        single = store.submit(target="lab", tool_name="delete_vm", arguments={}, display_summary="Delete VM 9",
                              ttl_seconds=300)
        store.claim(single.operation_id, single.nonce, approve=False)

        batch = store.create_batch(display_summary="2 operations", ttl_seconds=300)
        for index in range(2):
            store.submit(target="lab", tool_name="stop_vm", arguments={}, display_summary=f"Stop VM {index}",
                         ttl_seconds=300, batch_id=batch.batch_id, seq=index)
        sealed = store.seal_batch(batch.batch_id)
        store.claim_batch(batch.batch_id, sealed.nonce, approve=True)
        for member in store.members(batch.batch_id):
            store.claim_batch_member(member.operation_id)
            store.finish(member.operation_id, succeeded=True)
        store.finish_batch(batch.batch_id, state="executed")
    finally:
        store.close()

    names = [event for event, _ in events]
    assert names == ["submitted", "decided", "submitted", "submitted", "batch_submitted", "batch_decided",
                     "batch_finished"]
    assert events[0][1]["operation_id"] == single.operation_id
    assert events[4][1]["operation_count"] == 2
    assert events[6][1]["state"] == "executed"


def test_broken_observer_cannot_break_the_queue(tmp_path: Any) -> None:
    def observer(event: str, payload: dict[str, Any]) -> None:
        raise RuntimeError("notifier is down")

    store = ApprovalStore(str(tmp_path / "approvals.sqlite3"), observer=observer)
    try:
        record = store.submit(target="lab", tool_name="delete_vm", arguments={}, display_summary="Delete VM 9",
                              ttl_seconds=300)
        assert store.get(record.operation_id) is not None
        batch = store.create_batch(display_summary="1 operation", ttl_seconds=300)
        store.submit(target="lab", tool_name="stop_vm", arguments={}, display_summary="Stop VM 1",
                     ttl_seconds=300, batch_id=batch.batch_id, seq=0)
        assert store.seal_batch(batch.batch_id).digest
    finally:
        store.close()


# --- config ------------------------------------------------------------------

def test_notify_url_is_validated_even_while_disabled() -> None:
    with pytest.raises(ValidationError, match="http\\(s\\) endpoint"):
        ApprovalConfig(enabled=False, notify_url="ftp://ntfy.example/topic")
    with pytest.raises(ValidationError, match="must not contain credentials"):
        ApprovalConfig(enabled=True, notify_url="https://user:pass@ntfy.example/topic",
                       password_hash="scrypt:32768:8:1:" + "0" * 128)


def test_notify_defaults_are_conservative() -> None:
    config = ApprovalConfig()
    assert config.notify_url is None
    assert config.allow_batches is False
    assert config.notify_timeout_seconds == 5.0


def test_notifier_reads_its_url_from_config(monkeypatch: pytest.MonkeyPatch) -> None:
    posted: list[Any] = []
    monkeypatch.setattr(approval_notifier.urllib.request, "urlopen",
                        lambda request, timeout: posted.append(request) or Response())
    notifier = ApprovalNotifier(url=URL, timeout_seconds=1)
    notifier.publish("submitted", {"operation_id": "op-1", "tool_name": "delete_vm"})
    _flush(posted)
    assert posted[0].full_url == URL
    notifier.close()


def test_a_full_queue_drops_instead_of_blocking() -> None:
    notifier = ApprovalNotifier(url=URL)
    notifier._worker = threading.Thread(target=lambda: None)  # already started: publish must not add one

    class Full:
        def put_nowait(self, item: dict[str, Any]) -> None:
            raise queue.Full

    notifier._queue = Full()  # type: ignore[assignment]
    notifier.publish("submitted", {"operation_id": "op-1"})
    assert notifier.dropped == 1
    notifier.close()


def test_valid_notify_url_is_accepted() -> None:
    config = ApprovalConfig(enabled=True, password_hash=OPERATOR_HASH,
                            notify_url="https://ntfy.example/topic")
    assert config.notify_url == "https://ntfy.example/topic"
    assert config.allow_batches is False
