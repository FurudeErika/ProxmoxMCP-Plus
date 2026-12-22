"""Batch approvals: one operator decision releases N operations or none."""

from __future__ import annotations

import json
import socket
import sqlite3
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest
from mcp.types import CallToolRequest, TextContent

from proxmox_mcp.config.models import ApprovalConfig
from proxmox_mcp.server import ProxmoxMCPServer
from proxmox_mcp.services.approval_flow import find_batch_handler
from proxmox_mcp.services.approvals import (
    ABORTED,
    DENIED,
    EXECUTED,
    EXECUTING,
    EXPIRED,
    FAILED,
    PENDING,
    UNKNOWN,
    ApprovalError,
    ApprovalStore,
    batch_digest,
    hash_password,
)
from proxmox_mcp.tools.containers import ContainerTools
from proxmox_mcp.tools.vm import VMTools

PASSWORD_HASH = hash_password("correct horse battery", salt=bytes(16))

OLD_SCHEMA = """
CREATE TABLE approval_requests (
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


class Clock:
    def __init__(self, now: float = 1_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


@pytest.fixture()
def clock() -> Clock:
    return Clock()


@pytest.fixture()
def store(tmp_path: Any, clock: Clock) -> Any:
    instance = ApprovalStore(str(tmp_path / "approvals.sqlite3"), clock=clock)
    yield instance
    instance.close()


def _batch(store: ApprovalStore, count: int = 3, *, seal: bool = True) -> Any:
    batch = store.create_batch(display_summary=f"{count} operations on 'lab'", ttl_seconds=300)
    for index in range(count):
        store.submit(
            target="lab",
            tool_name="delete_vm",
            arguments={"handler": "vm_tools.delete_vm", "args": [],
                       "kwargs": {"node": "pve1", "vmid": str(900 + index)}, "principal": "shared"},
            display_summary=f"Delete VM {900 + index} on pve1",
            ttl_seconds=300,
            batch_id=batch.batch_id,
            seq=index,
        )
    return store.seal_batch(batch.batch_id) if seal else batch


# --- store state machine ------------------------------------------------------

def test_seal_binds_the_member_set(store: ApprovalStore) -> None:
    batch = store.create_batch(display_summary="two ops", ttl_seconds=300)
    first = store.submit(target="lab", tool_name="delete_vm", arguments={}, display_summary="a",
                         ttl_seconds=300, batch_id=batch.batch_id, seq=0)
    second = store.submit(target="lab", tool_name="stop_vm", arguments={}, display_summary="b",
                          ttl_seconds=300, batch_id=batch.batch_id, seq=1)
    sealed = store.seal_batch(batch.batch_id)
    assert sealed.digest == batch_digest([first.digest, second.digest])
    assert [member.operation_id for member in store.members(batch.batch_id)] == [first.operation_id,
                                                                                second.operation_id]


def test_empty_batch_cannot_be_sealed(store: ApprovalStore) -> None:
    batch = store.create_batch(display_summary="nothing", ttl_seconds=300)
    with pytest.raises(ApprovalError) as excinfo:
        store.seal_batch(batch.batch_id)
    assert excinfo.value.key == "batch_empty"


def test_approving_a_batch_releases_every_member(store: ApprovalStore) -> None:
    batch = _batch(store)
    claimed = store.claim_batch(batch.batch_id, batch.nonce, approve=True)
    assert claimed.state == EXECUTING
    for member in store.members(batch.batch_id):
        running = store.claim_batch_member(member.operation_id)
        assert running.state == EXECUTING
        store.finish(member.operation_id, succeeded=True, result={"ok": True})
    store.finish_batch(batch.batch_id, state=EXECUTED)
    assert store.get_batch(batch.batch_id).state == EXECUTED
    assert [store.get(m.operation_id).state for m in store.members(batch.batch_id)] == [EXECUTED] * 3


def test_batch_member_cannot_be_decided_alone(store: ApprovalStore) -> None:
    batch = _batch(store)
    member = store.members(batch.batch_id)[0]
    with pytest.raises(ApprovalError) as excinfo:
        store.claim(member.operation_id, member.nonce, approve=True)
    assert excinfo.value.key == "batch_member"
    assert store.get(member.operation_id).state == PENDING


def test_claim_batch_member_requires_an_executing_batch(store: ApprovalStore) -> None:
    batch = _batch(store)
    member = store.members(batch.batch_id)[0]
    with pytest.raises(ApprovalError) as excinfo:
        store.claim_batch_member(member.operation_id)
    assert excinfo.value.key == "batch_not_executing"


def test_wrong_nonce_does_not_reveal_membership(store: ApprovalStore) -> None:
    batch = _batch(store)
    with pytest.raises(ApprovalError) as excinfo:
        store.claim_batch(batch.batch_id, "not-the-nonce", approve=True)
    assert excinfo.value.key == "invalid_form"


def test_membership_change_after_sealing_voids_the_batch(store: ApprovalStore) -> None:
    batch = _batch(store, count=2)
    store.submit(target="lab", tool_name="delete_vm", arguments={}, display_summary="sneaked in",
                 ttl_seconds=300, batch_id=batch.batch_id, seq=2)
    with pytest.raises(ApprovalError) as excinfo:
        store.claim_batch(batch.batch_id, batch.nonce, approve=True)
    assert excinfo.value.key == "batch_changed"
    assert store.get_batch(batch.batch_id).state == PENDING


def test_denying_a_batch_denies_every_member(store: ApprovalStore) -> None:
    batch = _batch(store)
    store.claim_batch(batch.batch_id, batch.nonce, approve=False)
    assert store.get_batch(batch.batch_id).state == DENIED
    assert [store.get(m.operation_id).state for m in store.members(batch.batch_id)] == [DENIED] * 3


def test_batch_expiry_cascades_to_members(store: ApprovalStore, clock: Clock) -> None:
    batch = _batch(store)
    clock.now += 301
    assert store.get_batch(batch.batch_id).state == EXPIRED
    assert [store.get(m.operation_id).state for m in store.members(batch.batch_id)] == [EXPIRED] * 3
    with pytest.raises(ApprovalError) as excinfo:
        store.claim_batch(batch.batch_id, batch.nonce, approve=True)
    assert excinfo.value.key == "decided"


def test_executing_batch_members_survive_the_ttl(store: ApprovalStore, clock: Clock) -> None:
    batch = _batch(store)
    store.claim_batch(batch.batch_id, batch.nonce, approve=True)
    clock.now += 301
    member = store.members(batch.batch_id)[0]
    assert store.get(member.operation_id).state == PENDING
    assert store.claim_batch_member(member.operation_id).state == EXECUTING


def test_abort_leaves_finished_members_and_stops_the_rest(store: ApprovalStore) -> None:
    batch = _batch(store)
    store.claim_batch(batch.batch_id, batch.nonce, approve=True)
    members = store.members(batch.batch_id)
    store.finish(store.claim_batch_member(members[0].operation_id).operation_id, succeeded=True)
    assert store.abort_batch_members(batch.batch_id) == 2
    store.finish_batch(batch.batch_id, state=FAILED, error="Stopped at operation 1 of 3")
    states = [store.get(m.operation_id).state for m in store.members(batch.batch_id)]
    assert states == [EXECUTED, ABORTED, ABORTED]
    assert store.get_batch(batch.batch_id).state == FAILED


def test_public_view_omits_the_nonce_and_digest(store: ApprovalStore, clock: Clock) -> None:
    batch = _batch(store)
    members = store.members(batch.batch_id)
    view = json.dumps(batch.public_view(clock.now, members), default=str)
    assert batch.nonce not in view
    assert batch.digest not in view
    assert view.count("delete_vm") == 3


def test_crash_recovery_marks_a_running_batch_unknown(tmp_path: Any) -> None:
    path = str(tmp_path / "approvals.sqlite3")
    first = ApprovalStore(path)
    batch = _batch(first, count=2)
    first.claim_batch(batch.batch_id, batch.nonce, approve=True)
    first.claim_batch_member(first.members(batch.batch_id)[0].operation_id)
    first.close()

    second = ApprovalStore(path)
    try:
        assert second.recover_interrupted() == 2
        assert second.get_batch(batch.batch_id).state == UNKNOWN
        assert [member.state for member in second.members(batch.batch_id)] == [UNKNOWN, PENDING]
    finally:
        second.close()


def test_single_requests_still_work_after_the_batch_migration(tmp_path: Any) -> None:
    path = str(tmp_path / "legacy.sqlite3")
    connection = sqlite3.connect(path)
    connection.executescript(OLD_SCHEMA)
    connection.execute(
        "INSERT INTO approval_requests (operation_id, target, tool_name, canonical_args, display_summary, "
        "digest, nonce, state, created_at, expires_at) VALUES ('op-1', 'lab', 'delete_vm', '{}', 'Delete VM 7', "
        "'d', 'n', 'pending', 1000000.0, 1000300.0)",
    )
    connection.commit()
    connection.close()

    migrated = ApprovalStore(path, clock=Clock())
    try:
        record = migrated.get("op-1")
        assert record is not None and record.batch_id is None and record.seq == 0
        assert migrated.claim("op-1", "n", approve=False).state == DENIED
        assert migrated.list_batches() == []
    finally:
        migrated.close()


# --- config ------------------------------------------------------------------

def test_batches_require_the_approval_listener() -> None:
    with pytest.raises(ValueError, match="allow_batches requires approval.enabled"):
        ApprovalConfig(allow_batches=True, password_hash=PASSWORD_HASH)


def test_batch_size_is_bounded() -> None:
    assert ApprovalConfig(batch_max_operations=2).batch_max_operations == 2
    with pytest.raises(ValueError):
        ApprovalConfig(batch_max_operations=1)


# --- server tools and execution ---------------------------------------------

def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _server(tmp_path: Path, **approval: Any) -> ProxmoxMCPServer:
    return _configured(tmp_path, {"approval": {"enabled": True, "port": _free_port(),
                                               "password_hash": PASSWORD_HASH, **approval}})


def _configured(tmp_path: Path, overrides: dict[str, Any]) -> ProxmoxMCPServer:
    settings: dict[str, Any] = {
        "proxmox": {"host": "test.proxmox.local"},
        "auth": {"user": "test@pve", "token_name": "t", "token_value": "secret"},
        "jobs": {"sqlite_path": str(tmp_path / "jobs.sqlite3")},
        "command_policy": {"high_risk_mode": "approval"},
    }
    settings.update(overrides)
    settings = {key: value for key, value in settings.items() if value is not None}
    path = tmp_path / "config.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(settings), encoding="utf-8")
    with patch("proxmox_mcp.core.proxmox.ProxmoxAPI"):
        return ProxmoxMCPServer(str(path))


def _batches(**approval: Any) -> dict[str, Any]:
    return {"enabled": True, "port": _free_port(), "password_hash": PASSWORD_HASH,
            "allow_batches": True, **approval}


@pytest.fixture()
def recorder(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    calls: list[str] = []

    def _fake(name: str, fail_on: str | None = None) -> Any:
        def handler(self: Any, node: str, vmid: str, **kwargs: Any) -> list[TextContent]:
            calls.append(vmid)
            if vmid == fail_on:
                raise RuntimeError("Proxmox task failed")
            return [TextContent(type="text", text=json.dumps({"success": True, "job_id": f"job-{vmid}"}))]

        handler.__name__ = name
        return handler

    monkeypatch.setattr(VMTools, "delete_vm", _fake("delete_vm", fail_on="999"))
    monkeypatch.setattr(ContainerTools, "delete_container", _fake("delete_container"))
    return calls


def _payload(result: Any) -> Any:
    assert not result.isError, result.content[0].text
    return json.loads(result.content[0].text)


async def _call(server: ProxmoxMCPServer, name: str, arguments: dict[str, Any]) -> Any:
    handler = server.mcp._mcp_server.request_handlers[CallToolRequest]
    return (await handler(CallToolRequest(method="tools/call", params={"name": name, "arguments": arguments}))).root


@pytest.mark.asyncio
async def test_batch_tools_are_registered_only_when_enabled(tmp_path: Path) -> None:
    disabled = _server(tmp_path)
    assert "propose_batch" not in disabled.tool_registry.registered_tools
    assert "get_batch_status" not in disabled.tool_registry.registered_tools
    disabled.close()

    enabled = _server(tmp_path / "on", allow_batches=True)
    try:
        assert {"propose_batch", "get_batch_status"} <= enabled.tool_registry.registered_tools
    finally:
        enabled.close()


@pytest.mark.asyncio
async def test_propose_batch_queues_without_running_anything(tmp_path: Path, recorder: list[str]) -> None:
    server = _server(tmp_path, allow_batches=True)
    try:
        payload = _payload(await _call(server, "propose_batch", {
            "changes": [
                {"tool": "delete_vm", "arguments": {"node": "pve1", "vmid": "998"}},
                {"tool": "delete_container", "arguments": {"node": "pve1", "vmid": "997"}},
            ],
        }))
        assert payload["code"] == "OP_POLICY_APPROVAL_QUEUED"
        batch_id = payload["data"]["batch_id"]
        assert payload["data"]["operation_count"] == 2
        assert recorder == []
        members = server.approvals.store.members(batch_id)
        assert [(m.tool_name, m.state) for m in members] == [("delete_vm", "pending"),
                                                             ("delete_container", "pending")]

        status = _payload(await _call(server, "get_batch_status", {"batch_id": batch_id}))
        assert status["state"] == "pending"
        assert "nonce" not in json.dumps(status)
    finally:
        server.close()


@pytest.mark.asyncio
async def test_propose_batch_refuses_ungated_and_unknown_tools(tmp_path: Path) -> None:
    server = _server(tmp_path, allow_batches=True)
    try:
        for tool in ("get_vms", "does_not_exist"):
            result = await _call(server, "propose_batch", {"changes": [{"tool": tool, "arguments": {}}]})
            assert result.isError
            assert tool in result.content[0].text
    finally:
        server.close()


@pytest.mark.asyncio
async def test_batches_are_rejected_when_disabled(tmp_path: Path) -> None:
    server = _server(tmp_path)
    try:
        result = await _call(server, "propose_batch", {
            "changes": [{"tool": "delete_vm", "arguments": {"node": "pve1", "vmid": "998"}}],
        })
        assert result.isError
    finally:
        server.close()


def test_approved_batch_runs_in_order_and_stops_on_failure(tmp_path: Path, recorder: list[str]) -> None:
    server = _server(tmp_path, allow_batches=True)
    try:
        runtime = server.approvals
        runtime.start()
        contents = runtime.queue_batch(
            target=None,
            principal="shared",
            changes=[
                {"tool": "delete_vm", "arguments": {"node": "pve1", "vmid": "998"}},
                {"tool": "delete_vm", "arguments": {"node": "pve1", "vmid": "999"}},
                {"tool": "delete_container", "arguments": {"node": "pve1", "vmid": "997"}},
            ],
        )
        batch_id = json.loads(contents[0].text)["data"]["batch_id"]
        assert recorder == []

        runtime.execute_batch(batch_id, runtime.store.get_batch(batch_id).nonce)
        deadline = time.time() + 10
        while time.time() < deadline:
            batch = runtime.store.get_batch(batch_id)
            if batch.state in {FAILED, EXECUTED}:
                break
            time.sleep(0.05)

        assert recorder == ["998", "999"]
        batch = runtime.store.get_batch(batch_id)
        assert batch.state == FAILED
        assert "operation 2 of 3" in batch.error
        states = [runtime.store.get(m.operation_id).state for m in runtime.store.members(batch_id)]
        assert states == [EXECUTED, FAILED, ABORTED]
    finally:
        server.close()


def test_successful_batch_finishes_executed(tmp_path: Path, recorder: list[str]) -> None:
    server = _server(tmp_path, allow_batches=True)
    try:
        runtime = server.approvals
        runtime.start()
        contents = runtime.queue_batch(
            target=None,
            principal="shared",
            changes=[
                {"tool": "delete_vm", "arguments": {"node": "pve1", "vmid": "998"}},
                {"tool": "delete_container", "arguments": {"node": "pve1", "vmid": "997"}},
            ],
        )
        batch_id = json.loads(contents[0].text)["data"]["batch_id"]
        runtime.execute_batch(batch_id, runtime.store.get_batch(batch_id).nonce)
        deadline = time.time() + 10
        while time.time() < deadline and runtime.store.get_batch(batch_id).state != EXECUTED:
            time.sleep(0.05)
        assert recorder == ["998", "997"]
        assert runtime.store.get_batch(batch_id).state == EXECUTED
    finally:
        server.close()


def test_batch_denial_from_the_page_runs_nothing(tmp_path: Path, recorder: list[str]) -> None:
    server = _server(tmp_path, allow_batches=True)
    try:
        runtime = server.approvals
        contents = runtime.queue_batch(
            target=None, principal="shared",
            changes=[{"tool": "delete_vm", "arguments": {"node": "pve1", "vmid": "998"}}],
        )
        batch_id = json.loads(contents[0].text)["data"]["batch_id"]
        denied = runtime.store.claim_batch(batch_id, runtime.store.get_batch(batch_id).nonce, approve=False)
        assert denied.state == DENIED
        assert recorder == []
        assert runtime.store.members(batch_id)[0].state == DENIED
    finally:
        server.close()


# --- store edge cases -------------------------------------------------------

def test_batch_summary_is_truncated_in_the_public_view(store: ApprovalStore, clock: Clock) -> None:
    batch = store.create_batch(display_summary="filler " * 200, ttl_seconds=300)
    store.submit(target="lab", tool_name="delete_vm", arguments={}, display_summary="a", ttl_seconds=300,
                 batch_id=batch.batch_id, seq=0)
    sealed = store.seal_batch(batch.batch_id)
    assert sealed.public_view(clock.now, [])["summary"].endswith("[...]")


def test_batch_that_lost_its_members_cannot_be_approved(store: ApprovalStore) -> None:
    batch = _batch(store, count=1)
    with store._conn:  # a corrupted database, not an operator action
        store._conn.execute("DELETE FROM approval_requests WHERE batch_id = ?", (batch.batch_id,))
    with pytest.raises(ApprovalError) as excinfo:
        store.claim_batch(batch.batch_id, batch.nonce, approve=True)
    assert excinfo.value.key == "batch_empty"


def test_expired_member_blocks_the_whole_batch(tmp_path: Any) -> None:
    clock = Clock()
    store = ApprovalStore(str(tmp_path / "approvals.sqlite3"), clock=clock)
    try:
        batch = store.create_batch(display_summary="2 operations", ttl_seconds=300)
        store.submit(target="lab", tool_name="delete_vm", arguments={}, display_summary="a", ttl_seconds=300,
                     batch_id=batch.batch_id, seq=0)
        store.submit(target="lab", tool_name="delete_vm", arguments={}, display_summary="b", ttl_seconds=30,
                     batch_id=batch.batch_id, seq=1)
        sealed = store.seal_batch(batch.batch_id)
        clock.now += 31
        with pytest.raises(ApprovalError) as excinfo:
            store.claim_batch(batch.batch_id, sealed.nonce, approve=True)
        assert excinfo.value.key == "batch_member_unready"
        assert store.get_batch(batch.batch_id).state == PENDING
    finally:
        store.close()


def test_a_batch_that_expires_mid_decision_is_not_released(tmp_path: Any) -> None:
    clock = Clock()
    store = ApprovalStore(str(tmp_path / "approvals.sqlite3"), clock=clock)
    try:
        batch = _batch(store, count=1)
        expire = store._expire_due

        def expire_then_elapse() -> None:
            expire()
            clock.now += 301  # the click landed after the TTL had elapsed

        store._expire_due = expire_then_elapse  # type: ignore[method-assign]
        with pytest.raises(ApprovalError) as excinfo:
            store.claim_batch(batch.batch_id, batch.nonce, approve=False)
        assert excinfo.value.key == "decided"
        assert store.get_batch(batch.batch_id).state == EXPIRED
    finally:
        store.close()


def test_claim_batch_member_rejects_unknown_and_finished_operations(store: ApprovalStore) -> None:
    single = store.submit(target="lab", tool_name="delete_vm", arguments={}, display_summary="solo",
                          ttl_seconds=300)
    with pytest.raises(ApprovalError) as unknown:
        store.claim_batch_member("does-not-exist")
    assert unknown.value.key == "invalid_form"
    with pytest.raises(ApprovalError) as not_batched:
        store.claim_batch_member(single.operation_id)
    assert not_batched.value.key == "invalid_form"

    batch = _batch(store, count=1)
    store.claim_batch(batch.batch_id, batch.nonce, approve=True)
    member = store.members(batch.batch_id)[0]
    store.claim_batch_member(member.operation_id)
    with pytest.raises(ApprovalError) as twice:
        store.claim_batch_member(member.operation_id)
    assert twice.value.key == "decided"


def test_batch_outcome_must_be_final(store: ApprovalStore) -> None:
    batch = _batch(store, count=1)
    with pytest.raises(ValueError, match="final state"):
        store.finish_batch(batch.batch_id, state=PENDING)


def test_prune_removes_finished_batches(tmp_path: Any) -> None:
    clock = Clock()
    store = ApprovalStore(str(tmp_path / "approvals.sqlite3"), clock=clock)
    try:
        batch = _batch(store, count=1)
        store.claim_batch(batch.batch_id, batch.nonce, approve=False)
        clock.now += 40 * 86400
        assert store.prune(30) >= 2
        assert store.list_batches() == []
    finally:
        store.close()


# --- queue_batch validation -------------------------------------------------

def test_queue_batch_needs_batches_enabled(tmp_path: Path) -> None:
    server = _server(tmp_path)
    try:
        with pytest.raises(ValueError, match="disabled"):
            server.approvals.queue_batch(target=None, principal="shared",
                                         changes=[{"tool": "delete_vm", "arguments": {}}])
    finally:
        server.close()


def test_queue_batch_needs_operations_within_the_limit(tmp_path: Path) -> None:
    server = _configured(tmp_path / "capped", {"approval": _batches(batch_max_operations=2)})
    try:
        with pytest.raises(ValueError, match="at least one"):
            server.approvals.queue_batch(target=None, principal="shared", changes=[])
        with pytest.raises(ValueError, match="at most 2"):
            server.approvals.queue_batch(target=None, principal="shared", changes=[
                {"tool": "delete_vm", "arguments": {"node": "pve1", "vmid": str(vmid)}} for vmid in (1, 2, 3)
            ])
    finally:
        server.close()


def test_queue_batch_refuses_a_readonly_target(tmp_path: Path) -> None:
    server = _configured(tmp_path / "ro", {
        "proxmox": None,
        "auth": None,
        "targets": {"ro": {"host": "test.proxmox.local", "readonly": True,
                           "auth": {"user": "test@pve", "token_name": "t", "token_value": "secret"}}},
        "approval": _batches(),
    })
    try:
        with pytest.raises(ValueError, match="read-only"):
            server.approvals.queue_batch(target="ro", principal="shared", changes=[
                {"tool": "delete_vm", "arguments": {"node": "pve1", "vmid": "1"}}])
    finally:
        server.close()


def test_queue_batch_refuses_tools_disabled_by_the_exposure_policy(tmp_path: Path) -> None:
    server = _configured(tmp_path / "deny", {
        "mcp": {"tool_denylist": ["delete_vm"]},
        "approval": _batches(),
    })
    try:
        with pytest.raises(ValueError, match="exposure policy"):
            server.approvals.queue_batch(target=None, principal="shared", changes=[
                {"tool": "delete_vm", "arguments": {"node": "pve1", "vmid": "1"}}])
    finally:
        server.close()


def test_queue_batch_refuses_operations_the_policy_denies(tmp_path: Path) -> None:
    server = _configured(tmp_path / "nocommand", {
        "command_policy": {"high_risk_mode": "approval",
                           "high_risk_operations": ["delete_vm", "execute_node_command"]},
        "approval": _batches(),
    })
    try:
        with pytest.raises(ValueError, match="Operation 1"):
            server.approvals.queue_batch(target=None, principal="shared", changes=[
                {"tool": "execute_node_command", "arguments": {"node": "pve1", "command": "uptime"}}])
    finally:
        server.close()


def test_command_members_are_checked_before_queueing(tmp_path: Path) -> None:
    denied = _configured(tmp_path / "cmd-denied", {
        "ssh": {"allow_node_commands": True},
        "command_policy": {"mode": "deny_all", "high_risk_mode": "approval",
                           "high_risk_operations": ["execute_node_command"]},
        "approval": _batches(),
    })
    try:
        with pytest.raises(ValueError, match="Operation 1"):
            denied.approvals.queue_batch(target=None, principal="shared", changes=[
                {"tool": "execute_node_command", "arguments": {"node": "pve1", "command": "uptime"}}])
    finally:
        denied.close()

    allowed = _configured(tmp_path / "cmd-allowed", {
        "ssh": {"allow_node_commands": True},
        "command_policy": {"mode": "audit_only", "high_risk_mode": "approval",
                           "high_risk_operations": ["execute_node_command"]},
        "approval": _batches(),
    })
    try:
        contents = allowed.approvals.queue_batch(target=None, principal="shared", changes=[
            {"tool": "execute_node_command", "arguments": {"node": "pve1", "command": "uptime"}}])
        payload = json.loads(contents[0].text)
        assert payload["code"] == "OP_POLICY_APPROVAL_QUEUED"
        member = allowed.approvals.store.members(payload["data"]["batch_id"])[0]
        assert "uptime" in member.display_summary
    finally:
        allowed.close()


def test_queue_batch_refuses_arguments_that_do_not_match(tmp_path: Path) -> None:
    server = _server(tmp_path / "badargs", allow_batches=True)
    try:
        with pytest.raises(ValueError, match="arguments do not match"):
            server.approvals.queue_batch(target=None, principal="shared", changes=[
                {"tool": "delete_vm", "arguments": {"node": "pve1", "vmid": "1", "nope": True}}])
    finally:
        server.close()


def test_find_batch_handler_refuses_ambiguous_and_missing_names() -> None:
    def left() -> None:
        return None

    def right() -> None:
        return None

    two = SimpleNamespace(first=SimpleNamespace(delete_vm=left), second=SimpleNamespace(delete_vm=right))
    with pytest.raises(ValueError, match="ambiguous"):
        find_batch_handler(two, "delete_vm")
    with pytest.raises(ValueError, match="not a tool"):
        find_batch_handler(two, "missing_tool")
    assert find_batch_handler(SimpleNamespace(first=SimpleNamespace(delete_vm=left)), "delete_vm") is left


def test_worker_records_an_unexpected_crash(tmp_path: Path, recorder: list[str],
                                            monkeypatch: pytest.MonkeyPatch) -> None:
    server = _server(tmp_path / "crash", allow_batches=True)
    try:
        runtime = server.approvals
        runtime.start()
        contents = runtime.queue_batch(target=None, principal="shared", changes=[
            {"tool": "delete_vm", "arguments": {"node": "pve1", "vmid": "998"}}])
        batch_id = json.loads(contents[0].text)["data"]["batch_id"]

        def explode(record: Any) -> None:
            raise RuntimeError("worker fell over")

        monkeypatch.setattr(runtime, "execute", explode)
        runtime.execute_batch(batch_id, runtime.store.get_batch(batch_id).nonce)
        deadline = time.time() + 10
        while time.time() < deadline and runtime.store.get_batch(batch_id).state == EXECUTING:
            time.sleep(0.05)
        batch = runtime.store.get_batch(batch_id)
        assert batch.state == FAILED
        assert "RuntimeError" in (batch.error or "")
    finally:
        server.close()


@pytest.mark.asyncio
async def test_get_batch_status_rejects_unknown_batches(tmp_path: Path) -> None:
    server = _server(tmp_path / "status", allow_batches=True)
    try:
        result = await _call(server, "get_batch_status", {"batch_id": "does-not-exist"})
        assert result.isError
    finally:
        server.close()


def test_queue_batch_refuses_targets_that_require_a_token(tmp_path: Path) -> None:
    auth = {"user": "test@pve", "token_name": "t", "token_value": "secret"}
    server = _configured(tmp_path / "tokened", {
        "proxmox": None,
        "auth": None,
        "targets": {
            "lab": {"host": "test.proxmox.local", "auth": auth},
            "tok": {"host": "other.proxmox.local", "auth": auth,
                    "command_policy": {"high_risk_mode": "enforce",
                                       "high_risk_require_approval_token": True}},
        },
        "approval": _batches(),
    })
    try:
        with pytest.raises(ValueError, match="approval token required but not configured"):
            server.approvals.queue_batch(target="tok", principal="shared", changes=[
                {"tool": "delete_vm", "arguments": {"node": "pve1", "vmid": "1"}}])
    finally:
        server.close()
