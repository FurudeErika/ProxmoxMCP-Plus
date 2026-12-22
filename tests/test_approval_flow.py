"""Approval queue wired into the server: queueing, polling, re-checks and execution."""

from __future__ import annotations

import asyncio
import json
import socket
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, Mock, patch

import pytest
from mcp.types import CallToolRequest, TextContent
from pydantic import BaseModel

from proxmox_mcp.models.tooling import ToolResult
from proxmox_mcp.security.command_policy import CommandPolicyGate
from proxmox_mcp.config.models import CommandPolicyConfig
from proxmox_mcp.server import ProxmoxMCPServer
from proxmox_mcp.services import approval_flow
from proxmox_mcp.services.approval_flow import ApprovalRuntime
from proxmox_mcp.services.approvals import (
    EXECUTED,
    FAILED,
    PENDING,
    UNKNOWN,
    ApprovalError,
    ApprovalStore,
    canonical_arguments,
    hash_password,
    request_digest,
)
from proxmox_mcp.services.tool_registry import ToolExposurePolicy
from proxmox_mcp.services.tool_catalog import BUILTIN_TOOL_NAMES
from proxmox_mcp.tools.jobs import JobsTools
from proxmox_mcp.tools.vm import VMTools

PASSWORD_HASH = hash_password("correct horse battery", salt=bytes(16))


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _create_server(tmp_path: Path, **overrides: Any) -> ProxmoxMCPServer:
    config: dict[str, Any] = {
        "proxmox": {"host": "test.proxmox.local"},
        "auth": {"user": "test@pve", "token_name": "t", "token_value": "secret"},
        "jobs": {"sqlite_path": str(tmp_path / "jobs.sqlite3")},
        "command_policy": {"high_risk_mode": "approval"},
        "approval": {"enabled": True, "port": _free_port(), "password_hash": PASSWORD_HASH},
    }
    config.update(overrides)
    path = tmp_path / "config.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    with patch("proxmox_mcp.core.proxmox.ProxmoxAPI"):
        return ProxmoxMCPServer(str(path))


async def _call(server: ProxmoxMCPServer, name: str, arguments: dict[str, Any]) -> Any:
    handler = server.mcp._mcp_server.request_handlers[CallToolRequest]
    return (await handler(CallToolRequest(method="tools/call", params={"name": name, "arguments": arguments}))).root


def _payload(result: Any) -> Any:
    assert not result.isError, result.content[0].text
    return json.loads(result.content[0].text)


@pytest.fixture()
def deleted(monkeypatch: pytest.MonkeyPatch) -> list[tuple[Any, ...]]:
    calls: list[tuple[Any, ...]] = []

    def fake_delete(self: Any, node: str, vmid: str, force: bool = False, approval_token: Any = None, *,
                    purge: bool = False) -> list[TextContent]:
        calls.append((node, vmid, force, purge))
        return [TextContent(type="text", text=json.dumps({"success": True, "job_id": "job-1"}))]

    monkeypatch.setattr(VMTools, "delete_vm", fake_delete)
    return calls


@pytest.fixture()
def server(tmp_path: Path) -> Any:
    instance = _create_server(tmp_path)
    yield instance
    instance.close()


async def _queue_delete(server: ProxmoxMCPServer) -> dict[str, Any]:
    payload = _payload(await _call(server, "delete_vm", {"node": "pve1", "vmid": "998", "approval_token": "tok"}))
    assert payload["code"] == "OP_POLICY_APPROVAL_QUEUED"
    return dict(payload["data"])


def _approve(server: ProxmoxMCPServer, operation_id: str) -> Any:
    runtime = server.approvals
    record = runtime.store.get(operation_id)
    claimed = runtime.store.claim(operation_id, record.nonce, approve=True)
    runtime.execute(claimed)
    return runtime.store.get(operation_id)


# --- queueing and polling ------------------------------------------------------

@pytest.mark.asyncio
async def test_high_risk_call_is_queued_not_run(server: ProxmoxMCPServer, deleted: list[Any]) -> None:
    data = await _queue_delete(server)
    assert deleted == []
    assert data["status"] == "approval_required"
    assert data["state"] == PENDING
    assert "Tool: delete_vm\nTarget: default\nnode: pve1\nvmid: 998\nforce: false\npurge: false" == data["summary"]
    record = server.approvals.store.get(data["operation_id"])
    assert "approval_token" not in record.canonical_args
    text = json.dumps(data)
    assert record.nonce not in text and record.digest not in text


@pytest.mark.asyncio
async def test_status_tools_report_without_secrets(server: ProxmoxMCPServer, deleted: list[Any]) -> None:
    data = await _queue_delete(server)
    record = server.approvals.store.get(data["operation_id"])
    status = _payload(await _call(server, "get_approval_status", {"operation_id": data["operation_id"]}))
    assert status["state"] == PENDING and status["tool_name"] == "delete_vm"
    pending = _payload(await _call(server, "list_pending_approvals", {}))
    assert [item["operation_id"] for item in pending["pending"]] == [data["operation_id"]]
    for text in (json.dumps(status), json.dumps(pending)):
        assert record.nonce not in text and record.digest not in text
    missing = await _call(server, "get_approval_status", {"operation_id": "missing"})
    assert missing.isError and "Unknown approval operation_id" in missing.content[0].text


@pytest.mark.asyncio
async def test_approval_executes_the_displayed_call_once(server: ProxmoxMCPServer, deleted: list[Any]) -> None:
    data = await _queue_delete(server)
    final = _approve(server, data["operation_id"])
    assert deleted == [("pve1", "998", False, False)]
    assert final.state == EXECUTED
    status = _payload(await _call(server, "get_approval_status", {"operation_id": data["operation_id"]}))
    assert status["state"] == EXECUTED
    assert json.loads(status["result"][0]["text"])["job_id"] == "job-1"


@pytest.mark.asyncio
async def test_handler_reporting_failure_marks_request_failed(server: ProxmoxMCPServer,
                                                              monkeypatch: pytest.MonkeyPatch) -> None:
    def failing(self: Any, node: str, vmid: str, force: bool = False, approval_token: Any = None, *,
                purge: bool = False) -> ToolResult:
        return ToolResult(success=False, code="E", message="nope")

    monkeypatch.setattr(VMTools, "delete_vm", failing)
    data = await _queue_delete(server)
    final = _approve(server, data["operation_id"])
    assert final.state == FAILED
    assert json.loads(final.result_json)["message"] == "nope"


@pytest.mark.asyncio
async def test_handler_exception_marks_request_failed(server: ProxmoxMCPServer,
                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    def raising(self: Any, *args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("proxmox unreachable")

    monkeypatch.setattr(VMTools, "delete_vm", raising)
    data = await _queue_delete(server)
    monkeypatch.setattr(approval_flow, "validate_resource_arguments", lambda arguments: None)
    final = _approve(server, data["operation_id"])
    assert final.state == FAILED and final.error == "RuntimeError: proxmox unreachable"


# --- re-checks at execution time -----------------------------------------------

def _tamper(server: ProxmoxMCPServer, operation_id: str, *, keep_digest: bool) -> None:
    store = server.approvals.store
    record = store.get(operation_id)
    arguments = record.arguments
    arguments["args"][1] = "../998"  # not a valid guest ID
    canonical = canonical_arguments(arguments)
    digest = request_digest(record.target, record.tool_name, canonical, record.display_summary) if keep_digest \
        else record.digest
    store._conn.execute("UPDATE approval_requests SET canonical_args = ?, digest = ? WHERE operation_id = ?",
                        (canonical, digest, operation_id))


@pytest.mark.asyncio
@pytest.mark.parametrize(("keep_digest", "error"), [(False, "does not match"), (True, "ValueError")])
async def test_tampered_or_invalid_arguments_never_run(server: ProxmoxMCPServer, deleted: list[Any],
                                                       keep_digest: bool, error: str) -> None:
    data = await _queue_delete(server)
    _tamper(server, data["operation_id"], keep_digest=keep_digest)
    final = _approve(server, data["operation_id"])
    assert final.state == FAILED and error in final.error
    assert deleted == []


@pytest.mark.asyncio
async def test_policy_changes_after_queueing_are_enforced(server: ProxmoxMCPServer, deleted: list[Any],
                                                          monkeypatch: pytest.MonkeyPatch) -> None:
    first, second, third, fourth = [await _queue_delete(server) for _ in range(4)]
    resolved = server.target_registry.resolve("default")
    monkeypatch.setattr(server.target_registry, "resolve",
                        lambda name=None: SimpleNamespace(name=resolved.name, readonly=True))
    assert "read-only" in _approve(server, first["operation_id"]).error
    monkeypatch.undo()
    server.tool_exposure_policy = ToolExposurePolicy(known_tools=BUILTIN_TOOL_NAMES, denylist=["delete_vm"])
    assert "exposure policy" in _approve(server, second["operation_id"]).error
    server.tool_exposure_policy = ToolExposurePolicy(known_tools=BUILTIN_TOOL_NAMES)
    server.config.mcp.client_permissions = {"_other": Mock(tools=["*"], targets=["*"])}
    assert "PermissionError" in _approve(server, third["operation_id"]).error
    server.config.mcp.client_permissions = {}
    server.target_command_policies["default"] = CommandPolicyGate(CommandPolicyConfig(
        high_risk_mode="enforce", high_risk_require_approval_token=True, high_risk_approval_token="tok"))
    assert "requires an approval token" in _approve(server, fourth["operation_id"]).error
    assert deleted == []


@pytest.mark.asyncio
async def test_policy_relaxed_after_queueing_still_runs(server: ProxmoxMCPServer, deleted: list[Any]) -> None:
    data = await _queue_delete(server)
    server.target_command_policies["default"] = CommandPolicyGate(CommandPolicyConfig(high_risk_mode="disabled"))
    assert _approve(server, data["operation_id"]).state == EXECUTED
    assert len(deleted) == 1


# --- job retries ---------------------------------------------------------------

@pytest.mark.asyncio
async def test_retry_of_high_risk_job_is_queued_and_rechecked(server: ProxmoxMCPServer,
                                                              monkeypatch: pytest.MonkeyPatch) -> None:
    store = server.target_job_stores["default"]
    monkeypatch.setattr(store, "get_job", lambda job_id: {"tool_name": "delete_vm", "summary": "Delete VM 998"})
    retried: list[str] = []
    monkeypatch.setattr(JobsTools, "retry_job", lambda self, job_id: retried.append(job_id) or [])
    data = _payload(await _call(server, "retry_job", {"job_id": "job-7", "approval_token": "tok"}))["data"]
    assert retried == []
    assert "Original operation: delete_vm\nOriginal summary: Delete VM 998\njob_id: job-7" in data["summary"]
    server.tool_exposure_policy = ToolExposurePolicy(known_tools=BUILTIN_TOOL_NAMES, denylist=["delete_vm"])
    assert "exposure policy" in _approve(server, data["operation_id"]).error
    server.tool_exposure_policy = ToolExposurePolicy(known_tools=BUILTIN_TOOL_NAMES)
    again = _payload(await _call(server, "retry_job", {"job_id": "job-7"}))["data"]
    assert _approve(server, again["operation_id"]).state == EXECUTED
    assert retried == ["job-7"]


@pytest.mark.asyncio
async def test_reconcile_positional_job_id_is_summarised(server: ProxmoxMCPServer,
                                                        monkeypatch: pytest.MonkeyPatch) -> None:
    def get_job(job_id: str) -> dict[str, str]:
        assert job_id == "job-9"
        return {"tool_name": "delete_vm", "summary": f"job {job_id}"}

    monkeypatch.setattr(server.target_job_stores["default"], "get_job", get_job)
    monkeypatch.setattr(JobsTools, "reconcile_job", lambda self, job_id: [] if job_id == "job-9" else None)
    toolset = server.target_tools(None)
    response = server.approvals.queue(
        tool_name="reconcile_job", target="default", principal="_local", toolset=toolset,
        handler=toolset.jobs_tools.reconcile_job, args=("job-9",), kwargs={}, now=0.0,
    )
    data = json.loads(response[0].text)["data"]
    assert "Original summary: job job-9" in data["summary"]
    assert _approve(server, data["operation_id"]).state == EXECUTED


# --- fail-closed paths -----------------------------------------------------------

@pytest.mark.asyncio
async def test_queue_mode_without_runtime_refuses(server: ProxmoxMCPServer, deleted: list[Any]) -> None:
    server.approvals, runtime = None, server.approvals
    try:
        result = await _call(server, "delete_vm", {"node": "pve1", "vmid": "998"})
        assert result.isError and "out-of-band human approval" in result.content[0].text
        retry = await _call(server, "retry_job", {"job_id": "missing"})
        assert retry.isError
    finally:
        server.approvals = runtime
    assert deleted == []


@pytest.fixture()
def vm_approval_server(tmp_path: Path) -> Any:
    instance = _create_server(tmp_path, command_policy={
        "high_risk_mode": "approval", "high_risk_operations": ["execute_vm_command"],
        "mode": "allowlist", "allow_patterns": ["id", "id\nwhoami\n"],
    }, vm_ssh={"100": {"host": "vm.example", "user": "operator", "key_file": "key",
                       "known_hosts_file": "known_hosts"}})
    console = instance.vm_tools.console_manager
    console.execute_command = AsyncMock(return_value={"success": True, "output": "guest"})
    console.execute_ssh_command = AsyncMock(return_value={"success": True, "output": "ssh"})
    yield instance
    instance.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("transport", ["guest_agent", "ssh"])
async def test_vm_approval_runs_only_the_reviewed_command(vm_approval_server: ProxmoxMCPServer,
                                                        transport: str) -> None:
    server = vm_approval_server
    console = server.vm_tools.console_manager
    command = "id" if transport == "ssh" else "id\nwhoami\n"
    args = {"node": "pve1", "vmid": "100", "command": command, "transport": transport,
            "approval_token": "never-store-this"}
    data = _payload(await _call(server, "execute_vm_command", args))["data"]
    operation_id = data["operation_id"]
    record = server.approvals.store.get(operation_id)
    assert record.state == PENDING and record.nonce not in json.dumps(data)
    assert "never-store-this" not in record.canonical_args + record.display_summary
    assert "approval_token" not in record.canonical_args
    assert f"transport: {transport}" in record.display_summary
    assert '1 | "id"' in record.display_summary
    if transport == "guest_agent":
        assert '2 | "whoami"\n    3 | ""' in record.display_summary
    console.execute_command.assert_not_called()
    console.execute_ssh_command.assert_not_called()
    args["command"] = "changed"
    # The HTTP listener runs approval in its own request thread.
    final = await asyncio.to_thread(_approve, server, operation_id)
    assert final.state == EXECUTED, final.error
    with pytest.raises(ApprovalError, match="already decided"):
        server.approvals.store.claim(operation_id, record.nonce, approve=True)
    if transport == "ssh":
        console.execute_ssh_command.assert_awaited_once_with("pve1", "100", command, server.vm_tools.vm_ssh["100"])
        console.execute_command.assert_not_called()
    else:
        console.execute_command.assert_awaited_once_with("pve1", "100", command, guest_os="posix")
        console.execute_ssh_command.assert_not_called()
    status = _payload(await _call(server, "get_approval_status", {"operation_id": operation_id}))
    assert status["state"] == EXECUTED and json.loads(status["result"][1]["text"])["success"]


@pytest.mark.asyncio
async def test_vm_approval_denial_and_policy_change(vm_approval_server: ProxmoxMCPServer) -> None:
    server = vm_approval_server
    args = {"node": "pve1", "vmid": "100", "command": "id"}
    first, second = [_payload(await _call(server, "execute_vm_command", args))["data"]["operation_id"]
                     for _ in range(2)]
    store = server.approvals.store
    store.claim(first, store.get(first).nonce, approve=False)
    with pytest.raises(ApprovalError, match="denied"):
        store.claim(first, store.get(first).nonce, approve=True)
    server.target_command_policies["default"].allow_patterns.clear()
    final = await asyncio.to_thread(_approve, server, second)
    assert final.state == FAILED and "CMD_POLICY_NOT_ALLOWLISTED" in final.result_json
    server.vm_tools.console_manager.execute_command.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("command,reason", [
    ("id extra", "allowlisted"), ("id password=hidden", "redacted"), ("id", "token"),
])
async def test_vm_approval_rejects_unreviewable_or_disallowed_calls(
    vm_approval_server: ProxmoxMCPServer, command: str, reason: str,
) -> None:
    server = vm_approval_server
    policy = server.target_command_policies["default"].config
    if reason == "redacted":
        import re
        server.target_command_policies["default"].allow_patterns.append(re.compile(re.escape(command)))
    if reason == "token":
        policy.require_approval_token = True
        policy.approval_token = "existing"
    result = await _call(server, "execute_vm_command", {
        "node": "pve1", "vmid": "100", "command": command, "approval_token": "existing",
        "transport": "ssh" if reason == "allowlisted" else "guest_agent",
    })
    assert result.isError and reason in result.content[0].text
    assert server.approvals.store.list_requests() == []
    server.vm_tools.console_manager.execute_command.assert_not_called()
    server.vm_tools.console_manager.execute_ssh_command.assert_not_called()


@pytest.mark.asyncio
async def test_status_tools_hide_other_targets(tmp_path: Path) -> None:
    server = _create_server(tmp_path, mcp={"client_permissions": {"_local": {"tools": ["*"], "targets": ["lab"]}}})
    try:
        record = server.approvals.store.submit(target="default", tool_name="delete_vm", arguments={},
                                               display_summary="x", ttl_seconds=60)
        hidden = await _call(server, "get_approval_status", {"operation_id": record.operation_id})
        assert hidden.isError
        assert _payload(await _call(server, "list_pending_approvals", {})) == {"pending": []}
    finally:
        server.close()


# --- runtime lifecycle -------------------------------------------------------------

def test_server_without_approval_has_no_runtime_or_tools(tmp_path: Path) -> None:
    server = _create_server(tmp_path, command_policy={}, approval={})
    try:
        assert server.approvals is None
        assert "get_approval_status" not in server.tool_registry.registered_tools
    finally:
        server.close()


def test_restart_marks_interrupted_requests_unknown(tmp_path: Path) -> None:
    store = ApprovalStore(str(tmp_path / "jobs.sqlite3.approvals"))
    record = store.submit(target="default", tool_name="delete_vm", arguments={}, display_summary="x", ttl_seconds=60)
    store.claim(record.operation_id, record.nonce, approve=True)
    store.close()
    with patch("proxmox_mcp.server.setup_logging") as logging_setup:
        server = _create_server(tmp_path)
    try:
        assert server.approvals.recovered == 1
        assert server.approvals.store.get(record.operation_id).state == UNKNOWN
        assert "interrupted" in logging_setup.return_value.warning.call_args.args[0]
    finally:
        server.close()


def test_custom_store_path_and_unusable_hash_fail_closed(tmp_path: Path) -> None:
    custom = tmp_path / "custom" / "approvals.sqlite3"
    bad_hash = "scrypt:3:8:1:" + "00" * 16 + ":" + "00" * 64
    with pytest.raises(ValueError, match="malformed"):
        _create_server(tmp_path, approval={"enabled": True, "port": _free_port(), "password_hash": bad_hash,
                                           "sqlite_path": str(custom)})
    assert custom.exists()


def test_server_start_binds_listener_and_close_releases_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    server = _create_server(tmp_path)
    seen: dict[str, Any] = {}

    def fake_run(func: Any) -> None:
        listener = server.approvals.listener
        seen["address"] = listener.address
        with socket.create_connection(listener.address, timeout=5) as sock:
            sock.sendall(f"GET / HTTP/1.0\r\nHost: 127.0.0.1:{listener.address[1]}\r\n\r\n".encode())
            seen["response"] = sock.recv(64)

    monkeypatch.setattr("anyio.run", fake_run)
    monkeypatch.setattr("signal.signal", lambda *args: None)
    server.start()
    assert seen["address"][1] == server.config.approval.port
    assert seen["response"].startswith(b"HTTP/1.0 401")
    with pytest.raises(OSError):
        socket.create_connection(seen["address"], timeout=1).close()


def test_close_logs_runtime_errors(tmp_path: Path) -> None:
    server = _create_server(tmp_path)
    runtime = server.approvals
    server.approvals = Mock(close=Mock(side_effect=RuntimeError("boom")))
    server.logger = Mock()
    server.close()
    runtime.close()
    assert "approval runtime" in server.logger.warning.call_args_list[0].args[0]


def test_runtime_accepts_injected_clock(tmp_path: Path) -> None:
    config = SimpleNamespace(
        approval=SimpleNamespace(sqlite_path=str(tmp_path / "a.sqlite3"), retention_days=30,
                                 password_hash=PASSWORD_HASH, max_failed_attempts=5, lockout_seconds=60,
                                 ttl_seconds=60, notify_url=None, notify_timeout_seconds=5.0),
        jobs=SimpleNamespace(sqlite_path="unused"),
    )
    runtime = ApprovalRuntime(SimpleNamespace(config=config), clock=lambda: 42.0)
    try:
        record = runtime.store.submit(target="t", tool_name="x", arguments={}, display_summary="x", ttl_seconds=60)
        assert record.created_at == 42.0
    finally:
        runtime.close()


# --- helpers -----------------------------------------------------------------------

def test_handler_paths_round_trip_and_reject_foreign_handlers() -> None:
    class Tools:
        def run(self) -> None: ...

    toolset = SimpleNamespace(vm_tools=Tools())
    path = approval_flow.handler_path(toolset, toolset.vm_tools.run)
    assert path == "vm_tools.run"
    assert approval_flow.resolve_handler(toolset, path).__name__ == "run"
    with pytest.raises(ValueError, match="cannot be queued"):
        approval_flow.handler_path(toolset, Tools().run)
    with pytest.raises(ValueError, match="cannot be queued"):
        approval_flow.handler_path(toolset, len)
    for bad in ("vm_tools", "vm_tools._private", "other.run"):
        with pytest.raises(ValueError, match="unknown handler"):
            approval_flow.resolve_handler(toolset, bad)


def test_summary_formatting_and_json_conversion() -> None:
    def handler(command: str, count: int = 2, approval_token: Any = None) -> None: ...

    summary = approval_flow.build_summary("execute_node_command", "lab", handler, ["ls\nrm -i x"], {})
    assert summary == "Tool: execute_node_command\nTarget: lab\ncommand: \n    ls\n    rm -i x\ncount: 2"

    class Model(BaseModel):
        value: int

    assert approval_flow._jsonable({"m": Model(value=1), "o": object}) == {"m": {"value": 1}, "o": str(object)}
    assert approval_flow.approvals_sqlite_path(SimpleNamespace(
        approval=SimpleNamespace(sqlite_path=None), jobs=SimpleNamespace(sqlite_path="/x/jobs.db"))) == \
        "/x/jobs.db.approvals"


def test_private_methods_cannot_be_queued() -> None:
    class Tools:
        def _hidden(self) -> None: ...

    toolset = SimpleNamespace(vm_tools=Tools())
    with pytest.raises(ValueError, match="cannot be queued"):
        approval_flow.handler_path(toolset, toolset.vm_tools._hidden)

@pytest.mark.asyncio
async def test_status_tools_hide_other_principals_on_same_target(server: ProxmoxMCPServer) -> None:
    record = server.approvals.store.submit(
        target="default", tool_name="delete_vm", arguments={"principal": "other-client"},
        display_summary="private request", ttl_seconds=60,
    )
    status = await _call(server, "get_approval_status", {"operation_id": record.operation_id})
    assert status.isError
    assert _payload(await _call(server, "list_pending_approvals", {})) == {"pending": []}


@pytest.mark.asyncio
async def test_container_key_management_waits_for_human_approval(tmp_path):
    server = _create_server(tmp_path, ssh={"user": "root", "allow_container_key_management": True})
    try:
        console = server.container_tools.console_manager
        console.execute_command = Mock(return_value={"success": True})
        args = {"node": "pve1", "vmid": "100", "public_keys": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDYEuTS//cAd7tqRTKws3bt4SKwkTEVcbrT/WEUaQYdu"}
        result = _payload(await _call(server, "update_container_ssh_keys", args))
        assert result["code"] == "OP_POLICY_APPROVAL_QUEUED"
        console.execute_command.assert_not_called()
        pending = server.approvals.store.get(result["data"]["operation_id"])
        with pytest.raises(ValueError, match="not been claimed"):
            server.approvals._recheck(pending)
        console.execute_command.assert_not_called()
        record = await asyncio.to_thread(_approve, server, result["data"]["operation_id"])
        assert record.state == EXECUTED, record.error
        assert console.execute_command.call_count == 2
    finally:
        server.close()
