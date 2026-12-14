"""OpenAPI proxy: job retries join the approval queue; the proxy never executes them."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import Mock, patch

import pytest
from fastapi.testclient import TestClient

from proxmox_mcp import openapi_proxy
from proxmox_mcp.config.models import CommandPolicyConfig, Config
from proxmox_mcp.openapi_proxy import create_app
from proxmox_mcp.security.command_policy import CommandPolicyGate
from proxmox_mcp.services.approvals import PENDING, ApprovalStore, hash_password


class _JobStore:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def get_job(self, job_id: str) -> dict[str, Any]:
        return {"job_id": job_id, "tool_name": "delete_vm", "summary": "Delete VM 998"}

    def retry_job(self, job_id: str) -> dict[str, Any]:
        self.calls.append("retry")
        return {"job_id": job_id}

    def reconcile_job(self, job_id: str, **kwargs: Any) -> dict[str, Any]:
        self.calls.append("reconcile")
        return {"job_id": job_id}


def _app(store: Any, approval_store: Any, api_key: str | None = None) -> tuple[TestClient, _JobStore]:
    jobs = _JobStore()
    app = create_app(
        server_command=["python", "-c", "print('ok')"],
        api_key=api_key,
        strict_auth=api_key is not None,
        cors_allow_origins=["*"],
        job_stores={"lab": jobs},
        command_policies={"lab": CommandPolicyGate(CommandPolicyConfig(high_risk_mode="approval"))},
        approval_store=approval_store,
        approval_ttl_seconds=120,
    )
    return TestClient(app), jobs


@pytest.fixture()
def approvals(tmp_path: Path) -> Any:
    store = ApprovalStore(str(tmp_path / "approvals.sqlite3"))
    yield store
    store.close()


def test_retry_and_reconcile_are_queued_not_executed(approvals: ApprovalStore) -> None:
    client, jobs = _app(None, approvals, api_key="secret")
    headers = {"Authorization": "Bearer secret", "X-Approval-Token": "tok"}
    retry = client.post("/jobs/job-1/retry", headers=headers)
    reconcile = client.post("/jobs/job-1/reconcile", json={"upid": "UPID:x"}, headers=headers)
    assert retry.status_code == reconcile.status_code == 202
    assert jobs.calls == []
    first = approvals.get(retry.json()["operation_id"])
    second = approvals.get(reconcile.json()["operation_id"])
    assert retry.json()["status"] == "approval_required" and retry.json()["state"] == PENDING
    assert first.nonce not in retry.text and first.digest not in retry.text
    assert first.arguments == {"handler": "jobs_tools.retry_job", "args": [], "kwargs": {"job_id": "job-1"},
                               "principal": "_api_key"}
    assert first.display_summary == (
        "Tool: retry_job\nTarget: lab\nOriginal operation: delete_vm\nOriginal summary: Delete VM 998\njob_id: job-1"
    )
    assert second.arguments["kwargs"] == {"job_id": "job-1", "upid": "UPID:x", "confirmed_not_submitted": False}
    assert first.expires_at - first.created_at == 120


def test_anonymous_principal_is_recorded(approvals: ApprovalStore) -> None:
    client, _ = _app(None, approvals)
    response = client.post("/jobs/job-1/retry")
    assert approvals.get(response.json()["operation_id"]).arguments["principal"] == "_anonymous"


def test_approval_mode_without_store_refuses(approvals: ApprovalStore) -> None:
    client, jobs = _app(None, None)
    assert client.post("/jobs/job-1/retry").status_code == 403
    assert jobs.calls == []


def _config(tmp_path: Path, port: int) -> Config:
    return Config.model_validate({
        "proxmox": {"host": "pve.example"},
        "auth": {"user": "u", "token_name": "t", "token_value": "v"},
        "jobs": {"sqlite_path": str(tmp_path / "jobs.sqlite3")},
        "command_policy": {"high_risk_mode": "approval"},
        "approval": {"enabled": True, "port": port, "password_hash": hash_password("correct horse battery")},
    })


@pytest.fixture()
def proxy_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("PROXMOX_API_KEY", "PROXMOX_STRICT_AUTH", "PROXMOX_ALLOW_NO_AUTH", "MCP_TOOL_ALLOWLIST",
                "MCP_TOOL_DENYLIST", "MCPO_CORS_ALLOW_ORIGINS", "PROXMOX_RATE_LIMIT_RPM"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("PROXMOX_MCP_CONFIG", "config.json")


def test_main_shares_the_approval_store_and_closes_it(proxy_env: None, tmp_path: Path,
                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.argv", ["openapi_proxy", "--api-key", "k", "--port", "8811", "--", "echo"])
    captured: dict[str, Any] = {}
    with patch("proxmox_mcp.config.loader.load_config", return_value=_config(tmp_path, 8812)), \
            patch("proxmox_mcp.core.proxmox.ProxmoxManager"), patch("proxmox_mcp.services.JobStore"), \
            patch("proxmox_mcp.openapi_proxy.create_app", side_effect=lambda **kw: captured.update(kw)), \
            patch("proxmox_mcp.openapi_proxy.uvicorn.run"):
        openapi_proxy.main()
    store = captured["approval_store"]
    assert store.sqlite_path == str(tmp_path / "jobs.sqlite3.approvals")
    assert captured["approval_ttl_seconds"] == 300
    with pytest.raises(Exception):
        store.list_requests()  # closed on shutdown


def test_main_refuses_port_shared_with_approval_listener(proxy_env: None, tmp_path: Path,
                                                         monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.argv", ["openapi_proxy", "--api-key", "k", "--port", "8812", "--", "echo"])
    manager = Mock()
    with patch("proxmox_mcp.config.loader.load_config", return_value=_config(tmp_path, 8812)), \
            patch("proxmox_mcp.core.proxmox.ProxmoxManager", return_value=manager), \
            patch("proxmox_mcp.services.JobStore"), patch("proxmox_mcp.openapi_proxy.uvicorn.run") as run:
        with pytest.raises(SystemExit) as exc:
            openapi_proxy.main()
    assert exc.value.code == 2
    run.assert_not_called()
    manager.close.assert_called_once()
