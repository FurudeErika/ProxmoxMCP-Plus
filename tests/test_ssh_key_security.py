"""Credential modification is opt-in, validated and explicitly approved."""
from unittest.mock import Mock
import json

import pytest

from proxmox_mcp.config.models import CommandPolicyConfig, SSHConfig
from proxmox_mcp.security.command_policy import CommandPolicyGate, OP_POLICY_APPROVAL_QUEUED
from proxmox_mcp.security.ssh_keys import validate_container_ssh_keys
from proxmox_mcp.tools.containers import ContainerTools

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDYEuTS//cAd7tqRTKws3bt4SKwkTEVcbrT/WEUaQYdu"
OPERATION = "update_container_ssh_keys"


@pytest.mark.parametrize("mode", ["disabled", "audit_only", "enforce"])
@pytest.mark.parametrize("operations", [[], [OPERATION]])
def test_key_policy_fails_closed_without_enforced_approval(mode, operations):
    gate = CommandPolicyGate(CommandPolicyConfig(high_risk_mode=mode, high_risk_operations=operations))
    assert not gate.evaluate_operation(OPERATION).allowed


def test_key_policy_cannot_be_removed_from_high_risk_operations():
    gate = CommandPolicyGate(CommandPolicyConfig(high_risk_operations=[], high_risk_mode="enforce",
        high_risk_require_approval_token=True, high_risk_approval_token="test-approval"))
    assert not gate.evaluate_operation(OPERATION).allowed
    assert not gate.evaluate_operation(OPERATION, approval_token="incorrect").allowed
    assert gate.evaluate_operation(OPERATION, approval_token="test-approval").allowed
    queue = CommandPolicyGate(CommandPolicyConfig(high_risk_operations=[], high_risk_mode="approval"))
    assert queue.evaluate_operation(OPERATION).code == OP_POLICY_APPROVAL_QUEUED


@pytest.mark.parametrize("text", ["", "ssh-ed25519 AAAA", "no-pty " + KEY, KEY + "\x00",
                                  "ssh-rsa " + KEY.split()[1], KEY + "\ninvalid"])
def test_reject_malformed_keys_and_options(text):
    with pytest.raises(ValueError):
        validate_container_ssh_keys(text, "append", False)


def test_valid_keys_and_explicit_replace():
    assert validate_container_ssh_keys(KEY + " comment", "append", False) == [KEY]
    with pytest.raises(ValueError):
        validate_container_ssh_keys(KEY, "replace", False)
    assert validate_container_ssh_keys(KEY, "replace", True) == [KEY]


def _tool(enabled, **policy):
    instance = ContainerTools(Mock(), SSHConfig(allow_container_key_management=enabled),
        command_policy=CommandPolicyGate(CommandPolicyConfig(**policy)))
    instance.console_manager.execute_command = Mock(return_value={"success": True})
    return instance


@pytest.mark.parametrize("enabled, policy", [(False, {"high_risk_mode": "enforce",
    "high_risk_require_approval_token": True, "high_risk_approval_token": "test-approval"}),
    (True, {}), (True, {"high_risk_mode": "approval"})])
def test_handler_blocks_unapproved_or_disabled_calls(enabled, policy):
    instance = _tool(enabled, **policy)
    with pytest.raises((ValueError, RuntimeError, PermissionError)):
        instance.update_container_ssh_keys("pve", "101", KEY, approval_token="test-approval")
    instance.console_manager.execute_command.assert_not_called()


def test_handler_validates_before_io_and_enforces_token():
    instance = _tool(True, high_risk_mode="enforce", high_risk_require_approval_token=True,
        high_risk_approval_token="test-approval")
    with pytest.raises((ValueError, RuntimeError, PermissionError)):
        instance.update_container_ssh_keys("pve", "101", KEY)
    with pytest.raises(ValueError):
        instance.update_container_ssh_keys("pve", "101", KEY, mode="replace", approval_token="test-approval")
    with pytest.raises(ValueError):
        instance.update_container_ssh_keys("pve", "101", "invalid", approval_token="test-approval")
    instance.console_manager.execute_command.assert_not_called()
    result = instance.update_container_ssh_keys("pve", "101", KEY, approval_token="test-approval")
    assert json.loads(result[0].text)["success"]
    assert instance.console_manager.execute_command.call_count == 2


def test_all_allowlist_routes_use_complete_match():
    gate = CommandPolicyGate(CommandPolicyConfig(mode="allowlist", allow_patterns=["^date"]))
    assert gate.evaluate("date").allowed
    assert not gate.evaluate("date extra").allowed
    assert not gate.evaluate("date extra", full_match_allow_patterns=False).allowed


@pytest.mark.asyncio
@pytest.mark.parametrize("selected", ["disabled", "readonly", "allowed"])
async def test_actual_dispatcher_checks_selected_target(tmp_path, selected):
    from unittest.mock import patch
    from mcp.server.fastmcp.exceptions import ToolError
    from proxmox_mcp.server import ProxmoxMCPServer

    policy = {"high_risk_mode": "enforce", "high_risk_require_approval_token": True,
              "high_risk_approval_token": "test-approval", "high_risk_operations": []}
    common = {"host": "proxmox.example", "auth": {"user": "user", "token_name": "token",
              "token_value": "test-value"}, "command_policy": policy}
    targets = {
        "disabled": {**common, "ssh": {"user": "test-user"}},
        "readonly": {**common, "ssh": {"user": "test-user", "allow_container_key_management": True}, "readonly": True},
        "allowed": {**common, "ssh": {"user": "test-user", "allow_container_key_management": True}},
    }
    config = {"targets": targets, "mcp": {"transport": "STDIO"},
              "jobs": {"sqlite_path": str(tmp_path / "jobs.sqlite3")}}
    path = tmp_path / "config.json"
    path.write_text(json.dumps(config))
    with patch("proxmox_mcp.core.proxmox.ProxmoxAPI"):
        server = ProxmoxMCPServer(str(path))
    try:
        manager = server.target_toolsets[selected].container_tools.console_manager
        with patch.object(manager, "execute_command", return_value={"success": True}) as execute:
            arguments = {"target": selected, "node": "pve", "vmid": "101", "public_keys": KEY,
                         "approval_token": "test-approval"}
            if selected == "allowed":
                result = await server.mcp.call_tool(OPERATION, arguments)
                assert json.loads(result[0].text)["success"]
                assert execute.call_count == 2
            else:
                with pytest.raises(ToolError):
                    await server.mcp.call_tool(OPERATION, arguments)
                execute.assert_not_called()
    finally:
        server.close()


def test_key_validation_limits_and_normalization():
    assert validate_container_ssh_keys("\n " + KEY + "\r\n\t\n", "append", False) == [KEY]
    with pytest.raises(ValueError, match="mode"):
        validate_container_ssh_keys(KEY, "unknown", False)
    with pytest.raises(ValueError, match="65536"):
        validate_container_ssh_keys("x" * 65537, "append", False)
    with pytest.raises(ValueError, match="Invalid"):
        validate_container_ssh_keys(KEY + "AAAA", "append", False)


def test_handler_requires_configured_policy():
    instance = _tool(True)
    instance.command_policy = None
    with pytest.raises(RuntimeError, match="configured policy"):
        instance.update_container_ssh_keys("pve", "101", KEY)
    instance.console_manager.execute_command.assert_not_called()
