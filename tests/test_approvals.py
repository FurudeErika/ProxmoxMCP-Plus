"""Approval queue core: config, policy decision, SQLite state machine and password gate."""

from __future__ import annotations

import json
import threading
from typing import Any

import pytest
from pydantic import ValidationError

from proxmox_mcp.config.models import ApprovalConfig, CommandPolicyConfig, Config
from proxmox_mcp.security.command_policy import OP_POLICY_APPROVAL_QUEUED, CommandPolicyGate
from proxmox_mcp.services import approvals
from proxmox_mcp.services.approvals import (
    ApprovalError,
    ApprovalPasswordError,
    ApprovalStore,
    PasswordGate,
    hash_password,
)

PASSWORD = "correct horse battery"
SALT = bytes(range(16))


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


def _submit(store: ApprovalStore, **overrides: Any) -> approvals.ApprovalRecord:
    values: dict[str, Any] = {
        "target": "lab",
        "tool_name": "delete_vm",
        "arguments": {"node": "pve1", "vmid": "998", "force": False},
        "display_summary": "Delete VM 998 on pve1",
        "ttl_seconds": 300,
    }
    values.update(overrides)
    return store.submit(**values)


def _base_config(**extra: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "proxmox": {"host": "pve.example"},
        "auth": {"user": "root@pam", "token_name": "t", "token_value": "v"},
    }
    data.update(extra)
    return data


# --- config and policy -------------------------------------------------------

def test_approval_config_is_disabled_by_default() -> None:
    config = ApprovalConfig()
    assert config.enabled is False
    assert config.ttl_seconds == 300


def test_approval_config_requires_a_wellformed_hash() -> None:
    with pytest.raises(ValidationError, match="password_hash"):
        ApprovalConfig(enabled=True)
    with pytest.raises(ValidationError, match="password_hash"):
        ApprovalConfig(enabled=True, password_hash="plain-text-password")


def test_approval_config_rejects_non_loopback_bind_unless_allowed() -> None:
    hashed = hash_password(PASSWORD, salt=SALT)
    with pytest.raises(ValidationError, match="loopback"):
        ApprovalConfig(enabled=True, password_hash=hashed, host="0.0.0.0")
    config = ApprovalConfig(enabled=True, password_hash=hashed, host="10.0.0.5", allow_non_loopback_bind=True)
    assert config.host == "10.0.0.5"


def test_approval_mode_cannot_be_combined_with_tokens() -> None:
    with pytest.raises(ValidationError, match="bypass"):
        CommandPolicyConfig(high_risk_mode="approval", high_risk_require_approval_token=True)


def test_approval_mode_requires_enabled_listener() -> None:
    with pytest.raises(ValidationError, match="approval.enabled"):
        Config(**_base_config(command_policy={"high_risk_mode": "approval"}))


def test_target_level_approval_mode_requires_enabled_listener() -> None:
    data = {
        "targets": {
            "lab": {
                "host": "pve.example",
                "auth": {"user": "root@pam", "token_name": "t", "token_value": "v"},
                "command_policy": {"high_risk_mode": "approval"},
            },
            "plain": {"host": "pve2.example", "auth": {"user": "root@pam", "token_name": "t", "token_value": "v"}},
        }
    }
    with pytest.raises(ValidationError, match="approval.enabled"):
        Config(**data)


def test_approval_port_must_differ_from_http_mcp_port() -> None:
    hashed = hash_password(PASSWORD, salt=SALT)
    with pytest.raises(ValidationError, match="mcp.port"):
        Config(**_base_config(
            mcp={"transport": "STREAMABLE", "host": "0.0.0.0", "port": 8812},
            approval={"enabled": True, "password_hash": hashed},
        ))
    stdio = Config(**_base_config(mcp={"port": 8812}, approval={"enabled": True, "password_hash": hashed}))
    assert stdio.approval.enabled is True
    http = Config(**_base_config(
        mcp={"transport": "SSE", "port": 8000},
        approval={"enabled": True, "password_hash": hashed},
        command_policy={"high_risk_mode": "approval"},
    ))
    assert http.command_policy.high_risk_mode == "approval"


def test_policy_queues_high_risk_operations_and_ignores_tokens() -> None:
    gate = CommandPolicyGate(CommandPolicyConfig(high_risk_mode="approval", high_risk_approval_token="tok"))
    decision = gate.evaluate_operation("delete_vm", approval_token="tok")
    assert decision.allowed is False
    assert decision.code == OP_POLICY_APPROVAL_QUEUED
    assert gate.evaluate_operation("start_vm").allowed is True


# --- arguments and records ---------------------------------------------------

def test_canonical_arguments_are_stable_and_reject_non_json() -> None:
    assert approvals.canonical_arguments({"b": 1, "a": "ü"}) == '{"a":"ü","b":1}'
    with pytest.raises(ValueError, match="cannot be queued"):
        approvals.canonical_arguments({"x": object()})
    with pytest.raises(ValueError, match="cannot be queued"):
        approvals.canonical_arguments({"x": float("nan")})


def test_submit_persists_pending_request(store: ApprovalStore, clock: Clock) -> None:
    record = _submit(store)
    loaded = store.get(record.operation_id)
    assert loaded == record
    assert loaded.state == approvals.PENDING
    assert loaded.arguments == {"node": "pve1", "vmid": "998", "force": False}
    assert loaded.digest_matches() is True
    assert loaded.nonce != loaded.operation_id
    assert store.get("missing") is None


def test_submit_redacts_the_display_summary(store: ApprovalStore) -> None:
    record = _submit(store, display_summary="Run with\npassword=hunter2hunter2\r\nthird line")
    assert "hunter2hunter2" not in record.display_summary
    assert record.display_summary.splitlines()[0] == "Run with"
    assert record.display_summary.splitlines()[2] == "third line"


def test_digest_detects_tampering(store: ApprovalStore) -> None:
    record = _submit(store)
    store._conn.execute(
        "UPDATE approval_requests SET canonical_args = ? WHERE operation_id = ?",
        (json.dumps({"node": "pve1", "vmid": "100"}), record.operation_id),
    )
    tampered = store.get(record.operation_id)
    assert tampered is not None and tampered.digest_matches() is False


def test_public_view_never_contains_nonce_digest_or_arguments(store: ApprovalStore, clock: Clock) -> None:
    record = _submit(store, display_summary="x" * 700)
    view = record.public_view(clock.now + 100)
    serialized = json.dumps(view)
    assert record.nonce not in serialized
    assert record.digest not in serialized
    assert "canonical_args" not in view
    assert view["summary"].endswith(" [...]") and len(view["summary"]) == 606
    assert view["expires_in_seconds"] == 200
    assert view["result"] is None and view["error"] is None and view["finished_at"] is None


def test_public_view_of_finished_request(store: ApprovalStore, clock: Clock) -> None:
    record = _submit(store)
    store.claim(record.operation_id, record.nonce, approve=True)
    store.finish(record.operation_id, succeeded=False, result={"token": "abc", "job_id": "j1"}, error="boom")
    view = store.get(record.operation_id).public_view(clock.now)
    assert view["state"] == approvals.FAILED
    assert view["expires_in_seconds"] == 0
    assert view["result"]["job_id"] == "j1"
    assert view["error"] == "boom"
    assert view["finished_at"] is not None


# --- state machine -----------------------------------------------------------

def test_approve_claims_into_executing_then_executed(store: ApprovalStore, clock: Clock) -> None:
    record = _submit(store)
    clock.now += 10
    claimed = store.claim(record.operation_id, record.nonce, approve=True)
    assert claimed.state == approvals.EXECUTING
    assert claimed.decided_at == clock.now
    store.finish(record.operation_id, succeeded=True, result=[{"type": "text", "text": "ok"}])
    final = store.get(record.operation_id)
    assert final.state == approvals.EXECUTED
    assert json.loads(final.result_json) == [{"type": "text", "text": "ok"}]


def test_finish_only_applies_to_executing_requests(store: ApprovalStore) -> None:
    record = _submit(store)
    store.finish(record.operation_id, succeeded=True)
    assert store.get(record.operation_id).state == approvals.PENDING


def test_deny_is_final(store: ApprovalStore) -> None:
    record = _submit(store)
    assert store.claim(record.operation_id, record.nonce, approve=False).state == approvals.DENIED
    with pytest.raises(ApprovalError, match="already decided: denied"):
        store.claim(record.operation_id, record.nonce, approve=True)


def test_claim_is_single_use(store: ApprovalStore) -> None:
    record = _submit(store)
    store.claim(record.operation_id, record.nonce, approve=True)
    with pytest.raises(ApprovalError, match="already decided: executing"):
        store.claim(record.operation_id, record.nonce, approve=True)


def test_concurrent_approvals_execute_once(store: ApprovalStore) -> None:
    record = _submit(store)
    outcomes: list[str] = []

    def approve() -> None:
        try:
            store.claim(record.operation_id, record.nonce, approve=True)
            outcomes.append("claimed")
        except ApprovalError:
            outcomes.append("rejected")

    threads = [threading.Thread(target=approve) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert outcomes.count("claimed") == 1


def test_second_process_sees_the_claim(tmp_path: Any, clock: Clock) -> None:
    path = str(tmp_path / "shared.sqlite3")
    first, second = ApprovalStore(path, clock=clock), ApprovalStore(path, clock=clock)
    try:
        record = _submit(first)
        second.claim(record.operation_id, record.nonce, approve=True)
        with pytest.raises(ApprovalError, match="already decided"):
            first.claim(record.operation_id, record.nonce, approve=True)
    finally:
        first.close()
        second.close()


def test_unknown_id_and_wrong_nonce_look_the_same(store: ApprovalStore) -> None:
    record = _submit(store)
    with pytest.raises(ApprovalError) as unknown:
        store.claim("missing", record.nonce, approve=True)
    with pytest.raises(ApprovalError) as wrong:
        store.claim(record.operation_id, "wrong", approve=True)
    assert str(unknown.value) == str(wrong.value)
    assert store.get(record.operation_id).state == approvals.PENDING


def test_expired_request_cannot_be_approved(store: ApprovalStore, clock: Clock) -> None:
    record = _submit(store, ttl_seconds=60)
    clock.now += 60
    with pytest.raises(ApprovalError, match="already decided: expired"):
        store.claim(record.operation_id, record.nonce, approve=True)
    assert store.get(record.operation_id).decided_at == record.expires_at


def test_list_requests_filters_and_orders(store: ApprovalStore, clock: Clock) -> None:
    first = _submit(store)
    clock.now += 1
    second = _submit(store, tool_name="rollback_snapshot")
    store.claim(first.operation_id, first.nonce, approve=False)
    assert [r.operation_id for r in store.list_requests()] == [second.operation_id, first.operation_id]
    assert [r.operation_id for r in store.list_requests(states={approvals.PENDING})] == [second.operation_id]
    assert len(store.list_requests(limit=0)) == 1


def test_recover_interrupted_marks_unknown_and_never_reruns(store: ApprovalStore) -> None:
    running = _submit(store)
    waiting = _submit(store)
    store.claim(running.operation_id, running.nonce, approve=True)
    assert store.recover_interrupted() == 1
    recovered = store.get(running.operation_id)
    assert recovered.state == approvals.UNKNOWN
    assert "verify" in recovered.error
    assert store.get(waiting.operation_id).state == approvals.PENDING


def test_prune_removes_only_old_final_requests(store: ApprovalStore, clock: Clock) -> None:
    old_final = _submit(store)
    store.claim(old_final.operation_id, old_final.nonce, approve=False)
    old_pending = _submit(store, ttl_seconds=3600)
    clock.now += 2 * 86400
    fresh = _submit(store)
    store.claim(fresh.operation_id, fresh.nonce, approve=False)
    assert store.prune(retention_days=1) == 2  # old_final and the now-expired old_pending
    assert store.get(old_final.operation_id) is None
    assert store.get(old_pending.operation_id) is None
    assert store.get(fresh.operation_id) is not None


def test_store_closes_connection_when_initialisation_fails(tmp_path: Any) -> None:
    broken = tmp_path / "not-a-db.sqlite3"
    broken.write_bytes(b"this is not sqlite" * 100)
    with pytest.raises(Exception):
        ApprovalStore(str(broken))


# --- password ----------------------------------------------------------------

def test_hash_password_rejects_short_passwords() -> None:
    with pytest.raises(ValueError, match="at least"):
        hash_password("short")
    assert hash_password(PASSWORD).startswith("scrypt:16384:8:1:")


@pytest.mark.parametrize("stored", ["", "bcrypt:1:2:3:aa:bb", "scrypt:x:8:1:00:00", "scrypt:16384:8:1:zz:00"])
def test_password_gate_rejects_malformed_hashes(stored: str) -> None:
    with pytest.raises(ValueError, match="malformed"):
        PasswordGate(stored, max_failures=5, lockout_seconds=300)


def test_password_gate_accepts_right_password_and_resets_failures(clock: Clock) -> None:
    gate = PasswordGate(hash_password(PASSWORD, salt=SALT), max_failures=2, lockout_seconds=300, clock=clock)
    with pytest.raises(ApprovalPasswordError, match="Wrong"):
        gate.check("wrong password!")
    gate.check(PASSWORD)
    with pytest.raises(ApprovalPasswordError, match="Wrong"):
        gate.check("wrong password!")
    gate.check(PASSWORD)  # the earlier failure was reset, so no lockout yet


def test_password_gate_locks_out_and_recovers(clock: Clock) -> None:
    gate = PasswordGate(hash_password(PASSWORD, salt=SALT), max_failures=2, lockout_seconds=300, clock=clock)
    for _ in range(2):
        with pytest.raises(ApprovalPasswordError, match="Wrong"):
            gate.check("wrong password!")
    with pytest.raises(ApprovalPasswordError, match="Too many"):
        gate.check(PASSWORD)
    clock.now += 300
    gate.check(PASSWORD)


def test_hash_cli(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    from proxmox_mcp import approval_hash

    answers = iter([PASSWORD, PASSWORD])
    monkeypatch.setattr("getpass.getpass", lambda prompt: next(answers))
    approval_hash.main()
    printed = capsys.readouterr().out.strip()
    assert ApprovalConfig(enabled=True, password_hash=printed).password_hash == printed

    for first, second, message in ((PASSWORD, "other password", "do not match"), ("short", "short", "at least")):
        answers = iter([first, second])
        with pytest.raises(SystemExit, match=message):
            approval_hash.main()


def test_claim_rechecks_expiry_inside_transaction(store: ApprovalStore, clock: Clock, monkeypatch: pytest.MonkeyPatch) -> None:
    record = store.submit(target="lab", tool_name="delete_vm", arguments={}, display_summary="Test", ttl_seconds=30)
    expire_due = store._expire_due

    def expire_then_advance() -> None:
        expire_due()
        clock.now = record.expires_at

    monkeypatch.setattr(store, "_expire_due", expire_then_advance)
    with pytest.raises(ApprovalError):
        store.claim(record.operation_id, record.nonce, approve=True)
