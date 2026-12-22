"""HTML approval listener: routing, headers, decisions and fail-safe behaviour."""

from __future__ import annotations

import base64
import hashlib
import http.client
import re
from typing import Any, Optional
from urllib.parse import urlencode

import pytest

from proxmox_mcp.services import approval_listener as listener_module
from proxmox_mcp.services.approval_listener import ApprovalListener, render_page
from proxmox_mcp.services.approvals import (
    DENIED,
    EXECUTED,
    EXECUTING,
    FAILED,
    PENDING,
    ApprovalRecord,
    ApprovalStore,
    PasswordGate,
    hash_password,
)

PASSWORD = "correct horse battery"


def operator_auth(password: str = PASSWORD) -> str:
    return "Basic " + base64.b64encode(f"operator:{password}".encode()).decode()


class Harness:
    def __init__(self, tmp_path: Any, host: str = "127.0.0.1", *, with_batch_executor: bool = True) -> None:
        self.store = ApprovalStore(str(tmp_path / "approvals.sqlite3"))
        self.gate = PasswordGate(hash_password(PASSWORD, salt=bytes(16)), max_failures=3, lockout_seconds=300)
        self.executed: list[ApprovalRecord] = []
        self.batch_runs: list[str] = []
        self.fail_with: Optional[Exception] = None
        self.listener = ApprovalListener(host=host, port=0, store=self.store, gate=self.gate, execute=self.execute,
                                         execute_batch=self.execute_batch if with_batch_executor else None)
        self.listener.start()
        self.port = self.listener.address[1]

    def execute(self, record: ApprovalRecord) -> None:
        self.executed.append(record)
        if self.fail_with is not None:
            raise self.fail_with
        self.store.finish(record.operation_id, succeeded=True, result={"job_id": "job-1"})

    def execute_batch(self, batch_id: str, nonce: str) -> Any:
        batch = self.store.claim_batch(batch_id, nonce, approve=True)
        self.batch_runs.append(batch_id)
        return batch

    def submit(self, tool: str = "delete_vm", summary: str = "Delete VM 998\nforce: false") -> ApprovalRecord:
        return self.store.submit(target="lab", tool_name=tool, arguments={"vmid": "998"},
                                 display_summary=summary, ttl_seconds=300)

    def request(self, method: str, path: str, body: Optional[dict[str, str]] = None,
                headers: Optional[dict[str, str]] = None) -> http.client.HTTPResponse:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        payload = urlencode(body).encode() if body is not None else None
        sent = {"Host": f"127.0.0.1:{self.port}", "Content-Type": "application/x-www-form-urlencoded"}
        sent["Authorization"] = operator_auth()
        sent.update(headers or {})
        connection.request(method, path, body=payload, headers=sent)
        response = connection.getresponse()
        response.text = response.read().decode()  # type: ignore[attr-defined]
        connection.close()
        return response

    def decide(self, record: ApprovalRecord, decision: str, password: str = PASSWORD) -> http.client.HTTPResponse:
        return self.request("POST", "/decide", {
            "operation_id": record.operation_id, "nonce": record.nonce, "decision": decision,
        }, headers={"Authorization": operator_auth(password) if password else ""})

    def close(self) -> None:
        self.listener.close()
        self.store.close()


@pytest.fixture()
def harness(tmp_path: Any) -> Any:
    instance = Harness(tmp_path)
    yield instance
    instance.close()


def test_empty_overview_and_security_headers(harness: Harness) -> None:
    response = harness.request("GET", "/")
    assert response.status == 200
    assert "Nothing is waiting for approval." in response.text  # type: ignore[attr-defined]
    assert "Recent decisions" not in response.text  # type: ignore[attr-defined]
    csp = response.getheader("Content-Security-Policy")
    assert "default-src 'none'" in csp and "frame-ancestors 'none'" in csp and "script-src" not in csp
    style = re.search(r"<style>(.*)</style>", response.text, re.S).group(1)  # type: ignore[attr-defined]
    expected = base64.b64encode(hashlib.sha256(style.encode()).digest()).decode()
    assert f"style-src 'sha256-{expected}'" in csp
    assert response.getheader("Cache-Control") == "no-store"
    assert response.getheader("X-Frame-Options") == "DENY"


def test_pending_card_shows_escaped_summary_and_form(harness: Harness) -> None:
    record = harness.submit(summary="<script>alert(1)</script>\nline two")
    text = harness.request("GET", "/").text  # type: ignore[attr-defined]
    assert "&lt;script&gt;" in text and "<script>alert" not in text
    assert "line two" in text
    assert record.nonce in text  # the nonce lives only in this form
    assert 'value="approve"' in text and 'value="deny"' in text


def test_approve_runs_once_and_shows_outcome(harness: Harness) -> None:
    record = harness.submit()
    response = harness.decide(record, "approve")
    assert response.status == 303
    assert response.getheader("Location") == f"/?op={record.operation_id}"
    assert [r.state for r in harness.executed] == [EXECUTING]
    assert harness.store.get(record.operation_id).state == EXECUTED
    page = harness.request("GET", response.getheader("Location")).text  # type: ignore[attr-defined]
    assert "Approved and executed: delete_vm." in page
    assert "Recent decisions" in page
    replay = harness.decide(record, "approve")
    assert replay.status == 400 and "already decided" in replay.text  # type: ignore[attr-defined]
    assert len(harness.executed) == 1


def test_wrong_password_keeps_request_pending(harness: Harness) -> None:
    record = harness.submit()
    response = harness.decide(record, "approve", password="not the password")
    assert response.status == 401
    assert "Wrong approval password" in response.text  # type: ignore[attr-defined]
    assert harness.store.get(record.operation_id).state == PENDING
    assert harness.executed == []


def test_deny_requires_operator_authentication(harness: Harness) -> None:
    record = harness.submit()
    assert harness.decide(record, "deny", password="").status == 401
    assert harness.store.get(record.operation_id).state == PENDING
    response = harness.decide(record, "deny")
    assert response.status == 303
    assert harness.store.get(record.operation_id).state == DENIED
    page = harness.request("GET", f"/?op={record.operation_id}").text  # type: ignore[attr-defined]
    assert "Denied: delete_vm. Nothing was run." in page
    assert harness.executed == []


def test_executor_exception_marks_request_failed(harness: Harness) -> None:
    harness.fail_with = RuntimeError("proxmox unreachable")
    record = harness.submit()
    assert harness.decide(record, "approve").status == 303
    final = harness.store.get(record.operation_id)
    assert final.state == FAILED and final.error == "RuntimeError: proxmox unreachable"
    page = harness.request("GET", f"/?op={record.operation_id}").text  # type: ignore[attr-defined]
    assert "delete_vm ended as failed: RuntimeError: proxmox unreachable" in page


def test_outcome_for_request_without_error(harness: Harness) -> None:
    record = harness.submit()
    harness.store.claim(record.operation_id, record.nonce, approve=True)  # left executing
    page = harness.request("GET", f"/?op={record.operation_id}").text  # type: ignore[attr-defined]
    assert "delete_vm ended as executing: see recent decisions" in page
    assert '<span class="state muted">executing</span>' in page


def test_unknown_operation_in_query_shows_plain_overview(harness: Harness) -> None:
    record = harness.submit()
    for path in ("/?op=missing", f"/?op={record.operation_id}"):
        response = harness.request("GET", path)
        assert response.status == 200 and 'role="status"' not in response.text  # type: ignore[attr-defined]


def test_invalid_form_and_unknown_decision(harness: Harness) -> None:
    record = harness.submit()
    wrong_nonce = harness.request("POST", "/decide", {
        "operation_id": record.operation_id, "nonce": "forged", "decision": "deny",
    })
    assert wrong_nonce.status == 400
    assert "Unknown request or invalid approval form" in wrong_nonce.text  # type: ignore[attr-defined]
    unknown = harness.decide(record, "maybe")
    assert unknown.status == 400 and "Unknown decision" in unknown.text  # type: ignore[attr-defined]
    assert harness.store.get(record.operation_id).state == PENDING


@pytest.mark.parametrize("length", ["not-a-number", "-1", str(listener_module.MAX_FORM_BYTES + 1)])
def test_oversized_or_malformed_bodies_are_rejected(harness: Harness, length: str) -> None:
    response = harness.request("POST", "/decide", {"decision": "deny"}, headers={"Content-Length": length})
    assert response.status == 413


def test_unknown_paths_return_404(harness: Harness) -> None:
    assert harness.request("GET", "/other").status == 404
    assert harness.request("POST", "/other", {}).status == 404


@pytest.mark.parametrize("method", ["GET", "POST"])
def test_foreign_host_header_is_refused(harness: Harness, method: str) -> None:
    record = harness.submit()
    response = harness.request(method, "/decide" if method == "POST" else "/", {
        "operation_id": record.operation_id, "nonce": record.nonce, "decision": "deny",
    }, headers={"Host": "attacker.example"})
    assert response.status == 421
    assert record.nonce not in response.text  # type: ignore[attr-defined]
    assert harness.store.get(record.operation_id).state == PENDING


def test_localhost_alias_is_accepted(harness: Harness) -> None:
    response = harness.request("GET", "/", headers={"Host": f"localhost:{harness.port}"})
    assert response.status == 200


def test_non_loopback_listener_only_accepts_its_own_host(tmp_path: Any) -> None:
    instance = Harness(tmp_path, host="0.0.0.0")
    try:
        assert instance.request("GET", "/").status == 421
        assert instance.request("GET", "/", headers={"Host": f"0.0.0.0:{instance.port}"}).status == 200
    finally:
        instance.close()


def test_render_page_lists_recent_without_pending(tmp_path: Any) -> None:
    store = ApprovalStore(str(tmp_path / "a.sqlite3"))
    try:
        record = store.submit(target="lab", tool_name="delete_iso", arguments={}, display_summary="x",
                              ttl_seconds=300)
        store.claim(record.operation_id, record.nonce, approve=False)
        page, style_hash = render_page(store, notice="hi", tone="ok", now=record.created_at)
        assert '<p class="notice ok" role="status">hi</p>' in page
        assert '<span class="state muted">denied</span>' in page
        assert style_hash.startswith("sha256-")
    finally:
        store.close()


def test_when_handles_missing_timestamps() -> None:
    assert listener_module._when(None) == ""
    assert listener_module._when(0) == "1970-01-01 00:00:00 UTC"


def test_german_page_and_messages(tmp_path: Any) -> None:
    store = ApprovalStore(str(tmp_path / "de.sqlite3"))
    gate = PasswordGate(hash_password(PASSWORD, salt=bytes(16)), max_failures=3, lockout_seconds=300)
    listener = ApprovalListener(host="127.0.0.1", port=0, store=store, gate=gate, execute=lambda record: None,
                                language="de")
    listener.start()
    try:
        port = listener.address[1]
        record = store.submit(target="lab", tool_name="delete_vm", arguments={}, display_summary="x",
                              ttl_seconds=300)
        denied = store.submit(target="lab", tool_name="delete_iso", arguments={}, display_summary="x",
                              ttl_seconds=300)
        store.claim(denied.operation_id, denied.nonce, approve=False)
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        connection.request("POST", "/decide", body=urlencode({
            "operation_id": record.operation_id, "nonce": record.nonce, "decision": "approve", "password": "falsch",
        }), headers={"Host": f"127.0.0.1:{port}", "Content-Type": "application/x-www-form-urlencoded",
                    "Authorization": operator_auth("falsch")})
        page = connection.getresponse().read().decode()
        connection.close()
        assert "Falsches Freigabe-Passwort" in page
        page, _ = render_page(store, language="de")
        assert '<html lang="de">' in page
        assert "Freigeben und ausführen" in page and "Ablehnen" in page and "Ziel lab" in page
        assert '<span class="state muted">abgelehnt</span>' in page
        store.claim(record.operation_id, record.nonce, approve=False)
        page, _ = render_page(store, language="de")
        assert "Nichts wartet auf Freigabe." in page and "Letzte Entscheidungen" in page
    finally:
        listener.close()
        store.close()


def test_german_state_names_in_messages() -> None:
    assert listener_module._text("de", "decided", state="expired") == \
        "Über diese Anfrage ist schon entschieden: abgelaufen"
    assert listener_module._text("en", "decided", state="expired") == "This request was already decided: expired"


def test_overview_requires_operator_authentication(harness: Harness) -> None:
    record = harness.submit()
    response = harness.request("GET", "/", headers={"Authorization": ""})
    assert response.status == 401
    assert record.nonce not in response.text


@pytest.mark.parametrize("header", ["Basic !!!", "Basic " + base64.b64encode(b"operator").decode(), "Basic " + base64.b64encode(b"other:password").decode()])
def test_overview_rejects_invalid_operator_credentials(harness: Harness, header: str) -> None:
    response = harness.request("GET", "/", headers={"Authorization": header})
    assert response.status == 401
    assert response.getheader("WWW-Authenticate").startswith("Basic ")


def _batch(harness: Harness, count: int = 3) -> Any:
    batch = harness.store.create_batch(display_summary="3 operations on 'lab'", ttl_seconds=300)
    for index in range(count):
        harness.store.submit(target="lab", tool_name="delete_vm", arguments={"vmid": str(900 + index)},
                             display_summary=f"Delete VM {900 + index} on pve1", ttl_seconds=300,
                             batch_id=batch.batch_id, seq=index)
    return harness.store.seal_batch(batch.batch_id)


def test_batch_card_replaces_the_individual_member_forms(harness: Harness) -> None:
    batch = _batch(harness)
    single = harness.submit()
    body = harness.request("GET", "/").text
    assert body.count('action="/decide"') == 2
    assert f'name="batch_id" value="{batch.batch_id}"' in body
    assert f'value="{batch.nonce}"' in body
    assert "3 operations, in this order" in body
    assert "Approve all 3" in body
    assert f'name="operation_id" value="{single.operation_id}"' in body
    for member in harness.store.members(batch.batch_id):
        assert f'name="operation_id" value="{member.operation_id}"' not in body


def test_approving_a_batch_defers_execution_and_redirects(harness: Harness) -> None:
    batch = _batch(harness)
    response = harness.request("POST", "/decide", {
        "batch_id": batch.batch_id, "nonce": batch.nonce, "decision": "approve",
    })
    assert response.status == 303
    assert response.getheader("Location") == f"/?batch={batch.batch_id}"
    assert harness.batch_runs == [batch.batch_id]
    assert harness.executed == []
    assert harness.store.get_batch(batch.batch_id).state == EXECUTING
    assert [member.state for member in harness.store.members(batch.batch_id)] == [PENDING] * 3


def test_denying_a_batch_denies_every_member(harness: Harness) -> None:
    batch = _batch(harness)
    response = harness.request("POST", "/decide", {
        "batch_id": batch.batch_id, "nonce": batch.nonce, "decision": "deny",
    })
    assert response.status == 303
    assert harness.batch_runs == []
    assert harness.executed == []
    assert [member.state for member in harness.store.members(batch.batch_id)] == [DENIED] * 3


def test_batch_decision_without_an_executor_is_refused(tmp_path: Any) -> None:
    harness = Harness(tmp_path, with_batch_executor=False)
    try:
        batch = _batch(harness)
        response = harness.request("POST", "/decide", {
            "batch_id": batch.batch_id, "nonce": batch.nonce, "decision": "approve",
        })
        assert response.status == 400
        assert "Batch approval is not enabled" in response.text
        assert harness.store.get_batch(batch.batch_id).state == PENDING
    finally:
        harness.close()


def test_executing_batch_shows_progress_without_a_form(harness: Harness) -> None:
    batch = _batch(harness)
    harness.store.claim_batch(batch.batch_id, batch.nonce, approve=True)
    body = harness.request("GET", "/").text
    assert 'http-equiv="refresh"' in body
    assert "Approve all 3" not in body
    assert f'name="batch_id" value="{batch.batch_id}"' not in body


def test_finished_batch_reports_where_it_stopped(harness: Harness) -> None:
    batch = _batch(harness)
    harness.store.claim_batch(batch.batch_id, batch.nonce, approve=True)
    harness.store.finish_batch(batch.batch_id, state=FAILED, error="Stopped at operation 2 of 3")
    body = harness.request("GET", f"/?batch={batch.batch_id}").text
    assert "Batch failed" in body
    assert "Stopped at operation 2 of 3" in body


def test_unknown_batch_shows_the_plain_page(harness: Harness) -> None:
    response = harness.request("GET", "/?batch=does-not-exist")
    assert response.status == 200
    assert "Pending approvals" in response.text


def test_batch_form_rejects_an_unknown_decision(harness: Harness) -> None:
    batch = _batch(harness)
    response = harness.request("POST", "/decide", {
        "batch_id": batch.batch_id, "nonce": batch.nonce, "decision": "maybe",
    })
    assert response.status == 400
    assert "Unknown decision" in response.text
    assert harness.store.get_batch(batch.batch_id).state == PENDING
