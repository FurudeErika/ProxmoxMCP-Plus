"""Approval page: loopback HTML listener, no JavaScript.

The operator authenticates on every page and decision; decisions also need the form nonce.
"""
from __future__ import annotations

import base64
import hashlib
import html
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Optional
from urllib.parse import parse_qs, urlsplit

from .approvals import (
    ABORTED,
    DENIED,
    EXECUTED,
    EXECUTING,
    EXPIRED,
    FAILED,
    PENDING,
    UNKNOWN,
    ApprovalError,
    ApprovalPasswordError,
    ApprovalRecord,
    ApprovalStore,
    BatchRecord,
    PasswordGate,
)

MAX_FORM_BYTES = 16 * 1024
RECENT_COUNT = 10

Executor = Callable[[ApprovalRecord], None]
BatchExecutor = Callable[[str, str], BatchRecord]

TEXTS: dict[str, dict[str, str]] = {
    "en": {
        "title": "Proxmox MCP approvals", "heading": "Pending approvals",
        "lede": "High-risk operations requested by an MCP client. Nothing runs until you approve it here.",
        "reload": "Reload", "empty": "Nothing is waiting for approval.", "recent": "Recent decisions",
        "target": "target {target}", "on": "on {target}", "expires": "Expires {when}",
        "approve": "Approve and run", "deny": "Deny",
        "executed_notice": "Approved and executed: {tool}.", "denied_notice": "Denied: {tool}. Nothing was run.",
        "ended_notice": "{tool} ended as {state}: {detail}", "see_recent": "see recent decisions",
        "invalid_form": "Unknown request or invalid approval form",
        "decided": "This request was already decided: {state}",
        "locked": "Too many wrong passwords; try again later", "wrong_password": "Wrong approval password",
        "unknown_decision": "Unknown decision",
        "pending": "pending", "executing": "executing", "executed": "executed", "failed": "failed",
        "denied": "denied", "expired": "expired", "unknown": "unknown", "aborted": "aborted",
        "batch": "Batch", "batch_count": "{count} operations, in this order",
        "batch_approve": "Approve all {count}",
        "batch_order": "Runs in the listed order; the batch stops at the first failure.",
        "batch_ended_notice": "Batch {state}: {detail}",
        "batch_member": "This operation belongs to a batch; decide the batch",
        "batch_empty": "Batch has no operations",
        "batch_changed": "Batch contents changed after submission",
        "batch_member_unready": "A batch member is no longer approvable: {state}",
        "batch_not_executing": "Batch has not been approved for execution",
        "batches_disabled": "Batch approval is not enabled on this server",
    },
    "de": {
        "title": "Proxmox-MCP-Freigaben", "heading": "Offene Freigaben",
        "lede": "Hochrisiko-Aktionen, die ein MCP-Client angefordert hat. Nichts läuft, bevor du es hier freigibst.",
        "reload": "Neu laden", "empty": "Nichts wartet auf Freigabe.", "recent": "Letzte Entscheidungen",
        "target": "Ziel {target}", "on": "auf {target}", "expires": "Läuft ab {when}",
        "approve": "Freigeben und ausführen", "deny": "Ablehnen",
        "executed_notice": "Freigegeben und ausgeführt: {tool}.",
        "denied_notice": "Abgelehnt: {tool}. Es wurde nichts ausgeführt.",
        "ended_notice": "{tool} endete als {state}: {detail}", "see_recent": "siehe letzte Entscheidungen",
        "invalid_form": "Unbekannte Anfrage oder ungültiges Formular",
        "decided": "Über diese Anfrage ist schon entschieden: {state}",
        "locked": "Zu viele falsche Passwörter, bitte später erneut versuchen",
        "wrong_password": "Falsches Freigabe-Passwort", "unknown_decision": "Unbekannte Entscheidung",
        "pending": "offen", "executing": "läuft", "executed": "ausgeführt", "failed": "fehlgeschlagen",
        "denied": "abgelehnt", "expired": "abgelaufen", "unknown": "unklar", "aborted": "abgebrochen",
        "batch": "Stapel", "batch_count": "{count} Aktionen, in dieser Reihenfolge",
        "batch_approve": "Alle {count} freigeben",
        "batch_order": "Läuft der Reihe nach; der Stapel stoppt beim ersten Fehler.",
        "batch_ended_notice": "Stapel {state}: {detail}",
        "batch_member": "Diese Aktion gehört zu einem Stapel; entscheide über den Stapel",
        "batch_empty": "Der Stapel enthält keine Aktionen",
        "batch_changed": "Der Stapelinhalt wurde nach dem Einreichen geändert",
        "batch_member_unready": "Eine Stapel-Aktion ist nicht mehr freigebbar: {state}",
        "batch_not_executing": "Der Stapel wurde nicht zur Ausführung freigegeben",
        "batches_disabled": "Stapel-Freigabe ist auf diesem Server nicht aktiviert",
    },
}


def _text(language: str, key: str, **params: str) -> str:
    table = TEXTS[language]
    if "state" in params:
        params = {**params, "state": table.get(params["state"], params["state"])}
    return table[key].format(**params)


_STATE_TONES = {EXECUTED: "ok", FAILED: "bad", UNKNOWN: "bad", DENIED: "muted", EXPIRED: "muted"}
_STATE_TONES[ABORTED] = "muted"

_BASE_CSS = """
:root{color-scheme:light dark;--bg:#f6f6f4;--card:#fff;--fg:#1c1c1a;--muted:#6b6b66;--line:#e4e4df;
--accent:#2f5bd3;--accent-fg:#fff;--ok:#1f7a4d;--bad:#b3261e;--track:#ecece7;
--ease:cubic-bezier(.23,1,.32,1);--radius:14px}
@media (prefers-color-scheme:dark){:root{--bg:#141413;--card:#1d1d1b;--fg:#ededea;--muted:#9a9a94;
--line:#2c2c29;--accent:#7d9cf0;--accent-fg:#10131c;--ok:#5cc48d;--bad:#f2867e;--track:#2c2c29}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;
-webkit-font-smoothing:antialiased}
main{max-width:720px;margin:0 auto;padding:40px 20px 64px}
h1{font-size:20px;font-weight:600;letter-spacing:-.01em;margin:0 0 4px}
h2{font-size:13px;font-weight:600;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);margin:36px 0 12px}
.lede{color:var(--muted);margin:0 0 24px}
.card{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:20px;margin:0 0 14px;
animation:enter .28s var(--ease) both}
.card:nth-of-type(2){animation-delay:.04s}.card:nth-of-type(3){animation-delay:.08s}
@keyframes enter{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}
.head{display:flex;gap:8px;align-items:baseline;flex-wrap:wrap;margin:0 0 10px}
.tool{font-weight:600}
.pill{font-size:12px;color:var(--muted);border:1px solid var(--line);border-radius:999px;padding:1px 8px}
pre{margin:0 0 14px;padding:12px 14px;background:var(--bg);border-radius:10px;font:13px/1.5 ui-monospace,
SFMono-Regular,Menlo,monospace;white-space:pre-wrap;word-break:break-word;max-height:320px;overflow:auto}
.ttl{height:3px;border-radius:2px;background:var(--track);overflow:hidden;margin:0 0 6px}
.ttl i{display:block;height:100%;background:var(--accent);transform-origin:left;animation:drain linear forwards}
@keyframes drain{from{transform:scaleX(var(--from,1))}to{transform:scaleX(0)}}
.meta{font-size:12px;color:var(--muted);margin:0 0 14px}
form{display:flex;gap:8px;flex-wrap:wrap}
button{font:inherit;font-weight:550;border-radius:10px;padding:9px 16px;cursor:pointer;border:1px solid transparent;
transition:transform .16s var(--ease),background-color .15s var(--ease),opacity .15s var(--ease)}
button:active{transform:scale(.97)}
button:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.approve{background:var(--accent);color:var(--accent-fg)}
.approve:hover{opacity:.9}
.deny{background:transparent;color:var(--fg);border-color:var(--line)}
.deny:hover{background:var(--bg)}
.notice{border-radius:10px;padding:10px 14px;margin:0 0 20px;border:1px solid var(--line);background:var(--card);
animation:enter .28s var(--ease) both}
.notice.ok{border-color:var(--ok);color:var(--ok)}.notice.bad{border-color:var(--bad);color:var(--bad)}
.empty{color:var(--muted);padding:28px 0;text-align:center}
ul.recent{list-style:none;margin:0;padding:0}
ul.recent li{display:flex;gap:10px;align-items:baseline;padding:9px 0;border-bottom:1px solid var(--line);
font-size:14px}
ul.recent .state{font-size:12px;font-weight:600;min-width:72px}
.ok{color:var(--ok)}.bad{color:var(--bad)}.muted{color:var(--muted)}
.when{margin-left:auto;color:var(--muted);font-size:12px;white-space:nowrap}
a{color:var(--accent)}
@media (prefers-reduced-motion:reduce){*,*::before,*::after{animation:none!important;transition:none!important}
.ttl{display:none}}
ol.ops{list-style:none;margin:0 0 14px;padding:0}
ol.ops>li{margin:0 0 14px;padding:0 0 10px;border-bottom:1px solid var(--line)}
ol.ops>li:last-child{border-bottom:0;margin-bottom:4px}
ol.ops pre{max-height:200px}
"""


def _when(timestamp: Optional[float]) -> str:
    if timestamp is None:
        return ""
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(timestamp))


def _pending_card(record: ApprovalRecord, now: float, language: str) -> tuple[str, str]:
    left = max(0.0, record.expires_at - now)
    share = left / max(1.0, record.expires_at - record.created_at)
    css_id = "op-" + record.operation_id.replace("-", "")
    css = f"#{css_id} .ttl i{{--from:{share:.4f};animation-duration:{left:.0f}s}}"
    esc = html.escape
    t = TEXTS[language]
    card = f"""<section class="card" id="{css_id}">
<div class="head"><span class="tool">{esc(record.tool_name)}</span><span class="pill">{esc(_text(language, "target", target=record.target))}</span></div>
<pre>{esc(record.display_summary)}</pre>
<div class="ttl" aria-hidden="true"><i></i></div>
<p class="meta">{esc(_text(language, "expires", when=_when(record.expires_at)))} &middot; ID {esc(record.operation_id)}</p>
<form method="post" action="/decide" autocomplete="off">
<input type="hidden" name="operation_id" value="{esc(record.operation_id)}">
<input type="hidden" name="nonce" value="{esc(record.nonce)}">
<button class="approve" type="submit" name="decision" value="approve">{esc(t["approve"])}</button>
<button class="deny" type="submit" name="decision" value="deny">{esc(t["deny"])}</button>
</form>
</section>"""
    return card, css


def _recent_item(record: ApprovalRecord, language: str) -> str:
    esc = html.escape
    tone = _STATE_TONES.get(record.state, "muted")
    detail = f' &middot; <span class="muted">{esc(record.error)}</span>' if record.error else ""
    return (
        f'<li><span class="state {tone}">{esc(TEXTS[language][record.state])}</span>'
        f'<span>{esc(record.tool_name)} <span class="muted">{esc(_text(language, "on", target=record.target))}</span>'
        f'{detail}</span>'
        f'<span class="when">{esc(_when(record.finished_at or record.decided_at))}</span></li>'
    )


def _batch_card(batch: BatchRecord, members: list[ApprovalRecord], now: float, language: str) -> tuple[str, str]:
    esc = html.escape
    t = TEXTS[language]
    left = max(0.0, batch.expires_at - now)
    share = left / max(1.0, batch.expires_at - batch.created_at)
    css_id = "batch-" + batch.batch_id.replace("-", "")
    css = f"#{css_id} .ttl i{{--from:{share:.4f};animation-duration:{left:.0f}s}}" if batch.state == PENDING else ""
    running = batch.state == EXECUTING
    rows = []
    for member in members:
        state = f' <span class="muted">&middot; {esc(t.get(member.state, member.state))}</span>' if running else ""
        rows.append(
            f'<li><span class="tool">{esc(member.tool_name)}</span>'
            f'<span class="muted"> &middot; {esc(_text(language, "target", target=member.target))}</span>{state}'
            f'<pre>{esc(member.display_summary)}</pre></li>'
        )
    ttl = '<div class="ttl" aria-hidden="true"><i></i></div>' if batch.state == PENDING else ""
    form = f"""<form method="post" action="/decide" autocomplete="off">
<input type="hidden" name="batch_id" value="{esc(batch.batch_id)}">
<input type="hidden" name="nonce" value="{esc(batch.nonce)}">
<button class="approve" type="submit" name="decision" value="approve">{esc(_text(language, "batch_approve", count=str(len(members))))}</button>
<button class="deny" type="submit" name="decision" value="deny">{esc(t["deny"])}</button>
</form>""" if batch.state == PENDING else ""
    card = f"""<section class="card" id="{css_id}">
<div class="head"><span class="tool">{esc(t["batch"])}</span><span class="pill">{esc(_text(language, "batch_count", count=str(len(members))))}</span></div>
<p class="meta">{esc(t["batch_order"])}</p>
<ol class="ops">{''.join(rows)}</ol>
{ttl}
<p class="meta">{esc(_text(language, "expires", when=_when(batch.expires_at)))} &middot; ID {esc(batch.batch_id)}</p>
{form}
</section>"""
    return card, css


def _batch_outcome(batch: BatchRecord, language: str) -> tuple[str, str]:
    t = TEXTS[language]
    detail = batch.error or t["see_recent"]
    tone = "ok" if batch.state == EXECUTED else ("bad" if batch.state in {FAILED, UNKNOWN} else "muted")
    return _text(language, "batch_ended_notice", state=batch.state, detail=detail), tone


def render_page(store: ApprovalStore, *, notice: str = "", tone: str = "", now: Optional[float] = None,
                language: str = "en") -> tuple[str, str]:
    """Return the page and the CSP hash of its stylesheet."""
    current = time.time() if now is None else now
    pending_batches = list(reversed(store.list_batches(states={PENDING})))
    running_batches = list(reversed(store.list_batches(states={EXECUTING})))
    # Batch members are decided through their batch card, never as single requests.
    singles = [r for r in reversed(store.list_requests(states={PENDING})) if r.batch_id is None]
    recent = [r for r in store.list_requests(limit=RECENT_COUNT + len(singles) + len(pending_batches))
              if r.state != PENDING][:RECENT_COUNT]
    cards: list[str] = []
    styles = [_BASE_CSS]
    for batch in pending_batches + running_batches:
        card, css = _batch_card(batch, store.members(batch.batch_id), current, language)
        cards.append(card)
        styles.append(css)
    for record in singles:
        card, css = _pending_card(record, current, language)
        cards.append(card)
        styles.append(css)
    stylesheet = "\n".join(styles)
    digest = base64.b64encode(hashlib.sha256(stylesheet.encode("utf-8")).digest()).decode("ascii")
    banner = f'<p class="notice {html.escape(tone)}" role="status">{html.escape(notice)}</p>' if notice else ""
    t = TEXTS[language]
    body = "".join(cards) if cards else f'<p class="empty">{html.escape(t["empty"])}</p>'
    items = "".join(_recent_item(r, language) for r in recent)
    history = f'<h2>{html.escape(t["recent"])}</h2><ul class="recent">{items}</ul>' if recent else ""
    # A batch runs on a worker after the form returns, so the page refreshes instead of
    # holding the request open. Meta refresh is not governed by the CSP below.
    refresh = '<meta http-equiv="refresh" content="5">' if running_batches else ""
    page = f"""<!DOCTYPE html>
<html lang="{language}"><head><meta charset="utf-8">{refresh}<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(t["title"])}</title><style>{stylesheet}</style></head>
<body><main>
<h1>{html.escape(t["heading"])}</h1>
<p class="lede">{html.escape(t["lede"])}
<a href="/">{html.escape(t["reload"])}</a></p>
{banner}{body}{history}
</main></body></html>"""
    return page, f"sha256-{digest}"


def _outcome(record: ApprovalRecord, language: str) -> tuple[str, str]:
    if record.state == EXECUTED:
        return _text(language, "executed_notice", tool=record.tool_name), "ok"
    if record.state == DENIED:
        return _text(language, "denied_notice", tool=record.tool_name), ""
    detail = record.error or TEXTS[language]["see_recent"]
    return _text(language, "ended_notice", tool=record.tool_name, state=record.state, detail=detail), "bad"


class ApprovalRequestHandler(BaseHTTPRequestHandler):
    store: ApprovalStore
    gate: PasswordGate
    execute: Executor
    execute_batch: Optional[BatchExecutor] = None
    allowed_hosts: frozenset[str]
    language: str
    server_version = "ProxmoxMCPApproval"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - never log request lines or bodies
        return

    def _send(self, status: int, body: str = "", *, style_hash: str = "", location: str = "") -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        style_src = f"style-src '{style_hash}'; " if style_hash else ""
        self.send_header(
            "Content-Security-Policy",
            f"default-src 'none'; {style_src}form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        )
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        if status == 401:
            self.send_header("WWW-Authenticate", 'Basic realm="Proxmox MCP Approval", charset="UTF-8"')
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _page(self, status: int, notice: str = "", tone: str = "") -> None:
        page, style_hash = render_page(self.store, notice=notice, tone=tone, language=self.language)
        self._send(status, page, style_hash=style_hash)

    def _host_allowed(self) -> bool:
        # Against DNS rebinding.
        if self.headers.get("Host", "") in self.allowed_hosts:
            return True
        self._send(421, "Misdirected request")
        return False

    def _authenticate(self) -> bool:
        header = self.headers.get("Authorization", "")
        scheme, _, encoded = header.partition(" ")
        if scheme.lower() != "basic" or not encoded or len(encoded) > MAX_FORM_BYTES:
            self._send(401, "Operator authentication required")
            return False
        try:
            user, separator, password = base64.b64decode(encoded, validate=True).decode("utf-8").partition(":")
        except ValueError:
            self._send(401, "Invalid operator credentials")
            return False
        if not separator or user != "operator":
            self._send(401, "Invalid operator credentials")
            return False
        try:
            self.gate.check(password)
        except ApprovalPasswordError as exc:
            self._send(401, _text(self.language, exc.key, **exc.params))
            return False
        return True

    def do_GET(self) -> None:  # noqa: N802
        if not self._host_allowed():
            return
        url = urlsplit(self.path)
        if url.path != "/":
            self._send(404, "Not found")
            return
        if not self._authenticate():
            return
        query = parse_qs(url.query)
        batch_id = query.get("batch", [""])[0]
        if batch_id:
            batch = self.store.get_batch(batch_id)
            if batch is None or batch.state == PENDING:
                self._page(200)
                return
            self._page(200, *_batch_outcome(batch, self.language))
            return
        operation_id = query.get("op", [""])[0]
        record = self.store.get(operation_id) if operation_id else None
        if record is None or record.state == PENDING:
            self._page(200)
            return
        self._page(200, *_outcome(record, self.language))

    def do_POST(self) -> None:  # noqa: N802
        if not self._host_allowed():
            return
        if self.path != "/decide":
            self._send(404, "Not found")
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if not 0 <= length <= MAX_FORM_BYTES:
            self._send(413, "Request too large")
            return
        if not self._authenticate():
            return
        form = parse_qs(self.rfile.read(length).decode("utf-8", errors="replace"))
        batch_id = form.get("batch_id", [""])[0]
        nonce = form.get("nonce", [""])[0]
        decision = form.get("decision", [""])[0]
        if batch_id:
            try:
                if decision == "approve":
                    if self.execute_batch is None:
                        raise ApprovalError("Batch approval is not enabled", key="batches_disabled")
                    batch = self.execute_batch(batch_id, nonce)
                elif decision == "deny":
                    batch = self.store.claim_batch(batch_id, nonce, approve=False)
                else:
                    raise ApprovalError("Unknown decision", key="unknown_decision")
            except ApprovalError as exc:
                self._page(400, _text(self.language, exc.key, **exc.params), "bad")
                return
            self._send(303, location=f"/?batch={batch.batch_id}")
            return
        operation_id = form.get("operation_id", [""])[0]
        try:
            if decision == "approve":
                record = self.store.claim(operation_id, nonce, approve=True)
                try:
                    self.execute(record)
                except Exception as exc:  # noqa: BLE001 - the executor should record its own outcome
                    self.store.finish(record.operation_id, succeeded=False, error=f"{type(exc).__name__}: {exc}")
            elif decision == "deny":
                record = self.store.claim(operation_id, nonce, approve=False)
            else:
                raise ApprovalError("Unknown decision", key="unknown_decision")
        except ApprovalError as exc:
            message = _text(self.language, exc.key, **exc.params)
            self._page(400, message, "bad")
            return
        self._send(303, location=f"/?op={record.operation_id}")


class ApprovalListener:
    """Listener thread; bind errors raise at construction (fail closed)."""

    def __init__(self, *, host: str, port: int, store: ApprovalStore, gate: PasswordGate, execute: Executor,
                 language: str = "en", execute_batch: Optional[BatchExecutor] = None) -> None:
        handler: Any = type(
            "BoundApprovalRequestHandler",
            (ApprovalRequestHandler,),
            {"store": store, "gate": gate, "execute": staticmethod(execute), "language": language,
             "execute_batch": staticmethod(execute_batch) if execute_batch is not None else None},
        )
        self.httpd = ThreadingHTTPServer((host, port), handler)
        self.httpd.daemon_threads = True
        bound = self.address[1]
        hosts = {f"{host}:{bound}", f"[{host}]:{bound}"}
        if host in {"127.0.0.1", "::1", "localhost"}:
            hosts |= {f"localhost:{bound}", f"127.0.0.1:{bound}", f"[::1]:{bound}"}
        handler.allowed_hosts = frozenset(hosts)
        self._thread = threading.Thread(target=self.httpd.serve_forever, name="approval-listener", daemon=True)

    @property
    def address(self) -> tuple[str, int]:
        host, port = self.httpd.server_address[:2]
        return str(host), int(port)

    def start(self) -> None:
        self._thread.start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
