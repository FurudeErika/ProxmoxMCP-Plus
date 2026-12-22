"""Best-effort webhook notifications for the approval queue.

The queue is pull-only, so without this the operator either watches the page or the
MCP client polls. Delivery must never block or fail an approval: posting happens on
a worker thread, the queue is bounded, and any error is swallowed after counting it.

Payloads carry only what the operator needs to decide where to go: identifiers, the
display summary, state and expiry. Nonces, digests and raw arguments never leave
this process, and summaries are truncated before they reach a third-party topic.
"""
from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from queue import Empty, Queue
from typing import Any, Callable, Optional

MAX_QUEUE = 200
MAX_SUMMARY_CHARS = 800
_ALLOWED_KEYS = ("event", "batch_id", "operation_id", "target", "tool_name", "state",
                 "operation_count", "expires_at", "finished_at", "error")


def _payload(body: dict[str, Any]) -> dict[str, Any]:
    data = {key: body[key] for key in _ALLOWED_KEYS if body.get(key) is not None}
    summary = body.get("summary")
    if isinstance(summary, str) and summary:
        data["summary"] = summary[:MAX_SUMMARY_CHARS] + (" [...]" if len(summary) > MAX_SUMMARY_CHARS else "")
    return data


class ApprovalNotifier:
    """Publishes approval-queue events to ``approval.notify_url`` when configured."""

    def __init__(self, *, url: Optional[str] = None, timeout_seconds: float = 5.0,
                 opener: Optional[Callable[..., Any]] = None) -> None:
        self.url = url or None
        self.timeout_seconds = timeout_seconds
        self._opener = opener or urllib.request.urlopen
        self._queue: "Queue[dict[str, Any]]" = Queue(maxsize=MAX_QUEUE)
        self._worker: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self.dropped = 0

    def publish(self, event: str, payload: dict[str, Any]) -> None:
        if self.url is None:
            return
        body = _payload({**payload, "event": event})
        if self._worker is None:
            self._worker = threading.Thread(target=self._drain, name="approval-notify", daemon=True)
            self._worker.start()
        try:
            self._queue.put_nowait(body)
        except Exception:  # noqa: BLE001 - backpressure must not reach the queue writer
            self.dropped += 1

    def _drain(self) -> None:
        while not self._stop.is_set():
            try:
                body = self._queue.get(timeout=0.25)
            except Empty:
                continue
            try:
                self._post(body)
            except Exception:  # noqa: BLE001 - notification failure is never an approval failure
                self.dropped += 1

    def _post(self, body: dict[str, Any]) -> None:
        request = urllib.request.Request(
            str(self.url),
            data=json.dumps(body, sort_keys=True).encode("utf-8"),
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        with self._opener(request, timeout=self.timeout_seconds) as response:
            response.read()

    def close(self) -> None:
        self._stop.set()
        worker = self._worker
        if worker is not None and worker.is_alive():
            worker.join(timeout=2)
        self._worker = None
