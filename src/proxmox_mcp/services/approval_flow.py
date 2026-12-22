"""Queue high-risk calls and execute them after approval, re-checking every guard.

Requests store the handler as "<toolset attribute>.<method>", so they survive
restarts and can be queued by the OpenAPI proxy; only the server executes.
"""
from __future__ import annotations

import asyncio
import inspect
import json
import queue
import threading
import time
from typing import Any, Callable, Optional

from mcp.types import TextContent

from proxmox_mcp.models.tooling import ToolResult, result_succeeded
from proxmox_mcp.security.access import authorize_client
from proxmox_mcp.security.command_policy import OP_POLICY_APPROVAL_QUEUED, approved_operation
from proxmox_mcp.security.resources import validate_guest_id, validate_segment
from proxmox_mcp.security.sanitization import sanitize_string

from .approval_listener import ApprovalListener
from .approvals import (
    EXECUTED,
    FAILED,
    ApprovalRecord,
    ApprovalStore,
    BatchRecord,
    PasswordGate,
    EXECUTING,
)
from .approval_notifier import ApprovalNotifier

JOB_TOOLS = frozenset({"retry_job", "reconcile_job"})
COMMAND_TOOLS = frozenset({"execute_vm_command", "execute_container_command", "execute_node_command"})
_SEGMENT_ARGS = ("node", "target_node", "storage", "snapname")
_GUEST_ARGS = ("vmid", "source_vmid", "target_vmid")


def approvals_sqlite_path(config: Any) -> str:
    return str(config.approval.sqlite_path or f"{config.jobs.sqlite_path}.approvals")


def handler_path(toolset: Any, handler: Callable[..., Any]) -> str:
    # Looked up on the object: __name__ differs for decorated methods.
    owner = getattr(handler, "__self__", None)
    for attribute, value in vars(toolset).items():
        if value is owner and owner is not None:
            for name in dir(type(owner)):
                if not name.startswith("_") and getattr(owner, name) == handler:
                    return f"{attribute}.{name}"
    raise ValueError("This tool cannot be queued for approval")


def resolve_handler(toolset: Any, path: str) -> Callable[..., Any]:
    attribute, _, method = path.partition(".")
    if not method or method.startswith("_") or attribute not in vars(toolset):
        raise ValueError("Stored request names an unknown handler")
    return getattr(vars(toolset)[attribute], method)  # type: ignore[no-any-return]

def find_batch_handler(toolset: Any, tool_name: str) -> Callable[..., Any]:
    """Resolve a tool name the way an approval resolves a stored handler path.

    Tools live on the toolset's component objects; an ambiguous name is refused
    instead of guessed, so a batch can never run a handler the client did not name.
    """
    matches = [getattr(component, tool_name) for component in vars(toolset).values()
               if callable(getattr(component, tool_name, None))]
    if not matches:
        raise ValueError(f"'{tool_name}' is not a tool of this target")
    if len(matches) > 1:
        raise ValueError(f"'{tool_name}' is ambiguous on this target")
    return matches[0]


def validate_resource_arguments(arguments: dict[str, Any]) -> None:
    for key in _SEGMENT_ARGS:
        if arguments.get(key) is not None:
            validate_segment(arguments[key])
    for key in _GUEST_ARGS:
        if arguments.get(key) is not None:
            validate_guest_id(arguments[key])


def _format_value(value: Any) -> str:
    if isinstance(value, str) and "\n" in value:
        return "\n" + "\n".join(f"    {line}" for line in value.splitlines())
    return value if isinstance(value, str) else json.dumps(value)


def build_summary(tool_name: str, target: str, handler: Callable[..., Any], args: list[Any],
                  kwargs: dict[str, Any], extra: Optional[list[str]] = None) -> str:
    bound = inspect.signature(handler).bind(*args, **kwargs)
    bound.apply_defaults()
    lines = [f"Tool: {tool_name}", f"Target: {target}", *(extra or [])]
    for name, value in bound.arguments.items():
        if name == "approval_token":
            continue
        if tool_name == "execute_vm_command" and name == "command":
            # Preserve empty lines, whitespace and control characters in the review.
            lines.append("command:")
            for number, line in enumerate(value.split("\n"), start=1):
                rendered = json.dumps(line)
                if sanitize_string(line) != line.replace("\r", "") or sanitize_string(rendered) != rendered:
                    raise ValueError("Cannot approve a command with redacted content")
                lines.append(f"    {number} | {rendered}")
        else:
            lines.append(f"{name}: {_format_value(value)}")
    return "\n".join(lines)


def job_summary_lines(job: dict[str, Any]) -> list[str]:
    return [f"Original operation: {job.get('tool_name')}", f"Original summary: {job.get('summary')}"]


def queue_job_request(store: ApprovalStore, *, tool_name: str, target: str, kwargs: dict[str, Any],
                      job: dict[str, Any], principal: str, ttl_seconds: int) -> ApprovalRecord:
    lines = [f"Tool: {tool_name}", f"Target: {target}", *job_summary_lines(job)]
    lines += [f"{name}: {_format_value(value)}" for name, value in kwargs.items()]
    return store.submit(
        target=target,
        tool_name=tool_name,
        arguments={"handler": f"jobs_tools.{tool_name}", "args": [], "kwargs": kwargs, "principal": principal},
        display_summary="\n".join(lines),
        ttl_seconds=ttl_seconds,
    )


def _jsonable(result: Any) -> Any:
    def convert(value: Any) -> Any:
        return value.model_dump() if hasattr(value, "model_dump") else str(value)
    return json.loads(json.dumps(result, default=convert))


def queued_response(record: ApprovalRecord, now: float) -> list[TextContent]:
    payload = ToolResult(
        success=True,
        code=OP_POLICY_APPROVAL_QUEUED,
        message=(
            "Queued for human approval; nothing has run yet. A human must approve it on the approval page. "
            "Poll get_approval_status with this operation_id. Do not call the tool again and never ask "
            "the user for the approval password."
        ),
        data={"status": "approval_required", **record.public_view(now)},
    )
    return [TextContent(type="text", text=json.dumps(payload.model_dump(), indent=2, sort_keys=True))]


def batch_response(batch: BatchRecord, operation_count: int, now: float) -> list[TextContent]:
    payload = ToolResult(
        success=True,
        code=OP_POLICY_APPROVAL_QUEUED,
        message=(
            "Queued as one approval batch; nothing has run yet. A human approves or denies the whole "
            "batch on the approval page. Poll get_batch_status with this batch_id. Do not call the "
            "underlying tools again and never ask the user for the approval password."
        ),
        data={"status": "approval_required", **batch.public_view(now, []), "operation_count": operation_count},
    )
    return [TextContent(type="text", text=json.dumps(payload.model_dump(), indent=2, sort_keys=True))]


class ApprovalRuntime:
    """Store, password gate and listener of the server process."""

    def __init__(self, server: Any, *, clock: Optional[Callable[[], float]] = None) -> None:
        config = server.config.approval
        self.server = server
        self.config = config
        self.notifier = ApprovalNotifier(url=config.notify_url, timeout_seconds=config.notify_timeout_seconds)
        store_kwargs: dict[str, Any] = {"observer": self.notifier.publish}
        if clock is not None:
            store_kwargs["clock"] = clock
        self.store = ApprovalStore(approvals_sqlite_path(server.config), **store_kwargs)
        self._batches: "queue.Queue[str]" = queue.Queue()
        self._batch_worker: Optional[threading.Thread] = None
        try:
            self.recovered = self.store.recover_interrupted()
            self.store.prune(config.retention_days)
            self.gate = PasswordGate(config.password_hash, max_failures=config.max_failed_attempts,
                                     lockout_seconds=config.lockout_seconds)
        except BaseException:
            self.store.close()
            self.notifier.close()
            raise
        self.listener: Optional[ApprovalListener] = None

    def start(self) -> None:
        if self.config.allow_batches:
            self._batch_worker = threading.Thread(target=self._drain_batches, name="approval-batch-worker",
                                                  daemon=True)
            self._batch_worker.start()
        self.listener = ApprovalListener(host=self.config.host, port=self.config.port, store=self.store,
                                         gate=self.gate, execute=self.execute, language=self.config.language,
                                         execute_batch=self.execute_batch if self.config.allow_batches else None)
        self.listener.start()

    def close(self) -> None:
        if self.listener is not None:
            self.listener.close()
        if self._batch_worker is not None:
            self._batches.put("")
            self._batch_worker.join(timeout=5)
        self.store.close()
        self.notifier.close()

    def queue(self, *, tool_name: str, target: str, principal: str, toolset: Any, handler: Callable[..., Any],
              args: tuple[Any, ...], kwargs: dict[str, Any], now: float) -> list[TextContent]:
        if tool_name == "execute_vm_command":
            # VM calls pass the token positionally. Bind before stripping it and
            # freeze the selected OS and transport even if defaults change later.
            bound = inspect.signature(handler).bind(*args, **kwargs)
            bound.apply_defaults()
            args, kwargs = (), bound.arguments
            # The handler checks this policy again at execution, without a token.
            decision = self.server.target_command_policies[target].evaluate(
                kwargs["command"],
            )
            if not decision.allowed:
                raise ValueError(decision.message)
        kwargs = {key: value for key, value in kwargs.items() if key != "approval_token"}
        extra = None
        if tool_name in JOB_TOOLS:
            job_id = kwargs.get("job_id", args[0] if args else "")
            extra = job_summary_lines(self.server.target_job_stores[target].get_job(str(job_id)))
        record = self.store.submit(
            target=target,
            tool_name=tool_name,
            arguments={"handler": handler_path(toolset, handler), "args": list(args), "kwargs": kwargs,
                       "principal": principal},
            display_summary=build_summary(tool_name, target, handler, list(args), kwargs, extra),
            ttl_seconds=self.config.ttl_seconds,
        )
        return queued_response(record, now)

    def queue_batch(self, *, target: Optional[str], principal: str,
                    changes: list[dict[str, Any]]) -> list[TextContent]:
        """Queue a set of approval-gated operations as one operator decision.

        Every member must be an operation the policy already refuses to run without
        approval; otherwise this tool would be a path around the gate for ungated
        writes. Nothing executes here.
        """
        config = self.config
        if not config.allow_batches:
            raise ValueError("Batch approval is disabled (approval.allow_batches)")
        if not changes:
            raise ValueError("A batch needs at least one operation")
        if len(changes) > config.batch_max_operations:
            raise ValueError(f"A batch may hold at most {config.batch_max_operations} operations")
        server = self.server
        resolved = server.target_registry.resolve(target)
        if resolved.readonly:
            raise ValueError(f"Target '{resolved.name}' is configured read-only")
        toolset = server.target_tools(resolved.name)
        policy = server.target_command_policies[resolved.name]
        prepared: list[tuple[str, Callable[..., Any], dict[str, Any], str]] = []
        for position, entry in enumerate(changes, start=1):
            tool_name = str(entry.get("tool") or "")
            arguments = dict(entry.get("arguments") or {})
            try:
                handler = find_batch_handler(toolset, tool_name)
            except ValueError as exc:
                raise ValueError(f"Operation {position}: {exc}") from exc
            if not server.tool_exposure_policy.allows(tool_name):
                raise ValueError(f"Operation {position}: tool '{tool_name}' is disabled by the "
                                 "current tool exposure policy")
            authorize_client(server.config.mcp.client_permissions, principal, tool_name, resolved.name)
            decision = policy.evaluate_operation(tool_name)
            if decision.code != OP_POLICY_APPROVAL_QUEUED:
                if decision.allowed:
                    raise ValueError(
                        f"Operation {position}: '{tool_name}' is not approval-gated on target "
                        f"'{resolved.name}'; call it directly instead of batching it"
                    )
                raise ValueError(f"Operation {position}: {decision.message}")
            try:
                bound = inspect.signature(handler).bind(**arguments)
            except TypeError as exc:
                raise ValueError(f"Operation {position}: arguments do not match '{tool_name}': {exc}") from exc
            if tool_name in COMMAND_TOOLS:
                # The handler re-checks the command at execution, but the operator must
                # not be shown a batch member the command policy already refuses.
                command_decision = policy.evaluate(str(bound.arguments.get("command") or ""))
                if not command_decision.allowed:
                    raise ValueError(f"Operation {position}: {command_decision.message}")
            arguments = {key: value for key, value in arguments.items() if key != "approval_token"}
            validate_resource_arguments(bound.arguments)
            prepared.append((tool_name, handler, arguments,
                             build_summary(tool_name, resolved.name, handler, [], arguments)))
        listing = "\n".join(f"{index}. {name}" for index, (name, _, _, _) in enumerate(prepared, start=1))
        batch = self.store.create_batch(
            display_summary=f"{len(prepared)} operations on target '{resolved.name}':\n{listing}",
            ttl_seconds=config.ttl_seconds,
        )
        for index, (tool_name, handler, arguments, summary) in enumerate(prepared):
            self.store.submit(
                target=resolved.name,
                tool_name=tool_name,
                arguments={"handler": handler_path(toolset, handler), "args": [], "kwargs": arguments,
                           "principal": principal},
                display_summary=summary,
                ttl_seconds=config.ttl_seconds,
                batch_id=batch.batch_id,
                seq=index,
            )
        sealed = self.store.seal_batch(batch.batch_id)
        return batch_response(sealed, len(prepared), time.time())

    def execute_batch(self, batch_id: str, nonce: str) -> BatchRecord:
        """Claim the batch, then run it on the worker so the page answers at once."""
        batch = self.store.claim_batch(batch_id, nonce, approve=True)
        self._batches.put(batch_id)
        return batch

    def _drain_batches(self) -> None:
        while True:
            batch_id = self._batches.get()
            if not batch_id:
                return
            try:
                self._run_batch(batch_id)
            except Exception as exc:  # noqa: BLE001 - a worker must never die holding later batches
                self.store.finish_batch(batch_id, state=FAILED, error=f"{type(exc).__name__}: {exc}")

    def _run_batch(self, batch_id: str) -> None:
        """Ordered run, stop on the first failure: a batch is one intent, not a queue."""
        members = self.store.members(batch_id)
        for index, member in enumerate(members, start=1):
            record = self.store.claim_batch_member(member.operation_id)
            self.execute(record)
            done = self.store.get(member.operation_id)
            if done is None or done.state != EXECUTED:
                outcome = done.state if done is not None else "unknown"
                detail = done.error if done is not None else "the record disappeared"
                self.store.abort_batch_members(batch_id)
                self.store.finish_batch(
                    batch_id, state=FAILED,
                    error=f"Stopped at operation {index} of {len(members)} ({member.tool_name}: {outcome}): {detail}",
                )
                return
        self.store.finish_batch(batch_id, state=EXECUTED)

    def _recheck(self, record: ApprovalRecord) -> Callable[[], Any]:
        if record.state != EXECUTING:
            raise ValueError("Approval has not been claimed for execution")
        if not record.digest_matches():
            raise ValueError("Stored request does not match what was displayed")
        server = self.server
        payload = record.arguments
        target = server.target_registry.resolve(record.target)
        if target.readonly:
            raise ValueError(f"Target '{target.name}' is configured read-only")
        handler = resolve_handler(server.target_tools(target.name), payload["handler"])
        args, kwargs = list(payload["args"]), dict(payload["kwargs"])
        bound = inspect.signature(handler).bind(*args, **kwargs)
        operations = [record.tool_name]
        if record.tool_name in JOB_TOOLS:
            job = server.target_job_stores[target.name].get_job(str(bound.arguments["job_id"]))
            operations.append(str(job.get("tool_name") or ""))
        for operation in operations:
            if not server.tool_exposure_policy.allows(operation):
                raise ValueError(f"Tool '{operation}' is disabled by the current tool exposure policy")
            authorize_client(server.config.mcp.client_permissions, payload["principal"], operation, target.name)
            decision = server.target_command_policies[target.name].evaluate_operation(operation)
            if not decision.allowed and decision.code != OP_POLICY_APPROVAL_QUEUED:
                raise ValueError(decision.message)
        validate_resource_arguments(bound.arguments)
        return lambda: handler(*args, **kwargs)

    def execute(self, record: ApprovalRecord) -> None:
        try:
            action = self._recheck(record)
            token = approved_operation.set((record.target, record.tool_name))
            try:
                result = action()
                if inspect.iscoroutine(result):
                    # The HTTP decision runs in a dedicated thread without an event loop.
                    result = asyncio.run(result)
            finally:
                approved_operation.reset(token)
        except Exception as exc:  # noqa: BLE001 - recorded for the operator and the polling client
            self.store.finish(record.operation_id, succeeded=False, error=f"{type(exc).__name__}: {exc}")
            return
        self.store.finish(record.operation_id, succeeded=result_succeeded(result), result=_jsonable(result))
