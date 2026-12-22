# Out-of-band approval for high-risk operations

With `high_risk_mode: "approval"`, a high-risk tool call does not run. It is queued
and the client gets an `operation_id`. A human approves or denies it on a separate
local page protected by operator authentication. Nothing the MCP client sends can approve it.

## Setup

```bash
proxmox-mcp-approval-hash   # prompts twice, prints the hash
```

```json
{
  "command_policy": {"high_risk_mode": "approval"},
  "approval": {
    "enabled": true,
    "host": "127.0.0.1",
    "port": 8812,
    "password_hash": "scrypt:16384:8:1:<salt>:<digest>",
    "ttl_seconds": 300,
    "language": "en"
  }
}
```

`command_policy` can also be set per target. Open `http://127.0.0.1:8812/` and sign in with username `operator` and the
password used to generate the hash. Viewing the queue, approving, and denying
all require these credentials. Keep the listener on loopback and use an encrypted
tunnel for remote operator access; do not expose the HTTP listener directly.

| Key | Default | |
|---|---|---|
| `host` | `127.0.0.1` | other addresses need `allow_non_loopback_bind: true` |
| `port` | `8812` | must differ from `mcp.port` and the OpenAPI proxy port |
| `ttl_seconds` | `300` | 30–3600 |
| `max_failed_attempts`, `lockout_seconds` | `5`, `300` | global lockout |
| `retention_days` | `30` | finished requests are pruned at startup |
| `sqlite_path` | `<jobs.sqlite_path>.approvals` | shared with the OpenAPI proxy |
| `language` | `en` | `en` or `de` |
| `allow_batches` | `false` | adds `propose_batch` and `get_batch_status`; requires `enabled: true` |
| `batch_max_operations` | `25` | 2–100 members per batch |
| `notify_url` | none | webhook for queue events, for example an ntfy topic |
| `notify_timeout_seconds` | `5` | 1–60 per webhook call |

The server refuses to start if approval mode is set without `approval.enabled`, the
hash is missing or malformed, the host is not loopback, or a port collides.

## Flow

1. The tool returns `code: OP_POLICY_APPROVAL_QUEUED` with `operation_id` and summary.
2. The client polls `get_approval_status` or `list_pending_approvals`.
   Each client can only see its own requests on permitted targets. Neither tool returns the approval nonce.
3. Approve runs the call at once, after re-checking: digest, read-only target,
   tool exposure, client permissions, operation policy, resource names.

States: `pending` → `executing` → `executed` | `failed`; `pending` → `denied` |
`expired`. A request still `executing` at restart becomes `unknown` and is never
re-run; check Proxmox by hand.

## Batches

`approval.allow_batches: true` adds two tools. `propose_batch` takes an ordered list of
`{"tool": ..., "arguments": {...}}` entries and returns a `batch_id`; `get_batch_status`
reports the batch and each member. The operator sees one card that lists every member in
run order and decides once: approve releases all of them, deny denies all of them.

Every member must be an operation the target's policy already refuses to run without
approval. Unknown tools, ungated tools, a read-only target, tools excluded by the
exposure policy or by the client's permissions, and commands the command policy denies
are refused when the batch is proposed, so `propose_batch` can never become a path
around the gate. Members are ordinary queue records, so the per-member re-checks
(digest, read-only target, tool exposure, client permissions, operation policy, resource
names) still run before each one executes.

After approval the members run in the listed order on a worker thread and the run stops
at the first failure: the members that never ran become `aborted` and the batch ends
`failed` with the position it stopped at. The page shows each member's state and
refreshes every five seconds while a batch is executing.

A batch digest covers the digests of all of its members, so adding, removing or
rewriting a member after the operator loaded the page voids the batch. Members cannot be
approved individually — deciding the batch is the only way through.

## Notifications

`approval.notify_url` posts a small JSON body to a webhook — an ntfy topic works — when
a request or batch is submitted, decided or finished, so the operator knows to open the
page instead of watching it. Delivery is best-effort on a background thread: it never
blocks or fails an approval, and a failing endpoint only counts as dropped. Payloads
carry identifiers, states, counts, expiry and a truncated summary; they never carry the
approval nonce, the digest or the raw execution arguments.

## Job retries and the OpenAPI proxy

`retry_job` / `reconcile_job` of a high-risk job are queued the same way. The
OpenAPI proxy only queues them (HTTP 202, `status: approval_required`); the MCP
server process owns the page and executes.

## VM commands

Starting in 0.8.1, add `execute_vm_command` to the target's
`command_policy.high_risk_operations` list to require a human decision for
Guest Agent and SSH commands. Keep the other entries you want to protect.
Setting this list replaces the defaults. VM commands are outside the default list.

The server checks the command policy before queueing and again when the operator
approves. All command transports require a full allowlist match in allowlist mode and a
configured VM SSH profile. Review the target, node, VM ID, guest OS, transport
and every numbered line on the operator page. Each line is JSON-quoted so
whitespace, escapes and empty lines are visible. The original command runs
unchanged. The server rejects commands that would need redaction in the review.
Keep secrets out of commands and protect the SQLite database and its backups,
which contain the execution arguments.

The queue discards `approval_token`. If the target independently requires a
command token (`require_approval_token: true`), VM commands that also require
out-of-band approval are refused before queueing. Other commands keep their
configured token checks. Combining approval mode with
`high_risk_require_approval_token` is rejected.
