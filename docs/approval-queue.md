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

## Job retries and the OpenAPI proxy

`retry_job` / `reconcile_job` of a high-risk job are queued the same way. The
OpenAPI proxy only queues them (HTTP 202, `status: approval_required`); the MCP
server process owns the page and executes.

## Limits (v1)

- `execute_vm_command` (async) is refused, not queued, if listed as high risk.
- `approval_token` is ignored in approval mode, and combining approval mode with
  `high_risk_require_approval_token` is rejected.
