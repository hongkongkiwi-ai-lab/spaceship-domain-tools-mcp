---
name: spaceship-domain-tools-mcp
description: Manage Spaceship domains, DNS records, transfers, contacts, and DNS security audits via spaceship-domain-tools-mcp.
---

# Spaceship Domain Tools MCP

Fast Rust MCP server and CLI for the [Spaceship API v1](https://docs.spaceship.dev) (`https://spaceship.dev/api/v1`) with safe merge-write DNS, automatic local DNS backups, DNS security audits, contacts, transfers, async operation polling, and role-based security guardrails. Runs over stdio, Streamable HTTP (`serve`), and direct CLI (`call` / `cli`).

## Installation

```bash
# Install binary directly from GitHub
cargo install --git https://github.com/hongkongkiwi-ai-lab/spaceship-domain-tools-mcp --locked

# Or build from a local checkout
git clone https://github.com/hongkongkiwi-ai-lab/spaceship-domain-tools-mcp.git
cd spaceship-domain-tools-mcp
cargo build --release
# Binary: target/release/spaceship-domain-tools-mcp
```

## Configuration & Environment Variables

### Credentials & Upstream API

| Variable | Required | Default | Description |
|---|---|---|---|
| `SPACESHIP_API_KEY` | Yes* | unset | Spaceship API Key (`X-API-Key`). |
| `SPACESHIP_API_SECRET` | Yes* | unset | Spaceship API Secret (`X-API-Secret`). |
| `SPACESHIP_API_BASE_URL` | No | `https://spaceship.dev/api/v1` | Override upstream API base URL. |
| `SPACESHIP_PROXY_URL` | No* | unset | Optional reverse proxy URL (forwards `Authorization: Bearer $SPACESHIP_PROXY_TOKEN`). |
| `SPACESHIP_PROXY_TOKEN` | No | unset | Optional Bearer token for `SPACESHIP_PROXY_URL`. |

### Security Policy, Guardrails & Backups

| Variable | Default | Description |
|---|---|---|
| `SPACESHIP_MODE` | `free-write` | Role preset: `read-only`, `free-write`, `paid`, or `full`. |
| `SPACESHIP_READ_ONLY` | `0` | Set `1` to enforce read-only mode. |
| `SPACESHIP_ALLOW_WRITE` / `SPACESHIP_ALLOW_DESTRUCTIVE` | preset | Fine-grained write and destructive toggles. |
| `SPACESHIP_ALLOW_PAID` / `SPACESHIP_ALLOW_PURCHASE` | `0` | Set `1` to expose and allow paid actions (`register`, `renew`, `restore`, `transfers.create`, `billing.*`). |
| `SPACESHIP_ALLOW_TRANSFER` / `SPACESHIP_ALLOW_UNLOCK` / `SPACESHIP_ALLOW_DOMAIN_DELETE` | `0` | Opt-in toggles for transfers, domain unlock, and domain deletion. |
| `SPACESHIP_ALLOW_DNS_WRITE` / `SPACESHIP_ALLOW_DNS_REPLACE` | `1` / `0` | Control DNS merge-write vs full-zone `dns.replace`. |
| `SPACESHIP_MAX_PURCHASE_USD` | unset | Spend cap in USD checked before paid actions. |
| `SPACESHIP_ALLOWED_DOMAINS` / `SPACESHIP_PROTECTED_DOMAINS` | unset | Comma-separated domain allowlist / denylist (supports `*.example.com`). |
| `SPACESHIP_ENABLED_FEATURES` / `SPACESHIP_DISABLED_FEATURES` | unset | Feature-level include/exclude filters. |
| `SPACESHIP_ENABLED_TOOLS` / `SPACESHIP_DISABLED_TOOLS` | unset | Tool-level include/exclude filters. |
| `SPACESHIP_ENABLED_ACTIONS` / `SPACESHIP_DISABLED_ACTIONS` | unset | Action-level include/exclude filters. |
| `SPACESHIP_BACKUP_DIR` | `~/.local/share/spaceship-mcp/backups` | Directory for automatic pre-mutation DNS backups. |
| `SPACESHIP_DISABLE_BACKUPS` | `0` | Set `1` to disable automatic DNS backups. |
| `SPACESHIP_AUDIT_LOG` | unset | Optional path to append mutation audit logs. |

### HTTP Server & Outbound Proxy

| Variable | Default | Description |
|---|---|---|
| `SPACESHIP_MCP_HOST` | `127.0.0.1` | Bind host for `serve`. |
| `SPACESHIP_MCP_PORT` | `8080` | Bind port for `serve`. |
| `SPACESHIP_MCP_API_KEY` / `MCP_API_KEY` | unset | Optional Bearer / `X-API-Key` required on HTTP `/mcp`. |
| `MCP_PROXY` / `HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` / `SOCKS_PROXY` | unset | Outbound proxy env vars (overridden by `--proxy`). |
| `NO_PROXY` | unset | Comma-separated proxy bypass list (overridden by `--no-proxy`). |
| `MCP_PROXY_INSECURE` | `0` | Set `1` to allow insecure TLS through corporate MITM proxies. |

## CLI Usage

Binary name: `spaceship-domain-tools-mcp`. Global options `--proxy <URL>` and `--no-proxy <LIST>` apply to all subcommands.

```bash
# Run MCP server over stdio (default when omitted)
spaceship-domain-tools-mcp
spaceship-domain-tools-mcp stdio

# Run Streamable HTTP MCP server (POST /mcp, GET /health)
spaceship-domain-tools-mcp serve --host 127.0.0.1 --port 8080 --api-key "$SPACESHIP_MCP_API_KEY"

# Print available MCP tools as JSON (filtered by active security policy)
spaceship-domain-tools-mcp list-tools

# Invoke a tool directly (`call` or `cli` alias)
spaceship-domain-tools-mcp call account --args '{"action":"security_policy"}'
spaceship-domain-tools-mcp cli domains --args '{"action":"list","take":10}'
spaceship-domain-tools-mcp call dns --args '{"action":"security_audit","domain":"example.com"}'
```

## MCP Server Usage

### Stdio (`mcpServers`)

```json
{
  "mcpServers": {
    "spaceship": {
      "command": "/path/to/spaceship-domain-tools-mcp",
      "args": ["stdio"],
      "env": {
        "SPACESHIP_API_KEY": "your-api-key",
        "SPACESHIP_API_SECRET": "your-api-secret",
        "SPACESHIP_MODE": "free-write"
      }
    }
  }
}
```

### Streamable HTTP

Start `spaceship-domain-tools-mcp serve --host 127.0.0.1 --port 8080 --api-key "$SPACESHIP_MCP_API_KEY"` and connect to `http://127.0.0.1:8080/mcp` (`GET /health` for health checks).

## Tools

Tools and action enums are dynamically filtered in `tools/list` and enforced on `tools/call` based on the active security policy:

| Tool | Cost Tier | Actions |
|---|---|---|
| `domains` | Free (paid/risky gated) | `list`, `get`, `check`, `set_nameservers`, `set_autorenew`, `set_lock`, `set_privacy`, `set_email_protection`, `set_contacts`, `personal_ns_list`, `personal_ns_get`, `personal_ns_save`, `personal_ns_delete`; paid: `register`, `renew`, `restore`; risky: `delete` |
| `dns` | Free | `get`, `set`, `delete`, `replace`, `security_audit`, `apply_security_preset`, `list_backups`, `restore_backup` |
| `transfers` | Free + paid `create` | `get`, `get_auth_code`; paid: `create` |
| `contacts` | Free | `get`, `save`, `save_attributes` |
| `account` | Free | `async_operation`, `security_policy` |
| `billing` | Paid only (hidden by default) | `domain_register`, `domain_renew`, `domain_restore`, `domain_transfer` |

## Operational Rules & Safety Guardrails

1. **Inspect policy first:** Prefer `account` with `{"action":"security_policy"}` first to inspect the active mode (`read-only`, `free-write`, `paid`, `full`), allowed/protected domains, and exposed actions.
2. **Always dry-run DNS mutations:** Use `dns` with `{"action":"set"}` (safe merge-write) or `{"action":"delete"}` with `"dryRun": true` before mutating production zones. Never use `dns.replace` unless explicitly requested.
3. **Protected records & backups:** Protected records (`@` MX/NS/SPF, `_dmarc`, `_domainkey`, `@` CAA) require `"force": true` after reviewing `dryRun` output. Automatic local backups are created before every DNS mutation (`dns.list_backups`, `dns.restore_backup`).
4. **Paid & destructive action confirmation:** Paid actions (`register`, `renew`, `restore`, `transfers.create`, `billing.*`) are hidden and blocked unless `SPACESHIP_ALLOW_PAID=1` / `SPACESHIP_MODE=paid|full`. Always confirm with the user before executing paid or destructive actions.
5. **Async operations:** Spaceship async operations return `asyncOperationId` — poll `account` with `{"action":"async_operation","operationId":"..."}` to check completion.
