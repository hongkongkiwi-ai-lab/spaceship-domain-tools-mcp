# Spaceship Domain Tools MCP

Fast Rust MCP server (`stdio`, Streamable HTTP `serve`, and direct `cli`/`call`) for Spaceship domains, safe merge-write DNS, contacts, transfers, and security guardrails against the [Spaceship API v1](https://docs.spaceship.dev).

See [SKILL.md](SKILL.md) for agent usage guidance and safety rules.

## Installation

```bash
cargo install --git https://github.com/hongkongkiwi-ai-lab/spaceship-domain-tools-mcp --locked
# or build locally:
cargo build --release
```

## Tools

Tools and action enums are dynamically filtered in `tools/list` (and enforced on `tools/call`) based on your security policy and feature filters:

| Tool | Cost Tier | Actions |
| --- | --- | --- |
| `domains` | Free (paid actions gated) | `list`, `get`, `check`, `set_nameservers`, `set_autorenew`, `set_lock`, `set_privacy`, `set_email_protection`, `set_contacts`, `personal_ns_list`, `personal_ns_get`, `personal_ns_save`, `personal_ns_delete`, + paid `register`, `renew`, `restore`, + risky `delete` |
| `dns` | Free | `get`, `set`, `delete`, `replace`, `security_audit`, `apply_security_preset`, `list_backups`, `restore_backup` |
| `transfers` | Free + paid `create` | `get`, `get_auth_code`, + paid `create` |
| `contacts` | Free | `get`, `save`, `save_attributes` |
| `account` | Free | `async_operation`, `security_policy` |
| `billing` | Paid only (hidden by default) | `domain_register`, `domain_renew`, `domain_restore`, `domain_transfer` |

## Mode Presets & Security Guardrails

Set `SPACESHIP_MODE` for instant role separation:

| `SPACESHIP_MODE` | Read | Free Write | Paid (`billing` / purchases) | Risky (`unlock`, `dns.replace`, `domains.delete`) |
| --- | --- | --- | --- | --- |
| `read-only` | Yes | No | No (hidden) | No (hidden) |
| `free-write` *(default)* | Yes | Yes | No (hidden) | Opt-in via env vars |
| `paid` | Yes | Yes | Yes (`billing` exposed) | Opt-in via env vars |
| `full` | Yes | Yes | Yes | Yes |

Key guardrail environment variables:
- `SPACESHIP_READ_ONLY=1`, `SPACESHIP_ALLOW_WRITE`, `SPACESHIP_ALLOW_DESTRUCTIVE`
- `SPACESHIP_ALLOW_PAID=1` / `SPACESHIP_ALLOW_PURCHASE=1`, `SPACESHIP_ALLOW_TRANSFER=1`, `SPACESHIP_ALLOW_UNLOCK=1`, `SPACESHIP_ALLOW_DNS_WRITE`, `SPACESHIP_ALLOW_DNS_REPLACE=1`, `SPACESHIP_ALLOW_DOMAIN_DELETE=1`
- `SPACESHIP_MAX_PURCHASE_USD` — spend cap in USD checked before paid actions
- `SPACESHIP_ALLOWED_DOMAINS`, `SPACESHIP_PROTECTED_DOMAINS` — comma-separated allowlist / denylist (supports `*.example.com`)
- `SPACESHIP_ENABLED_FEATURES` / `SPACESHIP_DISABLED_FEATURES` / `SPACESHIP_ENABLED_TOOLS` / `SPACESHIP_DISABLED_TOOLS` / `SPACESHIP_ENABLED_ACTIONS` / `SPACESHIP_DISABLED_ACTIONS`
- `SPACESHIP_BACKUP_DIR` (default `~/.local/share/spaceship-mcp/backups`), `SPACESHIP_DISABLE_BACKUPS=1`, `SPACESHIP_AUDIT_LOG`

## Credentials & Networking

| Variable | Required | Description |
| --- | --- | --- |
| `SPACESHIP_API_KEY` | Yes* | Spaceship API Key (`X-API-Key`) |
| `SPACESHIP_API_SECRET` | Yes* | Spaceship API Secret (`X-API-Secret`) |
| `SPACESHIP_API_BASE_URL` | No | Override base URL (default `https://spaceship.dev/api/v1`) |
| `SPACESHIP_PROXY_URL` | No* | Optional reverse proxy URL (forwards `Authorization: Bearer $SPACESHIP_PROXY_TOKEN`) |
| `SPACESHIP_PROXY_TOKEN` | No | Optional Bearer token for `SPACESHIP_PROXY_URL` |

Outbound HTTP/HTTPS/SOCKS proxy flags & env vars: `--proxy`, `--no-proxy`, `MCP_PROXY`, `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `SOCKS_PROXY`, `NO_PROXY`, `MCP_PROXY_INSECURE=1`.

## Hosting Modes & CLI Usage

```bash
# Stdio MCP Server (default)
spaceship-domain-tools-mcp

# Streamable HTTP MCP Server (POST /mcp, GET /health)
spaceship-domain-tools-mcp serve --host 0.0.0.0 --port 8080 --api-key "$SPACESHIP_MCP_API_KEY"

# Direct CLI
spaceship-domain-tools-mcp list-tools
spaceship-domain-tools-mcp cli domains --args '{"action":"list","take":10}'
spaceship-domain-tools-mcp call dns --args '{"action":"security_audit","domain":"example.com"}'
```

### MCP Client Configuration (`mcpServers`)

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

## Containers (Docker & Apple Container)

```bash
docker build -t spaceship-domain-tools-mcp .
docker run --rm -p 8080:8080 \
  -e SPACESHIP_API_KEY=... \
  -e SPACESHIP_API_SECRET=... \
  -e SPACESHIP_MCP_API_KEY=secret \
  spaceship-domain-tools-mcp
```
