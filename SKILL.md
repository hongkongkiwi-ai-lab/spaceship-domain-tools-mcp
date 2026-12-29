---
name: spaceship-domain-tools-mcp
description: Manage Spaceship domains, DNS records, transfers, contacts, and DNS security audits via spaceship-domain-tools-mcp.
---

# Spaceship Domain Tools MCP Skill

1. Prefer `account` with `{"action":"security_policy"}` first to inspect active mode (`read-only`, `free-write`, `paid`, `full`), allowed/protected domains, and exposed actions.
2. Always use `dns` with `{"action":"set"}` (safe merge-write) or `{"action":"delete"}` with `"dryRun": true` before mutating production zones. Never use `dns.replace` unless explicitly requested.
3. Protected records (`@` MX/NS/SPF, `_dmarc`, `_domainkey`, `@` CAA) require `"force": true` after reviewing `dryRun` output. Automatic local backups are created before every DNS mutation (`dns.list_backups`, `dns.restore_backup`).
4. Paid actions (`register`, `renew`, `restore`, `transfers.create`, `billing.*`) are hidden and blocked unless `SPACESHIP_ALLOW_PAID=1` / `SPACESHIP_MODE=paid|full`. Always confirm with the user before executing paid or destructive actions.
5. Spaceship async operations return `asyncOperationId` — poll `account` with `{"action":"async_operation","operationId":"..."}` to check completion.
