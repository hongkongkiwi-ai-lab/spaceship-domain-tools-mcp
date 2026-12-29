use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::tools::DnsRecord;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessTier {
    Read,
    Write,
    Destructive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CostTier {
    Free,
    Paid,
}

#[derive(Debug, Clone, Copy)]
pub struct ActionSpec {
    pub tool: &'static str,
    pub action: &'static str,
    pub feature: &'static str,
    pub access: AccessTier,
    pub cost: CostTier,
}

pub const ACTION_SPECS: &[ActionSpec] = &[
    // domains
    ActionSpec {
        tool: "domains",
        action: "list",
        feature: "domains",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "domains",
        action: "get",
        feature: "domains",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "domains",
        action: "check",
        feature: "domains",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "domains",
        action: "set_nameservers",
        feature: "domains",
        access: AccessTier::Write,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "domains",
        action: "set_autorenew",
        feature: "domains",
        access: AccessTier::Write,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "domains",
        action: "set_lock",
        feature: "domains",
        access: AccessTier::Write,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "domains",
        action: "set_privacy",
        feature: "domains",
        access: AccessTier::Write,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "domains",
        action: "set_email_protection",
        feature: "domains",
        access: AccessTier::Write,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "domains",
        action: "set_contacts",
        feature: "domains",
        access: AccessTier::Write,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "domains",
        action: "personal_ns_list",
        feature: "personal_ns",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "domains",
        action: "personal_ns_get",
        feature: "personal_ns",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "domains",
        action: "personal_ns_save",
        feature: "personal_ns",
        access: AccessTier::Write,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "domains",
        action: "personal_ns_delete",
        feature: "personal_ns",
        access: AccessTier::Destructive,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "domains",
        action: "register",
        feature: "domains",
        access: AccessTier::Write,
        cost: CostTier::Paid,
    },
    ActionSpec {
        tool: "domains",
        action: "renew",
        feature: "domains",
        access: AccessTier::Write,
        cost: CostTier::Paid,
    },
    ActionSpec {
        tool: "domains",
        action: "restore",
        feature: "domains",
        access: AccessTier::Write,
        cost: CostTier::Paid,
    },
    ActionSpec {
        tool: "domains",
        action: "delete",
        feature: "domains",
        access: AccessTier::Destructive,
        cost: CostTier::Free,
    },
    // dns (all free)
    ActionSpec {
        tool: "dns",
        action: "get",
        feature: "dns",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "dns",
        action: "set",
        feature: "dns",
        access: AccessTier::Write,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "dns",
        action: "delete",
        feature: "dns",
        access: AccessTier::Destructive,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "dns",
        action: "replace",
        feature: "dns",
        access: AccessTier::Destructive,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "dns",
        action: "security_audit",
        feature: "dns_audit",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "dns",
        action: "apply_security_preset",
        feature: "dns_audit",
        access: AccessTier::Write,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "dns",
        action: "list_backups",
        feature: "backups",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "dns",
        action: "restore_backup",
        feature: "backups",
        access: AccessTier::Destructive,
        cost: CostTier::Free,
    },
    // transfers
    ActionSpec {
        tool: "transfers",
        action: "get",
        feature: "transfers",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "transfers",
        action: "get_auth_code",
        feature: "transfers",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "transfers",
        action: "create",
        feature: "transfers",
        access: AccessTier::Write,
        cost: CostTier::Paid,
    },
    // contacts
    ActionSpec {
        tool: "contacts",
        action: "get",
        feature: "contacts",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "contacts",
        action: "save",
        feature: "contacts",
        access: AccessTier::Write,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "contacts",
        action: "save_attributes",
        feature: "contacts",
        access: AccessTier::Write,
        cost: CostTier::Free,
    },
    // account
    ActionSpec {
        tool: "account",
        action: "async_operation",
        feature: "account",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    ActionSpec {
        tool: "account",
        action: "security_policy",
        feature: "account",
        access: AccessTier::Read,
        cost: CostTier::Free,
    },
    // billing (dedicated tool for ALL actions that cost money)
    ActionSpec {
        tool: "billing",
        action: "domain_register",
        feature: "billing",
        access: AccessTier::Write,
        cost: CostTier::Paid,
    },
    ActionSpec {
        tool: "billing",
        action: "domain_renew",
        feature: "billing",
        access: AccessTier::Write,
        cost: CostTier::Paid,
    },
    ActionSpec {
        tool: "billing",
        action: "domain_restore",
        feature: "billing",
        access: AccessTier::Write,
        cost: CostTier::Paid,
    },
    ActionSpec {
        tool: "billing",
        action: "domain_transfer",
        feature: "billing",
        access: AccessTier::Write,
        cost: CostTier::Paid,
    },
];

pub fn find_action_spec(tool: &str, action: &str) -> Option<&'static ActionSpec> {
    ACTION_SPECS
        .iter()
        .find(|s| s.tool == tool && s.action == action)
}

#[derive(Debug, Clone)]
pub struct SecurityPolicy {
    pub mode: String,
    pub read_only: bool,
    pub allow_write: bool,
    pub allow_destructive: bool,
    pub allow_purchase: bool,
    pub allow_transfer: bool,
    pub allow_unlock: bool,
    pub allow_dns_write: bool,
    pub allow_dns_replace: bool,
    pub allow_domain_delete: bool,
    pub enabled_features: Vec<String>,
    pub disabled_features: Vec<String>,
    pub enabled_actions: Vec<String>,
    pub disabled_actions: Vec<String>,
    pub allowed_domains: Vec<String>,
    pub protected_domains: Vec<String>,
    pub max_purchase_usd: Option<f64>,
    pub backup_dir: Option<PathBuf>,
    pub audit_log_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsZoneBackup {
    pub id: String,
    pub timestamp_unix: u64,
    pub domain: String,
    pub action: String,
    pub records: Vec<DnsRecord>,
}

fn parse_env_bool(env: &HashMap<String, String>, key: &str, default: bool) -> bool {
    match env.get(key).map(|s| s.trim()) {
        Some(v) if !v.is_empty() => {
            if v == "1" || v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("yes") {
                true
            } else if v == "0" || v.eq_ignore_ascii_case("false") || v.eq_ignore_ascii_case("no") {
                false
            } else {
                default
            }
        }
        _ => default,
    }
}

fn parse_csv_list(env: &HashMap<String, String>, key: &str) -> Vec<String> {
    env.get(key)
        .map(|raw| {
            raw.split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn matches_domain_pattern(domain: &str, pattern: &str) -> bool {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let p = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if p.is_empty() {
        return false;
    }
    if p == "*" {
        return true;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        d == suffix || d.ends_with(&format!(".{suffix}"))
    } else {
        d == p
    }
}

fn matches_action_pattern(tool: &str, action: &str, pattern: &str) -> bool {
    let full = format!("{tool}.{action}");
    if pattern == "*" || pattern == full || pattern == tool {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return full.starts_with(prefix);
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        return action == suffix;
    }
    false
}

impl SecurityPolicy {
    pub fn from_env(env: &HashMap<String, String>) -> Self {
        let mode_raw = env
            .get("SPACESHIP_MODE")
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "free-write".to_string());

        let read_only = mode_raw == "read-only"
            || mode_raw == "readonly"
            || parse_env_bool(env, "SPACESHIP_READ_ONLY", false);

        let allow_write = !read_only && parse_env_bool(env, "SPACESHIP_ALLOW_WRITE", true);
        let allow_destructive =
            !read_only && allow_write && parse_env_bool(env, "SPACESHIP_ALLOW_DESTRUCTIVE", true);

        let mode_allows_paid = mode_raw == "full" || mode_raw == "paid" || mode_raw == "full-paid";
        let allow_purchase_flag = parse_env_bool(
            env,
            "SPACESHIP_ALLOW_PURCHASE",
            parse_env_bool(env, "SPACESHIP_ALLOW_PAID", mode_allows_paid),
        );
        let allow_purchase = !read_only && allow_write && allow_purchase_flag;

        let mode_allows_risky = mode_raw == "full";
        let allow_transfer = !read_only
            && allow_write
            && parse_env_bool(env, "SPACESHIP_ALLOW_TRANSFER", mode_allows_paid);
        let allow_unlock = !read_only
            && allow_write
            && parse_env_bool(env, "SPACESHIP_ALLOW_UNLOCK", mode_allows_risky);
        let allow_dns_write =
            !read_only && allow_write && parse_env_bool(env, "SPACESHIP_ALLOW_DNS_WRITE", true);
        let allow_dns_replace = !read_only
            && allow_destructive
            && allow_dns_write
            && parse_env_bool(env, "SPACESHIP_ALLOW_DNS_REPLACE", mode_allows_risky);
        let allow_domain_delete = !read_only
            && allow_destructive
            && parse_env_bool(env, "SPACESHIP_ALLOW_DOMAIN_DELETE", mode_allows_risky);

        let disable_backups = parse_env_bool(env, "SPACESHIP_DISABLE_BACKUPS", false);
        let backup_dir = if disable_backups {
            None
        } else if let Some(dir) = env
            .get("SPACESHIP_BACKUP_DIR")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            Some(PathBuf::from(dir))
        } else {
            env.get("HOME")
                .map(|h| PathBuf::from(h).join(".local/share/spaceship-mcp/backups"))
        };

        let audit_log_path = env
            .get("SPACESHIP_AUDIT_LOG")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);

        let max_purchase_usd = env
            .get("SPACESHIP_MAX_PURCHASE_USD")
            .and_then(|s| s.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v >= 0.0);

        let mut enabled_features = parse_csv_list(env, "SPACESHIP_ENABLED_FEATURES");
        enabled_features.extend(parse_csv_list(env, "SPACESHIP_ENABLED_TOOLS"));
        let mut disabled_features = parse_csv_list(env, "SPACESHIP_DISABLED_FEATURES");
        disabled_features.extend(parse_csv_list(env, "SPACESHIP_DISABLED_TOOLS"));

        Self {
            mode: if read_only {
                "read-only".into()
            } else {
                mode_raw
            },
            read_only,
            allow_write,
            allow_destructive,
            allow_purchase,
            allow_transfer,
            allow_unlock,
            allow_dns_write,
            allow_dns_replace,
            allow_domain_delete,
            enabled_features,
            disabled_features,
            enabled_actions: parse_csv_list(env, "SPACESHIP_ENABLED_ACTIONS"),
            disabled_actions: parse_csv_list(env, "SPACESHIP_DISABLED_ACTIONS"),
            allowed_domains: parse_csv_list(env, "SPACESHIP_ALLOWED_DOMAINS"),
            protected_domains: parse_csv_list(env, "SPACESHIP_PROTECTED_DOMAINS"),
            max_purchase_usd,
            backup_dir,
            audit_log_path,
        }
    }

    pub fn is_action_exposed(&self, tool: &str, action: &str) -> bool {
        let Some(spec) = find_action_spec(tool, action) else {
            return false;
        };

        if !self.enabled_features.is_empty()
            && !self
                .enabled_features
                .iter()
                .any(|f| f == spec.tool || f == spec.feature || f == "*")
        {
            return false;
        }
        if self
            .disabled_features
            .iter()
            .any(|f| f == spec.tool || f == spec.feature || f == "*")
        {
            return false;
        }

        if !self.enabled_actions.is_empty()
            && !self
                .enabled_actions
                .iter()
                .any(|p| matches_action_pattern(tool, action, p))
        {
            return false;
        }
        if self
            .disabled_actions
            .iter()
            .any(|p| matches_action_pattern(tool, action, p))
        {
            return false;
        }

        match spec.access {
            AccessTier::Read => {}
            AccessTier::Write => {
                if self.read_only || !self.allow_write {
                    return false;
                }
            }
            AccessTier::Destructive => {
                if self.read_only || !self.allow_destructive {
                    return false;
                }
            }
        }

        if spec.cost == CostTier::Paid {
            let is_transfer = (tool == "transfers" && action == "create")
                || (tool == "billing" && action == "domain_transfer");
            if is_transfer {
                if !self.allow_transfer {
                    return false;
                }
            } else if !self.allow_purchase {
                return false;
            }
        }

        if tool == "dns" && spec.access != AccessTier::Read && !self.allow_dns_write {
            return false;
        }
        if tool == "dns" && action == "replace" && !self.allow_dns_replace {
            return false;
        }
        if tool == "domains" && action == "delete" && !self.allow_domain_delete {
            return false;
        }

        true
    }

    pub fn exposed_actions_for_tool(&self, tool: &str) -> Vec<&'static str> {
        ACTION_SPECS
            .iter()
            .filter(|s| s.tool == tool && self.is_action_exposed(s.tool, s.action))
            .map(|s| s.action)
            .collect()
    }

    pub fn tool_is_read_only(&self, tool: &str) -> bool {
        ACTION_SPECS
            .iter()
            .filter(|s| s.tool == tool && self.is_action_exposed(s.tool, s.action))
            .all(|s| s.access == AccessTier::Read)
    }

    pub fn tool_has_destructive(&self, tool: &str) -> bool {
        ACTION_SPECS
            .iter()
            .filter(|s| s.tool == tool && self.is_action_exposed(s.tool, s.action))
            .any(|s| s.access == AccessTier::Destructive || s.cost == CostTier::Paid)
    }

    pub fn check_action_allowed(&self, tool: &str, action: &str) -> Result<(), String> {
        let Some(spec) = find_action_spec(tool, action) else {
            return Ok(());
        };
        if !self.enabled_features.is_empty()
            && !self
                .enabled_features
                .iter()
                .any(|f| f == spec.tool || f == spec.feature || f == "*")
        {
            return Err(format!(
                "Action '{tool}.{action}' is disabled: feature '{}' is not in SPACESHIP_ENABLED_FEATURES / SPACESHIP_ENABLED_TOOLS.",
                spec.feature
            ));
        }
        if self
            .disabled_features
            .iter()
            .any(|f| f == spec.tool || f == spec.feature || f == "*")
        {
            return Err(format!(
                "Action '{tool}.{action}' is disabled by SPACESHIP_DISABLED_FEATURES / SPACESHIP_DISABLED_TOOLS."
            ));
        }
        if !self.enabled_actions.is_empty()
            && !self
                .enabled_actions
                .iter()
                .any(|p| matches_action_pattern(tool, action, p))
        {
            return Err(format!(
                "Action '{tool}.{action}' is not in SPACESHIP_ENABLED_ACTIONS."
            ));
        }
        if self
            .disabled_actions
            .iter()
            .any(|p| matches_action_pattern(tool, action, p))
        {
            return Err(format!(
                "Action '{tool}.{action}' is blocked by SPACESHIP_DISABLED_ACTIONS."
            ));
        }
        if spec.access != AccessTier::Read && (self.read_only || !self.allow_write) {
            return Err(format!(
                "Action '{tool}.{action}' is blocked because server is in read-only mode (SPACESHIP_READ_ONLY=1 or SPACESHIP_MODE=read-only)."
            ));
        }
        if spec.access == AccessTier::Destructive && !self.allow_destructive {
            return Err(format!(
                "Action '{tool}.{action}' is blocked because SPACESHIP_ALLOW_DESTRUCTIVE=0."
            ));
        }
        Ok(())
    }

    pub fn summary(&self) -> Value {
        json!({
            "mode": self.mode,
            "readOnly": self.read_only,
            "allowWrite": self.allow_write,
            "allowDestructive": self.allow_destructive,
            "allowPurchase": self.allow_purchase,
            "allowTransfer": self.allow_transfer,
            "allowUnlock": self.allow_unlock,
            "allowDnsWrite": self.allow_dns_write,
            "allowDnsReplace": self.allow_dns_replace,
            "allowDomainDelete": self.allow_domain_delete,
            "enabledFeatures": self.enabled_features,
            "disabledFeatures": self.disabled_features,
            "enabledActions": self.enabled_actions,
            "disabledActions": self.disabled_actions,
            "allowedDomains": self.allowed_domains,
            "protectedDomains": self.protected_domains,
            "maxPurchaseUsd": self.max_purchase_usd,
            "backupsEnabled": self.backup_dir.is_some(),
            "backupDir": self.backup_dir.as_ref().map(|p| p.display().to_string()),
            "auditLogEnabled": self.audit_log_path.is_some(),
            "auditLogPath": self.audit_log_path.as_ref().map(|p| p.display().to_string()),
            "exposedTools": {
                "domains": self.exposed_actions_for_tool("domains"),
                "dns": self.exposed_actions_for_tool("dns"),
                "transfers": self.exposed_actions_for_tool("transfers"),
                "contacts": self.exposed_actions_for_tool("contacts"),
                "account": self.exposed_actions_for_tool("account"),
                "billing": self.exposed_actions_for_tool("billing"),
            }
        })
    }

    pub fn check_domain_scope(&self, action: &str, domain: &str) -> Result<(), String> {
        if !self.allowed_domains.is_empty()
            && !self
                .allowed_domains
                .iter()
                .any(|p| matches_domain_pattern(domain, p))
        {
            return Err(format!(
                "Action '{action}' blocked for '{domain}': domain is not in SPACESHIP_ALLOWED_DOMAINS."
            ));
        }
        if self
            .protected_domains
            .iter()
            .any(|p| matches_domain_pattern(domain, p))
        {
            return Err(format!(
                "Action '{action}' blocked for '{domain}': domain is protected by SPACESHIP_PROTECTED_DOMAINS."
            ));
        }
        Ok(())
    }

    pub fn check_mutation(&self, action: &str, domain: Option<&str>) -> Result<(), String> {
        if self.read_only || !self.allow_write {
            return Err(format!(
                "Action '{action}' is blocked because read-only mode is enabled."
            ));
        }
        if let Some(d) = domain {
            self.check_domain_scope(action, d)?;
        }
        Ok(())
    }

    pub fn check_purchase(
        &self,
        action: &str,
        domain: Option<&str>,
        estimated_usd: Option<f64>,
    ) -> Result<(), String> {
        self.check_mutation(action, domain)?;
        if !self.allow_purchase {
            return Err(format!(
                "Action '{action}' is disabled for safety (costs money). Set SPACESHIP_ALLOW_PAID=1 to enable paid actions."
            ));
        }
        if let Some(cap) = self.max_purchase_usd {
            let Some(cost) = estimated_usd else {
                return Err(format!(
                    "Action '{action}' blocked: SPACESHIP_MAX_PURCHASE_USD (${cap:.2}) is configured, so 'estimatedCostUsd' is required."
                ));
            };
            if cost > cap {
                return Err(format!(
                    "Action '{action}' blocked: estimated cost ${cost:.2} exceeds SPACESHIP_MAX_PURCHASE_USD (${cap:.2})."
                ));
            }
        }
        Ok(())
    }

    pub fn check_transfer(&self, domain: &str, estimated_usd: Option<f64>) -> Result<(), String> {
        self.check_mutation("transfers.create", Some(domain))?;
        if !self.allow_transfer {
            return Err(
                "Action 'transfers.create' is disabled for safety (costs money). Set SPACESHIP_ALLOW_TRANSFER=1 to enable domain transfers."
                    .to_string(),
            );
        }
        if let Some(cap) = self.max_purchase_usd {
            let Some(cost) = estimated_usd else {
                return Err(format!(
                    "Action 'transfers.create' blocked: SPACESHIP_MAX_PURCHASE_USD (${cap:.2}) is configured, so 'estimatedCostUsd' is required."
                ));
            };
            if cost > cap {
                return Err(format!(
                    "Action 'transfers.create' blocked: estimated cost ${cost:.2} exceeds SPACESHIP_MAX_PURCHASE_USD (${cap:.2})."
                ));
            }
        }
        Ok(())
    }

    pub fn check_unlock(&self, domain: &str) -> Result<(), String> {
        self.check_mutation("domains.set_lock(unlock)", Some(domain))?;
        if !self.allow_unlock {
            return Err(
                "Unlocking transfer lock is disabled for safety. Set SPACESHIP_ALLOW_UNLOCK=1 to allow unlocking domains."
                    .to_string(),
            );
        }
        Ok(())
    }

    pub fn check_domain_delete(&self, domain: &str) -> Result<(), String> {
        self.check_mutation("domains.delete", Some(domain))?;
        if !self.allow_domain_delete {
            return Err(
                "Deleting domains is disabled for safety. Set SPACESHIP_ALLOW_DOMAIN_DELETE=1 to allow deleting domains."
                    .to_string(),
            );
        }
        Ok(())
    }

    pub fn check_dns_write(
        &self,
        action: &str,
        domain: &str,
        is_replace: bool,
    ) -> Result<(), String> {
        self.check_mutation(action, Some(domain))?;
        if !self.allow_dns_write {
            return Err(format!(
                "Action '{action}' is disabled because SPACESHIP_ALLOW_DNS_WRITE=0."
            ));
        }
        if is_replace && !self.allow_dns_replace {
            return Err(format!(
                "Action '{action}' is disabled for safety (full-zone replacement can wipe records). Use 'dns.set' / 'dns.delete' for safe merge-writes, or set SPACESHIP_ALLOW_DNS_REPLACE=1."
            ));
        }
        Ok(())
    }

    pub fn write_audit(
        &self,
        tool: &str,
        action: &str,
        domain: Option<&str>,
        dry_run: bool,
        ok: bool,
        error: Option<&str>,
    ) {
        let Some(ref path) = self.audit_log_path else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let entry = json!({
            "timestampUnix": unix_timestamp(),
            "tool": tool,
            "action": action,
            "domain": domain,
            "dryRun": dry_run,
            "ok": ok,
            "error": error,
        });
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(file, "{entry}");
        }
    }

    pub fn backup_dns_zone(
        &self,
        domain: &str,
        action: &str,
        records: &[DnsRecord],
    ) -> Result<Option<String>, String> {
        let Some(ref dir) = self.backup_dir else {
            return Ok(None);
        };
        fs::create_dir_all(dir)
            .map_err(|e| format!("Failed to create DNS backup dir {}: {e}", dir.display()))?;
        let ts = unix_timestamp();
        let safe_domain: String = domain
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '.' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let id = format!("{safe_domain}-{ts}");
        let mut path = dir.join(format!("{id}.json"));
        let mut suffix = 1u32;
        while path.exists() {
            path = dir.join(format!("{id}-{suffix}.json"));
            suffix += 1;
        }
        let final_id = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(&id)
            .to_string();
        let backup = DnsZoneBackup {
            id: final_id,
            timestamp_unix: ts,
            domain: domain.to_string(),
            action: action.to_string(),
            records: records.to_vec(),
        };
        let content = serde_json::to_string_pretty(&backup)
            .map_err(|e| format!("Failed to serialize DNS backup: {e}"))?;
        fs::write(&path, content)
            .map_err(|e| format!("Failed to write DNS backup {}: {e}", path.display()))?;
        Ok(Some(path.display().to_string()))
    }

    pub fn list_dns_backups(&self, domain_filter: Option<&str>) -> Result<Vec<Value>, String> {
        let Some(ref dir) = self.backup_dir else {
            return Ok(Vec::new());
        };
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut entries: Vec<(u64, Value)> = Vec::new();
        let read_dir = fs::read_dir(dir)
            .map_err(|e| format!("Failed to read backup dir {}: {e}", dir.display()))?;
        for entry in read_dir.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Ok(raw) = fs::read_to_string(&path) else {
                continue;
            };
            let Ok(b) = serde_json::from_str::<DnsZoneBackup>(&raw) else {
                continue;
            };
            if let Some(filter) = domain_filter
                && !b.domain.eq_ignore_ascii_case(filter)
            {
                continue;
            }
            entries.push((
                b.timestamp_unix,
                json!({
                    "id": b.id,
                    "timestampUnix": b.timestamp_unix,
                    "domain": b.domain,
                    "action": b.action,
                    "recordCount": b.records.len(),
                    "path": path.display().to_string(),
                }),
            ));
        }
        entries.sort_by_key(|b| std::cmp::Reverse(b.0));
        Ok(entries.into_iter().map(|(_, v)| v).collect())
    }

    pub fn load_dns_backup(&self, backup_ref: &str) -> Result<DnsZoneBackup, String> {
        let Some(ref dir) = self.backup_dir else {
            return Err("DNS backups are disabled.".to_string());
        };
        let canonical_dir = fs::canonicalize(dir).map_err(|e| {
            format!(
                "DNS backup directory {} is not accessible: {e}",
                dir.display()
            )
        })?;
        let trimmed = backup_ref.trim();
        if trimmed.is_empty() {
            return Err("Missing 'backupId'.".to_string());
        }
        let candidate = Path::new(trimmed);
        let resolved = if candidate.is_absolute() && candidate.exists() {
            fs::canonicalize(candidate)
                .map_err(|e| format!("Failed to resolve DNS backup '{backup_ref}': {e}"))?
        } else {
            if candidate.components().any(|c| {
                matches!(
                    c,
                    std::path::Component::ParentDir | std::path::Component::RootDir
                )
            }) {
                return Err(format!("Invalid DNS backup reference '{backup_ref}'."));
            }
            let with_ext = dir.join(trimmed);
            let with_json = dir.join(format!("{trimmed}.json"));
            let target = if with_ext.exists() {
                with_ext
            } else if with_json.exists() {
                with_json
            } else {
                return Err(format!("DNS backup '{backup_ref}' not found."));
            };
            fs::canonicalize(&target)
                .map_err(|e| format!("Failed to resolve DNS backup '{backup_ref}': {e}"))?
        };
        if !resolved.starts_with(&canonical_dir) {
            return Err(format!(
                "DNS backup '{backup_ref}' is outside the configured backup directory."
            ));
        }
        let raw = fs::read_to_string(&resolved)
            .map_err(|e| format!("Failed to read DNS backup {}: {e}", resolved.display()))?;
        serde_json::from_str::<DnsZoneBackup>(&raw)
            .map_err(|e| format!("Failed to parse DNS backup {}: {e}", resolved.display()))
    }
}

pub fn is_protected_dns_record(rec: &DnsRecord) -> Option<&'static str> {
    let rtype = rec.record_type.to_ascii_uppercase();
    let name = rec.name.trim().to_ascii_lowercase();
    let addr = rec.value.trim().to_ascii_lowercase();
    if name == "@" && rtype == "MX" {
        return Some("root MX mail routing record");
    }
    if name == "@" && rtype == "NS" {
        return Some("root NS delegation record");
    }
    if name == "@" && rtype == "TXT" && addr.starts_with("v=spf1") {
        return Some("root SPF email authentication record");
    }
    if name == "_dmarc" && rtype == "TXT" {
        return Some("DMARC email authentication record");
    }
    if name.contains("_domainkey") && (rtype == "TXT" || rtype == "CNAME") {
        return Some("DKIM email signing record");
    }
    if name == "@" && rtype == "CAA" {
        return Some("CAA certificate issuance policy record");
    }
    None
}

pub fn record_key(rec: &DnsRecord) -> (String, String, String, Option<u32>) {
    (
        rec.name.to_ascii_lowercase(),
        rec.record_type.to_ascii_uppercase(),
        rec.value.clone(),
        rec.preference,
    )
}

pub fn find_protected_record_impacts(existing: &[DnsRecord], next: &[DnsRecord]) -> Vec<Value> {
    let mut impacts = Vec::new();
    for old in existing {
        let Some(reason) = is_protected_dns_record(old) else {
            continue;
        };
        let still_present = next.iter().any(|n| record_key(n) == record_key(old));
        if !still_present {
            impacts.push(json!({
                "reason": reason,
                "record": old,
            }));
        }
    }
    impacts
}

pub fn diff_dns_records(existing: &[DnsRecord], next: &[DnsRecord]) -> Value {
    let added: Vec<&DnsRecord> = next
        .iter()
        .filter(|n| {
            !existing
                .iter()
                .any(|e| record_key(e) == record_key(n) && e.ttl == n.ttl)
        })
        .collect();
    let removed: Vec<&DnsRecord> = existing
        .iter()
        .filter(|e| !next.iter().any(|n| record_key(n) == record_key(e)))
        .collect();
    json!({
        "beforeCount": existing.len(),
        "afterCount": next.len(),
        "addedOrModified": added,
        "removedOrReplaced": removed,
    })
}

pub fn audit_dns_security(domain: &str, records: &[DnsRecord]) -> Value {
    let mut checks: Vec<Value> = Vec::new();
    let mut recommendations: Vec<String> = Vec::new();
    let mut score: i32 = 100;

    let spf_records: Vec<&DnsRecord> = records
        .iter()
        .filter(|r| {
            r.name.trim() == "@"
                && r.record_type.eq_ignore_ascii_case("TXT")
                && r.value.trim().to_ascii_lowercase().starts_with("v=spf1")
        })
        .collect();
    if spf_records.is_empty() {
        score -= 20;
        checks.push(json!({
            "check": "SPF",
            "status": "missing",
            "severity": "medium",
            "detail": "No root TXT record starting with v=spf1 found."
        }));
        recommendations.push(
            "Add an SPF record (use dns.apply_security_preset with preset 'spf' or 'parked_email')."
                .into(),
        );
    } else if spf_records.len() > 1 {
        score -= 25;
        checks.push(json!({
            "check": "SPF",
            "status": "fail",
            "severity": "high",
            "detail": format!("Found {} SPF records at @; RFC 7208 forbids multiple SPF records (causes PermError).", spf_records.len()),
            "records": spf_records,
        }));
        recommendations
            .push("Consolidate multiple SPF TXT records into a single 'v=spf1 ...' record.".into());
    } else {
        let spf = spf_records[0].value.trim();
        let lower = spf.to_ascii_lowercase();
        if lower.contains("+all") {
            score -= 30;
            checks.push(json!({
                "check": "SPF",
                "status": "fail",
                "severity": "critical",
                "detail": "SPF uses '+all', allowing any server on the internet to spoof email from this domain.",
                "record": spf,
            }));
            recommendations.push(
                "Replace '+all' with '~all' or '-all' in your SPF record immediately.".into(),
            );
        } else if lower.contains("?all") {
            score -= 10;
            checks.push(json!({
                "check": "SPF",
                "status": "warn",
                "severity": "low",
                "detail": "SPF uses neutral '?all'; consider '~all' (softfail) or '-all' (hardfail).",
                "record": spf,
            }));
        } else {
            checks.push(json!({
                "check": "SPF",
                "status": "pass",
                "severity": "ok",
                "detail": "Valid single SPF record configured.",
                "record": spf,
            }));
        }
    }

    let dmarc_records: Vec<&DnsRecord> = records
        .iter()
        .filter(|r| {
            r.name.trim().eq_ignore_ascii_case("_dmarc")
                && r.record_type.eq_ignore_ascii_case("TXT")
                && r.value.trim().to_ascii_lowercase().starts_with("v=dmarc1")
        })
        .collect();
    if dmarc_records.is_empty() {
        score -= 20;
        checks.push(json!({
            "check": "DMARC",
            "status": "missing",
            "severity": "medium",
            "detail": "No _dmarc TXT record found."
        }));
        recommendations.push(
            "Add a _dmarc TXT record ('dns.apply_security_preset' with preset 'dmarc').".into(),
        );
    } else if dmarc_records.len() > 1 {
        score -= 15;
        checks.push(json!({
            "check": "DMARC",
            "status": "fail",
            "severity": "high",
            "detail": format!("Found {} _dmarc TXT records; only one should exist.", dmarc_records.len())
        }));
    } else {
        let dmarc = dmarc_records[0].value.trim();
        let lower = dmarc.to_ascii_lowercase();
        let has_rua = lower.contains("rua=");
        if lower.contains("p=none") {
            score -= 10;
            checks.push(json!({
                "check": "DMARC",
                "status": "warn",
                "severity": "low",
                "detail": "DMARC is in monitor-only mode (p=none); consider upgrading to p=quarantine or p=reject.",
                "hasRua": has_rua,
                "record": dmarc,
            }));
        } else if lower.contains("p=quarantine") || lower.contains("p=reject") {
            checks.push(json!({
                "check": "DMARC",
                "status": "pass",
                "severity": "ok",
                "detail": "Enforcing DMARC policy configured.",
                "hasRua": has_rua,
                "record": dmarc,
            }));
        } else {
            score -= 15;
            checks.push(json!({
                "check": "DMARC",
                "status": "warn",
                "severity": "medium",
                "detail": "DMARC record missing clear p= policy tag.",
                "record": dmarc,
            }));
        }
    }

    let dkim_records: Vec<&DnsRecord> = records
        .iter()
        .filter(|r| {
            r.name.to_ascii_lowercase().contains("_domainkey")
                && (r.record_type.eq_ignore_ascii_case("TXT")
                    || r.record_type.eq_ignore_ascii_case("CNAME"))
        })
        .collect();
    if dkim_records.is_empty() {
        checks.push(json!({
            "check": "DKIM",
            "status": "info",
            "severity": "info",
            "detail": "No DKIM records found in zone (ignore if domain does not send email)."
        }));
    } else {
        checks.push(json!({
            "check": "DKIM",
            "status": "pass",
            "severity": "ok",
            "detail": format!("Found {} DKIM selector record(s).", dkim_records.len())
        }));
    }

    let caa_records: Vec<&DnsRecord> = records
        .iter()
        .filter(|r| r.record_type.eq_ignore_ascii_case("CAA"))
        .collect();
    if caa_records.is_empty() {
        score -= 10;
        checks.push(json!({
            "check": "CAA",
            "status": "missing",
            "severity": "low",
            "detail": "No CAA records found; any Certificate Authority can issue TLS certificates for this domain."
        }));
        recommendations
            .push("Add a CAA record ('dns.apply_security_preset' with preset 'caa', e.g. letsencrypt.org).".into());
    } else {
        checks.push(json!({
            "check": "CAA",
            "status": "pass",
            "severity": "ok",
            "detail": format!("Found {} CAA record(s) restricting certificate issuance.", caa_records.len())
        }));
    }

    let mta_sts = records.iter().any(|r| {
        r.name.trim().eq_ignore_ascii_case("_mta-sts")
            && r.record_type.eq_ignore_ascii_case("TXT")
            && r.value.trim().to_ascii_lowercase().starts_with("v=stsv1")
    });
    checks.push(json!({
        "check": "MTA-STS",
        "status": if mta_sts { "pass" } else { "info" },
        "severity": if mta_sts { "ok" } else { "info" },
        "detail": if mta_sts { "MTA-STS TXT record present." } else { "No _mta-sts TXT record present (optional TLS enforcement for inbound SMTP)." }
    }));

    if records
        .iter()
        .any(|r| r.name.trim() == "@" && r.record_type.eq_ignore_ascii_case("CNAME"))
    {
        score -= 10;
        checks.push(json!({
            "check": "ApexCNAME",
            "status": "warn",
            "severity": "medium",
            "detail": "CNAME record found at zone apex (@), which conflicts with NS/MX/TXT records; ALIAS is safer."
        }));
    }

    let final_score = score.clamp(0, 100);
    let grade = match final_score {
        90..=100 => "A",
        80..=89 => "B",
        70..=79 => "C",
        60..=69 => "D",
        _ => "F",
    };

    json!({
        "domain": domain,
        "score": final_score,
        "grade": grade,
        "recordCount": records.len(),
        "checks": checks,
        "recommendations": recommendations,
    })
}

pub fn build_security_preset_records(
    domain: &str,
    preset: &str,
    args: &Value,
) -> Result<Vec<Value>, String> {
    match preset {
        "caa" => {
            let ca = args
                .get("ca")
                .and_then(|v| v.as_str())
                .unwrap_or("letsencrypt.org");
            let mut recs = vec![json!({
                "name": "@",
                "type": "CAA",
                "value": format!("0 issue \"{ca}\""),
                "ttl": 1800,
                "append": true
            })];
            if let Some(wild) = args.get("issuewild").and_then(|v| v.as_str()) {
                recs.push(json!({
                    "name": "@",
                    "type": "CAA",
                    "value": format!("0 issuewild \"{wild}\""),
                    "ttl": 1800,
                    "append": true
                }));
            }
            if let Some(iodef) = args.get("iodef").and_then(|v| v.as_str()) {
                recs.push(json!({
                    "name": "@",
                    "type": "CAA",
                    "value": format!("0 iodef \"{iodef}\""),
                    "ttl": 1800,
                    "append": true
                }));
            }
            Ok(recs)
        }
        "spf" => {
            let includes: Vec<String> = args
                .get("includes")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str())
                        .map(|s| format!("include:{s}"))
                        .collect()
                })
                .unwrap_or_default();
            let qualifier = args
                .get("qualifier")
                .and_then(|v| v.as_str())
                .unwrap_or("~all");
            let value = if includes.is_empty() {
                format!("v=spf1 {qualifier}")
            } else {
                format!("v=spf1 {} {qualifier}", includes.join(" "))
            };
            Ok(vec![json!({
                "name": "@",
                "type": "TXT",
                "value": value,
                "ttl": 1800,
                "append": true
            })])
        }
        "dmarc" => {
            let policy = args
                .get("policy")
                .and_then(|v| v.as_str())
                .unwrap_or("quarantine");
            let pct = args.get("pct").and_then(|v| v.as_u64()).unwrap_or(100);
            let mut parts = vec![
                "v=DMARC1".to_string(),
                format!("p={policy}"),
                format!("pct={pct}"),
            ];
            if let Some(rua) = args.get("rua").and_then(|v| v.as_str()) {
                let rua_val = if rua.starts_with("mailto:") {
                    rua.to_string()
                } else {
                    format!("mailto:{rua}")
                };
                parts.push(format!("rua={rua_val}"));
            } else {
                parts.push(format!("rua=mailto:dmarc@{domain}"));
            }
            if let Some(ruf) = args.get("ruf").and_then(|v| v.as_str()) {
                let ruf_val = if ruf.starts_with("mailto:") {
                    ruf.to_string()
                } else {
                    format!("mailto:{ruf}")
                };
                parts.push(format!("ruf={ruf_val}"));
            }
            Ok(vec![json!({
                "name": "_dmarc",
                "type": "TXT",
                "value": format!("{};", parts.join("; ")),
                "ttl": 1800,
                "append": false
            })])
        }
        "parked_email" => Ok(vec![
            json!({
                "name": "@",
                "type": "TXT",
                "value": "v=spf1 -all",
                "ttl": 1800,
                "append": true
            }),
            json!({
                "name": "_dmarc",
                "type": "TXT",
                "value": "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s;",
                "ttl": 1800,
                "append": false
            }),
        ]),
        other => Err(format!(
            "Unknown security preset '{other}'. Valid presets: caa, spf, dmarc, parked_email."
        )),
    }
}
