use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::security::{
    SecurityPolicy, audit_dns_security, build_security_preset_records, diff_dns_records,
    find_protected_record_impacts, record_key,
};
use crate::spaceship::{SpaceshipClient, normalize_domain, percent_encode};
use crate::tools_extra::{handle_account, handle_billing, handle_contacts, handle_transfers};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DnsRecord {
    pub name: String,
    #[serde(rename = "type")]
    pub record_type: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preference: Option<u32>,
    #[serde(default = "default_ttl")]
    pub ttl: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flag: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u32>,
}

fn default_ttl() -> u32 {
    3600
}

pub fn arg_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(|v| v.as_str())
}

pub fn arg_u64(args: &Value, key: &str) -> Option<u64> {
    args.get(key).and_then(|v| v.as_u64())
}

pub fn arg_bool(args: &Value, key: &str) -> Option<bool> {
    args.get(key).and_then(|v| v.as_bool())
}

pub fn arg_f64(args: &Value, key: &str) -> Option<f64> {
    args.get(key).and_then(|v| v.as_f64())
}

/// Converts a Spaceship API DNS record JSON item into our normalized `DnsRecord`.
pub fn parse_spaceship_record(item: &Value) -> Option<DnsRecord> {
    let record_type = item.get("type")?.as_str()?.to_ascii_uppercase();
    let name = item
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("@")
        .to_string();
    let ttl = item
        .get("ttl")
        .and_then(|v| v.as_u64())
        .map(|v| v as u32)
        .unwrap_or(3600);

    let (value, preference, flag, tag, port, weight, priority) = match record_type.as_str() {
        "A" | "AAAA" => (
            item.get("address")
                .or_else(|| item.get("value"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            None,
            None,
            None,
            None,
            None,
            None,
        ),
        "CNAME" => (
            item.get("cname")
                .or_else(|| item.get("value"))
                .or_else(|| item.get("address"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            None,
            None,
            None,
            None,
            None,
            None,
        ),
        "ALIAS" => (
            item.get("aliasName")
                .or_else(|| item.get("value"))
                .or_else(|| item.get("address"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            None,
            None,
            None,
            None,
            None,
            None,
        ),
        "NS" => (
            item.get("nameserver")
                .or_else(|| item.get("value"))
                .or_else(|| item.get("address"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            None,
            None,
            None,
            None,
            None,
            None,
        ),
        "MX" => (
            item.get("exchange")
                .or_else(|| item.get("value"))
                .or_else(|| item.get("address"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            item.get("preference")
                .or_else(|| item.get("mxPref"))
                .and_then(|v| v.as_u64())
                .map(|v| v as u32),
            None,
            None,
            None,
            None,
            None,
        ),
        "PTR" => (
            item.get("pointer")
                .or_else(|| item.get("value"))
                .or_else(|| item.get("address"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            None,
            None,
            None,
            None,
            None,
            None,
        ),
        "CAA" => {
            let f = item.get("flag").and_then(|v| v.as_u64()).map(|v| v as u32);
            let t = item
                .get("tag")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let val = item
                .get("value")
                .or_else(|| item.get("address"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            (val, None, f, t, None, None, None)
        }
        "SRV" => (
            item.get("target")
                .or_else(|| item.get("value"))
                .or_else(|| item.get("address"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            None,
            None,
            None,
            item.get("port").and_then(|v| v.as_u64()).map(|v| v as u32),
            item.get("weight")
                .and_then(|v| v.as_u64())
                .map(|v| v as u32),
            item.get("priority")
                .and_then(|v| v.as_u64())
                .map(|v| v as u32),
        ),
        _ => (
            item.get("value")
                .or_else(|| item.get("address"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            item.get("preference")
                .or_else(|| item.get("mxPref"))
                .and_then(|v| v.as_u64())
                .map(|v| v as u32),
            None,
            None,
            None,
            None,
            None,
        ),
    };

    Some(DnsRecord {
        name,
        record_type,
        value,
        preference,
        ttl,
        flag,
        tag,
        port,
        weight,
        priority,
    })
}

/// Serializes a normalized `DnsRecord` back into the Spaceship `/v1/dns/records/{domain}` schema.
pub fn to_spaceship_record_json(rec: &DnsRecord) -> Value {
    let rtype = rec.record_type.to_ascii_uppercase();
    match rtype.as_str() {
        "A" | "AAAA" => json!({
            "type": rtype,
            "name": rec.name,
            "address": rec.value,
            "ttl": rec.ttl,
        }),
        "CNAME" => json!({
            "type": "CNAME",
            "name": rec.name,
            "cname": rec.value,
            "ttl": rec.ttl,
        }),
        "ALIAS" => json!({
            "type": "ALIAS",
            "name": rec.name,
            "aliasName": rec.value,
            "ttl": rec.ttl,
        }),
        "NS" => json!({
            "type": "NS",
            "name": rec.name,
            "nameserver": rec.value,
            "ttl": rec.ttl,
        }),
        "MX" => json!({
            "type": "MX",
            "name": rec.name,
            "exchange": rec.value,
            "preference": rec.preference.unwrap_or(10),
            "ttl": rec.ttl,
        }),
        "PTR" => json!({
            "type": "PTR",
            "name": rec.name,
            "pointer": rec.value,
            "ttl": rec.ttl,
        }),
        "CAA" => {
            if let (Some(fl), Some(tg)) = (rec.flag, rec.tag.as_deref()) {
                json!({
                    "type": "CAA",
                    "name": rec.name,
                    "flag": fl,
                    "tag": tg,
                    "value": rec.value,
                    "ttl": rec.ttl,
                })
            } else {
                // Parse "0 issue \"letsencrypt.org\""
                let parts: Vec<&str> = rec.value.splitn(3, ' ').collect();
                if parts.len() == 3
                    && let Ok(fl) = parts[0].parse::<u32>()
                {
                    let tg = parts[1];
                    let val = parts[2].trim_matches('"');
                    json!({
                        "type": "CAA",
                        "name": rec.name,
                        "flag": fl,
                        "tag": tg,
                        "value": val,
                        "ttl": rec.ttl,
                    })
                } else {
                    json!({
                        "type": "CAA",
                        "name": rec.name,
                        "flag": 0,
                        "tag": "issue",
                        "value": rec.value,
                        "ttl": rec.ttl,
                    })
                }
            }
        }
        "SRV" => json!({
            "type": "SRV",
            "name": rec.name,
            "target": rec.value,
            "port": rec.port.unwrap_or(443),
            "weight": rec.weight.unwrap_or(0),
            "priority": rec.priority.unwrap_or(10),
            "ttl": rec.ttl,
        }),
        _ => json!({
            "type": rtype,
            "name": rec.name,
            "value": rec.value,
            "ttl": rec.ttl,
        }),
    }
}

fn fetch_all_dns_records(client: &SpaceshipClient, domain: &str) -> Result<Vec<DnsRecord>, String> {
    let mut records = Vec::new();
    let mut skip = 0u64;
    let take = 100u64;
    loop {
        let res = client.request(
            "GET",
            &format!("/dns/records/{}", percent_encode(domain)),
            &[("take", take.to_string()), ("skip", skip.to_string())],
            None,
        )?;
        let items = res
            .body
            .get("items")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let batch_len = items.len();
        for item in &items {
            if let Some(rec) = parse_spaceship_record(item) {
                records.push(rec);
            }
        }
        let total = res
            .body
            .get("total")
            .and_then(|v| v.as_u64())
            .unwrap_or(records.len() as u64);
        skip += batch_len as u64;
        if batch_len == 0 || skip >= total || batch_len < take as usize {
            break;
        }
    }
    Ok(records)
}

fn records_equivalent(a: &DnsRecord, b: &DnsRecord) -> bool {
    record_key(a) == record_key(b)
        && a.ttl == b.ttl
        && a.flag == b.flag
        && a.tag == b.tag
        && a.port == b.port
        && a.weight == b.weight
        && a.priority == b.priority
}

fn save_dns_records(
    client: &SpaceshipClient,
    domain: &str,
    records: &[DnsRecord],
    force: bool,
) -> Result<(), String> {
    for chunk in records.chunks(500) {
        let items: Vec<Value> = chunk.iter().map(to_spaceship_record_json).collect();
        let payload = json!({
            "force": force,
            "items": items,
        });
        client.request(
            "PUT",
            &format!("/dns/records/{}", percent_encode(domain)),
            &[],
            Some(&payload),
        )?;
    }
    Ok(())
}

fn delete_dns_records_api(
    client: &SpaceshipClient,
    domain: &str,
    records: &[DnsRecord],
) -> Result<(), String> {
    if records.is_empty() {
        return Ok(());
    }
    for chunk in records.chunks(500) {
        let items: Vec<Value> = chunk.iter().map(to_spaceship_record_json).collect();
        let payload = Value::Array(items);
        client.request(
            "DELETE",
            &format!("/dns/records/{}", percent_encode(domain)),
            &[],
            Some(&payload),
        )?;
    }
    Ok(())
}

pub fn merge_dns_records(
    existing: &[DnsRecord],
    incoming: &[Value],
) -> Result<Vec<DnsRecord>, String> {
    let mut records = existing.to_vec();
    for item in incoming {
        let name = arg_str(item, "name")
            .ok_or_else(|| "Each DNS record requires 'name'".to_string())?
            .to_string();
        let record_type = arg_str(item, "type")
            .ok_or_else(|| "Each DNS record requires 'type'".to_string())?
            .to_ascii_uppercase();
        let mut value = arg_str(item, "value")
            .or_else(|| arg_str(item, "address"))
            .or_else(|| arg_str(item, "cname"))
            .or_else(|| arg_str(item, "exchange"))
            .or_else(|| arg_str(item, "aliasName"))
            .or_else(|| arg_str(item, "nameserver"))
            .or_else(|| arg_str(item, "pointer"))
            .or_else(|| arg_str(item, "target"))
            .ok_or_else(|| "Each DNS record requires 'value' (or 'address')".to_string())?
            .to_string();
        let ttl = arg_u64(item, "ttl").unwrap_or(3600) as u32;
        let preference = arg_u64(item, "preference")
            .or_else(|| arg_u64(item, "mxPref"))
            .map(|v| v as u32);
        let mut flag = arg_u64(item, "flag").map(|v| v as u32);
        let mut tag = arg_str(item, "tag").map(|s| s.to_string());
        if record_type == "CAA" && flag.is_none() && tag.is_none() {
            let parts: Vec<&str> = value.splitn(3, ' ').collect();
            if parts.len() == 3
                && let Ok(fl) = parts[0].parse::<u32>()
            {
                flag = Some(fl);
                tag = Some(parts[1].to_string());
                value = parts[2].trim_matches('"').to_string();
            }
        }
        let port = arg_u64(item, "port").map(|v| v as u32);
        let weight = arg_u64(item, "weight").map(|v| v as u32);
        let priority = arg_u64(item, "priority").map(|v| v as u32);
        let append = arg_bool(item, "append").unwrap_or(false);

        if !append {
            records.retain(|r| {
                !(r.name.eq_ignore_ascii_case(&name)
                    && r.record_type.eq_ignore_ascii_case(&record_type))
            });
        }
        records.push(DnsRecord {
            name,
            record_type,
            value,
            preference,
            ttl,
            flag,
            tag,
            port,
            weight,
            priority,
        });
    }
    Ok(records)
}

pub fn filter_deleted_dns_records(
    existing: &[DnsRecord],
    selector: &Value,
) -> (Vec<DnsRecord>, Vec<DnsRecord>) {
    let name = arg_str(selector, "name");
    let record_type = arg_str(selector, "type");
    let value = arg_str(selector, "value").or_else(|| arg_str(selector, "address"));

    let mut kept = Vec::new();
    let mut removed = Vec::new();
    for rec in existing {
        let mut matched = true;
        if let Some(n) = name
            && !rec.name.eq_ignore_ascii_case(n)
        {
            matched = false;
        }
        if let Some(t) = record_type
            && !rec.record_type.eq_ignore_ascii_case(t)
        {
            matched = false;
        }
        if let Some(v) = value
            && rec.value != v
        {
            matched = false;
        }
        if matched {
            removed.push(rec.clone());
        } else {
            kept.push(rec.clone());
        }
    }
    (kept, removed)
}

fn tool_annotations(policy: &SecurityPolicy, tool: &str) -> Value {
    let ro = policy.tool_is_read_only(tool);
    let destructive = policy.tool_has_destructive(tool);
    json!({
        "readOnlyHint": ro,
        "destructiveHint": destructive,
        "idempotentHint": ro,
        "openWorldHint": true
    })
}

pub fn tool_definitions(policy: &SecurityPolicy) -> Vec<Value> {
    let mut tools = Vec::new();

    let domain_actions = policy.exposed_actions_for_tool("domains");
    if !domain_actions.is_empty() {
        tools.push(json!({
            "name": "domains",
            "description": "Manage Spaceship domains: list, get details, check availability (single or bulk), manage nameservers, auto-renew, transfer lock, privacy, email protection, contacts, personal nameservers, and (when enabled) register/renew/restore/delete.",
            "annotations": tool_annotations(policy, "domains"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": domain_actions },
                    "domain": { "type": "string", "description": "Domain name, e.g. example.com" },
                    "domains": { "type": "array", "items": { "type": "string" }, "description": "List of domains for bulk check" },
                    "take": { "type": "integer", "description": "Page size for list (1-100, default 20)" },
                    "skip": { "type": "integer", "description": "Offset for list (default 0)" },
                    "orderBy": { "type": "string", "description": "Sort field for list (e.g. name, registrationDate, expirationDate)" },
                    "provider": { "type": "string", "enum": ["basic", "custom"], "description": "Nameserver provider for set_nameservers" },
                    "hosts": { "type": "array", "items": { "type": "string" }, "description": "Custom nameservers for set_nameservers" },
                    "isEnabled": { "type": "boolean", "description": "Enable/disable toggle for set_autorenew" },
                    "isLocked": { "type": "boolean", "description": "Transfer lock toggle for set_lock (unlocking requires SPACESHIP_ALLOW_UNLOCK=1)" },
                    "privacyLevel": { "type": "string", "enum": ["public", "high"], "description": "Privacy level for set_privacy" },
                    "userConsent": { "type": "boolean", "description": "User consent flag for set_privacy" },
                    "contactForm": { "type": "boolean", "description": "Enable contact form for set_email_protection" },
                    "contacts": { "type": "object", "description": "Contact IDs object (registrant, admin, tech, billing, attributes)" },
                    "host": { "type": "string", "description": "Personal nameserver host (e.g. ns1.example.com)" },
                    "ips": { "type": "array", "items": { "type": "string" }, "description": "IP addresses for personal_ns_save" },
                    "years": { "type": "integer", "description": "Years for register/renew (default 1)" },
                    "currentExpirationDate": { "type": "string", "description": "Current domain expiration date (ISO-8601) required by Spaceship for renew" },
                    "autoRenew": { "type": "boolean", "description": "Auto-renew flag for register" },
                    "privacyProtection": { "type": "object", "description": "Privacy protection settings for register ({level, userConsent})" },
                    "estimatedCostUsd": { "type": "number", "description": "Estimated USD cost checked against SPACESHIP_MAX_PURCHASE_USD" },
                    "dryRun": { "type": "boolean", "description": "Preview without executing mutation" }
                },
                "required": ["action"]
            }
        }));
    }

    let dns_actions = policy.exposed_actions_for_tool("dns");
    if !dns_actions.is_empty() {
        tools.push(json!({
            "name": "dns",
            "description": "Manage Spaceship DNS records with safe merge-write, automatic local backups, protected record guards (root MX/NS/SPF/DMARC/DKIM/CAA), dryRun previews, DNS security audits, and one-click security presets.",
            "annotations": tool_annotations(policy, "dns"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": dns_actions },
                    "domain": { "type": "string" },
                    "record": { "type": "object", "description": "Single DNS record for set ({name, type, value, ttl?, preference?, append?})" },
                    "records": { "type": "array", "items": { "type": "object" }, "description": "Multiple DNS records for set or replace" },
                    "name": { "type": "string", "description": "Record host name for delete (e.g. @, www)" },
                    "type": { "type": "string", "description": "Record type for delete (A, AAAA, CNAME, MX, TXT, CAA, ALIAS, NS, SRV, PTR)" },
                    "value": { "type": "string", "description": "Record value/address for delete" },
                    "preset": { "type": "string", "enum": ["caa", "spf", "dmarc", "parked_email"] },
                    "ca": { "type": "string" },
                    "includes": { "type": "array", "items": { "type": "string" } },
                    "qualifier": { "type": "string" },
                    "policy": { "type": "string" },
                    "rua": { "type": "string" },
                    "ruf": { "type": "string" },
                    "pct": { "type": "integer" },
                    "backupId": { "type": "string", "description": "Backup ID or file path for restore_backup" },
                    "dryRun": { "type": "boolean" },
                    "force": { "type": "boolean", "description": "Required to modify/delete protected records (root MX/NS/SPF/DMARC/DKIM/CAA)" }
                },
                "required": ["action"]
            }
        }));
    }

    let transfer_actions = policy.exposed_actions_for_tool("transfers");
    if !transfer_actions.is_empty() {
        tools.push(json!({
            "name": "transfers",
            "description": "Check Spaceship domain transfer status, retrieve EPP auth codes, and (when enabled) initiate inbound transfers.",
            "annotations": tool_annotations(policy, "transfers"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": transfer_actions },
                    "domain": { "type": "string" },
                    "authCode": { "type": "string", "description": "EPP auth code for transfer create" },
                    "autoRenew": { "type": "boolean" },
                    "privacyProtection": { "type": "object" },
                    "contacts": { "type": "object" },
                    "estimatedCostUsd": { "type": "number" },
                    "dryRun": { "type": "boolean" }
                },
                "required": ["action", "domain"]
            }
        }));
    }

    let contact_actions = policy.exposed_actions_for_tool("contacts");
    if !contact_actions.is_empty() {
        tools.push(json!({
            "name": "contacts",
            "description": "Read and save Spaceship contact profiles and TLD contact attributes.",
            "annotations": tool_annotations(policy, "contacts"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": contact_actions },
                    "contactId": { "type": "string", "description": "Contact ID for get" },
                    "contact": { "type": "object", "description": "Contact payload for save" },
                    "attributes": { "type": "object", "description": "TLD contact attributes payload for save_attributes" },
                    "dryRun": { "type": "boolean", "description": "Preview without executing mutation" }
                },
                "required": ["action"]
            }
        }));
    }

    let account_actions = policy.exposed_actions_for_tool("account");
    if !account_actions.is_empty() {
        tools.push(json!({
            "name": "account",
            "description": "Inspect Spaceship async operation status and active MCP security policy / guardrails.",
            "annotations": tool_annotations(policy, "account"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": account_actions },
                    "operationId": { "type": "string", "description": "Async operation ID from spaceship-async-operationid header" }
                },
                "required": ["action"]
            }
        }));
    }

    let billing_actions = policy.exposed_actions_for_tool("billing");
    if !billing_actions.is_empty() {
        tools.push(json!({
            "name": "billing",
            "description": "PAID ACTIONS ONLY (hidden unless SPACESHIP_ALLOW_PAID=1 or SPACESHIP_MODE=paid|full): register, renew, restore, or transfer domains.",
            "annotations": tool_annotations(policy, "billing"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": billing_actions },
                    "domain": { "type": "string" },
                    "years": { "type": "integer" },
                    "currentExpirationDate": { "type": "string" },
                    "autoRenew": { "type": "boolean" },
                    "privacyProtection": { "type": "object" },
                    "contacts": { "type": "object" },
                    "authCode": { "type": "string" },
                    "estimatedCostUsd": { "type": "number" },
                    "dryRun": { "type": "boolean" }
                },
                "required": ["action", "domain"]
            }
        }));
    }

    tools
}

pub fn dispatch_tool(client: &SpaceshipClient, tool: &str, args: &Value) -> Result<Value, String> {
    let action = arg_str(args, "action").unwrap_or("");
    if !action.is_empty() {
        client.policy().check_action_allowed(tool, action)?;
    }
    let dry_run = arg_bool(args, "dryRun").unwrap_or(false);
    let domain = arg_str(args, "domain");

    let result = match tool {
        "domains" => handle_domains(client, args),
        "dns" => handle_dns(client, args),
        "transfers" => handle_transfers(client, args),
        "contacts" => handle_contacts(client, args),
        "account" => handle_account(client, args),
        "billing" => handle_billing(client, args),
        other => Err(format!("Unknown tool: {other}")),
    };

    if matches!(
        tool,
        "domains" | "dns" | "transfers" | "contacts" | "billing"
    ) && !matches!(
        action,
        "list"
            | "get"
            | "check"
            | "security_audit"
            | "list_backups"
            | "personal_ns_list"
            | "personal_ns_get"
    ) {
        let audit_domain = domain.or_else(|| {
            result
                .as_ref()
                .ok()
                .and_then(|v| v.get("domain"))
                .and_then(|v| v.as_str())
        });
        client.policy().write_audit(
            tool,
            action,
            audit_domain,
            dry_run,
            result.is_ok(),
            result.as_ref().err().map(|e| e.as_str()),
        );
    }

    result
}

pub fn handle_domains(client: &SpaceshipClient, args: &Value) -> Result<Value, String> {
    let action = arg_str(args, "action").ok_or("Missing 'action' for domains tool")?;
    let dry_run = arg_bool(args, "dryRun").unwrap_or(false);

    match action {
        "list" => {
            let take = arg_u64(args, "take").unwrap_or(20).clamp(1, 100);
            let skip = arg_u64(args, "skip").unwrap_or(0);
            let mut query = vec![("take", take.to_string()), ("skip", skip.to_string())];
            if let Some(order_by) = arg_str(args, "orderBy") {
                query.push(("orderBy", order_by.to_string()));
            }
            let res = client.request("GET", "/domains", &query, None)?;
            Ok(res.body)
        }
        "get" => {
            let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
            let res = client.request(
                "GET",
                &format!("/domains/{}", percent_encode(&domain)),
                &[],
                None,
            )?;
            Ok(res.body)
        }
        "check" => {
            if let Some(arr) = args.get("domains").and_then(|v| v.as_array()) {
                let domains: Result<Vec<String>, String> = arr
                    .iter()
                    .filter_map(|v| v.as_str())
                    .map(normalize_domain)
                    .collect();
                let domains = domains?;
                if domains.is_empty() {
                    return Err("Provide at least one domain in 'domains'".into());
                }
                let res = client.request(
                    "POST",
                    "/domains/available",
                    &[],
                    Some(&json!({ "domains": domains })),
                )?;
                Ok(res.body)
            } else {
                let domain = normalize_domain(
                    arg_str(args, "domain").ok_or("Missing 'domain' or 'domains'")?,
                )?;
                let res = client.request(
                    "GET",
                    &format!("/domains/{}/available", percent_encode(&domain)),
                    &[],
                    None,
                )?;
                Ok(res.body)
            }
        }
        "set_nameservers" => {
            let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
            client
                .policy()
                .check_mutation("domains.set_nameservers", Some(&domain))?;
            let hosts: Vec<String> = args
                .get("hosts")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let provider = arg_str(args, "provider").unwrap_or(if hosts.is_empty() {
                "basic"
            } else {
                "custom"
            });
            if provider == "custom" && hosts.is_empty() {
                return Err("Provide non-empty 'hosts' array when provider is 'custom'".into());
            }
            let payload = if provider == "custom" {
                json!({ "provider": "custom", "hosts": hosts })
            } else {
                json!({ "provider": "basic" })
            };
            if dry_run {
                return Ok(json!({ "dryRun": true, "domain": domain, "payload": payload }));
            }
            let res = client.request(
                "PUT",
                &format!("/domains/{}/nameservers", percent_encode(&domain)),
                &[],
                Some(&payload),
            )?;
            Ok(json!({ "domain": domain, "updated": true, "response": res.body }))
        }
        "set_autorenew" => {
            let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
            client
                .policy()
                .check_mutation("domains.set_autorenew", Some(&domain))?;
            let is_enabled = arg_bool(args, "isEnabled").ok_or("Missing boolean 'isEnabled'")?;
            let payload = json!({ "isEnabled": is_enabled });
            if dry_run {
                return Ok(json!({ "dryRun": true, "domain": domain, "payload": payload }));
            }
            let res = client.request(
                "PUT",
                &format!("/domains/{}/autorenew", percent_encode(&domain)),
                &[],
                Some(&payload),
            )?;
            Ok(json!({ "domain": domain, "isEnabled": is_enabled, "response": res.body }))
        }
        "set_lock" => {
            let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
            let is_locked = arg_bool(args, "isLocked")
                .or_else(|| arg_bool(args, "locked"))
                .ok_or("Missing boolean 'isLocked'")?;
            if !is_locked {
                client.policy().check_unlock(&domain)?;
            } else {
                client
                    .policy()
                    .check_mutation("domains.set_lock", Some(&domain))?;
            }
            let payload = json!({ "isLocked": is_locked });
            if dry_run {
                return Ok(json!({ "dryRun": true, "domain": domain, "payload": payload }));
            }
            let res = client.request(
                "PUT",
                &format!("/domains/{}/transfer/lock", percent_encode(&domain)),
                &[],
                Some(&payload),
            )?;
            Ok(json!({ "domain": domain, "isLocked": is_locked, "response": res.body }))
        }
        "set_privacy" => {
            let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
            client
                .policy()
                .check_mutation("domains.set_privacy", Some(&domain))?;
            let privacy_level = arg_str(args, "privacyLevel").unwrap_or("high");
            let user_consent = arg_bool(args, "userConsent").unwrap_or(true);
            let payload = json!({
                "privacyLevel": privacy_level,
                "userConsent": user_consent,
            });
            if dry_run {
                return Ok(json!({ "dryRun": true, "domain": domain, "payload": payload }));
            }
            let res = client.request(
                "PUT",
                &format!("/domains/{}/privacy/preference", percent_encode(&domain)),
                &[],
                Some(&payload),
            )?;
            Ok(json!({ "domain": domain, "privacyLevel": privacy_level, "response": res.body }))
        }
        "set_email_protection" => {
            let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
            client
                .policy()
                .check_mutation("domains.set_email_protection", Some(&domain))?;
            let contact_form =
                arg_bool(args, "contactForm").ok_or("Missing boolean 'contactForm'")?;
            let payload = json!({ "contactForm": contact_form });
            if dry_run {
                return Ok(json!({ "dryRun": true, "domain": domain, "payload": payload }));
            }
            let res = client.request(
                "PUT",
                &format!(
                    "/domains/{}/privacy/email-protection-preference",
                    percent_encode(&domain)
                ),
                &[],
                Some(&payload),
            )?;
            Ok(json!({ "domain": domain, "contactForm": contact_form, "response": res.body }))
        }
        "set_contacts" => {
            let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
            client
                .policy()
                .check_mutation("domains.set_contacts", Some(&domain))?;
            let contacts = args.get("contacts").ok_or("Missing 'contacts' object")?;
            if dry_run {
                return Ok(json!({ "dryRun": true, "domain": domain, "contacts": contacts }));
            }
            let res = client.request(
                "PUT",
                &format!("/domains/{}/contacts", percent_encode(&domain)),
                &[],
                Some(contacts),
            )?;
            Ok(json!({ "domain": domain, "updated": true, "response": res.body }))
        }
        "personal_ns_list" => {
            let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
            let res = client.request(
                "GET",
                &format!("/domains/{}/personal-nameservers", percent_encode(&domain)),
                &[],
                None,
            )?;
            Ok(res.body)
        }
        "personal_ns_get" => {
            let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
            let host = arg_str(args, "host").ok_or("Missing 'host'")?;
            let res = client.request(
                "GET",
                &format!(
                    "/domains/{}/personal-nameservers/{}",
                    percent_encode(&domain),
                    percent_encode(host)
                ),
                &[],
                None,
            )?;
            Ok(res.body)
        }
        "personal_ns_save" => {
            let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
            let host = arg_str(args, "host").ok_or("Missing 'host'")?;
            let ips = args.get("ips").ok_or("Missing 'ips' array")?;
            client
                .policy()
                .check_mutation("domains.personal_ns_save", Some(&domain))?;
            let payload = json!({ "host": host, "ips": ips });
            if dry_run {
                return Ok(json!({ "dryRun": true, "domain": domain, "payload": payload }));
            }
            let res = client.request(
                "PUT",
                &format!(
                    "/domains/{}/personal-nameservers/{}",
                    percent_encode(&domain),
                    percent_encode(host)
                ),
                &[],
                Some(&payload),
            )?;
            Ok(json!({ "domain": domain, "host": host, "saved": true, "response": res.body }))
        }
        "personal_ns_delete" => {
            let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
            let host = arg_str(args, "host").ok_or("Missing 'host'")?;
            client
                .policy()
                .check_mutation("domains.personal_ns_delete", Some(&domain))?;
            if dry_run {
                return Ok(json!({ "dryRun": true, "domain": domain, "host": host }));
            }
            let res = client.request(
                "DELETE",
                &format!(
                    "/domains/{}/personal-nameservers/{}",
                    percent_encode(&domain),
                    percent_encode(host)
                ),
                &[],
                None,
            )?;
            Ok(json!({ "domain": domain, "host": host, "deleted": true, "response": res.body }))
        }
        "register" => execute_domain_register(client, args),
        "renew" => execute_domain_renew(client, args),
        "restore" => execute_domain_restore(client, args),
        "delete" => {
            let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
            client.policy().check_domain_delete(&domain)?;
            if dry_run {
                return Ok(json!({ "dryRun": true, "domain": domain, "action": "delete" }));
            }
            let res = client.request(
                "DELETE",
                &format!("/domains/{}", percent_encode(&domain)),
                &[],
                None,
            )?;
            Ok(json!({
                "domain": domain,
                "deleted": true,
                "asyncOperationId": res.async_operation_id,
                "response": res.body,
            }))
        }
        other => Err(format!("Unknown domains action: '{other}'")),
    }
}

pub fn execute_domain_register(client: &SpaceshipClient, args: &Value) -> Result<Value, String> {
    let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
    let dry_run = arg_bool(args, "dryRun").unwrap_or(false);
    let est = arg_f64(args, "estimatedCostUsd");
    client
        .policy()
        .check_purchase("domains.register", Some(&domain), est)?;

    let years = arg_u64(args, "years").unwrap_or(1);
    let auto_renew = arg_bool(args, "autoRenew").unwrap_or(false);
    let privacy = args
        .get("privacyProtection")
        .cloned()
        .unwrap_or_else(|| json!({ "level": "high", "userConsent": true }));
    let contacts = args
        .get("contacts")
        .ok_or("Missing 'contacts' object (with registrant/admin/tech/billing contact IDs)")?;

    let payload = json!({
        "autoRenew": auto_renew,
        "years": years,
        "privacyProtection": privacy,
        "contacts": contacts,
    });
    if dry_run {
        return Ok(json!({ "dryRun": true, "domain": domain, "payload": payload }));
    }
    let res = client.request(
        "POST",
        &format!("/domains/{}", percent_encode(&domain)),
        &[],
        Some(&payload),
    )?;
    Ok(json!({
        "domain": domain,
        "status": res.status,
        "asyncOperationId": res.async_operation_id,
        "response": res.body,
    }))
}

pub fn execute_domain_renew(client: &SpaceshipClient, args: &Value) -> Result<Value, String> {
    let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
    let dry_run = arg_bool(args, "dryRun").unwrap_or(false);
    let est = arg_f64(args, "estimatedCostUsd");
    client
        .policy()
        .check_purchase("domains.renew", Some(&domain), est)?;

    let years = arg_u64(args, "years").unwrap_or(1);
    let current_exp = arg_str(args, "currentExpirationDate");
    let mut payload = json!({ "years": years });
    if let Some(exp) = current_exp {
        payload["currentExpirationDate"] = json!(exp);
    }
    if dry_run {
        return Ok(json!({ "dryRun": true, "domain": domain, "payload": payload }));
    }
    let res = client.request(
        "POST",
        &format!("/domains/{}/renew", percent_encode(&domain)),
        &[],
        Some(&payload),
    )?;
    Ok(json!({
        "domain": domain,
        "status": res.status,
        "asyncOperationId": res.async_operation_id,
        "response": res.body,
    }))
}

pub fn execute_domain_restore(client: &SpaceshipClient, args: &Value) -> Result<Value, String> {
    let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
    let dry_run = arg_bool(args, "dryRun").unwrap_or(false);
    let est = arg_f64(args, "estimatedCostUsd");
    client
        .policy()
        .check_purchase("domains.restore", Some(&domain), est)?;

    if dry_run {
        return Ok(json!({ "dryRun": true, "domain": domain, "action": "restore" }));
    }
    let res = client.request(
        "POST",
        &format!("/domains/{}/restore", percent_encode(&domain)),
        &[],
        None,
    )?;
    Ok(json!({
        "domain": domain,
        "status": res.status,
        "asyncOperationId": res.async_operation_id,
        "response": res.body,
    }))
}

pub fn handle_dns(client: &SpaceshipClient, args: &Value) -> Result<Value, String> {
    let action = arg_str(args, "action").ok_or("Missing 'action' for dns tool")?;
    let dry_run = arg_bool(args, "dryRun").unwrap_or(false);
    let force = arg_bool(args, "force").unwrap_or(false);

    match action {
        "get" => {
            let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
            let records = fetch_all_dns_records(client, &domain)?;
            Ok(json!({
                "domain": domain,
                "recordCount": records.len(),
                "records": records,
            }))
        }
        "set" => {
            let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
            client.policy().check_dns_write("dns.set", &domain, false)?;
            let incoming: Vec<Value> =
                if let Some(arr) = args.get("records").and_then(|v| v.as_array()) {
                    arr.clone()
                } else if let Some(rec) = args.get("record") {
                    vec![rec.clone()]
                } else {
                    return Err("Provide 'record' or 'records' for dns.set".into());
                };

            let existing = fetch_all_dns_records(client, &domain)?;
            let next = merge_dns_records(&existing, &incoming)?;
            let protected = find_protected_record_impacts(&existing, &next);
            let diff = diff_dns_records(&existing, &next);

            if !protected.is_empty() && !force && !dry_run {
                return Err(format!(
                    "Refusing to modify/replace protected DNS record(s) without force=true: {}",
                    serde_json::to_string(&protected).unwrap_or_default()
                ));
            }
            if dry_run {
                return Ok(json!({
                    "dryRun": true,
                    "domain": domain,
                    "protectedImpacts": protected,
                    "diff": diff,
                }));
            }

            let backup_path = client
                .policy()
                .backup_dns_zone(&domain, "dns.set", &existing)?;

            // Collect (name, type) pairs that changed, then PUT full RRsets for those pairs
            // (with force=true) before deleting any removed records whose (name, type) has no
            // remaining records in `next`.
            let touched_rrsets: std::collections::HashSet<(String, String)> = existing
                .iter()
                .filter(|e| !next.iter().any(|n| records_equivalent(n, e)))
                .chain(
                    next.iter()
                        .filter(|n| !existing.iter().any(|e| records_equivalent(e, n))),
                )
                .map(|r| {
                    (
                        r.name.to_ascii_lowercase(),
                        r.record_type.to_ascii_uppercase(),
                    )
                })
                .collect();

            let to_put: Vec<DnsRecord> = next
                .iter()
                .filter(|r| {
                    touched_rrsets.contains(&(
                        r.name.to_ascii_lowercase(),
                        r.record_type.to_ascii_uppercase(),
                    ))
                })
                .cloned()
                .collect();
            if !to_put.is_empty() {
                save_dns_records(client, &domain, &to_put, true)?;
            }

            let next_rrsets: std::collections::HashSet<(String, String)> = next
                .iter()
                .map(|r| {
                    (
                        r.name.to_ascii_lowercase(),
                        r.record_type.to_ascii_uppercase(),
                    )
                })
                .collect();
            let to_delete: Vec<DnsRecord> = existing
                .iter()
                .filter(|e| {
                    let key = (
                        e.name.to_ascii_lowercase(),
                        e.record_type.to_ascii_uppercase(),
                    );
                    touched_rrsets.contains(&key) && !next_rrsets.contains(&key)
                })
                .cloned()
                .collect();
            if !to_delete.is_empty() {
                delete_dns_records_api(client, &domain, &to_delete)?;
            }

            Ok(json!({
                "domain": domain,
                "isSuccess": true,
                "recordCount": next.len(),
                "backupPath": backup_path,
                "diff": diff,
            }))
        }
        "delete" => {
            let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
            client
                .policy()
                .check_dns_write("dns.delete", &domain, false)?;
            if arg_str(args, "name").is_none()
                && arg_str(args, "type").is_none()
                && arg_str(args, "value").is_none()
                && arg_str(args, "address").is_none()
            {
                return Err(
                    "Provide at least one filter ('name', 'type', or 'value') for dns.delete"
                        .into(),
                );
            }

            let existing = fetch_all_dns_records(client, &domain)?;
            let (kept, removed) = filter_deleted_dns_records(&existing, args);
            let protected = find_protected_record_impacts(&existing, &kept);
            let diff = diff_dns_records(&existing, &kept);

            if !protected.is_empty() && !force && !dry_run {
                return Err(format!(
                    "Blocked: would delete protected DNS record(s). Pass force=true to confirm: {}",
                    serde_json::to_string(&protected).unwrap_or_default()
                ));
            }
            if dry_run {
                return Ok(json!({
                    "dryRun": true,
                    "domain": domain,
                    "removedCount": removed.len(),
                    "protectedImpacts": protected,
                    "diff": diff,
                }));
            }

            let backup_path = client
                .policy()
                .backup_dns_zone(&domain, "dns.delete", &existing)?;
            delete_dns_records_api(client, &domain, &removed)?;

            Ok(json!({
                "domain": domain,
                "isSuccess": true,
                "removedCount": removed.len(),
                "remainingCount": kept.len(),
                "backupPath": backup_path,
                "diff": diff,
            }))
        }
        "replace" => {
            let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
            client
                .policy()
                .check_dns_write("dns.replace", &domain, true)?;
            let incoming = args
                .get("records")
                .and_then(|v| v.as_array())
                .ok_or("Missing 'records' array for dns.replace")?;

            let existing = fetch_all_dns_records(client, &domain)?;
            let next = merge_dns_records(&[], incoming)?;
            let protected = find_protected_record_impacts(&existing, &next);
            let diff = diff_dns_records(&existing, &next);

            if !protected.is_empty() && !force && !dry_run {
                return Err(format!(
                    "Blocked: replacement removes protected DNS record(s). Pass force=true to confirm: {}",
                    serde_json::to_string(&protected).unwrap_or_default()
                ));
            }
            if dry_run {
                return Ok(json!({
                    "dryRun": true,
                    "domain": domain,
                    "protectedImpacts": protected,
                    "diff": diff,
                }));
            }

            let backup_path = client
                .policy()
                .backup_dns_zone(&domain, "dns.replace", &existing)?;
            if !next.is_empty() {
                save_dns_records(client, &domain, &next, true)?;
            }
            let next_rrsets: std::collections::HashSet<(String, String)> = next
                .iter()
                .map(|r| {
                    (
                        r.name.to_ascii_lowercase(),
                        r.record_type.to_ascii_uppercase(),
                    )
                })
                .collect();
            let stale: Vec<DnsRecord> = existing
                .iter()
                .filter(|e| {
                    !next_rrsets.contains(&(
                        e.name.to_ascii_lowercase(),
                        e.record_type.to_ascii_uppercase(),
                    ))
                })
                .cloned()
                .collect();
            if !stale.is_empty() {
                delete_dns_records_api(client, &domain, &stale)?;
            }

            Ok(json!({
                "domain": domain,
                "isSuccess": true,
                "recordCount": next.len(),
                "backupPath": backup_path,
                "diff": diff,
            }))
        }
        "security_audit" => {
            let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
            let records = fetch_all_dns_records(client, &domain)?;
            Ok(audit_dns_security(&domain, &records))
        }
        "apply_security_preset" => {
            let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
            let preset = arg_str(args, "preset").ok_or("Missing 'preset'")?;
            client
                .policy()
                .check_dns_write("dns.apply_security_preset", &domain, false)?;
            let preset_recs = build_security_preset_records(&domain, preset, args)?;
            let mut next_args = args.clone();
            next_args["action"] = json!("set");
            next_args["records"] = Value::Array(preset_recs);
            handle_dns(client, &next_args)
        }
        "list_backups" => {
            let filter = arg_str(args, "domain");
            let backups = client.policy().list_dns_backups(filter)?;
            Ok(json!({ "backups": backups }))
        }
        "restore_backup" => {
            let backup_id = arg_str(args, "backupId").ok_or("Missing 'backupId'")?;
            let backup = client.policy().load_dns_backup(backup_id)?;
            client
                .policy()
                .check_dns_write("dns.restore_backup", &backup.domain, true)?;
            let existing = fetch_all_dns_records(client, &backup.domain)?;
            let protected = find_protected_record_impacts(&existing, &backup.records);
            let diff = diff_dns_records(&existing, &backup.records);
            if !protected.is_empty() && !force && !dry_run {
                return Err(format!(
                    "Blocked: restoring backup removes/modifies protected DNS record(s). Pass force=true to confirm: {}",
                    serde_json::to_string(&protected).unwrap_or_default()
                ));
            }
            if dry_run {
                return Ok(json!({
                    "dryRun": true,
                    "domain": backup.domain,
                    "backupId": backup.id,
                    "protectedImpacts": protected,
                    "diff": diff,
                }));
            }
            let pre_restore_backup = client.policy().backup_dns_zone(
                &backup.domain,
                "dns.restore_backup(pre-restore)",
                &existing,
            )?;
            if !backup.records.is_empty() {
                save_dns_records(client, &backup.domain, &backup.records, true)?;
            }
            let next_rrsets: std::collections::HashSet<(String, String)> = backup
                .records
                .iter()
                .map(|r| {
                    (
                        r.name.to_ascii_lowercase(),
                        r.record_type.to_ascii_uppercase(),
                    )
                })
                .collect();
            let stale: Vec<DnsRecord> = existing
                .iter()
                .filter(|e| {
                    !next_rrsets.contains(&(
                        e.name.to_ascii_lowercase(),
                        e.record_type.to_ascii_uppercase(),
                    ))
                })
                .cloned()
                .collect();
            if !stale.is_empty() {
                delete_dns_records_api(client, &backup.domain, &stale)?;
            }
            Ok(json!({
                "domain": backup.domain,
                "restoredBackupId": backup.id,
                "recordCount": backup.records.len(),
                "preRestoreBackupPath": pre_restore_backup,
                "diff": diff,
            }))
        }
        other => Err(format!("Unknown dns action: '{other}'")),
    }
}
