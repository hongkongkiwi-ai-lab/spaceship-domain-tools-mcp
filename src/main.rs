mod cli;
mod http_server;
mod mcp;
mod proxy;
mod security;
mod spaceship;
mod tools;
mod tools_extra;

use std::io::{self, BufRead, Write};
use std::process::ExitCode;
use std::sync::Arc;

use serde_json::{Value, json};

use crate::cli::{Command, parse_args, usage_text};
use crate::http_server::HttpServerConfig;
use crate::mcp::handle_message;
use crate::proxy::ProxyConfig;
use crate::spaceship::SpaceshipClient;
use crate::tools::{dispatch_tool, tool_definitions};

fn run_stdio(client: &SpaceshipClient) {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let msg: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": "Parse error" }
                });
                let _ = writeln!(out, "{err}");
                let _ = out.flush();
                continue;
            }
        };
        if let Some(res) = handle_message(client, &msg) {
            let _ = writeln!(out, "{res}");
            let _ = out.flush();
        }
    }
}

fn main() -> ExitCode {
    let cli = match parse_args(std::env::args().skip(1)) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error: {e}\n\n{}", usage_text());
            return ExitCode::from(2);
        }
    };

    match cli.command {
        Command::Help => {
            println!("{}", usage_text());
            return ExitCode::SUCCESS;
        }
        Command::Version => {
            println!("spaceship-domain-tools-mcp {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        _ => {}
    }

    let proxy_config = ProxyConfig::from_env_and_cli(cli.proxy.as_deref(), cli.no_proxy.as_deref());
    proxy_config.emit_warnings();

    let client = match SpaceshipClient::from_env_with_proxy(&proxy_config) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error: {e}");
            return ExitCode::FAILURE;
        }
    };

    match cli.command {
        Command::Stdio => {
            run_stdio(&client);
            ExitCode::SUCCESS
        }
        Command::Serve {
            host,
            port,
            api_key,
        } => {
            let server_cfg = match HttpServerConfig::from_env_and_cli(host, port, api_key) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("Error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            if let Err(e) = http_server::serve(Arc::new(client), &server_cfg) {
                eprintln!("Error: {e}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Command::ListTools => {
            let tools = tool_definitions(client.policy());
            let pretty = serde_json::to_string_pretty(&tools).unwrap_or_else(|_| "[]".to_string());
            println!("{pretty}");
            ExitCode::SUCCESS
        }
        Command::Call { tool, args } => match dispatch_tool(&client, &tool, &args) {
            Ok(data) => {
                let pretty =
                    serde_json::to_string_pretty(&data).unwrap_or_else(|_| data.to_string());
                println!("{pretty}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("Error: {err}");
                ExitCode::FAILURE
            }
        },
        Command::Help | Command::Version => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use serde_json::json;

    use crate::mcp::handle_message;
    use crate::spaceship::{HttpResponse, HttpTransport, SpaceshipClient, normalize_domain};
    use crate::tools::{DnsRecord, dispatch_tool, filter_deleted_dns_records, merge_dns_records};

    #[derive(Clone, Default)]
    #[allow(dead_code)]
    struct RecordedCall {
        method: String,
        url: String,
        headers: Vec<(String, String)>,
        body: Option<String>,
    }

    struct MockTransport {
        calls: Arc<Mutex<Vec<RecordedCall>>>,
        handler: Box<dyn Fn(&RecordedCall) -> HttpResponse + Send + Sync>,
    }

    impl HttpTransport for MockTransport {
        fn request(
            &self,
            method: &str,
            url: &str,
            headers: &[(String, String)],
            body: Option<&str>,
        ) -> Result<HttpResponse, String> {
            let rec = RecordedCall {
                method: method.to_string(),
                url: url.to_string(),
                headers: headers.to_vec(),
                body: body.map(|s| s.to_string()),
            };
            self.calls.lock().unwrap().push(rec.clone());
            Ok((self.handler)(&rec))
        }
    }

    fn base_env() -> HashMap<String, String> {
        HashMap::from([
            ("SPACESHIP_API_KEY".into(), "test-key".into()),
            ("SPACESHIP_API_SECRET".into(), "test-secret".into()),
            ("SPACESHIP_DISABLE_BACKUPS".into(), "1".into()),
        ])
    }

    #[test]
    fn normalizes_domains() {
        assert_eq!(normalize_domain("Example.COM.").unwrap(), "example.com");
        assert!(normalize_domain("localhost").is_err());
    }

    #[test]
    fn safe_merge_write_dns_and_headers() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let transport = MockTransport {
            calls: calls.clone(),
            handler: Box::new(|rec| {
                if rec.method == "GET" && rec.url.contains("/dns/records/example.com") {
                    HttpResponse {
                        status: 200,
                        headers: vec![],
                        body: json!({
                            "items": [
                                {"type": "A", "name": "@", "address": "1.1.1.1", "ttl": 3600},
                                {"type": "CNAME", "name": "www", "cname": "example.com", "ttl": 3600}
                            ],
                            "total": 2
                        })
                        .to_string(),
                    }
                } else {
                    HttpResponse {
                        status: 204,
                        headers: vec![],
                        body: String::new(),
                    }
                }
            }),
        };
        let client = SpaceshipClient::new(base_env(), Box::new(transport));
        let res = dispatch_tool(
            &client,
            "dns",
            &json!({
                "action": "set",
                "domain": "example.com",
                "record": {"name": "api", "type": "A", "value": "3.3.3.3", "ttl": 600}
            }),
        )
        .unwrap();
        assert_eq!(res["isSuccess"], json!(true));
        assert_eq!(res["recordCount"], json!(3));

        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 2); // GET + PUT
        assert_eq!(recorded[0].method, "GET");
        assert_eq!(recorded[1].method, "PUT");
        assert!(
            recorded[0]
                .headers
                .iter()
                .any(|(k, v)| k == "X-API-Key" && v == "test-key")
        );
        assert!(
            recorded[0]
                .headers
                .iter()
                .any(|(k, v)| k == "X-API-Secret" && v == "test-secret")
        );
    }

    #[test]
    fn filter_deleted_and_append_merge_work() {
        let existing = vec![
            DnsRecord {
                name: "@".into(),
                record_type: "TXT".into(),
                value: "v=spf1 ~all".into(),
                preference: None,
                ttl: 3600,
                flag: None,
                tag: None,
                port: None,
                weight: None,
                priority: None,
            },
            DnsRecord {
                name: "www".into(),
                record_type: "CNAME".into(),
                value: "example.com".into(),
                preference: None,
                ttl: 3600,
                flag: None,
                tag: None,
                port: None,
                weight: None,
                priority: None,
            },
        ];
        let merged = merge_dns_records(
            &existing,
            &[json!({"name": "@", "type": "TXT", "value": "google-site-verification=abc", "append": true})],
        )
        .unwrap();
        assert_eq!(merged.len(), 3);

        let (kept, removed) =
            filter_deleted_dns_records(&existing, &json!({"name": "www", "type": "CNAME"}));
        assert_eq!(kept.len(), 1);
        assert_eq!(removed.len(), 1);
    }

    #[test]
    fn purchase_actions_blocked_by_default() {
        let transport = MockTransport {
            calls: Arc::new(Mutex::new(Vec::new())),
            handler: Box::new(|_| unreachable!()),
        };
        let client = SpaceshipClient::new(base_env(), Box::new(transport));
        let err = dispatch_tool(
            &client,
            "domains",
            &json!({"action": "register", "domain": "new.com", "contacts": {}}),
        )
        .unwrap_err();
        assert!(err.contains("disabled for safety"));
    }

    #[test]
    fn mode_presets_filter_readonly_vs_write_vs_paid() {
        let mut ro_env = base_env();
        ro_env.insert("SPACESHIP_MODE".into(), "read-only".into());
        let ro_client = SpaceshipClient::new(
            ro_env,
            Box::new(MockTransport {
                calls: Arc::new(Mutex::new(Vec::new())),
                handler: Box::new(|_| unreachable!()),
            }),
        );
        let ro_list = handle_message(
            &ro_client,
            &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
        )
        .unwrap();
        let ro_tools = ro_list["result"]["tools"].as_array().unwrap();
        let ro_names: Vec<&str> = ro_tools
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert!(!ro_names.contains(&"billing"));
        for t in ro_tools {
            assert_eq!(t["annotations"]["readOnlyHint"], json!(true));
        }

        let mut paid_env = base_env();
        paid_env.insert("SPACESHIP_MODE".into(), "paid".into());
        let paid_client = SpaceshipClient::new(
            paid_env,
            Box::new(MockTransport {
                calls: Arc::new(Mutex::new(Vec::new())),
                handler: Box::new(|_| unreachable!()),
            }),
        );
        let paid_list = handle_message(
            &paid_client,
            &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        )
        .unwrap();
        let paid_names: Vec<&str> = paid_list["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert!(paid_names.contains(&"billing"));
    }

    #[test]
    fn domain_scope_and_protected_domains_enforced() {
        let mut env = base_env();
        env.insert(
            "SPACESHIP_ALLOWED_DOMAINS".into(),
            "*.staging.example.com,dev.io".into(),
        );
        env.insert(
            "SPACESHIP_PROTECTED_DOMAINS".into(),
            "prod.staging.example.com".into(),
        );
        let client = SpaceshipClient::new(
            env,
            Box::new(MockTransport {
                calls: Arc::new(Mutex::new(Vec::new())),
                handler: Box::new(|_| unreachable!()),
            }),
        );
        let err1 = dispatch_tool(
            &client,
            "dns",
            &json!({"action": "set", "domain": "other.com", "record": {"name": "@", "type": "A", "value": "1.1.1.1"}}),
        )
        .unwrap_err();
        assert!(err1.contains("SPACESHIP_ALLOWED_DOMAINS"));

        let err2 = dispatch_tool(
            &client,
            "dns",
            &json!({"action": "set", "domain": "prod.staging.example.com", "record": {"name": "@", "type": "A", "value": "1.1.1.1"}}),
        )
        .unwrap_err();
        assert!(err2.contains("SPACESHIP_PROTECTED_DOMAINS"));
    }

    #[test]
    fn dns_security_audit_and_protected_guard() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let transport = MockTransport {
            calls: calls.clone(),
            handler: Box::new(|_| {
                HttpResponse {
                status: 200,
                headers: vec![],
                body: json!({
                    "items": [
                        {"type": "MX", "name": "@", "exchange": "mail.example.com", "preference": 10, "ttl": 3600},
                        {"type": "TXT", "name": "@", "value": "v=spf1 +all", "ttl": 3600}
                    ],
                    "total": 2
                })
                .to_string(),
            }
            }),
        };
        let client = SpaceshipClient::new(base_env(), Box::new(transport));

        let audit = dispatch_tool(
            &client,
            "dns",
            &json!({"action": "security_audit", "domain": "example.com"}),
        )
        .unwrap();
        assert!(audit["score"].as_i64().unwrap() < 60);

        let blocked = dispatch_tool(
            &client,
            "dns",
            &json!({"action": "delete", "domain": "example.com", "name": "@", "type": "MX"}),
        )
        .unwrap_err();
        assert!(blocked.contains("protected DNS record"));

        let dry = dispatch_tool(
            &client,
            "dns",
            &json!({"action": "delete", "domain": "example.com", "name": "@", "type": "MX", "dryRun": true}),
        )
        .unwrap();
        assert_eq!(dry["dryRun"], json!(true));
        assert_eq!(dry["protectedImpacts"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn billing_spend_cap_and_unlock_gate() {
        let mut env = base_env();
        env.insert("SPACESHIP_ALLOW_PAID".into(), "1".into());
        env.insert("SPACESHIP_MAX_PURCHASE_USD".into(), "25".into());
        let client = SpaceshipClient::new(
            env,
            Box::new(MockTransport {
                calls: Arc::new(Mutex::new(Vec::new())),
                handler: Box::new(|_| unreachable!()),
            }),
        );

        let err = dispatch_tool(
            &client,
            "billing",
            &json!({"action": "domain_register", "domain": "expensive.com", "estimatedCostUsd": 150.0, "contacts": {}}),
        )
        .unwrap_err();
        assert!(err.contains("SPACESHIP_MAX_PURCHASE_USD"));

        let unlock_err = dispatch_tool(
            &client,
            "domains",
            &json!({"action": "set_lock", "domain": "example.com", "isLocked": false}),
        )
        .unwrap_err();
        assert!(unlock_err.contains("SPACESHIP_ALLOW_UNLOCK=1"));

        let missing_cost = dispatch_tool(
            &client,
            "billing",
            &json!({"action": "domain_register", "domain": "nocost.com", "contacts": {}}),
        )
        .unwrap_err();
        assert!(missing_cost.contains("estimatedCostUsd"));
    }

    #[test]
    fn caa_record_round_trip_and_glob_and_backup_security() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let transport = MockTransport {
            calls: calls.clone(),
            handler: Box::new(|rec| {
                if rec.method == "GET" {
                    HttpResponse {
                        status: 200,
                        headers: vec![],
                        body: json!({
                            "items": [
                                {"type": "CAA", "name": "@", "flag": 0, "tag": "issue", "value": "letsencrypt.org", "ttl": 3600}
                            ],
                            "total": 1
                        })
                        .to_string(),
                    }
                } else {
                    HttpResponse {
                        status: 200,
                        headers: vec![],
                        body: "{}".into(),
                    }
                }
            }),
        };
        let tmp = std::env::temp_dir().join(format!("spaceship-mcp-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let mut env = base_env();
        env.insert("SPACESHIP_DISABLE_BACKUPS".into(), "0".into());
        env.insert("SPACESHIP_BACKUP_DIR".into(), tmp.display().to_string());
        env.insert(
            "SPACESHIP_DISABLED_ACTIONS".into(),
            "domains.personal_ns_*".into(),
        );
        let client = SpaceshipClient::new(env, Box::new(transport));

        // Verify prefix glob blocks personal_ns_list without blocking list
        assert!(
            !client
                .policy()
                .is_action_exposed("domains", "personal_ns_list")
        );
        assert!(client.policy().is_action_exposed("domains", "list"));

        // Verify CAA record parses cleanly without double-wrapping value
        let res = dispatch_tool(
            &client,
            "dns",
            &json!({"action": "get", "domain": "example.com"}),
        )
        .unwrap();
        assert_eq!(res["records"][0]["value"], json!("letsencrypt.org"));
        assert_eq!(res["records"][0]["flag"], json!(0));
        assert_eq!(res["records"][0]["tag"], json!("issue"));

        // Verify CAA delete sends raw value (not double-wrapped)
        let _ = dispatch_tool(
            &client,
            "dns",
            &json!({"action": "delete", "domain": "example.com", "name": "@", "type": "CAA", "force": true}),
        )
        .unwrap();
        let recorded = calls.lock().unwrap();
        let del_body = recorded
            .iter()
            .find(|c| c.method == "DELETE")
            .unwrap()
            .body
            .as_ref()
            .unwrap();
        let del_json: serde_json::Value = serde_json::from_str(del_body).unwrap();
        assert_eq!(del_json[0]["value"], json!("letsencrypt.org"));

        // Verify backup path traversal is rejected
        let trav = client
            .policy()
            .load_dns_backup("../../etc/passwd")
            .unwrap_err();
        assert!(trav.contains("Invalid DNS backup reference"));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn auth_code_respects_domain_scope_and_full_paid_alias() {
        let mut env = base_env();
        env.insert("SPACESHIP_MODE".into(), "full-paid".into());
        env.insert(
            "SPACESHIP_PROTECTED_DOMAINS".into(),
            "locked.example.com".into(),
        );
        let client = SpaceshipClient::new(
            env,
            Box::new(MockTransport {
                calls: Arc::new(Mutex::new(Vec::new())),
                handler: Box::new(|_| unreachable!()),
            }),
        );
        assert!(
            client.policy().summary()["allowPurchase"]
                .as_bool()
                .unwrap()
        );
        let err = dispatch_tool(
            &client,
            "transfers",
            &json!({"action": "get_auth_code", "domain": "locked.example.com"}),
        )
        .unwrap_err();
        assert!(err.contains("SPACESHIP_PROTECTED_DOMAINS"));
    }
}
