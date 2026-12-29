use std::collections::HashMap;
use ureq::tls::TlsConfig;
use ureq::{Agent, Proxy};

/// Environment variables checked for proxy configuration, in precedence order.
pub const PROXY_ENV_KEYS: &[&str] = &[
    "MCP_PROXY",
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "ALL_PROXY",
    "all_proxy",
    "SOCKS_PROXY",
    "socks_proxy",
];

/// Environment variables checked for proxy bypass lists, in precedence order.
pub const NO_PROXY_ENV_KEYS: &[&str] = &["NO_PROXY", "no_proxy"];

/// Resolved proxy configuration from CLI flags and environment variables.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyConfig {
    pub proxy_url: Option<String>,
    pub no_proxy: Option<String>,
    pub insecure: bool,
    pub warnings: Vec<String>,
}

/// Redacts embedded `user:pass@` or `user@` credentials from a proxy URL.
pub fn redact_proxy_url(raw: &str) -> String {
    let (prefix, rest) = match raw.find("://") {
        Some(idx) => (&raw[..idx + 3], &raw[idx + 3..]),
        None => ("", raw),
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let suffix = &rest[authority_end..];
    let Some(at_idx) = authority.rfind('@') else {
        return raw.to_string();
    };
    let userinfo = &authority[..at_idx];
    let hostport = &authority[at_idx + 1..];
    let redacted_userinfo = if userinfo.contains(':') {
        "***:***"
    } else {
        "***"
    };
    format!("{prefix}{redacted_userinfo}@{hostport}{suffix}")
}

fn non_empty(val: Option<&str>) -> Option<String> {
    val.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn env_truthy(env: &HashMap<String, String>, key: &str) -> bool {
    env.get(key)
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

impl ProxyConfig {
    /// Resolves proxy configuration from process environment variables and optional CLI flags.
    pub fn from_env_and_cli(cli_proxy: Option<&str>, cli_no_proxy: Option<&str>) -> Self {
        let env: HashMap<String, String> = std::env::vars().collect();
        Self::from_map_and_cli(&env, cli_proxy, cli_no_proxy)
    }

    /// Resolves proxy configuration from an explicit map and optional CLI flags.
    pub fn from_map_and_cli(
        env: &HashMap<String, String>,
        cli_proxy: Option<&str>,
        cli_no_proxy: Option<&str>,
    ) -> Self {
        let mut warnings = Vec::new();

        let env_proxies: Vec<(&str, &str)> = PROXY_ENV_KEYS
            .iter()
            .filter_map(|&k| {
                env.get(k)
                    .and_then(|v| non_empty(Some(v.as_str())).map(|_| (k, v.as_str())))
            })
            .collect();

        let proxy_url = if let Some(cli_val) = non_empty(cli_proxy) {
            if !env_proxies.is_empty() {
                let env_desc: Vec<String> = env_proxies
                    .iter()
                    .map(|(k, v)| format!("{k}={}", redact_proxy_url(v)))
                    .collect();
                warnings.push(format!(
                    "Warning: --proxy ({}) overrides proxy environment variable(s): {}",
                    redact_proxy_url(&cli_val),
                    env_desc.join(", ")
                ));
            }
            Some(cli_val)
        } else {
            env_proxies.first().map(|(_, v)| v.trim().to_string())
        };

        let env_no_proxies: Vec<(&str, &str)> = NO_PROXY_ENV_KEYS
            .iter()
            .filter_map(|&k| {
                env.get(k)
                    .and_then(|v| non_empty(Some(v.as_str())).map(|_| (k, v.as_str())))
            })
            .collect();

        let no_proxy = if let Some(cli_val) = non_empty(cli_no_proxy) {
            if !env_no_proxies.is_empty() {
                let env_desc: Vec<String> = env_no_proxies
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect();
                warnings.push(format!(
                    "Warning: --no-proxy ({cli_val}) overrides environment variable(s): {}",
                    env_desc.join(", ")
                ));
            }
            Some(cli_val)
        } else {
            env_no_proxies.first().map(|(_, v)| v.trim().to_string())
        };

        let insecure = env_truthy(env, "MCP_PROXY_INSECURE");

        Self {
            proxy_url,
            no_proxy,
            insecure,
            warnings,
        }
    }

    /// Writes any configuration warnings to stderr (never stdout).
    pub fn emit_warnings(&self) {
        for warning in &self.warnings {
            eprintln!("{warning}");
        }
    }
}

/// Builds a `ureq::Agent` configured with the resolved proxy and TLS settings.
pub fn build_agent(config: &ProxyConfig) -> Result<Agent, String> {
    let mut builder = Agent::config_builder().http_status_as_error(false);

    if let Some(raw_url) = config.proxy_url.as_deref() {
        let parsed = Proxy::new(raw_url)
            .map_err(|e| format!("Invalid proxy URL '{}': {e}", redact_proxy_url(raw_url)))?;
        let proxy = if let Some(no_proxy_list) = config.no_proxy.as_deref() {
            let mut pb = Proxy::builder(parsed.protocol())
                .host(parsed.host())
                .port(parsed.port())
                .resolve_target(parsed.resolve_target());
            if let Some(user) = parsed.username() {
                pb = pb.username(user);
            }
            if let Some(pass) = parsed.password() {
                pb = pb.password(pass);
            }
            for entry in no_proxy_list
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                pb = pb.no_proxy(entry);
            }
            pb.build().map_err(|e| {
                format!(
                    "Failed to build proxy '{}' with no-proxy: {e}",
                    redact_proxy_url(raw_url)
                )
            })?
        } else {
            parsed
        };
        builder = builder.proxy(Some(proxy));
    } else {
        builder = builder.proxy(None);
    }

    if config.insecure {
        let tls = TlsConfig::builder().disable_verification(true).build();
        builder = builder.tls_config(tls);
    }

    Ok(builder.build().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_credentials_in_proxy_urls() {
        assert_eq!(
            redact_proxy_url("http://alice:s3cr3t@proxy.internal:8080"),
            "http://***:***@proxy.internal:8080"
        );
        assert_eq!(
            redact_proxy_url("socks5://user@proxy.internal:1080/path"),
            "socks5://***@proxy.internal:1080/path"
        );
        assert_eq!(
            redact_proxy_url("http://proxy.internal:8080"),
            "http://proxy.internal:8080"
        );
    }

    #[test]
    fn cli_proxy_overrides_env_and_emits_redacted_warning() {
        let mut env = HashMap::new();
        env.insert(
            "HTTPS_PROXY".into(),
            "http://envuser:envpass@env.proxy:8080".into(),
        );
        env.insert("NO_PROXY".into(), "localhost,127.0.0.1".into());
        let cfg = ProxyConfig::from_map_and_cli(
            &env,
            Some("http://cliuser:clipass@cli.proxy:9090"),
            Some(".internal"),
        );
        assert_eq!(
            cfg.proxy_url.as_deref(),
            Some("http://cliuser:clipass@cli.proxy:9090")
        );
        assert_eq!(cfg.warnings.len(), 2);
        assert!(!cfg.warnings[0].contains("clipass"));
        assert!(!cfg.warnings[0].contains("envpass"));
    }

    #[test]
    fn precedence_and_case_insensitive_socks_proxy_env_vars() {
        let mut env = HashMap::new();
        env.insert("socks_proxy".into(), "socks5://127.0.0.1:1080".into());
        let cfg = ProxyConfig::from_map_and_cli(&env, None, None);
        assert_eq!(cfg.proxy_url.as_deref(), Some("socks5://127.0.0.1:1080"));
        assert!(build_agent(&cfg).is_ok());

        env.insert("MCP_PROXY".into(), "http://127.0.0.1:8004".into());
        let cfg = ProxyConfig::from_map_and_cli(&env, None, None);
        assert_eq!(cfg.proxy_url.as_deref(), Some("http://127.0.0.1:8004"));
    }
}
