use std::collections::HashMap;
use std::env;

use serde_json::{Value, json};
use ureq::Agent;

use crate::proxy::{ProxyConfig, build_agent};
use crate::security::SecurityPolicy;

const DEFAULT_API_BASE_URL: &str = "https://spaceship.dev/api/v1";

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

pub trait HttpTransport: Send + Sync {
    fn request(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&str>,
    ) -> Result<HttpResponse, String>;
}

pub struct UreqTransport {
    agent: Agent,
}

impl UreqTransport {
    pub fn from_proxy_config(config: &ProxyConfig) -> Result<Self, String> {
        let agent = build_agent(config)?;
        Ok(Self { agent })
    }
}

impl HttpTransport for UreqTransport {
    fn request(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&str>,
    ) -> Result<HttpResponse, String> {
        let resp = match method {
            "GET" => {
                let mut req = self.agent.get(url);
                for (k, v) in headers {
                    req = req.header(k, v);
                }
                req.call().map_err(|e| format!("HTTP GET error: {e}"))?
            }
            "DELETE" => {
                if let Some(b) = body {
                    // Some endpoints (e.g. DELETE /dns/records/{domain}) take a JSON body.
                    let mut req = self.agent.delete(url).force_send_body();
                    for (k, v) in headers {
                        req = req.header(k, v);
                    }
                    req.send(b).map_err(|e| format!("HTTP DELETE error: {e}"))?
                } else {
                    let mut req = self.agent.delete(url);
                    for (k, v) in headers {
                        req = req.header(k, v);
                    }
                    req.call().map_err(|e| format!("HTTP DELETE error: {e}"))?
                }
            }
            "PUT" => {
                let mut req = self.agent.put(url);
                for (k, v) in headers {
                    req = req.header(k, v);
                }
                req.send(body.unwrap_or(""))
                    .map_err(|e| format!("HTTP PUT error: {e}"))?
            }
            "PATCH" => {
                let mut req = self.agent.patch(url);
                for (k, v) in headers {
                    req = req.header(k, v);
                }
                req.send(body.unwrap_or(""))
                    .map_err(|e| format!("HTTP PATCH error: {e}"))?
            }
            _ => {
                let mut req = self.agent.post(url);
                for (k, v) in headers {
                    req = req.header(k, v);
                }
                req.send(body.unwrap_or(""))
                    .map_err(|e| format!("HTTP {method} error: {e}"))?
            }
        };

        let status = resp.status().as_u16();
        let resp_headers = resp
            .headers()
            .iter()
            .filter_map(|(k, v)| {
                v.to_str()
                    .ok()
                    .map(|vs| (k.as_str().to_string(), vs.to_string()))
            })
            .collect();
        let mut resp = resp;
        let text = resp
            .body_mut()
            .read_to_string()
            .map_err(|e| format!("Read body error: {e}"))?;
        Ok(HttpResponse {
            status,
            headers: resp_headers,
            body: text,
        })
    }
}

#[derive(Debug, Clone)]
pub struct ApiResult {
    pub status: u16,
    pub body: Value,
    pub async_operation_id: Option<String>,
}

pub struct SpaceshipClient {
    env: HashMap<String, String>,
    policy: SecurityPolicy,
    transport: Box<dyn HttpTransport>,
}

impl SpaceshipClient {
    pub fn from_env_with_proxy(proxy_config: &ProxyConfig) -> Result<Self, String> {
        let env: HashMap<String, String> = env::vars().collect();
        let transport = UreqTransport::from_proxy_config(proxy_config)?;
        Ok(Self::new(env, Box::new(transport)))
    }

    pub fn new(env: HashMap<String, String>, transport: Box<dyn HttpTransport>) -> Self {
        let policy = SecurityPolicy::from_env(&env);
        Self {
            env,
            policy,
            transport,
        }
    }

    pub fn policy(&self) -> &SecurityPolicy {
        &self.policy
    }

    fn get_env(&self, key: &str) -> Option<&str> {
        self.env
            .get(key)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
    }

    fn base_url(&self) -> String {
        if let Some(proxy) = self.get_env("SPACESHIP_PROXY_URL") {
            return proxy.trim_end_matches('/').to_string();
        }
        self.get_env("SPACESHIP_API_BASE_URL")
            .unwrap_or(DEFAULT_API_BASE_URL)
            .trim_end_matches('/')
            .to_string()
    }

    pub fn request(
        &self,
        method: &str,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> Result<ApiResult, String> {
        let proxy_url = self.get_env("SPACESHIP_PROXY_URL");
        let mut headers: Vec<(String, String)> = vec![
            ("Accept".to_string(), "application/json".to_string()),
            (
                "User-Agent".to_string(),
                format!("spaceship-domain-tools-mcp/{}", env!("CARGO_PKG_VERSION")),
            ),
        ];

        if proxy_url.is_some() {
            if let Some(tok) = self.get_env("SPACESHIP_PROXY_TOKEN") {
                headers.push(("Authorization".to_string(), format!("Bearer {tok}")));
            }
            if let Some(k) = self.get_env("SPACESHIP_API_KEY") {
                headers.push(("X-API-Key".to_string(), k.to_string()));
            }
            if let Some(s) = self.get_env("SPACESHIP_API_SECRET") {
                headers.push(("X-API-Secret".to_string(), s.to_string()));
            }
        } else {
            let api_key = self.get_env("SPACESHIP_API_KEY").ok_or_else(|| {
                "Missing Spaceship credentials. Set SPACESHIP_API_KEY and SPACESHIP_API_SECRET (or SPACESHIP_PROXY_URL)."
                    .to_string()
            })?;
            let api_secret = self.get_env("SPACESHIP_API_SECRET").ok_or_else(|| {
                "Missing Spaceship credentials. Set SPACESHIP_API_KEY and SPACESHIP_API_SECRET (or SPACESHIP_PROXY_URL)."
                    .to_string()
            })?;
            headers.push(("X-API-Key".to_string(), api_key.to_string()));
            headers.push(("X-API-Secret".to_string(), api_secret.to_string()));
        }

        let body_str = match body {
            Some(v) => {
                headers.push(("Content-Type".to_string(), "application/json".to_string()));
                Some(serde_json::to_string(v).map_err(|e| format!("JSON encode error: {e}"))?)
            }
            None => None,
        };

        let clean_path = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };

        let mut url = format!("{}{clean_path}", self.base_url());
        if !query.is_empty() {
            let qs: Vec<String> = query
                .iter()
                .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
                .collect();
            url.push('?');
            url.push_str(&qs.join("&"));
        }

        let resp = self
            .transport
            .request(method, &url, &headers, body_str.as_deref())?;

        let async_operation_id = resp
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("spaceship-async-operationid"))
            .map(|(_, v)| v.clone());

        let parsed_body = if resp.body.trim().is_empty() {
            json!({})
        } else {
            serde_json::from_str::<Value>(&resp.body)
                .unwrap_or_else(|_| json!({ "raw": resp.body }))
        };

        if resp.status >= 400 {
            let detail = parsed_body
                .get("detail")
                .or_else(|| parsed_body.get("message"))
                .or_else(|| parsed_body.get("title"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| {
                    if resp.body.is_empty() {
                        format!("HTTP {}", resp.status)
                    } else {
                        resp.body.clone()
                    }
                });
            return Err(format!(
                "Spaceship API error (HTTP {}): {detail}",
                resp.status
            ));
        }

        Ok(ApiResult {
            status: resp.status,
            body: parsed_body,
            async_operation_id,
        })
    }
}

pub fn normalize_domain(raw: &str) -> Result<String, String> {
    let domain = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty()
        || !domain.contains('.')
        || domain.contains("..")
        || domain.contains('/')
        || domain.contains('\\')
        || domain.contains('?')
        || domain.contains('#')
        || domain.chars().any(char::is_whitespace)
    {
        return Err(format!("Invalid domain: '{raw}'"));
    }
    Ok(domain)
}

pub fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}
