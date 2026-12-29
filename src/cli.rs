use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Stdio,
    Serve {
        host: Option<String>,
        port: Option<u16>,
        api_key: Option<String>,
    },
    ListTools,
    Call {
        tool: String,
        args: Value,
    },
    Help,
    Version,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliArgs {
    pub command: Command,
    pub proxy: Option<String>,
    pub no_proxy: Option<String>,
}

pub fn usage_text() -> &'static str {
    concat!(
        "spaceship-domain-tools-mcp ",
        env!("CARGO_PKG_VERSION"),
        "\n\n",
        "USAGE:\n",
        "  spaceship-domain-tools-mcp [GLOBAL OPTIONS] [SUBCOMMAND]\n\n",
        "SUBCOMMANDS:\n",
        "  stdio                                 Run MCP server over stdio (default when omitted)\n",
        "  serve [OPTIONS]                       Run Streamable HTTP MCP server (/mcp, /health)\n",
        "      --host <HOST>                     Bind host (env: SPACESHIP_MCP_HOST, default: 127.0.0.1)\n",
        "      --port <PORT>                     Bind port (env: SPACESHIP_MCP_PORT, default: 8080)\n",
        "      --api-key <KEY>                   Require Bearer / X-API-Key auth (env: SPACESHIP_MCP_API_KEY, MCP_API_KEY)\n",
        "  list-tools                            Print available MCP tools as JSON\n",
        "  call <TOOL> [--args '<JSON>']         Invoke a tool directly from the CLI\n",
        "  cli [call] <TOOL> [--args '<JSON>']   Alias for direct CLI invocation (also supports `cli list-tools`)\n",
        "  help                                  Show this help message\n\n",
        "GLOBAL OPTIONS:\n",
        "  --proxy <URL>                         Proxy URL (overrides MCP_PROXY, HTTPS_PROXY, HTTP_PROXY, ALL_PROXY, SOCKS_PROXY)\n",
        "  --no-proxy <LIST>                     Comma-separated proxy bypass list (overrides NO_PROXY)\n",
        "  -h, --help                            Show this help message\n",
        "  -V, --version                         Show version\n"
    )
}

fn take_flag_value(
    args: &[String],
    idx: &mut usize,
    flag: &str,
    inline_val: Option<&str>,
) -> Result<String, String> {
    if let Some(v) = inline_val {
        return Ok(v.to_string());
    }
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| format!("Missing value for {flag}"))
}

pub fn parse_args<I, S>(iter: I) -> Result<CliArgs, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let raw: Vec<String> = iter.into_iter().map(Into::into).collect();
    let mut proxy: Option<String> = None;
    let mut no_proxy: Option<String> = None;
    let mut rest: Vec<String> = Vec::new();

    let mut i = 0;
    while i < raw.len() {
        let arg = raw[i].as_str();
        if arg == "--proxy" {
            proxy = Some(take_flag_value(&raw, &mut i, "--proxy", None)?);
        } else if let Some(v) = arg.strip_prefix("--proxy=") {
            proxy = Some(take_flag_value(&raw, &mut i, "--proxy", Some(v))?);
        } else if arg == "--no-proxy" {
            no_proxy = Some(take_flag_value(&raw, &mut i, "--no-proxy", None)?);
        } else if let Some(v) = arg.strip_prefix("--no-proxy=") {
            no_proxy = Some(take_flag_value(&raw, &mut i, "--no-proxy", Some(v))?);
        } else if arg == "-h" || arg == "--help" {
            return Ok(CliArgs {
                command: Command::Help,
                proxy,
                no_proxy,
            });
        } else if arg == "-V" || arg == "--version" {
            return Ok(CliArgs {
                command: Command::Version,
                proxy,
                no_proxy,
            });
        } else if arg == "--" {
            rest.extend_from_slice(&raw[i + 1..]);
            break;
        } else {
            rest.push(raw[i].clone());
        }
        i += 1;
    }

    if rest.is_empty() {
        return Ok(CliArgs {
            command: Command::Stdio,
            proxy,
            no_proxy,
        });
    }

    let sub = rest[0].as_str();
    let sub_args = &rest[1..];

    let command = match sub {
        "help" => Command::Help,
        "stdio" => {
            if !sub_args.is_empty() {
                return Err(format!("Unexpected argument for stdio: '{}'", sub_args[0]));
            }
            Command::Stdio
        }
        "list-tools" => {
            if !sub_args.is_empty() {
                return Err(format!(
                    "Unexpected argument for list-tools: '{}'",
                    sub_args[0]
                ));
            }
            Command::ListTools
        }
        "serve" => {
            let mut host: Option<String> = None;
            let mut port: Option<u16> = None;
            let mut api_key: Option<String> = None;
            let mut j = 0;
            while j < sub_args.len() {
                let a = sub_args[j].as_str();
                if a == "--host" {
                    host = Some(take_flag_value(sub_args, &mut j, "--host", None)?);
                } else if let Some(v) = a.strip_prefix("--host=") {
                    host = Some(take_flag_value(sub_args, &mut j, "--host", Some(v))?);
                } else if a == "--port" {
                    let v = take_flag_value(sub_args, &mut j, "--port", None)?;
                    port = Some(
                        v.parse::<u16>()
                            .map_err(|_| format!("Invalid --port value: '{v}'"))?,
                    );
                } else if let Some(v) = a.strip_prefix("--port=") {
                    port = Some(
                        v.parse::<u16>()
                            .map_err(|_| format!("Invalid --port value: '{v}'"))?,
                    );
                } else if a == "--api-key" {
                    api_key = Some(take_flag_value(sub_args, &mut j, "--api-key", None)?);
                } else if let Some(v) = a.strip_prefix("--api-key=") {
                    api_key = Some(take_flag_value(sub_args, &mut j, "--api-key", Some(v))?);
                } else {
                    return Err(format!("Unknown serve argument: '{a}'"));
                }
                j += 1;
            }
            Command::Serve {
                host,
                port,
                api_key,
            }
        }
        "call" => parse_call_args(sub_args)?,
        "cli" => {
            if sub_args.is_empty() {
                return Err(
                    "Missing subcommand or tool name after 'cli' (try 'cli list-tools' or 'cli call <tool> --args '{...}'')"
                        .into(),
                );
            }
            match sub_args[0].as_str() {
                "list-tools" => {
                    if sub_args.len() > 1 {
                        return Err(format!(
                            "Unexpected argument for cli list-tools: '{}'",
                            sub_args[1]
                        ));
                    }
                    Command::ListTools
                }
                "call" => parse_call_args(&sub_args[1..])?,
                _ => parse_call_args(sub_args)?,
            }
        }
        other => return Err(format!("Unknown subcommand or flag: '{other}'")),
    };

    Ok(CliArgs {
        command,
        proxy,
        no_proxy,
    })
}

fn parse_call_args(args: &[String]) -> Result<Command, String> {
    let mut tool: Option<String> = None;
    let mut raw_json: Option<String> = None;
    let mut j = 0;
    while j < args.len() {
        let a = args[j].as_str();
        if a == "--args" {
            raw_json = Some(take_flag_value(args, &mut j, "--args", None)?);
        } else if let Some(v) = a.strip_prefix("--args=") {
            raw_json = Some(take_flag_value(args, &mut j, "--args", Some(v))?);
        } else if a.starts_with('-') {
            return Err(format!("Unknown call argument: '{a}'"));
        } else if tool.is_none() {
            tool = Some(a.to_string());
        } else {
            return Err(format!("Unexpected positional argument: '{a}'"));
        }
        j += 1;
    }

    let tool = tool.ok_or_else(|| "Missing tool name for call".to_string())?;
    let parsed_args = match raw_json {
        Some(s) => serde_json::from_str::<Value>(&s)
            .map_err(|e| format!("Invalid JSON for --args: {e}"))?,
        None => serde_json::json!({}),
    };
    if !parsed_args.is_object() {
        return Err("--args must be a JSON object".into());
    }
    Ok(Command::Call {
        tool,
        args: parsed_args,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn defaults_to_stdio_with_no_args() {
        let parsed = parse_args(Vec::<String>::new()).unwrap();
        assert_eq!(parsed.command, Command::Stdio);
        assert!(parsed.proxy.is_none());
    }

    #[test]
    fn parses_serve_and_global_proxy_flags() {
        let parsed = parse_args([
            "serve",
            "--host",
            "0.0.0.0",
            "--port=9000",
            "--api-key",
            "tok",
            "--proxy",
            "http://127.0.0.1:8080",
            "--no-proxy=localhost",
        ])
        .unwrap();
        assert_eq!(
            parsed.command,
            Command::Serve {
                host: Some("0.0.0.0".into()),
                port: Some(9000),
                api_key: Some("tok".into()),
            }
        );
        assert_eq!(parsed.proxy.as_deref(), Some("http://127.0.0.1:8080"));
        assert_eq!(parsed.no_proxy.as_deref(), Some("localhost"));
    }

    #[test]
    fn parses_call_and_cli_subcommands() {
        let call = parse_args(["call", "domains", "--args", r#"{"action":"list"}"#]).unwrap();
        assert_eq!(
            call.command,
            Command::Call {
                tool: "domains".into(),
                args: json!({"action": "list"}),
            }
        );
        let cli_short = parse_args(["cli", "account"]).unwrap();
        assert_eq!(
            cli_short.command,
            Command::Call {
                tool: "account".into(),
                args: json!({}),
            }
        );
        let list = parse_args(["cli", "list-tools"]).unwrap();
        assert_eq!(list.command, Command::ListTools);
    }
}
