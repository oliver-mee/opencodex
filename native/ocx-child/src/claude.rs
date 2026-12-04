//! Claude Code launcher for a connected headless Remote Link client.
use crate::{
    managed_link::{HomeRead, read_config},
    platform, routes,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    env,
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Config {
    client: Selection,
    #[serde(default)]
    providers: Value,
    #[serde(default)]
    unauthenticated_loopback_listener: Value,
    #[serde(default)]
    claude_code: Value,
    #[serde(default)]
    api_keys: Vec<Value>,
    #[serde(default)]
    disabled_models: Vec<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Selection {
    selected_clients: Vec<String>,
}

fn cache_payload(bytes: &[u8], base: &str, now: u64) -> Result<(Value, Vec<String>), String> {
    #[derive(Deserialize)]
    struct Models {
        data: Vec<Value>,
    }
    let response: Models =
        serde_json::from_slice(bytes).map_err(|_| "invalid Claude model list")?;
    let mut models = Vec::new();
    let mut selectors = Vec::new();
    for model in response.data {
        let Some(id) = model["id"].as_str() else {
            continue;
        };
        if id.is_empty() {
            continue;
        }
        selectors.push(id.to_owned());
        let lower = id.to_ascii_lowercase();
        if !lower.contains("claude") && !lower.contains("anthropic") {
            continue;
        }
        let mut row = json!({"id":id});
        for field in ["display_name", "description"] {
            if let Some(value) = model[field].as_str() {
                row[field] = value.into();
            }
        }
        models.push(row);
    }
    Ok((
        json!({"baseUrl":base,"fetchedAt":now,"models":models}),
        selectors,
    ))
}

pub(crate) fn config_dir() -> PathBuf {
    env::var_os("CLAUDE_CONFIG_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| platform::resolve_user_home().join(".claude"))
}

fn refresh(connection: &HomeRead, base: &str) -> Result<Vec<String>, String> {
    let bytes = connection.get(routes::CLAUDE_GATEWAY_MODELS, 8 * 1024 * 1024)?;
    let (payload, selectors) = cache_payload(&bytes, base, platform::now_epoch_ms())?;
    let dir = config_dir();
    connection.verify()?;
    if let Err(err) = platform::write_app_file_atomic(
        &dir.join("cache/gateway-models.json"),
        payload.to_string().as_bytes(),
        true,
    ) {
        eprintln!("Claude picker cache write failed: {err}");
    }
    Ok(selectors)
}

fn owned_token(value: &str, config: &Config) -> bool {
    let v = value.trim();
    if v.is_empty() {
        return false;
    }
    matches!(
        v,
        "opencodex-proxy" | "opencodex-local" | "opencodex-loopback"
    ) || ["ocx_data_", "ocx_admin_", "ocx_session_"]
        .iter()
        .any(|p| v.starts_with(p))
        || v.strip_prefix("ocx_")
            .is_some_and(|s| s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        || config
            .api_keys
            .iter()
            .any(|key| key["key"].as_str() == Some(v))
        || ["OPENCODEX_ADMIN_AUTH_TOKEN", "OPENCODEX_API_AUTH_TOKEN"]
            .iter()
            .any(|name| env::var(name).as_deref() == Ok(v))
}

pub(crate) fn set_default(cmd: &mut Command, key: &str, value: &str) {
    if env::var_os(key).is_none_or(|v| v.is_empty()) {
        cmd.env(key, value);
    }
}

fn local_native_destination(value: &str, port: u16, listener: &Value) -> bool {
    let Ok(url) = url::Url::parse(value) else {
        return false;
    };
    if url.scheme() != "http"
        || !url.username().is_empty()
        || url.password().is_some()
        || !matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
    {
        return false;
    }
    let other = listener["port"]
        .as_u64()
        .and_then(|n| u16::try_from(n).ok());
    url.port_or_known_default()
        .is_some_and(|p| p == port || (listener["enabled"] == true && Some(p) == other))
}

pub(crate) fn launch(home: &Path, args: &[String]) -> Result<(), String> {
    let connection = HomeRead::open(home)?;
    let config: Config = read_config(home)?;
    if !config
        .client
        .selected_clients
        .iter()
        .any(|id| id == "claude")
    {
        return Err("Claude is not selected for this Remote Link".into());
    }
    let enabled = config.claude_code["enabled"] != false;
    let base = format!("http://127.0.0.1:{}", connection.listen_port);
    let mut cmd = Command::new("claude");

    for (key, _) in env::vars_os() {
        if ["OPENCODEX_ADMIN_AUTH_TOKEN", "OPENCODEX_API_AUTH_TOKEN"]
            .iter()
            .any(|name| key.to_string_lossy().eq_ignore_ascii_case(name))
        {
            cmd.env_remove(key);
        }
    }
    let mut user_auth = false;
    let mut owned_auth = false;
    for key in ["ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY"] {
        if let Ok(v) = env::var(key) {
            if owned_token(&v, &config) {
                owned_auth = true;
                cmd.env_remove(key);
            } else if !v.trim().is_empty() {
                user_auth = true;
            }
        }
    }
    if enabled {
        crate::managed_start::ensure(home, connection.listen_port)?;
        let requested = env::var("ANTHROPIC_BASE_URL").unwrap_or_default();
        set_default(&mut cmd, "ANTHROPIC_BASE_URL", &base);
        if requested.is_empty() || requested.trim_end_matches('/') == base {
            if !user_auth {
                cmd.env("ANTHROPIC_AUTH_TOKEN", "opencodex-local");
                set_default(&mut cmd, "CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST", "1");
            }
            match refresh(&connection, &base) {
                Ok(exposed) if !config.claude_code["subagentModelForce"].is_null() => {
                    if let Some(target) = crate::claude_agents::force_model(
                        &config.claude_code,
                        &config.disabled_models,
                        &exposed,
                        &crate::claude_context::context_windows(),
                    ) {
                        set_default(&mut cmd, "CLAUDE_CODE_SUBAGENT_MODEL", &target);
                        set_default(&mut cmd, "CLAUDE_CODE_SUBAGENT_MODEL_FORCE", "1");
                    } else {
                        eprintln!("Claude forced subagent model is unavailable");
                    }
                }
                Err(e) => eprintln!("Claude model picker cache could not be refreshed: {e}"),
                _ => {}
            }
            if let Err(e) =
                crate::claude_agents::refresh(&connection, &config.claude_code, &config_dir())
            {
                eprintln!("Claude agent definitions could not be refreshed: {e}");
            }
        }
        set_default(&mut cmd, "CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY", "1");
        if config.claude_code["alwaysEnableEffort"] == true {
            set_default(&mut cmd, "CLAUDE_CODE_ALWAYS_ENABLE_EFFORT", "1");
        }
        crate::claude_context::apply(&mut cmd, &config.claude_code);
        let search = &config.claude_code["toolSearch"];
        if search == true {
            set_default(&mut cmd, "ENABLE_TOOL_SEARCH", "true");
        } else if let Some(v) = search.as_str().map(str::trim).filter(|v| !v.is_empty()) {
            set_default(&mut cmd, "ENABLE_TOOL_SEARCH", v);
        }
    } else {
        crate::claude_native::configure(
            &mut cmd,
            &config.providers,
            &config.claude_code,
            &config_dir(),
            args,
        );
        if owned_auth {
            cmd.env_remove("CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST");
        }
        if owned_auth
            && env::var("ANTHROPIC_BASE_URL").is_ok_and(|v| {
                local_native_destination(
                    &v,
                    connection.listen_port,
                    &config.unauthenticated_loopback_listener,
                )
            })
        {
            cmd.env_remove("ANTHROPIC_BASE_URL");
        }
        for name in [
            "CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY",
            "CLAUDE_CODE_MAX_CONTEXT_TOKENS",
            "CLAUDE_CODE_AUTO_COMPACT_WINDOW",
            "CLAUDE_CODE_ALWAYS_ENABLE_EFFORT",
            "DISABLE_COMPACT",
        ] {
            cmd.env_remove(name);
        }
    }
    connection.verify()?;
    Err(format!(
        "could not launch Claude Code: {}",
        cmd.args(args).exec()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_destination_recognizes_owned_loopback_ports() {
        let listener = json!({"enabled":true,"port":1234});
        for url in [
            "http://localhost:10100/a",
            "http://[::1]:1234",
            "http://127.0.0.1:10100/",
        ] {
            assert!(local_native_destination(url, 10100, &listener));
        }
        for url in [
            "http://caller@localhost:1234",
            "https://localhost:1234",
            "http://localhost:1235",
            "http://example.com:10100",
        ] {
            assert!(!local_native_destination(url, 10100, &listener));
        }
    }
    #[test]
    fn picker_retains_gateway_order_and_optional_text() {
        let input=br#"{"data":[{"id":"ocx-CLAUDE-x","display_name":"X","description":null},{"id":"gpt"},{"id":"anthropic/y","description":"Y","secret":"unused"},null]}"#;
        assert_eq!(
            cache_payload(input, "http://localhost", 9).unwrap().0,
            json!({"baseUrl":"http://localhost","fetchedAt":9,"models":[{"id":"ocx-CLAUDE-x","display_name":"X"},{"id":"anthropic/y","description":"Y"}]})
        );
    }
}
