//! Headless app config export using the current authenticated Link and its model roster.
mod droid;
pub(crate) mod dsh;
mod gentle_shell;
pub(crate) mod kimi;
mod omp;
pub(crate) mod openclaw;
mod qoder;
mod raycast;
pub(crate) mod t3code;
mod workbuddy;
mod yaml_clients;
pub(crate) mod zcode;
use crate::{managed_link, model_roster, opencode, platform, runtime_health};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::{
    env, fs,
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
};

const USAGE: &str = "Usage: ocx export --client <opencode|pi|omp|gajae|prime|aside|omo|gentle-shell|cline|hermes|mcode|commandcode|kilo|zcode|qoder|qoder-cn|workbuddy|workbuddy-ai|t3code|openclaw|raycast|kimi|droid|dsh> [--model-names <alias|routed>] [--json] [--out <path>] [--force]";

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct ExportSettings {
    hostname: String,
    unauthenticated_loopback_listener: Value,
    port: u16,
    providers: Providers,
    codex_account_namespaces: BTreeMap<String, serde::de::IgnoredAny>,
    omo_client_export: Value,
    combos: Value,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Providers {
    openai: AccountMode,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct AccountMode {
    codex_account_mode: Option<String>,
}

fn label_and_inputs(model: &Value) -> Option<(String, Vec<&str>)> {
    let selector = model["namespaced"].as_str()?;
    let declared = model["inputModalities"].as_array();
    let input = match declared {
        Some(a) if !a.is_empty() => {
            let mut input = Vec::new();
            for s in a.iter().filter_map(Value::as_str) {
                if matches!(s, "text" | "image") && !input.contains(&s) {
                    input.push(s);
                }
            }
            if input.is_empty() {
                return None;
            }
            input
        }
        _ => vec!["text"],
    };
    let provider = if model["native"] == true {
        "native"
    } else {
        model["provider"].as_str().unwrap_or("routed")
    };
    let label = model["displayName"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or(model["id"].as_str())
        .unwrap_or(selector);
    Some((format!("{label} ({provider})"), input))
}

fn command_code<'a>(port: u16, models: impl IntoIterator<Item = &'a Value>) -> Value {
    // Command Code resolves exact keys. Only fold slash/dash spellings for the same route.
    let mut sorted: Vec<_> = models
        .into_iter()
        .filter_map(|model| Some((model["namespaced"].as_str()?, model)))
        .collect();
    sorted.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
    let mut seen = std::collections::BTreeSet::new();
    let mut entries = serde_json::Map::new();
    for (key, model) in sorted {
        let spelling = match key.split_once('/') {
            Some((ns, id)) if !ns.is_empty() => format!("{ns}/{}", id.replace('/', "-")),
            _ => key.to_owned(),
        };
        if key == "__proto__"
            || !seen.insert((spelling, model["provider"].as_str(), model["id"].as_str()))
        {
            continue;
        }
        let mut entry = json!({});
        if let Some(context) = model["contextWindow"].as_u64().filter(|n| *n > 0) {
            entry["contextWindow"] = context.into();
        }
        if let Some(efforts) = model["reasoningEfforts"].as_array() {
            let supported: Vec<_> = efforts
                .iter()
                .filter_map(Value::as_str)
                .filter(|s| matches!(*s, "low" | "medium" | "high" | "xhigh" | "max"))
                .collect();
            if !supported.is_empty() {
                entry["reasoningEfforts"] = json!(supported);
            }
        }
        entries.insert(key.into(), entry);
    }
    json!({"provider":{"opencodex":{"name":"OpenCodex","api":"openai-completions",
        "baseURL":format!("http://127.0.0.1:{port}/v1"),"apiKey":false,"models":entries}}})
}

fn cline_config(port: u16, models: &[Value]) -> Value {
    let mut catalog = serde_json::Map::new();
    for (id, model) in qoder::sorted_catalog(models) {
        if id == "__proto__" {
            continue;
        }
        let Some((name, input)) = label_and_inputs(model) else {
            continue;
        };
        let mut row = json!({"name": name});
        if let Some(n) = model["contextWindow"].as_u64().filter(|n| *n > 0) {
            row["contextWindow"] = n.into();
        }
        if model["inputModalities"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
        {
            row["supportsVision"] = input.contains(&"image").into();
            row["modalities"] = json!({"input": input, "output": ["text"]});
        }
        catalog.insert(id, row);
    }
    let connection = json!({"baseUrl":format!("http://127.0.0.1:{port}/v1"),"protocol":"openai-responses","client":"openai"});
    let mut settings = connection.clone();
    settings["provider"] = "opencodex".into();
    settings["apiKey"] = "opencodex-loopback".into();
    let mut provider = connection;
    provider["name"] = "OpenCodex".into();
    json!({
        "settings":{"version":1,"modes":{},"providers":{"opencodex":{"settings":settings,"updatedAt":"1970-01-01T00:00:00.000Z","tokenSource":"manual"}}},
        "catalog":{"version":1,"providers":{"opencodex":{"provider":provider,"models":catalog}}}
    })
}

fn kilo_config<'a>(
    port: u16,
    models: impl IntoIterator<Item = &'a Value>,
    config: &ExportSettings,
) -> Value {
    let key = "{env:OPENCODEX_KILO_API_KEY}";
    let hostname = config.hostname.trim().to_ascii_lowercase();
    let loopback = matches!(
        hostname.strip_suffix('.').unwrap_or(&hostname),
        "" | "localhost" | "127.0.0.1" | "::1" | "[::1]"
    );
    let mut options = json!({"baseURL":format!("http://127.0.0.1:{port}/v1")});
    if loopback || config.unauthenticated_loopback_listener["enabled"] == true {
        options["apiKey"] = key.into();
    } else {
        options["headers"] = json!({"x-opencodex-api-key":key});
    }
    let mut entries = serde_json::Map::new();
    for row in models {
        let Some(selector) = row["namespaced"].as_str() else {
            continue;
        };
        let (mut entry, _) = opencode::model_entries(row);
        if entry["reasoning"] == true || row["supportsReasoningSummaries"] == true {
            entry["interleaved"] = json!({"field":"reasoning_content"});
        }
        entries.entry(selector).or_insert(entry);
    }
    json!({"$schema":"https://app.kilo.ai/config.json","provider":{"opencodex":{
        "npm":"@ai-sdk/openai-compatible","name":"OpenCodex","options":options,"models":entries}}})
}

fn pi_config(client: &str, port: u16, models: &[Value], config: &ExportSettings) -> Value {
    let mut rows = Vec::new();
    for model in models {
        let Some(canonical) = model["namespaced"].as_str() else {
            continue;
        };
        if config.providers.openai.codex_account_mode.as_deref() == Some("direct")
            && model["native"] == true
            && !canonical
                .split_once('/')
                .is_some_and(|(ns, _)| config.codex_account_namespaces.contains_key(ns))
        {
            continue;
        }
        let selector = if client == "pi" {
            model["nestedNamespaced"].as_str().unwrap_or(canonical)
        } else {
            canonical
        };
        let Some((name, input)) = label_and_inputs(model) else {
            continue;
        };
        let mut row = json!({"id":selector,"name":name,"input":input});
        if let Some(efforts) = model["reasoningEfforts"]
            .as_array()
            .filter(|a| !a.is_empty())
        {
            row["reasoning"] = true.into();
            for (key, effort) in [
                ("off", "none"),
                ("minimal", "minimal"),
                ("low", "low"),
                ("medium", "medium"),
                ("high", "high"),
                ("xhigh", "xhigh"),
                ("max", "max"),
            ] {
                row["thinkingLevelMap"][key] = if efforts.iter().any(|v| v == effort) {
                    effort.into()
                } else if key == "max" && efforts.iter().any(|v| v == "ultra") {
                    "ultra".into()
                } else {
                    Value::Null
                };
            }
        }
        if let Some(context) = model["contextWindow"].as_u64().filter(|n| *n > 0) {
            row["contextWindow"] = context.into();
            row["maxTokens"] = crate::model_output_limits::output_budget(context, model).into();
        }
        rows.push((selector, row));
    }
    let mut compat = json!({"supportsDeveloperRole":false});
    if matches!(client, "omo" | "pi" | "gentle-shell") {
        compat["sendSessionAffinityHeaders"] = true.into();
    }
    let dialect = if client == "omo" && config.omo_client_export["api"] == "openai-responses" {
        "openai-responses"
    } else {
        "openai-completions"
    };
    rows.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
    json!({"providers":{"opencodex":{"api":dialect,"baseUrl":format!("http://127.0.0.1:{port}/v1"),"apiKey":"opencodex-loopback","compat":compat,"models":rows.into_iter().map(|(_,r)|r).collect::<Vec<_>>()}}})
}

pub(crate) struct ProviderDocument {
    pub(crate) yaml: Option<String>,
    pub(crate) config: Value,
    pub(crate) model_names: Option<&'static str>,
    pub(crate) droid_efforts: Option<BTreeMap<String, Vec<String>>>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct AliasPolicy {
    default_aliases: Option<bool>,
    alias_template: Option<String>,
    model_aliases: BTreeMap<String, String>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct NamingConfig {
    default_model_aliases: bool,
    providers: BTreeMap<String, AliasPolicy>,
}

fn provider_names(
    client: &str,
    home: &Path,
    requested: Option<&str>,
    models: &[Value],
) -> Result<&'static str, String> {
    let records = crate::opencode_integration::read_records(&home.join("integrations"))?;
    let bound = &records[client];
    let path = destination(client)?;
    let stored = (bound["configPath"].as_str().map(Path::new) == Some(path.as_path()))
        .then(|| bound["modelNames"].as_str())
        .flatten();
    match requested.or(stored) {
        None | Some("routed") => return Ok("routed"),
        Some("alias") => {}
        _ => return Err("modelNames must be routed or alias".into()),
    }
    let config: NamingConfig = managed_link::read_config(home)?;
    for model in models {
        if model["native"] == true || model["provider"] == "combo" {
            continue;
        }
        let Some(provider) = model["provider"]
            .as_str()
            .and_then(|name| config.providers.get(name))
        else {
            continue;
        };
        if provider
            .default_aliases
            .unwrap_or(config.default_model_aliases)
            || provider
                .alias_template
                .as_ref()
                .is_some_and(|s| !s.is_empty())
            || model["id"]
                .as_str()
                .is_some_and(|id| provider.model_aliases.contains_key(id))
        {
            return Err(format!(
                "{client} alias selector proof unavailable for configured provider"
            ));
        }
    }
    Ok("alias")
}

pub(crate) fn provider_config(
    home: &Path,
    client: &str,
    models: &[Value],
    requested: Option<&str>,
) -> Result<ProviderDocument, String> {
    let config: ExportSettings = managed_link::read_config(home)?;
    let keyless = &config.unauthenticated_loopback_listener;
    let host = if keyless["enabled"] == true {
        ""
    } else {
        config.hostname.trim()
    };
    let port = if keyless["enabled"] == true {
        keyless["port"]
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .unwrap_or(config.port)
    } else {
        config.port
    };
    let routed = models.iter().filter(|m| {
        config.providers.openai.codex_account_mode.as_deref() != Some("direct")
            || m["native"] != true
            || m["namespaced"]
                .as_str()
                .and_then(|s| s.split_once('/'))
                .is_some_and(|(ns, _)| config.codex_account_namespaces.contains_key(ns))
    });
    if matches!(client, "kilo" | "hermes") {
        let normalized = host
            .trim_end_matches('.')
            .trim_start_matches('[')
            .trim_end_matches(']');
        let wildcard = matches!(normalized, "" | "*" | "0")
            || (normalized.split('.').count() == 4
                && normalized
                    .split('.')
                    .all(|part| !part.is_empty() && part.bytes().all(|b| b == b'0')))
            || (normalized.contains(':') && normalized.bytes().all(|b| matches!(b, b':' | b'0')));
        let dial = if wildcard {
            "127.0.0.1".into()
        } else if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host.to_owned()
        };
        if client == "hermes" {
            let routed = routed.cloned().collect::<Vec<_>>();
            let (mut desired, yaml) = yaml_clients::hermes(port, &routed);
            let block = &mut desired["providers"]["opencodex"];
            block["api"] = format!("http://{dial}:{port}/v1").into();
            if !matches!(
                host.trim_end_matches('.').to_ascii_lowercase().as_str(),
                "" | "localhost" | "127.0.0.1" | "[::1]" | "::1"
            ) {
                block["extra_headers"] =
                    json!({"x-opencodex-api-key":"${OPENCODEX_HERMES_API_KEY}"});
            }
            return Ok(ProviderDocument {
                yaml: Some(yaml),
                config: desired,
                model_names: Some(provider_names(client, home, requested, models)?),
                droid_efforts: None,
            });
        }
        let mut desired = kilo_config(port, routed, &config);
        desired["provider"]["opencodex"]["options"]["baseURL"] =
            format!("http://{dial}:{port}/v1").into();
        return Ok(ProviderDocument {
            yaml: None,
            config: desired,
            model_names: None,
            droid_efforts: None,
        });
    }
    if client == "dsh" {
        let base_url = format!("http://{}:{port}/v1", probe_hostname(host));
        let doc = dsh::document(
            &base_url,
            routed,
            config.providers.openai.codex_account_mode.as_deref() == Some("direct"),
            &config.combos,
        );
        return Ok(ProviderDocument {
            yaml: Some(crate::opencode_integration::yaml::render(&doc)),
            config: doc.value(),
            model_names: None,
            droid_efforts: None,
        });
    }
    if client == "droid" {
        let base_url = format!("http://{}:{port}/v1", probe_hostname(host));
        return Ok(ProviderDocument {
            config: droid::document(&base_url, routed.clone())?,
            yaml: None,
            model_names: None,
            droid_efforts: Some(droid::efforts(routed)),
        });
    }
    if client == "kimi" {
        let base_url = format!("http://{}:{port}/v1", probe_hostname(host));
        let doc = kimi::document(&base_url, routed);
        return Ok(ProviderDocument {
            yaml: Some(kimi::render(&doc)),
            config: doc,
            model_names: None,
            droid_efforts: None,
        });
    }
    if client == "raycast" {
        let base_url = format!("http://{}:{port}/v1", probe_hostname(host));
        let doc = raycast::document(&base_url, routed);
        return Ok(ProviderDocument {
            config: doc.value(),
            yaml: Some(crate::opencode_integration::yaml::render(&doc)),
            model_names: None,
            droid_efforts: None,
        });
    }
    if client == "openclaw" {
        let base_url = format!("http://{}:{port}/v1", probe_hostname(host));
        let loopback = matches!(
            host.trim_end_matches('.').to_ascii_lowercase().as_str(),
            "" | "localhost" | "127.0.0.1" | "::1" | "[::1]"
        );
        return Ok(ProviderDocument {
            config: openclaw::document(&base_url, !loopback, routed),
            yaml: None,
            model_names: None,
            droid_efforts: None,
        });
    }
    if client == "t3code" {
        let origin = t3code_origin(host, port);
        return Ok(ProviderDocument {
            config: t3code::document(&origin, routed),
            yaml: None,
            model_names: None,
            droid_efforts: None,
        });
    }
    let host = match host {
        "" => "127.0.0.1",
        "::1" | "[::1]" => "[::1]",
        value
            if value
                .strip_suffix('.')
                .unwrap_or(value)
                .eq_ignore_ascii_case("localhost")
                || value.strip_suffix('.').unwrap_or(value) == "127.0.0.1" =>
        {
            value
        }
        _ => return Err(format!("{client} requires a loopback listener")),
    };
    if client == "cline" {
        let mut doc = cline_config(port, &routed.cloned().collect::<Vec<_>>());
        let base_url = format!("http://{host}:{port}/v1");
        doc["settings"]["providers"]["opencodex"]["settings"]["baseUrl"] = base_url.clone().into();
        doc["catalog"]["providers"]["opencodex"]["provider"]["baseUrl"] = base_url.into();
        return Ok(ProviderDocument {
            config: doc,
            yaml: None,
            model_names: None,
            droid_efforts: None,
        });
    }
    if matches!(client, "qoder" | "qoder-cn" | "workbuddy" | "workbuddy-ai") {
        let base_url = format!("http://{host}:{port}/v1");
        let config = if matches!(client, "workbuddy" | "workbuddy-ai") {
            workbuddy::document(&base_url, routed)
        } else {
            qoder::document(&base_url, routed)
        };
        return Ok(ProviderDocument {
            config,
            yaml: None,
            model_names: None,
            droid_efforts: None,
        });
    }
    if client == "zcode" {
        let mut doc = zcode::document(port, &routed.cloned().collect::<Vec<_>>());
        doc["provider"]["opencodex"]["options"]["baseURL"] =
            format!("http://{host}:{port}/v1").into();
        return Ok(ProviderDocument {
            config: doc,
            yaml: None,
            model_names: None,
            droid_efforts: None,
        });
    }
    if client == "commandcode" {
        let mut desired = command_code(port, routed);
        desired["provider"]["opencodex"]["baseURL"] = format!("http://{host}:{port}/v1").into();
        return Ok(ProviderDocument {
            yaml: None,
            config: desired,
            model_names: Some(provider_names(client, home, requested, models)?),
            droid_efforts: None,
        });
    }
    if matches!(client, "gajae" | "mcode" | "omp") {
        let models = routed.cloned().collect::<Vec<_>>();
        let (config, yaml) = if client == "mcode" {
            let (mut doc, yaml) = yaml_clients::mcode(port, &models);
            doc["custom_provider"]["opencodex"]["options"]["baseURL"] =
                format!("http://{host}:{port}").into();
            (doc, yaml)
        } else {
            let (mut doc, yaml) = yaml_clients::agent_models(client, port, &models);
            doc["providers"]["opencodex"]["baseUrl"] = format!("http://{host}:{port}/v1").into();
            (doc, yaml)
        };
        return Ok(ProviderDocument {
            yaml: Some(yaml),
            config,
            model_names: None,
            droid_efforts: None,
        });
    }
    let mut desired = pi_config(client, port, models, &config);
    desired["providers"]["opencodex"]["baseUrl"] = format!("http://{host}:{port}/v1").into();
    Ok(ProviderDocument {
        yaml: None,
        config: desired,
        model_names: None,
        droid_efforts: None,
    })
}

pub(crate) fn kilo_candidates() -> [PathBuf; 5] {
    let dir = env::var_os("XDG_CONFIG_HOME")
        .filter(|s| !s.is_empty())
        .map_or_else(
            || platform::resolve_user_home().join(".config"),
            PathBuf::from,
        )
        .join("kilo");
    [
        "kilo.jsonc",
        "kilo.json",
        "opencode.jsonc",
        "opencode.json",
        "config.json",
    ]
    .map(|name| dir.join(name))
}

fn probe_hostname(host: &str) -> String {
    let normalized = host
        .trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']');
    let wildcard = matches!(normalized, "" | "*" | "0")
        || (normalized.split('.').count() == 4
            && normalized
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|b| b == b'0')))
        || (normalized.contains(':') && normalized.bytes().all(|b| matches!(b, b':' | b'0')));
    if wildcard {
        "127.0.0.1".into()
    } else if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.into()
    }
}

fn t3code_origin(host: &str, port: u16) -> String {
    let dial = probe_hostname(host).to_ascii_lowercase();
    let authority = if port == 80 {
        dial
    } else {
        format!("{dial}:{port}")
    };
    format!("http://{authority}")
}

fn local_admission(cfg: &Value) -> bool {
    let host = cfg["hostname"]
        .as_str()
        .unwrap_or_default()
        .trim()
        .trim_end_matches('.');
    cfg["unauthenticatedLoopbackListener"]["enabled"] == true
        || matches!(
            host.to_ascii_lowercase().as_str(),
            "" | "localhost" | "127.0.0.1" | "::1" | "[::1]"
        )
}

pub(crate) fn validate_dsh(home: &Path) -> Result<(), String> {
    if local_admission(&managed_link::read_config::<Value>(home)?) {
        Ok(())
    } else {
        Err("DSH requires a loopback-only listener.".into())
    }
}

pub(crate) fn validate_droid(home: &Path) -> Result<(), String> {
    if local_admission(&managed_link::read_config::<Value>(home)?) {
        Ok(())
    } else {
        Err("Factory Droid requires a loopback-only listener.".into())
    }
}

pub(crate) fn validate_kimi(home: &Path) -> Result<(), String> {
    let cfg: Value = managed_link::read_config(home)?;
    if local_admission(&cfg) {
        Ok(())
    } else {
        Err("Kimi Code requires a loopback-only listener.".into())
    }
}

pub(crate) fn validate_raycast(home: &Path) -> Result<(), String> {
    let cfg: Value = managed_link::read_config(home)?;
    if local_admission(&cfg) {
        Ok(())
    } else {
        Err("Raycast requires a loopback listener because its settings have no safe API key reference.".into())
    }
}

pub(crate) fn validate_t3code(home: &Path, applying: bool) -> Result<(), String> {
    let cfg: Value = managed_link::read_config(home)?;
    if !local_admission(&cfg) {
        return Err("T3 Code's placeholder credential requires a loopback-only listener.".into());
    }
    let fallback = cfg["claudeCode"]["enabled"] != false;
    let messages = match cfg.get("apiSurfaces") {
        None => fallback,
        Some(Value::Object(surfaces)) => match surfaces.get("messages") {
            None => fallback,
            Some(Value::Object(surface)) => surface
                .get("enabled")
                .map_or(fallback, |enabled| enabled == true),
            Some(_) => false,
        },
        Some(_) => false,
    };
    if applying && !messages {
        return Err("T3 Code needs the Messages API; turn on Messages on the API page (apiSurfaces.messages.enabled) first.".into());
    }
    Ok(())
}

pub(crate) fn normalize_directory(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut resolved = PathBuf::from("/");
    for part in path.components() {
        match part {
            Component::Normal(name) => resolved.push(name),
            Component::ParentDir => {
                resolved.pop();
            }
            _ => {}
        }
    }
    resolved
}

pub(crate) fn destination(client: &str) -> Result<PathBuf, String> {
    let home = platform::resolve_user_home();
    if client == "droid" {
        return Ok(home.join(".factory/settings.json"));
    }
    if client == "dsh" {
        return Ok(dsh::home()?.join("settings.yaml"));
    }
    if client == "kimi" {
        return crate::route_installation::target(client)
            .ok_or_else(|| "invalid Kimi Code config directory".into());
    }
    if client == "raycast" {
        return Ok(home.join(".config/raycast/ai/providers.yaml"));
    }
    if client == "openclaw" {
        return openclaw::destination(&home);
    }
    if client == "zcode" {
        return zcode::destination(&home);
    }
    if client == "t3code" {
        let override_dir = env::var("T3CODE_HOME").unwrap_or_default();
        let override_dir = override_dir.trim();
        let root = if override_dir.is_empty() {
            home.join(".t3")
        } else {
            crate::route_installation::absolute(override_dir, &home).ok_or_else(|| {
                format!("T3CODE_HOME must be an absolute path or start with ~; \"{override_dir}\" depends on the working directory, so opencodex and the client would disagree about which file it names.")
            })?
        };
        return Ok(normalize_directory(&root).join("userdata/settings.json"));
    }
    if matches!(client, "qoder" | "qoder-cn" | "workbuddy" | "workbuddy-ai") {
        return crate::route_installation::target(client)
            .ok_or_else(|| format!("invalid {client} config directory"));
    }
    if client == "gajae" {
        return Ok(home.join(".gjc/agent/models.yml"));
    }
    if client == "omp" {
        return omp::destination(&home);
    }
    if client == "kilo" {
        let candidates = kilo_candidates();
        return Ok(candidates
            .iter()
            .find(|path| path.exists())
            .unwrap_or(&candidates[0])
            .clone());
    }
    if client == "gentle-shell" {
        return gentle_shell::destination(&home);
    }
    if client == "commandcode" {
        return Ok(home.join(".commandcode/providers.json"));
    }
    if client == "mcode" {
        for name in ["MINIMAX_DATA_DIR", "MAVIS_DATA_DIR"] {
            let raw = env::var(name).unwrap_or_default();
            let value = raw.trim();
            if value.is_empty() {
                continue;
            }
            let dir = if value == "~" {
                home.clone()
            } else if let Some(path) = value
                .strip_prefix("~/")
                .or_else(|| value.strip_prefix("~\\"))
            {
                home.join(path)
            } else if Path::new(value).is_absolute() {
                PathBuf::from(value)
            } else {
                return Err(format!(
                    "{name} must be an absolute path or start with ~; \"{value}\" depends on the working directory, so opencodex and the client would disagree about which file it names."
                ));
            };
            return Ok(dir.join("config.yaml"));
        }
        return Ok(home.join(".minimax/config.yaml"));
    }
    if client == "hermes" {
        let root = env::var("HERMES_HOME").unwrap_or_default();
        return Ok(if root.trim().is_empty() {
            home.join(".hermes")
        } else {
            PathBuf::from(root.trim())
        }
        .join("config.yaml"));
    }
    if client == "opencode" {
        return Ok(crate::opencode_integration::target());
    }
    if client == "cline" {
        let absolute = |name: &str| -> Result<Option<PathBuf>, String> {
            let raw = env::var(name).unwrap_or_default();
            Ok(match raw.trim() {
                "" => None,
                "~" => Some(home.clone()),
                s if s.starts_with("~/") || s.starts_with("~\\") => Some(home.join(&s[2..])),
                s if Path::new(s).is_absolute() => Some(s.into()),
                _ => return Err(format!("{name} must be an absolute path or start with ~")),
            })
        };
        let path = if let Some(path) = absolute("CLINE_PROVIDER_SETTINGS_PATH")? {
            path
        } else {
            let data = match absolute("CLINE_DATA_DIR")? {
                Some(data) => data,
                None => absolute("CLINE_DIR")?
                    .unwrap_or_else(|| home.join(".cline"))
                    .join("data"),
            };
            data.join("settings/providers.json")
        };
        if path
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("models.json"))
        {
            return Err(
                "CLINE_PROVIDER_SETTINGS_PATH must differ from the sibling models.json catalog"
                    .into(),
            );
        }
        return Ok(path);
    }
    if client == "aside" {
        let root = home.join(".aside");
        let root = root.canonicalize().unwrap_or(root);
        let manifest = root.join("accounts.json");
        let bytes = crate::catalog_sync::read(&manifest, 1024 * 1024)?
            .ok_or_else(|| format!("missing {}", manifest.display()))?;
        let doc: Value =
            serde_json::from_slice(&bytes).map_err(|_| "invalid Aside account manifest")?;
        let id = doc["currentAccountId"]
            .as_u64()
            .ok_or("invalid current Aside account")?;
        return Ok(root.join("u").join(id.to_string()).join("models.json"));
    }
    let variables: &[&str] = match client {
        "pi" => &["PI_CODING_AGENT_DIR"],
        "prime" => &["PRIME_AGENT_CODING_AGENT_DIR"],
        "omo" => &[
            "OMO_CODING_AGENT_DIR",
            "SENPI_CODING_AGENT_DIR",
            "PI_CODING_AGENT_DIR",
        ],
        _ => return Err("unknown export client".into()),
    };
    let mut dir = home.join(format!(".{client}")).join("agent");
    for var in variables {
        let raw = env::var(var).unwrap_or_default();
        dir = match raw.trim() {
            "" => continue,
            "~" => home.clone(),
            s if s.starts_with("~/") || s.starts_with("~\\") => home.join(&s[2..]),
            s if Path::new(s).is_absolute() => s.into(),
            _ => return Err(format!("{var} must be an absolute path or start with ~")),
        };
        break;
    }
    Ok(dir.join("models.json"))
}

struct Options<'a> {
    client: String,
    out: Option<&'a str>,
    model_names: Option<&'a str>,
    json: bool,
    force: bool,
}

fn parse<'a>(args: &[&'a str]) -> Result<Options<'a>, String> {
    let (mut client, mut out) = (None, None);
    let mut model_names = None;
    let (mut json, mut force) = (false, false);
    let mut iter = args.iter().copied();
    while let Some(arg) = iter.next() {
        match arg {
            "--client" if client.is_none() => {
                client = Some(
                    iter.next()
                        .filter(|v| !v.starts_with("--"))
                        .ok_or("--client requires a value")?
                        .trim()
                        .to_ascii_lowercase(),
                )
            }
            arg if arg == "--model-names" || arg.starts_with("--model-names=") => {
                if model_names.is_some() {
                    return Err("--model-names was given more than once".into());
                }
                let mode = arg
                    .strip_prefix("--model-names=")
                    .or_else(|| iter.next())
                    .filter(|s| !s.is_empty() && !s.starts_with("--"))
                    .ok_or("--model-names requires a value")?;
                if !matches!(mode, "alias" | "routed") {
                    return Err("--model-names must be alias or routed".into());
                }
                model_names = Some(mode);
            }
            "--out" if out.is_none() => {
                out = Some(
                    iter.next()
                        .filter(|v| !v.starts_with("--"))
                        .ok_or("--out requires a path")?,
                )
            }
            "--json" if !json => json = true,
            "--force" if !force => force = true,
            _ => return Err(USAGE.into()),
        }
    }

    let client = client
        .filter(|s| {
            matches!(
                s.as_str(),
                "opencode"
                    | "gajae"
                    | "omp"
                    | "pi"
                    | "prime"
                    | "aside"
                    | "omo"
                    | "gentle-shell"
                    | "qoder"
                    | "qoder-cn"
                    | "workbuddy"
                    | "workbuddy-ai"
                    | "t3code"
                    | "openclaw"
                    | "raycast"
                    | "kimi"
                    | "droid"
                    | "dsh"
                    | "zcode"
                    | "kilo"
                    | "cline"
                    | "hermes"
                    | "mcode"
                    | "commandcode"
            )
        })
        .ok_or(USAGE)?;
    if model_names.is_some() && !matches!(client.as_str(), "hermes" | "commandcode") {
        return Err("--model-names requires Hermes or Command Code export, enable, or apply/overwrite preview".into());
    }
    Ok(Options {
        client,
        model_names,
        out,
        json,
        force,
    })
}

enum ExportError {
    Usage(String),
    Runtime(String),
}
impl From<String> for ExportError {
    fn from(e: String) -> Self {
        Self::Runtime(e)
    }
}
impl From<&str> for ExportError {
    fn from(e: &str) -> Self {
        Self::Runtime(e.into())
    }
}
impl From<std::io::Error> for ExportError {
    fn from(e: std::io::Error) -> Self {
        Self::Runtime(e.to_string())
    }
}

fn write_export(path: &Path, text: &str, force: bool) -> Result<(), ExportError> {
    // Special streams and existing hard/symbolic links retain their normal write semantics.
    use std::os::unix::fs::MetadataExt;
    if force && fs::symlink_metadata(path).is_ok_and(|m| !m.is_file() || m.nlink() > 1) {
        fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?
            .write_all(text.as_bytes())?;
        return Ok(());
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let temp = parent.join(format!(".ocx-export-{}.tmp", platform::random_hex(12)?));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)?;
    let mut publish = || -> Result<(), ExportError> {
        if force {
            match fs::OpenOptions::new().write(true).open(path) {
                Ok(old) => file.set_permissions(old.metadata()?.permissions())?,
                Err(e) if e.kind() == ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
            }
        }
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        if force {
            fs::rename(&temp, path)?;
        } else if let Err(e) = fs::hard_link(&temp, path) {
            if e.kind() == ErrorKind::AlreadyExists {
                return Err(ExportError::Usage(format!(
                    "{} already exists. Re-run with --force to replace it, or print the config and merge it yourself.",
                    path.display()
                )));
            }
            return Err(e.into());
        }
        Ok(())
    };
    let result = publish();
    let _ = fs::remove_file(temp);
    result
}

pub(crate) fn command(home: &Path, args: &[&str]) -> u8 {
    if args == ["--help"] || args == ["-h"] {
        println!("{USAGE}");
        return 0;
    }
    let result = parse(args)
        .map_err(ExportError::Usage)
        .and_then(|options| run(home, options));
    match result {
        Ok(()) => 0,
        Err(ExportError::Usage(message)) => {
            eprintln!("Error: {}", crate::managed_cli::terminal_text(&message));
            if message != USAGE {
                eprintln!("{USAGE}");
            }
            2
        }
        Err(ExportError::Runtime(message)) => {
            eprintln!("Error: {}", crate::managed_cli::terminal_text(&message));
            1
        }
    }
}
fn run(home: &Path, options: Options<'_>) -> Result<(), ExportError> {
    let Options {
        client,
        model_names,
        out,
        json,
        force,
    } = options;
    let client = client.as_str();
    if model_names.is_some() {
        let (id, phrase) = managed_link::policy_owner(home)?;
        return Err(managed_link::management_refusal(&id, &phrase).into());
    }
    let conn = managed_link::HomeRead::open(home)?;
    let listener = runtime_health::observe(home)?;
    if listener.port != conn.listen_port {
        return Err("attested runtime port changed".into());
    }
    let mut models = model_roster::fetch(&conn)?
        .into_iter()
        .map(|row| {
            let mut m = row.export();
            if let Some(tools) = row.row["capabilities"]["supports_tools"].as_bool() {
                m["supportsTools"] = tools.into();
            }
            m
        })
        .collect::<Vec<_>>();
    let cfg: ExportSettings = managed_link::read_config(home)?;
    if cfg.providers.openai.codex_account_mode.as_deref() == Some("direct") {
        models.retain(|r| {
            r["native"] != true
                || r["namespaced"]
                    .as_str()
                    .and_then(|s| s.split_once('/'))
                    .is_some_and(|(ns, _)| cfg.codex_account_namespaces.contains_key(ns))
        });
    }
    let (doc, text) = if matches!(client, "omp" | "gajae") {
        yaml_clients::agent_models(client, listener.port, &models)
    } else if matches!(client, "raycast" | "kimi" | "dsh") {
        if client == "kimi" {
            validate_kimi(home)?;
        }
        if client == "dsh" {
            validate_dsh(home)?;
        }
        let provider = provider_config(home, client, &models, None)?;
        (
            provider.config,
            provider.yaml.ok_or("missing client config text")?,
        )
    } else if client == "hermes" {
        yaml_clients::hermes(listener.port, &models)
    } else if client == "mcode" {
        yaml_clients::mcode(listener.port, &models)
    } else {
        let doc = match client {
            "opencode" => opencode::render(home, None, false, listener.port, &models)?,
            "kilo" => kilo_config(listener.port, &models, &cfg),
            "zcode" => zcode::document(listener.port, &models),
            "qoder" | "qoder-cn" | "workbuddy" | "workbuddy-ai" => {
                provider_config(home, client, &models, None)?.config
            }
            "t3code" => {
                validate_t3code(home, false)?;
                provider_config(home, client, &models, None)?.config
            }
            "droid" => {
                validate_droid(home)?;
                provider_config(home, client, &models, None)?.config
            }
            "cline" | "openclaw" => provider_config(home, client, &models, None)?.config,
            "commandcode" => command_code(listener.port, &models),
            _ => pi_config(client, listener.port, &models, &cfg),
        };
        let text = if client == "openclaw" {
            crate::opencode_integration::openclaw::export_text(&doc)
        } else {
            serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())? + "\n"
        };
        (doc, text)
    };
    conn.verify()?;
    if let Some(path) = out {
        write_export(Path::new(path), &text, force)?;
        if json {
            eprintln!("Wrote {}", crate::managed_cli::terminal_text(path));
        }
    }
    if json
        && matches!(
            client,
            "hermes" | "mcode" | "omp" | "gajae" | "openclaw" | "raycast" | "kimi" | "dsh"
        )
    {
        println!("{}", serde_json::to_string_pretty(&doc).unwrap());
    } else {
        print!("{text}");
    }
    if !json {
        let dest = destination(client)
            .map(|p| p.display().to_string())
            .unwrap_or_else(|e| format!("unknown ({e})"));
        let (count, unknown) = if client == "mcode" {
            let rows = doc["custom_provider"]["opencodex"]["models"]
                .as_object()
                .unwrap();
            (
                rows.len(),
                rows.values().filter(|v| v["limit"].is_null()).count(),
            )
        } else if client == "hermes" {
            (
                doc["providers"]["opencodex"]["models"]
                    .as_object()
                    .unwrap()
                    .len(),
                0,
            )
        } else if client == "commandcode" {
            let rows = doc["provider"]["opencodex"]["models"].as_object().unwrap();
            (
                rows.len(),
                rows.values()
                    .filter(|r| r["contextWindow"].is_null())
                    .count(),
            )
        } else if matches!(client, "opencode" | "kilo" | "zcode") {
            let rows = doc["provider"]["opencodex"]["models"].as_object().unwrap();
            (
                rows.len(),
                rows.values().filter(|r| r["limit"].is_null()).count(),
            )
        } else if client == "dsh" {
            let rows = doc["llm-pi-ai"]["providers"]["opencodex"]["models"]
                .as_array()
                .unwrap();
            (
                rows.len(),
                rows.iter()
                    .filter(|row| row["contextWindow"].is_null())
                    .count(),
            )
        } else if client == "droid" {
            let count = doc["customModels"].as_array().unwrap().len();
            (count, count)
        } else if client == "kimi" {
            (doc["models"].as_object().unwrap().len(), 0)
        } else if client == "raycast" {
            let rows = doc["providers"][0]["models"].as_array().unwrap();
            (
                rows.len(),
                rows.iter().filter(|row| row["context"].is_null()).count(),
            )
        } else if client == "openclaw" {
            let rows = doc["models"]["providers"]["opencodex"]["models"]
                .as_array()
                .unwrap();
            (
                rows.len(),
                rows.iter()
                    .filter(|row| row["contextWindow"].is_null())
                    .count(),
            )
        } else if client == "t3code" {
            (
                doc["providerInstances"]["opencodex"]["config"]["customModels"]
                    .as_array()
                    .unwrap()
                    .len(),
                0,
            )
        } else if matches!(client, "workbuddy" | "workbuddy-ai") {
            let rows = doc["models"].as_array().unwrap();
            (
                rows.len(),
                rows.iter()
                    .filter(|row| row["maxInputTokens"].is_null())
                    .count(),
            )
        } else if client == "cline" {
            let rows = doc["catalog"]["providers"]["opencodex"]["models"]
                .as_object()
                .unwrap();
            (
                rows.len(),
                rows.values()
                    .filter(|r| r["contextWindow"].is_null())
                    .count(),
            )
        } else {
            let rows = doc["providers"]["opencodex"]["models"].as_array().unwrap();
            (
                rows.len(),
                rows.iter().filter(|r| r["contextWindow"].is_null()).count(),
            )
        };
        println!();
        if let Some(path) = out {
            println!("Wrote {}", crate::managed_cli::terminal_text(path));
        }
        println!("Destination: {}", crate::managed_cli::terminal_text(&dest));
        println!("Merge this generated configuration into that file; do not replace it.");
        let hint = match client {
            "dsh" => {
                "DSH uses a non-secret loopback bearer placeholder in settings.yaml; loopback needs no key."
            }
            "droid" => {
                "Factory Droid reads keyless models from settings.json. Select one with /model."
            }
            "kimi" => "Kimi Code reads credentials from its config file. Loopback needs no key.",
            "raycast" => {
                "Raycast reads providers.yaml with no api_keys entry. Loopback needs no key."
            }
            "commandcode" => {
                "Command Code uses apiKey: false for this loopback provider. The desktop app uses its own Command Code sign-in."
            }
            "mcode" => {
                "MiniMax Code reads a non-secret placeholder from config.yaml; loopback needs no key."
            }
            "qoder" => {
                "Qoder reads a non-secret placeholder from settings.json; loopback needs no key."
            }
            "workbuddy" | "workbuddy-ai" => "WorkBuddy uses a non-secret loopback placeholder.",
            "t3code" => {
                "Merge providerInstances.opencodex into T3 Code settings.json. Loopback needs no key."
            }
            "qoder-cn" => "Qoder CN uses a non-secret loopback placeholder.",
            "hermes" => "export OPENCODEX_HERMES_API_KEY=<your key>",
            "zcode" => {
                "ZCode reads a non-secret placeholder from v2/config.json; loopback needs no key."
            }
            "kilo" => "export OPENCODEX_KILO_API_KEY=<your key>",
            "opencode" => "export OPENCODEX_OPENCODE_API_KEY=<your key>",
            "cline" => {
                "Cline CLI bundle: settings goes in providers.json, catalog in sibling models.json. Stop Cline before enabling/syncing/restoring, then restart. Select --provider opencodex; the default provider stays unchanged. Loopback only."
            }
            "gajae" => "No environment variable is needed for the loopback provider.",
            "omp" => "OMP reads a non-secret placeholder from models.yml; loopback needs no key.",
            "pi" => "Pi reads a non-secret placeholder from models.json; loopback needs no key.",
            "omo" => "omo reads a non-secret placeholder from models.json; loopback needs no key.",
            "prime" => {
                "Prime Agent reads a non-secret placeholder from models.json; loopback needs no key."
            }
            _ => "Aside reads a non-secret placeholder from models.json; loopback needs no key.",
        };
        println!("Before launching: {hint}");
        println!(
            "{count} model{}; {unknown} omit context limits (the client applies its own defaults).",
            if count == 1 { "" } else { "s" }
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kilo_admission_and_model_capabilities() {
        let mut config: ExportSettings =
            serde_json::from_value(json!({"hostname":"0.0.0.0"})).unwrap();
        let rows = [
            json!({"namespaced":"p/model","id":"model","provider":"p","supportsReasoning":true,
            "supportsTools":false,"inputModalities":["image","text"],"reasoningEfforts":["high"],
            "defaultReasoningEffort":"high","contextWindow":1000,"maxTokens":100,"maxInputTokens":900}),
        ];
        let generated = kilo_config(7254, &rows, &config);
        let block = &generated["provider"]["opencodex"];
        assert_eq!(
            block["options"],
            json!({"baseURL":"http://127.0.0.1:7254/v1",
            "headers":{"x-opencodex-api-key":"{env:OPENCODEX_KILO_API_KEY}"}})
        );
        assert_eq!(
            block["models"]["p/model"],
            json!({"name":"model (p)","limit":{"context":1000,"input":900,"output":100},
            "attachment":true,"modalities":{"input":["image","text"],"output":["text"]},"tool_call":false,"reasoning":true,
            "interleaved":{"field":"reasoning_content"},"options":{"reasoningEffort":"high"},"variants":{"high":{"reasoningEffort":"high"}}})
        );
        config.unauthenticated_loopback_listener = json!({"enabled":true});
        let dedicated = kilo_config(7254, &[], &config);
        assert_eq!(
            dedicated["provider"]["opencodex"]["options"],
            json!({"baseURL":"http://127.0.0.1:7254/v1","apiKey":"{env:OPENCODEX_KILO_API_KEY}"})
        );
    }

    #[test]
    fn command_code_folds_only_equivalent_spellings_of_the_same_route() {
        let model = |key, id| json!({"namespaced":key,"provider":"p","id":id});
        let rows = [
            model("p/a/b", "a/b"),
            model("p/a-b", "a/b"),
            model("p/c/d", "c/d"),
            model("p/c-d", "c-d"),
        ];
        let export = command_code(1234, &rows);
        assert_eq!(
            export["provider"]["opencodex"]["models"],
            json!({"p/a-b":{}, "p/c-d":{}, "p/c/d":{}})
        );
    }
}
