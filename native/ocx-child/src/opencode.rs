//! Build the two OpenCode provider generations from the connected Home model roster.
use crate::{managed_link::HomeRead, model_roster, runtime_health};
use serde_json::{Map, Value, json};
use std::path::Path;
const EFFORTS: &[&str] = &[
    "none", "minimal", "low", "medium", "high", "xhigh", "max", "ultra",
];
fn positive(v: &Value) -> Option<u64> {
    v.as_u64().filter(|&n| n > 0 && n <= 9_007_199_254_740_991)
}
pub(super) fn model_entries(row: &Value) -> (Value, Value) {
    let id = row["displayName"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or(row["id"].as_str())
        .or(row["namespaced"].as_str())
        .unwrap_or("");
    let provider = if row["native"] == true {
        "native"
    } else {
        row["provider"].as_str().unwrap_or("routed")
    };
    let label = format!("{id} ({provider})");
    let mut legacy = json!({"name":label});
    let mut modern = legacy.clone();
    if let Some(context) = positive(&row["contextWindow"]) {
        let output = crate::model_output_limits::output_budget(context, row);
        let mut limit = json!({"context":context,"output":output});
        if let Some(input) = positive(&row["maxInputTokens"]) {
            limit["input"] = input.min(context).into();
        }
        legacy["limit"] = limit.clone();
        modern["limit"] = limit;
    }
    let mut input = Vec::new();
    if let Some(modalities) = row["inputModalities"].as_array() {
        for m in modalities.iter().filter_map(Value::as_str) {
            if matches!(m, "text" | "audio" | "image" | "video" | "pdf") && !input.contains(&m) {
                input.push(m);
            }
        }
    }
    if !input.is_empty() {
        legacy["attachment"] = json!(input.iter().any(|&m| m != "text"));
        legacy["modalities"] = json!({"input":input,"output":["text"]});
    }
    if let Some(tools) = row["supportsTools"].as_bool() {
        legacy["tool_call"] = tools.into();
        modern["capabilities"] = json!({"tools":tools});
        if !input.is_empty() {
            modern["capabilities"]["input"] = json!(input);
            modern["capabilities"]["output"] = json!(["text"]);
        }
    }

    let supported = row["supportsReasoning"].as_bool();
    let toggle = row["supportsThinkingToggle"].as_bool();
    let effort_axis = row["supportsReasoningEffort"].as_bool();
    let declared = row["reasoningEfforts"].as_array();
    let mut efforts: Vec<&str> = EFFORTS
        .iter()
        .copied()
        .filter(|e| {
            declared.is_some_and(|v| {
                v.iter()
                    .any(|x| x.as_str().or(x["value"].as_str()) == Some(e))
            })
        })
        .collect();
    let strength = efforts.iter().any(|&e| e != "none");
    if supported == Some(false) || effort_axis == Some(false) {
        efforts.clear();
    }
    if supported != Some(false) && toggle == Some(true) {
        efforts.retain(|&e| e != "none");
        if efforts.is_empty() {
            efforts.push("high");
        }
        efforts.insert(0, "none");
    } else if toggle == Some(false) {
        efforts.retain(|&e| e != "none");
    }
    let reason = supported.or_else(|| {
        (toggle == Some(true) || effort_axis == Some(true) || efforts.iter().any(|&e| e != "none"))
            .then_some(true)
    });
    if let Some(v) = reason {
        legacy["reasoning"] = v.into();
    }
    let explicit = row["defaultReasoningEffort"]
        .as_str()
        .filter(|v| efforts.contains(v));
    let default = match (toggle, row["defaultThinkingEnabled"].as_bool(), supported) {
        (Some(true), Some(false), s) if s != Some(false) => Some("none"),
        (Some(true), on, s) if s != Some(false) && (effort_axis == Some(false) || !strength) => {
            on.and_then(|v| v.then_some("high"))
        }
        (Some(true), Some(true), _) if explicit == Some("none") => None,
        _ => explicit,
    };
    if let Some(e) = default {
        legacy["options"] = json!({"reasoningEffort":e});
        modern["settings"] = json!({"reasoningEffort":e});
    }
    let constrained = toggle == Some(true)
        || effort_axis.is_some()
        || supported == Some(false)
        || (toggle == Some(false) && declared.is_some());
    let mut variants = Map::new();
    if constrained || (efforts.is_empty() && reason == Some(true)) {
        for &id in EFFORTS {
            if id != "ultra" || constrained {
                variants.insert(id.into(), json!({"disabled":true}));
            }
        }
    } else if toggle == Some(false) {
        variants.insert("none".into(), json!({"disabled":true}));
    }
    for &e in &efforts {
        variants.insert(e.into(), json!({"reasoningEffort":e}));
    }
    if !variants.is_empty() {
        legacy["variants"] = variants.into();
    }
    modern["variants"] = efforts
        .into_iter()
        .map(|e| json!({"id":e,"settings":{"reasoningEffort":e}}))
        .collect();
    (legacy, modern)
}
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExportPreferences {
    #[serde(default)]
    opencode_client_export: Value,
    #[serde(default)]
    unauthenticated_loopback_listener: Value,
}

impl ExportPreferences {
    fn apply_timeouts(&self, settings: &mut Value) {
        for (source, target) in [
            ("headerTimeoutMs", "headerTimeout"),
            ("chunkTimeoutMs", "chunkTimeout"),
            ("timeoutMs", "timeout"),
        ] {
            let value = &self.opencode_client_export[source];
            if value.as_bool() == Some(false) || value.as_f64().is_some_and(|n| n > 0.0) {
                settings[target] = value.clone();
            }
        }
    }
}

pub(crate) fn config(home: &Path, inline: Option<&str>, persistent: bool) -> Result<Value, String> {
    let connection = HomeRead::open(home)?;
    connected_config(home, &connection, inline, persistent).map(|(config, _)| config)
}

pub(crate) fn connected_config(
    home: &Path,
    connection: &HomeRead,
    inline: Option<&str>,
    persistent: bool,
) -> Result<(Value, Vec<Value>), String> {
    let health = runtime_health::observe(home)?;
    if health.port != connection.listen_port {
        return Err("attested runtime port changed".into());
    }
    let models = model_roster::fetch(connection)?
        .into_iter()
        .map(|row| {
            let mut model = row.export();
            if !persistent && let Some(tools) = row.row["capabilities"]["supports_tools"].as_bool()
            {
                model["supportsTools"] = tools.into();
            }
            model
        })
        .collect::<Vec<_>>();
    let config = render(home, inline, persistent, health.port, &models)?;
    connection.verify()?;
    Ok((config, models))
}

pub(crate) fn render(
    home: &Path,
    inline: Option<&str>,
    persistent: bool,
    port: u16,
    models: &[Value],
) -> Result<Value, String> {
    let mut v1 = Map::new();
    let mut v2 = Map::new();
    for row in models {
        let selector = row["namespaced"]
            .as_str()
            .ok_or("invalid OpenCode catalog row")?;
        let (a, b) = model_entries(row);
        v1.insert(selector.to_owned(), a);
        v2.insert(selector.to_owned(), b);
    }
    let mut doc: Value = match inline.filter(|s| !s.trim().is_empty()) {
        None => json!({}),
        Some(s) => serde_json::from_str(s).map_err(|_| "invalid OPENCODE_CONFIG_CONTENT")?,
    };
    let root = doc
        .as_object_mut()
        .ok_or("OPENCODE_CONFIG_CONTENT must contain an object")?;
    if !root.get("$schema").is_some_and(Value::is_string) {
        root.insert("$schema".into(), "https://opencode.ai/config.json".into());
    }
    let prefs = crate::managed_link::read_config::<ExportPreferences>(home)?;
    let listener = &prefs.unauthenticated_loopback_listener;
    let keyless = persistent && listener["enabled"] == true;
    let port = if keyless {
        listener["port"]
            .as_u64()
            .and_then(|v| u16::try_from(v).ok())
            .unwrap_or(port)
    } else {
        port
    };
    let key = if keyless {
        "opencodex-loopback"
    } else {
        "{env:OPENCODEX_OPENCODE_API_KEY}"
    };
    let mut settings = json!({"baseURL":format!("http://127.0.0.1:{port}/v1"),"apiKey":key});
    prefs.apply_timeouts(&mut settings);
    for (key, value) in [
        (
            "provider",
            json!({"name":"OpenCodex","npm":"@ai-sdk/openai","options":settings,"models":v1}),
        ),
        (
            "providers",
            json!({"name":"OpenCodex","package":"@opencode/ai/providers/openai-compatible-responses","settings":settings,"models":v2}),
        ),
    ] {
        root.entry(key)
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or("invalid OpenCode provider map")?
            .insert("opencodex".into(), value);
    }
    Ok(doc)
}

#[cfg(unix)]
pub(crate) fn launch(home: &Path, args: &[String]) -> Result<(), String> {
    use std::os::unix::process::CommandExt;
    let port = HomeRead::open(home)?.listen_port;
    crate::managed_start::ensure(home, port)?;
    let content = std::env::var("OPENCODE_CONFIG_CONTENT").ok();
    let doc = config(home, content.as_deref(), false)?;
    let mut cmd = std::process::Command::new("opencode");
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy()
            .eq_ignore_ascii_case("OPENCODEX_ADMIN_AUTH_TOKEN")
        {
            cmd.env_remove(k);
        }
    }
    let error = cmd
        .args(args)
        .env("OPENCODE_CONFIG_CONTENT", doc.to_string())
        .env("OPENCODEX_OPENCODE_API_KEY", "opencodex-loopback")
        .exec();
    Err(format!("could not launch OpenCode: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_timeout_overrides_match_both_provider_generations() {
        let prefs: ExportPreferences = serde_json::from_value(json!({"opencodeClientExport":{
            "headerTimeoutMs":false,"chunkTimeoutMs":750.5,"timeoutMs":0
        }}))
        .unwrap();
        let mut settings = json!({});
        prefs.apply_timeouts(&mut settings);
        assert_eq!(
            settings,
            json!({"headerTimeout":false,"chunkTimeout":750.5})
        );
    }
}
