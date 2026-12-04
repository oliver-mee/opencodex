//! DSH's Responses provider for the settings file or the Desktop profile patch.
use crate::integration_json::Document;
use serde_json::Value;
use std::{env, path::PathBuf};

const LOADER: &str = "llm-pi-ai";
const EFFORTS: [&str; 5] = ["low", "medium", "high", "xhigh", "max"];

fn scalar(value: impl Into<Value>) -> Document {
    Document::Scalar(value.into())
}

fn object<const N: usize>(fields: [(&str, Document); N]) -> Document {
    Document::Object(
        fields
            .into_iter()
            .map(|(key, value)| (key.into(), value))
            .collect(),
    )
}

fn model_inputs(model: &Value) -> Option<Vec<Document>> {
    let declared = model["inputModalities"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let mut modes = Vec::new();
    for mode in declared.iter().filter_map(Value::as_str) {
        if matches!(mode, "text" | "image") && !modes.contains(&mode) {
            modes.push(mode);
        }
    }
    if modes.is_empty() {
        if !declared.is_empty() && declared.iter().all(|mode| mode == "audio") {
            return None;
        }
        modes.push("text");
    }
    Some(modes.into_iter().map(scalar).collect())
}

fn reasoning(model: &Value) -> Option<Document> {
    let declared = model["reasoningEfforts"].as_array()?;
    let offered: Vec<_> = declared
        .iter()
        .filter_map(Value::as_str)
        .map(|value| value.trim().to_ascii_lowercase())
        .collect();
    let rows: Vec<_> = EFFORTS
        .into_iter()
        .filter_map(|effort| {
            let wire = if offered.iter().any(|value| value == effort) {
                effort
            } else if effort == "max" && offered.iter().any(|value| value == "ultra") {
                "ultra"
            } else {
                return None;
            };
            Some((effort.into(), scalar(wire)))
        })
        .collect();
    (!rows.is_empty()).then_some(Document::Object(rows))
}

fn model_row(id: &str, model: &Value) -> Option<Document> {
    let input = model_inputs(model)?;
    let opaque_id = model["id"].as_str().unwrap_or(id);
    let provider = if model["native"] == true {
        "native"
    } else {
        model["provider"].as_str().unwrap_or("routed")
    };
    let label = if let Some(existing) = model["namespaced"]
        .as_str()
        .filter(|existing| *existing != id)
    {
        let base = model["displayName"]
            .as_str()
            .filter(|name| !name.is_empty())
            .or(model["id"].as_str().filter(|name| !name.is_empty()))
            .unwrap_or(existing);
        format!("{base} Fast")
    } else {
        model["displayName"]
            .as_str()
            .filter(|name| !name.is_empty())
            .unwrap_or(opaque_id)
            .to_owned()
    };
    let mut fields = vec![
        ("id".into(), scalar(id)),
        ("name".into(), scalar(format!("{label} ({provider})"))),
        ("input".into(), Document::Array(input)),
    ];
    if let Some(context) = model["contextWindow"].as_u64().filter(|&n| n != 0) {
        fields.push(("contextWindow".into(), scalar(context)));
        if let Some(limit) = crate::model_output_limits::known_output_budget(context, model) {
            fields.push(("maxTokens".into(), scalar(limit)));
        }
    }
    if let Some(efforts) = reasoning(model) {
        fields.push(("reasoningEfforts".into(), efforts));
    }
    Some(Document::Object(fields))
}

fn safe_combo(combos: &Value, model: &Value) -> bool {
    let Some(id) = model["id"].as_str() else {
        return false;
    };
    let Some(targets) = combos[id]["targets"].as_array() else {
        return false;
    };
    !targets.is_empty()
        && targets.iter().all(|target| {
            let valid = |value: &Value| {
                value
                    .as_str()
                    .is_some_and(|s| !s.is_empty() && s == s.trim())
            };
            valid(&target["provider"]) && target["provider"] != "openai" && valid(&target["model"])
        })
}

pub(super) fn document<'a>(
    base_url: &str,
    models: impl IntoIterator<Item = &'a Value>,
    direct: bool,
    combos: &Value,
) -> Document {
    let rows = super::qoder::sorted_catalog(models)
        .into_iter()
        .filter(|(_, model)| {
            !direct
                || match model["provider"].as_str() {
                    Some("openai") => model["native"] == true,
                    Some("combo") => safe_combo(combos, model),
                    _ => true,
                }
        })
        .filter_map(|(id, model)| model_row(&id, model))
        .collect();
    let provider = object([
        ("displayName", scalar("OpenCodex")),
        ("api", scalar("openai-responses")),
        ("baseURL", scalar(base_url)),
        (
            "headers",
            object([("Authorization", scalar("Bearer ocx_data_dsh"))]),
        ),
        ("models", Document::Array(rows)),
    ]);
    object([(
        LOADER,
        object([("providers", object([("opencodex", provider)]))]),
    )])
}

pub(crate) fn home() -> Result<PathBuf, String> {
    let home = crate::platform::resolve_user_home();
    let raw = env::var("DSH_HOME").unwrap_or_default();
    if raw.trim().is_empty() {
        return Ok(home.join(".dsh"));
    }
    crate::route_installation::absolute(&raw, &home)
        .map(|path| crate::client_export::normalize_directory(&path))
        .ok_or_else(|| "DSH_HOME must be an absolute path or start with ~".into())
}
