use super::qoder::sorted_catalog;
use crate::toml_surgeon::toml_escape_basic_string;
use serde_json::{Value, json};

pub(super) fn document<'a>(base_url: &str, models: impl IntoIterator<Item = &'a Value>) -> Value {
    let mut rows = serde_json::Map::new();
    for (id, model) in sorted_catalog(models) {
        let Some(context) = model["contextWindow"].as_u64().filter(|n| *n > 0) else {
            continue;
        };
        let mut row = json!({"provider":"opencodex","model":id,"max_context_size":context});
        if let Some(label) = model["displayName"]
            .as_str()
            .filter(|name| !name.is_empty())
        {
            row["display_name"] = label.into();
        }
        let mut capabilities = Vec::new();
        if model["supportsReasoning"] != false && model["supportsReasoningEffort"] != false {
            let offered: Vec<_> = model["reasoningEfforts"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(|effort| effort.trim().to_ascii_lowercase())
                .collect();
            let efforts: Vec<_> = ["low", "medium", "high", "xhigh", "max"]
                .into_iter()
                .filter(|effort| offered.iter().any(|value| value == effort))
                .collect();
            if !efforts.is_empty() {
                capabilities.push("thinking");
                if let Some(default) = model["defaultReasoningEffort"]
                    .as_str()
                    .map(|effort| effort.trim().to_ascii_lowercase())
                    .filter(|effort| efforts.contains(&effort.as_str()))
                {
                    row["default_effort"] = default.into();
                }
                row["support_efforts"] = json!(efforts);
            }
        }
        if model["inputModalities"]
            .as_array()
            .is_some_and(|input| input.iter().any(|kind| kind == "image"))
        {
            capabilities.push("image_in");
        }
        if !capabilities.is_empty() {
            row["capabilities"] = json!(capabilities);
        }
        rows.insert(format!("opencodex/{id}"), row);
    }
    json!({"providers":{"opencodex":{"type":"openai","base_url":base_url,"api_key":"opencodex-loopback"}},"models":rows})
}

fn quoted(value: &str) -> String {
    toml_escape_basic_string(value)
}

pub(crate) fn table(path: &str, value: &Value, keys: &[&str]) -> String {
    use std::fmt::Write as _;
    let mut out = format!("[{path}]\n");
    for &key in keys {
        let Some(value) = value.get(key) else {
            continue;
        };
        let item = match value {
            Value::String(s) => quoted(s),
            Value::Array(values) => format!(
                "[{}]",
                values
                    .iter()
                    .map(|value| quoted(value.as_str().unwrap()))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            _ => value.to_string(),
        };
        writeln!(out, "{key} = {item}").unwrap();
    }
    out
}

pub(crate) const PROVIDER_FIELDS: &[&str] = &["type", "base_url", "api_key"];
pub(crate) const MODEL_FIELDS: &[&str] = &[
    "provider",
    "model",
    "max_context_size",
    "display_name",
    "capabilities",
    "support_efforts",
    "default_effort",
];

pub(super) fn render(doc: &Value) -> String {
    let provider = table(
        "providers.opencodex",
        &doc["providers"]["opencodex"],
        PROVIDER_FIELDS,
    );
    let mut sections = vec![format!("[providers]\n{}\n\n[models]", provider.trim_end())];
    let mut models: Vec<_> = doc["models"].as_object().unwrap().iter().collect();
    models.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
    sections.extend(models.into_iter().map(|(id, row)| {
        table(&format!("models.{}", quoted(id)), row, MODEL_FIELDS)
            .trim_end()
            .to_owned()
    }));
    if sections.len() > 1 {
        let rest = sections.split_off(1);
        sections[0].push('\n');
        sections[0].push_str(&rest.join("\n\n"));
    }
    sections.pop().unwrap() + "\n"
}
