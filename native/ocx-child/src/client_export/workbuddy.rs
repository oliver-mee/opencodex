use super::qoder::sorted_catalog;
use serde_json::{Value, json};

pub(super) fn document<'a>(base_url: &str, models: impl IntoIterator<Item = &'a Value>) -> Value {
    let url = format!("{base_url}/chat/completions");
    let rows: Vec<_> = sorted_catalog(models)
        .into_iter()
        .map(|(id, model)| {
            let label = model["displayName"].as_str().unwrap_or(id.as_str());
            let mut row = json!({"id":id,"name":format!("OpenCodex: {label}"),
            "vendor":"OpenAI","url":url,"apiKey":"opencodex-loopback"});
            for (source, target) in [
                ("maxInputTokens", "maxInputTokens"),
                ("maxTokens", "maxOutputTokens"),
            ] {
                if let Some(limit) = model[source].as_u64().filter(|limit| *limit > 0) {
                    row[target] = limit.into();
                }
            }
            for (source, target) in [
                ("supportsTools", "supportsToolCall"),
                ("supportsReasoning", "supportsReasoning"),
            ] {
                if let Some(flag) = model[source].as_bool() {
                    row[target] = flag.into();
                }
            }
            if let Some(modalities) = model["inputModalities"].as_array() {
                row["supportsImages"] = modalities.iter().any(|v| v == "image").into();
            }
            row
        })
        .collect();
    json!({"models": rows})
}
