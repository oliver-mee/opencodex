//! Grok Build's provider, model aliases and reasoning picker.
use super::{BEGIN, END};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

const EFFORTS: &[(&str, &str, &str)] = &[
    ("none", "None", "No reasoning"),
    ("minimal", "Minimal", "Minimal reasoning"),
    ("low", "Low", "Quick, fast implementations"),
    ("medium", "Medium", "Balanced effort"),
    ("high", "High", "Highest quality with extensive reasoning"),
    ("xhigh", "XHigh", "Extra high reasoning effort"),
    ("max", "Max", "Maximum reasoning effort"),
];

pub(super) fn block(
    port: u16,
    models: &[Value],
    mut taken: BTreeSet<String>,
) -> Result<String, String> {
    let mut text = format!(
        "{BEGIN}\n\n[model_providers.opencodex]\nbase_url = \"http://127.0.0.1:{port}/v1\"\napi_backend = \"responses\"\napi_key = \"opencodex-loopback\"\nextra_headers = {{ \"x-opencodex-grok\" = \"1\" }}\n"
    );
    let mut counts = BTreeMap::new();
    for row in models {
        let id = row["namespaced"]
            .as_str()
            .ok_or("invalid Grok model selector")?;
        // Stock allocates one dash per UTF-16 code unit, including surrogate pairs.
        let base = format!(
            "ocx-{}",
            id.encode_utf16()
                .map(|v| u8::try_from(v)
                    .ok()
                    .filter(|b| b.is_ascii_alphanumeric() || b"-_".contains(b))
                    .map(char::from)
                    .unwrap_or('-'))
                .collect::<String>()
        );
        let count = counts.entry(base.clone()).or_insert(0usize);
        let alias = loop {
            *count += 1;
            let candidate = if *count == 1 {
                base.clone()
            } else {
                format!("{base}-{count}")
            };
            if taken.insert(candidate.clone()) {
                break candidate;
            }
        };
        let name = row["displayName"]
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| format!("OCX {id}"));
        writeln!(
            text,
            "\n[model.{alias}]\nmodel = {}\nmodel_provider = \"opencodex\"\nname = {}",
            Value::from(id),
            Value::from(name)
        )
        .unwrap();
        if let Some(n) = row["contextWindow"].as_u64().filter(|n| *n > 0) {
            writeln!(text, "context_window = {n}").unwrap();
        }
        let mut options = Vec::new();
        for value in row["reasoningEfforts"].as_array().into_iter().flatten() {
            if let Some(option) = EFFORTS.iter().find(|e| Some(e.0) == value.as_str())
                && !options.contains(option)
            {
                options.push(*option);
            }
        }
        let default = [
            row["defaultReasoningEffort"].as_str(),
            Some("medium"),
            Some("high"),
        ]
        .into_iter()
        .flatten()
        .find(|id| options.iter().any(|e| e.0 == *id))
        .or_else(|| options.first().map(|e| e.0));
        if let Some(default) = default {
            writeln!(
                text,
                "supports_reasoning_effort = true\nreasoning_effort = \"{default}\""
            )
            .unwrap();
            for (effort, label, description) in options {
                writeln!(text,"\n[[model.{alias}.reasoning_efforts]]\nid = \"{effort}\"\nvalue = \"{effort}\"\nlabel = \"{label}\"\ndescription = \"{description}\"\ndefault = {}", effort == default).unwrap();
            }
        }
        if text.len() as u64 > super::LIMIT {
            return Err("Grok config exceeds size limit".into());
        }
    }
    text.push_str(END);
    Ok(text)
}
