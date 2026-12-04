use serde_json::{Value, json};
use std::collections::BTreeMap;

pub(super) fn sorted_catalog<'a>(
    models: impl IntoIterator<Item = &'a Value>,
) -> Vec<(String, &'a Value)> {
    let mut catalog = BTreeMap::new();
    for model in models {
        if let Some(id) = model["namespaced"].as_str() {
            catalog.entry(id.to_owned()).or_insert(model);
        }
    }
    let fast: Vec<_> = catalog
        .iter()
        .filter(|(_, model)| model["fastRowAvailable"] == true)
        .map(|(id, model)| (format!("{id}--fast"), *model))
        .collect();
    for (id, model) in fast {
        catalog.entry(id).or_insert(model);
    }
    let mut rows: Vec<_> = catalog.into_iter().collect();
    rows.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
    rows
}

pub(super) fn document<'a>(base_url: &str, models: impl IntoIterator<Item = &'a Value>) -> Value {
    let rows: Vec<_> = sorted_catalog(models)
        .into_iter()
        .map(|(id, model)| {
            let window = model["contextWindow"]
                .as_f64()
                .filter(|n| *n >= 1.0)
                .map(|n| n.floor() as u64)
                .unwrap_or(128000);
            json!({"model":id,"displayName":id,"contextWindow":window})
        })
        .collect();
    let mut provider = json!({"type":"openai-compatible","protocol":"openai","displayName":"opencodex",
        "baseUrl":base_url,"apiKey":"opencodex-loopback","models":rows});
    if let Some(first) = rows.first() {
        provider["defaultModel"] = first["model"].clone();
    }
    json!({"providers":{"opencodex":provider}})
}
