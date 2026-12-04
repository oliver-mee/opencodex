use crate::integration_json::Document;
use crate::model_output_limits::presentation_label;
use serde_json::Value;

pub(super) fn label(selector: &str, model: &Value) -> String {
    let wire = model["id"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| selector.rsplit('/').next().unwrap_or(selector));
    let configured = model["displayName"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if model["namespaced"]
        .as_str()
        .is_some_and(|id| id != selector)
    {
        let base = model["displayName"]
            .as_str()
            .filter(|s| !s.is_empty())
            .or_else(|| model["id"].as_str().filter(|s| !s.is_empty()))
            .unwrap_or_else(|| model["namespaced"].as_str().unwrap());
        return format!("{base} Fast").trim().to_owned();
    }
    if let Some(name) = configured.or_else(|| presentation_label(wire, model["native"] == true)) {
        return name.to_owned();
    }
    let mut parts = wire.split('-').peekable();
    let mut words = Vec::new();
    let digits = |word: &str| !word.is_empty() && word.bytes().all(|b| b.is_ascii_digit());
    while let Some(part) = parts.next() {
        let lower = part.to_lowercase();
        let word = if digits(part) && parts.peek().is_some_and(|next| digits(next)) {
            format!("{part}.{}", parts.next().unwrap())
        } else if matches!(lower.as_str(), "gpt" | "glm" | "grok") {
            lower.to_uppercase()
        } else {
            let mut chars = lower.chars();
            chars
                .next()
                .map(|ch| ch.to_uppercase().chain(chars).collect())
                .unwrap_or_default()
        };
        words.push(word);
    }
    words.join(" ")
}

fn object(entries: impl IntoIterator<Item = (&'static str, Document)>) -> Document {
    Document::Object(
        entries
            .into_iter()
            .map(|(key, v)| (key.to_owned(), v))
            .collect(),
    )
}

pub(super) fn document<'a>(
    base_url: &str,
    models: impl IntoIterator<Item = &'a Value>,
) -> Document {
    let text = |value: &str| Document::Scalar(value.into());
    let models = super::qoder::sorted_catalog(models)
        .into_iter()
        .map(|(id, model)| {
            let ladder = model["reasoningEfforts"]
                .as_array()
                .is_some_and(|a| !a.is_empty());
            let vision = model["inputModalities"]
                .as_array()
                .is_some_and(|a| a.iter().any(|s| s == "image"));
            let mut row = vec![("id", text(&id)), ("name", text(&label(&id, model)))];
            if let Some(context) = model["contextWindow"].as_u64().filter(|n| *n > 0) {
                row.push(("context", Document::Scalar(context.into())));
            }
            let abilities = [
                ("temperature", !ladder),
                ("vision", vision),
                ("system_message", true),
                ("tools", true),
                ("reasoning_effort", ladder),
            ];
            row.push((
                "abilities",
                object(abilities.into_iter().map(|(key, supported)| {
                    (
                        key,
                        object([("supported", Document::Scalar(supported.into()))]),
                    )
                })),
            ));
            object(row)
        })
        .collect();
    let provider = object([
        ("id", text("opencodex")),
        ("name", text("OpenCodex")),
        ("base_url", text(base_url)),
        ("models", Document::Array(models)),
    ]);
    object([("providers", Document::Array(vec![provider]))])
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn uses_catalog_labels_and_preserves_model_ability_defaults() {
        let models = [
            json!({"namespaced":"cursor/composer-2.5","id":"composer-2.5"}),
            json!({"namespaced":"custom/gpt-example-2-5","id":"gpt-example-2-5","reasoningEfforts":["high"],
                "inputModalities":["image"],"contextWindow":128000}),
            json!({"namespaced":"z/other","id":"other","displayName":" Custom Label "}),
        ];
        let doc = document("http://localhost:10100/v1", &models).value();
        let rows = doc["providers"][0]["models"].as_array().unwrap();
        assert_eq!(rows[0]["name"], "Composer 2.5");
        assert_eq!(rows[1]["name"], "GPT Example 2.5");
        assert_eq!(rows[1]["context"], 128000);
        let abilities = &rows[1]["abilities"];
        assert_eq!(abilities["temperature"]["supported"], false);
        assert_eq!(abilities["vision"]["supported"], true);
        assert_eq!(abilities["reasoning_effort"]["supported"], true);
        assert_eq!(rows[2]["name"], "Custom Label");
        assert!(rows[2].get("context").is_none());
    }
}
