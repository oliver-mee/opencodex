//! Ownership receipts before the provider-only catalog also listed legacy model rows.
use super::{Document, Value, fingerprint, json};
use std::collections::BTreeSet;

const SELECTOR: &str = "[v2:provider=opencodex,model=";

pub(super) fn legacy(client: &str, record: &Value) -> bool {
    matches!(client, "qoder" | "qoder-cn")
        && record["fragmentPaths"].as_array().is_some_and(|paths| {
            paths
                .iter()
                .any(|p| p[0] == "modelConfigs" && p[1] == "customModels")
        })
}

pub(super) fn owned_rows<'a>(
    source: &Document,
    record: &'a Value,
    overwrite: bool,
) -> Result<BTreeSet<&'a str>, &'static str> {
    let mut rows = BTreeSet::new();
    let mut provider = false;
    let mut observed = Vec::new();
    let catalog = source
        .get("modelConfigs")
        .and_then(|v| v.get("customModels"));
    let custom = match catalog {
        Some(Document::Array(rows)) => rows.as_slice(),
        None => &[],
        _ => return Err("blocked-container"),
    };
    for path in record["fragmentPaths"].as_array().ok_or("unowned-key")? {
        let parts = path.as_array().ok_or("unowned-key")?;
        let entry = if path == &json!(["providers", "opencodex"]) && !provider {
            provider = true;
            source.get("providers").and_then(|v| v.get("opencodex"))
        } else if parts.len() == 3 && parts[0] == "modelConfigs" && parts[1] == "customModels" {
            let id = parts[2]
                .as_str()
                .and_then(|s| s.strip_prefix(SELECTOR))
                .and_then(|s| s.strip_suffix(']'))
                .filter(|s| !s.is_empty() && !s.contains([',', ']']))
                .ok_or("unowned-key")?;
            if !rows.insert(id) {
                return Err("unowned-key");
            }
            let mut matches = custom.iter().filter(|row| {
                matches!(row.get("provider"), Some(Document::Scalar(v)) if v == "opencodex")
                    && matches!(row.get("model"), Some(Document::Scalar(v)) if v == id)
            });
            let first = matches.next();
            if matches.next().is_some() {
                return Err("ambiguous-selector");
            }
            first
        } else {
            return Err("unowned-key");
        };
        if let Some(entry) = entry {
            let key = parts
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join("\0");
            observed.push((key, path, entry));
        } else if !overwrite {
            return Err("foreign-edit");
        }
    }
    if !provider {
        return Err("unowned-key");
    }
    if !overwrite {
        observed.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
        let matches = |field: &str, semantic| {
            let fragments = observed
                .iter()
                .map(|(_, path, row)| format!("[{},{}]", path, row.stringify(semantic)))
                .collect::<Vec<_>>()
                .join(",");
            record[field] == fingerprint(format!("[{fragments}]").as_bytes())
        };
        if !matches("blockFingerprint", false) && !matches("semanticBlockFingerprint", true) {
            return Err("foreign-edit");
        }
    }
    Ok(rows)
}

#[cfg(unix)]
pub(super) fn provider_document(provider: &Value) -> Document {
    let member = |key: &str, value: &Value| (key.to_owned(), Document::Scalar(value.clone()));
    let mut fields = [
        "type",
        "protocol",
        "displayName",
        "baseUrl",
        "apiKey",
        "defaultModel",
    ]
    .into_iter()
    .filter_map(|key| provider.get(key).map(|value| member(key, value)))
    .collect::<Vec<_>>();
    let models = provider["models"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|row| {
            Document::Object(
                ["model", "displayName", "contextWindow"]
                    .into_iter()
                    .map(|key| member(key, &row[key]))
                    .collect(),
            )
        })
        .collect();
    fields.push(("models".into(), Document::Array(models)));
    Document::Object(fields)
}
