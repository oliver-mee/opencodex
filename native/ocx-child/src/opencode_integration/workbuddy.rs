//! WorkBuddy reads either a bare model array or a settings object with a models array.
use super::{Document, ProviderChange, Value, fingerprint, json};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn client(id: &str) -> bool {
    matches!(id, "workbuddy" | "workbuddy-ai")
}

fn models(doc: &Document) -> Result<(&[Document], bool), &'static str> {
    match doc {
        Document::Array(rows) => Ok((rows, true)),
        Document::Object(_) => match doc.get("models") {
            Some(Document::Array(rows)) => Ok((rows, false)),
            None => Ok((&[], false)),
            _ => Err("blocked-container"),
        },
        _ => Err("blocked-container"),
    }
}

fn id(row: &Document) -> Option<&str> {
    match row.get("id")? {
        Document::Scalar(id) => id.as_str(),
        _ => None,
    }
}

fn selector(id: &str) -> bool {
    !id.is_empty() && !id.contains(']')
}

fn owned(record: Option<&Value>, array_root: bool) -> Result<BTreeSet<&str>, &'static str> {
    let mut keys = BTreeSet::new();
    if let Some(record) = record {
        for path in record["fragmentPaths"].as_array().ok_or("unowned-key")? {
            let parts = path.as_array().ok_or("unowned-key")?;
            let leaf = match parts.as_slice() {
                [leaf] if array_root => leaf,
                [root, leaf] if !array_root && root == "models" => leaf,
                _ => return Err("unowned-key"),
            };
            let key = leaf
                .as_str()
                .and_then(|s| s.strip_prefix("[id="))
                .and_then(|s| s.strip_suffix(']'))
                .filter(|s| selector(s))
                .ok_or("unowned-key")?;
            if !keys.insert(key) {
                return Err("unowned-key");
            }
        }
    }
    Ok(keys)
}

fn path(id: &str, array_root: bool) -> Value {
    let leaf = format!("[id={id}]");
    if array_root {
        json!([leaf])
    } else {
        json!(["models", leaf])
    }
}

fn hash(rows: &BTreeMap<&str, &Document>, array_root: bool, semantic: bool) -> String {
    let mut rows: Vec<_> = rows.iter().collect();
    rows.sort_by(|a, b| {
        a.0.encode_utf16()
            .chain([u16::from(b']')])
            .cmp(b.0.encode_utf16().chain([u16::from(b']')]))
    });
    let fragments = rows
        .iter()
        .map(|(id, row)| format!("[{},{}]", path(id, array_root), row.stringify(semantic)))
        .collect::<Vec<_>>()
        .join(",");
    fingerprint(format!("[{fragments}]").as_bytes())
}

fn wanted(desired: &Value) -> &[Value] {
    desired["models"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
}

pub(super) fn classify(
    doc: &Document,
    bytes: &[u8],
    owner: Option<&Value>,
    desired: &Value,
) -> (&'static str, Option<&'static str>) {
    let (rows, root) = match models(doc) {
        Ok(v) => v,
        Err(e) => return ("unsafe", Some(e)),
    };
    let keys = match owned(owner, root) {
        Ok(v) => v,
        Err(e) => return ("conflict", Some(e)),
    };
    let desired = wanted(desired);
    let wanted: BTreeMap<_, _> = desired
        .iter()
        .filter_map(|v| {
            let id = v["id"].as_str()?;
            selector(id).then_some((id, v))
        })
        .collect();
    let wanted = if wanted.len() == desired.len() {
        wanted
    } else {
        BTreeMap::new()
    };
    let mut observed = BTreeMap::new();
    for row in rows {
        if let Some(key) = id(row)
            && (keys.contains(key) || wanted.contains_key(key))
            && observed.insert(key, row).is_some()
        {
            return ("unsafe", Some("ambiguous-selector"));
        }
    }
    if observed.is_empty() {
        return ("absent", None);
    }
    if observed.keys().any(|id| !keys.contains(id)) {
        return ("conflict", Some("unowned-key"));
    }
    let Some(owner) = owner else {
        return ("conflict", Some("unowned-key"));
    };
    if observed.len() != keys.len()
        || (owner["blockFingerprint"] != hash(&observed, root, false)
            && owner["semanticBlockFingerprint"] != hash(&observed, root, true))
    {
        return ("conflict", Some("foreign-edit"));
    }
    if owner["fileFingerprint"] != fingerprint(bytes)
        || keys.len() != wanted.len()
        || wanted
            .iter()
            .any(|(id, row)| observed.get(id).is_none_or(|old| old.value() != **row))
    {
        return ("stale", None);
    }
    ("current", None)
}

pub(super) fn validate(doc: &Document, desired: &Value) -> Result<(), &'static str> {
    let wanted = wanted(desired);
    if wanted.is_empty() {
        return Err("WorkBuddy has no models in the selected OpenCodex catalog.");
    }
    if wanted
        .iter()
        .any(|m| !m["id"].as_str().is_some_and(selector))
    {
        return Err("WorkBuddy model ID cannot be represented by a managed array selector.");
    }
    if let Some(Document::Array(available)) = doc.get("availableModels")
        && !available.is_empty()
        && wanted.iter().any(|row| {
            let id = row["id"].as_str().unwrap();
            let local = format!("custom-local:{id}");
            !available
                .iter()
                .any(|v| matches!(v, Document::Scalar(value) if value == id || value == &local))
        })
    {
        return Err(
            "WorkBuddy availableModels hides OpenCodex models; remove the restriction in WorkBuddy before enabling this connection.",
        );
    }
    Ok(())
}

pub(super) fn merge(
    doc: &Document,
    owner: Option<&Value>,
    desired: Option<&Value>,
) -> Result<ProviderChange, String> {
    let (rows, root) = models(doc)?;
    let owned = owned(owner, root)?;
    let wanted = desired.map(wanted).unwrap_or_default();
    let wanted_keys: BTreeSet<_> = wanted.iter().filter_map(|row| row["id"].as_str()).collect();
    let mut next: Vec<_> = rows
        .iter()
        .filter(|row| id(row).is_none_or(|id| !owned.contains(id)))
        .cloned()
        .collect();
    let had_personal_rows = !next.is_empty();
    let positions: BTreeMap<_, _> = next
        .iter()
        .enumerate()
        .filter_map(|(index, row)| {
            let key = id(row)?;
            wanted_keys.contains(key).then(|| (key.to_owned(), index))
        })
        .collect();
    for row in wanted {
        let fields = [
            "id",
            "name",
            "vendor",
            "url",
            "apiKey",
            "maxInputTokens",
            "maxOutputTokens",
            "supportsToolCall",
            "supportsImages",
            "supportsReasoning",
        ];
        let entry = Document::Object(
            fields
                .into_iter()
                .filter_map(|key| Some((key.into(), Document::Scalar(row.get(key)?.clone()))))
                .collect(),
        );
        if let Some(index) = positions.get(row["id"].as_str().unwrap()) {
            next[*index] = entry;
        } else {
            next.push(entry);
        }
    }
    let created = !root
        && (doc.get("models").is_none()
            || (!had_personal_rows
                && owner
                    .and_then(|r| r["createdContainers"].as_array())
                    .is_some_and(|a| a.contains(&json!("models")))));
    let record = if desired.is_some() {
        let observed = next
            .iter()
            .filter_map(|row| {
                let key = id(row)?;
                wanted_keys.contains(key).then_some((key, row))
            })
            .collect();
        json!({"fragmentPaths":wanted.iter().map(|v| path(v["id"].as_str().unwrap(),root)).collect::<Vec<_>>(),
            "createdContainers":if created {json!(["models"])} else {json!([])},
            "blockFingerprint":hash(&observed,root,false),
            "semanticBlockFingerprint":hash(&observed,root,true)})
    } else {
        Value::Null
    };
    let mut output = doc.clone();
    if root {
        output = Document::Array(next);
    } else if next.is_empty() && created {
        if let Document::Object(fields) = &mut output {
            fields.retain(|(key, _)| key != "models");
        }
    } else {
        *output.object_child("models")? = Document::Array(next);
    }
    let mut bytes = serde_json::to_vec_pretty(&crate::integration_json::Merged(
        &output.value(),
        Some(&output),
    ))
    .map_err(|e| e.to_string())?;
    bytes.push(b'\n');
    Ok(ProviderChange { bytes, record })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overwrite_keeps_siblings_in_place_and_detects_ambiguous_ids() {
        let desired =
            json!({"models":[{"id":"route/a","name":"OCX"},{"id":"route/a-fast","name":"Fast"}]});
        let original =
            Document::parse(br#"[{"id":"route/a","name":"local"},{"id":"personal","keep":true}]"#)
                .unwrap();
        assert_eq!(
            classify(&original, b"", None, &desired),
            ("conflict", Some("unowned-key"))
        );
        let change = merge(&original, None, Some(&desired)).unwrap();
        let output = Document::parse(&change.bytes).unwrap();
        assert_eq!(
            output.value(),
            json!([
                {"id":"route/a","name":"OCX"},{"id":"personal","keep":true},{"id":"route/a-fast","name":"Fast"}
            ])
        );
        let mut owner = change.record;
        owner["fileFingerprint"] = fingerprint(&change.bytes).into();
        assert_eq!(
            classify(&output, &change.bytes, Some(&owner), &desired),
            ("current", None)
        );
        let shrunk = merge(
            &output,
            Some(&owner),
            Some(&json!({"models":[{"id":"route/a","name":"OCX"}]})),
        )
        .unwrap();
        assert_eq!(
            Document::parse(&shrunk.bytes).unwrap().value(),
            json!([
                {"id":"personal","keep":true},{"id":"route/a","name":"OCX"}
            ])
        );
        let ambiguous = Document::parse(br#"[{"id":"route/a"},{"id":"route/a"}]"#).unwrap();
        assert_eq!(
            classify(&ambiguous, b"", None, &desired),
            ("unsafe", Some("ambiguous-selector"))
        );
    }
}
