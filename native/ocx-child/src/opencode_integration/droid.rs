//! Factory owns individual rows identified by both the model ID and display name.
use super::{Document, ProviderChange, fingerprint};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{ErrorKind, Read},
    os::unix::fs::MetadataExt,
    path::Path,
};

const ROWS: &str = "customModels";
const EFFORT: &str = "x-opencodex-droid-default-effort";
const FIELDS: &[&str] = &[
    "model",
    "displayName",
    "baseUrl",
    "provider",
    "noImageSupport",
    "extraHeaders",
];

fn selectable(s: &str) -> bool {
    !s.is_empty() && !s.contains([',', ']'])
}

fn selector(row: &Document) -> Option<String> {
    let Document::Scalar(Value::String(model)) = row.get("model")? else {
        return None;
    };
    let Document::Scalar(Value::String(label)) = row.get("displayName")? else {
        return None;
    };
    (selectable(model) && selectable(label))
        .then(|| format!("[v2:model={model},displayName={label}]"))
}

fn valid_key(key: &str) -> bool {
    key.strip_prefix("[v2:model=")
        .and_then(|s| s.strip_suffix(']'))
        .and_then(|s| s.split_once(",displayName="))
        .is_some_and(|(model, name)| selectable(model) && selectable(name))
}

fn recorded(owner: Option<&Value>) -> Result<BTreeSet<&str>, &'static str> {
    let Some(owner) = owner else {
        return Ok(BTreeSet::new());
    };
    let mut keys = BTreeSet::new();
    for path in owner["fragmentPaths"].as_array().ok_or("unowned-key")? {
        match path.as_array().map(Vec::as_slice) {
            Some([root, Value::String(key)])
                if root == ROWS && valid_key(key) && keys.insert(key.as_str()) => {}
            _ => return Err("unowned-key"),
        }
    }
    if keys.is_empty() {
        return Err("unowned-key");
    }
    Ok(keys)
}

pub(super) fn valid_paths(owner: &Value) -> bool {
    recorded(Some(owner)).is_ok()
}

fn rows(doc: &Document) -> Result<&[Document], &'static str> {
    if !matches!(doc, Document::Object(_)) {
        return Err("blocked-container");
    }
    match doc.get(ROWS) {
        None => Ok(&[]),
        Some(Document::Array(rows)) => Ok(rows),
        _ => Err("blocked-container"),
    }
}

fn render(doc: &Document) -> Result<Vec<u8>, String> {
    let mut bytes =
        serde_json::to_vec_pretty(&crate::integration_json::Merged(&doc.value(), Some(doc)))
            .map_err(|e| e.to_string())?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn hash<'a>(
    fragments: impl IntoIterator<Item = (&'a str, &'a Document)>,
    semantic: bool,
) -> String {
    let mut sorted: Vec<_> = fragments.into_iter().collect();
    sorted.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
    let fragments = sorted
        .into_iter()
        .map(|(key, row)| format!("[{},{}]", json!([ROWS, key]), row.stringify(semantic)))
        .collect::<Vec<_>>()
        .join(",");
    fingerprint(format!("[{fragments}]").as_bytes())
}

fn wanted(config: &Value) -> Vec<(String, Document)> {
    config[ROWS]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| {
            let doc = Document::Object(
                FIELDS
                    .iter()
                    .filter_map(|&key| Some((key.into(), Document::Scalar(row.get(key)?.clone()))))
                    .collect(),
            );
            Some((selector(&doc)?, doc))
        })
        .collect()
}

fn strip_normalization(row: &mut Document) {
    if let Document::Object(fields) = row {
        fields.retain(|(key, _)| key != "id" && key != "index");
    }
}

pub(super) struct Reconciliation {
    wanted: Vec<(String, Document)>,
    owned: BTreeSet<String>,
    pub(super) state: &'static str,
    pub(super) reason: Option<&'static str>,
}

impl Reconciliation {
    pub(super) fn new(
        doc: &Document,
        bytes: &[u8],
        owner: Option<&Value>,
        config: &Value,
        efforts: Option<&BTreeMap<String, Vec<String>>>,
    ) -> Self {
        let mut view = Self {
            wanted: wanted(config),
            owned: BTreeSet::new(),
            state: "absent",
            reason: None,
        };
        if let Err((state, reason)) = view.classify(doc, bytes, owner, efforts) {
            view.state = state;
            view.reason = Some(reason);
        }
        view
    }

    fn classify(
        &mut self,
        doc: &Document,
        bytes: &[u8],
        owner: Option<&Value>,
        efforts: Option<&BTreeMap<String, Vec<String>>>,
    ) -> Result<(), (&'static str, &'static str)> {
        let rows = rows(doc).map_err(|e| ("unsafe", e))?;
        self.owned = recorded(owner)
            .map_err(|e| ("conflict", e))?
            .into_iter()
            .map(str::to_owned)
            .collect();
        let sought: BTreeSet<_> = self.wanted.iter().map(|(key, _)| key.as_str()).collect();
        let mut observed = BTreeMap::new();
        for row in rows {
            if let Some(key) = selector(row)
                && (self.owned.contains(&key) || sought.contains(key.as_str()))
                && observed.insert(key, row).is_some()
            {
                return Err(("unsafe", "ambiguous-selector"));
            }
        }
        if observed.is_empty() {
            return Ok(());
        }
        let Some(owner) = owner else {
            return Err(("conflict", "unowned-key"));
        };
        let owned: BTreeMap<_, _> = observed
            .iter()
            .filter(|(key, _)| self.owned.contains(*key))
            .map(|(key, row)| (key.as_str(), *row))
            .collect();
        let projected: BTreeMap<_, _> = owned
            .iter()
            .map(|(&key, &row)| {
                let mut row = row.clone();
                strip_normalization(&mut row);
                (key, row)
            })
            .collect();
        let matches_record = |fragments: &BTreeMap<&str, &Document>| {
            owner["blockFingerprint"] == hash(fragments.iter().map(|(&k, &v)| (k, v)), false)
                || owner["semanticBlockFingerprint"]
                    == hash(fragments.iter().map(|(&k, &v)| (k, v)), true)
        };
        let projected_refs = projected.iter().map(|(&k, v)| (k, v)).collect();
        let direct = matches_record(&owned);
        if owned.len() != self.owned.len() || (!direct && !matches_record(&projected_refs)) {
            return Err(("conflict", "foreign-edit"));
        }
        if let Some(efforts) = efforts {
            let defaults: BTreeMap<_, _> = owned
                .values()
                .filter_map(|row| {
                    let row = row.value();
                    let model = row["model"].as_str()?.to_owned();
                    let effort = row["extraHeaders"][EFFORT].as_str()?.to_owned();
                    efforts
                        .get(&model)?
                        .contains(&effort)
                        .then_some((model, effort))
                })
                .collect();
            for (_, row) in &mut self.wanted {
                if let Some(effort) = row.value()["model"]
                    .as_str()
                    .and_then(|id| defaults.get(id))
                    && let Document::Object(fields) = row
                {
                    fields.push((
                        "extraHeaders".into(),
                        Document::Scalar(json!({EFFORT: effort})),
                    ));
                }
            }
        }
        for (key, row) in &self.wanted {
            if !self.owned.contains(key)
                && observed
                    .get(key)
                    .is_some_and(|old| old.stringify(false) != row.stringify(false))
            {
                return Err(("conflict", "unowned-key"));
            }
        }
        let file_matches = owner["fileFingerprint"] == fingerprint(bytes) || {
            let mut normalized = doc.clone();
            let mut changed = false;
            if let Ok(Document::Array(rows)) = normalized.object_child(ROWS) {
                for row in rows {
                    if let Some(projected_row) =
                        selector(row).as_deref().and_then(|k| projected.get(k))
                    {
                        changed |= row.stringify(false) != projected_row.stringify(false);
                        *row = projected_row.clone();
                    }
                }
            }
            changed
                && render(&normalized).is_ok_and(|b| owner["fileFingerprint"] == fingerprint(&b))
        };
        let desired = self.wanted.iter().map(|(k, v)| (k.as_str(), v));
        let desired_matches = if owner["semanticBlockFingerprint"].is_string() {
            owner["semanticBlockFingerprint"] == hash(desired, true)
        } else {
            owner["blockFingerprint"] == hash(desired, false)
        };
        self.state = if file_matches && desired_matches {
            "current"
        } else {
            "stale"
        };
        Ok(())
    }

    pub(super) fn merge(
        &self,
        doc: &Document,
        owner: Option<&Value>,
        enabled: bool,
    ) -> Result<ProviderChange, String> {
        let rows = rows(doc)?;
        let mut next: Vec<_> = rows
            .iter()
            .filter(|row| selector(row).is_none_or(|key| !self.owned.contains(&key)))
            .cloned()
            .collect();
        let created = doc.get(ROWS).is_none()
            || (next.is_empty()
                && owner
                    .and_then(|r| r["createdContainers"].as_array())
                    .is_some_and(|paths| paths.contains(&json!(ROWS))));
        let record = if enabled {
            if self.wanted.is_empty() {
                return Err(
                    "Factory Droid has no addressable models in the selected catalog".into(),
                );
            }
            let positions: BTreeMap<_, _> = next
                .iter()
                .enumerate()
                .filter_map(|(index, row)| Some((selector(row)?, index)))
                .collect();
            for (key, row) in &self.wanted {
                if let Some(index) = positions.get(key) {
                    next[*index] = row.clone();
                } else {
                    next.push(row.clone());
                }
            }
            let fragments = || self.wanted.iter().map(|(key, row)| (key.as_str(), row));
            json!({
                "fragmentPaths":self.wanted.iter().map(|(key, _)| json!([ROWS,key])).collect::<Vec<_>>(),
                "createdContainers":if created {json!([ROWS])} else {json!([])},
                "blockFingerprint":hash(fragments(),false),
                "semanticBlockFingerprint":hash(fragments(),true)
            })
        } else {
            Value::Null
        };
        let mut output = doc.clone();
        if next.is_empty() && created {
            if let Document::Object(fields) = &mut output {
                fields.retain(|(key, _)| key != ROWS);
            }
        } else {
            *output.object_child(ROWS)? = Document::Array(next);
        }
        Ok(ProviderChange {
            bytes: render(&output)?,
            record,
        })
    }

    pub(super) fn verify_written_rows(&self, path: &Path) -> Result<(), String> {
        verify_precedence(path, self.wanted.iter().map(|(_, row)| row.value()))
    }
}

fn endpoint(value: &str) -> Option<(String, String, Option<u16>, String)> {
    let url = url::Url::parse(value).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    let host = match url.host_str()? {
        "localhost" | "127.0.0.1" | "[::1]" => "127.0.0.1",
        host => host,
    };
    Some((
        url.scheme().into(),
        host.into(),
        url.port(),
        url.path().trim_end_matches('/').into(),
    ))
}

pub(super) fn verify_precedence(
    path: &Path,
    managed: impl IntoIterator<Item = Value>,
) -> Result<(), String> {
    let root = path.parent().ok_or("missing Factory settings directory")?;
    match fs::symlink_metadata(root) {
        Ok(m) if m.is_dir() => {}
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        _ => return Err("Unsafe Factory settings directory".into()),
    }
    let mut endpoints = BTreeSet::new();
    let mut models = BTreeSet::new();
    for row in managed {
        if let Some(url) = row["baseUrl"].as_str().and_then(endpoint) {
            endpoints.insert(url);
        }
        if let Some(id) = row["model"].as_str() {
            models.insert(id.to_owned());
        }
    }
    const LIMIT: u64 = 1024 * 1024;
    for name in ["config.json", "settings.local.json"] {
        let file = root.join(name);
        let invalid = || format!("Cannot safely parse Factory {name}");
        let before = match fs::symlink_metadata(&file) {
            Ok(m) if m.is_file() && m.len() <= LIMIT => m,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            _ => return Err(format!("Unsafe Factory {name}")),
        };
        let reader = crate::platform::open_regular_key_file(&file).map_err(|_| invalid())?;
        let opened = reader.metadata().map_err(|_| invalid())?;
        if (opened.dev(), opened.ino()) != (before.dev(), before.ino()) || opened.len() > LIMIT {
            return Err(invalid());
        }
        let mut bytes = Vec::new();
        reader
            .take(LIMIT + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| invalid())?;
        if bytes.len() as u64 > LIMIT {
            return Err(invalid());
        }
        let doc: Value = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        if !doc.is_object() {
            return Err(invalid());
        }
        if name == "settings.local.json" && doc.get(ROWS).is_some() {
            return Err("Factory settings.local.json overrides customModels".into());
        }
        if name == "config.json"
            && doc["custom_models"].as_array().is_some_and(|rows| {
                rows.iter().any(|row| {
                    row["display_name"]
                        .as_str()
                        .is_some_and(|s| s.starts_with("OpenCodex:"))
                        || row["model"].as_str().is_some_and(|id| models.contains(id))
                        || row["base_url"]
                            .as_str()
                            .and_then(endpoint)
                            .is_some_and(|url| endpoints.contains(&url))
                })
            })
        {
            return Err("Factory config.json already defines OpenCodex models".into());
        }
    }
    Ok(())
}

pub(super) fn verify_absent(path: &Path, port: u16) -> Result<(), String> {
    verify_precedence(path, [])?;
    let Some(bytes) = super::optional_bytes(path)? else {
        return Ok(());
    };
    let document = Document::parse(&bytes)?;
    for row in rows(&document)? {
        let row = row.value();
        let url = row["baseUrl"]
            .as_str()
            .and_then(|url| url::Url::parse(url).ok());
        if row["displayName"]
            .as_str()
            .is_some_and(|name| name.starts_with("OpenCodex:"))
            || url.as_ref().is_none_or(|url| {
                matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"))
                    && url.port() == Some(port)
            })
        {
            return Err(
                "Factory Droid routing cannot be ruled out without a cleanup receipt".into(),
            );
        }
    }
    Ok(())
}

pub(super) fn recorded_rows(doc: &Document, owner: Option<&Value>) -> Result<Vec<Value>, String> {
    let keys = recorded(owner)?;
    Ok(rows(doc)?
        .iter()
        .filter(|row| selector(row).is_some_and(|key| keys.contains(key.as_str())))
        .map(Document::value)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inherits_only_an_owned_effort_that_the_new_catalog_still_offers() {
        let base = json!({"model":"route/a","displayName":"OpenCodex: A",
            "baseUrl":"http://127.0.0.1:2999/v1","provider":"generic-chat-completion-api",
            "noImageSupport":false});
        let mut earlier = base.clone();
        earlier["extraHeaders"] = json!({EFFORT:"high"});
        let earlier = json!({ROWS:[earlier]});
        let original = Document::parse(b"{}").unwrap();
        let applied = Reconciliation::new(&original, b"{}", None, &earlier, None)
            .merge(&original, None, true)
            .unwrap();
        let mut owner = applied.record;
        owner["fileFingerprint"] = fingerprint(&applied.bytes).into();

        let mut doc = Document::parse(&applied.bytes).unwrap();
        let Document::Array(rows) = doc.object_child(ROWS).unwrap() else {
            panic!("missing Droid rows")
        };
        *rows[0].object_child("id").unwrap() = Document::Scalar("generated".into());
        *rows[0].object_child("index").unwrap() = Document::Scalar(3.into());
        let bytes = render(&doc).unwrap();
        let desired = json!({ROWS:[base]});
        let supported = BTreeMap::from([("route/a".into(), vec!["high".into()])]);
        let view = Reconciliation::new(&doc, &bytes, Some(&owner), &desired, Some(&supported));
        assert_eq!(view.state, "current");

        let removed = BTreeMap::from([("route/a".into(), vec!["low".into()])]);
        let view = Reconciliation::new(&doc, &bytes, Some(&owner), &desired, Some(&removed));
        assert_eq!(view.state, "stale");
        let refresh = view.merge(&doc, Some(&owner), true).unwrap();
        assert_eq!(Document::parse(&refresh.bytes).unwrap().value(), desired);
        let disabled = view.merge(&doc, Some(&owner), false).unwrap();
        assert_eq!(disabled.bytes, b"{}\n");

        let mut normalized = doc.value();
        normalized[ROWS][0]["extraHeaders"][EFFORT] = "low".into();
        let doc = Document::parse(normalized.to_string().as_bytes()).unwrap();
        let view = Reconciliation::new(&doc, &bytes, Some(&owner), &desired, Some(&removed));
        assert_eq!(view.reason, Some("foreign-edit"));
        let overwritten = view.merge(&doc, Some(&owner), true).unwrap();
        assert_eq!(
            Document::parse(&overwritten.bytes).unwrap().value(),
            desired
        );
    }
}
