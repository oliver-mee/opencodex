//! Cline's separate settings and catalog have one ownership receipt and snapshot.
use super::{Document, ProviderChange, Value, fingerprint, json, optional_bytes, platform};
use serde::{Deserialize, Serialize};
use std::{fs, path::Path};

const PARTS: [&str; 2] = ["settings", "catalog"];

#[derive(Default, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Pair {
    settings: Option<String>,
    catalog: Option<String>,
}

impl Pair {
    pub(super) fn read(path: &Path) -> Result<Self, String> {
        let member = |path| {
            optional_bytes(path)?
                .map(|b| String::from_utf8(b).map_err(|_| "Cline file is not UTF-8".to_owned()))
                .transpose()
        };
        Ok(Self {
            settings: member(path)?,
            catalog: member(&path.with_file_name("models.json"))?,
        })
    }

    pub(super) fn decode(bytes: Option<&[u8]>) -> Result<Self, String> {
        let Some(raw) = bytes else {
            return Ok(Self::default());
        };
        let pair: Self =
            serde_json::from_slice(raw).map_err(|_| "invalid Cline snapshot bundle")?;
        if pair.encode().as_deref() != bytes {
            return Err("invalid Cline snapshot bundle".into());
        }
        Ok(pair)
    }

    pub(super) fn encode(&self) -> Option<Vec<u8>> {
        if self == &Self::default() {
            None
        } else {
            Some(serde_json::to_vec(self).unwrap())
        }
    }

    pub(super) fn digests(&self) -> Value {
        let hash =
            |text: &Option<String>| text.as_ref().map(|s| platform::sha256_hex(s.as_bytes()));
        json!([hash(&self.settings), hash(&self.catalog)])
    }

    pub(super) fn matches_each(&self, before: &Value, after: &Value) -> bool {
        let observed = self.digests();
        (0..2).all(|i| observed[i] == before[i] || observed[i] == after[i])
    }

    pub(super) fn write(mut self, target: &Self, path: &Path) -> Result<(), String> {
        let catalog = path.with_file_name("models.json");
        for (i, dest) in [path, catalog.as_path()].into_iter().enumerate() {
            let (old, new) = if i == 0 {
                (&self.settings, &target.settings)
            } else {
                (&self.catalog, &target.catalog)
            };
            if old == new {
                continue;
            }
            let unchanged = || {
                if Self::read(path)? == self {
                    Ok(())
                } else {
                    Err("Cline settings changed during the two-file operation".into())
                }
            };
            if let Some(text) = new {
                platform::write_checked_app_file(dest, text.as_bytes(), false, unchanged)?;
            } else {
                unchanged()?;
                fs::remove_file(dest).map_err(|err| err.to_string())?;
                platform::sync_parent_directory(dest.parent().unwrap())?;
            }
            if i == 0 {
                self.settings.clone_from(new);
            }
        }
        Ok(())
    }
}

pub(super) fn parse(raw: &[u8]) -> Result<Document, String> {
    let pair = Pair::decode((!raw.is_empty()).then_some(raw))?;
    let mut parsed = Vec::new();
    for (part, raw) in PARTS.into_iter().zip([pair.settings, pair.catalog]) {
        let doc = match raw {
            Some(s) if !s.trim().is_empty() => Document::parse(s.as_bytes())?,
            _ => Document::Object(vec![]),
        };
        if !matches!(doc, Document::Object(_))
            || doc.get("version").is_some_and(|v| v.value() != 1)
            || doc
                .get("providers")
                .is_some_and(|v| !matches!(v, Document::Object(_)))
            || (part == "settings"
                && doc
                    .get("modes")
                    .is_some_and(|v| !matches!(v, Document::Object(_))))
        {
            return Err("unsupported Cline settings version or shape".into());
        }
        parsed.push((part.into(), doc));
    }
    Ok(Document::Object(parsed))
}

fn fragment_paths() -> Value {
    json!([
        ["settings", "providers", "opencodex"],
        ["catalog", "providers", "opencodex"]
    ])
}

fn refreshable() -> Value {
    json!([
        ["settings", "providers", "opencodex", "updatedAt"],
        ["settings", "providers", "opencodex", "settings", "model"]
    ])
}

fn block<'a>(doc: &'a Document, part: &str) -> Option<&'a Document> {
    doc.get(part)?.get("providers")?.get("opencodex")
}

fn remove(doc: &mut Document, key: &str) {
    if let Document::Object(fields) = doc {
        fields.retain(|(name, _)| name != key);
    }
}

fn hashes(doc: &Document, protected: bool, sorted: bool) -> Option<String> {
    let mut fragments = Vec::new();
    for part in ["catalog", "settings"] {
        let mut value = block(doc, part)?.clone();
        if protected && part == "settings" {
            remove(&mut value, "updatedAt");
            if let Document::Object(fields) = &mut value
                && let Some((_, settings)) = fields.iter_mut().find(|(k, _)| k == "settings")
            {
                remove(settings, "model");
                if matches!(settings, Document::Object(v) if v.is_empty()) {
                    remove(&mut value, "settings");
                }
            }
        }
        fragments.push(format!(
            "[{},{}]",
            json!([part, "providers", "opencodex"]),
            value.stringify(sorted)
        ));
    }
    Some(fingerprint(format!("[{}]", fragments.join(",")).as_bytes()))
}

pub(super) fn valid_paths(record: &Value) -> bool {
    let paths = fragment_paths();
    record["fragmentPaths"]
        .as_array()
        .is_some_and(|a| a.len() == 2 && paths.as_array().unwrap().iter().all(|p| a.contains(p)))
}

pub(super) fn classify(
    doc: &Document,
    bytes: &[u8],
    record: Option<&Value>,
    desired: &Value,
) -> (&'static str, Option<&'static str>) {
    if PARTS.iter().all(|part| block(doc, part).is_none()) {
        return ("absent", None);
    }
    let Some(record) = record.filter(|r| valid_paths(r)) else {
        return ("conflict", Some("unowned-key"));
    };
    let good = |field, protected, sorted| {
        hashes(doc, protected, sorted).is_some_and(|hash| record[field] == hash)
    };
    let full =
        good("blockFingerprint", false, false) || good("semanticBlockFingerprint", false, true);
    let same_protected = record["refreshablePaths"] == refreshable()
        && (good("protectedBlockFingerprint", true, false)
            || good("semanticProtectedBlockFingerprint", true, true));
    let generated = generated(desired).ok();
    let legacy_protected = generated.as_ref().is_some_and(|wanted| {
        hashes(wanted, false, false).is_some_and(|hash| record["blockFingerprint"] == hash)
            && hashes(doc, true, true).is_some_and(|hash| hashes(wanted, true, true) == Some(hash))
    });
    if !full && !same_protected && !legacy_protected {
        return ("conflict", Some("foreign-edit"));
    }
    let desired_matches = generated.as_ref().is_some_and(|wanted| {
        hashes(wanted, false, true).is_some_and(|hash| record["semanticBlockFingerprint"] == hash)
            || (record["semanticBlockFingerprint"].is_null()
                && hashes(wanted, false, false)
                    .is_some_and(|hash| record["blockFingerprint"] == hash))
    });
    if desired_matches && record["fileFingerprint"] == fingerprint(bytes) {
        ("current", None)
    } else {
        ("stale", None)
    }
}

// The order mirrors the stock serializer for byte-level ownership interoperability.
fn ordered(value: &Value, keys: &[&str]) -> Document {
    Document::Object(
        keys.iter()
            .filter_map(|&key| {
                value
                    .get(key)
                    .cloned()
                    .map(|v| (key.into(), Document::Scalar(v)))
            })
            .collect(),
    )
}

fn members(doc: &mut Document) -> &mut Vec<(String, Document)> {
    let Document::Object(fields) = doc else {
        unreachable!("validated Cline object")
    };
    fields
}

fn generated(desired: &Value) -> Result<Document, String> {
    let mut settings = ordered(
        &desired["settings"]["providers"]["opencodex"],
        &["settings", "updatedAt", "tokenSource"],
    );
    let setting = &desired["settings"]["providers"]["opencodex"]["settings"];
    *settings.object_child("settings")? = ordered(
        setting,
        &[
            "provider", "baseUrl", "protocol", "client", "apiKey", "model",
        ],
    );
    let mut catalog = ordered(
        &desired["catalog"]["providers"]["opencodex"],
        &["provider", "models"],
    );
    let provider = &desired["catalog"]["providers"]["opencodex"]["provider"];
    *catalog.object_child("provider")? =
        ordered(provider, &["name", "baseUrl", "protocol", "client"]);
    let mut models: Vec<_> = desired["catalog"]["providers"]["opencodex"]["models"]
        .as_object()
        .ok_or("invalid Cline catalog")?
        .iter()
        .collect();
    models.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
    *catalog.object_child("models")? = Document::Object(
        models
            .into_iter()
            .map(|(id, row)| {
                let mut entry = ordered(
                    row,
                    &["name", "contextWindow", "modalities", "supportsVision"],
                );
                if let Some(modalities) = row.get("modalities") {
                    *entry.object_child("modalities").unwrap() =
                        ordered(modalities, &["input", "output"]);
                }
                (id.clone(), entry)
            })
            .collect(),
    );
    let section = |block| {
        Document::Object(vec![(
            "providers".into(),
            Document::Object(vec![("opencodex".into(), block)]),
        )])
    };
    Ok(Document::Object(vec![
        ("settings".into(), section(settings)),
        ("catalog".into(), section(catalog)),
    ]))
}

pub(super) fn merge(
    doc: &Document,
    prior: Option<&Value>,
    desired: Option<&Value>,
) -> Result<ProviderChange, String> {
    let mut next = doc.clone();
    let mut created = Vec::new();
    let mut output = Pair::default();
    let generated = desired.map(generated).transpose()?;
    let mut replacement = generated.clone();
    if let (Some(new), Some(existing)) = (&mut replacement, block(doc, "settings")) {
        let new = new
            .object_child("settings")?
            .object_child("providers")?
            .object_child("opencodex")?;
        if let Some(update @ Document::Scalar(Value::String(_))) = existing.get("updatedAt") {
            *new.object_child("updatedAt")? = update.clone();
        }
        if let Some(model @ Document::Scalar(Value::String(id))) =
            existing.get("settings").and_then(|s| s.get("model"))
            && desired.unwrap()["catalog"]["providers"]["opencodex"]["models"]
                .get(id)
                .is_some()
        {
            *new.object_child("settings")?.object_child("model")? = model.clone();
        }
    }
    for part in PARTS {
        let section = next.object_child(part)?;
        if prior.is_some() && section.get("providers").is_some() {
            let providers = section.object_child("providers")?;
            remove(providers, "opencodex");
            if matches!(providers, Document::Object(v) if v.is_empty())
                && prior
                    .and_then(|r| r["createdContainers"].as_array())
                    .is_some_and(|a| a.contains(&json!(format!("{part}\0providers"))))
            {
                remove(section, "providers");
            }
        }
        if let Some(new) = &replacement {
            if section.get("providers").is_none() {
                created.push(format!("{part}\0providers"));
            }
            *section
                .object_child("providers")?
                .object_child("opencodex")? = block(new, part).unwrap().clone();
        }
        let mut normalized = if part == "settings" {
            ordered(
                &json!({"version":1,"modes":{},"providers":{}}),
                &["version", "modes", "providers"],
            )
        } else {
            ordered(
                &json!({"version":1,"providers":{}}),
                &["version", "providers"],
            )
        };
        for (key, value) in members(section) {
            *normalized.object_child(key)? = value.clone();
        }
        let text = serde_json::to_string_pretty(&crate::integration_json::Merged(
            &normalized.value(),
            Some(&normalized),
        ))
        .map_err(|err| err.to_string())?
            + "\n";
        if part == "settings" {
            output.settings = Some(text);
        } else {
            output.catalog = Some(text);
        }
    }
    let bytes = output.encode().unwrap();
    let record = if let Some(parsed) = generated {
        json!({"fragmentPaths":fragment_paths(),"createdContainers":created,
            "blockFingerprint":hashes(&parsed,false,false),"semanticBlockFingerprint":hashes(&parsed,false,true),
            "protectedBlockFingerprint":hashes(&parsed,true,false),"semanticProtectedBlockFingerprint":hashes(&parsed,true,true),
            "refreshablePaths":refreshable()})
    } else {
        Value::Null
    };
    Ok(ProviderChange { bytes, record })
}

pub(super) fn stock_pending(dir: &Path, path: &Path) -> std::path::PathBuf {
    let normalized = crate::client_export::normalize_directory(path);
    dir.join(format!(
        "cline-pending-{}.json",
        fingerprint(normalized.as_os_str().as_encoded_bytes())
    ))
}

pub(super) fn record_for_path(record: &Value, path: &Path) -> bool {
    record.is_null()
        || (super::valid_owner("cline", record)
            && valid_paths(record)
            && record["configPath"].as_str().map(Path::new) == Some(path)
            && record["createdContainers"].as_array().is_none_or(|values| {
                values.iter().all(|value| {
                    matches!(
                        value.as_str(),
                        Some("settings" | "catalog" | "settings\0providers" | "catalog\0providers")
                    )
                })
            })
            && record
                .get("refreshablePaths")
                .is_none_or(|value| *value == refreshable())
            && (record.get("protectedBlockFingerprint").is_none()
                || record.get("refreshablePaths").is_some()))
}

pub(super) fn stock_recovery(
    dir: &Path,
    path: &Path,
    current_record: &Value,
) -> Result<Option<Value>, String> {
    let marker = stock_pending(dir, path);
    let Some(raw) = optional_bytes(&marker)? else {
        return Ok(None);
    };
    let fail = || "invalid or changed stock Cline transaction".to_owned();
    let tx = Document::parse(&raw)?.value();
    let entry = &tx["entry"];
    let id = entry["opId"]
        .as_str()
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 128
                && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
        .ok_or_else(fail)?;
    let prior = &tx["priorRecord"];
    let next_record = &tx["record"];
    if entry["clientId"] != "cline"
        || entry["configPath"].as_str().map(Path::new) != Some(path)
        || !entry["at"]
            .as_str()
            .is_some_and(|s| chrono::DateTime::parse_from_rfc3339(s).is_ok())
        || !matches!(
            entry["kind"].as_str(),
            Some("apply" | "refresh" | "overwrite" | "disable" | "restore")
        )
        || !["before", "nextText", "record", "priorRecord"]
            .iter()
            .all(|key| tx.get(key).is_some())
        || entry.get("priorRecord") != Some(prior)
        || !record_for_path(prior, path)
        || !record_for_path(next_record, path)
        || (!next_record.is_null()
            && (next_record["opId"] != id || next_record["appliedAt"] != entry["at"]))
    {
        return Err(fail());
    }
    let decode = |key| {
        let value = &tx[key];
        let bytes = match value {
            Value::Null => None,
            Value::String(text) => Some(text.as_bytes()),
            _ => return Err(fail()),
        };
        Pair::decode(bytes)
    };
    let before = decode("before")?;
    let after = decode("nextText")?;
    let after_bytes = after.encode();
    if entry["resultAbsent"] != after_bytes.is_none()
        || entry["resultFingerprint"] != after_bytes.as_deref().map(fingerprint).unwrap_or_default()
    {
        return Err(fail());
    }
    let mut committed = None;
    if let Some(raw) = optional_bytes(&dir.join("journal.jsonl"))? {
        let text = std::str::from_utf8(&raw).map_err(|_| fail())?;
        for line in text.lines().filter(|line| !line.trim().is_empty()) {
            let row = Document::parse(line.as_bytes())?.value();
            if row["tombstone"].is_string() && row["at"].is_string() && row["by"].is_string() {
                continue;
            }
            if !row["opId"].is_string()
                || !row["clientId"].is_string()
                || !row["kind"].is_string()
                || !row["configPath"].is_string()
                || !row["resultFingerprint"].is_string()
                || !row["resultAbsent"].is_boolean()
            {
                return Err(fail());
            }
            if row["opId"] == id && committed.replace(row).is_some() {
                return Err(fail());
            }
        }
    }
    let current = Pair::read(path)?;
    if let Some(row) = committed {
        if row["clientId"] != "cline"
            || row["configPath"] != entry["configPath"]
            || row["resultFingerprint"] != entry["resultFingerprint"]
            || current_record != next_record
            || current != after
        {
            return Err(fail());
        }
        return Ok(Some(current_record.clone()));
    }
    if (current_record != prior && current_record != next_record)
        || !current.matches_each(&before.digests(), &after.digests())
    {
        return Err(fail());
    }
    current.write(&before, path)?;
    Ok(Some(prior.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_requires_both_members_to_distinguish_absence_from_corruption() {
        let raw = br#"{"settings":"{\n  \"theme\": \"dark\"\n}","catalog":null}"#;
        let pair = Pair::decode(Some(raw)).unwrap();
        assert_eq!(pair.encode().as_deref(), Some(raw.as_slice()));
        assert!(Pair::decode(Some(br#"{"settings":"{}"}"#)).is_err());
        assert!(Pair::decode(Some(br#"{"settings":null,"catalog":null}"#)).is_err());
        assert!(Pair::decode(None).unwrap().encode().is_none());
    }
}
