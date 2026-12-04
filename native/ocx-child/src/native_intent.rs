//! Restore only the native switches still matching values this Link wrote or prepared to write.
#[cfg(unix)]
mod apply;
#[cfg(unix)]
mod grok;
use crate::{
    catalog_sync,
    integration_json::{Document, Members},
    platform,
};
#[cfg(unix)]
pub(crate) use apply::{
    apply_claude, apply_codex, apply_native_state, reconcile_claude, reconcile_codex,
};
#[cfg(unix)]
pub(crate) use grok::cleanup_disconnected as cleanup_grok;
use serde::Deserialize;
use serde_json::{Value, value::RawValue};
use std::{collections::BTreeMap, path::Path};

const UNSAFE: &str = "native intent originals record is unreadable";
const RECORD_LIMIT: u64 = 16 * 1024;
const CONFIG_LIMIT: u64 = 128 * 1024 * 1024;

fn field_path(field: &str) -> Result<(&str, &str), String> {
    Ok(match field {
        "codex" | "grok" | "claude-desktop" => ("clientIntegrations", field),
        "claude" => ("claudeCode", "enabled"),
        "claudeMigratedAt" => ("claudeCode", "authModeMigratedAt"),
        "messages" => ("apiSurfaces", "messages"),
        _ => return Err(UNSAFE.into()),
    })
}

fn slot(field: &str, raw: &RawValue) -> Result<String, String> {
    let doc = Document::parse(raw.get().as_bytes())?;
    let valid = match doc.value() {
        Value::Null => true,
        Value::String(s) => field == "claudeMigratedAt" && s.encode_utf16().count() <= 64,
        Value::Object(m) => {
            field == "messages" && m.values().all(|v| !v.is_array() && !v.is_object())
        }
        Value::Bool(_) => field != "messages" && field != "claudeMigratedAt",
        _ => false,
    };
    if valid {
        Ok(doc.stringify(false))
    } else {
        Err(UNSAFE.into())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Record<'a> {
    version: u32,
    #[serde(borrow)]
    fields: &'a RawValue,
}

type Edits<'a> = BTreeMap<&'a str, Option<&'a RawValue>>;

use crate::integration_json::patch;

fn project(config: &[u8], originals: &[u8]) -> Result<Option<String>, String> {
    let record: Record = serde_json::from_slice(originals).map_err(|_| UNSAFE)?;
    if record.version != 1 {
        return Err(UNSAFE.into());
    }
    let root: Members =
        serde_json::from_slice(config.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(config))
            .map_err(|_| "invalid config")?;
    let mut changes: BTreeMap<&str, Edits> = BTreeMap::new();
    let mut parents = BTreeMap::new();
    let fields: Members = serde_json::from_str(record.fields.get()).map_err(|_| UNSAFE)?;
    for (field, entry) in &fields.0 {
        let (parent, child) = field_path(field)?;
        if !parents.contains_key(parent) {
            let members = match root.0.iter().find(|(name, _)| name == parent) {
                Some((_, v)) if v.get().starts_with('{') => {
                    serde_json::from_str(v.get()).map_err(|_| "invalid native settings")?
                }
                _ => Members(Vec::new()),
            };
            parents.insert(parent, members);
        }
        let current = parents[parent]
            .0
            .iter()
            .find(|(k, _)| k == child)
            .map(|(_, v)| Document::parse(v.get().as_bytes()).map(|d| d.stringify(false)))
            .transpose()?
            .unwrap_or_else(|| "null".into());
        let entries: Members = serde_json::from_str(entry.get()).map_err(|_| UNSAFE)?;
        let mut original = None;
        let mut owned = false;
        for (key, raw) in entries.0 {
            let value = slot(field, raw)?;
            match key.as_str() {
                "original" => original = Some((raw, value)),
                "pending" | "published" => owned |= current == value,
                _ => return Err(UNSAFE.into()),
            }
        }
        let (raw, value) = original.ok_or(UNSAFE)?;
        if owned && current != value {
            changes
                .entry(parent)
                .or_default()
                .insert(child, (value != "null").then_some(raw));
        }
    }
    if changes.is_empty() {
        return Ok(None);
    }
    let mut next = BTreeMap::new();
    for (parent, edits) in changes {
        let value = patch(parents.remove(parent).unwrap(), edits);
        let present = value != "{}";
        next.insert(
            parent,
            present.then(|| RawValue::from_string(value).unwrap()),
        );
    }
    let edits = next.iter().map(|(&k, v)| (k, v.as_deref())).collect();
    Ok(Some(patch(root, edits) + "\n"))
}

/// The caller holds the lifecycle and config locks throughout.
pub(crate) fn restore(
    home: &Path,
    guard: impl Fn() -> Result<(), String>,
    before_clear: impl FnOnce() -> Result<(), String>,
) -> Result<bool, String> {
    let record = home.join("link/native-intent-originals.json");
    let Some(originals) = catalog_sync::read(&record, RECORD_LIMIT)? else {
        return Ok(false);
    };
    let path = home.join("config.json");
    let read = || {
        catalog_sync::read(&path, CONFIG_LIMIT)?
            .ok_or_else(|| "standalone native config unavailable".to_string())
    };
    let before = read()?;
    let verify_record = || -> Result<(), String> {
        guard()?;
        if catalog_sync::read(&record, RECORD_LIMIT)?.as_deref() != Some(&originals) {
            return Err("native intent record changed".into());
        }
        Ok(())
    };
    if let Some(next) = project(&before, &originals)? {
        platform::write_checked_app_file(&path, next.as_bytes(), true, || {
            verify_record()?;
            if read()? != before {
                return Err("native settings changed during restore".into());
            }
            Ok(())
        })?;
    }
    if project(&read()?, &originals)?.is_some() {
        return Err("standalone native settings restore was not verified".into());
    }
    verify_record()?;
    before_clear()?;
    verify_record()?;
    crate::journal::remove_optional_file(&record)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preserve_unowned_config_and_order_sensitive_messages() {
        let before = br#"{"user":9007199254740993,"apiSurfaces":{"messages":{"enabled":false,"mode":"old"}},"claudeCode":{"authModeMigratedAt":"keep"}}"#;
        let originals = br#"{"version":1,"fields":{"messages":{"original":null,"published":{"mode":"old","enabled":false}},"claudeMigratedAt":{"original":"before","pending":"keep"},"codex":{"original":true,"published":null}}}"#;
        let output = project(before, originals).unwrap().unwrap();
        assert!(output.contains("9007199254740993"));
        assert!(output.contains(r#""messages":{"enabled":false,"mode":"old"}"#));
        assert!(output.contains(r#""authModeMigratedAt":"before""#));
        assert!(output.contains(r#""clientIntegrations":{"codex":true}"#));
        assert!(project(output.as_bytes(), originals).unwrap().is_none());
        let published = br#"{"version":1,"fields":{"messages":{"original":null,"published":{"enabled":false,"mode":"old"}}}}"#;
        let restored = project(before, published).unwrap().unwrap();
        assert!(!restored.contains("apiSurfaces"));
        for bad in [
            r#"{"version":1,"fields":{"other":{"original":true}}}"#,
            r#"{"version":1,"fields":{"codex":{"published":false}}}"#,
            r#"{"version":1,"fields":{"messages":{"original":{"bad":[]}}}}"#,
            r#"{"version":1,"fields":{"claude":{"original":"bad"}}}"#,
            r#"{"version":1,"fields":{"claudeMigratedAt":{"original":false}}}"#,
        ] {
            assert!(project(before, bad.as_bytes()).is_err());
        }
    }
}
