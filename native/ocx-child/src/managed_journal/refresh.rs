//! Update Home-owned settings on the current files. A field-level update must never
//! turn the latest user-edited config into a whole-file restore witness.
use super::{
    enable::{CatalogBinding, check_route, check_toml},
    read_owned,
};
use crate::{
    catalog_sync, codex_settings::HomeCodexSettings, config_write_lock::ConfigWriteLock,
    managed_link::HomeRead, platform, toml_surgeon as toml,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::Path;
use toml_edit::Document;

const PENDING: &str = "nativeSettingsPending";
const LIMIT: u64 = 1024 * 1024;
fn read(p: &Path) -> Result<String, String> {
    String::from_utf8(
        catalog_sync::read(p, 64 * 1024 * 1024)?.ok_or("missing Codex settings file")?,
    )
    .map_err(|_| "invalid Codex settings encoding".into())
}

// Byte offsets identify a single replacement against an exact, hashed preimage.
// UTF-8 boundaries keep a multilingual comment intact on both sides of the edit.
#[derive(Serialize, Deserialize)]
struct Edit {
    before: String,
    after: String,
    start: usize,
    end: usize,
    insert: String,
}
impl Edit {
    fn new(old: &str, new: &str) -> Self {
        let mut start = old
            .bytes()
            .zip(new.bytes())
            .take_while(|(a, b)| a == b)
            .count();
        while !old.is_char_boundary(start) {
            start -= 1;
        }
        let mut tail = old[start..]
            .bytes()
            .rev()
            .zip(new[start..].bytes().rev())
            .take_while(|(a, b)| a == b)
            .count();
        while !old.is_char_boundary(old.len() - tail) {
            tail -= 1;
        }
        Self {
            before: platform::sha256_hex(old.as_bytes()),
            after: platform::sha256_hex(new.as_bytes()),
            start,
            end: old.len() - tail,
            insert: new[start..new.len() - tail].into(),
        }
    }
    fn project(&self, live: &str) -> Result<String, String> {
        let hash = platform::sha256_hex(live.as_bytes());
        if hash == self.after {
            return Ok(live.into());
        }
        if hash != self.before
            || self.start > self.end
            || !live.is_char_boundary(self.start)
            || !live.is_char_boundary(self.end)
        {
            return Err("Codex file changed during settings update".into());
        }
        let mut out = live.to_owned();
        out.replace_range(self.start..self.end, &self.insert);
        if platform::sha256_hex(out.as_bytes()) != self.after {
            return Err("invalid pending Codex settings edit".into());
        }
        Ok(out)
    }
}
#[derive(Serialize, Deserialize)]
struct Pending {
    config: Edit,
    profile: Edit,
    search: Option<String>,
    replaced: Option<String>,
    defaults: Value,
}
fn commit_fields(j: &mut Value, p: &Pending) {
    j["injectedProfileHash"] = json!(p.profile.after);
    j["injectedRootWebSearch"] = json!(p.search);
    j["replacedRootWebSearch"] = json!(p.replaced);
    j["injectedSubagentDefaults"] = p.defaults.clone();
    // Older stock journals infer field ownership from the scalar fields when no map exists.
    if let Some(fields) = j["injectedConfigFields"].as_object_mut() {
        if p.search.is_some() {
            fields.insert("web_search".into(), json!("web_search = \"disabled\""));
        } else {
            fields.remove("web_search");
        }
    }
    let object = j.as_object_mut().unwrap();
    object.remove("nativeConfigHash");
    object.remove(PENDING);
}
// Keep the order of stock's captured TOML fields and the exact JSON bytes of
// unknown fields when publishing either half of the write-ahead transaction.
fn journal_bytes(before: &[u8], updated: &Value, keys: &[&str]) -> Result<Vec<u8>, String> {
    use crate::integration_json::{Members, patch};
    use serde_json::value::RawValue;
    use std::collections::BTreeMap;
    let root: Members =
        serde_json::from_slice(before).map_err(|_| "invalid Codex journal members")?;
    let mut edits = BTreeMap::new();
    for &key in keys {
        let replacement = if key == "injectedConfigFields" {
            let Some((_, raw)) = root.0.iter().find(|(k, _)| k == key) else {
                continue;
            };
            if !updated[key].is_object() {
                continue;
            }
            let children: Members =
                serde_json::from_str(raw.get()).map_err(|_| "invalid captured Codex fields")?;
            let field = updated[key]
                .get("web_search")
                .map(|v| RawValue::from_string(v.to_string()).unwrap());
            Some(
                RawValue::from_string(patch(
                    children,
                    BTreeMap::from([("web_search", field.as_deref())]),
                ))
                .unwrap(),
            )
        } else {
            updated
                .get(key)
                .map(|v| RawValue::from_string(v.to_string()).unwrap())
        };
        edits.insert(key, replacement);
    }
    Ok(patch(
        root,
        edits.iter().map(|(&k, v)| (k, v.as_deref())).collect(),
    )
    .into_bytes())
}

pub(super) fn recover(
    codex: &Path,
    home: &Path,
    key: &str,
    lock: &ConfigWriteLock,
    guard: &impl Fn() -> Result<(), String>,
) -> Result<(), String> {
    let Some((raw, mut j)) = read_owned(codex, home)? else {
        return Ok(());
    };
    let Some(value) = j.get(PENDING) else {
        return Ok(());
    };
    if j["owner"]["kind"] != "client" || j["owner"]["apiKeyId"] != key {
        return Err("pending settings belong to another Link".into());
    }
    let pending: Pending =
        serde_json::from_value(value.clone()).map_err(|_| "invalid pending Codex settings")?;
    let path = lock.destination();
    let profile = codex.join("opencodex.config.toml");
    let journal = codex.join("opencodex-journal.json");
    let current = read(path)?;
    let previous = read(&profile)?;
    let next = pending.config.project(&current)?;
    let generated = pending.profile.project(&previous)?;
    let check = |config: &str, fallback: &str| -> Result<(), String> {
        guard()?;
        lock.verify_path()?;
        if read(path)? != config
            || read(&profile)? != fallback
            || catalog_sync::read(&journal, LIMIT)?.as_ref() != Some(&raw)
        {
            return Err("Codex settings changed during commit".into());
        }
        Ok(())
    };
    if previous != generated {
        platform::write_checked_app_file(&profile, generated.as_bytes(), false, || {
            check(&current, &previous)
        })?;
    }
    if current != next {
        platform::write_checked_app_file(path, next.as_bytes(), false, || {
            check(&current, &generated)
        })?;
    }
    commit_fields(&mut j, &pending);
    let bytes = journal_bytes(
        &raw,
        &j,
        &[
            "injectedProfileHash",
            "injectedRootWebSearch",
            "replacedRootWebSearch",
            "injectedSubagentDefaults",
            "injectedConfigFields",
            "nativeConfigHash",
            PENDING,
        ],
    )?;
    platform::write_checked_app_file(&journal, &bytes, true, || check(&next, &generated))
}

fn feature(content: &str, key: &str, value: Option<bool>) -> Result<String, String> {
    let body = content.trim_start_matches('\u{feff}');
    let offset = content.len() - body.len();
    let doc = Document::parse(body).map_err(|_| "invalid Codex feature table")?;
    let Some(item) = doc.get("features").and_then(|t| t.get(key)) else {
        let Some(v) = value else {
            return Ok(content.into());
        };
        let lf = toml::apply_eol(body, "\n");
        let amended = toml::upsert_table_bool(&lf, "features", key, v).0;
        return Ok(format!(
            "{}{}",
            &content[..offset],
            toml::apply_eol(&amended, toml::dominant_eol(content))
        ));
    };
    if item.as_bool().is_some() && item.as_bool() == value {
        return Ok(content.into());
    }
    let span = item.span().ok_or("invalid Codex feature value span")?;
    let mut result = content.to_owned();
    if let Some(v) = value {
        result.replace_range(
            offset + span.start..offset + span.end,
            if v { "true" } else { "false" },
        );
    } else {
        let start = body[..span.start].rfind('\n').map_or(0, |n| n + 1);
        let end = body[span.end..]
            .find('\n')
            .map_or(body.len(), |n| span.end + n + 1);
        if !toml::parse_key_value_line(&body[start..end]).is_some_and(|(k, _)| k == key) {
            return Err("cannot remove inline fallback feature without rewriting its table".into());
        }
        result.replace_range(offset + start..offset + end, "");
    }
    Ok(result)
}

pub(super) fn apply(
    home: &Path,
    codex: &Path,
    conn: &HomeRead,
    lock: &ConfigWriteLock,
    settings: &HomeCodexSettings,
    guard: &impl Fn() -> Result<(), String>,
) -> Result<(), String> {
    recover(codex, home, conn.api_key_id(), lock, guard)?;
    let (raw, mut j) = read_owned(codex, home)?.ok_or("missing Codex settings journal")?;
    if j["owner"]["kind"] != "client" || j["owner"]["apiKeyId"] != conn.api_key_id() {
        return Err("Codex settings journal belongs to another Link".into());
    }
    let profile = codex.join("opencodex.config.toml");
    let path = lock.destination();
    let current = read(path)?;
    let previous = read(&profile)?;
    let endpoint = format!("http://127.0.0.1:{}/v1", conn.listen_port);
    let catalog = codex.join("opencodex-catalog.json");
    if check_toml(
        current.as_bytes(),
        previous.as_bytes(),
        &j,
        &endpoint,
        CatalogBinding::Existing(&catalog),
        settings,
    )
    .is_ok()
    {
        return Ok(());
    }
    let (main, _) = check_route(
        current.as_bytes(),
        previous.as_bytes(),
        &j,
        &endpoint,
        CatalogBinding::Existing(&catalog),
    )?;
    let mut next = current.clone();
    if settings.fast_mode.is_some() {
        next = feature(&next, "fast_mode", settings.fast_mode)?;
    }
    if matches!(
        settings.multi_agent_mode.as_deref(),
        Some("v1" | "v2-plaintext")
    ) && main
        .get("features")
        .and_then(|v| v.get("multi_agent_v2"))
        .and_then(|v| v.as_bool())
        == Some(true)
    {
        next = feature(&next, "multi_agent_v2", Some(false))?;
    }
    let generated = feature(&previous, "fast_mode", settings.fast_mode)?;
    let mut search = j["injectedRootWebSearch"].as_str().map(str::to_owned);
    let mut replaced = j["replacedRootWebSearch"].as_str().map(str::to_owned);
    let off = !settings.web_search_sidecar_enabled;
    if off != (search.as_deref() == Some("disabled"))
        || off && main.get("web_search").and_then(|v| v.as_str()) != Some("disabled")
    {
        let eol = toml::dominant_eol(&next);
        let body = next.strip_prefix('\u{feff}').unwrap_or(&next);
        let bom = &next[..next.len() - body.len()];
        let (patched, a, b) = toml::ensure_root_web_search(
            &toml::apply_eol(body, "\n"),
            off,
            search.as_deref(),
            replaced.as_deref(),
        )?;
        next = format!("{bom}{}", toml::apply_eol(&patched, eol));
        search = a;
        replaced = b;
    }
    let mut defaults = j["injectedSubagentDefaults"].clone();
    let old = defaults
        .as_object()
        .map(|_| -> Result<toml::WrittenSubagentDefaults, String> {
            Ok(toml::WrittenSubagentDefaults {
                default_subagent_model: defaults["default_subagent_model"]
                    .as_str()
                    .ok_or("invalid journaled subagent model")?
                    .into(),
                default_subagent_reasoning_effort: defaults["default_subagent_reasoning_effort"]
                    .as_str()
                    .map(str::to_owned),
            })
        })
        .transpose()?;
    let desired = settings
        .subagent_defaults
        .as_ref()
        .map(|s| toml::WrittenSubagentDefaults {
            default_subagent_model: s.model.clone(),
            default_subagent_reasoning_effort: s.reasoning_effort.clone(),
        });
    if old != desired {
        if old.is_some() && !toml::snapshot_defaults_match(current.as_bytes(), &defaults) {
            return Err("Codex subagent defaults were edited locally".into());
        }
        let eol = toml::dominant_eol(&next);
        let body = next.strip_prefix('\u{feff}').unwrap_or(&next);
        let bom = &next[..next.len() - body.len()];
        let (patched, written) = toml::apply_subagent_defaults(
            &toml::apply_eol(body, "\n"),
            settings.subagent_defaults.as_ref(),
            old.as_ref(),
        );
        if written != desired {
            return Err("Codex subagent defaults are locally owned".into());
        }
        next = format!("{bom}{}", toml::apply_eol(&patched, eol));
        defaults = written.map_or(Value::Null, |s| {
            let mut d = json!({"default_subagent_model":s.default_subagent_model});
            if let Some(e) = s.default_subagent_reasoning_effort {
                d["default_subagent_reasoning_effort"] = json!(e);
            }
            d
        });
    }
    let p = Pending {
        config: Edit::new(&current, &next),
        profile: Edit::new(&previous, &generated),
        search,
        replaced,
        defaults,
    };
    let mut final_j = j.clone();
    commit_fields(&mut final_j, &p);
    check_toml(
        next.as_bytes(),
        generated.as_bytes(),
        &final_j,
        &endpoint,
        CatalogBinding::Existing(&catalog),
        settings,
    )?;
    j[PENDING] = json!(p);
    let bytes = journal_bytes(&raw, &j, &[PENDING])?;
    if bytes.len() as u64 > LIMIT {
        return Err("Codex settings update exceeds journal capacity".into());
    }
    let journal = codex.join("opencodex-journal.json");
    platform::write_checked_app_file(&journal, &bytes, true, || {
        guard()?;
        lock.verify_path()?;
        if read(path)? != current
            || read(&profile)? != previous
            || catalog_sync::read(&journal, LIMIT)?.as_ref() != Some(&raw)
        {
            return Err("Codex files changed before settings update".into());
        }
        Ok(())
    })?;
    recover(codex, home, conn.api_key_id(), lock, guard)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn resume_partial_update_refuses_edits_and_preserves_unknown_journal_fields() {
        let dir = std::env::temp_dir().join(platform::random_hex(12).unwrap());
        fs::create_dir(&dir).unwrap();
        let config = dir.join("config.toml");
        let profile = dir.join("opencodex.config.toml");
        let journal = dir.join("opencodex-journal.json");
        let old = "# 個人\n[features]\nfast_mode = false # local comment\n";
        let new = feature(old, "fast_mode", Some(true)).unwrap();
        assert_eq!(new, old.replace("false", "true"));
        fs::write(&config, old).unwrap();
        fs::write(&profile, old).unwrap();
        let pending = Pending {
            config: Edit::new(old, &new),
            profile: Edit::new(old, &new),
            search: None,
            replaced: None,
            defaults: Value::Null,
        };
        let raw=br#"{"version":1,"extension":1.0000,"owner":{"kind":"client","apiKeyId":"a"},"originalConfig":"","originalProfile":null,"injectedConfigFields":{"web_search":"old","z":null,"a":null}}"#;
        let mut j: Value = serde_json::from_slice(raw).unwrap();
        j[PENDING] = json!(pending);
        let prepared = journal_bytes(raw, &j, &[PENDING]).unwrap();
        fs::write(&journal, &prepared).unwrap();
        let lock = ConfigWriteLock::acquire(&config).unwrap();
        // Permit the profile rename, then interrupt the following config write.
        let fault = || {
            if fs::read_to_string(&profile).unwrap() == new {
                Err("interrupted".into())
            } else {
                Ok(())
            }
        };
        assert!(recover(&dir, &dir, "a", &lock, &fault).is_err());
        assert_eq!(fs::read_to_string(&profile).unwrap(), new);
        assert_eq!(fs::read_to_string(&config).unwrap(), old);
        fs::write(&config, "# later edit").unwrap();
        assert!(recover(&dir, &dir, "a", &lock, &|| Ok(())).is_err());
        assert_eq!(fs::read_to_string(&config).unwrap(), "# later edit");
        assert_eq!(fs::read(&journal).unwrap(), prepared);
        drop(lock);
        fs::write(&config, old).unwrap();
        let lock = ConfigWriteLock::acquire(&config).unwrap();
        assert!(recover(&dir, &dir, "other", &lock, &|| Ok(())).is_err());
        recover(&dir, &dir, "a", &lock, &|| Ok(())).unwrap();
        assert_eq!(fs::read_to_string(&config).unwrap(), new);
        let final_record = fs::read_to_string(&journal).unwrap();
        assert!(final_record.contains("\"extension\":1.0000"));
        assert!(final_record.contains("\"injectedConfigFields\":{\"z\":null,\"a\":null}"));
        assert!(!final_record.contains(PENDING));
        drop(lock);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unicode_splice_roundtrips_shared_prefix_and_suffix() {
        for (old, new) in [
            ("a林🚄b", "a松🚅b"),
            ("é", "ê"),
            ("x", ""),
            ("", "a"),
            ("same", "same"),
        ] {
            let edit = Edit::new(old, new);
            assert_eq!(edit.project(old).unwrap(), new);
            assert_eq!(edit.project(new).unwrap(), new);
        }
    }
}
