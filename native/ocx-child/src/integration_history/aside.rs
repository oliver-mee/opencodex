//! Resolve per-account Aside journals and the legacy shared store.
use super::*;
use serde::Deserialize;
use std::{collections::BTreeMap, os::unix::fs::MetadataExt};

fn check_store(store: &Path) -> Result<(), String> {
    fn check(path: &Path, directory: bool) -> Result<bool, String> {
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            Ok(m) if (directory && m.is_dir()) || (!directory && m.is_file() && m.nlink() == 1) => {
                Ok(true)
            }
            _ => Err("unsafe Aside profile store".into()),
        }
    }
    if !check(store, true)? {
        return Ok(());
    }
    for name in ["records.json", "maintenance.json", "journal.jsonl"] {
        check(&store.join(name), false)?;
    }
    let snapshots = store.join("snapshots");
    let aside = snapshots.join("aside");
    if check(&snapshots, true)? && check(&aside, true)? {
        for entry in fs::read_dir(aside).map_err(|e| e.to_string())? {
            check(&entry.map_err(|e| e.to_string())?.path(), false)?;
        }
    }
    Ok(())
}
fn profiles(root: &Path) -> Result<Vec<u64>, String> {
    let bytes = catalog_sync::read(&root.join("accounts.json"), 4 * 1024 * 1024)?
        .ok_or("Aside profiles unavailable")?;
    let manifest: Value = serde_json::from_slice(&bytes).map_err(|_| "invalid Aside manifest")?;
    let number = |v: &Value| {
        v.as_u64()
            .filter(|id| *id < 1 << 53)
            .ok_or("invalid Aside account id")
    };
    let current = number(&manifest["currentAccountId"])?;
    let mut ids = Vec::new();
    if let Some(rows) = manifest.get("accounts") {
        let rows = rows
            .as_array()
            .filter(|rows| !rows.is_empty() && rows.len() <= 128)
            .ok_or("invalid Aside accounts")?;
        for row in rows {
            let id = number(&row["id"])?;
            if ids.contains(&id) || row.get("current").is_some_and(|c| c != (id == current)) {
                return Err("inconsistent Aside accounts".into());
            }
            ids.push(id);
        }
    } else {
        ids.push(current);
    }
    if !ids.contains(&current) {
        return Err("unregistered current Aside account".into());
    }
    Ok(ids)
}
fn installed_profile(root: &Path, id: u64, ids: &[u64]) -> Result<bool, String> {
    let base = root.join("u");
    let dir = base.join(id.to_string());
    for p in [&base, &dir] {
        match fs::symlink_metadata(p) {
            Ok(m) if m.is_dir() => (),
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
            _ => return Err("unsafe Aside account directory".into()),
        }
    }
    let catalog = dir.join("models.json");
    let leaf = match fs::symlink_metadata(&catalog) {
        Ok(m) if m.is_file() && m.nlink() == 1 => Some(m),
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        _ => return Err("unsafe Aside catalog".into()),
    };
    let same = |a: &fs::Metadata, b: &fs::Metadata| a.dev() == b.dev() && a.ino() == b.ino();
    let Ok(account) = fs::metadata(&dir) else {
        return Err("Aside account directory changed".into());
    };
    if ids.iter().filter(|p| **p != id).any(|peer| {
        let other = base.join(peer.to_string());
        fs::metadata(&other).is_ok_and(|m| same(&account, &m))
            || leaf
                .as_ref()
                .is_some_and(|a| fs::metadata(other.join("models.json")).is_ok_and(|m| same(a, &m)))
    }) {
        return Err("Aside accounts share a directory or catalog".into());
    }
    Ok(true)
}
pub(super) fn rows(home: &Path, dir: &Path, profile: Option<u64>) -> Result<Vec<Value>, String> {
    let root = platform::resolve_user_home().join(".aside");
    let root = if fs::symlink_metadata(&root).is_ok_and(|m| m.is_symlink()) {
        root.canonicalize().map_err(|e| e.to_string())?
    } else {
        root
    };
    let ids = match profiles(&root) {
        Ok(ids) => ids,
        Err(_) if profile.is_none() => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    if profile.is_some_and(|id| !ids.contains(&id)) {
        return Err("Aside profile is not registered".into());
    }
    check_store(dir)?;
    let shared = journal_rows(dir, Some("aside"), usize::MAX)?;
    #[derive(Default, Deserialize)]
    #[serde(default, rename_all = "camelCase")]
    struct Policy {
        aside_profile_sync: Value,
    }
    let policy = if home.join("config.json").exists() {
        managed_link::read_config::<Policy>(home)?
    } else {
        Policy::default()
    };
    let records = crate::opencode_integration::read_records(dir)?;
    let legacy = policy.aside_profile_sync["legacyProfileId"].as_u64();
    let inferred = if records.get("aside").is_some() {
        records["aside"]["configPath"].as_str()
    } else {
        shared.first().and_then(|r| r["configPath"].as_str())
    };
    let scoped = dir.join("aside-profiles");
    platform::reject_symlink(&scoped)?;
    let mut combined: Vec<(Value, PathBuf, u64)> = Vec::new();
    let mut index: BTreeMap<String, usize> = BTreeMap::new();
    for &id in ids.iter().filter(|id| profile.is_none_or(|p| p == **id)) {
        installed_profile(&root, id, &ids)?;
        let path = root.join("u").join(id.to_string()).join("models.json");
        let local = scoped.join(id.to_string());
        platform::reject_symlink(&local)?;
        let mut rows = Vec::new();
        if !legacy
            .map(|p| p == id)
            .unwrap_or(inferred.map(Path::new) == Some(&path))
        {
            check_store(&local)?;
            rows.extend(
                journal_rows(&local, Some("aside"), usize::MAX)?
                    .into_iter()
                    .map(|r| (r, local.clone())),
            );
        }
        rows.extend(
            shared
                .iter()
                .filter(|r| r["configPath"].as_str().map(Path::new) == Some(&path))
                .cloned()
                .map(|r| (r, dir.to_owned())),
        );
        for (row, store) in rows {
            if row["configPath"].as_str().map(Path::new) != Some(&path) {
                continue;
            }
            let op = row["opId"]
                .as_str()
                .filter(|s| safe_id(s))
                .ok_or("invalid Aside operation")?
                .to_owned();
            let tag = &row["snapshot"];
            if !row["at"].is_string()
                || !matches!(tag["kind"].as_str(), Some("stored" | "none" | "expired"))
                || (tag["kind"] == "stored" && tag["relPath"] != format!("snapshots/aside/{op}"))
            {
                return Err("invalid Aside journal metadata".into());
            }
            if let Some(&i) = index.get(&op) {
                let (prior, previous, owner) = &combined[i];
                if prior != &row || *owner != id {
                    return Err("ambiguous Aside operation".into());
                }
                let a = backup(previous, &row);
                let b = backup(&store, &row);
                if let (Some(a), Some(b)) = (&a, &b)
                    && file_digest(a)? != file_digest(b)?
                {
                    return Err("conflicting Aside snapshots".into());
                }
                if a.is_some() || b.is_none() {
                    continue;
                }
                combined[i].1 = store;
            } else {
                index.insert(op, combined.len());
                combined.push((row, store, id));
            }
        }
    }
    combined.sort_by(|a, b| b.0["at"].as_str().cmp(&a.0["at"].as_str()));
    let mut seen = BTreeSet::new();
    Ok(combined
        .into_iter()
        .map(|(row, store, id)| {
            let latest = seen.insert(id);
            let mut r = project(
                &store,
                &row,
                latest,
                latest && installed_profile(&root, id, &ids).unwrap_or(false),
            );
            r["profileId"] = id.into();
            r
        })
        .collect())
}
