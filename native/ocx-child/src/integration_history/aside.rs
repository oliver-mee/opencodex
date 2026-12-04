//! Resolve per-account Aside journals and the legacy shared store.
use super::*;
use crate::aside_profiles::{Accounts, check_store};
use serde::Deserialize;
use std::collections::BTreeMap;

pub(super) fn rows(home: &Path, dir: &Path, profile: Option<u64>) -> Result<Vec<Value>, String> {
    let accounts = match Accounts::load() {
        Ok(accounts) => accounts,
        Err(_) if profile.is_none() => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    if profile.is_some_and(|id| !accounts.profiles.iter().any(|p| p.id == id)) {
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
    let mut installed = BTreeSet::new();
    for account in accounts
        .profiles
        .iter()
        .filter(|account| profile.is_none_or(|p| p == account.id))
    {
        let id = account.id;
        if accounts.boundary(account)?.installed() {
            installed.insert(id);
        }
        let path = &account.catalog;
        let local = scoped.join(id.to_string());
        platform::reject_symlink(&local)?;
        let mut rows = Vec::new();
        if !legacy
            .map(|p| p == id)
            .unwrap_or(inferred.map(Path::new) == Some(path))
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
                .filter(|r| r["configPath"].as_str().map(Path::new) == Some(path))
                .cloned()
                .map(|r| (r, dir.to_owned())),
        );
        for (row, store) in rows {
            if row["configPath"].as_str().map(Path::new) != Some(path) {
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
    accounts.verify_manifest()?;
    combined.sort_by(|a, b| b.0["at"].as_str().cmp(&a.0["at"].as_str()));
    let mut seen = BTreeSet::new();
    Ok(combined
        .into_iter()
        .map(|(row, store, id)| {
            let latest = seen.insert(id);
            let mut r = project(&store, &row, latest, latest && installed.contains(&id));
            r["profileId"] = id.into();
            r
        })
        .collect())
}
