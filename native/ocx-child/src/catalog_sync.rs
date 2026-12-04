//! Refresh the managed client's catalog without taking over its Codex settings.
use crate::{managed_link::HomeRead, mutation_lock::MutationLock, platform};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json, value::RawValue};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{ErrorKind, Read},
    path::{Path, PathBuf},
};

pub(crate) const MAX_BYTES: u64 = 256 * 1024 * 1024;
const CONFIG_LIMIT: u64 = 128 * 1024 * 1024;

fn file(path: &Path) -> Result<Option<fs::File>, String> {
    if matches!(fs::symlink_metadata(path),Err(e) if e.kind()==ErrorKind::NotFound) {
        return Ok(None);
    }
    platform::open_regular_key_file(path).map(Some)
}

pub(super) fn read(path: &Path, limit: u64) -> Result<Option<Vec<u8>>, String> {
    let Some(f) = file(path)? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    f.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "catalog sync file unreadable")?;
    if bytes.len() as u64 > limit {
        return Err("catalog sync file exceeds its size limit".into());
    }
    Ok(Some(bytes))
}

pub(super) fn fingerprint(path: &Path) -> Result<Option<String>, String> {
    let Some(f) = file(path)? else {
        return Ok(None);
    };
    let mut hash = Sha256::new();
    if std::io::copy(&mut f.take(MAX_BYTES + 1), &mut hash)
        .map_err(|_| "could not hash local catalog")?
        > MAX_BYTES
    {
        return Err("local catalog exceeds its size limit".into());
    }
    Ok(Some(URL_SAFE_NO_PAD.encode(hash.finalize())))
}

pub(super) fn runtime(home: &Path, port: u16) -> Result<Option<String>, String> {
    let Some(bytes) = read(&home.join("runtime-port.json"), 16384)? else {
        return Ok(None);
    };
    let record: Value =
        serde_json::from_slice(&bytes).map_err(|_| "invalid client runtime record")?;
    let short = |name: &str| {
        record
            .get(name)
            .is_none_or(|v| v.as_str().is_some_and(|s| s.encode_utf16().count() <= 64))
    };
    if record["port"] != port
        || !record["pid"]
            .as_u64()
            .is_some_and(|n| (1..(1u64 << 53)).contains(&n))
        || record.get("hostname").is_some_and(|v| !v.is_string())
        || record
            .get("attestationSecret")
            .is_some_and(|v| !v.as_str().is_some_and(crate::runtime_health::is_nonce))
        || !short("servingGeneration")
        || !short("restartOwner")
        || record.get("siblingOfPort").is_some()
        || record.get("clientStopping").is_some()
        || record.get("clientStopRequested").is_some()
    {
        return Err("client runtime cannot authorize a catalog write".into());
    }
    Ok(Some(platform::sha256_hex(&bytes)))
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Pending {
    target: PathBuf,
    link_id: String,
    client_before: String,
    catalog_before: Option<String>,
    fingerprint: String,
    synced_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    selected_clients: Option<Vec<String>>,
}

struct Config(String);
impl Config {
    fn open(home: &Path) -> Result<Self, String> {
        let bytes =
            read(&home.join("config.json"), CONFIG_LIMIT)?.ok_or("missing client config")?;
        Ok(Self(
            String::from_utf8(bytes).map_err(|_| "invalid config UTF-8")?,
        ))
    }
    fn client(&self) -> Result<&RawValue, String> {
        #[derive(Deserialize)]
        struct Fields<'a> {
            #[serde(borrow)]
            client: &'a RawValue,
        }
        let root: Fields = serde_json::from_str(self.0.trim_start_matches('\u{feff}'))
            .map_err(|_| "invalid client config")?;
        Ok(root.client)
    }
    fn digest(&self) -> Result<String, String> {
        Ok(platform::sha256_hex(self.client()?.get().as_bytes()))
    }
    fn publish(&mut self, home: &Path, p: &Pending) -> Result<(), String> {
        let raw = self.client()?.get();
        let fields: BTreeMap<String, &RawValue> =
            serde_json::from_str(raw).map_err(|_| "invalid client config")?;
        let mut edits = Vec::new();
        let mut add = Vec::new();
        for (key, value) in [
            ("catalogFingerprint", &p.fingerprint),
            ("catalogSyncedAt", &p.synced_at),
        ] {
            let quoted = serde_json::to_string(value).unwrap();
            if let Some(v) = fields.get(key) {
                let offset = v.get().as_ptr() as usize - self.0.as_ptr() as usize;
                edits.push((offset, offset + v.get().len(), quoted));
            } else {
                add.push(format!("{}:{quoted}", serde_json::to_string(key).unwrap()));
            }
        }
        if let Some(selected) = &p.selected_clients {
            let old = fields
                .get("selectedClients")
                .ok_or("missing selectedClients")?
                .get();
            let offset = old.as_ptr() as usize - self.0.as_ptr() as usize;
            edits.push((
                offset,
                offset + old.len(),
                serde_json::to_string(selected).unwrap(),
            ));
        }
        if !add.is_empty() {
            let end = raw.as_ptr() as usize - self.0.as_ptr() as usize + raw.len() - 1;
            edits.push((end, end, format!(",{}", add.join(","))));
        }
        edits.sort_by_key(|e| std::cmp::Reverse(e.0));
        for (start, end, value) in edits {
            self.0.replace_range(start..end, &value);
        }
        platform::write_app_file_atomic(&home.join("config.json"), self.0.as_bytes(), true)
    }
}

fn recover(
    home: &Path,
    target: &Path,
    pending: &Path,
    conn: &HomeRead<'_>,
    config: &mut Config,
) -> Result<(), String> {
    let Some(bytes) = read(pending, 16384)? else {
        return Ok(());
    };
    let p: Pending = serde_json::from_slice(&bytes).map_err(|_| "invalid catalog transaction")?;
    if p.link_id != conn.link_id()
        || p.selected_clients.as_ref().is_some_and(|ids| {
            let ordered: Vec<_> = crate::route_intent::CLIENTS
                .iter()
                .filter(|id| ids.iter().any(|s| s == **id))
                .copied()
                .collect();
            ordered != *ids
        })
        || p.target != target
        || URL_SAFE_NO_PAD
            .decode(&p.fingerprint)
            .ok()
            .is_none_or(|v| v.len() != 32)
        || chrono::DateTime::parse_from_rfc3339(&p.synced_at).is_err()
    {
        return Err("catalog transaction belongs to a different client or is invalid".into());
    }
    let on_disk = fingerprint(target)?;
    if on_disk.as_ref() == Some(&p.fingerprint) {
        let fields: BTreeMap<String, &RawValue> =
            serde_json::from_str(config.client()?.get()).map_err(|_| "invalid client config")?;
        let matches = |key: &str, v: &str| {
            fields
                .get(key)
                .and_then(|s| serde_json::from_str::<String>(s.get()).ok())
                .as_deref()
                == Some(v)
        };
        if !(matches("catalogFingerprint", &p.fingerprint)
            && matches("catalogSyncedAt", &p.synced_at)
            && p.selected_clients.as_ref().is_none_or(|ids| {
                fields
                    .get("selectedClients")
                    .and_then(|v| serde_json::from_str::<Vec<String>>(v.get()).ok())
                    .as_ref()
                    == Some(ids)
            }))
        {
            if config.digest()? != p.client_before {
                return Err("client changed during catalog transaction".into());
            }
            config.publish(home, &p)?;
        }
    } else if on_disk != p.catalog_before {
        return Err("local catalog changed during transaction".into());
    }
    crate::journal::remove_optional_file(pending)
}

pub(crate) fn refresh(home: &Path) -> Result<Value, String> {
    let _apply = MutationLock::link_apply(home)?;
    let (mut result, settings) = refresh_bound(home, &HomeRead::open(home)?, false)?;
    if let Some(source) = settings {
        result["homeSettings"] = json!(source);
    }
    Ok(result)
}

/// Caller holds the Link apply lock.
pub(crate) fn refresh_bound(
    home: &Path,
    expected: &HomeRead,
    apply_codex: bool,
) -> Result<(Value, Option<crate::managed_settings::Source>), String> {
    refresh_policy(home, expected, apply_codex, None)
}

pub(crate) fn refresh_policy(
    home: &Path,
    expected: &HomeRead,
    apply_codex: bool,
    policy: Option<&crate::route_intent::Policy>,
) -> Result<(Value, Option<crate::managed_settings::Source>), String> {
    let codex = platform::resolve_codex_home();
    let target = codex.join("opencodex-catalog.json");
    let pending = home.join("link/native-catalog-pending.json");
    let verify_journal = || {
        if apply_codex {
            crate::managed_journal::verify_link_owner(&codex, home, expected.api_key_id())
        } else {
            crate::managed_journal::verify_owner(&codex, home)
        }
    };
    let (conn, owner, before, observed) = {
        let _life = MutationLock::lifecycle()?;
        let _config = MutationLock::config(home)?;
        expected.verify()?;
        let conn = HomeRead::open(home)?;
        let observed = runtime(home, conn.listen_port)?;
        let mut config = Config::open(home)?;
        verify_journal()?;
        recover(home, &target, &pending, &conn, &mut config)?;
        (conn, config.digest()?, fingerprint(&target)?, observed)
    };
    let fetched = conn.download_catalog()?;
    let selected = policy.map(|p| {
        p.view["clients"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["enabled"] == true)
            .map(|r| r["client"].as_str().unwrap())
            .collect::<Vec<_>>()
    });
    let settings = selected
        .as_ref()
        .map_or(conn.codex_selected, |ids| ids.contains(&"codex"))
        .then(|| conn.fetch_settings());
    let _life = MutationLock::lifecycle()?;
    let _config = MutationLock::config(home)?;
    conn.verify()?;
    let mut config = Config::open(home)?;
    if runtime(home, conn.listen_port)? != observed
        || config.digest()? != owner
        || fingerprint(&target)? != before
    {
        return Err("runtime, connection or catalog changed during download".into());
    }
    if let Some(policy) = policy {
        policy.verify_local(home, &conn)?;
    }
    verify_journal()?;
    let Some(bytes) = fetched else {
        let bytes = read(&target, MAX_BYTES)?.ok_or("Home unavailable and no local catalog")?;
        if serde_json::from_slice::<BTreeMap<String, serde::de::IgnoredAny>>(&bytes).is_err() {
            return Err("local fallback catalog is malformed".into());
        }
        if let Some(ids) = &selected {
            crate::route_intent::invalidate(home, conn.link_id(), None)?;
            let raw = config.client()?.get();
            let members: BTreeMap<String, &RawValue> =
                serde_json::from_str(raw).map_err(|_| "invalid client config")?;
            let old = members
                .get("selectedClients")
                .ok_or("missing selectedClients")?
                .get();
            if serde_json::from_str::<Vec<String>>(old).map_err(|_| "invalid client selection")?
                != *ids
            {
                let start = old.as_ptr() as usize - config.0.as_ptr() as usize;
                config.0.replace_range(
                    start..start + old.len(),
                    &serde_json::to_string(ids).unwrap(),
                );
                platform::write_app_file_atomic(
                    &home.join("config.json"),
                    config.0.as_bytes(),
                    true,
                )?;
            }
        }
        return Ok((
            json!({"stale":true,"changed":false}),
            settings
                .map(|s| s.resolve(home, conn.link_id()))
                .transpose()?,
        ));
    };
    let now = chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now());
    let p = Pending {
        link_id: conn.link_id().into(),
        target: target.clone(),
        client_before: owner,
        selected_clients: selected.map(|ids| ids.into_iter().map(str::to_owned).collect()),
        catalog_before: before,
        fingerprint: URL_SAFE_NO_PAD.encode(platform::sha256_bytes(&bytes)),
        synced_at: now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    };
    let changed = p.catalog_before.as_ref() != Some(&p.fingerprint);
    if policy.is_some() {
        crate::route_intent::invalidate(home, conn.link_id(), None)?;
    }
    platform::write_private_atomic(&pending, &serde_json::to_vec(&p).unwrap())?;
    if changed {
        platform::write_regular_atomic(&target, &bytes)?;
    }
    config.publish(home, &p)?;
    crate::journal::remove_optional_file(&pending)?;
    let result = json!({"stale":false,"changed":changed,"catalogFingerprint":p.fingerprint,"catalogSyncedAt":p.synced_at});
    Ok((
        result,
        settings
            .map(|s| s.resolve(home, conn.link_id()))
            .transpose()?,
    ))
}
