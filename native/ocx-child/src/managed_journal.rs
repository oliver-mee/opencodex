//! Ownership evidence shared by the persistent client's Codex writers.
mod enable;
mod history;
pub(super) mod initial;
mod refresh;
pub(super) use enable::enable_route;
use serde_json::Value;
use std::{
    fs,
    io::{ErrorKind, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

fn proven_absent(path: &Path) -> bool {
    if !fs::symlink_metadata(path).is_err_and(|e| e.kind() == ErrorKind::NotFound) {
        return false;
    }
    let Some(mut path) = path.parent() else {
        return false;
    };
    loop {
        match fs::symlink_metadata(path) {
            Ok(m) => return m.is_dir() || (m.is_symlink() && path.is_dir()),
            Err(e) if e.kind() == ErrorKind::NotFound => match path.parent() {
                Some(p) => path = p,
                None => return false,
            },
            _ => return false,
        }
    }
}

type Stamp = (u64, u64, u64, i64, i64, i64, i64);
fn observed(path: &Path) -> Result<Option<Stamp>, String> {
    match fs::symlink_metadata(path) {
        Ok(m) => Ok(Some(stamp(&m))),
        Err(e) if e.kind() == ErrorKind::NotFound && proven_absent(path) => Ok(None),
        Err(_) => Err("Codex journal file state is unknown".into()),
    }
}
fn stamp(m: &fs::Metadata) -> Stamp {
    (
        m.dev(),
        m.ino(),
        m.len(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    )
}

fn read_owned(codex: &Path, home: &Path) -> Result<Option<(Vec<u8>, Value)>, String> {
    const LIMIT: u64 = 1024 * 1024;
    let path = codex.join("opencodex-journal.json");
    let before = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound && proven_absent(&path) => return Ok(None),
        Err(_) => return Err("owner-unknown".into()),
    };
    if !before.is_file() || before.len() > LIMIT {
        return Err("owner-unknown".into());
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
        .map_err(|_| "owner-unknown")?;
    let opened = file.metadata().map_err(|_| "owner-unknown")?;
    if !opened.is_file() || stamp(&opened) != stamp(&before) {
        return Err("owner-unknown".into());
    }
    let mut bytes = Vec::with_capacity(opened.len() as usize + 1);
    file.take(opened.len() + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "owner-unknown")?;
    let after = fs::symlink_metadata(&path).map_err(|_| "owner-unknown")?;
    if stamp(&opened) != stamp(&after) || bytes.len() as u64 != opened.len() {
        return Err("owner-unknown".into());
    }
    let j: Value = serde_json::from_slice(&bytes).map_err(|_| "owner-unknown")?;
    if j["version"] != 1
        || !j["originalConfig"].is_string()
        || !j
            .get("originalProfile")
            .is_some_and(|v| v.is_null() || v.is_string())
    {
        return Err("owner-unknown".into());
    }
    check_binding(j.get("opencodexHome"), home)?;
    Ok(Some((bytes, j)))
}

fn check_binding(bound: Option<&Value>, home: &Path) -> Result<(), String> {
    let Some(bound) = bound else {
        return Ok(());
    };
    let bound = Path::new(
        bound
            .as_str()
            .filter(|p| !p.contains('\0'))
            .ok_or("owner-unknown")?,
    );
    if !bound.is_absolute() {
        return Err("owner-unknown".into());
    }
    match fs::canonicalize(bound) {
        Ok(physical) if physical.is_dir() => {
            let current = fs::canonicalize(home).map_err(|_| "owner-unknown")?;
            if !current.is_dir() {
                return Err("owner-unknown".into());
            }
            if physical == current {
                Ok(())
            } else {
                Err("foreign-owner".into())
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound && proven_absent(bound) => Ok(()),
        _ => Err("owner-unknown".into()),
    }
}

/// Return true for a stock process-owned snapshot that a selected Codex route can adopt.
pub(super) fn needs_handover(
    codex: &Path,
    home: &Path,
    key: &str,
    port: u16,
) -> Result<bool, String> {
    let Some((_, j)) = read_owned(codex, home)? else {
        return Ok(false);
    };
    if j["owner"]["kind"] == "client" && j["owner"]["apiKeyId"] == key {
        return Ok(false);
    }
    validate_process_route(codex, &j, port)?;
    Ok(true)
}

fn validate_process_route(codex: &Path, j: &Value, port: u16) -> Result<Vec<u8>, String> {
    let pid = match j.get("owner") {
        None => &j["pid"],
        Some(o) if o["kind"] == "process" => &o["pid"],
        _ => return Err("Codex route journal belongs to a different owner".into()),
    };
    if !pid
        .as_u64()
        .is_some_and(|n| (1..=i32::MAX as u64).contains(&n))
    {
        return Err("invalid process-owned Codex journal".into());
    }
    let config = crate::catalog_sync::read(&codex.join("config.toml"), 64 * 1024 * 1024)?
        .ok_or("missing routed Codex config")?;
    let endpoint = format!("http://127.0.0.1:{port}/v1");
    let doc = toml_edit::Document::parse(
        std::str::from_utf8(&config)
            .map_err(|_| "invalid Codex config")?
            .trim_start_matches('\u{feff}'),
    )
    .map_err(|_| "invalid Codex config")?;
    if j["injectedConfigHash"] != crate::platform::sha256_hex(&config)
        || doc.get("openai_base_url").and_then(|v| v.as_str()) != Some(&endpoint)
    {
        return Err("the journal does not identify the current connected Codex routing".into());
    }
    let profile =
        crate::catalog_sync::read(&codex.join("opencodex.config.toml"), 64 * 1024 * 1024)?;
    if profile
        .as_deref()
        .map(crate::platform::sha256_hex)
        .as_deref()
        != j["injectedProfileHash"].as_str()
    {
        return Err("Codex profile differs from the process journal".into());
    }
    Ok(config)
}

pub(super) fn verify_link_owner(codex: &Path, home: &Path, key: &str) -> Result<(), String> {
    if let Some((_, j)) = read_owned(codex, home)?
        && (j["owner"]["kind"] != "client" || j["owner"]["apiKeyId"] != key)
    {
        return Err("Codex route journal belongs to a different owner".into());
    }
    Ok(())
}

pub(super) fn verify_owner(codex: &Path, home: &Path) -> Result<(), String> {
    read_owned(codex, home).map(|_| ())
}

// A process-owned routing journal may survive a transition from a local proxy to a
// connected child. Hand its restoration snapshot to the authenticated connection.
pub(super) fn handover(home: &Path) -> Result<&'static str, String> {
    use crate::{managed_link::HomeRead, mutation_lock::MutationLock};
    let _apply = MutationLock::link_apply(home)?;
    let conn = HomeRead::open(home)?;
    if !conn.codex_selected {
        return Err("Codex is not selected for this client".into());
    }
    handover_under_apply(home, &conn, || conn.verify_codex_selected())
}

/// Caller holds the outer Link apply lock throughout policy validation and publication.
pub(super) fn handover_under_apply(
    home: &Path,
    conn: &crate::managed_link::HomeRead,
    policy_guard: impl Fn() -> Result<(), String>,
) -> Result<&'static str, String> {
    use crate::{
        catalog_sync, config_write_lock::ConfigWriteLock, mutation_lock::MutationLock, platform,
    };
    let observed_runtime = catalog_sync::runtime(home, conn.listen_port)?;
    let codex = platform::resolve_codex_home();
    if proven_absent(&codex) {
        return Ok("missing");
    }
    let config_path = codex.join("config.toml");
    let lock = ConfigWriteLock::acquire(&config_path)?;
    let _life = MutationLock::lifecycle()?;
    let _config = MutationLock::config(home)?;
    let guard = || -> Result<(), String> {
        lock.verify()?;
        conn.verify()?;
        policy_guard()?;
        if catalog_sync::runtime(home, conn.listen_port)? != observed_runtime {
            return Err("client runtime changed during journal handover".into());
        }
        Ok(())
    };
    guard()?;
    let journal_path = codex.join("opencodex-journal.json");
    let profile_path = codex.join("opencodex.config.toml");
    let before = (observed(&journal_path)?, observed(&profile_path)?);
    let Some((bytes, j)) = read_owned(&codex, home)? else {
        return Ok("missing");
    };
    if j["owner"]["kind"] == "client" {
        return Ok(if j["owner"]["apiKeyId"] == conn.api_key_id() {
            "owned"
        } else {
            "foreign"
        });
    }
    let config = validate_process_route(&codex, &j, conn.listen_port)?;
    let owner = serde_json::json!({"kind":"client","apiKeyId":conn.api_key_id()});
    // Preserve original snapshots, unknown fields and JSON numbers byte for byte.
    let fields: std::collections::BTreeMap<&str, &serde_json::value::RawValue> =
        serde_json::from_slice(&bytes).map_err(|_| "invalid Codex journal")?;
    let mut next =
        String::from_utf8(bytes.clone()).map_err(|_| "invalid Codex journal encoding")?;
    if let Some(raw) = fields.get("owner") {
        let offset = raw.get().as_ptr() as usize - bytes.as_ptr() as usize;
        next.replace_range(offset..offset + raw.get().len(), &owner.to_string());
    } else {
        let pos = next.trim_end().len() - 1;
        next.insert_str(pos, &format!(",\"owner\":{owner}"));
    }
    if next.len() > 1024 * 1024 {
        return Err("adopted Codex journal exceeds size limit".into());
    }
    platform::write_checked_app_file(
        &codex.join("opencodex-journal.json"),
        next.as_bytes(),
        true,
        || {
            guard()?;
            if (observed(&journal_path)?, observed(&profile_path)?) != before
                || read_owned(&codex, home)?.is_none_or(|(before, _)| before != bytes)
                || catalog_sync::read(&config_path, 64 * 1024 * 1024)?.as_ref() != Some(&config)
            {
                return Err("Codex journal or config changed during handover".into());
            }
            Ok(())
        },
    )?;
    Ok("adopted")
}

pub(super) enum RestoreMode<'a> {
    Plain,
    PreserveEdits,
    Disconnect(&'a str),
    RouteOff(&'a str),
}

fn disconnect_snapshot(
    home: &Path,
    config: Option<&[u8]>,
    profile: Option<&[u8]>,
    journal: &[u8],
) -> Result<std::path::PathBuf, String> {
    use std::os::unix::fs::DirBuilderExt;
    #[derive(serde::Serialize)]
    struct Snapshot<'a> {
        version: u8,
        config: Option<&'a str>,
        profile: Option<&'a str>,
        journal: &'a serde_json::value::RawValue,
    }
    let snapshot = Snapshot {
        version: 1,
        config: config
            .map(std::str::from_utf8)
            .transpose()
            .map_err(|_| "invalid Codex configuration encoding")?,
        profile: profile
            .map(std::str::from_utf8)
            .transpose()
            .map_err(|_| "invalid Codex profile encoding")?,
        journal: serde_json::from_slice(journal).map_err(|_| "invalid Codex journal")?,
    };
    let dir = home.join(format!(
        ".ocx-disconnect-recovery-{}",
        crate::platform::random_hex(12)?
    ));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|_| "could not create disconnect recovery directory")?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.join("snapshot.json"))
        .map_err(|_| "could not create disconnect recovery snapshot")?;
    serde_json::to_writer(&mut file, &snapshot)
        .map_err(|_| "could not write disconnect recovery snapshot")?;
    file.sync_all()
        .map_err(|_| "could not persist disconnect recovery snapshot")?;
    crate::platform::sync_parent_directory(&dir)?;
    crate::platform::sync_parent_directory(home)?;
    Ok(dir)
}

// Replay a verified pair of stock snapshots. An interrupted replay can resume:
// an artifact already equal to its original needs no further write.
pub(super) fn restore(home: &Path, mode: RestoreMode) -> Result<Value, String> {
    restore_guarded(home, mode, None, || Ok(()))
}

struct Routing {
    injected: bool,
    sqlite_home: Result<Option<String>, &'static str>,
    external: bool,
}

fn routing(config: &Path) -> Result<Routing, String> {
    use crate::toml_surgeon::*;
    let bytes = crate::catalog_sync::read(config, 64 * 1024 * 1024)?.unwrap_or_default();
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| "invalid Codex config")?
        .trim_start_matches('\u{feff}');
    let doc = toml_edit::Document::parse(text).map_err(|_| "invalid Codex config")?;
    let lines: Vec<_> = text.lines().collect();
    let (structural, _) = mark_structural_lines(&lines);
    let marker = (1..root_end_index(&lines, &structural)).any(|i| {
        structural[i]
            && structural[i - 1]
            && is_ocx_routing_marker_line(lines[i - 1])
            && parse_single_line_string_assignment(lines[i], "openai_base_url")
                .is_ok_and(|value| value.is_some())
    });
    let provider = doc.get("model_provider").and_then(|v| v.as_str()) == Some("opencodex")
        && doc
            .get("model_providers")
            .and_then(|v| v.get("opencodex"))
            .and_then(|v| v.get("base_url"))
            .and_then(|v| v.as_str())
            .is_some();
    Ok(Routing {
        injected: marker || provider,
        sqlite_home: doc
            .get("sqlite_home")
            .map(|v| {
                v.as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .ok_or("invalid Codex sqlite_home")
            })
            .transpose(),
        external: external_codex_model_provider(text).is_some(),
    })
}

fn missing_disconnect_journal(config: &Path) -> Result<(), String> {
    if routing(config)?.injected {
        return Err("disconnect refused: Codex routing is injected but no journal records the original state".into());
    }
    Ok(())
}

pub(super) fn disable_route(
    home: &Path,
    key: &str,
    guard: impl Fn() -> Result<(), String>,
) -> Result<(), String> {
    let result = restore_guarded(home, RestoreMode::RouteOff(key), Some((key, false)), guard)?;
    if result["complete"] == true {
        return Ok(());
    }
    Err(format!("Codex route restore incomplete: {result}"))
}

pub(super) fn restore_guarded(
    home: &Path,
    mode: RestoreMode,
    connection: Option<(&str, bool)>,
    guard: impl Fn() -> Result<(), String>,
) -> Result<Value, String> {
    use crate::{catalog_sync::read, config_write_lock::ConfigWriteLock, platform};
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde_json::json;
    let codex = platform::resolve_codex_home();
    let mut empty = json!({"configRestored":false,"profileRestored":false,"configRewritten":false,"profileRewritten":false,
        "configChanged":false,"profileChanged":false,"complete":false,"unverified":false});
    if proven_absent(&codex) {
        if connection.is_some() {
            empty["complete"] = true.into()
        }
        return Ok(empty);
    }
    let config = codex.join("config.toml");
    let profile = codex.join("opencodex.config.toml");
    let journal = codex.join("opencodex-journal.json");
    let lock = match ConfigWriteLock::acquire(&config) {
        Ok(held) => held,
        Err(error) if error == crate::config_write_lock::BUSY => {
            empty["lockBusy"] = true.into();
            return Ok(empty);
        }
        Err(error) => return Err(error),
    };
    let route_locks = if matches!(mode, RestoreMode::RouteOff(_)) {
        use crate::mutation_lock::MutationLock;
        let lifecycle = MutationLock::lifecycle()?;
        let config_lock = MutationLock::config(home)?;
        guard()?;
        let route = routing(lock.destination())?;
        if (!route.injected || route.external)
            && !read_owned(&codex, home)?.is_some_and(|(_, j)| {
                j["nativeInitialPending"] == true || j.get("nativeSettingsPending").is_some()
            })
        {
            empty["complete"] = true.into();
            return Ok(empty);
        }
        let history = history::History::resolve(home, &codex, route.sqlite_home?.as_deref())?;
        let retain = history.needs_provider()?;
        Some((lifecycle, config_lock, history, retain))
    } else {
        None
    };
    let mut journal_stamp = observed(&journal)?;
    let (mut bytes, mut j) = match read_owned(&codex, home) {
        Ok(Some(record)) => record,
        Ok(None) => {
            if connection.is_some() {
                guard()?;
                missing_disconnect_journal(lock.destination())?;
                empty["complete"] = true.into();
            }
            return Ok(empty);
        }
        Err(reason) if matches!(reason.as_str(), "owner-unknown" | "foreign-owner") => {
            empty["unverified"] = true.into();
            empty["ownershipRefusal"] = reason.into();
            return Ok(empty);
        }
        Err(reason) => return Err(reason),
    };
    if let RestoreMode::RouteOff(key) = mode
        && (j["owner"]["kind"] != "client" || j["owner"]["apiKeyId"] != key)
    {
        return Err("Codex route journal belongs to a different owner".into());
    }
    if let Some((key, selected)) = connection {
        guard()?;
        let valid_pid = |v: &Value| v.as_u64().is_some_and(|n| (1..(1u64 << 53)).contains(&n));
        match j.get("owner") {
            Some(o) if o["kind"]=="client" && o["apiKeyId"]==key => (),
            Some(o) if o["kind"]=="process" && valid_pid(&o["pid"]) => {
                if !selected {empty["complete"]=true.into(); return Ok(empty);}
            }
            None if valid_pid(&j["pid"]) => {
                if !selected {empty["complete"]=true.into(); return Ok(empty);}
            }
            _ => return Err("disconnect refused: Codex journal ownership is unknown or conflicts with the connected key".into())
        }
    }
    let recovery = matches!(mode, RestoreMode::Disconnect(_));
    if let RestoreMode::Disconnect(key) = mode
        && (key.is_empty() || j["owner"]["kind"] != "client" || j["owner"]["apiKeyId"] != key)
    {
        return Err(
            "disconnect recovery refused: Codex journal must belong to the connected client key"
                .into(),
        );
    }
    if j.get("nativeSettingsPending").is_some() {
        let (key, _) =
            connection.ok_or("pending Codex settings update requires its connected Link")?;
        refresh::recover(&codex, home, key, &lock, &guard)?;
        journal_stamp = observed(&journal)?;
        (bytes, j) = read_owned(&codex, home)?
            .ok_or("Codex journal disappeared during settings recovery")?;
    }
    let snapshot = |key: &str| -> Result<Option<Vec<u8>>, String> {
        j[key]
            .as_str()
            .map(|b| {
                STANDARD
                    .decode(b)
                    .map_err(|_| "invalid Codex journal snapshot".to_owned())
            })
            .transpose()
    };
    let original = snapshot("originalConfig")?.ok_or("missing Codex configuration snapshot")?;
    let original_profile = snapshot("originalProfile")?;
    // Config aliases are written at their resolved destination, preserving the alias.
    let target = lock.destination();
    let current = read(target, 64 * 1024 * 1024)?;
    let profile_meta = fs::symlink_metadata(&profile);
    let profile_link = profile_meta.is_ok_and(|m| m.is_symlink());
    let current_profile = if profile_link {
        let linked = fs::canonicalize(&profile).map_err(|_| "unresolved Codex profile link")?;
        read(&linked, 64 * 1024 * 1024)?
    } else {
        read(&profile, 64 * 1024 * 1024)?
    };
    let config_original = current.as_ref() == Some(&original);
    let profile_original = current_profile == original_profile;
    let config_hash = j["injectedConfigHash"].as_str().filter(|s| !s.is_empty());
    let profile_hash = j.get("injectedProfileHash");
    // Native-generated settings revisions always derive from the same standalone
    // bytes. Stock's first-injection hash remains intact for both implementations.
    let native_exact = current.as_ref().is_some_and(|bytes| {
        let hash = platform::sha256_hex(bytes);
        j["nativeConfigHash"] == hash
            || (j["nativeInitialPending"] == true && j["nativePriorConfigHash"] == hash)
    });
    let config_matches = config_original
        || native_exact
        || (config_hash.is_some_and(|h| {
            current
                .as_ref()
                .is_some_and(|b| platform::sha256_hex(b) == h)
        }) && current.as_deref().is_some_and(|b| {
            crate::toml_surgeon::snapshot_defaults_match(b, &j["injectedSubagentDefaults"])
        }));
    let profile_matches = profile_original
        || (j["nativeInitialPending"] == true
            && current_profile
                .as_ref()
                .is_some_and(|b| j["nativePriorProfileHash"] == platform::sha256_hex(b)))
        || profile_hash.is_some_and(|h| match &current_profile {
            Some(b) => h.as_str().is_some_and(|s| platform::sha256_hex(b) == s),
            None => h.is_null(),
        });
    let unverified = (!config_original && config_hash.is_none())
        || (!profile_original && profile_hash.is_none());
    let mut result = json!({"configRestored":config_original,"profileRestored":profile_original,"configRewritten":false,"profileRewritten":false,
        "configChanged":!config_matches,"profileChanged":!profile_matches,"complete":false,"unverified":unverified});
    if (!recovery && unverified)
        || ((recovery || matches!(mode, RestoreMode::RouteOff(_))) && !profile_matches)
    {
        return Ok(result);
    }
    let mut desired = original;
    let field_restore = recovery
        || (matches!(mode, RestoreMode::PreserveEdits | RestoreMode::RouteOff(_))
            && !config_matches);
    if field_restore {
        let Some(merged) = current.as_deref().and_then(|b| {
            crate::journal_fields::restore(&config, b, &desired, &j, &bytes, recovery)
        }) else {
            result["configRestored"] = false.into();
            result["configChanged"] = true.into();
            result["unverified"] = false.into();
            return Ok(result);
        };
        if !config_original {
            desired = merged;
        }
    }
    if route_locks
        .as_ref()
        .is_some_and(|(_, _, _, retain)| *retain)
    {
        desired = crate::journal_fields::retain_history_provider(
            &config,
            current.as_deref().ok_or("missing routed Codex config")?,
            &desired,
        )?;
    }
    if profile_link && profile_matches && (!profile_original || original_profile.is_none()) {
        result["profileRestored"] = false.into();
        result["profileRestoreFailed"] = true.into();
        return Ok(result);
    }
    let verify_owner = || -> Result<(), String> {
        guard()?;
        if observed(&journal)? != journal_stamp
            || read_owned(&codex, home)?.is_none_or(|(b, _)| b != bytes)
        {
            return Err("Codex journal changed during restore".into());
        }
        Ok(())
    };
    let verify_journal = || -> Result<(), String> {
        verify_owner()?;
        if let Some((_, _, history, retain)) = &route_locks {
            history.verify(*retain)?;
        }
        Ok(())
    };
    result["unverified"] = false.into();
    if recovery {
        lock.verify()?;
        verify_journal()?;
        result["recoveryBackupDir"] = json!(disconnect_snapshot(
            &codex,
            current.as_deref(),
            current_profile.as_deref(),
            &bytes
        )?);
    }
    let profile_before = observed(&profile)?;
    let profile_guard = || -> Result<(), String> {
        lock.verify()?;
        verify_journal()?;
        if observed(&profile)? != profile_before
            || read(&profile, 64 * 1024 * 1024)? != current_profile
        {
            return Err("Codex profile changed during restore".into());
        }
        Ok(())
    };
    if profile_matches && !profile_original {
        if let Some(b) = &original_profile {
            platform::write_checked_app_file(&profile, b, false, profile_guard)?;
        } else {
            profile_guard()?;
            crate::journal::remove_optional_file(&profile)?;
        }
        result["profileRestored"] = true.into();
        result["profileRewritten"] = true.into();
    }
    if (config_matches || field_restore) && current.as_ref() != Some(&desired) {
        platform::write_checked_app_file(target, &desired, false, || {
            lock.verify()?;
            verify_journal()?;
            if read(target, 64 * 1024 * 1024)? != current {
                return Err("Codex configuration changed during restore".into());
            }
            Ok(())
        })?;
        result["configRestored"] = true.into();
        result["configRewritten"] = true.into();
    }
    if field_restore {
        result["configRestored"] = true.into();
    }
    if result["configRestored"] == true && result["profileRestored"] == true {
        lock.verify_path()?;
        verify_owner()?;
        if let Some((_, _, history, retain)) = &route_locks
            && let Err(reason) = history.verify(*retain)
        {
            // Codex may tag a new thread while the snapshot is being replayed.
            // Put the witnessed route back; the unchanged journal allows a retry.
            if result["configRewritten"] == true
                && let Some(previous) = &current
            {
                platform::write_checked_app_file(target, previous, false, || {
                    lock.verify_path()?;
                    verify_owner()?;
                    if read(target, 64 * 1024 * 1024)?.as_ref() != Some(&desired) {
                        return Err("Codex config changed before route recovery".into());
                    }
                    Ok(())
                })?;
            }
            return Err(reason);
        }
        if read(target, 64 * 1024 * 1024)?.as_ref() != Some(&desired) {
            return Err("Codex configuration changed after restore".into());
        }
        let profile_target = if profile_link {
            fs::canonicalize(&profile).map_err(|_| "Codex profile link changed")?
        } else {
            profile
        };
        if read(&profile_target, 64 * 1024 * 1024)? != original_profile {
            return Err("Codex profile changed after restore".into());
        }
        crate::journal::remove_optional_file(&journal)?;
        result["complete"] = true.into();
    }
    Ok(result)
}
