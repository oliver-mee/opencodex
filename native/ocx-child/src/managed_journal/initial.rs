//! Capture standalone bytes before the first persistent Link injection.
use super::{
    enable::{CatalogBinding, check_toml},
    read_owned,
};
use crate::{
    catalog_sync, codex_settings::HomeCodexSettings, config_write_lock::ConfigWriteLock,
    managed_link::HomeRead, platform, toml_surgeon,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::json;
use std::path::Path;

pub(crate) struct InitialRoute {
    pub config: String,
    pub profile: String,
    pub journal: Vec<u8>,
    pub prior_config: Option<Vec<u8>>,
    pub prior_profile: Option<Vec<u8>>,
    prior_journal: Option<Vec<u8>>,
    pending: Vec<u8>,
}

/// Match the stock profile builder by carrying complete unmanaged root assignments
/// before the first generated table. Copy source bytes so comments, quoted keys,
/// multiline values and 64-bit integers survive.
fn carry_profile_keys(previous: &[u8], generated: String) -> Result<String, String> {
    let previous = std::str::from_utf8(previous)
        .map_err(|_| "invalid Codex profile encoding")?
        .trim_start_matches('\u{feff}');
    let profile = toml_edit::Document::parse(previous).map_err(|_| "invalid Codex profile TOML")?;
    let managed =
        toml_edit::Document::parse(&generated).map_err(|_| "invalid generated Codex profile")?;
    let mut assignments = Vec::new();
    for (key, item) in profile.iter() {
        if !item.is_value()
            || managed.contains_key(key)
            || matches!(
                key,
                "model_provider" | "openai_base_url" | "model_catalog_json"
            )
        {
            continue;
        }
        let key = profile
            .as_table()
            .key(key)
            .and_then(|k| k.span())
            .ok_or("invalid Codex profile key span")?;
        let value = item.span().ok_or("invalid Codex profile value span")?;
        let start = previous[..key.start].rfind('\n').map_or(0, |i| i + 1);
        let end = previous[value.end..]
            .find('\n')
            .map_or(previous.len(), |i| value.end + i);
        assignments.push(previous[start..end].trim_end_matches('\r'));
    }
    if assignments.is_empty() {
        return Ok(generated);
    }
    let mut lines: Vec<_> = generated.split('\n').collect();
    let at = lines
        .iter()
        .position(|line| line.trim_start().starts_with('['))
        .unwrap_or(lines.len());
    let carried = format!(
        "# Root keys OpenCodex does not manage, kept from the previous profile:\n{}\n",
        assignments.join("\n")
    );
    lines.insert(at, &carried);
    Ok(lines.join("\n"))
}

/// Render and validate the complete route without publishing any of its files.
pub(crate) fn prepare(
    home: &Path,
    codex: &Path,
    config_path: &Path,
    port: u16,
    api_key_id: &str,
    settings: &HomeCodexSettings,
) -> Result<Option<InitialRoute>, String> {
    let profile_path = codex.join("opencodex.config.toml");
    let catalog = codex.join("opencodex-catalog.json");
    let read = |p: &Path| catalog_sync::read(p, 64 * 1024 * 1024);
    let existing = read_owned(codex, home)?;
    let prior_config = read(config_path)?;
    let before = prior_config.as_deref().unwrap_or_default();
    let profile_before = read(&profile_path)?;
    let before_hash = platform::sha256_hex(before);
    let before_profile_hash = profile_before.as_deref().map(platform::sha256_hex);
    let original = if let Some((_, j)) = &existing {
        if j["owner"]["kind"] != "client" || j["owner"]["apiKeyId"] != api_key_id {
            return Err("Codex route journal belongs to a different owner".into());
        }
        if j.get("nativeSettingsPending").is_some() {
            return Ok(None);
        }
        if j["nativeInitialPending"] != true {
            // Stock journals and later user edits take the non-mutating verification path.
            if j["nativeConfigHash"] != before_hash
                || j["injectedProfileHash"].as_str() != before_profile_hash.as_deref()
            {
                return Ok(None);
            }
        } else {
            let original_hash = j["originalConfig"]
                .as_str()
                .and_then(|v| STANDARD.decode(v).ok())
                .map(|v| platform::sha256_hex(&v));
            if Some(before_hash.as_str()) != original_hash.as_deref()
                && j["nativePriorConfigHash"] != before_hash
                && j["nativeConfigHash"] != before_hash
                && j["injectedConfigHash"] != before_hash
            {
                return Err("Codex config changed during pending injection".into());
            }
            if before_profile_hash.as_deref() != j["nativePriorProfileHash"].as_str()
                && before_profile_hash.as_deref() != j["injectedProfileHash"].as_str()
            {
                return Err("Codex profile changed during pending injection".into());
            }
        }
        STANDARD
            .decode(
                j["originalConfig"]
                    .as_str()
                    .ok_or("invalid original config")?,
            )
            .map_err(|_| "invalid original config")?
    } else {
        before.to_vec()
    };
    let raw = std::str::from_utf8(&original).map_err(|_| "invalid Codex config encoding")?;
    let parsed = toml_edit::Document::parse(raw.trim_start_matches('\u{feff}'))
        .map_err(|_| "invalid Codex config")?;
    if [
        "openai_base_url",
        "experimental_realtime_ws_base_url",
        "model_provider",
        "model_catalog_json",
        "service_tier",
    ]
    .iter()
    .any(|k| parsed.get(k).is_some())
        || ["model_providers", "profiles"]
            .iter()
            .any(|k| parsed.get(k).and_then(|v| v.get("opencodex")).is_some())
    {
        return Err("initial Codex route requires reconciling existing routing settings".into());
    }
    let mut effective = settings.clone();
    // Stock reconciles v1 only if the global v2 override is active.
    effective.multi_agent_mode = None;
    if matches!(
        settings.multi_agent_mode.as_deref(),
        Some("v1" | "v2-plaintext")
    ) && parsed
        .get("features")
        .and_then(|t| t.get("multi_agent_v2"))
        .and_then(|v| v.as_bool())
        == Some(true)
    {
        effective.multi_agent_mode = Some("v1".into());
    }
    let (next, ledger) =
        toml_surgeon::apply_design_b_config(raw, port, &catalog, &effective, None)?;
    let host = format!("127.0.0.1:{}", port);
    let endpoint = format!("http://{host}/v1");
    let mut profile = format!(
        "# OpenCodex proxy fallback config (Design B)\n# Root override that points Codex's built-in openai provider at the proxy on {host}.\n# Merge these root keys into ~/.codex/config.toml manually if auto-injection was removed.\nopenai_base_url = \"{endpoint}\"\nmodel_catalog_json = \"opencodex-catalog.json\""
    );
    if let Some(fast) = settings.fast_mode {
        profile.push_str(&format!("\n\n[features]\nfast_mode = {fast}\n"));
    }
    if let Some(previous) = &profile_before {
        profile = carry_profile_keys(previous, profile)?;
    }
    let cfg_hash = platform::sha256_hex(next.as_bytes());
    let profile_hash = platform::sha256_hex(profile.as_bytes());
    if let Some((_, j)) = &existing
        && j["nativeInitialPending"] != true
        && before == next.as_bytes()
        && profile_before.as_deref() == Some(profile.as_bytes())
    {
        return Ok(None);
    }
    let sub = ledger.wrote_subagent_defaults.as_ref().map(|s| {
        let mut v = json!({"default_subagent_model":s.default_subagent_model});
        if let Some(e) = &s.default_subagent_reasoning_effort {
            v["default_subagent_reasoning_effort"] = json!(e);
        }
        v
    });
    let mut j = existing
        .as_ref()
        .map(|(_, j)| j.clone())
        .unwrap_or_else(|| {
            json!({
                "version":1,
                "pid":std::process::id(),
                "owner":{"kind":"client","apiKeyId":api_key_id},
                "timestamp":platform::format_iso8601_utc(platform::now_epoch_ms()),
                "originalConfig":STANDARD.encode(&original),
                "originalProfile":profile_before.as_deref().map(|p| STANDARD.encode(p)),
                "injectedConfigHash":cfg_hash
            })
        });
    j["opencodexHome"] = json!(
        home.canonicalize()
            .map_err(|_| "cannot resolve client home")?
    );
    j["injectedProfileHash"] = json!(profile_hash);
    j["injectedConfigFields"] =
        crate::journal_fields::initial_fields(&next, ledger.injected_web_search.is_some())?;
    j["injectedCatalogPath"] = json!(catalog);
    j["injectedCatalogBinding"] = json!("opencodex-catalog.json");
    for (field, key) in [
        ("injectedOpenaiBaseUrl", "openai_base_url"),
        (
            "injectedRealtimeWsBaseUrl",
            "experimental_realtime_ws_base_url",
        ),
    ] {
        let mut history = j["injectedRootHistory"][key]
            .as_array()
            .cloned()
            .unwrap_or_default();
        history.retain(|s| s.as_str().is_some_and(|s| s != endpoint));
        history.push(json!(endpoint));
        history.drain(..history.len().saturating_sub(8));
        j["injectedRootHistory"][key] = json!(history);
        j[field] = json!(endpoint);
    }
    j["injectedRootWebSearch"] = json!(ledger.injected_web_search);
    j["replacedRootWebSearch"] = json!(ledger.replaced_user_web_search_line);
    j["injectedSubagentDefaults"] = json!(sub);
    j["nativeConfigHash"] = json!(cfg_hash);
    j["nativeInitialPending"] = json!(true);
    j["nativePriorConfigHash"] = json!(before_hash);
    j["nativePriorProfileHash"] = json!(before_profile_hash);
    let binding = match std::fs::symlink_metadata(&catalog) {
        Ok(_) => CatalogBinding::Existing(&catalog),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => CatalogBinding::Prepared,
        Err(error) => return Err(error.to_string()),
    };
    check_toml(
        next.as_bytes(),
        profile.as_bytes(),
        &j,
        &endpoint,
        binding,
        settings,
    )?;
    let pending = serde_json::to_vec(&j).unwrap();
    if pending.len() > 1024 * 1024 {
        return Err("Codex standalone snapshot exceeds journal capacity".into());
    }
    for key in [
        "nativeInitialPending",
        "nativePriorConfigHash",
        "nativePriorProfileHash",
    ] {
        j.as_object_mut().unwrap().remove(key);
    }
    Ok(Some(InitialRoute {
        config: next,
        profile,
        journal: serde_json::to_vec(&j).unwrap(),
        prior_config,
        prior_profile: profile_before,
        prior_journal: existing.map(|(b, _)| b),
        pending,
    }))
}

pub(super) fn install(
    home: &Path,
    codex: &Path,
    connection: &HomeRead,
    lock: &ConfigWriteLock,
    settings: &HomeCodexSettings,
    guard: impl Fn() -> Result<(), String>,
) -> Result<(), String> {
    let Some(route) = prepare(
        home,
        codex,
        lock.destination(),
        connection.listen_port,
        connection.api_key_id(),
        settings,
    )?
    else {
        return Ok(());
    };
    let InitialRoute {
        config: next,
        profile,
        journal,
        prior_config,
        prior_profile: profile_before,
        prior_journal,
        pending,
    } = route;
    let read = |p: &Path| catalog_sync::read(p, 64 * 1024 * 1024);
    let record = codex.join("opencodex-journal.json");
    let profile_path = codex.join("opencodex.config.toml");
    let verify = |config: Option<&[u8]>, profile: Option<&[u8]>, journal: Option<&[u8]>| {
        guard()?;
        lock.verify_path()?;
        if read(lock.destination())?.as_deref() != config
            || read(&profile_path)?.as_deref() != profile
            || catalog_sync::read(&record, 1024 * 1024)?.as_deref() != journal
        {
            return Err("Codex files changed during initial injection".into());
        }
        Ok(())
    };
    platform::write_checked_app_file(&record, &pending, true, || {
        verify(
            prior_config.as_deref(),
            profile_before.as_deref(),
            prior_journal.as_deref(),
        )
    })?;
    let pending = pending.as_slice();
    if profile_before.as_deref() != Some(profile.as_bytes()) {
        platform::write_checked_app_file(&profile_path, profile.as_bytes(), false, || {
            verify(
                prior_config.as_deref(),
                profile_before.as_deref(),
                Some(pending),
            )
        })?;
    }
    if prior_config.as_deref() != Some(next.as_bytes()) {
        platform::write_checked_app_file(lock.destination(), next.as_bytes(), false, || {
            verify(
                prior_config.as_deref(),
                Some(profile.as_bytes()),
                Some(pending),
            )
        })?;
    }
    platform::write_checked_app_file(&record, &journal, true, || {
        verify(
            Some(next.as_bytes()),
            Some(profile.as_bytes()),
            Some(pending),
        )
    })?;
    Ok(())
}
