//! Apply an inherited policy to an already journaled Design B route.
use super::read_owned;
use crate::{
    catalog_sync, codex_settings::HomeCodexSettings, config_write_lock::ConfigWriteLock,
    managed_link::HomeRead, managed_settings::Source, mutation_lock::MutationLock, platform,
    toml_surgeon,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::Path;
use toml_edit::Document;

#[derive(Clone, Copy)]
pub(super) enum CatalogBinding<'a> {
    Existing(&'a Path),
    Prepared,
}

pub(super) fn check_route(
    config: &[u8],
    profile: &[u8],
    j: &Value,
    endpoint: &str,
    binding: CatalogBinding<'_>,
) -> Result<(Document<String>, Document<String>), String> {
    let parse = |bytes: &[u8]| -> Result<Document<String>, String> {
        Document::parse(
            std::str::from_utf8(bytes)
                .map_err(|_| "invalid Codex file encoding")?
                .trim_start_matches('\u{feff}')
                .to_owned(),
        )
        .map_err(|_| "invalid Codex TOML".into())
    };
    let main = parse(config)?;
    let fallback = parse(profile)?;
    for (key, ownership) in [
        ("openai_base_url", "injectedOpenaiBaseUrl"),
        (
            "experimental_realtime_ws_base_url",
            "injectedRealtimeWsBaseUrl",
        ),
    ] {
        if main.get(key).and_then(|v| v.as_str()) != Some(endpoint) || j[ownership] != endpoint {
            return Err("Codex routing differs from the connected listener or journal".into());
        }
    }
    if !crate::journal_fields::provider_at_endpoint(&main, j, endpoint)
        || main
            .get("model_provider")
            .is_some_and(|v| v.as_str() != Some("openai"))
        || fallback.get("openai_base_url").and_then(|v| v.as_str()) != Some(endpoint)
        || fallback.get("model_provider").is_some()
        || j["injectedProfileHash"] != platform::sha256_hex(profile)
    {
        return Err("Codex provider or fallback profile differs from the connected route".into());
    }
    let matches = match binding {
        CatalogBinding::Existing(target) => {
            let check = |bytes| {
                toml_surgeon::config_catalog_reference(std::str::from_utf8(bytes).unwrap(), target)
                    .map(|resolved| resolved == Some(toml_surgeon::CatalogPathMatch::Same))
            };
            check(config)? && check(profile)?
        }
        // The enrollment transaction will publish this exact file after preflight.
        CatalogBinding::Prepared => [&main, &fallback].iter().all(|doc| {
            doc.get("model_catalog_json").and_then(|v| v.as_str()) == Some("opencodex-catalog.json")
        }),
    };
    if !matches {
        return Err("Codex catalog points to a different file".into());
    }
    Ok((main, fallback))
}

pub(super) fn check_toml(
    config: &[u8],
    profile: &[u8],
    j: &Value,
    endpoint: &str,
    binding: CatalogBinding<'_>,
    settings: &HomeCodexSettings,
) -> Result<(), String> {
    let (main, fallback) = check_route(config, profile, j, endpoint, binding)?;
    let feature = |doc: &Document<String>, key: &str| {
        doc.get("features")
            .and_then(|v| v.get(key))
            .and_then(|v| v.as_bool())
    };
    if feature(&fallback, "fast_mode") != settings.fast_mode
        || settings
            .fast_mode
            .is_some_and(|f| feature(&main, "fast_mode") != Some(f))
        || matches!(
            settings.multi_agent_mode.as_deref(),
            Some("v1" | "v2-plaintext")
        ) && feature(&main, "multi_agent_v2") == Some(true)
        || !settings.web_search_sidecar_enabled
            && (main.get("web_search").and_then(|v| v.as_str()) != Some("disabled")
                || j["injectedRootWebSearch"] != "disabled")
        || settings.web_search_sidecar_enabled && !j["injectedRootWebSearch"].is_null()
    {
        return Err("Codex features require a settings update".into());
    }
    let written = &j["injectedSubagentDefaults"];
    if let Some(sub) = &settings.subagent_defaults {
        if written["default_subagent_model"] != sub.model
            || written["default_subagent_reasoning_effort"].as_str()
                != sub.reasoning_effort.as_deref()
            || !toml_surgeon::snapshot_defaults_match(config, written)
        {
            return Err("Codex subagent defaults require a settings update".into());
        }
    } else if !written.is_null() {
        return Err("Codex subagent defaults require removal".into());
    }
    Ok(())
}

pub(crate) fn enable_route(
    home: &Path,
    connection: &HomeRead<'_>,
    source: Source,
    guard: impl Fn() -> Result<(), String>,
) -> Result<(), String> {
    let codex = platform::resolve_codex_home();
    let journal_path = codex.join("opencodex-journal.json");
    let profile_path = codex.join("opencodex.config.toml");
    let catalog = codex.join("opencodex-catalog.json");
    let lock = ConfigWriteLock::acquire(&codex.join("config.toml"))?;
    let _lifecycle = MutationLock::lifecycle()?;
    let _config = MutationLock::config(home)?;
    guard()?;
    let receipt_path = home.join("link/home-codex-settings.json");
    if let Source::Home { document, .. } = &source
        && crate::managed_settings::record(home, connection.link_id())
            .is_some_and(|r| r.document.settings != document.settings)
    {
        crate::journal::remove_optional_file(&receipt_path)?;
    }
    let apply = || -> Result<(), String> {
        let settings = match &source {
            Source::Home { document, .. } | Source::Cached { document, .. } => {
                document.settings.clone()
            }
            Source::Local { .. } => crate::managed_settings::local_settings(home)?,
        };
        #[derive(Deserialize)]
        struct Config {
            client: Client,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Client {
            catalog_fingerprint: String,
        }
        let saved: Config = crate::managed_link::read_config(home)?;
        let check_catalog = || -> Result<(), String> {
            guard()?;
            if catalog_sync::fingerprint(&catalog)?.as_deref()
                != Some(saved.client.catalog_fingerprint.as_str())
            {
                return Err("Codex catalog differs from the connected Link".into());
            }
            Ok(())
        };
        check_catalog()?;
        super::initial::install(home, &codex, connection, &lock, &settings, &guard)?;
        let read = |p: &Path| {
            catalog_sync::read(p, 64 * 1024 * 1024)?
                .ok_or_else(|| "missing Codex route artifact".to_owned())
        };
        let endpoint = format!("http://127.0.0.1:{}/v1", connection.listen_port);
        let snapshot = || {
            let (journal, j) = read_owned(&codex, home)?.ok_or("missing Codex route journal")?;
            if j["owner"]["kind"] != "client" || j["owner"]["apiKeyId"] != connection.api_key_id() {
                return Err("Codex route journal belongs to another Link".to_owned());
            }
            let config = read(lock.destination())?;
            let profile = read(&profile_path)?;
            let current = j.get("nativeSettingsPending").is_none()
                && check_toml(
                    &config,
                    &profile,
                    &j,
                    &endpoint,
                    CatalogBinding::Existing(&catalog),
                    &settings,
                )
                .is_ok();
            Ok((current, journal, config, profile))
        };
        let (current, mut journal, mut config, mut profile) = snapshot()?;
        if !current {
            super::refresh::apply(home, &codex, connection, &lock, &settings, &guard)?;
            let current;
            (current, journal, config, profile) = snapshot()?;
            if !current {
                return Err("updated Codex settings could not be verified".into());
            }
        }
        let check = || {
            guard()?;
            lock.verify_path()?;
            if read(lock.destination())? != config
                || read(&profile_path)? != profile
                || read(&journal_path)? != journal
                || catalog_sync::fingerprint(&catalog)?.as_ref()
                    != Some(&saved.client.catalog_fingerprint)
            {
                return Err("Codex files or catalog differ from the verified Link state".into());
            }
            Ok(())
        };
        if let Source::Home {
            document,
            fetched_at,
        } = source
        {
            let timestamp = crate::managed_settings::record(home, connection.link_id())
                .filter(|r| r.document.settings == document.settings)
                .map(|r| r.applied_ms)
                .unwrap_or_else(|| platform::now_epoch_ms() as i64);
            let applied = chrono::DateTime::from_timestamp_millis(timestamp)
                .ok_or("invalid settings receipt time")?
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            let receipt = json!({"linkId":connection.link_id(),"document":document,"fetchedAt":fetched_at,"appliedAt":applied});
            platform::write_checked_app_file(
                &receipt_path,
                &serde_json::to_vec(&receipt).unwrap(),
                true,
                check,
            )?;
        } else {
            check()?;
        }
        Ok(())
    };
    let outcome = apply();
    if outcome.is_err() {
        guard()?;
        crate::journal::remove_optional_file(&receipt_path)?;
    }
    outcome
}
