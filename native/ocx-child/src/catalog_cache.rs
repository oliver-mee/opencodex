//! Materialize the Codex model picker cache from its active catalog.
use crate::{
    catalog_sync::{self, read},
    integration_json::Document,
    managed_journal::verify_owner,
    managed_link,
    mutation_lock::MutationLock,
    platform,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json, value::RawValue};
use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
};

fn catalog_path(codex: &Path) -> Result<PathBuf, String> {
    let default = codex.join("opencodex-catalog.json");
    let Some(bytes) = read(&codex.join("config.toml"), 16 * 1024 * 1024)? else {
        return Ok(default);
    };
    let text = std::str::from_utf8(&bytes).map_err(|_| "invalid Codex config encoding")?;
    let config = toml_edit::Document::parse(text.trim_start_matches('\u{feff}'))
        .map_err(|_| "invalid Codex config")?;
    let Some(binding) = config
        .get("model_catalog_json")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    else {
        return Ok(default);
    };
    if binding == "~" {
        return Ok(platform::resolve_user_home());
    }
    Ok(match binding.strip_prefix("~/") {
        Some(s) => platform::resolve_user_home().join(s),
        None => codex.join(binding),
    })
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Accounts {
    providers: Option<Providers>,
    runtime_role: Option<String>,
    client_integrations: Option<Value>,
    unauthenticated_loopback_listener: Option<Value>,
    codex_account_picker_enabled: Option<bool>,
    codex_account_namespaces: Option<Box<RawValue>>,
}
#[derive(Deserialize)]
struct Providers {
    openai: Option<ForwardProvider>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ForwardProvider {
    disabled: Option<bool>,
    adapter: Option<String>,
    auth_mode: Option<String>,
    base_url: Option<String>,
    models: Option<Vec<String>>,
}

fn eligible_model(slug: &str) -> bool {
    let Some(id) = slug.strip_prefix("gpt-") else {
        return false;
    };
    !id.is_empty()
        && slug != "gpt-reserve"
        && id.as_bytes()[0].is_ascii_alphanumeric()
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
}

fn registered_models(home: &Path, cfg: &Accounts) -> HashSet<String> {
    let mut slugs = HashSet::new();
    if let Some(p) = cfg.providers.as_ref().and_then(|p| p.openai.as_ref())
        && p.disabled != Some(true)
        && p.adapter.as_deref() == Some("openai-responses")
        && p.auth_mode.as_deref().unwrap_or("forward") == "forward"
        && p.base_url
            .as_deref()
            .and_then(|s| url::Url::parse(s.trim()).ok())
            .is_some_and(|u| {
                u.as_str().trim_end_matches('/') == "https://chatgpt.com/backend-api/codex"
            })
    {
        slugs.extend(
            p.models
                .iter()
                .flatten()
                .map(|s| s.trim())
                .filter(|s| eligible_model(s))
                .map(str::to_owned),
        );
    }
    let Some(bytes) = read(
        &home.join("discovered-native-models.json"),
        32 * (256 * 1024 + 1024),
    )
    .ok()
    .flatten() else {
        return slugs;
    };
    let Ok(doc) = serde_json::from_slice::<Value>(&bytes) else {
        return slugs;
    };
    let Some(records) = doc["models"]
        .as_array()
        .filter(|a| a.len() <= 32 && doc["version"] == 1)
    else {
        return slugs;
    };
    let now = platform::now_epoch_ms();
    for record in records {
        let row = &record["row"];
        let Some(slug) = row["slug"].as_str() else {
            continue;
        };
        let Some(first) = record["firstSeenAt"].as_u64() else {
            continue;
        };
        let Some(last) = record["lastSeenAt"].as_u64() else {
            continue;
        };
        if !eligible_model(slug)
            || slug.len() > 128
            || record["slug"] != slug
            || last < first
            || last > now
            || now - last > 14 * 86400000
            || !record["clientVersion"]
                .as_str()
                .is_some_and(|s| s.encode_utf16().count() <= 64)
            || !row["display_name"]
                .as_str()
                .is_some_and(|s| !s.trim().is_empty())
            || row["visibility"] == "hide"
            || row["supported_in_api"] != true
            || !row["supported_reasoning_levels"]
                .as_array()
                .is_some_and(|ls| {
                    ls.len() <= 16
                        && ls.iter().all(|v| {
                            v["effort"]
                                .as_str()
                                .is_some_and(|s| !s.is_empty() && s.encode_utf16().count() <= 32)
                                && v["description"].is_string()
                        })
                })
            || ["context_window", "max_context_window"].iter().any(|&k| {
                !row[k].is_null()
                    && !row[k]
                        .as_u64()
                        .is_some_and(|n| (1..(1u64 << 53)).contains(&n))
            })
            || serde_json::to_vec(row).unwrap().len() > 256 * 1024
        {
            continue;
        }
        slugs.insert(slug.to_owned());
    }
    slugs
}

fn selectors(cfg: Accounts) -> Result<Vec<String>, String> {
    let Some(map) = cfg
        .codex_account_namespaces
        .filter(|_| cfg.codex_account_picker_enabled != Some(false))
    else {
        return Ok(Vec::new());
    };
    let Document::Object(entries) = Document::parse(map.get().as_bytes())? else {
        return Err("invalid Codex account namespaces".into());
    };
    Ok(entries.into_iter().filter_map(|(key,v)|matches!(v,Document::Scalar(Value::String(ref s)) if matches!(s.as_str(),"@main"|"__main__")).then_some(key)).collect())
}

// Built-in and retired models are already known to the local catalog writer.
// Only otherwise unlisted, account-bound native observations survive a refresh.
fn account_observation(v: &Value, slug: &str) -> bool {
    if slug.contains('/')
        || !["gpt-", "o1-", "o3-", "o4-"]
            .iter()
            .any(|p| slug.starts_with(p))
        || matches!(
            slug,
            "gpt-5.4"
                | "gpt-5.4-mini"
                | "gpt-5.3-codex-spark"
                | "gpt-5.5"
                | "gpt-5.6-sol"
                | "gpt-5.6-terra"
                | "gpt-5.6-luna"
                | "gpt-daybreak-blue-latest"
                | "gpt-6-astra"
                | "gpt-6-sol"
                | "gpt-6-luna"
                | "gpt-6.1-sol"
                | "gpt-6.1-terra"
                | "gpt-6.2-sol"
                | "gpt-6.2-astra"
                | "gpt-6-astra-minor"
        )
    {
        return false;
    }
    let reserve = slug == "gpt-reserve";
    (v["supported_in_api"] == true || (reserve && v["supported_in_api"] == false))
        && (!reserve
            || v.get("opencodex_reserve_metadata_source")
                .is_none_or(|val| val == slug))
        && (v["visibility"] == "list"
            || v["opencodex_account_observed_native"] == true
            || (reserve && v["visibility"] == "hide"))
        && v["base_instructions"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
        && v.get("comp_hash")
            .is_some_and(|v| v.is_null() || v.is_string())
        && matches!(
            v["shell_type"].as_str(),
            Some("unified_exec" | "shell_command")
        )
        && v["model_messages"].is_object()
        && v["supported_reasoning_levels"]
            .as_array()
            .is_some_and(|a| !a.is_empty() && a.iter().all(|level| level["effort"].is_string()))
}
#[derive(Deserialize)]
struct Rows<'a> {
    #[serde(borrow)]
    models: Vec<&'a RawValue>,
}

fn render(
    catalog: &[u8],
    cache: Option<&[u8]>,
    selectors: &[String],
    mut slugs: HashSet<String>,
) -> Result<Vec<u8>, String> {
    let rows = serde_json::from_slice::<Rows>(catalog)
        .map(|v| v.models)
        .or_else(|_| serde_json::from_slice::<Vec<&RawValue>>(catalog))
        .map_err(|_| "invalid active model catalog")?;
    #[derive(Deserialize)]
    struct Slug {
        slug: Option<String>,
    }
    for raw in &rows {
        if let Ok(Slug { slug: Some(s) }) = serde_json::from_str(raw.get()) {
            slugs.insert(s);
        }
    }
    let mut retained = Vec::new();
    if let Some(bytes) = cache
        && let Ok(old) = serde_json::from_slice::<Rows>(bytes)
    {
        for raw in old.models {
            let v: Value =
                serde_json::from_str(raw.get()).map_err(|_| "invalid model cache entry")?;
            let Some(slug) = v["slug"].as_str() else {
                continue;
            };
            if slugs.contains(slug) || !account_observation(&v, slug) {
                continue;
            }
            slugs.insert(slug.to_string());
            let Document::Object(mut fields) = Document::parse(raw.get().as_bytes())? else {
                continue;
            };
            for (key, value) in [
                ("visibility", Document::Scalar("hide".into())),
                (
                    "opencodex_account_observed_native",
                    Document::Scalar(true.into()),
                ),
                (
                    "opencodex_account_observed_selectors",
                    Document::Array(
                        selectors
                            .iter()
                            .map(|s| Document::Scalar(s.clone().into()))
                            .collect(),
                    ),
                ),
            ] {
                if let Some((_, v)) = fields.iter_mut().find(|(k, _)| k == key) {
                    *v = value;
                } else {
                    fields.push((key.into(), value));
                }
            }
            retained.push(Document::Object(fields));
        }
    }
    struct Models<'a> {
        catalog: Vec<&'a RawValue>,
        retained: Vec<Document>,
    }
    impl Serialize for Models<'_> {
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            use serde::ser::{Error, SerializeSeq};
            let mut seq = s.serialize_seq(Some(self.catalog.len() + self.retained.len()))?;
            for raw in &self.catalog {
                let row = Document::parse(raw.get().as_bytes()).map_err(S::Error::custom)?;
                seq.serialize_element(&row)?;
            }
            for row in &self.retained {
                seq.serialize_element(row)?;
            }
            seq.end()
        }
    }
    #[derive(Serialize)]
    struct Cache<'a> {
        fetched_at: &'a str,
        client_version: &'a str,
        models: Models<'a>,
    }
    let mut bytes = serde_json::to_vec_pretty(&Cache {
        fetched_at: "2000-01-01T00:00:00Z",
        client_version: "0.0.0",
        models: Models {
            catalog: rows,
            retained,
        },
    })
    .map_err(|_| "model cache serialization failed")?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn refresh(home: &Path, codex: &Path, cfg: Accounts) -> Result<&'static str, String> {
    let _cache = MutationLock::catalog(codex)?;
    refresh_locked(home, codex, cfg)
}

pub(crate) fn refresh_connected(
    home: &Path,
    guard: impl Fn() -> Result<(), String>,
) -> Result<(), String> {
    let codex = platform::resolve_codex_home();
    let codex = fs::canonicalize(&codex).unwrap_or(codex);
    let _life = MutationLock::lifecycle()?;
    let _cache = MutationLock::catalog(&codex)?;
    let _config = MutationLock::config(home)?;
    guard()?;
    refresh_locked(home, &codex, managed_link::read_config(home)?)?;
    guard()
}

fn refresh_locked(home: &Path, codex: &Path, cfg: Accounts) -> Result<&'static str, String> {
    verify_owner(codex, home)?;
    let path = catalog_path(codex)?;
    let Some(source) = read(&path, catalog_sync::MAX_BYTES)? else {
        return Ok("missing_catalog");
    };
    let target = codex.join("models_cache.json");
    let old = read(&target, catalog_sync::MAX_BYTES)?;
    let known = registered_models(home, &cfg);
    let new = render(&source, old.as_deref(), &selectors(cfg)?, known)?;
    drop(source);
    if old.as_deref() == Some(&new) {
        return Ok("unchanged");
    }
    let previous = old.map(|bytes| URL_SAFE_NO_PAD.encode(platform::sha256_bytes(&bytes)));
    verify_owner(codex, home)?;
    if catalog_sync::fingerprint(&target)? != previous {
        return Err("Codex model cache changed during refresh".into());
    }
    platform::write_regular_atomic(&target, &new)?;
    Ok("written")
}

pub(crate) fn command(home: &Path, json_output: bool) -> u8 {
    let target = platform::resolve_codex_home();
    let codex = fs::canonicalize(&target).unwrap_or(target);
    let cfg: Accounts = managed_link::read_config(home).unwrap_or_default();
    let disabled = cfg
        .client_integrations
        .as_ref()
        .is_some_and(|v| v["codex"] == false)
        || (cfg.runtime_role.as_deref() == Some("hub")
            && !cfg
                .unauthenticated_loopback_listener
                .as_ref()
                .is_some_and(|v| v["enabled"] == true));
    let result = refresh(home, &codex, cfg);
    let (kind, reason, skip, message) = match result.as_deref().map_err(String::as_str) {
        Ok("written") => ("completed", None, None, ""),
        Ok("unchanged") => (
            "completed",
            None,
            Some("unchanged"),
            "Codex model cache is already current; nothing to sync.",
        ),
        Ok("missing_catalog") => (
            "completed",
            None,
            Some("no_catalog"),
            "No Codex catalog to derive a cache from; nothing to sync.",
        ),
        Err("another writer holds the mutation lock") => (
            "unavailable",
            Some("busy"),
            Some("contended"),
            "Another process owns the catalog write; cache sync skipped.",
        ),
        Err("foreign-owner") => (
            "unavailable",
            Some("foreign-owner"),
            None,
            "Codex catalog left unchanged: this Codex home was set up by another OpenCodex home (OPENCODEX_HOME), recorded in its opencodex-journal.json. Run opencodex from that home, or run `ocx restore` there first.",
        ),
        Err("owner-unknown") => (
            "unavailable",
            Some("owner-unknown"),
            None,
            "Codex catalog left unchanged: ownership of this Codex home could not be checked. Restore readable ownership evidence and retry.",
        ),
        Err(
            "unsafe catalog lock mode"
            | "unsafe mutation lock"
            | "unsafe lifecycle directory"
            | "unsafe system temporary directory",
        ) => (
            "unavailable",
            Some("unsafe-path"),
            None,
            "Catalog lock path is unsafe.",
        ),
        Err(
            "could not prepare mutation lock"
            | "could not open mutation lock"
            | "could not begin mutation transaction",
        ) => (
            "unavailable",
            Some("database"),
            None,
            "Catalog lock unavailable.",
        ),
        _ => (
            "completed",
            None,
            None,
            "Cache refresh did not complete (completed). The Codex model cache was not rewritten.",
        ),
    };
    let wrote = result.as_deref() == Ok("written");
    let ok = wrote || skip.is_some();
    if json_output {
        let mut out = json!({"schemaVersion":1,"ok":ok,"wrote":wrote,"skipped":skip.is_some(),"outcome":kind,"desiredDisabled":disabled,"codexHome":codex});
        if let Some(value) = reason {
            out["reason"] = value.into();
        }
        if let Some(value) = skip {
            out["skippedReason"] = value.into();
        }
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
    } else if !message.is_empty() {
        if ok {
            println!("{message}");
        } else {
            eprintln!("{message}");
        }
    }
    u8::from(!ok)
}
