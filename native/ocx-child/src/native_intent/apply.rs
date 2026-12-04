//! Connected native switch transaction. The lifecycle and config locks span all three writes.
use super::*;
use crate::{managed_link::HomeRead, mutation_lock::MutationLock, route_intent};
use serde_json::json;

fn member<'a>(obj: &Members<'a>, key: &str) -> Option<&'a RawValue> {
    obj.0.iter().find(|(k, _)| k == key).map(|(_, v)| *v)
}

fn object(raw: Option<&RawValue>) -> Result<Members<'_>, String> {
    match raw {
        None => Ok(Members(Vec::new())),
        Some(v) => serde_json::from_str(v.get()).map_err(|_| "invalid native config object".into()),
    }
}

type Changes = BTreeMap<&'static str, BTreeMap<&'static str, Box<RawValue>>>;
fn assign(
    changes: &mut Changes,
    parent: &'static str,
    key: &'static str,
    val: String,
) -> Result<(), String> {
    changes
        .entry(parent)
        .or_default()
        .insert(key, RawValue::from_string(val).map_err(|e| e.to_string())?);
    Ok(())
}

type Fields = BTreeMap<String, BTreeMap<String, Box<RawValue>>>;

fn encode(fields: &Fields) -> Result<Vec<u8>, String> {
    let bytes = serde_json::to_vec(&Output { version: 1, fields }).map_err(|e| e.to_string())?;
    if bytes.len() as u64 > RECORD_LIMIT {
        return Err(UNSAFE.into());
    }
    Ok(bytes)
}
#[derive(serde::Serialize)]
struct Output<'a> {
    version: u32,
    fields: &'a Fields,
}

fn persist_switch(
    home: &Path,
    id: &'static str,
    enabled: bool,
    guard: impl Fn() -> Result<(), String>,
) -> Result<(), String> {
    let path = home.join("config.json");
    let record = home.join("link/native-intent-originals.json");
    let before = catalog_sync::read(&path, CONFIG_LIMIT)?.ok_or("missing connected config")?;
    let root: Members =
        serde_json::from_slice(before.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&before))
            .map_err(|_| "invalid connected config")?;
    let client = object(member(&root, "client"))?;
    let mut selected: Vec<String> = serde_json::from_str(
        member(&client, "selectedClients")
            .ok_or("missing selectedClients")?
            .get(),
    )
    .map_err(|_| "invalid selectedClients")?;
    let mut changes = Changes::new();
    if selected.iter().any(|s| s == id) != enabled {
        if enabled {
            let rank = |s: &str| {
                route_intent::CLIENTS
                    .iter()
                    .position(|&id| id == s)
                    .unwrap_or(usize::MAX)
            };
            let pos = selected
                .iter()
                .position(|s| rank(s) > rank(id))
                .unwrap_or(selected.len());
            selected.insert(pos, id.into());
        } else {
            selected.retain(|s| s != id);
        }
        assign(
            &mut changes,
            "client",
            "selectedClients",
            json!(selected).to_string(),
        )?;
    }
    let (parent, key) = field_path(id)?;
    let switches = object(member(&root, parent))?;
    let previous = member(&switches, key).is_none_or(|v| v.get() != "false");
    let mut native = Vec::new();
    if previous != enabled {
        native.push((id, parent, key, enabled.to_string()));
    }
    if previous != enabled && id == "claude" {
        if member(&switches, "authModeMigratedAt")
            .is_none_or(|v| matches!(v.get(), "null" | "\"\""))
        {
            native.push((
                "claudeMigratedAt",
                "claudeCode",
                "authModeMigratedAt",
                json!(platform::format_iso8601_utc(platform::now_epoch_ms())).to_string(),
            ));
        }
        if !enabled
            && let Ok(surfaces) = object(member(&root, "apiSurfaces"))
            && let Ok(messages) = object(member(&surfaces, "messages"))
            && member(&messages, "enabled").is_none()
        {
            native.push((
                "messages",
                "apiSurfaces",
                "messages",
                r#"{"enabled":true}"#.into(),
            ));
        }
    }
    if changes.is_empty() && native.is_empty() {
        return guard();
    }
    let original = catalog_sync::read(&record, RECORD_LIMIT)?;
    let mut fields = Fields::new();
    if !native.is_empty()
        && let Some(bytes) = &original
    {
        // Verify the complete original record before retaining or extending any entry.
        project(&before, bytes)?;
        let rec: Record = serde_json::from_slice(bytes).map_err(|_| UNSAFE)?;
        fields = serde_json::from_str(rec.fields.get()).map_err(|_| UNSAFE)?;
    }
    let native_changed = !native.is_empty();
    for (field, parent, key, value) in native {
        let obj = object(member(&root, parent))?;
        let null = RawValue::NULL;
        let old = member(&obj, key).unwrap_or(null);
        let current = slot(field, old)?;
        let entry = fields.entry(field.into()).or_default();
        entry
            .entry("original".into())
            .or_insert_with(|| old.to_owned());
        if let Some(v) = entry.get("pending")
            && slot(field, v)? == current
        {
            entry.insert("published".into(), v.clone());
        }
        assign(&mut changes, parent, key, value)?;
        entry.insert("pending".into(), changes[parent][key].clone());
    }
    let mut parents = BTreeMap::new();
    for (parent, children) in &changes {
        let obj = object(member(&root, parent))?;
        let edits = children
            .iter()
            .map(|(&k, v)| (k, Some(v.as_ref())))
            .collect();
        parents.insert(*parent, RawValue::from_string(patch(obj, edits)).unwrap());
    }
    let next = patch(
        root,
        parents
            .iter()
            .map(|(&k, v)| (k, Some(v.as_ref())))
            .collect(),
    ) + "\n";
    let pending = native_changed.then(|| encode(&fields)).transpose()?;
    let verify = |config: &[u8], expected: Option<&[u8]>| -> Result<(), String> {
        guard()?;
        if catalog_sync::read(&record, RECORD_LIMIT)?.as_deref() != expected
            || catalog_sync::read(&path, CONFIG_LIMIT)?.as_deref() != Some(config)
        {
            return Err("native settings or originals changed during apply".into());
        }
        Ok(())
    };
    if let Some(bytes) = &pending {
        platform::write_checked_app_file(&record, bytes, true, || {
            verify(&before, original.as_deref())
        })?;
    }
    let expected = pending.as_deref().or(original.as_deref());
    platform::write_checked_app_file(&path, next.as_bytes(), true, || verify(&before, expected))?;
    if pending.is_some() {
        let actual: Members =
            serde_json::from_str(&next).map_err(|_| "invalid published config")?;
        for (field, entry) in &mut fields {
            let (parent, key) = field_path(field)?;
            let Ok(obj) = object(member(&actual, parent)) else {
                continue;
            };
            if let Some(v) = entry.get("pending")
                && slot(field, v)?
                    == Document::parse(
                        member(&obj, key).unwrap_or(RawValue::NULL).get().as_bytes(),
                    )?
                    .stringify(false)
            {
                let done = entry.remove("pending").unwrap();
                entry.insert("published".into(), done);
            }
        }
        platform::write_checked_app_file(&record, &encode(&fields)?, true, || {
            verify(next.as_bytes(), expected)
        })?;
    }
    guard()
}

pub(crate) fn reconcile_claude(home: &Path, connection: &HomeRead<'_>) -> Result<(), String> {
    let policy = route_intent::load_policy(home, connection, Some("claude"))?;
    apply_claude(home, connection, &policy)
}

pub(crate) fn apply_claude(
    home: &Path,
    connection: &HomeRead<'_>,
    policy: &route_intent::Policy,
) -> Result<(), String> {
    let enabled = policy.view["clients"]
        .as_array()
        .and_then(|rs| rs.iter().find(|r| r["client"] == "claude"))
        .and_then(|r| r["enabled"].as_bool())
        .ok_or("missing Claude policy")?;
    let _lifecycle = MutationLock::lifecycle()?;
    let _config = MutationLock::config(home)?;
    let guard = || policy.verify_local(home, connection);
    guard()?;
    let owners = crate::opencode_integration::read_records(&home.join("integrations"))?;
    let receipt = route_intent::ApplyReceipt::prepare(
        home,
        connection.link_id(),
        "claude",
        policy,
        &owners,
        None,
    )?;
    let path = crate::claude::config_dir();
    let result = persist_switch(home, "claude", enabled, guard).and_then(|()| {
        if !enabled && path.is_dir() {
            crate::claude_agents::clear_managed()?;
        }
        Ok(())
    });
    receipt.finish(
        if result.is_err() {
            "failed"
        } else if enabled && !path.exists() {
            "not_installed"
        } else {
            "current"
        },
        &path,
    )?;
    result
}

pub(crate) fn reconcile_codex(home: &Path, connection: &HomeRead<'_>) -> Result<(), String> {
    let policy = route_intent::load_policy(home, connection, Some("codex"))?;
    apply_codex(home, connection, &policy, None)
}

pub(crate) fn apply_codex(
    home: &Path,
    connection: &HomeRead<'_>,
    policy: &route_intent::Policy,
    settings: Option<crate::managed_settings::Source>,
) -> Result<(), String> {
    let enabled = policy.view["clients"]
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["client"] == "codex"))
        .and_then(|r| r["enabled"].as_bool())
        .ok_or("missing Codex policy")?;
    let codex = platform::resolve_codex_home();
    let installed = match std::fs::metadata(&codex) {
        Ok(m) if m.is_dir() => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        _ => return Err("Codex home unavailable".into()),
    };
    let runtime = crate::catalog_sync::runtime(home, connection.listen_port)?;
    let guard = || {
        policy.verify_local(home, connection)?;
        if crate::catalog_sync::runtime(home, connection.listen_port)? != runtime {
            return Err("Codex route runtime changed during apply".into());
        }
        Ok(())
    };
    let (receipt, switch) = {
        let _lifecycle = MutationLock::lifecycle()?;
        let _config = MutationLock::config(home)?;
        guard()?;
        let owners = crate::opencode_integration::read_records(&home.join("integrations"))?;
        let receipt = route_intent::ApplyReceipt::prepare(
            home,
            connection.link_id(),
            "codex",
            policy,
            &owners,
            None,
        )?;
        let switch = persist_switch(home, "codex", enabled, guard);
        (receipt, switch)
    };
    let target = platform::resolve_codex_home().join("config.toml");
    let verify_switch = || {
        guard()?;
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Config {
            #[serde(default)]
            client_integrations: Integrations,
            client: Selection,
        }
        #[derive(Default, Deserialize)]
        struct Integrations {
            codex: Option<bool>,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Selection {
            selected_clients: Vec<String>,
        }
        let current: Config = crate::managed_link::read_config(home)?;
        if current.client_integrations.codex.unwrap_or(true) != enabled
            || current
                .client
                .selected_clients
                .iter()
                .any(|id| id == "codex")
                != enabled
        {
            return Err("Codex route changed during apply".into());
        }
        Ok(())
    };
    let result = switch.and_then(|()| {
        if enabled && installed {
            verify_switch()?;
            let settings = match settings {
                Some(settings) => settings,
                None => crate::catalog_sync::refresh_bound(home, connection, true)?
                    .1
                    .ok_or("Codex selection changed during catalog refresh")?,
            };
            crate::managed_journal::enable_route(home, connection, settings, verify_switch)
        } else if !enabled {
            crate::managed_journal::disable_route(home, connection.api_key_id(), verify_switch)
        } else {
            Ok(())
        }
    });
    let _lifecycle = MutationLock::lifecycle()?;
    let _config = MutationLock::config(home)?;
    guard()?;
    let result = result.and_then(|()| verify_switch());
    receipt.finish(
        if result.is_err() {
            "failed"
        } else if enabled && !installed {
            "not_installed"
        } else {
            "current"
        },
        &target,
    )?;
    result
}

#[derive(PartialEq)]
enum NativeState {
    Missing,
    Unmanaged,
    FirstParty,
    GrokFence,
    IncompleteGrokFence,
}

fn desktop_first_party(home: &Path) -> Result<bool, String> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Config {
        #[serde(default)]
        claude_code: Value,
    }
    let cfg = crate::managed_link::read_config::<Config>(home)?.claude_code;
    match cfg["desktopMode"].as_str() {
        Some("gateway") => return Ok(false),
        Some("first-party") => return Ok(true),
        _ => (),
    }
    if cfg["cliFirstParty"] == true
        || cfg
            .pointer("/desktopProfile/appliedFingerprint")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty())
    {
        return Ok(false);
    }
    let Some(bytes) = catalog_sync::read(
        &crate::claude::config_dir().join("settings.json"),
        1024 * 1024,
    )?
    else {
        return Ok(false);
    };
    #[derive(Deserialize)]
    struct Settings {
        #[serde(default)]
        env: Value,
    }
    let env = serde_json::from_slice::<Settings>(&bytes)
        .map_err(|_| "Claude settings unreadable")?
        .env;
    let owned_ca = home.join("claude-intercept/ca.pem");
    if !owned_ca
        .to_str()
        .is_some_and(|p| env["NODE_EXTRA_CA_CERTS"].as_str().map(str::trim) == Some(p))
    {
        return Ok(false);
    }
    let Some(proxy) = env.get("HTTPS_PROXY") else {
        return Ok(true);
    };
    let Some(address) = proxy
        .as_str()
        .and_then(|s| s.trim().strip_prefix("http://"))
    else {
        return Ok(false);
    };
    let address = if let Some((auth, host)) = address.split_once('@') {
        if !auth
            .strip_prefix("opencodex:")
            .is_some_and(|token| !token.is_empty() && !token.contains('/'))
        {
            return Ok(false);
        }
        host
    } else {
        address
    };
    Ok(address
        .strip_suffix('/')
        .unwrap_or(address)
        .strip_prefix("127.0.0.1:")
        .is_some_and(|port| {
            !port.is_empty() && port.len() <= 5 && port.bytes().all(|c| c.is_ascii_digit())
        }))
}

/// Reconcile the observed Grok and Claude Desktop integration for this Link.
pub(crate) fn apply_native_state(
    home: &Path,
    connection: &HomeRead<'_>,
    policy: &route_intent::Policy,
    id: &'static str,
    sync_models: Option<&[Value]>,
) -> Result<(), String> {
    let env_path = |name| {
        std::env::var_os(name)
            .filter(|s| !s.is_empty())
            .map(std::path::PathBuf::from)
    };
    let user = platform::resolve_user_home();
    let directory = if id == "grok" {
        grok::directory()
    } else if let Some(library) = env_path("OPENCODEX_CLAUDE_DESKTOP_CONFIG_DIR") {
        library
    } else {
        let data = env_path("CLAUDE_USER_DATA_DIR").unwrap_or_else(|| {
            if cfg!(target_os = "macos") {
                user.join("Library/Application Support/Claude-3p")
            } else {
                env_path("XDG_CONFIG_HOME")
                    .unwrap_or_else(|| user.join(".config"))
                    .join("Claude-3p")
            }
        });
        data.join("configLibrary")
    };
    let enabled = policy.enabled(id);
    let fetched;
    let models = if enabled && id == "grok" && directory.is_dir() && sync_models.is_none() {
        fetched = crate::model_roster::fetch(connection)?
            .iter()
            .map(|m| m.export())
            .collect::<Vec<_>>();
        if route_intent::load_policy(home, connection, Some(id))? != *policy {
            return Err("Grok route policy changed while reading models".into());
        }
        Some(fetched.as_slice())
    } else {
        sync_models
    };
    let _life = MutationLock::lifecycle()?;
    let _config = MutationLock::config(home)?;
    let observe = || -> Result<NativeState, String> {
        let installed = directory.try_exists().map_err(|e| e.to_string())?;
        if id == "claude-desktop" && !installed && desktop_first_party(home)? {
            return Ok(NativeState::FirstParty);
        }
        if !installed {
            return Ok(NativeState::Missing);
        }
        if id == "grok" && directory.is_dir() {
            match grok::inspect(&directory.join("config.toml"))? {
                grok::Fence::Incomplete => return Ok(NativeState::IncompleteGrokFence),
                grok::Fence::Complete => return Ok(NativeState::GrokFence),
                grok::Fence::Absent => return Ok(NativeState::Unmanaged),
            }
        }
        Err(format!("{id} installation requires its native adapter"))
    };
    let state = observe()?;
    let verify = |expected: &NativeState| {
        policy.verify_local(home, connection)?;
        if &observe()? != expected {
            return Err("native app state changed during apply".into());
        }
        Ok(())
    };
    verify(&state)?;
    let owners = crate::opencode_integration::read_records(&home.join("integrations"))?;
    let local_models = if policy.syncing() {
        None
    } else {
        models.map(<[_]>::to_vec)
    };
    let receipt = route_intent::ApplyReceipt::prepare(
        home,
        connection.link_id(),
        id,
        policy,
        &owners,
        local_models,
    )?;
    let after = if id == "grok"
        && enabled
        && matches!(state, NativeState::Unmanaged | NativeState::GrokFence)
    {
        let path = directory.join("config.toml");
        let result = grok::enable(
            &path,
            connection.listen_port,
            models.ok_or("Home Grok roster unavailable")?,
            || verify(&state),
        );
        if let Err(e) = result {
            verify(&state)?;
            receipt.finish("failed", &path)?;
            return Err(e);
        }
        NativeState::GrokFence
    } else if state == NativeState::GrokFence {
        let config = directory.join("config.toml");
        if let Err(error) = grok::disable(&config, || verify(&state)) {
            verify(&state)?;
            receipt.finish("failed", &config)?;
            return Err(error);
        }
        NativeState::Unmanaged
    } else {
        state
    };
    let guard = || verify(&after);
    let outcome = if after == NativeState::IncompleteGrokFence {
        "conflict"
    } else if after == NativeState::FirstParty {
        if enabled { "current" } else { "conflict" }
    } else {
        persist_switch(home, id, enabled, guard)?;
        if enabled && after == NativeState::Missing {
            "not_installed"
        } else {
            "current"
        }
    };
    guard()?;
    let target = if id == "grok" {
        directory.join("config.toml")
    } else {
        directory
    };
    receipt.finish(outcome, &target)?;
    if after == NativeState::IncompleteGrokFence {
        return Err("Grok managed block is incomplete".into());
    }
    if outcome == "conflict" {
        return Err(
            "Claude Desktop first-party mode must be switched before disabling its route".into(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    #[test]
    fn interrupted_publish_restores_originals_and_respects_later_user_edits() {
        let home = std::env::temp_dir().join(platform::random_hex(12).unwrap());
        fs::create_dir_all(home.join("link")).unwrap();
        let path = home.join("config.json");
        let record = home.join("link/native-intent-originals.json");
        let config = r#"{"client":{"selectedClients":["codex","claude"]},"claudeCode":{"model":"keep"},"user":9007199254740993}"#;
        fs::write(&path, config).unwrap();
        let result = persist_switch(&home, "claude", false, || {
            if fs::read_to_string(&path)
                .unwrap()
                .contains("\"enabled\":false")
            {
                Err("simulated interruption".into())
            } else {
                Ok(())
            }
        });
        assert!(result.is_err());
        assert!(
            fs::read_to_string(&record)
                .unwrap()
                .contains("\"pending\":false")
        );
        let edited = fs::read_to_string(&path).unwrap().replace(
            r#""messages":{"enabled":true}"#,
            r#""messages":{"enabled":false}"#,
        );
        fs::write(&path, edited).unwrap();
        super::super::restore(&home, || Ok(()), || Ok(())).unwrap();
        let restored = fs::read_to_string(&path).unwrap();
        assert!(restored.contains("9007199254740993"));
        let data: Value = serde_json::from_str(&restored).unwrap();
        assert_eq!(data["apiSurfaces"]["messages"]["enabled"], false);
        assert_eq!(data["claudeCode"], json!({"model":"keep"}));
        assert!(!record.exists());
        fs::write(
            &path,
            config.replace("\"user\":", "\"apiSurfaces\":null,\"user\":"),
        )
        .unwrap();
        persist_switch(&home, "claude", false, || Ok(())).unwrap();
        assert!(
            fs::read_to_string(&path)
                .unwrap()
                .contains("\"apiSurfaces\":null")
        );
        assert!(!fs::read_to_string(&record).unwrap().contains("messages"));
        fs::remove_dir_all(home).unwrap();
    }
}
