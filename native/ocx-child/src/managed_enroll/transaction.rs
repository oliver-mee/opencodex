//! Publish the connection last. Until then a same-Link retry can undo only the bytes this attempt wrote.
use super::*;
use crate::config_write_lock::ConfigWriteLock;
use crate::integration_json::{Members, patch};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde::{Deserialize, Serialize};
use std::{fs, path::PathBuf};
const CONFIG_LIMIT: u64 = 128 * 1024 * 1024;
const CATALOG_LIMIT: u64 = 64 * 1024 * 1024;

fn digest(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(platform::sha256_bytes(b))
}
fn journal(home: &Path) -> PathBuf {
    home.join("link/native-enroll.json")
}
fn current(home: &Path) -> Result<Option<Vec<u8>>, String> {
    catalog_sync::read(&home.join("config.json"), CONFIG_LIMIT)
}
fn safe_environment(home: &Path, sidecar: Option<&[u8]>) -> Result<(), String> {
    if std::env::var_os("OCX_SIBLING_OF_PORT").is_some_and(|v| !v.is_empty()) {
        return Err("sibling runtime cannot enroll the shared Codex home".into());
    }
    if crate::managed_link::read_disconnect_receipt(&home.join("desktop-remote/disconnect.json"))?
        .is_some_and(|r| r.phase != "complete")
    {
        return Err("disconnect is still pending".into());
    }
    if catalog_sync::read(&home.join("link/client-link.json"), 8192)?.as_deref() != sidecar {
        return Err("SSH tunnel sidecar changed or belongs to another enrollment".into());
    }
    for name in [
        "service-api-token.prev",
        "link/child-initiated.json",
        "link/native-catalog-pending.json",
    ] {
        match fs::symlink_metadata(home.join(name)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            _ => return Err(format!("existing {name} requires reconciliation")),
        }
    }
    Ok(())
}
pub(super) struct Admission {
    config: Option<Vec<u8>>,
    listen_port: u16,
    runtime: Option<String>,
    catalog: Option<String>,
    codex_config: Option<String>,
    journal: Option<String>,
    profile: Option<String>,
    off: std::collections::BTreeSet<String>,
}
pub(super) fn admit(
    home: &Path,
    codex: &Path,
    opts: &Options,
    creds: &relay::RelayCredentials,
) -> Result<Admission, String> {
    let _life = MutationLock::lifecycle()?;
    let _config = MutationLock::config(home)?;
    inspect(home, codex, opts, creds)
}
fn inspect(
    home: &Path,
    codex: &Path,
    opts: &Options,
    creds: &relay::RelayCredentials,
) -> Result<Admission, String> {
    safe_environment(home, opts.join_sidecar.as_deref())?;
    for name in ["client-connect-pending", "service-api-token"] {
        if catalog_sync::fingerprint(&home.join(name))?.is_some() {
            return Err(format!("existing {name} already owns this installation"));
        }
    }
    let config = current(home)?;
    let bytes = config.as_deref().unwrap_or(b"{}");
    let raw = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
    let root: Members =
        serde_json::from_slice(raw).map_err(|_| "invalid standalone configuration")?;
    let mut port = crate::DEFAULT_LISTEN_PORT;
    for (k, v) in root.0 {
        match k.as_str() {
            "client" => return Err("a connection already owns this home".into()),
            "runtimeRole"
                if serde_json::from_str::<String>(v.get()).ok().as_deref()
                    != Some("standalone") =>
            {
                return Err("only a standalone home can enroll".into());
            }
            "port" => {
                port = serde_json::from_str::<u16>(v.get())
                    .ok()
                    .filter(|p| *p != 0)
                    .ok_or("invalid configured listen port")?
            }
            _ => (),
        }
    }
    if port == opts.port {
        return Err("Home tunnel and local listen port overlap".into());
    }
    let toml = catalog_sync::read(&codex.join("config.toml"), CATALOG_LIMIT)?;
    if let Some(b) = &toml {
        let text = std::str::from_utf8(b)
            .map_err(|_| "invalid Codex configuration")?
            .trim_start_matches('\u{feff}');
        toml_edit::Document::parse(text).map_err(|_| "invalid Codex TOML")?;
        if crate::toml_surgeon::external_codex_model_provider(text).is_some() {
            return Err("an external provider owns the Codex configuration".into());
        }
    }
    crate::managed_journal::needs_handover(codex, home, &creds.api_key_id, port)?;
    Ok(Admission {
        config,
        listen_port: port,
        runtime: catalog_sync::runtime(home, port)?,
        catalog: catalog_sync::fingerprint(&codex.join("opencodex-catalog.json"))?,
        profile: catalog_sync::fingerprint(&codex.join("opencodex.config.toml"))?,
        journal: catalog_sync::fingerprint(&codex.join("opencodex-journal.json"))?,
        codex_config: toml.as_deref().map(digest),
        off: route_intent::local_off(home)?,
    })
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileChange {
    before: Option<String>,
    after: String,
}
impl FileChange {
    fn new(before: Option<&[u8]>, after: &[u8]) -> Self {
        Self {
            before: before.map(|b| STANDARD.encode(b)),
            after: digest(after),
        }
    }
    fn restore(&self, path: &Path) -> Result<(), String> {
        let before = self
            .before
            .as_ref()
            .map(|s| STANDARD.decode(s))
            .transpose()
            .map_err(|_| "invalid enrollment snapshot")?;
        let existing = catalog_sync::fingerprint(path)?;
        if existing == before.as_deref().map(digest) {
            return Ok(());
        }
        if existing.as_ref() != Some(&self.after) {
            return Err("enrollment rollback found a subsequent file change".into());
        }
        match before {
            Some(b) => platform::write_checked_app_file(path, &b, false, || {
                expect(path, Some(&self.after))
            }),
            None => crate::journal::remove_optional_file(path),
        }
    }
}
fn expect(path: &Path, expected: Option<&String>) -> Result<(), String> {
    if catalog_sync::fingerprint(path)?.as_ref() != expected {
        return Err("enrollment file changed".into());
    }
    Ok(())
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CodexChanges {
    config: FileChange,
    profile: FileChange,
    journal: FileChange,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    home: platform::DirectoryIdentity,
    codex: platform::DirectoryIdentity,
    link: String,
    key: String,
    port: u16,
    fingerprint: String,
    config_before: Option<String>,
    config_after: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    join_sidecar_digest: Option<String>,
    #[serde(default)]
    codex_changes: Option<CodexChanges>,
    catalog: FileChange,
    proof: FileChange,
    selection: Option<FileChange>,
}
impl Pending {
    fn verify_credential(
        &self,
        opts: &Options,
        creds: &relay::RelayCredentials,
    ) -> Result<(), String> {
        if self.link != opts.link
            || self.key != creds.api_key_id
            || self.port != opts.port
            || self.fingerprint != creds.token_fingerprint
            || self.fingerprint != platform::sha256_hex(creds.raw_token.as_slice())
        {
            return Err("pending enrollment belongs to another Link or key".into());
        }
        Ok(())
    }
    fn settle(&self, home: &Path, codex: &Path, sidecar: Option<&[u8]>) -> Result<bool, String> {
        if self.join_sidecar_digest != sidecar.map(digest)
            || self.codex != platform::directory_identity(codex)?
            || self.home != platform::directory_identity(home)?
            || !crate::relay_auth::is_valid_link_id(&self.link)
        {
            return Err("pending enrollment belongs to another Link or home".into());
        }
        safe_environment(home, sidecar)?;
        let config = catalog_sync::fingerprint(&home.join("config.json"))?;
        let committed = config.as_ref() == Some(&self.config_after);
        if !committed && config != self.config_before {
            return Err("configuration changed during pending enrollment".into());
        }
        let token = home.join("service-api-token");
        let marker = home.join("client-connect-pending");
        let marking = format!("{}\n", self.fingerprint);
        let hash = platform::hex_decode_lower(&self.fingerprint)
            .filter(|b| b.len() == 32)
            .ok_or("invalid enrollment key fingerprint")?;
        let secret_digest = URL_SAFE_NO_PAD.encode(hash);
        let marker_digest = digest(marking.as_bytes());
        let existing = catalog_sync::fingerprint(&token)?;
        if (committed || existing.is_some()) && existing.as_ref() != Some(&secret_digest) {
            return Err("enrollment credential changed".into());
        }
        let marked = catalog_sync::fingerprint(&marker)?;
        if marked.as_ref().is_some_and(|m| m != &marker_digest) {
            return Err("enrollment marker changed".into());
        }
        if !committed {
            if let Some(changes) = &self.codex_changes {
                changes.config.restore(&codex.join("config.toml"))?;
                changes
                    .profile
                    .restore(&codex.join("opencodex.config.toml"))?;
                changes
                    .journal
                    .restore(&codex.join("opencodex-journal.json"))?;
            }
            let route = home.join("route-intent");
            self.proof.restore(&route.join("unapplied.json"))?;
            if let Some(change) = &self.selection {
                change.restore(&route.join(format!("initial-{}.json", self.link)))?;
            }
            self.catalog
                .restore(&codex.join("opencodex-catalog.json"))?;
            if existing.is_some() {
                crate::journal::remove_optional_file(&token)?;
            }
        }
        if marked.is_some() {
            crate::journal::remove_optional_file(&marker)?;
        }
        crate::journal::remove_optional_file(&journal(home))?;
        Ok(committed)
    }
}
pub(super) fn recover(
    home: &Path,
    codex: &Path,
    opts: &Options,
    creds: &relay::RelayCredentials,
) -> Result<bool, String> {
    let Some(p) = read_pending(home)? else {
        return Ok(false);
    };
    p.verify_credential(opts, creds)?;
    recover_locked(home, codex, &p, opts.join_sidecar.as_deref())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn recover_join(
    home: &Path,
    link: &str,
    port: u16,
    sidecar: &[u8],
    _apply: &MutationLock,
) -> Result<Option<bool>, String> {
    let Some(p) = read_pending(home)? else {
        return Ok(None);
    };
    if p.link != link || p.port != port || p.join_sidecar_digest.as_ref() != Some(&digest(sidecar))
    {
        return Err("pending enrollment differs from the confirmed SSH link".into());
    }
    recover_locked(home, &platform::resolve_codex_home(), &p, Some(sidecar)).map(Some)
}

fn read_pending(home: &Path) -> Result<Option<Pending>, String> {
    use std::{io::Read, os::unix::fs::MetadataExt};
    let path = journal(home);
    if matches!(fs::symlink_metadata(&path), Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
        return Ok(None);
    }
    let file = platform::open_regular_key_file(&path)?;
    let meta = file
        .metadata()
        .map_err(|_| "cannot inspect pending enrollment")?;
    // SAFETY: geteuid takes no arguments.
    if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 || meta.nlink() != 1 {
        return Err("unsafe pending enrollment file".into());
    }
    let mut b = Vec::new();
    file.take(CONFIG_LIMIT + 1)
        .read_to_end(&mut b)
        .map_err(|_| "cannot read pending enrollment")?;
    if b.len() as u64 > CONFIG_LIMIT {
        return Err("oversized pending enrollment".into());
    }
    let p: Pending = serde_json::from_slice(&b).map_err(|_| "invalid pending enrollment")?;
    Ok(Some(p))
}

fn recover_locked(
    home: &Path,
    codex: &Path,
    p: &Pending,
    sidecar: Option<&[u8]>,
) -> Result<bool, String> {
    let _codex_lock = p
        .codex_changes
        .as_ref()
        .map(|_| ConfigWriteLock::acquire(&codex.join("config.toml")))
        .transpose()?;
    let _life = MutationLock::lifecycle()?;
    let _config = MutationLock::config(home)?;
    let _catalog = MutationLock::catalog(
        &codex
            .canonicalize()
            .map_err(|_| "Codex home changed during enrollment")?,
    )?;
    p.settle(home, codex, sidecar)
}
#[allow(clippy::too_many_arguments)]
pub(super) fn commit(
    home: &Path,
    codex: &Path,
    opts: &Options,
    creds: &relay::RelayCredentials,
    before: &Admission,
    catalog: &[u8],
    selected: Vec<String>,
    selection: Option<Value>,
    home_settings: Option<crate::codex_settings::HomeCodexSettings>,
) -> Result<(), String> {
    let _life = MutationLock::lifecycle()?;
    let _config = MutationLock::config(home)?;
    let now = inspect(home, codex, opts, creds)?;
    if now.config != before.config
        || now.runtime != before.runtime
        || now.catalog != before.catalog
        || now.codex_config != before.codex_config
        || now.profile != before.profile
        || now.journal != before.journal
        || now.off != before.off
    {
        return Err("local enrollment inputs changed during Home admission".into());
    }
    platform::create_private_dir_if_missing(codex)?;
    let _catalog = MutationLock::catalog(&codex.canonicalize().map_err(|e| e.to_string())?)?;
    let target = codex.join("opencodex-catalog.json");
    let prior = catalog_sync::read(&target, CATALOG_LIMIT)?;
    if prior.as_deref().map(digest) != before.catalog {
        return Err("Codex catalog changed before enrollment".into());
    }
    let route = home.join("route-intent");
    platform::create_private_dir_if_missing(&route)?;
    let initial = route.join(format!("initial-{}.json", opts.link));
    let proof = route.join("unapplied.json");
    let prior_selection = catalog_sync::read(&initial, 65536)?;
    let prior_proof = catalog_sync::read(&proof, 8192)?;
    let stamp = platform::format_iso8601_utc(platform::now_epoch_ms());
    let origin = format!("http://127.0.0.1:{}", opts.port);
    let connection = json!({"serverUrl":origin,"managementUrl":origin,"managementTransport":"direct","transport":"link","link":{"linkId":opts.link,"tunnelPort":opts.port},"selectedClients":selected,"tokenEnv":"OPENCODEX_API_AUTH_TOKEN","apiKeyId":creds.api_key_id,"tokenFingerprint":creds.token_fingerprint,"protocolVersion":1,"connectedAt":stamp,"catalogSyncedAt":stamp,"catalogFingerprint":digest(catalog),"priorCatalog":STANDARD.encode(prior.as_deref().unwrap_or_default())});
    let client = serde_json::value::to_raw_value(&connection).map_err(|_| "invalid connection")?;
    let role = serde_json::value::to_raw_value("client").unwrap();
    let raw = before
        .config
        .as_deref()
        .unwrap_or(include_bytes!("default-config.json"));
    let needs_route = selected.iter().any(|id| id == "codex") && before.journal.is_none();
    let codex_lock = needs_route
        .then(|| ConfigWriteLock::acquire(&codex.join("config.toml")))
        .transpose()?;
    let route = if let Some(lock) = &codex_lock {
        let settings = match home_settings {
            Some(s) => s,
            None => crate::managed_settings::decode_settings(
                serde_json::from_slice(raw.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(raw))
                    .map_err(|_| "invalid standalone Codex settings")?,
            )?,
        };
        let route = crate::managed_journal::initial::prepare(
            home,
            codex,
            lock.destination(),
            before.listen_port,
            &creds.api_key_id,
            &settings,
        )?
        .ok_or("Codex journal changed before enrollment")?;
        if route.prior_config.as_deref().map(digest) != before.codex_config
            || catalog_sync::fingerprint(&codex.join("opencodex-journal.json"))?.is_some()
            || route.prior_profile.as_deref().map(digest) != before.profile
        {
            return Err("Codex files changed during enrollment preflight".into());
        }
        if opts.no_sync { None } else { Some(route) }
    } else {
        None
    };
    let root = serde_json::from_slice(raw.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(raw))
        .map_err(|_| "invalid standalone configuration")?;
    let config = patch(
        root,
        [
            ("client", Some(client.as_ref())),
            ("runtimeRole", Some(role.as_ref())),
        ]
        .into(),
    );
    if config.len() as u64 > CONFIG_LIMIT {
        return Err("prior catalog exceeds connection storage capacity".into());
    }
    let proof_bytes = json!({"version":1,"linkId":opts.link,"connectedAt":stamp}).to_string();
    let initial_bytes = selection.map(|s| s.to_string());
    let p = Pending {
        home: platform::directory_identity(home)?,
        codex: platform::directory_identity(codex)?,
        link: opts.link.clone(),
        key: creds.api_key_id.clone(),
        port: opts.port,
        fingerprint: creds.token_fingerprint.clone(),
        config_before: before.config.as_deref().map(digest),
        config_after: digest(config.as_bytes()),
        join_sidecar_digest: opts.join_sidecar.as_deref().map(digest),
        codex_changes: route.as_ref().map(|r| CodexChanges {
            config: FileChange::new(r.prior_config.as_deref(), r.config.as_bytes()),
            profile: FileChange::new(r.prior_profile.as_deref(), r.profile.as_bytes()),
            journal: FileChange::new(None, &r.journal),
        }),
        catalog: FileChange::new(prior.as_deref(), catalog),
        proof: FileChange::new(prior_proof.as_deref(), proof_bytes.as_bytes()),
        selection: initial_bytes
            .as_ref()
            .map(|s| FileChange::new(prior_selection.as_deref(), s.as_bytes())),
    };
    let write = |path: &Path, b: &[u8], base: Option<String>, private| {
        platform::write_checked_app_file(path, b, private, || expect(path, base.as_ref()))
    };
    write(
        &journal(home),
        &serde_json::to_vec(&p).map_err(|_| "cannot encode enrollment recovery")?,
        None,
        true,
    )?;
    let result = (|| {
        write(
            &home.join("client-connect-pending"),
            format!("{}\n", creds.token_fingerprint).as_bytes(),
            None,
            true,
        )?;
        write(
            &home.join("service-api-token"),
            creds.raw_token.as_slice(),
            None,
            true,
        )?;
        write(&target, catalog, before.catalog.clone(), false)?;
        if let Some(s) = initial_bytes {
            write(
                &initial,
                s.as_bytes(),
                prior_selection.as_deref().map(digest),
                true,
            )?;
        }
        write(
            &proof,
            proof_bytes.as_bytes(),
            prior_proof.as_deref().map(digest),
            true,
        )?;
        if let (Some(r), Some(lock)) = (&route, &codex_lock) {
            lock.verify_path()?;
            write(
                &codex.join("opencodex-journal.json"),
                &r.journal,
                None,
                true,
            )?;
            write(
                &codex.join("opencodex.config.toml"),
                r.profile.as_bytes(),
                before.profile.clone(),
                false,
            )?;
            write(
                lock.destination(),
                r.config.as_bytes(),
                before.codex_config.clone(),
                false,
            )?;
        }
        crate::test_hooks::barrier("enrollment-before-config");
        let config_path = home.join("config.json");
        platform::write_checked_app_file(&config_path, config.as_bytes(), true, || {
            safe_environment(home, opts.join_sidecar.as_deref())?;
            if platform::directory_identity(home)? != p.home
                || platform::directory_identity(codex)? != p.codex
                || catalog_sync::runtime(home, before.listen_port)? != before.runtime
                || route_intent::local_off(home)? != before.off
            {
                return Err("local enrollment inputs changed before publication".into());
            }
            expect(&config_path, p.config_before.as_ref())?;
            if let Some(lock) = &codex_lock {
                lock.verify_path()?;
            }
            let changes = p.codex_changes.as_ref();
            expect(
                &codex.join("opencodex-journal.json"),
                changes
                    .map(|c| &c.journal.after)
                    .or(before.journal.as_ref()),
            )?;
            expect(
                &codex.join("config.toml"),
                changes
                    .map(|c| &c.config.after)
                    .or(before.codex_config.as_ref()),
            )?;
            expect(
                &codex.join("opencodex.config.toml"),
                changes
                    .map(|c| &c.profile.after)
                    .or(before.profile.as_ref()),
            )?;
            expect(&target, Some(&p.catalog.after))?;
            expect(&proof, Some(&p.proof.after))?;
            if let Some(change) = &p.selection {
                expect(&initial, Some(&change.after))?;
            }
            expect(
                &home.join("service-api-token"),
                Some(&digest(creds.raw_token.as_slice())),
            )?;
            expect(
                &home.join("client-connect-pending"),
                Some(&digest(format!("{}\n", creds.token_fingerprint).as_bytes())),
            )
        })
    })();
    crate::test_hooks::barrier("enrollment-after-config");
    let settled = p.settle(home, codex, opts.join_sidecar.as_deref())?;
    if !settled {
        result?;
        return Err("enrollment did not commit".into());
    }
    Ok(())
}
