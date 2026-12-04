//! Inspect the persistent OpenCode file against its OCX ownership record.
use crate::integration_json::Document;
use crate::{opencode, platform};
use serde_json::{Value, json};
use std::{
    env, fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

#[cfg(unix)]
mod cline;
#[cfg(unix)]
mod droid;
#[cfg(unix)]
mod dsh;
#[cfg(unix)]
mod kilo;
#[cfg(unix)]
mod kimi;
#[cfg(unix)]
pub(crate) mod openclaw;
mod qoder;
#[cfg(unix)]
mod raycast;
#[cfg(unix)]
mod workbuddy;
pub(crate) mod yaml;
#[cfg(unix)]
mod yaml_source;
#[cfg(unix)]
mod zcode;

fn parse_target(client: &str, bytes: &[u8]) -> Result<Document, String> {
    #[cfg(unix)]
    if client == "cline" {
        return cline::parse(bytes);
    }
    #[cfg(unix)]
    if client == "kilo" {
        return kilo::parse(bytes);
    }
    if matches!(
        client,
        "gajae" | "mcode" | "omp" | "hermes" | "raycast" | "dsh"
    ) {
        return yaml::parse(bytes);
    }
    Document::parse(bytes)
}

#[cfg(unix)]
pub(crate) fn provider_path(store: &Path, client: &str) -> Result<PathBuf, String> {
    if client == "zcode" {
        let target = crate::client_export::zcode::Target::resolve(&platform::resolve_user_home())?;
        if let Some(bytes) = optional_bytes(&store.join("native-zcode-pending.json"))? {
            let tx = Document::parse(&bytes)?.value();
            let path = tx["entry"]["configPath"]
                .as_str()
                .ok_or("missing ZCode journal path")?;
            return crate::client_export::zcode::journal_target(Path::new(path));
        }
        if let Some(record) = read_records(store)?.get(client) {
            let path = Path::new(
                record["configPath"]
                    .as_str()
                    .ok_or("invalid ZCode ownership")?,
            );
            return crate::client_export::zcode::journal_target(path);
        }
        return Ok(target.active().to_owned());
    }
    if client == "dsh" {
        let target = dsh::Target::discover()?;
        if let Some(bytes) = optional_bytes(&store.join("native-dsh-pending.json"))? {
            let tx = Document::parse(&bytes)?.value();
            let path = tx["entry"]["configPath"]
                .as_str()
                .ok_or("missing DSH journal path")?;
            return target.bound(Path::new(path)).map(Path::to_owned);
        }
        return Ok(target
            .select(read_records(store)?.get(client))?
            .path
            .to_owned());
    }
    if client == "kilo" {
        if let Some(bytes) = optional_bytes(&store.join("native-kilo-pending.json"))? {
            let tx = Document::parse(&bytes)?.value();
            return kilo::journal_path(&tx["entry"]);
        }
        return Ok(kilo::bound_path(read_records(store)?.get(client)));
    }
    crate::client_export::destination(client)
}

const MAPS: [&str; 2] = ["provider", "providers"];

#[cfg(unix)]
struct ProviderChange {
    bytes: Vec<u8>,
    record: Value,
}

pub(crate) fn target() -> PathBuf {
    env::var_os("XDG_CONFIG_HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| platform::resolve_user_home().join(".config"))
        .join("opencode/opencode.json")
}
fn fingerprint(bytes: &[u8]) -> String {
    platform::sha256_hex(bytes)[..16].into()
}

// Command Code uses the singular root whenever it is non-null, even when it is invalid.
fn active_maps<'a>(client: &str, doc: &Value, maps: &'a [&'a str]) -> &'a [&'a str] {
    if client == "t3code" {
        return &["providerInstances"];
    }
    if matches!(client, "kilo" | "zcode") {
        return &["provider"];
    }
    if client == "mcode" {
        return &["custom_provider"];
    }
    if client != "commandcode" {
        return maps;
    }
    if doc["provider"].is_null() && !doc["providers"].is_null() {
        &["providers"]
    } else {
        &["provider"]
    }
}

fn owner_maps<'a>(client: &str, active: &'a [&'a str]) -> &'a [&'a str] {
    if client == "t3code" {
        return &["providerInstances"];
    }
    if matches!(client, "kilo" | "zcode") {
        return &["provider"];
    }
    if client == "mcode" {
        return &["custom_provider"];
    }
    if client == "commandcode" {
        &MAPS
    } else {
        active
    }
}

fn desired_block<'a>(client: &str, desired: &'a Value, map: &str) -> &'a Value {
    &desired[if client == "commandcode" {
        "provider"
    } else {
        map
    }]["opencodex"]
}
fn paths<'a>(record: &'a Value, maps: &[&str]) -> Option<Vec<&'a str>> {
    let mut out = Vec::new();
    for path in record["fragmentPaths"].as_array()? {
        let parts = path.as_array()?;
        let name = parts.first()?.as_str()?;
        if parts.len() != 2
            || parts[1] != "opencodex"
            || !maps.contains(&name)
            || out.contains(&name)
        {
            return None;
        }
        out.push(name);
    }
    out.sort_unstable();
    (!out.is_empty()).then_some(out)
}
// Older Hermes receipts predate session affinity. Stock permits adding exactly this
// header by hand, while requiring explicit Apply to adopt the new contribution.
fn hermes_affinity_predecessor(source: &Document, record: &Value) -> bool {
    if record["clientId"] != "hermes"
        || record["fragmentPaths"] != json!([["providers", "opencodex"]])
    {
        return false;
    }
    let Some(block) = source.get("providers").and_then(|p| p.get("opencodex")) else {
        return false;
    };
    let Ok(Document::Object(mut fields)) = Document::parse(block.stringify(false).as_bytes())
    else {
        return false;
    };
    if let Some(index) = fields
        .iter()
        .position(|(k, _)| k == "session_affinity_header")
    {
        if fields[index].1.value() != "session-id" {
            return false;
        }
        fields.remove(index);
    }
    let predecessor = Document::Object(fields);
    [
        (false, "blockFingerprint"),
        (true, "semanticBlockFingerprint"),
    ]
    .iter()
    .any(|(sorted, key)| {
        let value = predecessor.stringify(*sorted);
        record[*key] == fingerprint(format!(r#"[[["providers","opencodex"],{value}]]"#).as_bytes())
    })
}
fn qoder_catalog_collision(
    client: &str,
    doc: &Value,
    desired: &Value,
    owned: &std::collections::BTreeSet<&str>,
) -> bool {
    if !matches!(client, "qoder" | "qoder-cn") {
        return false;
    }
    let Some(models) = desired["providers"]["opencodex"]["models"].as_array() else {
        return false;
    };
    let exported: std::collections::HashSet<_> = models
        .iter()
        .filter_map(|row| row["model"].as_str())
        .collect();
    doc["modelConfigs"]["customModels"]
        .as_array()
        .is_some_and(|rows| {
            rows.iter().any(|row| {
                row["provider"] == "opencodex"
                    && row["model"]
                        .as_str()
                        .is_some_and(|model| exported.contains(model) && !owned.contains(model))
            })
        })
}

fn classify(
    client: &str,
    maps: &[&str],
    file: Option<&[u8]>,
    source: &Document,
    record: Option<&Value>,
    desired: &Value,
    target: &Path,
) -> (&'static str, Option<&'static str>) {
    let doc = source.value();
    let maps = active_maps(client, &doc, maps);
    if !doc.is_object()
        || maps
            .iter()
            .any(|k| doc.get(*k).is_some_and(|v| !v.is_object()))
    {
        return ("unsafe", Some("blocked-container"));
    }
    if let Some(record) = record.filter(|r| {
        qoder::legacy(client, r)
            && r["clientId"] == client
            && r["configPath"].as_str().map(Path::new) == Some(target)
    }) {
        let owned = match qoder::owned_rows(source, record, false) {
            Ok(owned) => owned,
            Err(reason @ ("blocked-container" | "ambiguous-selector")) => {
                return ("unsafe", Some(reason));
            }
            Err(reason) => return ("conflict", Some(reason)),
        };
        return if qoder_catalog_collision(client, &doc, desired, &owned) {
            ("conflict", Some("unowned-key"))
        } else {
            ("stale", None)
        };
    }
    if qoder_catalog_collision(client, &doc, desired, &Default::default()) {
        return ("conflict", Some("unowned-key"));
    }
    if maps.iter().all(|k| doc[k].get("opencodex").is_none())
        && !record
            .and_then(|r| paths(r, owner_maps(client, maps)))
            .is_some_and(|old| old.iter().any(|map| doc[map].get("opencodex").is_some()))
    {
        return ("absent", None);
    }
    let Some(r) = record.filter(|r| {
        r["clientId"] == client && r["configPath"].as_str().map(Path::new) == Some(target)
    }) else {
        return ("conflict", Some("unowned-key"));
    };
    let Some(owned) = paths(r, owner_maps(client, maps)) else {
        return ("conflict", Some("unowned-key"));
    };
    for &map in maps {
        if !owned.contains(&map)
            && let Some(v) = doc[map].get("opencodex")
            && v != desired_block(client, desired, map)
        {
            return ("conflict", Some("unowned-key"));
        }
    }
    let whole_matches = file.is_some_and(|b| r["fileFingerprint"] == fingerprint(b));
    let observed_hash = |sorted: bool| -> Option<String> {
        let fragments = owned
            .iter()
            .map(|name| {
                let value = source.get(name)?.get("opencodex")?.stringify(sorted);
                Some(format!("[{},{}]", json!([name, "opencodex"]), value))
            })
            .collect::<Option<Vec<_>>>()?;
        Some(fingerprint(format!("[{}]", fragments.join(",")).as_bytes()))
    };
    if !observed_hash(false).is_some_and(|h| r["blockFingerprint"] == h)
        && !observed_hash(true).is_some_and(|h| r["semanticBlockFingerprint"] == h)
    {
        return if client == "hermes" && hermes_affinity_predecessor(source, r) {
            ("stale", None)
        } else {
            ("conflict", Some("foreign-edit"))
        };
    }
    if !whole_matches && matches!(client, "gajae" | "mcode") {
        return ("conflict", Some("foreign-edit"));
    }
    if (!whole_matches && !matches!(client, "omp" | "hermes"))
        || maps
            .iter()
            .any(|m| doc[m].get("opencodex") != Some(desired_block(client, desired, m)))
        || owned.as_slice() != maps
    {
        return ("stale", None);
    }
    ("current", None)
}

fn optional_bytes(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match fs::symlink_metadata(path) {
        Ok(m) if !m.is_file() => Err("not-regular-file".into()),
        Ok(_) => {
            use std::io::Read;
            let mut f = platform::open_regular_key_file(path)?;
            let mut bytes = Vec::new();
            f.read_to_end(&mut bytes).map_err(|e| e.to_string())?;
            Ok(Some(bytes))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}
fn target_bytes(client: &str, path: &Path) -> Result<Option<Vec<u8>>, String> {
    #[cfg(unix)]
    if client == "cline" {
        return Ok(cline::Pair::read(path)?.encode());
    }
    let _ = client;
    optional_bytes(path)
}

#[cfg(unix)]
pub(crate) fn verify_droid_absent(port: u16) -> Result<(), String> {
    droid::verify_absent(&crate::client_export::destination("droid")?, port)
}

#[cfg(unix)]
pub(crate) fn verify_absent() -> Result<(), String> {
    let path = target();
    if let Some(bytes) = optional_bytes(&path)? {
        let doc = Document::parse(&bytes)?;
        if classify(
            "opencode",
            &MAPS,
            Some(&bytes),
            &doc,
            None,
            &Value::Null,
            &path,
        )
        .0 != "absent"
        {
            return Err("OpenCode has routing without a cleanup receipt".into());
        }
    }
    Ok(())
}

pub(crate) fn status(home: &Path, client: &str) -> Result<Value, String> {
    let (path, installed, maps, desired, _droid_efforts, _dsh_provider) = match client {
        "opencode" => {
            let path = target();
            let installed = path.parent().is_some_and(Path::is_dir);
            (
                path,
                installed,
                MAPS.as_slice(),
                opencode::config(home, None, true)?,
                None::<std::collections::BTreeMap<String, Vec<String>>>,
                None::<Document>,
            )
        }
        #[cfg(unix)]
        "pi" | "prime" | "omo" | "gentle-shell" | "commandcode" | "kilo" | "gajae" | "mcode"
        | "omp" | "hermes" | "zcode" | "qoder" | "qoder-cn" | "workbuddy" | "workbuddy-ai"
        | "cline" | "t3code" | "openclaw" | "raycast" | "kimi" | "droid" | "dsh" => {
            let connection = crate::managed_link::HomeRead::open(home)?;
            let models = crate::model_roster::fetch(&connection)?
                .iter()
                .map(|m| m.export())
                .collect::<Vec<_>>();
            connection.verify()?;
            let provider = crate::client_export::provider_config(home, client, &models, None)?;
            let dsh_provider = (client == "dsh")
                .then(|| dsh::desired(&provider))
                .transpose()?;
            (
                provider_path(&home.join("integrations"), client)?,
                crate::route_installation::installed(client),
                &["providers"][..],
                provider.config,
                provider.droid_efforts,
                dsh_provider,
            )
        }
        _ => return Err(format!("unsupported integration {client}")),
    };
    let dir = home.join("integrations");
    let records: Value = match optional_bytes(&dir.join("records.json"))? {
        None => json!({}),
        Some(bytes) => {
            serde_json::from_slice(&bytes).map_err(|_| "invalid integration ownership records")?
        }
    };
    let r = records
        .as_object()
        .ok_or("invalid integration ownership records")?
        .get(client);
    #[cfg(unix)]
    if client == "cline"
        && (cline::stock_pending(&dir, &path)
            .try_exists()
            .map_err(|e| e.to_string())?
            || dir
                .join("native-cline-pending.json")
                .try_exists()
                .map_err(|e| e.to_string())?)
    {
        return Ok(
            json!({"clientId":client,"state":"unsafe","reason":"pending-operation","installed":installed,"configPath":path}),
        );
    }
    let (state, reason) = match target_bytes(client, &path) {
        Err(_) => ("unsafe", Some("not-regular-file")),
        #[cfg(unix)]
        Ok(None)
            if client == "droid"
                && droid::verify_precedence(
                    &path,
                    desired["customModels"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .cloned(),
                )
                .is_err() =>
        {
            ("unsafe", Some("factory-settings-precedence"))
        }
        Ok(None) => ("absent", None),
        #[cfg(unix)]
        Ok(Some(bytes)) if client == "openclaw" => {
            if r.is_some_and(|r| r["configPath"].as_str().map(Path::new) != Some(&path)) {
                ("conflict", Some("unowned-key"))
            } else {
                openclaw::classify(&bytes, r, &desired)
            }
        }
        #[cfg(unix)]
        Ok(Some(bytes)) if client == "kimi" => {
            if r.is_some_and(|r| r["configPath"].as_str().map(Path::new) != Some(&path)) {
                ("conflict", Some("unowned-key"))
            } else if let Ok(doc) = std::str::from_utf8(&bytes)
                .map_err(|_| "encoding".to_owned())
                .and_then(kimi::parse)
            {
                kimi::classify(&doc, r, &desired)
            } else {
                ("unsafe", Some("unparseable"))
            }
        }
        Ok(Some(bytes)) => match parse_target(client, &bytes) {
            #[cfg(unix)]
            Ok(doc)
                if client == "zcode"
                    && crate::client_export::zcode::Target::resolve(
                        &platform::resolve_user_home(),
                    )?
                    .store
                        == path =>
            {
                zcode::classify(&doc, &bytes, r, &desired)
            }
            #[cfg(unix)]
            Ok(doc) if workbuddy::client(client) || client == "cline" => {
                if r.is_some_and(|r| r["configPath"].as_str().map(Path::new) != Some(&path)) {
                    ("conflict", Some("unowned-key"))
                } else {
                    if client == "cline" {
                        cline::classify(&doc, &bytes, r, &desired)
                    } else {
                        workbuddy::classify(&doc, &bytes, r, &desired)
                    }
                }
            }
            #[cfg(unix)]
            Ok(doc) if client == "dsh" => {
                if r.is_some_and(|r| r["configPath"].as_str().map(Path::new) != Some(&path)) {
                    ("conflict", Some("unowned-key"))
                } else {
                    dsh::classify(
                        &doc,
                        r,
                        _dsh_provider.as_ref(),
                        dsh::Target::discover()?.path(&path)?,
                    )
                }
            }
            #[cfg(unix)]
            Ok(doc) if client == "droid" => {
                if r.is_some_and(|r| r["configPath"].as_str().map(Path::new) != Some(&path)) {
                    ("conflict", Some("unowned-key"))
                } else {
                    let view = droid::Reconciliation::new(
                        &doc,
                        &bytes,
                        r,
                        &desired,
                        _droid_efforts.as_ref(),
                    );
                    let guard = || {
                        view.verify_written_rows(&path)?;
                        droid::verify_precedence(&path, droid::recorded_rows(&doc, r)?)
                    };
                    if matches!(view.state, "current" | "stale" | "absent") && guard().is_err() {
                        ("unsafe", Some("factory-settings-precedence"))
                    } else {
                        (view.state, view.reason)
                    }
                }
            }
            #[cfg(unix)]
            Ok(doc) if client == "raycast" => {
                if r.is_some_and(|r| r["configPath"].as_str().map(Path::new) != Some(&path)) {
                    ("conflict", Some("unowned-key"))
                } else {
                    raycast::classify(&doc, &bytes, r, &desired)
                }
            }
            Ok(doc) => classify(client, maps, Some(&bytes), &doc, r, &desired, &path),
            Err(_) => ("unsafe", Some("unparseable")),
        },
    };
    #[cfg(unix)]
    let issue = (client == "kilo")
        .then(|| kilo::inspect(&path).err())
        .flatten();
    #[cfg(unix)]
    let (state, reason) = issue.as_ref().map_or((state, reason), |issue| {
        let (state, why) = issue.state();
        (state, Some(why))
    });
    let count = match fs::read_dir(dir.join("snapshots").join(client)) {
        Ok(it) => it.filter_map(Result::ok).count() as i64,
        Err(e) if e.kind() == ErrorKind::NotFound => 0,
        Err(_) => -1,
    };
    let maintenance: Value = optional_bytes(&dir.join("maintenance.json"))?
        .and_then(|v| serde_json::from_slice(&v).ok())
        .unwrap_or_default();
    let mut row = json!({"clientId":client,"state":state,"installed":installed,"configPath":path,"snapshotCount":count,"retentionDegraded":!(0..=10).contains(&count) || maintenance["pruneFailures"].get(client).is_some()});
    #[cfg(unix)]
    if let Some(issue) = issue {
        issue.details(&mut row);
    }
    #[cfg(unix)]
    if client == "zcode" {
        let target = crate::client_export::zcode::Target::resolve(&platform::resolve_user_home())?;
        if target.store_present && path != target.store {
            row["supersededBy"] = json!(target.store);
            row["supersededReason"] = if target.established {
                "owned-config-file"
            } else {
                "unestablished-schema"
            }
            .into();
        }
    }
    #[cfg(unix)]
    if client == "dsh" {
        let target = dsh::Target::discover()?;
        if let Some(issue) = target.select(r)?.issue
            && path != target.profile
        {
            row["supersededBy"] = json!(target.profile);
            row["supersededReason"] = issue.into();
            if issue == "missing-store" {
                row["missingStoreDocument"] = "[]".into();
            }
        }
    }
    if let Some(v) = reason {
        row["reason"] = v.into();
    }
    if let Some(record) = r {
        for (key, field) in [("opId", "lastOpId"), ("appliedAt", "appliedAt")] {
            if let Some(v) = record[key].as_str() {
                row[field] = v.into();
            }
        }
    }
    Ok(row)
}

#[cfg(unix)]
mod writer {
    use super::*;
    use crate::{managed_link::HomeRead, mutation_lock::MutationLock, route_intent};
    use std::{
        fs::OpenOptions,
        io::{BufRead, BufReader, Write},
        os::unix::fs::{MetadataExt, OpenOptionsExt},
        time::{Duration, Instant},
    };

    struct WriterLock {
        path: PathBuf,
        inode: u64,
        _lease: fs::File,
    }
    const NATIVE_LOCK: &str = "ocx-rust-opencode/1";
    impl WriterLock {
        fn exclusive(file: &fs::File) -> bool {
            use std::os::fd::AsRawFd;
            // SAFETY: flock takes a live descriptor and does not retain its address.
            unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 }
        }
        fn reclaim(path: &Path) -> Result<bool, String> {
            use std::io::Read;
            let Ok(f) = platform::open_regular_key_file(path) else {
                return Ok(false);
            };
            if !Self::exclusive(&f) {
                return Ok(false);
            }
            let m = f.metadata().map_err(|e| e.to_string())?;
            if m.len() > 100 {
                return Ok(false);
            }
            let mut owner = String::new();
            (&f).take(101)
                .read_to_string(&mut owner)
                .map_err(|e| e.to_string())?;
            if owner.lines().nth(1) != Some(NATIVE_LOCK) {
                return Ok(false);
            }
            if !fs::symlink_metadata(path).is_ok_and(|v| v.dev() == m.dev() && v.ino() == m.ino()) {
                return Ok(false);
            }
            fs::remove_file(path).map_err(|e| e.to_string())?;
            Ok(true)
        }
        fn acquire(target: &Path) -> Result<Self, String> {
            let mut name = target.as_os_str().to_owned();
            name.push(".lock");
            let path = PathBuf::from(name);
            let mut unique = path.as_os_str().to_owned();
            unique.push(format!(".{}", platform::random_hex(12)?));
            let tmp = PathBuf::from(unique);
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .read(true)
                .mode(0o600)
                .open(&tmp)
                .map_err(|e| e.to_string())?;
            let result = (|| {
                if !Self::exclusive(&file) {
                    return Err("could not lock private lease".into());
                }
                writeln!(file, "{}\n{NATIVE_LOCK}", std::process::id())
                    .and_then(|_| file.sync_all())
                    .map_err(|e| e.to_string())?;
                let inode = file.metadata().map_err(|e| e.to_string())?.ino();
                let end = Instant::now() + Duration::from_secs(2);
                loop {
                    match fs::hard_link(&tmp, &path) {
                        Ok(()) => {
                            return Ok(Self {
                                path,
                                inode,
                                _lease: file,
                            });
                        }
                        Err(e) if e.kind() == ErrorKind::AlreadyExists && Instant::now() < end => {
                            if !Self::reclaim(&path)? {
                                std::thread::sleep(Duration::from_millis(40));
                            }
                        }
                        Err(e) => return Err(format!("OpenCode writer lock: {e}")),
                    }
                }
            })();
            let _ = fs::remove_file(tmp);
            result
        }
    }
    impl Drop for WriterLock {
        fn drop(&mut self) {
            if fs::symlink_metadata(&self.path).is_ok_and(|m| m.ino() == self.inode) {
                let _ = fs::remove_file(&self.path);
            }
        }
    }

    pub(crate) fn valid_owner(client: &str, r: &Value) -> bool {
        let text = |v: &Value| v.as_str().is_some_and(|s| !s.is_empty());
        let hash = |v: &Value| {
            v.as_str().is_some_and(|s| {
                s.len() == 16
                    && s.bytes()
                        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            })
        };
        let paths = |v: &Value| {
            v.as_array().is_some_and(|a| {
                a.iter().all(|p| {
                    p.as_array()
                        .is_some_and(|keys| !keys.is_empty() && keys.iter().all(text))
                })
            })
        };
        r["clientId"] == client
            && !client.is_empty()
            && text(&r["configPath"])
            && text(&r["opId"])
            && r["appliedAt"]
                .as_str()
                .is_some_and(|s| chrono::DateTime::parse_from_rfc3339(s).is_ok())
            && hash(&r["fileFingerprint"])
            && hash(&r["blockFingerprint"])
            && r.get("modelNames")
                .is_none_or(|v| matches!(v.as_str(), Some("routed" | "alias")))
            && paths(&r["fragmentPaths"])
            && !r["fragmentPaths"].as_array().unwrap().is_empty()
            && [
                "semanticBlockFingerprint",
                "protectedBlockFingerprint",
                "semanticProtectedBlockFingerprint",
                "sourceMissingTrailingNewlineFingerprint",
            ]
            .iter()
            .all(|k| r.get(k).is_none_or(hash))
            && r.get("refreshablePaths").is_none_or(paths)
            && r.get("createdContainers")
                .is_none_or(|v| v.as_array().is_some_and(|a| a.iter().all(Value::is_string)))
    }

    pub(crate) fn read_records(dir: &Path) -> Result<Value, String> {
        let Some(bytes) = optional_bytes(&dir.join("records.json"))? else {
            return Ok(json!({}));
        };
        let records = Document::parse(&bytes)?.value();
        if !records
            .as_object()
            .is_some_and(|o| o.iter().all(|(id, row)| valid_owner(id, row)))
        {
            return Err("invalid integration ownership records".into());
        }
        Ok(records)
    }
    fn digest(v: Option<&[u8]>) -> Value {
        v.map(|b| Value::String(platform::sha256_hex(b)))
            .unwrap_or(Value::Null)
    }
    fn uuid() -> Result<String, String> {
        let mut s = platform::random_hex(16)?.into_bytes();
        s[12] = b'4';
        s[16] = b"89ab"[(s[16] as usize) % 4];
        let s = String::from_utf8(s).unwrap();
        Ok(format!(
            "{}-{}-{}-{}-{}",
            &s[..8],
            &s[8..12],
            &s[12..16],
            &s[16..20],
            &s[20..]
        ))
    }
    fn journal_contains(dir: &Path, id: &str) -> Result<bool, String> {
        let f = match fs::File::open(dir.join("journal.jsonl")) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e.to_string()),
        };
        for line in BufReader::new(f).lines() {
            let line = line.map_err(|e| e.to_string())?;
            if serde_json::from_str::<Value>(&line).is_ok_and(|v| v["opId"] == id) {
                return Ok(true);
            }
        }
        Ok(false)
    }
    fn recover_stock_cline(client: &str, dir: &Path, path: &Path) -> Result<(), String> {
        if client != "cline" {
            return Ok(());
        }
        let marker = cline::stock_pending(dir, path);
        if optional_bytes(&marker)?.is_none() {
            return Ok(());
        }
        if optional_bytes(&dir.join("native-cline-pending.json"))?.is_some() {
            return Err("Cline has overlapping unfinished operations".into());
        }
        let mut records = read_records(dir)?;
        if let Some(record) = cline::stock_recovery(dir, path, &records[client])? {
            if records[client] != record {
                if record.is_null() {
                    records.as_object_mut().unwrap().remove(client);
                } else {
                    records[client] = record;
                }
                platform::write_private_atomic(
                    &dir.join("records.json"),
                    records.to_string().as_bytes(),
                )?;
            }
            fs::remove_file(marker).map_err(|e| e.to_string())?;
            platform::sync_parent_directory(dir)?;
        }
        Ok(())
    }

    fn finish(client: &str, dir: &Path, path: &Path, tx: &Value) -> Result<(), String> {
        let id = tx["entry"]["opId"]
            .as_str()
            .ok_or("invalid pending integration operation")?;
        if tx["version"] != 1
            || tx["entry"]["clientId"] != client
            || tx["entry"]["configPath"].as_str().map(Path::new) != Some(path)
            || id.len() != 36
            || !id.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-')
        {
            return Err("invalid pending integration identity".into());
        }
        if client == "cline"
            && (crate::client_export::destination(client)? != path
                || !cline::record_for_path(&tx["record"], path)
                || !cline::record_for_path(&tx["entry"]["priorRecord"], path))
        {
            return Err("invalid pending Cline ownership or destination".into());
        }
        let pending = dir.join(format!("native-{client}-pending.json"));
        let mut current = target_bytes(client, path)?;
        let mut records = read_records(dir)?;
        if client == "cline"
            && digest(current.as_deref()) != tx["before"]
            && digest(current.as_deref()) != tx["after"]
        {
            let pair = cline::Pair::decode(current.as_deref())?;
            if tx["clineBefore"].as_array().is_none_or(|a| a.len() != 2)
                || tx["clineAfter"].as_array().is_none_or(|a| a.len() != 2)
                || !pair.matches_each(&tx["clineBefore"], &tx["clineAfter"])
                || records[client] != tx["entry"]["priorRecord"]
                || journal_contains(dir, id)?
            {
                return Err("Cline settings changed during recovery".into());
            }
            let backup = snapshot_path(client, dir, &tx["entry"])?
                .map(|path| optional_bytes(&path))
                .transpose()?
                .flatten();
            if digest(backup.as_deref()) != tx["before"] {
                return Err("Cline recovery snapshot missing or changed".into());
            }
            let before = cline::Pair::decode(backup.as_deref())?;
            if before.digests() != tx["clineBefore"] {
                return Err("Cline recovery snapshot does not match transaction".into());
            }
            pair.write(&before, path)?;
            current = target_bytes(client, path)?;
        }
        let observed = digest(current.as_deref());
        if observed != tx["after"] {
            if observed == tx["before"]
                && records[client] == tx["entry"]["priorRecord"]
                && !journal_contains(dir, id)?
            {
                let snapshot = dir.join("snapshots").join(client).join(id);
                if let Some(bytes) = optional_bytes(&snapshot)? {
                    if digest(Some(&bytes)) != tx["before"] {
                        return Err("pending integration snapshot changed".into());
                    }
                    fs::remove_file(snapshot).map_err(|e| e.to_string())?;
                }
                fs::remove_file(pending).map_err(|e| e.to_string())?;
                return Ok(());
            }
            return Err("integration changed during recovery".into());
        }
        match snapshot_path(client, dir, &tx["entry"])? {
            Some(p) => {
                let backup = optional_bytes(&p)?;
                if backup.is_none()
                    && observed == tx["before"]
                    && current.is_some()
                    && records[client] == tx["entry"]["priorRecord"]
                    && !journal_contains(dir, id)?
                {
                    // A byte-identical restore can stop before its backup is written.
                    platform::write_private_atomic(&p, current.as_deref().unwrap())?;
                } else if backup.is_none() || digest(backup.as_deref()) != tx["before"] {
                    return Err("pending integration backup missing or changed".into());
                }
            }
            None if !tx["before"].is_null() => {
                return Err("pending integration backup reference missing".into());
            }
            _ => {}
        }
        if records[client] != tx["record"] {
            if records[client] != tx["entry"]["priorRecord"] {
                return Err("integration ownership changed during recovery".into());
            }
            if tx["record"].is_null() {
                records.as_object_mut().unwrap().remove(client);
            } else {
                records[client] = tx["record"].clone();
            }
            platform::write_private_atomic(
                &dir.join("records.json"),
                records.to_string().as_bytes(),
            )?;
        }
        if !journal_contains(dir, id)? {
            let mut f = OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(dir.join("journal.jsonl"))
                .map_err(|e| e.to_string())?;
            let line = format!("\n{}\n", tx["entry"]);
            f.write_all(line.as_bytes())
                .and_then(|()| f.sync_all())
                .map_err(|e| e.to_string())?;
        }
        fs::remove_file(pending).map_err(|e| e.to_string())?;
        platform::sync_parent_directory(dir)?;
        if let Err(e) = prune(client, dir) {
            eprintln!("{client} snapshot retention pending: {e}");
        }
        Ok(())
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum ConflictPolicy {
        Preserve,
        RecoverOwned,
        Overwrite,
    }
    // The caller serializes app writes with the lifecycle and config locks.
    pub(crate) fn disable_provider_file(store: &Path, client: &str) -> Result<(), String> {
        let path = provider_path(store, client)?;
        reconcile_provider_file(store, client, &path, None, false).map(|_| ())
    }
    pub(crate) fn reconcile_provider_file(
        store: &Path,
        client: &str,
        path: &Path,
        desired: Option<&crate::client_export::ProviderDocument>,
        overwrite: bool,
    ) -> Result<Option<&'static str>, String> {
        if provider_path(store, client)? != path {
            return Err(format!("{client} destination changed before apply"));
        }
        let outcome = write_provider_maps(
            client,
            desired,
            store,
            path,
            desired.map_or(&Value::Null, |d| &d.config),
            desired.is_some(),
            (
                if overwrite {
                    ConflictPolicy::Overwrite
                } else {
                    ConflictPolicy::Preserve
                },
                &|| Ok(()),
            ),
        )?;
        if desired.is_none() && read_records(store)?.get(client).is_some() {
            return Err(format!("{client} conflict: owned configuration is missing"));
        }
        Ok(if outcome["changed"] == true {
            Some("ok")
        } else if outcome["state"] == "stale" && client == "hermes" {
            Some(
                "Hermes session affinity requires Apply in Integrations; refresh left the configuration unchanged",
            )
        } else if outcome["state"] == "current" {
            Some("already applied")
        } else {
            None
        })
    }

    pub(crate) fn reconcile_aside_profile(
        accounts: &crate::aside_profiles::Accounts,
        scope: &crate::aside_profiles::Scope<'_>,
        desired: Option<&crate::client_export::ProviderDocument>,
        overwrite: bool,
        recovery: Option<&crate::client_export::ProviderDocument>,
    ) -> Result<Value, String> {
        let path = &scope.profile.catalog;
        scope.boundary.verify(accounts, scope.profile)?;
        let _writer = WriterLock::acquire(path)?;
        let verify_store = scope.pin_store()?;
        let verify = || {
            verify_store()?;
            scope.boundary.verify(accounts, scope.profile)
        };
        let write = |provider: Option<&crate::client_export::ProviderDocument>, policy| {
            write_provider_maps(
                "aside",
                provider,
                &scope.store,
                path,
                provider.map_or(&Value::Null, |p| &p.config),
                provider.is_some(),
                (policy, &verify),
            )
        };
        let result = match write(
            desired,
            if overwrite {
                ConflictPolicy::Overwrite
            } else {
                ConflictPolicy::Preserve
            },
        ) {
            Err(message) if message == "aside conflict: foreign-edit" && recovery.is_some() => {
                write(recovery, ConflictPolicy::RecoverOwned)?;
                write(None, ConflictPolicy::Preserve)
            }
            result => result,
        }?;
        if desired.is_none() && read_records(&scope.store)?.get("aside").is_some() {
            return Err("aside conflict: owned configuration is missing".into());
        }
        Ok(result)
    }

    fn mutate(dir: &Path, path: &Path, desired: &Value, enabled: bool) -> Result<Value, String> {
        write_contribution(dir, path, desired, enabled, ConflictPolicy::Preserve)
    }
    fn write_contribution(
        dir: &Path,
        path: &Path,
        desired: &Value,
        enabled: bool,
        policy: ConflictPolicy,
    ) -> Result<Value, String> {
        write_provider_maps(
            "opencode",
            None,
            dir,
            path,
            desired,
            enabled,
            (policy, &|| Ok(())),
        )
    }

    fn lock_dsh(path: &Path) -> Result<(WriterLock, Option<WriterLock>), String> {
        let target = dsh::Target::discover()?;
        target.bound(path)?;
        let legacy = WriterLock::acquire(&target.legacy)?;
        let profile = (path == target.profile)
            .then(|| WriterLock::acquire(&target.manifest))
            .transpose()?;
        Ok((legacy, profile))
    }

    fn write_provider_maps(
        client: &str,
        provider: Option<&crate::client_export::ProviderDocument>,
        dir: &Path,
        path: &Path,
        desired: &Value,
        enabled: bool,
        (policy, verify): (ConflictPolicy, &dyn Fn() -> Result<(), String>),
    ) -> Result<Value, String> {
        verify()?;
        if client == "t3code" && enabled {
            crate::client_export::validate_t3code(
                dir.parent().ok_or("missing OpenCodex home")?,
                true,
            )?;
        }
        let model_names = provider.and_then(|p| p.model_names);
        let _client_lock = if matches!(client, "commandcode" | "mcode" | "cline")
            && path.parent().is_some_and(Path::is_dir)
        {
            Some(WriterLock::acquire(path)?)
        } else {
            None
        };
        let _dsh_locks = if client == "dsh" && path.parent().is_some_and(Path::is_dir) {
            Some(lock_dsh(path)?)
        } else {
            None
        };
        recover_stock_cline(client, dir, path)?;
        let pending = dir.join(format!("native-{client}-pending.json"));
        if let Some(bytes) = optional_bytes(&pending)? {
            let tx = Document::parse(&bytes)?.value();
            finish(client, dir, path, &tx)?;
        }
        let records = read_records(dir)?;
        if client != "opencode" {
            if (enabled || (workbuddy::client(client) && records.get(client).is_some()))
                && records.as_object().unwrap().iter().any(|(other, record)| {
                    other != client && record["configPath"].as_str().map(Path::new) == Some(path)
                })
            {
                return Err(format!(
                    "{client} conflict: destination is owned by another integration"
                ));
            }
            if client == "dsh" {
                let prior = records.get(client);
                let target = dsh::Target::discover()?;
                let selected = target.select(prior)?;
                let fragment = target.path(path)?;
                if selected.path != path
                    || prior.is_some_and(|owner| {
                        owner["configPath"].as_str().map(Path::new) != Some(path)
                            || !dsh::valid_paths(owner, fragment)
                    })
                {
                    return Err("dsh conflict: route ownership names a different target".into());
                }
                if !enabled && prior.is_none() {
                    return Ok(json!({"client":client,"changed":false,"state":"absent"}));
                }
                if enabled {
                    crate::client_export::validate_dsh(
                        dir.parent().ok_or("missing OpenCodex home")?,
                    )?;
                    if let Some(issue) = selected.issue {
                        return Err(format!(
                            "DSH Desktop profile {}: {issue}",
                            target.profile.display()
                        ));
                    }
                }
                let before = optional_bytes(path)?;
                let doc = yaml::parse(before.as_deref().unwrap_or_default())?;
                let desired = provider.map(dsh::desired).transpose()?;
                let (state, reason) = dsh::classify(&doc, prior, desired.as_ref(), fragment);
                if state == "unsafe"
                    || (state == "conflict"
                        && (!enabled
                            || policy == ConflictPolicy::Preserve
                            || (policy == ConflictPolicy::RecoverOwned && prior.is_none())))
                {
                    return Err(format!(
                        "dsh {state}: {}",
                        reason.unwrap_or("ownership unavailable")
                    ));
                }
                if (enabled && state == "current") || (!enabled && state == "absent") {
                    return Ok(json!({"client":client,"changed":false,"state":state}));
                }
                let change =
                    dsh::change(before.as_deref(), &doc, fragment, prior, desired.as_ref())?;
                return commit_provider_change(
                    client,
                    dir,
                    path,
                    before.as_deref(),
                    prior,
                    state,
                    change,
                );
            }
            if client == "droid" {
                let prior = records.get(client);
                if prior.is_some_and(|r| {
                    !valid_owner(client, r)
                        || r["configPath"].as_str().map(Path::new) != Some(path)
                        || !droid::valid_paths(r)
                }) {
                    return Err("droid conflict: invalid route ownership".into());
                }
                if !enabled && prior.is_none() {
                    return Ok(json!({"client":client,"changed":false,"state":"absent"}));
                }
                if enabled {
                    crate::client_export::validate_droid(
                        dir.parent().ok_or("missing OpenCodex home")?,
                    )?;
                }
                let before = optional_bytes(path)?;
                let raw = before.as_deref().unwrap_or(b"{}");
                let doc = Document::parse(raw)?;
                let view = droid::Reconciliation::new(
                    &doc,
                    raw,
                    prior,
                    desired,
                    provider.and_then(|p| p.droid_efforts.as_ref()),
                );
                let (state, reason) = (view.state, view.reason);
                if state == "unsafe"
                    || (state == "conflict"
                        && (!enabled
                            || policy == ConflictPolicy::Preserve
                            || (policy == ConflictPolicy::RecoverOwned && prior.is_none())))
                {
                    return Err(format!(
                        "droid {state}: {}",
                        reason.unwrap_or("ownership unavailable")
                    ));
                }
                if enabled {
                    view.verify_written_rows(path)?;
                } else {
                    droid::verify_precedence(path, droid::recorded_rows(&doc, prior)?)?;
                }
                if (enabled && state == "current") || (!enabled && state == "absent") {
                    return Ok(json!({"client":client,"changed":false,"state":state}));
                }
                let change = view.merge(&doc, prior, enabled)?;
                return commit_provider_change(
                    client,
                    dir,
                    path,
                    before.as_deref(),
                    prior,
                    state,
                    change,
                );
            }
            if client == "kimi" {
                let prior = records.get(client);
                if prior.is_some_and(|r| {
                    r["configPath"].as_str().map(Path::new) != Some(path)
                        || kimi::recorded(r).is_none()
                }) {
                    return Err("kimi conflict: route ownership names a different target".into());
                }
                if enabled {
                    crate::client_export::validate_kimi(
                        dir.parent().ok_or("missing OpenCodex home")?,
                    )?;
                } else if prior.is_none() {
                    return Ok(json!({"client":client,"changed":false,"state":"absent"}));
                }
                let before = optional_bytes(path)?;
                let raw = std::str::from_utf8(before.as_deref().unwrap_or_default())
                    .map_err(|_| "invalid Kimi Code encoding")?;
                let source = kimi::parse(raw)?;
                let (state, reason) = kimi::classify(&source, prior, desired);
                if state == "unsafe"
                    || (state == "conflict"
                        && (!enabled
                            || policy == ConflictPolicy::Preserve
                            || (policy == ConflictPolicy::RecoverOwned && prior.is_none())))
                {
                    return Err(format!(
                        "kimi {state}: {}",
                        reason.unwrap_or("ownership unavailable")
                    ));
                }
                if (enabled && state == "current") || (!enabled && state == "absent") {
                    return Ok(json!({"client":client,"changed":false,"state":state}));
                }
                let change = kimi::merge(raw, &source, prior, enabled.then_some(desired))?;
                return commit_provider_change(
                    client,
                    dir,
                    path,
                    before.as_deref(),
                    prior,
                    state,
                    change,
                );
            }
            if client == "raycast" {
                let prior = records.get(client);
                if prior.is_some_and(|r| {
                    r["configPath"].as_str().map(Path::new) != Some(path)
                        || !raycast::valid_paths(r)
                }) {
                    return Err("raycast conflict: route ownership names a different target".into());
                }
                if enabled {
                    crate::client_export::validate_raycast(
                        dir.parent().ok_or("missing OpenCodex home")?,
                    )?;
                } else if prior.is_none() {
                    return Ok(json!({"client":client,"changed":false,"state":"absent"}));
                }
                let before = optional_bytes(path)?;
                let raw = before.as_deref().unwrap_or_default();
                let source = parse_target(client, raw)?;
                let (state, reason) = raycast::classify(&source, raw, prior, desired);
                if state == "unsafe"
                    || (state == "conflict"
                        && (!enabled
                            || policy == ConflictPolicy::Preserve
                            || (policy == ConflictPolicy::RecoverOwned && prior.is_none())))
                {
                    return Err(format!(
                        "raycast {state}: {}",
                        reason.unwrap_or("ownership unavailable")
                    ));
                }
                if (enabled && state == "current") || (!enabled && state == "absent") {
                    return Ok(json!({"client":client,"changed":false,"state":state}));
                }
                let document = provider
                    .and_then(|p| p.yaml.as_deref())
                    .map(|text| yaml::parse(text.as_bytes()))
                    .transpose()?;
                if enabled && document.is_none() {
                    return Err("missing Raycast YAML".into());
                }
                let change = raycast::merge(source, prior, document.as_ref())?;
                return commit_provider_change(
                    client,
                    dir,
                    path,
                    before.as_deref(),
                    prior,
                    state,
                    change,
                );
            }
            if client == "openclaw" {
                let prior = records.get(client);
                if prior.is_some_and(|r| {
                    r["configPath"].as_str().map(Path::new) != Some(path)
                        || !openclaw::valid_paths(r)
                }) {
                    return Err(
                        "openclaw conflict: route ownership names a different target".into(),
                    );
                }
                if !enabled && prior.is_none() {
                    return Ok(json!({"client":client,"changed":false,"state":"absent"}));
                }
                let before = optional_bytes(path)?;
                let raw = before.as_deref().unwrap_or_default();
                let (state, reason) = openclaw::classify(raw, prior, desired);
                if state == "unsafe"
                    || (state == "conflict"
                        && (!enabled
                            || policy == ConflictPolicy::Preserve
                            || (policy == ConflictPolicy::RecoverOwned && prior.is_none())))
                {
                    return Err(format!(
                        "openclaw {state}: {}",
                        reason.unwrap_or("ownership unavailable")
                    ));
                }
                if (enabled && state == "current") || (!enabled && state == "absent") {
                    return Ok(json!({"client":client,"changed":false,"state":state}));
                }
                let change = openclaw::merge(raw, prior, enabled.then_some(desired))?;
                return commit_provider_change(
                    client,
                    dir,
                    path,
                    before.as_deref(),
                    prior,
                    state,
                    change,
                );
            }
            if client == "cline" {
                let prior = records.get(client);
                if prior.is_some_and(|r| {
                    r["configPath"].as_str().map(Path::new) != Some(path) || !cline::valid_paths(r)
                }) {
                    return Err("cline conflict: route ownership names a different target".into());
                }
                if !enabled && prior.is_none() {
                    return Ok(json!({"client":client,"changed":false,"state":"absent"}));
                }
                let before = target_bytes(client, path)?;
                let raw = before.as_deref().unwrap_or_default();
                let doc = cline::parse(raw)?;
                let (state, reason) = cline::classify(&doc, raw, prior, desired);
                if state == "conflict"
                    && (!enabled
                        || policy == ConflictPolicy::Preserve
                        || (policy == ConflictPolicy::RecoverOwned && prior.is_none()))
                {
                    return Err(format!(
                        "cline conflict: {}",
                        reason.unwrap_or("ownership unavailable")
                    ));
                }
                if (enabled && state == "current") || (!enabled && state == "absent") {
                    return Ok(json!({"client":client,"changed":false,"state":state}));
                }
                let change = cline::merge(&doc, prior, enabled.then_some(desired))?;
                return commit_provider_change(
                    client,
                    dir,
                    path,
                    before.as_deref(),
                    prior,
                    state,
                    change,
                );
            }
            if workbuddy::client(client) {
                let prior = records.get(client);
                if prior.is_some_and(|r| r["configPath"].as_str().map(Path::new) != Some(path)) {
                    return Err(format!(
                        "{client} conflict: route ownership names a different target"
                    ));
                }
                if !enabled && prior.is_none() {
                    return Ok(json!({"client":client,"changed":false,"state":"absent"}));
                }
                let before = optional_bytes(path)?;
                let raw = before.as_deref().unwrap_or(b"{}");
                let doc = Document::parse(raw)?;
                if enabled {
                    workbuddy::validate(&doc, desired)?;
                }
                let (state, reason) = workbuddy::classify(&doc, raw, prior, desired);
                if state == "unsafe"
                    || (state == "conflict" && (!enabled || policy != ConflictPolicy::Overwrite))
                {
                    return Err(format!(
                        "{client} {state}: {}",
                        reason.unwrap_or("ownership unavailable")
                    ));
                }
                if (enabled && state == "current") || (!enabled && state == "absent") {
                    return Ok(json!({"client":client,"changed":false,"state":state}));
                }
                let change = workbuddy::merge(&doc, prior, enabled.then_some(desired))?;
                return commit_provider_change(
                    client,
                    dir,
                    path,
                    before.as_deref(),
                    prior,
                    state,
                    change,
                );
            }
            if client == "zcode" {
                let target =
                    crate::client_export::zcode::Target::resolve(&platform::resolve_user_home())?;
                let prior = records.get(client);
                if prior.is_some_and(|r| r["configPath"].as_str().map(Path::new) != Some(path)) {
                    return Err("ZCode ownership moved before apply".into());
                }
                if target.store == path {
                    if !target.established {
                        return Err("ZCode personal store schema is unestablished".into());
                    }
                    let before = optional_bytes(path)?.ok_or("missing ZCode store")?;
                    let source = Document::parse(&before)?;
                    let (state, reason) = zcode::classify(&source, &before, prior, desired);
                    if state == "unsafe"
                        || (state == "conflict"
                            && (!enabled
                                || policy == ConflictPolicy::Preserve
                                || (prior.is_none() && policy == ConflictPolicy::RecoverOwned)))
                    {
                        return Err(format!(
                            "zcode {state}: {}",
                            reason.unwrap_or("unowned-key")
                        ));
                    }
                    if (enabled && state == "current")
                        || (!enabled && (prior.is_none() || state == "absent"))
                    {
                        return Ok(json!({"client":client,"changed":false,"state":state}));
                    }
                    let change = zcode::merge(&source, prior, enabled.then_some(desired))?;
                    return commit_provider_change(
                        client,
                        dir,
                        path,
                        Some(&before),
                        prior,
                        state,
                        change,
                    );
                }
            }
            if let Some(r) = records.get(client)
                && (r["configPath"].as_str().map(Path::new) != Some(path)
                    || (!qoder::legacy(client, r)
                        && paths(r, owner_maps(client, &["providers"])).is_none()))
            {
                return Err(format!(
                    "{client} conflict: route ownership names a different target"
                ));
            }
        }
        if client == "kilo" {
            if kilo::bound_path(records.get(client)) != path {
                return Err("kilo destination changed before apply".into());
            }
            if enabled {
                kilo::verify(path)?;
            }
        }
        if client == "zcode" {
            crate::client_export::zcode::Target::resolve(&platform::resolve_user_home())?
                .verify_legacy(path, enabled)?;
        }
        let prior = records.get(client);
        if !enabled && prior.is_none() {
            return Ok(json!({"client":client,"changed":false,"state":"absent"}));
        }
        let before = optional_bytes(path)?;
        let mut source = parse_target(client, before.as_deref().unwrap_or(b"{}"))?;
        let mut doc = source.value();
        let legacy = prior.filter(|r| qoder::legacy(client, r));
        let owned_rows = legacy
            .map(|r| qoder::owned_rows(&source, r, enabled && policy == ConflictPolicy::Overwrite))
            .transpose()
            .map_err(|reason| format!("{client} conflict: {reason}"))?
            .unwrap_or_default();
        if enabled && qoder_catalog_collision(client, &doc, desired, &owned_rows) {
            return Err(format!(
                "{client} conflict: {} lists an opencodex model in modelConfigs.customModels that opencodex did not write; Qoder rejects the opencodex provider while that row exists, so remove or rename it first",
                path.display()
            ));
        }
        let maps = active_maps(
            client,
            &doc,
            if client == "opencode" {
                &MAPS
            } else {
                &["providers"]
            },
        );
        let (state, reason) = classify(
            client,
            maps,
            before.as_deref(),
            &source,
            prior,
            desired,
            path,
        );
        let owns_target = prior.is_some_and(|r| {
            r["clientId"] == client
                && r["configPath"].as_str().map(Path::new) == Some(path)
                && (legacy.is_some() || paths(r, owner_maps(client, maps)).is_some())
        });
        if policy == ConflictPolicy::RecoverOwned
            && (state != "conflict" || !enabled || !owns_target)
        {
            return Err("OpenCode ownership changed during recovery".into());
        }
        let replace = enabled
            && match policy {
                ConflictPolicy::Preserve => false,
                ConflictPolicy::RecoverOwned => owns_target,
                ConflictPolicy::Overwrite => prior.is_none() || owns_target,
            };
        if (state == "conflict" && !replace) || state == "unsafe" {
            return Err(format!(
                "{} {state}: {}",
                if client == "opencode" {
                    "OpenCode"
                } else {
                    client
                },
                reason.unwrap_or("ownership unavailable")
            ));
        }
        let mode_changed = model_names.is_some_and(|mode| {
            prior
                .and_then(|r| r["modelNames"].as_str())
                .unwrap_or("routed")
                != mode
        });
        if (enabled && state == "current" && !mode_changed) || (!enabled && state == "absent") {
            return Ok(json!({"client":client,"changed":false,"state":state}));
        }
        if client == "hermes"
            && enabled
            && state != "absent"
            && policy == ConflictPolicy::Preserve
            && let Some(record) = prior
        {
            if hermes_affinity_predecessor(&source, record) {
                return Ok(json!({"client":client,"changed":false,"state":"stale"}));
            }
            if !before
                .as_deref()
                .is_some_and(|b| record["fileFingerprint"] == fingerprint(b))
            {
                return Err("hermes conflict: the config changed after the last Apply".into());
            }
        }
        let mut created = prior
            .and_then(|r| r["createdContainers"].as_array())
            .cloned()
            .unwrap_or_default();
        if enabled
            && matches!(state, "stale" | "conflict")
            && matches!(
                client,
                "omp" | "gajae" | "mcode" | "hermes" | "qoder" | "qoder-cn" | "t3code"
            )
        {
            // Refresh computes provenance after removing the formerly owned leaf.
            // A sibling added since the last apply makes its parent user-owned.
            created.retain(|name| {
                name.as_str().is_some_and(|map| {
                    !doc[map]
                        .as_object()
                        .is_some_and(|members| members.keys().any(|key| key != "opencodex"))
                })
            });
        }
        if client == "commandcode"
            && enabled
            && let Some(old) = prior.and_then(|r| paths(r, &MAPS))
        {
            for map in old.into_iter().filter(|map| !maps.contains(map)) {
                if let Some(table) = doc[map].as_object_mut() {
                    table.remove("opencodex");
                    if table.is_empty() && created.contains(&json!(map)) {
                        doc.as_object_mut().unwrap().remove(map);
                    }
                }
                created.retain(|name| name != map);
            }
        }
        if legacy.is_some() {
            if doc["modelConfigs"]["customModels"].is_array()
                && let Document::Array(rows) = source
                    .object_child("modelConfigs")?
                    .object_child("customModels")?
            {
                rows.retain(|row| {
                    !(matches!(row.get("provider"), Some(Document::Scalar(v)) if v == "opencodex")
                        && matches!(row.get("model"), Some(Document::Scalar(v)) if v.as_str().is_some_and(|id| owned_rows.contains(id))))
                });
            }
            if let Some(rows) = doc
                .get_mut("modelConfigs")
                .and_then(|v| v.get_mut("customModels"))
                .and_then(Value::as_array_mut)
            {
                rows.retain(|row| {
                    row["provider"] != "opencodex"
                        || !row["model"]
                            .as_str()
                            .is_some_and(|id| owned_rows.contains(id))
                });
                if rows.is_empty() && created.contains(&json!("modelConfigs\0customModels")) {
                    doc["modelConfigs"]
                        .as_object_mut()
                        .unwrap()
                        .remove("customModels");
                }
            }
            if doc["modelConfigs"]
                .as_object()
                .is_some_and(|v| v.is_empty())
                && created.contains(&json!("modelConfigs"))
            {
                doc.as_object_mut().unwrap().remove("modelConfigs");
            }
            created.retain(|name| name == "providers");
        }
        if enabled {
            for &map in maps {
                if doc.get(map).is_none() {
                    doc[map] = json!({});
                    if !created.contains(&json!(map)) {
                        created.push(json!(map));
                    }
                }
                doc[map]["opencodex"] = desired_block(client, desired, map).clone();
            }
        } else {
            let owned_maps = if legacy.is_some() {
                vec!["providers"]
            } else {
                paths(
                    prior.ok_or("integration ownership unavailable")?,
                    owner_maps(client, maps),
                )
                .ok_or("invalid OpenCode ownership")?
            };
            for map in owned_maps {
                if let Some(table) = doc[map].as_object_mut() {
                    table.remove("opencodex");
                    if table.is_empty() && created.contains(&json!(map)) {
                        doc.as_object_mut().unwrap().remove(map);
                    }
                }
            }
        }
        if enabled && client == "aside" {
            *source
                .object_child("providers")?
                .object_child("opencodex")? =
                crate::aside_profiles::ordered_provider(&desired["providers"]["opencodex"]);
        }
        if enabled && matches!(client, "qoder" | "qoder-cn") {
            *source
                .object_child("providers")?
                .object_child("opencodex")? =
                qoder::provider_document(&desired["providers"]["opencodex"]);
        }
        if enabled && client == "t3code" {
            *source
                .object_child("providerInstances")?
                .object_child("opencodex")? = crate::client_export::t3code::ordered_provider(
                &desired["providerInstances"]["opencodex"],
            );
        }
        let next = if state == "current" {
            before.clone().ok_or("current provider file disappeared")?
        } else if matches!(client, "gajae" | "mcode" | "omp" | "hermes") {
            if let Some(template) = provider.and_then(|p| p.yaml.as_deref()) {
                // The stock writer replaces this whole fragment in the builder's insertion order.
                let generated = yaml::parse(template.as_bytes())?;
                if let Document::Object(root) = generated {
                    for (map, block) in root {
                        if let Document::Object(children) = block {
                            for (key, value) in children {
                                *source.object_child(&map)?.object_child(&key)? = value;
                            }
                        }
                    }
                }
            }
            let ordered = serde_json::to_vec(&crate::integration_json::Merged(&doc, Some(&source)))
                .map_err(|e| e.to_string())?;
            let ordered = Document::parse(&ordered)?;
            if matches!(client, "omp" | "hermes")
                && let Some(bytes) = before.as_deref()
            {
                yaml_source::patch(
                    bytes,
                    &ordered,
                    enabled,
                    created.contains(&json!("providers")),
                )?
            } else {
                yaml::render(&ordered).into_bytes()
            }
        } else {
            let mut next =
                serde_json::to_vec_pretty(&crate::integration_json::Merged(&doc, Some(&source)))
                    .map_err(|e| e.to_string())?;
            next.push(b'\n');
            next
        };
        let mut record = if enabled {
            let output = parse_target(client, &next)?;
            let hash = |semantic| {
                let rows: Vec<_> = maps
                    .iter()
                    .map(|m| {
                        format!(
                            "[{},{}]",
                            json!([m, "opencodex"]),
                            output
                                .get(m)
                                .unwrap()
                                .get("opencodex")
                                .unwrap()
                                .stringify(semantic)
                        )
                    })
                    .collect();
                fingerprint(format!("[{}]", rows.join(",")).as_bytes())
            };
            json!({"fragmentPaths":maps.iter().map(|k|[*k,"opencodex"]).collect::<Vec<_>>(),"createdContainers":created,"blockFingerprint":hash(false),"semanticBlockFingerprint":hash(true)})
        } else {
            Value::Null
        };
        if enabled && let Some(mode) = model_names {
            record["modelNames"] = mode.into();
        }
        commit_provider_change_checked(
            client,
            dir,
            path,
            before.as_deref(),
            prior,
            state,
            (
                ProviderChange {
                    bytes: next,
                    record,
                },
                verify,
            ),
        )
    }

    fn commit_provider_change(
        client: &str,
        dir: &Path,
        path: &Path,
        before: Option<&[u8]>,
        prior: Option<&Value>,
        state: &str,
        change: ProviderChange,
    ) -> Result<Value, String> {
        commit_provider_change_checked(
            client,
            dir,
            path,
            before,
            prior,
            state,
            (change, &|| Ok(())),
        )
    }

    fn commit_provider_change_checked(
        client: &str,
        dir: &Path,
        path: &Path,
        before: Option<&[u8]>,
        prior: Option<&Value>,
        state: &str,
        (mut change, verify): (ProviderChange, &dyn Fn() -> Result<(), String>),
    ) -> Result<Value, String> {
        let enabled = !change.record.is_null();
        let op = uuid()?;
        let at = platform::format_iso8601_utc(platform::now_epoch_ms());
        let after = fingerprint(&change.bytes);
        let snapshot = if before.is_some() {
            json!({"kind":"stored","relPath":format!("snapshots/{client}/{op}")})
        } else {
            json!({"kind":"none"})
        };
        let kind = if !enabled {
            "disable"
        } else if state == "conflict" {
            "overwrite"
        } else if state == "stale" {
            "refresh"
        } else {
            "apply"
        };
        let entry = json!({"opId":op,"at":at,"configPath":path,"clientId":client,"kind":kind,"priorRecord":prior,"snapshot":snapshot,"resultFingerprint":after,"resultAbsent":false});
        if enabled {
            for key in ["opId", "clientId", "configPath"] {
                change.record[key] = entry[key].clone();
            }
            change.record["appliedAt"] = at.into();
            change.record["fileFingerprint"] = after.into();
        }
        commit(
            client,
            dir,
            path,
            before,
            Some(&change.bytes),
            entry,
            (change.record, verify),
        )?;
        Ok(
            json!({"client":client,"changed":true,"state":if enabled{"current"}else{"absent"},"opId":op}),
        )
    }

    fn commit(
        client: &str,
        dir: &Path,
        path: &Path,
        before: Option<&[u8]>,
        after: Option<&[u8]>,
        entry: Value,
        (record, verify): (Value, &dyn Fn() -> Result<(), String>),
    ) -> Result<(), String> {
        verify()?;
        let id = entry["opId"].as_str().ok_or("missing operation identity")?;
        let mut tx = json!({"version":1,"entry":entry,"before":digest(before),"after":digest(after),"record":record});
        let cline_pair = if client == "cline" {
            let old = cline::Pair::decode(before)?;
            let next = cline::Pair::decode(after)?;
            tx["clineBefore"] = old.digests();
            tx["clineAfter"] = next.digests();
            Some((old, next))
        } else {
            None
        };
        platform::write_private_atomic(
            &dir.join(format!("native-{client}-pending.json")),
            tx.to_string().as_bytes(),
        )?;
        if let Some(bytes) = before {
            platform::write_private_atomic(&dir.join("snapshots").join(client).join(id), bytes)?;
        }
        let unchanged = || {
            verify()?;
            if client == "dsh" {
                let target = dsh::Target::discover()?;
                target.bound(path)?;
                if entry["kind"] != "restore" {
                    let records = read_records(dir)?;
                    let target = target.select(records.get(client))?;
                    if target.path != path || (entry["kind"] != "disable" && target.issue.is_some())
                    {
                        return Err("DSH configuration changed before commit".into());
                    }
                }
            }
            if client == "droid" {
                let managed = match entry["kind"].as_str() {
                    Some("restore") => Vec::new(),
                    Some("disable") => droid::recorded_rows(
                        &Document::parse(before.ok_or("missing Factory settings")?)?,
                        Some(&entry["priorRecord"]),
                    )?,
                    _ => droid::recorded_rows(
                        &Document::parse(after.ok_or("missing generated Factory settings")?)?,
                        Some(&tx["record"]),
                    )?,
                };
                droid::verify_precedence(path, managed)?;
            }
            if client == "kilo" && tx["entry"]["kind"] != "restore" {
                if kilo::bound_path(read_records(dir)?.get(client)) != path {
                    return Err("kilo destination changed before commit".into());
                }
                if tx["entry"]["kind"] != "disable" {
                    kilo::verify(path)?;
                }
            }
            if client == "zcode" {
                if entry["kind"] == "restore" {
                    crate::client_export::zcode::journal_target(path)?;
                } else {
                    let target = crate::client_export::zcode::Target::resolve(
                        &platform::resolve_user_home(),
                    )?;
                    if target.store == path {
                        if !target.established {
                            return Err("ZCode store changed before commit".into());
                        }
                    } else {
                        target.verify_legacy(path, entry["kind"] != "disable")?;
                    }
                }
            }
            if matches!(
                client,
                "gentle-shell"
                    | "omp"
                    | "hermes"
                    | "qoder"
                    | "qoder-cn"
                    | "workbuddy"
                    | "workbuddy-ai"
                    | "cline"
                    | "t3code"
                    | "openclaw"
                    | "raycast"
                    | "kimi"
                    | "droid"
            ) && crate::client_export::destination(client)? != path
            {
                return Err(format!("{client} destination changed before commit"));
            }
            if target_bytes(client, path)?.as_deref() == before {
                Ok(())
            } else {
                Err(format!("{client} changed before commit"))
            }
        };
        if let Some((old, next)) = cline_pair {
            unchanged()?;
            old.write(&next, path)?;
            return finish(client, dir, path, &tx);
        }
        match after {
            Some(bytes) => platform::write_checked_app_file(path, bytes, false, unchanged)?,
            None if before.is_some() => {
                unchanged()?;
                fs::remove_file(path).map_err(|e| e.to_string())?;
                platform::sync_parent_directory(path.parent().unwrap())?;
            }
            None => {}
        }
        finish(client, dir, path, &tx)
    }

    // An operation ID is immutable; a tombstone anywhere in the same journal retires it.
    fn find_operation(dir: &Path, id: &str) -> Result<Value, String> {
        use std::io::Read;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(dir.join("journal.jsonl"))
            .map_err(|e| e.to_string())?;
        let metadata = file.metadata().map_err(|e| e.to_string())?;
        if !metadata.is_file() {
            return Err("invalid integration journal".into());
        }
        let mut found = None;
        for line in BufReader::new(file.take(metadata.len())).lines() {
            let line = line.map_err(|e| e.to_string())?;
            let Ok(row) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            if row["tombstone"] == id {
                return Err("retired integration operation".into());
            }
            if row["opId"] == id {
                if found.is_some() {
                    return Err("duplicate integration operation".into());
                }
                found = Some(row);
            }
        }
        found.ok_or_else(|| "unknown integration operation".into())
    }
    fn operations(client: &str, dir: &Path) -> Result<Vec<Value>, String> {
        journal_rows(dir, Some(client), usize::MAX)
    }
    pub(crate) fn journal_rows(
        dir: &Path,
        client: Option<&str>,
        limit: usize,
    ) -> Result<Vec<Value>, String> {
        use std::{
            collections::{HashSet, VecDeque},
            io::{Read, Seek},
        };
        let mut f = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(dir.join("journal.jsonl"))
        {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.to_string()),
        };
        let meta = f.metadata().map_err(|e| e.to_string())?;
        if !meta.is_file() {
            return Err("invalid integration journal".into());
        }
        let len = meta.len();
        // A tombstone can retire a row outside the display window. Use the same append-only
        // prefix for both passes so a concurrent append cannot split the two views.
        #[derive(serde::Deserialize)]
        struct Tombstone {
            tombstone: String,
        }
        let mut retired = HashSet::new();
        for line in BufReader::new((&mut f).take(len)).lines() {
            if let Ok(r) = serde_json::from_str::<Tombstone>(&line.map_err(|e| e.to_string())?) {
                retired.insert(r.tombstone);
            }
        }
        f.rewind().map_err(|e| e.to_string())?;
        let mut kept = VecDeque::new();
        for line in BufReader::new(f.take(len)).lines() {
            let line = line.map_err(|e| e.to_string())?;
            let Ok(row) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            if row["opId"].as_str().is_some_and(|id| !retired.contains(id))
                && row["clientId"]
                    .as_str()
                    .is_some_and(|id| client.is_none_or(|wanted| wanted == id))
            {
                if kept.len() == limit {
                    kept.pop_front();
                }
                kept.push_back(row);
            }
        }
        Ok(kept.into_iter().rev().collect())
    }
    fn prune(client: &str, dir: &Path) -> Result<(), String> {
        let mut kept = 0;
        for row in operations(client, dir)? {
            if row["snapshot"]["kind"] != "stored" {
                continue;
            }
            if kept < 10 {
                kept += 1;
                continue;
            }
            if let Some(p) = snapshot_path(client, dir, &row)? {
                match fs::remove_file(p) {
                    Ok(()) => {}
                    Err(e) if e.kind() == ErrorKind::NotFound => {}
                    Err(e) => return Err(e.to_string()),
                }
            }
        }
        Ok(())
    }
    fn snapshot_path(client: &str, dir: &Path, row: &Value) -> Result<Option<PathBuf>, String> {
        match row["snapshot"]["kind"].as_str() {
            Some("none") => Ok(None),
            Some("stored") => {
                let id = row["opId"]
                    .as_str()
                    .filter(|id| {
                        !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    })
                    .ok_or("unsafe snapshot identity")?;
                let rel = format!("snapshots/{client}/{id}");
                if row["snapshot"]["relPath"] != rel {
                    return Err("invalid snapshot path".into());
                }
                Ok(Some(dir.join(rel)))
            }
            _ => Err("OpenCode snapshot expired".into()),
        }
    }
    fn matches_result(row: &Value, bytes: Option<&[u8]>) -> bool {
        if row["resultAbsent"] == true {
            bytes.is_none()
        } else {
            bytes.is_some_and(|b| row["resultFingerprint"] == fingerprint(b))
        }
    }
    fn restore_locked(
        client: &str,
        dir: &Path,
        path: &Path,
        id: &str,
        confirm: bool,
        invalidate: impl FnOnce() -> Result<(), String>,
        verify: &dyn Fn() -> Result<(), String>,
    ) -> Result<Value, String> {
        verify()?;
        recover_stock_cline(client, dir, path)?;
        if let Some(bytes) = optional_bytes(&dir.join(format!("native-{client}-pending.json")))? {
            finish(client, dir, path, &Document::parse(&bytes)?.value())?;
        }
        let row = find_operation(dir, id)?;
        if row["clientId"] != client {
            return Err("integration client changed before restore".into());
        }
        if row["configPath"].as_str().map(Path::new) != Some(path) {
            return Err("integration target moved since this operation".into());
        }
        let records = read_records(dir)?;
        if (workbuddy::client(client)
            || matches!(
                client,
                "zcode"
                    | "qoder"
                    | "qoder-cn"
                    | "cline"
                    | "t3code"
                    | "openclaw"
                    | "raycast"
                    | "kimi"
                    | "droid"
                    | "dsh"
                    | "aside"
            ))
            && records.as_object().unwrap().iter().any(|(other, r)| {
                other != client && r["configPath"].as_str().map(Path::new) == Some(path)
            })
        {
            return Err(format!(
                "{client} restore target is owned by another integration"
            ));
        }
        let owner = &records[client];
        for record in [owner, &row["priorRecord"]] {
            if !record.is_null()
                && (!valid_owner(client, record)
                    || record["configPath"].as_str().map(Path::new) != Some(path)
                    || (client == "opencode" && paths(record, &MAPS).is_none())
                    || (client == "aside" && paths(record, &["providers"]).is_none())
                    || (client == "cline" && !cline::valid_paths(record))
                    || (client == "openclaw" && !openclaw::valid_paths(record))
                    || (client == "raycast" && !raycast::valid_paths(record))
                    || (client == "kimi" && kimi::recorded(record).is_none())
                    || (client == "droid" && !droid::valid_paths(record))
                    || (client == "dsh"
                        && !dsh::valid_paths(record, dsh::Target::discover()?.path(path)?)))
            {
                return Err("conflicting integration ownership".into());
            }
        }
        if client == "droid" {
            droid::verify_precedence(path, [])?;
        }
        let before = target_bytes(client, path)?;
        if !confirm && !matches_result(&row, before.as_deref()) {
            return Err(
                "integration changed since this operation; --confirm-drift is required".into(),
            );
        }
        let after = match snapshot_path(client, dir, &row)? {
            None => None,
            Some(p) => Some(optional_bytes(&p)?.ok_or("integration snapshot expired")?),
        };
        let op = uuid()?;
        let at = platform::format_iso8601_utc(platform::now_epoch_ms());
        let snapshot = if before.is_some() {
            json!({"kind":"stored","relPath":format!("snapshots/{client}/{op}")})
        } else {
            json!({"kind":"none"})
        };
        let entry = json!({"opId":op,"at":at,"configPath":path,"clientId":client,"kind":"restore","priorRecord":owner,"snapshot":snapshot,"resultFingerprint":after.as_deref().map(fingerprint).unwrap_or_default(),"resultAbsent":after.is_none()});
        invalidate()?;
        commit(
            client,
            dir,
            path,
            before.as_deref(),
            after.as_deref(),
            entry,
            (row["priorRecord"].clone(), verify),
        )?;
        Ok(json!({"ok":true,"changed":true,"clientId":client,"opId":op}))
    }
    pub(crate) fn restore(
        home: &Path,
        id: &str,
        confirm: bool,
        profile: Option<u64>,
    ) -> Result<Value, String> {
        let connection = HomeRead::open(home)?;
        let store = home.join("integrations");
        let row = match find_operation(&store, id) {
            Ok(row) if row["clientId"] != "aside" && profile.is_none() => row,
            Ok(row) if row["clientId"] != "aside" => {
                return Err("--profile is only for Aside".into());
            }
            Ok(_) => return restore_aside(home, id, confirm, profile, &connection),
            Err(e)
                if e == "unknown integration operation"
                    || !store.join("journal.jsonl").exists() =>
            {
                return restore_aside(home, id, confirm, profile, &connection);
            }
            Err(e) => return Err(e),
        };
        let client = row["clientId"]
            .as_str()
            .ok_or("missing integration client")?;
        let path = match client {
            "opencode" => target(),
            "pi" | "prime" | "omo" | "gentle-shell" | "commandcode" | "hermes" | "mcode"
            | "omp" | "gajae" | "qoder" | "qoder-cn" | "workbuddy" | "workbuddy-ai" | "cline"
            | "t3code" | "openclaw" | "raycast" | "kimi" | "droid" => {
                crate::client_export::destination(client)?
            }
            "dsh" => dsh::Target::discover()?
                .bound(Path::new(
                    row["configPath"]
                        .as_str()
                        .ok_or("missing DSH journal path")?,
                ))?
                .to_owned(),
            "kilo" => kilo::journal_path(&row)?,
            "zcode" => crate::client_export::zcode::journal_target(Path::new(
                row["configPath"]
                    .as_str()
                    .ok_or("missing integration target")?,
            ))?,
            _ => return Err(format!("restore unavailable for {client}")),
        };
        let _dsh_locks = (client == "dsh").then(|| lock_dsh(&path)).transpose()?;
        let _writer = (client != "dsh")
            .then(|| WriterLock::acquire(&path))
            .transpose()?;
        let _lifecycle = MutationLock::lifecycle()?;
        let _config = MutationLock::config(home)?;
        connection.verify()?;
        restore_locked(
            client,
            &store,
            &path,
            id,
            confirm,
            || route_intent::invalidate_client(home, connection.link_id(), client),
            &|| Ok(()),
        )
    }

    fn restore_aside(
        home: &Path,
        id: &str,
        confirm: bool,
        profile: Option<u64>,
        connection: &HomeRead<'_>,
    ) -> Result<Value, String> {
        let _apply = MutationLock::link_apply(home)?;
        let accounts = crate::aside_profiles::Accounts::load()?;
        let scopes = accounts.scopes(home)?;
        let mut operation = None;
        for scope in &scopes {
            if let Some(row) = journal_rows(&scope.store, Some("aside"), usize::MAX)?
                .into_iter()
                .find(|row| row["opId"] == id)
                && (row["configPath"].as_str().map(Path::new) != Some(&scope.profile.catalog)
                    || operation.replace(scope).is_some())
            {
                return Err("ambiguous Aside operation target".into());
            }
        }
        let scope = operation
            .filter(|scope| profile.is_none_or(|n| n == scope.profile.id))
            .ok_or("unknown Aside operation for this account")?;
        if !scope.boundary.installed() {
            return Err("Aside account directory is missing".into());
        }
        scope.boundary.verify(&accounts, scope.profile)?;
        let path = &scope.profile.catalog;
        let _writer = WriterLock::acquire(path)?;
        let _lifecycle = MutationLock::lifecycle()?;
        let _config = MutationLock::config(home)?;
        let verify_store = scope.pin_store()?;
        let verify = || {
            connection.verify()?;
            verify_store()?;
            scope.boundary.verify(&accounts, scope.profile)
        };
        let mut result = restore_locked(
            "aside",
            &scope.store,
            path,
            id,
            confirm,
            || route_intent::invalidate_client(home, connection.link_id(), "aside"),
            &verify,
        )?;
        result["profileId"] = scope.profile.id.into();
        Ok(result)
    }

    pub(crate) fn aside_status(home: &Path, profile: Option<u64>) -> Result<Value, String> {
        let connection = HomeRead::open(home)?;
        let accounts = crate::aside_profiles::Accounts::load()?;
        let scopes = accounts.scopes(home)?;
        let models = crate::model_roster::fetch(&connection)?
            .iter()
            .map(|m| m.export())
            .collect::<Vec<_>>();
        let desired = crate::client_export::provider_config(home, "aside", &models, None)?;
        let mut rows = Vec::new();
        for scope in scopes
            .iter()
            .filter(|scope| profile.is_none_or(|n| n == scope.profile.id))
        {
            scope.boundary.verify(&accounts, scope.profile)?;
            let path = &scope.profile.catalog;
            let records = read_records(&scope.store)?;
            let record = records.get("aside");
            let observed = optional_bytes(path)?;
            let (state, reason) = match observed.as_deref().map(Document::parse).transpose() {
                Ok(None) => ("absent", None),
                Ok(Some(doc)) => classify(
                    "aside",
                    &["providers"],
                    observed.as_deref(),
                    &doc,
                    record,
                    &desired.config,
                    path,
                ),
                Err(_) => ("unsafe", Some("invalid-json")),
            };
            let mut row = json!({"clientId":"aside","profileId":scope.profile.id,
                "current":scope.profile.id == accounts.current, "configPath":path,
                "installed":scope.boundary.installed(),"state":state});
            if let Some(reason) = reason {
                row["reason"] = reason.into();
            }
            if let Some(record) = record {
                row["lastOpId"] = record["opId"].clone();
                row["appliedAt"] = record["appliedAt"].clone();
            }
            rows.push(row);
        }
        connection.verify()?;
        if profile.is_some() {
            return rows.pop().ok_or("Aside profile is not registered".into());
        }
        Ok(json!({"clientId":"aside","profiles":rows}))
    }

    fn needs_cleanup(store: &Path) -> Result<bool, String> {
        Ok(read_records(store)?.get("opencode").is_some()
            || store
                .join("native-opencode-pending.json")
                .try_exists()
                .map_err(|e| e.to_string())?)
    }

    // A foreground writer takes the target lock before the lifecycle/config locks.
    pub(crate) fn with_target_lock<T>(
        home: &Path,
        restore_standalone: bool,
        work: impl FnOnce(bool) -> Result<T, String>,
    ) -> Result<T, String> {
        let lock = if target().parent().is_some_and(Path::is_dir)
            && (restore_standalone || needs_cleanup(&home.join("integrations"))?)
        {
            Some(WriterLock::acquire(&target())?)
        } else {
            None
        };
        work(lock.is_some())
    }

    fn offline_config(home: &Path, models: &[Value]) -> Result<Value, String> {
        let config: Value = crate::managed_link::read_config(home)?;
        let port = config["port"]
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .ok_or("invalid client port")?;
        opencode::render(home, None, false, port, models)
    }

    pub(crate) fn disconnect_provider(
        home: &Path,
        client: &str,
        recovery_models: Option<&[Value]>,
    ) -> Result<(), String> {
        let store = home.join("integrations");
        let Err(reason) = disable_provider_file(&store, client) else {
            return Ok(());
        };
        let Some(models) =
            recovery_models.filter(|_| reason == format!("{client} conflict: foreign-edit"))
        else {
            return Err(reason);
        };
        let path = provider_path(&store, client)?;
        let desired = crate::client_export::provider_config(home, client, models, None)?;
        write_provider_maps(
            client,
            Some(&desired),
            &store,
            &path,
            &desired.config,
            true,
            (ConflictPolicy::RecoverOwned, &|| Ok(())),
        )?;
        disable_provider_file(&store, client)
    }

    pub(crate) fn restore_provider_standalone(
        home: &Path,
        client: &str,
        models: &[Value],
        model_names: Option<&str>,
    ) -> Result<(), String> {
        let store = home.join("integrations");
        let path = provider_path(&store, client)?;
        {
            let _writer = if client == "cline" && path.parent().is_some_and(Path::is_dir) {
                Some(WriterLock::acquire(&path)?)
            } else {
                None
            };
            recover_stock_cline(client, &store, &path)?;
            if let Some(bytes) =
                optional_bytes(&store.join(format!("native-{client}-pending.json")))?
            {
                finish(client, &store, &path, &Document::parse(&bytes)?.value())?;
            }
        }
        if read_records(&store)?.get(client).is_some()
            || !crate::route_installation::installed(client)
            || (client == "kilo" && kilo::inspect(&path).is_err())
        {
            return Ok(());
        }
        if client == "cline" {
            let raw = target_bytes(client, &path)?.unwrap_or_default();
            let doc = cline::parse(&raw)?;
            let desired = crate::client_export::provider_config(home, client, models, model_names)?;
            if cline::classify(&doc, &raw, None, &desired.config).0 == "absent" {
                reconcile_provider_file(&store, client, &path, Some(&desired), false)?;
            }
            return Ok(());
        }
        let before = optional_bytes(&path)?;
        if client == "openclaw" {
            let desired = crate::client_export::provider_config(home, client, models, model_names)?;
            if openclaw::classify(before.as_deref().unwrap_or_default(), None, &desired.config).0
                == "absent"
            {
                reconcile_provider_file(&store, client, &path, Some(&desired), false)?;
            }
            return Ok(());
        }
        if client == "kimi" {
            let raw = std::str::from_utf8(before.as_deref().unwrap_or_default())
                .map_err(|_| "invalid Kimi Code encoding")?;
            let doc = kimi::parse(raw)?;
            let desired = crate::client_export::provider_config(home, client, models, model_names)?;
            if kimi::classify(&doc, None, &desired.config).0 == "absent" {
                reconcile_provider_file(&store, client, &path, Some(&desired), false)?;
            }
            return Ok(());
        }
        let doc = parse_target(client, before.as_deref().unwrap_or(b"{}"))?;
        if client == "dsh" {
            let target = dsh::Target::discover()?;
            let desired = crate::client_export::provider_config(home, client, models, model_names)?;
            if dsh::classify(
                &doc,
                None,
                Some(&dsh::desired(&desired)?),
                target.path(&path)?,
            )
            .0 == "absent"
            {
                reconcile_provider_file(&store, client, &path, Some(&desired), false)?;
            }
            return Ok(());
        }
        if client == "droid" {
            let desired = crate::client_export::provider_config(home, client, models, model_names)?;
            let view = droid::Reconciliation::new(
                &doc,
                before.as_deref().unwrap_or_default(),
                None,
                &desired.config,
                desired.droid_efforts.as_ref(),
            );
            if view.state == "absent" {
                reconcile_provider_file(&store, client, &path, Some(&desired), false)?;
            }
            return Ok(());
        }
        if client == "raycast" {
            let desired = crate::client_export::provider_config(home, client, models, model_names)?;
            if raycast::classify(
                &doc,
                before.as_deref().unwrap_or_default(),
                None,
                &desired.config,
            )
            .0 == "absent"
            {
                reconcile_provider_file(&store, client, &path, Some(&desired), false)?;
            }
            return Ok(());
        }
        if workbuddy::client(client) {
            let desired = crate::client_export::provider_config(home, client, models, model_names)?;
            if workbuddy::classify(
                &doc,
                before.as_deref().unwrap_or_default(),
                None,
                &desired.config,
            )
            .0 == "absent"
            {
                reconcile_provider_file(&store, client, &path, Some(&desired), false)?;
            }
            return Ok(());
        }
        if client == "zcode"
            && crate::client_export::zcode::Target::resolve(&platform::resolve_user_home())?.store
                == path
        {
            let desired = crate::client_export::provider_config(home, client, models, model_names)?;
            if zcode::classify(
                &doc,
                before.as_deref().unwrap_or_default(),
                None,
                &desired.config,
            )
            .0 == "absent"
            {
                reconcile_provider_file(&store, client, &path, Some(&desired), false)?;
            }
            return Ok(());
        }
        if classify(
            client,
            &["providers"],
            before.as_deref(),
            &doc,
            None,
            &Value::Null,
            &path,
        )
        .0 == "absent"
        {
            let desired = crate::client_export::provider_config(home, client, models, model_names)?;
            reconcile_provider_file(&store, client, &path, Some(&desired), false)?;
        }
        Ok(())
    }

    pub(crate) fn restore_standalone(
        home: &Path,
        locked: bool,
        models: &[Value],
    ) -> Result<(), String> {
        let store = home.join("integrations");
        let path = target();
        if !path.parent().is_some_and(Path::is_dir) {
            return Ok(());
        }
        if !locked {
            return Err("OpenCode installation changed during disconnect; retry".into());
        }
        if let Some(bytes) = optional_bytes(&store.join("native-opencode-pending.json"))? {
            finish("opencode", &store, &path, &Document::parse(&bytes)?.value())?;
        }
        if read_records(&store)?.get("opencode").is_some() {
            return Ok(());
        }
        let before = optional_bytes(&path)?;
        let doc = Document::parse(before.as_deref().unwrap_or(b"{}"))?;
        if classify(
            "opencode",
            &MAPS,
            before.as_deref(),
            &doc,
            None,
            &Value::Null,
            &path,
        )
        .0 == "absent"
        {
            let desired = offline_config(home, models)?;
            mutate(&store, &path, &desired, true)?;
        }
        Ok(())
    }
    pub(crate) fn disable_owned(
        home: &Path,
        locked: bool,
        recovery_catalog: Option<&[Value]>,
    ) -> Result<(), String> {
        let store = home.join("integrations");
        if needs_cleanup(&store)? {
            if !locked {
                return Err("OpenCode ownership changed during disconnect; retry".into());
            }
            let path = target();
            if let Err(e) = mutate(&store, &path, &Value::Null, false) {
                let Some(models) = recovery_catalog.filter(|_| e.starts_with("OpenCode conflict:"))
                else {
                    return Err(e);
                };
                let desired = offline_config(home, models)?;
                write_contribution(&store, &path, &desired, true, ConflictPolicy::RecoverOwned)?;
                mutate(&store, &path, &Value::Null, false)?;
            }
        }
        Ok(())
    }
    pub(crate) fn reconcile(home: &Path) -> Result<Value, String> {
        let connection = HomeRead::open(home)?;
        let _apply = MutationLock::link_apply(home)?;
        reconcile_bound(home, &connection)
    }
    pub(crate) fn reconcile_provider_bound(
        home: &Path,
        connection: &HomeRead<'_>,
        client: &str,
    ) -> Result<(), String> {
        let policy = route_intent::load_policy(home, connection, Some(client))?;
        let enabled = policy.enabled(client);
        let aside = client == "aside";
        let path = if aside {
            None
        } else {
            Some(provider_path(&home.join("integrations"), client)?)
        };
        let installed = if aside {
            crate::aside_profiles::root()?.is_dir()
        } else {
            crate::route_installation::installed(client)
        };
        let runtime = crate::catalog_sync::runtime(home, connection.listen_port)?;
        let models = if enabled && installed {
            Some(
                crate::model_roster::fetch(connection)?
                    .iter()
                    .map(|m| m.export())
                    .collect::<Vec<_>>(),
            )
        } else {
            None
        };
        if route_intent::load_policy(home, connection, Some(client))? != policy {
            return Err(format!("{client} policy changed before apply"));
        }
        let _lifecycle = MutationLock::lifecycle()?;
        let _config = MutationLock::config(home)?;
        connection.verify()?;
        policy.verify_local(home, connection)?;
        if crate::catalog_sync::runtime(home, connection.listen_port)? != runtime {
            return Err("client runtime changed during route apply".into());
        }
        if !aside && crate::route_installation::installed(client) != installed {
            return Err(format!("{client} installation changed before apply"));
        }
        let desired = models
            .as_deref()
            .map(|m| {
                crate::client_export::provider_config(home, client, m, policy.model_names(client))
            })
            .transpose();
        let store = home.join("integrations");
        let receipt = route_intent::ApplyReceipt::prepare(
            home,
            connection.link_id(),
            client,
            &policy,
            &read_records(&store)?,
            models,
        )?;
        if aside {
            // A missing app needs no roster, but must report not_installed rather than stale.
            let selection = policy.aside_accounts();
            let result = crate::aside_profiles::apply(
                home,
                enabled,
                selection,
                receipt.model_roster().or((!installed).then_some(&[])),
                false,
                false,
            );
            let outcome =
                result.unwrap_or_else(|message| json!({"outcome":"failed","message":message}));
            receipt.finish_aside(&outcome)?;
            return if matches!(
                outcome["outcome"].as_str(),
                Some("current" | "not_installed")
            ) {
                Ok(())
            } else {
                Err(outcome["message"]
                    .as_str()
                    .unwrap_or("Aside route apply did not finish")
                    .to_owned())
            };
        }
        let path = path.ok_or("missing integration path")?;
        if enabled && !installed {
            if crate::route_installation::missing(client).is_none() {
                receipt.finish_message(
                    "failed",
                    &path,
                    Some("could not resolve installation directory"),
                )?;
                return Err(format!("could not resolve {client} installation directory"));
            }
            return receipt.finish_message(
                "not_installed",
                &path,
                Some(&format!("{client} is not installed")),
            );
        }
        let result =
            desired.and_then(|d| reconcile_provider_file(&store, client, &path, d.as_ref(), false));
        let outcome = match &result {
            Ok(_) => "current",
            Err(e) if e.contains(" conflict:") => "conflict",
            Err(_) => "failed",
        };
        let message = match &result {
            Ok(message) => *message,
            Err(error) => Some(error.as_str()),
        };
        receipt.finish_message(outcome, &path, message)?;
        result.map(|_| ())
    }
    pub(crate) fn reconcile_bound(home: &Path, connection: &HomeRead<'_>) -> Result<Value, String> {
        connection.verify()?;
        let policy = route_intent::load_policy(home, connection, Some("opencode"))?;
        apply_policy(home, connection, &policy, None, false)
    }

    pub(crate) fn apply_policy(
        home: &Path,
        connection: &HomeRead<'_>,
        policy: &route_intent::Policy,
        sync_models: Option<Vec<Value>>,
        overwrite: bool,
    ) -> Result<Value, String> {
        let enabled = policy.view["clients"]
            .as_array()
            .and_then(|rows| rows.iter().find(|row| row["client"] == "opencode"))
            .and_then(|row| row["enabled"].as_bool())
            .ok_or("Home OpenCode policy unavailable")?;
        let path = target();
        let installed = path.parent().is_some_and(Path::is_dir);
        let whole_device = policy.syncing();
        let (desired, models) = match (enabled && installed, sync_models) {
            (true, Some(models)) => {
                let health = crate::runtime_health::observe(home)?;
                if health.port != connection.listen_port {
                    return Err("attested runtime port changed".into());
                }
                (
                    opencode::render(home, None, true, health.port, &models)?,
                    Some(models),
                )
            }
            (true, None) => {
                let (config, models) = opencode::connected_config(home, connection, None, true)?;
                (config, Some(models))
            }
            (false, models) => (Value::Null, models),
        };
        if !whole_device
            && route_intent::load_policy(home, connection, Some("opencode"))? != *policy
        {
            return Err("OpenCode policy changed before apply".into());
        }
        let _writer = if installed {
            Some(WriterLock::acquire(&path)?)
        } else {
            None
        };
        let _lifecycle = MutationLock::lifecycle()?;
        let _config = MutationLock::config(home)?;
        policy.verify_local(home, connection)?;
        if path.parent().is_some_and(Path::is_dir) != installed {
            return Err("OpenCode policy or installation changed before apply".into());
        }
        let store = home.join("integrations");
        let receipt = route_intent::ApplyReceipt::prepare(
            home,
            connection.link_id(),
            "opencode",
            policy,
            &read_records(&store)?,
            models,
        )?;
        let result = if installed {
            write_contribution(
                &store,
                &path,
                &desired,
                enabled,
                if overwrite {
                    ConflictPolicy::Overwrite
                } else {
                    ConflictPolicy::Preserve
                },
            )
        } else {
            Ok(json!({"client":"opencode","changed":false,"state":"not_installed"}))
        };
        let outcome = match &result {
            Ok(_) if !installed && enabled => "not_installed",
            Ok(_) => "current",
            Err(e) if e.starts_with("OpenCode conflict:") => "conflict",
            Err(_) => "failed",
        };
        receipt.finish(outcome, &path)?;
        result
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn recovery_finishes_a_published_target_once_and_refuses_later_edits() {
            let dir = std::env::temp_dir().join(platform::random_hex(12).unwrap());
            fs::create_dir(&dir).unwrap();
            let path = dir.join("opencode.json");
            let after = b"{}";
            fs::write(&path, after).unwrap();
            let op = uuid().unwrap();
            let tx = json!({"version":1,"before":null,"after":digest(Some(after)),"record":null,"entry":{"opId":op,"clientId":"opencode","configPath":path,"priorRecord":null,"kind":"restore","resultAbsent":false,"resultFingerprint":fingerprint(after),"snapshot":{"kind":"none"}}});
            let pending = dir.join("native-opencode-pending.json");
            fs::write(&pending, tx.to_string()).unwrap();
            finish("opencode", &dir, &path, &tx).unwrap();
            fs::write(&pending, tx.to_string()).unwrap();
            finish("opencode", &dir, &path, &tx).unwrap();
            assert_eq!(operations("opencode", &dir).unwrap().len(), 1);
            fs::write(&pending, tx.to_string()).unwrap();
            fs::write(&path, "later").unwrap();
            assert!(finish("opencode", &dir, &path, &tx).is_err());
            assert!(pending.exists());
            fs::remove_dir_all(dir).unwrap();
        }
        #[test]
        fn reclaim_only_releases_an_abandoned_native_lock() {
            let dir = std::env::temp_dir().join(platform::random_hex(12).unwrap());
            fs::create_dir(&dir).unwrap();
            let path = dir.join("opencode.json");
            let lock = WriterLock::acquire(&path).unwrap();
            let name = lock.path.clone();
            assert!(!WriterLock::reclaim(&name).unwrap());
            drop(lock);
            fs::write(&name, "123\n").unwrap();
            assert!(!WriterLock::reclaim(&name).unwrap());
            fs::write(&name, format!("123\n{NATIVE_LOCK}\n")).unwrap();
            assert!(WriterLock::reclaim(&name).unwrap());
            assert!(!name.exists());
            fs::remove_dir_all(dir).unwrap();
        }
        #[test]
        fn apply_refresh_and_disable_keep_foreign_edits_and_backups() {
            let root = std::env::temp_dir().join(platform::random_hex(12).unwrap());
            fs::create_dir(&root).unwrap();
            let store = root.join("integrations");
            let path = root.join("opencode.json");
            let original = b"{\"provider\":{\"mine\":{\"id\":1}},\"model\":\"mine/model\"}";
            fs::write(&path, original).unwrap();
            let desired = json!({"provider":{"opencodex":{"models":{"a":1}}},"providers":{"opencodex":{"models":{"a":1}}}});
            let apply = mutate(&store, &path, &desired, true).unwrap();
            let op = apply["opId"].as_str().unwrap();
            assert_eq!(
                fs::read(store.join("snapshots/opencode").join(op)).unwrap(),
                original
            );
            assert_eq!(
                mutate(&store, &path, &desired, true).unwrap()["changed"],
                false
            );
            let mut d: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            d["extra"] = true.into();
            fs::write(&path, d.to_string()).unwrap();
            assert_eq!(
                mutate(&store, &path, &desired, false).unwrap()["changed"],
                true
            );
            let d: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            assert_eq!(
                d,
                json!({"provider":{"mine":{"id":1}},"model":"mine/model","extra":true})
            );
            assert!(
                restore_locked("opencode", &store, &path, op, false, || Ok(()), &|| Ok(()))
                    .is_err()
            );
            let restore =
                restore_locked("opencode", &store, &path, op, true, || Ok(()), &|| Ok(())).unwrap();
            assert_eq!(fs::read(&path).unwrap(), original);
            restore_locked(
                "opencode",
                &store,
                &path,
                restore["opId"].as_str().unwrap(),
                false,
                || Ok(()),
                &|| Ok(()),
            )
            .unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(&fs::read(&path).unwrap()).unwrap(),
                d
            );
            fs::remove_dir_all(root).unwrap();
        }
    }
}
#[cfg(unix)]
pub(crate) use writer::{
    apply_policy, aside_status, disable_owned, disable_provider_file, disconnect_provider,
    journal_rows, read_records, reconcile, reconcile_aside_profile, reconcile_bound,
    reconcile_provider_bound, reconcile_provider_file, restore, restore_provider_standalone,
    restore_standalone, valid_owner, with_target_lock,
};
