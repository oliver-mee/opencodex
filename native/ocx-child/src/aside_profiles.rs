//! Bind Aside account IDs and filesystem identities to a validated manifest.
use crate::{catalog_sync, platform};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    fs,
    io::ErrorKind,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

const MANIFEST_LIMIT: u64 = 4 * 1024 * 1024;
type Identity = (u64, u64);

pub(crate) fn root() -> Result<PathBuf, String> {
    let root = platform::resolve_user_home().join(".aside");
    if fs::symlink_metadata(&root).is_ok_and(|m| m.is_symlink()) {
        let target = root.canonicalize().map_err(|_| "unsafe Aside root")?;
        if !target.is_dir() {
            return Err("unsafe Aside root".into());
        }
        return Ok(target);
    }
    Ok(root)
}

fn metadata(path: &Path, directory: bool) -> Result<Option<fs::Metadata>, String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Ok(m) if (directory && m.is_dir()) || (!directory && m.is_file() && m.nlink() == 1) => {
            Ok(Some(m))
        }
        _ => Err("unsafe Aside filesystem boundary".into()),
    }
}

fn identity(metadata: &fs::Metadata) -> Identity {
    (metadata.dev(), metadata.ino())
}

fn account_id(value: &Value) -> Result<u64, String> {
    value
        .as_u64()
        .filter(|id| *id < 1 << 53)
        .ok_or("invalid Aside account id".into())
}

pub(crate) struct Profile {
    pub(crate) id: u64,
    pub(crate) user_id: Option<String>,
    pub(crate) catalog: PathBuf,
}

pub(crate) struct Accounts {
    pub(crate) profiles: Vec<Profile>,
    pub(crate) current: u64,
    base: PathBuf,
    bytes: Vec<u8>,
}

#[derive(PartialEq)]
pub(crate) struct Boundary([Option<Identity>; 3]);

impl Accounts {
    pub(crate) fn load() -> Result<Self, String> {
        let base = root()?;
        if metadata(&base, true)?.is_none() {
            return Err("Aside installation is missing".into());
        }
        let manifest = base.join("accounts.json");
        let bytes =
            catalog_sync::read(&manifest, MANIFEST_LIMIT)?.ok_or("Aside profiles unavailable")?;
        let doc: Value = serde_json::from_slice(&bytes).map_err(|_| "invalid Aside manifest")?;
        let current = account_id(&doc["currentAccountId"])?;
        let mut profiles = Vec::new();
        let mut seen = BTreeSet::new();
        let mut add = |id, user_id| {
            if !seen.insert(id) {
                return Err("duplicate Aside account");
            }
            profiles.push(Profile {
                id,
                user_id,
                catalog: base.join("u").join(id.to_string()).join("models.json"),
            });
            Ok(())
        };
        if let Some(accounts) = doc.get("accounts") {
            let rows = accounts
                .as_array()
                .filter(|rows| !rows.is_empty() && rows.len() <= 128)
                .ok_or("invalid Aside accounts")?;
            for row in rows {
                let id = account_id(&row["id"])?;
                if row.get("current").is_some_and(|v| v != (id == current)) {
                    return Err("inconsistent Aside accounts".into());
                }
                add(id, row["userId"].as_str().map(str::to_owned))?;
            }
        } else {
            add(current, None)?;
        }
        if !seen.contains(&current) {
            return Err("unregistered current Aside account".into());
        }
        Ok(Self {
            profiles,
            current,
            base,
            bytes,
        })
    }

    pub(crate) fn verify_manifest(&self) -> Result<(), String> {
        if root()? != self.base
            || catalog_sync::read(&self.base.join("accounts.json"), MANIFEST_LIMIT)?.as_deref()
                != Some(self.bytes.as_slice())
        {
            return Err("Aside account identity changed during route apply".into());
        }
        Ok(())
    }

    pub(crate) fn selected(&self, selector: &Value) -> Vec<&Profile> {
        self.profiles
            .iter()
            .filter(|profile| {
                selector.is_null()
                    || selector == "all"
                    || selector.as_array().is_some_and(|ids| {
                        profile
                            .user_id
                            .as_deref()
                            .is_some_and(|user_id| ids.iter().any(|value| value == user_id))
                    })
            })
            .collect()
    }

    pub(crate) fn boundary(&self, profile: &Profile) -> Result<Boundary, String> {
        let dir = profile
            .catalog
            .parent()
            .ok_or("missing Aside account directory")?;
        let base = metadata(&self.base, true)?.ok_or("Aside root disappeared")?;
        let users = metadata(&self.base.join("u"), true)?;
        let account = metadata(dir, true)?;
        if let Some(account) = &account {
            let leaf = metadata(&profile.catalog, false)?;
            let resolved_catalog = dir
                .canonicalize()
                .map_err(|_| "unsafe Aside account directory")?
                .join("models.json");
            for peer in self.profiles.iter().filter(|peer| peer.id != profile.id) {
                let peer_dir = peer
                    .catalog
                    .parent()
                    .ok_or("missing Aside account directory")?;
                if follow(peer_dir)?.is_some_and(|m| identity(account) == identity(&m)) {
                    return Err("Aside accounts share a directory".into());
                }
                if fs::symlink_metadata(&peer.catalog).is_ok_and(|m| m.is_symlink())
                    && leaf_destination(&peer.catalog)?.as_ref() == Some(&resolved_catalog)
                {
                    return Err("Aside accounts share a catalog".into());
                }
                if let Some(leaf) = &leaf
                    && follow(&peer.catalog)?.is_some_and(|m| identity(leaf) == identity(&m))
                {
                    return Err("Aside accounts share a catalog".into());
                }
            }
        }
        Ok(Boundary([
            Some(identity(&base)),
            users.as_ref().map(identity),
            account.as_ref().map(identity),
        ]))
    }
}

impl Boundary {
    pub(crate) fn installed(&self) -> bool {
        self.0.iter().all(Option::is_some)
    }

    pub(crate) fn verify(&self, accounts: &Accounts, profile: &Profile) -> Result<(), String> {
        accounts.verify_manifest()?;
        if accounts.boundary(profile)? != *self {
            return Err("Aside account directory changed during route apply".into());
        }
        Ok(())
    }
}

fn follow(path: &Path) -> Result<Option<fs::Metadata>, String> {
    match fs::metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(_) => Err("unsafe Aside filesystem boundary".into()),
    }
}

fn leaf_destination(path: &Path) -> Result<Option<PathBuf>, String> {
    let mut current = path.to_owned();
    let mut visited = BTreeSet::new();
    while fs::symlink_metadata(&current).is_ok_and(|meta| meta.is_symlink()) {
        if visited.len() >= 40 || !visited.insert(current.clone()) {
            return Err("unsafe Aside catalog link chain".into());
        }
        let link = fs::read_link(&current).map_err(|_| "unsafe Aside catalog link")?;
        let parent = current.parent().ok_or("unsafe Aside catalog link")?;
        current = crate::client_export::normalize_directory(&parent.join(link));
    }
    let parent = current.parent().ok_or("unsafe Aside catalog link")?;
    let name = current.file_name().ok_or("unsafe Aside catalog link")?;
    match parent.canonicalize() {
        Ok(parent) => Ok(Some(parent.join(name))),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(_) => Err("unsafe Aside catalog link".into()),
    }
}

pub(crate) struct Scope<'a> {
    pub(crate) profile: &'a Profile,
    pub(crate) boundary: Boundary,
    pub(crate) store: PathBuf,
}

pub(crate) fn check_store(store: &Path) -> Result<(), String> {
    if metadata(store, true)?.is_none() {
        return Ok(());
    }
    for name in [
        "records.json",
        "journal.jsonl",
        "maintenance.json",
        "native-aside-pending.json",
    ] {
        metadata(&store.join(name), false)?;
    }
    let snapshots = store.join("snapshots");
    let aside = snapshots.join("aside");
    if metadata(&snapshots, true)?.is_some() && metadata(&aside, true)?.is_some() {
        for entry in fs::read_dir(aside).map_err(|_| "unsafe Aside snapshots")? {
            metadata(&entry.map_err(|_| "unsafe Aside snapshots")?.path(), false)?;
        }
    }
    Ok(())
}

pub(crate) fn scope_stores(root: &Path) -> Result<Vec<(u64, PathBuf)>, String> {
    check_store(root)?;
    let directory = root.join("aside-profiles");
    if metadata(&directory, true)?.is_none() {
        return Ok(Vec::new());
    }
    let mut stores = Vec::new();
    for entry in fs::read_dir(directory).map_err(|_| "unsafe Aside profile store")? {
        let entry = entry.map_err(|_| "unsafe Aside profile store")?;
        let name = entry.file_name();
        let id: u64 = name
            .to_str()
            .and_then(|s| s.parse().ok())
            .ok_or("invalid Aside profile store ID")?;
        if name != id.to_string().as_str() || id >= 1 << 53 {
            return Err("invalid Aside profile store ID".into());
        }
        let path = entry.path();
        check_store(&path)?;
        let records = crate::opencode_integration::read_records(&path)?;
        if records
            .as_object()
            .is_none_or(|records| records.keys().any(|client| client != "aside"))
        {
            return Err("Aside profile storage names another client".into());
        }
        stores.push((id, path));
    }
    Ok(stores)
}

impl Accounts {
    pub(crate) fn scopes(&self, home: &Path) -> Result<Vec<Scope<'_>>, String> {
        let root = home.join("integrations");
        let scoped = scope_stores(&root)?;
        let owners = crate::opencode_integration::read_records(&root)?;
        let legacy_owner = owners.get("aside");
        let settings: Value = crate::managed_link::read_config(home)?;
        let pinned = &settings["asideProfileSync"];
        let legacy = if let Some(value) = pinned.get("legacyProfileId") {
            if value.is_null() {
                None
            } else {
                Some(account_id(value)?)
            }
        } else if let Some(owner) = legacy_owner {
            Some(self.profile_for_path(&owner["configPath"])?.id)
        } else {
            crate::opencode_integration::journal_rows(&root, Some("aside"), 1)?
                .first()
                .and_then(|row| self.profile_for_path(&row["configPath"]).ok())
                .map(|profile| profile.id)
        };
        let owned_path = |store: &Path, owner: Option<&Value>| -> Result<Option<u64>, String> {
            let prior = owner
                .map(|row| {
                    self.profile_for_path(&row["configPath"])
                        .map(|profile| profile.id)
                })
                .transpose()?;
            let pending =
                catalog_sync::read(&store.join("native-aside-pending.json"), 1024 * 1024)?
                    .map(|raw| {
                        let tx: Value = serde_json::from_slice(&raw)
                            .map_err(|_| "invalid pending Aside operation")?;
                        self.profile_for_path(&tx["entry"]["configPath"])
                            .map(|profile| profile.id)
                    })
                    .transpose()?;
            if prior.is_some() && pending.is_some() && prior != pending {
                return Err("Aside pending operation names a different account".into());
            }
            Ok(prior.or(pending))
        };
        if let Some(id) = owned_path(&root, legacy_owner)?
            && Some(id) != legacy
        {
            return Err(
                "Aside shared ownership does not match the configured legacy account".into(),
            );
        }
        for (id, path) in scoped {
            let records = crate::opencode_integration::read_records(&path)?;
            if let Some(bound) = owned_path(&path, records.get("aside"))?
                && (bound != id || legacy == Some(id))
            {
                return Err("Aside profile ownership names an unrelated account".into());
            }
        }
        self.profiles
            .iter()
            .map(|profile| {
                let store = if legacy == Some(profile.id) {
                    root.clone()
                } else {
                    root.join("aside-profiles").join(profile.id.to_string())
                };
                let boundary = self.boundary(profile)?;
                Ok(Scope {
                    profile,
                    boundary,
                    store,
                })
            })
            .collect()
    }

    fn profile_for_path(&self, path: &Value) -> Result<&Profile, String> {
        let path = path
            .as_str()
            .map(Path::new)
            .ok_or("invalid Aside ownership path")?;
        self.profiles
            .iter()
            .find(|profile| profile.catalog == path)
            .ok_or("Aside route ownership names a profile outside the account manifest".into())
    }
}

impl Scope<'_> {
    pub(crate) fn pin_store(&self) -> Result<impl Fn() -> Result<(), String> + '_, String> {
        check_store(&self.store)?;
        platform::ensure_private_dir(&self.store)?;
        let parent = self.store.parent().ok_or("missing Aside journal parent")?;
        let identify = |path: &Path| -> Result<Identity, String> {
            metadata(path, true)?
                .as_ref()
                .map(identity)
                .ok_or("Aside journal directory disappeared".into())
        };
        let expected = (identify(parent)?, identify(&self.store)?);
        Ok(move || {
            if expected != (identify(parent)?, identify(&self.store)?) {
                return Err("Aside journal directory changed".into());
            }
            check_store(&self.store)
        })
    }
}

pub(crate) fn needs_cleanup(store: &Path) -> Result<bool, String> {
    let mut stores = scope_stores(store)?
        .into_iter()
        .map(|(_, path)| path)
        .collect::<Vec<_>>();
    stores.push(store.to_owned());
    for dir in stores {
        if crate::opencode_integration::read_records(&dir)?
            .get("aside")
            .is_some()
            || metadata(&dir.join("native-aside-pending.json"), false)?.is_some()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn apply(
    home: &Path,
    enabled: bool,
    selection: &Value,
    models: Option<&[Value]>,
    overwrite: bool,
    recover: bool,
) -> Result<Value, String> {
    use serde_json::json;
    let owned = needs_cleanup(&home.join("integrations"))?;
    if !enabled && !owned {
        return Ok(json!({"outcome":"current"}));
    }
    if enabled && models.is_none() {
        return Ok(json!({"outcome":"stale"}));
    }
    if metadata(&root()?, true)?.is_none() {
        return if owned {
            Err("Aside installation is missing with retained route ownership".into())
        } else {
            Ok(json!({"outcome":"not_installed"}))
        };
    }
    let accounts = Accounts::load()?;
    let selected = accounts.selected(selection);
    let scopes = accounts.scopes(home)?;
    let desired = if (enabled || recover)
        && let Some(models) = models
    {
        Some(crate::client_export::provider_config(
            home, "aside", models, None,
        )?)
    } else {
        None
    };
    let mut failure: Option<(u8, Value)> = None;
    for scope in &scopes {
        let wanted = enabled
            && selected
                .iter()
                .any(|profile| profile.id == scope.profile.id);
        let owned = crate::opencode_integration::read_records(&scope.store)?
            .get("aside")
            .is_some();
        let pending = metadata(&scope.store.join("native-aside-pending.json"), false)?.is_some();
        if !wanted && !owned && !pending {
            continue;
        }
        let target = &scope.profile.catalog;
        let problem = if !scope.boundary.installed() {
            if owned || pending {
                Some((
                    0,
                    json!({"outcome":"failed","target":target,"message":"Aside account directory is missing with retained ownership"}),
                ))
            } else {
                Some((
                    2,
                    json!({"outcome":"not_installed","target":target,"message":"aside is not installed"}),
                ))
            }
        } else {
            let candidate = if wanted { desired.as_ref() } else { None };
            let recovery = if !wanted && recover {
                desired.as_ref()
            } else {
                None
            };
            match crate::opencode_integration::reconcile_aside_profile(
                &accounts, scope, candidate, overwrite, recovery,
            ) {
                Ok(_) => None,
                Err(message) if message.starts_with("aside conflict:") => Some((
                    1,
                    json!({"outcome":"conflict","target":target,"message":message}),
                )),
                Err(message) => Some((
                    0,
                    json!({"outcome":"failed","target":target,"message":message}),
                )),
            }
        };
        if let Some(problem) = problem
            && failure.as_ref().is_none_or(|current| problem.0 < current.0)
        {
            failure = Some(problem);
        }
    }
    accounts.verify_manifest()?;
    if let Some((_, outcome)) = failure {
        return Ok(outcome);
    }
    if enabled && selection != "none" && selected.is_empty() {
        return Ok(
            json!({"outcome":"not_installed","message":"No local Aside profile matches the requested userIds"}),
        );
    }
    let slots: Vec<_> = selected
        .iter()
        .map(|profile| format!("u{}", profile.id))
        .collect();
    Ok(if slots.is_empty() {
        json!({"outcome":"current"})
    } else {
        json!({"outcome":"current","target":slots.join(",")})
    })
}

/// Stock fingerprints include the builder's nested field order.
pub(crate) fn ordered_provider(value: &Value) -> crate::integration_json::Document {
    use crate::integration_json::Document;
    fn order(value: &Value, keys: &[&str]) -> Document {
        Document::Object(
            keys.iter()
                .filter_map(|&key| Some((key.into(), Document::Scalar(value.get(key)?.clone()))))
                .collect(),
        )
    }
    let mut out = order(value, &["baseUrl", "api", "apiKey", "compat", "models"]);
    if let Some(rows) = value["models"].as_array() {
        let models = rows
            .iter()
            .map(|row| {
                let mut model = order(
                    row,
                    &[
                        "id",
                        "name",
                        "input",
                        "reasoning",
                        "thinkingLevelMap",
                        "contextWindow",
                        "maxTokens",
                    ],
                );
                if let Some(levels) = row.get("thinkingLevelMap") {
                    *model
                        .object_child("thinkingLevelMap")
                        .expect("ordered model object") = order(
                        levels,
                        &["off", "minimal", "low", "medium", "high", "xhigh", "max"],
                    );
                }
                model
            })
            .collect();
        *out.object_child("models").expect("ordered provider object") = Document::Array(models);
    }
    out
}

pub(crate) fn verify_absent() -> Result<(), String> {
    if metadata(&root()?, true)?.is_none() {
        return Ok(());
    }
    let accounts = Accounts::load()?;
    for profile in &accounts.profiles {
        accounts.boundary(profile)?;
        let Some(raw) = catalog_sync::read(&profile.catalog, 16 * 1024 * 1024)? else {
            continue;
        };
        let doc = crate::integration_json::Document::parse(&raw)?.value();
        if !doc.is_object()
            || doc.get("providers").is_some_and(|providers| {
                !providers.is_object() || providers.get("opencodex").is_some()
            })
        {
            return Err("Aside routing cannot be ruled out without a cleanup receipt".into());
        }
    }
    accounts.verify_manifest()
}
