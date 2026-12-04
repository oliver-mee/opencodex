//! Write-ahead local receipt for a verified client apply. Callers hold the lifecycle lock.
use super::*;
use crate::platform::{
    format_iso8601_utc, now_epoch_ms, sync_parent_directory, write_private_atomic,
};
use serde_json::{Value, json};
use std::path::PathBuf;

fn file_client(client: &str) -> bool {
    CLIENTS.contains(&client)
        && !matches!(
            client,
            "codex" | "claude" | "claude-desktop" | "grok" | "aside"
        )
}
fn capture_originals(home: &Path, link: &str, first: bool, owners: &Value) -> Result<(), String> {
    let path = home.join("link/file-intent-originals.json");
    let existing: Option<Value> = saved_json(&path)?;
    if let Some(record) = &existing {
        if record.as_object().is_none_or(|r| r.len() != 3)
            || record["version"] != 1
            || !record["linkId"]
                .as_str()
                .is_some_and(crate::relay_auth::is_valid_link_id)
            || !record["clients"].as_object().is_some_and(|cs| {
                cs.iter().all(|(id, v)| {
                    file_client(id)
                        && v.as_object().is_some_and(|o| {
                            o.iter().all(|(k, v)| {
                                k == "modelNames" && matches!(v.as_str(), Some("alias" | "routed"))
                            })
                        })
                })
            })
        {
            return Err("invalid original file integration record".into());
        }
        if record["linkId"] == link {
            return Ok(());
        }
    }
    if !first {
        return Ok(());
    }
    let mut clients = serde_json::Map::new();
    for (client, owner) in owners
        .as_object()
        .ok_or("invalid integration ownership records")?
    {
        if owner["clientId"] != client.as_str() {
            return Err("invalid integration owner identity".into());
        }
        if file_client(client) {
            let data = match owner.get("modelNames") {
                None => json!({}),
                Some(v) if matches!(v.as_str(), Some("alias" | "routed")) => {
                    json!({"modelNames":v})
                }
                _ => return Err("invalid owned model naming policy".into()),
            };
            clients.insert(client.clone(), data);
        }
    }
    if !clients.is_empty() {
        write_private_atomic(
            &path,
            &serde_json::to_vec(&json!({"version":1,"linkId":link,"clients":clients})).unwrap(),
        )?;
    } else if existing.is_some() {
        fs::remove_file(&path).map_err(|e| e.to_string())?;
        sync_parent_directory(path.parent().unwrap())?;
    }
    Ok(())
}

pub(super) fn withdraw_home_record(home: &Path) -> Result<(), String> {
    crate::platform::reject_symlink(&home.join("link"))?;
    let path = home.join("link/home-route-intent.json");
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Ok(m) if m.is_file() => {
            fs::remove_file(&path).map_err(|e| e.to_string())?;
            sync_parent_directory(path.parent().unwrap())
        }
        _ => Err("unsafe Home route receipt".into()),
    }
}

pub(crate) struct ApplyReceipt {
    home_record: PathBuf,
    local_only: bool,
    path: PathBuf,
    data: Value,
    index: usize,
    sync_read: Option<SyncRead>,
}
impl ApplyReceipt {
    pub(crate) fn prepare(
        home: &Path,
        link: &str,
        client: &str,
        policy: &Policy,
        owners: &Value,
        models: Option<Vec<Value>>,
    ) -> Result<Self, String> {
        let dir = home.join("route-intent");
        crate::platform::reject_symlink(&dir)?;
        crate::platform::reject_symlink(&home.join("link"))?;
        let previous = checked_receipt(home, link)?;
        capture_originals(
            home,
            link,
            previous.as_ref().is_none_or(|v| v.get("linkId").is_none()),
            owners,
        )?;
        match fs::remove_file(dir.join("unapplied.json")) {
            Ok(()) => sync_parent_directory(&dir)?,
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e.to_string()),
        }
        let prior = previous.as_ref().filter(|r| r["linkId"] == link);
        let mut doc = parse(&serde_json::to_vec(&policy.document).unwrap())?;
        if !policy.local_only {
            let mut initial = initial_selection(home, link)?;
            let count = initial.len();
            initial.retain(|id, i| {
                i.revision
                    == doc
                        .client_revisions
                        .as_ref()
                        .and_then(|rs| rs.get(id))
                        .copied()
                        .unwrap_or(0)
            });
            if count != initial.len() {
                let body = json!({"version":1,"linkId":link,"clients":initial});
                write_private_atomic(
                    &dir.join(format!("initial-{link}.json")),
                    &serde_json::to_vec(&body).unwrap(),
                )?;
            }
        }
        let mut clients = json!({});
        let mut sources = json!({});
        let mut selected = Vec::new();
        let mut outcomes = Vec::new();
        for row in policy.view["clients"]
            .as_array()
            .ok_or("invalid projected route policy")?
        {
            let id = row["client"].as_str().ok_or("missing projected client")?;
            let intent = doc.clients.get_mut(id).ok_or("unknown route client")?;
            if let Some(enabled) = row["enrollmentEnabled"].as_bool() {
                intent.enabled = enabled;
                doc.sources.insert(id.into(), Source::Device);
            }
            let source = &doc.sources[id];
            clients[id] = serde_json::to_value(&*intent).unwrap();
            clients[id]["enabled"] = row["enabled"].clone();
            if row["enabled"] == true {
                selected.push(id);
            }
            let local = row["localOff"] == true;
            sources[id] = if local {
                "local".into()
            } else {
                serde_json::to_value(source).unwrap()
            };
            let digest = sha256_hex(
                &serde_json::to_vec(&ClientDigest {
                    version: 1,
                    client: id,
                    intent,
                    source,
                })
                .unwrap(),
            );
            let mut outcome = json!({"client":id,"outcome":"stale","intentDigest":digest});
            if local {
                outcome["source"] = "local".into();
            }
            if !row["enrollmentEnabled"].is_null() {
                outcome["initialIntent"] = json!({"enabled":row["enrollmentEnabled"]});
                outcome["initialRevision"] = doc
                    .client_revisions
                    .as_ref()
                    .and_then(|m| m.get(id))
                    .copied()
                    .unwrap_or(0)
                    .into();
            }
            if id != client
                && let Some(old) = prior
                    .and_then(|r| r["outcomes"].as_array())
                    .and_then(|rows| {
                        rows.iter().find(|o| {
                            o["client"] == id
                                && o["intentDigest"] == digest
                                && (o["source"] == "local") == local
                        })
                    })
            {
                outcome = old.clone();
            }
            outcomes.push(outcome);
        }
        let index = CLIENTS
            .iter()
            .position(|id| *id == client)
            .ok_or("unknown route client")?;
        let mut data = json!({"version":1,"linkId":link,"document":doc,"clients":clients,"sources":sources,"selectedClients":selected,"outcomes":outcomes,"appliedRouteIntentDigest":null,"appliedAt":format_iso8601_utc(now_epoch_ms())});
        if let Some(old) = prior {
            for key in ["models", "catalogPending"] {
                if let Some(v) = old.get(key) {
                    data[key] = v.clone();
                }
            }
        }
        if let Some(models) = models {
            data["models"] = Value::Array(models);
            data.as_object_mut().unwrap().remove("catalogPending");
        }
        if policy.local_only {
            data["catalogPending"] = true.into();
        }
        withdraw_home_record(home)?;
        let receipt = Self {
            local_only: policy.local_only,
            home_record: home.join("link/home-route-intent.json"),
            path: dir.join("receipt.json"),
            data,
            index,
            sync_read: policy.sync_read.clone(),
        };
        receipt.save()?;
        Ok(receipt)
    }
    fn save(&self) -> Result<(), String> {
        let bytes = serde_json::to_vec(&self.data).map_err(|e| e.to_string())?;
        if bytes.len() > 16 * 1024 * 1024 {
            return Err("route intent receipt too large".into());
        }
        write_private_atomic(&self.path, &bytes)
    }
    pub(crate) fn finish(self, outcome: &str, target: &Path) -> Result<(), String> {
        self.finish_message(outcome, target, None)
    }
    pub(crate) fn finish_message(
        mut self,
        outcome: &str,
        target: &Path,
        message: Option<&str>,
    ) -> Result<(), String> {
        let row = &mut self.data["outcomes"][self.index];
        row["outcome"] = outcome.into();
        row["target"] = json!(target);
        row.as_object_mut().unwrap().remove("message");
        if let Some(message) = message {
            row["message"] = message.into();
        }
        self.publish()
    }
    fn publish(&self) -> Result<(), String> {
        self.save()?;
        if self.local_only {
            return Ok(());
        }
        let rows = self.data["outcomes"].as_array().unwrap();
        // Whole-device success needs the full sync, including current catalog work.
        // Stock rejects a null digest if every row qualifies for a success claim.
        if self.data["appliedRouteIntentDigest"].is_null() && rows.iter().all(|r| {
            r["outcome"] == "current"
                && !(r["source"] == "local"
                    && self.data["document"]["clients"][r["client"].as_str().unwrap()]["enabled"]
                        == true)
        }) {
            return Ok(());
        }
        // Local diagnostics and filesystem paths stay in the local receipt.
        let peer = peer_rows(rows)?;
        let applied = self.data["appliedAt"].as_str().unwrap();
        let fetched_at = self
            .sync_read
            .as_ref()
            .map_or(applied, |s| s.fetched_at.as_str());
        let applied_at = self
            .sync_read
            .as_ref()
            .and_then(|s| s.previous_apply.as_ref())
            .filter(|(digest, _)| self.data["appliedRouteIntentDigest"] == digest.as_str())
            .map_or(applied, |(_, time)| time.as_str());
        let summary = json!({"linkId":self.data["linkId"],"document":self.data["document"],"fetchedAt":fetched_at,"appliedAt":applied_at,"appliedRouteIntentDigest":self.data["appliedRouteIntentDigest"],"routeClientOutcomes":peer});
        let bytes = serde_json::to_vec(&summary).unwrap();
        if bytes.len() > 65536 {
            return Err("Home route receipt too large".into());
        }
        write_private_atomic(&self.home_record, &bytes)
    }
}

/// Aside has one optional legacy owner and separate per-account owners.
pub(crate) fn aside_profile_owned(dir: &Path) -> Result<bool, String> {
    let dir = dir.join("aside-profiles");
    crate::platform::reject_symlink(&dir)?;
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.to_string()),
    };
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name();
        let valid = name.to_str().is_some_and(|s| {
            s.parse::<u64>()
                .is_ok_and(|id| id < (1u64 << 53) && id.to_string() == s)
        });
        if !valid || !entry.file_type().is_ok_and(|m| m.is_dir()) {
            return Err("invalid Aside profile store".into());
        }
        let records = crate::opencode_integration::read_records(&entry.path())?;
        if records.as_object().unwrap().keys().any(|id| id != "aside") {
            return Err("Aside profile storage names another client".into());
        }
        if records.get("aside").is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Recheck unowned file routes against the current installation and ownership state.
pub(crate) fn finish_unowned_files(
    home: &Path,
    link: &str,
    policy: &Policy,
    catalog_current: bool,
    models: Option<&[Value]>,
    overwrite: crate::managed_sync::Overwrite,
) -> Result<(), String> {
    let roster_pending = models.is_none();
    let owners = crate::opencode_integration::read_records(&home.join("integrations"))?;
    let mut data = checked_receipt(home, link)?.ok_or("missing device sync receipt")?;
    if data["linkId"] != link || data["document"]["home"] != policy.document["home"] {
        return Err("device sync receipt changed".into());
    }
    for row in data["outcomes"]
        .as_array_mut()
        .ok_or("invalid device sync receipt")?
    {
        let id = row["client"].as_str().ok_or("missing client")?;
        if !policy.applies_to(id) || id == "opencode" || !(file_client(id) || id == "aside") {
            continue;
        }
        let owned = owners.get(id).is_some()
            || (id == "aside" && aside_profile_owned(&home.join("integrations"))?);
        if matches!(
            id,
            "pi" | "prime"
                | "omo"
                | "gentle-shell"
                | "commandcode"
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
                | "dsh"
                | "zcode"
                | "kilo"
                | "gajae"
                | "mcode"
                | "omp"
                | "hermes"
        ) {
            let enabled = policy.enabled(id);
            if enabled
                && !roster_pending
                && let Err(reason) = if id == "zcode" {
                    crate::client_export::zcode::Target::resolve(
                        &crate::platform::resolve_user_home(),
                    )
                    .map(|t| t.active().to_owned())
                } else {
                    crate::client_export::destination(id)
                }
            {
                if id == "gentle-shell" {
                    row["target"] = json!(
                        crate::platform::resolve_user_home()
                            .join(".gentle-shell/agent/models.json")
                    );
                } else {
                    row.as_object_mut().unwrap().remove("target");
                }
                row["outcome"] = "failed".into();
                row["message"] = reason.into();
                continue;
            }
            let activate = enabled && models.is_some() && crate::route_installation::installed(id);
            let store = home.join("integrations");
            let pending = store.join(format!("native-{id}-pending.json"));
            if activate
                || (!enabled && (owned || pending.try_exists().map_err(|e| e.to_string())?))
            {
                let target = match crate::opencode_integration::provider_path(&store, id) {
                    Ok(target) => target,
                    Err(reason) => {
                        row.as_object_mut().unwrap().remove("target");
                        row["outcome"] = "failed".into();
                        row["message"] = reason.into();
                        continue;
                    }
                };
                let result = if activate {
                    crate::client_export::provider_config(
                        home,
                        id,
                        models.unwrap(),
                        policy.model_names(id),
                    )
                    .and_then(|desired| {
                        crate::opencode_integration::reconcile_provider_file(
                            &store,
                            id,
                            &target,
                            Some(&desired),
                            overwrite.permits(id),
                        )
                    })
                } else {
                    crate::opencode_integration::disable_provider_file(&store, id)
                        .map(|_| owned.then_some("ok"))
                };
                row.as_object_mut().unwrap().remove("target");
                row.as_object_mut().unwrap().remove("message");
                row["target"] = json!(target);
                match result {
                    Ok(message) => {
                        row["outcome"] = "current".into();
                        if let Some(message) = message {
                            row["message"] = message.into();
                        }
                    }
                    Err(message) => {
                        row["outcome"] = if message.contains(" conflict:") {
                            "conflict"
                        } else {
                            "failed"
                        }
                        .into();
                        row["message"] = message.into();
                    }
                }
                continue;
            }
        }
        let missing_message = format!("{id} is not installed");
        if !owned && !policy.enabled(id) {
            let target = crate::route_installation::target(id);
            row.as_object_mut().unwrap().remove("message");
            row["outcome"] = "current".into();
            row.as_object_mut().unwrap().remove("target");
            if let Some(path) = target {
                row["target"] = json!(path);
            }
        } else {
            let missing = if !owned && !roster_pending && policy.enabled(id) {
                crate::route_installation::missing(id)
            } else {
                None
            };
            row.as_object_mut().unwrap().remove("target");
            row.as_object_mut().unwrap().remove("message");
            if let Some(target) = missing {
                row["outcome"] = "not_installed".into();
                if let Some(path) = target {
                    row["target"] = json!(path);
                    row["message"] = missing_message.into();
                }
            } else {
                // A previous receipt cannot prove the current app file or ownership.
                row["outcome"] = "stale".into();
            }
        }
    }
    if roster_pending {
        data["catalogPending"] = true.into();
        for row in data["outcomes"].as_array_mut().unwrap() {
            if policy.enabled(row["client"].as_str().unwrap()) {
                row["outcome"] = "stale".into();
                row.as_object_mut().unwrap().remove("target");
            }
        }
    }
    if catalog_current
        && data["catalogPending"] != true
        && data["outcomes"].as_array().unwrap().iter().all(|row| {
            let id = row["client"].as_str().unwrap();
            row["outcome"] == "current"
                && !(row["source"] == "local" && data["document"]["clients"][id]["enabled"] == true)
        })
    {
        data["appliedRouteIntentDigest"] =
            home_digest(&parse(&serde_json::to_vec(&data["document"]).unwrap())?).into();
    }
    ApplyReceipt {
        path: home.join("route-intent/receipt.json"),
        home_record: home.join("link/home-route-intent.json"),
        local_only: policy.local_only,
        index: 0,
        sync_read: policy.sync_read.clone(),
        data,
    }
    .publish()
}
