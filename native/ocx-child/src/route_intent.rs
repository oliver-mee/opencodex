//! Home-owned route policy and device-local opt-outs, in the order used by Home's digest.
use crate::managed_link;
use crate::platform::{open_regular_key_file, sha256_hex};
use serde::ser::{SerializeMap, Serializer};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::Path;

pub(crate) const CLIENTS: &[&str] = &[
    "codex",
    "claude",
    "claude-desktop",
    "grok",
    "qoder",
    "qoder-cn",
    "workbuddy",
    "workbuddy-ai",
    "opencode",
    "pi",
    "omp",
    "hermes",
    "openclaw",
    "kimi",
    "gajae",
    "dsh",
    "mcode",
    "zcode",
    "commandcode",
    "prime",
    "aside",
    "raycast",
    "omo",
    "cline",
    "kilo",
    "droid",
    "gentle-shell",
    "t3code",
];

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Intent {
    enabled: bool,
    #[serde(
        skip_serializing_if = "Option::is_none",
        default,
        deserialize_with = "some"
    )]
    model_names: Option<ModelNames>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        default,
        deserialize_with = "some"
    )]
    accounts: Option<Accounts>,
}
fn some<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum ModelNames {
    Alias,
    Routed,
}
#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum Accounts {
    AllOrNone(String),
    Ids(Vec<String>),
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Source {
    Native,
    Builtin,
    Default,
    Device,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Home {
    name: String,
    version: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Document {
    version: u32,
    home: Home,
    clients: BTreeMap<String, Intent>,
    sources: BTreeMap<String, Source>,
    #[serde(
        default,
        deserialize_with = "some",
        skip_serializing_if = "Option::is_none"
    )]
    client_revisions: Option<BTreeMap<String, u64>>,
}
fn label(s: &str, max: usize) -> bool {
    !s.is_empty() && s.trim()==s && s.encode_utf16().count()<=max
        && !s.chars().any(|c|matches!(c,'\0'..='\u{1f}'|'\u{7f}'|'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
}
fn parse(raw: &[u8]) -> Result<Document, String> {
    parse_document(raw, false)
}
fn parse_document(raw: &[u8], allow_native: bool) -> Result<Document, String> {
    let invalid = "Home route policy is invalid";
    let mut doc: Document = serde_json::from_slice(raw).map_err(|_| invalid)?;
    if doc.version != 1
        || !label(&doc.home.name, 255)
        || !label(&doc.home.version, 64)
        || doc.clients.len() != CLIENTS.len()
        || doc.sources.len() != CLIENTS.len()
        || doc.client_revisions.as_ref().is_some_and(|r| {
            r.iter()
                .any(|(id, n)| !CLIENTS.contains(&id.as_str()) || *n > 9_007_199_254_740_991)
        })
    {
        return Err(invalid.into());
    }
    for &id in CLIENTS {
        let intent = doc.clients.get_mut(id).ok_or(invalid)?;
        if !doc.sources.contains_key(id)
            || (matches!(doc.sources[id], Source::Native)
                && !(allow_native && matches!(id, "codex" | "claude" | "claude-desktop" | "grok")))
            || (id != "aside" && intent.accounts.is_some())
        {
            return Err(invalid.into());
        }
        match &mut intent.accounts {
            Some(Accounts::AllOrNone(value)) if !matches!(value.as_str(), "all" | "none") => {
                return Err(invalid.into());
            }
            Some(Accounts::Ids(list)) => {
                if list.is_empty()
                    || list.len() > 128
                    || list.iter().any(|s| {
                        !label(s, 128)
                            || !s
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"@._+-".contains(&b))
                            || (s.len() > 1
                                && s.starts_with(['u', 'U'])
                                && s[1..].bytes().all(|b| b.is_ascii_digit()))
                    })
                {
                    return Err(invalid.into());
                }
                list.sort();
                if list.windows(2).any(|w| w[0] == w[1]) {
                    return Err(invalid.into());
                }
            }
            _ => {}
        }
    }
    Ok(doc)
}

struct Ordered<'a, T>(&'a BTreeMap<String, T>);
impl<T: Serialize> Serialize for Ordered<'_, T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(Some(CLIENTS.len()))?;
        for &id in CLIENTS {
            map.serialize_entry(id, &self.0[id])?;
        }
        map.end()
    }
}
#[derive(Serialize)]
struct Digest<'a> {
    version: u32,
    clients: Ordered<'a, Intent>,
    sources: Ordered<'a, Source>,
}
fn home_digest(doc: &Document) -> String {
    sha256_hex(
        &serde_json::to_vec(&Digest {
            version: 1,
            clients: Ordered(&doc.clients),
            sources: Ordered(&doc.sources),
        })
        .unwrap(),
    )
}
fn saved_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>, String> {
    if matches!(fs::symlink_metadata(path), Err(e) if e.kind()==ErrorKind::NotFound) {
        return Ok(None);
    }
    let mut data = Vec::new();
    open_regular_key_file(path)?
        .take(65537)
        .read_to_end(&mut data)
        .map_err(|_| "route state unreadable")?;
    if data.len() > 65536 {
        return Err("route state too large".into());
    }
    serde_json::from_slice(&data)
        .map(Some)
        .map_err(|_| "route state malformed".into())
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Initial {
    enabled: bool,
    revision: u64,
}
fn initial_selection(home: &Path, link: &str) -> Result<BTreeMap<String, Initial>, String> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Record {
        version: u32,
        link_id: String,
        clients: BTreeMap<String, Initial>,
    }
    let path = home
        .join("route-intent")
        .join(format!("initial-{link}.json"));
    let Some(record): Option<Record> = saved_json(&path)? else {
        return Ok(BTreeMap::new());
    };
    if record.version != 1
        || record.link_id != link
        || record
            .clients
            .iter()
            .any(|(id, v)| !CLIENTS.contains(&id.as_str()) || v.revision > 9_007_199_254_740_991)
    {
        return Err("invalid enrollment route selection".into());
    }
    Ok(record.clients)
}
pub(crate) fn local_off(home: &Path) -> Result<BTreeSet<String>, String> {
    #[derive(Deserialize)]
    struct Off {
        version: u32,
        clients: Vec<String>,
    }
    let Some(saved): Option<Off> = saved_json(&home.join("route-intent/local-off.json"))? else {
        return Ok(BTreeSet::new());
    };
    let mut set = BTreeSet::new();
    if saved.version != 1
        || saved
            .clients
            .into_iter()
            .any(|id| !CLIENTS.contains(&id.as_str()) || !set.insert(id))
    {
        return Err("invalid route opt-outs".into());
    }
    Ok(set)
}

pub(crate) fn inspect(home: &Path) -> Result<serde_json::Value, String> {
    let connection = managed_link::HomeRead::open(home)?;
    load_policy(home, &connection, None).map(|p| p.view)
}

#[derive(PartialEq)]
pub(crate) struct Policy {
    pub(crate) view: serde_json::Value,
    document: serde_json::Value,
    local_only: bool,
    #[cfg(unix)]
    sync_read: Option<SyncRead>,
}

#[cfg(unix)]
#[derive(PartialEq, Clone)]
struct SyncRead {
    fetched_at: String,
    previous_apply: Option<(String, String)>,
    stale: bool,
}

#[cfg(unix)]
pub(crate) fn sync_policy(
    home: &Path,
    connection: &managed_link::HomeRead<'_>,
) -> Result<Option<Policy>, String> {
    let previous = home_proof(home, connection.link_id());
    let previous_apply = previous.as_ref().and_then(|p| {
        Some((
            p["appliedRouteIntentDigest"].as_str()?.to_owned(),
            p["appliedAt"].as_str()?.to_owned(),
        ))
    });
    let (document, fetched_at, stale, local_only) = match connection
        .get_optional("/v1/link-management/route-intent", 65536)
        .and_then(|body| body.map(|bytes| parse(&bytes)).transpose())
    {
        Ok(Some(doc)) => (
            doc,
            crate::platform::format_iso8601_utc(crate::platform::now_epoch_ms()),
            false,
            false,
        ),
        Err(_) if previous.is_some() => {
            let cached = previous.unwrap();
            (
                parse(&serde_json::to_vec(&cached["document"]).unwrap())?,
                cached["fetchedAt"].as_str().unwrap().to_owned(),
                true,
                false,
            )
        }
        _ => {
            connection.verify()?;
            if local_off(home)?.is_empty() {
                return Ok(None);
            }
            (
                offline_selection(home)?,
                crate::platform::format_iso8601_utc(crate::platform::now_epoch_ms()),
                true,
                true,
            )
        }
    };
    let mut policy = project_policy(home, connection, document, local_only)?;
    policy.sync_read = Some(SyncRead {
        fetched_at,
        previous_apply,
        stale,
    });
    Ok(Some(policy))
}

pub(crate) fn load_policy(
    home: &Path,
    connection: &managed_link::HomeRead<'_>,
    offline_client: Option<&str>,
) -> Result<Policy, String> {
    let off = local_off(home)?;
    let (doc, local_only) = match connection.get("/v1/link-management/route-intent", 65536) {
        Ok(body) => (parse(&body)?, false),
        Err(_) if offline_client.is_some_and(|id| off.contains(id)) => {
            connection.verify()?;
            let dir = home.join("route-intent/receipt.json");
            let previous = match fs::symlink_metadata(dir) {
                Err(e) if e.kind() == ErrorKind::NotFound => None,
                Ok(_) => Some(read_receipt(home)?),
                Err(e) => return Err(e.to_string()),
            };
            let document = match previous {
                Some(r) if r["linkId"] == connection.link_id() => {
                    parse(&serde_json::to_vec(&r["document"]).unwrap())?
                }
                Some(r) if r.get("linkId").is_some() => {
                    return Err("route receipt belongs to another link".into());
                }
                _ => offline_selection(home)?,
            };
            (document, true)
        }
        Err(err) => return Err(err),
    };
    project_policy(home, connection, doc, local_only)
}
fn offline_selection(home: &Path) -> Result<Document, String> {
    #[derive(Deserialize)]
    struct Config {
        client: Selection,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Selection {
        selected_clients: Vec<String>,
    }
    let config: Config = managed_link::read_config(home)?;
    let selected = config.client.selected_clients;
    let ids: BTreeSet<_> = selected.iter().map(String::as_str).collect();
    if ids.len() != selected.len() || ids.iter().any(|id| !CLIENTS.contains(id)) {
        return Err("invalid saved route selection".into());
    }
    Ok(Document {
        version: 1,
        home: Home {
            name: "Home".into(),
            version: "unavailable".into(),
        },
        clients: CLIENTS
            .iter()
            .map(|&id| {
                (
                    id.into(),
                    Intent {
                        enabled: ids.contains(id),
                        model_names: None,
                        accounts: None,
                    },
                )
            })
            .collect(),
        sources: CLIENTS
            .iter()
            .map(|&id| (id.into(), Source::Builtin))
            .collect(),
        client_revisions: None,
    })
}
fn project_policy(
    home: &Path,
    connection: &managed_link::HomeRead<'_>,
    doc: Document,
    local_only: bool,
) -> Result<Policy, String> {
    let off = local_off(home)?;
    let digest = home_digest(&doc);
    let initial = if local_only {
        BTreeMap::new()
    } else {
        initial_selection(home, connection.link_id())?
    };
    connection.verify()?;
    let rows: Vec<_> = CLIENTS
        .iter()
        .map(|&id| {
            let revision = doc
                .client_revisions
                .as_ref()
                .and_then(|r| r.get(id))
                .copied()
                .unwrap_or(0);
            let enrollment = initial.get(id).filter(|e| e.revision == revision);
            let local_off = off.contains(id);
            serde_json::json!({"client":id,"home":doc.clients[id],"homeSource":doc.sources[id],
            "enrollmentEnabled":enrollment.map(|e|e.enabled),"localOff":local_off,
            "enabled":!local_off && enrollment.map_or(doc.clients[id].enabled, |e|e.enabled)})
        })
        .collect();
    Ok(Policy {
        view: serde_json::json!({"home":{"name":doc.home.name,"version":doc.home.version},"homeDigest":digest,"clients":rows}),
        document: serde_json::to_value(doc).unwrap(),
        local_only,
        #[cfg(unix)]
        sync_read: None,
    })
}

#[cfg(unix)]
impl Policy {
    pub(crate) fn only_local(&self) -> bool {
        self.local_only
    }
    pub(crate) fn applies_to(&self, id: &str) -> bool {
        !self.local_only
            || self.view["clients"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["client"] == id && r["localOff"] == true)
    }
    pub(crate) fn syncing(&self) -> bool {
        self.sync_read.is_some()
    }
    pub(crate) fn aside_accounts(&self) -> &serde_json::Value {
        &self.document["clients"]["aside"]["accounts"]
    }
    pub(crate) fn model_names(&self, id: &str) -> Option<&str> {
        self.document["clients"][id]["modelNames"].as_str()
    }
    pub(crate) fn enabled(&self, id: &str) -> bool {
        self.view["clients"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["client"] == id && r["enabled"] == true)
    }
    pub(crate) fn stale(&self) -> bool {
        self.sync_read.as_ref().is_some_and(|r| r.stale)
    }
    pub(crate) fn verify_local(
        &self,
        home: &Path,
        connection: &managed_link::HomeRead<'_>,
    ) -> Result<(), String> {
        let doc = parse(&serde_json::to_vec(&self.document).unwrap())?;
        if project_policy(home, connection, doc, self.local_only)?.view != self.view {
            return Err("local route policy changed before apply".into());
        }
        Ok(())
    }
}
#[cfg(unix)]
pub(crate) fn enrollment_selection(
    home: &Path,
    link: &str,
    body: Option<&[u8]>,
    requested: &[String],
    explicit: bool,
) -> Result<(Vec<String>, Option<serde_json::Value>), String> {
    let doc = body.map(parse).transpose()?;
    let off = local_off(home)?;
    let prior = initial_selection(home, link)?;
    let mut choices = BTreeMap::new();
    let mut selected = Vec::new();
    for &id in CLIENTS {
        let wanted = requested.iter().any(|s| s == id);
        let override_choice = explicit && (wanted || matches!(id, "codex" | "claude"));
        let revision = doc
            .as_ref()
            .and_then(|d| d.client_revisions.as_ref()?.get(id))
            .copied()
            .unwrap_or(0);
        if override_choice {
            choices.insert(
                id,
                Initial {
                    enabled: wanted,
                    revision,
                },
            );
        }
        let enabled = doc.as_ref().map_or(wanted, |d| {
            if override_choice {
                wanted
            } else {
                prior
                    .get(id)
                    .filter(|c| c.revision == revision)
                    .map_or(d.clients[id].enabled, |c| c.enabled)
            }
        });
        if enabled && !off.contains(id) {
            selected.push(id.to_owned());
        }
    }
    if doc.is_none() {
        selected = requested
            .iter()
            .filter(|id| !off.contains(*id))
            .cloned()
            .collect();
    }
    Ok((
        selected,
        explicit.then(|| serde_json::json!({"version":1,"linkId":link,"clients":choices})),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn digest_matches_home_and_policy_rejects_foreign_clients() {
        let mut clients = serde_json::Map::new();
        let mut sources = serde_json::Map::new();
        for &client in CLIENTS {
            clients.insert(
                client.into(),
                serde_json::json!({"enabled":matches!(client,"codex"|"claude")}),
            );
            sources.insert(client.into(), "builtin".into());
        }
        let mut doc = serde_json::json!({"version":1,"home":{"name":"Home","version":"test"},"clients":clients,"sources":sources});
        let policy = parse(&serde_json::to_vec(&doc).unwrap()).unwrap();
        assert_eq!(
            home_digest(&policy),
            "afcea5dd5c7c45071fe8c1620c98985cd460475ebc986e8cefe3df9a4f2d2dd7"
        );
        doc["clients"]["pi"]["accounts"] = "all".into();
        assert!(parse(&serde_json::to_vec(&doc).unwrap()).is_err());
    }
}

#[derive(Serialize)]
struct ClientDigest<'a> {
    version: u32,
    client: &'a str,
    intent: &'a Intent,
    source: &'a Source,
}
pub(crate) fn read_receipt(home: &Path) -> Result<serde_json::Value, String> {
    let file = open_regular_key_file(&home.join("route-intent/receipt.json"))
        .map_err(|_| "route intent receipt unavailable")?;
    let mut bytes = Vec::new();
    file.take(16 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "route intent receipt unreadable")?;
    if bytes.len() > 16 * 1024 * 1024 {
        return Err("route intent receipt too large".into());
    }
    serde_json::from_slice(&bytes).map_err(|_| "invalid route receipt".into())
}
// The disconnect materializer withdraws the active digest before touching files.
#[cfg(unix)]
pub(crate) fn disconnect_receipt(
    home: &Path,
    link: &str,
    old: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    use serde_json::{Value, json};
    let mut doc = parse_document(&serde_json::to_vec(&old["document"]).unwrap(), true)?;
    let off = local_off(home)?;
    let mut sources = serde_json::to_value(&doc.sources).unwrap();
    let mut outcomes = Vec::with_capacity(CLIENTS.len());
    for &id in CLIENTS {
        let intent = doc.clients.get_mut(id).ok_or("missing route client")?;
        intent.enabled = false;
        let source = &doc.sources[id];
        let mut row = json!({"client":id,"outcome":"stale"});
        if !matches!(id, "codex" | "claude" | "claude-desktop" | "grok") {
            row["intentDigest"] = sha256_hex(
                &serde_json::to_vec(&ClientDigest {
                    version: 1,
                    client: id,
                    intent,
                    source,
                })
                .unwrap(),
            )
            .into();
            if off.contains(id) {
                row["source"] = "local".into();
            }
        }
        if off.contains(id) {
            sources[id] = "local".into();
        }
        outcomes.push(row);
    }
    let models = old.get("models").cloned().unwrap_or_else(|| json!([]));
    let result = json!({"version":1,"models":models,"linkId":link,"document":doc,"clients":doc.clients,"sources":sources,"selectedClients":[],"outcomes":outcomes,"appliedRouteIntentDigest":Value::Null,"appliedAt":crate::platform::format_iso8601_utc(crate::platform::now_epoch_ms())});
    Ok(result)
}

pub(crate) fn saved_status(home: &Path) -> Result<serde_json::Value, String> {
    let c = managed_link::HomeRead::open(home)?;
    bound_status(home, &c)
}
pub(crate) fn bound_status(
    home: &Path,
    c: &managed_link::HomeRead<'_>,
) -> Result<serde_json::Value, String> {
    let status = receipt_status(home, c.link_id(), &read_receipt(home)?)?;
    c.verify()?;
    Ok(status)
}
fn receipt_status(
    home: &Path,
    link: &str,
    receipt: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    use serde_json::{Value, json};
    let applied = &receipt["appliedRouteIntentDigest"];
    if receipt["version"] != 1
        || receipt.get("linkId").is_some_and(|id| id != link)
        || receipt.get("appliedRouteIntentDigest").is_none()
        || !(applied.is_null()
            || applied
                .as_str()
                .is_some_and(crate::relay_auth::is_valid_hex64))
        || !receipt["appliedAt"]
            .as_str()
            .is_some_and(|t| chrono::DateTime::parse_from_rfc3339(t).is_ok())
    {
        return Err("invalid route receipt identity".into());
    }
    let mut doc = parse_document(&serde_json::to_vec(&receipt["document"]).unwrap(), true)?;
    let mut outcomes = BTreeMap::new();
    for row in receipt["outcomes"]
        .as_array()
        .ok_or("missing route outcomes")?
    {
        let id = row["client"].as_str().ok_or("missing route client")?;
        if !CLIENTS.contains(&id)
            || outcomes.insert(id, row).is_some()
            || !matches!(
                row["outcome"].as_str(),
                Some("current" | "failed" | "conflict" | "stale" | "not_installed")
            )
        {
            return Err("invalid route outcome".into());
        }
        if let Some(initial) = row.get("initialIntent")
            && row["initialRevision"].as_u64()
                == Some(
                    doc.client_revisions
                        .as_ref()
                        .and_then(|r| r.get(id))
                        .copied()
                        .unwrap_or(0),
                )
        {
            let intent: Intent =
                serde_json::from_value(initial.clone()).map_err(|_| "invalid enrollment intent")?;
            let current = doc.clients.get_mut(id).unwrap();
            current.enabled = intent.enabled;
            if intent.model_names.is_some() {
                current.model_names = intent.model_names;
            }
            if intent.accounts.is_some() {
                current.accounts = intent.accounts;
            }
            doc.sources.insert(id.into(), Source::Device);
        }
    }
    if outcomes.len() != CLIENTS.len() {
        return Err("incomplete route outcomes".into());
    }
    let desired = home_digest(&doc);
    let off = local_off(home)?;
    let mut stale = Vec::new();
    let mut rows = Vec::new();
    for &id in CLIENTS {
        let row = outcomes[id];
        let intent = &doc.clients[id];
        let source = &doc.sources[id];
        let local = off.contains(id) || row["source"] == "local";
        let hash = sha256_hex(
            &serde_json::to_vec(&ClientDigest {
                version: 1,
                client: id,
                intent,
                source,
            })
            .unwrap(),
        );
        let outdated = !local
            && row["outcome"] != "stale"
            && match row["intentDigest"].as_str() {
                Some(recorded) => recorded != hash,
                None => row["outcome"] == "current" && applied != &desired,
            };
        let mut view = json!({"client":id,"intent":if !local && intent.enabled{"on"}else{"off"},
            "source":if local{Value::String("local".into())}else{serde_json::to_value(source).unwrap()},
            "applied":if outdated{Value::String("stale".into())}else{row["outcome"].clone()}});
        if let Some(target) = row["target"].as_str().filter(|v| !v.is_empty()) {
            view["target"] = target.into();
        }
        if row["outcome"] == "stale" {
            stale.push(id);
        }
        rows.push(view);
    }
    let mut status = json!({"schema":"ocx.route-to/1","devices":[{"id":link,"alias":"this","desiredDigest":desired,
        "appliedRouteIntentDigest":applied,"clients":rows}]});
    if receipt["catalogPending"] == true || !stale.is_empty() {
        status["deferred"] = json!({"reason":"intent_or_catalog_pending","clients":stale});
    }
    Ok(status)
}

#[cfg(unix)]
fn checked_receipt(home: &Path, link: &str) -> Result<Option<serde_json::Value>, String> {
    if matches!(fs::symlink_metadata(home.join("route-intent/receipt.json")), Err(e) if e.kind()==ErrorKind::NotFound)
    {
        return Ok(None);
    }
    let r = read_receipt(home)?;
    validate_receipt(home, link, &r)?;
    Ok(Some(r))
}
#[cfg(unix)]
pub(crate) fn validate_receipt(
    home: &Path,
    link: &str,
    r: &serde_json::Value,
) -> Result<(), String> {
    receipt_status(home, link, r)?;
    let selected = r["selectedClients"]
        .as_array()
        .ok_or("invalid selected clients")?;
    let ids = selected
        .iter()
        .map(|id| {
            id.as_str()
                .filter(|id| CLIENTS.contains(id))
                .ok_or("invalid selected client")
        })
        .collect::<Result<BTreeSet<_>, _>>()?;
    if ids.len() != selected.len() {
        return Err("duplicate selected clients".into());
    }
    let mut effective = r["document"].clone();
    effective["clients"] = r["clients"].clone();
    let effective = parse_document(&serde_json::to_vec(&effective).unwrap(), true)?;
    for &id in CLIENTS {
        let intent = &effective.clients[id];
        if intent.enabled != ids.contains(id)
            || !matches!(
                r["sources"][id].as_str(),
                Some("builtin" | "default" | "device" | "native" | "local")
            )
        {
            return Err("invalid effective route selection".into());
        }
    }
    if r.get("models").is_some_and(|models| {
        !models.as_array().is_some_and(|rows| {
            rows.iter().all(|r| {
                ["namespaced", "provider", "id"]
                    .iter()
                    .all(|k| r[k].is_string())
            })
        })
    }) {
        return Err("invalid receipt roster".into());
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn set_local_off(
    home: &Path,
    client: &str,
    off: bool,
    device: Option<&str>,
    connection: &managed_link::HomeRead<'_>,
) -> Result<(), String> {
    use crate::{mutation_lock::MutationLock, platform::write_private_atomic};
    if !CLIENTS.contains(&client) {
        return Err("unknown route client".into());
    }
    let _lifecycle = MutationLock::lifecycle()?;
    connection.verify()?;
    if device.is_some_and(|id| id != "this" && id != connection.link_id()) {
        return Err("a Child can target only this device or its own link id".into());
    }
    let dir = home.join("route-intent");
    crate::platform::reject_symlink(&dir)?;
    let mut clients = local_off(home)?;
    if off {
        clients.insert(client.to_owned());
    } else {
        clients.remove(client);
    }
    invalidate_client(home, connection.link_id(), client)?;
    write_private_atomic(
        &dir.join("local-off.json"),
        &serde_json::to_vec(&serde_json::json!({"version":1,"clients":clients})).unwrap(),
    )
}

/// Caller holds the client lifecycle lock.
#[cfg(unix)]
pub(crate) fn invalidate_client(home: &Path, link: &str, client: &str) -> Result<(), String> {
    invalidate(home, link, Some(client))
}

#[cfg(unix)]
pub(crate) fn invalidate(home: &Path, link: &str, client: Option<&str>) -> Result<(), String> {
    let dir = home.join("route-intent");
    crate::platform::reject_symlink(&dir)?;
    let receipt = checked_receipt(home, link)?;
    apply::withdraw_home_record(home)?;
    if let Some(mut receipt) = receipt {
        receipt["appliedRouteIntentDigest"] = serde_json::Value::Null;
        for row in receipt["outcomes"].as_array_mut().unwrap() {
            if client.is_none_or(|id| row["client"] == id) {
                row["outcome"] = "stale".into();
            }
        }
        crate::platform::write_private_atomic(
            &dir.join("receipt.json"),
            &serde_json::to_vec(&receipt).unwrap(),
        )?;
    }
    Ok(())
}

#[cfg(unix)]
#[path = "route_apply.rs"]
mod apply;
#[cfg(unix)]
pub(crate) use apply::{ApplyReceipt, aside_profile_owned, finish_unowned_files};

#[cfg(unix)]
fn peer_rows(rows: &[serde_json::Value]) -> Result<Vec<serde_json::Value>, String> {
    use serde_json::{Value, json};
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for r in rows {
        let id = r["client"].as_str().ok_or("invalid route client")?;
        if !CLIENTS.contains(&id)
            || !seen.insert(id)
            || !matches!(
                r["outcome"].as_str(),
                Some("current" | "stale" | "not_installed" | "failed" | "conflict")
            )
        {
            return Err("invalid route disposition".into());
        }
        let mut row = json!({"client":id,"outcome":r["outcome"]});
        if let Some(source) = r.get("source") {
            if source != "local" {
                return Err("invalid outcome source".into());
            }
            row["source"] = "local".into();
        }
        if let Some(d) = r.get("intentDigest") {
            if !d.as_str().is_some_and(crate::relay_auth::is_valid_hex64) {
                return Err("invalid client digest".into());
            }
            row["intentDigest"] = d.clone();
        }
        match (r.get("initialIntent"), r.get("initialRevision")) {
            (None, None) => {}
            (Some(i), Some(v))
                if i.as_object().is_some_and(|o| o.len() == 1)
                    && i["enabled"].is_boolean()
                    && v.as_u64().is_some_and(|n| n <= 9_007_199_254_740_991) =>
            {
                row["initialIntent"] = json!({"enabled":i["enabled"]});
                row["initialRevision"] = v.clone();
            }
            _ => return Err("invalid enrollment outcome".into()),
        }
        if id == "aside"
            && let Some(t) = r.get("target").and_then(Value::as_str)
            && !t.is_empty()
            && t.len() <= 256
            && t.split(',').all(|id| {
                id.strip_prefix('u')
                    .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            })
        {
            row["target"] = t.into();
        }
        out.push(row);
    }
    Ok(out)
}

// The persistent reporter needs the receipt shape but never sends the model roster.
// Validate each model as it passes through a buffered reader, then release the row.
#[cfg(unix)]
fn report_receipt(home: &Path, link: &str) -> Option<serde_json::Value> {
    #[derive(Deserialize)]
    struct Model {
        #[serde(rename = "namespaced")]
        _namespaced: String,
        #[serde(rename = "provider")]
        _provider: String,
        #[serde(rename = "id")]
        _id: String,
    }
    struct Models;
    impl<'de> serde::de::Visitor<'de> for Models {
        type Value = ();
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an array of models")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
            while seq.next_element::<Model>()?.is_some() {}
            Ok(())
        }
    }
    fn models<'de, D: serde::Deserializer<'de>>(d: D) -> Result<(), D::Error> {
        d.deserialize_seq(Models)
    }
    #[derive(Deserialize)]
    struct Receipt {
        #[serde(default, rename = "models", deserialize_with = "models")]
        _models: (),
        #[serde(flatten)]
        rest: serde_json::Map<String, serde_json::Value>,
    }
    let f = open_regular_key_file(&home.join("route-intent/receipt.json")).ok()?;
    const LIMIT: u64 = 16 * 1024 * 1024;
    if f.metadata().ok()?.len() > LIMIT {
        return None;
    }
    let mut stream = std::io::BufReader::new(f).take(LIMIT + 1);
    let r: Receipt = serde_json::from_reader(&mut stream).ok()?;
    if stream.limit() == 0 {
        return None;
    }
    let value = serde_json::Value::Object(r.rest);
    validate_receipt(home, link, &value).ok()?;
    Some(value)
}

#[cfg(unix)]
fn home_proof(home: &Path, link: &str) -> Option<serde_json::Value> {
    use serde_json::Value;
    let proof: Value = saved_json(&home.join("link/home-route-intent.json")).ok()??;
    let fields = [
        "linkId",
        "fetchedAt",
        "appliedAt",
        "document",
        "appliedRouteIntentDigest",
        "routeClientOutcomes",
    ];
    if !proof
        .as_object()?
        .keys()
        .all(|k| fields.contains(&k.as_str()))
        || proof.as_object()?.len() != fields.len()
        || proof["linkId"] != link
        || !["fetchedAt", "appliedAt"].iter().all(|k| {
            proof[k].as_str().is_some_and(|s| {
                chrono::DateTime::parse_from_rfc3339(s).is_ok_and(|d| {
                    d.to_utc()
                        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
                        == s
                })
            })
        })
    {
        return None;
    }
    let doc = parse(&serde_json::to_vec(&proof["document"]).ok()?).ok()?;
    let declared = proof["routeClientOutcomes"].as_array()?;
    for row in declared {
        let allowed = [
            "client",
            "outcome",
            "source",
            "message",
            "target",
            "intentDigest",
            "initialIntent",
            "initialRevision",
        ];
        if !row
            .as_object()?
            .keys()
            .all(|k| allowed.contains(&k.as_str()))
            || ["target", "message"].iter().any(|k| {
                row.get(k)
                    .is_some_and(|v| !v.as_str().is_some_and(|s| label(s, 256)))
            })
        {
            return None;
        }
    }
    let rows = peer_rows(declared).ok()?;
    let complete = rows.len() == CLIENTS.len()
        && rows.iter().all(|r| {
            r["outcome"] == "current"
                && !(r["source"] == "local" && doc.clients[r["client"].as_str().unwrap()].enabled)
        });
    let digest = if complete {
        Value::String(home_digest(&doc))
    } else {
        Value::Null
    };
    if proof["appliedRouteIntentDigest"] != digest {
        return None;
    }
    Some(proof)
}

#[cfg(unix)]
pub(crate) fn report_fields(
    home: &Path,
    link: &str,
) -> Option<(serde_json::Value, serde_json::Value)> {
    use serde_json::json;
    let proof = home_proof(home, link)?;
    let receipt = report_receipt(home, link)?;
    if receipt["linkId"] != link
        || receipt["catalogPending"] == true
        || receipt["appliedRouteIntentDigest"] != proof["appliedRouteIntentDigest"]
    {
        return None;
    }
    let parse_doc = |v: &serde_json::Value| parse(&serde_json::to_vec(v).ok()?).ok();
    let doc = parse_doc(&receipt["document"])?;
    let desired = home_digest(&doc);
    if home_digest(&parse_doc(&proof["document"])?) != desired {
        return None;
    }
    let off = local_off(home).ok()?;
    for &id in CLIENTS {
        let mut intent = serde_json::to_value(&doc.clients[id]).ok()?;
        let source = if off.contains(id) {
            intent["enabled"] = false.into();
            "local".into()
        } else {
            serde_json::to_value(&doc.sources[id]).ok()?
        };
        if receipt["clients"][id] != intent || receipt["sources"][id] != source {
            return None;
        }
    }
    let rows = peer_rows(receipt["outcomes"].as_array()?).ok()?;
    if rows != peer_rows(proof["routeClientOutcomes"].as_array()?).ok()? {
        return None;
    }
    Some((proof["appliedRouteIntentDigest"].clone(), json!(rows)))
}
