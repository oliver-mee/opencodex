//! Enroll the full headless client using the credential delivered on stdin by Home.
mod transaction;
use crate::{
    catalog_sync, managed_link, mutation_lock::MutationLock, platform, relay, route_intent,
};
use serde_json::{Value, json};
use std::{collections::HashSet, path::Path, time::Duration};
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) use transaction::recover_join;

struct Options {
    join_sidecar: Option<Vec<u8>>,
    link: String,
    port: u16,
    clients: Vec<String>,
    explicit: bool,
    no_sync: bool,
    timeout: Duration,
}
impl Options {
    fn parse(args: &[&str]) -> Option<Self> {
        let mut it = args.iter().copied();
        let mut seen = HashSet::new();
        let (mut link, mut port, mut clients) = (None, None, None);
        let mut timeout = relay::FETCH_DEADLINE;
        while let Some(arg) = it.next() {
            let (name, value) = arg
                .split_once('=')
                .map_or((arg, None), |(k, v)| (k, Some(v)));
            if !seen.insert(name) {
                return None;
            }
            let mut val = || value.or_else(|| it.next());
            match name {
                "--link" | "--key-stdin" | "--no-sync" if value.is_none() => (),
                "--tunnel-port" => port = Some(val()?.parse::<u16>().ok().filter(|p| *p >= 1024)?),
                "--link-id" => {
                    let id = val()?;
                    if !crate::relay_auth::is_valid_link_id(id) {
                        return None;
                    }
                    link = Some(id.to_owned());
                }
                "--catalog-timeout" => {
                    timeout =
                        Duration::from_secs(val()?.parse().ok().filter(|n| (1..=120).contains(n))?)
                }
                "--clients" => {
                    let mut list = Vec::new();
                    for id in val()?.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        if !route_intent::CLIENTS.contains(&id) {
                            return None;
                        }
                        if !list.iter().any(|x| x == id) {
                            list.push(id.to_owned())
                        }
                    }
                    if list.is_empty() {
                        return None;
                    }
                    clients = Some(list);
                }
                _ => return None,
            }
        }
        if !seen.contains("--key-stdin") || !seen.contains("--link") {
            return None;
        }
        Some(Self {
            join_sidecar: None,
            link: link?,
            port: port?,
            explicit: clients.is_some(),
            clients: clients.unwrap_or_else(|| vec!["codex".into(), "claude".into()]),
            no_sync: seen.contains("--no-sync"),
            timeout,
        })
    }
}

fn ready(body: &[u8]) -> Result<(), String> {
    let r: Value = serde_json::from_slice(body).map_err(|_| "invalid Home readiness document")?;
    let valid_origin = r["managementUrl"]
        .as_str()
        .and_then(|s| url::Url::parse(s).ok())
        .is_some_and(|u| {
            matches!(u.scheme(), "http" | "https")
                && u.has_host()
                && u.username().is_empty()
                && u.password().is_none()
                && u.path() == "/"
                && u.query().is_none()
                && u.fragment().is_none()
        });
    let features_ok = r.get("features").is_none_or(|f| {
        f.as_array().is_some_and(|a| {
            let mut seen = HashSet::new();
            a.len() <= 64
                && a.iter().all(|v| {
                    v.as_str().is_some_and(|s| {
                        !s.is_empty()
                            && s.encode_utf16().count() <= 80
                            && !s.bytes().any(|b| b < 32 || b == 127)
                            && seen.insert(s)
                    })
                })
        })
    });
    if r["status"] != "ready"
        || !r["protocol"]
            .as_u64()
            .is_some_and(|p| (1..=9_007_199_254_740_991).contains(&p))
        || r["minimumClientProtocol"].as_u64() != Some(1)
        || !valid_origin
        || !features_ok
    {
        return Err("Home is not ready or its remote protocol is incompatible".into());
    }
    Ok(())
}

fn enroll(home: &Path, opts: &Options, creds: &relay::RelayCredentials) -> Result<(), String> {
    let _apply = MutationLock::link_apply(home)?;
    enroll_locked(home, opts, creds)?;
    finish_sync(home, opts.no_sync)
}

fn enroll_locked(
    home: &Path,
    opts: &Options,
    creds: &relay::RelayCredentials,
) -> Result<(), String> {
    let codex = platform::resolve_codex_home();
    if !transaction::recover(home, &codex, opts, creds)? {
        let before = transaction::admit(home, &codex, opts, creds)?;
        let get = |path, auth, limit| {
            relay::fetch_home_authenticated(opts.port, creds, "GET", path, auth, None, limit)
                .map_err(|_| format!("could not authenticate Home for {path}"))
        };
        let (head, body, _) = get("/readyz", crate::routes::RelayAuthKind::ApiKeyHeader, 65536)?;
        if head.status != 200 {
            return Err(format!("Home readiness returned HTTP {}", head.status));
        }
        ready(&body)?;
        let catalog = managed_link::download_catalog(opts.port, creds, opts.timeout)?
            .ok_or("Home catalog is unavailable")?;
        let doc = get(
            "/v1/link-management/route-intent",
            crate::routes::RelayAuthKind::Bearer,
            65536,
        )
        .ok()
        .filter(|(h, _, _)| h.status == 200);
        let (selected, initial) = route_intent::enrollment_selection(
            home,
            &opts.link,
            doc.as_ref().map(|(_, b, _)| b.as_slice()),
            &opts.clients,
            opts.explicit,
        )?;
        let home_settings = if selected.iter().any(|id| id == "codex") {
            get(
                relay::HOME_SETTINGS_PATH,
                crate::routes::RelayAuthKind::Bearer,
                crate::managed_settings::LIMIT,
            )
            .ok()
            .filter(|(h, _, _)| h.status == 200)
            .and_then(|(_, bytes, _)| {
                crate::codex_settings::parse_home_codex_settings_document(&bytes)
            })
            .map(|d| d.settings)
        } else {
            None
        };
        transaction::commit(
            home,
            &codex,
            opts,
            creds,
            &before,
            &catalog,
            selected,
            initial,
            home_settings,
        )?;
    }
    Ok(())
}

pub(crate) fn finish_sync(home: &Path, no_sync: bool) -> Result<(), String> {
    let connected = managed_link::HomeRead::open(home)?;
    if !no_sync
        && crate::managed_sync::sync(home, &connected).map_err(|e| {
            format!(
                "connected to Home, but route synchronization failed ({e}). Retry with ocx sync"
            )
        })?
    {
        return Err(
            "connected to Home with route synchronization pending. Retry with ocx sync".into(),
        );
    }
    connected.verify()
}
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn enroll_join(
    home: &Path,
    port: u16,
    creds: &relay::RelayCredentials,
    sidecar: &[u8],
    clients: Option<&[String]>,
    _apply: &MutationLock,
) -> Result<(), String> {
    let opts = Options {
        join_sidecar: Some(sidecar.to_vec()),
        link: creds.link_id.clone(),
        port,
        clients: clients.map_or_else(|| vec!["codex".into(), "claude".into()], |ids| ids.to_vec()),
        explicit: clients.is_some(),
        no_sync: false,
        timeout: relay::FETCH_DEADLINE,
    };
    enroll_locked(home, &opts, creds)
}
pub(crate) fn command(home: &Path, args: &[&str]) -> u8 {
    let Some(opts) = Options::parse(args) else {
        eprintln!(
            "Usage: ocx connect --link --key-stdin --link-id ID --tunnel-port PORT [--clients LIST] [--no-sync] [--catalog-timeout SECONDS]"
        );
        return 2;
    };
    let (api_key_id, raw_token) = match crate::cli::read_stdin_credential() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let creds = relay::RelayCredentials {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        tunnel: None,
        api_key_id,
        link_id: opts.link.clone(),
        token_fingerprint: platform::sha256_hex(raw_token.as_slice()),
        raw_token,
    };
    match enroll(home, &opts, &creds) {
        Ok(()) => {
            println!("Connected to OpenCodex Home via Remote Link");
            0
        }
        Err(e) => {
            eprintln!("Link enrollment: {e}");
            1
        }
    }
}
