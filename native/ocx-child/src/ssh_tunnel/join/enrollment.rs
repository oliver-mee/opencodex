//! Child-initiated enrollment under the same apply lock used by normal sync.
use super::{OfferedKey, home_command};
use crate::{
    catalog_sync, managed_enroll, managed_link,
    mutation_lock::MutationLock,
    platform, relay,
    ssh_tunnel::{Connector, Tunnel},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io,
    net::TcpStream,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Issued {
    link_id: String,
    api_key_id: String,
    key: platform::SecretString,
    listener_port: u16,
}
impl Issued {
    fn parse(raw: platform::SecretString) -> Result<Self, String> {
        let value: Self =
            serde_json::from_str(&raw).map_err(|_| "invalid Home link issue response")?;
        if !crate::relay_auth::is_valid_link_id(&value.link_id)
            || !crate::relay_auth::is_valid_key_id(&value.api_key_id)
            || !crate::state::is_valid_link_token_format(&value.key)
            || value.listener_port == 0
        {
            return Err("invalid Home link issue response".into());
        }
        Ok(value)
    }
}

struct AdmissionTunnel(Mutex<Tunnel>);
impl Connector for AdmissionTunnel {
    fn connect(&self, deadline: Instant) -> io::Result<TcpStream> {
        self.0
            .lock()
            .map_err(|_| io::Error::other("SSH handle unavailable"))?
            .connect(deadline)
    }
}

fn device_alias() -> Result<String, String> {
    let mut buf = [0_u8; 256];
    // SAFETY: buf covers the full writable range passed to gethostname.
    if unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } == 0 {
        let name =
            String::from_utf8_lossy(&buf[..buf.iter().position(|b| *b == 0).unwrap_or(buf.len())]);
        let normalized: String = name
            .trim()
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || "._-".contains(c) {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        let alias = normalized.trim_start_matches('-');
        let alias = &alias[..alias.len().min(253)];
        if managed_link::valid_alias(alias) {
            return Ok(alias.into());
        }
    }
    Ok(format!("client-{}", platform::random_hex(4)?))
}

fn hashed_host(host: &str) -> bool {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let Some((salt, hash)) = host
        .strip_prefix("|1|")
        .and_then(|rest| rest.split_once('|'))
    else {
        return false;
    };
    [salt, hash]
        .into_iter()
        .all(|s| s.len() == 28 && STANDARD.decode(s).is_ok_and(|b| b.len() == 20))
}
fn confirm_pin(home: &Path, alias: &str, key: &OfferedKey) -> Result<(), String> {
    let path = home.join("link/known_hosts");
    let offered = std::fs::read_to_string(key.directory.0.join("known_hosts"))
        .map_err(|_| "offered SSH key unavailable")?;
    let _config = MutationLock::config(home)?;
    let previous = catalog_sync::read(&path, 1024 * 1024)?;
    let existing = std::str::from_utf8(previous.as_deref().unwrap_or_default())
        .map_err(|_| "invalid link known_hosts")?;
    let offered_pair = {
        let mut fields = offered.split_ascii_whitespace().skip(1);
        (fields.next(), fields.next())
    };
    let mut matched = false;
    let mut has_hashed = false;
    for line in existing
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let mut fields = line.split_ascii_whitespace();
        let host = fields.next().unwrap();
        let pair = (fields.next(), fields.next());
        let hashed = hashed_host(host);
        has_hashed |= hashed;
        if (!hashed && !managed_link::valid_alias(host)) || pair.0.is_none() || pair.1.is_none() {
            return Err("could not verify existing link known_hosts entries".into());
        }
        if host.eq_ignore_ascii_case(alias) {
            if pair != offered_pair {
                return Err("existing SSH pin differs from the confirmed Home".into());
            }
            matched = true;
        }
    }
    if has_hashed {
        // OpenSSH applies its own HMAC lookup, including legacy entries for the same alias.
        // Query the exact bytes inspected under the config lock.
        let snapshot = key.directory.0.join("previous-known-hosts");
        platform::write_private_atomic(&snapshot, existing.as_bytes())?;
        let output = std::process::Command::new("/usr/bin/ssh-keygen")
            .args(["-F", &alias.to_ascii_lowercase(), "-f"])
            .arg(&snapshot)
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|_| "SSH pin lookup failed")?;
        if !output.status.success()
            && !(output.status.code() == Some(1)
                && output.stdout.is_empty()
                && output.stderr.is_empty())
        {
            return Err("SSH pin lookup failed".into());
        }
        for line in std::str::from_utf8(&output.stdout)
            .map_err(|_| "invalid SSH pin lookup")?
            .lines()
            .filter(|l| !l.starts_with('#'))
        {
            let mut fields = line.split_ascii_whitespace().skip(1);
            if (fields.next(), fields.next()) != offered_pair {
                return Err("existing SSH pin differs from the confirmed Home".into());
            }
            matched = true;
        }
    }
    if matched {
        return Ok(());
    }
    let mut next = existing.to_owned();
    if !next.is_empty() && !next.ends_with('\n') {
        next.push('\n');
    }
    next.push_str(offered.trim_end());
    next.push('\n');
    platform::write_checked_app_file(&path, next.as_bytes(), true, || {
        if catalog_sync::read(&path, 1024 * 1024)? != previous {
            return Err("SSH pins changed during confirmation".into());
        }
        Ok(())
    })
}

fn check_standalone(home: &Path, existing_sidecar: Option<&[u8]>) -> Result<(), String> {
    if catalog_sync::read(&home.join("link/client-link.json"), 8192)?.as_deref() != existing_sidecar
    {
        return Err("an existing SSH link owns this installation".into());
    }
    for f in [
        "service-api-token",
        "service-api-token.prev",
        "client-connect-pending",
        "link/child-initiated.json",
        "link/native-enroll.json",
        "link/client-tunnel.pid",
    ] {
        if existing_sidecar.is_some() && f == "link/client-tunnel.pid" {
            continue;
        }
        match std::fs::symlink_metadata(home.join(f)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            _ => {
                return Err(format!(
                    "an existing connection or unfinished enrollment owns {f}"
                ));
            }
        }
    }
    if let Some(config) = catalog_sync::read(&home.join("config.json"), 128 * 1024 * 1024)? {
        let root: Value =
            serde_json::from_slice(config.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&config))
                .map_err(|_| "invalid standalone configuration")?;
        if !root.is_object()
            || root.get("client").is_some()
            || root.get("runtimeRole").is_some_and(|v| v != "standalone")
        {
            return Err("only a standalone client can join a Home".into());
        }
    }
    Ok(())
}

fn compensate_stale(
    home: &Path,
    alias: &str,
    key: &OfferedKey,
    apply: &MutationLock,
) -> Result<Option<String>, String> {
    let path = home.join("link/client-link.json");
    let Some(original) = catalog_sync::read(&path, 8192)? else {
        return Ok(None);
    };
    let sidecar =
        managed_link::ChildSidecar::parse(&original).map_err(|_| "invalid SSH link sidecar")?;
    let link = sidecar
        .joined_home(alias, &key.fingerprint)
        .ok_or("existing SSH link belongs to another Home")?;
    let (local, peer) = sidecar.ports();
    if managed_enroll::recover_join(home, link, local, &original, apply)? == Some(true) {
        confirm_pin(home, alias, key)?;
        return finish_join(home, alias, link, local, peer).map(Some);
    }
    let _config = MutationLock::config(home)?;
    check_standalone(home, Some(&original))?;
    {
        use crate::ssh_tunnel::{arguments, pidfile, process_identity, ssh_command};
        let dir = home.join("link");
        let _lock = pidfile::lock_dir(&dir).map_err(|e| e.to_string())?;
        let argv =
            arguments(alias, &dir.join("known_hosts"), local, peer).map_err(|e| e.to_string())?;
        let identity = process_identity(&ssh_command(), &argv).map_err(|e| e.to_string())?;
        pidfile::recover(home, link, &identity)
            .map_err(|e| format!("cannot recover admission SSH process: {e}"))?;
    }
    home_command(
        alias,
        key,
        &mut super::super::ssh_command(),
        &["link", "revoke", "--link-id", link],
    )
    .and_then(super::Reply::success)
    .map_err(|_| format!("Home could not confirm revocation of unfinished link {link}"))?;
    check_standalone(home, Some(&original))?;
    crate::journal::remove_optional_file(&path)?;
    Ok(None)
}

pub(super) fn join(
    home: &Path,
    alias: &str,
    key: &OfferedKey,
    clients: Option<&[String]>,
) -> Result<String, String> {
    let _apply = MutationLock::link_apply(home)?;
    if let Some(link) = compensate_stale(home, alias, key, &_apply)? {
        return Ok(link);
    }
    check_standalone(home, None)?;
    let before = catalog_sync::fingerprint(&home.join("config.json"))?;
    confirm_pin(home, alias, key)?;
    let local = crate::daemon::pick_ephemeral_link_port()?;
    let port = local.to_string();
    let device = device_alias()?;
    let mut args = vec!["link", "issue", "--alias", &device, "--tunnel-port", &port];
    let selection = clients.map(|ids| ids.join(","));
    if let Some(ids) = &selection {
        args.extend(["--clients", ids]);
    }
    args.push("--json");
    let issue = |args: &[&str]| {
        home_command(alias, key, &mut super::super::ssh_command(), args)
            .map_err(|e| format!("could not confirm Home link issuance: {e}"))
    };
    let mut reply = issue(&args)?;
    if clients.is_some() && reply.unsupported_clients() {
        // Older releases refuse unknown flags before issuing anything. All other failures are terminal.
        args.truncate(6);
        args.push("--json");
        reply = issue(&args)?;
    }
    let issued = Issued::parse(reply.success()?)?;
    let link = &issued.link_id;
    let sidecar = serde_json::to_vec(&json!({"alias":alias,"linkId":link,"tunnelPort":local,
        "peerListenerPort":issued.listener_port,"hubHostKeyFingerprint":key.fingerprint}))
    .unwrap();
    let path = home.join("link/client-link.json");
    let attempt = (|| {
        let _config = MutationLock::config(home)?;
        check_standalone(home, None)?;
        platform::write_checked_app_file(&path, &sidecar, true, || check_standalone(home, None))?;
        drop(_config);
        let mut tunnel = Tunnel::spawn(home, link, alias, local, issued.listener_port)
            .map_err(|e| e.to_string())?;
        let deadline = Instant::now() + Duration::from_secs(15);
        while crate::listener_owner::inspect(local, tunnel.pid())
            != crate::listener_owner::Ownership::Match
        {
            if tunnel.try_wait().map_err(|e| e.to_string())?.is_some() || Instant::now() >= deadline
            {
                return Err("SSH admission tunnel did not become ready".into());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let creds = relay::RelayCredentials {
            api_key_id: issued.api_key_id.clone(),
            link_id: link.clone(),
            token_fingerprint: platform::sha256_hex(issued.key.as_bytes()),
            raw_token: platform::SecretBytes::new(issued.key.as_bytes().to_vec()),
            tunnel: Some(Arc::new(AdmissionTunnel(Mutex::new(tunnel)))),
        };
        managed_enroll::enroll_join(home, local, &creds, &sidecar, clients, &_apply)
    })();
    if let Err(e) = attempt {
        // An interrupted or indeterminate publication can already own the issued key.
        // Never revoke it before determining and settling the local transaction.
        if !matches!(std::fs::symlink_metadata(home.join("link/native-enroll.json")),Err(e) if e.kind()==io::ErrorKind::NotFound)
            || catalog_sync::fingerprint(&home.join("config.json"))? != before
            || managed_link::startup_projection(home).is_ok_and(|(h, _, _)| h.link_id == *link)
        {
            return Err(format!("enrollment of {link} needs local recovery: {e}"));
        }
        home_command(
            alias,
            key,
            &mut super::super::ssh_command(),
            &["link", "revoke", "--link-id", link],
        )
        .and_then(super::Reply::success)
        .map_err(|_| {
            format!("enrollment failed ({e}); Home could not confirm revocation of {link}")
        })?;
        let _config = MutationLock::config(home)?;
        if catalog_sync::read(&path, 8192)?.as_deref() == Some(sidecar.as_slice()) {
            crate::journal::remove_optional_file(&path)?;
        }
        return Err(e);
    }
    finish_join(home, alias, link, local, issued.listener_port)
}

fn finish_join(
    home: &Path,
    alias: &str,
    link: &str,
    local: u16,
    peer: u16,
) -> Result<String, String> {
    let finish = (|| {
        let (saved, owner, _) = managed_link::startup_projection(home)?;
        if saved.link_id != *link {
            return Err("connection changed after enrollment".into());
        }
        crate::managed_start::ensure_bound(home, saved.listen_port, Some(&owner))?;
        // Local health becomes ready before the replacement SSH process binds its forward.
        let owned = crate::ssh_tunnel::Existing::new(
            home,
            &owner,
            saved.listen_port,
            link,
            alias,
            local,
            peer,
        )
        .map_err(|e| e.to_string())?;
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            match owned.connect(deadline) {
                Ok(_) => break,
                Err(_) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(100))
                }
                Err(e) => return Err(format!("foreground SSH forward unavailable: {e}")),
            }
        }
        managed_enroll::finish_sync(home, false)
    })();
    finish
        .map_err(|e| format!("link {link} is enrolled; completing startup or sync failed: {e}"))?;
    Ok(link.to_owned())
}
