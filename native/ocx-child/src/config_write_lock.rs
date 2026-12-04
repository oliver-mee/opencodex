//! The stock config.toml lock, shared by the injector, restore and prompt writers.
use crate::platform::{now_epoch_ms, random_hex};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, Metadata, OpenOptions},
    io::{ErrorKind, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

pub(super) const BUSY: &str =
    "another opencodex process is writing Codex configuration — retry shortly";
const UNSAFE: &str = "unsafe Codex configuration lock";
type Identity = (u64, u64);
fn identity(m: &Metadata) -> Identity {
    (m.dev(), m.ino())
}
fn owner(m: &Metadata) -> bool {
    // SAFETY: geteuid has no arguments.
    m.uid() == unsafe { libc::geteuid() }
}
fn directory(path: &Path) -> Result<Identity, String> {
    let m = fs::symlink_metadata(path).map_err(|_| BUSY)?;
    if !m.is_dir() || !owner(&m) {
        return Err(UNSAFE.into());
    }
    Ok(identity(&m))
}
fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    s.into()
}

#[derive(Serialize, Deserialize, PartialEq)]
struct Host {
    hostname: String,
    machine: String,
}
impl Host {
    fn current() -> Result<Self, String> {
        let mut bytes = [0u8; 256];
        // SAFETY: bytes is writable for the supplied length.
        if unsafe { libc::gethostname(bytes.as_mut_ptr().cast(), bytes.len()) } != 0 {
            return Err(UNSAFE.into());
        }
        let end = bytes.iter().position(|b| *b == 0).ok_or(UNSAFE)?;
        let hostname = std::str::from_utf8(&bytes[..end])
            .map_err(|_| UNSAFE)?
            .to_owned();
        #[cfg(target_os = "macos")]
        let machine = {
            let o = std::process::Command::new("/usr/sbin/sysctl")
                .args(["-n", "kern.bootsessionuuid"])
                .output()
                .map_err(|_| UNSAFE)?;
            if !o.status.success() {
                return Err(UNSAFE.into());
            }
            String::from_utf8(o.stdout)
                .map_err(|_| UNSAFE)?
                .trim()
                .to_owned()
        };
        #[cfg(not(target_os = "macos"))]
        let machine = ["/etc/machine-id", "/var/lib/dbus/machine-id"]
            .iter()
            .filter_map(|p| fs::read_to_string(p).ok())
            .map(|s| s.trim().to_lowercase())
            .find(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or(UNSAFE)?;
        if machine.is_empty() || hostname.is_empty() {
            return Err(UNSAFE.into());
        }
        Ok(Self { hostname, machine })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Evidence {
    host: Host,
    pid: i32,
    token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    ticket: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    acquired_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    process_start: Option<String>,
}
impl Evidence {
    fn dead(&self, local: &Host) -> Result<bool, String> {
        if &self.host != local || self.pid <= 0 || self.process_start.as_deref() == Some("") {
            return Err(UNSAFE.into());
        }
        // An absent PID is the only liveness result that permits reclamation.
        let gone = || {
            // SAFETY: signal zero checks PID existence without sending a signal.
            let result = unsafe { libc::kill(self.pid, 0) };
            result == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
        };
        Ok(gone() && gone())
    }
}
struct Entry {
    id: Identity,
    bytes: Vec<u8>,
}
impl Entry {
    fn read(path: &Path) -> Result<Option<Self>, String> {
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(UNSAFE.into()),
        };
        let m = file.metadata().map_err(|_| UNSAFE)?;
        if !m.is_file() || !owner(&m) || m.len() > 16384 {
            return Err(UNSAFE.into());
        }
        let mut bytes = Vec::new();
        file.take(16385)
            .read_to_end(&mut bytes)
            .map_err(|_| UNSAFE)?;
        if bytes.len() as u64 != m.len()
            || fs::symlink_metadata(path).ok().as_ref().map(identity) != Some(identity(&m))
        {
            return Err(BUSY.into());
        }
        Ok(Some(Self {
            id: identity(&m),
            bytes,
        }))
    }
    fn matches(&self, path: &Path) -> bool {
        Self::read(path).is_ok_and(|v| v.is_some_and(|e| e.id == self.id && e.bytes == self.bytes))
    }
}
fn write_new(path: &Path, data: &[u8]) -> Result<Entry, String> {
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| {
            if e.kind() == ErrorKind::AlreadyExists {
                BUSY
            } else {
                UNSAFE
            }
        })?;
    let id = identity(&f.metadata().map_err(|_| UNSAFE)?);
    if f.write_all(data).is_err() {
        if fs::symlink_metadata(path).ok().as_ref().map(identity) == Some(id) {
            let _ = fs::remove_file(path);
        }
        return Err("could not write Codex configuration lock".into());
    }
    Ok(Entry {
        id,
        bytes: data.to_vec(),
    })
}

struct Reservation {
    root: PathBuf,
    root_id: Identity,
    dir: PathBuf,
    dir_id: Identity,
    name: String,
    claim: Option<Entry>,
}
impl Reservation {
    fn check(&self) -> Result<(), String> {
        if directory(&self.root)? != self.root_id || directory(&self.dir)? != self.dir_id {
            return Err(BUSY.into());
        }
        Ok(())
    }
    fn peers(&self, host: &Host) -> Result<Vec<(u64, String)>, String> {
        self.check()?;
        let mut peers = Vec::new();
        for item in fs::read_dir(&self.dir).map_err(|_| BUSY)? {
            let item = item.map_err(|_| BUSY)?;
            let name = item.file_name().into_string().map_err(|_| UNSAFE)?;
            if name == self.name {
                continue;
            }
            let (pid, token) = name
                .strip_suffix(".claim")
                .and_then(|s| s.split_once('-'))
                .ok_or(UNSAFE)?;
            if pid.parse::<i32>().ok().filter(|p| *p > 0).is_none()
                || token.len() != 16
                || !token
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            {
                return Err(UNSAFE.into());
            }
            let path = item.path();
            let Some(entry) = Entry::read(&path)? else {
                continue;
            };
            let peer: Evidence = serde_json::from_slice(&entry.bytes).map_err(|_| UNSAFE)?;
            if peer.pid.to_string() != pid || peer.token != token {
                return Err(UNSAFE.into());
            }
            if peer.dead(host)? {
                self.check()?;
                if entry.matches(&path) {
                    fs::remove_file(&path).map_err(|_| BUSY)?;
                }
                continue;
            }
            peers.push((peer.ticket.filter(|t| *t < (1 << 53)).ok_or(UNSAFE)?, name));
        }
        Ok(peers)
    }
    fn publish(&mut self, lock: &Path, e: &Evidence, initial: bool) -> Result<(), String> {
        self.check()?;
        let temp = suffixed(lock, &format!(".claim-init-{}", e.token));
        let data = serde_json::to_vec(e).unwrap();
        let entry = write_new(&temp, &data)?;
        let path = self.dir.join(&self.name);
        let result: Result<(), String> = (|| {
            self.check()?;
            if !entry.matches(&temp) {
                return Err(BUSY.into());
            }
            if initial {
                fs::hard_link(&temp, &path).map_err(|_| BUSY)?;
            } else {
                if !self.claim.as_ref().is_some_and(|c| c.matches(&path)) {
                    return Err(BUSY.into());
                }
                fs::rename(&temp, &path).map_err(|_| BUSY)?;
            }
            Ok(())
        })();
        if entry.matches(&temp) {
            let _ = fs::remove_file(&temp);
        }
        result?;
        self.claim = Some(entry);
        Ok(())
    }
}
impl Drop for Reservation {
    fn drop(&mut self) {
        if self.check().is_err() {
            return;
        }
        let path = self.dir.join(&self.name);
        if self.claim.as_ref().is_some_and(|e| e.matches(&path)) {
            let _ = fs::remove_file(path);
        }
        let _ = fs::remove_dir(&self.dir);
    }
}

pub(super) struct ConfigWriteLock {
    path: PathBuf,
    root_id: Identity,
    entry: Entry,
    config: PathBuf,
    canonical: PathBuf,
    config_id: Option<Identity>,
}
fn destination(config: &Path) -> Result<(PathBuf, Option<Identity>), String> {
    match fs::canonicalize(config) {
        Ok(path) => {
            let m = fs::symlink_metadata(&path).map_err(|_| UNSAFE)?;
            if !m.is_file() {
                return Err(UNSAFE.into());
            }
            Ok((path, Some(identity(&m))))
        }
        Err(e)
            if e.kind() == ErrorKind::NotFound
                && fs::symlink_metadata(config).is_err_and(|e| e.kind() == ErrorKind::NotFound) =>
        {
            Ok((
                fs::canonicalize(config.parent().ok_or(UNSAFE)?)
                    .map_err(|_| UNSAFE)?
                    .join(config.file_name().ok_or(UNSAFE)?),
                None,
            ))
        }
        Err(_) => Err(UNSAFE.into()),
    }
}
impl ConfigWriteLock {
    pub fn acquire(config: &Path) -> Result<Self, String> {
        let (canonical, _) = destination(config)?;
        let path = suffixed(&canonical, ".ocx-write.lock");
        let root = path.parent().ok_or(UNSAFE)?.to_owned();
        let root_id = directory(&root)?;
        let dir = suffixed(&path, ".claims");
        let host = Host::current()?;
        let token = random_hex(8)?;
        let pid = std::process::id() as i32;
        let mut evidence = Evidence {
            host,
            pid,
            token,
            ticket: Some(0),
            acquired_at: None,
            process_start: None,
        };
        match fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(_) => return Err(UNSAFE.into()),
        }
        let mut r = Reservation {
            root,
            root_id,
            dir_id: directory(&dir)?,
            dir,
            name: format!("{pid}-{}.claim", evidence.token),
            claim: None,
        };
        r.publish(&path, &evidence, true)?;
        let ticket = r
            .peers(&evidence.host)?
            .iter()
            .map(|p| p.0)
            .max()
            .unwrap_or(0)
            + 1;
        if ticket >= 1 << 53 {
            return Err(BUSY.into());
        }
        evidence.ticket = Some(ticket);
        r.publish(&path, &evidence, false)?;
        if r.peers(&evidence.host)?
            .iter()
            .any(|(t, n)| (*t, n) < (ticket, &r.name))
        {
            return Err(BUSY.into());
        }
        r.check()?;
        evidence.ticket = None;
        evidence.acquired_at = Some(now_epoch_ms());
        if let Some(previous) = Entry::read(&path)? {
            let old: Evidence = serde_json::from_slice(&previous.bytes).map_err(|_| UNSAFE)?;
            if !old.dead(&evidence.host)?
                || !old
                    .acquired_at
                    .is_some_and(|t| now_epoch_ms().saturating_sub(t) > 10000)
            {
                return Err(BUSY.into());
            }
            r.check()?;
            if !previous.matches(&path) {
                return Err(BUSY.into());
            }
            let stale = suffixed(&path, &format!(".stale-{}", evidence.token));
            fs::rename(&path, &stale).map_err(|_| BUSY)?;
            if !previous.matches(&stale) {
                return Err(BUSY.into());
            }
            fs::remove_file(stale).map_err(|_| BUSY)?;
        }
        r.check()?;
        let entry = write_new(&path, &serde_json::to_vec(&evidence).unwrap())?;
        let mut held = Self {
            path,
            root_id,
            entry,
            config: config.into(),
            canonical,
            config_id: None,
        };
        let (current, id) = destination(config)?;
        if current != held.canonical {
            return Err(BUSY.into());
        }
        held.config_id = id;
        held.verify()?;
        Ok(held)
    }
    pub fn destination(&self) -> &Path {
        &self.canonical
    }
    // Publication by this lock replaces the original inode. Continue to fence the
    // target spelling, parent and token before completing a multi-file restore.
    pub fn verify_path(&self) -> Result<(), String> {
        if destination(&self.config)?.0 != self.canonical || !self.held() {
            return Err("Codex configuration lock superseded".into());
        }
        Ok(())
    }
    pub fn verify(&self) -> Result<(), String> {
        let (current, id) = destination(&self.config)?;
        if current != self.canonical || id != self.config_id || !self.held() {
            return Err("Codex configuration changed while locked".into());
        }
        Ok(())
    }
    fn held(&self) -> bool {
        self.path.parent().and_then(|p| directory(p).ok()) == Some(self.root_id)
            && self.entry.matches(&self.path)
    }
}
impl Drop for ConfigWriteLock {
    fn drop(&mut self) {
        if self.held() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn config_lock_interoperates_and_preserves_replacements() {
        let root =
            std::env::temp_dir().join(format!("ocx-config-lock-{}", random_hex(12).unwrap()));
        fs::create_dir(&root).unwrap();
        let config = root.join("config.toml");
        fs::write(&config, "original").unwrap();
        let path = suffixed(&config, ".ocx-write.lock");
        let held = ConfigWriteLock::acquire(&config).unwrap();
        let alias = root.join("alias.toml");
        std::os::unix::fs::symlink(&config, &alias).unwrap();
        assert!(matches!(ConfigWriteLock::acquire(&alias),Err(e) if e==BUSY));
        let stock = |mode: &str| {
            let Some(bun) = std::env::var_os("OCX_TEST_LOCK_BUN") else {
                return false;
            };
            let oracle = std::env::var_os("OCX_TEST_LOCK_ORACLE")
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/config_lock_oracle.ts")
                });
            let output = std::process::Command::new(bun)
                .arg(oracle)
                .arg(&path)
                .arg(mode)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            true
        };
        stock("busy");
        fs::write(root.join("next"), "new").unwrap();
        fs::rename(root.join("next"), &config).unwrap();
        assert!(held.verify().is_err());
        drop(held);
        assert!(!path.exists());
        if stock("abandon") {
            assert!(matches!(ConfigWriteLock::acquire(&config),Err(e) if e==BUSY));
            let mut old: serde_json::Value =
                serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            old["acquiredAt"] = 0.into();
            fs::write(&path, old.to_string()).unwrap();
            drop(ConfigWriteLock::acquire(&config).unwrap());
            stock("acquire");
        }
        let held = ConfigWriteLock::acquire(&config).unwrap();
        fs::write(&path, "replacement").unwrap();
        assert!(held.verify().is_err());
        drop(held);
        assert_eq!(fs::read(&path).unwrap(), b"replacement");
        fs::remove_dir_all(root).unwrap();
    }
}
