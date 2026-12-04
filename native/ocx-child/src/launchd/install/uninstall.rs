//! A durable inventory permits resuming removal after any unlink. Unlisted files remain personal.
use super::*;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    name: String,
    ino: u64,
    dev: u64,
    digest: String,
}
impl Entry {
    fn capture(path: &Path, name: &str) -> Result<Self, String> {
        let m = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
        if !m.is_file() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 {
            return Err("native removal found a foreign service file".into());
        }
        Ok(Self {
            name: name.into(),
            ino: m.ino(),
            dev: m.dev(),
            digest: catalog_sync::fingerprint(path)?.ok_or("service file missing")?,
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Removal {
    label: String,
    owner: String,
    files: Vec<Entry>,
}
impl Install<'_> {
    pub(super) fn uninstall(&self, home: &Path, pending: Option<&[u8]>) -> Result<(), String> {
        service_owner::verify_install_homes(home)?;
        let (link, owner) = managed_link::projection(home)?;
        let user = self.user.canonicalize().map_err(|e| e.to_string())?;
        let plist = user.join(format!("Library/LaunchAgents/{}.plist", self.label));
        let dir = home.join("service-native");
        let record = dir.join("installation.json");
        let journal = dir.join("uninstall.json");
        let uid = unsafe { libc::geteuid() };
        let stopped = || -> Result<(), String> {
            service_owner::verify_install_homes(home)?;
            let (current, identity) = managed_link::projection(home)?;
            if identity != owner
                || current.listen_port != link.listen_port
                || registered(&format!("gui/{uid}/{}", self.label))?
                || registered(&format!("user/{uid}/{}", self.label))?
                || !absent(&home.join("runtime-port.json"))?
            {
                return Err("service or Link changed during removal".into());
            }
            std::net::TcpListener::bind(("127.0.0.1", link.listen_port))
                .map(drop)
                .map_err(|_| "service port occupied during removal".into())
        };
        if absent(&dir)? && absent(&plist)? {
            return stopped();
        }
        let meta = fs::symlink_metadata(&dir).map_err(|e| e.to_string())?;
        if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o022 != 0 {
            return Err("unsafe native service directory".into());
        }
        let list: Removal = if let Some(bytes) = pending {
            serde_json::from_slice(bytes).map_err(|_| "invalid service removal receipt")?
        } else {
            if absent(&plist)? && absent(&record)? && absent(&dir.join("ocx"))? {
                return stopped();
            }
            self.apply_locked(Action::Stop, home, "gui")?;
            let mut files = vec![
                Entry::capture(&plist, "plist")?,
                Entry::capture(&dir.join("ocx"), "ocx")?,
            ];
            for name in ["installation.json", "previous.json"] {
                let path = dir.join(name);
                let Some(bytes) = catalog_sync::read(&path, 8192)? else {
                    continue;
                };
                let r: Receipt =
                    serde_json::from_slice(&bytes).map_err(|_| "invalid native service receipt")?;
                if r.label != self.label || r.version != 1 || r.port != link.listen_port {
                    return Err("release receipt belongs to another installation".into());
                }
                let archive = upgrade::artifact(&dir, &r.executable_fingerprint)?;
                let executable = if name == "installation.json" {
                    dir.join("ocx")
                } else {
                    archive.clone()
                };
                r.verify(&path, &executable, &plist)?;
                files.push(Entry::capture(&path, name)?);
                if !absent(&archive)? {
                    let archive_name = archive.file_name().unwrap().to_str().unwrap();
                    if !files.iter().any(|e| e.name == archive_name) {
                        r.verify(&path, &archive, &plist)?;
                        files.push(Entry::capture(&archive, archive_name)?);
                    }
                }
            }
            let list = Removal {
                label: self.label.into(),
                owner: owner.clone(),
                files,
            };
            stopped()?;
            publish(
                &journal,
                &serde_json::to_vec(&list).map_err(|e| e.to_string())?,
                0o600,
            )?;
            list
        };
        if list.owner != owner
            || list.label != self.label
            || list.files.len() > 6
            || ["plist", "ocx", "installation.json"]
                .iter()
                .any(|name| list.files.iter().filter(|e| e.name == *name).count() != 1)
        {
            return Err("service removal receipt belongs to a different installation".into());
        }
        let marker = Entry::capture(&journal, "uninstall.json")?;
        let encoded = serde_json::to_vec(&list).map_err(|e| e.to_string())?;
        if marker.digest != file_digest(pending.unwrap_or(&encoded)) {
            return Err("native removal receipt changed".into());
        }
        let marker = Created {
            path: journal,
            dev: marker.dev,
            ino: marker.ino,
            digest: marker.digest,
        };
        let mut targets = Vec::new();
        for entry in list.files {
            let target = match entry.name.as_str() {
                "plist" => plist.clone(),
                "ocx" | "installation.json" | "previous.json" => dir.join(&entry.name),
                name if name.strip_prefix("release-") == Some(&entry.digest) => {
                    upgrade::artifact(&dir, &entry.digest)?
                }
                _ => return Err("invalid removal receipt entry".into()),
            };
            targets.push(Created {
                path: target,
                dev: entry.dev,
                ino: entry.ino,
                digest: entry.digest,
            });
        }
        let agents = plist.parent().unwrap();
        for file in targets {
            stopped()?;
            marker.verify()?;
            if agents.canonicalize().map_err(|e| e.to_string())? != agents
                || dir.canonicalize().map_err(|e| e.to_string())? != dir
            {
                return Err("installed service directory changed during removal".into());
            }
            if !absent(&file.path)? {
                file.remove()?;
            }
        }
        stopped()?;
        marker.remove()?;
        match fs::remove_dir(&dir) {
            Ok(()) => platform::sync_parent_directory(home),
            Err(e) if e.kind() == std::io::ErrorKind::DirectoryNotEmpty => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }
}

fn absent(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(e.to_string()),
    }
}
