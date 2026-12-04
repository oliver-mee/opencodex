//! Preserve the previous executable until the replacement proves its Link identity.
use super::*;

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Pending {
    before: Receipt,
    after: Receipt,
    domain: String,
    #[serde(default)]
    previous: Option<Receipt>,
    #[serde(default)]
    created_archive: bool,
}

pub(super) fn artifact(dir: &Path, digest: &str) -> Result<PathBuf, String> {
    if digest.len() != 43
        || !digest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
    {
        return Err("invalid native executable fingerprint".into());
    }
    Ok(dir.join(format!("release-{digest}")))
}

fn activate(dir: &Path, release: &Receipt) -> Result<(), String> {
    let path = artifact(dir, &release.executable_fingerprint)?;
    let m = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
    if !m.is_file()
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o777 != 0o700
        || catalog_sync::fingerprint(&path)?.as_ref() != Some(&release.executable_fingerprint)
    {
        return Err("saved release has changed".into());
    }
    if catalog_sync::fingerprint(&dir.join("ocx"))?.as_ref()
        == Some(&release.executable_fingerprint)
    {
        return Ok(());
    }
    let stage = dir.join(format!(".activate-{}", platform::random_hex(8)?));
    fs::hard_link(path, &stage).map_err(|e| e.to_string())?;
    if let Err(e) = fs::rename(&stage, dir.join("ocx")) {
        let _ = fs::remove_file(stage);
        return Err(e.to_string());
    }
    platform::sync_parent_directory(dir)
}

impl Install<'_> {
    pub(super) fn upgrade(&self, home: &Path, action: Action) -> Result<(), String> {
        service_owner::verify_install_homes(home)?;
        let (link, owner) = managed_link::projection(home)?;
        let guard = || -> Result<(), String> {
            service_owner::verify_install_homes(home)?;
            let (now, identity) = managed_link::projection(home)?;
            if identity != owner || now.listen_port != link.listen_port {
                return Err("Link changed during upgrade".into());
            }
            Ok(())
        };
        let dir = home.join("service-native");
        let m = fs::symlink_metadata(&dir).map_err(|_| "native service is not installed")?;
        if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o022 != 0 {
            return Err("unsafe native service directory".into());
        }
        let receipt_path = dir.join("installation.json");
        let journal = dir.join("upgrade.json");
        let exe = dir.join("ocx");
        let plist = self
            .user
            .canonicalize()
            .map_err(|e| e.to_string())?
            .join(format!("Library/LaunchAgents/{}.plist", self.label));
        let bytes =
            catalog_sync::read(&receipt_path, 8192)?.ok_or("missing native service receipt")?;
        let committed: Receipt =
            serde_json::from_slice(&bytes).map_err(|_| "invalid native service receipt")?;
        if committed.version != 1
            || committed.label != self.label
            || committed.port != link.listen_port
        {
            return Err("installed service belongs to a different configuration".into());
        }
        let uid = unsafe { libc::geteuid() };
        let target = |domain: &str| format!("{domain}/{uid}/{}", self.label);
        let domain = match (registered(&target("gui"))?, registered(&target("user"))?) {
            (true, true) => return Err("two domains own the service".into()),
            (_, true) => "user",
            _ => "gui",
        };
        let pending: Option<Pending> = catalog_sync::read(&journal, 16384)?
            .map(|b| serde_json::from_slice(&b))
            .transpose()
            .map_err(|_| "invalid native upgrade journal")?;
        let finish = || {
            fs::remove_file(&journal).map_err(|e| e.to_string())?;
            platform::sync_parent_directory(&dir)
        };
        // Unload only this registered definition. Give a serving generation its normal restart drain.
        let unload = |domain: &str, recovering: bool| -> Result<(), String> {
            guard()?;
            let t = target(domain);
            let other = target(if domain == "gui" { "user" } else { "gui" });
            if registered(&other)? {
                return Err("another launchd domain owns the service".into());
            }
            if !registered(&t)? {
                return Ok(());
            }
            let (job, pid) = inspect(&t)?;
            if job.path.canonicalize().ok() != Some(plist.clone())
                || job.digest != committed.plist_sha256
                || job.program != path_text(&exe)?
                || job.arguments.lines().map(str::trim).ne([
                    path_text(&exe)?,
                    "start",
                    "--foreground",
                    "--port",
                    &link.listen_port.to_string(),
                ])
            {
                return Err("another launchd job owns the service".into());
            }
            if let Some(pid) = pid {
                match runtime_health::observe(home) {
                    Ok(h)
                        if h.pid == pid
                            && h.port == link.listen_port
                            && runtime_health::matches_launchd(home, &h, self.label, &owner) =>
                    {
                        runtime_health::drain_launchd(home, pid, || {
                            guard()?;
                            let (now, current_pid) = inspect(&t)?;
                            if now != job || current_pid != Some(pid) {
                                return Err("service changed before draining".into());
                            }
                            Ok(())
                        })?;
                    }
                    Err(_)
                        if recovering
                            && !home
                                .join("runtime-port.json")
                                .try_exists()
                                .map_err(|e| e.to_string())? => {}
                    _ => return Err("running relay ownership could not be verified".into()),
                }
            }
            guard()?;
            let (current, latest_pid) = inspect(&t)?;
            if current != job {
                return Err("launchd definition changed during upgrade".into());
            }
            if latest_pid.is_some() && latest_pid != pid {
                return Err("launchd started another generation during upgrade".into());
            }
            bootout(&t, latest_pid.or(pid))
        };
        if let Some(p) = pending {
            if !matches!(p.domain.as_str(), "gui" | "user")
                || (committed != p.before && committed != p.after)
                || p.before.plist_sha256 != p.after.plist_sha256
                || p.before.port != p.after.port
                || p.before.label != p.after.label
                || p.before.version != p.after.version
            {
                return Err("upgrade journal differs from installed receipt".into());
            }
            let current = catalog_sync::fingerprint(&exe)?.ok_or("installed executable missing")?;
            if current != p.before.executable_fingerprint
                && current != p.after.executable_fingerprint
            {
                return Err("installed executable changed during upgrade".into());
            }
            committed.verify(
                &receipt_path,
                &artifact(&dir, &committed.executable_fingerprint)?,
                &plist,
            )?;
            unload(&p.domain, current == p.after.executable_fingerprint)?;
            guard()?;
            activate(&dir, &p.before)?;
            platform::write_private_atomic(
                &receipt_path,
                &serde_json::to_vec(&p.before).map_err(|e| e.to_string())?,
            )?;
            self.apply_locked(Action::Start, home, &p.domain)?;
            let previous_path = dir.join("previous.json");
            if let Some(saved) = &p.previous {
                let archive = artifact(&dir, &saved.executable_fingerprint)?;
                if saved.version != p.before.version
                    || saved.port != p.before.port
                    || saved.label != p.before.label
                    || saved.plist_sha256 != p.before.plist_sha256
                    || catalog_sync::fingerprint(&archive)?.as_ref()
                        != Some(&saved.executable_fingerprint)
                {
                    return Err("previous release changed during recovery".into());
                }
                platform::write_private_atomic(
                    &previous_path,
                    &serde_json::to_vec(saved).map_err(|e| e.to_string())?,
                )?;
                saved.verify(&previous_path, &archive, &plist)?;
            } else if catalog_sync::read(&previous_path, 8192)?
                .and_then(|b| serde_json::from_slice::<Receipt>(&b).ok())
                .as_ref()
                == Some(&p.before)
            {
                fs::remove_file(&previous_path).map_err(|e| e.to_string())?;
            }
            if p.created_archive && p.before != p.after && p.previous.as_ref() != Some(&p.after) {
                let archive = artifact(&dir, &p.after.executable_fingerprint)?;
                if let Some(digest) = catalog_sync::fingerprint(&archive)? {
                    if digest != p.after.executable_fingerprint {
                        return Err("candidate changed during recovery".into());
                    }
                    fs::remove_file(archive).map_err(|e| e.to_string())?;
                }
            }
            finish()?;
            if action == Action::Rollback {
                return Ok(());
            }
            return self.upgrade(home, action);
        }
        committed.verify(&receipt_path, &exe, &plist)?;
        let previous_receipt = dir.join("previous.json");
        let saved: Option<Receipt> = catalog_sync::read(&previous_receipt, 8192)?
            .map(|bytes| serde_json::from_slice(&bytes))
            .transpose()
            .map_err(|_| "invalid previous native release receipt")?;
        let old_archive = if let Some(saved) = &saved {
            let path = artifact(&dir, &saved.executable_fingerprint)?;
            saved.verify(&previous_receipt, &path, &plist)?;
            if saved.label != committed.label
                || saved.version != committed.version
                || saved.port != committed.port
                || saved.plist_sha256 != committed.plist_sha256
            {
                return Err("previous native release belongs to a different service".into());
            }
            let meta = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
            Some(Created {
                path,
                dev: meta.dev(),
                ino: meta.ino(),
                digest: saved.executable_fingerprint.clone(),
            })
        } else {
            None
        };
        let source_path = if action == Action::Rollback {
            &old_archive
                .as_ref()
                .ok_or("no previous native release recorded")?
                .path
        } else {
            self.source
        };
        let source = catalog_sync::read(source_path, 128 * 1024 * 1024)?
            .ok_or("native candidate missing")?;
        let candidate = Receipt {
            executable_fingerprint: file_digest(&source),
            ..committed.clone()
        };
        if candidate == committed {
            return self.apply_locked(Action::Start, home, domain);
        }
        let previous = artifact(&dir, &committed.executable_fingerprint)?;
        if !previous.try_exists().map_err(|e| e.to_string())? {
            fs::hard_link(&exe, &previous).map_err(|e| e.to_string())?;
        }
        committed.verify(&receipt_path, &previous, &plist)?;
        let new_archive = publish(
            &artifact(&dir, &candidate.executable_fingerprint)?,
            &source,
            0o700,
        )?;
        drop(source);
        let pending = Pending {
            before: committed.clone(),
            after: candidate.clone(),
            domain: domain.into(),
            previous: saved,
            created_archive: new_archive.is_some(),
        };
        let json = |receipt: &Receipt| serde_json::to_vec(receipt).map_err(|e| e.to_string());
        // The candidate needs a receipt for the regular start path. The journal is the
        // rollback authority until its authenticated start completes.
        let encoded = serde_json::to_vec(&pending).map_err(|e| e.to_string())?;
        publish(&journal, &encoded, 0o600)?;
        let attempt = (|| {
            unload(domain, false)?;
            guard()?;
            activate(&dir, &candidate)?;
            platform::write_private_atomic(&receipt_path, &json(&candidate)?)?;
            self.apply_locked(Action::Start, home, domain)?;
            platform::write_private_atomic(&previous_receipt, &json(&committed)?)
        })();
        if let Err(e) = attempt {
            let rollback = (|| {
                let changed = catalog_sync::fingerprint(&exe)?.as_ref()
                    == Some(&candidate.executable_fingerprint);
                unload(domain, changed)?;
                guard()?;
                activate(&dir, &committed)?;
                platform::write_private_atomic(&receipt_path, &json(&committed)?)?;
                self.apply_locked(Action::Start, home, domain)?;
                finish()?;
                if let Some(file) = new_archive {
                    file.remove()?;
                }
                Ok::<(), String>(())
            })();
            return Err(match rollback {
                Ok(()) => format!("{e}; previous release is serving"),
                Err(failure) => format!("{e}; upgrade rollback pending: {failure}"),
            });
        }
        finish()?;
        if let Some(file) = old_archive
            && file.digest != candidate.executable_fingerprint
            && file.digest != committed.executable_fingerprint
        {
            file.remove()?;
        }
        Ok(())
    }
}
