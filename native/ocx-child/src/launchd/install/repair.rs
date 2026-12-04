//! Reconstitute missing native service assets against their recorded hashes.
use super::*;

impl Install<'_> {
    pub(super) fn repair(&self, home: &Path) -> Result<(), String> {
        service_owner::verify_install_homes(home)?;
        let dir = home.join("service-native");
        let record = dir.join("installation.json");
        let Some(bytes) = catalog_sync::read(&record, 8192)? else {
            return self.apply_locked(Action::Install, home, "gui");
        };
        let uid = unsafe { libc::geteuid() };
        let metadata = fs::symlink_metadata(&dir).map_err(|e| e.to_string())?;
        let meta = fs::symlink_metadata(&record).map_err(|e| e.to_string())?;
        if !metadata.is_dir()
            || metadata.uid() != uid
            || metadata.mode() & 0o022 != 0
            || !meta.is_file()
            || meta.uid() != uid
            || meta.mode() & 0o777 != 0o600
        {
            return Err("unsafe native service installation".into());
        }
        let receipt: Receipt =
            serde_json::from_slice(&bytes).map_err(|_| "invalid native service receipt")?;
        let (link, owner) = managed_link::projection(home)?;
        if receipt.version != 1 || receipt.label != self.label || receipt.port != link.listen_port {
            return Err("native repair receipt belongs to another installation".into());
        }
        let user = self.user.canonicalize().map_err(|e| e.to_string())?;
        let agents = user.join("Library/LaunchAgents");
        let plist = agents.join(format!("{}.plist", self.label));
        let exe = dir.join("ocx");
        if receipt.verify(&record, &exe, &plist).is_ok() {
            return self.apply_locked(Action::Start, home, "gui");
        }
        let available = catalog_sync::read(&plist, 1024 * 1024)?;
        let content = match available {
            Some(content) => content,
            None => definition(self.label, &user, home, &exe, receipt.port)?.into_bytes(),
        };
        if platform::sha256_hex(&content) != receipt.plist_sha256 {
            return Err("repair cannot reproduce the installed LaunchAgent definition".into());
        }
        let binary = match catalog_sync::fingerprint(&exe)? {
            Some(hash) if hash == receipt.executable_fingerprint => None,
            Some(_) => {
                return Err("installed executable differs from the native repair receipt".into());
            }
            None => {
                let archive = upgrade::artifact(&dir, &receipt.executable_fingerprint)?;
                let source = if archive.try_exists().map_err(|e| e.to_string())? {
                    archive.as_path()
                } else {
                    self.source
                };
                let data = catalog_sync::read(source, 128 * 1024 * 1024)?
                    .ok_or("recorded native release is unavailable")?;
                if file_digest(&data) != receipt.executable_fingerprint {
                    return Err("available executable differs from recorded release".into());
                }
                Some(data)
            }
        };
        let verify = || -> Result<(), String> {
            service_owner::verify_install_homes(home)?;
            if managed_link::projection(home)?.1 != owner
                || catalog_sync::read(&record, 8192)?.as_ref() != Some(&bytes)
            {
                return Err("native repair owner changed".into());
            }
            Ok(())
        };
        let expected = [
            path_text(&exe)?.into(),
            "start".into(),
            "--foreground".into(),
            "--port".into(),
            receipt.port.to_string(),
        ];
        for domain in ["gui", "user"] {
            let target = format!("{domain}/{uid}/{}", self.label);
            let r = run(&["print", &target])?;
            if matches!(r.status.code(), Some(112 | 113)) {
                continue;
            }
            let text = std::str::from_utf8(&r.stdout).map_err(|_| "invalid launchctl response")?;
            let field = |name: &str| {
                let prefix = format!("\t{name} = ");
                let mut values = text.lines().filter_map(|line| line.strip_prefix(&prefix));
                let first = values.next();
                if values.next().is_none() { first } else { None }
            };
            if !r.status.success()
                || text.lines().next() != Some(&format!("{target} = {{"))
                || field("type") != Some("LaunchAgent")
                || field("path") != plist.to_str()
                || field("program") != exe.to_str()
                || !crate::launchd::printed_arguments_match(text, &expected)
            {
                return Err("another or unverified launchd job holds the repair target".into());
            }
        }
        verify()?;
        fs::create_dir_all(&agents).map_err(|e| e.to_string())?;
        if agents.canonicalize().map_err(|e| e.to_string())? != agents {
            return Err("LaunchAgents directory changed".into());
        }
        if let Some(data) = binary {
            publish(&exe, &data, 0o700)?;
        }
        verify()?;
        publish(&plist, &content, 0o600)?;
        receipt.verify(&record, &exe, &plist)?;
        self.apply_locked(Action::Start, home, "gui")
    }
}
