//! Install a standalone native Link relay as a login LaunchAgent.
mod repair;
mod status;
pub(crate) use status::command as status_command;
mod stop;
mod uninstall;
mod upgrade;
use super::{inspect, run};
use crate::{
    catalog_sync, managed_link, mutation_lock::MutationLock, platform, runtime_health,
    service_owner,
};
use std::{
    fs,
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

fn file_digest(bytes: &[u8]) -> String {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    URL_SAFE_NO_PAD.encode(platform::sha256_bytes(bytes))
}

const LABEL: &str = "com.opencodex.proxy";

fn xml(text: &str) -> Result<String, String> {
    if text
        .chars()
        .any(|c| c.is_control() || matches!(c, '\u{fffe}' | '\u{ffff}'))
    {
        return Err("invalid character in LaunchAgent definition".into());
    }
    Ok(text
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;"))
}
fn path_text(path: &Path) -> Result<&str, String> {
    path.to_str()
        .filter(|_| path.is_absolute())
        .ok_or_else(|| "expected an absolute service path".into())
}

fn definition(
    label: &str,
    user: &Path,
    home: &Path,
    executable: &Path,
    port: u16,
) -> Result<String, String> {
    let codex = platform::resolve_codex_home();
    let mut env = String::new();
    let mut add = |key: &str, value: &str| -> Result<(), String> {
        env.push_str(&format!(
            "<key>{key}</key><string>{}</string>\n",
            xml(value)?
        ));
        Ok(())
    };
    add("HOME", path_text(user)?)?;
    add("OPENCODEX_HOME", path_text(home)?)?;
    add("CODEX_HOME", path_text(&codex)?)?;
    for key in [
        "CODEX_SQLITE_HOME",
        "GROK_HOME",
        "CLAUDE_CONFIG_DIR",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
    ] {
        if let Some(value) = std::env::var_os(key).filter(|v| !v.is_empty()) {
            add(key, path_text(Path::new(&value))?)?;
        }
    }
    add("OCX_SERVICE", "1")?;
    add("OCX_SERVICE_MANAGED", "1")?;
    let program = xml(path_text(executable)?)?;
    let log = xml(path_text(&home.join("service.log"))?)?;
    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>{label}</string>
<key>ProgramArguments</key><array><string>{program}</string><string>start</string><string>--foreground</string><string>--port</string><string>{port}</string></array>
<key>RunAtLoad</key><true/>
<key>ProcessType</key><string>Interactive</string>
<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
<key>EnvironmentVariables</key><dict>{env}</dict>
<key>StandardOutPath</key><string>{log}</string>
<key>StandardErrorPath</key><string>{log}</string>
</dict></plist>
"#
    ))
}

// Only unlink files created by this transaction while they still have their original identity and bytes.
struct Created {
    path: PathBuf,
    dev: u64,
    ino: u64,
    digest: String,
}
impl Created {
    fn verify(&self) -> Result<(), String> {
        let meta = fs::symlink_metadata(&self.path).map_err(|e| e.to_string())?;
        if meta.dev() != self.dev
            || meta.ino() != self.ino
            || catalog_sync::fingerprint(&self.path)?.as_ref() != Some(&self.digest)
        {
            return Err("service file changed during installation".into());
        }
        Ok(())
    }
    fn remove(&self) -> Result<(), String> {
        self.verify()?;
        fs::remove_file(&self.path).map_err(|e| e.to_string())?;
        platform::sync_parent_directory(self.path.parent().unwrap())
    }
}

fn publish(path: &Path, bytes: &[u8], mode: u32) -> Result<Option<Created>, String> {
    let digest = file_digest(bytes);
    if let Some(existing) = catalog_sync::fingerprint(path)? {
        let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
        if existing == digest
            && meta.uid() == unsafe { libc::geteuid() }
            && meta.mode() & 0o777 == mode
        {
            return Ok(None);
        }
        return Err(format!("existing service file differs: {}", path.display()));
    }
    let temp = path.with_file_name(format!(".ocx-install-{}.tmp", platform::random_hex(12)?));
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(mode)
        .open(&temp)
        .map_err(|e| e.to_string())?;
    let result = (|| {
        use std::os::unix::fs::PermissionsExt;
        f.write_all(bytes)?;
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        f.sync_all()?;
        let m = f.metadata()?;
        fs::hard_link(&temp, path)?;
        Ok::<_, std::io::Error>(Created {
            path: path.into(),
            dev: m.dev(),
            ino: m.ino(),
            digest,
        })
    })();
    fs::remove_file(&temp).map_err(|e| e.to_string())?;
    let created = result.map_err(|e| e.to_string())?;
    if let Err(e) = platform::sync_parent_directory(path.parent().unwrap()) {
        created.remove()?;
        return Err(e);
    }
    Ok(Some(created))
}

fn registered(target: &str) -> Result<bool, String> {
    let out = run(&["print", target])?;
    if out.status.success() {
        Ok(true)
    } else if matches!(out.status.code(), Some(112 | 113)) {
        Ok(false)
    } else {
        Err("launchd registration could not be verified".into())
    }
}

fn bootout(target: &str, pid: Option<u32>) -> Result<(), String> {
    if !run(&["bootout", target])?.status.success() {
        return Err("failed to unload installation".into());
    }
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let exited = pid.is_none_or(|p| {
            // Signal zero checks the known job PID without delivering a signal.
            (unsafe { libc::kill(p as libc::pid_t, 0) }) == -1
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
        });
        if exited && !registered(target)? {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err("unloaded service is still exiting".into());
        }
        thread::sleep(Duration::from_millis(50));
    }
}

#[derive(Clone, serde::Serialize, serde::Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Receipt {
    version: u32,
    label: String,
    port: u16,
    executable_fingerprint: String,
    plist_sha256: String,
}

impl Receipt {
    fn verify(&self, receipt_path: &Path, exe: &Path, plist: &Path) -> Result<(), String> {
        let bytes =
            catalog_sync::read(receipt_path, 8192)?.ok_or("native service receipt missing")?;
        let installed: Receipt =
            serde_json::from_slice(&bytes).map_err(|_| "invalid native service receipt")?;
        if &installed != self
            || catalog_sync::fingerprint(exe)?.as_ref() != Some(&self.executable_fingerprint)
            || catalog_sync::read(plist, 1024 * 1024)?
                .is_none_or(|p| platform::sha256_hex(&p) != self.plist_sha256)
        {
            return Err("native service files differ from the installation receipt".into());
        }
        for (path, mode) in [(receipt_path, 0o600), (exe, 0o700), (plist, 0o600)] {
            let m = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
            if !m.is_file() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o777 != mode {
                return Err("installed service file owner or permissions changed".into());
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Action {
    Install,
    Repair,
    Start,
    Stop,
    Uninstall,
    Upgrade,
    Rollback,
}

struct Install<'a> {
    label: &'a str,
    user: &'a Path,
    home: &'a Path,
    source: &'a Path,
    timeout: Duration,
}
impl Install<'_> {
    fn apply(&self, action: Action) -> Result<(), String> {
        let home = self.home.canonicalize().map_err(|e| e.to_string())?;
        let _apply = MutationLock::link_apply(&home)?;
        let removing = catalog_sync::read(&home.join("service-native/uninstall.json"), 16384)?;
        if removing.is_some() && action != Action::Uninstall {
            return Err("native service removal is pending; resume service uninstall".into());
        }
        if matches!(action, Action::Upgrade | Action::Rollback) {
            return self.upgrade(&home, action);
        }
        if catalog_sync::read(&home.join("service-native/upgrade.json"), 16384)?.is_some() {
            return Err("interrupted native upgrade; run service upgrade to recover".into());
        }
        if action == Action::Uninstall {
            return self.uninstall(&home, removing.as_deref());
        }
        if action == Action::Repair {
            return self.repair(&home);
        }
        self.apply_locked(action, &home, "gui")
    }

    fn apply_locked(
        &self,
        action: Action,
        home: &Path,
        bootstrap_domain: &str,
    ) -> Result<(), String> {
        let user = self.user.canonicalize().map_err(|e| e.to_string())?;
        service_owner::verify_install_homes(home)?;
        let (handoff, owner) = managed_link::projection(home)?;
        let port = handoff.listen_port;
        let guard = || -> Result<(), String> {
            service_owner::verify_install_homes(home)?;
            let (now, key) = managed_link::projection(home)?;
            if key != owner || now.listen_port != port {
                return Err("Link changed during installation".into());
            }
            Ok(())
        };
        let dir = home.join("service-native");
        match fs::symlink_metadata(&dir) {
            Ok(m)
                if m.is_dir() && m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o022 == 0 => {
            }
            Ok(_) => return Err("unsafe native service directory".into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.to_string()),
        }
        let exe = dir.join("ocx");
        let agents = user.join("Library/LaunchAgents");
        let plist = agents.join(format!("{}.plist", self.label));
        let receipt_path = dir.join("installation.json");
        let (content, source, receipt) = match action {
            Action::Install => {
                let content = definition(self.label, &user, home, &exe, port)?.into_bytes();
                let source = catalog_sync::read(self.source, 128 * 1024 * 1024)?
                    .ok_or("native service executable missing")?;
                let receipt = Receipt {
                    version: 1,
                    label: self.label.into(),
                    port,
                    executable_fingerprint: file_digest(&source),
                    plist_sha256: platform::sha256_hex(&content),
                };
                (content, Some(source), receipt)
            }
            Action::Repair | Action::Upgrade | Action::Rollback | Action::Uninstall => {
                unreachable!()
            }
            Action::Start | Action::Stop => {
                let bytes = catalog_sync::read(&receipt_path, 8192)?
                    .ok_or("native service is not installed")?;
                let receipt: Receipt = serde_json::from_slice(&bytes)
                    .map_err(|_| "native service receipt is invalid")?;
                let content = catalog_sync::read(&plist, 1024 * 1024)?
                    .ok_or("installed LaunchAgent definition is missing")?;
                if receipt.version != 1
                    || receipt.label != self.label
                    || receipt.port != port
                    || receipt.plist_sha256 != platform::sha256_hex(&content)
                    || catalog_sync::fingerprint(&exe)?.as_ref()
                        != Some(&receipt.executable_fingerprint)
                {
                    return Err("native service files differ from the installation receipt".into());
                }
                (content, None, receipt)
            }
        };
        let digest = &receipt.plist_sha256;
        let uid = unsafe { libc::geteuid() };
        let domain = format!("{bootstrap_domain}/{uid}");
        let target = format!("{domain}/{}", self.label);
        let alternate = if bootstrap_domain == "gui" {
            "user"
        } else {
            "gui"
        };
        let other = format!("{alternate}/{uid}/{}", self.label);
        let matches = |target: &str| -> Result<Option<u32>, String> {
            let (job, pid) = inspect(target)?;
            if job.path.canonicalize().ok() != Some(plist.clone())
                || &job.digest != digest
                || job.program != path_text(&exe)?
                || job.arguments.lines().map(str::trim).ne([
                    path_text(&exe)?,
                    "start",
                    "--foreground",
                    "--port",
                    &port.to_string(),
                ])
            {
                return Err("launchd already has a different service definition".into());
            }
            Ok(pid)
        };
        let serving = |target: &str| -> Result<bool, String> {
            guard()?;
            let Some(pid) = matches(target)? else {
                return Ok(false);
            };
            Ok(runtime_health::observe(home).is_ok_and(|h| {
                h.pid == pid
                    && h.port == port
                    && runtime_health::matches_launchd(home, &h, self.label, &owner)
            }) && matches(target)? == Some(pid))
        };
        let gui_loaded = registered(&target)?;
        let user_loaded = registered(&other)?;
        if gui_loaded && user_loaded {
            return Err("two launchd domains have registered this service".into());
        }
        let loaded = if gui_loaded {
            Some(&target)
        } else if user_loaded {
            Some(&other)
        } else {
            None
        };
        if action == Action::Stop {
            receipt.verify(&receipt_path, &exe, &plist)?;
            stop::verify_restore_paths(&plist, home, &user)?;
            if let Some(t) = loaded {
                guard()?;
                let pid = matches(t)?;
                if let Some(pid) = pid {
                    runtime_health::drain_launchd(home, pid, || {
                        if !serving(t)? || matches(t)? != Some(pid) {
                            return Err("launchd relay ownership changed before stop".into());
                        }
                        Ok(())
                    })?;
                }
                guard()?;
                let current = matches(t)?;
                if current.is_some() && current != pid {
                    return Err("another service generation appeared during stop".into());
                }
                bootout(t, current.or(pid))?;
            }
            return stop::restore(home, &handoff.api_key_id, || {
                guard()?;
                if registered(&target)?
                    || registered(&other)?
                    || !matches!(fs::symlink_metadata(home.join("runtime-port.json")), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
                {
                    return Err("a service still owns this home after stop".into());
                }
                std::net::TcpListener::bind(("127.0.0.1", port))
                    .map(drop)
                    .map_err(|_| "service port is still occupied after stop".into())
            });
        }
        if let Some(t) = loaded {
            if serving(t)? {
                receipt.verify(&receipt_path, &exe, &plist)?;
                return Ok(());
            }
            if action != Action::Start || matches(t)?.is_some() {
                return Err("existing LaunchAgent requires service repair or upgrade".into());
            }
        }
        // Preserve an installed stock plist, including when its job is currently stopped.
        if catalog_sync::read(&plist, 1024 * 1024)?.is_some_and(|v| v != content) {
            return Err("another LaunchAgent definition is installed".into());
        }
        match fs::symlink_metadata(home.join("runtime-port.json")) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Ok(_) => return Err("an existing runtime owns the configured service home".into()),
            Err(e) => return Err(e.to_string()),
        }
        drop(
            std::net::TcpListener::bind(("127.0.0.1", port))
                .map_err(|_| "configured service port is occupied")?,
        );
        if action == Action::Install {
            fs::create_dir_all(&agents).map_err(|e| e.to_string())?;
        }
        if agents.canonicalize().map_err(|e| e.to_string())? != agents {
            return Err("LaunchAgents path changed".into());
        }
        let new_dir = if action == Action::Install && platform::create_private_dir_if_missing(&dir)?
        {
            Some(fs::symlink_metadata(&dir).map_err(|e| e.to_string())?)
        } else {
            None
        };
        let mut created = Vec::new();
        let mut bootstrapped = false;
        let result = (|| {
            if let Some(source) = &source {
                let receipt_bytes = serde_json::to_vec(&receipt).map_err(|e| e.to_string())?;
                for (path, bytes, mode) in [
                    (&exe, source.as_slice(), 0o700),
                    (&receipt_path, receipt_bytes.as_slice(), 0o600),
                    (&plist, content.as_slice(), 0o600),
                ] {
                    guard()?;
                    if let Some(file) = publish(path, bytes, mode)? {
                        created.push(file);
                    }
                }
            }
            guard()?;
            receipt.verify(&receipt_path, &exe, &plist)?;
            if let Some(t) = loaded {
                if matches(t)?.is_none() && !run(&["kickstart", t])?.status.success() {
                    return Err("launchd refused to start the service".into());
                }
            } else {
                if registered(&target)? || registered(&other)? {
                    return Err("another LaunchAgent registered during installation".into());
                }
                if !run(&["bootstrap", &domain, path_text(&plist)?])?
                    .status
                    .success()
                {
                    return Err("launchd refused the service definition".into());
                }
                bootstrapped = true;
            }
            let end = Instant::now() + self.timeout;
            loop {
                if serving(loaded.unwrap_or(&target))? {
                    receipt.verify(&receipt_path, &exe, &plist)?;
                    return Ok(());
                }
                if Instant::now() >= end {
                    return Err("installed service failed its authenticated health check".into());
                }
                thread::sleep(Duration::from_millis(100));
            }
        })();
        if let Err(cause) = result {
            if loaded.is_some() {
                return Err(cause);
            }
            let rollback = (|| {
                guard()?;
                if bootstrapped && registered(&target)? {
                    bootout(&target, matches(&target)?)?;
                }
                if registered(&target)? || registered(&other)? {
                    return Err("registration still present".into());
                }
                for file in created.iter().rev() {
                    file.remove()?;
                }
                if let Some(original) = new_dir {
                    let meta = fs::symlink_metadata(&dir).map_err(|e| e.to_string())?;
                    if (meta.dev(), meta.ino()) != (original.dev(), original.ino()) {
                        return Err("service directory changed during rollback".into());
                    }
                    fs::remove_dir(&dir).map_err(|e| e.to_string())?;
                }
                Ok::<(), String>(())
            })();
            return Err(match rollback {
                Ok(()) => cause,
                Err(e) => format!("{cause}; installation rollback incomplete: {e}"),
            });
        }
        Ok(())
    }
}
pub(crate) fn command(home: &Path, action: Action) -> Result<(), String> {
    Install {
        label: LABEL,
        user: &platform::resolve_user_home(),
        home,
        source: &std::env::current_exe().map_err(|e| e.to_string())?,
        timeout: Duration::from_secs(20),
    }
    .apply(action)?;
    if action == Action::Uninstall {
        println!("OpenCodex LaunchAgent removed");
    } else if action == Action::Stop {
        println!("OpenCodex LaunchAgent stopped and app settings restored");
    } else {
        println!("OpenCodex LaunchAgent is serving");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::process::Command;

    #[test]
    #[ignore = "uses a logged-in macOS launchd domain and isolated service home"]
    fn native_install_attests_repeats_and_rolls_back() {
        if std::env::var_os("OCX_TEST_ISOLATED_INSTALL").is_none() {
            let root = std::env::temp_dir().join(format!(
                "ocx-test-install-{}",
                platform::random_hex(10).unwrap()
            ));
            fs::create_dir(&root).unwrap();
            let cli = std::env::current_exe()
                .unwrap()
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .join("ocx");
            assert!(cli.is_file());
            let args = Command::new(std::env::current_exe().unwrap())
                .env_clear()
                .env("HOME", &root)
                .env("OPENCODEX_HOME", root.join(".opencodex"))
                .env("OCX_TEST_ISOLATED_INSTALL", cli)
                .args([
                    "launchd::install::tests::native_install_attests_repeats_and_rolls_back",
                    "--ignored",
                    "--exact",
                    "--nocapture",
                ])
                .output()
                .unwrap();
            fs::remove_dir_all(&root).unwrap();
            assert!(
                args.status.success(),
                "{}",
                String::from_utf8_lossy(&args.stderr)
            );
            return;
        }
        let user = platform::resolve_user_home();
        let home = platform::resolve_opencodex_home();
        fs::create_dir(&home).unwrap();
        let port = std::net::TcpListener::bind(("127.0.0.1", 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let tunnel = if port == 27777 { 27778 } else { 27777 };
        let origin = format!("http://127.0.0.1:{tunnel}");
        let token = format!("ocx_data_{}", "d".repeat(40));
        let cfg=json!({"runtimeRole":"client","port":port,"client":{"transport":"link","managementUrl":origin,"serverUrl":origin,"tokenEnv":"OPENCODEX_API_AUTH_TOKEN","protocolVersion":1,"managementTransport":"direct","link":{"linkId":"lnk_0123456789abcdef","tunnelPort":tunnel},"apiKeyId":"link:fixture","connectedAt":"2026-12-01T00:00:00Z","tokenFingerprint":platform::sha256_hex(token.as_bytes()),"selectedClients":["codex"]}}).to_string();
        fs::write(home.join("config.json"), &cfg).unwrap();
        platform::write_private_atomic(&home.join("service-api-token"), token.as_bytes()).unwrap();
        let label = format!(
            "com.opencodex.test.install.{}",
            platform::random_hex(8).unwrap()
        );
        let cli = PathBuf::from(std::env::var_os("OCX_TEST_ISOLATED_INSTALL").unwrap());
        let spec = Install {
            label: &label,
            user: &user,
            home: &home,
            source: &cli,
            timeout: Duration::from_secs(15),
        };
        let target = format!("gui/{}/{}", unsafe { libc::geteuid() }, label);
        struct Cleanup(String);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                if let Ok((_, pid)) = inspect(&self.0) {
                    let _ = bootout(&self.0, pid);
                }
            }
        }
        let _cleanup = Cleanup(target.clone());
        let plist = user.join(format!("Library/LaunchAgents/{label}.plist"));
        let binary = home.join("service-native/ocx");
        let state = home.join("service-state.json");
        fs::write(&state,json!({"version":1,"opencodexHome":user.join("another"),"codexHome":user.join(".codex")}).to_string()).unwrap();
        assert!(
            spec.apply(Action::Install)
                .unwrap_err()
                .contains("another opencodexHome")
        );
        assert!(!plist.exists() && !binary.exists());
        fs::remove_file(state).unwrap();
        fs::create_dir_all(plist.parent().unwrap()).unwrap();
        fs::write(&plist, "other installation").unwrap();
        assert!(spec.apply(Action::Install).is_err());
        assert_eq!(fs::read_to_string(&plist).unwrap(), "other installation");
        assert!(!binary.exists());
        fs::remove_file(&plist).unwrap();
        let broken = Install {
            source: Path::new("/usr/bin/false"),
            timeout: Duration::from_millis(500),
            ..spec
        };
        let err = broken.apply(Action::Install).unwrap_err();
        assert!(
            err.contains("health check") && !err.contains("rollback incomplete"),
            "{err}"
        );
        assert!(!registered(&target).unwrap());
        assert!(!plist.exists());
        assert!(!binary.exists());
        assert!(!home.join("service-native/installation.json").exists());
        spec.apply(Action::Install).unwrap();
        let report = || status::report(&home, &user, &label);
        let current = report();
        assert_eq!(current["running"], true);
        assert_eq!(current["stale"], false);
        assert_eq!(
            current["serving"],
            json!({"probed":true,"ok":true,"port":port})
        );
        let first = runtime_health::observe(&home).unwrap().pid;
        assert_eq!(inspect(&target).unwrap().1, Some(first));
        spec.apply(Action::Install).unwrap();
        assert_eq!(runtime_health::observe(&home).unwrap().pid, first);
        spec.apply(Action::Repair).unwrap();
        assert_eq!(runtime_health::observe(&home).unwrap().pid, first);
        fs::remove_file(&plist).unwrap();
        spec.apply(Action::Repair).unwrap();
        assert_eq!(runtime_health::observe(&home).unwrap().pid, first);
        assert!(broken.apply(Action::Install).is_err());
        assert_eq!(inspect(&target).unwrap().1, Some(first));
        assert!(Command::new(&cli).arg("stop").status().unwrap().success());
        let deadline = Instant::now() + Duration::from_secs(5);
        while inspect(&target).unwrap().1.is_some() {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(50));
        }
        let record = home.join("service-native/installation.json");
        let original = fs::read(&record).unwrap();
        fs::write(&record, b"{}").unwrap();
        assert!(spec.apply(Action::Start).is_err());
        assert_eq!(inspect(&target).unwrap().1, None);
        let dormant = report();
        assert_eq!(dormant["running"], true);
        assert_eq!(dormant["serving"]["ok"], false);
        assert_eq!(dormant["stale"], true);
        fs::write(&record, original).unwrap();
        spec.apply(Action::Start).unwrap();
        let restarted = runtime_health::observe(&home).unwrap().pid;
        assert_ne!(first, restarted);
        assert_eq!(inspect(&target).unwrap().1, Some(restarted));
        bootout(&target, Some(restarted)).unwrap();
        let deadline = Instant::now() + Duration::from_secs(8);
        while registered(&target).unwrap() || home.join("runtime-port.json").exists() {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(50));
        }
        fs::remove_file(&binary).unwrap();
        fs::remove_file(&plist).unwrap();
        assert!(broken.apply(Action::Repair).is_err());
        assert!(!binary.exists() && !plist.exists());
        spec.apply(Action::Repair).unwrap();
        spec.apply(Action::Start).unwrap();
        let after_bootstrap = runtime_health::observe(&home).unwrap().pid;
        assert_ne!(after_bootstrap, restarted);
        assert_eq!(inspect(&target).unwrap().1, Some(after_bootstrap));
        spec.apply(Action::Upgrade).unwrap();
        assert_eq!(runtime_health::observe(&home).unwrap().pid, after_bootstrap);
        let candidate = user.join("ocx-candidate");
        fs::copy(&cli, &candidate).unwrap();
        assert!(
            Command::new("/usr/bin/codesign")
                .args([
                    "--force",
                    "--sign",
                    "-",
                    "--identifier",
                    "com.opencodex.test.candidate"
                ])
                .arg(&candidate)
                .status()
                .unwrap()
                .success()
        );
        let upgrade = Install {
            source: &candidate,
            ..spec
        };
        upgrade.apply(Action::Upgrade).unwrap();
        let upgraded = runtime_health::observe(&home).unwrap().pid;
        assert_ne!(upgraded, after_bootstrap);
        assert_eq!(
            catalog_sync::fingerprint(&binary).unwrap(),
            catalog_sync::fingerprint(&candidate).unwrap()
        );
        let broken_upgrade = Install {
            timeout: Duration::from_secs(4),
            ..broken
        };
        let failure = broken_upgrade.apply(Action::Upgrade).unwrap_err();
        assert!(failure.contains("previous release is serving"), "{failure}");
        assert_eq!(
            catalog_sync::fingerprint(&binary).unwrap(),
            catalog_sync::fingerprint(&candidate).unwrap()
        );
        let restored = runtime_health::observe(&home).unwrap().pid;
        assert_ne!(restored, upgraded);
        assert!(!home.join("service-native/upgrade.json").exists());
        spec.apply(Action::Rollback).unwrap();
        assert_eq!(
            catalog_sync::fingerprint(&binary).unwrap(),
            catalog_sync::fingerprint(&cli).unwrap()
        );
        let rolled_back = runtime_health::observe(&home).unwrap().pid;
        assert_ne!(rolled_back, restored);
        // Recreate a power loss after switching the files, before authenticated startup.
        let dir = home.join("service-native");
        let before: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join("previous.json")).unwrap()).unwrap();
        let after: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join("installation.json")).unwrap()).unwrap();
        platform::write_private_atomic(
            &dir.join("upgrade.json"),
            json!({"before":before,"after":after,"previous":after,"domain":"gui"})
                .to_string()
                .as_bytes(),
        )
        .unwrap();
        assert!(spec.apply(Action::Start).is_err());
        upgrade.apply(Action::Upgrade).unwrap();
        let recovered = runtime_health::observe(&home).unwrap().pid;
        assert_ne!(rolled_back, recovered);
        assert_eq!(
            catalog_sync::fingerprint(&binary).unwrap(),
            catalog_sync::fingerprint(&candidate).unwrap()
        );
        assert!(!dir.join("upgrade.json").exists());
        assert_eq!(fs::read_to_string(home.join("config.json")).unwrap(), cfg);
        assert_eq!(
            fs::read_to_string(home.join("service-api-token")).unwrap(),
            token
        );
        let codex = platform::resolve_codex_home();
        fs::create_dir_all(&codex).unwrap();
        let personal = "# personal\nmodel = 'mine'\n";
        let routed = format!(
            "# Auto-injected by opencodex\nopenai_base_url = 'http://127.0.0.1:{port}/v1'\n"
        );
        let profile = "# generated\n";
        let journal = codex.join("opencodex-journal.json");
        use base64::{Engine, engine::general_purpose::STANDARD};
        let receipt = json!({"version":1,"owner":{"kind":"client","apiKeyId":"link:fixture"},"pid":recovered,
            "timestamp":"2026-12-01T00:00:00Z","originalConfig":STANDARD.encode(personal),"originalProfile":null,
            "injectedConfigHash":platform::sha256_hex(routed.as_bytes()),"injectedProfileHash":platform::sha256_hex(profile.as_bytes())});
        fs::write(codex.join("config.toml"), &routed).unwrap();
        fs::write(codex.join("opencodex.config.toml"), profile).unwrap();
        fs::write(&journal, receipt.to_string()).unwrap();
        let grok = user.join(".grok");
        fs::create_dir_all(&grok).unwrap();
        let path = grok.join("config.toml");
        let incomplete = "# my prefs\n\n# >>> opencodex managed block — do not edit (removed by `ocx stop`) >>>\n";
        fs::write(&path, incomplete).unwrap();
        let err = spec.apply(Action::Stop).unwrap_err();
        assert!(err.contains("Grok managed block is incomplete"), "{err}");
        assert!(!registered(&target).unwrap());
        assert_eq!(
            fs::read_to_string(codex.join("config.toml")).unwrap(),
            personal
        );
        assert!(!codex.join("opencodex.config.toml").exists());
        assert_eq!(fs::read_to_string(&path).unwrap(), incomplete);
        let fenced = format!("{incomplete}# generated\n# <<< opencodex managed block <<<\n");
        fs::write(&path, &fenced).unwrap();
        let other = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
        assert!(
            spec.apply(Action::Stop)
                .unwrap_err()
                .contains("port is still occupied")
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), fenced);
        drop(other);
        let stopped = report();
        assert_eq!(stopped["running"], false);
        assert_eq!(stopped["installed"], true);
        assert_eq!(stopped["stale"], false);
        spec.apply(Action::Stop).unwrap();
        spec.apply(Action::Stop).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "# my prefs\n");
        assert_eq!(fs::read_to_string(home.join("config.json")).unwrap(), cfg);
        assert_eq!(
            fs::read_to_string(home.join("service-api-token")).unwrap(),
            token
        );
        spec.apply(Action::Start).unwrap();
        let resumed = runtime_health::observe(&home).unwrap().pid;
        assert_ne!(resumed, recovered);
        let note = dir.join("personal-notes");
        fs::write(&note, "keep").unwrap();
        let flags = |flag: &str| {
            Command::new("/usr/bin/chflags")
                .arg(flag)
                .arg(&binary)
                .status()
                .unwrap()
                .success()
        };
        assert!(flags("uchg"));
        let interrupted = spec.apply(Action::Uninstall);
        assert!(flags("nouchg"));
        assert!(interrupted.is_err());
        assert!(!registered(&target).unwrap());
        assert!(!plist.exists());
        assert!(dir.join("uninstall.json").exists());
        assert!(spec.apply(Action::Start).is_err());
        let held = user.join("held-executable");
        fs::rename(&binary, &held).unwrap();
        fs::write(&binary, "foreign").unwrap();
        assert!(spec.apply(Action::Uninstall).is_err());
        assert_eq!(fs::read_to_string(&binary).unwrap(), "foreign");
        fs::rename(held, &binary).unwrap();
        spec.apply(Action::Uninstall).unwrap();
        spec.apply(Action::Uninstall).unwrap();
        let removed = report();
        assert_eq!(removed["installed"], false);
        assert_eq!(removed["backend"], "none");
        assert_eq!(
            removed["serving"],
            json!({"probed":false,"ok":false,"port":null})
        );
        assert_eq!(fs::read_to_string(&note).unwrap(), "keep");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        assert_eq!(
            fs::read_to_string(home.join("service-api-token")).unwrap(),
            token
        );
        assert_eq!(fs::read_to_string(home.join("config.json")).unwrap(), cfg);
        assert_eq!(
            fs::read_to_string(codex.join("config.toml")).unwrap(),
            personal
        );
    }
}
