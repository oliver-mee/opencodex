//! A foreground process and the Bun service coordinate publication using the same mutation lease.
use crate::platform::{
    create_private_dir_if_missing, now_epoch_ms, random_hex, resolve_user_home,
    write_private_atomic,
};
use crate::runtime_health::random_challenge;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub(crate) struct Lease {
    dir: PathBuf,
    owner: PathBuf,
}
impl Lease {
    pub(crate) fn acquire() -> Result<Self, String> {
        let authority = resolve_user_home().join(".opencodex/service-state.json");
        let record = fs::canonicalize(&authority).unwrap_or(authority);
        let dir = record.with_file_name(format!(
            "{}.mutation.lock",
            record.file_name().unwrap().to_string_lossy()
        ));
        let pid = std::process::id();
        let instance = random_hex(16)?;
        let token = random_hex(16)?;
        let entry = serde_json::json!({"version":1,"pid":pid,"processInstance":instance,"token":token,"createdAt":now_epoch_ms()});
        let owner = dir.join(format!("v1-{pid}-{instance}-{token}.json"));
        let until = Instant::now() + Duration::from_secs(2);
        while !create_private_dir_if_missing(&dir)? {
            if Instant::now() >= until {
                return Err("runtime ownership mutation lease busy".into());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let lease = Self { dir, owner };
        write_private_atomic(&lease.owner, entry.to_string().as_bytes())?;
        Ok(lease)
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        if fs::remove_file(&self.owner).is_ok() {
            let _ = fs::remove_dir(&self.dir);
        }
    }
}
fn missing(path: &Path) -> bool {
    matches!(fs::symlink_metadata(path),Err(e) if e.kind()==ErrorKind::NotFound)
}

fn digest(parts: &[&str]) -> String {
    crate::platform::sha256_hex(parts.join("\0").as_bytes())[..32].to_owned()
}
fn owner_scope() -> Result<serde_json::Value, String> {
    #[cfg(target_os = "linux")]
    {
        let host = fs::read_to_string("/proc/sys/kernel/hostname")
            .map_err(|_| "kernel hostname unavailable")?;
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map_err(|_| "kernel boot identity unavailable")?;
        let ns = fs::read_link("/proc/self/ns/net").map_err(|_| "network namespace unavailable")?;
        Ok(
            serde_json::json!({"host":digest(&["linux",host.trim_end()]),"boot":digest(&["boot",boot.trim_end()]),"network":digest(&["net",&ns.to_string_lossy()])}),
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let host = std::process::Command::new("/bin/hostname")
            .output()
            .map_err(|_| "kernel hostname unavailable")?;
        if !host.status.success() {
            return Err("kernel hostname unavailable".into());
        }
        let platform = if cfg!(target_os = "macos") {
            "darwin"
        } else {
            std::env::consts::OS
        };
        Ok(
            serde_json::json!({"host":digest(&[platform,String::from_utf8_lossy(&host.stdout).trim_end()])}),
        )
    }
}

pub(crate) struct ForegroundOwner {
    home: PathBuf,
    pub(crate) secret: String,
    generation: String,
    pid: u32,
}
impl ForegroundOwner {
    pub(crate) fn publish(
        home: &Path,
        port: u16,
        generation: &str,
        connection_owner: &str,
        restart_owner: &str,
        _lease: &Lease,
    ) -> Result<Self, String> {
        let _config = crate::mutation_lock::MutationLock::config(home)?;
        let pid_file = home.join("ocx.pid");
        let runtime = home.join("runtime-port.json");
        let scope = owner_scope()?;
        if (!missing(&pid_file) || !missing(&runtime))
            && !crate::runtime_health::recoverable_owner(
                &runtime,
                &pid_file,
                port,
                connection_owner,
                &scope,
            )
        {
            return Err("existing runtime ownership records require reconciliation".into());
        }
        let pid = std::process::id();
        let secret = random_challenge()?;
        let command = std::env::current_exe().map_err(|_| "cannot identify current executable")?;
        let record = serde_json::json!({"pid":pid,"port":port,"hostname":"127.0.0.1","nativeClient":true,"ownerScope":scope,"restartOwner":restart_owner,"attestationSecret":secret,
            "servingGeneration":generation,"clientLinkOwner":connection_owner,"command":[command]});
        #[cfg(target_os = "macos")]
        let record = {
            let mut record = record;
            if restart_owner == "service-manager"
                && let Ok(label) = std::env::var("XPC_SERVICE_NAME")
            {
                record["launchdLabel"] = label.into();
            }
            record
        };
        write_private_atomic(&runtime, record.to_string().as_bytes())?;
        if let Err(error) = write_private_atomic(&pid_file, pid.to_string().as_bytes()) {
            let _ = fs::remove_file(&runtime);
            return Err(error);
        }
        Ok(Self {
            home: home.into(),
            secret,
            generation: generation.into(),
            pid,
        })
    }
}
impl Drop for ForegroundOwner {
    fn drop(&mut self) {
        let Ok(_lease) = Lease::acquire() else {
            return;
        };
        let Ok(_config) = crate::mutation_lock::MutationLock::config(&self.home) else {
            return;
        };
        let runtime = self.home.join("runtime-port.json");
        let pid_file = self.home.join("ocx.pid");
        if crate::runtime_health::belongs_to(&runtime, self.pid, &self.secret, &self.generation)
            && fs::read_to_string(&pid_file).is_ok_and(|text| text.trim() == self.pid.to_string())
        {
            let _ = fs::remove_file(pid_file);
            let _ = fs::remove_file(runtime);
        }
    }
}
