//! Start the current Rust executable as an ordinary detached owner and attest its listener.
use crate::runtime_health::{self, Health};
use std::{
    env,
    os::unix::process::CommandExt,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

pub(crate) fn ensure(home: &Path, port: u16) -> Result<Health, String> {
    ensure_bound(home, port, None)
}

pub(crate) fn ensure_bound(
    home: &Path,
    port: u16,
    expected: Option<&str>,
) -> Result<Health, String> {
    let ready = || {
        runtime_health::observe(home).ok().filter(|v| {
            v.port == port && expected.is_none_or(|id| v.link_owner.as_deref() == Some(id))
        })
    };
    if let Some(health) = ready() {
        return Ok(health);
    }
    crate::service_owner::restart_owner(home)?;
    let mut cmd = Command::new(env::current_exe().map_err(|e| e.to_string())?);
    cmd.env_remove("OCX_NATIVE_EXPECTED_LINK_OWNER");
    if let Some(identity) = expected {
        cmd.env("OCX_NATIVE_EXPECTED_LINK_OWNER", identity);
    }
    cmd.args(["start", "--foreground", "--port", &port.to_string()])
        .env_remove("OCX_SERVICE_MANAGED")
        .env_remove("OCX_SERVICE")
        .env_remove("OCX_DESKTOP_SUPERVISED")
        .env_remove("OCX_WINDOWS_WRAPPER_PROTOCOL")
        .env_remove("OCX_SIBLING_OF_PORT")
        .env_remove("OCX_SIBLING_HANDOFF_NONCE")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: setsid is async-signal-safe and requires no Rust process state.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
    }
    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    let start = Instant::now();
    // A losing starter may exit while the winning process is still binding.
    loop {
        if let Some(health) = ready() {
            return Ok(health);
        }
        if start.elapsed() >= Duration::from_secs(8) {
            return match child.try_wait().map_err(|e| e.to_string())? {
                Some(status) => Err(format!("native relay startup exited with {status}")),
                None => Err("could not attest the Remote Link listener".into()),
            };
        }
        thread::sleep(Duration::from_millis(100));
    }
}

pub(crate) fn command(home: &Path) -> Result<(), String> {
    if let Some(port) = crate::managed_link::standalone_port(home)? {
        crate::platform::create_private_dir_if_missing(home)?;
        let identity = crate::managed_link::standalone_identity(home, port)?;
        ensure_bound(home, port, Some(&identity))?;
        return Ok(());
    }
    crate::managed_link::handoff(home)?;
    eprintln!("Client mode does not start a local provider proxy; use 'ocx sync'.");
    Ok(())
}
