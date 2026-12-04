//! Stock client-tunnel.pid. Publish a complete record only if the name is free.
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

#[cfg(target_os = "linux")]
fn start_time(pid: u32) -> Option<String> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, fields) = stat.rsplit_once(") ")?;
    let ticks = fields.split_ascii_whitespace().nth(19)?;
    ticks.parse::<u64>().ok()?;
    Some(ticks.to_owned())
}

#[cfg(target_os = "macos")]
fn start_time(pid: u32) -> Option<String> {
    let output = std::process::Command::new("/bin/ps")
        .args(["-o", "lstart=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    let stamp = std::str::from_utf8(&output.stdout).ok()?.trim();
    (output.status.success() && stamp.split_ascii_whitespace().count() == 5)
        .then(|| stamp.to_owned())
}

/// Serialize native inspection/removal with publication. Stock publishes via atomic rename.
pub(super) fn lock_dir(path: &Path) -> io::Result<File> {
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?;
    // SAFETY: the File owns the directory descriptor until the caller releases the lock.
    if unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(dir)
}

pub(super) fn recover(home: &Path, link_id: &str, expected: &[String]) -> io::Result<()> {
    let path = home.join("link/client-tunnel.pid");
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
    {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        other => other?,
    };
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > 65536 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = Vec::new();
    (&file).take(65537).read_to_end(&mut bytes)?;
    let record: serde_json::Value = serde_json::from_slice(&bytes)?;
    let pid = record["pid"]
        .as_i64()
        .and_then(|n| i32::try_from(n).ok())
        .filter(|n| *n > 0)
        .ok_or(io::ErrorKind::InvalidData)?;
    if record["version"] != 1
        || !record["linkId"]
            .as_str()
            .is_some_and(crate::relay_auth::is_valid_link_id)
        || !record["ownerPid"].as_u64().is_some_and(|n| n > 0)
        || !record["argv"]
            .as_array()
            .is_some_and(|v| !v.is_empty() && v.iter().all(|a| a.is_string()))
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let previous = Pidfile { path, file };
    if missing(pid) {
        return previous.remove();
    }
    // Only this account's private record may authorize signals to surviving SSH.
    // SAFETY: geteuid has no preconditions.
    if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 || meta.nlink() != 1 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let owner = record["ownerPid"]
        .as_i64()
        .and_then(|n| i32::try_from(n).ok())
        .filter(|n| *n > 0)
        .ok_or(io::ErrorKind::InvalidData)?;
    // Capture can start or expire while the former owner is gone. Both log levels
    // describe the same forward; still prove the original exact argv against the OS.
    let mut previous_argv = expected.to_vec();
    let level = previous_argv
        .iter_mut()
        .find(|s| s.starts_with("LogLevel="))
        .ok_or(io::ErrorKind::InvalidData)?;
    if *level == "LogLevel=ERROR" {
        *level = "LogLevel=DEBUG1".into();
    } else {
        *level = "LogLevel=ERROR".into();
    }
    let expected = if record["argv"] == serde_json::json!(previous_argv) {
        &previous_argv
    } else {
        expected
    };
    if !missing(owner)
        || record["linkId"] != link_id
        || record["argv"] != serde_json::json!(expected)
    {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    let stamp = record["startTime"]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .ok_or(io::ErrorKind::AlreadyExists)?;
    super::orphan::stop(pid, owner, expected, stamp, || previous.current())?;
    previous.remove()
}

pub(super) fn missing(pid: i32) -> bool {
    // SAFETY: signal zero queries existence for the validated positive PID.
    unsafe {
        libc::kill(pid, 0) == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
    }
}

pub(super) struct Pidfile {
    path: PathBuf,
    file: File,
}

impl Pidfile {
    pub(super) fn publish(
        home: &Path,
        link_id: &str,
        pid: u32,
        argv: &[String],
    ) -> io::Result<Self> {
        let dir = home.join("link");
        crate::platform::reject_symlink(&dir).map_err(io::Error::other)?;
        let path = dir.join("client-tunnel.pid");
        let generation = crate::platform::random_hex(12).map_err(io::Error::other)?;
        let stage = dir.join(format!(".client-tunnel.{generation}.tmp"));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&stage)?;
        let record = serde_json::json!({"version":1,"linkId":link_id,"pid":pid,"argv":argv,
            "ownerPid":std::process::id(),"startTime":start_time(pid)});
        let result = (|| {
            serde_json::to_writer(&mut file, &record)?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            fs::hard_link(&stage, &path)
        })();
        let cleanup = fs::remove_file(stage);
        result?;
        let owned = Self { path, file };
        cleanup
            .and_then(|_| File::open(dir)?.sync_all())
            .inspect_err(|_| {
                let _ = owned.remove();
            })?;
        Ok(owned)
    }

    pub(super) fn clear(&self) -> io::Result<()> {
        let _lock = lock_dir(self.path.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
        self.remove()
    }

    fn current(&self) -> io::Result<bool> {
        let current = match fs::symlink_metadata(&self.path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            other => other?,
        };
        let ours = self.file.metadata()?;
        Ok((ours.dev(), ours.ino()) == (current.dev(), current.ino()))
    }

    fn remove(&self) -> io::Result<()> {
        if self.current()? {
            fs::remove_file(&self.path)?;
        }
        Ok(())
    }
}
