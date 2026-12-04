//! Recover a surviving SSH process only with its original launch identity.
use super::pidfile::missing;
use std::{
    io,
    time::{Duration, Instant},
};

#[derive(PartialEq)]
enum Identity {
    Gone,
    Matches,
    Unknown,
}

#[cfg(target_os = "linux")]
fn identity(pid: i32, argv: &[String], stamp: &str, parent: Option<u32>) -> io::Result<Identity> {
    use std::fs;
    let stat = match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Identity::Gone),
        other => other?,
    };
    let fields = stat.rsplit_once(") ").ok_or(io::ErrorKind::InvalidData)?.1;
    if matches!(fields.split_whitespace().next(), Some("Z" | "X")) {
        return Ok(Identity::Gone);
    }
    if parent.is_some_and(|p| {
        fields
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse().ok())
            != Some(p)
    }) {
        return Ok(Identity::Unknown);
    }
    if fields.split_whitespace().nth(19) != Some(stamp) {
        return Ok(Identity::Unknown);
    }
    let actual = fs::read(format!("/proc/{pid}/cmdline"))?;
    let matches = actual
        .strip_suffix(&[0])
        .is_some_and(|s| s.split(|&b| b == 0).eq(argv.iter().map(String::as_bytes)));
    Ok(if matches {
        Identity::Matches
    } else {
        Identity::Unknown
    })
}

#[cfg(target_os = "macos")]
fn identity(pid: i32, argv: &[String], stamp: &str, parent: Option<u32>) -> io::Result<Identity> {
    let output = std::process::Command::new("/bin/ps")
        .args([
            "-ww",
            "-o",
            "ppid=",
            "-o",
            "lstart=",
            "-o",
            "args=",
            "-p",
            &pid.to_string(),
        ])
        .output()?;
    if !output.status.success() {
        return Ok(if missing(pid) {
            Identity::Gone
        } else {
            Identity::Unknown
        });
    }
    let line = std::str::from_utf8(&output.stdout)
        .map_err(io::Error::other)?
        .trim();
    let matches = line
        .strip_suffix(&argv.join(" "))
        .and_then(|prefix| prefix.strip_suffix(char::is_whitespace))
        .and_then(|prefix| prefix.trim_end().strip_suffix(stamp))
        .is_some_and(|actual| actual.trim().parse::<u32>().ok() == Some(parent.unwrap_or(1)));
    Ok(if matches {
        Identity::Matches
    } else {
        Identity::Unknown
    })
}

pub(super) fn belongs_to(pid: i32, argv: &[String], stamp: &str, owner: u32) -> bool {
    matches!(
        identity(pid, argv, stamp, Some(owner)),
        Ok(Identity::Matches)
    )
}

pub(super) fn stop(
    pid: i32,
    owner: i32,
    argv: &[String],
    stamp: &str,
    current: impl Fn() -> io::Result<bool>,
) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    let handle = {
        use std::os::fd::{FromRawFd, OwnedFd};
        // SAFETY: pidfd_open takes a positive PID and zero flags. The returned fd is owned here.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as i32;
        if fd < 0 {
            let error = io::Error::last_os_error();
            return if error.raw_os_error() == Some(libc::ESRCH) {
                Ok(())
            } else {
                Err(error)
            };
        }
        unsafe { OwnedFd::from_raw_fd(fd) }
    };
    for signal in [libc::SIGTERM, libc::SIGKILL] {
        if !missing(owner) || !current()? {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        match identity(pid, argv, stamp, None)? {
            Identity::Gone => return Ok(()),
            Identity::Unknown => return Err(io::ErrorKind::AlreadyExists.into()),
            Identity::Matches => {}
        }
        #[cfg(target_os = "linux")]
        let rc = {
            use std::os::fd::AsRawFd;
            // SAFETY: the pidfd targets the original process even after PID recycling.
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    handle.as_raw_fd(),
                    signal,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            }
        };
        #[cfg(target_os = "macos")]
        // SAFETY: the positive PID, generation, argv and launchd parent were checked above.
        let rc = unsafe { libc::kill(pid, signal) };
        if rc < 0 {
            let e = io::Error::last_os_error();
            return if e.raw_os_error() == Some(libc::ESRCH) {
                Ok(())
            } else {
                Err(e)
            };
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if missing(pid) || identity(pid, argv, stamp, None)? == Identity::Gone {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    Err(io::ErrorKind::TimedOut.into())
}
