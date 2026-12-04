//! Fresh proof that the expected process owns the tunnel's exact IPv4 loopback listener.
use std::io;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ownership {
    Match,
    Mismatch,
    LookupError,
    Deadline,
}

pub fn inspect(port: u16, pid: u32) -> Ownership {
    if port == 0 || pid == 0 {
        return Ownership::Mismatch;
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    let result = inspect_platform(port, pid, deadline);
    if Instant::now() >= deadline {
        Ownership::Deadline
    } else {
        result.unwrap_or(Ownership::LookupError)
    }
}

/// Open a socket for a keyed request while holding the live SSH child handle. No
/// request data is written until the caller receives a successfully checked stream.
pub fn connect_child(
    child: &mut std::process::Child,
    port: u16,
    deadline: Instant,
) -> io::Result<std::net::TcpStream> {
    let pid = child.id();
    connect_checked(pid, port, deadline, || {
        if child.try_wait()?.is_some() {
            Err(io::ErrorKind::NotConnected.into())
        } else {
            Ok(())
        }
    })
}

pub(crate) fn connect_checked(
    pid: u32,
    port: u16,
    deadline: Instant,
    mut check: impl FnMut() -> io::Result<()>,
) -> io::Result<std::net::TcpStream> {
    use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
    let mut prove = || -> io::Result<()> {
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        check()?;
        let limit = deadline.min(Instant::now() + Duration::from_secs(2));
        match inspect_platform(port, pid, limit)? {
            _ if Instant::now() >= limit => Err(io::ErrorKind::TimedOut.into()),
            Ownership::Match => check(),
            Ownership::Deadline => Err(io::ErrorKind::TimedOut.into()),
            _ => Err(io::ErrorKind::PermissionDenied.into()),
        }
    };
    prove()?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let stream = TcpStream::connect_timeout(
        &SocketAddrV4::new(Ipv4Addr::LOCALHOST, port).into(),
        remaining,
    )?;
    prove()?;
    Ok(stream)
}

#[cfg(target_os = "linux")]
fn inspect_platform(port: u16, pid: u32, deadline: Instant) -> io::Result<Ownership> {
    use std::fs;
    use std::io::Read;
    use std::path::PathBuf;

    const MAX_BYTES: u64 = 4 * 1024 * 1024;
    let mut inode = None;
    let ipv4 = format!("{:08X}", u32::from_ne_bytes([127, 0, 0, 1]));
    let mapped = format!(
        "0000000000000000{:08X}{ipv4}",
        u32::from_ne_bytes([0, 0, 255, 255])
    );
    for (table, address) in [("/proc/net/tcp", ipv4), ("/proc/net/tcp6", mapped)] {
        let file = match fs::File::open(table) {
            Err(e) if table.ends_with('6') && e.kind() == io::ErrorKind::NotFound => continue,
            other => other?,
        };
        let mut data = String::new();
        file.take(MAX_BYTES + 1).read_to_string(&mut data)?;
        if data.len() as u64 > MAX_BYTES {
            return Ok(Ownership::LookupError);
        }
        let local = format!("{address}:{port:04X}");
        for line in data.lines().skip(1) {
            let mut fields = line.split_ascii_whitespace();
            if fields.nth(1) != Some(local.as_str()) || fields.nth(1) != Some("0A") {
                continue;
            }
            let current = fields
                .nth(5)
                .and_then(|s| s.parse::<u64>().ok())
                .filter(|n| *n != 0);
            if current.is_none() || inode.is_some() && inode != current {
                return Ok(Ownership::Mismatch);
            }
            inode = current;
        }
    }
    let Some(inode) = inode else {
        return Ok(Ownership::Mismatch);
    };
    let target = PathBuf::from(format!("socket:[{inode}]"));
    let mut matched = false;
    for (index, entry) in fs::read_dir(format!("/proc/{pid}/fd"))?.enumerate() {
        if index >= 4096 {
            return Ok(Ownership::LookupError);
        }
        if Instant::now() >= deadline {
            return Ok(Ownership::Deadline);
        }
        matched |= fs::read_link(entry?.path()).is_ok_and(|p| p == target);
    }
    Ok(if matched {
        Ownership::Match
    } else {
        Ownership::Mismatch
    })
}

#[cfg(target_os = "macos")]
fn inspect_platform(port: u16, pid: u32, deadline: Instant) -> io::Result<Ownership> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    // The pipe bounds kernel memory. A full pipe prevents exit and hits the deadline.
    let mut child = Command::new("/usr/sbin/lsof")
        .args([
            "-nP",
            "-a",
            &format!("-i4TCP@127.0.0.1:{port}"),
            "-sTCP:LISTEN",
            "-Fpn",
        ])
        .env_remove("LSOFDEVCACHE")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            result => {
                let _ = child.kill();
                let _ = child.wait();
                result?;
                return Ok(Ownership::Deadline);
            }
        }
    };
    let mut listing = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .take(65537)
        .read_to_string(&mut listing)?;
    if listing.len() > 65536 {
        return Ok(Ownership::LookupError);
    }
    if !status.success() {
        return Ok(if status.code() == Some(1) && listing.is_empty() {
            Ownership::Mismatch
        } else {
            Ownership::LookupError
        });
    }
    let endpoint = format!("127.0.0.1:{port}");
    let mut owner = None;
    let mut matched = false;
    for field in listing.lines() {
        if let Some(raw) = field.strip_prefix('p') {
            owner = raw.parse::<u32>().ok();
        } else if let Some(name) = field.strip_prefix('n') {
            if owner != Some(pid) || name != endpoint {
                return Ok(Ownership::Mismatch);
            }
            matched = true;
        }
    }
    Ok(if matched {
        Ownership::Match
    } else {
        Ownership::Mismatch
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    #[test]
    fn verified_child_connection() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::process::{Command, Stdio};
        const CASE: &str = "listener_owner::tests::verified_child_connection";
        if std::env::var("OCX_TEST_CHILD_LISTENER").as_deref() == Ok(CASE) {
            let socket = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            println!("listener-port={}", socket.local_addr().unwrap().port());
            std::io::stdout().flush().unwrap();
            let (mut peer, _) = socket.accept().unwrap();
            let mut ping = [0u8; 4];
            peer.read_exact(&mut ping).unwrap();
            assert_eq!(&ping, b"ping");
            peer.write_all(b"pong").unwrap();
            return;
        }
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", CASE, "--nocapture"])
            .env("OCX_TEST_CHILD_LISTENER", CASE)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut output = BufReader::new(child.stdout.take().unwrap());
        let port = output
            .by_ref()
            .lines()
            .map_while(Result::ok)
            .find_map(|s| {
                s.split_once("listener-port=")
                    .and_then(|(_, n)| n.parse::<u16>().ok())
            })
            .unwrap();
        let result = connect_child(&mut child, port, Instant::now() + Duration::from_secs(4));
        if result.is_err() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let mut stream = result.unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        stream.write_all(b"ping").unwrap();
        let mut pong = [0u8; 4];
        stream.read_exact(&mut pong).unwrap();
        assert_eq!(&pong, b"pong");
        assert!(child.wait().unwrap().success());
    }
    #[test]
    fn foreign_listener_receives_no_connection() {
        let socket = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        socket.set_nonblocking(true).unwrap();
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("15")
            .spawn()
            .unwrap();
        let result = connect_child(
            &mut child,
            socket.local_addr().unwrap().port(),
            Instant::now() + Duration::from_secs(4),
        );
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            socket.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
    #[test]
    fn requires_live_loopback_listener_and_actual_process() {
        let pid = std::process::id();
        let socket = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = socket.local_addr().unwrap().port();
        assert_eq!(inspect(port, pid), Ownership::Match);
        assert_ne!(inspect(port, 1), Ownership::Match);
        drop(socket);
        assert_eq!(inspect(port, pid), Ownership::Mismatch);
        for bind in ["0.0.0.0", "::1"] {
            let socket = TcpListener::bind((bind, 0)).unwrap();
            assert_eq!(
                inspect(socket.local_addr().unwrap().port(), pid),
                Ownership::Mismatch
            );
        }
    }
}
