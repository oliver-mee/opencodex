//! Child-owned OpenSSH local forward. The only data connection exposed by this handle
//! is checked against its live SSH process before the caller can write link credentials.
mod existing;
pub(crate) mod join;
mod orphan;
pub use existing::Connector;
pub(crate) use existing::Existing;
mod pidfile;
pub mod supervisor;
use crate::listener_owner;
use pidfile::Pidfile;
use std::os::unix::process::CommandExt;
use std::{
    io,
    net::TcpStream,
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};

fn common_options(alias: &str, known_hosts: &Path, probe: bool) -> io::Result<Vec<String>> {
    let path = known_hosts.to_str().ok_or(io::ErrorKind::InvalidInput)?;
    if !crate::managed_link::valid_alias(alias)
        || !known_hosts.is_absolute()
        || path
            .bytes()
            .any(|c| c < 32 || matches!(c, b'"' | b'%' | b'$' | b'\\'))
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let path = if path.chars().any(char::is_whitespace) {
        format!("\"{path}\"")
    } else {
        path.to_owned()
    };
    let mut args = Vec::new();
    for option in [
        "BatchMode=yes",
        "ConnectTimeout=10",
        "ServerAliveInterval=15",
        "ServerAliveCountMax=3",
        if probe {
            "StrictHostKeyChecking=accept-new"
        } else {
            "StrictHostKeyChecking=yes"
        },
        &format!("HostKeyAlias={alias}"),
        &format!("UserKnownHostsFile={path}"),
        "HashKnownHosts=no",
        "GlobalKnownHostsFile=none",
        "KnownHostsCommand=none",
        "VerifyHostKeyDNS=no",
        "CheckHostIP=no",
        "UpdateHostKeys=no",
        "ControlMaster=no",
        "ControlPath=none",
        "ForwardAgent=no",
        "ForwardX11=no",
        "PermitLocalCommand=no",
        "LogLevel=ERROR",
    ] {
        args.extend(["-o".to_owned(), option.to_owned()]);
    }
    Ok(args)
}

fn arguments(alias: &str, known_hosts: &Path, local: u16, peer: u16) -> io::Result<Vec<String>> {
    if local < 1024 || peer == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut args = vec![String::from("-N"), String::from("-T")];
    args.extend(common_options(alias, known_hosts, false)?);
    args.extend([
        "-o".to_owned(),
        "ExitOnForwardFailure=yes".to_owned(),
        "-L".to_owned(),
        format!("127.0.0.1:{local}:127.0.0.1:{peer}"),
        "--".to_owned(),
        alias.to_owned(),
    ]);
    Ok(args)
}

fn ssh_command() -> Command {
    let ssh = Command::new("/usr/bin/ssh");
    #[cfg(any(test, all(debug_assertions, feature = "link-ws-test-gate")))]
    let ssh = {
        let mut ssh = ssh;
        if let Some(config) = std::env::var_os("OCX_TEST_SSH_CONFIG") {
            ssh.arg("-F").arg(config);
        }
        ssh
    };
    ssh
}

fn process_identity(ssh: &Command, argv: &[String]) -> io::Result<Vec<String>> {
    let mut identity = vec![String::from("ssh")];
    for arg in ssh.get_args() {
        identity.push(arg.to_str().ok_or(io::ErrorKind::InvalidInput)?.to_owned());
    }
    identity.extend_from_slice(argv);
    Ok(identity)
}

pub struct Tunnel {
    child: Child,
    port: u16,
    record: Option<Pidfile>,
    stderr: supervisor::Diagnostics,
}

impl Tunnel {
    pub fn spawn(
        home: &Path,
        link_id: &str,
        alias: &str,
        local: u16,
        peer: u16,
    ) -> io::Result<Self> {
        let ssh = ssh_command();
        Self::launch(ssh, home, link_id, alias, local, peer)
    }

    fn launch(
        mut ssh: Command,
        home: &Path,
        link_id: &str,
        alias: &str,
        local: u16,
        peer: u16,
    ) -> io::Result<Self> {
        if !crate::relay_auth::is_valid_link_id(link_id) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let capture = crate::link_capture::Writer::open(home, link_id);
        let mut argv = arguments(alias, &home.join("link/known_hosts"), local, peer)?;
        if capture.is_some()
            && let Some(level) = argv.iter_mut().find(|s| s.as_str() == "LogLevel=ERROR")
        {
            *level = "LogLevel=DEBUG1".into();
        }
        let _directory_lock = pidfile::lock_dir(&home.join("link"))?;
        let identity = process_identity(&ssh, &argv)?;
        pidfile::recover(home, link_id, &identity)?;
        let child = ssh
            .arg0("ssh")
            .args(argv)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut tunnel = Self {
            child,
            port: local,
            record: None,
            stderr: supervisor::Diagnostics::new(capture),
        };
        tunnel
            .stderr
            .nonblocking(tunnel.child.stderr.as_ref().unwrap())?;
        tunnel.record = Some(Pidfile::publish(home, link_id, tunnel.pid(), &identity)?);
        Ok(tunnel)
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        let status = self.child.try_wait()?;
        if status.is_some() {
            self.clear_record()?;
        }
        Ok(status)
    }
    fn clear_record(&mut self) -> io::Result<()> {
        if let Some(record) = &self.record {
            record.clear()?;
        }
        self.record = None;
        Ok(())
    }
    pub fn connect(&mut self, deadline: Instant) -> io::Result<TcpStream> {
        listener_owner::connect_child(&mut self.child, self.port, deadline)
    }

    pub fn stop(&mut self) -> io::Result<()> {
        if self.try_wait()?.is_some() {
            return Ok(());
        }
        // SAFETY: self exclusively owns the unreaped Child. Its PID cannot be recycled
        // while the child is live or awaiting waitpid.
        if unsafe { libc::kill(self.pid() as libc::pid_t, libc::SIGTERM) } != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error);
            }
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.try_wait()?.is_none() {
            if Instant::now() >= deadline {
                self.child.kill()?;
                self.child.wait()?;
                self.clear_record()?;
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    }
}
impl Drop for Tunnel {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpListener,
    };
    #[test]
    fn command_preserves_alias_pinning_and_forward() {
        let args = arguments(
            "work-mac",
            Path::new("/tmp/profile space/link/known_hosts"),
            10102,
            10101,
        )
        .unwrap();
        assert!(
            args.contains(&"UserKnownHostsFile=\"/tmp/profile space/link/known_hosts\"".to_owned())
        );
        assert!(args.contains(&"HostKeyAlias=work-mac".to_owned()));
        assert!(args.ends_with(&[
            "-L".into(),
            "127.0.0.1:10102:127.0.0.1:10101".into(),
            "--".into(),
            "work-mac".into()
        ]));
        for path in ["relative", "/tmp/%h", "/tmp/${HOME}"] {
            assert!(arguments("mac", Path::new(path), 10102, 80).is_err());
        }
        assert!(arguments("-invalid", Path::new("/known"), 10102, 80).is_err());
    }

    // Run against an isolated sshd with the fixture's identity and host key.
    #[test]
    #[ignore = "requires OCX_TEST_SSH_HOME with a loopback sshd fixture"]
    fn openssh_forward_and_host_key_rejection() {
        if std::env::var_os("OCX_TEST_FOREGROUND").is_some() {
            crate::relay::start_managed_foreground(None, false).unwrap();
            return;
        }
        let home = std::path::PathBuf::from(std::env::var_os("OCX_TEST_SSH_HOME").unwrap());
        const CASE: &str = "ssh_tunnel::tests::openssh_forward_and_host_key_rejection";
        if let Ok(ports) = std::env::var("OCX_TEST_ORPHAN_PORTS") {
            let (local, peer) = ports.split_once(',').unwrap();
            let local = local.parse().unwrap();
            let mut ssh = Command::new("/usr/bin/ssh");
            ssh.arg("-F").arg(home.join("config"));
            let tunnel = Tunnel::launch(
                ssh,
                &home,
                "lnk_1234567890abcdef",
                "fixture",
                local,
                peer.parse().unwrap(),
            )
            .unwrap();
            let end = Instant::now() + Duration::from_secs(8);
            while listener_owner::inspect(local, tunnel.pid()) != listener_owner::Ownership::Match {
                assert!(Instant::now() < end);
                std::thread::sleep(Duration::from_millis(30));
            }
            // Simulate a crashed supervisor; destructors must not stop its SSH child.
            std::process::exit(0);
        }
        join::verify_probe(&home);
        let echo = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let local = TcpListener::bind(("127.0.0.1", 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let launch = |alias| {
            let mut ssh = Command::new("/usr/bin/ssh");
            ssh.arg("-F").arg(home.join("config"));
            Tunnel::launch(
                ssh,
                &home,
                "lnk_1234567890abcdef",
                alias,
                local,
                echo.local_addr().unwrap().port(),
            )
            .unwrap()
        };
        let deadline = || Instant::now() + Duration::from_secs(8);
        let path = home.join("link/client-tunnel.pid");
        let mut dead = Command::new("/usr/bin/true").spawn().unwrap();
        dead.wait().unwrap();
        let stale = serde_json::json!({"version":1,"pid":dead.id(),"ownerPid":std::process::id(),
            "linkId":"lnk_1234567890abcdef","argv":["ssh"],"startTime":null});
        std::fs::write(&path, stale.to_string()).unwrap();
        let owner = Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", CASE])
            .env(
                "OCX_TEST_ORPHAN_PORTS",
                format!("{local},{}", echo.local_addr().unwrap().port()),
            )
            .status()
            .unwrap();
        assert!(owner.success());
        let bytes = std::fs::read(&path).unwrap();
        let mut orphan: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let original = orphan["pid"].as_u64().unwrap() as u32;
        assert_eq!(
            listener_owner::inspect(local, original),
            listener_owner::Ownership::Match
        );
        orphan["startTime"] = serde_json::Value::Null;
        std::fs::write(&path, orphan.to_string()).unwrap();
        let mut ssh = Command::new("/usr/bin/ssh");
        ssh.arg("-F").arg(home.join("config"));
        let unproven = Tunnel::launch(
            ssh,
            &home,
            "lnk_1234567890abcdef",
            "fixture",
            local,
            echo.local_addr().unwrap().port(),
        );
        assert_eq!(unproven.err().unwrap().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(
            listener_owner::inspect(local, original),
            listener_owner::Ownership::Match
        );
        std::fs::write(&path, bytes).unwrap();
        let mut tunnel = launch("fixture");
        assert_ne!(tunnel.pid(), original);
        assert_ne!(
            listener_owner::inspect(local, original),
            listener_owner::Ownership::Match
        );
        let end = deadline();
        let mut socket = loop {
            if let Ok(socket) = tunnel.connect(end) {
                break socket;
            }
            assert!(
                tunnel.try_wait().unwrap().is_none() && Instant::now() < end,
                "SSH failed before forwarding"
            );
            std::thread::sleep(Duration::from_millis(30));
        };
        let record: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(record["ownerPid"], std::process::id());
        assert_eq!(record["pid"], tunnel.pid());
        assert!(record["startTime"].as_str().is_some_and(|s| !s.is_empty()));
        assert_eq!(record["argv"][0], "ssh");
        if let Some(oracle) = std::env::var_os("OCX_TEST_SSH_RECORD_ORACLE") {
            assert!(Command::new(oracle).arg(&home).status().unwrap().success());
        }
        let collision = Tunnel::spawn(
            &home,
            "lnk_1234567890abcdef",
            "fixture",
            local,
            echo.local_addr().unwrap().port(),
        );
        assert_eq!(
            collision.err().unwrap().kind(),
            io::ErrorKind::AlreadyExists
        );
        socket.write_all(b"native").unwrap();
        echo.set_nonblocking(true).unwrap();
        let mut peer = loop {
            if let Ok((peer, _)) = echo.accept() {
                break peer;
            }
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(10));
        };
        peer.set_nonblocking(false).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut msg = [0; 6];
        peer.read_exact(&mut msg).unwrap();
        assert_eq!(&msg, b"native");
        peer.write_all(b"passed").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket.read_exact(&mut msg).unwrap();
        assert_eq!(&msg, b"passed");
        tunnel.stop().unwrap();
        assert!(tunnel.try_wait().unwrap().is_some());
        assert!(!path.exists());
        let mut unknown = launch("untrusted");
        let end = deadline();
        loop {
            assert!(unknown.connect(end).is_err());
            if let Some(status) = unknown.try_wait().unwrap() {
                assert!(!status.success());
                break;
            }
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(30));
        }
        drop(unknown);
        let peer_port = echo.local_addr().unwrap().port();
        let launch_supervisor = |alias| {
            let home = home.clone();
            supervisor::Supervisor::start_with(
                move || {
                    let mut ssh = Command::new("/usr/bin/ssh");
                    ssh.arg("-F").arg(home.join("config"));
                    Tunnel::launch(ssh, &home, "lnk_1234567890abcdef", alias, local, peer_port)
                },
                || true,
            )
            .unwrap()
        };
        let managed = launch_supervisor("fixture");
        let first = managed.connect(deadline()).unwrap();
        let pid = || {
            serde_json::from_slice::<serde_json::Value>(&std::fs::read(&path).unwrap()).unwrap()["pid"].as_u64().unwrap() as i32
        };
        let initial = pid();
        assert_eq!(
            listener_owner::inspect(local, initial as u32),
            listener_owner::Ownership::Match
        );
        // SAFETY: this live pid is our isolated SSH child in the unique test home.
        assert_eq!(unsafe { libc::kill(initial, libc::SIGTERM) }, 0);
        let end = deadline();
        while listener_owner::inspect(local, initial as u32) == listener_owner::Ownership::Match {
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(first);
        let mut replacement = managed.connect(deadline()).unwrap();
        assert_ne!(initial, pid());
        replacement.write_all(b"again!").unwrap();
        let end = deadline();
        loop {
            if let Ok((mut peer, _)) = echo.accept() {
                peer.set_nonblocking(false).unwrap();
                peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let mut msg = [0; 6];
                if peer.read_exact(&mut msg).is_ok() {
                    assert_eq!(&msg, b"again!");
                    break;
                }
            }
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(managed);
        assert!(!path.exists());
        let changed_key = launch_supervisor("untrusted");
        assert_eq!(
            changed_key.connect(deadline()).unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        drop(changed_key);
        assert!(
            Command::new("python3")
                .arg(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/tests/fixtures/foreground_ssh.py"
                ))
                .arg(std::env::current_exe().unwrap())
                .arg(CASE)
                .status()
                .unwrap()
                .success()
        );
    }
}
