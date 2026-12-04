//! Reconnect child-owned SSH and hold bounded, deadline-limited connect requests.
use super::Tunnel;
use std::{
    collections::VecDeque,
    io::{self, Read},
    net::TcpStream,
    os::fd::AsRawFd,
    path::PathBuf,
    process::ChildStderr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc::{self, SyncSender},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
enum Failure {
    #[default]
    Network,
    Forward,
    Auth,
    HostKey,
}

#[derive(Default)]
pub(super) struct Diagnostics {
    tail: Vec<u8>,
    capture: Option<crate::link_capture::Writer>,
    overflow: bool,
    failure: Failure,
}
impl Diagnostics {
    pub(super) fn new(capture: Option<crate::link_capture::Writer>) -> Self {
        Self {
            capture,
            ..Self::default()
        }
    }
    pub(super) fn nonblocking(&self, pipe: &ChildStderr) -> io::Result<()> {
        let fd = pipe.as_raw_fd();
        // SAFETY: the owned descriptor remains open for both fcntl calls.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    fn read(&mut self, pipe: &mut ChildStderr) {
        let mut block = [0; 4096];
        for _ in 0..16 {
            let Ok(n) = pipe.read(&mut block) else { break };
            if n == 0 {
                if !self.tail.is_empty() {
                    self.line();
                }
                break;
            }
            for &b in &block[..n] {
                if b == b'\n' {
                    self.line();
                } else if self.tail.len() < 4096 {
                    self.tail.push(b);
                } else {
                    self.overflow = true;
                }
            }
        }
        if let Some(w) = &mut self.capture {
            w.flush();
        }
    }
    fn line(&mut self) {
        let raw = String::from_utf8_lossy(&self.tail);
        let classify = self.capture.as_mut().is_none_or(|w| {
            if self.overflow {
                let event = if raw.starts_with("debug") {
                    "debug3: oversized"
                } else {
                    "oversized"
                };
                w.push(event)
            } else {
                w.push(&raw)
            }
        });
        if classify {
            let text = raw.to_ascii_lowercase();
            for (failure, patterns) in [
                (
                    Failure::HostKey,
                    &[
                        "host key verification failed",
                        "remote host identification has changed",
                        "host key is known for",
                    ][..],
                ),
                (
                    Failure::Auth,
                    &["permission denied", "too many authentication failures"],
                ),
                (
                    Failure::Forward,
                    &[
                        "port forwarding failed",
                        "address already in use",
                        "cannot listen to port",
                        "could not request local forwarding",
                    ],
                ),
            ] {
                if patterns.iter().any(|p| text.contains(p)) {
                    self.failure = self.failure.max(failure);
                }
            }
        }
        self.tail.clear();
        self.overflow = false;
    }
}

struct Slot(Arc<AtomicUsize>);
impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct Request {
    _slot: Slot,
    deadline: Instant,
    response: SyncSender<io::Result<TcpStream>>,
}

pub struct Supervisor {
    requests: SyncSender<Request>,
    occupied: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    worker: std::sync::Mutex<Option<JoinHandle<()>>>,
}

impl Supervisor {
    pub fn start(
        home: PathBuf,
        link_id: String,
        alias: String,
        local: u16,
        peer: u16,
        current: impl Fn() -> bool + Send + 'static,
    ) -> io::Result<Self> {
        Self::start_with(
            move || Tunnel::spawn(&home, &link_id, &alias, local, peer),
            current,
        )
    }
    pub(super) fn start_with(
        mut launch: impl FnMut() -> io::Result<Tunnel> + Send + 'static,
        current: impl Fn() -> bool + Send + 'static,
    ) -> io::Result<Self> {
        let (requests, input) = mpsc::sync_channel::<Request>(64);
        let occupied = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let worker = thread::Builder::new()
            .name("ocx-ssh".into())
            .spawn(move || {
                let mut pending = VecDeque::<Request>::new();
                let mut active = None::<Tunnel>;
                let mut retry = Retry::default();
                let mut next = Some(Instant::now());
                let mut connected = false;
                while !stopping.load(Ordering::Acquire) && current() {
                    if active.is_none() && next.is_some_and(|t| Instant::now() >= t) {
                        match launch() {
                            Ok(tunnel) => {
                                active = Some(tunnel);
                                next = None;
                            }
                            Err(_) => {
                                next = retry.after(Failure::Network);
                            }
                        }
                    }
                    if let Some(tunnel) = active.as_mut() {
                        tunnel.stderr.read(tunnel.child.stderr.as_mut().unwrap());
                        if !matches!(tunnel.try_wait(), Ok(None)) {
                            tunnel.stderr.read(tunnel.child.stderr.as_mut().unwrap());
                            next = retry.after(tunnel.stderr.failure);
                            active = None;
                            connected = false;
                        } else if !connected
                            && crate::listener_owner::inspect(tunnel.port, tunnel.pid())
                                == crate::listener_owner::Ownership::Match
                        {
                            connected = true;
                            retry = Retry::default();
                        }
                    }
                    let mut held = VecDeque::new();
                    while let Some(req) = pending.pop_front() {
                        let result = if stopping.load(Ordering::Acquire)
                            || active.is_none() && next.is_none()
                        {
                            Err(io::ErrorKind::NotConnected.into())
                        } else if Instant::now() >= req.deadline {
                            Err(io::ErrorKind::TimedOut.into())
                        } else if let Some(tunnel) = active.as_mut().filter(|_| connected) {
                            match tunnel.connect(req.deadline) {
                                Ok(stream) => Ok(stream),
                                Err(_) => {
                                    connected = false;
                                    held.push_back(req);
                                    continue;
                                }
                            }
                        } else {
                            held.push_back(req);
                            continue;
                        };
                        let _ = req.response.try_send(result);
                    }
                    pending = held;
                    let poll = if pending.is_empty() {
                        Duration::from_secs(1)
                    } else {
                        Duration::from_millis(100)
                    };
                    match input.recv_timeout(poll) {
                        Ok(req) => pending.push_back(req),
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
            })?;
        Ok(Self {
            requests,
            occupied,
            stop,
            worker: std::sync::Mutex::new(Some(worker)),
        })
    }

    pub fn connect(&self, deadline: Instant) -> io::Result<TcpStream> {
        if self.stop.load(Ordering::Acquire) {
            return Err(io::ErrorKind::NotConnected.into());
        }
        if self.occupied.fetch_add(1, Ordering::AcqRel) >= 64 {
            self.occupied.fetch_sub(1, Ordering::Release);
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let (tx, rx) = mpsc::sync_channel(1);
        self.requests
            .try_send(Request {
                _slot: Slot(self.occupied.clone()),
                deadline,
                response: tx,
            })
            .map_err(|e| match e {
                mpsc::TrySendError::Full(_) => io::ErrorKind::WouldBlock,
                mpsc::TrySendError::Disconnected(_) => io::ErrorKind::NotConnected,
            })?;
        rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .map_err(|e| match e {
                mpsc::RecvTimeoutError::Timeout => io::ErrorKind::TimedOut,
                mpsc::RecvTimeoutError::Disconnected => io::ErrorKind::NotConnected,
            })?
    }
}
impl Supervisor {
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Release);
        let mut worker = self.worker.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(worker) = worker.take() {
            let _ = worker.join();
        }
    }
}
impl Drop for Supervisor {
    fn drop(&mut self) {
        self.stop();
    }
}
#[derive(Default)]
struct Retry {
    since: Option<Instant>,
    attempts: u32,
    slow: u32,
}
impl Retry {
    fn after(&mut self, failure: Failure) -> Option<Instant> {
        let now = Instant::now();
        let since = *self.since.get_or_insert(now);
        let base = match failure {
            Failure::HostKey => return None,
            Failure::Auth => 300,
            Failure::Forward => 60,
            Failure::Network
                if self.slow > 0 || now.duration_since(since) >= Duration::from_secs(300) =>
            {
                60
            }
            Failure::Network => 0,
        };
        let delay = if base > 0 {
            let seconds = (base * (1u64 << self.slow.min(4))).min(300);
            self.slow += 1;
            Duration::from_secs(seconds)
        } else {
            let base = (1000u64 << self.attempts.min(5)).min(30000);
            self.attempts += 1;
            let jitter = crate::platform::random_hex(2)
                .ok()
                .and_then(|s| u16::from_str_radix(&s, 16).ok())
                .unwrap_or(32768);
            Duration::from_millis(
                (base * (800 + u64::from(jitter) * 400 / 65535) / 1000).min(30000),
            )
        };
        Some(now + delay)
    }
}
