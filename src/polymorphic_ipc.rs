// ============================================================================
// WARLOCK'S STAVE: IPC channel auditing
// ============================================================================
//
// Samples every readable process for its IPC channels and flags a process
// that drops its D-Bus connection while opening unnamed pipes: the switch
// from a monitored bus to a private channel.
//
// Sources (Linux):
//   /proc/<pid>/fd          socket:[inode] and pipe:[inode] links
//   netlink sock_diag       unix socket names and peers, so a client
//                           socket connected to a bus is recognised
//   /proc/net/tcp, tcp6     inodes of TCP sockets
//
// Without root only the caller's own processes are readable; the others
// are skipped.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use crate::firmware::HardwareFirmwareAnalyzer;

/// Category of an audit event, used by the UI for formatting and color.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TelemetryEventCategory {
    IpcEvasionDetected,
    FirmwareAnomaly,
    HiddenChannelDiscovered,
    PermissionTransition,
}

/// A single event produced by the platform auditors.
#[derive(Debug, Clone)]
pub struct AdvancedTelemetryEvent {
    pub category: TelemetryEventCategory,
    pub message: String,
    pub pid: u32,
    pub severity: u8, // 0=info .. 4=critical
}

/// Samples of pipe counts kept per process for the UI sparkline.
pub const PIPE_HISTORY_LEN: usize = 32;

/// Per-process IPC record, refreshed by every audit pass.
#[derive(Debug, Clone, Default)]
pub struct IpcBehaviorRecord {
    pub pid: u32,
    pub process_name: String,
    pub dbus_connections: u32,
    pub unix_socket_count: u32,
    pub unnamed_pipe_count: u32,
    pub tcp_connection_count: u32,
    /// Set once the process dropped D-Bus while opening pipes; stays set
    /// for the life of the process.
    pub fallback_violation_triggered: bool,
    /// Unnamed pipe count per sample, oldest first.
    pub pipe_history: Vec<u32>,
}

impl IpcBehaviorRecord {
    pub fn dbus_active(&self) -> bool {
        self.dbus_connections > 0
    }
}

/// Latest audit results by pid. The UI reads this; `IpcAuditor::sample`
/// (or the thread from `spawn_ipc_sampler`) writes it.
pub static IPC_STATE_MATRIX: LazyLock<Mutex<HashMap<u32, IpcBehaviorRecord>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// IPC channels of one process at one moment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessIpcSnapshot {
    pub pid: u32,
    pub name: String,
    pub dbus_connections: u32,
    pub unix_sockets: u32,
    pub tcp_sockets: u32,
    pub pipes: u32,
}

/// The evasion rule: D-Bus connections went down while unnamed pipes went
/// up between two samples of the same process.
pub fn is_channel_switch(prev: &ProcessIpcSnapshot, curr: &ProcessIpcSnapshot) -> bool {
    prev.dbus_connections > 0
        && curr.dbus_connections < prev.dbus_connections
        && curr.pipes > prev.pipes
}

/// A unix socket as reported by sock_diag.
#[derive(Debug, Clone, Default)]
pub struct UnixSocketInfo {
    /// Bound path; abstract names start with '@'.
    pub name: Option<String>,
    /// Inode of the connected peer socket.
    pub peer: Option<u32>,
}

/// True for the well-known bus socket names (system bus, session bus).
pub fn is_bus_socket_name(name: &str) -> bool {
    name.contains("dbus") || name.ends_with("/bus")
}

/// Counts the IPC channels of one process. `None` when its fd table is
/// not readable (exited, or owned by another user).
pub fn snapshot_process(
    pid: u32,
    unix: &HashMap<u32, UnixSocketInfo>,
    tcp: &HashSet<u32>,
) -> Option<ProcessIpcSnapshot> {
    let entries = std::fs::read_dir(format!("/proc/{pid}/fd")).ok()?;
    let mut snap = ProcessIpcSnapshot {
        pid,
        name: std::fs::read_to_string(format!("/proc/{pid}/comm"))
            .map(|s| s.trim_end().to_string())
            .unwrap_or_default(),
        ..Default::default()
    };
    for entry in entries.flatten() {
        let Ok(target) = std::fs::read_link(entry.path()) else { continue };
        let target = target.to_string_lossy();
        if let Some(ino) = bracketed_inode(&target, "socket:[") {
            if let Some(info) = unix.get(&ino) {
                snap.unix_sockets += 1;
                let peer_name = info.peer.and_then(|p| unix.get(&p)).and_then(|p| p.name.as_deref());
                if peer_name.is_some_and(is_bus_socket_name) {
                    snap.dbus_connections += 1;
                }
            } else if tcp.contains(&ino) {
                snap.tcp_sockets += 1;
            }
        } else if bracketed_inode(&target, "pipe:[").is_some() {
            snap.pipes += 1;
        }
    }
    Some(snap)
}

fn bracketed_inode(link: &str, prefix: &str) -> Option<u32> {
    link.strip_prefix(prefix)?.strip_suffix(']')?.parse().ok()
}

/// Inodes of all TCP sockets (IPv4 and IPv6) in this network namespace.
pub fn tcp_socket_inodes() -> HashSet<u32> {
    let mut inodes = HashSet::new();
    for table in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(text) = std::fs::read_to_string(table) else { continue };
        for line in text.lines().skip(1) {
            if let Some(ino) = line.split_whitespace().nth(9).and_then(|f| f.parse().ok()) {
                if ino != 0 {
                    inodes.insert(ino);
                }
            }
        }
    }
    inodes
}

/// Every unix socket in this network namespace with its name and peer,
/// read through netlink sock_diag.
#[cfg(target_os = "linux")]
pub fn unix_sockets() -> std::io::Result<HashMap<u32, UnixSocketInfo>> {
    use std::io::{Error, ErrorKind};

    const NETLINK_SOCK_DIAG: libc::c_int = 4;
    const SOCK_DIAG_BY_FAMILY: u16 = 20;
    const UDIAG_SHOW_NAME: u32 = 0x01;
    const UDIAG_SHOW_PEER: u32 = 0x04;
    const UNIX_DIAG_NAME: u16 = 0;
    const UNIX_DIAG_PEER: u16 = 2;
    const NLMSG_HDRLEN: usize = 16;
    const UNIX_DIAG_MSG_LEN: usize = 16;
    let align4 = |n: usize| (n + 3) & !3;

    // SAFETY: plain socket(2) call; the fd is closed by OwnedFd below.
    let raw = unsafe {
        libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, NETLINK_SOCK_DIAG)
    };
    if raw < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: raw is a freshly created, owned descriptor.
    let fd = unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(raw) };
    let fd_raw = std::os::fd::AsRawFd::as_raw_fd(&fd);

    // nlmsghdr (16) + unix_diag_req (24)
    let mut req = Vec::with_capacity(40);
    req.extend_from_slice(&40u32.to_ne_bytes());
    req.extend_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    req.extend_from_slice(&((libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16).to_ne_bytes());
    req.extend_from_slice(&1u32.to_ne_bytes()); // seq
    req.extend_from_slice(&0u32.to_ne_bytes()); // pid
    req.push(libc::AF_UNIX as u8); // sdiag_family
    req.push(0); // sdiag_protocol
    req.extend_from_slice(&0u16.to_ne_bytes());
    req.extend_from_slice(&u32::MAX.to_ne_bytes()); // all states
    req.extend_from_slice(&0u32.to_ne_bytes()); // any inode
    req.extend_from_slice(&(UDIAG_SHOW_NAME | UDIAG_SHOW_PEER).to_ne_bytes());
    req.extend_from_slice(&[0u8; 8]); // cookie

    // SAFETY: zeroed sockaddr_nl is valid; nl_pid 0 addresses the kernel.
    let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    // SAFETY: req and kernel outlive the call; lengths match the buffers.
    let sent = unsafe {
        libc::sendto(
            fd_raw,
            req.as_ptr().cast(),
            req.len(),
            0,
            (&kernel as *const libc::sockaddr_nl).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return Err(Error::last_os_error());
    }

    let mut sockets = HashMap::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        // SAFETY: buf is a valid writable buffer of buf.len() bytes.
        let n = unsafe { libc::recv(fd_raw, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            return Err(Error::last_os_error());
        }
        let data = &buf[..n as usize];
        let mut off = 0;
        while off + NLMSG_HDRLEN <= data.len() {
            let len = u32::from_ne_bytes(data[off..off + 4].try_into().unwrap()) as usize;
            let kind = u16::from_ne_bytes(data[off + 4..off + 6].try_into().unwrap());
            if len < NLMSG_HDRLEN || off + len > data.len() {
                return Err(Error::new(ErrorKind::InvalidData, "truncated netlink message"));
            }
            match kind {
                x if x == libc::NLMSG_DONE as u16 => return Ok(sockets),
                x if x == libc::NLMSG_ERROR as u16 => {
                    let code = i32::from_ne_bytes(data[off + 16..off + 20].try_into().unwrap());
                    return Err(Error::from_raw_os_error(-code));
                }
                _ => {}
            }
            let msg = &data[off + NLMSG_HDRLEN..off + len];
            if msg.len() >= UNIX_DIAG_MSG_LEN {
                let ino = u32::from_ne_bytes(msg[4..8].try_into().unwrap());
                let mut info = UnixSocketInfo::default();
                let mut a = align4(UNIX_DIAG_MSG_LEN);
                while a + 4 <= msg.len() {
                    let alen = u16::from_ne_bytes(msg[a..a + 2].try_into().unwrap()) as usize;
                    let atype = u16::from_ne_bytes(msg[a + 2..a + 4].try_into().unwrap());
                    if alen < 4 || a + alen > msg.len() {
                        break;
                    }
                    let payload = &msg[a + 4..a + alen];
                    match atype {
                        UNIX_DIAG_NAME if !payload.is_empty() => {
                            info.name = Some(match payload.split_first() {
                                Some((0, rest)) => format!("@{}", String::from_utf8_lossy(rest)),
                                _ => String::from_utf8_lossy(payload)
                                    .trim_end_matches('\0')
                                    .to_string(),
                            });
                        }
                        UNIX_DIAG_PEER if payload.len() >= 4 => {
                            let peer = u32::from_ne_bytes(payload[..4].try_into().unwrap());
                            if peer != 0 {
                                info.peer = Some(peer);
                            }
                        }
                        _ => {}
                    }
                    a += align4(alen);
                }
                sockets.insert(ino, info);
            }
            off += align4(len);
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn unix_sockets() -> std::io::Result<HashMap<u32, UnixSocketInfo>> {
    Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "sock_diag is Linux-only"))
}

/// Keeps the previous sample of every process and turns changes into
/// events.
#[derive(Default)]
pub struct IpcAuditor {
    previous: HashMap<u32, ProcessIpcSnapshot>,
    records: HashMap<u32, IpcBehaviorRecord>,
}

impl IpcAuditor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Samples all readable processes, updates `IPC_STATE_MATRIX` and
    /// returns the channel switches seen since the last call.
    pub fn sample(&mut self) -> std::io::Result<Vec<AdvancedTelemetryEvent>> {
        let unix = unix_sockets()?;
        let tcp = tcp_socket_inodes();
        let mut snapshots = Vec::new();
        if let Ok(dir) = std::fs::read_dir("/proc") {
            for entry in dir.flatten() {
                let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
                    continue;
                };
                if let Some(s) = snapshot_process(pid, &unix, &tcp) {
                    snapshots.push(s);
                }
            }
        }
        let events = self.apply(snapshots);
        let mut matrix = IPC_STATE_MATRIX.lock().unwrap_or_else(|e| e.into_inner());
        *matrix = self.records.clone();
        Ok(events)
    }

    /// Folds one round of snapshots into the records. Processes missing
    /// from the round are dropped.
    pub fn apply(&mut self, snapshots: Vec<ProcessIpcSnapshot>) -> Vec<AdvancedTelemetryEvent> {
        let mut events = Vec::new();
        let mut seen = HashSet::new();
        for snap in snapshots {
            seen.insert(snap.pid);
            let record = self.records.entry(snap.pid).or_default();
            // A reused pid with another command is a new process.
            if record.process_name != snap.name {
                *record = IpcBehaviorRecord::default();
                self.previous.remove(&snap.pid);
            }
            if let Some(prev) = self.previous.get(&snap.pid) {
                if is_channel_switch(prev, &snap) {
                    record.fallback_violation_triggered = true;
                    events.push(AdvancedTelemetryEvent {
                        category: TelemetryEventCategory::IpcEvasionDetected,
                        message: format!(
                            "{} (pid {}) dropped D-Bus ({} -> {}) while opening pipes ({} -> {})",
                            snap.name, snap.pid, prev.dbus_connections, snap.dbus_connections,
                            prev.pipes, snap.pipes
                        ),
                        pid: snap.pid,
                        severity: 3,
                    });
                }
            }
            record.pid = snap.pid;
            record.process_name = snap.name.clone();
            record.dbus_connections = snap.dbus_connections;
            record.unix_socket_count = snap.unix_sockets;
            record.unnamed_pipe_count = snap.pipes;
            record.tcp_connection_count = snap.tcp_sockets;
            record.pipe_history.push(snap.pipes);
            if record.pipe_history.len() > PIPE_HISTORY_LEN {
                record.pipe_history.remove(0);
            }
            self.previous.insert(snap.pid, snap);
        }
        self.previous.retain(|pid, _| seen.contains(pid));
        self.records.retain(|pid, _| seen.contains(pid));
        events
    }
}

/// Stops the sampler thread when dropped.
pub struct IpcSamplerHandle {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for IpcSamplerHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Runs `IpcAuditor::sample` every `interval` on a background thread and
/// hands each event to `on_event`.
pub fn spawn_ipc_sampler<F>(interval: Duration, on_event: F) -> IpcSamplerHandle
where
    F: Fn(AdvancedTelemetryEvent) + Send + 'static,
{
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let thread = std::thread::spawn(move || {
        let mut auditor = IpcAuditor::new();
        let tick = Duration::from_millis(100);
        while !flag.load(Ordering::Relaxed) {
            if let Ok(events) = auditor.sample() {
                events.into_iter().for_each(&on_event);
            }
            let mut waited = Duration::ZERO;
            while waited < interval && !flag.load(Ordering::Relaxed) {
                std::thread::sleep(tick);
                waited += tick;
            }
        }
    });
    IpcSamplerHandle { stop, thread: Some(thread) }
}

/// Calculates byte-distribution Shannon entropy for a buffer.
/// Returns a value in 0..=100 (scaled from bits-per-byte).
pub fn calculate_shannon_entropy(buffer: &[u8]) -> u8 {
    if buffer.is_empty() {
        return 0;
    }
    let mut freq = [0u64; 256];
    for &byte in buffer {
        freq[byte as usize] += 1;
    }
    let len = buffer.len() as f64;
    let mut entropy = 0.0f64;
    for &count in &freq {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    (entropy / 8.0 * 100.0).round().min(100.0) as u8
}

/// Writable and executable regions of a process that are not backed by a
/// file (anonymous, [heap], [stack]): injected code or a JIT.
pub fn audit_rwx_memory(pid: u32) -> Vec<AdvancedTelemetryEvent> {
    let mut events = Vec::new();
    let Ok(maps) = std::fs::read_to_string(format!("/proc/{pid}/maps")) else {
        return events;
    };
    for line in maps.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 5 {
            continue;
        }
        let perms = parts[1].as_bytes();
        let writable_exec = perms.get(1) == Some(&b'w') && perms.get(2) == Some(&b'x');
        let anonymous = parts.get(5).is_none_or(|p| p.starts_with('['));
        if writable_exec && anonymous {
            events.push(AdvancedTelemetryEvent {
                category: TelemetryEventCategory::PermissionTransition,
                message: format!(
                    "Anonymous RWX memory in pid {pid}: {} {}",
                    parts[0],
                    parts.get(5).copied().unwrap_or("")
                ),
                pid,
                severity: 4,
            });
        }
    }
    events
}

/// POSIX shared-memory segments in /dev/shm whose names are long runs of
/// letters and digits only. Services name their segments
/// (pulse-shm-*, sem.*); random-looking names are worth a look.
pub fn scan_hidden_ipc_channels() -> Vec<AdvancedTelemetryEvent> {
    let mut events = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/dev/shm") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.len() > 16 && name.chars().all(|c| c.is_ascii_alphanumeric()) {
                events.push(AdvancedTelemetryEvent {
                    category: TelemetryEventCategory::HiddenChannelDiscovered,
                    message: format!("Shared-memory segment with a random-looking name: /dev/shm/{name}"),
                    pid: 0,
                    severity: 2,
                });
            }
        }
    }
    events
}

/// One pass over firmware, this process's memory and /dev/shm.
pub struct AdvancedPlatformAuditor;

impl AdvancedPlatformAuditor {
    pub fn audit_firmware() -> Vec<AdvancedTelemetryEvent> {
        let mut events = HardwareFirmwareAnalyzer::audit_uefi_nvram();
        events.extend(HardwareFirmwareAnalyzer::detect_stealth_sideload_signals());
        events
    }

    pub fn full_audit() -> Vec<AdvancedTelemetryEvent> {
        let mut all_events = Self::audit_firmware();
        all_events.extend(audit_rwx_memory(std::process::id()));
        all_events.extend(scan_hidden_ipc_channels());
        all_events
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::{UnixListener, UnixStream};

    fn snap(pid: u32, dbus: u32, pipes: u32) -> ProcessIpcSnapshot {
        ProcessIpcSnapshot { pid, name: "app".into(), dbus_connections: dbus, pipes, ..Default::default() }
    }

    #[test]
    fn channel_switch_rule() {
        assert!(is_channel_switch(&snap(1, 1, 0), &snap(1, 0, 2)));
        assert!(!is_channel_switch(&snap(1, 1, 0), &snap(1, 0, 0)), "drop without pipes");
        assert!(!is_channel_switch(&snap(1, 1, 0), &snap(1, 1, 2)), "pipes while still on the bus");
        assert!(!is_channel_switch(&snap(1, 0, 0), &snap(1, 0, 4)), "never on the bus");
    }

    #[test]
    fn auditor_flags_switch_and_keeps_history() {
        let mut a = IpcAuditor::new();
        assert!(a.apply(vec![snap(7, 2, 1)]).is_empty());
        let ev = a.apply(vec![snap(7, 1, 3)]);
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].category, TelemetryEventCategory::IpcEvasionDetected);
        let r = &a.records[&7];
        assert!(r.fallback_violation_triggered);
        assert_eq!(r.pipe_history, vec![1, 3]);
        // stays flagged on later quiet samples; dropped once the pid is gone
        a.apply(vec![snap(7, 1, 3)]);
        assert!(a.records[&7].fallback_violation_triggered);
        a.apply(vec![]);
        assert!(a.records.is_empty());
    }

    #[test]
    fn reused_pid_starts_clean() {
        let mut a = IpcAuditor::new();
        a.apply(vec![snap(9, 1, 0)]);
        let mut other = snap(9, 0, 5);
        other.name = "other".into();
        assert!(a.apply(vec![other]).is_empty());
    }

    #[test]
    fn sock_diag_sees_names_and_peers() {
        let dir = std::env::temp_dir().join(format!("stave-diag-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("dbus-test");
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let client = UnixStream::connect(&path).unwrap();
        let (_server_side, _) = listener.accept().unwrap();

        let unix = unix_sockets().expect("sock_diag dump");
        let ino = |s: &UnixStream| {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(s)))
                .unwrap()
                .ino() as u32
        };
        let client_info = &unix[&ino(&client)];
        let peer = &unix[&client_info.peer.expect("client has a peer")];
        assert_eq!(peer.name.as_deref(), Some(path.to_str().unwrap()));

        // this process now counts one bus-named connection (plus the server side)
        let me = snapshot_process(std::process::id(), &unix, &tcp_socket_inodes()).unwrap();
        assert!(me.dbus_connections >= 1);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn bus_names() {
        assert!(is_bus_socket_name("/run/dbus/system_bus_socket"));
        assert!(is_bus_socket_name("/run/user/1000/bus"));
        assert!(is_bus_socket_name("@/tmp/dbus-AbCd"));
        assert!(!is_bus_socket_name("/run/user/1000/pipewire-0"));
    }
}
