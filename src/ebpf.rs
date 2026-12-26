// ============================================================================
// WARLOCK'S STAVE: Linux eBPF connect() tracing
// ============================================================================
//
// The probe (ebpf/stave_probe.bpf.c, compiled by build.sh into
// ebpf_bin/stave_probe.o) sits on the raw tracepoint sys_enter, keeps
// connect(2) calls (x86-64) and sends one event each through the perf
// event array STAVE_EVENTS. Raw tracepoints attach without tracefs or
// debugfs.
//
// Loading it needs the `ebpf` cargo feature and CAP_BPF + CAP_PERFMON
// (or root). The event type and its decoding are always built so hosts
// and tests can use them without the feature.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

/// One connect() call, as written by the probe. Layout matches
/// `struct stave_connect_event` in ebpf/stave_probe.bpf.c (48 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelTraceEvent {
    /// Process id (thread group id).
    pub pid: u32,
    pub tid: u32,
    pub uid: u32,
    /// Address family from the sockaddr (AF_INET, AF_INET6, AF_UNIX, ...).
    pub family: u16,
    /// Port in network byte order, as the probe read it; 0 when not inet.
    pub port_be: u16,
    /// IPv4 address in the first 4 bytes, or the IPv6 address.
    pub addr: [u8; 16],
    /// Command name, NUL padded.
    pub comm: [u8; 16],
}

impl KernelTraceEvent {
    pub const SIZE: usize = std::mem::size_of::<KernelTraceEvent>();

    /// Decodes one perf sample. `None` when it is shorter than an event.
    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let u32_at = |o: usize| u32::from_ne_bytes(raw[o..o + 4].try_into().unwrap());
        let mut addr = [0u8; 16];
        addr.copy_from_slice(&raw[16..32]);
        let mut comm = [0u8; 16];
        comm.copy_from_slice(&raw[32..48]);
        Some(Self {
            pid: u32_at(0),
            tid: u32_at(4),
            uid: u32_at(8),
            family: u16::from_ne_bytes([raw[12], raw[13]]),
            port_be: u16::from_ne_bytes([raw[14], raw[15]]),
            addr,
            comm,
        })
    }

    /// The command name without padding.
    pub fn command(&self) -> String {
        let end = self.comm.iter().position(|&b| b == 0).unwrap_or(self.comm.len());
        String::from_utf8_lossy(&self.comm[..end]).into_owned()
    }

    /// Destination of an IPv4 / IPv6 connect; `None` for other families.
    pub fn remote(&self) -> Option<SocketAddr> {
        let port = u16::from_be(self.port_be);
        let ip = match self.family {
            AF_INET => IpAddr::V4(Ipv4Addr::new(
                self.addr[0], self.addr[1], self.addr[2], self.addr[3],
            )),
            AF_INET6 => IpAddr::V6(Ipv6Addr::from(self.addr)),
            _ => return None,
        };
        Some(SocketAddr::new(ip, port))
    }
}

/// Stops the tracing thread when dropped (or through `stop`).
pub struct EbpfHandle {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl EbpfHandle {
    /// Detaches the probe and waits for the reader thread to finish.
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for EbpfHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub struct LinuxEbpfEngine;

impl LinuxEbpfEngine {
    /// Loads the probe, attaches it to the raw tracepoint sys_enter and
    /// calls `on_event` for every connect() on a background thread
    /// until the returned handle is stopped or dropped.
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    pub fn spawn_kernel_hooks<F>(on_event: F) -> Result<EbpfHandle, Box<dyn std::error::Error>>
    where
        F: Fn(KernelTraceEvent) + Send + 'static,
    {
        use aya::maps::perf::PerfEventArray;
        use aya::programs::RawTracePoint;
        use aya::util::online_cpus;
        use aya::Bpf;
        use bytes::BytesMut;
        use std::os::unix::io::AsRawFd;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        // The ELF parser wants 8-byte alignment; include_bytes! gives 1.
        #[repr(C, align(8))]
        struct Aligned<T: ?Sized>(T);
        static PROBE: &Aligned<[u8]> =
            &Aligned(*include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/ebpf_bin/stave_probe.o")));

        let mut bpf = Bpf::load(&PROBE.0)?;
        let program: &mut RawTracePoint = bpf
            .program_mut("sys_enter")
            .ok_or("program sys_enter missing from stave_probe.o")?
            .try_into()?;
        program.load()?;
        program.attach("sys_enter")?;

        let mut events = PerfEventArray::try_from(bpf.map_mut("STAVE_EVENTS")?)?;
        let mut buffers = Vec::new();
        for cpu in online_cpus()? {
            buffers.push(events.open(cpu, None)?);
        }

        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = stop.clone();
        let thread = std::thread::spawn(move || {
            let _keep_loaded = (bpf, events);
            let mut out = vec![BytesMut::with_capacity(KernelTraceEvent::SIZE + 16); 16];
            let mut fds: Vec<libc::pollfd> = buffers
                .iter()
                .map(|b| libc::pollfd { fd: b.as_raw_fd(), events: libc::POLLIN, revents: 0 })
                .collect();
            while !stop_flag.load(Ordering::Relaxed) {
                // SAFETY: fds is a valid, live slice of pollfd structs.
                let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 200) };
                if ready <= 0 {
                    continue;
                }
                for (buf, pfd) in buffers.iter_mut().zip(fds.iter_mut()) {
                    if pfd.revents & libc::POLLIN == 0 {
                        continue;
                    }
                    pfd.revents = 0;
                    while buf.readable() {
                        let Ok(batch) = buf.read_events(&mut out) else { break };
                        for sample in out.iter().take(batch.read) {
                            if let Some(ev) = KernelTraceEvent::from_bytes(sample) {
                                on_event(ev);
                            }
                        }
                        if batch.read == 0 {
                            break;
                        }
                    }
                }
            }
        });
        Ok(EbpfHandle { stop, thread: Some(thread) })
    }

    /// Without the `ebpf` feature there is no probe to load.
    #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
    pub fn spawn_kernel_hooks<F>(_on_event: F) -> Result<EbpfHandle, Box<dyn std::error::Error>>
    where
        F: Fn(KernelTraceEvent) + Send + 'static,
    {
        Err("stave-core was built without the `ebpf` feature".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(family: u16, port: u16, addr: &[u8]) -> Vec<u8> {
        let mut raw = Vec::new();
        raw.extend_from_slice(&4242u32.to_ne_bytes());
        raw.extend_from_slice(&4243u32.to_ne_bytes());
        raw.extend_from_slice(&1000u32.to_ne_bytes());
        raw.extend_from_slice(&family.to_ne_bytes());
        raw.extend_from_slice(&port.to_be().to_ne_bytes());
        let mut a = [0u8; 16];
        a[..addr.len()].copy_from_slice(addr);
        raw.extend_from_slice(&a);
        let mut comm = [0u8; 16];
        comm[..4].copy_from_slice(b"curl");
        raw.extend_from_slice(&comm);
        raw
    }

    #[test]
    fn event_layout_matches_the_probe() {
        assert_eq!(KernelTraceEvent::SIZE, 48);
    }

    #[test]
    fn decodes_ipv4_connect() {
        let ev = KernelTraceEvent::from_bytes(&sample(AF_INET, 443, &[93, 184, 216, 34])).unwrap();
        assert_eq!((ev.pid, ev.tid, ev.uid), (4242, 4243, 1000));
        assert_eq!(ev.command(), "curl");
        assert_eq!(ev.remote(), Some("93.184.216.34:443".parse().unwrap()));
    }

    #[test]
    fn decodes_ipv6_and_skips_unix() {
        let v6: [u8; 16] = "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets();
        let ev = KernelTraceEvent::from_bytes(&sample(AF_INET6, 22, &v6)).unwrap();
        assert_eq!(ev.remote(), Some("[2001:db8::1]:22".parse().unwrap()));
        let unix = KernelTraceEvent::from_bytes(&sample(1, 0, &[])).unwrap();
        assert_eq!(unix.remote(), None);
        assert!(KernelTraceEvent::from_bytes(&[0u8; 10]).is_none());
    }

    /// Loads the probe and sees this process connect to a local port.
    /// Needs root (or CAP_BPF + CAP_PERFMON):
    ///   cargo test --features ebpf --no-run, then run the test binary
    ///   with sudo and `--ignored live_probe_sees_a_connect`.
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    #[test]
    #[ignore]
    fn live_probe_sees_a_connect() {
        use std::sync::mpsc;
        let (tx, rx) = mpsc::channel();
        let me = std::process::id();
        let handle = LinuxEbpfEngine::spawn_kernel_hooks(move |ev| {
            if ev.pid == me {
                let _ = tx.send(ev);
            }
        })
        .expect("probe loads and attaches");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let _conn = std::net::TcpStream::connect(addr).unwrap();
        let ev = rx.recv_timeout(std::time::Duration::from_secs(5)).expect("connect event");
        assert_eq!(ev.remote(), Some(addr));
        handle.stop();
    }
}
