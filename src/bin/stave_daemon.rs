//! Runs the stave-core IPC listener in the foreground and prints every
//! report it sends back. Ctrl-C or SIGTERM stops it and removes the
//! socket file.
//!
//!   cargo run --bin stave_daemon                 default transport
//!   cargo run --bin stave_daemon -- --tcp 21860  TCP on 127.0.0.1
//!   cargo run --bin stave_daemon -- --socket /path/to.sock
//!
//! Default transport: a unix socket ($STAVE_SOCKET, else
//! $XDG_RUNTIME_DIR/stave_bridge_ipc.sock), or TCP loopback inside a
//! container.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use stave_core::{HexHeatmapEngine, HybridIpcOrchestrator, IpcTransport};

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn request_stop(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let transport = match args.as_slice() {
        [] => HybridIpcOrchestrator::auto_assemble_transport(),
        [flag, port] if flag == "--tcp" => match port.parse() {
            Ok(p) => IpcTransport::TcpLoopback(p),
            Err(_) => usage(&format!("not a port: {port}")),
        },
        [flag, path] if flag == "--socket" => IpcTransport::UnixSocket(PathBuf::from(path)),
        [flag] if flag == "-h" || flag == "--help" => usage(""),
        _ => usage("unknown arguments"),
    };

    let core = Arc::new(Mutex::new(HexHeatmapEngine::new()));
    let handle = match HybridIpcOrchestrator::launch(core, transport, Some(Arc::new(|json: &str| println!("{json}")))) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("stave_daemon: {e}");
            std::process::exit(1);
        }
    };
    match &handle.transport {
        IpcTransport::UnixSocket(p) => eprintln!("stave_daemon: listening on {}", p.display()),
        IpcTransport::TcpLoopback(port) => eprintln!("stave_daemon: listening on 127.0.0.1:{port}"),
    }
    // SAFETY: the handler only stores to an atomic, which is signal-safe.
    unsafe {
        libc::signal(libc::SIGINT, request_stop as extern "C" fn(libc::c_int) as libc::sighandler_t);
        libc::signal(libc::SIGTERM, request_stop as extern "C" fn(libc::c_int) as libc::sighandler_t);
    }
    while !STOP.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(200));
    }
    drop(handle);
    eprintln!("stave_daemon: stopped");
}

fn usage(problem: &str) -> ! {
    if !problem.is_empty() {
        eprintln!("stave_daemon: {problem}");
    }
    eprintln!("usage: stave_daemon [--tcp PORT | --socket PATH]");
    std::process::exit(if problem.is_empty() { 0 } else { 2 })
}
