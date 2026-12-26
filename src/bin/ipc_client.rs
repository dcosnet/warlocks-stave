//! Sends a short x86-64 instruction sequence to a running stave_daemon and
//! prints the report returned for each frame.
//!
//!   cargo run --bin ipc_client                 default transport
//!   cargo run --bin ipc_client -- --tcp 21860
//!   cargo run --bin ipc_client -- --socket /path/to.sock

use std::io::{BufRead, BufReader, Read, Write};

use stave_core::{FramePayload, HybridIpcOrchestrator, IpcTransport};

/// (bytes, eflags) laid out back to back from RIP 0x401000. Flags: 0x246
/// has ZF set, 0x202 has it clear.
const FRAMES: &[(&[u8], u32)] = &[
    (&[0x48, 0x31, 0xC0], 0x246),                   // xor rax, rax
    (&[0x48, 0x85, 0xC0], 0x246),                   // test rax, rax
    (&[0x74, 0x02], 0x246),                         // je +2 (taken)
    (&[0x0F, 0x85, 0x10, 0x00, 0x00, 0x00], 0x246), // jne near (not taken)
    (&[0xE8, 0x00, 0x00, 0x00, 0x00], 0x202),       // call next
    (&[0xFF, 0xE0], 0x202),                         // jmp rax
    (&[0xC3], 0x202),                               // ret
];

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let transport = match args.as_slice() {
        [] => HybridIpcOrchestrator::auto_assemble_transport(),
        [flag, port] if flag == "--tcp" => IpcTransport::TcpLoopback(port.parse().unwrap_or_else(|_| fail("bad port"))),
        [flag, path] if flag == "--socket" => IpcTransport::UnixSocket(path.into()),
        _ => fail("usage: ipc_client [--tcp PORT | --socket PATH]"),
    };
    let (mut writer, reader): (Box<dyn Write>, Box<dyn Read>) = match &transport {
        IpcTransport::UnixSocket(path) => {
            let s = std::os::unix::net::UnixStream::connect(path)
                .unwrap_or_else(|e| fail(&format!("{}: {e} (is stave_daemon running?)", path.display())));
            (Box::new(s.try_clone().unwrap()), Box::new(s))
        }
        IpcTransport::TcpLoopback(port) => {
            let s = std::net::TcpStream::connect(("127.0.0.1", *port))
                .unwrap_or_else(|e| fail(&format!("127.0.0.1:{port}: {e} (is stave_daemon running?)")));
            s.set_nodelay(true).ok();
            (Box::new(s.try_clone().unwrap()), Box::new(s))
        }
    };
    let mut replies = BufReader::new(reader).lines();
    let mut rip = 0x401000u64;
    for (bytes, eflags) in FRAMES {
        writer.write_all(&FramePayload::new(rip, *eflags, bytes).encode()).unwrap_or_else(|e| fail(&e.to_string()));
        match replies.next() {
            Some(Ok(line)) => println!("{line}"),
            _ => fail("connection closed before the reply"),
        }
        rip += bytes.len() as u64;
    }
}

fn fail(msg: &str) -> ! {
    eprintln!("ipc_client: {msg}");
    std::process::exit(1)
}
