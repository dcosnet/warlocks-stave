//! Checks the tools and kernel interfaces Warlock's Stave uses.
//! Exit status 1 when something required is missing.

use std::path::Path;
use std::process::Command;

fn tool(name: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(name).args(args).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).lines().next().unwrap_or("").trim().to_string())
}

fn main() {
    let mut ready = true;
    println!("Warlock's Stave environment check");

    match tool("rustc", &["--version"]) {
        Some(v) => println!("  [OK]   {v}"),
        None => {
            println!("  [FAIL] rustc not found");
            ready = false;
        }
    }

    // Optional: eBPF probe build (feature "ebpf")
    let clang = Command::new("clang").arg("-print-targets").output().ok();
    match clang {
        Some(o) if String::from_utf8_lossy(&o.stdout).contains("bpf") => println!("  [OK]   clang with the BPF target"),
        Some(_) => println!("  [WARN] clang has no BPF target; the ebpf feature cannot be built"),
        None => println!("  [WARN] clang not found; the ebpf feature cannot be built"),
    }
    if Path::new("/usr/include/bpf/bpf_helpers.h").exists() {
        println!("  [OK]   libbpf headers (bpf/bpf_helpers.h)");
    } else {
        println!("  [WARN] bpf/bpf_helpers.h missing (libbpf headers); the ebpf feature cannot be built");
    }
    // Required on Linux: procfs for the auditors
    if Path::new("/proc/net/unix").exists() && Path::new("/proc/self/maps").exists() {
        println!("  [OK]   procfs");
    } else {
        println!("  [FAIL] procfs not mounted");
        ready = false;
    }
    match stave_core::unix_sockets() {
        Ok(s) => println!("  [OK]   netlink sock_diag ({} unix sockets)", s.len()),
        Err(e) => println!("  [WARN] netlink sock_diag unavailable ({e}); the IPC audit cannot see D-Bus peers"),
    }

    if ready {
        println!("Ready to build.");
    } else {
        println!("Missing requirements above.");
        std::process::exit(1);
    }
}
