# Third-Party Notices and Trademark Acknowledgments

Warlock's Stave names third-party technologies and products in its
documentation, code comments and build scripts to describe compatibility
and interoperability. No endorsement, sponsorship or affiliation is
intended or should be inferred.

## Trademarks

| Name | Owner | Context in this project |
|---|---|---|
| Linux | Linus Torvalds | Target operating system |
| Java, JVM, JNI | Oracle Corporation | Host integration via the JNI bridge |
| Docker | Docker, Inc. | Container detection |
| Kubernetes | The Linux Foundation | Container detection |
| Podman | Red Hat, Inc. | Container detection |
| D-Bus | freedesktop.org | IPC audit |
| systemd | The systemd project | UEFI vendor GUID (Boot Loader Interface) |
| ClamAV | Cisco Systems, Inc. | Named as a scanner backend option |
| YARA | VirusTotal (Google LLC) | Named as a scanner backend option |
| LLVM, Clang | LLVM Foundation | eBPF probe compilation |
| Rust, cargo | Rust Foundation | Programming language and build tool |
| egui | Emil Ernerfeldt | UI framework |
| iced-x86 | iced-x86 authors | Disassembly engine |
| Ghidra | National Security Agency | Named as a possible Java host |
| Microsoft | Microsoft Corporation | UEFI vendor GUID; WPBT table name |
| UPX | Markus Oberhumer and Laszlo Molnar | Packer signature |
| VMProtect | VMProtect Software | Packer signature |
| Petite | Ian Luck | Packer signature |

## Open source licenses

Crates stave-core depends on, each under its own license (versions as in
`Cargo.toml`):

| Crate | License |
|---|---|
| iced-x86 | MIT |
| serde, serde_json | MIT OR Apache-2.0 |
| async-trait | MIT OR Apache-2.0 |
| jni | MIT OR Apache-2.0 |
| egui, eframe | MIT OR Apache-2.0 |
| image | MIT OR Apache-2.0 |
| libc | MIT OR Apache-2.0 |
| aya (feature `ebpf`) | MIT OR Apache-2.0 |
| bytes (feature `ebpf`) | MIT |

The eBPF probe (`ebpf/stave_probe.bpf.c`) is GPL-2.0, as the kernel
requires for the helpers it calls.
