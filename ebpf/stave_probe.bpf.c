// SPDX-License-Identifier: GPL-2.0
/*
 * Warlock's Stave eBPF probe: one event per connect() call (x86-64).
 *
 * Attached by LinuxEbpfEngine (feature "ebpf") to the raw tracepoint
 * sys_enter, which needs neither tracefs nor debugfs; calls other than
 * connect(2) return at once. Each event goes to the perf event array
 * STAVE_EVENTS; the layout must match KernelTraceEvent in src/ebpf.rs.
 *
 * Build: clang -O2 -g -target bpf -c ebpf/stave_probe.bpf.c -o ebpf_bin/stave_probe.o
 */
#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>

#define AF_INET 2
#define AF_INET6 10
#define NR_CONNECT_X86_64 42

/* struct pt_regs of x86-64 (arch/x86/include/uapi/asm/ptrace.h). Spelled
 * out because the BPF target does not define __x86_64__. */
struct x86_64_pt_regs {
    __u64 r15, r14, r13, r12, bp, bx, r11, r10, r9, r8;
    __u64 ax, cx, dx, si, di, orig_ax, ip, cs, flags, sp, ss;
};

struct stave_connect_event {
    __u32 pid;             /* thread group id (process) */
    __u32 tid;
    __u32 uid;
    __u16 family;          /* AF_* from the sockaddr */
    __u16 port;            /* network byte order; 0 when not inet */
    __u8  addr[16];        /* IPv4 in the first 4 bytes, or IPv6 */
    char  comm[16];
};

/* Legacy "maps" section layout: the loader (aya 0.11) relocates these;
 * it does not relocate BTF-style .maps definitions. */
struct stave_map_def {
    __u32 type;
    __u32 key_size;
    __u32 value_size;
    __u32 max_entries;   /* one slot per possible CPU */
    __u32 map_flags;
};

struct stave_map_def SEC("maps") STAVE_EVENTS = {
    .type = BPF_MAP_TYPE_PERF_EVENT_ARRAY,
    .key_size = sizeof(__u32),
    .value_size = sizeof(__u32),
    .max_entries = 1024,
    .map_flags = 0,
};

/* args[0]: struct pt_regs * of the syscall, args[1]: syscall number */
SEC("raw_tracepoint/sys_enter")
int sys_enter(struct bpf_raw_tracepoint_args *ctx)
{
    if (ctx->args[1] != NR_CONNECT_X86_64)
        return 0;

    const struct x86_64_pt_regs *regs = (const void *)ctx->args[0];
    struct stave_connect_event ev = {};
    __u64 sa = 0, addrlen = 0;
    __u64 id = bpf_get_current_pid_tgid();

    bpf_probe_read_kernel(&sa, sizeof(sa), &regs->si);      /* 2nd argument */
    bpf_probe_read_kernel(&addrlen, sizeof(addrlen), &regs->dx); /* 3rd */

    ev.pid = id >> 32;
    ev.tid = (__u32)id;
    ev.uid = (__u32)bpf_get_current_uid_gid();
    bpf_get_current_comm(ev.comm, sizeof(ev.comm));

    if (sa && bpf_probe_read_user(&ev.family, sizeof(ev.family), (const void *)sa) == 0) {
        if (ev.family == AF_INET && addrlen >= 8) {
            bpf_probe_read_user(&ev.port, sizeof(ev.port), (const void *)(sa + 2));
            bpf_probe_read_user(ev.addr, 4, (const void *)(sa + 4));
        } else if (ev.family == AF_INET6 && addrlen >= 24) {
            bpf_probe_read_user(&ev.port, sizeof(ev.port), (const void *)(sa + 2));
            bpf_probe_read_user(ev.addr, 16, (const void *)(sa + 8));
        }
    }

    bpf_perf_event_output(ctx, &STAVE_EVENTS, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

char _license[] SEC("license") = "GPL";
