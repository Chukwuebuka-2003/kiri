//! The default syscall filter, after Docker's: syscalls that reach outside
//! the container's namespaces (kernel keyrings, modules, the clock, swap,
//! new mount and user namespaces, io_uring, bpf) fail with EPERM unless the
//! container holds the capability that would make them legitimate. A deny
//! list rather than Docker's allow list: the same protection for a fraction
//! of the program length, so every syscall pays fewer instructions.
//!
//! A container started with its own profile (`--security-opt seccomp=file`)
//! gets a program the daemon compiled for it instead; that is installed as
//! given, and the host boundary stays on top of it.

use std::io;

/// The architecture syscalls must come from. On Apple silicon Rosetta
/// translates x86-64 binaries to arm64 syscalls, so arm64 is the only one;
/// on x86-64, 32-bit compat calls (`AUDIT_ARCH_I386`, including `int 0x80`)
/// are dispatched to their own i386-numbered rule set (#1015).
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xC000_00B7; // AUDIT_ARCH_AARCH64
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xC000_003E; // AUDIT_ARCH_X86_64
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH_I386: u32 = 0x4000_0003; // AUDIT_ARCH_I386

const RET_ALLOW: u32 = 0x7fff_0000;
const RET_ERRNO: u32 = 0x0005_0000;

const LD_W_ABS: u16 = 0x20;
#[cfg(target_arch = "x86_64")]
const JA: u16 = 0x05;
const JEQ_K: u16 = 0x15;
const JSET_K: u16 = 0x45;
#[cfg(target_arch = "x86_64")]
const JGE_K: u16 = 0x35;
const RET_K: u16 = 0x06;

/// Without it the kernel turns on the Speculative Store Bypass mitigation
/// for every filtered task, which in a VM is a firmware call on each
/// context switch: half a millisecond on a short-lived container. That
/// mitigation guards a process against itself (JIT sandboxes), not
/// containers against each other, which separate processes already are.
const SECCOMP_FILTER_FLAG_SPEC_ALLOW: libc::c_ulong = 1 << 2;

/// Not in every libc list.
#[cfg(target_arch = "aarch64")]
const SYS_KEXEC_FILE_LOAD: libc::c_long = 294;
#[cfg(target_arch = "x86_64")]
const SYS_KEXEC_FILE_LOAD: libc::c_long = 320;

/// x86-64's x32 ABI numbers its syscalls from here; they would otherwise
/// slip past every rule.
#[cfg(target_arch = "x86_64")]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// seccomp_data offsets.
const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;
const OFF_ARG0: u32 = 16;

// Capability numbers that relax the filter, as in Docker's profile.
const CAP_SYS_MODULE: u32 = 16;
#[cfg(target_arch = "x86_64")]
const CAP_SYS_RAWIO: u32 = 17;
const CAP_SYS_PTRACE: u32 = 19;
const CAP_SYS_PACCT: u32 = 20;
const CAP_SYS_ADMIN: u32 = 21;
const CAP_SYS_BOOT: u32 = 22;
const CAP_SYS_NICE: u32 = 23;
const CAP_SYS_TIME: u32 = 25;
const CAP_PERFMON: u32 = 38;
const CAP_BPF: u32 = 39;

const CLONE_NEWTIME: libc::c_int = 0x0000_0080;

const NS_FLAGS: u32 = (libc::CLONE_NEWNS
    | libc::CLONE_NEWUTS
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWUSER
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWNET
    | libc::CLONE_NEWCGROUP
    | CLONE_NEWTIME) as u32;

#[repr(C)]
#[derive(Clone, Copy)]
struct Insn {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct Prog {
    len: u16,
    filter: *const Insn,
}

const fn stmt(code: u16, k: u32) -> Insn {
    Insn { code, jt: 0, jf: 0, k }
}

const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> Insn {
    Insn { code, jt, jf, k }
}

// Syscalls newer than the libc crate knows. The numbers are the same on
// aarch64 and x86-64 (the shared table, from 424 on).
const SYS_PROCESS_MADVISE: libc::c_long = 440;
const SYS_QUOTACTL_FD: libc::c_long = 443;
const SYS_SET_MEMPOLICY_HOME_NODE: libc::c_long = 450;
const SYS_LSM_GET_SELF_ATTR: libc::c_long = 459;
const SYS_LSM_SET_SELF_ATTR: libc::c_long = 460;
const SYS_LSM_LIST_MODULES: libc::c_long = 461;
const SYS_OPEN_TREE_ATTR: libc::c_long = 467;

/// `personality` values Docker's profile allows: the default, UNAME26, and
/// the 32-bit variants, plus 0xffffffff, the query. Anything else can turn
/// off address randomisation or make readable memory executable.
const PERSONALITIES: [u32; 5] = [0, 0x8, 0x2_0000, 0x2_0008, 0xffff_ffff];

#[cfg(target_arch = "x86_64")]
mod i386 {
    pub const STIME: u32 = 25;
    pub const MOUNT: u32 = 21;
    pub const UMOUNT: u32 = 22;
    pub const ACCT: u32 = 51;
    pub const UMOUNT2: u32 = 52;
    pub const SETHOSTNAME: u32 = 74;
    pub const SETTIMEOFDAY: u32 = 79;
    pub const SWAPON: u32 = 87;
    pub const REBOOT: u32 = 88;
    pub const IOPERM: u32 = 101;
    pub const SOCKETCALL: u32 = 102;
    pub const SYSLOG: u32 = 103;
    pub const SYS_SOCKET: u32 = 1;
    pub const SYS_SOCKETPAIR: u32 = 8;
    pub const IOPL: u32 = 110;
    pub const MODIFY_LDT: u32 = 123;
    pub const VHANGUP: u32 = 111;
    pub const SWAPOFF: u32 = 115;
    pub const CLONE: u32 = 120;
    pub const SETDOMAINNAME: u32 = 121;
    pub const INIT_MODULE: u32 = 128;
    pub const DELETE_MODULE: u32 = 129;
    pub const QUOTACTL: u32 = 131;
    pub const PERSONALITY: u32 = 136;
    pub const PIVOT_ROOT: u32 = 217;
    pub const LOOKUP_DCOOKIE: u32 = 253;
    pub const CLOCK_SETTIME: u32 = 264;
    pub const MBIND: u32 = 274;
    pub const GET_MEMPOLICY: u32 = 275;
    pub const SET_MEMPOLICY: u32 = 276;
    pub const KEXEC_LOAD: u32 = 283;
    pub const ADD_KEY: u32 = 286;
    pub const REQUEST_KEY: u32 = 287;
    pub const KEYCTL: u32 = 288;
    pub const MIGRATE_PAGES: u32 = 294;
    pub const UNSHARE: u32 = 310;
    pub const MOVE_PAGES: u32 = 317;
    pub const PERF_EVENT_OPEN: u32 = 336;
    pub const FANOTIFY_INIT: u32 = 338;
    pub const NAME_TO_HANDLE_AT: u32 = 341;
    pub const OPEN_BY_HANDLE_AT: u32 = 342;
    pub const SETNS: u32 = 346;
    pub const KCMP: u32 = 349;
    pub const FINIT_MODULE: u32 = 350;
    pub const BPF: u32 = 357;
    pub const SOCKET: u32 = 359;
    pub const USERFAULTFD: u32 = 374;
    pub const CLOCK_SETTIME64: u32 = 404;
    pub const IO_URING_SETUP: u32 = 425;
    pub const IO_URING_ENTER: u32 = 426;
    pub const IO_URING_REGISTER: u32 = 427;
    pub const OPEN_TREE: u32 = 428;
    pub const MOVE_MOUNT: u32 = 429;
    pub const FSOPEN: u32 = 430;
    pub const FSCONFIG: u32 = 431;
    pub const FSMOUNT: u32 = 432;
    pub const FSPICK: u32 = 433;
    pub const CLONE3: u32 = 435;
    pub const PIDFD_GETFD: u32 = 438;
    pub const PROCESS_MADVISE: u32 = 440;
    pub const MOUNT_SETATTR: u32 = 442;
    pub const QUOTACTL_FD: u32 = 443;
    pub const SET_MEMPOLICY_HOME_NODE: u32 = 450;
    pub const LSM_GET_SELF_ATTR: u32 = 459;
    pub const LSM_SET_SELF_ATTR: u32 = 460;
    pub const LSM_LIST_MODULES: u32 = 461;
    pub const OPEN_TREE_ATTR: u32 = 467;
}

struct DeniedRule {
    nr: libc::c_long,
    #[cfg(target_arch = "x86_64")]
    i386: &'static [u32],
    cap: Option<u32>,
}

/// Denied syscalls, each with its i386 counterpart(s) on x86-64 and the
/// capability that would allow it (or none).
fn denied() -> Vec<DeniedRule> {
    use libc::*;
    macro_rules! rule {
        ($nr:expr, [$($i386:expr),*], $cap:expr) => {
            DeniedRule {
                nr: $nr,
                #[cfg(target_arch = "x86_64")]
                i386: &[$($i386),*],
                cap: $cap,
            }
        };
    }
    vec![
        // Kernel keyrings are not namespaced.
        rule!(SYS_add_key, [i386::ADD_KEY], None),
        rule!(SYS_keyctl, [i386::KEYCTL], None),
        // Kernel log and KASLR hints; Docker allows it only with CAP_SYSLOG.
        rule!(libc::SYS_syslog, [i386::SYSLOG], None),
        rule!(SYS_request_key, [i386::REQUEST_KEY], None),
        // Modules and kexec (`syscall_32.tbl` has no `kexec_file_load`).
        rule!(SYS_init_module, [i386::INIT_MODULE], Some(CAP_SYS_MODULE)),
        rule!(SYS_finit_module, [i386::FINIT_MODULE], Some(CAP_SYS_MODULE)),
        rule!(SYS_delete_module, [i386::DELETE_MODULE], Some(CAP_SYS_MODULE)),
        rule!(SYS_kexec_load, [i386::KEXEC_LOAD], Some(CAP_SYS_BOOT)),
        rule!(SYS_KEXEC_FILE_LOAD, [], Some(CAP_SYS_BOOT)),
        rule!(SYS_reboot, [i386::REBOOT], Some(CAP_SYS_BOOT)),
        // The VM's clock and accounting.
        // clock_adjtime stays open, as in Docker's default: glibc reads the clock state through it
        // (adjtimex and ntp_adjtime with modes 0), and the kernel itself refuses any change without
        // CAP_SYS_TIME. On i386 `stime` and `clock_settime64` also set the clock.
        rule!(SYS_clock_settime, [i386::STIME, i386::CLOCK_SETTIME, i386::CLOCK_SETTIME64], Some(CAP_SYS_TIME)),
        rule!(SYS_settimeofday, [i386::SETTIMEOFDAY], Some(CAP_SYS_TIME)),
        rule!(SYS_acct, [i386::ACCT], Some(CAP_SYS_PACCT)),
        // Swap, quotas, NUMA policy.
        rule!(SYS_swapon, [i386::SWAPON], Some(CAP_SYS_ADMIN)),
        rule!(SYS_swapoff, [i386::SWAPOFF], Some(CAP_SYS_ADMIN)),
        rule!(SYS_quotactl, [i386::QUOTACTL], Some(CAP_SYS_ADMIN)),
        rule!(SYS_mbind, [i386::MBIND], Some(CAP_SYS_NICE)),
        rule!(SYS_set_mempolicy, [i386::SET_MEMPOLICY], Some(CAP_SYS_NICE)),
        rule!(SYS_migrate_pages, [i386::MIGRATE_PAGES], Some(CAP_SYS_NICE)),
        rule!(SYS_move_pages, [i386::MOVE_PAGES], Some(CAP_SYS_NICE)),
        // Mounts and namespaces. i386 also has one-argument `umount` (22).
        rule!(SYS_mount, [i386::MOUNT], Some(CAP_SYS_ADMIN)),
        rule!(SYS_umount2, [i386::UMOUNT, i386::UMOUNT2], Some(CAP_SYS_ADMIN)),
        rule!(SYS_pivot_root, [i386::PIVOT_ROOT], Some(CAP_SYS_ADMIN)),
        rule!(SYS_open_tree, [i386::OPEN_TREE], Some(CAP_SYS_ADMIN)),
        rule!(SYS_move_mount, [i386::MOVE_MOUNT], Some(CAP_SYS_ADMIN)),
        rule!(SYS_fsopen, [i386::FSOPEN], Some(CAP_SYS_ADMIN)),
        rule!(SYS_fsconfig, [i386::FSCONFIG], Some(CAP_SYS_ADMIN)),
        rule!(SYS_fsmount, [i386::FSMOUNT], Some(CAP_SYS_ADMIN)),
        rule!(SYS_fspick, [i386::FSPICK], Some(CAP_SYS_ADMIN)),
        rule!(SYS_mount_setattr, [i386::MOUNT_SETATTR], Some(CAP_SYS_ADMIN)),
        rule!(SYS_unshare, [i386::UNSHARE], Some(CAP_SYS_ADMIN)),
        rule!(SYS_setns, [i386::SETNS], Some(CAP_SYS_ADMIN)),
        rule!(SYS_name_to_handle_at, [i386::NAME_TO_HANDLE_AT], Some(CAP_SYS_ADMIN)),
        rule!(SYS_open_by_handle_at, [i386::OPEN_BY_HANDLE_AT], Some(CAP_SYS_ADMIN)),
        rule!(SYS_lookup_dcookie, [i386::LOOKUP_DCOOKIE], Some(CAP_SYS_ADMIN)),
        rule!(SYS_vhangup, [i386::VHANGUP], Some(CAP_SYS_ADMIN)),
        // Kernel attack surface Docker also closes.
        rule!(SYS_bpf, [i386::BPF], Some(CAP_BPF)),
        rule!(SYS_perf_event_open, [i386::PERF_EVENT_OPEN], Some(CAP_PERFMON)),
        rule!(SYS_userfaultfd, [i386::USERFAULTFD], None),
        rule!(SYS_io_uring_setup, [i386::IO_URING_SETUP], None),
        rule!(SYS_io_uring_enter, [i386::IO_URING_ENTER], None),
        rule!(SYS_io_uring_register, [i386::IO_URING_REGISTER], None),
        // Also closed by Docker's profile, each behind the capability that
        // makes it legitimate there.
        rule!(SYS_sethostname, [i386::SETHOSTNAME], Some(CAP_SYS_ADMIN)),
        rule!(SYS_setdomainname, [i386::SETDOMAINNAME], Some(CAP_SYS_ADMIN)),
        rule!(SYS_fanotify_init, [i386::FANOTIFY_INIT], Some(CAP_SYS_ADMIN)),
        rule!(SYS_QUOTACTL_FD, [i386::QUOTACTL_FD], Some(CAP_SYS_ADMIN)),
        rule!(SYS_OPEN_TREE_ATTR, [i386::OPEN_TREE_ATTR], Some(CAP_SYS_ADMIN)),
        rule!(SYS_LSM_GET_SELF_ATTR, [i386::LSM_GET_SELF_ATTR], Some(CAP_SYS_ADMIN)),
        rule!(SYS_LSM_SET_SELF_ATTR, [i386::LSM_SET_SELF_ATTR], Some(CAP_SYS_ADMIN)),
        rule!(SYS_LSM_LIST_MODULES, [i386::LSM_LIST_MODULES], Some(CAP_SYS_ADMIN)),
        rule!(SYS_kcmp, [i386::KCMP], Some(CAP_SYS_PTRACE)),
        rule!(SYS_pidfd_getfd, [i386::PIDFD_GETFD], Some(CAP_SYS_PTRACE)),
        rule!(SYS_PROCESS_MADVISE, [i386::PROCESS_MADVISE], Some(CAP_SYS_PTRACE)),
        rule!(SYS_get_mempolicy, [i386::GET_MEMPOLICY], Some(CAP_SYS_NICE)),
        rule!(SYS_SET_MEMPOLICY_HOME_NODE, [i386::SET_MEMPOLICY_HOME_NODE], Some(CAP_SYS_NICE)),
        #[cfg(target_arch = "x86_64")]
        rule!(SYS_ioperm, [i386::IOPERM], Some(CAP_SYS_RAWIO)),
        #[cfg(target_arch = "x86_64")]
        rule!(SYS_iopl, [i386::IOPL], Some(CAP_SYS_RAWIO)),
        #[cfg(target_arch = "x86_64")]
        rule!(SYS_modify_ldt, [i386::MODIFY_LDT], None),
    ]
}

/// Wraps architecture-specific rule bodies with the architecture gate.
/// On arm64 only `AUDIT_ARCH_AARCH64` is allowed. On x86-64 `AUDIT_ARCH_X86_64`
/// runs the native rules (with x32 refused), `AUDIT_ARCH_I386` jumps to the
/// i386 rules (covering both 32-bit binaries and `int 0x80`), and any other
/// architecture gets EPERM.
#[cfg(target_arch = "aarch64")]
fn dispatch(native: Vec<Insn>) -> Vec<Insn> {
    let mut p = vec![
        stmt(LD_W_ABS, OFF_ARCH),
        jump(JEQ_K, AUDIT_ARCH, 1, 0),
        stmt(RET_K, RET_ERRNO | libc::EPERM as u32),
        stmt(LD_W_ABS, OFF_NR),
    ];
    p.extend(native);
    p.push(stmt(RET_K, RET_ALLOW));
    p
}

#[cfg(target_arch = "x86_64")]
fn dispatch(native: Vec<Insn>, compat_i386: Vec<Insn>) -> Vec<Insn> {
    let mut native_arm = vec![
        stmt(LD_W_ABS, OFF_NR),
        jump(JGE_K, X32_SYSCALL_BIT, 0, 1),
        stmt(RET_K, RET_ERRNO | libc::EPERM as u32),
    ];
    native_arm.extend(native);
    native_arm.push(stmt(RET_K, RET_ALLOW));

    let mut p = vec![
        stmt(LD_W_ABS, OFF_ARCH),
        jump(JEQ_K, AUDIT_ARCH, 3, 0),
        jump(JEQ_K, AUDIT_ARCH_I386, 1, 0),
        stmt(RET_K, RET_ERRNO | libc::EPERM as u32),
        stmt(JA, native_arm.len() as u32),
    ];
    p.extend(native_arm);
    p.push(stmt(LD_W_ABS, OFF_NR));
    p.extend(compat_i386);
    p.push(stmt(RET_K, RET_ALLOW));
    p
}

fn deny(p: &mut Vec<Insn>, nr: u32) {
    p.push(jump(JEQ_K, nr, 0, 1));
    p.push(stmt(RET_K, RET_ERRNO | libc::EPERM as u32));
}

/// `personality` outside [`PERSONALITIES`] fails with EPERM. The kernel
/// reads an `unsigned int`, so only the low half of the argument counts.
/// Leaves the syscall number loaded.
fn deny_personality(p: &mut Vec<Insn>, nr: u32) {
    let n = PERSONALITIES.len();
    // JEQ number, LD arg0, one JEQ per value (a hit jumps to the reload at
    // the end), RET EPERM, LD number.
    p.push(jump(JEQ_K, nr, 0, n as u8 + 3));
    p.push(stmt(LD_W_ABS, OFF_ARG0));
    for (i, v) in PERSONALITIES.iter().enumerate() {
        p.push(jump(JEQ_K, *v, (n - i) as u8, 0));
    }
    p.push(stmt(RET_K, RET_ERRNO | libc::EPERM as u32));
    p.push(stmt(LD_W_ABS, OFF_NR));
}

/// vsock is not namespaced: with a socket a container could dial the
/// host's ports (the host.docker.internal relay, the SSH agent, the
/// control channel) past `--network none` and the SSH-agent opt-in.
/// Docker's profile refuses it for everyone; so do we, whatever the
/// capabilities. Leaves the syscall number loaded.
fn deny_vsock(p: &mut Vec<Insn>, socket_nr: u32) {
    p.push(jump(JEQ_K, socket_nr, 0, 4));
    p.push(stmt(LD_W_ABS, OFF_ARG0));
    p.push(jump(JEQ_K, libc::AF_VSOCK as u32, 0, 1));
    p.push(stmt(RET_K, RET_ERRNO | libc::EAFNOSUPPORT as u32));
    p.push(stmt(LD_W_ABS, OFF_NR));
}

/// On i386, `socketcall(SYS_SOCKET | SYS_SOCKETPAIR, args)` (`nr == 102`,
/// `arg0` in `{1, 8}`) hides the socket domain inside userspace memory
/// `args[0]` that classic BPF cannot inspect, which would let raw `int 0x80`
/// reach socket creation with `AF_VSOCK` past [`deny_vsock`]. Returning
/// `ENOSYS` blocks both socket-creating subcalls while leaving `SYS_BIND`,
/// `SYS_CONNECT`, `SYS_SENDTO`, `SYS_RECVFROM`, etc. on existing descriptors
/// allowed; glibc (>= 2.23) and musl i386 call direct `__NR_socket` (359)
/// (where [`deny_vsock`] inspects `arg0` directly) and `__NR_socketpair` (360)
/// first. Leaves `nr` loaded.
#[cfg(target_arch = "x86_64")]
fn deny_i386_socketcall_create(p: &mut Vec<Insn>) {
    p.push(jump(JEQ_K, i386::SOCKETCALL, 0, 5));
    p.push(stmt(LD_W_ABS, OFF_ARG0));
    p.push(jump(JEQ_K, i386::SYS_SOCKET, 1, 0));
    p.push(jump(JEQ_K, i386::SYS_SOCKETPAIR, 0, 1));
    p.push(stmt(RET_K, RET_ERRNO | libc::ENOSYS as u32));
    p.push(stmt(LD_W_ABS, OFF_NR));
}

fn deny_clone_namespaces(p: &mut Vec<Insn>, clone3_nr: u32, clone_nr: u32) {
    // clone3 hides its flags in memory a filter cannot read: ENOSYS
    // makes libc fall back to clone, whose flags it can.
    p.push(jump(JEQ_K, clone3_nr, 0, 1));
    p.push(stmt(RET_K, RET_ERRNO | libc::ENOSYS as u32));
    p.push(jump(JEQ_K, clone_nr, 0, 3));
    p.push(stmt(LD_W_ABS, OFF_ARG0));
    p.push(jump(JSET_K, NS_FLAGS, 0, 1));
    p.push(stmt(RET_K, RET_ERRNO | libc::EPERM as u32));
}

/// The filter for `--privileged` and `seccomp=unconfined`: nothing of the
/// default profile, only the host boundary. io_uring goes too, since its
/// socket operation makes a socket without the syscall a filter sees.
fn boundary() -> Vec<Insn> {
    let mut native = Vec::new();
    for nr in [libc::SYS_io_uring_setup, libc::SYS_io_uring_enter, libc::SYS_io_uring_register] {
        deny(&mut native, nr as u32);
    }
    deny_vsock(&mut native, libc::SYS_socket as u32);
    #[cfg(target_arch = "aarch64")]
    return dispatch(native);
    #[cfg(target_arch = "x86_64")]
    {
        let mut compat = Vec::new();
        for nr in [i386::IO_URING_SETUP, i386::IO_URING_ENTER, i386::IO_URING_REGISTER] {
            deny(&mut compat, nr);
        }
        deny_vsock(&mut compat, i386::SOCKET);
        deny_i386_socketcall_create(&mut compat);
        dispatch(native, compat)
    }
}

/// Builds the filter for a container that keeps `caps` (one bit each).
fn program(caps: u64) -> Vec<Insn> {
    let has = |cap: u32| caps & (1u64 << cap) != 0;
    let rules = denied();
    let mut native = Vec::new();
    for r in &rules {
        if r.cap.is_some_and(has) {
            continue;
        }
        deny(&mut native, r.nr as u32);
    }
    deny_personality(&mut native, libc::SYS_personality as u32);
    deny_vsock(&mut native, libc::SYS_socket as u32);
    if !has(CAP_SYS_ADMIN) {
        deny_clone_namespaces(&mut native, libc::SYS_clone3 as u32, libc::SYS_clone as u32);
    }
    #[cfg(target_arch = "aarch64")]
    return dispatch(native);
    #[cfg(target_arch = "x86_64")]
    {
        let mut compat = Vec::new();
        for r in &rules {
            if r.cap.is_some_and(has) {
                continue;
            }
            for &nr in r.i386 {
                deny(&mut compat, nr);
            }
        }
        deny_personality(&mut compat, i386::PERSONALITY);
        deny_vsock(&mut compat, i386::SOCKET);
        deny_i386_socketcall_create(&mut compat);
        if !has(CAP_SYS_ADMIN) {
            deny_clone_namespaces(&mut compat, i386::CLONE3, i386::CLONE);
        }
        dispatch(native, compat)
    }
}

/// The kernel's limit on one filter's length.
const MAX_INSNS: usize = 4096;

/// Reads a program the daemon compiled: instructions of eight bytes each
/// (code, jt, jf, k; little-endian), as the kernel lays them out. A program
/// that is empty, ragged or longer than the kernel takes is an error.
fn decode(bytes: &[u8]) -> io::Result<Vec<Insn>> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(8) || bytes.len() / 8 > MAX_INSNS {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("a seccomp program of {} bytes", bytes.len())));
    }
    Ok(bytes
        .as_chunks::<8>()
        .0
        .iter()
        .map(|c| Insn { code: u16::from_le_bytes([c[0], c[1]]), jt: c[2], jf: c[3], k: u32::from_le_bytes([c[4], c[5], c[6], c[7]]) })
        .collect())
}

/// Whether the kernel would take this program's shape.
pub fn check(program: &[u8]) -> io::Result<()> {
    decode(program).map(drop)
}

/// Installs the default filter on this process, or with `None` only the
/// host boundary; what it execs inherits it. Needs CAP_SYS_ADMIN (or
/// no_new_privs), so it runs before the user switch.
pub fn install(caps: Option<u64>) -> io::Result<()> {
    set_filter(&caps.map_or_else(boundary, program), SECCOMP_FILTER_FLAG_SPEC_ALLOW)
}

/// Installs a profile the daemon compiled together with the host boundary:
/// filters stack and the most restrictive answer wins, so no profile can
/// open what the boundary closes. The boundary goes first and the profile
/// last, so the profile's `seccomp()` call is the only one it is not
/// installed under: a profile that denies `seccomp` (or kills on it) still
/// starts, and the container sees exactly one call, as under runc.
pub fn install_profile(program: &[u8], spec_allow: bool) -> io::Result<()> {
    let program = decode(program)?;
    set_filter(&boundary(), SECCOMP_FILTER_FLAG_SPEC_ALLOW)?;
    set_filter(&program, profile_flags(spec_allow))
}

/// Only the host boundary, for a container whose profile follows later
/// (`install_late`): under no-new-privileges runc installs the profile as
/// late as it can, just before the program starts.
pub fn install_boundary() -> io::Result<()> {
    set_filter(&boundary(), SECCOMP_FILTER_FLAG_SPEC_ALLOW)
}

/// A profile the daemon compiled, on top of what is installed already. With
/// no-new-privileges set it needs no capability, so it can wait until the
/// user is switched and the capabilities are dropped, right before execve.
pub fn install_late(program: &[u8], spec_allow: bool) -> io::Result<()> {
    set_filter(&decode(program)?, profile_flags(spec_allow))
}

/// The flags a container's own program is installed with. The default
/// filter and the host boundary always take `SECCOMP_FILTER_FLAG_SPEC_ALLOW`
/// (Kiri's choice for its own filters, as Docker's default profile lists
/// it); a CRI Localhost profile only when its `flags` list it, as runc does
/// (`run_flags::PROFILE_NO_SPEC_ALLOW` says it does not).
fn profile_flags(spec_allow: bool) -> libc::c_ulong {
    if spec_allow { SECCOMP_FILTER_FLAG_SPEC_ALLOW } else { 0 }
}

fn set_filter(insns: &[Insn], flags: libc::c_ulong) -> io::Result<()> {
    let prog = Prog { len: insns.len() as u16, filter: insns.as_ptr() };
    // SAFETY: a valid sock_fprog whose instructions outlive the call.
    let ret = unsafe { libc::syscall(libc::SYS_seccomp, 1 /* SECCOMP_SET_MODE_FILTER */, flags, &prog as *const Prog) };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check_jumps(p: &[Insn]) {
        for (i, insn) in p.iter().enumerate() {
            match insn.code {
                JEQ_K | JSET_K => assert!(i + 1 + (insn.jt.max(insn.jf) as usize) < p.len()),
                #[cfg(target_arch = "x86_64")]
                JGE_K => assert!(i + 1 + (insn.jt.max(insn.jf) as usize) < p.len()),
                #[cfg(target_arch = "x86_64")]
                JA => assert!(i + 1 + (insn.k as usize) < p.len()),
                _ => {}
            }
        }
        assert_eq!(p.last().map(|i| (i.code, i.k)), Some((RET_K, RET_ALLOW)));
    }

    #[test]
    fn capabilities_relax_the_filter() {
        let plain = program(0).len();
        let admin = program(1 << CAP_SYS_ADMIN).len();
        assert!(admin < plain, "SYS_ADMIN allows mounts and namespaces");
        for p in [program(0), program(u64::MAX)] {
            check_jumps(&p);
        }
    }

    #[test]
    fn vsock_sockets_are_refused_for_everyone() {
        for p in [program(0), program(u64::MAX), boundary()] {
            // socket(AF_VSOCK, …): the number, then arg0, then EAFNOSUPPORT.
            let at = p.iter().position(|i| i.code == JEQ_K && i.k == libc::SYS_socket as u32).expect("a socket rule");
            assert_eq!((p[at + 1].code, p[at + 1].k), (LD_W_ABS, OFF_ARG0));
            assert_eq!((p[at + 2].code, p[at + 2].k, p[at + 2].jf), (JEQ_K, libc::AF_VSOCK as u32, 1));
            assert_eq!((p[at + 3].code, p[at + 3].k), (RET_K, RET_ERRNO | libc::EAFNOSUPPORT as u32));
            // Other sockets fall through with the syscall number reloaded.
            assert_eq!((p[at + 4].code, p[at + 4].k), (LD_W_ABS, OFF_NR));
            assert_eq!(p[at].jf as usize, 4);
            assert_eq!(answer(&p, libc::SYS_socket as u32, libc::AF_VSOCK as u32), RET_ERRNO | libc::EAFNOSUPPORT as u32);
            assert_eq!(answer(&p, libc::SYS_socket as u32, libc::AF_INET as u32), RET_ALLOW);
        }
    }

    #[test]
    fn boundary_keeps_only_the_host_boundary() {
        let p = boundary();
        let eperm = RET_ERRNO | libc::EPERM as u32;
        for nr in [libc::SYS_io_uring_setup, libc::SYS_io_uring_enter, libc::SYS_io_uring_register] {
            assert_eq!(answer(&p, nr as u32, 0), eperm, "io_uring makes sockets the filter cannot see");
        }
        // Nothing of the default profile: mounts, namespaces, keyrings pass.
        for nr in [libc::SYS_mount, libc::SYS_unshare, libc::SYS_keyctl, libc::SYS_clone3] {
            assert_eq!(answer(&p, nr as u32, 0), RET_ALLOW, "{nr} filtered");
        }
        assert!(
            !p.windows(2).any(|w| w[0].code == JEQ_K && w[0].k == libc::SYS_clone3 as u32 && w[1].k == RET_ERRNO | libc::ENOSYS as u32),
            "clone3 left alone",
        );
        check_jumps(&p);
    }

    /// What the kernel would answer for a call on `arch`, for the instructions
    /// this file emits.
    fn answer_arch(p: &[Insn], arch: u32, nr: u32, arg0: u32) -> u32 {
        let (mut pc, mut acc) = (0usize, 0u32);
        loop {
            let i = p[pc];
            pc += 1;
            match i.code {
                LD_W_ABS => {
                    acc = match i.k {
                        OFF_NR => nr,
                        OFF_ARCH => arch,
                        OFF_ARG0 => arg0,
                        other => panic!("offset {other}"),
                    }
                }
                RET_K => return i.k,
                #[cfg(target_arch = "x86_64")]
                JA => pc += i.k as usize,
                JEQ_K => pc += if acc == i.k { i.jt } else { i.jf } as usize,
                #[cfg(target_arch = "x86_64")]
                JGE_K => pc += if acc >= i.k { i.jt } else { i.jf } as usize,
                JSET_K => pc += if acc & i.k != 0 { i.jt } else { i.jf } as usize,
                other => panic!("opcode {other:#x}"),
            }
        }
    }

    fn answer(p: &[Insn], nr: u32, arg0: u32) -> u32 {
        answer_arch(p, AUDIT_ARCH, nr, arg0)
    }

    #[test]
    fn only_docker_s_personalities_pass() {
        let p = program(0);
        let nr = libc::SYS_personality as u32;
        for v in PERSONALITIES {
            assert_eq!(answer(&p, nr, v), RET_ALLOW, "{v:#x}");
        }
        // ADDR_NO_RANDOMIZE, READ_IMPLIES_EXEC and a made-up one.
        for v in [0x0004_0000, 0x0040_0000, 0x1234_5678] {
            assert_eq!(answer(&p, nr, v), RET_ERRNO | libc::EPERM as u32, "{v:#x}");
        }
        // The calls after it are still seen with their number.
        assert_eq!(answer(&p, libc::SYS_write as u32, 0), RET_ALLOW);
        assert_eq!(answer(&p, libc::SYS_mount as u32, 0), RET_ERRNO | libc::EPERM as u32);
        // Capabilities do not matter for it.
        assert_eq!(answer(&program(u64::MAX), nr, 0x0004_0000), RET_ERRNO | libc::EPERM as u32);
    }

    #[test]
    fn the_calls_docker_also_closes_follow_their_capabilities() {
        let eperm = RET_ERRNO | libc::EPERM as u32;
        // (call, capability that opens it, or none)
        let calls = [
            (libc::SYS_sethostname, Some(CAP_SYS_ADMIN)),
            (libc::SYS_setdomainname, Some(CAP_SYS_ADMIN)),
            (libc::SYS_fanotify_init, Some(CAP_SYS_ADMIN)),
            (SYS_QUOTACTL_FD, Some(CAP_SYS_ADMIN)),
            (SYS_OPEN_TREE_ATTR, Some(CAP_SYS_ADMIN)),
            (SYS_LSM_GET_SELF_ATTR, Some(CAP_SYS_ADMIN)),
            (SYS_LSM_SET_SELF_ATTR, Some(CAP_SYS_ADMIN)),
            (SYS_LSM_LIST_MODULES, Some(CAP_SYS_ADMIN)),
            (libc::SYS_kcmp, Some(CAP_SYS_PTRACE)),
            (libc::SYS_pidfd_getfd, Some(CAP_SYS_PTRACE)),
            (SYS_PROCESS_MADVISE, Some(CAP_SYS_PTRACE)),
            (libc::SYS_get_mempolicy, Some(CAP_SYS_NICE)),
            (SYS_SET_MEMPOLICY_HOME_NODE, Some(CAP_SYS_NICE)),
        ];
        for (nr, cap) in calls {
            assert_eq!(answer(&program(0), nr as u32, 0), eperm, "{nr} denied by default");
            match cap {
                Some(c) => assert_eq!(answer(&program(1 << c), nr as u32, 0), RET_ALLOW, "{nr} opens with cap {c}"),
                None => assert_eq!(answer(&program(u64::MAX), nr as u32, 0), eperm, "{nr} has no capability"),
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn port_io_needs_rawio() {
        let eperm = RET_ERRNO | libc::EPERM as u32;
        for nr in [libc::SYS_ioperm, libc::SYS_iopl] {
            assert_eq!(answer(&program(0), nr as u32, 0), eperm);
            assert_eq!(answer(&program(1 << CAP_SYS_RAWIO), nr as u32, 0), RET_ALLOW);
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn i386_compat_matches_every_native_rule_and_x32_stays_refused() {
        let eperm = RET_ERRNO | libc::EPERM as u32;
        let enosys = RET_ERRNO | libc::ENOSYS as u32;
        let eafnosupport = RET_ERRNO | libc::EAFNOSUPPORT as u32;
        let rules = denied();

        // Only kexec_file_load has no i386 syscall table entry; every other
        // rule must carry at least one distinct valid i386 syscall number.
        let mut seen = std::collections::HashSet::new();
        for r in &rules {
            if r.nr == SYS_KEXEC_FILE_LOAD {
                assert!(r.i386.is_empty());
            } else {
                assert!(!r.i386.is_empty(), "native syscall {} lacks an i386 counterpart", r.nr);
                for &nr in r.i386 {
                    assert!(seen.insert(nr), "duplicate i386 syscall {nr}");
                }
            }
        }

        let plain = program(0);
        let privileged = boundary();

        // x32 (`AUDIT_ARCH_X86_64` with `__X32_SYSCALL_BIT`) and foreign
        // architectures (e.g. `AUDIT_ARCH_AARCH64`, `AUDIT_ARCH_ARM`) stay refused.
        for p in [&plain, &privileged] {
            assert_eq!(answer_arch(p, AUDIT_ARCH, X32_SYSCALL_BIT | 1, 0), eperm);
            assert_eq!(answer_arch(p, 0xC000_00B7, 64, 0), eperm);
            assert_eq!(answer_arch(p, 0x4000_0028, 4, 0), eperm);
        }

        // Ordinary 32-bit loader & runtime syscalls pass in both modes:
        // read=3, write=4, open=5, close=6, mmap2=192, stat64=195,
        // fstat64=197, futex=240, set_thread_area=243, exit_group=252.
        for nr in [3u32, 4, 5, 6, 90, 91, 125, 191, 192, 195, 197, 220, 240, 243, 252, 258, 265, 295, 355, 403] {
            assert_eq!(answer_arch(&plain, AUDIT_ARCH_I386, nr, 0), RET_ALLOW, "i386 nr {nr} should pass default filter");
            assert_eq!(answer_arch(&privileged, AUDIT_ARCH_I386, nr, 0), RET_ALLOW, "i386 nr {nr} should pass boundary");
        }

        // Every denied rule behaves identically on i386 (both without and with its capability).
        for r in &rules {
            for &nr in r.i386 {
                assert_eq!(answer_arch(&plain, AUDIT_ARCH_I386, nr, 0), eperm, "i386 nr {nr} must be denied by default");
                match r.cap {
                    Some(c) => assert_eq!(
                        answer_arch(&program(1 << c), AUDIT_ARCH_I386, nr, 0),
                        RET_ALLOW,
                        "i386 nr {nr} must open with cap {c}",
                    ),
                    None => assert_eq!(
                        answer_arch(&program(u64::MAX), AUDIT_ARCH_I386, nr, 0),
                        eperm,
                        "i386 nr {nr} has no capability",
                    ),
                }
            }
        }

        // Host boundary rules on i386: io_uring denied, socket(AF_VSOCK) -> EAFNOSUPPORT,
        // socket(AF_INET) allowed, mounts/unshare allowed under boundary().
        for nr in [i386::IO_URING_SETUP, i386::IO_URING_ENTER, i386::IO_URING_REGISTER] {
            assert_eq!(answer_arch(&privileged, AUDIT_ARCH_I386, nr, 0), eperm);
        }
        const SYS_CONNECT: u32 = 3;
        for p in [&plain, &program(u64::MAX), &privileged] {
            check_jumps(p);
            assert_eq!(answer_arch(p, AUDIT_ARCH_I386, i386::SOCKET, libc::AF_VSOCK as u32), eafnosupport);
            assert_eq!(answer_arch(p, AUDIT_ARCH_I386, i386::SOCKET, libc::AF_INET as u32), RET_ALLOW);
            assert_eq!(answer_arch(p, AUDIT_ARCH_I386, i386::SOCKETCALL, i386::SYS_SOCKET), enosys);
            assert_eq!(answer_arch(p, AUDIT_ARCH_I386, i386::SOCKETCALL, i386::SYS_SOCKETPAIR), enosys);
            assert_eq!(answer_arch(p, AUDIT_ARCH_I386, i386::SOCKETCALL, SYS_CONNECT), RET_ALLOW);
            for subcall in [2u32, 4, 5, 6, 7, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20] {
                assert_eq!(answer_arch(p, AUDIT_ARCH_I386, i386::SOCKETCALL, subcall), RET_ALLOW);
            }
        }
        for nr in [i386::MOUNT, i386::UMOUNT, i386::UMOUNT2, i386::UNSHARE, i386::KEYCTL, i386::CLONE3] {
            assert_eq!(answer_arch(&privileged, AUDIT_ARCH_I386, nr, 0), RET_ALLOW);
        }

        // Conditional rules on i386: personality, clone3 -> ENOSYS, clone(NS_FLAGS) -> EPERM.
        for v in PERSONALITIES {
            assert_eq!(answer_arch(&plain, AUDIT_ARCH_I386, i386::PERSONALITY, v), RET_ALLOW);
        }
        for v in [0x0004_0000, 0x0040_0000, 0x1234_5678] {
            assert_eq!(answer_arch(&plain, AUDIT_ARCH_I386, i386::PERSONALITY, v), eperm);
            assert_eq!(answer_arch(&program(u64::MAX), AUDIT_ARCH_I386, i386::PERSONALITY, v), eperm);
        }
        assert_eq!(answer_arch(&plain, AUDIT_ARCH_I386, i386::CLONE3, 0), enosys);
        assert_eq!(answer_arch(&plain, AUDIT_ARCH_I386, i386::CLONE, libc::SIGCHLD as u32), RET_ALLOW);
        assert_eq!(answer_arch(&plain, AUDIT_ARCH_I386, i386::CLONE, libc::CLONE_NEWUSER as u32), eperm);
        assert_eq!(answer_arch(&program(1 << CAP_SYS_ADMIN), AUDIT_ARCH_I386, i386::CLONE3, 0), RET_ALLOW);
        assert_eq!(answer_arch(&program(1 << CAP_SYS_ADMIN), AUDIT_ARCH_I386, i386::CLONE, libc::CLONE_NEWUSER as u32), RET_ALLOW);
    }

    /// Builds a tiny standalone static 32-bit `ELF32` (`EM_386`) executable
    /// that exercises `mmap2`, `io_uring_setup` (`-EPERM`), `socket(AF_VSOCK)`
    /// (`-EAFNOSUPPORT`), optionally `mount`/`umount`/`reboot`/`unshare`
    /// (`-EPERM`), `write`, and `exit_group(0)` (#1015).
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn build_i386_probe_elf(expect_default_denies: bool) -> Vec<u8> {
        const BASE: u32 = 0x0804_8000;
        const HDR_LEN: u32 = 52 + 32;
        let fail_with = |code: &mut Vec<u8>, err: u8| {
            code.extend_from_slice(&[0xbb, err, 0, 0, 0]); // mov ebx, err
            code.extend_from_slice(&[0xb8, 252, 0, 0, 0]); // mov eax, 252 (exit_group)
            code.extend_from_slice(&[0xcd, 0x80]); // int 0x80
        };
        let mut code = Vec::new();
        // 1. mmap2(0, 4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0)
        code.extend_from_slice(&[
            0xb8, 192, 0, 0, 0, // mov eax, 192 (__NR_mmap2)
            0x31, 0xdb, // xor ebx, ebx
            0xb9, 0x00, 0x10, 0, 0, // mov ecx, 4096
            0xba, 3, 0, 0, 0, // mov edx, 3
            0xbe, 0x22, 0, 0, 0, // mov esi, 0x22
            0xbf, 0xff, 0xff, 0xff, 0xff, // mov edi, -1
            0x31, 0xed, // xor ebp, ebp
            0xcd, 0x80, // int 0x80
            0x3d, 0x00, 0xf0, 0xff, 0xff, // cmp eax, 0xfffff000
            0x72, 12, // jb +12
        ]);
        fail_with(&mut code, 1);
        code.extend_from_slice(&[
            0xc7, 0x00, 0x78, 0x56, 0x34, 0x12, // mov dword ptr [eax], 0x12345678
            0x89, 0xc6, // mov esi, eax
        ]);

        // 2. io_uring_setup(1, page) -> -EPERM (-1)
        code.extend_from_slice(&[
            0xb8, 0xa9, 0x01, 0, 0, // mov eax, 425
            0xbb, 1, 0, 0, 0, // mov ebx, 1
            0x89, 0xf1, // mov ecx, esi
            0xcd, 0x80, // int 0x80
            0x83, 0xf8, 0xff, // cmp eax, -1
            0x74, 12, // je +12
        ]);
        fail_with(&mut code, 2);

        // 3. socket(AF_VSOCK=40, SOCK_STREAM=1, 0) -> -EAFNOSUPPORT (-97 = 0xffffff9f)
        code.extend_from_slice(&[
            0xb8, 0x67, 0x01, 0, 0, // mov eax, 359
            0xbb, 40, 0, 0, 0, // mov ebx, 40
            0xb9, 1, 0, 0, 0, // mov ecx, 1
            0x31, 0xd2, // xor edx, edx
            0xcd, 0x80, // int 0x80
            0x3d, 0x9f, 0xff, 0xff, 0xff, // cmp eax, -97
            0x74, 12, // je +12
        ]);
        fail_with(&mut code, 3);

        // 3b. socketcall(SYS_SOCKET=1, &[AF_VSOCK=40, SOCK_STREAM=1, 0]) -> -ENOSYS (-38 = 0xffffffda)
        code.extend_from_slice(&[
            0xc7, 0x06, 40, 0, 0, 0, // mov dword ptr [esi], 40 (AF_VSOCK)
            0xc7, 0x46, 0x04, 1, 0, 0, 0, // mov dword ptr [esi+4], 1 (SOCK_STREAM)
            0xc7, 0x46, 0x08, 0, 0, 0, 0, // mov dword ptr [esi+8], 0
            0xb8, 102, 0, 0, 0, // mov eax, 102 (__NR_socketcall)
            0xbb, 1, 0, 0, 0, // mov ebx, 1 (SYS_SOCKET)
            0x89, 0xf1, // mov ecx, esi
            0xcd, 0x80, // int 0x80
            0x83, 0xf8, 0xda, // cmp eax, -38 (-ENOSYS)
            0x74, 12, // je +12
        ]);
        fail_with(&mut code, 4);

        // 3c. socketcall(SYS_SOCKETPAIR=8, &[AF_VSOCK=40, SOCK_STREAM=1, 0, sv]) -> -ENOSYS (-38 = 0xffffffda)
        code.extend_from_slice(&[
            0x8d, 0x46, 0x20, // lea eax, [esi+0x20]
            0x89, 0x46, 0x0c, // mov dword ptr [esi+12], eax
            0xb8, 102, 0, 0, 0, // mov eax, 102 (__NR_socketcall)
            0xbb, 8, 0, 0, 0, // mov ebx, 8 (SYS_SOCKETPAIR)
            0x89, 0xf1, // mov ecx, esi
            0xcd, 0x80, // int 0x80
            0x83, 0xf8, 0xda, // cmp eax, -38 (-ENOSYS)
            0x74, 12, // je +12
        ]);
        fail_with(&mut code, 5);

        // 3d. direct socket(AF_INET=2, SOCK_STREAM=1, 0) >= 0, then
        // socketcall(SYS_CONNECT=3, &[fd, 0, 0]) -> -EINVAL (-22, reaching kernel),
        // then close(fd).
        code.extend_from_slice(&[
            0xb8, 0x67, 0x01, 0, 0, // mov eax, 359 (__NR_socket)
            0xbb, 2, 0, 0, 0, // mov ebx, 2 (AF_INET)
            0xb9, 1, 0, 0, 0, // mov ecx, 1 (SOCK_STREAM)
            0x31, 0xd2, // xor edx, edx
            0xcd, 0x80, // int 0x80
            0x85, 0xc0, // test eax, eax
            0x7d, 12, // jge +12
        ]);
        fail_with(&mut code, 6);
        code.extend_from_slice(&[
            0x89, 0xc7, // mov edi, eax (fd)
            0x89, 0x7e, 0x10, // mov dword ptr [esi+0x10], edi
            0xc7, 0x46, 0x14, 0, 0, 0, 0, // mov dword ptr [esi+0x14], 0
            0xc7, 0x46, 0x18, 0, 0, 0, 0, // mov dword ptr [esi+0x18], 0
            0xb8, 102, 0, 0, 0, // mov eax, 102 (__NR_socketcall)
            0xbb, 3, 0, 0, 0, // mov ebx, 3 (SYS_CONNECT)
            0x8d, 0x4e, 0x10, // lea ecx, [esi+0x10]
            0xcd, 0x80, // int 0x80
            0x83, 0xf8, 0xea, // cmp eax, -22 (-EINVAL)
            0x74, 12, // je +12
        ]);
        fail_with(&mut code, 7);
        code.extend_from_slice(&[
            0x89, 0xfb, // mov ebx, edi
            0xb8, 6, 0, 0, 0, // mov eax, 6 (__NR_close)
            0xcd, 0x80, // int 0x80
        ]);

        if expect_default_denies {
            for (idx, (nr, arg0)) in [
                (i386::MOUNT, 0u32),
                (i386::UMOUNT, 0),
                (i386::UMOUNT2, 0),
                (i386::REBOOT, 0),
                (i386::SWAPON, 0),
                (i386::STIME, 0),
                (i386::CLOCK_SETTIME, 0),
                (i386::CLOCK_SETTIME64, 0),
                (i386::UNSHARE, libc::CLONE_NEWUSER as u32),
                (i386::KEYCTL, 0),
                (i386::BPF, 0),
            ]
            .into_iter()
            .enumerate()
            {
                code.push(0xb8);
                code.extend_from_slice(&nr.to_le_bytes()); // mov eax, nr
                code.push(0xbb);
                code.extend_from_slice(&arg0.to_le_bytes()); // mov ebx, arg0
                code.extend_from_slice(&[
                    0x31, 0xc9, // xor ecx, ecx
                    0x31, 0xd2, // xor edx, edx
                    0xcd, 0x80, // int 0x80
                    0x83, 0xf8, 0xff, // cmp eax, -1 (-EPERM)
                    0x74, 12, // je +12
                ]);
                fail_with(&mut code, 10 + idx as u8);
            }
        }

        // 4. write(1, "i386-ok\n", 8) == 8, then exit_group(0)
        code.extend_from_slice(&[
            0xc7, 0x06, b'i', b'3', b'8', b'6', // mov dword ptr [esi], "i386"
            0xc7, 0x46, 0x04, b'-', b'o', b'k', b'\n', // mov dword ptr [esi+4], "-ok\n"
            0xb8, 4, 0, 0, 0, // mov eax, 4 (__NR_write)
            0xbb, 1, 0, 0, 0, // mov ebx, 1
            0x89, 0xf1, // mov ecx, esi
            0xba, 8, 0, 0, 0, // mov edx, 8
            0xcd, 0x80, // int 0x80
            0x83, 0xf8, 8, // cmp eax, 8
            0x74, 12, // je +12
        ]);
        fail_with(&mut code, 99);
        code.extend_from_slice(&[
            0x31, 0xdb, // xor ebx, ebx
            0xb8, 252, 0, 0, 0, // mov eax, 252 (__NR_exit_group)
            0xcd, 0x80, // int 0x80
        ]);

        let total = HDR_LEN + code.len() as u32;
        let mut elf = Vec::with_capacity(total as usize);
        elf.extend_from_slice(b"\x7fELF\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00");
        elf.extend_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        elf.extend_from_slice(&3u16.to_le_bytes()); // EM_386
        elf.extend_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
        elf.extend_from_slice(&(BASE + HDR_LEN).to_le_bytes()); // e_entry
        elf.extend_from_slice(&52u32.to_le_bytes()); // e_phoff
        elf.extend_from_slice(&0u32.to_le_bytes()); // e_shoff
        elf.extend_from_slice(&0u32.to_le_bytes()); // e_flags
        elf.extend_from_slice(&52u16.to_le_bytes()); // e_ehsize
        elf.extend_from_slice(&32u16.to_le_bytes()); // e_phentsize
        elf.extend_from_slice(&1u16.to_le_bytes()); // e_phnum
        elf.extend_from_slice(&0u16.to_le_bytes()); // e_shentsize
        elf.extend_from_slice(&0u16.to_le_bytes()); // e_shnum
        elf.extend_from_slice(&0u16.to_le_bytes()); // e_shstrndx
        // PT_LOAD
        elf.extend_from_slice(&1u32.to_le_bytes()); // p_type = PT_LOAD
        elf.extend_from_slice(&0u32.to_le_bytes()); // p_offset
        elf.extend_from_slice(&BASE.to_le_bytes()); // p_vaddr
        elf.extend_from_slice(&BASE.to_le_bytes()); // p_paddr
        elf.extend_from_slice(&total.to_le_bytes()); // p_filesz
        elf.extend_from_slice(&total.to_le_bytes()); // p_memsz
        elf.extend_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
        elf.extend_from_slice(&0x1000u32.to_le_bytes()); // p_align
        elf.extend_from_slice(&code);
        elf
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn kernel_seccomp_executes_i386_elf_and_blocks_int80_escapes() {
        use std::os::unix::fs::PermissionsExt;

        let ia32_enabled = std::fs::read_to_string("/proc/sys/abi/ia32_disabled")
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .is_none_or(|v| v == 0);
        if !ia32_enabled {
            return;
        }

        let dir = std::env::temp_dir().join(format!("kiri-seccomp-i386-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        for (name, caps, check_default) in [("default", Some(0u64), true), ("boundary", None, false)] {
            let bin = dir.join(name);
            std::fs::write(&bin, build_i386_probe_elf(check_default)).unwrap();
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
            let c_bin = std::ffi::CString::new(bin.as_os_str().as_encoded_bytes()).unwrap();

            let mut pipe_fds = [0; 2];
            assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);

            // SAFETY: forks a short-lived child that sets NO_NEW_PRIVS, installs
            // the seccomp filter, and execs the standalone ELF32 binary.
            let pid = unsafe { libc::fork() };
            assert!(pid >= 0, "fork failed");
            if pid == 0 {
                unsafe {
                    libc::close(pipe_fds[0]);
                    if libc::dup2(pipe_fds[1], 1) < 0 {
                        libc::_exit(120);
                    }
                    libc::close(pipe_fds[1]);
                    if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                        libc::_exit(121);
                    }
                    if install(caps).is_err() {
                        libc::_exit(122);
                    }
                    let argv = [c_bin.as_ptr(), std::ptr::null()];
                    let envp = [std::ptr::null()];
                    libc::execve(c_bin.as_ptr(), argv.as_ptr(), envp.as_ptr());
                    let err = *libc::__errno_location();
                    // ENOEXEC (8) if the host kernel was compiled without CONFIG_IA32_EMULATION.
                    libc::_exit(if err == libc::ENOEXEC { 0 } else { 123 });
                }
            }
            unsafe { libc::close(pipe_fds[1]) };
            let mut out = Vec::new();
            let mut f = unsafe { <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(pipe_fds[0]) };
            std::io::Read::read_to_end(&mut f, &mut out).unwrap();
            let mut status = 0;
            assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
            assert!(libc::WIFEXITED(status), "{name}: child died with signal {} (status {status:#x})", libc::WTERMSIG(status));
            assert_eq!(libc::WEXITSTATUS(status), 0, "{name}: probe failed with exit {}", libc::WEXITSTATUS(status));
            if !out.is_empty() {
                assert_eq!(out, b"i386-ok\n", "{name}: unexpected stdout");
            }
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_compiled_program_is_read_back_as_sent() {
        // LD arch; JEQ native; RET EPERM ...: any whole number of eight-byte instructions.
        let mut bytes = Vec::new();
        for i in boundary() {
            bytes.extend_from_slice(&i.code.to_le_bytes());
            bytes.push(i.jt);
            bytes.push(i.jf);
            bytes.extend_from_slice(&i.k.to_le_bytes());
        }
        let read = decode(&bytes).unwrap();
        assert_eq!(read.len(), boundary().len());
        assert!(read.iter().zip(boundary()).all(|(a, b)| (a.code, a.jt, a.jf, a.k) == (b.code, b.jt, b.jf, b.k)));
        assert!(check(&bytes).is_ok());
    }

    #[test]
    fn a_program_the_kernel_would_refuse_is_refused_here() {
        assert!(decode(&[]).is_err(), "empty");
        assert!(decode(&[0; 12]).is_err(), "not whole instructions");
        assert!(decode(&vec![0; 8 * (MAX_INSNS + 1)]).is_err(), "too long");
        assert!(decode(&vec![0; 8 * MAX_INSNS]).is_ok());
    }
}
