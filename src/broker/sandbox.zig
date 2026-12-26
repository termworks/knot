const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const linux = std.os.linux;
const compat = @import("../core/compat.zig");
const config_mod = @import("../core/lua/config.zig");
const privilege = @import("../fleet/privilege.zig");

extern "c" fn setenv(name: [*:0]const u8, value: [*:0]const u8, overwrite: c_int) c_int;
extern "c" fn unsetenv(name: [*:0]const u8) c_int;
extern "c" fn clearenv() c_int;
extern "c" fn execvp(file: [*:0]const u8, argv: [*:null]const ?[*:0]const u8) c_int;

fn stripKnotSecretEnv() void {
    _ = unsetenv("KNOT_CLOAK");
    _ = unsetenv("KNOT_KEY_PASS");
    _ = unsetenv("KNOT_KEY_NEW_PASS");
    _ = unsetenv("KNOT_INVITE_URI");
    _ = unsetenv("KNOT_SHARE_URI");
}

fn closeFdsFrom(start_fd: i32) void {
    compat.closeFdsFrom(start_fd);
}

fn applyChildIsolation(allocator: std.mem.Allocator) void {
    _ = linux.setsid();
    // PR_SET_PDEATHSIG (1) = SIGKILL (9) so children cannot outlive the daemon.
    _ = linux.prctl(1, @backingInt(posix.SIG.KILL), 0, 0, 0);
    const zero_lim = linux.rlimit{ .cur = 0, .max = 0 };
    _ = linux.setrlimit(linux.rlimit_resource.CORE, &zero_lim);
    const fsize_lim = linux.rlimit{ .cur = 64 * 1024 * 1024, .max = 64 * 1024 * 1024 };
    _ = linux.setrlimit(linux.rlimit_resource.FSIZE, &fsize_lim);
    const nofile_lim = linux.rlimit{ .cur = 256, .max = 256 };
    _ = linux.setrlimit(linux.rlimit_resource.NOFILE, &nofile_lim);
    // Drop UID 0 (and bounding caps) BEFORE sanitizeChildEnv clears KNOT_RUN_AS_UID/KNOT_RUN_AS_GID.
    privilege.dropRootInChildOrExit();
    sanitizeChildEnv(allocator);
    compat.dropAllCaps();
    _ = linux.prctl(@backingInt(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0);
}

const SockFilter = extern struct {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
};

const SockFprog = extern struct {
    len: u16,
    filter: [*]const SockFilter,
};

fn applySeccompInChild(landlock_abi: u32) void {
    const expected_arch: u32 = switch (builtin.cpu.arch) {
        .x86_64 => 0xC000003E,
        .aarch64 => 0xC00000B7,
        else => linux.exit_group(126),
    };
    const BPF_LD_W_ABS: u16 = 0x20;
    const BPF_JMP_JEQ_K: u16 = 0x15;
    const BPF_JMP_JGE_K: u16 = 0x35;
    const BPF_JMP_JSET_K: u16 = 0x45;
    const BPF_RET_K: u16 = 0x06;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff0000;
    const SECCOMP_RET_ERRNO_EPERM: u32 = 0x00050000 | 1;
    const SECCOMP_RET_ERRNO_ENOSYS: u32 = 0x00050000 | 38;
    const x32_cutoff: u32 = if (builtin.cpu.arch == .x86_64) 0x40000000 else 0xFFFFFFFF;
    // CLONE_NEWNS|NEWCGROUP|NEWUTS|NEWIPC|NEWUSER|NEWPID|NEWNET|NEWTIME.
    const CLONE_NEW_MASK: u32 = 0x7E020080;
    const TIOCSTI: u32 = 0x5412;
    const TIOCLINUX: u32 = 0x541C;
    const PR_SET_PDEATHSIG: u32 = 1;

    const base_denied = [_]u32{
        @backingInt(linux.SYS.ptrace),
        @backingInt(linux.SYS.process_vm_readv),
        @backingInt(linux.SYS.process_vm_writev),
        @backingInt(linux.SYS.io_uring_setup),
        @backingInt(linux.SYS.userfaultfd),
        @backingInt(linux.SYS.bpf),
        @backingInt(linux.SYS.unshare),
        @backingInt(linux.SYS.setns),
        @backingInt(linux.SYS.mount),
        @backingInt(linux.SYS.umount2),
        @backingInt(linux.SYS.pivot_root),
        @backingInt(linux.SYS.fsopen),
        @backingInt(linux.SYS.fsconfig),
        @backingInt(linux.SYS.fsmount),
        @backingInt(linux.SYS.move_mount),
        @backingInt(linux.SYS.open_tree),
        @backingInt(linux.SYS.fspick),
        @backingInt(linux.SYS.mount_setattr),
        @backingInt(linux.SYS.keyctl),
        @backingInt(linux.SYS.add_key),
        @backingInt(linux.SYS.request_key),
        @backingInt(linux.SYS.perf_event_open),
        @backingInt(linux.SYS.kcmp),
        @backingInt(linux.SYS.personality),
        @backingInt(linux.SYS.setsid),
        @backingInt(linux.SYS.setpgid),
        @backingInt(linux.SYS.memfd_create),
        @backingInt(linux.SYS.execveat),
        @backingInt(linux.SYS.open_by_handle_at),
        @backingInt(linux.SYS.name_to_handle_at),
        @backingInt(linux.SYS.chroot),
        @backingInt(linux.SYS.mknodat),
        @backingInt(linux.SYS.init_module),
        @backingInt(linux.SYS.finit_module),
        @backingInt(linux.SYS.kexec_load),
        @backingInt(linux.SYS.reboot),
        @backingInt(linux.SYS.swapon),
        @backingInt(linux.SYS.swapoff),
        @backingInt(linux.SYS.syslog),
    };
    const sig_denied = [_]u32{
        @backingInt(linux.SYS.kill),
        @backingInt(linux.SYS.tkill),
        @backingInt(linux.SYS.tgkill),
        @backingInt(linux.SYS.pidfd_open),
        @backingInt(linux.SYS.pidfd_send_signal),
        @backingInt(linux.SYS.rt_sigqueueinfo),
        @backingInt(linux.SYS.rt_tgsigqueueinfo),
    };

    var denied_buf: [base_denied.len + sig_denied.len + 1]u32 = undefined;
    var d_len: usize = 0;
    for (base_denied) |nr| {
        denied_buf[d_len] = nr;
        d_len += 1;
    }
    if (@hasField(linux.SYS, "mknod")) {
        denied_buf[d_len] = @backingInt(linux.SYS.mknod);
        d_len += 1;
    }
    if (landlock_abi < 6) {
        for (sig_denied) |nr| {
            denied_buf[d_len] = nr;
            d_len += 1;
        }
    }

    const head_len: usize = 10;
    const lbl_default_allow: usize = head_len + d_len;
    const lbl_chk_af: usize = lbl_default_allow + 1;
    const lbl_chk_clone: usize = lbl_chk_af + 2;
    const lbl_chk_ioctl: usize = lbl_chk_clone + 2;
    const lbl_chk_prctl: usize = lbl_chk_ioctl + 4;
    const lbl_enosys: usize = lbl_chk_prctl + 2;
    const lbl_eperm: usize = lbl_enosys + 1;
    const lbl_allow: usize = lbl_eperm + 1;
    const total_len: usize = lbl_allow + 1;

    var filter: [head_len + base_denied.len + sig_denied.len + 1 + 14]SockFilter = undefined;
    const jmp = struct {
        fn delta(from: usize, to: usize) u8 {
            return @intCast(to - (from + 1));
        }
    }.delta;

    filter[0] = .{ .code = BPF_LD_W_ABS, .jt = 0, .jf = 0, .k = 4 };
    filter[1] = .{ .code = BPF_JMP_JEQ_K, .jt = 0, .jf = jmp(1, lbl_eperm), .k = expected_arch };
    filter[2] = .{ .code = BPF_LD_W_ABS, .jt = 0, .jf = 0, .k = 0 };
    filter[3] = .{ .code = BPF_JMP_JGE_K, .jt = jmp(3, lbl_eperm), .jf = 0, .k = x32_cutoff };
    filter[4] = .{ .code = BPF_JMP_JEQ_K, .jt = jmp(4, lbl_enosys), .jf = 0, .k = @backingInt(linux.SYS.clone3) };
    filter[5] = .{ .code = BPF_JMP_JEQ_K, .jt = jmp(5, lbl_chk_af), .jf = 0, .k = @backingInt(linux.SYS.socket) };
    filter[6] = .{ .code = BPF_JMP_JEQ_K, .jt = jmp(6, lbl_chk_af), .jf = 0, .k = @backingInt(linux.SYS.socketpair) };
    filter[7] = .{ .code = BPF_JMP_JEQ_K, .jt = jmp(7, lbl_chk_clone), .jf = 0, .k = @backingInt(linux.SYS.clone) };
    filter[8] = .{ .code = BPF_JMP_JEQ_K, .jt = jmp(8, lbl_chk_ioctl), .jf = 0, .k = @backingInt(linux.SYS.ioctl) };
    filter[9] = .{ .code = BPF_JMP_JEQ_K, .jt = jmp(9, lbl_chk_prctl), .jf = 0, .k = @backingInt(linux.SYS.prctl) };

    for (denied_buf[0..d_len], 0..) |nr, i| {
        const idx = head_len + i;
        filter[idx] = .{ .code = BPF_JMP_JEQ_K, .jt = jmp(idx, lbl_eperm), .jf = 0, .k = nr };
    }
    filter[lbl_default_allow] = .{ .code = BPF_RET_K, .jt = 0, .jf = 0, .k = SECCOMP_RET_ALLOW };

    // socket / socketpair: allow AF_UNIX only.
    filter[lbl_chk_af] = .{ .code = BPF_LD_W_ABS, .jt = 0, .jf = 0, .k = 16 };
    filter[lbl_chk_af + 1] = .{ .code = BPF_JMP_JEQ_K, .jt = jmp(lbl_chk_af + 1, lbl_allow), .jf = jmp(lbl_chk_af + 1, lbl_eperm), .k = posix.AF.UNIX };

    // clone: deny any CLONE_NEW* namespace creation flags.
    filter[lbl_chk_clone] = .{ .code = BPF_LD_W_ABS, .jt = 0, .jf = 0, .k = 16 };
    filter[lbl_chk_clone + 1] = .{ .code = BPF_JMP_JSET_K, .jt = jmp(lbl_chk_clone + 1, lbl_eperm), .jf = jmp(lbl_chk_clone + 1, lbl_allow), .k = CLONE_NEW_MASK };

    // ioctl: deny TIOCSTI / TIOCLINUX terminal injection.
    filter[lbl_chk_ioctl] = .{ .code = BPF_LD_W_ABS, .jt = 0, .jf = 0, .k = 24 };
    filter[lbl_chk_ioctl + 1] = .{ .code = BPF_JMP_JEQ_K, .jt = jmp(lbl_chk_ioctl + 1, lbl_eperm), .jf = 0, .k = TIOCSTI };
    filter[lbl_chk_ioctl + 2] = .{ .code = BPF_JMP_JEQ_K, .jt = jmp(lbl_chk_ioctl + 2, lbl_eperm), .jf = 0, .k = TIOCLINUX };
    filter[lbl_chk_ioctl + 3] = .{ .code = BPF_RET_K, .jt = 0, .jf = 0, .k = SECCOMP_RET_ALLOW };

    // prctl: deny clearing PR_SET_PDEATHSIG.
    filter[lbl_chk_prctl] = .{ .code = BPF_LD_W_ABS, .jt = 0, .jf = 0, .k = 16 };
    filter[lbl_chk_prctl + 1] = .{ .code = BPF_JMP_JEQ_K, .jt = jmp(lbl_chk_prctl + 1, lbl_eperm), .jf = jmp(lbl_chk_prctl + 1, lbl_allow), .k = PR_SET_PDEATHSIG };

    filter[lbl_enosys] = .{ .code = BPF_RET_K, .jt = 0, .jf = 0, .k = SECCOMP_RET_ERRNO_ENOSYS };
    filter[lbl_eperm] = .{ .code = BPF_RET_K, .jt = 0, .jf = 0, .k = SECCOMP_RET_ERRNO_EPERM };
    filter[lbl_allow] = .{ .code = BPF_RET_K, .jt = 0, .jf = 0, .k = SECCOMP_RET_ALLOW };

    const prog = SockFprog{ .len = @intCast(total_len), .filter = &filter };
    // PR_SET_SECCOMP (22), SECCOMP_MODE_FILTER (2) — fail closed on error.
    if (linux.errno(linux.prctl(22, 2, @intFromPtr(&prog), 0, 0)) != .SUCCESS) {
        linux.exit_group(126);
    }
}

fn sanitizeChildEnv(allocator: std.mem.Allocator) void {
    const allow = [_][:0]const u8{
        "PATH",          "HOME",           "USER",           "LOGNAME",
        "TERM",          "LANG",           "LC_ALL",         "XDG_CONFIG_HOME",
        "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR",
        "TMPDIR",
    };
    var saved: [allow.len]?[:0]u8 = @splat(null);
    for (allow, 0..) |k, i| {
        if (compat.getenv(k)) |v| {
            saved[i] = allocator.dupeSentinel(u8, v, 0) catch null;
        }
    }
    _ = clearenv();
    for (allow, 0..) |k, i| {
        if (saved[i]) |vz| {
            _ = setenv(k.ptr, vz.ptr, 1);
        }
    }
}

pub const EnvPair = struct {
    key: []const u8,
    val: []const u8,
};

pub const ChildProcess = struct {
    pid: posix.pid_t,
    has_own_pgid: bool = false,
    stdin_fd: posix.fd_t = -1,
    stdout_fd: posix.fd_t = -1,
    stderr_fd: posix.fd_t = -1,
    pipe_fd: posix.fd_t = -1,

    pub fn closeAll(self: *ChildProcess) void {
        if (self.stdin_fd >= 0) {
            compat.closeFd(self.stdin_fd);
            self.stdin_fd = -1;
        }
        if (self.stdout_fd >= 0) {
            compat.closeFd(self.stdout_fd);
            self.stdout_fd = -1;
        }
        if (self.stderr_fd >= 0) {
            compat.closeFd(self.stderr_fd);
            self.stderr_fd = -1;
        }
        if (self.pipe_fd >= 0) {
            compat.closeFd(self.pipe_fd);
            self.pipe_fd = -1;
        }
    }

    pub fn terminateAndClose(self: *ChildProcess) void {
        if (self.pid > 0) {
            compat.killAndReap(self.pid);
            self.pid = -1;
        }
        self.closeAll();
    }

    pub fn pollExit(self: *ChildProcess) ?u8 {
        if (self.pid <= 0) return 0;
        if (self.has_own_pgid) {
            const WEXITED: usize = 4;
            const WNOHANG: usize = 1;
            const WNOWAIT: usize = 0x01000000;
            var si: linux.siginfo_t = std.mem.zeroes(linux.siginfo_t);
            const rc = linux.syscall5(.waitid, 1, @intCast(self.pid), @intFromPtr(&si), WEXITED | WNOHANG | WNOWAIT, 0);
            if (linux.errno(rc) != .SUCCESS or @backingInt(si.signo) == 0) return null;
            const st: u32 = @bitCast(si.fields.common.second.sigchld.status);
            return if (si.code == 1) @intCast(st & 0xff) else @intCast(128 + (st & 0x7f));
        }
        var status: i32 = 0;
        const rc = linux.waitpid(self.pid, &status, linux.W.NOHANG);
        if (linux.errno(rc) != .SUCCESS or rc == 0) return null;
        self.pid = -1;
        return decodeWaitStatus(@bitCast(status));
    }

    pub fn waitExit(self: *ChildProcess) u8 {
        if (self.pid <= 0) return 0;
        if (self.has_own_pgid) {
            const WEXITED: usize = 4;
            const WNOWAIT: usize = 0x01000000;
            var si: linux.siginfo_t = std.mem.zeroes(linux.siginfo_t);
            while (true) {
                const prc = linux.syscall5(.waitid, 1, @intCast(self.pid), @intFromPtr(&si), WEXITED | WNOWAIT, 0);
                if (linux.errno(prc) == .INTR) continue;
                break;
            }
            _ = linux.kill(-self.pid, posix.SIG.KILL);
        }
        var status: i32 = 0;
        while (true) {
            const rc = linux.waitpid(self.pid, &status, 0);
            if (linux.errno(rc) == .INTR) continue;
            if (linux.errno(rc) != .SUCCESS) return 1;
            self.pid = -1;
            return decodeWaitStatus(@bitCast(status));
        }
    }
};

pub fn decodeWaitStatus(status: u32) u8 {
    if ((status & 0x7f) == 0) {
        return @intCast((status >> 8) & 0xff);
    }
    return @intCast(128 + (status & 0x7f));
}

pub fn probeLandlockAbi() ?u32 {
    const rc = linux.syscall3(.landlock_create_ruleset, 0, 0, 1); // LANDLOCK_CREATE_RULESET_VERSION
    if (linux.errno(rc) != .SUCCESS) return null;
    if (rc == 0) return null;
    return @intCast(rc);
}

pub fn landlockAvailable() bool {
    return probeLandlockAbi() != null;
}

const LL_FS_EXECUTE: u64 = 1 << 0;
const LL_FS_WRITE_FILE: u64 = 1 << 1;
const LL_FS_READ_FILE: u64 = 1 << 2;
const LL_FS_READ_DIR: u64 = 1 << 3;
const LL_FS_REMOVE_DIR: u64 = 1 << 4;
const LL_FS_REMOVE_FILE: u64 = 1 << 5;
const LL_FS_MAKE_CHAR: u64 = 1 << 6;
const LL_FS_MAKE_DIR: u64 = 1 << 7;
const LL_FS_MAKE_REG: u64 = 1 << 8;
const LL_FS_MAKE_SOCK: u64 = 1 << 9;
const LL_FS_MAKE_FIFO: u64 = 1 << 10;
const LL_FS_MAKE_BLOCK: u64 = 1 << 11;
const LL_FS_MAKE_SYM: u64 = 1 << 12;
const LL_FS_REFER: u64 = 1 << 13;
const LL_FS_TRUNCATE: u64 = 1 << 14;
const LL_FS_IOCTL_DEV: u64 = 1 << 15;

const LL_FS_V1_ALL: u64 = LL_FS_EXECUTE | LL_FS_WRITE_FILE | LL_FS_READ_FILE | LL_FS_READ_DIR |
    LL_FS_REMOVE_DIR | LL_FS_REMOVE_FILE | LL_FS_MAKE_CHAR | LL_FS_MAKE_DIR |
    LL_FS_MAKE_REG | LL_FS_MAKE_SOCK | LL_FS_MAKE_FIFO | LL_FS_MAKE_BLOCK | LL_FS_MAKE_SYM;

const LL_FS_RO_DIR: u64 = LL_FS_EXECUTE | LL_FS_READ_FILE | LL_FS_READ_DIR;
const LL_FS_RO_FILE: u64 = LL_FS_EXECUTE | LL_FS_READ_FILE;
const LL_FS_RW_DIR: u64 = LL_FS_WRITE_FILE | LL_FS_READ_FILE | LL_FS_READ_DIR |
    LL_FS_REMOVE_DIR | LL_FS_REMOVE_FILE | LL_FS_MAKE_DIR | LL_FS_MAKE_REG | LL_FS_REFER | LL_FS_TRUNCATE;
const LL_FS_RW_FILE: u64 = LL_FS_WRITE_FILE | LL_FS_READ_FILE | LL_FS_TRUNCATE;

const LandlockRulesetAttr = extern struct {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
};

fn addLandlockPathRuleFd(ruleset_fd: i32, pfd: i32, rw: bool, handled_fs: u64) void {
    const st = compat.fstatFd(pfd) orelse return;
    const raw_rights: u64 = if (st.isDir())
        (if (rw) LL_FS_RW_DIR else LL_FS_RO_DIR)
    else
        (if (rw) LL_FS_RW_FILE else LL_FS_RO_FILE);
    const allowed = raw_rights & handled_fs;
    if (allowed == 0) return;

    // struct landlock_path_beneath_attr is packed: u64 allowed_access + i32 parent_fd (12 bytes).
    var attr: [12]u8 = undefined;
    std.mem.writeInt(u64, attr[0..8], allowed, .little);
    std.mem.writeInt(i32, attr[8..12], pfd, .little);
    _ = linux.syscall4(.landlock_add_rule, @intCast(ruleset_fd), 1, @intFromPtr(&attr), 0);
}

fn addLandlockPathRule(ruleset_fd: i32, path: []const u8, rw: bool, handled_fs: u64) void {
    var zbuf: [std.fs.max_path_bytes]u8 = undefined;
    if (path.len == 0 or path.len >= zbuf.len) return;
    @memcpy(zbuf[0..path.len], path);
    zbuf[path.len] = 0;
    const pfd_rc = linux.open(zbuf[0..path.len :0], .{ .PATH = true, .CLOEXEC = true }, 0);
    if (linux.errno(pfd_rc) != .SUCCESS) return;
    const pfd: i32 = @intCast(pfd_rc);
    defer compat.closeFd(pfd);
    addLandlockPathRuleFd(ruleset_fd, pfd, rw, handled_fs);
}

fn addLandlockUserPathRuleNoFollow(allocator: std.mem.Allocator, ruleset_fd: i32, path: []const u8, rw: bool, handled_fs: u64) void {
    var pinned = compat.pinParentDirNoFollow(allocator, path) catch |err| {
        if (err == error.SymlinkBlocked) linux.exit_group(126);
        return;
    };
    defer pinned.deinit(allocator);
    const pfd = compat.openAtNoFollow(pinned.dirfd, pinned.base, .{ .PATH = true }, 0) catch |err| {
        if (err == error.SymlinkBlocked) linux.exit_group(126);
        return;
    };
    defer compat.closeFd(pfd);
    addLandlockPathRuleFd(ruleset_fd, pfd, rw, handled_fs);
}

/// Apply strict Linux Landlock LSM rules (FS + file-node + TCP net + signal/abstract-unix scope), fail-closed.
pub fn applyLandlockInChild(allocator: std.mem.Allocator, spec: *const config_mod.SandboxSpec) void {
    if (!spec.landlock) {
        if (linux.errno(linux.prctl(@backingInt(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0)) != .SUCCESS) {
            linux.exit_group(126);
        }
        applySeccompInChild(0);
        return;
    }
    const abi = probeLandlockAbi() orelse linux.exit_group(126);

    if (linux.errno(linux.prctl(@backingInt(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0)) != .SUCCESS) {
        linux.exit_group(126);
    }

    var handled_fs: u64 = LL_FS_V1_ALL;
    if (abi >= 2) handled_fs |= LL_FS_REFER;
    if (abi >= 3) handled_fs |= LL_FS_TRUNCATE;
    if (abi >= 5) handled_fs |= LL_FS_IOCTL_DEV;

    const handled_net: u64 = if (abi >= 4) 0x3 else 0; // BIND_TCP | CONNECT_TCP
    const scoped: u64 = if (abi >= 6) 0x3 else 0; // ABSTRACT_UNIX_SOCKET | SIGNAL
    const attr_size: usize = if (abi >= 6) 24 else if (abi >= 4) 16 else 8;

    const rs_attr = LandlockRulesetAttr{
        .handled_access_fs = handled_fs,
        .handled_access_net = handled_net,
        .scoped = scoped,
    };
    const rs_rc = linux.syscall3(.landlock_create_ruleset, @intFromPtr(&rs_attr), attr_size, 0);
    if (linux.errno(rs_rc) != .SUCCESS) linux.exit_group(126);
    const ruleset_fd: i32 = @intCast(rs_rc);
    defer compat.closeFd(ruleset_fd);

    // Minimal read-only dynamic loader/system paths (never /dev or /dev/pts).
    const default_ro = [_][]const u8{ "/lib", "/lib64", "/usr", "/bin", "/nix/store", "/run/current-system", "/etc/profiles", "/etc/ld.so.cache" };
    for (default_ro) |p| addLandlockPathRule(ruleset_fd, p, false, handled_fs);

    const default_rw = [_][]const u8{ "/dev/null", "/dev/urandom", "/dev/zero" };
    for (default_rw) |p| addLandlockPathRule(ruleset_fd, p, true, handled_fs);

    for (spec.read.items) |raw_p| {
        const exp = expandEnvAndTilde(allocator, raw_p) catch continue;
        defer allocator.free(exp);
        addLandlockUserPathRuleNoFollow(allocator, ruleset_fd, exp, false, handled_fs);
    }
    const home = std.mem.trimEnd(u8, compat.getHome(), "/");
    for (spec.read_write.items) |raw_p| {
        const exp = expandEnvAndTilde(allocator, raw_p) catch continue;
        defer allocator.free(exp);
        if (home.len > 0 and !std.mem.eql(u8, home, "/nonexistent") and
            exp.len > home.len and std.mem.startsWith(u8, exp, home) and exp[home.len] == '/' and
            compat.lstatPath(exp) == null)
        {
            compat.mkdirpNoFollow(exp) catch |err| {
                if (err == error.SymlinkBlocked) linux.exit_group(126);
            };
        }
        addLandlockUserPathRuleNoFollow(allocator, ruleset_fd, exp, true, handled_fs);
    }

    if (linux.errno(linux.syscall2(.landlock_restrict_self, @intCast(ruleset_fd), 0)) != .SUCCESS) {
        linux.exit_group(126);
    }
    applySeccompInChild(abi);
}

pub fn spawnPiped(
    allocator: std.mem.Allocator,
    argv: []const []const u8,
    extra_env: []const EnvPair,
    sandbox: ?*const config_mod.SandboxSpec,
) !ChildProcess {
    if (argv.len == 0) return error.EmptyCommand;

    var in_pipe: [2]i32 = undefined;
    var out_pipe: [2]i32 = undefined;
    var err_pipe: [2]i32 = undefined;
    if (linux.errno(linux.pipe2(&in_pipe, .{ .CLOEXEC = true })) != .SUCCESS) return error.PipeFailed;
    errdefer {
        compat.closeFd(in_pipe[0]);
        compat.closeFd(in_pipe[1]);
    }
    if (linux.errno(linux.pipe2(&out_pipe, .{ .CLOEXEC = true })) != .SUCCESS) return error.PipeFailed;
    errdefer {
        compat.closeFd(out_pipe[0]);
        compat.closeFd(out_pipe[1]);
    }
    if (linux.errno(linux.pipe2(&err_pipe, .{ .CLOEXEC = true })) != .SUCCESS) return error.PipeFailed;
    errdefer {
        compat.closeFd(err_pipe[0]);
        compat.closeFd(err_pipe[1]);
    }

    const pid_rc = linux.fork();
    if (linux.errno(pid_rc) != .SUCCESS) return error.ForkFailed;
    const pid: posix.pid_t = @intCast(pid_rc);

    if (pid == 0) {
        var in_r = in_pipe[0];
        var out_w = out_pipe[1];
        var err_w = err_pipe[1];
        if (in_r <= 2) {
            const moved = linux.fcntl(in_r, linux.F.DUPFD_CLOEXEC, @as(usize, 3));
            if (linux.errno(moved) == .SUCCESS) in_r = @intCast(moved);
        }
        if (out_w <= 2) {
            const moved = linux.fcntl(out_w, linux.F.DUPFD_CLOEXEC, @as(usize, 3));
            if (linux.errno(moved) == .SUCCESS) out_w = @intCast(moved);
        }
        if (err_w <= 2) {
            const moved = linux.fcntl(err_w, linux.F.DUPFD_CLOEXEC, @as(usize, 3));
            if (linux.errno(moved) == .SUCCESS) err_w = @intCast(moved);
        }
        _ = linux.dup2(in_r, 0);
        _ = linux.dup2(out_w, 1);
        _ = linux.dup2(err_w, 2);
        _ = linux.fcntl(0, posix.F.SETFD, @as(usize, 0));
        _ = linux.fcntl(1, posix.F.SETFD, @as(usize, 0));
        _ = linux.fcntl(2, posix.F.SETFD, @as(usize, 0));
        closeFdsFrom(3);

        if (sandbox != null) {
            applyChildIsolation(allocator);
        } else {
            privilege.dropRootInChildOrExit();
            compat.dropAllCaps();
            stripKnotSecretEnv();
        }
        for (extra_env) |kv| {
            const kz = allocator.dupeSentinel(u8, kv.key, 0) catch continue;
            const vz = allocator.dupeSentinel(u8, kv.val, 0) catch continue;
            _ = setenv(kz.ptr, vz.ptr, 1);
        }

        if (sandbox) |sb| {
            applyLandlockInChild(allocator, sb);
        }

        var c_argv = allocator.allocSentinel(?[*:0]const u8, argv.len, null) catch linux.exit_group(126);
        for (argv, 0..) |arg, i| {
            const az = allocator.dupeSentinel(u8, arg, 0) catch linux.exit_group(126);
            c_argv[i] = az.ptr;
        }
        _ = execvp(c_argv[0].?, c_argv.ptr);
        linux.exit_group(127);
    }

    compat.closeFd(in_pipe[0]);
    compat.closeFd(out_pipe[1]);
    compat.closeFd(err_pipe[1]);
    setNonBlock(in_pipe[1]);
    setNonBlock(out_pipe[0]);
    setNonBlock(err_pipe[0]);

    return .{
        .pid = pid,
        .has_own_pgid = sandbox != null,
        .stdin_fd = in_pipe[1],
        .stdout_fd = out_pipe[0],
        .stderr_fd = err_pipe[0],
    };
}

/// Spawn child with a bidirectional Unix socketpair inherited on fd 3 (`KNOT_PIPE_FD=3`),
/// leaving stdin/stdout/stderr free for interactive TUIs or human terminal output.
pub fn spawnSocketPair(
    allocator: std.mem.Allocator,
    argv: []const []const u8,
    extra_env: []const EnvPair,
    sandbox: ?*const config_mod.SandboxSpec,
    inherit_tty: bool,
) !ChildProcess {
    if (argv.len == 0) return error.EmptyCommand;

    var sp: [2]i32 = undefined;
    const sp_rc = linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0, &sp);
    if (linux.errno(sp_rc) != .SUCCESS) return error.SocketPairFailed;
    errdefer {
        compat.closeFd(sp[0]);
        compat.closeFd(sp[1]);
    }

    const pid_rc = linux.fork();
    if (linux.errno(pid_rc) != .SUCCESS) return error.ForkFailed;
    const pid: posix.pid_t = @intCast(pid_rc);

    if (pid == 0) {
        compat.closeFd(sp[0]);
        if (sp[1] != 3) {
            _ = linux.dup2(sp[1], 3);
            compat.closeFd(sp[1]);
        }
        // Ensure fd 3 stays open across execvp (clear FD_CLOEXEC).
        _ = linux.fcntl(3, posix.F.SETFD, @as(usize, 0));

        if (!inherit_tty) {
            const devnull = linux.open("/dev/null", .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0);
            if (linux.errno(devnull) == .SUCCESS) {
                const dn: i32 = @intCast(devnull);
                if (dn != 0) _ = linux.dup2(dn, 0);
                if (dn != 1) _ = linux.dup2(dn, 1);
                if (dn != 2) _ = linux.dup2(dn, 2);
                _ = linux.fcntl(0, posix.F.SETFD, @as(usize, 0));
                _ = linux.fcntl(1, posix.F.SETFD, @as(usize, 0));
                _ = linux.fcntl(2, posix.F.SETFD, @as(usize, 0));
                if (dn > 3) compat.closeFd(dn);
            }
        }
        closeFdsFrom(4);

        if (sandbox != null) {
            applyChildIsolation(allocator);
        } else {
            privilege.dropRootInChildOrExit();
            compat.dropAllCaps();
            stripKnotSecretEnv();
        }
        _ = setenv("KNOT_PIPE_FD", "3", 1);
        for (extra_env) |kv| {
            const kz = allocator.dupeSentinel(u8, kv.key, 0) catch continue;
            const vz = allocator.dupeSentinel(u8, kv.val, 0) catch continue;
            _ = setenv(kz.ptr, vz.ptr, 1);
        }

        if (sandbox) |sb| {
            applyLandlockInChild(allocator, sb);
        }

        var c_argv = allocator.allocSentinel(?[*:0]const u8, argv.len, null) catch linux.exit_group(126);
        for (argv, 0..) |arg, i| {
            const az = allocator.dupeSentinel(u8, arg, 0) catch linux.exit_group(126);
            c_argv[i] = az.ptr;
        }
        _ = execvp(c_argv[0].?, c_argv.ptr);
        linux.exit_group(127);
    }

    compat.closeFd(sp[1]);
    _ = linux.fcntl(sp[0], posix.F.SETFD, @as(usize, posix.FD_CLOEXEC));
    setNonBlock(sp[0]);

    return .{
        .pid = pid,
        .has_own_pgid = sandbox != null,
        .pipe_fd = sp[0],
    };
}

fn expandEnvAndTilde(allocator: std.mem.Allocator, raw: []const u8) ![]u8 {
    if (std.mem.startsWith(u8, raw, "$XDG_RUNTIME_DIR")) {
        const base = compat.getenv("XDG_RUNTIME_DIR") orelse return error.MissingRuntimeDir;
        if (base.len == 0) return error.MissingRuntimeDir;
        return std.fmt.allocPrint(allocator, "{s}{s}", .{ base, raw["$XDG_RUNTIME_DIR".len..] });
    }
    return compat.expandTilde(allocator, raw);
}

fn setNonBlock(fd: posix.fd_t) void {
    const cur = linux.fcntl(fd, posix.F.GETFL, @as(usize, 0));
    if (linux.errno(cur) == .SUCCESS) {
        _ = linux.fcntl(fd, posix.F.SETFL, cur | 0o4000);
    }
}

test "sandbox libvoid Landlock restricts filesystem access in child" {
    const allocator = std.testing.allocator;
    const allowed_dir = "/tmp/knot-ll-allowed";
    const blocked_dir = "/tmp/knot-ll-blocked";
    defer compat.deleteTree(allowed_dir);
    defer compat.deleteTree(blocked_dir);

    try compat.writeFileAtomic(allocator, allowed_dir ++ "/ok.txt", "permitted\n", 0o644);
    try compat.writeFileAtomic(allocator, blocked_dir ++ "/secret.txt", "denied\n", 0o644);

    var sb = config_mod.SandboxSpec{ .landlock = true };
    defer sb.deinit(allocator);
    try sb.read.append(allocator, try allocator.dupe(u8, allowed_dir));

    // Verify permitted path reads cleanly.
    var c1 = try spawnPiped(allocator, &.{ "/bin/sh", "-c", "cat /tmp/knot-ll-allowed/ok.txt" }, &.{}, &sb);
    defer c1.closeAll();
    const code1 = c1.waitExit();
    var out1: [64]u8 = undefined;
    const n1 = compat.readSomeFd(c1.stdout_fd, &out1) catch 0;
    try std.testing.expectEqual(@as(u8, 0), code1);
    try std.testing.expectEqualStrings("permitted\n", out1[0..n1]);

    // When kernel supports Landlock, reading outside allowed_dir or /dev/pts must fail with EACCES.
    if (landlockAvailable()) {
        var c2 = try spawnPiped(allocator, &.{ "/bin/sh", "-c", "cat /tmp/knot-ll-blocked/secret.txt" }, &.{}, &sb);
        defer c2.closeAll();
        const code2 = c2.waitExit();
        try std.testing.expect(code2 != 0);

        var c3 = try spawnPiped(allocator, &.{ "/bin/sh", "-c", "ls /dev/pts" }, &.{}, &sb);
        defer c3.closeAll();
        const code3 = c3.waitExit();
        try std.testing.expect(code3 != 0);

        // /dev/null must remain writable as an individual file rule.
        var c4 = try spawnPiped(allocator, &.{ "/bin/sh", "-c", "echo ok > /dev/null" }, &.{}, &sb);
        defer c4.closeAll();
        try std.testing.expectEqual(@as(u8, 0), c4.waitExit());
    }
}

test "sandbox seccomp blocks non-AF_UNIX sockets while allowing AF_UNIX" {
    const pid_rc = linux.fork();
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(pid_rc));
    const pid: posix.pid_t = @intCast(pid_rc);
    if (pid == 0) {
        _ = linux.prctl(@backingInt(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0);
        applySeccompInChild(0);

        // AF_INET UDP socket must fail with EPERM under the seccomp filter.
        const udp_rc = linux.socket(posix.AF.INET, posix.SOCK.DGRAM, 0);
        if (linux.errno(udp_rc) != .PERM) linux.exit_group(10);

        // AF_INET6 TCP socket must also fail with EPERM.
        const v6_rc = linux.socket(posix.AF.INET6, posix.SOCK.STREAM, 0);
        if (linux.errno(v6_rc) != .PERM) linux.exit_group(11);

        // Non-AF_UNIX socketpair must fail with EPERM.
        var bad_sp: [2]i32 = undefined;
        const bad_sp_rc = linux.socketpair(posix.AF.INET, posix.SOCK.STREAM, 0, &bad_sp);
        if (linux.errno(bad_sp_rc) != .PERM) linux.exit_group(13);

        // clone3 must fail with ENOSYS; keyctl and fsopen must fail with EPERM.
        const c3_rc = linux.syscall2(.clone3, 0, 0);
        if (linux.errno(c3_rc) != .NOSYS) linux.exit_group(14);
        const kc_rc = linux.syscall5(.keyctl, 0, 0, 0, 0, 0);
        if (linux.errno(kc_rc) != .PERM) linux.exit_group(15);
        const fso_rc = linux.syscall2(.fsopen, 0, 0);
        if (linux.errno(fso_rc) != .PERM) linux.exit_group(16);
        if (linux.errno(linux.setsid()) != .PERM) linux.exit_group(17);
        const mfd_rc = linux.syscall2(.memfd_create, 0, 0);
        if (linux.errno(mfd_rc) != .PERM) linux.exit_group(18);
        const ex_rc = linux.syscall5(.execveat, 0, 0, 0, 0, 0);
        if (linux.errno(ex_rc) != .PERM) linux.exit_group(19);
        if (linux.errno(linux.prctl(1, 0, 0, 0, 0)) != .PERM) linux.exit_group(20);
        if (linux.errno(linux.kill(1, linux.SIG.CHLD)) != .PERM) linux.exit_group(21);
        const sq_rc = linux.syscall3(.rt_sigqueueinfo, 1, 0, 0);
        if (linux.errno(sq_rc) != .PERM) linux.exit_group(22);

        // AF_UNIX socketpair must remain allowed for broker IPC.
        var sp: [2]i32 = undefined;
        const ux_rc = linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sp);
        if (linux.errno(ux_rc) != .SUCCESS) linux.exit_group(12);
        compat.closeFd(sp[0]);
        compat.closeFd(sp[1]);
        linux.exit_group(0);
    }

    var status: i32 = 0;
    const wrc = linux.waitpid(pid, &status, 0);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(wrc));
    const ustatus: u32 = @bitCast(status);
    try std.testing.expectEqual(@as(u32, 0), ustatus & 0x7f);
    try std.testing.expectEqual(@as(u32, 0), (ustatus >> 8) & 0xff);

    // openAtNoFollow with O_PATH rejects trailing symlinks (Linux O_PATH|O_NOFOLLOW succeeds on symlinks).
    const sym_path = "/tmp/knot-test-opath-sym";
    compat.deleteFile(sym_path);
    defer compat.deleteFile(sym_path);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.symlink("/tmp", sym_path)));
    var pinned = try compat.pinParentDirNoFollow(std.testing.allocator, sym_path);
    defer pinned.deinit(std.testing.allocator);
    try std.testing.expectError(error.SymlinkBlocked, compat.openAtNoFollow(pinned.dirfd, pinned.base, .{ .PATH = true }, 0));
}
