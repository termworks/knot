const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;
const compat = @import("../core/compat.zig");
const config_mod = @import("../core/lua/config.zig");

extern "c" fn setenv(name: [*:0]const u8, value: [*:0]const u8, overwrite: c_int) c_int;
extern "c" fn clearenv() c_int;
extern "c" fn execvp(file: [*:0]const u8, argv: [*:null]const ?[*:0]const u8) c_int;

fn closeFdsFrom(start_fd: i32) void {
    compat.closeFdsFrom(start_fd);
}

fn applyChildIsolation(allocator: std.mem.Allocator) void {
    _ = linux.setpgid(0, 0);
    // PR_SET_PDEATHSIG (1) = SIGKILL (9) so children cannot outlive the daemon.
    _ = linux.prctl(1, @backingInt(posix.SIG.KILL), 0, 0, 0);
    const zero_lim = linux.rlimit{ .cur = 0, .max = 0 };
    _ = linux.setrlimit(linux.rlimit_resource.CORE, &zero_lim);
    const fsize_lim = linux.rlimit{ .cur = 64 * 1024 * 1024, .max = 64 * 1024 * 1024 };
    _ = linux.setrlimit(linux.rlimit_resource.FSIZE, &fsize_lim);
    const nofile_lim = linux.rlimit{ .cur = 256, .max = 256 };
    _ = linux.setrlimit(linux.rlimit_resource.NOFILE, &nofile_lim);
    sanitizeChildEnv(allocator);
    compat.dropAllCaps();
    _ = linux.prctl(@backingInt(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0);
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
        var status: i32 = 0;
        const rc = linux.waitpid(self.pid, &status, linux.W.NOHANG);
        if (linux.errno(rc) != .SUCCESS or rc == 0) return null;
        self.pid = -1;
        return decodeWaitStatus(@bitCast(status));
    }

    pub fn waitExit(self: *ChildProcess) u8 {
        if (self.pid <= 0) return 0;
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
    LL_FS_REMOVE_DIR | LL_FS_REMOVE_FILE | LL_FS_MAKE_DIR | LL_FS_MAKE_REG | LL_FS_MAKE_SYM | LL_FS_REFER | LL_FS_TRUNCATE;
const LL_FS_RW_FILE: u64 = LL_FS_WRITE_FILE | LL_FS_READ_FILE | LL_FS_TRUNCATE;

const LandlockRulesetAttr = extern struct {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
};

fn addLandlockPathRule(ruleset_fd: i32, path: []const u8, rw: bool, handled_fs: u64) void {
    var zbuf: [std.fs.max_path_bytes]u8 = undefined;
    if (path.len == 0 or path.len >= zbuf.len) return;
    @memcpy(zbuf[0..path.len], path);
    zbuf[path.len] = 0;
    const pfd_rc = linux.open(zbuf[0..path.len :0], .{ .PATH = true, .CLOEXEC = true }, 0);
    if (linux.errno(pfd_rc) != .SUCCESS) return;
    const pfd: i32 = @intCast(pfd_rc);
    defer compat.closeFd(pfd);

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

/// Apply strict Linux Landlock LSM rules (FS + file-node + TCP net + signal/abstract-unix scope), fail-closed.
pub fn applyLandlockInChild(allocator: std.mem.Allocator, spec: *const config_mod.SandboxSpec) void {
    if (!spec.landlock) return;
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
        addLandlockPathRule(ruleset_fd, exp, false, handled_fs);
    }
    const home = std.mem.trimEnd(u8, compat.getHome(), "/");
    for (spec.read_write.items) |raw_p| {
        const exp = expandEnvAndTilde(allocator, raw_p) catch continue;
        defer allocator.free(exp);
        if (home.len > 0 and !std.mem.eql(u8, home, "/nonexistent") and
            exp.len > home.len and std.mem.startsWith(u8, exp, home) and exp[home.len] == '/' and
            !compat.fileExists(exp))
        {
            compat.mkdirp(exp) catch {};
        }
        addLandlockPathRule(ruleset_fd, exp, true, handled_fs);
    }

    if (linux.errno(linux.syscall2(.landlock_restrict_self, @intCast(ruleset_fd), 0)) != .SUCCESS) {
        linux.exit_group(126);
    }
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
