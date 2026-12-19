const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;
const libvoid = @import("libvoid");
const compat = @import("../core/compat.zig");
const config_mod = @import("../core/lua/config.zig");

extern "c" fn setenv(name: [*:0]const u8, value: [*:0]const u8, overwrite: c_int) c_int;
extern "c" fn clearenv() c_int;
extern "c" fn execvp(file: [*:0]const u8, argv: [*:null]const ?[*:0]const u8) c_int;

fn closeFdsFrom(start_fd: i32) void {
    const rc = linux.syscall3(.close_range, @intCast(start_fd), std.math.maxInt(u32), 0);
    if (linux.errno(rc) == .SUCCESS) return;
    var fd_i: i32 = start_fd;
    while (fd_i < 1024) : (fd_i += 1) compat.closeFd(fd_i);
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

pub fn landlockAvailable() bool {
    return libvoid.landlock.probeAbi() != null;
}

/// Apply libvoid Landlock LSM rules inside a forked child process prior to exec (fail-closed).
pub fn applyLandlockInChild(allocator: std.mem.Allocator, spec: *const config_mod.SandboxSpec) void {
    if (!spec.landlock) return;
    if (libvoid.landlock.probeAbi() == null) linux.exit_group(126);

    if (linux.errno(linux.prctl(@backingInt(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0)) != .SUCCESS) {
        linux.exit_group(126);
    }

    var rules: std.ArrayList(libvoid.LandlockFsRule) = .empty;
    defer rules.deinit(allocator);
    var owned_paths: std.ArrayList([]u8) = .empty;
    defer {
        for (owned_paths.items) |p| allocator.free(p);
        owned_paths.deinit(allocator);
    }

    // Standard dynamic loader / system runtime read-only paths so binaries can execute.
    const default_ro = [_][]const u8{ "/lib", "/lib64", "/usr", "/bin", "/nix/store", "/run/current-system", "/etc/profiles", "/etc/ld.so.cache", "/dev" };
    for (default_ro) |p| {
        rules.append(allocator, .{ .path = p, .access = .read, .try_ = true }) catch linux.exit_group(126);
    }
    const default_rw = [_][]const u8{ "/dev/null", "/dev/urandom", "/dev/zero", "/dev/ptmx", "/dev/pts" };
    for (default_rw) |p| {
        rules.append(allocator, .{ .path = p, .access = .read_write, .try_ = true }) catch linux.exit_group(126);
    }

    for (spec.read.items) |raw_p| {
        const exp = expandEnvAndTilde(allocator, raw_p) catch continue;
        owned_paths.append(allocator, exp) catch {
            allocator.free(exp);
            linux.exit_group(126);
        };
        rules.append(allocator, .{ .path = exp, .access = .read, .try_ = true }) catch linux.exit_group(126);
    }
    const home = compat.getHome();
    if (home.len > 0) {
        if (std.fmt.allocPrint(allocator, "{s}/.local/bin", .{home})) |local_bin| {
            if (owned_paths.append(allocator, local_bin)) {
                rules.append(allocator, .{ .path = local_bin, .access = .read, .try_ = true }) catch linux.exit_group(126);
            } else |_| {
                allocator.free(local_bin);
                linux.exit_group(126);
            }
        } else |_| linux.exit_group(126);
    }
    for (spec.read_write.items) |raw_p| {
        const exp = expandEnvAndTilde(allocator, raw_p) catch continue;
        if (std.mem.startsWith(u8, exp, home)) {
            compat.mkdirp(exp) catch {};
        }
        owned_paths.append(allocator, exp) catch {
            allocator.free(exp);
            linux.exit_group(126);
        };
        rules.append(allocator, .{ .path = exp, .access = .read_write, .try_ = true }) catch linux.exit_group(126);
    }

    const opts = libvoid.LandlockOptions{
        .enabled = true,
        .fs_rules = rules.items,
    };
    libvoid.landlock.apply(opts) catch linux.exit_group(126);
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
        if (in_pipe[0] != 0) _ = linux.dup2(in_pipe[0], 0);
        if (out_pipe[1] != 1) _ = linux.dup2(out_pipe[1], 1);
        if (err_pipe[1] != 2) _ = linux.dup2(err_pipe[1], 2);
        _ = linux.fcntl(0, posix.F.SETFD, @as(usize, 0));
        _ = linux.fcntl(1, posix.F.SETFD, @as(usize, 0));
        _ = linux.fcntl(2, posix.F.SETFD, @as(usize, 0));
        if (in_pipe[0] > 2) compat.closeFd(in_pipe[0]);
        if (in_pipe[1] > 2) compat.closeFd(in_pipe[1]);
        if (out_pipe[0] > 2) compat.closeFd(out_pipe[0]);
        if (out_pipe[1] > 2) compat.closeFd(out_pipe[1]);
        if (err_pipe[0] > 2) compat.closeFd(err_pipe[0]);
        if (err_pipe[1] > 2) compat.closeFd(err_pipe[1]);
        closeFdsFrom(3);

        if (sandbox != null) {
            sanitizeChildEnv(allocator);
            compat.dropAmbientCaps();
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
                if (dn > 3) compat.closeFd(dn);
            }
        }
        closeFdsFrom(4);

        if (sandbox != null) {
            sanitizeChildEnv(allocator);
            compat.dropAmbientCaps();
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

    // When kernel supports Landlock, reading outside allowed_dir must fail with EACCES.
    if (landlockAvailable()) {
        var c2 = try spawnPiped(allocator, &.{ "/bin/sh", "-c", "cat /tmp/knot-ll-blocked/secret.txt" }, &.{}, &sb);
        defer c2.closeAll();
        const code2 = c2.waitExit();
        try std.testing.expect(code2 != 0);
    }
}
