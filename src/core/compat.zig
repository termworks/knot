const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;

pub fn io() std.Io {
    return std.Io.Threaded.global_single_threaded.io();
}

pub fn randomBytes(buf: []u8) void {
    io().random(buf);
}

pub fn nowNs() i128 {
    return @as(i128, std.Io.Clock.real.now(io()).toNanoseconds());
}

pub fn nowMs() i64 {
    return @intCast(@divTrunc(nowNs(), std.time.ns_per_ms));
}

pub fn monoMs() i64 {
    var ts: linux.timespec = undefined;
    if (linux.errno(linux.clock_gettime(.MONOTONIC, &ts)) == .SUCCESS) {
        return @as(i64, ts.sec) * 1000 + @divTrunc(@as(i64, ts.nsec), 1_000_000);
    }
    return nowMs();
}

pub fn nowSec() i64 {
    return @intCast(@divTrunc(nowNs(), std.time.ns_per_s));
}

pub fn sleepMs(ms: u64) void {
    const ns = ms * std.time.ns_per_ms;
    var ts: linux.timespec = .{
        .sec = @intCast(ns / std.time.ns_per_s),
        .nsec = @intCast(ns % std.time.ns_per_s),
    };
    _ = linux.nanosleep(&ts, null);
}

pub fn getenv(name: [:0]const u8) ?[]const u8 {
    const raw = std.c.getenv(name.ptr) orelse return null;
    return std.mem.span(raw);
}

const CPasswd = extern struct {
    pw_name: ?[*:0]const u8,
    pw_passwd: ?[*:0]const u8,
    pw_uid: u32,
    pw_gid: u32,
    pw_gecos: ?[*:0]const u8,
    pw_dir: ?[*:0]const u8,
    pw_shell: ?[*:0]const u8,
};
extern "c" fn getpwuid(uid: u32) ?*const CPasswd;
extern "c" fn realpath(path: [*:0]const u8, resolved: ?[*]u8) ?[*:0]u8;

pub fn getHome() []const u8 {
    if (getenv("HOME")) |h| {
        if (h.len > 0 and !std.mem.eql(u8, h, "/tmp")) return h;
    }
    if (getpwuid(getUid())) |pw| {
        if (pw.pw_dir) |dir| {
            const s = std.mem.span(dir);
            if (s.len > 0 and !std.mem.eql(u8, s, "/tmp")) return s;
        }
    }
    return "/nonexistent";
}

pub fn realpathAlloc(allocator: std.mem.Allocator, path: []const u8) ?[]u8 {
    var in_buf: [std.fs.max_path_bytes]u8 = undefined;
    if (path.len == 0 or path.len >= in_buf.len) return null;
    @memcpy(in_buf[0..path.len], path);
    in_buf[path.len] = 0;
    var out_buf: [std.fs.max_path_bytes]u8 = undefined;
    const res = realpath(in_buf[0..path.len :0], &out_buf) orelse return null;
    return allocator.dupe(u8, std.mem.span(res)) catch null;
}

pub fn setNonDumpable() void {
    // PR_SET_DUMPABLE (4) = 0 prevents same-UID ptrace/process_vm_readv and core dumps.
    _ = linux.prctl(4, 0, 0, 0, 0);
}

pub fn dropAmbientCaps() void {
    // PR_CAP_AMBIENT (47), PR_CAP_AMBIENT_CLEAR_ALL (4).
    _ = linux.prctl(47, 4, 0, 0, 0);
}

pub fn dropAllCaps() void {
    // Drop entire bounding set BEFORE clearing effective/permitted (PR_CAPBSET_DROP requires CAP_SETPCAP).
    var cap: usize = 0;
    while (cap < 64) : (cap += 1) {
        const rc = linux.prctl(24, cap, 0, 0, 0); // PR_CAPBSET_DROP
        if (linux.errno(rc) == .INVAL) break;
    }
    dropAmbientCaps();
    const CapHeader = extern struct { version: u32, pid: i32 };
    const CapData = extern struct { effective: u32, permitted: u32, inheritable: u32 };
    var hdr = CapHeader{ .version = 0x20080522, .pid = 0 };
    var data = [2]CapData{
        .{ .effective = 0, .permitted = 0, .inheritable = 0 },
        .{ .effective = 0, .permitted = 0, .inheritable = 0 },
    };
    _ = linux.syscall2(.capset, @intFromPtr(&hdr), @intFromPtr(&data));
}

pub fn closeFdsFrom(start_fd: i32) void {
    const rc = linux.syscall3(.close_range, @intCast(start_fd), std.math.maxInt(u32), 0);
    if (linux.errno(rc) == .SUCCESS) return;
    var lim: linux.rlimit = .{ .cur = 1024, .max = 1024 };
    const max_fd: i32 = if (linux.errno(linux.getrlimit(linux.rlimit_resource.NOFILE, &lim)) == .SUCCESS)
        @intCast(@min(lim.cur, @as(u64, 65536)))
    else
        1024;
    var fd_i: i32 = start_fd;
    while (fd_i < max_fd) : (fd_i += 1) closeFd(fd_i);
}

pub fn getHostname(buf: []u8) []const u8 {
    if (getenv("KNOT_NODE_NAME")) |override| {
        if (override.len > 0) {
            const n = @min(override.len, buf.len);
            @memcpy(buf[0..n], override[0..n]);
            return buf[0..n];
        }
    }
    var uts: linux.utsname = undefined;
    if (linux.uname(&uts) == 0) {
        const raw = std.mem.sliceTo(&uts.nodename, 0);
        const short = if (std.mem.indexOfScalar(u8, raw, '.')) |dot| raw[0..dot] else raw;
        if (short.len > 0) {
            const n = @min(short.len, buf.len);
            for (0..n) |i| buf[i] = std.ascii.toLower(short[i]);
            return buf[0..n];
        }
    }
    const fallback = "local";
    @memcpy(buf[0..fallback.len], fallback);
    return buf[0..fallback.len];
}

pub fn getPid() i32 {
    return @intCast(linux.getpid());
}

pub fn getUid() u32 {
    return linux.getuid();
}

pub fn getGid() u32 {
    return linux.getgid();
}

pub fn mkdirp(path: []const u8) !void {
    if (path.len == 0) return;
    try std.Io.Dir.cwd().createDirPath(io(), path);
}

extern "c" fn umask(mask: u32) u32;

pub fn setUmask(mask: u32) u32 {
    return umask(mask);
}

pub const PathStat = struct {
    mode: u32,
    uid: u32,
    size: u64,
    mtime_sec: i64,
    mtime_nsec: i64,

    pub fn isReg(self: PathStat) bool {
        return (self.mode & linux.S.IFMT) == linux.S.IFREG;
    }

    pub fn isDir(self: PathStat) bool {
        return (self.mode & linux.S.IFMT) == linux.S.IFDIR;
    }

    pub fn isSock(self: PathStat) bool {
        return (self.mode & linux.S.IFMT) == linux.S.IFSOCK;
    }

    pub fn isLink(self: PathStat) bool {
        return (self.mode & linux.S.IFMT) == linux.S.IFLNK;
    }

    pub fn isFifo(self: PathStat) bool {
        return (self.mode & linux.S.IFMT) == linux.S.IFIFO;
    }

    pub fn perm(self: PathStat) u32 {
        return self.mode & 0o7777;
    }
};

fn statxInternal(path: []const u8, flags: u32) ?PathStat {
    var stack_buf: [std.fs.max_path_bytes]u8 = undefined;
    if (path.len == 0 or path.len >= stack_buf.len or std.mem.indexOfScalar(u8, path, 0) != null) return null;
    @memcpy(stack_buf[0..path.len], path);
    stack_buf[path.len] = 0;
    const path_z: [*:0]const u8 = stack_buf[0..path.len :0];
    var stx: linux.Statx = std.mem.zeroes(linux.Statx);
    const rc = linux.statx(linux.AT.FDCWD, path_z, flags, linux.STATX.BASIC_STATS, &stx);
    if (linux.errno(rc) != .SUCCESS) return null;
    return .{
        .mode = stx.mode,
        .uid = stx.uid,
        .size = stx.size,
        .mtime_sec = stx.mtime.sec,
        .mtime_nsec = @intCast(stx.mtime.nsec),
    };
}

pub fn lstatPath(path: []const u8) ?PathStat {
    return statxInternal(path, linux.AT.SYMLINK_NOFOLLOW);
}

pub fn statPath(path: []const u8) ?PathStat {
    return statxInternal(path, 0);
}

pub fn fstatFd(fd: posix.fd_t) ?PathStat {
    var stx: linux.Statx = std.mem.zeroes(linux.Statx);
    const rc = linux.statx(fd, "", linux.AT.EMPTY_PATH, linux.STATX.BASIC_STATS, &stx);
    if (linux.errno(rc) != .SUCCESS) return null;
    return .{
        .mode = stx.mode,
        .uid = stx.uid,
        .size = stx.size,
        .mtime_sec = stx.mtime.sec,
        .mtime_nsec = @intCast(stx.mtime.nsec),
    };
}

pub fn readRegularFileNoFollow(allocator: std.mem.Allocator, path: []const u8, max_bytes: usize) ![]u8 {
    var stack_buf: [std.fs.max_path_bytes]u8 = undefined;
    if (path.len == 0 or path.len >= stack_buf.len or std.mem.indexOfScalar(u8, path, 0) != null) return error.NameTooLong;
    @memcpy(stack_buf[0..path.len], path);
    stack_buf[path.len] = 0;
    const path_z: [*:0]const u8 = stack_buf[0..path.len :0];
    // O_NONBLOCK prevents blocking indefinitely if path is a FIFO.
    const rc = linux.open(path_z, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true, .NONBLOCK = true }, 0);
    switch (linux.errno(rc)) {
        .SUCCESS => {},
        .NOENT => return error.FileNotFound,
        .LOOP => return error.AccessDenied,
        .ACCES, .PERM => return error.AccessDenied,
        else => return error.OpenFailed,
    }
    const fd: posix.fd_t = @intCast(rc);
    defer closeFd(fd);

    const st = fstatFd(fd) orelse return error.OpenFailed;
    if (!st.isReg()) return error.NotRegularFile;
    if (st.size > max_bytes) return error.FileTooLarge;
    return readAllFd(allocator, fd, max_bytes);
}

pub const FileLock = struct {
    const LOCK_EX: i32 = 2;
    const LOCK_NB: i32 = 4;
    const LOCK_UN: i32 = 8;

    fd: posix.fd_t,

    pub fn acquire(allocator: std.mem.Allocator, path: []const u8) ?FileLock {
        const lock_path = std.fmt.allocPrint(allocator, "{s}.lock", .{path}) catch return null;
        defer allocator.free(lock_path);
        var stack_buf: [std.fs.max_path_bytes]u8 = undefined;
        if (lock_path.len == 0 or lock_path.len >= stack_buf.len or std.mem.indexOfScalar(u8, lock_path, 0) != null) return null;
        @memcpy(stack_buf[0..lock_path.len], lock_path);
        stack_buf[lock_path.len] = 0;
        const path_z: [*:0]const u8 = stack_buf[0..lock_path.len :0];
        const rc = linux.open(path_z, .{ .ACCMODE = .RDWR, .CREAT = true, .NOFOLLOW = true, .CLOEXEC = true }, 0o600);
        if (linux.errno(rc) != .SUCCESS) return null;
        const fd: posix.fd_t = @intCast(rc);
        const deadline = monoMs() + 500;
        while (true) {
            const frc = linux.flock(fd, LOCK_EX | LOCK_NB);
            const e = linux.errno(frc);
            if (e == .SUCCESS) break;
            if (e == .INTR) continue;
            if (e == .AGAIN and monoMs() < deadline) {
                sleepMs(5);
                continue;
            }
            closeFd(fd);
            return null;
        }
        return .{ .fd = fd };
    }

    pub fn release(self: FileLock) void {
        _ = linux.flock(self.fd, LOCK_UN);
        closeFd(self.fd);
    }
};

pub fn killAndReap(pid: posix.pid_t) void {
    if (pid <= 1) return;
    var status: i32 = 0;
    const rc0 = linux.waitpid(pid, &status, linux.W.NOHANG);
    const e0 = linux.errno(rc0);
    if (e0 == .CHILD or (e0 == .SUCCESS and rc0 == pid)) return;
    _ = linux.kill(-pid, posix.SIG.TERM);
    _ = linux.kill(pid, posix.SIG.TERM);
    var tries: usize = 0;
    while (tries < 5) : (tries += 1) {
        const rc = linux.waitpid(pid, &status, linux.W.NOHANG);
        const e = linux.errno(rc);
        if (e == .CHILD or (e == .SUCCESS and rc == pid)) return;
        sleepMs(5);
    }
    _ = linux.kill(-pid, posix.SIG.KILL);
    _ = linux.kill(pid, posix.SIG.KILL);
    var reap_tries: usize = 0;
    while (reap_tries < 20) : (reap_tries += 1) {
        const rc = linux.waitpid(pid, &status, linux.W.NOHANG);
        const e = linux.errno(rc);
        if (e == .CHILD or (e == .SUCCESS and rc == pid)) return;
        if (e != .INTR) sleepMs(2);
    }
}

pub fn chmodStrict(path: []const u8, mode: u32) !void {
    var stack_buf: [std.fs.max_path_bytes]u8 = undefined;
    if (path.len == 0 or path.len >= stack_buf.len) return error.NameTooLong;
    @memcpy(stack_buf[0..path.len], path);
    stack_buf[path.len] = 0;
    const path_z: [*:0]const u8 = stack_buf[0..path.len :0];
    const rc = linux.fchmodat(linux.AT.FDCWD, path_z, mode & 0o777);
    if (linux.errno(rc) != .SUCCESS) return error.ChmodFailed;
}

pub fn chmod(path: []const u8, mode: u32) void {
    chmodStrict(path, mode) catch {};
}

pub fn fileExists(path: []const u8) bool {
    std.Io.Dir.cwd().access(io(), path, .{}) catch return false;
    return true;
}

pub fn dirExists(path: []const u8) bool {
    var dir = std.Io.Dir.cwd().openDir(io(), path, .{}) catch return false;
    dir.close(io());
    return true;
}

pub fn readFileAlloc(allocator: std.mem.Allocator, path: []const u8, max_bytes: usize) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(io(), path, allocator, .limited(max_bytes));
}

pub fn writeFileAtomic(allocator: std.mem.Allocator, path: []const u8, data: []const u8, mode: u32) !void {
    const safe_mode = mode & 0o777;
    if (lstatPath(path)) |existing| {
        if (existing.isLink() or existing.isSock() or existing.isDir()) return error.AccessDenied;
    }
    if (std.fs.path.dirname(path)) |parent| {
        try mkdirp(parent);
    }
    var rand_bytes: [8]u8 = undefined;
    randomBytes(&rand_bytes);
    const tmp = try std.fmt.allocPrint(allocator, "{s}.tmp.{d}.{x}", .{
        path,
        getPid(),
        std.mem.readInt(u64, &rand_bytes, .big),
    });
    defer allocator.free(tmp);

    var tmp_z_buf: [std.fs.max_path_bytes]u8 = undefined;
    if (tmp.len >= tmp_z_buf.len) return error.NameTooLong;
    @memcpy(tmp_z_buf[0..tmp.len], tmp);
    tmp_z_buf[tmp.len] = 0;
    const tmp_z: [*:0]const u8 = tmp_z_buf[0..tmp.len :0];

    const open_rc = linux.open(
        tmp_z,
        .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .NOFOLLOW = true, .CLOEXEC = true },
        safe_mode,
    );
    if (linux.errno(open_rc) != .SUCCESS) return error.OpenFailed;
    const fd: posix.fd_t = @intCast(open_rc);
    errdefer deleteFile(tmp);

    {
        defer closeFd(fd);
        try writeAllFd(fd, data);
        if (linux.errno(linux.fchmod(fd, safe_mode)) != .SUCCESS) return error.ChmodFailed;
        _ = linux.fsync(fd);
    }

    try std.Io.Dir.cwd().rename(tmp, std.Io.Dir.cwd(), path, io());
}

pub fn deleteFile(path: []const u8) void {
    std.Io.Dir.cwd().deleteFile(io(), path) catch {};
}

pub fn deleteTree(path: []const u8) void {
    std.Io.Dir.cwd().deleteTree(io(), path) catch {};
}

pub fn expandTilde(allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    if (std.mem.eql(u8, path, "~")) {
        return allocator.dupe(u8, getHome());
    }
    if (std.mem.startsWith(u8, path, "~/")) {
        return std.fmt.allocPrint(allocator, "{s}{s}", .{ getHome(), path[1..] });
    }
    return allocator.dupe(u8, path);
}

pub fn closeFd(fd: posix.fd_t) void {
    _ = linux.close(fd);
}

pub fn writeAllFd(fd: posix.fd_t, data: []const u8) !void {
    var off: usize = 0;
    while (off < data.len) {
        const rc = linux.write(fd, data[off..].ptr, data.len - off);
        const err = linux.errno(rc);
        if (err == .INTR) continue;
        if (err != .SUCCESS) return error.WriteFailed;
        if (rc == 0) return error.WriteFailed;
        off += rc;
    }
}

pub fn readExactFd(fd: posix.fd_t, buf: []u8) !void {
    var off: usize = 0;
    while (off < buf.len) {
        const rc = linux.read(fd, buf[off..].ptr, buf.len - off);
        const err = linux.errno(rc);
        if (err == .INTR) continue;
        if (err != .SUCCESS) return error.ReadFailed;
        if (rc == 0) return error.UnexpectedEof;
        off += rc;
    }
}

pub fn readSomeFd(fd: posix.fd_t, buf: []u8) !usize {
    while (true) {
        const rc = linux.read(fd, buf.ptr, buf.len);
        const err = linux.errno(rc);
        if (err == .INTR) continue;
        if (err != .SUCCESS) return error.ReadFailed;
        return rc;
    }
}

pub fn readAllFd(allocator: std.mem.Allocator, fd: posix.fd_t, max_bytes: usize) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var tmp: [8192]u8 = undefined;
    while (out.items.len < max_bytes) {
        const n = try readSomeFd(fd, &tmp);
        if (n == 0) break;
        const take = @min(n, max_bytes - out.items.len);
        try out.appendSlice(allocator, tmp[0..take]);
    }
    return out.toOwnedSlice(allocator);
}

extern "c" fn execvp(file: [*:0]const u8, argv: [*:null]const ?[*:0]const u8) c_int;

fn tryWriteCommandStdin(argv: []const [:0]const u8, data: []const u8) bool {
    var fds: [2]i32 = undefined;
    if (linux.errno(linux.pipe2(&fds, .{ .CLOEXEC = true })) != .SUCCESS) return false;
    const pid_rc = linux.fork();
    if (linux.errno(pid_rc) != .SUCCESS) {
        closeFd(fds[0]);
        closeFd(fds[1]);
        return false;
    }
    const pid: posix.pid_t = @intCast(pid_rc);
    if (pid == 0) {
        _ = linux.dup2(fds[0], posix.STDIN_FILENO);
        closeFd(fds[0]);
        closeFd(fds[1]);
        // Silence child stdout/stderr so clipboard tools never pollute terminal output.
        const devnull = linux.open("/dev/null", .{ .ACCMODE = .RDWR }, 0);
        if (linux.errno(devnull) == .SUCCESS) {
            const dn: i32 = @intCast(devnull);
            _ = linux.dup2(dn, posix.STDOUT_FILENO);
            _ = linux.dup2(dn, posix.STDERR_FILENO);
            closeFd(dn);
        }
        var c_argv: [8]?[*:0]const u8 = @splat(null);
        for (argv, 0..) |a, i| if (i < 7) {
            c_argv[i] = a.ptr;
        };
        _ = execvp(argv[0].ptr, @ptrCast(&c_argv));
        linux.exit_group(127);
    }
    closeFd(fds[0]);
    const ok_w = blk: {
        writeAllFd(fds[1], data) catch break :blk false;
        break :blk true;
    };
    closeFd(fds[1]);
    var status: i32 = 0;
    _ = linux.waitpid(pid, &status, 0);
    return ok_w and ((status & 0x7f) == 0) and (((status >> 8) & 0xff) == 0);
}

fn tryReadCommandStdout(allocator: std.mem.Allocator, argv: []const [:0]const u8) ?[]u8 {
    var fds: [2]i32 = undefined;
    if (linux.errno(linux.pipe2(&fds, .{ .CLOEXEC = true })) != .SUCCESS) return null;
    const pid_rc = linux.fork();
    if (linux.errno(pid_rc) != .SUCCESS) {
        closeFd(fds[0]);
        closeFd(fds[1]);
        return null;
    }
    const pid: posix.pid_t = @intCast(pid_rc);
    if (pid == 0) {
        _ = linux.dup2(fds[1], posix.STDOUT_FILENO);
        closeFd(fds[0]);
        closeFd(fds[1]);
        const devnull = linux.open("/dev/null", .{ .ACCMODE = .RDWR }, 0);
        if (linux.errno(devnull) == .SUCCESS) {
            const dn: i32 = @intCast(devnull);
            _ = linux.dup2(dn, posix.STDIN_FILENO);
            _ = linux.dup2(dn, posix.STDERR_FILENO);
            closeFd(dn);
        }
        var c_argv: [8]?[*:0]const u8 = @splat(null);
        for (argv, 0..) |a, i| if (i < 7) {
            c_argv[i] = a.ptr;
        };
        _ = execvp(argv[0].ptr, @ptrCast(&c_argv));
        linux.exit_group(127);
    }
    closeFd(fds[1]);
    const out = readAllFd(allocator, fds[0], 64 * 1024) catch null;
    closeFd(fds[0]);
    var status: i32 = 0;
    _ = linux.waitpid(pid, &status, 0);
    if (((status & 0x7f) == 0) and (((status >> 8) & 0xff) == 0)) {
        return out;
    }
    if (out) |buf| allocator.free(buf);
    return null;
}

pub fn copyToClipboard(data: []const u8) bool {
    const candidates = [_][]const [:0]const u8{
        &.{ "wl-copy", "--type", "text/plain" },
        &.{ "xclip", "-selection", "clipboard" },
        &.{ "xsel", "--clipboard", "--input" },
        &.{"pbcopy"},
    };
    for (candidates) |cmd| {
        if (tryWriteCommandStdin(cmd, data)) return true;
    }
    return false;
}

pub fn readFromClipboard(allocator: std.mem.Allocator) ?[]u8 {
    const candidates = [_][]const [:0]const u8{
        &.{ "wl-paste", "--no-newline" },
        &.{ "xclip", "-o", "-selection", "clipboard" },
        &.{ "xsel", "--clipboard", "--output" },
        &.{"pbpaste"},
    };
    for (candidates) |cmd| {
        if (tryReadCommandStdout(allocator, cmd)) |buf| {
            if (buf.len > 0) return buf;
            allocator.free(buf);
        }
    }
    return null;
}

pub fn sanitizeTerminalSlice(allocator: std.mem.Allocator, raw: []const u8, max_len: usize) ![]u8 {
    const n = @min(raw.len, max_len);
    const out = try allocator.alloc(u8, n);
    for (raw[0..n], 0..) |c, i| {
        out[i] = if (c >= 0x20 and c < 0x7f) c else ' ';
    }
    return out;
}

pub fn makeRawTermios(orig: posix.termios) posix.termios {
    var raw = orig;
    raw.iflag.IGNBRK = false;
    raw.iflag.BRKINT = false;
    raw.iflag.PARMRK = false;
    raw.iflag.ISTRIP = false;
    raw.iflag.INLCR = false;
    raw.iflag.IGNCR = false;
    raw.iflag.ICRNL = false;
    raw.iflag.IXON = false;
    raw.iflag.IXOFF = false;
    raw.iflag.INPCK = false;
    raw.oflag.OPOST = false;
    raw.lflag.ECHO = false;
    raw.lflag.ECHONL = false;
    raw.lflag.ICANON = false;
    raw.lflag.ISIG = false;
    raw.lflag.IEXTEN = false;
    raw.cflag.PARENB = false;
    raw.cflag.CSIZE = .CS8;
    raw.cc[@backingInt(posix.V.MIN)] = 1;
    raw.cc[@backingInt(posix.V.TIME)] = 0;
    return raw;
}

pub fn writeStdout(data: []const u8) void {
    writeAllFd(posix.STDOUT_FILENO, data) catch {};
}

pub fn writeStderr(data: []const u8) void {
    writeAllFd(posix.STDERR_FILENO, data) catch {};
}

pub fn printStdout(allocator: std.mem.Allocator, comptime fmt: []const u8, args: anytype) void {
    const s = std.fmt.allocPrint(allocator, fmt, args) catch return;
    defer allocator.free(s);
    writeStdout(s);
}

pub fn printStderr(allocator: std.mem.Allocator, comptime fmt: []const u8, args: anytype) void {
    const s = std.fmt.allocPrint(allocator, fmt, args) catch return;
    defer allocator.free(s);
    writeStderr(s);
}

test "compat atomic write and read round-trip" {
    const allocator = std.testing.allocator;
    const path = "/tmp/knot-compat-test/roundtrip.txt";
    defer deleteTree("/tmp/knot-compat-test");

    try writeFileAtomic(allocator, path, "hello-knot\n", 0o600);
    try std.testing.expect(fileExists(path));
    const got = try readFileAlloc(allocator, path, 1024);
    defer allocator.free(got);
    try std.testing.expectEqualStrings("hello-knot\n", got);
}

test "makeRawTermios clears OPOST, IEXTEN, ISTRIP, ICRNL, ECHO, ICANON, ISIG" {
    var orig: posix.termios = std.mem.zeroes(posix.termios);
    orig.oflag.OPOST = true;
    orig.lflag.IEXTEN = true;
    orig.lflag.ICANON = true;
    orig.lflag.ECHO = true;
    orig.lflag.ISIG = true;
    orig.iflag.ISTRIP = true;
    orig.iflag.ICRNL = true;
    orig.iflag.IXON = true;
    orig.cflag.PARENB = true;

    const raw = makeRawTermios(orig);
    try std.testing.expect(!raw.oflag.OPOST);
    try std.testing.expect(!raw.lflag.IEXTEN);
    try std.testing.expect(!raw.lflag.ICANON);
    try std.testing.expect(!raw.lflag.ECHO);
    try std.testing.expect(!raw.lflag.ECHONL);
    try std.testing.expect(!raw.lflag.ISIG);
    try std.testing.expect(!raw.iflag.ISTRIP);
    try std.testing.expect(!raw.iflag.ICRNL);
    try std.testing.expect(!raw.iflag.INLCR);
    try std.testing.expect(!raw.iflag.IGNCR);
    try std.testing.expect(!raw.iflag.IXON);
    try std.testing.expect(!raw.iflag.IXOFF);
    try std.testing.expect(!raw.iflag.BRKINT);
    try std.testing.expect(!raw.cflag.PARENB);
    try std.testing.expectEqual(posix.CSIZE.CS8, raw.cflag.CSIZE);
    try std.testing.expectEqual(@as(u8, 1), raw.cc[@backingInt(posix.V.MIN)]);
    try std.testing.expectEqual(@as(u8, 0), raw.cc[@backingInt(posix.V.TIME)]);
}
