const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;

extern "c" fn unsetenv(name: [*:0]const u8) c_int;

pub fn stripKnotSecretEnv() void {
    _ = unsetenv("KNOT_CLOAK");
    _ = unsetenv("KNOT_KEY_PASS");
    _ = unsetenv("KNOT_KEY_NEW_PASS");
    _ = unsetenv("KNOT_INVITE_URI");
    _ = unsetenv("KNOT_SHARE_URI");
}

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

pub fn getUserName() []const u8 {
    if (getpwuid(getUid())) |pw| {
        if (pw.pw_name) |name| {
            const s = std.mem.span(name);
            if (s.len > 0) return s;
        }
    }
    if (getenv("USER")) |u| {
        if (u.len > 0) return u;
    }
    return "";
}

pub fn getUserShell() []const u8 {
    if (getpwuid(getUid())) |pw| {
        if (pw.pw_shell) |sh| {
            const s = std.mem.span(sh);
            if (s.len > 0 and !std.mem.endsWith(u8, s, "nologin") and !std.mem.endsWith(u8, s, "/false")) {
                return s;
            }
        }
    }
    if (getenv("SHELL")) |sh| {
        if (sh.len > 0 and !std.mem.endsWith(u8, sh, "nologin") and !std.mem.endsWith(u8, sh, "/false")) {
            return sh;
        }
    }
    return "/bin/sh";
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

pub fn dropBoundingCaps() void {
    var cap: usize = 0;
    while (cap < 64) : (cap += 1) {
        const rc = linux.prctl(24, cap, 0, 0, 0); // PR_CAPBSET_DROP
        if (linux.errno(rc) == .INVAL) break;
    }
}

pub fn dropAllCaps() void {
    const CapHeader = extern struct { version: u32, pid: i32 };
    const CapData = extern struct { effective: u32, permitted: u32, inheritable: u32 };
    var hdr = CapHeader{ .version = 0x20080522, .pid = 0 };
    var cur: [2]CapData = .{
        .{ .effective = 0, .permitted = 0, .inheritable = 0 },
        .{ .effective = 0, .permitted = 0, .inheritable = 0 },
    };
    const have_cur = linux.errno(linux.syscall2(.capget, @intFromPtr(&hdr), @intFromPtr(&cur))) == .SUCCESS;
    const any_cap = !have_cur or
        (cur[0].effective | cur[0].permitted | cur[0].inheritable |
            cur[1].effective | cur[1].permitted | cur[1].inheritable) != 0;
    if (!any_cap) return;

    // Drop entire bounding set BEFORE clearing effective/permitted (PR_CAPBSET_DROP requires CAP_SETPCAP).
    dropBoundingCaps();
    dropAmbientCaps();
    var data = [2]CapData{
        .{ .effective = 0, .permitted = 0, .inheritable = 0 },
        .{ .effective = 0, .permitted = 0, .inheritable = 0 },
    };
    _ = linux.syscall2(.capset, @intFromPtr(&hdr), @intFromPtr(&data));
}

pub fn dropCapsKeepUidSwitch() void {
    if (getUid() != 0 and linux.geteuid() != 0) {
        dropAllCaps();
        return;
    }
    const empty_gids: [1]linux.gid_t = .{0};
    _ = linux.setgroups(0, &empty_gids);
    const CAP_SETGID: u5 = 6;
    const CAP_SETUID: u5 = 7;
    const CAP_SETPCAP: u5 = 8;
    const keep_mask: u32 = (@as(u32, 1) << CAP_SETGID) | (@as(u32, 1) << CAP_SETUID) | (@as(u32, 1) << CAP_SETPCAP);
    var cap: usize = 0;
    while (cap < 64) : (cap += 1) {
        if (cap == CAP_SETGID or cap == CAP_SETUID or cap == CAP_SETPCAP) continue;
        const rc = linux.prctl(24, cap, 0, 0, 0);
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
    // Intersect keep_mask with currently permitted caps so capset never fails with EPERM.
    if (linux.errno(linux.syscall2(.capget, @intFromPtr(&hdr), @intFromPtr(&data))) == .SUCCESS) {
        data[0].permitted &= keep_mask;
        data[0].effective = data[0].permitted;
        data[0].inheritable = 0;
        data[1] = .{ .effective = 0, .permitted = 0, .inheritable = 0 };
    } else {
        data[0] = .{ .effective = keep_mask, .permitted = keep_mask, .inheritable = 0 };
    }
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
    return readRegularFileChecked(allocator, path, max_bytes, false, 0);
}

pub fn readRegularFileOwnedStrict(allocator: std.mem.Allocator, path: []const u8, max_bytes: usize, forbid_mode_mask: u32) ![]u8 {
    return readRegularFileChecked(allocator, path, max_bytes, true, forbid_mode_mask);
}

fn readRegularFileChecked(
    allocator: std.mem.Allocator,
    path: []const u8,
    max_bytes: usize,
    check_owner: bool,
    forbid_mode_mask: u32,
) ![]u8 {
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
    if (check_owner) {
        const my_uid = getUid();
        if (st.uid != my_uid and (my_uid == 0 or st.uid != 0)) return error.InsecurePermissions;
    }
    if (forbid_mode_mask != 0 and (st.perm() & forbid_mode_mask) != 0) return error.InsecurePermissions;
    if (st.size > max_bytes) return error.FileTooLarge;
    return readAllFd(allocator, fd, max_bytes);
}

pub const PinnedParent = struct {
    dirfd: posix.fd_t,
    canon_dir: []u8,
    base: []u8,

    pub fn deinit(self: *PinnedParent, allocator: std.mem.Allocator) void {
        closeFd(self.dirfd);
        allocator.free(self.canon_dir);
        allocator.free(self.base);
    }
};

pub fn fdPathAlloc(allocator: std.mem.Allocator, fd: posix.fd_t) ![]u8 {
    var link_name_buf: [64]u8 = undefined;
    const link_name = std.fmt.bufPrint(link_name_buf[0 .. link_name_buf.len - 1], "/proc/self/fd/{d}", .{fd}) catch return error.PathTooLong;
    link_name_buf[link_name.len] = 0;
    var out_buf: [std.fs.max_path_bytes]u8 = undefined;
    const rc = linux.readlink(link_name_buf[0..link_name.len :0], &out_buf, out_buf.len);
    if (linux.errno(rc) != .SUCCESS or rc == 0 or rc >= out_buf.len) return error.PathResolutionFailed;
    return allocator.dupe(u8, out_buf[0..rc]);
}

pub fn pinParentDirNoFollow(allocator: std.mem.Allocator, path: []const u8) !PinnedParent {
    if (path.len == 0 or std.mem.indexOfScalar(u8, path, 0) != null) return error.InvalidPath;
    const trimmed = std.mem.trimEnd(u8, path, "/");
    if (trimmed.len == 0) return error.InvalidPath;
    const base_raw = std.fs.path.basename(trimmed);
    if (base_raw.len == 0 or std.mem.eql(u8, base_raw, ".") or std.mem.eql(u8, base_raw, "..") or std.mem.indexOfScalar(u8, base_raw, '/') != null) {
        return error.InvalidPath;
    }
    const parent_raw = std.fs.path.dirname(trimmed) orelse ".";
    const is_abs = parent_raw.len > 0 and parent_raw[0] == '/';
    const start_z: [*:0]const u8 = if (is_abs) "/" else ".";
    const start_rc = linux.open(start_z, .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(start_rc) != .SUCCESS) return error.OpenFailed;
    var cur_fd: posix.fd_t = @intCast(start_rc);
    errdefer closeFd(cur_fd);

    var it = std.mem.splitScalar(u8, if (is_abs) parent_raw[1..] else parent_raw, '/');
    var seg_buf: [std.fs.max_name_bytes + 1]u8 = undefined;
    while (it.next()) |seg| {
        if (seg.len == 0 or std.mem.eql(u8, seg, ".")) continue;
        if (std.mem.eql(u8, seg, "..") or seg.len >= seg_buf.len) return error.InvalidPath;
        @memcpy(seg_buf[0..seg.len], seg);
        seg_buf[seg.len] = 0;
        const next_rc = linux.openat(
            cur_fd,
            seg_buf[0..seg.len :0],
            .{ .PATH = true, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true },
            0,
        );
        switch (linux.errno(next_rc)) {
            .SUCCESS => {},
            .LOOP, .NOTDIR => return error.SymlinkBlocked,
            .NOENT => return error.FileNotFound,
            .ACCES, .PERM => return error.AccessDenied,
            else => return error.OpenFailed,
        }
        closeFd(cur_fd);
        cur_fd = @intCast(next_rc);
    }

    const canon_dir = try fdPathAlloc(allocator, cur_fd);
    errdefer allocator.free(canon_dir);
    const base = try allocator.dupe(u8, base_raw);
    return .{ .dirfd = cur_fd, .canon_dir = canon_dir, .base = base };
}

pub fn openAtNoFollow(dirfd: posix.fd_t, name: []const u8, flags: linux.O, mode: linux.mode_t) !posix.fd_t {
    var name_buf: [std.fs.max_name_bytes + 1]u8 = undefined;
    if (name.len == 0 or name.len >= name_buf.len or std.mem.indexOfScalar(u8, name, '/') != null or std.mem.indexOfScalar(u8, name, 0) != null) {
        return error.InvalidPath;
    }
    @memcpy(name_buf[0..name.len], name);
    name_buf[name.len] = 0;
    var f = flags;
    f.NOFOLLOW = true;
    f.CLOEXEC = true;
    const rc = linux.openat(dirfd, name_buf[0..name.len :0], f, mode);
    switch (linux.errno(rc)) {
        .SUCCESS => {
            const fd: posix.fd_t = @intCast(rc);
            if (f.PATH) {
                const st = fstatFd(fd) orelse {
                    closeFd(fd);
                    return error.OpenFailed;
                };
                if (st.isLink()) {
                    closeFd(fd);
                    return error.SymlinkBlocked;
                }
            }
            return fd;
        },
        .NOENT => return error.FileNotFound,
        .EXIST => return error.PathAlreadyExists,
        .LOOP, .NOTDIR => return error.SymlinkBlocked,
        .ACCES, .PERM => return error.AccessDenied,
        else => return error.OpenFailed,
    }
}

pub fn renameAt(old_dirfd: posix.fd_t, old_name: []const u8, new_dirfd: posix.fd_t, new_name: []const u8) !void {
    var old_buf: [std.fs.max_name_bytes + 1]u8 = undefined;
    var new_buf: [std.fs.max_name_bytes + 1]u8 = undefined;
    if (old_name.len == 0 or old_name.len >= old_buf.len or new_name.len == 0 or new_name.len >= new_buf.len) return error.InvalidPath;
    if (std.mem.indexOfScalar(u8, old_name, '/') != null or std.mem.indexOfScalar(u8, new_name, '/') != null) return error.InvalidPath;
    if (std.mem.indexOfScalar(u8, old_name, 0) != null or std.mem.indexOfScalar(u8, new_name, 0) != null) return error.InvalidPath;
    @memcpy(old_buf[0..old_name.len], old_name);
    old_buf[old_name.len] = 0;
    @memcpy(new_buf[0..new_name.len], new_name);
    new_buf[new_name.len] = 0;
    const rc = linux.renameat(old_dirfd, old_buf[0..old_name.len :0], new_dirfd, new_buf[0..new_name.len :0]);
    if (linux.errno(rc) != .SUCCESS) return error.RenameFailed;
}

pub fn unlinkAt(dirfd: posix.fd_t, name: []const u8) void {
    var name_buf: [std.fs.max_name_bytes + 1]u8 = undefined;
    if (name.len == 0 or name.len >= name_buf.len or std.mem.indexOfScalar(u8, name, '/') != null or std.mem.indexOfScalar(u8, name, 0) != null) return;
    @memcpy(name_buf[0..name.len], name);
    name_buf[name.len] = 0;
    _ = linux.unlinkat(dirfd, name_buf[0..name.len :0], 0);
}

pub fn fchmodAtStrict(dirfd: posix.fd_t, name: []const u8, mode: u32) !void {
    var name_buf: [std.fs.max_name_bytes + 1]u8 = undefined;
    if (name.len == 0 or name.len >= name_buf.len or std.mem.indexOfScalar(u8, name, '/') != null or std.mem.indexOfScalar(u8, name, 0) != null) return error.InvalidPath;
    @memcpy(name_buf[0..name.len], name);
    name_buf[name.len] = 0;
    const rc = linux.fchmodat(dirfd, name_buf[0..name.len :0], mode & 0o777);
    if (linux.errno(rc) != .SUCCESS) return error.ChmodFailed;
}

pub const FileLock = struct {
    const LOCK_EX: i32 = 2;
    const LOCK_NB: i32 = 4;
    const LOCK_UN: i32 = 8;

    fd: posix.fd_t,

    pub fn acquireStrict(allocator: std.mem.Allocator, path: []const u8) !FileLock {
        const lock_path = try std.fmt.allocPrint(allocator, "{s}.lock", .{path});
        defer allocator.free(lock_path);
        var stack_buf: [std.fs.max_path_bytes]u8 = undefined;
        if (lock_path.len == 0 or lock_path.len >= stack_buf.len or std.mem.indexOfScalar(u8, lock_path, 0) != null) return error.NameTooLong;
        @memcpy(stack_buf[0..lock_path.len], lock_path);
        stack_buf[lock_path.len] = 0;
        const path_z: [*:0]const u8 = stack_buf[0..lock_path.len :0];
        const rc = linux.open(path_z, .{ .ACCMODE = .RDWR, .CREAT = true, .NOFOLLOW = true, .CLOEXEC = true }, 0o600);
        if (linux.errno(rc) != .SUCCESS) return error.LockFailed;
        const fd: posix.fd_t = @intCast(rc);
        const deadline = monoMs() + 1500;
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
            return error.LockTimeout;
        }
        return .{ .fd = fd };
    }

    pub fn acquire(allocator: std.mem.Allocator, path: []const u8) ?FileLock {
        return acquireStrict(allocator, path) catch null;
    }

    pub fn release(self: FileLock) void {
        _ = linux.flock(self.fd, LOCK_UN);
        closeFd(self.fd);
    }
};

pub fn killAndReap(pid: posix.pid_t) void {
    if (pid <= 1) return;
    const WEXITED: usize = 4;
    const WNOHANG: usize = 1;
    const WNOWAIT: usize = 0x01000000;
    var si: linux.siginfo_t = std.mem.zeroes(linux.siginfo_t);
    const probe0 = linux.syscall5(.waitid, 1, @intCast(pid), @intFromPtr(&si), WEXITED | WNOHANG | WNOWAIT, 0);
    if (linux.errno(probe0) == .CHILD) return;
    var status: i32 = 0;
    if (linux.errno(probe0) == .SUCCESS and @backingInt(si.signo) != 0) {
        _ = linux.kill(-pid, posix.SIG.KILL);
        while (linux.errno(linux.waitpid(pid, &status, linux.W.NOHANG)) == .INTR) {}
        return;
    }
    _ = linux.kill(-pid, posix.SIG.TERM);
    _ = linux.kill(pid, posix.SIG.TERM);
    var tries: usize = 0;
    while (tries < 5) : (tries += 1) {
        si = std.mem.zeroes(linux.siginfo_t);
        const prc = linux.syscall5(.waitid, 1, @intCast(pid), @intFromPtr(&si), WEXITED | WNOHANG | WNOWAIT, 0);
        const pe = linux.errno(prc);
        if (pe == .CHILD) return;
        if (pe == .SUCCESS and @backingInt(si.signo) != 0) break;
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

pub fn mkdirpNoFollow(path: []const u8) !void {
    if (path.len == 0 or std.mem.indexOfScalar(u8, path, 0) != null) return error.InvalidPath;
    const is_abs = path[0] == '/';
    const start_z: [*:0]const u8 = if (is_abs) "/" else ".";
    const start_rc = linux.open(start_z, .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(start_rc) != .SUCCESS) return error.OpenFailed;
    var cur_fd: posix.fd_t = @intCast(start_rc);
    defer closeFd(cur_fd);

    var it = std.mem.splitScalar(u8, if (is_abs) path[1..] else path, '/');
    var seg_buf: [std.fs.max_name_bytes + 1]u8 = undefined;
    while (it.next()) |seg| {
        if (seg.len == 0 or std.mem.eql(u8, seg, ".")) continue;
        if (std.mem.eql(u8, seg, "..") or seg.len >= seg_buf.len) return error.InvalidPath;
        @memcpy(seg_buf[0..seg.len], seg);
        seg_buf[seg.len] = 0;
        const seg_z: [*:0]const u8 = seg_buf[0..seg.len :0];
        var next_rc = linux.openat(cur_fd, seg_z, .{ .PATH = true, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
        if (linux.errno(next_rc) == .NOENT) {
            const mrc = linux.mkdirat(cur_fd, seg_z, 0o755);
            const me = linux.errno(mrc);
            if (me != .SUCCESS and me != .EXIST) return error.AccessDenied;
            next_rc = linux.openat(cur_fd, seg_z, .{ .PATH = true, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
        }
        switch (linux.errno(next_rc)) {
            .SUCCESS => {},
            .LOOP, .NOTDIR => return error.SymlinkBlocked,
            .ACCES, .PERM => return error.AccessDenied,
            else => return error.OpenFailed,
        }
        closeFd(cur_fd);
        cur_fd = @intCast(next_rc);
    }
}

pub fn writeFileAtomic(allocator: std.mem.Allocator, path: []const u8, data: []const u8, mode: u32) !void {
    const safe_mode = mode & 0o777;
    if (lstatPath(path)) |existing| {
        if (existing.isLink() or existing.isSock() or existing.isDir()) return error.AccessDenied;
    }
    if (std.fs.path.dirname(path)) |parent| {
        mkdirpNoFollow(parent) catch |err| switch (err) {
            error.SymlinkBlocked => return error.AccessDenied,
            else => return err,
        };
    }
    var pinned = try pinParentDirNoFollow(allocator, path);
    defer pinned.deinit(allocator);

    var rand_bytes: [8]u8 = undefined;
    randomBytes(&rand_bytes);
    const tmp_name = try std.fmt.allocPrint(allocator, ".knot-wr-{d}-{x}.tmp", .{
        getPid(),
        std.mem.readInt(u64, &rand_bytes, .big),
    });
    defer allocator.free(tmp_name);

    const fd = try openAtNoFollow(
        pinned.dirfd,
        tmp_name,
        .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true },
        safe_mode,
    );
    errdefer unlinkAt(pinned.dirfd, tmp_name);

    {
        defer closeFd(fd);
        try writeAllFd(fd, data);
        if (linux.errno(linux.fchmod(fd, safe_mode)) != .SUCCESS) return error.ChmodFailed;
        _ = linux.fsync(fd);
    }

    try renameAt(pinned.dirfd, tmp_name, pinned.dirfd, pinned.base);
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
        if (err == .AGAIN) {
            var pfd = [_]posix.pollfd{.{ .fd = fd, .events = posix.POLL.OUT, .revents = 0 }};
            const prc = linux.poll(&pfd, 1, 50);
            if (linux.errno(prc) == .INTR) continue;
            if ((pfd[0].revents & (posix.POLL.ERR | posix.POLL.HUP | posix.POLL.NVAL)) != 0) return error.WriteFailed;
            continue;
        }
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
        if (err == .AGAIN) {
            var pfd = [_]posix.pollfd{.{ .fd = fd, .events = posix.POLL.IN, .revents = 0 }};
            const prc = linux.poll(&pfd, 1, 50);
            if (linux.errno(prc) == .INTR) continue;
            if ((pfd[0].revents & (posix.POLL.ERR | posix.POLL.NVAL)) != 0) return error.ReadFailed;
            continue;
        }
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
        if (err == .AGAIN) {
            var pfd = [_]posix.pollfd{.{ .fd = fd, .events = posix.POLL.IN, .revents = 0 }};
            const prc = linux.poll(&pfd, 1, 50);
            if (linux.errno(prc) == .INTR) continue;
            if ((pfd[0].revents & (posix.POLL.ERR | posix.POLL.NVAL)) != 0) return error.ReadFailed;
            continue;
        }
        if (err != .SUCCESS) return error.ReadFailed;
        return rc;
    }
}

pub fn readAllFd(allocator: std.mem.Allocator, fd: posix.fd_t, max_bytes: usize) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var tmp: [8192]u8 = undefined;
    defer std.crypto.secureZero(u8, &tmp);
    while (out.items.len < max_bytes) {
        const want = @min(tmp.len, max_bytes - out.items.len);
        const n = try readSomeFd(fd, tmp[0..want]);
        if (n == 0) return out.toOwnedSlice(allocator);
        try out.appendSlice(allocator, tmp[0..n]);
    }
    var extra: [1]u8 = undefined;
    defer std.crypto.secureZero(u8, &extra);
    if ((try readSomeFd(fd, &extra)) > 0) return error.FileTooLarge;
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
        stripKnotSecretEnv();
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
    while (linux.errno(linux.waitpid(pid, &status, 0)) == .INTR) {}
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
        stripKnotSecretEnv();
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
    while (linux.errno(linux.waitpid(pid, &status, 0)) == .INTR) {}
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
