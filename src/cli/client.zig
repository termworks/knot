const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;
const compat = @import("../core/compat.zig");
const wire = @import("../mesh/wire.zig");

const UCred = extern struct {
    pid: i32,
    uid: u32,
    gid: u32,
};

fn isSharedDir(p: []const u8) bool {
    const clean = std.mem.trimEnd(u8, p, "/");
    return clean.len == 0 or
        std.mem.eql(u8, clean, "/tmp") or
        std.mem.eql(u8, clean, "/var/tmp") or
        std.mem.eql(u8, clean, "/dev/shm") or
        std.mem.eql(u8, clean, "/run");
}

fn hasDotDotSegment(p: []const u8) bool {
    var it = std.mem.splitScalar(u8, p, '/');
    while (it.next()) |seg| {
        if (std.mem.eql(u8, seg, "..")) return true;
    }
    return false;
}

pub fn bindUnixSocket(path: []const u8) !posix.socket_t {
    return bindUnixSocketMode(path, false);
}

fn normalizeVarRun(path: []const u8, buf: *[std.fs.max_path_bytes]u8) []const u8 {
    if (std.mem.startsWith(u8, path, "/var/run/")) {
        return std.fmt.bufPrint(buf, "/run/{s}", .{path["/var/run/".len..]}) catch path;
    }
    return path;
}

pub fn bindUnixSocketMode(path: []const u8, allow_group: bool) !posix.socket_t {
    if (path.len == 0 or path[0] != '/' or std.mem.indexOfScalar(u8, path, 0) != null or hasDotDotSegment(path)) {
        return error.InvalidRuntimeDir;
    }
    var norm_buf: [std.fs.max_path_bytes]u8 = undefined;
    const norm_path = normalizeVarRun(path, &norm_buf);
    if (std.fs.path.dirname(norm_path)) |parent| {
        if (isSharedDir(parent)) return error.InvalidRuntimeDir;
        const old_dir_mask = compat.setUmask(if (allow_group) 0o027 else 0o077);
        compat.mkdirp(parent) catch |err| {
            _ = compat.setUmask(old_dir_mask);
            return err;
        };
        _ = compat.setUmask(old_dir_mask);
        var pinned = compat.pinParentDirNoFollow(std.heap.page_allocator, norm_path) catch return error.InvalidRuntimeDir;
        defer pinned.deinit(std.heap.page_allocator);
        if (isSharedDir(pinned.canon_dir)) return error.InvalidRuntimeDir;
        const st = compat.fstatFd(pinned.dirfd) orelse return error.InvalidRuntimeDir;
        if (!st.isDir() or (st.perm() & 0o0002) != 0) return error.InvalidRuntimeDir;
        if (st.uid != compat.getUid()) return error.InvalidRuntimeDir;
        try compat.chmodStrict(pinned.canon_dir, if (allow_group) 0o750 else 0o700);
    } else {
        return error.InvalidRuntimeDir;
    }
    if (compat.lstatPath(norm_path)) |existing| {
        if (!existing.isSock() or existing.isLink()) return error.InvalidPath;
        compat.deleteFile(norm_path);
    }

    const rc = linux.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.CLOEXEC | posix.SOCK.NONBLOCK, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SocketFailed;
    const fd: posix.socket_t = @intCast(rc);
    errdefer compat.closeFd(fd);

    var addr = makeUnixAddr(norm_path) catch return error.PathTooLong;
    const old_mask = compat.setUmask(if (allow_group) 0o017 else 0o077);
    const brc = linux.bind(fd, @ptrCast(&addr), @sizeOf(posix.sockaddr.un));
    _ = compat.setUmask(old_mask);
    if (linux.errno(brc) != .SUCCESS) return error.BindFailed;
    try compat.chmodStrict(norm_path, if (allow_group) 0o660 else 0o600);

    const lrc = linux.listen(fd, 32);
    if (linux.errno(lrc) != .SUCCESS) return error.ListenFailed;
    return fd;
}

pub const AcceptedIpc = struct {
    fd: posix.socket_t,
    uid: u32,
};

pub fn acceptUnixVerified(listen_fd: posix.socket_t, allow_root: bool) !?posix.socket_t {
    return acceptUnixVerifiedMode(listen_fd, allow_root, false);
}

pub fn acceptUnixVerifiedMode(listen_fd: posix.socket_t, allow_root: bool, allow_group: bool) !?posix.socket_t {
    const acc = (try acceptUnixVerifiedCred(listen_fd, allow_root, allow_group)) orelse return null;
    return acc.fd;
}

pub fn acceptUnixVerifiedCred(listen_fd: posix.socket_t, allow_root: bool, allow_group: bool) !?AcceptedIpc {
    var addr: posix.sockaddr.un = undefined;
    var addr_len: posix.socklen_t = @sizeOf(posix.sockaddr.un);
    const rc = linux.accept4(listen_fd, @ptrCast(&addr), &addr_len, posix.SOCK.CLOEXEC | posix.SOCK.NONBLOCK);
    switch (linux.errno(rc)) {
        .SUCCESS => {},
        .AGAIN => return null,
        else => return error.AcceptFailed,
    }
    const client_fd: posix.socket_t = @intCast(rc);

    // Enforce SO_PEERCRED: same UID, root (if allow_root), or same GID (if allow_group).
    var cred: UCred = std.mem.zeroes(UCred);
    var cred_len: posix.socklen_t = @sizeOf(UCred);
    const gopt = linux.getsockopt(client_fd, posix.SOL.SOCKET, posix.SO.PEERCRED, std.mem.asBytes(&cred).ptr, &cred_len);
    if (linux.errno(gopt) != .SUCCESS) {
        compat.closeFd(client_fd);
        return error.PeerCredFailed;
    }
    const my_uid = compat.getUid();
    const my_gid = compat.getGid();
    const uid_ok = (cred.uid == my_uid) or (allow_root and cred.uid == 0);
    const gid_ok = allow_group and (cred.gid == my_gid);
    if (!uid_ok and !gid_ok) {
        compat.closeFd(client_fd);
        return error.PeerUnauthorized;
    }

    // Set 2s read/write socket timeouts on accepted IPC clients.
    const tv = posix.timeval{ .sec = 2, .usec = 0 };
    _ = linux.setsockopt(client_fd, posix.SOL.SOCKET, posix.SO.RCVTIMEO, std.mem.asBytes(&tv).ptr, @sizeOf(posix.timeval));
    _ = linux.setsockopt(client_fd, posix.SOL.SOCKET, posix.SO.SNDTIMEO, std.mem.asBytes(&tv).ptr, @sizeOf(posix.timeval));
    return .{ .fd = client_fd, .uid = cred.uid };
}

pub fn connectUnixSocket(path: []const u8) !posix.socket_t {
    if (path.len == 0 or std.mem.indexOfScalar(u8, path, 0) != null or hasDotDotSegment(path)) {
        return error.InvalidRuntimeDir;
    }
    var norm_buf: [std.fs.max_path_bytes]u8 = undefined;
    const norm_path = normalizeVarRun(path, &norm_buf);
    const my_uid = compat.getUid();
    var pinned = compat.pinParentDirNoFollow(std.heap.page_allocator, norm_path) catch |err| switch (err) {
        error.FileNotFound => return error.DaemonNotRunning,
        else => return error.InvalidRuntimeDir,
    };
    defer pinned.deinit(std.heap.page_allocator);

    if (isSharedDir(pinned.canon_dir)) return error.InvalidRuntimeDir;
    const is_system_sock = std.mem.eql(u8, pinned.canon_dir, "/run/knot");
    const pst = compat.fstatFd(pinned.dirfd) orelse return error.DaemonNotRunning;
    if (!pst.isDir() or (pst.perm() & 0o0002) != 0) return error.InvalidRuntimeDir;

    var canon_sock_buf: [std.fs.max_path_bytes]u8 = undefined;
    const canon_sock = std.fmt.bufPrint(&canon_sock_buf, "{s}/{s}", .{ std.mem.trimEnd(u8, pinned.canon_dir, "/"), pinned.base }) catch return error.PathTooLong;
    const sst = compat.lstatPath(canon_sock) orelse return error.DaemonNotRunning;
    if (!sst.isSock() or sst.isLink()) return error.InvalidPath;

    const parent_ok = (pst.uid == my_uid) or (pst.uid == 0) or (is_system_sock and pst.uid == sst.uid and (pst.perm() & 0o007) == 0);
    const sock_ok = (sst.uid == my_uid) or (sst.uid == 0) or (is_system_sock and sst.uid == pst.uid);
    if (!parent_ok or !sock_ok) return error.PeerUnauthorized;

    const rc = linux.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SocketFailed;
    const fd: posix.socket_t = @intCast(rc);
    errdefer compat.closeFd(fd);

    var addr = makeUnixAddr(canon_sock) catch return error.PathTooLong;
    const crc = linux.connect(fd, @ptrCast(&addr), @sizeOf(posix.sockaddr.un));
    if (linux.errno(crc) != .SUCCESS) return error.DaemonNotRunning;

    // Verify daemon peer identity via SO_PEERCRED before sending any RPC or TTY traffic.
    var cred: UCred = std.mem.zeroes(UCred);
    var cred_len: posix.socklen_t = @sizeOf(UCred);
    const gopt = linux.getsockopt(fd, posix.SOL.SOCKET, posix.SO.PEERCRED, std.mem.asBytes(&cred).ptr, &cred_len);
    if (linux.errno(gopt) != .SUCCESS) return error.PeerCredFailed;
    const server_uid_ok = (cred.uid == my_uid) or (cred.uid == 0) or (is_system_sock and cred.uid == sst.uid);
    if (!server_uid_ok) return error.PeerUnauthorized;
    return fd;
}

pub fn callDaemon(allocator: std.mem.Allocator, sock_path: []const u8, request_json: []const u8) ![]u8 {
    const fd = try connectUnixSocket(sock_path);
    defer compat.closeFd(fd);
    const tv = posix.timeval{ .sec = 65, .usec = 0 };
    _ = linux.setsockopt(fd, posix.SOL.SOCKET, posix.SO.RCVTIMEO, std.mem.asBytes(&tv).ptr, @sizeOf(posix.timeval));
    _ = linux.setsockopt(fd, posix.SOL.SOCKET, posix.SO.SNDTIMEO, std.mem.asBytes(&tv).ptr, @sizeOf(posix.timeval));
    try wire.writeFrameFd(fd, request_json);
    return wire.readFrameFd(allocator, fd, 8 * 1024 * 1024);
}

pub const OpenedDaemonStream = struct {
    fd: posix.socket_t,
    endpoint: []u8,
    peer_did: []u8,
    is_hop: bool = false,

    pub fn deinit(self: *OpenedDaemonStream, allocator: std.mem.Allocator) void {
        compat.closeFd(self.fd);
        allocator.free(self.endpoint);
        allocator.free(self.peer_did);
    }
};

// Open a raw multiplexed QUIC stream bridged through the live daemon's NAT-punched socket.
pub fn openDaemonStream(
    allocator: std.mem.Allocator,
    sock_path: []const u8,
    peer_q: []const u8,
    kind: wire.StreamKind,
) !OpenedDaemonStream {
    return openDaemonStreamWithCap(allocator, sock_path, peer_q, kind, "");
}

pub fn openDaemonStreamWithCap(
    allocator: std.mem.Allocator,
    sock_path: []const u8,
    peer_q: []const u8,
    kind: wire.StreamKind,
    cap: []const u8,
) !OpenedDaemonStream {
    const fd = try connectUnixSocket(sock_path);
    errdefer compat.closeFd(fd);

    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(allocator);
    try req.appendSlice(allocator, "{\"call\":\"stream.open\",\"arg\":{\"peer\":");
    try wire.jsonEscapeAppend(allocator, &req, peer_q);
    var kbuf: [16]u8 = undefined;
    try req.appendSlice(allocator, ",\"kind\":");
    try req.appendSlice(allocator, try std.fmt.bufPrint(&kbuf, "{d}", .{@backingInt(kind)}));
    if (cap.len > 0) {
        try req.appendSlice(allocator, ",\"cap\":");
        try wire.jsonEscapeAppend(allocator, &req, cap);
    }
    try req.appendSlice(allocator, "}}");

    try wire.writeFrameFd(fd, req.items);
    const resp = try wire.readFrameFdTimeout(allocator, fd, 64 * 1024, 15_000, null);
    defer allocator.free(resp);

    if (daemonReplyError(allocator, resp)) |err_msg| {
        defer allocator.free(err_msg);
        return error.DaemonStreamFailed;
    }

    var ep: []u8 = try allocator.dupe(u8, peer_q);
    errdefer allocator.free(ep);
    var pdid: []u8 = try allocator.dupe(u8, "");
    errdefer allocator.free(pdid);
    var is_hop = false;
    if (std.json.parseFromSlice(std.json.Value, allocator, resp, .{})) |parsed| {
        defer parsed.deinit();
        if (parsed.value == .object) {
            if (parsed.value.object.get("result")) |res| {
                if (res == .array and res.array.items.len > 0 and res.array.items[0] == .object) {
                    if (res.array.items[0].object.get("endpoint")) |ev| {
                        if (ev == .string and ev.string.len > 0) {
                            allocator.free(ep);
                            ep = try allocator.dupe(u8, ev.string);
                        }
                    }
                    if (res.array.items[0].object.get("peer_did")) |dv| {
                        if (dv == .string and dv.string.len > 0) {
                            allocator.free(pdid);
                            pdid = try allocator.dupe(u8, dv.string);
                        }
                    }
                    if (res.array.items[0].object.get("path")) |pv| {
                        if (pv == .string and std.mem.startsWith(u8, pv.string, "hop:")) {
                            is_hop = true;
                        }
                    }
                }
            }
        }
    } else |_| {}

    return .{ .fd = fd, .endpoint = ep, .peer_did = pdid, .is_hop = is_hop };
}

// Return owned error string if the daemon replied with {"ok":false,"error":"..."}.
pub fn daemonReplyError(allocator: std.mem.Allocator, resp_json: []const u8) ?[]u8 {
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, resp_json, .{}) catch return null;
    defer parsed.deinit();
    if (parsed.value != .object) return null;
    if (parsed.value.object.get("ok")) |ok_v| {
        if (ok_v == .bool and ok_v.bool) return null;
    }
    if (parsed.value.object.get("error")) |err_v| {
        if (err_v == .string) return allocator.dupe(u8, err_v.string) catch null;
    }
    return allocator.dupe(u8, "daemon request failed") catch null;
}

fn makeUnixAddr(path: []const u8) !posix.sockaddr.un {
    var addr: posix.sockaddr.un = std.mem.zeroes(posix.sockaddr.un);
    addr.family = posix.AF.UNIX;
    if (path.len == 0 or path.len >= addr.path.len) return error.PathTooLong;
    if (std.mem.indexOfScalar(u8, path, 0) != null) return error.InvalidPath;
    @memcpy(addr.path[0..path.len], path);
    addr.path[path.len] = 0;
    return addr;
}

test "unix socket SO_PEERCRED framed round-trip" {
    const allocator = std.testing.allocator;
    const dir = "/tmp/knot-unix-ipc-test";
    const path = "/tmp/knot-unix-ipc-test/knot.sock";
    defer compat.deleteTree(dir);

    const srv = try bindUnixSocket(path);
    defer compat.closeFd(srv);

    const cli = try connectUnixSocket(path);
    defer compat.closeFd(cli);

    const accepted = (try acceptUnixVerified(srv, true)).?;
    defer compat.closeFd(accepted);

    try wire.writeFrameFd(cli, "{\"call\":\"id\"}");
    _ = wire.pollFdReadable(accepted, 100);
    const req = try wire.readFrameFd(allocator, accepted, 4096);
    defer allocator.free(req);
    try std.testing.expectEqualStrings("{\"call\":\"id\"}", req);
}

test "hardening: bindUnixSocketMode rejects shared world-writable parent dir" {
    try std.testing.expectError(error.InvalidRuntimeDir, bindUnixSocket("/tmp/knot-shared-reject.sock"));
    try std.testing.expectError(error.InvalidRuntimeDir, bindUnixSocket("./knot-relative-reject.sock"));
    try std.testing.expectError(error.InvalidRuntimeDir, connectUnixSocket("/run/knot/../../tmp/evil/knot.sock"));
}
