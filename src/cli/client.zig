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
    return std.mem.eql(u8, p, "/tmp") or std.mem.eql(u8, p, "/var/tmp") or std.mem.eql(u8, p, "/run") or std.mem.eql(u8, p, "/");
}

pub fn bindUnixSocket(path: []const u8) !posix.socket_t {
    return bindUnixSocketMode(path, false);
}

pub fn bindUnixSocketMode(path: []const u8, allow_group: bool) !posix.socket_t {
    if (std.fs.path.dirname(path)) |parent| {
        try compat.mkdirp(parent);
        const st = compat.lstatPath(parent) orelse return error.InvalidRuntimeDir;
        if (!st.isDir() or st.isLink()) return error.InvalidRuntimeDir;
        if (!isSharedDir(parent)) {
            const my_uid = compat.getUid();
            if (st.uid != my_uid) return error.InvalidRuntimeDir;
            compat.chmod(parent, if (allow_group) 0o750 else 0o700);
        }
    }
    if (compat.lstatPath(path)) |existing| {
        if (!existing.isSock()) return error.InvalidPath;
        compat.deleteFile(path);
    }

    const rc = linux.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.CLOEXEC | posix.SOCK.NONBLOCK, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SocketFailed;
    const fd: posix.socket_t = @intCast(rc);
    errdefer compat.closeFd(fd);

    var addr = makeUnixAddr(path) catch return error.PathTooLong;
    const old_mask = compat.setUmask(if (allow_group) 0o017 else 0o077);
    const brc = linux.bind(fd, @ptrCast(&addr), @sizeOf(posix.sockaddr.un));
    _ = compat.setUmask(old_mask);
    if (linux.errno(brc) != .SUCCESS) return error.BindFailed;
    try compat.chmodStrict(path, if (allow_group) 0o660 else 0o600);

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
    const rc = linux.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SocketFailed;
    const fd: posix.socket_t = @intCast(rc);
    errdefer compat.closeFd(fd);

    var addr = makeUnixAddr(path) catch return error.PathTooLong;
    const crc = linux.connect(fd, @ptrCast(&addr), @sizeOf(posix.sockaddr.un));
    if (linux.errno(crc) != .SUCCESS) return error.DaemonNotRunning;
    return fd;
}

pub fn callDaemon(allocator: std.mem.Allocator, sock_path: []const u8, request_json: []const u8) ![]u8 {
    const fd = try connectUnixSocket(sock_path);
    defer compat.closeFd(fd);
    try wire.writeFrameFd(fd, request_json);
    return wire.readFrameFd(allocator, fd, 8 * 1024 * 1024);
}

pub const OpenedDaemonStream = struct {
    fd: posix.socket_t,
    endpoint: []u8,

    pub fn deinit(self: *OpenedDaemonStream, allocator: std.mem.Allocator) void {
        compat.closeFd(self.fd);
        allocator.free(self.endpoint);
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
    const resp = try wire.readFrameFd(allocator, fd, 64 * 1024);
    defer allocator.free(resp);

    if (daemonReplyError(allocator, resp)) |err_msg| {
        defer allocator.free(err_msg);
        return error.DaemonStreamFailed;
    }

    var ep: []u8 = try allocator.dupe(u8, peer_q);
    errdefer allocator.free(ep);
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
                }
            }
        }
    } else |_| {}

    return .{ .fd = fd, .endpoint = ep };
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
    const path = "/tmp/knot-unix-ipc-test.sock";
    defer compat.deleteFile(path);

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
