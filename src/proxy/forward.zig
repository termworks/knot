const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;
const compat = @import("../core/compat.zig");
const wire = @import("../mesh/wire.zig");
const qs = @import("../mesh/quic_session.zig");
const peer_mgr = @import("../mesh/peer_mgr.zig");

const ProxyState = enum {
    awaiting_header,
    streaming,
    done,
};

pub const ActiveProxyStream = struct {
    allocator: std.mem.Allocator,
    session: *qs.PeerSession,
    stream_id: u64,
    state: ProxyState = .awaiting_header,
    rx_buf: std.ArrayList(u8) = .empty,
    tcp_fd: posix.socket_t = -1,

    pub fn init(allocator: std.mem.Allocator, session: *qs.PeerSession, stream_id: u64) !*ActiveProxyStream {
        const s = try allocator.create(ActiveProxyStream);
        s.* = .{
            .allocator = allocator,
            .session = session,
            .stream_id = stream_id,
        };
        return s;
    }

    pub fn deinit(self: *ActiveProxyStream) void {
        self.rx_buf.deinit(self.allocator);
        if (self.tcp_fd >= 0) compat.closeFd(self.tcp_fd);
        self.allocator.destroy(self);
    }

    pub fn tick(self: *ActiveProxyStream, mgr: *peer_mgr.PeerManager) bool {
        if (self.state == .done) return false;

        var tmp: [16384]u8 = undefined;
        var stream_eof = false;
        while (true) {
            const n = self.session.transport.receiveFromStream(self.stream_id, &tmp) catch |err| {
                if (err == error.StreamClosed) stream_eof = true;
                break;
            };
            if (n == 0) break;
            if (self.state == .awaiting_header) {
                self.rx_buf.appendSlice(self.allocator, tmp[0..n]) catch break;
            } else if (self.state == .streaming and self.tcp_fd >= 0) {
                compat.writeAllFd(self.tcp_fd, tmp[0..n]) catch {
                    self.state = .done;
                    break;
                };
            }
        }

        if (self.state == .awaiting_header) {
            if (wire.tryPopFrameFromBuffer(self.allocator, &self.rx_buf, 64 * 1024) catch null) |hdr| {
                defer self.allocator.free(hdr);
                self.handleHeader(mgr, hdr) catch |err| {
                    const emsg = std.fmt.allocPrint(self.allocator, "{{\"ok\":false,\"error\":\"{s}\"}}", .{@errorName(err)}) catch "{\"ok\":false}";
                    defer if (emsg.len > 12) self.allocator.free(emsg);
                    wire.writeFrameQuic(&self.session.transport, self.stream_id, emsg) catch {};
                    self.session.transport.closeStream(self.stream_id) catch {};
                    self.state = .done;
                    return false;
                };
                if (self.rx_buf.items.len > 0 and self.tcp_fd >= 0) {
                    compat.writeAllFd(self.tcp_fd, self.rx_buf.items) catch {};
                    self.rx_buf.clearRetainingCapacity();
                }
            }
        }

        if (self.state == .streaming and self.tcp_fd >= 0) {
            if (stream_eof) {
                _ = linux.shutdown(self.tcp_fd, posix.SHUT.WR);
            }
            var sent_any = false;
            while (true) {
                const rc = linux.read(self.tcp_fd, &tmp, tmp.len);
                const e = linux.errno(rc);
                if (e == .AGAIN or e == .INTR) break;
                if (e != .SUCCESS or rc == 0) {
                    if (sent_any) break;
                    self.session.transport.closeStream(self.stream_id) catch {};
                    self.state = .done;
                    break;
                }
                self.session.transport.sendOnStream(self.stream_id, tmp[0..rc]) catch {
                    self.state = .done;
                    break;
                };
                sent_any = true;
            }
        }

        return self.state != .done;
    }

    fn handleHeader(self: *ActiveProxyStream, mgr: *peer_mgr.PeerManager, raw: []const u8) !void {
        const parsed = try std.json.parseFromSlice(std.json.Value, self.allocator, raw, .{});
        defer parsed.deinit();
        if (parsed.value != .object) return error.InvalidProxyHeader;
        const obj = parsed.value.object;

        const kind = getStr(obj, "kind") orelse "tcp";
        const peer = mgr.roster.findPeerByDid(self.session.peer_did);

        var target_host: []const u8 = "127.0.0.1";
        var target_port: u16 = 0;

        if (std.mem.eql(u8, kind, "expose")) {
            const svc = getStr(obj, "service") orelse return error.MissingService;
            var cap_buf: [160]u8 = undefined;
            const cap = try std.fmt.bufPrint(&cap_buf, "expose:{s}", .{svc});
            if (peer) |p| {
                if (!p.allowsCapability(mgr.config, cap) and !p.allowsCapability(mgr.config, "proxy")) {
                    return error.AccessDenied;
                }
            }
            var found_port: ?u16 = null;
            for (mgr.config.exposes.items) |ex| {
                if (std.mem.eql(u8, ex.name, svc)) {
                    found_port = ex.local_port;
                    break;
                }
            }
            target_port = found_port orelse return error.ServiceNotExposed;
        } else {
            if (peer) |p| {
                if (!p.allowsCapability(mgr.config, "proxy")) return error.AccessDenied;
            }
            const target = getStr(obj, "target") orelse return error.MissingTarget;
            const hp = try wire.parseHostPort(target, 80);
            target_host = hp.host;
            target_port = hp.port;
        }

        self.tcp_fd = try connectTcpIpv4(target_host, target_port);
        try wire.writeFrameQuic(&self.session.transport, self.stream_id, "{\"ok\":true}");
        self.state = .streaming;
    }
};

pub fn bindTcpListener(host: []const u8, port: u16) !struct { fd: posix.socket_t, port: u16 } {
    const rc = linux.socket(posix.AF.INET, posix.SOCK.STREAM | posix.SOCK.CLOEXEC | posix.SOCK.NONBLOCK, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SocketFailed;
    const fd: posix.socket_t = @intCast(rc);
    errdefer compat.closeFd(fd);

    var reuse: c_int = 1;
    _ = linux.setsockopt(fd, posix.SOL.SOCKET, posix.SO.REUSEADDR, std.mem.asBytes(&reuse).ptr, @sizeOf(c_int));

    const sin = try wire.parseIpv4Sockaddr(host, port);
    if (linux.errno(linux.bind(fd, @ptrCast(&sin), @sizeOf(posix.sockaddr.in))) != .SUCCESS) return error.BindFailed;
    if (linux.errno(linux.listen(fd, 64)) != .SUCCESS) return error.ListenFailed;

    var actual: posix.sockaddr.storage = std.mem.zeroes(posix.sockaddr.storage);
    var actual_len: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
    if (linux.errno(linux.getsockname(fd, @ptrCast(&actual), &actual_len)) != .SUCCESS) return error.GetsocknameFailed;
    const asin: *const posix.sockaddr.in = @ptrCast(@alignCast(&actual));
    return .{ .fd = fd, .port = std.mem.bigToNative(u16, asin.port) };
}

pub fn acceptTcpNonblock(listen_fd: posix.socket_t) ?posix.socket_t {
    var addr: posix.sockaddr.storage = undefined;
    var addr_len: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
    const rc = linux.accept4(listen_fd, @ptrCast(&addr), &addr_len, posix.SOCK.CLOEXEC | posix.SOCK.NONBLOCK);
    if (linux.errno(rc) != .SUCCESS) return null;
    return @intCast(rc);
}

pub fn connectTcpIpv4(host: []const u8, port: u16) !posix.socket_t {
    const rc = linux.socket(posix.AF.INET, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SocketFailed;
    const fd: posix.socket_t = @intCast(rc);
    errdefer compat.closeFd(fd);

    const sin = try wire.parseIpv4Sockaddr(host, port);
    if (linux.errno(linux.connect(fd, @ptrCast(&sin), @sizeOf(posix.sockaddr.in))) != .SUCCESS) {
        return error.ConnectFailed;
    }
    setNonBlock(fd);
    return fd;
}

/// Open a QUIC proxy stream (0x40) to `target` (e.g. "127.0.0.1:8080") or exposed service.
pub fn openProxyStream(
    allocator: std.mem.Allocator,
    mgr: *peer_mgr.PeerManager,
    sess: *qs.PeerSession,
    kind: []const u8,
    target_or_service: []const u8,
    timeout_ms: u32,
) !u64 {
    const sid = try sess.transport.openStream();
    try sess.transport.sendOnStream(sid, &[_]u8{@backingInt(wire.StreamKind.proxy)});

    var hdr: std.ArrayList(u8) = .empty;
    defer hdr.deinit(allocator);
    try hdr.appendSlice(allocator, "{\"kind\":");
    try wire.jsonEscapeAppend(allocator, &hdr, kind);
    if (std.mem.eql(u8, kind, "expose")) {
        try hdr.appendSlice(allocator, ",\"service\":");
    } else {
        try hdr.appendSlice(allocator, ",\"target\":");
    }
    try wire.jsonEscapeAppend(allocator, &hdr, target_or_service);
    try hdr.append(allocator, '}');
    try wire.writeFrameQuic(&sess.transport, sid, hdr.items);

    var rx_buf: std.ArrayList(u8) = .empty;
    defer rx_buf.deinit(allocator);
    const deadline = compat.nowMs() + @as(i64, timeout_ms);
    var tmp: [4096]u8 = undefined;

    while (compat.nowMs() < deadline) {
        try mgr.tick(5);
        while (true) {
            const n = sess.transport.receiveFromStream(sid, &tmp) catch break;
            if (n == 0) break;
            try rx_buf.appendSlice(allocator, tmp[0..n]);
        }
        if (try wire.tryPopFrameFromBuffer(allocator, &rx_buf, 64 * 1024)) |resp| {
            defer allocator.free(resp);
            const parsed = try std.json.parseFromSlice(std.json.Value, allocator, resp, .{});
            defer parsed.deinit();
            if (parsed.value == .object) {
                if (parsed.value.object.get("ok")) |ok| {
                    if (ok == .bool and ok.bool) return sid;
                }
            }
            return error.ProxyRejected;
        }
    }
    return error.ProxyTimeout;
}

/// Bridge one local TCP socket full-duplex to an open QUIC proxy stream (0x40).
pub fn pumpTcpAndQuicOnce(tcp_fd: posix.socket_t, sess: *qs.PeerSession, sid: u64) bool {
    var tmp: [16384]u8 = undefined;
    while (true) {
        const rc = linux.read(tcp_fd, &tmp, tmp.len);
        const e = linux.errno(rc);
        if (e == .AGAIN or e == .INTR) break;
        if (e != .SUCCESS or rc == 0) {
            sess.transport.closeStream(sid) catch {};
            return false;
        }
        sess.transport.sendOnStream(sid, tmp[0..rc]) catch return false;
    }
    while (true) {
        const n = sess.transport.receiveFromStream(sid, &tmp) catch |err| {
            if (err == error.StreamClosed) return false;
            break;
        };
        if (n == 0) break;
        compat.writeAllFd(tcp_fd, tmp[0..n]) catch return false;
    }
    return true;
}

/// Send an L4 UDP proxy datagram (0x02 + flow_id + payload) over QUIC DATAGRAMs.
pub fn sendUdpProxyDatagram(allocator: std.mem.Allocator, sess: *qs.PeerSession, flow_id: u32, payload: []const u8) !void {
    const buf = try allocator.alloc(u8, 5 + payload.len);
    defer allocator.free(buf);
    buf[0] = @backingInt(wire.DatagramKind.udp_proxy);
    std.mem.writeInt(u32, buf[1..5], flow_id, .big);
    @memcpy(buf[5..], payload);
    try sess.transport.sendDatagram(buf);
}

// Perform proxy stream header handshake over a daemon-bridged raw QUIC stream fd.
pub fn openProxyOverFd(
    allocator: std.mem.Allocator,
    stream_fd: posix.socket_t,
    kind: []const u8,
    target_or_service: []const u8,
) !void {
    var hdr: std.ArrayList(u8) = .empty;
    defer hdr.deinit(allocator);
    try hdr.appendSlice(allocator, "{\"kind\":");
    try wire.jsonEscapeAppend(allocator, &hdr, kind);
    if (std.mem.eql(u8, kind, "expose")) {
        try hdr.appendSlice(allocator, ",\"service\":");
    } else {
        try hdr.appendSlice(allocator, ",\"target\":");
    }
    try wire.jsonEscapeAppend(allocator, &hdr, target_or_service);
    try hdr.append(allocator, '}');
    try wire.writeFrameFd(stream_fd, hdr.items);

    const resp = try wire.readFrameFd(allocator, stream_fd, 64 * 1024);
    defer allocator.free(resp);
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, resp, .{});
    defer parsed.deinit();
    if (parsed.value == .object) {
        if (parsed.value.object.get("ok")) |ok| {
            if (ok == .bool and ok.bool) {
                setNonBlock(stream_fd);
                return;
            }
        }
    }
    return error.ProxyRejected;
}

// Bridge a local TCP fd and a daemon-bridged QUIC stream fd full-duplex (non-blocking).
pub fn pumpFdPairOnce(tcp_fd: posix.socket_t, stream_fd: posix.socket_t) bool {
    var tmp: [16384]u8 = undefined;
    var rounds: usize = 0;
    while (rounds < 8) : (rounds += 1) {
        const rc = linux.read(tcp_fd, &tmp, tmp.len);
        const e = linux.errno(rc);
        if (e == .AGAIN or e == .INTR) break;
        if (e != .SUCCESS or rc == 0) return false;
        compat.writeAllFd(stream_fd, tmp[0..rc]) catch return false;
    }
    rounds = 0;
    while (rounds < 8) : (rounds += 1) {
        const rc = linux.read(stream_fd, &tmp, tmp.len);
        const e = linux.errno(rc);
        if (e == .AGAIN or e == .INTR) break;
        if (e != .SUCCESS or rc == 0) return false;
        compat.writeAllFd(tcp_fd, tmp[0..rc]) catch return false;
    }
    return true;
}

fn setNonBlock(fd: posix.fd_t) void {
    const cur = linux.fcntl(fd, posix.F.GETFL, @as(usize, 0));
    if (linux.errno(cur) == .SUCCESS) {
        _ = linux.fcntl(fd, posix.F.SETFL, cur | 0o4000);
    }
}

fn getStr(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = obj.get(key) orelse return null;
    if (v != .string) return null;
    return v.string;
}
