const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;
const compat = @import("../core/compat.zig");
const wire = @import("../mesh/wire.zig");
const qs = @import("../mesh/quic_session.zig");
const peer_mgr = @import("../mesh/peer_mgr.zig");
const forward = @import("forward.zig");

pub const Socks5Target = struct {
    host: []u8,
    port: u16,

    pub fn deinit(self: *Socks5Target, allocator: std.mem.Allocator) void {
        allocator.free(self.host);
    }

    pub fn formatHostPort(self: *const Socks5Target, allocator: std.mem.Allocator) ![]u8 {
        return std.fmt.allocPrint(allocator, "{s}:{d}", .{ self.host, self.port });
    }
};

/// Perform RFC 1928 SOCKS5 no-auth greeting + CONNECT request parsing on a client fd.
pub fn handshakeServer(allocator: std.mem.Allocator, fd: posix.socket_t) !Socks5Target {
    // 1. Greeting: VER(0x05) NMETHODS METHODS...
    var greet: [2]u8 = undefined;
    try readBlockingExact(fd, &greet);
    if (greet[0] != 0x05) return error.InvalidSocksVersion;
    var methods: [255]u8 = undefined;
    if (greet[1] > 0) try readBlockingExact(fd, methods[0..greet[1]]);

    // Reply: VER=5, METHOD=0x00 (no auth).
    try forward.writeNonblockWithRetry(fd, &[_]u8{ 0x05, 0x00 });

    // 2. Request: VER CMD RSV ATYP DST.ADDR DST.PORT
    var req_hdr: [4]u8 = undefined;
    try readBlockingExact(fd, &req_hdr);
    if (req_hdr[0] != 0x05 or req_hdr[1] != 0x01) {
        try sendReply(fd, 0x07);
        return error.UnsupportedSocksCommand;
    }

    const host = switch (req_hdr[3]) {
        0x01 => blk: {
            var ip4: [4]u8 = undefined;
            try readBlockingExact(fd, &ip4);
            break :blk try std.fmt.allocPrint(allocator, "{d}.{d}.{d}.{d}", .{ ip4[0], ip4[1], ip4[2], ip4[3] });
        },
        0x03 => blk: {
            var dlen: [1]u8 = undefined;
            try readBlockingExact(fd, &dlen);
            if (dlen[0] == 0) {
                try sendReply(fd, 0x08);
                return error.InvalidDomain;
            }
            const dom = try allocator.alloc(u8, dlen[0]);
            errdefer allocator.free(dom);
            try readBlockingExact(fd, dom);
            for (dom) |c| {
                const ok = std.ascii.isAlphanumeric(c) or c == '.' or c == '-' or c == '_';
                if (!ok) {
                    try sendReply(fd, 0x08);
                    return error.InvalidDomain;
                }
            }
            break :blk dom;
        },
        else => {
            try sendReply(fd, 0x08);
            return error.UnsupportedAddressType;
        },
    };
    errdefer allocator.free(host);

    var port_b: [2]u8 = undefined;
    try readBlockingExact(fd, &port_b);
    const port = std.mem.readInt(u16, &port_b, .big);
    if (port == 0) {
        try sendReply(fd, 0x05);
        return error.InvalidPort;
    }

    return .{ .host = host, .port = port };
}

pub fn sendReply(fd: posix.socket_t, rep: u8) !void {
    const reply = [_]u8{ 0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
    try forward.writeNonblockWithRetry(fd, &reply);
}

const ActiveSocksConn = struct {
    bridge: forward.QuicBridge,
};

/// Run a local SOCKS5 server forwarding every CONNECT over QUIC stream 0x40 to `sess`.
pub const Socks5Server = struct {
    allocator: std.mem.Allocator,
    listen_fd: posix.socket_t,
    port: u16,
    conns: std.ArrayList(ActiveSocksConn) = .empty,

    pub fn bind(allocator: std.mem.Allocator, host: []const u8, port: u16) !Socks5Server {
        const ip = if (std.mem.eql(u8, host, "localhost"))
            [4]u8{ 127, 0, 0, 1 }
        else
            wire.parseIpv4Literal(host) orelse return error.AccessDenied;
        if (ip[0] != 127) return error.AccessDenied;
        const b = try forward.bindTcpListener(host, port);
        return .{
            .allocator = allocator,
            .listen_fd = b.fd,
            .port = b.port,
        };
    }

    pub fn deinit(self: *Socks5Server) void {
        for (self.conns.items) |c| compat.closeFd(c.bridge.local_fd);
        self.conns.deinit(self.allocator);
        compat.closeFd(self.listen_fd);
    }

    const MAX_SOCKS_CONNS: usize = 64;

    pub fn tick(self: *Socks5Server, mgr: *peer_mgr.PeerManager, sess: *qs.PeerSession) void {
        const cid_key = wire.cidKey(sess.local_cid);
        while (forward.acceptTcpNonblock(self.listen_fd)) |cfd| {
            const cur = mgr.sessions.get(cid_key) orelse {
                compat.closeFd(cfd);
                return;
            };
            if (self.conns.items.len >= MAX_SOCKS_CONNS) {
                compat.closeFd(cfd);
                continue;
            }
            var target = handshakeServer(self.allocator, cfd) catch {
                compat.closeFd(cfd);
                continue;
            };
            defer target.deinit(self.allocator);
            const target_str = target.formatHostPort(self.allocator) catch {
                compat.closeFd(cfd);
                continue;
            };
            defer self.allocator.free(target_str);

            const sid = forward.openProxyStream(self.allocator, mgr, cur, "tcp", target_str, 5000) catch {
                sendReply(cfd, 0x05) catch {};
                compat.closeFd(cfd);
                continue;
            };
            const live = mgr.sessions.get(cid_key) orelse {
                compat.closeFd(cfd);
                return;
            };
            sendReply(cfd, 0x00) catch {
                live.transport.closeStream(sid) catch {};
                compat.closeFd(cfd);
                continue;
            };
            self.conns.append(self.allocator, .{ .bridge = .{ .local_fd = cfd, .sid = sid } }) catch {
                live.transport.closeStream(sid) catch {};
                compat.closeFd(cfd);
            };
        }

        const live = mgr.sessions.get(cid_key) orelse return;
        var i: usize = 0;
        while (i < self.conns.items.len) {
            if (!self.conns.items[i].bridge.pumpOnce(live)) {
                compat.closeFd(self.conns.items[i].bridge.local_fd);
                _ = self.conns.orderedRemove(i);
            } else {
                i += 1;
            }
        }
    }
};

fn readBlockingExact(fd: posix.socket_t, buf: []u8) !void {
    var off: usize = 0;
    const deadline = compat.monoMs() + 3000;
    while (off < buf.len) {
        const rc = linux.read(fd, buf[off..].ptr, buf.len - off);
        const e = linux.errno(rc);
        if (e == .AGAIN) {
            if (compat.monoMs() >= deadline) return error.Timeout;
            _ = wire.pollFdReadable(fd, 10);
            continue;
        }
        if (e == .INTR) continue;
        if (e != .SUCCESS or rc == 0) return error.UnexpectedEof;
        off += rc;
    }
}
