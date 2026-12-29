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

const SocksConnState = enum {
    awaiting_greeting,
    awaiting_request,
    awaiting_proxy_ack,
    bridging,
};

const ActiveSocksConn = struct {
    state: SocksConnState = .awaiting_greeting,
    local_fd: posix.socket_t,
    started_ms: i64,
    rx_buf: [512]u8 = undefined,
    rx_len: usize = 0,
    sid: u64 = 0,
    ack_buf: [1024]u8 = undefined,
    ack_len: usize = 0,
    bridge: forward.QuicBridge = .{ .local_fd = -1, .sid = 0 },
};

/// Run a non-blocking local SOCKS5 server forwarding every CONNECT over QUIC stream 0x40 to `sess`.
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
        for (self.conns.items) |c| compat.closeFd(c.local_fd);
        self.conns.deinit(self.allocator);
        compat.closeFd(self.listen_fd);
    }

    const MAX_SOCKS_CONNS: usize = 64;
    const HANDSHAKE_TIMEOUT_MS: i64 = 5_000;

    fn closeConn(self: *Socks5Server, live: ?*qs.PeerSession, idx: usize) void {
        const c = self.conns.items[idx];
        if (c.state == .awaiting_proxy_ack or c.state == .bridging) {
            if (live) |s| s.transport.closeStream(c.sid) catch {};
        }
        compat.closeFd(c.local_fd);
        _ = self.conns.orderedRemove(idx);
    }

    fn readNonblockInto(fd: posix.socket_t, buf: []u8, len: *usize) enum { ok, eof, err } {
        if (len.* >= buf.len) return .ok;
        const rc = linux.read(fd, buf[len.*..].ptr, buf.len - len.*);
        const e = linux.errno(rc);
        if (e == .AGAIN or e == .INTR) return .ok;
        if (e != .SUCCESS) return .err;
        if (rc == 0) return .eof;
        len.* += rc;
        return .ok;
    }

    pub fn tick(self: *Socks5Server, mgr: *peer_mgr.PeerManager, sess: *qs.PeerSession) void {
        const cid_key = wire.cidKey(sess.local_cid);
        const now = compat.monoMs();
        var accepted: usize = 0;
        while (accepted < 8) : (accepted += 1) {
            const cfd = forward.acceptTcpNonblock(self.listen_fd) orelse break;
            if (self.conns.items.len >= MAX_SOCKS_CONNS) {
                compat.closeFd(cfd);
                continue;
            }
            self.conns.append(self.allocator, .{
                .local_fd = cfd,
                .started_ms = now,
            }) catch {
                compat.closeFd(cfd);
            };
        }

        const live = mgr.sessions.get(cid_key) orelse return;
        var i: usize = 0;
        while (i < self.conns.items.len) {
            const c = &self.conns.items[i];
            if (c.state != .bridging and (now - c.started_ms) > HANDSHAKE_TIMEOUT_MS) {
                self.closeConn(live, i);
                continue;
            }
            switch (c.state) {
                .awaiting_greeting => {
                    const r = readNonblockInto(c.local_fd, &c.rx_buf, &c.rx_len);
                    if (r != .ok) {
                        self.closeConn(live, i);
                        continue;
                    }
                    if (c.rx_len >= 2) {
                        if (c.rx_buf[0] != 0x05) {
                            self.closeConn(live, i);
                            continue;
                        }
                        const need: usize = 2 + @as(usize, c.rx_buf[1]);
                        if (c.rx_len >= need) {
                            forward.writeNonblockWithRetry(c.local_fd, &[_]u8{ 0x05, 0x00 }) catch {
                                self.closeConn(live, i);
                                continue;
                            };
                            const rem = c.rx_len - need;
                            if (rem > 0) std.mem.copyForwards(u8, c.rx_buf[0..rem], c.rx_buf[need..c.rx_len]);
                            c.rx_len = rem;
                            c.state = .awaiting_request;
                        }
                    }
                    i += 1;
                },
                .awaiting_request => {
                    const r = readNonblockInto(c.local_fd, &c.rx_buf, &c.rx_len);
                    if (r != .ok) {
                        self.closeConn(live, i);
                        continue;
                    }
                    if (c.rx_len >= 4) {
                        if (c.rx_buf[0] != 0x05 or c.rx_buf[1] != 0x01) {
                            sendReply(c.local_fd, 0x07) catch {};
                            self.closeConn(live, i);
                            continue;
                        }
                        const atyp = c.rx_buf[3];
                        var target_buf: [300]u8 = undefined;
                        var target_str: ?[]const u8 = null;
                        var need: usize = 0;
                        if (atyp == 0x01) {
                            need = 4 + 4 + 2;
                            if (c.rx_len >= need) {
                                const port = std.mem.readInt(u16, c.rx_buf[8..10], .big);
                                if (port == 0) {
                                    sendReply(c.local_fd, 0x05) catch {};
                                    self.closeConn(live, i);
                                    continue;
                                }
                                target_str = std.fmt.bufPrint(&target_buf, "{d}.{d}.{d}.{d}:{d}", .{
                                    c.rx_buf[4], c.rx_buf[5], c.rx_buf[6], c.rx_buf[7], port,
                                }) catch null;
                            }
                        } else if (atyp == 0x03) {
                            if (c.rx_len >= 5) {
                                const dlen: usize = c.rx_buf[4];
                                if (dlen == 0) {
                                    sendReply(c.local_fd, 0x08) catch {};
                                    self.closeConn(live, i);
                                    continue;
                                }
                                need = 5 + dlen + 2;
                                if (c.rx_len >= need) {
                                    const dom = c.rx_buf[5 .. 5 + dlen];
                                    const dom_ok = std.mem.eql(u8, dom, "localhost") or wire.parseIpv4Literal(dom) != null;
                                    const port = std.mem.readInt(u16, c.rx_buf[5 + dlen ..][0..2], .big);
                                    if (!dom_ok or port == 0) {
                                        sendReply(c.local_fd, if (!dom_ok) 0x08 else 0x05) catch {};
                                        self.closeConn(live, i);
                                        continue;
                                    }
                                    target_str = std.fmt.bufPrint(&target_buf, "{s}:{d}", .{ dom, port }) catch null;
                                }
                            }
                        } else {
                            sendReply(c.local_fd, 0x08) catch {};
                            self.closeConn(live, i);
                            continue;
                        }

                        if (target_str) |tstr| {
                            const sid = live.transport.openStream() catch {
                                sendReply(c.local_fd, 0x05) catch {};
                                self.closeConn(live, i);
                                continue;
                            };
                            var hdr: std.ArrayList(u8) = .empty;
                            defer hdr.deinit(self.allocator);
                            const send_ok = blk: {
                                hdr.appendSlice(self.allocator, "{\"kind\":\"tcp\",\"target\":") catch break :blk false;
                                wire.jsonEscapeAppend(self.allocator, &hdr, tstr) catch break :blk false;
                                hdr.append(self.allocator, '}') catch break :blk false;
                                live.sendOnStreamNonblock(sid, &[_]u8{@backingInt(wire.StreamKind.proxy)}) catch break :blk false;
                                live.writeFrameNonblock(sid, hdr.items) catch break :blk false;
                                break :blk true;
                            };
                            if (!send_ok) {
                                live.transport.closeStream(sid) catch {};
                                sendReply(c.local_fd, 0x05) catch {};
                                self.closeConn(live, i);
                                continue;
                            }
                            const rem = c.rx_len - need;
                            if (rem > 0) std.mem.copyForwards(u8, c.rx_buf[0..rem], c.rx_buf[need..c.rx_len]);
                            c.rx_len = rem;
                            c.sid = sid;
                            c.ack_len = 0;
                            c.state = .awaiting_proxy_ack;
                        }
                    }
                    i += 1;
                },
                .awaiting_proxy_ack => {
                    if (c.ack_len < c.ack_buf.len) {
                        const n = live.transport.receiveFromStream(c.sid, c.ack_buf[c.ack_len..]) catch |err| {
                            if (err == error.StreamClosed or err == error.StreamNotFound) {
                                sendReply(c.local_fd, 0x05) catch {};
                                self.closeConn(live, i);
                                continue;
                            }
                            i += 1;
                            continue;
                        };
                        c.ack_len += n;
                    }
                    if (c.ack_len >= 4) {
                        const plen = std.mem.readInt(u32, c.ack_buf[0..4], .big);
                        if (plen == 0 or plen > c.ack_buf.len - 4) {
                            sendReply(c.local_fd, 0x05) catch {};
                            self.closeConn(live, i);
                            continue;
                        }
                        if (c.ack_len >= 4 + plen) {
                            const body = c.ack_buf[4 .. 4 + plen];
                            var ok = false;
                            if (std.json.parseFromSlice(std.json.Value, self.allocator, body, .{})) |parsed| {
                                defer parsed.deinit();
                                if (parsed.value == .object) {
                                    if (parsed.value.object.get("ok")) |ov| {
                                        if (ov == .bool and ov.bool) ok = true;
                                    }
                                }
                            } else |_| {}
                            if (!ok) {
                                sendReply(c.local_fd, 0x05) catch {};
                                self.closeConn(live, i);
                                continue;
                            }
                            sendReply(c.local_fd, 0x00) catch {
                                self.closeConn(live, i);
                                continue;
                            };
                            // Preserve any server-speaks-first banner bytes received immediately after the JSON ack.
                            const ack_extra = c.ack_len - (4 + plen);
                            if (ack_extra > 0) {
                                forward.writeNonblockWithRetry(c.local_fd, c.ack_buf[4 + plen .. c.ack_len]) catch {
                                    self.closeConn(live, i);
                                    continue;
                                };
                            }
                            // Forward any client bytes pipelined right after the SOCKS5 CONNECT request.
                            if (c.rx_len > 0) {
                                live.sendOnStreamNonblock(c.sid, c.rx_buf[0..c.rx_len]) catch {
                                    self.closeConn(live, i);
                                    continue;
                                };
                                c.rx_len = 0;
                            }
                            c.bridge = .{ .local_fd = c.local_fd, .sid = c.sid };
                            c.state = .bridging;
                        }
                    }
                    i += 1;
                },
                .bridging => {
                    if (!c.bridge.pumpOnce(live)) {
                        self.closeConn(live, i);
                    } else {
                        i += 1;
                    }
                },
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
