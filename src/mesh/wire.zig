const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;
const libfast = @import("libfast");
const compat = @import("../core/compat.zig");

pub const QuicTransport = libfast.quic_transport.QuicTransport;

pub const StreamKind = enum(u8) {
    ctrl = 0x00,
    ssh = 0x10,
    pipe = 0x20,
    proxy = 0x40,
    relay = 0x50,

    pub fn fromByte(b: u8) ?StreamKind {
        return std.enums.fromInt(StreamKind, b);
    }
};

pub const DatagramKind = enum(u8) {
    vpn = 0x01,
    udp_proxy = 0x02,

    pub fn fromByte(b: u8) ?DatagramKind {
        return std.enums.fromInt(DatagramKind, b);
    }
};

// First-byte packet dispatch ranges on the unified UDP port:
// 0x00..0x3F -> STUN / ICE (libdice, RFC 5389)
// 0x40..0x7F -> QUIC 1-RTT Short Header (libfast)
// 0xC1 / 0xC2 / 0xC3 -> knot PQ 1-RTT mutual auth handshake (+ MTU-safe chunking)
// 0xD1..0xDF -> libmesh discovery / signaling / relay control
pub const PACKET_CLIENT_HELLO: u8 = 0xC1;
pub const PACKET_SERVER_HELLO: u8 = 0xC2;
pub const PACKET_HANDSHAKE_FRAG: u8 = 0xC3;
pub const PACKET_MESH_SIGNAL: u8 = 0xD1;
pub const HANDSHAKE_MAGIC = [3]u8{ 'K', 'N', 'T' };
pub const HANDSHAKE_FRAG_HDR_LEN: usize = 10;
pub const HANDSHAKE_FRAG_MAX: usize = 1150;
pub const HANDSHAKE_MAX_FRAGS: usize = 32;
pub const CONN_ID_LEN: usize = 8;

pub const PathKind = enum {
    direct,
    ice,
    relay,
    http3,

    pub fn asStr(self: PathKind) []const u8 {
        return switch (self) {
            .direct => "direct",
            .ice => "ice",
            .relay => "relay",
            .http3 => "http3",
        };
    }
};

pub fn createUdpSocket() !posix.socket_t {
    const rc = linux.socket(posix.AF.INET, posix.SOCK.DGRAM | posix.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SocketFailed;
    const fd: posix.socket_t = @intCast(rc);
    var reuse: c_int = 1;
    _ = linux.setsockopt(fd, posix.SOL.SOCKET, posix.SO.REUSEADDR, std.mem.asBytes(&reuse).ptr, @sizeOf(c_int));
    var buf_sz: c_int = 4 * 1024 * 1024;
    _ = linux.setsockopt(fd, posix.SOL.SOCKET, posix.SO.RCVBUF, std.mem.asBytes(&buf_sz).ptr, @sizeOf(c_int));
    _ = linux.setsockopt(fd, posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&buf_sz).ptr, @sizeOf(c_int));
    return fd;
}

pub fn bindUdpSocket(host: []const u8, port: u16) !struct { fd: posix.socket_t, bound_port: u16, addr: posix.sockaddr.storage } {
    const fd = try createUdpSocket();
    errdefer compat.closeFd(fd);

    const addr_in = try parseIpv4Sockaddr(host, port);
    const rc = linux.bind(fd, @ptrCast(&addr_in), @sizeOf(posix.sockaddr.in));
    if (linux.errno(rc) != .SUCCESS) return error.BindFailed;

    var actual: posix.sockaddr.storage = std.mem.zeroes(posix.sockaddr.storage);
    var actual_len: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
    if (linux.errno(linux.getsockname(fd, @ptrCast(&actual), &actual_len)) != .SUCCESS) {
        return error.GetsocknameFailed;
    }
    const sin: *const posix.sockaddr.in = @ptrCast(@alignCast(&actual));
    return .{
        .fd = fd,
        .bound_port = std.mem.bigToNative(u16, sin.port),
        .addr = actual,
    };
}

pub fn parseHostPort(spec: []const u8, default_port: u16) !struct { host: []const u8, port: u16 } {
    const trimmed = std.mem.trim(u8, spec, " \t\r\n");
    if (trimmed.len == 0) return error.InvalidAddress;
    if (std.mem.lastIndexOfScalar(u8, trimmed, ':')) |colon| {
        const host = trimmed[0..colon];
        const port_str = trimmed[colon + 1 ..];
        const port = try std.fmt.parseInt(u16, port_str, 10);
        return .{ .host = if (host.len == 0) "0.0.0.0" else host, .port = port };
    }
    return .{ .host = trimmed, .port = default_port };
}

pub fn parseIpv4Sockaddr(host: []const u8, port: u16) !posix.sockaddr.in {
    const ip = try resolveIpv4Host(host);
    return .{
        .family = posix.AF.INET,
        .port = std.mem.nativeToBig(u16, port),
        .addr = std.mem.nativeToBig(u32, (@as(u32, ip[0]) << 24) | (@as(u32, ip[1]) << 16) | (@as(u32, ip[2]) << 8) | @as(u32, ip[3])),
    };
}

pub fn resolveIpv4Host(host: []const u8) ![4]u8 {
    if (std.mem.eql(u8, host, "localhost")) return .{ 127, 0, 0, 1 };
    if (std.mem.eql(u8, host, "0.0.0.0") or std.mem.eql(u8, host, "*")) return .{ 0, 0, 0, 0 };

    if (parseIpv4Literal(host)) |lit| return lit;

    // Resolve via libc getaddrinfo for DNS hostnames (e.g. hive.bresilla.com).
    var host_buf: [256]u8 = undefined;
    if (host.len >= host_buf.len) return error.InvalidAddress;
    @memcpy(host_buf[0..host.len], host);
    host_buf[host.len] = 0;

    var hints: std.c.addrinfo = std.mem.zeroes(std.c.addrinfo);
    hints.family = posix.AF.INET;
    hints.socktype = posix.SOCK.DGRAM;

    var res: ?*std.c.addrinfo = null;
    if (std.c.getaddrinfo(host_buf[0..host.len :0], null, &hints, &res) != @as(std.c.EAI, @fromBackingInt(@intCast(0)))) {
        return error.ResolveFailed;
    }
    defer if (res) |r| std.c.freeaddrinfo(r);

    var cur = res;
    while (cur) |ai| : (cur = ai.next) {
        if (ai.family == posix.AF.INET and ai.addr != null) {
            const sin: *const posix.sockaddr.in = @ptrCast(@alignCast(ai.addr.?));
            const ip_n = std.mem.bigToNative(u32, sin.addr);
            return .{
                @intCast((ip_n >> 24) & 0xff),
                @intCast((ip_n >> 16) & 0xff),
                @intCast((ip_n >> 8) & 0xff),
                @intCast(ip_n & 0xff),
            };
        }
    }
    return error.ResolveFailed;
}

pub fn parseIpv4Literal(s: []const u8) ?[4]u8 {
    var out: [4]u8 = undefined;
    var it = std.mem.splitScalar(u8, s, '.');
    var i: usize = 0;
    while (it.next()) |part| {
        if (i >= 4) return null;
        out[i] = std.fmt.parseInt(u8, part, 10) catch return null;
        i += 1;
    }
    if (i != 4) return null;
    return out;
}

pub fn sockaddrToStorage(sin: posix.sockaddr.in) posix.sockaddr.storage {
    var storage: posix.sockaddr.storage = std.mem.zeroes(posix.sockaddr.storage);
    const dst: *posix.sockaddr.in = @ptrCast(@alignCast(&storage));
    dst.* = sin;
    return storage;
}

pub fn formatStorage(allocator: std.mem.Allocator, storage: posix.sockaddr.storage) ![]u8 {
    if (storage.family == posix.AF.INET) {
        const sin: *const posix.sockaddr.in = @ptrCast(@alignCast(&storage));
        const ip = std.mem.bigToNative(u32, sin.addr);
        const port = std.mem.bigToNative(u16, sin.port);
        return std.fmt.allocPrint(allocator, "{d}.{d}.{d}.{d}:{d}", .{
            (ip >> 24) & 0xff,
            (ip >> 16) & 0xff,
            (ip >> 8) & 0xff,
            ip & 0xff,
            port,
        });
    }
    return allocator.dupe(u8, "unknown");
}

pub fn sendtoStorage(fd: posix.socket_t, data: []const u8, dest: posix.sockaddr.storage) !usize {
    const addr_len: posix.socklen_t = switch (dest.family) {
        posix.AF.INET => @sizeOf(posix.sockaddr.in),
        posix.AF.INET6 => @sizeOf(posix.sockaddr.in6),
        else => @sizeOf(posix.sockaddr.storage),
    };
    while (true) {
        const rc = linux.sendto(fd, data.ptr, data.len, 0, @ptrCast(&dest), addr_len);
        switch (linux.errno(rc)) {
            .SUCCESS => return rc,
            .INTR => continue,
            .AGAIN => return error.WouldBlock,
            .CONNREFUSED => return error.ConnectionRefused,
            else => return error.SendFailed,
        }
    }
}

pub fn recvfromStorage(fd: posix.socket_t, buf: []u8, nonblocking: bool) !struct { len: usize, src: posix.sockaddr.storage } {
    var src: posix.sockaddr.storage = std.mem.zeroes(posix.sockaddr.storage);
    var src_len: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
    const flags: u32 = if (nonblocking) posix.MSG.DONTWAIT else 0;
    while (true) {
        const rc = linux.recvfrom(fd, buf.ptr, buf.len, flags, @ptrCast(&src), &src_len);
        switch (linux.errno(rc)) {
            .SUCCESS => return .{ .len = rc, .src = src },
            .INTR => continue,
            .AGAIN => return error.WouldBlock,
            .CONNREFUSED => return error.ConnectionRefused,
            else => return error.RecvFailed,
        }
    }
}

pub fn pollFdReadable(fd: posix.fd_t, timeout_ms: i32) bool {
    var fds = [_]posix.pollfd{.{
        .fd = fd,
        .events = posix.POLL.IN,
        .revents = 0,
    }};
    const rc = linux.poll(&fds, 1, timeout_ms);
    return linux.errno(rc) == .SUCCESS and rc > 0 and (fds[0].revents & posix.POLL.IN) != 0;
}

pub fn writeFrameFd(fd: posix.fd_t, payload: []const u8) !void {
    if (payload.len > 16 * 1024 * 1024) return error.FrameTooLarge;
    var hdr: [4]u8 = undefined;
    std.mem.writeInt(u32, &hdr, @intCast(payload.len), .big);
    try compat.writeAllFd(fd, &hdr);
    if (payload.len > 0) try compat.writeAllFd(fd, payload);
}

pub fn readFrameFd(allocator: std.mem.Allocator, fd: posix.fd_t, max_bytes: usize) ![]u8 {
    var hdr: [4]u8 = undefined;
    try compat.readExactFd(fd, &hdr);
    const len: usize = std.mem.readInt(u32, &hdr, .big);
    if (len > max_bytes) return error.FrameTooLarge;
    const out = try allocator.alloc(u8, len);
    errdefer allocator.free(out);
    if (len > 0) try compat.readExactFd(fd, out);
    return out;
}

pub fn writeFrameQuic(transport: *QuicTransport, stream_id: u64, payload: []const u8) !void {
    if (payload.len > 16 * 1024 * 1024) return error.FrameTooLarge;
    var hdr: [4]u8 = undefined;
    std.mem.writeInt(u32, &hdr, @intCast(payload.len), .big);
    try transport.sendOnStream(stream_id, &hdr);
    if (payload.len > 0) try transport.sendOnStream(stream_id, payload);
}

pub fn tryPopFrameFromBuffer(allocator: std.mem.Allocator, buf: *std.ArrayList(u8), max_bytes: usize) !?[]u8 {
    if (buf.items.len < 4) return null;
    const len: usize = std.mem.readInt(u32, buf.items[0..4], .big);
    if (len > max_bytes) return error.FrameTooLarge;
    if (buf.items.len < 4 + len) return null;
    const out = try allocator.dupe(u8, buf.items[4 .. 4 + len]);
    const rem = buf.items.len - (4 + len);
    if (rem > 0) {
        std.mem.copyForwards(u8, buf.items[0..rem], buf.items[4 + len ..]);
    }
    buf.items.len = rem;
    return out;
}

pub fn jsonEscapeAppend(allocator: std.mem.Allocator, out: *std.ArrayList(u8), s: []const u8) !void {
    try out.append(allocator, '"');
    for (s) |ch| {
        switch (ch) {
            '"' => try out.appendSlice(allocator, "\\\""),
            '\\' => try out.appendSlice(allocator, "\\\\"),
            '\n' => try out.appendSlice(allocator, "\\n"),
            '\r' => try out.appendSlice(allocator, "\\r"),
            '\t' => try out.appendSlice(allocator, "\\t"),
            else => {
                if (ch < 0x20) {
                    var esc: [6]u8 = undefined;
                    const txt = std.fmt.bufPrint(&esc, "\\u00{x:0>2}", .{ch}) catch unreachable;
                    try out.appendSlice(allocator, txt);
                } else {
                    try out.append(allocator, ch);
                }
            },
        }
    }
    try out.append(allocator, '"');
}

pub fn sendHandshakeChunked(fd: posix.socket_t, payload: []const u8, msg_id: u32, dest: posix.sockaddr.storage) !void {
    if (payload.len <= HANDSHAKE_FRAG_MAX) {
        _ = try sendtoStorage(fd, payload, dest);
        return;
    }
    const total = (payload.len + HANDSHAKE_FRAG_MAX - 1) / HANDSHAKE_FRAG_MAX;
    if (total > HANDSHAKE_MAX_FRAGS) return error.HandshakeTooLarge;

    var pkt: [HANDSHAKE_FRAG_HDR_LEN + HANDSHAKE_FRAG_MAX]u8 = undefined;
    pkt[0] = PACKET_HANDSHAKE_FRAG;
    @memcpy(pkt[1..4], &HANDSHAKE_MAGIC);
    std.mem.writeInt(u32, pkt[4..8], msg_id, .big);
    pkt[9] = @intCast(total);

    var idx: usize = 0;
    while (idx < total) : (idx += 1) {
        const start = idx * HANDSHAKE_FRAG_MAX;
        const end = @min(start + HANDSHAKE_FRAG_MAX, payload.len);
        const chunk = payload[start..end];
        pkt[8] = @intCast(idx);
        @memcpy(pkt[HANDSHAKE_FRAG_HDR_LEN .. HANDSHAKE_FRAG_HDR_LEN + chunk.len], chunk);
        _ = try sendtoStorage(fd, pkt[0 .. HANDSHAKE_FRAG_HDR_LEN + chunk.len], dest);
    }
}

pub const HandshakeReassembler = struct {
    const MAX_SLOTS = 16;

    const Slot = struct {
        msg_id: u32,
        total: u8,
        mask: u32 = 0,
        created_ms: i64,
        chunks: [HANDSHAKE_MAX_FRAGS]?[]u8 = @splat(null),

        fn deinit(self: *Slot, allocator: std.mem.Allocator) void {
            for (&self.chunks) |*c| {
                if (c.*) |buf| {
                    allocator.free(buf);
                    c.* = null;
                }
            }
        }
    };

    allocator: std.mem.Allocator,
    slots: std.ArrayList(Slot) = .empty,

    pub fn init(allocator: std.mem.Allocator) HandshakeReassembler {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *HandshakeReassembler) void {
        for (self.slots.items) |*s| s.deinit(self.allocator);
        self.slots.deinit(self.allocator);
    }

    pub fn feed(self: *HandshakeReassembler, data: []const u8) !?[]u8 {
        if (data.len <= HANDSHAKE_FRAG_HDR_LEN) return null;
        if (data[0] != PACKET_HANDSHAKE_FRAG) return null;
        if (!std.mem.eql(u8, data[1..4], &HANDSHAKE_MAGIC)) return null;

        const msg_id = std.mem.readInt(u32, data[4..8], .big);
        const idx = data[8];
        const total = data[9];
        if (total == 0 or total > HANDSHAKE_MAX_FRAGS or idx >= total) return null;

        const now = compat.nowMs();
        var i: usize = 0;
        while (i < self.slots.items.len) {
            if (now - self.slots.items[i].created_ms > 6000) {
                self.slots.items[i].deinit(self.allocator);
                _ = self.slots.orderedRemove(i);
            } else {
                i += 1;
            }
        }

        var slot_idx: ?usize = null;
        for (self.slots.items, 0..) |s, si| {
            if (s.msg_id == msg_id and s.total == total) {
                slot_idx = si;
                break;
            }
        }
        if (slot_idx == null) {
            if (self.slots.items.len >= MAX_SLOTS) {
                self.slots.items[0].deinit(self.allocator);
                _ = self.slots.orderedRemove(0);
            }
            try self.slots.append(self.allocator, .{
                .msg_id = msg_id,
                .total = total,
                .created_ms = now,
            });
            slot_idx = self.slots.items.len - 1;
        }

        const si = slot_idx.?;
        const s = &self.slots.items[si];
        if (s.chunks[idx] == null) {
            s.chunks[idx] = try self.allocator.dupe(u8, data[HANDSHAKE_FRAG_HDR_LEN..]);
            s.mask |= (@as(u32, 1) << @intCast(idx));
        }

        const full_mask: u32 = if (total == 32) std.math.maxInt(u32) else (@as(u32, 1) << @intCast(total)) - 1;
        if (s.mask != full_mask) return null;

        var total_len: usize = 0;
        for (0..total) |ci| total_len += s.chunks[ci].?.len;
        const out = try self.allocator.alloc(u8, total_len);
        var pos: usize = 0;
        for (0..total) |ci| {
            const c = s.chunks[ci].?;
            @memcpy(out[pos .. pos + c.len], c);
            pos += c.len;
        }
        s.deinit(self.allocator);
        _ = self.slots.orderedRemove(si);
        return out;
    }
};

test "wire host:port parsing, frame pop, and handshake chunk reassembly" {
    const allocator = std.testing.allocator;
    const p = try parseHostPort("127.0.0.1:7443", 7443);
    try std.testing.expectEqualStrings("127.0.0.1", p.host);
    try std.testing.expectEqual(@as(u16, 7443), p.port);

    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(allocator);
    var hdr: [4]u8 = undefined;
    std.mem.writeInt(u32, &hdr, 5, .big);
    try buf.appendSlice(allocator, &hdr);
    try buf.appendSlice(allocator, "hello");
    const frame = (try tryPopFrameFromBuffer(allocator, &buf, 1024)).?;
    defer allocator.free(frame);
    try std.testing.expectEqualStrings("hello", frame);
    try std.testing.expectEqual(@as(usize, 0), buf.items.len);

    // Out-of-order reassembly of a 6500-byte PQ handshake payload.
    const big = try allocator.alloc(u8, 6500);
    defer allocator.free(big);
    for (big, 0..) |*b, idx| b.* = @intCast((idx * 37) & 0xff);

    const a = try bindUdpSocket("127.0.0.1", 0);
    defer compat.closeFd(a.fd);
    const b = try bindUdpSocket("127.0.0.1", 0);
    defer compat.closeFd(b.fd);
    try sendHandshakeChunked(a.fd, big, 0x12345678, b.addr);

    var reasm = HandshakeReassembler.init(allocator);
    defer reasm.deinit();
    var rbuf: [2048]u8 = undefined;
    var assembled: ?[]u8 = null;
    while (pollFdReadable(b.fd, 50)) {
        const pkt = try recvfromStorage(b.fd, &rbuf, true);
        if (try reasm.feed(rbuf[0..pkt.len])) |done| {
            assembled = done;
            break;
        }
    }
    try std.testing.expect(assembled != null);
    defer allocator.free(assembled.?);
    try std.testing.expectEqualSlices(u8, big, assembled.?);
}
