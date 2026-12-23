const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;
const libfast = @import("libfast");
const compat = @import("../core/compat.zig");

pub const QuicTransport = libfast.quic_transport.QuicTransport;

pub const StreamKind = enum(u8) {
    ctrl = 0x00,
    shell = 0x10,
    pipe = 0x20,
    proxy = 0x40,
    relay = 0x50,
    bridge = 0x60,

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
pub const PACKET_RENDEZVOUS: u8 = 0xD2;
pub const RENDEZVOUS_REQ: u8 = 0x01;
pub const RENDEZVOUS_REP: u8 = 0x02;
pub const RENDEZVOUS_HDR_LEN: usize = 34;
pub const HANDSHAKE_MAGIC = [3]u8{ 'K', 'N', 'T' };
pub const HANDSHAKE_FRAG_HDR_LEN: usize = 10;
pub const HANDSHAKE_FRAG_MAX: usize = 1150;
pub const HANDSHAKE_MAX_FRAGS: usize = 32;
pub const CONN_ID_LEN: usize = 8;

pub fn cidKey(cid: [CONN_ID_LEN]u8) u64 {
    return std.mem.readInt(u64, &cid, .big);
}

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

pub const SrcKey = struct {
    ip: [16]u8 = @splat(0),
    port: u16 = 0,
    family: u16 = 0,

    pub fn fromStorage(s: posix.sockaddr.storage) SrcKey {
        var out: SrcKey = .{ .family = s.family };
        if (s.family == posix.AF.INET) {
            const sin: *const posix.sockaddr.in = @ptrCast(@alignCast(&s));
            const ip_bytes: [4]u8 = @bitCast(sin.addr);
            @memcpy(out.ip[0..4], &ip_bytes);
            out.port = std.mem.bigToNative(u16, sin.port);
        } else if (s.family == posix.AF.INET6) {
            const sin6: *const posix.sockaddr.in6 = @ptrCast(@alignCast(&s));
            out.ip = sin6.addr;
            out.port = std.mem.bigToNative(u16, sin6.port);
        }
        return out;
    }

    pub fn eql(a: SrcKey, b: SrcKey) bool {
        return a.family == b.family and a.port == b.port and std.mem.eql(u8, &a.ip, &b.ip);
    }

    pub fn sameIp(a: SrcKey, b: SrcKey) bool {
        return a.family == b.family and std.mem.eql(u8, &a.ip, &b.ip);
    }
};

pub const GlobalRateLimiter = struct {
    burst: u32,
    refill_ms: i64,
    tokens: u32,
    last_ms: i64 = 0,

    pub fn init(burst: u32, refill_ms: i64) GlobalRateLimiter {
        return .{ .burst = burst, .refill_ms = refill_ms, .tokens = burst };
    }

    pub fn allow(self: *GlobalRateLimiter, now_ms: i64) bool {
        if (self.last_ms == 0) {
            self.last_ms = now_ms;
            self.tokens = if (self.burst > 0) self.burst - 1 else 0;
            return self.burst > 0;
        }
        const elapsed = if (now_ms > self.last_ms) now_ms - self.last_ms else 0;
        if (elapsed >= self.refill_ms and self.refill_ms > 0) {
            const added: u64 = @intCast(@divTrunc(elapsed, self.refill_ms));
            const next_tok = @min(@as(u64, self.burst), @as(u64, self.tokens) + added);
            self.tokens = @intCast(next_tok);
            self.last_ms = now_ms;
        }
        if (self.tokens == 0) return false;
        self.tokens -= 1;
        return true;
    }
};

pub const RateLimiter = struct {
    const BUCKETS = 256;

    const Entry = struct {
        used: bool = false,
        family: u16 = 0,
        ip: [16]u8 = @splat(0),
        port: u16 = 0,
        tokens: u32 = 0,
        last_ms: i64 = 0,
    };

    entries: [BUCKETS]Entry = @splat(.{}),
    burst: u32,
    refill_ms: i64,

    pub fn init(burst: u32, refill_ms: i64) RateLimiter {
        return .{ .burst = burst, .refill_ms = refill_ms };
    }

    fn isLoopback(key: SrcKey) bool {
        return key.family == posix.AF.INET and key.ip[0] == 127;
    }

    pub fn allow(self: *RateLimiter, src: posix.sockaddr.storage, now_ms: i64) bool {
        const key = SrcKey.fromStorage(src);
        const match_port = isLoopback(key);
        var match_idx: ?usize = null;
        var empty_idx: ?usize = null;
        var oldest_idx: usize = 0;
        var oldest_ms: i64 = std.math.maxInt(i64);

        for (&self.entries, 0..) |*e, i| {
            if (e.used) {
                if (e.family == key.family and std.mem.eql(u8, &e.ip, &key.ip) and (!match_port or e.port == key.port)) {
                    match_idx = i;
                    break;
                }
                if (e.last_ms < oldest_ms) {
                    oldest_ms = e.last_ms;
                    oldest_idx = i;
                }
            } else if (empty_idx == null) {
                empty_idx = i;
            }
        }

        const idx = match_idx orelse empty_idx orelse oldest_idx;
        const e = &self.entries[idx];
        if (!e.used or match_idx == null) {
            e.* = .{
                .used = true,
                .family = key.family,
                .ip = key.ip,
                .port = if (match_port) key.port else 0,
                .tokens = if (self.burst > 0) self.burst - 1 else 0,
                .last_ms = now_ms,
            };
            return self.burst > 0;
        }

        const elapsed = if (now_ms > e.last_ms) now_ms - e.last_ms else 0;
        if (elapsed >= self.refill_ms and self.refill_ms > 0) {
            const added: u64 = @intCast(@divTrunc(elapsed, self.refill_ms));
            const next_tok = @min(@as(u64, self.burst), @as(u64, e.tokens) + added);
            e.tokens = @intCast(next_tok);
            e.last_ms = now_ms;
        }
        if (e.tokens == 0) return false;
        e.tokens -= 1;
        return true;
    }
};

pub const ReplayCache = struct {
    const SLOTS = 1024;

    const Entry = struct {
        used: bool = false,
        digest: [32]u8 = @splat(0),
        seen_ms: i64 = 0,
    };

    entries: [SLOTS]Entry = @splat(.{}),
    next_idx: usize = 0,
    ttl_ms: i64 = 180_000,

    pub fn checkAndInsert(self: *ReplayCache, payload: []const u8, now_ms: i64) bool {
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha3.Sha3_256.hash(payload, &digest, .{});

        for (&self.entries) |*e| {
            if (!e.used) continue;
            if (now_ms - e.seen_ms > self.ttl_ms) {
                e.used = false;
                continue;
            }
            if (std.crypto.timing_safe.eql([32]u8, e.digest, digest)) return false;
        }
        self.entries[self.next_idx] = .{ .used = true, .digest = digest, .seen_ms = now_ms };
        self.next_idx = (self.next_idx + 1) % SLOTS;
        return true;
    }
};

pub fn isSafeLabel(s: []const u8, max_len: usize) bool {
    if (s.len == 0 or s.len > max_len) return false;
    for (s) |c| {
        if (c < 0x20 or c >= 0x7f) return false;
        switch (c) {
            ',', ';', '|', '$', '`', '\'', '"', '&', '(', ')', '<', '>', '\\' => return false,
            else => {},
        }
    }
    return true;
}

pub fn isStrictHex(s: []const u8, min_len: usize, max_len: usize) bool {
    if (s.len < min_len or s.len > max_len) return false;
    for (s) |c| {
        const ok = (c >= '0' and c <= '9') or (c >= 'a' and c <= 'f') or (c >= 'A' and c <= 'F');
        if (!ok) return false;
    }
    return true;
}

pub fn isDisallowedIceIpv4(ip: [4]u8) bool {
    if (ip[0] == 0) return true;
    if (ip[0] == 127) return true;
    if (ip[0] == 169 and ip[1] == 254) return true;
    if (ip[0] >= 224) return true;
    return false;
}

pub const HandshakeReassembler = struct {
    const MAX_SLOTS = 64;
    const MAX_SLOTS_PER_IP = 2;
    const MAX_ACTIVE_FRAGS = 20;

    const Slot = struct {
        src: SrcKey,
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

    pub fn feed(self: *HandshakeReassembler, data: []const u8, src: posix.sockaddr.storage) !?[]u8 {
        if (data.len <= HANDSHAKE_FRAG_HDR_LEN) return null;
        if (data[0] != PACKET_HANDSHAKE_FRAG) return null;
        if (!std.mem.eql(u8, data[1..4], &HANDSHAKE_MAGIC)) return null;

        const payload = data[HANDSHAKE_FRAG_HDR_LEN..];
        if (payload.len > HANDSHAKE_FRAG_MAX) return null;

        const msg_id = std.mem.readInt(u32, data[4..8], .big);
        const idx = data[8];
        const total = data[9];
        if (total == 0 or total > MAX_ACTIVE_FRAGS or idx >= total) return null;
        // Reject undersized non-final chunks used to inflate slot progress with 1-byte junk.
        if (idx + 1 < total and payload.len < HANDSHAKE_FRAG_MAX) return null;

        const src_key = SrcKey.fromStorage(src);
        const now = compat.monoMs();
        var i: usize = 0;
        while (i < self.slots.items.len) {
            if (now - self.slots.items[i].created_ms > 6000) {
                self.slots.items[i].deinit(self.allocator);
                _ = self.slots.orderedRemove(i);
            } else {
                i += 1;
            }
        }

        const is_loopback = src_key.family == posix.AF.INET and src_key.ip[0] == 127;
        var slot_idx: ?usize = null;
        var same_src_count: usize = 0;
        var oldest_same_src: ?usize = null;
        for (self.slots.items, 0..) |s, si| {
            if (s.src.eql(src_key) and s.msg_id == msg_id and s.total == total) {
                slot_idx = si;
                break;
            }
            const same_bucket = if (is_loopback) s.src.eql(src_key) else s.src.sameIp(src_key);
            if (same_bucket) {
                same_src_count += 1;
                if (oldest_same_src == null) oldest_same_src = si;
            }
        }
        if (slot_idx == null) {
            if (same_src_count >= MAX_SLOTS_PER_IP) {
                if (oldest_same_src) |oi| {
                    self.slots.items[oi].deinit(self.allocator);
                    _ = self.slots.orderedRemove(oi);
                }
            } else if (self.slots.items.len >= MAX_SLOTS) {
                // Evict lowest-progress slot first so 1-chunk junk cannot starve nearly-complete handshakes.
                var evict_idx: usize = 0;
                var min_chunks: u32 = @popCount(self.slots.items[0].mask);
                for (self.slots.items, 0..) |cand, ci| {
                    const cnt: u32 = @popCount(cand.mask);
                    if (cnt < min_chunks) {
                        min_chunks = cnt;
                        evict_idx = ci;
                    }
                }
                self.slots.items[evict_idx].deinit(self.allocator);
                _ = self.slots.orderedRemove(evict_idx);
            }
            try self.slots.append(self.allocator, .{
                .src = src_key,
                .msg_id = msg_id,
                .total = total,
                .created_ms = now,
            });
            slot_idx = self.slots.items.len - 1;
        }

        const si = slot_idx.?;
        const s = &self.slots.items[si];
        if (s.chunks[idx] == null) {
            s.chunks[idx] = try self.allocator.dupe(u8, payload);
            s.mask |= (@as(u32, 1) << @intCast(idx));
        }

        const full_mask: u32 = (@as(u32, 1) << @intCast(total)) - 1;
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
        if (try reasm.feed(rbuf[0..pkt.len], pkt.src)) |done| {
            assembled = done;
            break;
        }
    }
    try std.testing.expect(assembled != null);
    defer allocator.free(assembled.?);
    try std.testing.expectEqualSlices(u8, big, assembled.?);
}

test "HandshakeReassembler isolates sources and RateLimiter/ReplayCache enforce bounds" {
    const allocator = std.testing.allocator;
    var reasm = HandshakeReassembler.init(allocator);
    defer reasm.deinit();

    const src_a = sockaddrToStorage(try parseIpv4Sockaddr("10.0.0.1", 7443));
    const src_b = sockaddrToStorage(try parseIpv4Sockaddr("10.0.0.2", 7443));

    // Undersized non-final fragment is rejected to block 1-byte progress-inflation attacks.
    var tiny_frag0 = [_]u8{ PACKET_HANDSHAKE_FRAG, 'K', 'N', 'T', 0, 0, 0, 9, 0, 2, 'A', 'B' };
    try std.testing.expect((try reasm.feed(&tiny_frag0, src_a)) == null);
    try std.testing.expectEqual(@as(usize, 0), reasm.slots.items.len);

    var frag0: [HANDSHAKE_FRAG_HDR_LEN + HANDSHAKE_FRAG_MAX]u8 = undefined;
    @memcpy(frag0[0..HANDSHAKE_FRAG_HDR_LEN], &[_]u8{ PACKET_HANDSHAKE_FRAG, 'K', 'N', 'T', 0, 0, 0, 1, 0, 2 });
    @memset(frag0[HANDSHAKE_FRAG_HDR_LEN..], 'A');
    var frag1 = [_]u8{ PACKET_HANDSHAKE_FRAG, 'K', 'N', 'T', 0, 0, 0, 1, 1, 2, 'C', 'D' };
    try std.testing.expect((try reasm.feed(&frag0, src_a)) == null);
    // Final fragment from a spoofed IP must not complete src_a's handshake.
    try std.testing.expect((try reasm.feed(&frag1, src_b)) == null);

    // Flood from src_b cannot evict src_a's in-flight handshake.
    var spam: [HANDSHAKE_FRAG_HDR_LEN + HANDSHAKE_FRAG_MAX]u8 = undefined;
    @memset(spam[HANDSHAKE_FRAG_HDR_LEN..], 'X');
    for (10..40) |mid| {
        @memcpy(spam[0..HANDSHAKE_FRAG_HDR_LEN], &[_]u8{ PACKET_HANDSHAKE_FRAG, 'K', 'N', 'T', 0, 0, 0, @intCast(mid), 0, 2 });
        _ = try reasm.feed(&spam, src_b);
    }
    const completed = (try reasm.feed(&frag1, src_a)).?;
    defer allocator.free(completed);
    try std.testing.expectEqual(@as(usize, HANDSHAKE_FRAG_MAX + 2), completed.len);
    try std.testing.expectEqualStrings("CD", completed[HANDSHAKE_FRAG_MAX..]);

    var rl = RateLimiter.init(2, 1000);
    try std.testing.expect(rl.allow(src_a, 1000));
    try std.testing.expect(rl.allow(src_a, 1000));
    try std.testing.expect(!rl.allow(src_a, 1000));
    try std.testing.expect(rl.allow(src_b, 1000));
    try std.testing.expect(rl.allow(src_a, 2000));

    var rc: ReplayCache = .{};
    try std.testing.expect(rc.checkAndInsert("hello-1", 1000));
    try std.testing.expect(!rc.checkAndInsert("hello-1", 2000));
    try std.testing.expect(rc.checkAndInsert("hello-1", 200_000));

    try std.testing.expect(isSafeLabel("nova-01", 64));
    try std.testing.expect(!isSafeLabel("bad\nadmin", 64));
    try std.testing.expect(!isSafeLabel("bad,tag", 64));
    try std.testing.expect(!isSafeLabel("bad;id", 64));
    try std.testing.expect(!isSafeLabel("bad$(id)", 64));
    try std.testing.expect(isStrictHex("0123456789abcdef", 8, 64));
    try std.testing.expect(!isStrictHex("../../run/knot", 8, 64));
}
