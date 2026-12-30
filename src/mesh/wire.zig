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
    path_challenge = 0x03,
    path_response = 0x04,
    term_sync = 0x05,
    pipe_dgram = 0x06,
    probe = 0x07,

    pub fn fromByte(b: u8) ?DatagramKind {
        return std.enums.fromInt(DatagramKind, b);
    }
};

// First-byte packet dispatch ranges on the unified UDP port:
// 0x00..0x3F -> STUN / ICE (libdice, RFC 5389)
// 0x40..0x7F -> QUIC 1-RTT Short Header (libfast)
// 0xC1 / 0xC2 / 0xC3 / 0xC4 -> knot PQ handshake (+ chunking + 0-RTT resumption)
// 0xD1..0xDF -> libmesh discovery / signaling / relay control
pub const PACKET_CLIENT_HELLO: u8 = 0xC1;
pub const PACKET_SERVER_HELLO: u8 = 0xC2;
pub const PACKET_HANDSHAKE_FRAG: u8 = 0xC3;
pub const PACKET_ZERO_RTT: u8 = 0xC4;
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
pub const CLOAK_KEY_LEN: usize = 32;
pub const CLOAK_NONCE_LEN: usize = 24;
pub const CLOAK_TAG_LEN: usize = 16;
pub const CLOAK_OVERHEAD: usize = CLOAK_NONCE_LEN + CLOAK_TAG_LEN;
const CLOAK_AAD = "knot-cloak/1";
const CloakAead = std.crypto.aead.chacha_poly.XChaCha20Poly1305;

pub fn generateCloakKey() [CLOAK_KEY_LEN]u8 {
    var key: [CLOAK_KEY_LEN]u8 = undefined;
    while (true) {
        compat.randomBytes(&key);
        var nonzero: u8 = 0;
        for (key) |b| nonzero |= b;
        if (nonzero != 0) return key;
    }
}

pub fn formatCloakKeyHex(key: [CLOAK_KEY_LEN]u8) [64]u8 {
    return std.fmt.bytesToHex(key, .lower);
}

pub fn parseCloakKeyHex(raw: []const u8) ![CLOAK_KEY_LEN]u8 {
    const s = std.mem.trim(u8, raw, " \t\r\n");
    if (s.len != 64) return error.InvalidCloakKey;
    var out: [CLOAK_KEY_LEN]u8 = undefined;
    var nonzero: u8 = 0;
    for (0..CLOAK_KEY_LEN) |i| {
        const hi = std.fmt.charToDigit(s[i * 2], 16) catch return error.InvalidCloakKey;
        const lo = std.fmt.charToDigit(s[i * 2 + 1], 16) catch return error.InvalidCloakKey;
        out[i] = (hi << 4) | lo;
        nonzero |= out[i];
    }
    if (nonzero == 0) return error.InvalidCloakKey;
    return out;
}

pub fn cloakKeyFingerprint(key: [CLOAK_KEY_LEN]u8) [16]u8 {
    var h = std.crypto.hash.sha3.Sha3_256.init(.{});
    h.update("knot-cloak-fp/1\n");
    h.update(&key);
    var digest: [32]u8 = undefined;
    h.final(&digest);
    const hex_chars = "0123456789abcdef";
    var out: [16]u8 = undefined;
    for (0..8) |i| {
        out[i * 2] = hex_chars[digest[i] >> 4];
        out[i * 2 + 1] = hex_chars[digest[i] & 0x0f];
    }
    return out;
}

pub fn cloakPacket(key: [CLOAK_KEY_LEN]u8, plaintext: []const u8, out_buf: []u8) ![]const u8 {
    if (plaintext.len == 0 or plaintext.len + CLOAK_OVERHEAD > out_buf.len) return error.PacketTooLarge;
    var nonce: [CLOAK_NONCE_LEN]u8 = undefined;
    compat.randomBytes(&nonce);
    @memcpy(out_buf[0..CLOAK_NONCE_LEN], &nonce);
    const ct = out_buf[CLOAK_NONCE_LEN .. CLOAK_NONCE_LEN + plaintext.len];
    var tag: [CLOAK_TAG_LEN]u8 = undefined;
    CloakAead.encrypt(ct, &tag, plaintext, CLOAK_AAD, nonce, key);
    @memcpy(out_buf[CLOAK_NONCE_LEN + plaintext.len .. CLOAK_OVERHEAD + plaintext.len], &tag);
    return out_buf[0 .. CLOAK_OVERHEAD + plaintext.len];
}

pub fn uncloakPacket(key: [CLOAK_KEY_LEN]u8, wire_data: []const u8, out_buf: []u8) ?[]const u8 {
    if (wire_data.len < CLOAK_OVERHEAD + 1) return null;
    const pt_len = wire_data.len - CLOAK_OVERHEAD;
    if (pt_len > out_buf.len) return null;
    const nonce: [CLOAK_NONCE_LEN]u8 = wire_data[0..CLOAK_NONCE_LEN].*;
    const ct = wire_data[CLOAK_NONCE_LEN .. CLOAK_NONCE_LEN + pt_len];
    const tag: [CLOAK_TAG_LEN]u8 = wire_data[CLOAK_NONCE_LEN + pt_len ..][0..CLOAK_TAG_LEN].*;
    CloakAead.decrypt(out_buf[0..pt_len], ct, tag, CLOAK_AAD, nonce, key) catch return null;
    return out_buf[0..pt_len];
}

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

pub const BoundUdpSocket = struct {
    fd: posix.socket_t,
    bound_port: u16,
    addr: posix.sockaddr.storage,
};

/// Bind an exclusive UDP socket without SO_REUSEADDR.
pub fn bindExclusiveUdp(host: []const u8, port: u16) !BoundUdpSocket {
    const rc = linux.socket(posix.AF.INET, posix.SOCK.DGRAM | posix.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SocketFailed;
    const fd: posix.socket_t = @intCast(rc);
    errdefer compat.closeFd(fd);
    var buf_sz: c_int = 4 * 1024 * 1024;
    _ = linux.setsockopt(fd, posix.SOL.SOCKET, posix.SO.RCVBUF, std.mem.asBytes(&buf_sz).ptr, @sizeOf(c_int));
    _ = linux.setsockopt(fd, posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&buf_sz).ptr, @sizeOf(c_int));

    const addr_in = try parseIpv4Sockaddr(host, port);
    const brc = linux.bind(fd, @ptrCast(&addr_in), @sizeOf(posix.sockaddr.in));
    if (linux.errno(brc) != .SUCCESS) return error.BindFailed;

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

/// Bind an exclusive ephemeral UDP socket on 127.0.0.1:0 without SO_REUSEADDR.
pub fn bindExclusiveLoopbackUdp() !BoundUdpSocket {
    return bindExclusiveUdp("127.0.0.1", 0);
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
        const rc = linux.sendto(fd, data.ptr, data.len, posix.MSG.DONTWAIT, @ptrCast(&dest), addr_len);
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

pub const BATCH_MAX: usize = 32;
pub const BATCH_PKT_BUF: usize = 9216;

const MmsgHdr = extern struct {
    msg_hdr: linux.msghdr,
    msg_len: u32 = 0,
};

pub const RecvBatch = struct {
    bufs: [BATCH_MAX][BATCH_PKT_BUF]u8 = undefined,
    srcs: [BATCH_MAX]posix.sockaddr.storage = undefined,
    iovs: [BATCH_MAX]posix.iovec = undefined,
    msgs: [BATCH_MAX]MmsgHdr = undefined,
    lens: [BATCH_MAX]usize = @splat(0),
    count: usize = 0,

    pub fn recv(self: *RecvBatch, fd: posix.socket_t) usize {
        for (0..BATCH_MAX) |i| {
            self.srcs[i] = std.mem.zeroes(posix.sockaddr.storage);
            self.iovs[i] = .{ .base = &self.bufs[i], .len = BATCH_PKT_BUF };
            self.msgs[i] = .{
                .msg_hdr = .{
                    .name = @ptrCast(&self.srcs[i]),
                    .namelen = @sizeOf(posix.sockaddr.storage),
                    .iov = @ptrCast(&self.iovs[i]),
                    .iovlen = 1,
                    .control = null,
                    .controllen = 0,
                    .flags = 0,
                },
                .msg_len = 0,
            };
        }
        const rc = linux.syscall5(
            .recvmmsg,
            @as(usize, @bitCast(@as(isize, fd))),
            @intFromPtr(&self.msgs),
            BATCH_MAX,
            posix.MSG.DONTWAIT,
            0,
        );
        const e = linux.errno(rc);
        if (e == .SUCCESS) {
            const n: usize = @min(rc, BATCH_MAX);
            for (0..n) |i| self.lens[i] = self.msgs[i].msg_len;
            self.count = n;
            return n;
        }
        if (e == .AGAIN or e == .INTR) {
            self.count = 0;
            return 0;
        }
        // Fallback to single recvfrom if recvmmsg is unavailable.
        var n: usize = 0;
        while (n < BATCH_MAX) : (n += 1) {
            const pkt = recvfromStorage(fd, &self.bufs[n], true) catch break;
            self.srcs[n] = pkt.src;
            self.lens[n] = pkt.len;
        }
        self.count = n;
        return n;
    }
};

pub fn sendtoStorageCloaked(
    fd: posix.socket_t,
    data: []const u8,
    dest: posix.sockaddr.storage,
    cloak_key: ?[CLOAK_KEY_LEN]u8,
) !usize {
    const key = cloak_key orelse return sendtoStorage(fd, data, dest);
    var wrapped: [9216]u8 = undefined;
    const wire_pkt = try cloakPacket(key, data, &wrapped);
    return sendtoStorage(fd, wire_pkt, dest);
}

pub fn pollFdReadable(fd: posix.fd_t, timeout_ms: i32) bool {
    var fds = [_]posix.pollfd{.{
        .fd = fd,
        .events = posix.POLL.IN,
        .revents = 0,
    }};
    const rc = linux.poll(&fds, 1, timeout_ms);
    return linux.errno(rc) == .SUCCESS and rc > 0 and (fds[0].revents & (posix.POLL.IN | posix.POLL.HUP | posix.POLL.ERR | posix.POLL.NVAL)) != 0;
}

pub fn pollTwoFdsReadable(fd_a: posix.fd_t, fd_b: posix.fd_t, timeout_ms: i32) struct { a: bool, b: bool } {
    if (fd_b < 0) {
        return .{ .a = pollFdReadable(fd_a, timeout_ms), .b = false };
    }
    var fds = [_]posix.pollfd{
        .{ .fd = fd_a, .events = posix.POLL.IN, .revents = 0 },
        .{ .fd = fd_b, .events = posix.POLL.IN, .revents = 0 },
    };
    const rc = linux.poll(&fds, 2, timeout_ms);
    if (linux.errno(rc) != .SUCCESS or rc <= 0) return .{ .a = false, .b = false };
    const ready_mask = posix.POLL.IN | posix.POLL.HUP | posix.POLL.ERR | posix.POLL.NVAL;
    return .{
        .a = (fds[0].revents & ready_mask) != 0,
        .b = (fds[1].revents & ready_mask) != 0,
    };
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

pub fn readExactFdTimeout(fd: posix.fd_t, buf: []u8, timeout_ms: u32, stop: ?*const std.atomic.Value(bool)) !void {
    const deadline = compat.monoMs() + @as(i64, timeout_ms);
    var off: usize = 0;
    while (off < buf.len) {
        if (stop) |st| if (st.load(.acquire)) return error.Interrupted;
        const rem = deadline - compat.monoMs();
        if (rem <= 0) return error.Timeout;
        const wait_ms: i32 = @intCast(@min(rem, 50));
        if (!pollFdReadable(fd, wait_ms)) continue;
        const rc = linux.read(fd, buf[off..].ptr, buf.len - off);
        const e = linux.errno(rc);
        if (e == .INTR or e == .AGAIN) continue;
        if (e != .SUCCESS) return error.ReadFailed;
        if (rc == 0) return error.UnexpectedEof;
        off += rc;
    }
}

pub fn readFrameFdTimeout(
    allocator: std.mem.Allocator,
    fd: posix.fd_t,
    max_bytes: usize,
    timeout_ms: u32,
    stop: ?*const std.atomic.Value(bool),
) ![]u8 {
    var hdr: [4]u8 = undefined;
    try readExactFdTimeout(fd, &hdr, timeout_ms, stop);
    const len: usize = std.mem.readInt(u32, &hdr, .big);
    if (len > max_bytes) return error.FrameTooLarge;
    const out = try allocator.alloc(u8, len);
    errdefer allocator.free(out);
    if (len > 0) try readExactFdTimeout(fd, out, timeout_ms, stop);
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
    return sendHandshakeChunkedCloaked(fd, payload, msg_id, dest, null);
}

pub fn sendHandshakeChunkedCloaked(
    fd: posix.socket_t,
    payload: []const u8,
    msg_id: u32,
    dest: posix.sockaddr.storage,
    cloak_key: ?[CLOAK_KEY_LEN]u8,
) !void {
    if (payload.len <= HANDSHAKE_FRAG_MAX) {
        _ = try sendtoStorageCloaked(fd, payload, dest, cloak_key);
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
        _ = try sendtoStorageCloaked(fd, pkt[0 .. HANDSHAKE_FRAG_HDR_LEN + chunk.len], dest, cloak_key);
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
            self.last_ms = if (next_tok == self.burst) now_ms else self.last_ms + @as(i64, @intCast(added)) * self.refill_ms;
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
        last_seen_ms: i64 = 0,
    };

    entries: [BUCKETS]Entry = @splat(.{}),
    burst: u32,
    refill_ms: i64,
    per_port_loopback: bool = false,
    seed: u64 = 0,

    pub fn init(burst: u32, refill_ms: i64) RateLimiter {
        return .{ .burst = burst, .refill_ms = refill_ms };
    }

    fn isLoopback(key: SrcKey) bool {
        return key.family == posix.AF.INET and key.ip[0] == 127;
    }

    fn hashBucket(self: *RateLimiter, key: SrcKey, match_port: bool) struct { usize, usize } {
        if (self.seed == 0) {
            var rb: [8]u8 = undefined;
            compat.randomBytes(&rb);
            self.seed = std.mem.readInt(u64, &rb, .little) | 1;
        }
        var h = std.hash.Wyhash.init(self.seed);
        h.update(std.mem.asBytes(&key.family));
        h.update(&key.ip);
        if (match_port) h.update(std.mem.asBytes(&key.port));
        const hv = h.final();
        const b1: usize = @intCast(hv & (BUCKETS - 1));
        const b2: usize = @intCast(((hv >> 16) ^ 0x55) & (BUCKETS - 1));
        return .{ b1, if (b2 == b1) (b1 + 1) & (BUCKETS - 1) else b2 };
    }

    pub fn allow(self: *RateLimiter, src: posix.sockaddr.storage, now_ms: i64) bool {
        const key = SrcKey.fromStorage(src);
        const match_port = self.per_port_loopback and isLoopback(key);
        const cands = self.hashBucket(key, match_port);
        const cand_idxs = [_]usize{ cands[0], cands[1] };

        var match_idx: ?usize = null;
        var empty_idx: ?usize = null;
        for (cand_idxs) |ci| {
            const e = &self.entries[ci];
            if (e.used) {
                if (e.family == key.family and std.mem.eql(u8, &e.ip, &key.ip) and (!match_port or e.port == key.port)) {
                    match_idx = ci;
                    break;
                }
            } else if (empty_idx == null) {
                empty_idx = ci;
            }
        }

        const idx = match_idx orelse empty_idx orelse blk: {
            const e0 = &self.entries[cand_idxs[0]];
            const e1 = &self.entries[cand_idxs[1]];
            // Prefer keeping exhausted attacker buckets sticky; evict buckets with remaining tokens or older activity first.
            if (e0.tokens > 0 and e1.tokens == 0) break :blk cand_idxs[0];
            if (e1.tokens > 0 and e0.tokens == 0) break :blk cand_idxs[1];
            break :blk if (e0.last_seen_ms <= e1.last_seen_ms) cand_idxs[0] else cand_idxs[1];
        };

        const e = &self.entries[idx];
        if (!e.used or match_idx == null) {
            e.* = .{
                .used = true,
                .family = key.family,
                .ip = key.ip,
                .port = if (match_port) key.port else 0,
                .tokens = if (self.burst > 0) self.burst - 1 else 0,
                .last_ms = now_ms,
                .last_seen_ms = now_ms,
            };
            return self.burst > 0;
        }

        const elapsed = if (now_ms > e.last_ms) now_ms - e.last_ms else 0;
        if (elapsed >= self.refill_ms and self.refill_ms > 0) {
            const added: u64 = @intCast(@divTrunc(elapsed, self.refill_ms));
            const next_tok = @min(@as(u64, self.burst), @as(u64, e.tokens) + added);
            e.tokens = @intCast(next_tok);
            e.last_ms = if (next_tok == self.burst) now_ms else e.last_ms + @as(i64, @intCast(added)) * self.refill_ms;
        }
        if (e.tokens == 0) return false;
        e.tokens -= 1;
        e.last_seen_ms = now_ms;
        return true;
    }
};

pub const ReplayCache = struct {
    const SLOTS = 2048;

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

        var free_idx: ?usize = null;
        for (&self.entries, 0..) |*e, i| {
            if (!e.used) {
                if (free_idx == null) free_idx = i;
                continue;
            }
            if (now_ms - e.seen_ms > self.ttl_ms) {
                e.used = false;
                if (free_idx == null) free_idx = i;
                continue;
            }
            if (std.crypto.timing_safe.eql([32]u8, e.digest, digest)) return false;
        }
        const slot = free_idx orelse blk: {
            const cur = self.next_idx;
            self.next_idx = (self.next_idx + 1) % SLOTS;
            break :blk cur;
        };
        self.entries[slot] = .{ .used = true, .digest = digest, .seen_ms = now_ms };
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

pub fn isSafePeerName(s: []const u8, max_len: usize) bool {
    if (!isSafeLabel(s, max_len)) return false;
    if (s[0] == '-') return false;
    for (s) |c| {
        switch (c) {
            ' ', '\t', '=', '/', ':', '@', '*', '?', '[', ']' => return false,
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
    const MAX_SLOTS_PER_IP = 4;
    const MAX_ACTIVE_FRAGS = 20;
    const MAX_EXTERNAL_FRAGS = 8;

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

    fn slotReceivedBytes(s: *const Slot) usize {
        var total: usize = 0;
        for (0..s.total) |ci| {
            if (s.chunks[ci]) |buf| total += buf.len;
        }
        return total;
    }

    allocator: std.mem.Allocator,
    slots: std.ArrayList(Slot) = .empty,

    pub fn init(allocator: std.mem.Allocator) HandshakeReassembler {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *HandshakeReassembler) void {
        for (self.slots.items) |*s| s.deinit(self.allocator);
        self.slots.deinit(self.allocator);
    }

    pub fn isValidFragmentHeader(data: []const u8) bool {
        if (data.len <= HANDSHAKE_FRAG_HDR_LEN) return false;
        if (data[0] != PACKET_HANDSHAKE_FRAG) return false;
        if (!std.mem.eql(u8, data[1..4], &HANDSHAKE_MAGIC)) return false;
        const payload = data[HANDSHAKE_FRAG_HDR_LEN..];
        if (payload.len == 0 or payload.len > HANDSHAKE_FRAG_MAX) return false;
        const idx = data[8];
        const total = data[9];
        if (total < 2 or total > MAX_ACTIVE_FRAGS or idx >= total) return false;
        if (idx + 1 < total and payload.len < HANDSHAKE_FRAG_MAX) return false;
        return true;
    }

    pub fn isValidFragmentHeaderForSrc(data: []const u8, src: posix.sockaddr.storage) bool {
        if (!isValidFragmentHeader(data)) return false;
        const key = SrcKey.fromStorage(src);
        const is_loopback = key.family == posix.AF.INET and key.ip[0] == 127;
        const max_frags: u8 = if (is_loopback) MAX_ACTIVE_FRAGS else MAX_EXTERNAL_FRAGS;
        return data[9] <= max_frags;
    }

    pub fn feed(self: *HandshakeReassembler, data: []const u8, src: posix.sockaddr.storage) !?[]u8 {
        if (!isValidFragmentHeaderForSrc(data, src)) return null;

        const payload = data[HANDSHAKE_FRAG_HDR_LEN..];
        const msg_id = std.mem.readInt(u32, data[4..8], .big);
        const idx = data[8];
        const total = data[9];

        const src_key = SrcKey.fromStorage(src);
        const now = compat.monoMs();
        var i: usize = 0;
        while (i < self.slots.items.len) {
            if (now - self.slots.items[i].created_ms > 2500) {
                self.slots.items[i].deinit(self.allocator);
                _ = self.slots.orderedRemove(i);
            } else {
                i += 1;
            }
        }

        var slot_idx: ?usize = null;
        var same_src_count: usize = 0;
        var oldest_same_src: ?usize = null;
        const loopback_src = src_key.family == posix.AF.INET and src_key.ip[0] == 127;
        for (self.slots.items, 0..) |s, si| {
            if (s.src.eql(src_key) and s.msg_id == msg_id and s.total == total) {
                slot_idx = si;
                break;
            }
            const same_bucket = if (loopback_src) s.src.eql(src_key) else s.src.sameIp(src_key);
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
                // Protect fresh (<250ms) handshakes when older incomplete slots exist; otherwise evict lowest-byte oldest slot.
                var evict_idx: ?usize = null;
                var min_bytes: usize = std.math.maxInt(usize);
                var oldest_ms: i64 = std.math.maxInt(i64);
                for (self.slots.items, 0..) |*cand, ci| {
                    if (now - cand.created_ms < 250) continue;
                    const cb = slotReceivedBytes(cand);
                    if (evict_idx == null or cb < min_bytes or (cb == min_bytes and cand.created_ms < oldest_ms)) {
                        min_bytes = cb;
                        oldest_ms = cand.created_ms;
                        evict_idx = ci;
                    }
                }
                const chosen = evict_idx orelse blk: {
                    var best: usize = 0;
                    var b_bytes: usize = slotReceivedBytes(&self.slots.items[0]);
                    var b_ms: i64 = self.slots.items[0].created_ms;
                    for (self.slots.items, 0..) |*cand, ci| {
                        const cb = slotReceivedBytes(cand);
                        if (cb < b_bytes or (cb == b_bytes and cand.created_ms < b_ms)) {
                            b_bytes = cb;
                            b_ms = cand.created_ms;
                            best = ci;
                        }
                    }
                    break :blk best;
                };
                self.slots.items[chosen].deinit(self.allocator);
                _ = self.slots.orderedRemove(chosen);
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

test "hardening: isSafePeerName, 2-choice RateLimiter anti-lockout, and frag header caps" {
    try std.testing.expect(isSafePeerName("nova-01", 64));
    try std.testing.expect(isSafePeerName("srv_02.local", 64));
    try std.testing.expect(!isSafePeerName("-oProxyCommand=id", 64));
    try std.testing.expect(!isSafePeerName("bad@mesh", 64));
    try std.testing.expect(!isSafePeerName("bad/path", 64));
    try std.testing.expect(!isSafePeerName("bad:port", 64));
    try std.testing.expect(!isSafePeerName("bad peer", 64));
    try std.testing.expect(!isSafePeerName("bad*", 64));

    // Flooding 256 spoofed source IPs must not lock out a fresh legitimate peer IP.
    var rl = RateLimiter.init(2, 1000);
    var ip_i: u32 = 1;
    while (ip_i <= 256) : (ip_i += 1) {
        var ip_buf: [24]u8 = undefined;
        const ip_str = try std.fmt.bufPrint(&ip_buf, "10.1.{d}.{d}", .{ (ip_i >> 8) & 0xff, ip_i & 0xff });
        const spoof = sockaddrToStorage(try parseIpv4Sockaddr(ip_str, 7443));
        _ = rl.allow(spoof, 1000);
        _ = rl.allow(spoof, 1000);
        _ = rl.allow(spoof, 1000);
    }
    var allowed_legit: usize = 0;
    for (1..17) |li| {
        var ip_buf: [24]u8 = undefined;
        const ip_str = try std.fmt.bufPrint(&ip_buf, "192.0.2.{d}", .{li});
        const legit = sockaddrToStorage(try parseIpv4Sockaddr(ip_str, 7443));
        if (rl.allow(legit, 1000)) allowed_legit += 1;
    }
    try std.testing.expect(allowed_legit >= 10);

    // External sources are capped at 8 handshake fragments; loopback permits up to 20 for E2E intro.
    const ext_src = sockaddrToStorage(try parseIpv4Sockaddr("203.0.113.5", 7443));
    const lo_src = sockaddrToStorage(try parseIpv4Sockaddr("127.0.0.1", 7443));
    var hdr_ok = [_]u8{ PACKET_HANDSHAKE_FRAG, 'K', 'N', 'T', 0, 0, 0, 1, 7, 8, 'A' };
    var hdr_ext_big = [_]u8{ PACKET_HANDSHAKE_FRAG, 'K', 'N', 'T', 0, 0, 0, 1, 14, 15, 'A' };
    var hdr_too_big = [_]u8{ PACKET_HANDSHAKE_FRAG, 'K', 'N', 'T', 0, 0, 0, 1, 20, 21, 'A' };
    try std.testing.expect(HandshakeReassembler.isValidFragmentHeaderForSrc(&hdr_ok, ext_src));
    try std.testing.expect(!HandshakeReassembler.isValidFragmentHeaderForSrc(&hdr_ext_big, ext_src));
    try std.testing.expect(HandshakeReassembler.isValidFragmentHeaderForSrc(&hdr_ext_big, lo_src));
    try std.testing.expect(!HandshakeReassembler.isValidFragmentHeaderForSrc(&hdr_too_big, lo_src));
}

test "hardening: XChaCha20-Poly1305 UDP cloak round-trip, tamper rejection, and key validation" {
    const key = generateCloakKey();
    const hex = formatCloakKeyHex(key);
    const parsed = try parseCloakKeyHex(&hex);
    try std.testing.expectEqualSlices(u8, &key, &parsed);
    try std.testing.expectEqualSlices(u8, &cloakKeyFingerprint(key), &cloakKeyFingerprint(parsed));

    // Reject all-zero, wrong-length, and non-hex keys.
    try std.testing.expectError(error.InvalidCloakKey, parseCloakKeyHex("0000000000000000000000000000000000000000000000000000000000000000"));
    try std.testing.expectError(error.InvalidCloakKey, parseCloakKeyHex("abababababababababababababababab"));
    try std.testing.expectError(error.InvalidCloakKey, parseCloakKeyHex("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"));

    const payload = "knot-cloaked-udp-packet-test";
    var wire_buf: [256]u8 = undefined;
    var out_buf: [256]u8 = undefined;

    const ct = try cloakPacket(key, payload, &wire_buf);
    try std.testing.expectEqual(payload.len + CLOAK_OVERHEAD, ct.len);

    // Valid decrypt.
    const pt = uncloakPacket(key, ct, &out_buf).?;
    try std.testing.expectEqualStrings(payload, pt);

    // Wrong key drops cleanly.
    var wrong_key = key;
    wrong_key[0] ^= 0x01;
    try std.testing.expect(uncloakPacket(wrong_key, ct, &out_buf) == null);

    // Truncated / undersized packet drops cleanly.
    try std.testing.expect(uncloakPacket(key, ct[0..CLOAK_OVERHEAD], &out_buf) == null);
    try std.testing.expect(uncloakPacket(key, "short", &out_buf) == null);

    // Flipping any byte in nonce, ciphertext, or tag fails authentication.
    var tampered: [256]u8 = undefined;
    @memcpy(tampered[0..ct.len], ct);
    tampered[0] ^= 0x80;
    try std.testing.expect(uncloakPacket(key, tampered[0..ct.len], &out_buf) == null);
    tampered[0] ^= 0x80;
    tampered[CLOAK_NONCE_LEN] ^= 0x01;
    try std.testing.expect(uncloakPacket(key, tampered[0..ct.len], &out_buf) == null);
    tampered[CLOAK_NONCE_LEN] ^= 0x01;
    tampered[ct.len - 1] ^= 0x40;
    try std.testing.expect(uncloakPacket(key, tampered[0..ct.len], &out_buf) == null);
}
