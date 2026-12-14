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
    rbsr = 0x30,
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
// 0xC1 / 0xC2 -> knot 1-RTT mutual auth handshake
// 0xD1..0xDF -> libmesh discovery / signaling / relay control
pub const PACKET_CLIENT_HELLO: u8 = 0xC1;
pub const PACKET_SERVER_HELLO: u8 = 0xC2;
pub const PACKET_MESH_SIGNAL: u8 = 0xD1;
pub const HANDSHAKE_MAGIC = [3]u8{ 'K', 'N', 'T' };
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

test "wire host:port parsing and frame pop" {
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
}
