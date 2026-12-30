const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;
const liblink = @import("liblink");
const compat = @import("../core/compat.zig");
const identity_mod = @import("identity.zig");
const wire = @import("wire.zig");
const qs = @import("quic_session.zig");
const forward = @import("../proxy/forward.zig");
const link = @import("../fleet/link.zig");

const attached = liblink.attached;

pub const SHARE_URI_PREFIX = "knot-share://";
pub const OP_DATA: u8 = 0x01;
pub const OP_SHELL: u8 = 0x10;

pub const ShareKind = enum {
    tcp,
    unix,
    nc,
    sh,

    pub fn asStr(self: ShareKind) []const u8 {
        return switch (self) {
            .tcp => "tcp",
            .unix => "unix",
            .nc => "nc",
            .sh => "sh",
        };
    }

    pub fn parse(s: []const u8) !ShareKind {
        if (std.mem.eql(u8, s, "tcp")) return .tcp;
        if (std.mem.eql(u8, s, "unix")) return .unix;
        if (std.mem.eql(u8, s, "nc")) return .nc;
        if (std.mem.eql(u8, s, "sh")) return .sh;
        return error.InvalidShareToken;
    }
};

pub const ShareTarget = union(enum) {
    tcp: struct { host: []u8, port: u16 },
    unix: []u8,
    nc: struct { in_fd: posix.fd_t, out_fd: posix.fd_t },
    sh: struct { cd: []u8 },

    pub fn deinit(self: *ShareTarget, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .tcp => |t| allocator.free(t.host),
            .unix => |u| allocator.free(u),
            .nc => {},
            .sh => |s| allocator.free(s.cd),
        }
    }

    pub fn kind(self: *const ShareTarget) ShareKind {
        return switch (self.*) {
            .tcp => .tcp,
            .unix => .unix,
            .nc => .nc,
            .sh => .sh,
        };
    }

    pub fn portHint(self: *const ShareTarget) u16 {
        return switch (self.*) {
            .tcp => |t| t.port,
            else => 0,
        };
    }
};

pub const ShareToken = struct {
    version: u8 = 2,
    id: []u8,
    host_did: []u8,
    host_pq_pin: [identity_mod.PQ_PIN_LEN]u8,
    host_addr: []u8,
    kind: ShareKind,
    port_hint: u16 = 0,
    secret: [32]u8,
    expires_at: i64,
    once: bool = false,
    cloak_key: ?[wire.CLOAK_KEY_LEN]u8 = null,
    mac_b64: []u8,
    sig_b64: []u8,

    pub fn deinit(self: *ShareToken, allocator: std.mem.Allocator) void {
        std.crypto.secureZero(u8, &self.secret);
        if (self.cloak_key) |*ck| std.crypto.secureZero(u8, ck);
        allocator.free(self.id);
        allocator.free(self.host_did);
        allocator.free(self.host_addr);
        allocator.free(self.mac_b64);
        allocator.free(self.sig_b64);
    }

    pub fn isShareUri(raw: []const u8) bool {
        const trimmed = std.mem.trim(u8, raw, " \t\r\n'\"");
        return std.mem.startsWith(u8, trimmed, SHARE_URI_PREFIX);
    }

    pub fn signingBytes(self: *const ShareToken, allocator: std.mem.Allocator) ![]u8 {
        var sec_b64_buf: [64]u8 = undefined;
        defer std.crypto.secureZero(u8, &sec_b64_buf);
        const sec_b64 = std.base64.standard.Encoder.encode(&sec_b64_buf, &self.secret);
        var pin_b64_buf: [64]u8 = undefined;
        const pin_b64 = std.base64.url_safe_no_pad.Encoder.encode(&pin_b64_buf, &self.host_pq_pin);
        var cloak_suffix_buf: [7 + wire.CLOAK_KEY_LEN * 2]u8 = undefined;
        defer std.crypto.secureZero(u8, &cloak_suffix_buf);
        const cloak_suffix: []const u8 = if (self.cloak_key) |ck| blk: {
            var hex = wire.formatCloakKeyHex(ck);
            defer std.crypto.secureZero(u8, &hex);
            @memcpy(cloak_suffix_buf[0..7], "\ncloak=");
            @memcpy(cloak_suffix_buf[7..], &hex);
            break :blk &cloak_suffix_buf;
        } else "";
        return std.fmt.allocPrint(
            allocator,
            "knot-share/2\n{s}\n{s}\n{s}\n{s}\n{s}\n{d}\n{s}\n{d}\n{d}{s}",
            .{
                self.id,
                self.host_did,
                pin_b64,
                self.host_addr,
                self.kind.asStr(),
                self.port_hint,
                sec_b64,
                self.expires_at,
                @intFromBool(self.once),
                cloak_suffix,
            },
        );
    }

    pub fn verify(self: *const ShareToken, allocator: std.mem.Allocator) bool {
        if (self.version != 2) return false;
        if (compat.nowSec() > self.expires_at) return false;
        const msg = self.signingBytes(allocator) catch return false;
        defer {
            std.crypto.secureZero(u8, msg);
            allocator.free(msg);
        }

        var got_mac: [32]u8 = undefined;
        const mac_len = std.base64.standard.Decoder.calcSizeForSlice(self.mac_b64) catch return false;
        if (mac_len != 32) return false;
        std.base64.standard.Decoder.decode(&got_mac, self.mac_b64) catch return false;
        var expected_mac: [32]u8 = undefined;
        identity_mod.HmacSha3.create(&expected_mac, msg, &self.secret);
        if (!std.crypto.timing_safe.eql([32]u8, got_mac, expected_mac)) return false;

        var sig: [64]u8 = undefined;
        const dec_len = std.base64.standard.Decoder.calcSizeForSlice(self.sig_b64) catch return false;
        if (dec_len != 64) return false;
        std.base64.standard.Decoder.decode(&sig, self.sig_b64) catch return false;
        return identity_mod.verifyDidSignature(allocator, self.host_did, msg, sig);
    }

    pub fn toJson(self: *const ShareToken, allocator: std.mem.Allocator) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        var sec_b64_buf: [64]u8 = undefined;
        defer std.crypto.secureZero(u8, &sec_b64_buf);
        const sec_b64 = std.base64.standard.Encoder.encode(&sec_b64_buf, &self.secret);
        var pin_b64_buf: [64]u8 = undefined;
        const pin_b64 = std.base64.url_safe_no_pad.Encoder.encode(&pin_b64_buf, &self.host_pq_pin);
        var nbuf: [32]u8 = undefined;

        try out.appendSlice(allocator, "{\"v\":2,\"id\":");
        try wire.jsonEscapeAppend(allocator, &out, self.id);
        try out.appendSlice(allocator, ",\"host_did\":");
        try wire.jsonEscapeAppend(allocator, &out, self.host_did);
        try out.appendSlice(allocator, ",\"pq_pin\":");
        try wire.jsonEscapeAppend(allocator, &out, pin_b64);
        try out.appendSlice(allocator, ",\"addr\":");
        try wire.jsonEscapeAppend(allocator, &out, self.host_addr);
        try out.appendSlice(allocator, ",\"kind\":");
        try wire.jsonEscapeAppend(allocator, &out, self.kind.asStr());
        if (self.port_hint > 0) {
            try out.appendSlice(allocator, ",\"port_hint\":");
            try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{self.port_hint}));
        }
        try out.appendSlice(allocator, ",\"secret\":");
        try wire.jsonEscapeAppend(allocator, &out, sec_b64);
        try out.appendSlice(allocator, ",\"expires_at\":");
        try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{self.expires_at}));
        if (self.once) {
            try out.appendSlice(allocator, ",\"once\":true");
        }
        if (self.cloak_key) |ck| {
            var ck_hex = wire.formatCloakKeyHex(ck);
            defer std.crypto.secureZero(u8, &ck_hex);
            try out.appendSlice(allocator, ",\"cloak\":");
            try wire.jsonEscapeAppend(allocator, &out, &ck_hex);
        }
        try out.appendSlice(allocator, ",\"mac\":");
        try wire.jsonEscapeAppend(allocator, &out, self.mac_b64);
        try out.appendSlice(allocator, ",\"sig\":");
        try wire.jsonEscapeAppend(allocator, &out, self.sig_b64);
        try out.append(allocator, '}');
        return out.toOwnedSlice(allocator);
    }

    pub fn toUri(self: *const ShareToken, allocator: std.mem.Allocator) ![]u8 {
        const json = try self.toJson(allocator);
        defer {
            std.crypto.secureZero(u8, json);
            allocator.free(json);
        }
        const enc_len = std.base64.url_safe_no_pad.Encoder.calcSize(json.len);
        const enc = try allocator.alloc(u8, enc_len);
        defer {
            std.crypto.secureZero(u8, enc);
            allocator.free(enc);
        }
        _ = std.base64.url_safe_no_pad.Encoder.encode(enc, json);
        return std.fmt.allocPrint(allocator, "{s}{s}/{s}", .{ SHARE_URI_PREFIX, self.host_addr, enc });
    }

    pub fn fromUri(allocator: std.mem.Allocator, raw_uri: []const u8) !ShareToken {
        const trimmed = std.mem.trim(u8, raw_uri, " \t\r\n'\"");
        if (trimmed.len > 16 * 1024) return error.InvalidShareUri;
        if (!std.mem.startsWith(u8, trimmed, SHARE_URI_PREFIX)) return error.InvalidShareUri;
        const after_scheme = trimmed[SHARE_URI_PREFIX.len..];
        const slash = std.mem.indexOfScalar(u8, after_scheme, '/') orelse return error.InvalidShareUri;
        const uri_host = after_scheme[0..slash];
        const b64 = after_scheme[slash + 1 ..];
        const dec_len = std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(b64) catch return error.InvalidShareUri;
        if (dec_len > 16 * 1024) return error.InvalidShareUri;
        const json = try allocator.alloc(u8, dec_len);
        defer {
            std.crypto.secureZero(u8, json);
            allocator.free(json);
        }
        std.base64.url_safe_no_pad.Decoder.decode(json, b64) catch return error.InvalidShareUri;
        var tok = try fromJson(allocator, json);
        errdefer tok.deinit(allocator);
        if (!std.mem.eql(u8, uri_host, tok.host_addr)) return error.InvalidShareUri;
        return tok;
    }

    pub fn fromJson(allocator: std.mem.Allocator, raw: []const u8) !ShareToken {
        const parsed = std.json.parseFromSlice(std.json.Value, allocator, raw, .{}) catch return error.InvalidShareToken;
        defer parsed.deinit();
        if (parsed.value != .object) return error.InvalidShareToken;
        const obj = parsed.value.object;

        const v_val = obj.get("v") orelse return error.InvalidShareToken;
        if (v_val != .integer or v_val.integer != 2) return error.InvalidShareToken;
        const id_s = getStr(obj, "id") orelse return error.InvalidShareToken;
        if (!wire.isStrictHex(id_s, 8, 64)) return error.InvalidShareToken;
        const host_did = getStr(obj, "host_did") orelse return error.InvalidShareToken;
        if (!wire.isSafeLabel(host_did, 128)) return error.InvalidShareToken;
        const pin_b64 = getStr(obj, "pq_pin") orelse return error.InvalidShareToken;
        if (pin_b64.len > 128) return error.InvalidShareToken;
        const addr_s = getStr(obj, "addr") orelse return error.InvalidShareToken;
        if (!wire.isSafeLabel(addr_s, 128)) return error.InvalidShareToken;
        const kind_s = getStr(obj, "kind") orelse return error.InvalidShareToken;
        const sec_b64 = getStr(obj, "secret") orelse return error.InvalidShareToken;
        if (sec_b64.len > 128) return error.InvalidShareToken;
        const mac_s = getStr(obj, "mac") orelse return error.InvalidShareToken;
        if (mac_s.len > 128) return error.InvalidShareToken;
        const sig_s = getStr(obj, "sig") orelse return error.InvalidShareToken;
        if (sig_s.len > 256) return error.InvalidShareToken;
        const exp_v = obj.get("expires_at") orelse return error.InvalidShareToken;
        if (exp_v != .integer) return error.InvalidShareToken;

        const kind = try ShareKind.parse(kind_s);
        const port_hint: u16 = blk: {
            if (obj.get("port_hint")) |pv| if (pv == .integer and pv.integer > 0 and pv.integer <= 65535) break :blk @intCast(pv.integer);
            break :blk 0;
        };
        const once = blk: {
            if (obj.get("once")) |ov| if (ov == .bool) break :blk ov.bool;
            break :blk false;
        };

        var secret: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &secret);
        const sec_len = std.base64.standard.Decoder.calcSizeForSlice(sec_b64) catch return error.InvalidShareToken;
        if (sec_len != 32) return error.InvalidShareToken;
        std.base64.standard.Decoder.decode(&secret, sec_b64) catch return error.InvalidShareToken;

        var pq_pin: [identity_mod.PQ_PIN_LEN]u8 = undefined;
        const pin_len = std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(pin_b64) catch return error.InvalidShareToken;
        if (pin_len != identity_mod.PQ_PIN_LEN) return error.InvalidShareToken;
        std.base64.url_safe_no_pad.Decoder.decode(&pq_pin, pin_b64) catch return error.InvalidShareToken;

        const cloak_key: ?[wire.CLOAK_KEY_LEN]u8 = blk: {
            if (obj.get("cloak")) |cv| {
                if (cv != .string) return error.InvalidShareToken;
                if (cv.string.len == 0) break :blk null;
                break :blk wire.parseCloakKeyHex(cv.string) catch return error.InvalidShareToken;
            }
            break :blk null;
        };

        return .{
            .version = 2,
            .id = try allocator.dupe(u8, id_s),
            .host_did = try allocator.dupe(u8, host_did),
            .host_pq_pin = pq_pin,
            .host_addr = try allocator.dupe(u8, addr_s),
            .kind = kind,
            .port_hint = port_hint,
            .secret = secret,
            .expires_at = exp_v.integer,
            .once = once,
            .cloak_key = cloak_key,
            .mac_b64 = try allocator.dupe(u8, mac_s),
            .sig_b64 = try allocator.dupe(u8, sig_s),
        };
    }
};

pub fn mintShareToken(
    allocator: std.mem.Allocator,
    id: *const identity_mod.NodeIdentity,
    host_addr: []const u8,
    kind: ShareKind,
    port_hint: u16,
    ttl_sec: i64,
    once: bool,
) !ShareToken {
    return mintShareTokenWithCloak(allocator, id, host_addr, kind, port_hint, ttl_sec, once, null);
}

pub fn mintShareTokenWithCloak(
    allocator: std.mem.Allocator,
    id: *const identity_mod.NodeIdentity,
    host_addr: []const u8,
    kind: ShareKind,
    port_hint: u16,
    ttl_sec: i64,
    once: bool,
    cloak_key: ?[wire.CLOAK_KEY_LEN]u8,
) !ShareToken {
    var rand_id: [8]u8 = undefined;
    compat.randomBytes(&rand_id);
    const hex_chars = "0123456789abcdef";
    var id_hex: [16]u8 = undefined;
    for (0..8) |i| {
        id_hex[i * 2] = hex_chars[rand_id[i] >> 4];
        id_hex[i * 2 + 1] = hex_chars[rand_id[i] & 0x0f];
    }

    var secret: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &secret);
    compat.randomBytes(&secret);

    var tok = ShareToken{
        .version = 2,
        .id = try allocator.dupe(u8, &id_hex),
        .host_did = try allocator.dupe(u8, id.did),
        .host_pq_pin = id.pq_pin,
        .host_addr = try allocator.dupe(u8, host_addr),
        .kind = kind,
        .port_hint = port_hint,
        .secret = secret,
        .expires_at = compat.nowSec() + ttl_sec,
        .once = once,
        .cloak_key = cloak_key,
        .mac_b64 = try allocator.dupe(u8, ""),
        .sig_b64 = try allocator.dupe(u8, ""),
    };
    errdefer tok.deinit(allocator);

    const msg = try tok.signingBytes(allocator);
    defer {
        std.crypto.secureZero(u8, msg);
        allocator.free(msg);
    }

    var mac: [32]u8 = undefined;
    identity_mod.HmacSha3.create(&mac, msg, &secret);
    var mac_b64_buf: [64]u8 = undefined;
    const mac_b64 = std.base64.standard.Encoder.encode(&mac_b64_buf, &mac);
    allocator.free(tok.mac_b64);
    tok.mac_b64 = try allocator.dupe(u8, mac_b64);

    const sig = try id.sign(msg);
    var sig_b64_buf: [128]u8 = undefined;
    const sig_b64 = std.base64.standard.Encoder.encode(&sig_b64_buf, &sig);
    allocator.free(tok.sig_b64);
    tok.sig_b64 = try allocator.dupe(u8, sig_b64);
    return tok;
}

pub fn computeShareProof(
    secret: [32]u8,
    share_id: []const u8,
    client_did: []const u8,
    client_kem_pub: []const u8,
    client_pq_pub: []const u8,
    client_nonce: [16]u8,
) [32]u8 {
    var mac = identity_mod.HmacSha3.init(&secret);
    mac.update("knot-share-pq/2\n");
    mac.update(share_id);
    mac.update(client_did);
    mac.update(client_kem_pub);
    mac.update(client_pq_pub);
    mac.update(&client_nonce);
    var out: [32]u8 = undefined;
    mac.final(&out);
    return out;
}

// Detect the preferred outbound IPv4 address via a kernel route lookup (no packets sent).
pub fn detectLocalIpv4(allocator: std.mem.Allocator) ![]u8 {
    const rc = linux.socket(posix.AF.INET, posix.SOCK.DGRAM | posix.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return allocator.dupe(u8, "127.0.0.1");
    const fd: posix.socket_t = @intCast(rc);
    defer compat.closeFd(fd);

    const dst = wire.parseIpv4Sockaddr("8.8.8.8", 80) catch return allocator.dupe(u8, "127.0.0.1");
    if (linux.errno(linux.connect(fd, @ptrCast(&dst), @sizeOf(posix.sockaddr.in))) != .SUCCESS) {
        return allocator.dupe(u8, "127.0.0.1");
    }
    var actual: posix.sockaddr.storage = std.mem.zeroes(posix.sockaddr.storage);
    var actual_len: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
    if (linux.errno(linux.getsockname(fd, @ptrCast(&actual), &actual_len)) != .SUCCESS) {
        return allocator.dupe(u8, "127.0.0.1");
    }
    const sin: *const posix.sockaddr.in = @ptrCast(@alignCast(&actual));
    const ip = std.mem.bigToNative(u32, sin.addr);
    if (ip == 0) return allocator.dupe(u8, "127.0.0.1");
    return std.fmt.allocPrint(allocator, "{d}.{d}.{d}.{d}", .{
        (ip >> 24) & 0xff,
        (ip >> 16) & 0xff,
        (ip >> 8) & 0xff,
        ip & 0xff,
    });
}

const SharePipeStream = struct {
    const IDLE_TIMEOUT_MS: i64 = 120_000;
    const CONNECT_TIMEOUT_MS: i64 = 5_000;

    session: *qs.PeerSession,
    stream_id: u64,
    local_fd: posix.socket_t,
    last_active_ms: i64,
    connecting: bool = false,
    connect_started_ms: i64 = 0,
    quic_eof: bool = false,
    local_eof: bool = false,
    local_shutdown_sent: bool = false,
    pending_out: [16384]u8 = undefined,
    pending_out_len: usize = 0,

    fn deinit(self: *SharePipeStream) void {
        if (self.local_fd >= 0) compat.closeFd(self.local_fd);
    }

    fn failAndClose(self: *SharePipeStream) bool {
        self.session.transport.closeStream(self.stream_id) catch {};
        return false;
    }

    fn flushPendingOut(self: *SharePipeStream, now: i64) bool {
        var rounds: usize = 0;
        while (self.pending_out_len > 0 and rounds < 8) : (rounds += 1) {
            const rc = linux.write(self.local_fd, &self.pending_out, self.pending_out_len);
            const e = linux.errno(rc);
            if (e == .AGAIN or e == .INTR) return true;
            if (e != .SUCCESS or rc == 0) return false;
            self.last_active_ms = now;
            const written: usize = @intCast(rc);
            if (written >= self.pending_out_len) {
                self.pending_out_len = 0;
                break;
            }
            const rem = self.pending_out_len - written;
            std.mem.copyForwards(u8, self.pending_out[0..rem], self.pending_out[written..self.pending_out_len]);
            self.pending_out_len = rem;
        }
        return true;
    }

    fn tick(self: *SharePipeStream) bool {
        const now = compat.monoMs();
        if (self.connecting) {
            if (now - self.connect_started_ms > CONNECT_TIMEOUT_MS) return self.failAndClose();
            var pfds = [_]posix.pollfd{.{ .fd = self.local_fd, .events = posix.POLL.OUT, .revents = 0 }};
            const prc = linux.poll(&pfds, 1, 0);
            if (linux.errno(prc) == .SUCCESS and prc > 0) {
                if ((pfds[0].revents & (posix.POLL.ERR | posix.POLL.HUP | posix.POLL.NVAL)) != 0) return self.failAndClose();
                var so_err: c_int = 0;
                var optlen: posix.socklen_t = @sizeOf(c_int);
                const grc = linux.getsockopt(self.local_fd, posix.SOL.SOCKET, posix.SO.ERROR, std.mem.asBytes(&so_err).ptr, &optlen);
                if (linux.errno(grc) != .SUCCESS or so_err != 0) return self.failAndClose();
                self.connecting = false;
                self.last_active_ms = now;
            } else {
                return true;
            }
        }
        if (now - self.last_active_ms > IDLE_TIMEOUT_MS) return self.failAndClose();
        if (self.pending_out_len > 0 and !self.flushPendingOut(now)) return self.failAndClose();

        var tmp: [16384]u8 = undefined;
        if (!self.quic_eof and self.pending_out_len == 0) {
            var rounds: usize = 0;
            while (rounds < 16 and self.pending_out_len == 0) : (rounds += 1) {
                const n = self.session.transport.receiveFromStream(self.stream_id, &self.pending_out) catch |err| {
                    if (err == error.StreamClosed or err == error.StreamNotFound) {
                        self.quic_eof = true;
                    }
                    break;
                };
                if (n == 0) break;
                self.last_active_ms = now;
                self.pending_out_len = n;
                if (!self.flushPendingOut(now)) return self.failAndClose();
            }
        }
        if (self.quic_eof and self.pending_out_len == 0 and !self.local_shutdown_sent) {
            _ = linux.shutdown(self.local_fd, posix.SHUT.WR);
            self.local_shutdown_sent = true;
        }
        if (!self.local_eof) {
            var rounds: usize = 0;
            while (rounds < 16) : (rounds += 1) {
                const avail = self.session.streamWritableBytes(self.stream_id);
                if (avail == 0) break;
                const cap = @min(tmp.len, avail);
                const rc = linux.read(self.local_fd, &tmp, cap);
                const e = linux.errno(rc);
                if (e == .AGAIN or e == .INTR) break;
                if (e != .SUCCESS or rc == 0) {
                    self.local_eof = true;
                    self.session.transport.closeStream(self.stream_id) catch {};
                    break;
                }
                self.last_active_ms = now;
                self.session.sendOnStreamNonblock(self.stream_id, tmp[0..rc]) catch return self.failAndClose();
            }
        }
        return !(self.quic_eof and self.local_eof and self.pending_out_len == 0);
    }
};

const ShareNcStream = struct {
    session: *qs.PeerSession,
    stream_id: u64,
    in_fd: posix.fd_t,
    out_fd: posix.fd_t,
    in_is_tty: bool = false,
    orig_in_flags: ?usize = null,
    local_eof: bool = false,
    quic_eof: bool = false,
    done_since_ms: i64 = 0,

    fn restoreFlags(self: *ShareNcStream) void {
        if (self.orig_in_flags) |fl| {
            _ = linux.fcntl(self.in_fd, posix.F.SETFL, fl);
            self.orig_in_flags = null;
        }
    }

    fn tick(self: *ShareNcStream) bool {
        var tmp: [16384]u8 = undefined;
        if (!self.local_eof) {
            var rounds: usize = 0;
            while (rounds < 4) : (rounds += 1) {
                const avail = self.session.streamWritableBytes(self.stream_id);
                if (avail == 0) break;
                const cap = @min(tmp.len, avail);
                const rc = linux.read(self.in_fd, &tmp, cap);
                const e = linux.errno(rc);
                if (e == .AGAIN or e == .INTR) break;
                if (e != .SUCCESS or rc == 0) {
                    self.local_eof = true;
                    self.session.transport.closeStream(self.stream_id) catch {};
                    break;
                }
                self.session.sendOnStreamNonblock(self.stream_id, tmp[0..rc]) catch return false;
            }
        }
        if (!self.quic_eof) {
            var rounds: usize = 0;
            while (rounds < 8) : (rounds += 1) {
                const n = self.session.transport.receiveFromStream(self.stream_id, &tmp) catch |err| {
                    if (err == error.StreamClosed or err == error.StreamNotFound) {
                        self.quic_eof = true;
                        if (self.in_is_tty and !self.local_eof) {
                            self.local_eof = true;
                            self.session.transport.closeStream(self.stream_id) catch {};
                        }
                    }
                    break;
                };
                if (n == 0) break;
                compat.writeAllFd(self.out_fd, tmp[0..n]) catch return false;
            }
        }
        if (self.quic_eof and (self.local_eof or self.in_is_tty)) {
            if (self.session.transport.unacked_frames.items.len == 0) return false;
            const now = compat.monoMs();
            if (self.done_since_ms == 0) self.done_since_ms = now;
            if (now - self.done_since_ms >= 500) return false;
        }
        return true;
    }
};

const ShareShellMode = enum {
    awaiting_req,
    exec_running,
    pty_running,
    done,
};

const ShareShellStream = struct {
    const MAX_SHELL_RX_BUF: usize = 256 * 1024;
    const REQ_TIMEOUT_MS: i64 = 10_000;
    const IDLE_TIMEOUT_MS: i64 = 300_000;

    allocator: std.mem.Allocator,
    session: *qs.PeerSession,
    stream_id: u64,
    default_cd: []const u8,
    mode: ShareShellMode = .awaiting_req,
    created_ms: i64,
    last_active_ms: i64,
    rx_buf: std.ArrayList(u8) = .empty,
    pending_in: std.ArrayList(u8) = .empty,
    stdin_eof_pending: bool = false,
    child_pid: posix.pid_t = 0,
    child_exited: bool = false,
    child_exit_code: u8 = 0,
    child_exited_ms: i64 = 0,
    stdin_fd: posix.fd_t = -1,
    stdout_fd: posix.fd_t = -1,
    stderr_fd: posix.fd_t = -1,
    pty: ?liblink.platform.pty.Pty = null,

    fn init(allocator: std.mem.Allocator, session: *qs.PeerSession, stream_id: u64, default_cd: []const u8) !*ShareShellStream {
        const s = try allocator.create(ShareShellStream);
        const now = compat.monoMs();
        s.* = .{
            .allocator = allocator,
            .session = session,
            .stream_id = stream_id,
            .default_cd = default_cd,
            .created_ms = now,
            .last_active_ms = now,
        };
        return s;
    }

    fn deinit(self: *ShareShellStream) void {
        if (self.child_pid > 0) {
            compat.killAndReap(self.child_pid);
            self.child_pid = -1;
        }
        self.rx_buf.deinit(self.allocator);
        self.pending_in.deinit(self.allocator);
        if (self.stdin_fd >= 0) compat.closeFd(self.stdin_fd);
        if (self.stdout_fd >= 0) compat.closeFd(self.stdout_fd);
        if (self.stderr_fd >= 0) compat.closeFd(self.stderr_fd);
        if (self.pty) |*p| p.deinit();
        self.allocator.destroy(self);
    }

    fn inputFd(self: *const ShareShellStream) posix.fd_t {
        if (self.mode == .pty_running) return if (self.pty) |p| p.master_fd else -1;
        return self.stdin_fd;
    }

    fn flushPendingIn(self: *ShareShellStream) void {
        const fd = self.inputFd();
        if (fd < 0) {
            self.pending_in.clearRetainingCapacity();
            return;
        }
        var rounds: usize = 0;
        while (self.pending_in.items.len > 0 and rounds < 16) : (rounds += 1) {
            const wrc = linux.write(fd, self.pending_in.items.ptr, self.pending_in.items.len);
            const we = linux.errno(wrc);
            if (we == .AGAIN or we == .INTR) break;
            if (we != .SUCCESS or wrc == 0) {
                self.pending_in.clearRetainingCapacity();
                if (self.mode == .exec_running and self.stdin_fd >= 0) {
                    compat.closeFd(self.stdin_fd);
                    self.stdin_fd = -1;
                }
                return;
            }
            const written: usize = @intCast(wrc);
            if (written >= self.pending_in.items.len) {
                self.pending_in.clearRetainingCapacity();
                break;
            }
            const rem = self.pending_in.items.len - written;
            std.mem.copyForwards(u8, self.pending_in.items[0..rem], self.pending_in.items[written..]);
            self.pending_in.items.len = rem;
        }
    }

    fn writeOrBufferStdin(self: *ShareShellStream, data: []const u8) void {
        const fd = self.inputFd();
        if (data.len == 0 or fd < 0) return;
        self.flushPendingIn();
        if (self.inputFd() < 0) return;
        if (self.pending_in.items.len > 0) {
            if (self.pending_in.items.len + data.len <= 256 * 1024) {
                self.pending_in.appendSlice(self.allocator, data) catch {};
            }
            return;
        }
        const wrc = linux.write(fd, data.ptr, data.len);
        const we = linux.errno(wrc);
        if (we == .AGAIN or we == .INTR) {
            if (data.len <= 256 * 1024) self.pending_in.appendSlice(self.allocator, data) catch {};
            return;
        }
        if (we != .SUCCESS or wrc == 0) {
            if (self.mode == .exec_running and self.stdin_fd >= 0) {
                compat.closeFd(self.stdin_fd);
                self.stdin_fd = -1;
            }
            return;
        }
        const written: usize = @intCast(wrc);
        if (written < data.len and data.len - written <= 256 * 1024) {
            self.pending_in.appendSlice(self.allocator, data[written..]) catch {};
        }
    }

    fn tick(self: *ShareShellStream) bool {
        if (self.mode == .done) return false;
        const now = compat.monoMs();
        if (self.mode == .awaiting_req and (now - self.created_ms) > REQ_TIMEOUT_MS) {
            self.session.transport.closeStream(self.stream_id) catch {};
            self.mode = .done;
            return false;
        }
        if (self.mode != .pty_running and self.mode != .exec_running and (now - self.last_active_ms) > IDLE_TIMEOUT_MS) {
            self.session.transport.closeStream(self.stream_id) catch {};
            self.mode = .done;
            return false;
        }
        if (self.mode == .exec_running or self.mode == .pty_running) {
            self.flushPendingIn();
            if (self.mode == .exec_running and self.stdin_eof_pending and self.pending_in.items.len == 0 and self.stdin_fd >= 0) {
                compat.closeFd(self.stdin_fd);
                self.stdin_fd = -1;
                self.stdin_eof_pending = false;
            }
        }

        var tmp: [8192]u8 = undefined;
        var stream_eof = false;
        var iters: usize = 0;
        while (iters < 32 and self.rx_buf.items.len < MAX_SHELL_RX_BUF) : (iters += 1) {
            const cap = @min(tmp.len, MAX_SHELL_RX_BUF - self.rx_buf.items.len);
            const n = self.session.transport.receiveFromStream(self.stream_id, tmp[0..cap]) catch |err| {
                if (err == error.StreamClosed or err == error.StreamNotFound) stream_eof = true;
                break;
            };
            if (n == 0) break;
            self.last_active_ms = now;
            self.rx_buf.appendSlice(self.allocator, tmp[0..n]) catch break;
        }

        var popped: usize = 0;
        while (popped < 32) : (popped += 1) {
            if ((self.mode == .exec_running and self.pending_in.items.len > 0) or
                (self.mode == .pty_running and self.pending_in.items.len >= 128 * 1024))
            {
                break;
            }
            const maybe_frame = attached.tryPopFrame(self.allocator, &self.rx_buf) catch {
                self.session.transport.closeStream(self.stream_id) catch {};
                self.mode = .done;
                return false;
            };
            const fv = maybe_frame orelse break;
            var frame = fv;
            defer frame.deinit(self.allocator);
            self.handleFrame(frame) catch |err| {
                self.sendAttachedNonblock(.err, @errorName(err)) catch {};
                self.session.transport.closeStream(self.stream_id) catch {};
                self.mode = .done;
                return false;
            };
        }

        if (stream_eof and self.mode == .exec_running and self.stdin_fd >= 0) {
            if (self.pending_in.items.len == 0) {
                compat.closeFd(self.stdin_fd);
                self.stdin_fd = -1;
            } else {
                self.stdin_eof_pending = true;
            }
        }

        switch (self.mode) {
            .exec_running => self.pumpExec(),
            .pty_running => self.pumpPty(),
            else => {},
        }

        if (stream_eof and self.mode == .awaiting_req) {
            self.mode = .done;
        }
        return self.mode != .done;
    }

    fn handleFrame(self: *ShareShellStream, frame: attached.Frame) !void {
        switch (self.mode) {
            .awaiting_req => switch (frame.msg_type) {
                .req_exec => {
                    const req = try attached.decodeExecReq(frame.payload);
                    const cd = if (self.default_cd.len > 0) self.default_cd else req.cd;
                    const spawned = try link.spawnExecSafe(cd, req.cmd);
                    self.child_pid = spawned.pid;
                    self.stdin_fd = spawned.stdin_fd;
                    self.stdout_fd = spawned.stdout_fd;
                    self.stderr_fd = spawned.stderr_fd;
                    self.mode = .exec_running;
                },
                .req_pty => {
                    const req = try attached.decodePtyReq(frame.payload);
                    const cd = if (self.default_cd.len > 0) self.default_cd else req.cd;
                    const safe_term = if (isSafeTerm(req.term)) req.term else "xterm-256color";
                    const spawned = try link.spawnPtySafe(self.allocator, req.rows, req.cols, safe_term, cd, req.cmd);
                    self.child_pid = spawned.pid;
                    self.pty = spawned.pty;
                    self.mode = .pty_running;
                },
                else => return error.AccessDenied,
            },
            .exec_running => switch (frame.msg_type) {
                .data => {
                    self.writeOrBufferStdin(frame.payload);
                },
                .eof => {
                    if (self.stdin_fd >= 0) {
                        if (self.pending_in.items.len == 0) {
                            compat.closeFd(self.stdin_fd);
                            self.stdin_fd = -1;
                        } else {
                            self.stdin_eof_pending = true;
                        }
                    }
                },
                else => {},
            },
            .pty_running => switch (frame.msg_type) {
                .data => {
                    if (frame.payload.len > 0) self.writeOrBufferStdin(frame.payload);
                },
                .winch => {
                    if (frame.payload.len >= 4) {
                        const rows = std.mem.readInt(u16, frame.payload[0..2], .big);
                        const cols = std.mem.readInt(u16, frame.payload[2..4], .big);
                        if (self.pty) |*p| p.setWindowSize(rows, cols) catch {};
                    }
                },
                .eof => {
                    if (self.pty) |p| {
                        const predict = @import("../fleet/predict.zig");
                        if ((predict.pollTtyFlags(p.master_fd) & predict.FLAG_ICANON) != 0) {
                            self.writeOrBufferStdin(&[_]u8{0x04});
                        }
                    }
                },
                else => {},
            },
            .done => {},
        }
    }

    fn sendAttachedNonblock(self: *ShareShellStream, msg_type: attached.MsgType, payload: []const u8) !void {
        const need = 5 + payload.len;
        if (self.session.transport.unacked_frames.items.len >= qs.PeerSession.MAX_UNACKED_FRAMES) return error.WouldBlock;
        const stream = self.session.transport.connection.getStream(self.stream_id) orelse return error.StreamNotFound;
        const total_produced = stream.send_offset + stream.sendPendingLen();
        const available: usize = if (stream.send_max > total_produced)
            @intCast(stream.send_max - total_produced)
        else
            0;
        if (available < need) return error.WouldBlock;
        var hdr: [5]u8 = undefined;
        hdr[0] = @backingInt(msg_type);
        std.mem.writeInt(u32, hdr[1..5], @intCast(payload.len), .big);
        try stream.ensureSendUnusedCapacity(need);
        try stream.write(&hdr);
        if (payload.len > 0) try stream.write(payload);
        self.session.transport.flush() catch {};
        if (self.session.on_cloak_flush) |cb| cb(self.session.cloak_ctx);
    }

    fn pumpExec(self: *ShareShellStream) void {
        var buf: [8192]u8 = undefined;
        if (self.stdout_fd >= 0) {
            var rounds: usize = 0;
            while (rounds < 16) : (rounds += 1) {
                const avail = self.session.streamWritableBytes(self.stream_id);
                if (avail < 32) break;
                const cap = @min(buf.len, avail - 16);
                const rc = linux.read(self.stdout_fd, &buf, cap);
                const e = linux.errno(rc);
                if (e == .AGAIN or e == .INTR) break;
                if (e != .SUCCESS or rc == 0) {
                    compat.closeFd(self.stdout_fd);
                    self.stdout_fd = -1;
                    break;
                }
                self.last_active_ms = compat.monoMs();
                self.sendAttachedNonblock(.data, buf[0..rc]) catch {};
            }
        }
        if (self.stderr_fd >= 0) {
            var rounds: usize = 0;
            while (rounds < 16) : (rounds += 1) {
                const avail = self.session.streamWritableBytes(self.stream_id);
                if (avail < 32) break;
                const cap = @min(buf.len, avail - 16);
                const rc = linux.read(self.stderr_fd, &buf, cap);
                const e = linux.errno(rc);
                if (e == .AGAIN or e == .INTR) break;
                if (e != .SUCCESS or rc == 0) {
                    compat.closeFd(self.stderr_fd);
                    self.stderr_fd = -1;
                    break;
                }
                self.last_active_ms = compat.monoMs();
                self.sendAttachedNonblock(.stderr, buf[0..rc]) catch {};
            }
        }
        if (!self.child_exited and self.child_pid > 0) {
            var status: i32 = 0;
            const wrc = linux.waitpid(self.child_pid, &status, linux.W.NOHANG);
            if (linux.errno(wrc) == .SUCCESS and wrc > 0) {
                self.child_pid = 0;
                const ustatus: u32 = @bitCast(status);
                self.child_exit_code = if ((ustatus & 0x7f) == 0) @intCast((ustatus >> 8) & 0xff) else @intCast(128 + (ustatus & 0x7f));
                self.child_exited = true;
                self.child_exited_ms = compat.monoMs();
            }
        }
        if (self.child_exited) {
            const drain_expired = (compat.monoMs() - self.child_exited_ms) > 10_000;
            if ((self.stdout_fd < 0 and self.stderr_fd < 0) or drain_expired) {
                const sent_fin = blk: {
                    self.session.writeStreamEofAndExitNonblock(
                        self.stream_id,
                        @backingInt(attached.MsgType.eof),
                        @backingInt(attached.MsgType.exit),
                        self.child_exit_code,
                    ) catch break :blk false;
                    break :blk true;
                };
                if (sent_fin or drain_expired) {
                    self.session.transport.closeStream(self.stream_id) catch {};
                    self.mode = .done;
                }
            }
        }
    }

    fn pumpPty(self: *ShareShellStream) void {
        var buf: [8192]u8 = undefined;
        var pty_eof = false;
        if (self.pty) |*p| {
            var rounds: usize = 0;
            while (rounds < 16) : (rounds += 1) {
                const avail = self.session.streamWritableBytes(self.stream_id);
                if (avail < 32) break;
                const cap = @min(buf.len, avail - 16);
                const rc = linux.read(p.master_fd, &buf, cap);
                const e = linux.errno(rc);
                if (e == .AGAIN or e == .INTR) break;
                if (e != .SUCCESS or rc == 0) {
                    pty_eof = true;
                    break;
                }
                self.last_active_ms = compat.monoMs();
                self.sendAttachedNonblock(.data, buf[0..rc]) catch break;
            }
        }
        if (!self.child_exited and self.child_pid > 0) {
            var status: i32 = 0;
            const wrc = linux.waitpid(self.child_pid, &status, linux.W.NOHANG);
            if (linux.errno(wrc) == .SUCCESS and wrc > 0) {
                self.child_pid = 0;
                const ustatus: u32 = @bitCast(status);
                self.child_exit_code = if ((ustatus & 0x7f) == 0) @intCast((ustatus >> 8) & 0xff) else @intCast(128 + (ustatus & 0x7f));
                self.child_exited = true;
                self.child_exited_ms = compat.monoMs();
            }
        }
        if (self.child_exited) {
            const drain_expired = (compat.monoMs() - self.child_exited_ms) > 10_000;
            if (pty_eof or drain_expired or (compat.monoMs() - self.child_exited_ms) > 250) {
                const sent_fin = blk: {
                    self.session.writeStreamEofAndExitNonblock(
                        self.stream_id,
                        @backingInt(attached.MsgType.eof),
                        @backingInt(attached.MsgType.exit),
                        self.child_exit_code,
                    ) catch break :blk false;
                    break :blk true;
                };
                if (sent_fin or drain_expired) {
                    self.session.transport.closeStream(self.stream_id) catch {};
                    self.mode = .done;
                }
            }
        }
    }
};

fn isSafeTerm(s: []const u8) bool {
    if (s.len == 0 or s.len > 64) return false;
    for (s) |ch| {
        const ok = (ch >= 'a' and ch <= 'z') or (ch >= 'A' and ch <= 'Z') or (ch >= '0' and ch <= '9') or
            ch == '-' or ch == '_' or ch == '.' or ch == '+';
        if (!ok) return false;
    }
    return true;
}

pub const MAX_SHARE_SESSIONS: usize = 32;
pub const MAX_SHARE_STREAMS: usize = 16;

// Standalone zero-roster PQ QUIC server bound to exactly one capability-scoped target.
pub const ShareServer = struct {
    allocator: std.mem.Allocator,
    identity: identity_mod.NodeIdentity,
    target: ShareTarget,
    token: ShareToken,
    udp_fd: posix.socket_t,
    bound_port: u16,
    cloak_key: ?[wire.CLOAK_KEY_LEN]u8 = null,
    stealth: bool = false,
    cloak_sink_fd: posix.socket_t = -1,
    cloak_sink_addr: ?posix.sockaddr.storage = null,
    cloak_tx_fd: posix.socket_t = -1,
    cloak_tx_port: u16 = 0,
    consumed: bool = false,
    nc_done: bool = false,
    sessions_accepted: usize = 0,
    sessions: std.AutoHashMap(u64, *qs.PeerSession),
    reassembler: wire.HandshakeReassembler,
    frag_rl: wire.RateLimiter = wire.RateLimiter.init(32, 15),
    handshake_rl: wire.RateLimiter = wire.RateLimiter.init(8, 500),
    global_handshake_rl: wire.GlobalRateLimiter = wire.GlobalRateLimiter.init(30, 60),
    global_frag_rl: wire.GlobalRateLimiter = wire.GlobalRateLimiter.init(200, 4),
    reject_rl: wire.RateLimiter = wire.RateLimiter.init(3, 1000),
    global_reject_rl: wire.GlobalRateLimiter = wire.GlobalRateLimiter.init(8, 200),
    replay_cache: wire.ReplayCache = .{},
    pipes: std.ArrayList(SharePipeStream) = .empty,
    shells: std.ArrayList(*ShareShellStream) = .empty,
    nc_stream: ?ShareNcStream = null,
    on_event_ctx: ?*anyopaque = null,
    on_connect: ?*const fn (ctx: ?*anyopaque, total_active: usize) void = null,
    on_disconnect: ?*const fn (ctx: ?*anyopaque, total_active: usize) void = null,

    pub fn init(
        allocator: std.mem.Allocator,
        listen_spec: []const u8,
        advertise_override: ?[]const u8,
        target: ShareTarget,
        ttl_sec: i64,
        once: bool,
    ) !ShareServer {
        return initWithCloak(allocator, listen_spec, advertise_override, target, ttl_sec, once, null, false);
    }

    pub fn initWithCloak(
        allocator: std.mem.Allocator,
        listen_spec: []const u8,
        advertise_override: ?[]const u8,
        target: ShareTarget,
        ttl_sec: i64,
        once: bool,
        cloak_key: ?[wire.CLOAK_KEY_LEN]u8,
        stealth: bool,
    ) !ShareServer {
        var owned_target = target;
        errdefer owned_target.deinit(allocator);

        var seed: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &seed);
        compat.randomBytes(&seed);
        var id = try identity_mod.NodeIdentity.fromSeed(allocator, seed);
        errdefer id.deinit();

        const hp = try wire.parseHostPort(listen_spec, 0);
        const bound = try wire.bindUdpSocket(hp.host, hp.port);
        errdefer compat.closeFd(bound.fd);

        var cloak_sink_fd: posix.socket_t = -1;
        var cloak_sink_addr: ?posix.sockaddr.storage = null;
        var cloak_tx_fd: posix.socket_t = -1;
        var cloak_tx_port: u16 = 0;
        if (cloak_key != null) {
            const sink = try wire.bindExclusiveLoopbackUdp();
            cloak_sink_fd = sink.fd;
            cloak_sink_addr = sink.addr;
            const tx = try wire.bindExclusiveLoopbackUdp();
            cloak_tx_fd = tx.fd;
            cloak_tx_port = tx.bound_port;
        }
        errdefer {
            if (cloak_sink_fd >= 0) compat.closeFd(cloak_sink_fd);
            if (cloak_tx_fd >= 0) compat.closeFd(cloak_tx_fd);
        }

        var adv_owned: ?[]u8 = null;
        defer if (adv_owned) |a| allocator.free(a);
        const adv_addr = if (advertise_override) |ao| ao else blk: {
            if (!std.mem.eql(u8, hp.host, "0.0.0.0") and !std.mem.eql(u8, hp.host, "*")) {
                adv_owned = try std.fmt.allocPrint(allocator, "{s}:{d}", .{ hp.host, bound.bound_port });
                break :blk adv_owned.?;
            }
            const lan_ip = try detectLocalIpv4(allocator);
            defer allocator.free(lan_ip);
            adv_owned = try std.fmt.allocPrint(allocator, "{s}:{d}", .{ lan_ip, bound.bound_port });
            break :blk adv_owned.?;
        };

        var tok = try mintShareTokenWithCloak(
            allocator,
            &id,
            adv_addr,
            owned_target.kind(),
            owned_target.portHint(),
            ttl_sec,
            once,
            cloak_key,
        );
        errdefer tok.deinit(allocator);

        return .{
            .allocator = allocator,
            .identity = id,
            .target = owned_target,
            .token = tok,
            .udp_fd = bound.fd,
            .bound_port = bound.bound_port,
            .cloak_key = cloak_key,
            .stealth = stealth or (cloak_key != null),
            .cloak_sink_fd = cloak_sink_fd,
            .cloak_sink_addr = cloak_sink_addr,
            .cloak_tx_fd = cloak_tx_fd,
            .cloak_tx_port = cloak_tx_port,
            .sessions = std.AutoHashMap(u64, *qs.PeerSession).init(allocator),
            .reassembler = wire.HandshakeReassembler.init(allocator),
        };
    }

    fn pumpCloakTxCallback(ctx: ?*anyopaque) void {
        const self: *ShareServer = @ptrCast(@alignCast(ctx orelse return));
        self.pumpCloakTx();
    }

    fn pumpCloakTx(self: *ShareServer) void {
        const ck = self.cloak_key orelse return;
        if (self.cloak_sink_fd < 0 or self.cloak_tx_port == 0) return;
        var buf: [2048]u8 = undefined;
        var rounds: usize = 0;
        while (rounds < 4096) : (rounds += 1) {
            const pkt = wire.recvfromStorage(self.cloak_sink_fd, &buf, true) catch break;
            if (pkt.len < 1 + wire.CONN_ID_LEN + 1 + 16) continue;
            if (pkt.src.family != posix.AF.INET) continue;
            const sin: *const posix.sockaddr.in = @ptrCast(@alignCast(&pkt.src));
            if (std.mem.bigToNative(u32, sin.addr) != 0x7f000001) continue;
            if (std.mem.bigToNative(u16, sin.port) != self.cloak_tx_port) continue;

            const dcid = buf[1 .. 1 + wire.CONN_ID_LEN];
            var it = self.sessions.valueIterator();
            while (it.next()) |sp| {
                const s = sp.*;
                const dst = s.wire_peer_addr orelse continue;
                if (std.mem.eql(u8, &s.remote_cid, dcid)) {
                    _ = wire.sendtoStorageCloaked(self.udp_fd, buf[0..pkt.len], dst, ck) catch {};
                    break;
                }
            }
        }
    }

    fn hasRemoteCid(self: *const ShareServer, cid: [wire.CONN_ID_LEN]u8) bool {
        var it = self.sessions.valueIterator();
        while (it.next()) |sp| {
            if (std.mem.eql(u8, &sp.*.remote_cid, &cid)) return true;
        }
        return false;
    }

    pub fn deinit(self: *ShareServer) void {
        if (self.nc_stream) |*ncs| ncs.restoreFlags();
        for (self.pipes.items) |*p| p.deinit();
        self.pipes.deinit(self.allocator);
        for (self.shells.items) |sh| sh.deinit();
        self.shells.deinit(self.allocator);

        var sit_close = self.sessions.valueIterator();
        while (sit_close.next()) |s| s.*.transport.sendClose() catch {};
        self.pumpCloakTx();
        var sit = self.sessions.valueIterator();
        while (sit.next()) |s| s.*.deinit();
        self.sessions.deinit();
        self.reassembler.deinit();
        if (self.cloak_sink_fd >= 0) compat.closeFd(self.cloak_sink_fd);
        if (self.cloak_tx_fd >= 0) compat.closeFd(self.cloak_tx_fd);
        if (self.cloak_key) |*ck| std.crypto.secureZero(u8, ck);
        compat.closeFd(self.udp_fd);
        self.token.deinit(self.allocator);
        self.target.deinit(self.allocator);
        self.identity.deinit();
    }

    pub fn isExpired(self: *const ShareServer) bool {
        return compat.nowSec() > self.token.expires_at;
    }

    // Service UDP packets, handshakes, streams, keepalives, and expiry; returns false when done/expired.
    pub fn tick(self: *ShareServer, poll_ms: i32) bool {
        if (self.isExpired()) {
            self.closeAllSessions();
            return false;
        }

        self.pumpCloakTx();
        const ready = wire.pollTwoFdsReadable(self.udp_fd, self.cloak_sink_fd, poll_ms);
        if (ready.b) self.pumpCloakTx();
        if (ready.a) {
            var buf: [2128]u8 = undefined;
            var uncloak_buf: [2128]u8 = undefined;
            var count: usize = 0;
            while (count < 128) : (count += 1) {
                const pkt = wire.recvfromStorage(self.udp_fd, &buf, true) catch break;
                if (pkt.len == 0) continue;
                const payload = if (self.cloak_key) |ck|
                    (wire.uncloakPacket(ck, buf[0..pkt.len], &uncloak_buf) orelse continue)
                else
                    buf[0..pkt.len];
                if (payload.len == 0) continue;
                self.handleUdpPacket(payload, pkt.src);
            }
        }

        const now = compat.monoMs();
        var closed_keys: std.ArrayList(u64) = .empty;
        defer closed_keys.deinit(self.allocator);

        var it = self.sessions.iterator();
        while (it.next()) |entry| {
            const sess = entry.value_ptr.*;
            if (sess.transport.isRemoteClosed() or sess.isNearPnExhaustion() or (now - sess.last_rx_ms) > 30_000) {
                closed_keys.append(self.allocator, entry.key_ptr.*) catch {};
                continue;
            }

            // Reply only to keepalive pings on Stream 0; never send roster frames.
            var frames: std.ArrayList([]u8) = .empty;
            defer {
                for (frames.items) |f| self.allocator.free(f);
                frames.deinit(self.allocator);
            }
            sess.drainCtrlFrames(&frames) catch |err| {
                if (err == error.FrameTooLarge) {
                    sess.transport.sendClose() catch {};
                    closed_keys.append(self.allocator, entry.key_ptr.*) catch {};
                    continue;
                }
            };
            for (frames.items) |f| self.handleCtrlPingOnly(sess, f);

            while (sess.transport.acceptRemoteStream()) |sid| {
                self.acceptShareStream(sess, sid, true);
            }
            var pai: usize = 0;
            while (pai < sess.pending_accept_streams.items.len) {
                const pa = sess.pending_accept_streams.items[pai];
                var op_b: [1]u8 = undefined;
                const rn = sess.transport.receiveFromStream(pa.sid, &op_b) catch {
                    sess.transport.closeStream(pa.sid) catch {};
                    _ = sess.pending_accept_streams.orderedRemove(pai);
                    continue;
                };
                if (rn == 1) {
                    _ = sess.pending_accept_streams.orderedRemove(pai);
                    self.dispatchShareOp(sess, pa.sid, op_b[0]);
                } else if (now - pa.created_ms > 5_000) {
                    sess.transport.closeStream(pa.sid) catch {};
                    _ = sess.pending_accept_streams.orderedRemove(pai);
                } else {
                    pai += 1;
                }
            }
            sess.transport.flush() catch {};
        }

        var pi: usize = 0;
        while (pi < self.pipes.items.len) {
            if (!self.pipes.items[pi].tick()) {
                self.pipes.items[pi].deinit();
                _ = self.pipes.orderedRemove(pi);
            } else pi += 1;
        }

        var si: usize = 0;
        while (si < self.shells.items.len) {
            if (!self.shells.items[si].tick()) {
                self.shells.items[si].deinit();
                _ = self.shells.orderedRemove(si);
            } else si += 1;
        }

        if (self.nc_stream) |*ncs| {
            if (!ncs.tick()) {
                ncs.session.transport.flush() catch {};
                ncs.restoreFlags();
                self.nc_stream = null;
                self.nc_done = true;
            }
        }

        // Flush any newly written stream bytes immediately.
        var fit = self.sessions.valueIterator();
        while (fit.next()) |s| s.*.transport.flush() catch {};
        self.pumpCloakTx();

        for (closed_keys.items) |key| {
            if (self.sessions.fetchRemove(key)) |kv| {
                self.dropStreamsForSession(kv.value);
                kv.value.deinit();
                if (self.on_disconnect) |cb| cb(self.on_event_ctx, self.sessions.count());
            }
        }

        if (self.nc_done) return false;
        if (self.target.kind() == .nc and self.consumed and self.sessions.count() == 0) return false;
        if (self.token.once and self.consumed and self.sessions.count() == 0) return false;
        return true;
    }

    fn closeAllSessions(self: *ShareServer) void {
        var it_close = self.sessions.valueIterator();
        while (it_close.next()) |s| {
            self.dropStreamsForSession(s.*);
            s.*.transport.sendClose() catch {};
        }
        self.pumpCloakTx();
        var it = self.sessions.valueIterator();
        while (it.next()) |s| s.*.deinit();
        self.sessions.clearRetainingCapacity();
        if (self.on_disconnect) |cb| cb(self.on_event_ctx, 0);
    }

    fn dropStreamsForSession(self: *ShareServer, dead: *qs.PeerSession) void {
        var i: usize = 0;
        while (i < self.pipes.items.len) {
            if (self.pipes.items[i].session == dead) {
                self.pipes.items[i].deinit();
                _ = self.pipes.orderedRemove(i);
            } else i += 1;
        }
        i = 0;
        while (i < self.shells.items.len) {
            if (self.shells.items[i].session == dead) {
                self.shells.items[i].deinit();
                _ = self.shells.orderedRemove(i);
            } else i += 1;
        }
        if (self.nc_stream) |*ncs| {
            if (ncs.session == dead) {
                ncs.restoreFlags();
                self.nc_stream = null;
                self.nc_done = true;
            }
        }
    }

    fn handleUdpPacket(self: *ShareServer, data: []const u8, src: posix.sockaddr.storage) void {
        const b0 = data[0];
        if (b0 == wire.PACKET_HANDSHAKE_FRAG) {
            if (!wire.HandshakeReassembler.isValidFragmentHeaderForSrc(data, src)) return;
            const now_ms = compat.monoMs();
            if (!self.frag_rl.allow(src, now_ms)) return;
            if (!self.global_frag_rl.allow(now_ms)) return;
            if (self.reassembler.feed(data, src) catch null) |full| {
                defer self.allocator.free(full);
                if (full.len > 0 and full[0] == wire.PACKET_CLIENT_HELLO) {
                    self.handleClientHello(full, src);
                }
            }
            return;
        }
        if (b0 == wire.PACKET_CLIENT_HELLO) {
            self.handleClientHello(data, src);
            return;
        }
        if ((b0 & 0xC0) == 0x40 and data.len >= 1 + wire.CONN_ID_LEN + 1 + 16) {
            const dcid: [wire.CONN_ID_LEN]u8 = data[1..][0..wire.CONN_ID_LEN].*;
            if (self.sessions.get(qs.cidToU64(dcid))) |sess| {
                sess.feedPacketSafe(data, src) catch return;
                sess.last_rx_ms = compat.monoMs();
            }
        }
    }

    fn handleClientHello(self: *ShareServer, data: []const u8, src: posix.sockaddr.storage) void {
        const now_ms = compat.monoMs();
        // Pre-crypto filter: check mode, share ID, and 256-bit HMAC share proof before global rate limit and ML-DSA-65 verify.
        const smeta = qs.ClientHello.peekShareMeta(data) catch return;
        if (!std.mem.eql(u8, smeta.invite_id, self.token.id)) return;
        if (!self.handshake_rl.allow(src, now_ms)) return;
        const expected = computeShareProof(
            self.token.secret,
            self.token.id,
            smeta.did,
            smeta.client_kem_pub,
            smeta.client_pq_pub,
            smeta.client_nonce,
        );
        if (!std.crypto.timing_safe.eql([32]u8, expected, smeta.invite_proof)) return;
        if (!self.global_handshake_rl.allow(now_ms)) return;
        if (self.sessions.count() >= MAX_SHARE_SESSIONS) return;

        var ch = qs.ClientHello.decodeAndVerify(self.allocator, data) catch return;
        defer ch.deinit(self.allocator);

        const use_cloak = self.cloak_key != null and self.cloak_sink_addr != null and self.cloak_tx_fd >= 0;
        if (use_cloak and self.hasRemoteCid(ch.client_cid)) return;

        if (!self.replay_cache.checkAndInsert(data, now_ms)) return;

        var status: qs.HandshakeStatus = .ok;
        if (self.isExpired()) {
            status = .rejected_revoked;
        } else if (self.token.once and self.consumed) {
            status = .rejected_invite;
        }
        if (status != .ok) {
            if (self.stealth or self.cloak_key != null) return;
            if (!self.reject_rl.allow(src, now_ms) or !self.global_reject_rl.allow(now_ms)) return;
            const srv_cid = qs.randomCid();
            var srv_nonce: [16]u8 = undefined;
            compat.randomBytes(&srv_nonce);
            var srv_msg_id_bytes: [4]u8 = undefined;
            compat.randomBytes(&srv_msg_id_bytes);
            const srv_msg_id = std.mem.readInt(u32, &srv_msg_id_bytes, .big);
            const sh_raw = qs.ServerHello.encodeSigned(
                self.allocator,
                &self.identity,
                "share-host",
                status,
                srv_cid,
                ch.client_cid,
                @splat(0),
                srv_nonce,
                ch.raw_bytes,
            ) catch return;
            defer self.allocator.free(sh_raw);
            wire.sendHandshakeChunkedCloaked(self.udp_fd, sh_raw, srv_msg_id, src, self.cloak_key) catch {};
            return;
        }

        var enc = qs.encapsulateToClient(ch.client_kem_pub) catch return;
        defer std.crypto.secureZero(u8, &enc.shared_secret);
        const srv_cid = qs.randomCid();
        var srv_nonce: [16]u8 = undefined;
        compat.randomBytes(&srv_nonce);
        var srv_msg_id_bytes: [4]u8 = undefined;
        compat.randomBytes(&srv_msg_id_bytes);
        const srv_msg_id = std.mem.readInt(u32, &srv_msg_id_bytes, .big);

        const sh_raw = qs.ServerHello.encodeSigned(
            self.allocator,
            &self.identity,
            "share-host",
            status,
            srv_cid,
            ch.client_cid,
            enc.ciphertext,
            srv_nonce,
            ch.raw_bytes,
        ) catch return;
        defer self.allocator.free(sh_raw);

        wire.sendHandshakeChunkedCloaked(self.udp_fd, sh_raw, srv_msg_id, src, self.cloak_key) catch return;

        if (self.token.once) self.consumed = true;
        self.sessions_accepted += 1;

        var secrets = qs.deriveSecrets(enc.shared_secret, ch.raw_bytes, sh_raw);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&secrets));
        const sess = qs.PeerSession.init(
            self.allocator,
            if (use_cloak) self.cloak_tx_fd else self.udp_fd,
            srv_cid,
            ch.client_cid,
            secrets,
            true,
            if (use_cloak) self.cloak_sink_addr.? else src,
            ch.client_did,
            ch.client_name,
        ) catch return;
        if (use_cloak) {
            sess.wire_peer_addr = src;
            sess.cloak_ctx = self;
            sess.on_cloak_flush = pumpCloakTxCallback;
        }

        self.sessions.put(qs.cidToU64(srv_cid), sess) catch {
            sess.deinit();
            return;
        };
        if (self.on_connect) |cb| cb(self.on_event_ctx, self.sessions.count());
    }

    fn handleCtrlPingOnly(self: *ShareServer, sess: *qs.PeerSession, raw: []const u8) void {
        const parsed = std.json.parseFromSlice(std.json.Value, self.allocator, raw, .{}) catch return;
        defer parsed.deinit();
        if (parsed.value != .object) return;
        const t = getStr(parsed.value.object, "type") orelse return;
        if (std.mem.eql(u8, t, "ping")) {
            const now_ms = compat.monoMs();
            if (sess.last_ping_rx_ms == 0) {
                sess.last_ping_rx_ms = now_ms;
            } else if (now_ms > sess.last_ping_rx_ms) {
                const refill: i64 = @divFloor(now_ms - sess.last_ping_rx_ms, 500);
                if (refill > 0) {
                    sess.ping_rx_tokens = @intCast(@min(@as(i64, sess.ping_rx_tokens) + refill, 4));
                    sess.last_ping_rx_ms += refill * 500;
                }
            }
            if (sess.ping_rx_tokens == 0) return;
            sess.ping_rx_tokens -= 1;
            if (parsed.value.object.get("ts")) |ts| if (ts == .integer) {
                var buf: [96]u8 = undefined;
                const pong = std.fmt.bufPrint(&buf, "{{\"type\":\"pong\",\"ts\":{d}}}", .{ts.integer}) catch return;
                sess.sendCtrlJson(pong) catch {};
            };
        }
    }

    fn acceptShareStream(self: *ShareServer, sess: *qs.PeerSession, sid: u64, allow_queue: bool) void {
        var op_buf: [1]u8 = undefined;
        const n = sess.transport.receiveFromStream(sid, &op_buf) catch {
            sess.transport.closeStream(sid) catch {};
            return;
        };
        if (n != 1) {
            if (allow_queue and sess.pending_accept_streams.items.len < 32) {
                sess.pending_accept_streams.append(sess.allocator, .{ .sid = sid, .created_ms = compat.monoMs() }) catch {
                    sess.transport.closeStream(sid) catch {};
                };
            } else {
                sess.transport.closeStream(sid) catch {};
            }
            return;
        }
        self.dispatchShareOp(sess, sid, op_buf[0]);
    }

    fn dispatchShareOp(self: *ShareServer, sess: *qs.PeerSession, sid: u64, op: u8) void {
        switch (self.target) {
            .tcp => |t| {
                if (op != OP_DATA or self.pipes.items.len >= MAX_SHARE_STREAMS) {
                    sess.transport.closeStream(sid) catch {};
                    return;
                }
                const ip = if (std.mem.eql(u8, t.host, "localhost"))
                    [4]u8{ 127, 0, 0, 1 }
                else
                    wire.parseIpv4Literal(t.host) orelse {
                        sess.transport.closeStream(sid) catch {};
                        return;
                    };
                const sin = posix.sockaddr.in{
                    .family = posix.AF.INET,
                    .port = std.mem.nativeToBig(u16, t.port),
                    .addr = @bitCast(ip),
                };
                const started = forward.startConnectTcpNonblock(sin) catch {
                    sess.transport.closeStream(sid) catch {};
                    return;
                };
                const now_ms = compat.monoMs();
                self.pipes.append(self.allocator, .{
                    .session = sess,
                    .stream_id = sid,
                    .local_fd = started.fd,
                    .last_active_ms = now_ms,
                    .connecting = started.in_progress,
                    .connect_started_ms = if (started.in_progress) now_ms else 0,
                }) catch {
                    compat.closeFd(started.fd);
                    sess.transport.closeStream(sid) catch {};
                };
            },
            .unix => |u| {
                if (op != OP_DATA or self.pipes.items.len >= MAX_SHARE_STREAMS) {
                    sess.transport.closeStream(sid) catch {};
                    return;
                }
                const canon = forward.resolveSafeUnixTarget(self.allocator, u) catch {
                    sess.transport.closeStream(sid) catch {};
                    return;
                };
                defer self.allocator.free(canon);
                const started = forward.startConnectUnixNonblock(self.allocator, canon) catch {
                    sess.transport.closeStream(sid) catch {};
                    return;
                };
                const now_ms = compat.monoMs();
                self.pipes.append(self.allocator, .{
                    .session = sess,
                    .stream_id = sid,
                    .local_fd = started.fd,
                    .last_active_ms = now_ms,
                    .connecting = started.in_progress,
                    .connect_started_ms = if (started.in_progress) now_ms else 0,
                }) catch {
                    compat.closeFd(started.fd);
                    sess.transport.closeStream(sid) catch {};
                };
            },
            .nc => |fds| {
                if (op != OP_DATA or self.nc_stream != null) {
                    sess.transport.closeStream(sid) catch {};
                    return;
                }
                const orig_fl = linux.fcntl(fds.in_fd, posix.F.GETFL, @as(usize, 0));
                const saved_fl: ?usize = if (linux.errno(orig_fl) == .SUCCESS) orig_fl else null;
                const in_is_tty = (posix.tcgetattr(fds.in_fd) catch null) != null;
                forward.setNonBlock(fds.in_fd);
                self.nc_stream = .{
                    .session = sess,
                    .stream_id = sid,
                    .in_fd = fds.in_fd,
                    .out_fd = fds.out_fd,
                    .in_is_tty = in_is_tty,
                    .orig_in_flags = saved_fl,
                };
            },
            .sh => |sh_cfg| {
                if (op != OP_SHELL or self.shells.items.len >= MAX_SHARE_STREAMS) {
                    sess.transport.closeStream(sid) catch {};
                    return;
                }
                const sh = ShareShellStream.init(self.allocator, sess, sid, sh_cfg.cd) catch {
                    sess.transport.closeStream(sid) catch {};
                    return;
                };
                self.shells.append(self.allocator, sh) catch sh.deinit();
            },
        }
    }
};

const ShareClientCloak = struct {
    udp_fd: posix.socket_t,
    cloak_sink_fd: posix.socket_t,
    cloak_sink_addr: posix.sockaddr.storage,
    cloak_tx_fd: posix.socket_t,
    cloak_tx_port: u16,
    cloak_key: [wire.CLOAK_KEY_LEN]u8,
    session: ?*qs.PeerSession = null,

    pub fn pump(self: *ShareClientCloak) void {
        const sess = self.session orelse return;
        var buf: [2048]u8 = undefined;
        var rounds: usize = 0;
        while (rounds < 4096) : (rounds += 1) {
            const pkt = wire.recvfromStorage(self.cloak_sink_fd, &buf, true) catch break;
            if (pkt.len < 1 + wire.CONN_ID_LEN + 1 + 16) continue;
            if (pkt.src.family != posix.AF.INET) continue;
            const sin: *const posix.sockaddr.in = @ptrCast(@alignCast(&pkt.src));
            if (std.mem.bigToNative(u32, sin.addr) != 0x7f000001) continue;
            if (std.mem.bigToNative(u16, sin.port) != self.cloak_tx_port) continue;
            const dst = sess.wire_peer_addr orelse continue;
            if (std.mem.eql(u8, &sess.remote_cid, buf[1 .. 1 + wire.CONN_ID_LEN])) {
                _ = wire.sendtoStorageCloaked(self.udp_fd, buf[0..pkt.len], dst, self.cloak_key) catch {};
            }
        }
    }

    fn flushCb(ctx: ?*anyopaque) void {
        const self: *ShareClientCloak = @ptrCast(@alignCast(ctx orelse return));
        self.pump();
    }

    fn deinit(self: *ShareClientCloak, allocator: std.mem.Allocator) void {
        compat.closeFd(self.cloak_sink_fd);
        compat.closeFd(self.cloak_tx_fd);
        std.crypto.secureZero(u8, &self.cloak_key);
        allocator.destroy(self);
    }
};

// Standalone zero-roster PQ QUIC client connecting to a single-target ShareServer.
pub const ShareClient = struct {
    allocator: std.mem.Allocator,
    identity: identity_mod.NodeIdentity,
    udp_fd: posix.socket_t,
    cloak: ?*ShareClientCloak = null,
    session: *qs.PeerSession,
    reassembler: wire.HandshakeReassembler,
    last_ping_ms: i64,

    pub fn connect(allocator: std.mem.Allocator, tok: *const ShareToken, timeout_ms: u32) !ShareClient {
        if (!tok.verify(allocator)) {
            if (compat.nowSec() > tok.expires_at) return error.ShareExpired;
            return error.InvalidShareToken;
        }

        var seed: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &seed);
        compat.randomBytes(&seed);
        var id = try identity_mod.NodeIdentity.fromSeed(allocator, seed);
        errdefer id.deinit();

        const hp = try wire.parseHostPort(tok.host_addr, 7443);
        const sin = try wire.parseIpv4Sockaddr(hp.host, hp.port);
        const target_storage = wire.sockaddrToStorage(sin);

        const bound = try wire.bindUdpSocket("0.0.0.0", 0);
        errdefer compat.closeFd(bound.fd);

        var kp = try qs.generateKemKeyPair();
        defer std.crypto.secureZero(u8, std.mem.asBytes(&kp.secret_key));
        const kem_pub_bytes = kp.public_key.toBytes();
        const cid = qs.randomCid();
        var nonce: [16]u8 = undefined;
        compat.randomBytes(&nonce);
        var msg_id_bytes: [4]u8 = undefined;
        compat.randomBytes(&msg_id_bytes);
        const msg_id = std.mem.readInt(u32, &msg_id_bytes, .big);

        const proof = computeShareProof(
            tok.secret,
            tok.id,
            id.did,
            &kem_pub_bytes,
            &id.pq_pub_bytes,
            nonce,
        );

        const ch_raw = try qs.ClientHello.encodeSigned(
            allocator,
            &id,
            "share-guest",
            .share,
            cid,
            kem_pub_bytes,
            nonce,
            tok.id,
            proof,
        );
        defer allocator.free(ch_raw);

        var reasm = wire.HandshakeReassembler.init(allocator);
        errdefer reasm.deinit();

        const deadline = compat.monoMs() + @as(i64, timeout_ms);
        var last_send: i64 = 0;
        var buf: [2128]u8 = undefined;
        var uncloak_buf: [2128]u8 = undefined;

        while (compat.monoMs() < deadline) {
            const now = compat.monoMs();
            if (now - last_send >= 150) {
                try wire.sendHandshakeChunkedCloaked(bound.fd, ch_raw, msg_id, target_storage, tok.cloak_key);
                last_send = now;
            }
            if (!wire.pollFdReadable(bound.fd, 20)) continue;

            var rx_count: usize = 0;
            while (rx_count < 128) : (rx_count += 1) {
                const pkt = wire.recvfromStorage(bound.fd, &buf, true) catch break;
                if (pkt.len == 0) break;
                if (!wire.SrcKey.fromStorage(pkt.src).eql(wire.SrcKey.fromStorage(target_storage))) continue;

                const raw_pkt = if (tok.cloak_key) |ck|
                    (wire.uncloakPacket(ck, buf[0..pkt.len], &uncloak_buf) orelse continue)
                else
                    buf[0..pkt.len];
                if (raw_pkt.len == 0) continue;

                var owned_full: ?[]u8 = null;
                defer if (owned_full) |f| allocator.free(f);
                const sh_bytes: []const u8 = if (raw_pkt[0] == wire.PACKET_HANDSHAKE_FRAG) blk: {
                    owned_full = (reasm.feed(raw_pkt, pkt.src) catch null) orelse continue;
                    break :blk owned_full.?;
                } else if (raw_pkt[0] == wire.PACKET_SERVER_HELLO) raw_pkt else continue;

                var sh = qs.ServerHello.decodeAndVerify(allocator, sh_bytes, ch_raw) catch continue;
                defer sh.deinit(allocator);
                if (!std.mem.eql(u8, &sh.client_cid, &cid)) continue;

                // Silently drop mismatched ServerHellos so off-path spoofers cannot abort dialing.
                if (!std.mem.eql(u8, tok.host_did, sh.server_did)) continue;
                if (!identity_mod.verifyPqPin(allocator, sh.server_did, &sh.server_pq_pub, tok.host_pq_pin)) {
                    continue;
                }
                if (sh.status != .ok) {
                    return switch (sh.status) {
                        .rejected_revoked => error.ShareExpired,
                        .rejected_invite => error.ShareRejected,
                        else => error.HandshakeRejected,
                    };
                }

                var shared = try qs.decapsulateFromServer(kp.secret_key, sh.server_kem_ct);
                defer std.crypto.secureZero(u8, &shared);
                var secrets = qs.deriveSecrets(shared, ch_raw, sh.raw_bytes);
                defer std.crypto.secureZero(u8, std.mem.asBytes(&secrets));

                var cloak_opt: ?*ShareClientCloak = null;
                errdefer if (cloak_opt) |cl| cl.deinit(allocator);
                if (tok.cloak_key) |ck| {
                    const sink = try wire.bindExclusiveLoopbackUdp();
                    errdefer compat.closeFd(sink.fd);
                    const tx = try wire.bindExclusiveLoopbackUdp();
                    errdefer compat.closeFd(tx.fd);
                    const cl = try allocator.create(ShareClientCloak);
                    cl.* = .{
                        .udp_fd = bound.fd,
                        .cloak_sink_fd = sink.fd,
                        .cloak_sink_addr = sink.addr,
                        .cloak_tx_fd = tx.fd,
                        .cloak_tx_port = tx.bound_port,
                        .cloak_key = ck,
                    };
                    cloak_opt = cl;
                }

                const sess = try qs.PeerSession.init(
                    allocator,
                    if (cloak_opt) |cl| cl.cloak_tx_fd else bound.fd,
                    cid,
                    sh.server_cid,
                    secrets,
                    false,
                    if (cloak_opt) |cl| cl.cloak_sink_addr else pkt.src,
                    sh.server_did,
                    sh.server_name,
                );
                if (cloak_opt) |cl| {
                    cl.session = sess;
                    sess.wire_peer_addr = pkt.src;
                    sess.cloak_ctx = cl;
                    sess.on_cloak_flush = ShareClientCloak.flushCb;
                }
                return .{
                    .allocator = allocator,
                    .identity = id,
                    .udp_fd = bound.fd,
                    .cloak = cloak_opt,
                    .session = sess,
                    .reassembler = reasm,
                    .last_ping_ms = compat.monoMs(),
                };
            }
        }
        return error.DialTimeout;
    }

    pub fn deinit(self: *ShareClient) void {
        self.session.transport.sendClose() catch {};
        if (self.cloak) |cl| cl.pump();
        self.session.deinit();
        if (self.cloak) |cl| cl.deinit(self.allocator);
        self.reassembler.deinit();
        compat.closeFd(self.udp_fd);
        self.identity.deinit();
    }

    pub fn tick(self: *ShareClient, poll_ms: i32) !bool {
        if (self.cloak) |cl| cl.pump();
        const sink_fd: posix.socket_t = if (self.cloak) |cl| cl.cloak_sink_fd else -1;
        const ready = wire.pollTwoFdsReadable(self.udp_fd, sink_fd, poll_ms);
        if (ready.b) if (self.cloak) |cl| cl.pump();
        if (ready.a) {
            var buf: [2128]u8 = undefined;
            var uncloak_buf: [2128]u8 = undefined;
            var count: usize = 0;
            while (count < 128) : (count += 1) {
                const pkt = wire.recvfromStorage(self.udp_fd, &buf, true) catch break;
                if (pkt.len == 0) break;
                const payload = if (self.cloak) |cl|
                    (wire.uncloakPacket(cl.cloak_key, buf[0..pkt.len], &uncloak_buf) orelse continue)
                else
                    buf[0..pkt.len];
                if (payload.len >= 1 + wire.CONN_ID_LEN + 1 + 16 and (payload[0] & 0xC0) == 0x40) {
                    if (self.session.feedPacketSafe(payload, pkt.src)) |_| {
                        self.session.last_rx_ms = compat.monoMs();
                    } else |_| {}
                }
            }
        }
        const now = compat.monoMs();
        if (self.session.isNearPnExhaustion() or now - self.session.last_rx_ms > 30_000) return false;
        if (now - self.last_ping_ms >= 5000) {
            self.last_ping_ms = now;
            var pbuf: [96]u8 = undefined;
            const ping_msg = std.fmt.bufPrint(&pbuf, "{{\"type\":\"ping\",\"ts\":{d}}}", .{now}) catch "";
            if (ping_msg.len > 0) self.session.sendCtrlJson(ping_msg) catch {};
        }
        var ctrl_frames: std.ArrayList([]u8) = .empty;
        defer {
            for (ctrl_frames.items) |f| self.allocator.free(f);
            ctrl_frames.deinit(self.allocator);
        }
        self.session.drainCtrlFrames(&ctrl_frames) catch {};
        self.session.transport.flush() catch {};
        if (self.cloak) |cl| cl.pump();
        return !self.session.transport.isRemoteClosed();
    }

    pub fn openDataStream(self: *ShareClient) !u64 {
        const sid = try self.session.transport.openStream();
        try self.session.transport.sendOnStream(sid, &[_]u8{OP_DATA});
        try self.session.transport.flush();
        if (self.cloak) |cl| cl.pump();
        return sid;
    }

    pub fn runStdioPipe(self: *ShareClient, in_fd: posix.fd_t, out_fd: posix.fd_t, stop_flag: ?*std.atomic.Value(bool)) !void {
        const sid = try self.openDataStream();
        const orig_fl = linux.fcntl(in_fd, posix.F.GETFL, @as(usize, 0));
        const has_orig = linux.errno(orig_fl) == .SUCCESS;
        const in_is_tty = (posix.tcgetattr(in_fd) catch null) != null;
        forward.setNonBlock(in_fd);
        defer if (has_orig) {
            _ = linux.fcntl(in_fd, posix.F.SETFL, orig_fl);
        };

        var local_eof = false;
        var quic_eof = false;
        var done_since_ms: i64 = 0;
        var tmp: [16384]u8 = undefined;

        while (true) {
            if (stop_flag) |sf| if (sf.load(.acquire)) break;
            if (!try self.tick(5)) break;

            if (!local_eof) {
                var rounds: usize = 0;
                while (rounds < 4) : (rounds += 1) {
                    const avail = self.session.streamWritableBytes(sid);
                    if (avail == 0) break;
                    const cap = @min(tmp.len, avail);
                    const rc = linux.read(in_fd, &tmp, cap);
                    const e = linux.errno(rc);
                    if (e == .AGAIN or e == .INTR) break;
                    if (e != .SUCCESS or rc == 0) {
                        local_eof = true;
                        self.session.transport.closeStream(sid) catch {};
                        break;
                    }
                    self.session.sendOnStreamNonblock(sid, tmp[0..rc]) catch break;
                }
            }

            if (!quic_eof) {
                var rounds: usize = 0;
                while (rounds < 8) : (rounds += 1) {
                    const n = self.session.transport.receiveFromStream(sid, &tmp) catch |err| {
                        if (err == error.StreamClosed or err == error.StreamNotFound) {
                            quic_eof = true;
                            if (in_is_tty and !local_eof) {
                                local_eof = true;
                                self.session.transport.closeStream(sid) catch {};
                            }
                        }
                        break;
                    };
                    if (n == 0) break;
                    try compat.writeAllFd(out_fd, tmp[0..n]);
                }
            }
            self.session.transport.flush() catch {};
            if (self.cloak) |cl| cl.pump();
            if (quic_eof and (local_eof or in_is_tty)) {
                if (self.session.transport.unacked_frames.items.len == 0) break;
                const now = compat.monoMs();
                if (done_since_ms == 0) done_since_ms = now;
                if (now - done_since_ms >= 500) break;
            }
        }
    }

    const MAX_CLIENT_RX_BUF: usize = 256 * 1024;
    const MAX_CLIENT_CAPTURE_BYTES: usize = 16 * 1024 * 1024;

    pub fn runExec(self: *ShareClient, cd: []const u8, cmd: []const u8, timeout_ms: u32) !struct { exit_code: u8, stdout: []u8, stderr: []u8 } {
        const sid = try self.session.transport.openStream();
        try self.session.transport.sendOnStream(sid, &[_]u8{OP_SHELL});
        const req = try attached.encodeExecReq(self.allocator, cd, cmd);
        defer self.allocator.free(req);
        try link.sendStreamFrame(&self.session.transport, sid, .req_exec, req);
        try link.sendStreamFrame(&self.session.transport, sid, .eof, "");
        try self.session.transport.flush();
        if (self.cloak) |cl| cl.pump();

        var rx_buf: std.ArrayList(u8) = .empty;
        defer rx_buf.deinit(self.allocator);
        var out_buf: std.ArrayList(u8) = .empty;
        errdefer out_buf.deinit(self.allocator);
        var err_buf: std.ArrayList(u8) = .empty;
        errdefer err_buf.deinit(self.allocator);

        const deadline = compat.monoMs() + @as(i64, timeout_ms);
        var tmp: [8192]u8 = undefined;
        while (compat.monoMs() < deadline) {
            if (!try self.tick(10)) return error.ConnectionClosed;
            var stream_closed = false;
            while (true) {
                const n = self.session.transport.receiveFromStream(sid, &tmp) catch |err| {
                    if (err == error.StreamClosed or err == error.StreamNotFound) stream_closed = true;
                    break;
                };
                if (n == 0) break;
                if (rx_buf.items.len + n > MAX_CLIENT_RX_BUF) return error.FrameTooLarge;
                try rx_buf.appendSlice(self.allocator, tmp[0..n]);
            }
            while (try attached.tryPopFrame(self.allocator, &rx_buf)) |fv| {
                var frame = fv;
                defer frame.deinit(self.allocator);
                switch (frame.msg_type) {
                    .data => {
                        if (out_buf.items.len + frame.payload.len > MAX_CLIENT_CAPTURE_BYTES) return error.FrameTooLarge;
                        try out_buf.appendSlice(self.allocator, frame.payload);
                    },
                    .stderr => {
                        if (err_buf.items.len + frame.payload.len > MAX_CLIENT_CAPTURE_BYTES) return error.FrameTooLarge;
                        try err_buf.appendSlice(self.allocator, frame.payload);
                    },
                    .err => return error.RemoteExecFailed,
                    .exit => {
                        const code: u8 = if (frame.payload.len > 0) frame.payload[0] else 0;
                        return .{
                            .exit_code = code,
                            .stdout = try out_buf.toOwnedSlice(self.allocator),
                            .stderr = try err_buf.toOwnedSlice(self.allocator),
                        };
                    },
                    else => {},
                }
            }
            if (stream_closed) return error.ConnectionClosed;
        }
        return error.ExecTimeout;
    }

    pub fn runPty(self: *ShareClient, rows: u16, cols: u16, cd: []const u8, cmd: []const u8, interactive_stdio: bool, timeout_ms: u32) !struct { exit_code: u8, stdout: []u8 } {
        const sid = try self.session.transport.openStream();
        try self.session.transport.sendOnStream(sid, &[_]u8{OP_SHELL});
        const term = compat.getenv("TERM") orelse "xterm-256color";
        const req = try attached.encodePtyReq(self.allocator, rows, cols, term, cd, cmd);
        defer self.allocator.free(req);
        try link.sendStreamFrame(&self.session.transport, sid, .req_pty, req);
        try self.session.transport.flush();

        var rx_buf: std.ArrayList(u8) = .empty;
        defer rx_buf.deinit(self.allocator);
        var out_buf: std.ArrayList(u8) = .empty;
        errdefer out_buf.deinit(self.allocator);

        const deadline = compat.monoMs() + @as(i64, timeout_ms);
        var tmp: [8192]u8 = undefined;
        var in_tmp: [1024]u8 = undefined;
        var stdin_eof = false;
        var osc_filter = link.Osc44xxxFilter{};

        while (interactive_stdio or compat.monoMs() < deadline) {
            if (!try self.tick(10)) return error.ConnectionClosed;

            if (interactive_stdio and !stdin_eof and wire.pollFdReadable(posix.STDIN_FILENO, 0)) {
                const rc = linux.read(posix.STDIN_FILENO, &in_tmp, in_tmp.len);
                if (linux.errno(rc) == .SUCCESS) {
                    if (rc == 0) {
                        stdin_eof = true;
                        try link.sendStreamFrame(&self.session.transport, sid, .eof, "");
                    } else {
                        try link.sendStreamFrame(&self.session.transport, sid, .data, in_tmp[0..rc]);
                    }
                }
            }

            var stream_closed = false;
            while (true) {
                const n = self.session.transport.receiveFromStream(sid, &tmp) catch |err| {
                    if (err == error.StreamClosed or err == error.StreamNotFound) stream_closed = true;
                    break;
                };
                if (n == 0) break;
                if (rx_buf.items.len + n > MAX_CLIENT_RX_BUF) return error.FrameTooLarge;
                try rx_buf.appendSlice(self.allocator, tmp[0..n]);
            }
            while (try attached.tryPopFrame(self.allocator, &rx_buf)) |fv| {
                var frame = fv;
                defer frame.deinit(self.allocator);
                switch (frame.msg_type) {
                    .data => {
                        if (interactive_stdio) {
                            osc_filter.writeFiltered(self.allocator, frame.payload);
                        } else {
                            if (out_buf.items.len + frame.payload.len > MAX_CLIENT_CAPTURE_BYTES) return error.FrameTooLarge;
                            try out_buf.appendSlice(self.allocator, frame.payload);
                        }
                    },
                    .err => return error.RemotePtyFailed,
                    .exit => {
                        const code: u8 = if (frame.payload.len > 0) frame.payload[0] else 0;
                        return .{
                            .exit_code = code,
                            .stdout = try out_buf.toOwnedSlice(self.allocator),
                        };
                    },
                    else => {},
                }
            }
            if (stream_closed) return error.ConnectionClosed;
        }
        return error.PtyTimeout;
    }
};

fn getStr(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = obj.get(key) orelse return null;
    if (v != .string) return null;
    return v.string;
}

test "ShareToken mint, URI round-trip, tamper rejection, and expiry" {
    const allocator = std.testing.allocator;
    var id = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x91));
    defer id.deinit();

    var tok = try mintShareToken(allocator, &id, "127.0.0.1:9443", .tcp, 3000, 600, true);
    defer tok.deinit(allocator);
    try std.testing.expect(tok.verify(allocator));

    const uri = try tok.toUri(allocator);
    defer allocator.free(uri);
    try std.testing.expect(ShareToken.isShareUri(uri));

    var dec = try ShareToken.fromUri(allocator, uri);
    defer dec.deinit(allocator);
    try std.testing.expect(dec.verify(allocator));
    try std.testing.expectEqual(ShareKind.tcp, dec.kind);
    try std.testing.expectEqual(@as(u16, 3000), dec.port_hint);
    try std.testing.expect(dec.once);

    dec.kind = .sh;
    try std.testing.expect(!dec.verify(allocator));

    var expired = try mintShareToken(allocator, &id, "127.0.0.1:9443", .nc, 0, -5, true);
    defer expired.deinit(allocator);
    try std.testing.expect(!expired.verify(allocator));
}

test "zero-roster PQ ShareServer and ShareClient end-to-end for nc, unix, once, and sh" {
    const allocator = std.testing.allocator;

    // 1. Rosterless ad-hoc netcat pipe with half-close.
    var srv_in_pipe: [2]i32 = undefined;
    var srv_out_pipe: [2]i32 = undefined;
    var cli_in_pipe: [2]i32 = undefined;
    var cli_out_pipe: [2]i32 = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.pipe2(&srv_in_pipe, .{ .CLOEXEC = true })));
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.pipe2(&srv_out_pipe, .{ .CLOEXEC = true })));
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.pipe2(&cli_in_pipe, .{ .CLOEXEC = true })));
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.pipe2(&cli_out_pipe, .{ .CLOEXEC = true })));
    defer {
        compat.closeFd(srv_in_pipe[0]);
        compat.closeFd(srv_out_pipe[0]);
        compat.closeFd(srv_out_pipe[1]);
        compat.closeFd(cli_in_pipe[0]);
        compat.closeFd(cli_out_pipe[0]);
        compat.closeFd(cli_out_pipe[1]);
    }

    try compat.writeAllFd(srv_in_pipe[1], "from-listener");
    compat.closeFd(srv_in_pipe[1]);
    try compat.writeAllFd(cli_in_pipe[1], "from-connector");
    compat.closeFd(cli_in_pipe[1]);

    var nc_srv = try ShareServer.init(allocator, "127.0.0.1:0", null, .{ .nc = .{
        .in_fd = srv_in_pipe[0],
        .out_fd = srv_out_pipe[1],
    } }, 60, true);
    defer nc_srv.deinit();

    const nc_uri = try nc_srv.token.toUri(allocator);
    defer allocator.free(nc_uri);

    var stop_nc = std.atomic.Value(bool).init(false);
    const NcLoop = struct {
        srv: *ShareServer,
        stop: *std.atomic.Value(bool),
        fn run(ctx: *@This()) void {
            while (!ctx.stop.load(.acquire)) {
                if (!ctx.srv.tick(5)) break;
            }
        }
    };
    var nc_ctx = NcLoop{ .srv = &nc_srv, .stop = &stop_nc };
    const nc_th = try std.Thread.spawn(.{}, NcLoop.run, .{&nc_ctx});

    var nc_tok = try ShareToken.fromUri(allocator, nc_uri);
    defer nc_tok.deinit(allocator);
    var nc_cli = try ShareClient.connect(allocator, &nc_tok, 2000);
    try nc_cli.runStdioPipe(cli_in_pipe[0], cli_out_pipe[1], null);
    nc_cli.deinit();

    stop_nc.store(true, .release);
    nc_th.join();

    var got_cli: [64]u8 = undefined;
    const cli_n = linux.read(cli_out_pipe[0], &got_cli, got_cli.len);
    try std.testing.expectEqualStrings("from-listener", got_cli[0..cli_n]);

    var got_srv: [64]u8 = undefined;
    const srv_n = linux.read(srv_out_pipe[0], &got_srv, got_srv.len);
    try std.testing.expectEqualStrings("from-connector", got_srv[0..srv_n]);

    // 2. Zero-roster single-target Unix socket share with --once enforcement.
    const sock_path = "/tmp/knot-share-unit-test.sock";
    defer compat.deleteFile(sock_path);
    const u_backend = try forward.bindUnixListener(allocator, sock_path);
    defer {
        compat.closeFd(u_backend.fd);
        allocator.free(u_backend.path);
    }

    var u_srv = try ShareServer.init(allocator, "127.0.0.1:0", null, .{ .unix = try allocator.dupe(u8, sock_path) }, 60, true);
    defer u_srv.deinit();
    const u_uri = try u_srv.token.toUri(allocator);
    defer allocator.free(u_uri);

    var stop_u = std.atomic.Value(bool).init(false);
    const UnixLoop = struct {
        srv: *ShareServer,
        backend_fd: posix.socket_t,
        stop: *std.atomic.Value(bool),
        fn run(ctx: *@This()) void {
            var cfd: posix.socket_t = -1;
            defer if (cfd >= 0) compat.closeFd(cfd);
            var buf: [256]u8 = undefined;
            while (!ctx.stop.load(.acquire)) {
                _ = ctx.srv.tick(5);
                if (cfd < 0) {
                    if (forward.acceptNonblock(ctx.backend_fd)) |f| cfd = f;
                } else {
                    const rc = linux.read(cfd, &buf, buf.len);
                    const e = linux.errno(rc);
                    if (e == .SUCCESS and rc > 0) {
                        compat.writeAllFd(cfd, "unix-ok:") catch {};
                        compat.writeAllFd(cfd, buf[0..rc]) catch {};
                    } else if (e == .SUCCESS and rc == 0) {
                        compat.closeFd(cfd);
                        cfd = -1;
                    }
                }
            }
        }
    };
    var u_ctx = UnixLoop{ .srv = &u_srv, .backend_fd = u_backend.fd, .stop = &stop_u };
    const u_th = try std.Thread.spawn(.{}, UnixLoop.run, .{&u_ctx});
    defer {
        stop_u.store(true, .release);
        u_th.join();
    }

    var u_tok = try ShareToken.fromUri(allocator, u_uri);
    defer u_tok.deinit(allocator);
    var u_cli = try ShareClient.connect(allocator, &u_tok, 2000);
    const sid = try u_cli.openDataStream();
    try u_cli.session.transport.sendOnStream(sid, "ping");
    try u_cli.session.transport.closeStream(sid);

    var u_out: std.ArrayList(u8) = .empty;
    defer u_out.deinit(allocator);
    var rbuf: [128]u8 = undefined;
    const dl = compat.nowMs() + 2000;
    while (compat.nowMs() < dl) {
        if (!try u_cli.tick(5)) break;
        const n = u_cli.session.transport.receiveFromStream(sid, &rbuf) catch |err| {
            if (err == error.StreamClosed or err == error.StreamNotFound) break;
            continue;
        };
        if (n > 0) try u_out.appendSlice(allocator, rbuf[0..n]);
    }
    try std.testing.expectEqualStrings("unix-ok:ping", u_out.items);

    // Reject second client when once=true.
    try std.testing.expectError(error.ShareRejected, ShareClient.connect(allocator, &u_tok, 1500));
    u_cli.deinit();

    // 3. Zero-roster single-target shell share (--sh).
    var sh_srv = try ShareServer.init(allocator, "127.0.0.1:0", null, .{ .sh = .{ .cd = try allocator.dupe(u8, "/tmp") } }, 60, false);
    defer sh_srv.deinit();
    const sh_uri = try sh_srv.token.toUri(allocator);
    defer allocator.free(sh_uri);

    var stop_sh = std.atomic.Value(bool).init(false);
    var sh_ctx = NcLoop{ .srv = &sh_srv, .stop = &stop_sh };
    const sh_th = try std.Thread.spawn(.{}, NcLoop.run, .{&sh_ctx});
    defer {
        stop_sh.store(true, .release);
        sh_th.join();
    }

    var sh_tok = try ShareToken.fromUri(allocator, sh_uri);
    defer sh_tok.deinit(allocator);
    var sh_cli = try ShareClient.connect(allocator, &sh_tok, 2000);
    defer sh_cli.deinit();

    const ex = try sh_cli.runExec("", "echo share-shell-ok && pwd", 3000);
    defer {
        allocator.free(ex.stdout);
        allocator.free(ex.stderr);
    }
    try std.testing.expectEqual(@as(u8, 0), ex.exit_code);
    try std.testing.expect(std.mem.indexOf(u8, ex.stdout, "share-shell-ok") != null);
    try std.testing.expect(std.mem.indexOf(u8, ex.stdout, "/tmp") != null);
}

test "ShareServer forwards TCP, rejects tampered secret and non-share handshakes, and cuts off on expiry" {
    const allocator = std.testing.allocator;

    const tcp_backend = try forward.bindTcpListener("127.0.0.1", 0);
    defer compat.closeFd(tcp_backend.fd);

    var srv = try ShareServer.init(
        allocator,
        "127.0.0.1:0",
        null,
        .{ .tcp = .{ .host = try allocator.dupe(u8, "127.0.0.1"), .port = tcp_backend.port } },
        2,
        false,
    );
    defer srv.deinit();

    const uri = try srv.token.toUri(allocator);
    defer allocator.free(uri);

    var stop = std.atomic.Value(bool).init(false);
    const TcpLoop = struct {
        srv: *ShareServer,
        backend_fd: posix.socket_t,
        stop: *std.atomic.Value(bool),
        fn run(ctx: *@This()) void {
            var cfd: posix.socket_t = -1;
            defer if (cfd >= 0) compat.closeFd(cfd);
            var buf: [256]u8 = undefined;
            while (!ctx.stop.load(.acquire)) {
                if (!ctx.srv.tick(5)) break;
                if (cfd < 0) {
                    if (forward.acceptNonblock(ctx.backend_fd)) |f| cfd = f;
                } else {
                    const rc = linux.read(cfd, &buf, buf.len);
                    const e = linux.errno(rc);
                    if (e == .SUCCESS and rc > 0) {
                        compat.writeAllFd(cfd, "tcp-ok:") catch {};
                        compat.writeAllFd(cfd, buf[0..rc]) catch {};
                    } else if (e == .SUCCESS and rc == 0) {
                        compat.closeFd(cfd);
                        cfd = -1;
                    }
                }
            }
        }
    };
    var lctx = TcpLoop{ .srv = &srv, .backend_fd = tcp_backend.fd, .stop = &stop };
    const th = try std.Thread.spawn(.{}, TcpLoop.run, .{&lctx});
    defer {
        stop.store(true, .release);
        th.join();
    }

    var tok = try ShareToken.fromUri(allocator, uri);
    defer tok.deinit(allocator);
    var cli = try ShareClient.connect(allocator, &tok, 2000);
    defer cli.deinit();

    const sid = try cli.openDataStream();
    try cli.session.transport.sendOnStream(sid, "hello-tcp");
    try cli.session.transport.closeStream(sid);

    var got: std.ArrayList(u8) = .empty;
    defer got.deinit(allocator);
    var rbuf: [128]u8 = undefined;
    const dl = compat.nowMs() + 2000;
    while (compat.nowMs() < dl) {
        if (!try cli.tick(5)) break;
        const n = cli.session.transport.receiveFromStream(sid, &rbuf) catch |err| {
            if (err == error.StreamClosed or err == error.StreamNotFound) break;
            continue;
        };
        if (n > 0) try got.appendSlice(allocator, rbuf[0..n]);
    }
    try std.testing.expectEqualStrings("tcp-ok:hello-tcp", got.items);

    // Wait for 2s share TTL to expire and confirm ShareServer drops the active session.
    const exp_dl = compat.nowMs() + 3500;
    var closed = false;
    while (compat.nowMs() < exp_dl) {
        if (!try cli.tick(20)) {
            closed = true;
            break;
        }
    }
    try std.testing.expect(closed);
}

test "hardening: cloaked ShareToken signing, tamper rejection, live cloaked ShareServer/ShareClient, and silent-drop on uncloaked probes" {
    const allocator = std.testing.allocator;
    const ck = wire.generateCloakKey();

    const tcp_backend = try forward.bindTcpListener("127.0.0.1", 0);
    defer compat.closeFd(tcp_backend.fd);

    var srv = try ShareServer.initWithCloak(
        allocator,
        "127.0.0.1:0",
        null,
        .{ .tcp = .{ .host = try allocator.dupe(u8, "127.0.0.1"), .port = tcp_backend.port } },
        10,
        true,
        ck,
        true,
    );
    defer srv.deinit();

    const uri = try srv.token.toUri(allocator);
    defer allocator.free(uri);

    // Token carries signed cloak_key; tampering invalidates signature.
    var parsed = try ShareToken.fromUri(allocator, uri);
    defer parsed.deinit(allocator);
    try std.testing.expect(parsed.verify(allocator));
    try std.testing.expect(parsed.cloak_key != null);
    try std.testing.expectEqualSlices(u8, &ck, &parsed.cloak_key.?);
    var tampered = try ShareToken.fromUri(allocator, uri);
    defer tampered.deinit(allocator);
    tampered.cloak_key.?[0] ^= 0xaa;
    try std.testing.expect(!tampered.verify(allocator));

    var stop = std.atomic.Value(bool).init(false);
    const Loop = struct {
        srv: *ShareServer,
        backend_fd: posix.socket_t,
        stop: *std.atomic.Value(bool),
        fn run(ctx: *@This()) void {
            var cfd: posix.socket_t = -1;
            defer if (cfd >= 0) compat.closeFd(cfd);
            var buf: [256]u8 = undefined;
            while (!ctx.stop.load(.acquire)) {
                _ = ctx.srv.tick(5);
                if (cfd < 0) {
                    if (forward.acceptNonblock(ctx.backend_fd)) |a| {
                        cfd = a;
                        forward.setNonBlock(cfd);
                    }
                } else {
                    const rc = linux.read(cfd, &buf, buf.len);
                    const e = linux.errno(rc);
                    if (e == .SUCCESS and rc > 0) {
                        compat.writeAllFd(cfd, "cloaked:") catch {};
                        compat.writeAllFd(cfd, buf[0..rc]) catch {};
                    } else if (e == .SUCCESS and rc == 0) {
                        compat.closeFd(cfd);
                        cfd = -1;
                    }
                }
            }
        }
    };
    var lctx = Loop{ .srv = &srv, .backend_fd = tcp_backend.fd, .stop = &stop };
    const th = try std.Thread.spawn(.{}, Loop.run, .{&lctx});
    defer {
        stop.store(true, .release);
        th.join();
    }

    // Uncloaked probe gets zero bytes back.
    const probe = try wire.bindExclusiveLoopbackUdp();
    defer compat.closeFd(probe.fd);
    const dest = wire.sockaddrToStorage(try wire.parseIpv4Sockaddr("127.0.0.1", srv.bound_port));
    _ = try wire.sendtoStorage(probe.fd, "uncloaked-share-probe-payload-12345678901234567890", dest);
    try std.testing.expect(!wire.pollFdReadable(probe.fd, 80));

    // Cloaked ShareClient connects, exchanges stream data over cloaked QUIC, and gets exact response.
    var cli = try ShareClient.connect(allocator, &parsed, 2000);
    defer cli.deinit();
    const sid = try cli.openDataStream();
    try cli.session.sendOnStreamNonblock(sid, "secret-msg");
    try cli.session.transport.closeStream(sid);
    if (cli.cloak) |cl| cl.pump();

    var got: std.ArrayList(u8) = .empty;
    defer got.deinit(allocator);
    var rbuf: [128]u8 = undefined;
    const dl = compat.monoMs() + 2000;
    while (compat.monoMs() < dl) {
        if (!try cli.tick(5)) break;
        const n = cli.session.transport.receiveFromStream(sid, &rbuf) catch |err| {
            if (err == error.StreamClosed or err == error.StreamNotFound) break;
            continue;
        };
        if (n > 0) try got.appendSlice(allocator, rbuf[0..n]);
    }
    try std.testing.expectEqualStrings("cloaked:secret-msg", got.items);

    // Second connect on --once cloaked/stealth server must get 0 bytes (DialTimeout, NOT ShareRejected).
    try std.testing.expectError(error.DialTimeout, ShareClient.connect(allocator, &parsed, 350));
}
