const std = @import("std");
const compat = @import("../core/compat.zig");
const config_mod = @import("../core/lua/config.zig");
const identity_mod = @import("identity.zig");
const wire = @import("wire.zig");

pub const InviteToken = struct {
    version: u8 = 4,
    id: []u8,
    mesh_id: []u8,
    mesh_name: []u8,
    inviter_did: []u8,
    inviter_pq_pin: [identity_mod.PQ_PIN_LEN]u8,
    inviter_addr: []u8,
    relay_addr: []u8,
    secret: [32]u8,
    name: []u8,
    role: config_mod.NodeRole = .peer,
    tags: std.ArrayList([]u8) = .empty,
    allow: std.ArrayList([]u8) = .empty,
    expires_at: i64,
    peer_ttl_sec: i64 = 0,
    cloak_key: ?[wire.CLOAK_KEY_LEN]u8 = null,
    mac_b64: []u8,
    sig_b64: []u8,

    pub fn tokenHash(self: *const InviteToken) [32]u8 {
        var h = identity_mod.Sha3.init(.{});
        h.update("knot-invite-hash/1\n");
        h.update(self.id);
        var out: [32]u8 = undefined;
        h.final(&out);
        return out;
    }

    pub fn tokenHashHex(self: *const InviteToken) [64]u8 {
        const raw = self.tokenHash();
        const hex_chars = "0123456789abcdef";
        var out: [64]u8 = undefined;
        for (raw, 0..) |b, i| {
            out[i * 2] = hex_chars[b >> 4];
            out[i * 2 + 1] = hex_chars[b & 0x0f];
        }
        return out;
    }

    pub fn deinit(self: *InviteToken, allocator: std.mem.Allocator) void {
        std.crypto.secureZero(u8, &self.secret);
        if (self.cloak_key) |*ck| std.crypto.secureZero(u8, ck);
        allocator.free(self.id);
        allocator.free(self.mesh_id);
        allocator.free(self.mesh_name);
        allocator.free(self.inviter_did);
        allocator.free(self.inviter_addr);
        allocator.free(self.relay_addr);
        allocator.free(self.name);
        for (self.tags.items) |s| allocator.free(s);
        self.tags.deinit(allocator);
        for (self.allow.items) |s| allocator.free(s);
        self.allow.deinit(allocator);
        allocator.free(self.mac_b64);
        allocator.free(self.sig_b64);
    }

    pub fn clone(self: *const InviteToken, allocator: std.mem.Allocator) !InviteToken {
        var out = InviteToken{
            .version = self.version,
            .id = try allocator.dupe(u8, self.id),
            .mesh_id = try allocator.dupe(u8, self.mesh_id),
            .mesh_name = try allocator.dupe(u8, self.mesh_name),
            .inviter_did = try allocator.dupe(u8, self.inviter_did),
            .inviter_pq_pin = self.inviter_pq_pin,
            .inviter_addr = try allocator.dupe(u8, self.inviter_addr),
            .relay_addr = try allocator.dupe(u8, self.relay_addr),
            .secret = self.secret,
            .name = try allocator.dupe(u8, self.name),
            .role = self.role,
            .expires_at = self.expires_at,
            .peer_ttl_sec = self.peer_ttl_sec,
            .cloak_key = self.cloak_key,
            .mac_b64 = try allocator.dupe(u8, self.mac_b64),
            .sig_b64 = try allocator.dupe(u8, self.sig_b64),
        };
        errdefer out.deinit(allocator);
        for (self.tags.items) |s| try out.tags.append(allocator, try allocator.dupe(u8, s));
        for (self.allow.items) |s| try out.allow.append(allocator, try allocator.dupe(u8, s));
        return out;
    }

    pub fn signingBytes(self: *const InviteToken, allocator: std.mem.Allocator) ![]u8 {
        var sec_b64_buf: [64]u8 = undefined;
        defer std.crypto.secureZero(u8, &sec_b64_buf);
        const sec_b64 = std.base64.standard.Encoder.encode(&sec_b64_buf, &self.secret);
        var pin_b64_buf: [64]u8 = undefined;
        const pin_b64 = std.base64.url_safe_no_pad.Encoder.encode(&pin_b64_buf, &self.inviter_pq_pin);
        const tags_j = try std.mem.join(allocator, ",", self.tags.items);
        defer allocator.free(tags_j);
        const allow_j = try std.mem.join(allocator, ",", self.allow.items);
        defer allocator.free(allow_j);
        var cloak_suffix_buf: [7 + wire.CLOAK_KEY_LEN * 2]u8 = undefined;
        defer std.crypto.secureZero(u8, &cloak_suffix_buf);
        const cloak_suffix: []const u8 = if (self.cloak_key) |ck| blk: {
            const hex = wire.formatCloakKeyHex(ck);
            @memcpy(cloak_suffix_buf[0..7], "\ncloak=");
            @memcpy(cloak_suffix_buf[7..], &hex);
            break :blk &cloak_suffix_buf;
        } else "";
        return std.fmt.allocPrint(
            allocator,
            "knot-invite/4\n{s}\n{s}\n{s}\n{s}\n{s}\n{s}\n{s}\n{s}\n{s}\n{s}\n{s}\n{s}\n{d}\npeer_ttl={d}{s}",
            .{
                self.id,
                self.mesh_id,
                self.mesh_name,
                self.inviter_did,
                pin_b64,
                self.inviter_addr,
                self.relay_addr,
                sec_b64,
                self.name,
                self.role.asStr(),
                tags_j,
                allow_j,
                self.expires_at,
                self.peer_ttl_sec,
                cloak_suffix,
            },
        );
    }

    pub fn verify(self: *const InviteToken, allocator: std.mem.Allocator) bool {
        if (self.version != 4) return false;
        if (compat.nowSec() > self.expires_at) return false;
        const msg = self.signingBytes(allocator) catch return false;
        defer {
            std.crypto.secureZero(u8, msg);
            allocator.free(msg);
        }

        // Verify 256-bit PQ HMAC-SHA3-256 authentication tag.
        var got_mac: [32]u8 = undefined;
        const mac_len = std.base64.standard.Decoder.calcSizeForSlice(self.mac_b64) catch return false;
        if (mac_len != 32) return false;
        std.base64.standard.Decoder.decode(&got_mac, self.mac_b64) catch return false;
        var expected_mac: [32]u8 = undefined;
        identity_mod.HmacSha3.create(&expected_mac, msg, &self.secret);
        if (!std.crypto.timing_safe.eql([32]u8, got_mac, expected_mac)) return false;

        // Defense-in-depth Ed25519 signature check (ML-DSA-65 verified on ServerHello against inviter_pq_pin).
        var sig: [64]u8 = undefined;
        const dec_len = std.base64.standard.Decoder.calcSizeForSlice(self.sig_b64) catch return false;
        if (dec_len != 64) return false;
        std.base64.standard.Decoder.decode(&sig, self.sig_b64) catch return false;
        return identity_mod.verifyDidSignature(allocator, self.inviter_did, msg, sig);
    }

    pub fn toJson(self: *const InviteToken, allocator: std.mem.Allocator) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        var sec_b64_buf: [64]u8 = undefined;
        defer std.crypto.secureZero(u8, &sec_b64_buf);
        const sec_b64 = std.base64.standard.Encoder.encode(&sec_b64_buf, &self.secret);
        var pin_b64_buf: [64]u8 = undefined;
        const pin_b64 = std.base64.url_safe_no_pad.Encoder.encode(&pin_b64_buf, &self.inviter_pq_pin);
        var nbuf: [32]u8 = undefined;

        try out.appendSlice(allocator, "{\"v\":4,\"id\":");
        try wire.jsonEscapeAppend(allocator, &out, self.id);
        if (self.mesh_id.len > 0) {
            try out.appendSlice(allocator, ",\"mesh_id\":");
            try wire.jsonEscapeAppend(allocator, &out, self.mesh_id);
        }
        if (self.mesh_name.len > 0) {
            try out.appendSlice(allocator, ",\"mesh_name\":");
            try wire.jsonEscapeAppend(allocator, &out, self.mesh_name);
        }
        try out.appendSlice(allocator, ",\"inviter_did\":");
        try wire.jsonEscapeAppend(allocator, &out, self.inviter_did);
        try out.appendSlice(allocator, ",\"pq_pin\":");
        try wire.jsonEscapeAppend(allocator, &out, pin_b64);
        try out.appendSlice(allocator, ",\"inviter_addr\":");
        try wire.jsonEscapeAppend(allocator, &out, self.inviter_addr);
        if (self.relay_addr.len > 0) {
            try out.appendSlice(allocator, ",\"relay_addr\":");
            try wire.jsonEscapeAppend(allocator, &out, self.relay_addr);
        }
        try out.appendSlice(allocator, ",\"secret\":");
        try wire.jsonEscapeAppend(allocator, &out, sec_b64);
        try out.appendSlice(allocator, ",\"name\":");
        try wire.jsonEscapeAppend(allocator, &out, self.name);
        try out.appendSlice(allocator, ",\"role\":");
        try wire.jsonEscapeAppend(allocator, &out, self.role.asStr());
        try out.appendSlice(allocator, ",\"tags\":[");
        for (self.tags.items, 0..) |s, i| {
            if (i > 0) try out.append(allocator, ',');
            try wire.jsonEscapeAppend(allocator, &out, s);
        }
        try out.appendSlice(allocator, "],\"allow\":[");
        for (self.allow.items, 0..) |s, i| {
            if (i > 0) try out.append(allocator, ',');
            try wire.jsonEscapeAppend(allocator, &out, s);
        }
        try out.appendSlice(allocator, "],\"expires_at\":");
        try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{self.expires_at}));
        if (self.peer_ttl_sec > 0) {
            try out.appendSlice(allocator, ",\"peer_ttl\":");
            try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{self.peer_ttl_sec}));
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

    pub fn toUri(self: *const InviteToken, allocator: std.mem.Allocator) ![]u8 {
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
        return std.fmt.allocPrint(allocator, "knot://{s}/{s}", .{ self.inviter_addr, enc });
    }

    pub fn fromUri(allocator: std.mem.Allocator, uri: []const u8) !InviteToken {
        const trimmed = std.mem.trim(u8, uri, " \t\r\n");
        if (trimmed.len > 16 * 1024) return error.InvalidInviteUri;
        if (!std.mem.startsWith(u8, trimmed, "knot://")) return error.InvalidInviteUri;
        const after_scheme = trimmed["knot://".len..];
        const slash = std.mem.indexOfScalar(u8, after_scheme, '/') orelse return error.InvalidInviteUri;
        const uri_host = after_scheme[0..slash];
        const b64 = after_scheme[slash + 1 ..];
        const dec_len = try std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(b64);
        if (dec_len > 16 * 1024) return error.InvalidInviteUri;
        const json = try allocator.alloc(u8, dec_len);
        defer {
            std.crypto.secureZero(u8, json);
            allocator.free(json);
        }
        try std.base64.url_safe_no_pad.Decoder.decode(json, b64);
        var tok = try fromJson(allocator, json);
        errdefer tok.deinit(allocator);
        if (!std.mem.eql(u8, uri_host, tok.inviter_addr)) return error.InvalidInviteUri;
        return tok;
    }

    pub fn fromJson(allocator: std.mem.Allocator, raw: []const u8) !InviteToken {
        const parsed = try std.json.parseFromSlice(std.json.Value, allocator, raw, .{});
        defer parsed.deinit();
        return fromJsonValue(allocator, parsed.value);
    }

    pub fn fromJsonValue(allocator: std.mem.Allocator, val: std.json.Value) !InviteToken {
        if (val != .object) return error.InvalidInvite;
        const obj = val.object;
        const v_val = obj.get("v") orelse return error.InvalidInvite;
        if (v_val != .integer or v_val.integer != 4) return error.InvalidInvite;
        const id_s = getStr(obj, "id") orelse return error.InvalidInvite;
        if (!wire.isStrictHex(id_s, 8, 64)) return error.InvalidInvite;
        const mesh_id_s = getStr(obj, "mesh_id") orelse "";
        if (mesh_id_s.len > 0 and !wire.isStrictHex(mesh_id_s, 16, 16)) return error.InvalidInvite;
        const mesh_name_s = getStr(obj, "mesh_name") orelse "";
        if (mesh_name_s.len > 0 and !wire.isSafeLabel(mesh_name_s, 32)) return error.InvalidInvite;
        const inviter_did = getStr(obj, "inviter_did") orelse return error.InvalidInvite;
        if (!wire.isSafeLabel(inviter_did, 128)) return error.InvalidInvite;
        const pin_b64 = getStr(obj, "pq_pin") orelse return error.InvalidInvite;
        if (pin_b64.len > 128) return error.InvalidInvite;
        const inviter_addr = getStr(obj, "inviter_addr") orelse return error.InvalidInvite;
        if (!wire.isSafeLabel(inviter_addr, 128)) return error.InvalidInvite;
        const relay_addr = getStr(obj, "relay_addr") orelse "";
        if (relay_addr.len > 0 and !wire.isSafeLabel(relay_addr, 128)) return error.InvalidInvite;
        const sec_b64 = getStr(obj, "secret") orelse return error.InvalidInvite;
        if (sec_b64.len > 128) return error.InvalidInvite;
        const name_s = getStr(obj, "name") orelse "";
        if (name_s.len > 0 and !wire.isSafeLabel(name_s, 64)) return error.InvalidInvite;
        const role_s = getStr(obj, "role") orelse "peer";
        const mac_s = getStr(obj, "mac") orelse return error.InvalidInvite;
        if (mac_s.len > 128) return error.InvalidInvite;
        const sig_s = getStr(obj, "sig") orelse return error.InvalidInvite;
        if (sig_s.len > 256) return error.InvalidInvite;
        const exp_v = obj.get("expires_at") orelse return error.InvalidInvite;
        if (exp_v != .integer) return error.InvalidInvite;

        var secret: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &secret);
        const sec_len = try std.base64.standard.Decoder.calcSizeForSlice(sec_b64);
        if (sec_len != 32) return error.InvalidInvite;
        try std.base64.standard.Decoder.decode(&secret, sec_b64);

        var pq_pin: [identity_mod.PQ_PIN_LEN]u8 = undefined;
        const pin_len = try std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(pin_b64);
        if (pin_len != identity_mod.PQ_PIN_LEN) return error.InvalidInvite;
        try std.base64.url_safe_no_pad.Decoder.decode(&pq_pin, pin_b64);

        const peer_ttl: i64 = blk: {
            if (obj.get("peer_ttl")) |pv| if (pv == .integer and pv.integer > 0) break :blk pv.integer;
            break :blk 0;
        };

        const cloak_key: ?[wire.CLOAK_KEY_LEN]u8 = blk: {
            if (obj.get("cloak")) |cv| {
                if (cv != .string) return error.InvalidInvite;
                if (cv.string.len == 0) break :blk null;
                break :blk wire.parseCloakKeyHex(cv.string) catch return error.InvalidInvite;
            }
            break :blk null;
        };

        var tok = InviteToken{
            .version = 4,
            .id = try allocator.dupe(u8, id_s),
            .mesh_id = try allocator.dupe(u8, mesh_id_s),
            .mesh_name = try allocator.dupe(u8, mesh_name_s),
            .inviter_did = try allocator.dupe(u8, inviter_did),
            .inviter_pq_pin = pq_pin,
            .inviter_addr = try allocator.dupe(u8, inviter_addr),
            .relay_addr = try allocator.dupe(u8, relay_addr),
            .secret = secret,
            .name = try allocator.dupe(u8, name_s),
            .role = config_mod.NodeRole.parse(role_s),
            .expires_at = exp_v.integer,
            .peer_ttl_sec = peer_ttl,
            .cloak_key = cloak_key,
            .mac_b64 = try allocator.dupe(u8, mac_s),
            .sig_b64 = try allocator.dupe(u8, sig_s),
        };
        errdefer tok.deinit(allocator);
        if (obj.get("tags")) |t| if (t == .array) {
            if (t.array.items.len > 64) return error.InvalidInvite;
            for (t.array.items) |it| {
                if (it != .string or !wire.isSafeLabel(it.string, 128)) return error.InvalidInvite;
                try tok.tags.append(allocator, try allocator.dupe(u8, it.string));
            }
        };
        if (obj.get("allow")) |a| if (a == .array) {
            if (a.array.items.len > 64) return error.InvalidInvite;
            for (a.array.items) |it| {
                if (it != .string or !wire.isSafeLabel(it.string, 128)) return error.InvalidInvite;
                try tok.allow.append(allocator, try allocator.dupe(u8, it.string));
            }
        };
        return tok;
    }
};

pub const MintParams = struct {
    inviter_addr: []const u8,
    relay_addr: []const u8 = "",
    mesh_id: []const u8 = "",
    mesh_name: []const u8 = "",
    name: []const u8 = "",
    role: config_mod.NodeRole = .peer,
    tags: []const []const u8 = &.{},
    allow: []const []const u8 = &.{},
    ttl_sec: i64 = 15 * 60,
    peer_ttl_sec: i64 = 0,
    cloak_key: ?[wire.CLOAK_KEY_LEN]u8 = null,
};

pub fn mintInvite(allocator: std.mem.Allocator, id: *const identity_mod.NodeIdentity, params: MintParams) !InviteToken {
    if (!wire.isSafeLabel(params.inviter_addr, 128)) return error.InvalidInvite;
    if (params.relay_addr.len > 0 and !wire.isSafeLabel(params.relay_addr, 128)) return error.InvalidInvite;
    if (params.mesh_id.len > 0 and !wire.isStrictHex(params.mesh_id, 16, 16)) return error.InvalidInvite;
    if (params.mesh_name.len > 0 and !wire.isSafeLabel(params.mesh_name, 32)) return error.InvalidInvite;
    if (params.name.len > 0 and !wire.isSafeLabel(params.name, 64)) return error.InvalidInvite;
    if (params.tags.len > 64 or params.allow.len > 64) return error.InvalidInvite;
    for (params.tags) |s| if (!wire.isSafeLabel(s, 128)) return error.InvalidInvite;
    for (params.allow) |s| if (!wire.isSafeLabel(s, 128)) return error.InvalidInvite;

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

    var tok = InviteToken{
        .version = 4,
        .id = try allocator.dupe(u8, &id_hex),
        .mesh_id = try allocator.dupe(u8, params.mesh_id),
        .mesh_name = try allocator.dupe(u8, params.mesh_name),
        .inviter_did = try allocator.dupe(u8, id.did),
        .inviter_pq_pin = id.pq_pin,
        .inviter_addr = try allocator.dupe(u8, params.inviter_addr),
        .relay_addr = try allocator.dupe(u8, params.relay_addr),
        .secret = secret,
        .name = try allocator.dupe(u8, params.name),
        .role = params.role,
        .expires_at = compat.nowSec() + params.ttl_sec,
        .peer_ttl_sec = params.peer_ttl_sec,
        .cloak_key = params.cloak_key,
        .mac_b64 = try allocator.dupe(u8, ""),
        .sig_b64 = try allocator.dupe(u8, ""),
    };
    errdefer tok.deinit(allocator);
    for (params.tags) |s| try tok.tags.append(allocator, try allocator.dupe(u8, s));
    for (params.allow) |s| try tok.allow.append(allocator, try allocator.dupe(u8, s));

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
    var b64_buf: [128]u8 = undefined;
    const b64 = std.base64.standard.Encoder.encode(&b64_buf, &sig);
    allocator.free(tok.sig_b64);
    tok.sig_b64 = try allocator.dupe(u8, b64);
    return tok;
}

pub fn computeJoinProof(
    secret: [32]u8,
    client_did: []const u8,
    client_kem_pub: []const u8,
    client_pq_pub: []const u8,
    client_nonce: [16]u8,
) [32]u8 {
    var mac = identity_mod.HmacSha3.init(&secret);
    mac.update("knot-join-pq/2\n");
    mac.update(client_did);
    mac.update(client_kem_pub);
    mac.update(client_pq_pub);
    mac.update(&client_nonce);
    var out: [32]u8 = undefined;
    mac.final(&out);
    return out;
}

pub fn parseTtlSec(spec: []const u8) !i64 {
    if (spec.len == 0 or spec.len > 16) return error.InvalidTtl;
    const unit = spec[spec.len - 1];
    if (std.ascii.isDigit(unit)) {
        const n = try std.fmt.parseInt(i64, spec, 10);
        if (n <= 0 or n > 365 * 86400 * 10) return error.InvalidTtl;
        return n;
    }
    const n = try std.fmt.parseInt(i64, spec[0 .. spec.len - 1], 10);
    if (n <= 0) return error.InvalidTtl;
    const mult: i64 = switch (unit) {
        's' => 1,
        'm' => 60,
        'h' => 3600,
        'd' => 86400,
        'w' => 7 * 86400,
        else => return error.InvalidTtl,
    };
    const total = std.math.mul(i64, n, mult) catch return error.InvalidTtl;
    if (total <= 0 or total > 365 * 86400 * 10) return error.InvalidTtl;
    return total;
}

pub const InviteStore = struct {
    allocator: std.mem.Allocator,
    tokens: std.ArrayList(InviteToken) = .empty,

    pub fn init(allocator: std.mem.Allocator) InviteStore {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *InviteStore) void {
        for (self.tokens.items) |*t| t.deinit(self.allocator);
        self.tokens.deinit(self.allocator);
    }

    pub const MAX_INVITES: usize = 256;

    pub fn add(self: *InviteStore, tok: InviteToken) !void {
        self.pruneExpired();
        while (self.tokens.items.len >= MAX_INVITES) {
            var old = self.tokens.orderedRemove(0);
            old.deinit(self.allocator);
        }
        try self.tokens.append(self.allocator, tok);
    }

    pub fn redeem(
        self: *InviteStore,
        invite_id: []const u8,
        client_did: []const u8,
        client_kem_pub: []const u8,
        client_pq_pub: []const u8,
        client_nonce: [16]u8,
        proof: [32]u8,
    ) ?InviteToken {
        self.pruneExpired();
        for (self.tokens.items, 0..) |t, idx| {
            if (!std.mem.eql(u8, t.id, invite_id)) continue;
            const expected = computeJoinProof(t.secret, client_did, client_kem_pub, client_pq_pub, client_nonce);
            if (!std.crypto.timing_safe.eql([32]u8, expected, proof)) return null;
            return self.tokens.orderedRemove(idx);
        }
        return null;
    }

    pub fn pruneExpired(self: *InviteStore) void {
        const now = compat.nowSec();
        var i: usize = 0;
        while (i < self.tokens.items.len) {
            if (self.tokens.items[i].expires_at < now) {
                var old = self.tokens.orderedRemove(i);
                old.deinit(self.allocator);
            } else {
                i += 1;
            }
        }
    }

    pub fn save(self: *InviteStore, path: []const u8) !void {
        self.pruneExpired();
        var out: std.ArrayList(u8) = .empty;
        defer {
            std.crypto.secureZero(u8, out.items);
            out.deinit(self.allocator);
        }
        try out.appendSlice(self.allocator, "{\"invites\":[");
        for (self.tokens.items, 0..) |t, i| {
            if (i > 0) try out.append(self.allocator, ',');
            const j = try t.toJson(self.allocator);
            defer {
                std.crypto.secureZero(u8, j);
                self.allocator.free(j);
            }
            try out.appendSlice(self.allocator, j);
        }
        try out.appendSlice(self.allocator, "]}");
        try compat.writeFileAtomic(self.allocator, path, out.items, 0o600);
    }

    pub fn load(allocator: std.mem.Allocator, path: []const u8) !InviteStore {
        var store = InviteStore.init(allocator);
        errdefer store.deinit();
        if (!compat.fileExists(path)) return store;
        const raw = try compat.readRegularFileNoFollow(allocator, path, 2 * 1024 * 1024);
        defer {
            std.crypto.secureZero(u8, raw);
            allocator.free(raw);
        }
        const parsed = try std.json.parseFromSlice(std.json.Value, allocator, raw, .{});
        defer parsed.deinit();
        if (parsed.value != .object) return store;
        const arr = parsed.value.object.get("invites") orelse return store;
        if (arr != .array) return store;
        for (arr.array.items) |item| {
            if (store.tokens.items.len >= 256) break;
            var tok = InviteToken.fromJsonValue(allocator, item) catch continue;
            if (!tok.verify(allocator)) {
                tok.deinit(allocator);
                continue;
            }
            try store.tokens.append(allocator, tok);
        }
        return store;
    }
};

fn getStr(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = obj.get(key) orelse return null;
    if (v != .string) return null;
    return v.string;
}

test "invite mint, uri encode/decode, verify, and one-time redeem" {
    const allocator = std.testing.allocator;
    var inviter = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x31));
    defer inviter.deinit();
    var joiner = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x32));
    defer joiner.deinit();

    var tok = try mintInvite(allocator, &inviter, .{
        .inviter_addr = "127.0.0.1:7443",
        .name = "laptop",
        .tags = &.{"dev"},
        .allow = &.{ "shell", "vpn" },
        .ttl_sec = 300,
    });
    defer tok.deinit(allocator);
    try std.testing.expect(tok.verify(allocator));

    const uri = try tok.toUri(allocator);
    defer allocator.free(uri);
    try std.testing.expect(std.mem.startsWith(u8, uri, "knot://127.0.0.1:7443/"));

    var decoded = try InviteToken.fromUri(allocator, uri);
    defer decoded.deinit(allocator);
    try std.testing.expect(decoded.verify(allocator));
    try std.testing.expectEqualStrings("laptop", decoded.name);

    var store = InviteStore.init(allocator);
    defer store.deinit();
    try store.add(try tok.clone(allocator));

    const kpub: [1216]u8 = @splat(0x55);
    const nonce: [16]u8 = @splat(0x77);
    const proof = computeJoinProof(decoded.secret, joiner.did, &kpub, &joiner.pq_pub_bytes, nonce);
    var redeemed = store.redeem(decoded.id, joiner.did, &kpub, &joiner.pq_pub_bytes, nonce, proof).?;
    defer redeemed.deinit(allocator);
    // One-time use: second redemption must fail.
    try std.testing.expect(store.redeem(decoded.id, joiner.did, &kpub, &joiner.pq_pub_bytes, nonce, proof) == null);
}

test "invite peer_ttl_sec is signed, round-trips in URI, and rejects tampering" {
    const allocator = std.testing.allocator;
    var inviter = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x33));
    defer inviter.deinit();

    try std.testing.expectEqual(@as(i64, 14 * 86400), try parseTtlSec("2w"));
    try std.testing.expectEqual(@as(i64, 3 * 86400), try parseTtlSec("3d"));

    var tok = try mintInvite(allocator, &inviter, .{
        .inviter_addr = "127.0.0.1:7443",
        .name = "guest",
        .ttl_sec = 300,
        .peer_ttl_sec = 3 * 86400,
    });
    defer tok.deinit(allocator);
    try std.testing.expect(tok.verify(allocator));

    const uri = try tok.toUri(allocator);
    defer allocator.free(uri);

    var decoded = try InviteToken.fromUri(allocator, uri);
    defer decoded.deinit(allocator);
    try std.testing.expect(decoded.verify(allocator));
    try std.testing.expectEqual(@as(i64, 3 * 86400), decoded.peer_ttl_sec);

    // Tampering with peer_ttl_sec must invalidate the Ed25519 signature.
    decoded.peer_ttl_sec = 0;
    try std.testing.expect(!decoded.verify(allocator));
}

test "knot-invite/3 relay_addr is signed, round-trips, rejects tampering, and computes deterministic tokenHash" {
    const allocator = std.testing.allocator;
    var inviter = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x35));
    defer inviter.deinit();

    var tok = try mintInvite(allocator, &inviter, .{
        .inviter_addr = "198.51.100.10:7443",
        .relay_addr = "203.0.113.5:7443",
        .name = "nat-box",
        .tags = &.{"servers"},
        .ttl_sec = 600,
    });
    defer tok.deinit(allocator);
    try std.testing.expect(tok.verify(allocator));

    const uri = try tok.toUri(allocator);
    defer allocator.free(uri);

    var decoded = try InviteToken.fromUri(allocator, uri);
    defer decoded.deinit(allocator);
    try std.testing.expect(decoded.verify(allocator));
    try std.testing.expectEqualStrings("203.0.113.5:7443", decoded.relay_addr);
    try std.testing.expectEqualSlices(u8, &tok.tokenHash(), &decoded.tokenHash());
    try std.testing.expectEqualSlices(u8, &tok.tokenHashHex(), &decoded.tokenHashHex());

    // Tampering with relay_addr breaks the Ed25519 signature.
    allocator.free(decoded.relay_addr);
    decoded.relay_addr = try allocator.dupe(u8, "192.0.2.99:7443");
    try std.testing.expect(!decoded.verify(allocator));
}

test "hardening: invite cloak_key is signed, round-trips in URI, and rejects tampering" {
    const allocator = std.testing.allocator;
    var inviter = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x37));
    defer inviter.deinit();

    const ck = wire.generateCloakKey();
    var tok = try mintInvite(allocator, &inviter, .{
        .inviter_addr = "127.0.0.1:7443",
        .name = "cloaked-peer",
        .cloak_key = ck,
        .ttl_sec = 300,
    });
    defer tok.deinit(allocator);
    try std.testing.expect(tok.verify(allocator));

    const uri = try tok.toUri(allocator);
    defer allocator.free(uri);

    var decoded = try InviteToken.fromUri(allocator, uri);
    defer decoded.deinit(allocator);
    try std.testing.expect(decoded.verify(allocator));
    try std.testing.expect(decoded.cloak_key != null);
    try std.testing.expectEqualSlices(u8, &ck, &decoded.cloak_key.?);

    // Mutating the cloak key breaks the MAC + signature.
    decoded.cloak_key.?[0] ^= 0xff;
    try std.testing.expect(!decoded.verify(allocator));
}
