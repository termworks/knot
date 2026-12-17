const std = @import("std");
const libself = @import("libself");
const compat = @import("../core/compat.zig");
const paths_mod = @import("../core/paths.zig");

pub const NodeIdentity = struct {
    allocator: std.mem.Allocator,
    seed: [32]u8,
    key_pair: libself.identity.KeyPair,
    node_id: libself.NodeId,
    node_id_hex: [16]u8,
    did: []u8,
    pubkey_b64: []u8,
    overlay_ipv4: [4]u8,
    overlay_ipv4_str: [16]u8,
    overlay_ipv4_len: usize,
    overlay_ipv6_str: [40]u8,
    overlay_ipv6_len: usize,

    pub fn loadOrCreate(allocator: std.mem.Allocator, paths: *const paths_mod.Paths) !NodeIdentity {
        try paths.ensureStateDirs();
        const key_path = try paths.nodeKeyFile();
        defer allocator.free(key_path);

        var seed: [32]u8 = undefined;
        if (compat.fileExists(key_path)) {
            const raw = try compat.readFileAlloc(allocator, key_path, 4096);
            defer allocator.free(raw);
            const trimmed = std.mem.trim(u8, raw, " \t\r\n");
            const dec_len = try std.base64.standard.Decoder.calcSizeForSlice(trimmed);
            if (dec_len != 32) return error.CorruptNodeKey;
            try std.base64.standard.Decoder.decode(&seed, trimmed);
        } else {
            compat.randomBytes(&seed);
            var b64_buf: [64]u8 = undefined;
            const b64 = std.base64.standard.Encoder.encode(&b64_buf, &seed);
            const file_data = try std.fmt.allocPrint(allocator, "{s}\n", .{b64});
            defer allocator.free(file_data);
            try compat.writeFileAtomic(allocator, key_path, file_data, 0o600);
        }

        return fromSeed(allocator, seed);
    }

    pub fn fromSeed(allocator: std.mem.Allocator, seed: [32]u8) !NodeIdentity {
        const kp = try libself.identity.KeyPair.fromSeed(seed);
        const node_id = libself.NodeId.fromPublicKey(kp.public_key);
        const did_key = libself.DidKey.fromKeyPair(kp);
        const did = try did_key.encode(allocator);
        errdefer allocator.free(did);

        var pub_b64_buf: [64]u8 = undefined;
        const pub_b64 = std.base64.standard.Encoder.encode(&pub_b64_buf, &kp.public_key);
        const pubkey_b64 = try allocator.dupe(u8, pub_b64);
        errdefer allocator.free(pubkey_b64);

        const short_hex = shortNodeIdHex(kp.public_key);
        const ip4 = deriveOverlayIpv4(kp.public_key, 0);

        var ip4_buf: [16]u8 = undefined;
        const ip4_s = try std.fmt.bufPrint(&ip4_buf, "{d}.{d}.{d}.{d}", .{ ip4[0], ip4[1], ip4[2], ip4[3] });

        var ip6_buf: [40]u8 = undefined;
        const ip6_s = try std.fmt.bufPrint(&ip6_buf, "fd7a:115c:a1e0:{s}:{s}::1", .{
            short_hex[0..4],
            short_hex[4..8],
        });

        return .{
            .allocator = allocator,
            .seed = seed,
            .key_pair = kp,
            .node_id = node_id,
            .node_id_hex = short_hex,
            .did = did,
            .pubkey_b64 = pubkey_b64,
            .overlay_ipv4 = ip4,
            .overlay_ipv4_str = ip4_buf,
            .overlay_ipv4_len = ip4_s.len,
            .overlay_ipv6_str = ip6_buf,
            .overlay_ipv6_len = ip6_s.len,
        };
    }

    pub fn deinit(self: *NodeIdentity) void {
        self.allocator.free(self.did);
        self.allocator.free(self.pubkey_b64);
    }

    pub fn overlayIpv4Str(self: *const NodeIdentity) []const u8 {
        return self.overlay_ipv4_str[0..self.overlay_ipv4_len];
    }

    pub fn overlayIpv6Str(self: *const NodeIdentity) []const u8 {
        return self.overlay_ipv6_str[0..self.overlay_ipv6_len];
    }

    pub fn applyCidr(self: *NodeIdentity, cidr: []const u8) void {
        const base = parseCidrBase(cidr);
        const ip4 = deriveOverlayIpv4WithBase(self.key_pair.public_key, 0, base.a, base.b, base.c, base.prefix);
        self.overlay_ipv4 = ip4;
        const ip4_s = std.fmt.bufPrint(&self.overlay_ipv4_str, "{d}.{d}.{d}.{d}", .{ ip4[0], ip4[1], ip4[2], ip4[3] }) catch return;
        self.overlay_ipv4_len = ip4_s.len;
    }

    pub fn sign(self: *const NodeIdentity, message: []const u8) !libself.identity.Signature {
        return self.key_pair.sign(message);
    }
};

pub fn shortNodeIdHex(pubkey: [32]u8) [16]u8 {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&pubkey, &digest, .{});
    const hex_chars = "0123456789abcdef";
    var out: [16]u8 = undefined;
    for (0..8) |i| {
        out[i * 2] = hex_chars[digest[i] >> 4];
        out[i * 2 + 1] = hex_chars[digest[i] & 0x0f];
    }
    return out;
}

pub const CidrBase = struct {
    a: u8 = 100,
    b: u8 = 100,
    c: u8 = 0,
    prefix: u8 = 16,
};

pub fn parseCidrBase(cidr: []const u8) CidrBase {
    const trimmed = std.mem.trim(u8, cidr, " \t\r\n");
    if (trimmed.len == 0) return .{};
    const slash = std.mem.indexOfScalar(u8, trimmed, '/');
    const ip_part = if (slash) |s| trimmed[0..s] else trimmed;
    const prefix: u8 = if (slash) |s| blk: {
        const p = std.fmt.parseInt(u8, trimmed[s + 1 ..], 10) catch break :blk 16;
        break :blk if (p >= 8 and p <= 30) p else 16;
    } else 16;

    var octets: [4]u8 = .{ 100, 100, 0, 0 };
    var it = std.mem.splitScalar(u8, ip_part, '.');
    var idx: usize = 0;
    while (it.next()) |part| : (idx += 1) {
        if (idx >= 4) return .{};
        octets[idx] = std.fmt.parseInt(u8, part, 10) catch return .{};
    }
    if (idx != 4) return .{};
    return .{ .a = octets[0], .b = octets[1], .c = octets[2], .prefix = prefix };
}

pub fn deriveOverlayIpv4WithBase(pubkey: [32]u8, salt: u8, base_a: u8, base_b: u8, base_c: u8, prefix: u8) [4]u8 {
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update("knot-overlay-v4/1\n");
    hasher.update(&pubkey);
    hasher.update(&[_]u8{salt});
    var digest: [32]u8 = undefined;
    hasher.final(&digest);

    if (prefix >= 24) {
        var d = digest[1];
        if (d <= 1) d = 2;
        if (d == 255) d = 254;
        return .{ base_a, base_b, base_c, d };
    }
    const c = digest[0];
    var d = digest[1];
    if (c == 0 and d <= 1) d = 2;
    if (c == 255 and d == 255) d = 254;
    return .{ base_a, base_b, c, d };
}

pub fn deriveOverlayIpv4(pubkey: [32]u8, salt: u8) [4]u8 {
    return deriveOverlayIpv4WithBase(pubkey, salt, 100, 100, 0, 16);
}

pub fn verifyDidSignature(allocator: std.mem.Allocator, did_uri: []const u8, message: []const u8, sig_bytes: [64]u8) bool {
    const parsed = libself.DidKey.parse(allocator, did_uri) catch return false;
    return libself.identity.verifyWithPublicKey(message, sig_bytes, parsed.public_key);
}

test "identity deterministic did:key, node_id, overlay IP, and sign/verify" {
    const allocator = std.testing.allocator;
    const seed: [32]u8 = @splat(0x42);
    var id1 = try NodeIdentity.fromSeed(allocator, seed);
    defer id1.deinit();
    var id2 = try NodeIdentity.fromSeed(allocator, seed);
    defer id2.deinit();

    try std.testing.expectEqualStrings(id1.did, id2.did);
    try std.testing.expect(std.mem.startsWith(u8, id1.did, "did:key:z"));
    try std.testing.expectEqualStrings(&id1.node_id_hex, &id2.node_id_hex);
    try std.testing.expectEqual(id1.overlay_ipv4, id2.overlay_ipv4);
    try std.testing.expectEqual(@as(u8, 100), id1.overlay_ipv4[0]);
    try std.testing.expectEqual(@as(u8, 100), id1.overlay_ipv4[1]);

    id1.applyCidr("10.42.0.0/16");
    try std.testing.expectEqual(@as(u8, 10), id1.overlay_ipv4[0]);
    try std.testing.expectEqual(@as(u8, 42), id1.overlay_ipv4[1]);
    id1.applyCidr("10.42.7.0/24");
    try std.testing.expectEqual(@as(u8, 7), id1.overlay_ipv4[2]);

    const sig = try id1.sign("knot-auth-test");
    try std.testing.expect(verifyDidSignature(allocator, id1.did, "knot-auth-test", sig));
    try std.testing.expect(!verifyDidSignature(allocator, id1.did, "tampered", sig));
}
