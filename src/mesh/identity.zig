const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;
const libself = @import("libself");
const compat = @import("../core/compat.zig");
const paths_mod = @import("../core/paths.zig");

pub const MLDSA = std.crypto.sign.mldsa.MLDSA65;
pub const Sha3 = std.crypto.hash.sha3.Sha3_256;
pub const HmacSha3 = std.crypto.auth.hmac.Hmac(Sha3);
pub const HkdfSha3 = std.crypto.kdf.hkdf.Hkdf(HmacSha3);
pub const Argon2 = std.crypto.pwhash.argon2;
pub const Aes256Gcm = std.crypto.aead.aes_gcm.Aes256Gcm;

pub const KEY_V2_VERSION: []const u8 = "knot-key/2";
pub const DEFAULT_KEY_KDF_PARAMS: Argon2.Params = .{ .t = 3, .m = 65536, .p = 1 };

pub const PQ_PUB_LEN: usize = MLDSA.PublicKey.encoded_length;
pub const PQ_SIG_LEN: usize = MLDSA.Signature.encoded_length;
pub const PQ_PIN_LEN: usize = 32;
pub const PQ_SUITE_NAME: []const u8 = "X-Wing (ML-KEM-768+X25519) + ML-DSA-65+Ed25519 + AES-256-GCM + SHA3-256";

pub const HybridSignature = struct {
    ed25519: [64]u8,
    mldsa65: [PQ_SIG_LEN]u8,
};

pub const NodeIdentity = struct {
    allocator: std.mem.Allocator,
    seed: [32]u8,
    key_pair: libself.identity.KeyPair,
    mldsa_kp: *MLDSA.KeyPair,
    pq_pub_bytes: [PQ_PUB_LEN]u8,
    pq_pub_b64: []u8,
    pq_pin: [PQ_PIN_LEN]u8,
    pq_pin_b64: []u8,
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
        return loadOrCreateWithKeyFd(allocator, paths, null);
    }

    pub fn loadOrCreateWithKeyFd(allocator: std.mem.Allocator, paths: *const paths_mod.Paths, key_fd: ?i32) !NodeIdentity {
        try paths.ensureStateDirs();
        const key_path = try paths.nodeKeyFile();
        defer allocator.free(key_path);

        var seed: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &seed);
        if (compat.fileExists(key_path)) {
            seed = try readSeedFromFile(allocator, key_path, key_fd);
        } else {
            compat.randomBytes(&seed);
            try writePlaintextSeed(allocator, key_path, seed);
        }

        return fromSeed(allocator, seed);
    }

    pub fn fromSeed(allocator: std.mem.Allocator, seed: [32]u8) !NodeIdentity {
        const kp = try libself.identity.KeyPair.fromSeed(seed);

        var mldsa_seed_h = Sha3.init(.{});
        mldsa_seed_h.update("knot-mldsa65-seed/1\n");
        mldsa_seed_h.update(&seed);
        var mldsa_seed: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &mldsa_seed);
        mldsa_seed_h.final(&mldsa_seed);

        const mldsa_kp = try allocator.create(MLDSA.KeyPair);
        errdefer allocator.destroy(mldsa_kp);
        mldsa_kp.* = try MLDSA.KeyPair.generateDeterministic(mldsa_seed);

        const pq_pub_bytes = mldsa_kp.public_key.toBytes();
        const pq_b64_len = std.base64.standard.Encoder.calcSize(PQ_PUB_LEN);
        const pq_pub_b64 = try allocator.alloc(u8, pq_b64_len);
        errdefer allocator.free(pq_pub_b64);
        _ = std.base64.standard.Encoder.encode(pq_pub_b64, &pq_pub_bytes);

        const pq_pin = computePqPin(kp.public_key, &pq_pub_bytes);
        var pin_b64_buf: [64]u8 = undefined;
        const pin_b64_slice = std.base64.url_safe_no_pad.Encoder.encode(&pin_b64_buf, &pq_pin);
        const pq_pin_b64 = try allocator.dupe(u8, pin_b64_slice);
        errdefer allocator.free(pq_pin_b64);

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

        var out = NodeIdentity{
            .allocator = allocator,
            .seed = @splat(0),
            .key_pair = kp,
            .mldsa_kp = mldsa_kp,
            .pq_pub_bytes = pq_pub_bytes,
            .pq_pub_b64 = pq_pub_b64,
            .pq_pin = pq_pin,
            .pq_pin_b64 = pq_pin_b64,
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
        _ = &out;
        return out;
    }

    pub fn deinit(self: *NodeIdentity) void {
        std.crypto.secureZero(u8, &self.seed);
        std.crypto.secureZero(u8, std.mem.asBytes(&self.key_pair));
        std.crypto.secureZero(u8, std.mem.asBytes(self.mldsa_kp));
        self.allocator.destroy(self.mldsa_kp);
        self.allocator.free(self.pq_pub_b64);
        self.allocator.free(self.pq_pin_b64);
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

    pub fn signPq(self: *const NodeIdentity, message: []const u8) ![PQ_SIG_LEN]u8 {
        var noise: [MLDSA.noise_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &noise);
        compat.randomBytes(&noise);
        var signer = try self.mldsa_kp.signer(noise);
        signer.update(message);
        return signer.finalize().toBytes();
    }

    pub fn signHybrid(self: *const NodeIdentity, message: []const u8) !HybridSignature {
        return .{
            .ed25519 = try self.sign(message),
            .mldsa65 = try self.signPq(message),
        };
    }
};

pub fn computePqPin(ed_pub: [32]u8, pq_pub: *const [PQ_PUB_LEN]u8) [PQ_PIN_LEN]u8 {
    var h = Sha3.init(.{});
    h.update("knot-pq-id/1\n");
    h.update(&ed_pub);
    h.update(pq_pub);
    var out: [PQ_PIN_LEN]u8 = undefined;
    h.final(&out);
    return out;
}

pub fn computePqPinForDid(allocator: std.mem.Allocator, did_uri: []const u8, pq_pub: *const [PQ_PUB_LEN]u8) ![PQ_PIN_LEN]u8 {
    const parsed = try libself.DidKey.parse(allocator, did_uri);
    return computePqPin(parsed.public_key, pq_pub);
}

pub fn decodePqPubB64(b64: []const u8) ![PQ_PUB_LEN]u8 {
    const dec_len = std.base64.standard.Decoder.calcSizeForSlice(b64) catch return error.InvalidPqKey;
    if (dec_len != PQ_PUB_LEN) return error.InvalidPqKey;
    var out: [PQ_PUB_LEN]u8 = undefined;
    std.base64.standard.Decoder.decode(&out, b64) catch return error.InvalidPqKey;
    return out;
}

pub fn verifyPqPin(allocator: std.mem.Allocator, did_uri: []const u8, pq_pub: *const [PQ_PUB_LEN]u8, expected_pin: [PQ_PIN_LEN]u8) bool {
    const parsed = libself.DidKey.parse(allocator, did_uri) catch return false;
    const actual = computePqPin(parsed.public_key, pq_pub);
    return std.crypto.timing_safe.eql([PQ_PIN_LEN]u8, actual, expected_pin);
}

pub fn verifyPqSignature(pq_pub_bytes: [PQ_PUB_LEN]u8, message: []const u8, pq_sig_bytes: [PQ_SIG_LEN]u8) bool {
    const pk = MLDSA.PublicKey.fromBytes(pq_pub_bytes) catch return false;
    const sig = MLDSA.Signature.fromBytes(pq_sig_bytes) catch return false;
    sig.verify(message, pk) catch return false;
    return true;
}

pub fn verifyHybridSignature(
    allocator: std.mem.Allocator,
    did_uri: []const u8,
    pq_pub_bytes: [PQ_PUB_LEN]u8,
    message: []const u8,
    ed_sig: [64]u8,
    pq_sig: [PQ_SIG_LEN]u8,
) bool {
    if (!verifyDidSignature(allocator, did_uri, message, ed_sig)) return false;
    return verifyPqSignature(pq_pub_bytes, message, pq_sig);
}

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

pub fn isEncryptedKeyBytes(raw: []const u8) bool {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    return trimmed.len > 0 and trimmed[0] == '{' and std.mem.indexOf(u8, trimmed, KEY_V2_VERSION) != null;
}

pub fn isEncryptedKeyFile(allocator: std.mem.Allocator, key_path: []const u8) bool {
    const raw = compat.readRegularFileOwnedStrict(allocator, key_path, 4096, 0o077) catch return false;
    defer {
        std.crypto.secureZero(u8, raw);
        allocator.free(raw);
    }
    return isEncryptedKeyBytes(raw);
}

fn writePlaintextSeed(allocator: std.mem.Allocator, key_path: []const u8, seed: [32]u8) !void {
    var b64_buf: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &b64_buf);
    const b64 = std.base64.standard.Encoder.encode(&b64_buf, &seed);
    const file_data = try std.fmt.allocPrint(allocator, "{s}\n", .{b64});
    defer {
        std.crypto.secureZero(u8, file_data);
        allocator.free(file_data);
    }
    try compat.writeFileAtomic(allocator, key_path, file_data, 0o600);
}

pub fn encryptSeedToJson(allocator: std.mem.Allocator, seed: [32]u8, passphrase: []const u8, params: Argon2.Params) ![]u8 {
    if (passphrase.len == 0) return error.EmptyPassphrase;
    var salt: [16]u8 = undefined;
    var nonce: [12]u8 = undefined;
    compat.randomBytes(&salt);
    compat.randomBytes(&nonce);

    var kek: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &kek);
    try Argon2.kdf(allocator, &kek, passphrase, &salt, params, .argon2id, compat.io());

    var ct: [32]u8 = undefined;
    var tag: [16]u8 = undefined;
    Aes256Gcm.encrypt(&ct, &tag, &seed, KEY_V2_VERSION, nonce, kek);

    var salt_b64: [32]u8 = undefined;
    var nonce_b64: [24]u8 = undefined;
    var ct_b64: [64]u8 = undefined;
    var tag_b64: [32]u8 = undefined;
    const s_enc = std.base64.standard.Encoder.encode(&salt_b64, &salt);
    const n_enc = std.base64.standard.Encoder.encode(&nonce_b64, &nonce);
    const c_enc = std.base64.standard.Encoder.encode(&ct_b64, &ct);
    const t_enc = std.base64.standard.Encoder.encode(&tag_b64, &tag);

    return std.fmt.allocPrint(
        allocator,
        "{{\"version\":\"{s}\",\"kdf\":\"argon2id\",\"m\":{d},\"t\":{d},\"p\":{d},\"salt\":\"{s}\",\"nonce\":\"{s}\",\"ct\":\"{s}\",\"tag\":\"{s}\"}}\n",
        .{ KEY_V2_VERSION, params.m, params.t, params.p, s_enc, n_enc, c_enc, t_enc },
    );
}

pub fn decryptSeedFromJson(allocator: std.mem.Allocator, raw: []const u8, passphrase: []const u8) ![32]u8 {
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, raw, .{}) catch return error.CorruptNodeKey;
    defer parsed.deinit();
    if (parsed.value != .object) return error.CorruptNodeKey;
    const obj = parsed.value.object;

    const ver = if (obj.get("version")) |v| (if (v == .string) v.string else return error.CorruptNodeKey) else return error.CorruptNodeKey;
    if (!std.mem.eql(u8, ver, KEY_V2_VERSION)) return error.CorruptNodeKey;
    const kdf_name = if (obj.get("kdf")) |v| (if (v == .string) v.string else return error.CorruptNodeKey) else return error.CorruptNodeKey;
    if (!std.mem.eql(u8, kdf_name, "argon2id")) return error.CorruptNodeKey;

    const m_i = if (obj.get("m")) |v| (if (v == .integer) v.integer else return error.CorruptNodeKey) else return error.CorruptNodeKey;
    const t_i = if (obj.get("t")) |v| (if (v == .integer) v.integer else return error.CorruptNodeKey) else return error.CorruptNodeKey;
    const p_i = if (obj.get("p")) |v| (if (v == .integer) v.integer else return error.CorruptNodeKey) else return error.CorruptNodeKey;
    if (m_i < 8 or m_i > 1024 * 1024 or t_i < 1 or t_i > 32 or p_i < 1 or p_i > 16 or m_i < 8 * p_i) return error.CorruptNodeKey;

    const salt_s = if (obj.get("salt")) |v| (if (v == .string) v.string else return error.CorruptNodeKey) else return error.CorruptNodeKey;
    const nonce_s = if (obj.get("nonce")) |v| (if (v == .string) v.string else return error.CorruptNodeKey) else return error.CorruptNodeKey;
    const ct_s = if (obj.get("ct")) |v| (if (v == .string) v.string else return error.CorruptNodeKey) else return error.CorruptNodeKey;
    const tag_s = if (obj.get("tag")) |v| (if (v == .string) v.string else return error.CorruptNodeKey) else return error.CorruptNodeKey;

    var salt: [16]u8 = undefined;
    var nonce: [12]u8 = undefined;
    var ct: [32]u8 = undefined;
    var tag: [16]u8 = undefined;
    if ((std.base64.standard.Decoder.calcSizeForSlice(salt_s) catch return error.CorruptNodeKey) != 16) return error.CorruptNodeKey;
    if ((std.base64.standard.Decoder.calcSizeForSlice(nonce_s) catch return error.CorruptNodeKey) != 12) return error.CorruptNodeKey;
    if ((std.base64.standard.Decoder.calcSizeForSlice(ct_s) catch return error.CorruptNodeKey) != 32) return error.CorruptNodeKey;
    if ((std.base64.standard.Decoder.calcSizeForSlice(tag_s) catch return error.CorruptNodeKey) != 16) return error.CorruptNodeKey;
    std.base64.standard.Decoder.decode(&salt, salt_s) catch return error.CorruptNodeKey;
    std.base64.standard.Decoder.decode(&nonce, nonce_s) catch return error.CorruptNodeKey;
    std.base64.standard.Decoder.decode(&ct, ct_s) catch return error.CorruptNodeKey;
    std.base64.standard.Decoder.decode(&tag, tag_s) catch return error.CorruptNodeKey;

    var kek: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &kek);
    try Argon2.kdf(allocator, &kek, passphrase, &salt, .{
        .m = @intCast(m_i),
        .t = @intCast(t_i),
        .p = @intCast(p_i),
    }, .argon2id, compat.io());

    var seed: [32]u8 = undefined;
    Aes256Gcm.decrypt(&seed, &ct, tag, KEY_V2_VERSION, nonce, kek) catch return error.WrongPassphrase;
    return seed;
}

pub fn promptPassphraseTty(allocator: std.mem.Allocator, prompt_label: []const u8) ![]u8 {
    const orig = posix.tcgetattr(posix.STDIN_FILENO) catch return error.KeyPassphraseRequired;
    var hidden = orig;
    hidden.lflag.ECHO = false;
    posix.tcsetattr(posix.STDIN_FILENO, .FLUSH, hidden) catch return error.KeyPassphraseRequired;
    defer {
        posix.tcsetattr(posix.STDIN_FILENO, .FLUSH, orig) catch {};
        _ = linux.write(posix.STDERR_FILENO, "\n", 1);
    }
    _ = linux.write(posix.STDERR_FILENO, prompt_label.ptr, prompt_label.len);

    var out: std.ArrayList(u8) = .empty;
    errdefer {
        std.crypto.secureZero(u8, out.items);
        out.deinit(allocator);
    }
    var ch: [1]u8 = undefined;
    while (out.items.len < 1024) {
        const rc = linux.read(posix.STDIN_FILENO, &ch, 1);
        const e = linux.errno(rc);
        if (e == .INTR) continue;
        if (e != .SUCCESS or rc == 0) break;
        if (ch[0] == '\n') break;
        if (ch[0] == '\r') continue;
        try out.append(allocator, ch[0]);
    }
    return out.toOwnedSlice(allocator);
}

pub fn resolvePassphrase(allocator: std.mem.Allocator, key_fd: ?i32, prompt_label: []const u8) ![]u8 {
    if (key_fd) |fd| {
        const raw = try compat.readAllFd(allocator, fd, 1024);
        defer {
            std.crypto.secureZero(u8, raw);
            allocator.free(raw);
        }
        const trimmed = std.mem.trimEnd(u8, raw, "\r\n");
        if (trimmed.len == 0) return error.EmptyPassphrase;
        return allocator.dupe(u8, trimmed);
    }
    if (compat.getenv("KNOT_KEY_PASS")) |ev| {
        const trimmed = std.mem.trimEnd(u8, ev, "\r\n");
        if (trimmed.len > 0) return allocator.dupe(u8, trimmed);
    }
    return promptPassphraseTty(allocator, prompt_label);
}

pub fn readSeedFromFile(allocator: std.mem.Allocator, key_path: []const u8, key_fd: ?i32) ![32]u8 {
    const raw = try compat.readRegularFileOwnedStrict(allocator, key_path, 4096, 0o077);
    defer {
        std.crypto.secureZero(u8, raw);
        allocator.free(raw);
    }
    if (isEncryptedKeyBytes(raw)) {
        const pass = try resolvePassphrase(allocator, key_fd, "knot node key passphrase: ");
        defer {
            std.crypto.secureZero(u8, pass);
            allocator.free(pass);
        }
        return decryptSeedFromJson(allocator, raw, pass);
    }
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    const dec_len = try std.base64.standard.Decoder.calcSizeForSlice(trimmed);
    if (dec_len != 32) return error.CorruptNodeKey;
    var seed: [32]u8 = undefined;
    try std.base64.standard.Decoder.decode(&seed, trimmed);
    return seed;
}

pub fn encryptKeyFile(allocator: std.mem.Allocator, key_path: []const u8, passphrase: []const u8, params: Argon2.Params) !void {
    const raw = try compat.readRegularFileOwnedStrict(allocator, key_path, 4096, 0o077);
    defer {
        std.crypto.secureZero(u8, raw);
        allocator.free(raw);
    }
    if (isEncryptedKeyBytes(raw)) return error.KeyAlreadyEncrypted;
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    const dec_len = try std.base64.standard.Decoder.calcSizeForSlice(trimmed);
    if (dec_len != 32) return error.CorruptNodeKey;
    var seed: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    try std.base64.standard.Decoder.decode(&seed, trimmed);

    const enc_json = try encryptSeedToJson(allocator, seed, passphrase, params);
    defer {
        std.crypto.secureZero(u8, enc_json);
        allocator.free(enc_json);
    }
    try compat.writeFileAtomic(allocator, key_path, enc_json, 0o600);
}

pub fn decryptKeyFile(allocator: std.mem.Allocator, key_path: []const u8, passphrase: []const u8) !void {
    const raw = try compat.readRegularFileOwnedStrict(allocator, key_path, 4096, 0o077);
    defer {
        std.crypto.secureZero(u8, raw);
        allocator.free(raw);
    }
    if (!isEncryptedKeyBytes(raw)) return error.KeyNotEncrypted;
    var seed = try decryptSeedFromJson(allocator, raw, passphrase);
    defer std.crypto.secureZero(u8, &seed);
    try writePlaintextSeed(allocator, key_path, seed);
}

pub fn changeKeyPassphrase(allocator: std.mem.Allocator, key_path: []const u8, old_pass: []const u8, new_pass: []const u8, params: Argon2.Params) !void {
    const raw = try compat.readRegularFileOwnedStrict(allocator, key_path, 4096, 0o077);
    defer {
        std.crypto.secureZero(u8, raw);
        allocator.free(raw);
    }
    if (!isEncryptedKeyBytes(raw)) return error.KeyNotEncrypted;
    var seed = try decryptSeedFromJson(allocator, raw, old_pass);
    defer std.crypto.secureZero(u8, &seed);

    const enc_json = try encryptSeedToJson(allocator, seed, new_pass, params);
    defer {
        std.crypto.secureZero(u8, enc_json);
        allocator.free(enc_json);
    }
    try compat.writeFileAtomic(allocator, key_path, enc_json, 0o600);
}

pub fn verifyDidSignature(allocator: std.mem.Allocator, did_uri: []const u8, message: []const u8, sig_bytes: [64]u8) bool {
    const parsed = libself.DidKey.parse(allocator, did_uri) catch return false;
    return libself.identity.verifyWithPublicKey(message, sig_bytes, parsed.public_key);
}

pub fn didMatchesOverlayIpv4(
    allocator: std.mem.Allocator,
    did_uri: []const u8,
    ip4: [4]u8,
    base_net: [4]u8,
    prefix: u8,
) bool {
    const parsed = libself.DidKey.parse(allocator, did_uri) catch return false;
    const expected = deriveOverlayIpv4WithBase(parsed.public_key, 0, base_net[0], base_net[1], base_net[2], prefix);
    return std.mem.eql(u8, &expected, &ip4);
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

    const hsig = try id1.signHybrid("knot-pq-auth-test");
    try std.testing.expect(verifyHybridSignature(allocator, id1.did, id1.pq_pub_bytes, "knot-pq-auth-test", hsig.ed25519, hsig.mldsa65));
    try std.testing.expect(!verifyHybridSignature(allocator, id1.did, id1.pq_pub_bytes, "tampered", hsig.ed25519, hsig.mldsa65));
    try std.testing.expect(verifyPqPin(allocator, id1.did, &id1.pq_pub_bytes, id1.pq_pin));
}

test "knot-key/2 Argon2id + AES-256-GCM encrypt, wrong pass fail, passwd rotate, decrypt" {
    const allocator = std.testing.allocator;
    const tmp_dir = "/tmp/knot-test-keyv2";
    defer compat.deleteTree(tmp_dir);
    try compat.mkdirp(tmp_dir);
    const key_path = tmp_dir ++ "/node.key";

    const orig_seed: [32]u8 = @splat(0x9A);
    var id_orig = try NodeIdentity.fromSeed(allocator, orig_seed);
    defer id_orig.deinit();

    try writePlaintextSeed(allocator, key_path, orig_seed);
    try std.testing.expect(!isEncryptedKeyFile(allocator, key_path));

    const test_params: Argon2.Params = .{ .t = 1, .m = 1024, .p = 1 };
    try encryptKeyFile(allocator, key_path, "secret-pass-1", test_params);
    try std.testing.expect(isEncryptedKeyFile(allocator, key_path));

    const raw_enc = try compat.readFileAlloc(allocator, key_path, 4096);
    defer allocator.free(raw_enc);
    try std.testing.expectError(error.WrongPassphrase, decryptSeedFromJson(allocator, raw_enc, "wrong-pass"));

    const dec_seed = try decryptSeedFromJson(allocator, raw_enc, "secret-pass-1");
    var id_dec = try NodeIdentity.fromSeed(allocator, dec_seed);
    defer id_dec.deinit();
    try std.testing.expectEqualStrings(id_orig.did, id_dec.did);
    try std.testing.expectEqualSlices(u8, &id_orig.pq_pub_bytes, &id_dec.pq_pub_bytes);

    try changeKeyPassphrase(allocator, key_path, "secret-pass-1", "secret-pass-2", test_params);
    const raw_enc2 = try compat.readFileAlloc(allocator, key_path, 4096);
    defer allocator.free(raw_enc2);
    try std.testing.expectError(error.WrongPassphrase, decryptSeedFromJson(allocator, raw_enc2, "secret-pass-1"));
    const dec_seed2 = try decryptSeedFromJson(allocator, raw_enc2, "secret-pass-2");
    try std.testing.expectEqualSlices(u8, &orig_seed, &dec_seed2);

    try decryptKeyFile(allocator, key_path, "secret-pass-2");
    try std.testing.expect(!isEncryptedKeyFile(allocator, key_path));
    const plain_seed = try readSeedFromFile(allocator, key_path, null);
    try std.testing.expectEqualSlices(u8, &orig_seed, &plain_seed);
}
