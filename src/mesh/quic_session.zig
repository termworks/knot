const std = @import("std");
const posix = std.posix;
const libfast = @import("libfast");
const compat = @import("../core/compat.zig");
const identity_mod = @import("identity.zig");
const invite_mod = @import("invite.zig");
const wire = @import("wire.zig");

pub const HybridKem = std.crypto.kem.hybrid.MlKem768X25519;
pub const KEM_PUB_LEN: usize = HybridKem.PublicKey.encoded_length;
pub const KEM_CT_LEN: usize = HybridKem.EncapsulatedSecret.ciphertext_length;
pub const KEM_SS_LEN: usize = HybridKem.EncapsulatedSecret.shared_length;
pub const PQ_PUB_LEN = identity_mod.PQ_PUB_LEN;
const PQ_SIG_LEN = identity_mod.PQ_SIG_LEN;
const HYBRID_SIG_LEN = 64 + PQ_SIG_LEN;
const Sha3 = identity_mod.Sha3;
const HkdfSha3 = identity_mod.HkdfSha3;

pub const HandshakeMode = enum(u8) {
    connect = 0,
    join = 1,
    share = 2,
    intro = 3,
};

pub const HandshakeStatus = enum(u8) {
    ok = 0,
    rejected_untrusted = 1,
    rejected_revoked = 2,
    rejected_invite = 3,
    rejected_bad_sig = 4,
};

pub const ClientHello = struct {
    mode: HandshakeMode,
    client_cid: [wire.CONN_ID_LEN]u8,
    client_kem_pub: [KEM_PUB_LEN]u8,
    client_pq_pub: [PQ_PUB_LEN]u8,
    client_nonce: [16]u8,
    client_ts: i64,
    client_did: []u8,
    client_name: []u8,
    invite_id: []u8,
    invite_proof: [32]u8,
    intro_json: []u8,
    raw_bytes: []u8,

    pub fn deinit(self: *ClientHello, allocator: std.mem.Allocator) void {
        allocator.free(self.client_did);
        allocator.free(self.client_name);
        allocator.free(self.invite_id);
        allocator.free(self.intro_json);
        allocator.free(self.raw_bytes);
    }

    pub fn encodeSigned(
        allocator: std.mem.Allocator,
        id: *const identity_mod.NodeIdentity,
        node_name: []const u8,
        mode: HandshakeMode,
        client_cid: [wire.CONN_ID_LEN]u8,
        client_kem_pub: [KEM_PUB_LEN]u8,
        client_nonce: [16]u8,
        invite_id: []const u8,
        invite_proof: [32]u8,
    ) ![]u8 {
        return encodeSignedWithIntro(allocator, id, node_name, mode, client_cid, client_kem_pub, client_nonce, invite_id, invite_proof, "");
    }

    pub fn encodeSignedWithIntro(
        allocator: std.mem.Allocator,
        id: *const identity_mod.NodeIdentity,
        node_name: []const u8,
        mode: HandshakeMode,
        client_cid: [wire.CONN_ID_LEN]u8,
        client_kem_pub: [KEM_PUB_LEN]u8,
        client_nonce: [16]u8,
        invite_id: []const u8,
        invite_proof: [32]u8,
        intro_json: []const u8,
    ) ![]u8 {
        var buf: std.ArrayList(u8) = .empty;
        errdefer buf.deinit(allocator);

        try buf.append(allocator, wire.PACKET_CLIENT_HELLO);
        try buf.appendSlice(allocator, &wire.HANDSHAKE_MAGIC);
        try buf.append(allocator, @backingInt(mode));
        try buf.appendSlice(allocator, &client_cid);
        try buf.appendSlice(allocator, &client_kem_pub);
        try buf.appendSlice(allocator, &id.pq_pub_bytes);
        try buf.appendSlice(allocator, &client_nonce);
        var ts_buf: [8]u8 = undefined;
        std.mem.writeInt(i64, &ts_buf, compat.nowSec(), .big);
        try buf.appendSlice(allocator, &ts_buf);
        try appendLenBytes(allocator, &buf, id.did);
        try appendLenBytes(allocator, &buf, node_name);
        try appendLenBytes(allocator, &buf, invite_id);
        try buf.appendSlice(allocator, &invite_proof);
        if (mode == .intro) {
            try appendLenBytes(allocator, &buf, intro_json);
        }

        const sig = try id.signHybrid(buf.items);
        try buf.appendSlice(allocator, &sig.ed25519);
        try buf.appendSlice(allocator, &sig.mldsa65);
        return buf.toOwnedSlice(allocator);
    }

    pub const PeekMeta = struct {
        mode: HandshakeMode,
        client_ts: i64,
        did: []const u8,
        name: []const u8,
        invite_id: []const u8,
        client_kem_pub: []const u8,
        client_pq_pub: []const u8,
        client_nonce: [16]u8,
        invite_proof: [32]u8,
    };

    pub const PeekShareMeta = struct {
        did: []const u8,
        client_kem_pub: []const u8,
        client_pq_pub: []const u8,
        client_nonce: [16]u8,
        invite_id: []const u8,
        invite_proof: [32]u8,
    };

    pub fn peekShareMeta(data: []const u8) !PeekShareMeta {
        if (data.len < 4 + 1 + 8 + KEM_PUB_LEN + PQ_PUB_LEN + 16 + 8 + 6 + 32 + HYBRID_SIG_LEN) return error.InvalidHandshake;
        if (data.len > 32 * 1024) return error.InvalidHandshake;
        if (data[0] != wire.PACKET_CLIENT_HELLO) return error.InvalidHandshake;
        if (!std.mem.eql(u8, data[1..4], &wire.HANDSHAKE_MAGIC)) return error.InvalidHandshake;

        const body = data[0 .. data.len - HYBRID_SIG_LEN];
        var pos: usize = 4;
        const mode = std.enums.fromInt(HandshakeMode, body[pos]) orelse return error.InvalidHandshake;
        if (mode != .share) return error.InvalidHandshake;
        pos += 1 + 8;
        const kem_pub = body[pos .. pos + KEM_PUB_LEN];
        pos += KEM_PUB_LEN;
        const pq_pub = body[pos .. pos + PQ_PUB_LEN];
        pos += PQ_PUB_LEN;
        const client_nonce: [16]u8 = body[pos..][0..16].*;
        pos += 16;
        const client_ts = std.mem.readInt(i64, body[pos..][0..8], .big);
        pos += 8;

        const now_sec = compat.nowSec();
        const diff = std.math.sub(i64, now_sec, client_ts) catch return error.StaleHandshake;
        if (diff > MAX_CLOCK_SKEW_SEC or diff < -MAX_CLOCK_SKEW_SEC) return error.StaleHandshake;

        const did_slice = try readLenBytes(body, &pos);
        const name_slice = try readLenBytes(body, &pos);
        const invite_slice = try readLenBytes(body, &pos);
        if (pos + 32 != body.len) return error.InvalidHandshake;
        const invite_proof: [32]u8 = body[pos..][0..32].*;
        if (did_slice.len == 0 or did_slice.len > 128) return error.InvalidHandshake;
        if (!wire.isSafePeerName(name_slice, 64)) return error.InvalidHandshake;
        if (invite_slice.len > 64) return error.InvalidHandshake;

        return .{
            .did = did_slice,
            .client_kem_pub = kem_pub,
            .client_pq_pub = pq_pub,
            .client_nonce = client_nonce,
            .invite_id = invite_slice,
            .invite_proof = invite_proof,
        };
    }

    pub const MAX_CLOCK_SKEW_SEC: i64 = 60;

    pub fn peekMeta(data: []const u8) !PeekMeta {
        if (data.len < 4 + 1 + 8 + KEM_PUB_LEN + PQ_PUB_LEN + 16 + 8 + 6 + 32 + HYBRID_SIG_LEN) return error.InvalidHandshake;
        if (data.len > 32 * 1024) return error.InvalidHandshake;
        if (data[0] != wire.PACKET_CLIENT_HELLO) return error.InvalidHandshake;
        if (!std.mem.eql(u8, data[1..4], &wire.HANDSHAKE_MAGIC)) return error.InvalidHandshake;

        const body = data[0 .. data.len - HYBRID_SIG_LEN];
        var pos: usize = 4;
        const mode = std.enums.fromInt(HandshakeMode, body[pos]) orelse return error.InvalidHandshake;
        pos += 1 + 8;
        const kem_pub = body[pos .. pos + KEM_PUB_LEN];
        pos += KEM_PUB_LEN;
        const pq_pub = body[pos .. pos + PQ_PUB_LEN];
        pos += PQ_PUB_LEN;
        const client_nonce: [16]u8 = body[pos..][0..16].*;
        pos += 16;
        const client_ts = std.mem.readInt(i64, body[pos..][0..8], .big);
        pos += 8;

        const now_sec = compat.nowSec();
        const diff = std.math.sub(i64, now_sec, client_ts) catch return error.StaleHandshake;
        if (diff > MAX_CLOCK_SKEW_SEC or diff < -MAX_CLOCK_SKEW_SEC) return error.StaleHandshake;

        const did_slice = try readLenBytes(body, &pos);
        const name_slice = try readLenBytes(body, &pos);
        const invite_slice = try readLenBytes(body, &pos);
        if (pos + 32 > body.len) return error.InvalidHandshake;
        const invite_proof: [32]u8 = body[pos..][0..32].*;
        pos += 32;
        if (mode == .intro) {
            const intro_slice = try readLenBytes(body, &pos);
            if (pos != body.len or intro_slice.len == 0 or intro_slice.len > 16 * 1024) return error.InvalidHandshake;
        } else {
            if (pos != body.len) return error.InvalidHandshake;
        }
        if (did_slice.len == 0 or did_slice.len > 128) return error.InvalidHandshake;
        if (!wire.isSafePeerName(name_slice, 64)) return error.InvalidHandshake;
        if (invite_slice.len > 64) return error.InvalidHandshake;

        return .{
            .mode = mode,
            .client_ts = client_ts,
            .did = did_slice,
            .name = name_slice,
            .invite_id = invite_slice,
            .client_kem_pub = kem_pub,
            .client_pq_pub = pq_pub,
            .client_nonce = client_nonce,
            .invite_proof = invite_proof,
        };
    }

    pub fn decodeAndVerify(allocator: std.mem.Allocator, data: []const u8) !ClientHello {
        if (data.len < 4 + 1 + 8 + KEM_PUB_LEN + PQ_PUB_LEN + 16 + 8 + 6 + 32 + HYBRID_SIG_LEN) return error.InvalidHandshake;
        if (data.len > 32 * 1024) return error.InvalidHandshake;
        if (data[0] != wire.PACKET_CLIENT_HELLO) return error.InvalidHandshake;
        if (!std.mem.eql(u8, data[1..4], &wire.HANDSHAKE_MAGIC)) return error.InvalidHandshake;

        const body = data[0 .. data.len - HYBRID_SIG_LEN];
        const ed_sig: [64]u8 = data[body.len..][0..64].*;
        const pq_sig: [PQ_SIG_LEN]u8 = data[body.len + 64 ..][0..PQ_SIG_LEN].*;

        var pos: usize = 4;
        const mode = std.enums.fromInt(HandshakeMode, body[pos]) orelse return error.InvalidHandshake;
        pos += 1;

        const client_cid: [8]u8 = body[pos..][0..8].*;
        pos += 8;
        const client_kem_pub: [KEM_PUB_LEN]u8 = body[pos..][0..KEM_PUB_LEN].*;
        pos += KEM_PUB_LEN;
        const client_pq_pub: [PQ_PUB_LEN]u8 = body[pos..][0..PQ_PUB_LEN].*;
        pos += PQ_PUB_LEN;
        const client_nonce: [16]u8 = body[pos..][0..16].*;
        pos += 16;
        const client_ts = std.mem.readInt(i64, body[pos..][0..8], .big);
        pos += 8;

        const now_sec = compat.nowSec();
        const diff = std.math.sub(i64, now_sec, client_ts) catch return error.StaleHandshake;
        if (diff > MAX_CLOCK_SKEW_SEC or diff < -MAX_CLOCK_SKEW_SEC) return error.StaleHandshake;

        const did_slice = try readLenBytes(body, &pos);
        const name_slice = try readLenBytes(body, &pos);
        const invite_slice = try readLenBytes(body, &pos);
        if (pos + 32 > body.len) return error.InvalidHandshake;
        const invite_proof: [32]u8 = body[pos..][0..32].*;
        pos += 32;
        const intro_slice: []const u8 = if (mode == .intro) blk: {
            const sl = try readLenBytes(body, &pos);
            if (pos != body.len or sl.len == 0 or sl.len > 16 * 1024) return error.InvalidHandshake;
            break :blk sl;
        } else blk: {
            if (pos != body.len) return error.InvalidHandshake;
            break :blk "";
        };
        if (did_slice.len == 0 or did_slice.len > 128) return error.InvalidHandshake;
        if (!wire.isSafePeerName(name_slice, 64)) return error.InvalidHandshake;
        if (invite_slice.len > 64) return error.InvalidHandshake;

        if (!identity_mod.verifyHybridSignature(allocator, did_slice, client_pq_pub, body, ed_sig, pq_sig)) {
            return error.InvalidSignature;
        }

        const did_copy = try allocator.dupe(u8, did_slice);
        errdefer allocator.free(did_copy);
        const name_copy = try allocator.dupe(u8, name_slice);
        errdefer allocator.free(name_copy);
        const inv_copy = try allocator.dupe(u8, invite_slice);
        errdefer allocator.free(inv_copy);
        const intro_copy = try allocator.dupe(u8, intro_slice);
        errdefer allocator.free(intro_copy);
        const raw_copy = try allocator.dupe(u8, data);

        return .{
            .mode = mode,
            .client_cid = client_cid,
            .client_kem_pub = client_kem_pub,
            .client_pq_pub = client_pq_pub,
            .client_nonce = client_nonce,
            .client_ts = client_ts,
            .client_did = did_copy,
            .client_name = name_copy,
            .invite_id = inv_copy,
            .invite_proof = invite_proof,
            .intro_json = intro_copy,
            .raw_bytes = raw_copy,
        };
    }
};

pub const ServerHello = struct {
    status: HandshakeStatus,
    server_cid: [wire.CONN_ID_LEN]u8,
    client_cid: [wire.CONN_ID_LEN]u8,
    server_kem_ct: [KEM_CT_LEN]u8,
    server_pq_pub: [PQ_PUB_LEN]u8,
    server_nonce: [16]u8,
    server_did: []u8,
    server_name: []u8,
    raw_bytes: []u8,

    pub fn deinit(self: *ServerHello, allocator: std.mem.Allocator) void {
        allocator.free(self.server_did);
        allocator.free(self.server_name);
        allocator.free(self.raw_bytes);
    }

    pub fn encodeSigned(
        allocator: std.mem.Allocator,
        id: *const identity_mod.NodeIdentity,
        node_name: []const u8,
        status: HandshakeStatus,
        server_cid: [wire.CONN_ID_LEN]u8,
        client_cid: [wire.CONN_ID_LEN]u8,
        server_kem_ct: [KEM_CT_LEN]u8,
        server_nonce: [16]u8,
        client_hello_raw: []const u8,
    ) ![]u8 {
        var buf: std.ArrayList(u8) = .empty;
        errdefer buf.deinit(allocator);

        try buf.append(allocator, wire.PACKET_SERVER_HELLO);
        try buf.appendSlice(allocator, &wire.HANDSHAKE_MAGIC);
        try buf.append(allocator, @backingInt(status));
        try buf.appendSlice(allocator, &server_cid);
        try buf.appendSlice(allocator, &client_cid);
        try buf.appendSlice(allocator, &server_kem_ct);
        try buf.appendSlice(allocator, &id.pq_pub_bytes);
        try buf.appendSlice(allocator, &server_nonce);
        try appendLenBytes(allocator, &buf, id.did);
        try appendLenBytes(allocator, &buf, node_name);

        // Bind ServerHello hybrid signature to the full ClientHello SHA3-256 transcript.
        var sig_input: std.ArrayList(u8) = .empty;
        defer sig_input.deinit(allocator);
        var ch_hash: [32]u8 = undefined;
        Sha3.hash(client_hello_raw, &ch_hash, .{});
        try sig_input.appendSlice(allocator, "knot-sh-pq/2\n");
        try sig_input.appendSlice(allocator, &ch_hash);
        try sig_input.appendSlice(allocator, buf.items);

        const sig = try id.signHybrid(sig_input.items);
        try buf.appendSlice(allocator, &sig.ed25519);
        try buf.appendSlice(allocator, &sig.mldsa65);
        return buf.toOwnedSlice(allocator);
    }

    pub fn decodeAndVerify(allocator: std.mem.Allocator, data: []const u8, client_hello_raw: []const u8) !ServerHello {
        if (data.len < 4 + 1 + 8 + 8 + KEM_CT_LEN + PQ_PUB_LEN + 16 + 4 + HYBRID_SIG_LEN) return error.InvalidHandshake;
        if (data.len > 16 * 1024) return error.InvalidHandshake;
        if (data[0] != wire.PACKET_SERVER_HELLO) return error.InvalidHandshake;
        if (!std.mem.eql(u8, data[1..4], &wire.HANDSHAKE_MAGIC)) return error.InvalidHandshake;

        const body = data[0 .. data.len - HYBRID_SIG_LEN];
        const ed_sig: [64]u8 = data[body.len..][0..64].*;
        const pq_sig: [PQ_SIG_LEN]u8 = data[body.len + 64 ..][0..PQ_SIG_LEN].*;

        var pos: usize = 4;
        const status = std.enums.fromInt(HandshakeStatus, body[pos]) orelse return error.InvalidHandshake;
        pos += 1;

        const server_cid: [8]u8 = body[pos..][0..8].*;
        pos += 8;
        const client_cid: [8]u8 = body[pos..][0..8].*;
        pos += 8;
        const server_kem_ct: [KEM_CT_LEN]u8 = body[pos..][0..KEM_CT_LEN].*;
        pos += KEM_CT_LEN;
        const server_pq_pub: [PQ_PUB_LEN]u8 = body[pos..][0..PQ_PUB_LEN].*;
        pos += PQ_PUB_LEN;
        const server_nonce: [16]u8 = body[pos..][0..16].*;
        pos += 16;

        const did_slice = try readLenBytes(body, &pos);
        const name_slice = try readLenBytes(body, &pos);
        if (pos != body.len) return error.InvalidHandshake;
        if (did_slice.len == 0 or did_slice.len > 128) return error.InvalidHandshake;
        if (!wire.isSafePeerName(name_slice, 64)) return error.InvalidHandshake;

        var sig_input: std.ArrayList(u8) = .empty;
        defer sig_input.deinit(allocator);
        var ch_hash: [32]u8 = undefined;
        Sha3.hash(client_hello_raw, &ch_hash, .{});
        try sig_input.appendSlice(allocator, "knot-sh-pq/2\n");
        try sig_input.appendSlice(allocator, &ch_hash);
        try sig_input.appendSlice(allocator, body);

        if (!identity_mod.verifyHybridSignature(allocator, did_slice, server_pq_pub, sig_input.items, ed_sig, pq_sig)) {
            return error.InvalidSignature;
        }

        return .{
            .status = status,
            .server_cid = server_cid,
            .client_cid = client_cid,
            .server_kem_ct = server_kem_ct,
            .server_pq_pub = server_pq_pub,
            .server_nonce = server_nonce,
            .server_did = try allocator.dupe(u8, did_slice),
            .server_name = try allocator.dupe(u8, name_slice),
            .raw_bytes = try allocator.dupe(u8, data),
        };
    }
};

pub const DerivedSecrets = struct {
    client_secret: [32]u8,
    server_secret: [32]u8,
};

pub fn deriveSecrets(
    kem_shared: [KEM_SS_LEN]u8,
    client_hello_raw: []const u8,
    server_hello_raw: []const u8,
) DerivedSecrets {
    var hasher = Sha3.init(.{});
    hasher.update("knot-quic-pq/2\n");
    hasher.update(client_hello_raw);
    hasher.update(server_hello_raw);
    var transcript_hash: [32]u8 = undefined;
    hasher.final(&transcript_hash);

    var prk = HkdfSha3.extract(&transcript_hash, &kem_shared);
    defer std.crypto.secureZero(u8, &prk);
    var client_secret: [32]u8 = undefined;
    var server_secret: [32]u8 = undefined;
    HkdfSha3.expand(&client_secret, "knot/2 pq client", prk);
    HkdfSha3.expand(&server_secret, "knot/2 pq server", prk);
    return .{
        .client_secret = client_secret,
        .server_secret = server_secret,
    };
}

pub fn generateKemKeyPair() !HybridKem.KeyPair {
    var seed: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    compat.randomBytes(&seed);
    return HybridKem.KeyPair.generateDeterministic(seed);
}

pub fn encapsulateToClient(client_kem_pub: [KEM_PUB_LEN]u8) !HybridKem.EncapsulatedSecret {
    const pk = HybridKem.PublicKey.fromBytes(&client_kem_pub);
    var seed: [HybridKem.encaps_seed_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    compat.randomBytes(&seed);
    return pk.encapsDeterministic(&seed);
}

pub fn decapsulateFromServer(client_kem_sk: HybridKem.SecretKey, ct: [KEM_CT_LEN]u8) ![KEM_SS_LEN]u8 {
    return client_kem_sk.decaps(&ct);
}

pub fn cidToU64(cid: [wire.CONN_ID_LEN]u8) u64 {
    return std.mem.readInt(u64, &cid, .big);
}

pub fn randomCid() [wire.CONN_ID_LEN]u8 {
    var cid: [wire.CONN_ID_LEN]u8 = undefined;
    compat.randomBytes(&cid);
    return cid;
}

pub const PendingAcceptStream = struct {
    sid: u64,
    created_ms: i64,
};

pub const PeerSession = struct {
    allocator: std.mem.Allocator,
    local_cid: [wire.CONN_ID_LEN]u8,
    remote_cid: [wire.CONN_ID_LEN]u8,
    peer_did: []u8,
    peer_name: []u8,
    peer_pq_pub: [PQ_PUB_LEN]u8 = @splat(0),
    has_peer_pq_pub: bool = false,
    confirmed: bool = true,
    path: wire.PathKind = .direct,
    is_server: bool,
    connected_at_ms: i64,
    last_rx_ms: i64,
    last_ping_sent_ms: i64 = 0,
    last_pong_ms: i64 = 0,
    last_ctrl_rx_ms: i64 = 0,
    ctrl_rx_tokens: u8 = 16,
    last_ping_rx_ms: i64 = 0,
    ping_rx_tokens: u8 = 4,
    last_roster_rx_ms: i64 = 0,
    roster_rx_tokens: u8 = 6,
    last_bridge_ads_rx_ms: i64 = 0,
    bridge_ads_rx_tokens: u8 = 6,
    last_sig_ms: i64 = 0,
    sig_tokens: u8 = 8,
    rtt_ms: u32 = 0,
    roster_synced: bool = false,
    rx_pn_init: bool = false,
    rx_pn_max: u32 = 0,
    rx_pn_mask: u64 = 0,
    transport: libfast.quic_transport.QuicTransport,
    ctrl_rx_buf: std.ArrayList(u8) = .empty,
    pending_accept_streams: std.ArrayList(PendingAcceptStream) = .empty,
    intro_allow: std.ArrayList([]u8) = .empty,
    intro_expires_at: i64 = 0,
    intro_voucher_did: ?[]u8 = null,
    intro_mesh_id: ?[]u8 = null,
    is_intro_client: bool = false,
    pending_mig_addr: ?posix.sockaddr.storage = null,
    pending_mig_token: [8]u8 = @splat(0),
    pending_mig_sent_ms: i64 = 0,
    last_path_resp_ms: i64 = 0,
    migrated_addr_dirty: bool = false,
    wire_peer_addr: ?posix.sockaddr.storage = null,
    cloak_ctx: ?*anyopaque = null,
    on_cloak_flush: ?*const fn (?*anyopaque) void = null,
    cached_client_hello_hash: ?[32]u8 = null,
    cached_server_hello: ?[]u8 = null,
    cached_server_hello_msg_id: u32 = 0,
    pending_join_mesh_id: ?[]u8 = null,
    join_redeemed: bool = false,

    pub fn clearCachedServerHello(self: *PeerSession) void {
        if (self.cached_server_hello) |sh| {
            self.allocator.free(sh);
            self.cached_server_hello = null;
        }
        self.cached_client_hello_hash = null;
    }

    pub fn effectivePeerAddress(self: *const PeerSession) ?posix.sockaddr.storage {
        return self.wire_peer_addr orelse self.transport.peer_address;
    }

    pub fn isIntroSession(self: *const PeerSession) bool {
        return self.is_intro_client or self.intro_allow.items.len > 0 or self.intro_voucher_did != null;
    }

    pub fn introAllows(self: *const PeerSession, cap: []const u8) bool {
        const config_mod = @import("../core/lua/config.zig");
        for (self.intro_allow.items) |c| {
            if (config_mod.capMatches(c, cap)) return true;
        }
        return false;
    }

    pub const MAX_CONN_STREAMS: usize = 128;
    pub const MAX_STREAM_OOO_CHUNKS: usize = 256;
    pub const MAX_UNACKED_FRAMES: usize = 512;
    pub const MAX_TX_PACKET_NUMBER: u32 = (@as(u32, 1) << 30);

    pub fn init(
        allocator: std.mem.Allocator,
        socket: posix.socket_t,
        local_cid: [wire.CONN_ID_LEN]u8,
        remote_cid: [wire.CONN_ID_LEN]u8,
        secrets: DerivedSecrets,
        is_server: bool,
        peer_addr: posix.sockaddr.storage,
        peer_did: []const u8,
        peer_name: []const u8,
    ) !*PeerSession {
        const s = try allocator.create(PeerSession);
        errdefer allocator.destroy(s);

        const now = compat.monoMs();
        s.* = .{
            .allocator = allocator,
            .local_cid = local_cid,
            .remote_cid = remote_cid,
            .peer_did = try allocator.dupe(u8, peer_did),
            .peer_name = try allocator.dupe(u8, peer_name),
            .is_server = is_server,
            .connected_at_ms = compat.nowMs(),
            .last_rx_ms = now,
            .transport = undefined,
        };
        errdefer {
            allocator.free(s.peer_did);
            allocator.free(s.peer_name);
        }

        // Slices point into PeerSession's owned fixed arrays, stable for session lifetime.
        s.transport = try libfast.quic_transport.QuicTransport.init(
            allocator,
            socket,
            &s.local_cid,
            &s.remote_cid,
            secrets.client_secret,
            secrets.server_secret,
            is_server,
            peer_addr,
        );
        return s;
    }

    pub fn deinit(self: *PeerSession) void {
        self.pending_accept_streams.deinit(self.allocator);
        self.ctrl_rx_buf.deinit(self.allocator);
        for (self.intro_allow.items) |c| self.allocator.free(c);
        self.intro_allow.deinit(self.allocator);
        if (self.intro_voucher_did) |d| self.allocator.free(d);
        if (self.intro_mesh_id) |m| self.allocator.free(m);
        if (self.cached_server_hello) |sh| self.allocator.free(sh);
        if (self.pending_join_mesh_id) |jm| self.allocator.free(jm);
        std.crypto.secureZero(u8, std.mem.asBytes(&self.transport.crypto));
        self.transport.deinit();
        self.allocator.free(self.peer_did);
        self.allocator.free(self.peer_name);
        self.allocator.destroy(self);
    }

    pub fn writeFrameNonblock(self: *PeerSession, stream_id: u64, payload: []const u8) !void {
        if (payload.len > 16 * 1024 * 1024) return error.FrameTooLarge;
        const need = 4 + payload.len;
        if (self.transport.unacked_frames.items.len >= MAX_UNACKED_FRAMES) return error.WouldBlock;
        const stream = self.transport.connection.getStream(stream_id) orelse return error.StreamNotFound;
        const total_produced = stream.send_offset + stream.send_buffer.items.len;
        const available: usize = if (stream.send_max > total_produced)
            @intCast(stream.send_max - total_produced)
        else
            0;
        if (available < need) return error.WouldBlock;
        var len_buf: [4]u8 = undefined;
        std.mem.writeInt(u32, &len_buf, @intCast(payload.len), .big);
        try stream.send_buffer.ensureUnusedCapacity(stream.allocator, need);
        try stream.write(&len_buf);
        if (payload.len > 0) try stream.write(payload);
        try self.transport.flush();
        if (self.on_cloak_flush) |cb| cb(self.cloak_ctx);
    }

    pub fn writeStreamFrameNonblock(self: *PeerSession, stream_id: u64, msg_type: u8, payload: []const u8) !void {
        if (payload.len > 4 * 1024 * 1024) return error.FrameTooLarge;
        const need = 5 + payload.len;
        if (self.transport.unacked_frames.items.len >= MAX_UNACKED_FRAMES) return error.WouldBlock;
        const stream = self.transport.connection.getStream(stream_id) orelse return error.StreamNotFound;
        const total_produced = stream.send_offset + stream.send_buffer.items.len;
        const available: usize = if (stream.send_max > total_produced)
            @intCast(stream.send_max - total_produced)
        else
            0;
        if (available < need) return error.WouldBlock;
        var hdr: [5]u8 = undefined;
        hdr[0] = msg_type;
        std.mem.writeInt(u32, hdr[1..5], @intCast(payload.len), .big);
        try stream.send_buffer.ensureUnusedCapacity(stream.allocator, need);
        try stream.write(&hdr);
        if (payload.len > 0) try stream.write(payload);
        try self.transport.flush();
        if (self.on_cloak_flush) |cb| cb(self.cloak_ctx);
    }

    pub fn writeStreamEofAndExitNonblock(self: *PeerSession, stream_id: u64, eof_type: u8, exit_type: u8, exit_code: u8) !void {
        const need: usize = 5 + 6;
        if (self.transport.unacked_frames.items.len >= MAX_UNACKED_FRAMES) return error.WouldBlock;
        const stream = self.transport.connection.getStream(stream_id) orelse return error.StreamNotFound;
        const total_produced = stream.send_offset + stream.send_buffer.items.len;
        const available: usize = if (stream.send_max > total_produced)
            @intCast(stream.send_max - total_produced)
        else
            0;
        if (available < need) return error.WouldBlock;
        var buf: [11]u8 = .{ eof_type, 0, 0, 0, 0, exit_type, 0, 0, 0, 1, exit_code };
        try stream.send_buffer.ensureUnusedCapacity(stream.allocator, need);
        try stream.write(&buf);
        try self.transport.flush();
        if (self.on_cloak_flush) |cb| cb(self.cloak_ctx);
    }

    pub fn sendDatagram(self: *PeerSession, payload: []const u8) !void {
        try self.transport.sendDatagram(payload);
        if (self.on_cloak_flush) |cb| cb(self.cloak_ctx);
    }

    pub fn sendCtrlJson(self: *PeerSession, payload: []const u8) !void {
        try self.writeFrameNonblock(0, payload);
    }

    pub fn isNearPnExhaustion(self: *const PeerSession) bool {
        return self.transport.connection.next_packet_number >= MAX_TX_PACKET_NUMBER;
    }

    pub fn streamWritableBytes(self: *PeerSession, stream_id: u64) usize {
        if (self.transport.unacked_frames.items.len >= MAX_UNACKED_FRAMES) return 0;
        const stream = self.transport.connection.getStream(stream_id) orelse return 0;
        const total_produced = stream.send_offset + stream.send_buffer.items.len;
        if (stream.send_max <= total_produced) return 0;
        return @intCast(stream.send_max - total_produced);
    }

    pub fn streamWritable(self: *PeerSession, stream_id: u64, min_bytes: usize) bool {
        return self.streamWritableBytes(stream_id) >= min_bytes;
    }

    // Non-blocking stream send that never invokes libfast's 30s blocking poll() on a shared UDP socket.
    pub fn trySendOnStream(self: *PeerSession, stream_id: u64, data: []const u8) !usize {
        if (data.len == 0) return 0;
        if (self.transport.unacked_frames.items.len >= MAX_UNACKED_FRAMES) return error.WouldBlock;
        const stream = self.transport.connection.getStream(stream_id) orelse return error.StreamNotFound;
        const total_produced = stream.send_offset + stream.send_buffer.items.len;
        const available: usize = if (stream.send_max > total_produced)
            @intCast(stream.send_max - total_produced)
        else
            0;
        if (available == 0) return error.WouldBlock;
        const chunk = @min(data.len, available);
        try stream.write(data[0..chunk]);
        try self.transport.flush();
        if (self.on_cloak_flush) |cb| cb(self.cloak_ctx);
        return chunk;
    }

    pub fn sendOnStreamNonblock(self: *PeerSession, stream_id: u64, data: []const u8) !void {
        if (data.len == 0) return;
        const written = try self.trySendOnStream(stream_id, data);
        if (written < data.len) return error.WouldBlock;
    }

    // Verify 1-RTT packet anti-replay window and sanitize decrypted QUIC frames before feeding libfast.
    pub fn feedPacketSafe(self: *PeerSession, data: []const u8, src: posix.sockaddr.storage) !void {
        const min_size = 1 + wire.CONN_ID_LEN + 1 + 16;
        if (data.len < min_size) return error.PacketTooSmall;

        const hdr = try libfast.quic_packet.ShortHeader.decode(data, wire.CONN_ID_LEN);
        if (!std.mem.eql(u8, hdr.header.destination_conn_id, &self.local_cid)) {
            return error.ConnectionIdMismatch;
        }
        const header_len = hdr.consumed;
        if (data.len < header_len + 16) return error.PacketTooSmall;

        const pn: u32 = hdr.header.packet_number;
        if (self.rx_pn_init and pn <= self.rx_pn_max) {
            const delta = self.rx_pn_max - pn;
            if (delta >= 64) return error.ReplayedPacket;
            if ((self.rx_pn_mask & (@as(u64, 1) << @intCast(delta))) != 0) return error.ReplayedPacket;
        }

        const payload = try self.transport.crypto.decryptPacket(
            pn,
            data[0..header_len],
            data[header_len..],
            self.allocator,
        );
        defer self.allocator.free(payload);

        try self.validateDecryptedFrames(payload);

        const is_newer = !self.rx_pn_init or pn > self.rx_pn_max;
        if (!self.rx_pn_init) {
            self.rx_pn_init = true;
            self.rx_pn_max = pn;
            self.rx_pn_mask = 1;
        } else if (pn > self.rx_pn_max) {
            const shift = pn - self.rx_pn_max;
            self.rx_pn_mask = if (shift >= 64) 1 else ((self.rx_pn_mask << @intCast(shift)) | 1);
            self.rx_pn_max = pn;
        } else {
            const delta = self.rx_pn_max - pn;
            self.rx_pn_mask |= (@as(u64, 1) << @intCast(delta));
        }

        const prev_transport_addr = self.transport.peer_address;
        const prev_addr = self.effectivePeerAddress();
        // Pass prev_transport_addr to libfast so MAX_STREAM_DATA window updates stay on the validated/cloaked target.
        try self.transport.feedPacket(data, prev_transport_addr orelse src);
        if (prev_transport_addr) |pta| {
            self.transport.peer_address = pta;
        }
        if (prev_addr) |pa| {
            const migrated = self.processPathDatagramsInPayload(payload, src, pa);
            if (!migrated and is_newer and !self.isIntroSession() and self.path != .relay and data.len >= 32) {
                if (!wire.SrcKey.fromStorage(src).eql(wire.SrcKey.fromStorage(pa))) {
                    const now = compat.monoMs();
                    // Unconditional 500ms per-session cooldown prevents probe reflection and migration DoS.
                    if ((now - self.pending_mig_sent_ms) >= 500) {
                        compat.randomBytes(&self.pending_mig_token);
                        self.pending_mig_addr = src;
                        self.pending_mig_sent_ms = now;
                        var ch_dgram: [9]u8 = undefined;
                        ch_dgram[0] = @backingInt(wire.DatagramKind.path_challenge);
                        @memcpy(ch_dgram[1..9], &self.pending_mig_token);
                        if (self.wire_peer_addr != null) {
                            if (self.on_cloak_flush) |cb| cb(self.cloak_ctx);
                            self.wire_peer_addr = src;
                            self.transport.sendDatagram(&ch_dgram) catch {};
                            if (self.on_cloak_flush) |cb| cb(self.cloak_ctx);
                            self.wire_peer_addr = pa;
                        } else {
                            self.transport.peer_address = src;
                            self.transport.sendDatagram(&ch_dgram) catch {};
                            self.transport.peer_address = pa;
                        }
                    }
                }
            }
        }
    }

    fn processPathDatagramsInPayload(
        self: *PeerSession,
        payload: []const u8,
        src: posix.sockaddr.storage,
        prev_addr: posix.sockaddr.storage,
    ) bool {
        if (self.isIntroSession() or self.path == .relay) return false;
        var migrated = false;
        var offset: usize = 0;
        while (offset < payload.len) {
            const ftype = libfast.quic_frame.FrameType.decode(payload[offset..]) catch break;
            switch (ftype) {
                .ping => offset += 1,
                .connection_close => break,
                .ack => {
                    const la = decodeQuicVarInt(payload[offset + 1 ..]) catch break;
                    var idx = offset + 1 + la.bytes;
                    const delay = decodeQuicVarInt(payload[idx..]) catch break;
                    idx += delay.bytes;
                    const rc = decodeQuicVarInt(payload[idx..]) catch break;
                    offset = idx + rc.bytes;
                },
                .max_stream_data => {
                    var idx = offset + 1;
                    const sid_v = decodeQuicVarInt(payload[idx..]) catch break;
                    idx += sid_v.bytes;
                    const max_v = decodeQuicVarInt(payload[idx..]) catch break;
                    offset = idx + max_v.bytes;
                },
                .datagram => {
                    const type_byte = payload[offset];
                    var idx = offset + 1;
                    var dgram: []const u8 = &.{};
                    if ((type_byte & 0x01) != 0) {
                        const lv = decodeQuicVarInt(payload[idx..]) catch break;
                        idx += lv.bytes;
                        if (lv.value > payload.len - idx) break;
                        dgram = payload[idx .. idx + @as(usize, @intCast(lv.value))];
                        offset = idx + dgram.len;
                    } else {
                        dgram = payload[idx..];
                        offset = payload.len;
                    }
                    if (dgram.len == 9) {
                        const dk = wire.DatagramKind.fromByte(dgram[0]) orelse continue;
                        const now = compat.monoMs();
                        if (dk == .path_challenge) {
                            if ((now - self.last_path_resp_ms) >= 100) {
                                self.last_path_resp_ms = now;
                                var resp: [9]u8 = undefined;
                                resp[0] = @backingInt(wire.DatagramKind.path_response);
                                @memcpy(resp[1..9], dgram[1..9]);
                                if (self.wire_peer_addr != null) {
                                    if (self.on_cloak_flush) |cb| cb(self.cloak_ctx);
                                    const saved_wire = self.wire_peer_addr;
                                    self.wire_peer_addr = src;
                                    self.transport.sendDatagram(&resp) catch {};
                                    if (self.on_cloak_flush) |cb| cb(self.cloak_ctx);
                                    self.wire_peer_addr = if (migrated) saved_wire else prev_addr;
                                } else {
                                    const saved_addr = self.transport.peer_address;
                                    self.transport.peer_address = src;
                                    self.transport.sendDatagram(&resp) catch {};
                                    self.transport.peer_address = if (migrated) saved_addr else prev_addr;
                                }
                            }
                        } else if (dk == .path_response) {
                            if (self.pending_mig_addr) |cand| {
                                if ((now - self.pending_mig_sent_ms) <= 5000 and
                                    wire.SrcKey.fromStorage(src).eql(wire.SrcKey.fromStorage(cand)) and
                                    std.crypto.timing_safe.eql([8]u8, dgram[1..9].*, self.pending_mig_token))
                                {
                                    if (self.wire_peer_addr != null) {
                                        self.wire_peer_addr = cand;
                                    } else {
                                        self.transport.peer_address = cand;
                                    }
                                    self.pending_mig_addr = null;
                                    self.migrated_addr_dirty = true;
                                    migrated = true;
                                }
                            }
                        }
                    }
                },
                .stream => {
                    const type_byte = payload[offset];
                    var idx = offset + 1;
                    const sid_v = decodeQuicVarInt(payload[idx..]) catch break;
                    idx += sid_v.bytes;
                    if ((type_byte & 0x04) != 0) {
                        const ov = decodeQuicVarInt(payload[idx..]) catch break;
                        idx += ov.bytes;
                    }
                    if ((type_byte & 0x02) != 0) {
                        const lv = decodeQuicVarInt(payload[idx..]) catch break;
                        idx += lv.bytes;
                        if (lv.value > payload.len - idx) break;
                        offset = idx + @as(usize, @intCast(lv.value));
                    } else {
                        offset = payload.len;
                    }
                },
            }
        }
        return migrated;
    }

    pub fn validateDecryptedFrames(self: *PeerSession, payload: []const u8) !void {
        const MAX_FRAMES_PER_PACKET: usize = 64;
        const INITIAL_STREAM_RECV_MAX: u64 = 2 * 1024 * 1024;
        var frame_count: usize = 0;
        var new_sids: [MAX_FRAMES_PER_PACKET]u64 = undefined;
        var new_sids_len: usize = 0;
        var ooo_sids: [MAX_FRAMES_PER_PACKET]u64 = undefined;
        var ooo_offs: [MAX_FRAMES_PER_PACKET]u64 = undefined;
        var ooo_len: usize = 0;

        var offset: usize = 0;
        while (offset < payload.len) {
            if (frame_count >= MAX_FRAMES_PER_PACKET) return error.InvalidFrame;
            frame_count += 1;
            const ftype = libfast.quic_frame.FrameType.decode(payload[offset..]) catch return error.InvalidFrame;
            switch (ftype) {
                .ping => offset += 1,
                .connection_close => {
                    if (offset + 1 != payload.len) return error.InvalidFrame;
                    return;
                },
                .ack => {
                    if (payload[offset] != 0x02) return error.InvalidAckFrame;
                    const la = decodeQuicVarInt(payload[offset + 1 ..]) catch return error.InvalidAckFrame;
                    if (la.value > std.math.maxInt(u32)) return error.InvalidAckFrame;
                    var idx = offset + 1 + la.bytes;
                    const delay = decodeQuicVarInt(payload[idx..]) catch return error.InvalidAckFrame;
                    idx += delay.bytes;
                    const rc = decodeQuicVarInt(payload[idx..]) catch return error.InvalidAckFrame;
                    if (rc.value != 0) return error.InvalidAckFrame;
                    idx += rc.bytes;
                    offset = idx;
                },
                .max_stream_data => {
                    var idx = offset + 1;
                    const sid_v = decodeQuicVarInt(payload[idx..]) catch return error.InvalidFrame;
                    idx += sid_v.bytes;
                    const max_v = decodeQuicVarInt(payload[idx..]) catch return error.InvalidFrame;
                    idx += max_v.bytes;
                    offset = idx;
                },
                .datagram => {
                    const type_byte = payload[offset];
                    var idx = offset + 1;
                    if ((type_byte & 0x01) != 0) {
                        const lv = decodeQuicVarInt(payload[idx..]) catch return error.InvalidFrame;
                        idx += lv.bytes;
                        if (lv.value > payload.len - idx) return error.InvalidFrame;
                        idx += @intCast(lv.value);
                    } else {
                        idx = payload.len;
                    }
                    offset = idx;
                },
                .stream => {
                    const type_byte = payload[offset];
                    const has_len = (type_byte & 0x02) != 0;
                    const has_off = (type_byte & 0x04) != 0;
                    var idx = offset + 1;
                    const sid_v = decodeQuicVarInt(payload[idx..]) catch return error.InvalidFrame;
                    idx += sid_v.bytes;
                    var stream_off: u64 = 0;
                    if (has_off) {
                        const off_v = decodeQuicVarInt(payload[idx..]) catch return error.InvalidFrame;
                        stream_off = off_v.value;
                        idx += off_v.bytes;
                    }
                    var data_len: usize = payload.len - idx;
                    if (has_len) {
                        const lv = decodeQuicVarInt(payload[idx..]) catch return error.InvalidFrame;
                        idx += lv.bytes;
                        if (lv.value > payload.len - idx) return error.InvalidFrame;
                        data_len = @intCast(lv.value);
                    }
                    const end_off = std.math.add(u64, stream_off, @intCast(data_len)) catch return error.StreamWindowExceeded;
                    if (self.transport.connection.getStream(sid_v.value)) |stream| {
                        if (end_off > stream.recv_max) return error.StreamWindowExceeded;
                        if (stream_off > stream.recv_offset) {
                            if (stream.recv_chunks.contains(stream_off)) return error.DuplicateStreamChunk;
                            var pkt_ooo_for_sid: usize = 0;
                            for (0..ooo_len) |oi| {
                                if (ooo_sids[oi] == sid_v.value) {
                                    if (ooo_offs[oi] == stream_off) return error.DuplicateStreamChunk;
                                    pkt_ooo_for_sid += 1;
                                }
                            }
                            if (stream.recv_chunks.count() + pkt_ooo_for_sid >= MAX_STREAM_OOO_CHUNKS) return error.TooManyOutOfOrderChunks;
                            ooo_sids[ooo_len] = sid_v.value;
                            ooo_offs[ooo_len] = stream_off;
                            ooo_len += 1;
                        }
                    } else {
                        if (end_off > INITIAL_STREAM_RECV_MAX) return error.StreamWindowExceeded;
                        var seen_new = false;
                        for (new_sids[0..new_sids_len]) |ns| {
                            if (ns == sid_v.value) {
                                seen_new = true;
                                break;
                            }
                        }
                        if (!seen_new) {
                            if (self.transport.connection.streams.count() + new_sids_len >= MAX_CONN_STREAMS) return error.TooManyStreams;
                            new_sids[new_sids_len] = sid_v.value;
                            new_sids_len += 1;
                        }
                        if (stream_off > 0) {
                            var pkt_ooo_for_sid: usize = 0;
                            for (0..ooo_len) |oi| {
                                if (ooo_sids[oi] == sid_v.value) {
                                    if (ooo_offs[oi] == stream_off) return error.DuplicateStreamChunk;
                                    pkt_ooo_for_sid += 1;
                                }
                            }
                            if (pkt_ooo_for_sid >= MAX_STREAM_OOO_CHUNKS) return error.TooManyOutOfOrderChunks;
                            ooo_sids[ooo_len] = sid_v.value;
                            ooo_offs[ooo_len] = stream_off;
                            ooo_len += 1;
                        }
                    }
                    offset = idx + data_len;
                },
            }
        }
    }

    fn decodeQuicVarInt(buf: []const u8) !struct { value: u64, bytes: usize } {
        if (buf.len < 1) return error.BufferTooSmall;
        const size: usize = switch (buf[0] >> 6) {
            0b00 => 1,
            0b01 => 2,
            0b10 => 4,
            0b11 => 8,
            else => unreachable,
        };
        if (buf.len < size) return error.BufferTooSmall;
        return switch (size) {
            1 => .{ .value = buf[0] & 0x3F, .bytes = 1 },
            2 => .{ .value = std.mem.readInt(u16, buf[0..2], .big) & 0x3FFF, .bytes = 2 },
            4 => .{ .value = std.mem.readInt(u32, buf[0..4], .big) & 0x3FFF_FFFF, .bytes = 4 },
            8 => .{ .value = std.mem.readInt(u64, buf[0..8], .big) & 0x3FFF_FFFF_FFFF_FFFF, .bytes = 8 },
            else => unreachable,
        };
    }

    pub const MAX_CTRL_FRAME_BYTES: usize = 4 * 1024 * 1024;
    pub const MAX_INTRO_CTRL_FRAME_BYTES: usize = 64 * 1024;
    const MAX_CTRL_FRAMES_PER_TICK: usize = 8;

    pub fn drainCtrlFrames(self: *PeerSession, out: *std.ArrayList([]u8)) !void {
        const max_frame: usize = if (self.isIntroSession()) MAX_INTRO_CTRL_FRAME_BYTES else MAX_CTRL_FRAME_BYTES;
        var tmp: [4096]u8 = undefined;
        var iters: usize = 0;
        while (iters < 32) : (iters += 1) {
            const n = self.transport.receiveFromStream(0, &tmp) catch break;
            if (n == 0) break;
            if (self.ctrl_rx_buf.items.len + n > max_frame + 4) {
                self.ctrl_rx_buf.clearRetainingCapacity();
                return error.FrameTooLarge;
            }
            try self.ctrl_rx_buf.appendSlice(self.allocator, tmp[0..n]);
        }
        var popped: usize = 0;
        while (popped < MAX_CTRL_FRAMES_PER_TICK) : (popped += 1) {
            const frame = (try wire.tryPopFrameFromBuffer(self.allocator, &self.ctrl_rx_buf, max_frame)) orelse break;
            try out.append(self.allocator, frame);
        }
    }
};

fn appendLenBytes(allocator: std.mem.Allocator, out: *std.ArrayList(u8), s: []const u8) !void {
    if (s.len > std.math.maxInt(u16)) return error.FieldTooLong;
    var len_buf: [2]u8 = undefined;
    std.mem.writeInt(u16, &len_buf, @intCast(s.len), .big);
    try out.appendSlice(allocator, &len_buf);
    try out.appendSlice(allocator, s);
}

fn readLenBytes(buf: []const u8, pos: *usize) ![]const u8 {
    if (pos.* + 2 > buf.len) return error.InvalidHandshake;
    const len: usize = std.mem.readInt(u16, buf[pos.*..][0..2], .big);
    pos.* += 2;
    if (pos.* + len > buf.len) return error.InvalidHandshake;
    const slice = buf[pos.* .. pos.* + len];
    pos.* += len;
    return slice;
}

test "quic_session hybrid PQ X-Wing + ML-DSA-65 mutual auth handshake and key agreement" {
    const allocator = std.testing.allocator;
    var cli_id = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x41));
    defer cli_id.deinit();
    var srv_id = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x42));
    defer srv_id.deinit();

    const cli_kp = try generateKemKeyPair();
    const cli_cid = randomCid();
    const srv_cid = randomCid();
    var cli_nonce: [16]u8 = undefined;
    var srv_nonce: [16]u8 = undefined;
    compat.randomBytes(&cli_nonce);
    compat.randomBytes(&srv_nonce);

    const ch_raw = try ClientHello.encodeSigned(
        allocator,
        &cli_id,
        "laptop",
        .connect,
        cli_cid,
        cli_kp.public_key.toBytes(),
        cli_nonce,
        "",
        @splat(0),
    );
    defer allocator.free(ch_raw);

    var ch = try ClientHello.decodeAndVerify(allocator, ch_raw);
    defer ch.deinit(allocator);
    try std.testing.expectEqualStrings(cli_id.did, ch.client_did);
    try std.testing.expectEqualSlices(u8, &cli_id.pq_pub_bytes, &ch.client_pq_pub);

    const enc = try encapsulateToClient(ch.client_kem_pub);

    const sh_raw = try ServerHello.encodeSigned(
        allocator,
        &srv_id,
        "tron",
        .ok,
        srv_cid,
        ch.client_cid,
        enc.ciphertext,
        srv_nonce,
        ch.raw_bytes,
    );
    defer allocator.free(sh_raw);

    var sh = try ServerHello.decodeAndVerify(allocator, sh_raw, ch_raw);
    defer sh.deinit(allocator);
    try std.testing.expectEqual(HandshakeStatus.ok, sh.status);
    try std.testing.expectEqualStrings(srv_id.did, sh.server_did);
    try std.testing.expectEqualSlices(u8, &srv_id.pq_pub_bytes, &sh.server_pq_pub);

    const cli_shared = try decapsulateFromServer(cli_kp.secret_key, sh.server_kem_ct);
    try std.testing.expectEqualSlices(u8, &enc.shared_secret, &cli_shared);

    const s_cli = deriveSecrets(cli_shared, ch_raw, sh_raw);
    const s_srv = deriveSecrets(enc.shared_secret, ch_raw, sh_raw);
    try std.testing.expectEqualSlices(u8, &s_cli.client_secret, &s_srv.client_secret);
    try std.testing.expectEqualSlices(u8, &s_cli.server_secret, &s_srv.server_secret);
}

test "ClientHello rejects stale timestamps before PQ signature verify" {
    const allocator = std.testing.allocator;
    var cli_id = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x45));
    defer cli_id.deinit();

    const cli_kp = try generateKemKeyPair();
    const ch_raw = try ClientHello.encodeSigned(
        allocator,
        &cli_id,
        "laptop",
        .connect,
        randomCid(),
        cli_kp.public_key.toBytes(),
        @splat(0x11),
        "",
        @splat(0),
    );
    defer allocator.free(ch_raw);

    // Mutate the client_ts field (4B header + 1B mode + 8B cid + KEM + PQ pub + 16B nonce) to 120s in the past.
    const ts_off = 4 + 1 + wire.CONN_ID_LEN + KEM_PUB_LEN + PQ_PUB_LEN + 16;
    const stale_raw = try allocator.dupe(u8, ch_raw);
    defer allocator.free(stale_raw);
    std.mem.writeInt(i64, stale_raw[ts_off..][0..8], compat.nowSec() - 120, .big);

    try std.testing.expectError(error.StaleHandshake, ClientHello.peekMeta(stale_raw));
    try std.testing.expectError(error.StaleHandshake, ClientHello.decodeAndVerify(allocator, stale_raw));

    // i64::MIN timestamp must return StaleHandshake rather than overflowing.
    std.mem.writeInt(i64, stale_raw[ts_off..][0..8], std.math.minInt(i64), .big);
    try std.testing.expectError(error.StaleHandshake, ClientHello.peekMeta(stale_raw));
    try std.testing.expectError(error.StaleHandshake, ClientHello.decodeAndVerify(allocator, stale_raw));
}

test "PeerSession.feedPacketSafe blocks 1-RTT replay and oversized ACK largest_acknowledged" {
    const allocator = std.testing.allocator;
    const sock_rc = std.os.linux.socket(posix.AF.INET, posix.SOCK.DGRAM | posix.SOCK.CLOEXEC, 0);
    try std.testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(sock_rc));
    const fd: posix.socket_t = @intCast(sock_rc);
    defer compat.closeFd(fd);

    const src = wire.sockaddrToStorage(try wire.parseIpv4Sockaddr("127.0.0.1", 40001));
    const secrets = DerivedSecrets{
        .client_secret = @splat(0x31),
        .server_secret = @splat(0x32),
    };
    const cid: [wire.CONN_ID_LEN]u8 = @splat(0xAA);
    const rcid: [wire.CONN_ID_LEN]u8 = @splat(0xBB);

    const srv = try PeerSession.init(allocator, fd, cid, rcid, secrets, true, src, "did:key:zcli", "cli");
    defer srv.deinit();
    const cli = try PeerSession.init(allocator, fd, rcid, cid, secrets, false, src, "did:key:zsrv", "srv");
    defer cli.deinit();

    // Build an encrypted 1-RTT PING packet (PN=1) and replay it.
    var hdr_buf: [32]u8 = undefined;
    const sh = libfast.quic_packet.ShortHeader{
        .destination_conn_id = &cid,
        .packet_number = 1,
        .key_phase = false,
    };
    const hdr_len = try sh.encode(&hdr_buf);
    const ping_payload = [_]u8{0x01};
    const enc1 = try cli.transport.crypto.encryptPacket(1, hdr_buf[0..hdr_len], &ping_payload, allocator);
    defer allocator.free(enc1);
    const pkt1 = try allocator.alloc(u8, hdr_len + enc1.len);
    defer allocator.free(pkt1);
    @memcpy(pkt1[0..hdr_len], hdr_buf[0..hdr_len]);
    @memcpy(pkt1[hdr_len..], enc1);

    try srv.feedPacketSafe(pkt1, src);
    try std.testing.expectError(error.ReplayedPacket, srv.feedPacketSafe(pkt1, src));

    // Build an encrypted 1-RTT ACK frame with largest_acknowledged = 0x1_0000_0000 (> u32 max) at PN=2.
    const sh2 = libfast.quic_packet.ShortHeader{
        .destination_conn_id = &cid,
        .packet_number = 2,
        .key_phase = false,
    };
    const hdr2_len = try sh2.encode(&hdr_buf);
    // ACK type (0x02) + 8-byte QUIC varint for 0x1_0000_0000 (0xC0 00 00 01 00 00 00 00) + delay(0) + range_count(0).
    const bad_ack = [_]u8{ 0x02, 0xC0, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    const enc2 = try cli.transport.crypto.encryptPacket(2, hdr_buf[0..hdr2_len], &bad_ack, allocator);
    defer allocator.free(enc2);
    const pkt2 = try allocator.alloc(u8, hdr2_len + enc2.len);
    defer allocator.free(pkt2);
    @memcpy(pkt2[0..hdr2_len], hdr_buf[0..hdr2_len]);
    @memcpy(pkt2[hdr2_len..], enc2);

    try std.testing.expectError(error.InvalidAckFrame, srv.feedPacketSafe(pkt2, src));

    // Trailing frames smuggled after CONNECTION_CLOSE (0x1c) must be rejected.
    const smuggled_close = [_]u8{ 0x1c, 0x01 };
    try std.testing.expectError(error.InvalidFrame, srv.validateDecryptedFrames(&smuggled_close));
    const clean_close = [_]u8{0x1c};
    try srv.validateDecryptedFrames(&clean_close);

    // Non-zero ACK range count and ECN ACK (0x03) must be rejected.
    const ecn_ack = [_]u8{ 0x03, 0x01, 0x00, 0x00 };
    try std.testing.expectError(error.InvalidFrame, srv.validateDecryptedFrames(&ecn_ack));
    const nonzero_rc_ack = [_]u8{ 0x02, 0x01, 0x00, 0x01 };
    try std.testing.expectError(error.InvalidAckFrame, srv.validateDecryptedFrames(&nonzero_rc_ack));

    // Intra-packet duplicate out-of-order stream chunks must be rejected.
    // Two STREAM frames (0x0e = off+len) on sid=4, off=10, len=1 ("a").
    const dup_ooo = [_]u8{ 0x0e, 0x04, 0x0a, 0x01, 'a', 0x0e, 0x04, 0x0a, 0x01, 'b' };
    try std.testing.expectError(error.DuplicateStreamChunk, srv.validateDecryptedFrames(&dup_ooo));

    // Brand-new stream exceeding INITIAL_STREAM_RECV_MAX (2 MiB) must be rejected.
    // STREAM (0x0e) sid=8, off=0x40200001 (4-byte varint > 2MiB), len=1.
    const huge_off = [_]u8{ 0x0e, 0x08, 0x80, 0x20, 0x00, 0x01, 0x01, 'x' };
    try std.testing.expectError(error.StreamWindowExceeded, srv.validateDecryptedFrames(&huge_off));
}
