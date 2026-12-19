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
const PQ_PUB_LEN = identity_mod.PQ_PUB_LEN;
const PQ_SIG_LEN = identity_mod.PQ_SIG_LEN;
const HYBRID_SIG_LEN = 64 + PQ_SIG_LEN;
const Sha3 = identity_mod.Sha3;
const HkdfSha3 = identity_mod.HkdfSha3;

pub const HandshakeMode = enum(u8) {
    connect = 0,
    join = 1,
    share = 2,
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
    raw_bytes: []u8,

    pub fn deinit(self: *ClientHello, allocator: std.mem.Allocator) void {
        allocator.free(self.client_did);
        allocator.free(self.client_name);
        allocator.free(self.invite_id);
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
    };

    pub const MAX_CLOCK_SKEW_SEC: i64 = 60;

    pub fn peekMeta(data: []const u8) !PeekMeta {
        if (data.len < 4 + 1 + 8 + KEM_PUB_LEN + PQ_PUB_LEN + 16 + 8 + 6 + 32 + HYBRID_SIG_LEN) return error.InvalidHandshake;
        if (data.len > 16 * 1024) return error.InvalidHandshake;
        if (data[0] != wire.PACKET_CLIENT_HELLO) return error.InvalidHandshake;
        if (!std.mem.eql(u8, data[1..4], &wire.HANDSHAKE_MAGIC)) return error.InvalidHandshake;

        const body = data[0 .. data.len - HYBRID_SIG_LEN];
        var pos: usize = 4;
        const mode = std.enums.fromInt(HandshakeMode, body[pos]) orelse return error.InvalidHandshake;
        pos += 1 + 8 + KEM_PUB_LEN + PQ_PUB_LEN + 16;
        const client_ts = std.mem.readInt(i64, body[pos..][0..8], .big);
        pos += 8;

        const now_sec = compat.nowSec();
        const skew = if (now_sec >= client_ts) now_sec - client_ts else client_ts - now_sec;
        if (skew > MAX_CLOCK_SKEW_SEC) return error.StaleHandshake;

        const did_slice = try readLenBytes(body, &pos);
        const name_slice = try readLenBytes(body, &pos);
        const invite_slice = try readLenBytes(body, &pos);
        if (pos + 32 != body.len) return error.InvalidHandshake;
        if (did_slice.len == 0 or did_slice.len > 128) return error.InvalidHandshake;
        if (!wire.isSafeLabel(name_slice, 64)) return error.InvalidHandshake;
        if (invite_slice.len > 64) return error.InvalidHandshake;

        return .{
            .mode = mode,
            .client_ts = client_ts,
            .did = did_slice,
            .name = name_slice,
            .invite_id = invite_slice,
        };
    }

    pub fn decodeAndVerify(allocator: std.mem.Allocator, data: []const u8) !ClientHello {
        if (data.len < 4 + 1 + 8 + KEM_PUB_LEN + PQ_PUB_LEN + 16 + 8 + 6 + 32 + HYBRID_SIG_LEN) return error.InvalidHandshake;
        if (data.len > 16 * 1024) return error.InvalidHandshake;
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
        const skew = if (now_sec >= client_ts) now_sec - client_ts else client_ts - now_sec;
        if (skew > MAX_CLOCK_SKEW_SEC) return error.StaleHandshake;

        const did_slice = try readLenBytes(body, &pos);
        const name_slice = try readLenBytes(body, &pos);
        const invite_slice = try readLenBytes(body, &pos);
        if (pos + 32 != body.len) return error.InvalidHandshake;
        if (did_slice.len == 0 or did_slice.len > 128) return error.InvalidHandshake;
        if (!wire.isSafeLabel(name_slice, 64)) return error.InvalidHandshake;
        if (invite_slice.len > 64) return error.InvalidHandshake;
        const invite_proof: [32]u8 = body[pos..][0..32].*;

        if (!identity_mod.verifyHybridSignature(allocator, did_slice, client_pq_pub, body, ed_sig, pq_sig)) {
            return error.InvalidSignature;
        }

        const did_copy = try allocator.dupe(u8, did_slice);
        errdefer allocator.free(did_copy);
        const name_copy = try allocator.dupe(u8, name_slice);
        errdefer allocator.free(name_copy);
        const inv_copy = try allocator.dupe(u8, invite_slice);
        errdefer allocator.free(inv_copy);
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
        if (!wire.isSafeLabel(name_slice, 64)) return error.InvalidHandshake;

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

pub const PeerSession = struct {
    allocator: std.mem.Allocator,
    local_cid: [wire.CONN_ID_LEN]u8,
    remote_cid: [wire.CONN_ID_LEN]u8,
    peer_did: []u8,
    peer_name: []u8,
    path: wire.PathKind = .direct,
    is_server: bool,
    connected_at_ms: i64,
    last_rx_ms: i64,
    last_ping_sent_ms: i64 = 0,
    last_pong_ms: i64 = 0,
    rtt_ms: u32 = 0,
    roster_synced: bool = false,
    transport: libfast.quic_transport.QuicTransport,
    ctrl_rx_buf: std.ArrayList(u8) = .empty,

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
            .connected_at_ms = now,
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
        self.ctrl_rx_buf.deinit(self.allocator);
        self.transport.deinit();
        self.allocator.free(self.peer_did);
        self.allocator.free(self.peer_name);
        self.allocator.destroy(self);
    }

    pub fn sendCtrlJson(self: *PeerSession, payload: []const u8) !void {
        try wire.writeFrameQuic(&self.transport, 0, payload);
    }

    pub const MAX_CTRL_FRAME_BYTES: usize = 4 * 1024 * 1024;

    pub fn drainCtrlFrames(self: *PeerSession, out: *std.ArrayList([]u8)) !void {
        var tmp: [4096]u8 = undefined;
        var iters: usize = 0;
        while (iters < 64) : (iters += 1) {
            const n = self.transport.receiveFromStream(0, &tmp) catch break;
            if (n == 0) break;
            if (self.ctrl_rx_buf.items.len + n > MAX_CTRL_FRAME_BYTES + 4) {
                self.ctrl_rx_buf.clearRetainingCapacity();
                return error.FrameTooLarge;
            }
            try self.ctrl_rx_buf.appendSlice(self.allocator, tmp[0..n]);
        }
        while (try wire.tryPopFrameFromBuffer(self.allocator, &self.ctrl_rx_buf, MAX_CTRL_FRAME_BYTES)) |frame| {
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
}
