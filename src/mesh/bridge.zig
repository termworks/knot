const std = @import("std");
const libself = @import("libself");
const compat = @import("../core/compat.zig");
const config_mod = @import("../core/lua/config.zig");
const identity_mod = @import("identity.zig");
const mesh_store_mod = @import("mesh_store.zig");
const wire = @import("wire.zig");
const qs = @import("quic_session.zig");
const peer_mgr = @import("peer_mgr.zig");

pub const MAX_BRIDGE_STREAMS: usize = 64;
pub const MAX_BRIDGE_STREAMS_PER_PEER: usize = 8;
pub const MAX_CTRL_FRAME: usize = 64 * 1024;
pub const MAX_TICK_BYTES: usize = 64 * 1024;
pub const HANDSHAKE_TIMEOUT_MS: i64 = 10_000;
pub const HALF_CLOSE_TIMEOUT_MS: i64 = 10_000;
pub const IDLE_TIMEOUT_MS: i64 = 300_000;
pub const INTRO_TTL_SEC: i64 = 60;
pub const MAX_INTRO_ALLOW: usize = 32;

pub const IntroToken = struct {
    version: u8 = 2,
    id: [16]u8 = @splat(0),
    mesh_id: []u8,
    voucher_did: []u8,
    voucher_pq_pub: [identity_mod.PQ_PUB_LEN]u8,
    src_did: []u8,
    src_pq_pub: [identity_mod.PQ_PUB_LEN]u8,
    dst_did: []u8,
    dst_pq_pin: [identity_mod.PQ_PIN_LEN]u8 = @splat(0),
    allow: std.ArrayList([]u8) = .empty,
    expires_at: i64,
    ed_sig: [64]u8,
    pq_sig: [identity_mod.PQ_SIG_LEN]u8,

    pub fn deinit(self: *IntroToken, allocator: std.mem.Allocator) void {
        allocator.free(self.mesh_id);
        allocator.free(self.voucher_did);
        allocator.free(self.src_did);
        allocator.free(self.dst_did);
        for (self.allow.items) |c| allocator.free(c);
        self.allow.deinit(allocator);
    }

    pub fn idHex(self: *const IntroToken) [32]u8 {
        const hex_chars = "0123456789abcdef";
        var out: [32]u8 = undefined;
        for (self.id, 0..) |b, i| {
            out[i * 2] = hex_chars[b >> 4];
            out[i * 2 + 1] = hex_chars[b & 0x0f];
        }
        return out;
    }

    pub fn clone(self: *const IntroToken, allocator: std.mem.Allocator) !IntroToken {
        var out = IntroToken{
            .version = self.version,
            .id = self.id,
            .mesh_id = try allocator.dupe(u8, self.mesh_id),
            .voucher_did = try allocator.dupe(u8, self.voucher_did),
            .voucher_pq_pub = self.voucher_pq_pub,
            .src_did = try allocator.dupe(u8, self.src_did),
            .src_pq_pub = self.src_pq_pub,
            .dst_did = try allocator.dupe(u8, self.dst_did),
            .dst_pq_pin = self.dst_pq_pin,
            .expires_at = self.expires_at,
            .ed_sig = self.ed_sig,
            .pq_sig = self.pq_sig,
        };
        errdefer out.deinit(allocator);
        for (self.allow.items) |c| try out.allow.append(allocator, try allocator.dupe(u8, c));
        return out;
    }

    pub fn isExpired(self: *const IntroToken, now_sec: i64) bool {
        return now_sec >= self.expires_at;
    }

    pub fn allowsCap(self: *const IntroToken, capability: []const u8) bool {
        for (self.allow.items) |c| {
            if (config_mod.capMatches(c, capability)) return true;
        }
        return false;
    }

    fn signingBytes(self: *const IntroToken, allocator: std.mem.Allocator) ![]u8 {
        var vp_buf: [std.base64.standard.Encoder.calcSize(identity_mod.PQ_PUB_LEN)]u8 = undefined;
        const vp_b64 = std.base64.standard.Encoder.encode(&vp_buf, &self.voucher_pq_pub);
        var sp_buf: [std.base64.standard.Encoder.calcSize(identity_mod.PQ_PUB_LEN)]u8 = undefined;
        const sp_b64 = std.base64.standard.Encoder.encode(&sp_buf, &self.src_pq_pub);
        var dp_buf: [std.base64.url_safe_no_pad.Encoder.calcSize(identity_mod.PQ_PIN_LEN)]u8 = undefined;
        const dp_b64 = std.base64.url_safe_no_pad.Encoder.encode(&dp_buf, &self.dst_pq_pin);
        const id_hex = self.idHex();

        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        var nbuf: [32]u8 = undefined;
        try out.appendSlice(allocator, "knot-intro/2\n");
        try out.appendSlice(allocator, &id_hex);
        try out.append(allocator, '\n');
        try out.appendSlice(allocator, self.mesh_id);
        try out.append(allocator, '\n');
        try out.appendSlice(allocator, self.voucher_did);
        try out.append(allocator, '\n');
        try out.appendSlice(allocator, vp_b64);
        try out.append(allocator, '\n');
        try out.appendSlice(allocator, self.src_did);
        try out.append(allocator, '\n');
        try out.appendSlice(allocator, sp_b64);
        try out.append(allocator, '\n');
        try out.appendSlice(allocator, self.dst_did);
        try out.append(allocator, '\n');
        try out.appendSlice(allocator, dp_b64);
        try out.append(allocator, '\n');
        try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}\n{d}", .{ self.expires_at, self.allow.items.len }));
        for (self.allow.items) |c| {
            try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "\n{d}:", .{c.len}));
            try out.appendSlice(allocator, c);
        }
        return out.toOwnedSlice(allocator);
    }

    pub fn sign(
        allocator: std.mem.Allocator,
        voucher: *const identity_mod.NodeIdentity,
        mesh_id: []const u8,
        src_did: []const u8,
        src_pq_pub: [identity_mod.PQ_PUB_LEN]u8,
        dst_did: []const u8,
        dst_pq_pin: [identity_mod.PQ_PIN_LEN]u8,
        allow: []const []const u8,
        ttl_sec: i64,
    ) !IntroToken {
        if (!wire.isStrictHex(mesh_id, 16, 16)) return error.InvalidMeshId;
        var rand_id: [16]u8 = undefined;
        compat.randomBytes(&rand_id);
        var tok = IntroToken{
            .version = 2,
            .id = rand_id,
            .mesh_id = try allocator.dupe(u8, mesh_id),
            .voucher_did = try allocator.dupe(u8, voucher.did),
            .voucher_pq_pub = voucher.pq_pub_bytes,
            .src_did = try allocator.dupe(u8, src_did),
            .src_pq_pub = src_pq_pub,
            .dst_did = try allocator.dupe(u8, dst_did),
            .dst_pq_pin = dst_pq_pin,
            .expires_at = compat.nowSec() + @min(@max(ttl_sec, 5), 300),
            .ed_sig = undefined,
            .pq_sig = undefined,
        };
        errdefer tok.deinit(allocator);
        for (allow) |c| {
            if (tok.allow.items.len >= MAX_INTRO_ALLOW) break;
            if (config_mod.isValidCapability(c)) {
                try tok.allow.append(allocator, try allocator.dupe(u8, c));
            }
        }
        if (tok.allow.items.len == 0) return error.InvalidIntroToken;
        const msg = try tok.signingBytes(allocator);
        defer allocator.free(msg);
        tok.ed_sig = try voucher.sign(msg);
        tok.pq_sig = try voucher.signPq(msg);
        return tok;
    }

    pub fn verify(self: *const IntroToken, allocator: std.mem.Allocator) bool {
        if (self.version != 2) return false;
        if (!wire.isStrictHex(self.mesh_id, 16, 16)) return false;
        const now = compat.nowSec();
        if (self.isExpired(now) or self.expires_at > now + 300) return false;
        if (self.allow.items.len == 0 or self.allow.items.len > MAX_INTRO_ALLOW) return false;
        for (self.allow.items) |c| {
            if (!config_mod.isValidCapability(c)) return false;
        }
        const msg = self.signingBytes(allocator) catch return false;
        defer allocator.free(msg);
        if (!identity_mod.verifyDidSignature(allocator, self.voucher_did, msg, self.ed_sig)) return false;
        return identity_mod.verifyPqSignature(self.voucher_pq_pub, msg, self.pq_sig);
    }

    pub fn toJson(self: *const IntroToken, allocator: std.mem.Allocator) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        var nbuf: [32]u8 = undefined;
        var vp_buf: [std.base64.standard.Encoder.calcSize(identity_mod.PQ_PUB_LEN)]u8 = undefined;
        var sp_buf: [std.base64.standard.Encoder.calcSize(identity_mod.PQ_PUB_LEN)]u8 = undefined;
        var dp_buf: [std.base64.url_safe_no_pad.Encoder.calcSize(identity_mod.PQ_PIN_LEN)]u8 = undefined;
        var ed_buf: [std.base64.standard.Encoder.calcSize(64)]u8 = undefined;
        var pq_buf: [std.base64.standard.Encoder.calcSize(identity_mod.PQ_SIG_LEN)]u8 = undefined;
        const id_hex = self.idHex();

        try out.appendSlice(allocator, "{\"v\":2,\"id\":");
        try wire.jsonEscapeAppend(allocator, &out, &id_hex);
        try out.appendSlice(allocator, ",\"mesh_id\":");
        try wire.jsonEscapeAppend(allocator, &out, self.mesh_id);
        try out.appendSlice(allocator, ",\"voucher_did\":");
        try wire.jsonEscapeAppend(allocator, &out, self.voucher_did);
        try out.appendSlice(allocator, ",\"voucher_pq_pub\":");
        try wire.jsonEscapeAppend(allocator, &out, std.base64.standard.Encoder.encode(&vp_buf, &self.voucher_pq_pub));
        try out.appendSlice(allocator, ",\"src_did\":");
        try wire.jsonEscapeAppend(allocator, &out, self.src_did);
        try out.appendSlice(allocator, ",\"src_pq_pub\":");
        try wire.jsonEscapeAppend(allocator, &out, std.base64.standard.Encoder.encode(&sp_buf, &self.src_pq_pub));
        try out.appendSlice(allocator, ",\"dst_did\":");
        try wire.jsonEscapeAppend(allocator, &out, self.dst_did);
        try out.appendSlice(allocator, ",\"dst_pq_pin\":");
        try wire.jsonEscapeAppend(allocator, &out, std.base64.url_safe_no_pad.Encoder.encode(&dp_buf, &self.dst_pq_pin));
        try out.appendSlice(allocator, ",\"allow\":[");
        for (self.allow.items, 0..) |c, ci| {
            if (ci > 0) try out.append(allocator, ',');
            try wire.jsonEscapeAppend(allocator, &out, c);
        }
        try out.appendSlice(allocator, "],\"expires_at\":");
        try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{self.expires_at}));
        try out.appendSlice(allocator, ",\"ed_sig\":");
        try wire.jsonEscapeAppend(allocator, &out, std.base64.standard.Encoder.encode(&ed_buf, &self.ed_sig));
        try out.appendSlice(allocator, ",\"pq_sig\":");
        try wire.jsonEscapeAppend(allocator, &out, std.base64.standard.Encoder.encode(&pq_buf, &self.pq_sig));
        try out.append(allocator, '}');
        return out.toOwnedSlice(allocator);
    }

    pub fn fromJson(allocator: std.mem.Allocator, raw: []const u8) !IntroToken {
        const parsed = try std.json.parseFromSlice(std.json.Value, allocator, raw, .{});
        defer parsed.deinit();
        return fromJsonValue(allocator, parsed.value);
    }

    pub fn fromJsonValue(allocator: std.mem.Allocator, val: std.json.Value) !IntroToken {
        if (val != .object) return error.InvalidIntroToken;
        const o = val.object;
        const vv = o.get("v") orelse return error.InvalidIntroToken;
        if (vv != .integer or vv.integer != 2) return error.InvalidIntroToken;
        const id_s = getStr(o, "id") orelse return error.InvalidIntroToken;
        if (!wire.isStrictHex(id_s, 32, 32)) return error.InvalidIntroToken;
        var id_bytes: [16]u8 = undefined;
        _ = std.fmt.hexToBytes(&id_bytes, id_s) catch return error.InvalidIntroToken;
        const mid_s = getStr(o, "mesh_id") orelse return error.InvalidIntroToken;
        if (!wire.isStrictHex(mid_s, 16, 16)) return error.InvalidIntroToken;
        const vdid = getStr(o, "voucher_did") orelse return error.InvalidIntroToken;
        const vpq_s = getStr(o, "voucher_pq_pub") orelse return error.InvalidIntroToken;
        const sdid = getStr(o, "src_did") orelse return error.InvalidIntroToken;
        const spq_s = getStr(o, "src_pq_pub") orelse return error.InvalidIntroToken;
        const ddid = getStr(o, "dst_did") orelse return error.InvalidIntroToken;
        const dpin_s = getStr(o, "dst_pq_pin") orelse return error.InvalidIntroToken;
        const ed_s = getStr(o, "ed_sig") orelse return error.InvalidIntroToken;
        const pq_s = getStr(o, "pq_sig") orelse return error.InvalidIntroToken;
        const exp_v = o.get("expires_at") orelse return error.InvalidIntroToken;
        if (exp_v != .integer) return error.InvalidIntroToken;

        var dpin: [identity_mod.PQ_PIN_LEN]u8 = undefined;
        if ((std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(dpin_s) catch return error.InvalidIntroToken) != dpin.len) return error.InvalidIntroToken;
        std.base64.url_safe_no_pad.Decoder.decode(&dpin, dpin_s) catch return error.InvalidIntroToken;

        var vpq: [identity_mod.PQ_PUB_LEN]u8 = undefined;
        if ((std.base64.standard.Decoder.calcSizeForSlice(vpq_s) catch return error.InvalidIntroToken) != vpq.len) return error.InvalidIntroToken;
        std.base64.standard.Decoder.decode(&vpq, vpq_s) catch return error.InvalidIntroToken;

        var spq: [identity_mod.PQ_PUB_LEN]u8 = undefined;
        if ((std.base64.standard.Decoder.calcSizeForSlice(spq_s) catch return error.InvalidIntroToken) != spq.len) return error.InvalidIntroToken;
        std.base64.standard.Decoder.decode(&spq, spq_s) catch return error.InvalidIntroToken;

        var ed: [64]u8 = undefined;
        if ((std.base64.standard.Decoder.calcSizeForSlice(ed_s) catch return error.InvalidIntroToken) != ed.len) return error.InvalidIntroToken;
        std.base64.standard.Decoder.decode(&ed, ed_s) catch return error.InvalidIntroToken;

        var pq: [identity_mod.PQ_SIG_LEN]u8 = undefined;
        if ((std.base64.standard.Decoder.calcSizeForSlice(pq_s) catch return error.InvalidIntroToken) != pq.len) return error.InvalidIntroToken;
        std.base64.standard.Decoder.decode(&pq, pq_s) catch return error.InvalidIntroToken;

        var tok = IntroToken{
            .version = 2,
            .id = id_bytes,
            .mesh_id = try allocator.dupe(u8, mid_s),
            .voucher_did = try allocator.dupe(u8, vdid),
            .voucher_pq_pub = vpq,
            .src_did = try allocator.dupe(u8, sdid),
            .src_pq_pub = spq,
            .dst_did = try allocator.dupe(u8, ddid),
            .dst_pq_pin = dpin,
            .expires_at = exp_v.integer,
            .ed_sig = ed,
            .pq_sig = pq,
        };
        errdefer tok.deinit(allocator);
        const av = o.get("allow") orelse return error.InvalidIntroToken;
        if (av != .array or av.array.items.len == 0 or av.array.items.len > MAX_INTRO_ALLOW) return error.InvalidIntroToken;
        for (av.array.items) |it| {
            if (it != .string or !config_mod.isValidCapability(it.string)) return error.InvalidIntroToken;
            try tok.allow.append(allocator, try allocator.dupe(u8, it.string));
        }
        return tok;
    }
};

pub const HopRequest = struct {
    op: []const u8 = "hop",
    mesh_id: []const u8,
    target: []const u8,
    kind: u8,
    cap: []const u8,
    ttl: u8 = mesh_store_mod.MAX_BRIDGE_HOPS,
    visited: []const []const u8 = &.{},
};

pub fn encodeHopRequestJson(allocator: std.mem.Allocator, req: HopRequest) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var nbuf: [32]u8 = undefined;
    try out.appendSlice(allocator, "{\"op\":");
    try wire.jsonEscapeAppend(allocator, &out, req.op);
    try out.appendSlice(allocator, ",\"mesh_id\":");
    try wire.jsonEscapeAppend(allocator, &out, req.mesh_id);
    try out.appendSlice(allocator, ",\"target\":");
    try wire.jsonEscapeAppend(allocator, &out, req.target);
    try out.appendSlice(allocator, ",\"kind\":");
    try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{req.kind}));
    try out.appendSlice(allocator, ",\"cap\":");
    try wire.jsonEscapeAppend(allocator, &out, req.cap);
    try out.appendSlice(allocator, ",\"ttl\":");
    try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{req.ttl}));
    try out.appendSlice(allocator, ",\"visited\":[");
    for (req.visited, 0..) |v, vi| {
        if (vi > 0) try out.append(allocator, ',');
        try wire.jsonEscapeAppend(allocator, &out, v);
    }
    try out.appendSlice(allocator, "]}");
    return out.toOwnedSlice(allocator);
}

pub fn validateKindMatchesCap(kind: wire.StreamKind, cap: []const u8) bool {
    if (!config_mod.isValidCapability(cap)) return false;
    return switch (kind) {
        .shell => std.mem.eql(u8, cap, "shell") or std.mem.eql(u8, cap, "exec") or std.mem.eql(u8, cap, "cp"),
        .pipe => std.mem.startsWith(u8, cap, "pipe:") and cap.len > "pipe:".len,
        .proxy => std.mem.eql(u8, cap, "proxy") or (std.mem.startsWith(u8, cap, "expose:") and cap.len > "expose:".len),
        else => false,
    };
}

pub const PinResult = enum {
    need_more,
    ok,
    deny,
};

/// Verify that the first inner request frame matches the declared bridged capability.
pub fn checkFirstFramePin(allocator: std.mem.Allocator, kind: wire.StreamKind, cap: []const u8, buf: []const u8) PinResult {
    switch (kind) {
        .shell => {
            if (buf.len < 5) return .need_more;
            const msg_byte = buf[0];
            const req_cap: []const u8 = switch (msg_byte) {
                0x01 => "exec",
                0x02 => "shell",
                0x03, 0x04, 0x19, 0x1B, 0x1C => "cp",
                else => return .deny,
            };
            if (!config_mod.capMatches(cap, req_cap)) return .deny;
            if (msg_byte == 0x02) {
                // Decode complete req_pty frame and deny resume/resumable flags so hop guests cannot hijack bastion PTYs.
                const plen: usize = std.mem.readInt(u32, buf[1..5], .big);
                if (plen > MAX_CTRL_FRAME) return .deny;
                if (buf.len < 5 + plen) return .need_more;
                const link_mod = @import("../fleet/link.zig");
                var dec = link_mod.decodePtyReqExt(allocator, buf[5 .. 5 + plen]) catch return .deny;
                defer dec.ext.deinit(allocator);
                if (dec.ext.resume_latest or dec.ext.resume_id.len > 0 or dec.ext.resumable) return .deny;
            }
            return .ok;
        },
        .pipe => {
            if (buf.len < 4) return .need_more;
            const flen = std.mem.readInt(u32, buf[0..4], .big);
            if (flen == 0 or flen > MAX_CTRL_FRAME) return .deny;
            if (buf.len < 4 + flen) return .need_more;
            const parsed = std.json.parseFromSlice(std.json.Value, allocator, buf[4 .. 4 + flen], .{}) catch return .deny;
            defer parsed.deinit();
            if (parsed.value != .object) return .deny;
            const tool_name = getStr(parsed.value.object, "tool") orelse return .deny;
            var req_buf: [160]u8 = undefined;
            const req_cap = std.fmt.bufPrint(&req_buf, "pipe:{s}", .{tool_name}) catch return .deny;
            return if (config_mod.capMatches(cap, req_cap)) .ok else .deny;
        },
        .proxy => {
            if (buf.len < 4) return .need_more;
            const flen = std.mem.readInt(u32, buf[0..4], .big);
            if (flen == 0 or flen > MAX_CTRL_FRAME) return .deny;
            if (buf.len < 4 + flen) return .need_more;
            const parsed = std.json.parseFromSlice(std.json.Value, allocator, buf[4 .. 4 + flen], .{}) catch return .deny;
            defer parsed.deinit();
            if (parsed.value != .object) return .deny;
            const pk = getStr(parsed.value.object, "kind") orelse "tcp";
            if (std.mem.eql(u8, pk, "reverse_listen") or std.mem.eql(u8, pk, "reverse_claim")) return .deny;
            if (std.mem.eql(u8, cap, "proxy")) {
                if (std.mem.eql(u8, pk, "tcp") or std.mem.eql(u8, pk, "unix") or std.mem.eql(u8, pk, "expose")) return .ok;
                return .deny;
            }
            if (std.mem.eql(u8, pk, "expose")) {
                const svc = getStr(parsed.value.object, "service") orelse return .deny;
                var req_buf: [160]u8 = undefined;
                const req_cap = std.fmt.bufPrint(&req_buf, "expose:{s}", .{svc}) catch return .deny;
                return if (config_mod.capMatches(cap, req_cap)) .ok else .deny;
            }
            return .deny;
        },
        else => return .deny,
    }
}

const BridgeState = enum {
    awaiting_req,
    awaiting_downstream_ack,
    pinning_first_frame,
    splicing,
    done,
};

pub const ActiveBridgeStream = struct {
    allocator: std.mem.Allocator,
    up_sess: *qs.PeerSession,
    up_sid: u64,
    down_sess: ?*qs.PeerSession = null,
    down_sid: u64 = 0,
    state: BridgeState = .awaiting_req,
    inner_kind: wire.StreamKind = .shell,
    is_e2e_blind: bool = false,
    intro_expires_at: i64 = 0,
    upstream_mesh_id: []u8,
    target_alias: []u8,
    cap: []u8,
    up_rx: std.ArrayList(u8) = .empty,
    down_rx: std.ArrayList(u8) = .empty,
    up_eof: bool = false,
    down_eof: bool = false,
    up_fin_sent: bool = false,
    down_fin_sent: bool = false,
    half_closed_ms: i64 = 0,
    created_ms: i64,
    last_active_ms: i64,

    pub fn init(allocator: std.mem.Allocator, up_sess: *qs.PeerSession, up_sid: u64) !*ActiveBridgeStream {
        const s = try allocator.create(ActiveBridgeStream);
        const now = compat.monoMs();
        s.* = .{
            .allocator = allocator,
            .up_sess = up_sess,
            .up_sid = up_sid,
            .upstream_mesh_id = try allocator.dupe(u8, ""),
            .target_alias = try allocator.dupe(u8, ""),
            .cap = try allocator.dupe(u8, ""),
            .created_ms = now,
            .last_active_ms = now,
        };
        return s;
    }

    pub fn deinit(self: *ActiveBridgeStream) void {
        self.allocator.free(self.upstream_mesh_id);
        self.allocator.free(self.target_alias);
        self.allocator.free(self.cap);
        self.up_rx.deinit(self.allocator);
        self.down_rx.deinit(self.allocator);
        self.allocator.destroy(self);
    }

    fn closeBoth(self: *ActiveBridgeStream) void {
        self.up_sess.transport.closeStream(self.up_sid) catch {};
        if (self.down_sess) |ds| {
            ds.transport.closeStream(self.down_sid) catch {};
        }
        self.state = .done;
    }
};

pub const BridgeDispatcher = struct {
    allocator: std.mem.Allocator,
    streams: std.ArrayList(*ActiveBridgeStream) = .empty,

    pub fn init(allocator: std.mem.Allocator) BridgeDispatcher {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *BridgeDispatcher) void {
        for (self.streams.items) |s| s.deinit();
        self.streams.deinit(self.allocator);
    }

    pub fn acceptStream(self: *BridgeDispatcher, mgr: *peer_mgr.PeerManager, session: *qs.PeerSession, stream_id: u64) void {
        if (mgr.config.node_role == .relay or mgr.mesh_store == null) {
            session.transport.closeStream(stream_id) catch {};
            return;
        }
        if (self.streams.items.len >= MAX_BRIDGE_STREAMS) {
            session.transport.closeStream(stream_id) catch {};
            return;
        }
        var per_peer: usize = 0;
        for (self.streams.items) |existing| {
            if (existing.up_sess == session) per_peer += 1;
        }
        if (per_peer >= MAX_BRIDGE_STREAMS_PER_PEER) {
            session.transport.closeStream(stream_id) catch {};
            return;
        }
        const s = ActiveBridgeStream.init(self.allocator, session, stream_id) catch {
            session.transport.closeStream(stream_id) catch {};
            return;
        };
        self.streams.append(self.allocator, s) catch s.deinit();
    }

    pub fn dropSession(self: *BridgeDispatcher, dead: *qs.PeerSession) void {
        var i: usize = 0;
        while (i < self.streams.items.len) {
            const s = self.streams.items[i];
            if (s.up_sess == dead or s.down_sess == dead) {
                if (s.up_sess != dead) s.up_sess.transport.closeStream(s.up_sid) catch {};
                if (s.down_sess) |ds| {
                    if (ds != dead) ds.transport.closeStream(s.down_sid) catch {};
                }
                s.deinit();
                _ = self.streams.orderedRemove(i);
            } else {
                i += 1;
            }
        }
    }

    pub fn tick(self: *BridgeDispatcher, mgr: *peer_mgr.PeerManager) void {
        const now = compat.monoMs();
        var tmp: [16384]u8 = undefined;
        var i: usize = 0;
        while (i < self.streams.items.len) {
            const s = self.streams.items[i];
            if (s.state == .done) {
                s.deinit();
                _ = self.streams.orderedRemove(i);
                continue;
            }

            if ((s.state == .awaiting_req or s.state == .awaiting_downstream_ack or s.state == .pinning_first_frame) and
                (now - s.created_ms) > HANDSHAKE_TIMEOUT_MS)
            {
                s.closeBoth();
                s.deinit();
                _ = self.streams.orderedRemove(i);
                continue;
            }

            if (s.state == .splicing and s.is_e2e_blind and s.intro_expires_at > 0 and compat.nowSec() >= s.intro_expires_at) {
                s.closeBoth();
                s.deinit();
                _ = self.streams.orderedRemove(i);
                continue;
            }
            if (s.state == .splicing and (s.is_e2e_blind or s.inner_kind != .shell) and (now - s.last_active_ms) > IDLE_TIMEOUT_MS) {
                s.closeBoth();
                s.deinit();
                _ = self.streams.orderedRemove(i);
                continue;
            }
            if (s.half_closed_ms > 0 and (now - s.last_active_ms) > HALF_CLOSE_TIMEOUT_MS) {
                s.closeBoth();
                s.deinit();
                _ = self.streams.orderedRemove(i);
                continue;
            }

            // Instant revocation, mode-consistency & bridge-deletion kill switch.
            if (s.state != .awaiting_req) {
                const ms = mgr.mesh_store orelse {
                    s.closeBoth();
                    s.deinit();
                    _ = self.streams.orderedRemove(i);
                    continue;
                };
                const m_live = ms.matchBridgeForHop(s.upstream_mesh_id, s.up_sess.peer_did, s.target_alias, s.cap);
                const down_ok = blk: {
                    const ml = m_live orelse break :blk false;
                    if ((ml.rule.mode == .e2e) != s.is_e2e_blind) break :blk false;
                    const ds = s.down_sess orelse break :blk false;
                    const target_match = if (ml.direct_peer) |tp|
                        std.mem.eql(u8, tp.did, ds.peer_did)
                    else if (ml.next_ad) |ad|
                        std.mem.eql(u8, ad.via_did, ds.peer_did)
                    else
                        false;
                    if (!target_match) break :blk false;
                    if (!mgr.isTrustedDid(ds.peer_did)) break :blk false;
                    const dp = ml.target_mesh.roster.findPeerByDid(ds.peer_did) orelse break :blk false;
                    if (!dp.isActive(compat.nowSec())) break :blk false;
                    if (ds.has_peer_pq_pub and !dp.matchesPqPub(ds.peer_pq_pub)) break :blk false;
                    break :blk true;
                };
                const still_valid = mgr.isTrustedDid(s.up_sess.peer_did) and down_ok;
                if (!still_valid) {
                    s.closeBoth();
                    s.deinit();
                    _ = self.streams.orderedRemove(i);
                    continue;
                }
            }

            switch (s.state) {
                .awaiting_req => self.tickAwaitingReq(mgr, s, &tmp, now),
                .awaiting_downstream_ack => self.tickAwaitingDownstreamAck(s, &tmp, now),
                .pinning_first_frame => self.tickPinningFirstFrame(s, &tmp, now),
                .splicing => self.tickSplicing(s, &tmp, now),
                .done => {},
            }

            if (s.state == .done) {
                s.deinit();
                _ = self.streams.orderedRemove(i);
            } else {
                i += 1;
            }
        }
    }

    fn tickAwaitingReq(self: *BridgeDispatcher, mgr: *peer_mgr.PeerManager, s: *ActiveBridgeStream, tmp: []u8, now: i64) void {
        var eof = false;
        var drained: usize = 0;
        while (drained < MAX_TICK_BYTES) {
            const n = s.up_sess.transport.receiveFromStream(s.up_sid, tmp) catch |err| {
                if (err == error.StreamClosed or err == error.StreamNotFound) eof = true;
                break;
            };
            if (n == 0) break;
            drained += n;
            s.last_active_ms = now;
            if (s.up_rx.items.len + n > MAX_CTRL_FRAME + 4) {
                s.closeBoth();
                return;
            }
            s.up_rx.appendSlice(self.allocator, tmp[0..n]) catch {
                s.closeBoth();
                return;
            };
        }
        const maybe_frame = wire.tryPopFrameFromBuffer(self.allocator, &s.up_rx, MAX_CTRL_FRAME) catch {
            s.closeBoth();
            return;
        };
        if (maybe_frame) |frame| {
            defer self.allocator.free(frame);
            self.handleHopRequest(mgr, s, frame) catch |err| {
                const emsg = std.fmt.allocPrint(self.allocator, "{{\"ok\":false,\"error\":\"{s}\"}}", .{@errorName(err)}) catch "{\"ok\":false}";
                defer if (emsg.len > 12) self.allocator.free(emsg);
                s.up_sess.writeFrameNonblock(s.up_sid, emsg) catch {};
                s.closeBoth();
            };
            return;
        }
        if (eof) s.closeBoth();
    }

    fn handleHopRequest(self: *BridgeDispatcher, mgr: *peer_mgr.PeerManager, s: *ActiveBridgeStream, raw: []const u8) !void {
        const ms = mgr.mesh_store orelse return error.MultiMeshUnavailable;
        const parsed = try std.json.parseFromSlice(std.json.Value, self.allocator, raw, .{});
        defer parsed.deinit();
        if (parsed.value != .object) return error.InvalidHopRequest;
        const o = parsed.value.object;

        const op = getStr(o, "op") orelse return error.MissingOp;
        const mesh_id = getStr(o, "mesh_id") orelse return error.MissingMeshId;
        const target = getStr(o, "target") orelse return error.MissingTarget;
        const cap = getStr(o, "cap") orelse return error.MissingCap;
        const ttl_i: i64 = if (o.get("ttl")) |tv| (if (tv == .integer) tv.integer else return error.InvalidTtl) else 1;
        if (ttl_i < 1 or ttl_i > mesh_store_mod.MAX_BRIDGE_HOPS) return error.HopLimitExceeded;
        const ttl: u8 = @intCast(ttl_i);

        // Hard loop immunity: reject if our own DID is already in `visited`.
        var next_visited: std.ArrayList([]const u8) = .empty;
        defer next_visited.deinit(self.allocator);
        if (o.get("visited")) |vv| if (vv == .array) {
            if (vv.array.items.len > mesh_store_mod.MAX_BRIDGE_HOPS) return error.HopLimitExceeded;
            for (vv.array.items) |it| {
                if (it != .string) return error.InvalidHopRequest;
                if (std.mem.eql(u8, it.string, mgr.identity.did)) return error.BridgeLoopDetected;
                try next_visited.append(self.allocator, it.string);
            }
        };
        try next_visited.append(self.allocator, mgr.identity.did);

        const match = ms.matchBridgeForHop(mesh_id, s.up_sess.peer_did, target, cap) orelse return error.AccessDenied;
        const up_mesh = ms.findMesh(mesh_id) orelse return error.MeshNotFound;
        const up_src_peer = up_mesh.roster.findPeerByDid(s.up_sess.peer_did) orelse return error.AccessDenied;
        if (s.up_sess.has_peer_pq_pub and !up_src_peer.matchesPqPub(s.up_sess.peer_pq_pub)) return error.AccessDenied;

        self.allocator.free(s.upstream_mesh_id);
        s.upstream_mesh_id = try self.allocator.dupe(u8, mesh_id);
        self.allocator.free(s.target_alias);
        s.target_alias = try self.allocator.dupe(u8, target);
        self.allocator.free(s.cap);
        s.cap = try self.allocator.dupe(u8, cap);

        if (std.mem.eql(u8, op, "e2e_intro")) {
            if (match.rule.mode != .e2e) return error.BridgeModeMismatch;
            const dst_peer = match.direct_peer orelse return error.TargetNotDirect;
            const down_sess = mgr.findSessionByDid(dst_peer.did) orelse return error.TargetOffline;
            if (down_sess.transport.isRemoteClosed()) return error.TargetOffline;
            if (down_sess.has_peer_pq_pub and !dst_peer.matchesPqPub(down_sess.peer_pq_pub)) return error.AccessDenied;
            const src_pq = up_src_peer.pq_pub orelse return error.MissingPeerKey;

            const dst_pq = dst_peer.pq_pub orelse return error.MissingPeerKey;
            const parsed_dst_did = libself.DidKey.parse(self.allocator, dst_peer.did) catch return error.InvalidIntroToken;
            const dst_pq_pin = identity_mod.computePqPin(parsed_dst_did.public_key, &dst_pq);

            var intro = try IntroToken.sign(
                self.allocator,
                mgr.identity,
                match.target_mesh.id,
                s.up_sess.peer_did,
                src_pq,
                dst_peer.did,
                dst_pq_pin,
                match.rule.allow.items,
                INTRO_TTL_SEC,
            );
            defer intro.deinit(self.allocator);
            const intro_json = try intro.toJson(self.allocator);
            defer self.allocator.free(intro_json);

            // Open paired blind 0x50 tunnel stream to destination peer.
            const dsid = try down_sess.transport.openStream();
            errdefer down_sess.transport.closeStream(dsid) catch {};
            try down_sess.sendOnStreamNonblock(dsid, &[_]u8{@backingInt(wire.StreamKind.relay)});
            var dhdr: std.ArrayList(u8) = .empty;
            defer dhdr.deinit(self.allocator);
            try dhdr.appendSlice(self.allocator, "{\"op\":\"incoming_bridge\",\"e2e_intro\":true,\"from\":");
            try wire.jsonEscapeAppend(self.allocator, &dhdr, s.up_sess.peer_did);
            try dhdr.append(self.allocator, '}');
            try down_sess.writeFrameNonblock(dsid, dhdr.items);

            // Reply with signed IntroToken, then switch stream into blind packet splicing.
            var resp: std.ArrayList(u8) = .empty;
            defer resp.deinit(self.allocator);
            try resp.appendSlice(self.allocator, "{\"ok\":true,\"mode\":\"e2e\",\"target_did\":");
            try wire.jsonEscapeAppend(self.allocator, &resp, dst_peer.did);
            try resp.appendSlice(self.allocator, ",\"intro\":");
            try resp.appendSlice(self.allocator, intro_json);
            try resp.append(self.allocator, '}');
            try s.up_sess.writeFrameNonblock(s.up_sid, resp.items);

            s.down_sess = down_sess;
            s.down_sid = dsid;
            s.is_e2e_blind = true;
            s.intro_expires_at = intro.expires_at;
            s.state = .splicing;
            return;
        }

        if (!std.mem.eql(u8, op, "hop")) return error.InvalidHopRequest;
        if (match.rule.mode != .hop) return error.BridgeModeMismatch;
        const kind_i: i64 = if (o.get("kind")) |kv| (if (kv == .integer and kv.integer >= 0 and kv.integer <= 255) kv.integer else return error.InvalidKind) else return error.InvalidKind;
        const kind = wire.StreamKind.fromByte(@intCast(kind_i)) orelse return error.InvalidKind;
        if (!validateKindMatchesCap(kind, cap)) return error.CapabilityKindMismatch;
        s.inner_kind = kind;

        if (match.direct_peer) |dp| {
            // Direct downstream peer in target_mesh (must already be connected; never re-enter mgr.tick).
            const down_sess = mgr.findSessionByDid(dp.did) orelse return error.TargetOffline;
            if (down_sess.transport.isRemoteClosed()) return error.TargetOffline;
            if (down_sess.has_peer_pq_pub and !dp.matchesPqPub(down_sess.peer_pq_pub)) return error.AccessDenied;
            const dsid = try down_sess.transport.openStream();
            errdefer down_sess.transport.closeStream(dsid) catch {};
            try down_sess.sendOnStreamNonblock(dsid, &[_]u8{@backingInt(kind)});

            s.down_sess = down_sess;
            s.down_sid = dsid;
            try s.up_sess.writeFrameNonblock(s.up_sid, "{\"ok\":true,\"hops\":1}");
            s.state = .pinning_first_frame;
            return;
        }

        if (match.next_ad) |ad| {
            // Transitive multi-hop chain: open downstream 0x60 stream to `ad.via_did` with ttl - 1.
            if (ttl <= 1) return error.HopLimitExceeded;
            const via_peer = match.target_mesh.roster.findPeerByDid(ad.via_did) orelse return error.AccessDenied;
            if (!via_peer.isActive(compat.nowSec())) return error.AccessDenied;
            const down_sess = mgr.findSessionByDid(ad.via_did) orelse return error.TargetOffline;
            if (down_sess.transport.isRemoteClosed()) return error.TargetOffline;
            if (down_sess.has_peer_pq_pub and !via_peer.matchesPqPub(down_sess.peer_pq_pub)) return error.AccessDenied;
            const dsid = try down_sess.transport.openStream();
            errdefer down_sess.transport.closeStream(dsid) catch {};
            try down_sess.sendOnStreamNonblock(dsid, &[_]u8{@backingInt(wire.StreamKind.bridge)});

            const fwd_req = try encodeHopRequestJson(self.allocator, .{
                .op = "hop",
                .mesh_id = ad.upstream_mesh_id,
                .target = ad.alias,
                .kind = @backingInt(kind),
                .cap = cap,
                .ttl = ttl - 1,
                .visited = next_visited.items,
            });
            defer self.allocator.free(fwd_req);
            try down_sess.writeFrameNonblock(dsid, fwd_req);

            s.down_sess = down_sess;
            s.down_sid = dsid;
            s.state = .awaiting_downstream_ack;
            return;
        }

        return error.TargetOffline;
    }

    fn tickAwaitingDownstreamAck(self: *BridgeDispatcher, s: *ActiveBridgeStream, tmp: []u8, now: i64) void {
        const ds = s.down_sess orelse {
            s.closeBoth();
            return;
        };
        var eof = false;
        var drained: usize = 0;
        while (drained < MAX_TICK_BYTES) {
            const n = ds.transport.receiveFromStream(s.down_sid, tmp) catch |err| {
                if (err == error.StreamClosed or err == error.StreamNotFound) eof = true;
                break;
            };
            if (n == 0) break;
            drained += n;
            s.last_active_ms = now;
            if (s.down_rx.items.len + n > MAX_CTRL_FRAME + 4) {
                s.closeBoth();
                return;
            }
            s.down_rx.appendSlice(self.allocator, tmp[0..n]) catch {
                s.closeBoth();
                return;
            };
        }
        const maybe_ack = wire.tryPopFrameFromBuffer(self.allocator, &s.down_rx, MAX_CTRL_FRAME) catch {
            s.closeBoth();
            return;
        };
        if (maybe_ack) |ack| {
            defer self.allocator.free(ack);
            const parsed = std.json.parseFromSlice(std.json.Value, self.allocator, ack, .{}) catch {
                s.closeBoth();
                return;
            };
            defer parsed.deinit();
            if (parsed.value != .object) {
                s.closeBoth();
                return;
            }
            const ok = if (parsed.value.object.get("ok")) |v| (v == .bool and v.bool) else false;
            if (!ok) {
                s.up_sess.writeFrameNonblock(s.up_sid, ack) catch {};
                s.closeBoth();
                return;
            }
            const down_hops: u8 = blk: {
                if (parsed.value.object.get("hops")) |hv| if (hv == .integer and hv.integer >= 1 and hv.integer < 16) break :blk @intCast(hv.integer);
                break :blk 1;
            };
            var abuf: [64]u8 = undefined;
            const up_ack = std.fmt.bufPrint(&abuf, "{{\"ok\":true,\"hops\":{d}}}", .{down_hops + 1}) catch "{\"ok\":true,\"hops\":2}";
            s.up_sess.writeFrameNonblock(s.up_sid, up_ack) catch {
                s.closeBoth();
                return;
            };
            s.state = .pinning_first_frame;
            return;
        }
        if (eof) s.closeBoth();
    }

    fn tickPinningFirstFrame(self: *BridgeDispatcher, s: *ActiveBridgeStream, tmp: []u8, now: i64) void {
        const ds = s.down_sess orelse {
            s.closeBoth();
            return;
        };
        var eof = false;
        var drained: usize = 0;
        while (drained < MAX_TICK_BYTES) {
            const n = s.up_sess.transport.receiveFromStream(s.up_sid, tmp) catch |err| {
                if (err == error.StreamClosed or err == error.StreamNotFound) eof = true;
                break;
            };
            if (n == 0) break;
            drained += n;
            s.last_active_ms = now;
            if (s.up_rx.items.len + n > MAX_CTRL_FRAME + 4) {
                s.closeBoth();
                return;
            }
            s.up_rx.appendSlice(self.allocator, tmp[0..n]) catch {
                s.closeBoth();
                return;
            };
        }
        switch (checkFirstFramePin(self.allocator, s.inner_kind, s.cap, s.up_rx.items)) {
            .need_more => {
                if (eof) s.closeBoth();
                return;
            },
            .deny => {
                s.closeBoth();
                return;
            },
            .ok => {
                // First inner frame matches granted capability — flush buffered bytes and enter full-duplex splice.
                s.state = .splicing;
                if (s.up_rx.items.len > 0) {
                    const avail = ds.streamWritableBytes(s.down_sid);
                    const to_send = @min(avail, s.up_rx.items.len);
                    if (to_send > 0) {
                        ds.sendOnStreamNonblock(s.down_sid, s.up_rx.items[0..to_send]) catch {
                            s.closeBoth();
                            return;
                        };
                        const rem = s.up_rx.items.len - to_send;
                        if (rem > 0) std.mem.copyForwards(u8, s.up_rx.items[0..rem], s.up_rx.items[to_send..]);
                        s.up_rx.items.len = rem;
                    }
                }
                if (eof) {
                    s.up_eof = true;
                    if (s.half_closed_ms == 0) s.half_closed_ms = now;
                    if (s.up_rx.items.len == 0 and !s.down_fin_sent) {
                        s.down_fin_sent = true;
                        ds.transport.closeStream(s.down_sid) catch {};
                    }
                }
            },
        }
    }

    fn tickSplicing(self: *BridgeDispatcher, s: *ActiveBridgeStream, tmp: []u8, now: i64) void {
        const ds = s.down_sess orelse {
            s.closeBoth();
            return;
        };

        // 1. Flush any buffered upstream bytes -> downstream, then read more from upstream.
        if (s.up_rx.items.len > 0) {
            const avail = ds.streamWritableBytes(s.down_sid);
            const to_send = @min(avail, s.up_rx.items.len);
            if (to_send > 0) {
                ds.sendOnStreamNonblock(s.down_sid, s.up_rx.items[0..to_send]) catch {
                    s.closeBoth();
                    return;
                };
                s.last_active_ms = now;
                const rem = s.up_rx.items.len - to_send;
                if (rem > 0) std.mem.copyForwards(u8, s.up_rx.items[0..rem], s.up_rx.items[to_send..]);
                s.up_rx.items.len = rem;
            }
        }
        if (s.up_eof and s.up_rx.items.len == 0 and !s.down_fin_sent) {
            s.down_fin_sent = true;
            ds.transport.closeStream(s.down_sid) catch {};
        }
        if (!s.up_eof and s.up_rx.items.len == 0) {
            var drained: usize = 0;
            while (drained < MAX_TICK_BYTES) {
                const avail = ds.streamWritableBytes(s.down_sid);
                if (avail == 0) break;
                const cap = @min(tmp.len, avail);
                const n = s.up_sess.transport.receiveFromStream(s.up_sid, tmp[0..cap]) catch |err| {
                    if (err == error.StreamClosed or err == error.StreamNotFound) {
                        s.up_eof = true;
                        if (s.half_closed_ms == 0) s.half_closed_ms = now;
                        if (!s.down_fin_sent) {
                            s.down_fin_sent = true;
                            ds.transport.closeStream(s.down_sid) catch {};
                        }
                    }
                    break;
                };
                if (n == 0) break;
                drained += n;
                s.last_active_ms = now;
                ds.sendOnStreamNonblock(s.down_sid, tmp[0..n]) catch {
                    s.closeBoth();
                    return;
                };
            }
        }

        // 2. Flush any buffered downstream bytes -> upstream, then read more from downstream.
        if (s.down_rx.items.len > 0) {
            const avail = s.up_sess.streamWritableBytes(s.up_sid);
            const to_send = @min(avail, s.down_rx.items.len);
            if (to_send > 0) {
                s.up_sess.sendOnStreamNonblock(s.up_sid, s.down_rx.items[0..to_send]) catch {
                    s.closeBoth();
                    return;
                };
                s.last_active_ms = now;
                const rem = s.down_rx.items.len - to_send;
                if (rem > 0) std.mem.copyForwards(u8, s.down_rx.items[0..rem], s.down_rx.items[to_send..]);
                s.down_rx.items.len = rem;
            }
        }
        if (s.down_eof and s.down_rx.items.len == 0 and !s.up_fin_sent) {
            s.up_fin_sent = true;
            s.up_sess.transport.closeStream(s.up_sid) catch {};
        }
        if (!s.down_eof and s.down_rx.items.len == 0) {
            var drained: usize = 0;
            while (drained < MAX_TICK_BYTES) {
                const avail = s.up_sess.streamWritableBytes(s.up_sid);
                if (avail == 0) break;
                const cap = @min(tmp.len, avail);
                const n = ds.transport.receiveFromStream(s.down_sid, tmp[0..cap]) catch |err| {
                    if (err == error.StreamClosed or err == error.StreamNotFound) {
                        s.down_eof = true;
                        if (s.half_closed_ms == 0) s.half_closed_ms = now;
                        if (!s.up_fin_sent) {
                            s.up_fin_sent = true;
                            s.up_sess.transport.closeStream(s.up_sid) catch {};
                        }
                    }
                    break;
                };
                if (n == 0) break;
                drained += n;
                s.last_active_ms = now;
                s.up_sess.sendOnStreamNonblock(s.up_sid, tmp[0..n]) catch {
                    s.closeBoth();
                    return;
                };
            }
        }

        if (s.is_e2e_blind and ((s.down_eof and s.down_rx.items.len == 0) or (s.up_eof and s.up_rx.items.len == 0))) {
            s.closeBoth();
            return;
        }
        if (s.up_eof and s.down_eof and s.up_rx.items.len == 0 and s.down_rx.items.len == 0) {
            s.state = .done;
        }
        _ = self;
    }
};

pub const OpenedHopStream = struct {
    sid: u64,
    hops: u8,
};

/// Client helper: open a 0x60 bastion hop stream through `hop_sess` and wait for {"ok":true}.
pub fn openBastionHopStream(
    allocator: std.mem.Allocator,
    mgr: *peer_mgr.PeerManager,
    hop_sess: *qs.PeerSession,
    req: HopRequest,
    timeout_ms: u32,
) !OpenedHopStream {
    const cid_key = wire.cidKey(hop_sess.local_cid);
    const sid = try hop_sess.transport.openStream();
    errdefer {
        if (mgr.sessions.get(cid_key)) |live| live.transport.closeStream(sid) catch {};
    }
    try hop_sess.transport.sendOnStream(sid, &[_]u8{@backingInt(wire.StreamKind.bridge)});
    const body = try encodeHopRequestJson(allocator, req);
    defer allocator.free(body);
    try wire.writeFrameQuic(&hop_sess.transport, sid, body);

    const deadline = compat.monoMs() + @as(i64, timeout_ms);
    var len_buf: [4]u8 = undefined;
    var len_got: usize = 0;
    while (len_got < 4) {
        if (compat.monoMs() >= deadline) return error.HopTimeout;
        try mgr.tick(10);
        const live = mgr.sessions.get(cid_key) orelse return error.SessionClosed;
        const n = live.transport.receiveFromStream(sid, len_buf[len_got..]) catch |err| {
            if (err == error.StreamClosed or err == error.StreamNotFound) return error.AccessDenied;
            return err;
        };
        len_got += n;
    }
    const plen: usize = std.mem.readInt(u32, &len_buf, .big);
    if (plen == 0 or plen > MAX_CTRL_FRAME) return error.InvalidHopAck;
    const ack = try allocator.alloc(u8, plen);
    defer allocator.free(ack);
    var body_got: usize = 0;
    while (body_got < plen) {
        if (compat.monoMs() >= deadline) return error.HopTimeout;
        try mgr.tick(10);
        const live = mgr.sessions.get(cid_key) orelse return error.SessionClosed;
        const n = live.transport.receiveFromStream(sid, ack[body_got..]) catch |err| {
            if (err == error.StreamClosed or err == error.StreamNotFound) return error.AccessDenied;
            return err;
        };
        body_got += n;
    }
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, ack, .{});
    defer parsed.deinit();
    if (parsed.value != .object) return error.InvalidHopAck;
    const ok = if (parsed.value.object.get("ok")) |v| (v == .bool and v.bool) else false;
    if (!ok) return error.AccessDenied;
    const hops: u8 = blk: {
        if (parsed.value.object.get("hops")) |hv| if (hv == .integer and hv.integer >= 1 and hv.integer <= 16) break :blk @intCast(hv.integer);
        break :blk 1;
    };
    return .{ .sid = sid, .hops = hops };
}

pub const OpenedE2eIntro = struct {
    sid: u64,
    target_did: []u8,
    intro: IntroToken,

    pub fn deinit(self: *OpenedE2eIntro, allocator: std.mem.Allocator) void {
        allocator.free(self.target_did);
        self.intro.deinit(allocator);
    }
};

/// Client helper: request a dual-signed IntroToken + blind 0x50 tunnel over 0x60 (`op: "e2e_intro"`).
pub fn openE2eIntroStream(
    allocator: std.mem.Allocator,
    mgr: *peer_mgr.PeerManager,
    hop_sess: *qs.PeerSession,
    mesh_id: []const u8,
    target: []const u8,
    cap: []const u8,
    timeout_ms: u32,
) !OpenedE2eIntro {
    const cid_key = wire.cidKey(hop_sess.local_cid);
    const sid = try hop_sess.transport.openStream();
    errdefer {
        if (mgr.sessions.get(cid_key)) |live| live.transport.closeStream(sid) catch {};
    }
    try hop_sess.transport.sendOnStream(sid, &[_]u8{@backingInt(wire.StreamKind.bridge)});
    const body = try encodeHopRequestJson(allocator, .{
        .op = "e2e_intro",
        .mesh_id = mesh_id,
        .target = target,
        .kind = @backingInt(wire.StreamKind.relay),
        .cap = cap,
        .ttl = 1,
        .visited = &.{mgr.identity.did},
    });
    defer allocator.free(body);
    try wire.writeFrameQuic(&hop_sess.transport, sid, body);

    const deadline = compat.monoMs() + @as(i64, timeout_ms);
    var len_buf: [4]u8 = undefined;
    var len_got: usize = 0;
    while (len_got < 4) {
        if (compat.monoMs() >= deadline) return error.HopTimeout;
        try mgr.tick(10);
        const live = mgr.sessions.get(cid_key) orelse return error.SessionClosed;
        const n = live.transport.receiveFromStream(sid, len_buf[len_got..]) catch |err| {
            if (err == error.StreamClosed or err == error.StreamNotFound) return error.AccessDenied;
            return err;
        };
        len_got += n;
    }
    const plen: usize = std.mem.readInt(u32, &len_buf, .big);
    if (plen == 0 or plen > MAX_CTRL_FRAME) return error.InvalidHopAck;
    const ack = try allocator.alloc(u8, plen);
    defer allocator.free(ack);
    var body_got: usize = 0;
    while (body_got < plen) {
        if (compat.monoMs() >= deadline) return error.HopTimeout;
        try mgr.tick(10);
        const live = mgr.sessions.get(cid_key) orelse return error.SessionClosed;
        const n = live.transport.receiveFromStream(sid, ack[body_got..]) catch |err| {
            if (err == error.StreamClosed or err == error.StreamNotFound) return error.AccessDenied;
            return err;
        };
        body_got += n;
    }
    const live = mgr.sessions.get(cid_key) orelse return error.SessionClosed;
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, ack, .{});
    defer parsed.deinit();
    if (parsed.value != .object) return error.InvalidHopAck;
    const ok = if (parsed.value.object.get("ok")) |v| (v == .bool and v.bool) else false;
    if (!ok) return error.AccessDenied;
    const tdid = getStr(parsed.value.object, "target_did") orelse return error.InvalidHopAck;
    const intro_v = parsed.value.object.get("intro") orelse return error.InvalidHopAck;
    var intro = try IntroToken.fromJsonValue(allocator, intro_v);
    errdefer intro.deinit(allocator);
    if (!std.mem.eql(u8, intro.voucher_did, live.peer_did) or
        !std.mem.eql(u8, intro.src_did, mgr.identity.did) or
        !std.mem.eql(u8, intro.dst_did, tdid) or
        (live.has_peer_pq_pub and !std.mem.eql(u8, &intro.voucher_pq_pub, &live.peer_pq_pub)) or
        !intro.verify(allocator))
    {
        return error.InvalidIntroToken;
    }
    return .{
        .sid = sid,
        .target_did = try allocator.dupe(u8, tdid),
        .intro = intro,
    };
}

fn getStr(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = obj.get(key) orelse return null;
    if (v != .string) return null;
    return v.string;
}

test "bridge: first-frame capability pinning blocks escalation and IntroToken rejects tampering" {
    const allocator = std.testing.allocator;

    // 1. First-frame capability pinning on 0x10 (shell/exec/cp).
    const exec_hdr = [_]u8{ 0x01, 0, 0, 0, 0 };
    const pty_hdr = [_]u8{ 0x02, 0, 0, 0, 0 };
    const cp_put_hdr = [_]u8{ 0x03, 0, 0, 0, 0 };
    try std.testing.expectEqual(PinResult.ok, checkFirstFramePin(allocator, .shell, "exec", &exec_hdr));
    try std.testing.expectEqual(PinResult.deny, checkFirstFramePin(allocator, .shell, "cp", &pty_hdr));
    try std.testing.expectEqual(PinResult.deny, checkFirstFramePin(allocator, .shell, "cp", &exec_hdr));
    try std.testing.expectEqual(PinResult.ok, checkFirstFramePin(allocator, .shell, "cp", &cp_put_hdr));

    // 2. First-frame capability pinning on 0x20 (pipe:<tool>).
    const pipe_json = "{\"tool\":\"hexe\"}";
    var pipe_frame: [4 + pipe_json.len]u8 = undefined;
    std.mem.writeInt(u32, pipe_frame[0..4], pipe_json.len, .big);
    @memcpy(pipe_frame[4..], pipe_json);
    try std.testing.expectEqual(PinResult.ok, checkFirstFramePin(allocator, .pipe, "pipe:hexe", &pipe_frame));
    try std.testing.expectEqual(PinResult.ok, checkFirstFramePin(allocator, .pipe, "pipe:*", &pipe_frame));
    try std.testing.expectEqual(PinResult.deny, checkFirstFramePin(allocator, .pipe, "pipe:other", &pipe_frame));

    // 3. IntroToken dual-signed PQ verification + tamper rejection.
    var id_v = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0xE1));
    defer id_v.deinit();
    var id_src = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0xE2));
    defer id_src.deinit();
    var id_dst = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0xE3));
    defer id_dst.deinit();

    var tok = try IntroToken.sign(allocator, &id_v, "0123456789abcdef", id_src.did, id_src.pq_pub_bytes, id_dst.did, id_dst.pq_pin, &.{ "exec", "cp" }, 60);
    defer tok.deinit(allocator);
    try std.testing.expect(tok.verify(allocator));

    const json = try tok.toJson(allocator);
    defer allocator.free(json);
    var parsed = try IntroToken.fromJson(allocator, json);
    defer parsed.deinit(allocator);
    try std.testing.expect(parsed.verify(allocator));
    try std.testing.expect(parsed.allowsCap("exec"));
    try std.testing.expect(!parsed.allowsCap("shell"));

    // Tampering with allow list invalidates both Ed25519 + ML-DSA-65 signatures.
    allocator.free(parsed.allow.items[0]);
    parsed.allow.items[0] = try allocator.dupe(u8, "shell");
    try std.testing.expect(!parsed.verify(allocator));

    // Tampering with mesh_id or nonce id invalidates signature.
    var parsed2 = try IntroToken.fromJson(allocator, json);
    defer parsed2.deinit(allocator);
    allocator.free(parsed2.mesh_id);
    parsed2.mesh_id = try allocator.dupe(u8, "fedcba9876543210");
    try std.testing.expect(!parsed2.verify(allocator));

    var parsed3 = try IntroToken.fromJson(allocator, json);
    defer parsed3.deinit(allocator);
    parsed3.id[0] ^= 0xff;
    try std.testing.expect(!parsed3.verify(allocator));

    var parsed4 = try IntroToken.fromJson(allocator, json);
    defer parsed4.deinit(allocator);
    parsed4.dst_pq_pin[0] ^= 0xff;
    try std.testing.expect(!parsed4.verify(allocator));

    // Oversized future expires_at (>300s) is rejected even with valid signatures.
    var long_tok = try IntroToken.sign(allocator, &id_v, "0123456789abcdef", id_src.did, id_src.pq_pub_bytes, id_dst.did, id_dst.pq_pin, &.{"exec"}, 60);
    defer long_tok.deinit(allocator);
    long_tok.expires_at = compat.nowSec() + 3600;
    const long_msg = try long_tok.signingBytes(allocator);
    defer allocator.free(long_msg);
    long_tok.ed_sig = try id_v.sign(long_msg);
    long_tok.pq_sig = try id_v.signPq(long_msg);
    try std.testing.expect(!long_tok.verify(allocator));

    // Delimiter-injected capability in JSON is rejected on parse.
    const bad_cap_json = "{\"v\":2,\"id\":\"00112233445566778899aabbccddeeff\",\"mesh_id\":\"0123456789abcdef\",\"voucher_did\":\"did:key:a\",\"voucher_pq_pub\":\"AA==\",\"src_did\":\"did:key:b\",\"src_pq_pub\":\"AA==\",\"dst_did\":\"did:key:c\",\"dst_pq_pin\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",\"allow\":[\"pipe:foo,*\"],\"expires_at\":9999999999,\"ed_sig\":\"AA==\",\"pq_sig\":\"AA==\"}";
    try std.testing.expectError(error.InvalidIntroToken, IntroToken.fromJson(allocator, bad_cap_json));

    // 4. Hop-mode req_pty rejects resumable/resume_latest/resume_id and permits non-resumable PTYs.
    const link = @import("../fleet/link.zig");
    const pty_resumable = try link.encodePtyReqExt(allocator, .{ .rows = 24, .cols = 80 }, "xterm-256color", "", "", .{ .resumable = true });
    defer allocator.free(pty_resumable);
    var pty_res_frame = try allocator.alloc(u8, 5 + pty_resumable.len);
    defer allocator.free(pty_res_frame);
    pty_res_frame[0] = 0x02;
    std.mem.writeInt(u32, pty_res_frame[1..5], @intCast(pty_resumable.len), .big);
    @memcpy(pty_res_frame[5..], pty_resumable);
    try std.testing.expectEqual(PinResult.deny, checkFirstFramePin(allocator, .shell, "shell", pty_res_frame));

    const pty_resume_latest = try link.encodePtyReqExt(allocator, .{ .rows = 24, .cols = 80 }, "xterm-256color", "", "", .{ .resumable = false, .resume_latest = true });
    defer allocator.free(pty_resume_latest);
    var pty_rl_frame = try allocator.alloc(u8, 5 + pty_resume_latest.len);
    defer allocator.free(pty_rl_frame);
    pty_rl_frame[0] = 0x02;
    std.mem.writeInt(u32, pty_rl_frame[1..5], @intCast(pty_resume_latest.len), .big);
    @memcpy(pty_rl_frame[5..], pty_resume_latest);
    try std.testing.expectEqual(PinResult.deny, checkFirstFramePin(allocator, .shell, "shell", pty_rl_frame));

    const pty_nonres = try link.encodePtyReqExt(allocator, .{ .rows = 24, .cols = 80 }, "xterm-256color", "", "", .{ .resumable = false });
    defer allocator.free(pty_nonres);
    var pty_ok_frame = try allocator.alloc(u8, 5 + pty_nonres.len);
    defer allocator.free(pty_ok_frame);
    pty_ok_frame[0] = 0x02;
    std.mem.writeInt(u32, pty_ok_frame[1..5], @intCast(pty_nonres.len), .big);
    @memcpy(pty_ok_frame[5..], pty_nonres);
    try std.testing.expectEqual(PinResult.ok, checkFirstFramePin(allocator, .shell, "shell", pty_ok_frame));

    // 5. Hop-mode proxy rejects reverse_listen/reverse_claim and permits outbound tcp/unix/expose.
    const rev_json = "{\"kind\":\"reverse_listen\",\"proto\":\"tcp\",\"bind\":\"127.0.0.1:443\"}";
    var rev_frame: [4 + rev_json.len]u8 = undefined;
    std.mem.writeInt(u32, rev_frame[0..4], rev_json.len, .big);
    @memcpy(rev_frame[4..], rev_json);
    try std.testing.expectEqual(PinResult.deny, checkFirstFramePin(allocator, .proxy, "proxy", &rev_frame));

    const claim_json = "{\"kind\":\"reverse_claim\",\"listener_id\":\"a\",\"conn_id\":\"b\"}";
    var claim_frame: [4 + claim_json.len]u8 = undefined;
    std.mem.writeInt(u32, claim_frame[0..4], claim_json.len, .big);
    @memcpy(claim_frame[4..], claim_json);
    try std.testing.expectEqual(PinResult.deny, checkFirstFramePin(allocator, .proxy, "proxy", &claim_frame));

    const tcp_json = "{\"kind\":\"tcp\",\"target\":\"127.0.0.1:8080\"}";
    var tcp_frame: [4 + tcp_json.len]u8 = undefined;
    std.mem.writeInt(u32, tcp_frame[0..4], tcp_json.len, .big);
    @memcpy(tcp_frame[4..], tcp_json);
    try std.testing.expectEqual(PinResult.ok, checkFirstFramePin(allocator, .proxy, "proxy", &tcp_frame));
}
