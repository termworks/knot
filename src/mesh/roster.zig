const std = @import("std");
const libself = @import("libself");
const compat = @import("../core/compat.zig");
const config_mod = @import("../core/lua/config.zig");
const identity_mod = @import("identity.zig");
const wire = @import("wire.zig");

pub const AttestationAction = enum {
    trust,
    revoke,
    update,
    policy_set,
    policy_del,

    pub fn parse(s: []const u8) !AttestationAction {
        if (std.mem.eql(u8, s, "trust")) return .trust;
        if (std.mem.eql(u8, s, "revoke")) return .revoke;
        if (std.mem.eql(u8, s, "update")) return .update;
        if (std.mem.eql(u8, s, "policy_set")) return .policy_set;
        if (std.mem.eql(u8, s, "policy_del")) return .policy_del;
        return error.InvalidAction;
    }

    pub fn asStr(self: AttestationAction) []const u8 {
        return switch (self) {
            .trust => "trust",
            .revoke => "revoke",
            .update => "update",
            .policy_set => "policy_set",
            .policy_del => "policy_del",
        };
    }

    pub fn isPolicy(self: AttestationAction) bool {
        return self == .policy_set or self == .policy_del;
    }
};

pub fn isValidPolicyId(s: []const u8) bool {
    if (s.len == 0 or s.len > 64) return false;
    for (s) |c| {
        const ok = std.ascii.isAlphanumeric(c) or c == '-' or c == '_' or c == '.' or c == ':' or c == '>' or c == '<';
        if (!ok) return false;
    }
    return true;
}

pub fn isValidSelector(s: []const u8) bool {
    if (std.mem.eql(u8, s, "*")) return true;
    if (std.mem.eql(u8, s, "role:admin") or std.mem.eql(u8, s, "role:peer") or std.mem.eql(u8, s, "role:relay")) return true;
    if (std.mem.startsWith(u8, s, "group:")) {
        const g = s["group:".len..];
        return g.len > 0 and wire.isSafeLabel(g, 64);
    }
    if (std.mem.startsWith(u8, s, "peer:")) {
        const d = s["peer:".len..];
        return std.mem.startsWith(u8, d, "did:") and wire.isSafeLabel(d, 128);
    }
    return false;
}

pub const PeerStatus = enum {
    trusted,
    revoked,

    pub fn asStr(self: PeerStatus) []const u8 {
        return switch (self) {
            .trusted => "trusted",
            .revoked => "revoked",
        };
    }
};

pub const Attestation = struct {
    version: u8 = 4,
    mesh_id: []u8,
    seq: u64,
    ts: i64,
    action: AttestationAction,
    issuer_did: []u8,
    issuer_pq_pub_b64: []u8,
    subject_did: []u8,
    subject_pq_pub_b64: []u8,
    subject_name: []u8,
    role: config_mod.NodeRole,
    tags: std.ArrayList([]u8) = .empty,
    allow: std.ArrayList([]u8) = .empty,
    overlay_ipv4: []u8,
    overlay_ipv6: []u8,
    endpoints: std.ArrayList([]u8) = .empty,
    subnets: std.ArrayList([]u8) = .empty,
    exit_node: bool = false,
    expires_at: i64 = 0,
    clear_tags: bool = false,
    policy_id: []u8,
    policy_src: []u8,
    policy_dst: []u8,
    policy_both: bool = false,
    sig_b64: []u8,
    pq_sig_b64: []u8,

    pub fn deinit(self: *Attestation, allocator: std.mem.Allocator) void {
        allocator.free(self.mesh_id);
        allocator.free(self.issuer_did);
        allocator.free(self.issuer_pq_pub_b64);
        allocator.free(self.subject_did);
        allocator.free(self.subject_pq_pub_b64);
        allocator.free(self.subject_name);
        for (self.tags.items) |s| allocator.free(s);
        self.tags.deinit(allocator);
        for (self.allow.items) |s| allocator.free(s);
        self.allow.deinit(allocator);
        allocator.free(self.overlay_ipv4);
        allocator.free(self.overlay_ipv6);
        for (self.endpoints.items) |s| allocator.free(s);
        self.endpoints.deinit(allocator);
        for (self.subnets.items) |s| allocator.free(s);
        self.subnets.deinit(allocator);
        allocator.free(self.policy_id);
        allocator.free(self.policy_src);
        allocator.free(self.policy_dst);
        allocator.free(self.sig_b64);
        allocator.free(self.pq_sig_b64);
    }

    pub fn clone(self: *const Attestation, allocator: std.mem.Allocator) !Attestation {
        var out = Attestation{
            .version = self.version,
            .mesh_id = try allocator.dupe(u8, self.mesh_id),
            .seq = self.seq,
            .ts = self.ts,
            .action = self.action,
            .issuer_did = try allocator.dupe(u8, self.issuer_did),
            .issuer_pq_pub_b64 = try allocator.dupe(u8, self.issuer_pq_pub_b64),
            .subject_did = try allocator.dupe(u8, self.subject_did),
            .subject_pq_pub_b64 = try allocator.dupe(u8, self.subject_pq_pub_b64),
            .subject_name = try allocator.dupe(u8, self.subject_name),
            .role = self.role,
            .overlay_ipv4 = try allocator.dupe(u8, self.overlay_ipv4),
            .overlay_ipv6 = try allocator.dupe(u8, self.overlay_ipv6),
            .exit_node = self.exit_node,
            .expires_at = self.expires_at,
            .clear_tags = self.clear_tags,
            .policy_id = try allocator.dupe(u8, self.policy_id),
            .policy_src = try allocator.dupe(u8, self.policy_src),
            .policy_dst = try allocator.dupe(u8, self.policy_dst),
            .policy_both = self.policy_both,
            .sig_b64 = try allocator.dupe(u8, self.sig_b64),
            .pq_sig_b64 = try allocator.dupe(u8, self.pq_sig_b64),
        };
        errdefer out.deinit(allocator);
        for (self.tags.items) |s| try out.tags.append(allocator, try allocator.dupe(u8, s));
        for (self.allow.items) |s| try out.allow.append(allocator, try allocator.dupe(u8, s));
        for (self.endpoints.items) |s| try out.endpoints.append(allocator, try allocator.dupe(u8, s));
        for (self.subnets.items) |s| try out.subnets.append(allocator, try allocator.dupe(u8, s));
        return out;
    }

    pub fn signingBytes(self: *const Attestation, allocator: std.mem.Allocator) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        const allow_j = try std.mem.join(allocator, ",", self.allow.items);
        defer allocator.free(allow_j);

        if (self.action.isPolicy()) {
            const text = try std.fmt.allocPrint(
                allocator,
                "tw-roster/4\n{s}\n{d}\n{d}\n{s}\n{s}\n{s}\n{s}\n{s}\n{s}\n{s}\n{s}\nexp={d}",
                .{
                    self.mesh_id,
                    self.seq,
                    self.ts,
                    self.action.asStr(),
                    self.issuer_did,
                    self.issuer_pq_pub_b64,
                    self.policy_id,
                    self.policy_src,
                    self.policy_dst,
                    if (self.policy_both) "1" else "0",
                    allow_j,
                    self.expires_at,
                },
            );
            defer allocator.free(text);
            try out.appendSlice(allocator, text);
            return out.toOwnedSlice(allocator);
        }

        const tags_j = try std.mem.join(allocator, ",", self.tags.items);
        defer allocator.free(tags_j);
        const ep_j = try std.mem.join(allocator, ",", self.endpoints.items);
        defer allocator.free(ep_j);
        const sub_j = try std.mem.join(allocator, ",", self.subnets.items);
        defer allocator.free(sub_j);

        const text = try std.fmt.allocPrint(
            allocator,
            "tw-roster/4\n{s}\n{d}\n{d}\n{s}\n{s}\n{s}\n{s}\n{s}\n{s}\n{s}\n{s}\n{s}\n{s}\n{s}\n{s}\n{s}\n{s}",
            .{
                self.mesh_id,
                self.seq,
                self.ts,
                self.action.asStr(),
                self.issuer_did,
                self.issuer_pq_pub_b64,
                self.subject_did,
                self.subject_pq_pub_b64,
                self.subject_name,
                self.role.asStr(),
                tags_j,
                allow_j,
                self.overlay_ipv4,
                self.overlay_ipv6,
                ep_j,
                sub_j,
                if (self.exit_node) "1" else "0",
            },
        );
        defer allocator.free(text);
        try out.appendSlice(allocator, text);
        if (self.expires_at > 0) {
            var ebuf: [32]u8 = undefined;
            try out.appendSlice(allocator, try std.fmt.bufPrint(&ebuf, "\nexp={d}", .{self.expires_at}));
        }
        if (self.clear_tags) {
            try out.appendSlice(allocator, "\nct=1");
        }
        return out.toOwnedSlice(allocator);
    }

    pub fn verify(self: *const Attestation, allocator: std.mem.Allocator) bool {
        if (self.version != 4) return false;
        if (self.mesh_id.len > 0 and !wire.isStrictHex(self.mesh_id, 16, 16)) return false;
        if (self.action.isPolicy()) {
            if (!isValidPolicyId(self.policy_id)) return false;
            if (self.action == .policy_set) {
                if (!isValidSelector(self.policy_src) or !isValidSelector(self.policy_dst)) return false;
                if (self.allow.items.len == 0) return false;
                for (self.allow.items) |cap| if (!config_mod.isValidCapability(cap)) return false;
            }
        }
        const msg = self.signingBytes(allocator) catch return false;
        defer allocator.free(msg);

        var sig: [64]u8 = undefined;
        const dec_len = std.base64.standard.Decoder.calcSizeForSlice(self.sig_b64) catch return false;
        if (dec_len != 64) return false;
        std.base64.standard.Decoder.decode(&sig, self.sig_b64) catch return false;

        var pq_pub: [identity_mod.PQ_PUB_LEN]u8 = undefined;
        const pk_len = std.base64.standard.Decoder.calcSizeForSlice(self.issuer_pq_pub_b64) catch return false;
        if (pk_len != identity_mod.PQ_PUB_LEN) return false;
        std.base64.standard.Decoder.decode(&pq_pub, self.issuer_pq_pub_b64) catch return false;

        var pq_sig: [identity_mod.PQ_SIG_LEN]u8 = undefined;
        const psig_len = std.base64.standard.Decoder.calcSizeForSlice(self.pq_sig_b64) catch return false;
        if (psig_len != identity_mod.PQ_SIG_LEN) return false;
        std.base64.standard.Decoder.decode(&pq_sig, self.pq_sig_b64) catch return false;

        return identity_mod.verifyHybridSignature(allocator, self.issuer_did, pq_pub, msg, sig, pq_sig);
    }

    pub fn appendJson(self: *const Attestation, allocator: std.mem.Allocator, out: *std.ArrayList(u8)) !void {
        try out.appendSlice(allocator, "{\"v\":4,\"mesh_id\":");
        try wire.jsonEscapeAppend(allocator, out, self.mesh_id);
        try out.appendSlice(allocator, ",\"seq\":");
        var nbuf: [32]u8 = undefined;
        try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{self.seq}));
        try out.appendSlice(allocator, ",\"ts\":");
        try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{self.ts}));
        try out.appendSlice(allocator, ",\"action\":");
        try wire.jsonEscapeAppend(allocator, out, self.action.asStr());
        try out.appendSlice(allocator, ",\"issuer\":");
        try wire.jsonEscapeAppend(allocator, out, self.issuer_did);
        try out.appendSlice(allocator, ",\"issuer_pq_pub\":");
        try wire.jsonEscapeAppend(allocator, out, self.issuer_pq_pub_b64);
        if (self.action.isPolicy()) {
            try out.appendSlice(allocator, ",\"policy_id\":");
            try wire.jsonEscapeAppend(allocator, out, self.policy_id);
            try out.appendSlice(allocator, ",\"policy_src\":");
            try wire.jsonEscapeAppend(allocator, out, self.policy_src);
            try out.appendSlice(allocator, ",\"policy_dst\":");
            try wire.jsonEscapeAppend(allocator, out, self.policy_dst);
            try out.appendSlice(allocator, ",\"policy_both\":");
            try out.appendSlice(allocator, if (self.policy_both) "true" else "false");
            try out.appendSlice(allocator, ",\"allow\":");
            try appendJsonStringList(allocator, out, self.allow.items);
        } else {
            try out.appendSlice(allocator, ",\"subject\":");
            try wire.jsonEscapeAppend(allocator, out, self.subject_did);
            try out.appendSlice(allocator, ",\"subject_pq_pub\":");
            try wire.jsonEscapeAppend(allocator, out, self.subject_pq_pub_b64);
            try out.appendSlice(allocator, ",\"name\":");
            try wire.jsonEscapeAppend(allocator, out, self.subject_name);
            try out.appendSlice(allocator, ",\"role\":");
            try wire.jsonEscapeAppend(allocator, out, self.role.asStr());
            try out.appendSlice(allocator, ",\"tags\":");
            try appendJsonStringList(allocator, out, self.tags.items);
            try out.appendSlice(allocator, ",\"allow\":");
            try appendJsonStringList(allocator, out, self.allow.items);
            try out.appendSlice(allocator, ",\"overlay_ipv4\":");
            try wire.jsonEscapeAppend(allocator, out, self.overlay_ipv4);
            try out.appendSlice(allocator, ",\"overlay_ipv6\":");
            try wire.jsonEscapeAppend(allocator, out, self.overlay_ipv6);
            try out.appendSlice(allocator, ",\"endpoints\":");
            try appendJsonStringList(allocator, out, self.endpoints.items);
            try out.appendSlice(allocator, ",\"subnets\":");
            try appendJsonStringList(allocator, out, self.subnets.items);
            try out.appendSlice(allocator, ",\"exit_node\":");
            try out.appendSlice(allocator, if (self.exit_node) "true" else "false");
            if (self.clear_tags) {
                try out.appendSlice(allocator, ",\"clear_tags\":true");
            }
        }
        if (self.expires_at > 0) {
            try out.appendSlice(allocator, ",\"expires_at\":");
            try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{self.expires_at}));
        }
        try out.appendSlice(allocator, ",\"sig\":");
        try wire.jsonEscapeAppend(allocator, out, self.sig_b64);
        try out.appendSlice(allocator, ",\"pq_sig\":");
        try wire.jsonEscapeAppend(allocator, out, self.pq_sig_b64);
        try out.append(allocator, '}');
    }

    pub fn fromJsonValue(allocator: std.mem.Allocator, val: std.json.Value) !Attestation {
        if (val != .object) return error.InvalidAttestation;
        const obj = val.object;
        const v_val = obj.get("v") orelse return error.InvalidAttestation;
        if (v_val != .integer or v_val.integer != 4) return error.InvalidAttestation;
        const mesh_id_s = getJsonStr(obj, "mesh_id") orelse "";
        if (mesh_id_s.len > 0 and !wire.isStrictHex(mesh_id_s, 16, 16)) return error.InvalidAttestation;
        const seq_v = obj.get("seq") orelse return error.InvalidAttestation;
        const ts_v = obj.get("ts") orelse return error.InvalidAttestation;
        const action_s = getJsonStr(obj, "action") orelse return error.InvalidAttestation;
        const action = try AttestationAction.parse(action_s);
        const issuer_s = getJsonStr(obj, "issuer") orelse return error.InvalidAttestation;
        const issuer_pq_s = getJsonStr(obj, "issuer_pq_pub") orelse return error.InvalidAttestation;
        const sig_s = getJsonStr(obj, "sig") orelse return error.InvalidAttestation;
        const pq_sig_s = getJsonStr(obj, "pq_sig") orelse return error.InvalidAttestation;
        if (!wire.isSafeLabel(issuer_s, 128)) return error.InvalidAttestation;
        if (issuer_pq_s.len > 4096 or sig_s.len > 256 or pq_sig_s.len > 8192) return error.InvalidAttestation;
        const expires_at: i64 = blk: {
            if (obj.get("expires_at")) |ev| if (ev == .integer and ev.integer > 0) break :blk ev.integer;
            break :blk 0;
        };
        const seq: u64 = if (seq_v == .integer and seq_v.integer >= 0 and @as(u64, @intCast(seq_v.integer)) <= Roster.MAX_SEQ) @intCast(seq_v.integer) else return error.InvalidAttestation;
        const ts: i64 = if (ts_v == .integer) ts_v.integer else return error.InvalidAttestation;

        if (action.isPolicy()) {
            const pid_s = getJsonStr(obj, "policy_id") orelse return error.InvalidAttestation;
            const psrc_s = getJsonStr(obj, "policy_src") orelse "";
            const pdst_s = getJsonStr(obj, "policy_dst") orelse "";
            const pboth = if (obj.get("policy_both")) |b| (b == .bool and b.bool) else false;
            if (!isValidPolicyId(pid_s)) return error.InvalidAttestation;
            if (action == .policy_set and (!isValidSelector(psrc_s) or !isValidSelector(pdst_s))) return error.InvalidAttestation;
            var att = Attestation{
                .version = 4,
                .mesh_id = try allocator.dupe(u8, mesh_id_s),
                .seq = seq,
                .ts = ts,
                .action = action,
                .issuer_did = try allocator.dupe(u8, issuer_s),
                .issuer_pq_pub_b64 = try allocator.dupe(u8, issuer_pq_s),
                .subject_did = try allocator.dupe(u8, pid_s),
                .subject_pq_pub_b64 = try allocator.dupe(u8, ""),
                .subject_name = try allocator.dupe(u8, ""),
                .role = .peer,
                .overlay_ipv4 = try allocator.dupe(u8, ""),
                .overlay_ipv6 = try allocator.dupe(u8, ""),
                .expires_at = expires_at,
                .policy_id = try allocator.dupe(u8, pid_s),
                .policy_src = try allocator.dupe(u8, psrc_s),
                .policy_dst = try allocator.dupe(u8, pdst_s),
                .policy_both = pboth,
                .sig_b64 = try allocator.dupe(u8, sig_s),
                .pq_sig_b64 = try allocator.dupe(u8, pq_sig_s),
            };
            errdefer att.deinit(allocator);
            try parseJsonStringList(allocator, obj.get("allow"), &att.allow);
            return att;
        }

        const subject_s = getJsonStr(obj, "subject") orelse return error.InvalidAttestation;
        const subject_pq_s = getJsonStr(obj, "subject_pq_pub") orelse "";
        const name_s = getJsonStr(obj, "name") orelse "";
        const role_s = getJsonStr(obj, "role") orelse "peer";
        const ip4_s = getJsonStr(obj, "overlay_ipv4") orelse "";
        const ip6_s = getJsonStr(obj, "overlay_ipv6") orelse "";
        if (!wire.isSafeLabel(subject_s, 128)) return error.InvalidAttestation;
        if (name_s.len > 0 and !wire.isSafePeerName(name_s, 64)) return error.InvalidAttestation;
        if (ip4_s.len > 0 and !wire.isSafeLabel(ip4_s, 64)) return error.InvalidAttestation;
        if (ip6_s.len > 0 and !wire.isSafeLabel(ip6_s, 64)) return error.InvalidAttestation;
        if (subject_pq_s.len > 4096) return error.InvalidAttestation;
        for (subject_pq_s) |c| {
            if (c < 0x21 or c > 0x7e) return error.InvalidAttestation;
        }
        const exit_node = if (obj.get("exit_node")) |b| (b == .bool and b.bool) else false;
        const clear_tags = if (obj.get("clear_tags")) |b| (b == .bool and b.bool) else false;

        var att = Attestation{
            .version = 4,
            .mesh_id = try allocator.dupe(u8, mesh_id_s),
            .seq = seq,
            .ts = ts,
            .action = action,
            .issuer_did = try allocator.dupe(u8, issuer_s),
            .issuer_pq_pub_b64 = try allocator.dupe(u8, issuer_pq_s),
            .subject_did = try allocator.dupe(u8, subject_s),
            .subject_pq_pub_b64 = try allocator.dupe(u8, subject_pq_s),
            .subject_name = try allocator.dupe(u8, name_s),
            .role = config_mod.NodeRole.parse(role_s),
            .overlay_ipv4 = try allocator.dupe(u8, ip4_s),
            .overlay_ipv6 = try allocator.dupe(u8, ip6_s),
            .exit_node = exit_node,
            .expires_at = expires_at,
            .clear_tags = clear_tags,
            .policy_id = try allocator.dupe(u8, ""),
            .policy_src = try allocator.dupe(u8, ""),
            .policy_dst = try allocator.dupe(u8, ""),
            .sig_b64 = try allocator.dupe(u8, sig_s),
            .pq_sig_b64 = try allocator.dupe(u8, pq_sig_s),
        };
        errdefer att.deinit(allocator);
        try parseJsonStringList(allocator, obj.get("tags"), &att.tags);
        try parseJsonStringList(allocator, obj.get("allow"), &att.allow);
        try parseJsonStringList(allocator, obj.get("endpoints"), &att.endpoints);
        try parseJsonStringList(allocator, obj.get("subnets"), &att.subnets);
        return att;
    }
};

pub const PolicyEntry = struct {
    id: []u8,
    src: []u8,
    dst: []u8,
    both: bool = false,
    allow: std.ArrayList([]u8) = .empty,
    expires_at: i64 = 0,
    deleted: bool = false,
    ts: i64 = 0,
    seq: u64 = 0,
    issuer_did: []u8,

    pub fn isExpired(self: *const PolicyEntry, now_sec: i64) bool {
        return self.expires_at > 0 and now_sec >= self.expires_at;
    }

    pub fn isActive(self: *const PolicyEntry, now_sec: i64) bool {
        return !self.deleted and !self.isExpired(now_sec);
    }

    pub fn deinit(self: *PolicyEntry, allocator: std.mem.Allocator) void {
        allocator.free(self.id);
        allocator.free(self.src);
        allocator.free(self.dst);
        for (self.allow.items) |s| allocator.free(s);
        self.allow.deinit(allocator);
        allocator.free(self.issuer_did);
    }
};

pub const AccessDecision = struct {
    allowed: bool,
    reason: []const u8,
};

const NodeView = struct {
    did: []const u8,
    role: config_mod.NodeRole,
    tags: []const []u8,
    allow: []const []u8,
    active: bool,
};

fn selectorMatches(sel: []const u8, node: NodeView) bool {
    if (std.mem.eql(u8, sel, "*")) return true;
    if (std.mem.eql(u8, sel, "role:admin")) return node.role == .admin;
    if (std.mem.eql(u8, sel, "role:peer")) return node.role == .peer;
    if (std.mem.eql(u8, sel, "role:relay")) return node.role == .relay;
    if (std.mem.startsWith(u8, sel, "group:")) {
        const g = sel["group:".len..];
        for (node.tags) |t| {
            if (std.mem.eql(u8, t, g)) return true;
        }
        return false;
    }
    if (std.mem.startsWith(u8, sel, "peer:")) {
        return std.mem.eql(u8, sel["peer:".len..], node.did);
    }
    return false;
}

pub const PeerEntry = struct {
    did: []u8,
    pq_pub_b64: []u8,
    pq_pub: ?[identity_mod.PQ_PUB_LEN]u8 = null,
    name: []u8,
    role: config_mod.NodeRole = .peer,
    status: PeerStatus = .trusted,
    last_seq: u64 = 0,
    last_self_update_seq: u64 = 0,
    tags: std.ArrayList([]u8) = .empty,
    allow: std.ArrayList([]u8) = .empty,
    overlay_ipv4: []u8,
    overlay_ipv6: []u8,
    endpoints: std.ArrayList([]u8) = .empty,
    subnets: std.ArrayList([]u8) = .empty,
    exit_node: bool = false,
    expires_at: i64 = 0,

    pub fn isExpired(self: *const PeerEntry, now_sec: i64) bool {
        return self.expires_at > 0 and now_sec >= self.expires_at;
    }

    pub fn isActive(self: *const PeerEntry, now_sec: i64) bool {
        return self.status == .trusted and !self.isExpired(now_sec);
    }

    pub fn matchesPqPub(self: *const PeerEntry, candidate: [identity_mod.PQ_PUB_LEN]u8) bool {
        const pinned = self.pq_pub orelse return false;
        return std.crypto.timing_safe.eql([identity_mod.PQ_PUB_LEN]u8, pinned, candidate);
    }

    pub fn pqPinB64(self: *const PeerEntry, allocator: std.mem.Allocator, out_buf: *[64]u8) ?[]const u8 {
        const pk = self.pq_pub orelse return null;
        const parsed = libself.DidKey.parse(allocator, self.did) catch return null;
        const pin = identity_mod.computePqPin(parsed.public_key, &pk);
        return std.base64.url_safe_no_pad.Encoder.encode(out_buf, &pin);
    }

    pub fn deinit(self: *PeerEntry, allocator: std.mem.Allocator) void {
        allocator.free(self.did);
        allocator.free(self.pq_pub_b64);
        allocator.free(self.name);
        for (self.tags.items) |s| allocator.free(s);
        self.tags.deinit(allocator);
        for (self.allow.items) |s| allocator.free(s);
        self.allow.deinit(allocator);
        allocator.free(self.overlay_ipv4);
        allocator.free(self.overlay_ipv6);
        for (self.endpoints.items) |s| allocator.free(s);
        self.endpoints.deinit(allocator);
        for (self.subnets.items) |s| allocator.free(s);
        self.subnets.deinit(allocator);
    }

    pub fn hasTag(self: *const PeerEntry, tag: []const u8) bool {
        for (self.tags.items) |t| {
            if (std.mem.eql(u8, t, tag)) return true;
        }
        return false;
    }

    pub fn allowsCapability(self: *const PeerEntry, cfg: *const config_mod.Config, capability: []const u8) bool {
        if (!self.isActive(compat.nowSec())) return false;
        // Enforce explicit capabilities granted in the peer's signed attestation before role shortcuts.
        if (self.allow.items.len > 0) {
            var granted = false;
            for (self.allow.items) |pat| {
                if (config_mod.capMatches(pat, capability)) {
                    granted = true;
                    break;
                }
            }
            if (!granted) return false;
        }
        if (self.role == .admin) return true;
        return cfg.allowsCapability(self.did, self.role, self.tags.items, capability);
    }
};

pub const MergeOutcome = enum {
    ignored,
    added,
    revoked,
};

pub const Roster = struct {
    allocator: std.mem.Allocator,
    self_did: []u8,
    self_pq_pub_b64: ?[]u8 = null,
    mesh_id: ?[]u8 = null,
    next_seq: u64 = 1,
    attestations: std.ArrayList(Attestation) = .empty,
    peers: std.ArrayList(PeerEntry) = .empty,
    policies: std.ArrayList(PolicyEntry) = .empty,
    trust_store: libself.TrustStore,

    pub fn init(allocator: std.mem.Allocator, self_did: []const u8) !Roster {
        return .{
            .allocator = allocator,
            .self_did = try allocator.dupe(u8, self_did),
            .trust_store = libself.TrustStore.init(allocator),
        };
    }

    pub fn initForMesh(allocator: std.mem.Allocator, self_did: []const u8, mesh_id: []const u8) !Roster {
        var r = try init(allocator, self_did);
        errdefer r.deinit();
        try r.setMeshId(mesh_id);
        return r;
    }

    pub fn setMeshId(self: *Roster, mesh_id: []const u8) !void {
        if (mesh_id.len > 0 and !wire.isStrictHex(mesh_id, 16, 16)) return error.InvalidMeshId;
        if (self.mesh_id) |old| self.allocator.free(old);
        self.mesh_id = if (mesh_id.len > 0) try self.allocator.dupe(u8, mesh_id) else null;
    }

    pub fn setSelfPqPub(self: *Roster, pq_pub_b64: []const u8) !void {
        if (self.self_pq_pub_b64) |old| self.allocator.free(old);
        self.self_pq_pub_b64 = try self.allocator.dupe(u8, pq_pub_b64);
    }

    pub fn deinit(self: *Roster) void {
        self.allocator.free(self.self_did);
        if (self.self_pq_pub_b64) |pq| self.allocator.free(pq);
        if (self.mesh_id) |mid| self.allocator.free(mid);
        for (self.attestations.items) |*a| a.deinit(self.allocator);
        self.attestations.deinit(self.allocator);
        for (self.peers.items) |*p| p.deinit(self.allocator);
        self.peers.deinit(self.allocator);
        for (self.policies.items) |*pol| pol.deinit(self.allocator);
        self.policies.deinit(self.allocator);
        self.trust_store.deinit();
    }

    pub const MAX_ATTESTATIONS: usize = 4096;
    pub const MAX_POLICIES: usize = 512;
    pub const MAX_LIST_ITEMS: usize = 64;
    pub const MAX_SEQ: u64 = (@as(u64, 1) << 52);

    pub fn loadOrInit(allocator: std.mem.Allocator, path: []const u8, self_did: []const u8) !Roster {
        // Infer 16-hex mesh_id automatically when loading from .../meshes/<16-hex>/roster.lock.
        var inferred_mid: []const u8 = "";
        if (std.fs.path.dirname(path)) |parent| {
            const base = std.fs.path.basename(parent);
            if (wire.isStrictHex(base, 16, 16)) inferred_mid = base;
        }
        return loadOrInitForMesh(allocator, path, self_did, inferred_mid);
    }

    pub fn loadOrInitForMesh(allocator: std.mem.Allocator, path: []const u8, self_did: []const u8, mesh_id: []const u8) !Roster {
        var r = try Roster.initForMesh(allocator, self_did, mesh_id);
        errdefer r.deinit();
        if (!compat.fileExists(path)) return r;

        const raw = try compat.readRegularFileNoFollow(allocator, path, 8 * 1024 * 1024);
        defer allocator.free(raw);
        if (std.mem.trim(u8, raw, " \t\r\n").len == 0) return r;

        const parsed = try std.json.parseFromSlice(std.json.Value, allocator, raw, .{});
        defer parsed.deinit();
        if (parsed.value != .object) return r;
        const arr = parsed.value.object.get("attestations") orelse return r;
        if (arr != .array) return r;

        for (arr.array.items) |item| {
            var att = Attestation.fromJsonValue(allocator, item) catch continue;
            errdefer att.deinit(allocator);
            if (r.mesh_id) |mid| {
                if (!std.mem.eql(u8, att.mesh_id, mid)) {
                    att.deinit(allocator);
                    continue;
                }
            }
            if (r.attestations.items.len >= MAX_ATTESTATIONS and att.action != .revoke) {
                att.deinit(allocator);
                continue;
            }
            if (!att.verify(allocator)) {
                att.deinit(allocator);
                continue;
            }
            if (r.attestations.items.len >= MAX_ATTESTATIONS) {
                r.evictForRevoke();
            }
            try r.attestations.append(allocator, att);
        }
        try r.rebuildState();
        return r;
    }

    pub fn save(self: *const Roster, path: []const u8) !void {
        const json = try self.toJson(self.allocator);
        defer self.allocator.free(json);
        try compat.writeFileAtomic(self.allocator, path, json, 0o600);
    }

    pub fn toJson(self: *const Roster, allocator: std.mem.Allocator) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.appendSlice(allocator, "{\"proto\":\"tw-roster/4\",\"attestations\":[");
        for (self.attestations.items, 0..) |att, i| {
            if (i > 0) try out.append(allocator, ',');
            try att.appendJson(allocator, &out);
        }
        try out.appendSlice(allocator, "]}");
        return out.toOwnedSlice(allocator);
    }

    pub const IssueParams = struct {
        action: AttestationAction,
        subject_did: []const u8,
        subject_pq_pub: ?[identity_mod.PQ_PUB_LEN]u8 = null,
        subject_name: []const u8,
        role: config_mod.NodeRole = .peer,
        tags: []const []const u8 = &.{},
        allow: []const []const u8 = &.{},
        overlay_ipv4: []const u8 = "",
        overlay_ipv6: []const u8 = "",
        endpoints: []const []const u8 = &.{},
        subnets: []const []const u8 = &.{},
        exit_node: bool = false,
        expires_at: i64 = 0,
        clear_tags: bool = false,
    };

    pub const PolicyParams = struct {
        id: []const u8,
        src: []const u8,
        dst: []const u8,
        both: bool = false,
        allow: []const []const u8,
        expires_at: i64 = 0,
    };

    pub fn issuePolicySet(self: *Roster, id: *const identity_mod.NodeIdentity, params: PolicyParams) !Attestation {
        if (self.next_seq > MAX_SEQ) return error.InvalidAttestation;
        if (!isValidPolicyId(params.id)) return error.InvalidPolicyId;
        if (!isValidSelector(params.src) or !isValidSelector(params.dst)) return error.InvalidSelector;
        if (params.allow.len == 0 or params.allow.len > MAX_LIST_ITEMS) return error.InvalidCapability;
        for (params.allow) |cap| if (!config_mod.isValidCapability(cap)) return error.InvalidCapability;

        const seq = self.next_seq;
        self.next_seq += 1;

        var att = Attestation{
            .version = 4,
            .mesh_id = try self.allocator.dupe(u8, self.mesh_id orelse ""),
            .seq = seq,
            .ts = compat.nowSec(),
            .action = .policy_set,
            .issuer_did = try self.allocator.dupe(u8, id.did),
            .issuer_pq_pub_b64 = try self.allocator.dupe(u8, id.pq_pub_b64),
            .subject_did = try self.allocator.dupe(u8, params.id),
            .subject_pq_pub_b64 = try self.allocator.dupe(u8, ""),
            .subject_name = try self.allocator.dupe(u8, ""),
            .role = .peer,
            .overlay_ipv4 = try self.allocator.dupe(u8, ""),
            .overlay_ipv6 = try self.allocator.dupe(u8, ""),
            .expires_at = params.expires_at,
            .policy_id = try self.allocator.dupe(u8, params.id),
            .policy_src = try self.allocator.dupe(u8, params.src),
            .policy_dst = try self.allocator.dupe(u8, params.dst),
            .policy_both = params.both,
            .sig_b64 = try self.allocator.dupe(u8, ""),
            .pq_sig_b64 = try self.allocator.dupe(u8, ""),
        };
        errdefer att.deinit(self.allocator);
        for (params.allow) |s| try att.allow.append(self.allocator, try self.allocator.dupe(u8, s));

        try signAndFinalize(self.allocator, id, &att);
        if (self.attestations.items.len >= MAX_ATTESTATIONS) {
            self.evictForRevoke();
            if (self.attestations.items.len >= MAX_ATTESTATIONS) return error.RosterFull;
        }
        const copy = try att.clone(self.allocator);
        try self.attestations.append(self.allocator, att);
        try self.rebuildState();
        return copy;
    }

    pub fn issuePolicyDel(self: *Roster, id: *const identity_mod.NodeIdentity, policy_id: []const u8) !Attestation {
        if (self.next_seq > MAX_SEQ) return error.InvalidAttestation;
        if (!isValidPolicyId(policy_id)) return error.InvalidPolicyId;

        const seq = self.next_seq;
        self.next_seq += 1;

        var att = Attestation{
            .version = 4,
            .mesh_id = try self.allocator.dupe(u8, self.mesh_id orelse ""),
            .seq = seq,
            .ts = compat.nowSec(),
            .action = .policy_del,
            .issuer_did = try self.allocator.dupe(u8, id.did),
            .issuer_pq_pub_b64 = try self.allocator.dupe(u8, id.pq_pub_b64),
            .subject_did = try self.allocator.dupe(u8, policy_id),
            .subject_pq_pub_b64 = try self.allocator.dupe(u8, ""),
            .subject_name = try self.allocator.dupe(u8, ""),
            .role = .peer,
            .overlay_ipv4 = try self.allocator.dupe(u8, ""),
            .overlay_ipv6 = try self.allocator.dupe(u8, ""),
            .policy_id = try self.allocator.dupe(u8, policy_id),
            .policy_src = try self.allocator.dupe(u8, ""),
            .policy_dst = try self.allocator.dupe(u8, ""),
            .sig_b64 = try self.allocator.dupe(u8, ""),
            .pq_sig_b64 = try self.allocator.dupe(u8, ""),
        };
        errdefer att.deinit(self.allocator);

        try signAndFinalize(self.allocator, id, &att);
        if (self.attestations.items.len >= MAX_ATTESTATIONS) {
            self.evictForRevoke();
            if (self.attestations.items.len >= MAX_ATTESTATIONS) return error.RosterFull;
        }
        const copy = try att.clone(self.allocator);
        try self.attestations.append(self.allocator, att);
        try self.rebuildState();
        return copy;
    }

    pub fn issue(self: *Roster, id: *const identity_mod.NodeIdentity, params: IssueParams) !Attestation {
        if (self.next_seq > MAX_SEQ) return error.InvalidAttestation;
        if (!wire.isSafeLabel(params.subject_did, 128)) return error.InvalidAttestation;
        if (params.subject_name.len > 0 and !wire.isSafePeerName(params.subject_name, 64)) return error.InvalidAttestation;
        if (params.overlay_ipv4.len > 0 and !wire.isSafeLabel(params.overlay_ipv4, 64)) return error.InvalidAttestation;
        if (params.overlay_ipv6.len > 0 and !wire.isSafeLabel(params.overlay_ipv6, 64)) return error.InvalidAttestation;
        if (params.tags.len > MAX_LIST_ITEMS or params.allow.len > MAX_LIST_ITEMS or
            params.endpoints.len > MAX_LIST_ITEMS or params.subnets.len > MAX_LIST_ITEMS)
        {
            return error.InvalidAttestation;
        }
        for (params.tags) |s| if (!wire.isSafeLabel(s, 128)) return error.InvalidAttestation;
        for (params.allow) |s| if (!wire.isSafeLabel(s, 128)) return error.InvalidAttestation;
        for (params.endpoints) |s| if (!wire.isSafeLabel(s, 128)) return error.InvalidAttestation;
        for (params.subnets) |s| if (!wire.isSafeLabel(s, 128)) return error.InvalidAttestation;

        const seq = self.next_seq;
        self.next_seq += 1;

        var ip4_buf: [16]u8 = undefined;
        var ip6_buf: [40]u8 = undefined;
        var resolved_ip4 = params.overlay_ipv4;
        var resolved_ip6 = params.overlay_ipv6;
        if (resolved_ip4.len == 0 or resolved_ip6.len == 0) {
            if (libself.DidKey.parse(self.allocator, params.subject_did)) |parsed| {
                if (resolved_ip4.len == 0) {
                    const ip4 = identity_mod.deriveOverlayIpv4(parsed.public_key, 0);
                    resolved_ip4 = std.fmt.bufPrint(&ip4_buf, "{d}.{d}.{d}.{d}", .{ ip4[0], ip4[1], ip4[2], ip4[3] }) catch "";
                }
                if (resolved_ip6.len == 0) {
                    const hex = identity_mod.shortNodeIdHex(parsed.public_key);
                    resolved_ip6 = std.fmt.bufPrint(&ip6_buf, "fd7a:115c:a1e0:{s}:{s}::1", .{ hex[0..4], hex[4..8] }) catch "";
                }
            } else |_| {}
        }

        const subject_pq_b64 = blk: {
            if (params.subject_pq_pub) |pk| {
                const sz = std.base64.standard.Encoder.calcSize(identity_mod.PQ_PUB_LEN);
                const buf = try self.allocator.alloc(u8, sz);
                _ = std.base64.standard.Encoder.encode(buf, &pk);
                break :blk buf;
            }
            if (std.mem.eql(u8, params.subject_did, id.did)) {
                break :blk try self.allocator.dupe(u8, id.pq_pub_b64);
            }
            if (self.findPeerByDid(params.subject_did)) |existing| {
                break :blk try self.allocator.dupe(u8, existing.pq_pub_b64);
            }
            break :blk try self.allocator.dupe(u8, "");
        };

        var att = Attestation{
            .version = 4,
            .mesh_id = try self.allocator.dupe(u8, self.mesh_id orelse ""),
            .seq = seq,
            .ts = compat.nowSec(),
            .action = params.action,
            .issuer_did = try self.allocator.dupe(u8, id.did),
            .issuer_pq_pub_b64 = try self.allocator.dupe(u8, id.pq_pub_b64),
            .subject_did = try self.allocator.dupe(u8, params.subject_did),
            .subject_pq_pub_b64 = subject_pq_b64,
            .subject_name = try self.allocator.dupe(u8, params.subject_name),
            .role = params.role,
            .overlay_ipv4 = try self.allocator.dupe(u8, resolved_ip4),
            .overlay_ipv6 = try self.allocator.dupe(u8, resolved_ip6),
            .exit_node = params.exit_node,
            .expires_at = params.expires_at,
            .clear_tags = params.clear_tags,
            .policy_id = try self.allocator.dupe(u8, ""),
            .policy_src = try self.allocator.dupe(u8, ""),
            .policy_dst = try self.allocator.dupe(u8, ""),
            .sig_b64 = try self.allocator.dupe(u8, ""),
            .pq_sig_b64 = try self.allocator.dupe(u8, ""),
        };
        errdefer att.deinit(self.allocator);

        for (params.tags) |s| try att.tags.append(self.allocator, try self.allocator.dupe(u8, s));
        for (params.allow) |s| try att.allow.append(self.allocator, try self.allocator.dupe(u8, s));
        for (params.endpoints) |s| try att.endpoints.append(self.allocator, try self.allocator.dupe(u8, s));
        for (params.subnets) |s| try att.subnets.append(self.allocator, try self.allocator.dupe(u8, s));

        try signAndFinalize(self.allocator, id, &att);

        if (self.attestations.items.len >= MAX_ATTESTATIONS) {
            self.evictForRevoke();
            if (self.attestations.items.len >= MAX_ATTESTATIONS) return error.RosterFull;
        }
        const copy = try att.clone(self.allocator);
        try self.attestations.append(self.allocator, att);
        try self.rebuildState();
        return copy;
    }

    fn signAndFinalize(allocator: std.mem.Allocator, id: *const identity_mod.NodeIdentity, att: *Attestation) !void {
        const msg = try att.signingBytes(allocator);
        defer allocator.free(msg);
        const hsig = try id.signHybrid(msg);

        var b64_buf: [128]u8 = undefined;
        const b64 = std.base64.standard.Encoder.encode(&b64_buf, &hsig.ed25519);
        allocator.free(att.sig_b64);
        att.sig_b64 = try allocator.dupe(u8, b64);

        const pq_sz = std.base64.standard.Encoder.calcSize(identity_mod.PQ_SIG_LEN);
        const pq_b64 = try allocator.alloc(u8, pq_sz);
        _ = std.base64.standard.Encoder.encode(pq_b64, &hsig.mldsa65);
        allocator.free(att.pq_sig_b64);
        att.pq_sig_b64 = pq_b64;
    }

    fn isProtectedFromEviction(self: *const Roster, idx: usize) bool {
        if (idx == 0) return true;
        const att = &self.attestations.items[idx];
        if (att.action == .revoke or att.action == .policy_del) return true;
        if (att.action == .trust) {
            // Never evict an active admin's trust attestation or any issuer referenced by another attestation.
            if (self.findPeerByDid(att.subject_did)) |p| {
                if (p.role == .admin and p.status != .revoked) return true;
            }
            for (self.attestations.items, 0..) |other, oi| {
                if (oi != idx and std.mem.eql(u8, other.issuer_did, att.subject_did)) return true;
            }
        }
        if (att.action == .update and !std.mem.eql(u8, att.issuer_did, att.subject_did)) {
            // Protect the latest non-self admin update (demotions, promotions, capability/lease narrowing) while subject is unrevoked.
            const subj_revoked = if (self.findPeerByDid(att.subject_did)) |p| p.status == .revoked else false;
            if (!subj_revoked) {
                var superseded = false;
                for (self.attestations.items, 0..) |newer, ni| {
                    if (ni != idx and newer.action == .update and
                        !std.mem.eql(u8, newer.issuer_did, newer.subject_did) and
                        std.mem.eql(u8, newer.subject_did, att.subject_did) and
                        newer.seq > att.seq)
                    {
                        superseded = true;
                        break;
                    }
                }
                if (!superseded) return true;
            }
        }
        return false;
    }

    fn evictForRevoke(self: *Roster) void {
        const now_sec = compat.nowSec();
        // 1. Prefer evicting non-admin self-updates.
        for (self.attestations.items, 0..) |existing, idx| {
            if (idx > 0 and existing.action == .update and std.mem.eql(u8, existing.issuer_did, existing.subject_did)) {
                const is_adm = if (self.findPeerByDid(existing.issuer_did)) |p| p.role == .admin else false;
                if (!is_adm) {
                    var old = self.attestations.orderedRemove(idx);
                    old.deinit(self.allocator);
                    return;
                }
            }
        }
        // 2. Evict superseded updates or superseded policy_set entries.
        for (self.attestations.items, 0..) |existing, idx| {
            if (self.isProtectedFromEviction(idx)) continue;
            if (existing.action == .update or existing.action == .policy_set) {
                for (self.attestations.items, 0..) |newer, ni| {
                    if (ni != idx and newer.seq > existing.seq and
                        ((existing.action == .update and newer.action == .update and
                            !std.mem.eql(u8, newer.issuer_did, newer.subject_did) and
                            std.mem.eql(u8, newer.subject_did, existing.subject_did)) or
                            (existing.action == .policy_set and newer.action.isPolicy() and std.mem.eql(u8, newer.policy_id, existing.policy_id))))
                    {
                        var old = self.attestations.orderedRemove(idx);
                        old.deinit(self.allocator);
                        return;
                    }
                }
            }
        }
        // 3. Evict expired non-protected leases.
        for (self.attestations.items, 0..) |existing, idx| {
            if (!self.isProtectedFromEviction(idx) and existing.expires_at > 0 and now_sec >= existing.expires_at) {
                var old = self.attestations.orderedRemove(idx);
                old.deinit(self.allocator);
                return;
            }
        }
        // 4. Fallback: oldest unprotected attestation (never founder, active admin trust, referenced issuer trust, revoke, or policy_del).
        for (self.attestations.items, 0..) |_, idx| {
            if (!self.isProtectedFromEviction(idx)) {
                var old = self.attestations.orderedRemove(idx);
                old.deinit(self.allocator);
                return;
            }
        }
    }

    pub fn mergeAttestation(self: *Roster, incoming: *const Attestation, trust_issuer_bootstrap: bool) !MergeOutcome {
        return self.mergeAttestationScoped(incoming, trust_issuer_bootstrap, null);
    }

    pub const MAX_VERIFIES_PER_MERGE: usize = 512;

    pub fn mergeAttestationScoped(
        self: *Roster,
        incoming: *const Attestation,
        trust_issuer_bootstrap: bool,
        bootstrap_issuer_did: ?[]const u8,
    ) !MergeOutcome {
        return self.mergeAttestationScopedWithCache(incoming, trust_issuer_bootstrap, bootstrap_issuer_did, null, null, null, false);
    }

    fn mergeAttestationScopedWithCache(
        self: *Roster,
        incoming: *const Attestation,
        trust_issuer_bootstrap: bool,
        bootstrap_issuer_did: ?[]const u8,
        verify_state: ?*u8,
        verify_budget: ?*usize,
        budget_exhausted: ?*bool,
        defer_rebuild: bool,
    ) !MergeOutcome {
        if (incoming.seq > MAX_SEQ) return .ignored;
        if (incoming.ts > compat.nowSec() + 86_400) return .ignored;
        const is_self_update = incoming.action == .update and std.mem.eql(u8, incoming.issuer_did, incoming.subject_did);
        const issuer_is_admin = blk: {
            if (self.findPeerByDid(incoming.issuer_did)) |iss| {
                break :blk iss.role == .admin and iss.status != .revoked;
            }
            break :blk std.mem.eql(u8, incoming.issuer_did, self.self_did);
        };
        if (!(is_self_update and !issuer_is_admin)) {
            if (incoming.seq > MAX_SEQ - 1_000_000) return .ignored;
            if (!trust_issuer_bootstrap and self.attestations.items.len > 0 and incoming.seq > self.next_seq + 100_000) return .ignored;
        }
        if (self.mesh_id) |mid| {
            if (!std.mem.eql(u8, incoming.mesh_id, mid)) return .ignored;
        }

        // Deduplicate and authorize before running expensive ML-DSA-65 signature verification.
        for (self.attestations.items) |existing| {
            if (existing.seq == incoming.seq and
                existing.action == incoming.action and
                std.mem.eql(u8, existing.issuer_did, incoming.issuer_did) and
                std.mem.eql(u8, existing.subject_did, incoming.subject_did))
            {
                return .ignored;
            }
        }

        const bootstrap_ok = trust_issuer_bootstrap and
            (bootstrap_issuer_did == null or std.mem.eql(u8, incoming.issuer_did, bootstrap_issuer_did.?));
        const issuer_allowed = bootstrap_ok or self.isAuthorizedIssuer(incoming.issuer_did, incoming.issuer_pq_pub_b64, incoming.subject_did, incoming.action, incoming.role);
        if (!issuer_allowed) return .ignored;

        if (verify_state) |vs| {
            if (vs.* == 2) return .ignored;
            if (vs.* == 0) {
                if (verify_budget) |vb| {
                    if (vb.* == 0) {
                        if (budget_exhausted) |ex| ex.* = true;
                        return .ignored;
                    }
                    vb.* -= 1;
                }
                if (!incoming.verify(self.allocator)) {
                    vs.* = 2;
                    return .ignored;
                }
                vs.* = 1;
            }
        } else {
            if (!incoming.verify(self.allocator)) return .ignored;
        }

        // Compact non-admin self-updates in-place without advancing next_seq.
        if (is_self_update and !issuer_is_admin) {
            if (self.findPeerByDid(incoming.subject_did) == null) return .ignored;
            for (self.attestations.items, 0..) |existing, idx| {
                if (existing.action == .update and
                    std.mem.eql(u8, existing.issuer_did, incoming.issuer_did) and
                    std.mem.eql(u8, existing.subject_did, incoming.subject_did))
                {
                    if (incoming.seq <= existing.seq) return .ignored;
                    const cloned = try incoming.clone(self.allocator);
                    self.attestations.items[idx].deinit(self.allocator);
                    self.attestations.items[idx] = cloned;
                    if (!defer_rebuild) try self.rebuildState();
                    return .added;
                }
            }
            if (self.attestations.items.len >= MAX_ATTESTATIONS) return .ignored;
            const cloned = try incoming.clone(self.allocator);
            try self.attestations.append(self.allocator, cloned);
            if (!defer_rebuild) try self.rebuildState();
            return .added;
        }

        // Keep total attestations <= MAX_ATTESTATIONS so gossip snapshots are never dropped.
        if (self.attestations.items.len >= MAX_ATTESTATIONS) {
            if (incoming.action != .revoke) return .ignored;
            self.evictForRevoke();
            if (self.attestations.items.len >= MAX_ATTESTATIONS) return .ignored;
        }

        const cloned = try incoming.clone(self.allocator);
        if (issuer_is_admin and cloned.seq >= self.next_seq and cloned.seq < MAX_SEQ) self.next_seq = cloned.seq + 1;
        try self.attestations.append(self.allocator, cloned);
        if (!defer_rebuild) try self.rebuildState();
        return if (incoming.action == .revoke) .revoked else .added;
    }

    pub const MergeJsonResult = struct {
        added: usize,
        revoked_dids: std.ArrayList([]u8),
        truncated: bool = false,
    };

    pub fn mergeJson(self: *Roster, raw: []const u8, trust_issuer_bootstrap: bool) !MergeJsonResult {
        return self.mergeJsonScoped(raw, trust_issuer_bootstrap, null);
    }

    pub fn mergeJsonScoped(
        self: *Roster,
        raw: []const u8,
        trust_issuer_bootstrap: bool,
        bootstrap_issuer_did: ?[]const u8,
    ) !MergeJsonResult {
        const parsed = try std.json.parseFromSlice(std.json.Value, self.allocator, raw, .{});
        defer parsed.deinit();
        return self.mergeJsonValueScoped(parsed.value, trust_issuer_bootstrap, bootstrap_issuer_did);
    }

    pub fn mergeJsonValueScoped(
        self: *Roster,
        val: std.json.Value,
        trust_issuer_bootstrap: bool,
        bootstrap_issuer_did: ?[]const u8,
    ) !MergeJsonResult {
        var revoked_dids: std.ArrayList([]u8) = .empty;
        errdefer {
            for (revoked_dids.items) |s| self.allocator.free(s);
            revoked_dids.deinit(self.allocator);
        }
        var added: usize = 0;

        if (val != .object) return .{ .added = 0, .revoked_dids = revoked_dids };
        const arr = val.object.get("attestations") orelse return .{ .added = 0, .revoked_dids = revoked_dids };
        if (arr != .array) return .{ .added = 0, .revoked_dids = revoked_dids };
        if (arr.array.items.len > MAX_ATTESTATIONS) return .{ .added = 0, .revoked_dids = revoked_dids };

        var parsed_atts: std.ArrayList(Attestation) = .empty;
        defer {
            for (parsed_atts.items) |*a| a.deinit(self.allocator);
            parsed_atts.deinit(self.allocator);
        }
        for (arr.array.items) |item| {
            var att = Attestation.fromJsonValue(self.allocator, item) catch continue;
            // Pre-deduplicate self-updates per (issuer, subject), keeping only the highest seq.
            if (att.action == .update and std.mem.eql(u8, att.issuer_did, att.subject_did)) {
                var replaced = false;
                for (parsed_atts.items) |*prev| {
                    if (prev.action == .update and
                        std.mem.eql(u8, prev.issuer_did, att.issuer_did) and
                        std.mem.eql(u8, prev.subject_did, att.subject_did))
                    {
                        if (att.seq > prev.seq) {
                            prev.deinit(self.allocator);
                            prev.* = att;
                        } else {
                            att.deinit(self.allocator);
                        }
                        replaced = true;
                        break;
                    }
                }
                if (replaced) continue;
            }
            try parsed_atts.append(self.allocator, att);
        }

        const verify_cache = try self.allocator.alloc(u8, parsed_atts.items.len);
        defer self.allocator.free(verify_cache);
        @memset(verify_cache, 0);
        // Active initial joins authenticated to the invite's inviter_did+PQ pin may verify a full roster snapshot.
        var verify_budget: usize = if (trust_issuer_bootstrap and self.attestations.items.len == 0) MAX_ATTESTATIONS else MAX_VERIFIES_PER_MERGE;
        var budget_exhausted = false;

        // When joining an inviter who was itself enrolled by a mesh founder (e.g. gate -> tron -> lama),
        // allow bootstrapping from the founder's root attestations once the authenticated inviter appears in the chain.
        var effective_bootstrap_did = bootstrap_issuer_did;
        if (trust_issuer_bootstrap and self.attestations.items.len == 0 and parsed_atts.items.len > 0) {
            if (bootstrap_issuer_did) |inv_did| {
                var founder_did_opt: ?[]const u8 = null;
                for (parsed_atts.items) |att| {
                    if (self.mesh_id) |mid| {
                        if (!std.mem.eql(u8, att.mesh_id, mid)) continue;
                    }
                    founder_did_opt = att.issuer_did;
                    break;
                }
                if (founder_did_opt) |founder_did| {
                    if (!std.mem.eql(u8, founder_did, inv_did)) {
                        var inviter_in_chain = false;
                        for (parsed_atts.items, 0..) |*att, idx| {
                            if (self.mesh_id) |mid| {
                                if (!std.mem.eql(u8, att.mesh_id, mid)) continue;
                            }
                            if (std.mem.eql(u8, att.issuer_did, inv_did) and verify_budget > 0) {
                                verify_budget -= 1;
                                if (att.verify(self.allocator)) {
                                    verify_cache[idx] = 1;
                                    inviter_in_chain = true;
                                    break;
                                } else {
                                    verify_cache[idx] = 2;
                                }
                            }
                        }
                        if (inviter_in_chain) effective_bootstrap_did = founder_did;
                    }
                }
            }
        }

        // Apply revocations and admin role-updates with immediate rebuildState so demoted/revoked issuers cannot escalate,
        // while batching rebuildState for bulk trust/self-update/policy attestations.
        for (0..3) |_| {
            var rev_added: usize = 0;
            for (parsed_atts.items, 0..) |*att, idx| {
                if (att.action != .revoke) continue;
                const outcome = try self.mergeAttestationScopedWithCache(att, trust_issuer_bootstrap, effective_bootstrap_did, &verify_cache[idx], &verify_budget, &budget_exhausted, false);
                if (outcome == .revoked) {
                    added += 1;
                    rev_added += 1;
                    try revoked_dids.append(self.allocator, try self.allocator.dupe(u8, att.subject_did));
                    if (effective_bootstrap_did) |bd| {
                        if (std.mem.eql(u8, bd, att.subject_did)) effective_bootstrap_did = null;
                    }
                }
            }

            var role_upd_added: usize = 0;
            for (parsed_atts.items, 0..) |*att, idx| {
                if (att.action != .update or std.mem.eql(u8, att.issuer_did, att.subject_did)) continue;
                const outcome = try self.mergeAttestationScopedWithCache(att, trust_issuer_bootstrap, effective_bootstrap_did, &verify_cache[idx], &verify_budget, &budget_exhausted, false);
                if (outcome == .added) {
                    added += 1;
                    role_upd_added += 1;
                    if (effective_bootstrap_did) |bd| {
                        if (self.findPeerByDid(bd)) |bp| {
                            if (bp.role == .peer or !bp.isActive(compat.nowSec())) effective_bootstrap_did = null;
                        }
                    }
                }
            }

            var nonrev_added: usize = 0;
            for (parsed_atts.items, 0..) |*att, idx| {
                if (att.action == .revoke) continue;
                if (att.action == .update and !std.mem.eql(u8, att.issuer_did, att.subject_did)) continue;
                const outcome = try self.mergeAttestationScopedWithCache(att, trust_issuer_bootstrap, effective_bootstrap_did, &verify_cache[idx], &verify_budget, &budget_exhausted, true);
                if (outcome == .added) {
                    added += 1;
                    nonrev_added += 1;
                }
            }
            if (nonrev_added > 0) try self.rebuildState();
            if (rev_added == 0 and role_upd_added == 0 and nonrev_added == 0) break;
        }
        return .{ .added = added, .revoked_dids = revoked_dids, .truncated = budget_exhausted };
    }

    fn isAuthorizedIssuer(
        self: *const Roster,
        issuer_did: []const u8,
        issuer_pq_pub_b64: []const u8,
        subject_did: []const u8,
        action: AttestationAction,
        target_role: config_mod.NodeRole,
    ) bool {
        if (action.isPolicy()) {
            if (std.mem.eql(u8, issuer_did, self.self_did)) {
                if (self.self_pq_pub_b64) |spq| {
                    if (!std.mem.eql(u8, spq, issuer_pq_pub_b64)) return false;
                }
                if (self.findPeerByDid(self.self_did)) |me| {
                    return me.role == .admin and me.isActive(compat.nowSec());
                }
                return true;
            }
            const p = self.findPeerByDid(issuer_did) orelse return false;
            if (!p.isActive(compat.nowSec())) return false;
            if (p.pq_pub_b64.len == 0 or !std.mem.eql(u8, p.pq_pub_b64, issuer_pq_pub_b64)) return false;
            return p.role == .admin;
        }
        if (std.mem.eql(u8, issuer_did, self.self_did)) {
            if (self.self_pq_pub_b64) |spq| {
                return std.mem.eql(u8, spq, issuer_pq_pub_b64);
            }
            return true;
        }
        const p = self.findPeerByDid(issuer_did) orelse return false;
        if (!p.isActive(compat.nowSec())) return false;
        if (p.pq_pub_b64.len == 0 or !std.mem.eql(u8, p.pq_pub_b64, issuer_pq_pub_b64)) return false;
        // Active peers may self-update their own endpoints only; role/trust/revoke require admin.
        if (action == .update and std.mem.eql(u8, issuer_did, subject_did)) {
            return true;
        }
        if (p.role == .admin) return true;
        // A relay that bootstrapped this mesh may enroll ONLY the very first admin (when none exists yet).
        if (p.role == .relay and self.attestations.items.len > 0 and std.mem.eql(u8, self.attestations.items[0].issuer_did, issuer_did)) {
            if (self.hasAnyAdmin()) return false;
            return action == .trust and target_role == .admin;
        }
        return false;
    }

    pub fn hasAnyAdmin(self: *const Roster) bool {
        for (self.peers.items) |p| {
            if (p.role == .admin and p.status != .revoked) return true;
        }
        return false;
    }

    pub fn isTrustedDid(self: *const Roster, did: []const u8) bool {
        if (std.mem.eql(u8, did, self.self_did)) return true;
        if (self.findPeerByDid(did)) |p| return p.isActive(compat.nowSec());
        return false;
    }

    pub fn isRevokedDid(self: *const Roster, did: []const u8) bool {
        if (self.findPeerByDid(did)) |p| return p.status == .revoked;
        return false;
    }

    pub fn isExpiredDid(self: *const Roster, did: []const u8) bool {
        if (self.findPeerByDid(did)) |p| return p.status == .trusted and p.isExpired(compat.nowSec());
        return false;
    }

    pub fn findPeerByDid(self: *const Roster, did: []const u8) ?*const PeerEntry {
        for (self.peers.items) |*p| {
            if (std.mem.eql(u8, p.did, did)) return p;
        }
        return null;
    }

    pub fn findPeerByDidMut(self: *Roster, did: []const u8) ?*PeerEntry {
        for (self.peers.items) |*p| {
            if (std.mem.eql(u8, p.did, did)) return p;
        }
        return null;
    }

    pub fn findPeer(self: *const Roster, query: []const u8) ?*const PeerEntry {
        if (query.len == 0) return null;
        for (self.peers.items) |*p| {
            if (std.mem.eql(u8, p.name, query) or std.mem.eql(u8, p.did, query)) return p;
        }
        // Unique case-insensitive name prefix match (e.g. "nov" -> "nova").
        var prefix_match: ?*const PeerEntry = null;
        var prefix_count: usize = 0;
        for (self.peers.items) |*p| {
            if (p.name.len >= query.len and std.ascii.eqlIgnoreCase(p.name[0..query.len], query)) {
                prefix_match = p;
                prefix_count += 1;
            }
        }
        if (prefix_count == 1) return prefix_match;

        for (self.peers.items) |*p| {
            if (std.mem.startsWith(u8, p.did, query)) return p;
        }
        return null;
    }

    pub fn suggestPeer(self: *const Roster, query: []const u8) ?[]const u8 {
        if (query.len == 0 or query.len > 32) return null;
        var best: ?[]const u8 = null;
        var best_dist: usize = 3;
        for (self.peers.items) |p| {
            if (p.name.len == 0 or p.name.len > 32) continue;
            const d = peerEditDistance(query, p.name);
            if (d < best_dist) {
                best_dist = d;
                best = p.name;
            }
        }
        return best;
    }

    pub fn findPolicy(self: *const Roster, id: []const u8) ?*const PolicyEntry {
        for (self.policies.items) |*pol| {
            if (std.mem.eql(u8, pol.id, id)) return pol;
        }
        return null;
    }

    fn resolveNodeView(self: *const Roster, cfg: *const config_mod.Config, did: []const u8) ?NodeView {
        if (self.findPeerByDid(did)) |p| {
            return .{
                .did = p.did,
                .role = p.role,
                .tags = p.tags.items,
                .allow = p.allow.items,
                .active = p.isActive(compat.nowSec()),
            };
        }
        if (std.mem.eql(u8, did, self.self_did)) {
            return .{
                .did = self.self_did,
                .role = cfg.node_role,
                .tags = cfg.tags.items,
                .allow = &.{},
                .active = true,
            };
        }
        return null;
    }

    /// Evaluate directional access from `src_did` to `dst_did` for `capability`.
    pub fn evaluateAccess(
        self: *const Roster,
        cfg: *const config_mod.Config,
        src_did: []const u8,
        dst_did: []const u8,
        capability: []const u8,
    ) AccessDecision {
        const src = self.resolveNodeView(cfg, src_did) orelse return .{ .allowed = false, .reason = "unknown-src" };
        const dst = self.resolveNodeView(cfg, dst_did) orelse return .{ .allowed = false, .reason = "unknown-dst" };
        if (!src.active) return .{ .allowed = false, .reason = "inactive-peer" };
        if (!dst.active) return .{ .allowed = false, .reason = "inactive-dst" };
        if (dst.role == .relay and !std.mem.startsWith(u8, capability, "expose:")) {
            return .{ .allowed = false, .reason = "relay-deny" };
        }
        if (src.allow.len > 0) {
            var granted = false;
            for (src.allow) |pat| {
                if (config_mod.capMatches(pat, capability)) {
                    granted = true;
                    break;
                }
            }
            if (!granted) return .{ .allowed = false, .reason = "peer-allow-deny" };
        }

        const now_sec = compat.nowSec();
        var matched_policy: ?[]const u8 = null;
        if (self.policies.items.len == 0) {
            if (src.role == .admin) {
                matched_policy = "admin-all (default)";
            } else {
                return .{ .allowed = false, .reason = "default-deny" };
            }
        } else {
            for (self.policies.items) |*pol| {
                if (!pol.isActive(now_sec)) continue;
                const fwd = selectorMatches(pol.src, src) and selectorMatches(pol.dst, dst);
                const rev = pol.both and selectorMatches(pol.dst, src) and selectorMatches(pol.src, dst);
                if (!fwd and !rev) continue;
                for (pol.allow.items) |pat| {
                    if (config_mod.capMatches(pat, capability)) {
                        matched_policy = pol.id;
                        break;
                    }
                }
                if (matched_policy != null) break;
            }
            if (matched_policy == null) return .{ .allowed = false, .reason = "no-matching-policy" };
        }

        // Local `knot.acl` on this host acts as a tighten-only cap for inbound non-admin traffic.
        if (std.mem.eql(u8, dst_did, self.self_did) and cfg.acls.items.len > 0) {
            if (!cfg.allowsCapability(src.did, src.role, src.tags, capability)) {
                return .{ .allowed = false, .reason = "local-acl-deny" };
            }
        }
        return .{ .allowed = true, .reason = matched_policy.? };
    }

    pub fn allowsInbound(self: *const Roster, cfg: *const config_mod.Config, src_did: []const u8, capability: []const u8) bool {
        return self.evaluateAccess(cfg, src_did, self.self_did, capability).allowed;
    }

    fn isNewerPolicy(att: *const Attestation, existing: *const PolicyEntry) bool {
        if (att.seq != existing.seq) return att.seq > existing.seq;
        if (att.ts != existing.ts) return att.ts > existing.ts;
        return std.mem.order(u8, att.issuer_did, existing.issuer_did) == .gt;
    }

    fn rebuildState(self: *Roster) !void {
        for (self.peers.items) |*p| p.deinit(self.allocator);
        self.peers.clearRetainingCapacity();
        for (self.policies.items) |*pol| pol.deinit(self.allocator);
        self.policies.clearRetainingCapacity();

        // Reset TrustStore to stay in lockstep with signed roster state.
        self.trust_store.deinit();
        self.trust_store = libself.TrustStore.init(self.allocator);

        var bootstrap_did: ?[]const u8 = null;
        var bootstrap_pq: ?[]const u8 = null;
        for (self.attestations.items) |att| {
            if (self.mesh_id) |mid| {
                if (!std.mem.eql(u8, att.mesh_id, mid)) continue;
            }
            bootstrap_did = att.issuer_did;
            bootstrap_pq = att.issuer_pq_pub_b64;
            break;
        }
        const now_sec = compat.nowSec();

        for (self.attestations.items) |att| {
            if (self.mesh_id) |mid| {
                if (!std.mem.eql(u8, att.mesh_id, mid)) continue;
            }
            const is_bootstrap = bootstrap_did != null and
                std.mem.eql(u8, att.issuer_did, bootstrap_did.?) and
                (bootstrap_pq == null or std.mem.eql(u8, att.issuer_pq_pub_b64, bootstrap_pq.?)) and
                !self.isRevokedDid(att.issuer_did);
            const bootstrap_relay_ok = blk: {
                if (!is_bootstrap) break :blk false;
                if (att.action.isPolicy()) {
                    if (self.findPeerByDid(att.issuer_did)) |bp| {
                        if (bp.role != .admin or !bp.isActive(now_sec)) break :blk false;
                    }
                    break :blk true;
                }
                if (self.findPeerByDid(att.issuer_did)) |bp| {
                    if (!bp.isActive(now_sec)) break :blk false;
                    if (bp.role == .peer) break :blk false;
                    if (bp.role == .relay) {
                        if (self.hasAnyAdmin()) break :blk false;
                        if (att.action != .trust or att.role != .admin) break :blk false;
                    }
                }
                break :blk true;
            };
            const allowed = bootstrap_relay_ok or self.isAuthorizedIssuer(att.issuer_did, att.issuer_pq_pub_b64, att.subject_did, att.action, att.role);
            if (!allowed) continue;

            if (att.action.isPolicy()) {
                if (att.seq >= self.next_seq and att.seq < MAX_SEQ) self.next_seq = att.seq + 1;
                var pol_ptr: ?*PolicyEntry = null;
                for (self.policies.items) |*pol| {
                    if (std.mem.eql(u8, pol.id, att.policy_id)) {
                        pol_ptr = pol;
                        break;
                    }
                }
                if (pol_ptr == null) {
                    if (self.policies.items.len >= MAX_POLICIES) continue;
                    var entry = PolicyEntry{
                        .id = try self.allocator.dupe(u8, att.policy_id),
                        .src = try self.allocator.dupe(u8, att.policy_src),
                        .dst = try self.allocator.dupe(u8, att.policy_dst),
                        .both = att.policy_both,
                        .expires_at = att.expires_at,
                        .deleted = (att.action == .policy_del),
                        .ts = att.ts,
                        .seq = att.seq,
                        .issuer_did = try self.allocator.dupe(u8, att.issuer_did),
                    };
                    errdefer entry.deinit(self.allocator);
                    try copyStringList(self.allocator, &entry.allow, att.allow.items);
                    try self.policies.append(self.allocator, entry);
                } else {
                    const pol = pol_ptr.?;
                    if (isNewerPolicy(&att, pol)) {
                        pol.ts = att.ts;
                        pol.seq = att.seq;
                        self.allocator.free(pol.issuer_did);
                        pol.issuer_did = try self.allocator.dupe(u8, att.issuer_did);
                        pol.deleted = (att.action == .policy_del);
                        if (att.action == .policy_set) {
                            self.allocator.free(pol.src);
                            pol.src = try self.allocator.dupe(u8, att.policy_src);
                            self.allocator.free(pol.dst);
                            pol.dst = try self.allocator.dupe(u8, att.policy_dst);
                            pol.both = att.policy_both;
                            pol.expires_at = att.expires_at;
                            try replaceStringList(self.allocator, &pol.allow, att.allow.items);
                        }
                    }
                }
                continue;
            }

            const is_self_update = att.action == .update and std.mem.eql(u8, att.issuer_did, att.subject_did);
            const issuer_is_admin = blk: {
                if (self.findPeerByDid(att.issuer_did)) |iss| {
                    break :blk iss.role == .admin and iss.isActive(now_sec);
                }
                break :blk (self.peers.items.len == 0 and is_bootstrap) or std.mem.eql(u8, att.issuer_did, self.self_did);
            };

            if ((issuer_is_admin or bootstrap_relay_ok) and att.seq >= self.next_seq and att.seq < MAX_SEQ) {
                self.next_seq = att.seq + 1;
            }

            var entry_ptr: ?*PeerEntry = null;
            for (self.peers.items) |*p| {
                if (std.mem.eql(u8, p.did, att.subject_did)) {
                    entry_ptr = p;
                    break;
                }
            }
            if (entry_ptr == null) {
                if (is_self_update and !issuer_is_admin) continue;
                try self.peers.append(self.allocator, .{
                    .did = try self.allocator.dupe(u8, att.subject_did),
                    .pq_pub_b64 = try self.allocator.dupe(u8, att.subject_pq_pub_b64),
                    .pq_pub = decodePqPubB64(att.subject_pq_pub_b64),
                    .name = try self.allocator.dupe(u8, att.subject_name),
                    .role = att.role,
                    .status = if (att.action == .revoke) .revoked else .trusted,
                    .last_seq = att.seq,
                    .overlay_ipv4 = try normalizeOverlayIpv4(self.allocator, att.overlay_ipv4),
                    .overlay_ipv6 = try self.allocator.dupe(u8, att.overlay_ipv6),
                    .exit_node = att.exit_node,
                    .expires_at = att.expires_at,
                });
                entry_ptr = &self.peers.items[self.peers.items.len - 1];
                try copyStringList(self.allocator, &entry_ptr.?.tags, att.tags.items);
                try copyStringList(self.allocator, &entry_ptr.?.allow, att.allow.items);
                try copyStringList(self.allocator, &entry_ptr.?.endpoints, att.endpoints.items);
                try copyStringList(self.allocator, &entry_ptr.?.subnets, att.subnets.items);
                continue;
            }

            const p = entry_ptr.?;
            // Revocation always wins regardless of subsequent trust/update attestations.
            if (att.action == .revoke) {
                p.status = .revoked;
                if (att.seq > p.last_seq) p.last_seq = att.seq;
                continue;
            }
            if (p.status == .revoked) continue;

            // Non-admin self-updates refresh IPv4-literal endpoints only using an isolated sequence counter.
            if (is_self_update and !issuer_is_admin) {
                if (att.seq > p.last_self_update_seq) {
                    p.last_self_update_seq = att.seq;
                    if (att.endpoints.items.len > 0) {
                        var literal_eps: std.ArrayList([]u8) = .empty;
                        defer literal_eps.deinit(self.allocator);
                        for (att.endpoints.items) |ep| {
                            const hp = wire.parseHostPort(ep, 7443) catch continue;
                            if (hp.port == 0) continue;
                            if (wire.parseIpv4Literal(hp.host) == null) continue;
                            try literal_eps.append(self.allocator, ep);
                        }
                        if (literal_eps.items.len > 0) try replaceStringList(self.allocator, &p.endpoints, literal_eps.items);
                    }
                }
                continue;
            }

            if (att.seq > p.last_seq) {
                p.last_seq = att.seq;
                if (att.subject_pq_pub_b64.len > 0) {
                    self.allocator.free(p.pq_pub_b64);
                    p.pq_pub_b64 = try self.allocator.dupe(u8, att.subject_pq_pub_b64);
                    p.pq_pub = decodePqPubB64(att.subject_pq_pub_b64);
                }
                if (att.subject_name.len > 0) {
                    self.allocator.free(p.name);
                    p.name = try self.allocator.dupe(u8, att.subject_name);
                }
                p.role = att.role;
                if (att.overlay_ipv4.len > 0) {
                    self.allocator.free(p.overlay_ipv4);
                    p.overlay_ipv4 = try normalizeOverlayIpv4(self.allocator, att.overlay_ipv4);
                }
                if (att.overlay_ipv6.len > 0) {
                    self.allocator.free(p.overlay_ipv6);
                    p.overlay_ipv6 = try self.allocator.dupe(u8, att.overlay_ipv6);
                }
                p.exit_node = att.exit_node;
                p.expires_at = att.expires_at;
                if (att.clear_tags) {
                    try replaceStringList(self.allocator, &p.tags, att.tags.items);
                } else if (att.tags.items.len > 0) {
                    try replaceStringList(self.allocator, &p.tags, att.tags.items);
                }
                if (att.allow.items.len > 0) try replaceStringList(self.allocator, &p.allow, att.allow.items);
                if (att.endpoints.items.len > 0) try replaceStringList(self.allocator, &p.endpoints, att.endpoints.items);
                if (att.subnets.items.len > 0) try replaceStringList(self.allocator, &p.subnets, att.subnets.items);
            }
        }

        // Sync active trusted peers into libself.TrustStore.
        for (self.peers.items) |p| {
            if (!p.isActive(now_sec)) continue;
            if (p.name.len > 0) self.trust_store.pin(p.name, p.did) catch {};
            self.trust_store.pin(p.did, p.did) catch {};
        }
    }
};

fn peerEditDistance(a: []const u8, b: []const u8) usize {
    if (a.len == 0) return b.len;
    if (b.len == 0) return a.len;
    var prev: [33]usize = undefined;
    var curr: [33]usize = undefined;
    for (0..b.len + 1) |j| prev[j] = j;
    for (a, 0..) |ca, i| {
        curr[0] = i + 1;
        for (b, 0..) |cb, j| {
            const cost: usize = if (std.ascii.toLower(ca) == std.ascii.toLower(cb)) 0 else 1;
            const del = prev[j + 1] + 1;
            const ins = curr[j] + 1;
            const sub = prev[j] + cost;
            curr[j + 1] = @min(@min(del, ins), sub);
        }
        prev = curr;
    }
    return prev[b.len];
}

fn decodePqPubB64(b64: []const u8) ?[identity_mod.PQ_PUB_LEN]u8 {
    if (b64.len == 0) return null;
    const dec_len = std.base64.standard.Decoder.calcSizeForSlice(b64) catch return null;
    if (dec_len != identity_mod.PQ_PUB_LEN) return null;
    var out: [identity_mod.PQ_PUB_LEN]u8 = undefined;
    std.base64.standard.Decoder.decode(&out, b64) catch return null;
    return out;
}

fn normalizeOverlayIpv4(allocator: std.mem.Allocator, ip: []const u8) ![]u8 {
    if (std.mem.startsWith(u8, ip, "100.96.")) {
        return std.fmt.allocPrint(allocator, "100.100.{s}", .{ip["100.96.".len..]});
    }
    return allocator.dupe(u8, ip);
}

fn getJsonStr(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = obj.get(key) orelse return null;
    if (v != .string) return null;
    return v.string;
}

fn appendJsonStringList(allocator: std.mem.Allocator, out: *std.ArrayList(u8), items: []const []u8) !void {
    try out.append(allocator, '[');
    for (items, 0..) |s, i| {
        if (i > 0) try out.append(allocator, ',');
        try wire.jsonEscapeAppend(allocator, out, s);
    }
    try out.append(allocator, ']');
}

fn parseJsonStringList(allocator: std.mem.Allocator, val: ?std.json.Value, dst: *std.ArrayList([]u8)) !void {
    const v = val orelse return;
    if (v != .array) return;
    if (v.array.items.len > Roster.MAX_LIST_ITEMS) return error.InvalidAttestation;
    for (v.array.items) |item| {
        if (item == .string) {
            if (!wire.isSafeLabel(item.string, 128)) return error.InvalidAttestation;
            try dst.append(allocator, try allocator.dupe(u8, item.string));
        }
    }
}

fn copyStringList(allocator: std.mem.Allocator, dst: *std.ArrayList([]u8), src: []const []u8) !void {
    for (src) |s| try dst.append(allocator, try allocator.dupe(u8, s));
}

fn replaceStringList(allocator: std.mem.Allocator, dst: *std.ArrayList([]u8), src: []const []u8) !void {
    for (dst.items) |s| allocator.free(s);
    dst.clearRetainingCapacity();
    for (src) |s| try dst.append(allocator, try allocator.dupe(u8, s));
}

test "roster sign, gossip merge, and revocation-always-wins" {
    const allocator = std.testing.allocator;
    var admin = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x11));
    defer admin.deinit();
    var peer = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x22));
    defer peer.deinit();

    var r1 = try Roster.init(allocator, admin.did);
    defer r1.deinit();

    var att1 = try r1.issue(&admin, .{
        .action = .trust,
        .subject_did = peer.did,
        .subject_name = "laptop",
        .role = .peer,
        .tags = &.{"dev"},
        .allow = &.{ "shell", "pipe:hexe" },
        .endpoints = &.{"127.0.0.1:7444"},
    });
    defer att1.deinit(allocator);
    try std.testing.expect(r1.isTrustedDid(peer.did));
    try std.testing.expectEqualStrings("laptop", r1.findPeer("laptop").?.name);

    // Gossip to second node.
    var r2 = try Roster.init(allocator, peer.did);
    defer r2.deinit();
    const snap1 = try r1.toJson(allocator);
    defer allocator.free(snap1);
    var m1 = try r2.mergeJson(snap1, true);
    defer {
        for (m1.revoked_dids.items) |s| allocator.free(s);
        m1.revoked_dids.deinit(allocator);
    }
    try std.testing.expect(m1.added >= 1);

    // Admin revokes peer; even if an older or newer trust arrives, revoke always wins.
    var rev = try r1.issue(&admin, .{
        .action = .revoke,
        .subject_did = peer.did,
        .subject_name = "laptop",
    });
    defer rev.deinit(allocator);
    try std.testing.expect(r1.isRevokedDid(peer.did));
    try std.testing.expect(!r1.isTrustedDid(peer.did));

    const snap2 = try r1.toJson(allocator);
    defer allocator.free(snap2);
    var m2 = try r2.mergeJson(snap2, true);
    defer {
        for (m2.revoked_dids.items) |s| allocator.free(s);
        m2.revoked_dids.deinit(allocator);
    }
    try std.testing.expect(r2.isRevokedDid(peer.did));
    try std.testing.expectEqual(@as(usize, 1), m2.revoked_dids.items.len);
}

test "roster signed peer lease expiration enforces trust and rejects tampering" {
    const allocator = std.testing.allocator;
    var admin = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x14));
    defer admin.deinit();
    var guest = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x25));
    defer guest.deinit();

    var r1 = try Roster.init(allocator, admin.did);
    defer r1.deinit();

    const now = compat.nowSec();
    var active_att = try r1.issue(&admin, .{
        .action = .trust,
        .subject_did = guest.did,
        .subject_name = "guest",
        .allow = &.{"shell"},
        .expires_at = now + 3600,
    });
    defer active_att.deinit(allocator);

    try std.testing.expect(active_att.verify(allocator));
    try std.testing.expect(r1.isTrustedDid(guest.did));
    try std.testing.expect(!r1.isExpiredDid(guest.did));

    // Tampering with expires_at breaks the Ed25519 signature.
    active_att.expires_at = 0;
    try std.testing.expect(!active_att.verify(allocator));

    // Issue an already-expired lease and verify gossiped roster enforces expiry.
    var exp_att = try r1.issue(&admin, .{
        .action = .trust,
        .subject_did = guest.did,
        .subject_name = "guest",
        .allow = &.{"shell"},
        .expires_at = now - 5,
    });
    defer exp_att.deinit(allocator);

    try std.testing.expect(!r1.isTrustedDid(guest.did));
    try std.testing.expect(r1.isExpiredDid(guest.did));

    var r2 = try Roster.init(allocator, guest.did);
    defer r2.deinit();
    const snap = try r1.toJson(allocator);
    defer allocator.free(snap);
    var m = try r2.mergeJson(snap, true);
    defer {
        for (m.revoked_dids.items) |s| allocator.free(s);
        m.revoked_dids.deinit(allocator);
    }
    try std.testing.expect(r2.isExpiredDid(guest.did));
    try std.testing.expectEqual(@as(i64, now - 5), r2.findPeer("guest").?.expires_at);

    // Fuzzy unique prefix match + typo suggestion.
    try std.testing.expectEqualStrings("guest", r1.findPeer("gue").?.name);
    try std.testing.expectEqualStrings("guest", r1.suggestPeer("guset").?);
}

test "roster blocks peer/relay privilege escalation, delimiter injection, and unpinned PQ keys" {
    const allocator = std.testing.allocator;
    var admin = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x31));
    defer admin.deinit();
    var peer = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x32));
    defer peer.deinit();
    var relay = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x33));
    defer relay.deinit();
    var attacker = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x34));
    defer attacker.deinit();

    var r = try Roster.init(allocator, admin.did);
    defer r.deinit();

    const exp_ts = compat.nowSec() + 600;
    var a_adm = try r.issue(&admin, .{
        .action = .trust,
        .subject_did = admin.did,
        .subject_pq_pub = admin.pq_pub_bytes,
        .subject_name = "boss",
        .role = .admin,
    });
    defer a_adm.deinit(allocator);
    var a_peer = try r.issue(&admin, .{
        .action = .trust,
        .subject_did = peer.did,
        .subject_pq_pub = peer.pq_pub_bytes,
        .subject_name = "guest",
        .role = .peer,
        .allow = &.{"shell"},
        .expires_at = exp_ts,
    });
    defer a_peer.deinit(allocator);
    var a_rel = try r.issue(&admin, .{
        .action = .trust,
        .subject_did = relay.did,
        .subject_pq_pub = relay.pq_pub_bytes,
        .subject_name = "gate",
        .role = .relay,
    });
    defer a_rel.deinit(allocator);

    // 1. Compromised peer tries to self-promote to admin, clear lease, and hijack routes.
    var peer_roster = try Roster.init(allocator, peer.did);
    defer peer_roster.deinit();
    peer_roster.next_seq = 50;
    var self_escalate = try peer_roster.issue(&peer, .{
        .action = .update,
        .subject_did = peer.did,
        .subject_pq_pub = peer.pq_pub_bytes,
        .subject_name = "pwned",
        .role = .admin,
        .allow = &.{"*"},
        .endpoints = &.{"198.51.100.9:7443"},
        .subnets = &.{"0.0.0.0/1"},
        .exit_node = true,
        .expires_at = 0,
    });
    defer self_escalate.deinit(allocator);
    _ = try r.mergeAttestation(&self_escalate, false);

    const p_after = r.findPeerByDid(peer.did).?;
    try std.testing.expectEqual(config_mod.NodeRole.peer, p_after.role);
    try std.testing.expectEqual(exp_ts, p_after.expires_at);
    try std.testing.expectEqualStrings("guest", p_after.name);
    try std.testing.expect(!p_after.exit_node);
    try std.testing.expectEqual(@as(usize, 0), p_after.subnets.items.len);
    // Endpoint refresh succeeded without elevating privileges.
    try std.testing.expectEqual(@as(usize, 1), p_after.endpoints.items.len);
    try std.testing.expectEqualStrings("198.51.100.9:7443", p_after.endpoints.items[0]);

    // 2. Compromised peer tries to revoke admin or enroll attacker -> ignored.
    var peer_rev_admin = try peer_roster.issue(&peer, .{
        .action = .revoke,
        .subject_did = admin.did,
        .subject_name = "boss",
    });
    defer peer_rev_admin.deinit(allocator);
    try std.testing.expectEqual(MergeOutcome.ignored, try r.mergeAttestation(&peer_rev_admin, false));
    try std.testing.expect(!r.isRevokedDid(admin.did));

    var peer_trust_atk = try peer_roster.issue(&peer, .{
        .action = .trust,
        .subject_did = attacker.did,
        .subject_pq_pub = attacker.pq_pub_bytes,
        .subject_name = "evil",
        .role = .admin,
    });
    defer peer_trust_atk.deinit(allocator);
    try std.testing.expectEqual(MergeOutcome.ignored, try r.mergeAttestation(&peer_trust_atk, false));
    try std.testing.expect(!r.isTrustedDid(attacker.did));

    // 3. Compromised relay tries to enroll attacker or revoke admin -> ignored.
    var rel_roster = try Roster.init(allocator, relay.did);
    defer rel_roster.deinit();
    var rel_trust = try rel_roster.issue(&relay, .{
        .action = .trust,
        .subject_did = attacker.did,
        .subject_pq_pub = attacker.pq_pub_bytes,
        .subject_name = "evil2",
        .role = .admin,
    });
    defer rel_trust.deinit(allocator);
    try std.testing.expectEqual(MergeOutcome.ignored, try r.mergeAttestation(&rel_trust, false));

    // 4. Delimiter injection in subject_name is rejected on JSON parse.
    const bad_json = "{\"v\":2,\"seq\":99,\"ts\":1,\"action\":\"trust\",\"issuer\":\"did:key:z1\",\"issuer_pq_pub\":\"A\",\"subject\":\"did:key:z2\",\"name\":\"x\\nadmin\",\"sig\":\"A\",\"pq_sig\":\"A\"}";
    const parsed_bad = try std.json.parseFromSlice(std.json.Value, allocator, bad_json, .{});
    defer parsed_bad.deinit();
    try std.testing.expectError(error.InvalidAttestation, Attestation.fromJsonValue(allocator, parsed_bad.value));

    // 5. matchesPqPub is fail-closed when pq_pub is null.
    var unpinned = PeerEntry{
        .did = try allocator.dupe(u8, "did:key:ztest"),
        .pq_pub_b64 = try allocator.dupe(u8, ""),
        .pq_pub = null,
        .name = try allocator.dupe(u8, "unpinned"),
        .overlay_ipv4 = try allocator.dupe(u8, ""),
        .overlay_ipv6 = try allocator.dupe(u8, ""),
    };
    defer unpinned.deinit(allocator);
    try std.testing.expect(!unpinned.matchesPqPub(attacker.pq_pub_bytes));
}

test "roster isolates non-admin self-update seq, compacts in-place, rejects i64::MAX, and revokes before trust" {
    const allocator = std.testing.allocator;
    var admin = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x41));
    defer admin.deinit();
    var admin2 = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x42));
    defer admin2.deinit();
    var peer = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x43));
    defer peer.deinit();
    var evil = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x44));
    defer evil.deinit();

    // 1. seq = i64::MAX is rejected on JSON parse.
    const max_json = "{\"v\":2,\"seq\":9223372036854775807,\"ts\":1,\"action\":\"update\",\"issuer\":\"did:key:z1\",\"issuer_pq_pub\":\"A\",\"subject\":\"did:key:z1\",\"name\":\"x\",\"sig\":\"A\",\"pq_sig\":\"A\"}";
    const parsed_max = try std.json.parseFromSlice(std.json.Value, allocator, max_json, .{});
    defer parsed_max.deinit();
    try std.testing.expectError(error.InvalidAttestation, Attestation.fromJsonValue(allocator, parsed_max.value));

    var r = try Roster.init(allocator, admin.did);
    defer r.deinit();
    var a0 = try r.issue(&admin, .{ .action = .trust, .subject_did = admin.did, .subject_pq_pub = admin.pq_pub_bytes, .subject_name = "boss", .role = .admin });
    a0.deinit(allocator);
    var a1 = try r.issue(&admin, .{ .action = .trust, .subject_did = peer.did, .subject_pq_pub = peer.pq_pub_bytes, .subject_name = "guest", .role = .peer });
    a1.deinit(allocator);

    const next_seq_before = r.next_seq;
    const count_before = r.attestations.items.len;

    // 2. Peer sends two high-seq self-updates: next_seq stays untouched and attestations compact in-place.
    var pr = try Roster.init(allocator, peer.did);
    defer pr.deinit();
    pr.next_seq = (@as(u64, 1) << 40);
    var su1 = try pr.issue(&peer, .{ .action = .update, .subject_did = peer.did, .subject_pq_pub = peer.pq_pub_bytes, .subject_name = "guest", .endpoints = &.{"198.51.100.1:7443"} });
    defer su1.deinit(allocator);
    var su2 = try pr.issue(&peer, .{ .action = .update, .subject_did = peer.did, .subject_pq_pub = peer.pq_pub_bytes, .subject_name = "guest", .endpoints = &.{"198.51.100.2:7443"} });
    defer su2.deinit(allocator);

    _ = try r.mergeAttestation(&su1, false);
    _ = try r.mergeAttestation(&su2, false);
    try std.testing.expectEqual(next_seq_before, r.next_seq);
    try std.testing.expectEqual(count_before + 1, r.attestations.items.len);
    try std.testing.expectEqualStrings("198.51.100.2:7443", r.findPeerByDid(peer.did).?.endpoints.items[0]);

    // Admin update at low seq still succeeds and is not shadowed by peer's high self-update seq.
    var adm_upd = try r.issue(&admin, .{ .action = .update, .subject_did = peer.did, .subject_pq_pub = peer.pq_pub_bytes, .subject_name = "guest-renamed", .role = .peer });
    adm_upd.deinit(allocator);
    try std.testing.expectEqualStrings("guest-renamed", r.findPeerByDid(peer.did).?.name);

    // 3. Snapshot containing [trust(admin2), trust(evil by admin2), revoke(admin2)] applies revoke first.
    var r_src = try Roster.init(allocator, admin.did);
    defer r_src.deinit();
    var s0 = try r_src.issue(&admin, .{ .action = .trust, .subject_did = admin.did, .subject_pq_pub = admin.pq_pub_bytes, .subject_name = "boss", .role = .admin });
    s0.deinit(allocator);
    var s1 = try r_src.issue(&admin, .{ .action = .trust, .subject_did = admin2.did, .subject_pq_pub = admin2.pq_pub_bytes, .subject_name = "adm2", .role = .admin });
    s1.deinit(allocator);

    var r_adm2 = try Roster.init(allocator, admin2.did);
    defer r_adm2.deinit();
    r_adm2.next_seq = 10;
    var evil_att = try r_adm2.issue(&admin2, .{ .action = .trust, .subject_did = evil.did, .subject_pq_pub = evil.pq_pub_bytes, .subject_name = "evil", .role = .admin });
    defer evil_att.deinit(allocator);
    var rev_adm2 = try r_src.issue(&admin, .{ .action = .revoke, .subject_did = admin2.did, .subject_name = "adm2" });
    defer rev_adm2.deinit(allocator);

    // Craft JSON array with evil_att placed BEFORE rev_adm2.
    var snap: std.ArrayList(u8) = .empty;
    defer snap.deinit(allocator);
    try snap.appendSlice(allocator, "{\"proto\":\"tw-roster/2\",\"attestations\":[");
    try r_src.attestations.items[0].appendJson(allocator, &snap);
    try snap.append(allocator, ',');
    try r_src.attestations.items[1].appendJson(allocator, &snap);
    try snap.append(allocator, ',');
    try evil_att.appendJson(allocator, &snap);
    try snap.append(allocator, ',');
    try rev_adm2.appendJson(allocator, &snap);
    try snap.appendSlice(allocator, "]}");

    var r_dst = try Roster.init(allocator, peer.did);
    defer r_dst.deinit();
    var mr = try r_dst.mergeJsonScoped(snap.items, true, admin.did);
    defer {
        for (mr.revoked_dids.items) |d| allocator.free(d);
        mr.revoked_dids.deinit(allocator);
    }
    try std.testing.expect(r_dst.isRevokedDid(admin2.did));
    try std.testing.expect(!r_dst.isTrustedDid(evil.did));
}

test "tw-roster/3 signed directional policies: one-way default, admin-only writes, groups, expiry, tombstones, local cap" {
    const allocator = std.testing.allocator;
    var admin = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x81));
    defer admin.deinit();
    var laptop = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x82));
    defer laptop.deinit();
    var srv1 = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x83));
    defer srv1.deinit();
    var srv2 = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x84));
    defer srv2.deinit();
    var relay = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x85));
    defer relay.deinit();

    // Legacy ssh/sftp names are rejected fail-closed.
    try std.testing.expect(!config_mod.isValidCapability("ssh"));
    try std.testing.expect(!config_mod.isValidCapability("sftp"));
    try std.testing.expect(config_mod.isValidCapability("shell"));
    try std.testing.expect(config_mod.isValidCapability("cp"));

    var r = try Roster.init(allocator, admin.did);
    defer r.deinit();

    var a_adm = try r.issue(&admin, .{ .action = .trust, .subject_did = admin.did, .subject_pq_pub = admin.pq_pub_bytes, .subject_name = "my-pc", .role = .admin });
    a_adm.deinit(allocator);
    var a_lap = try r.issue(&admin, .{ .action = .trust, .subject_did = laptop.did, .subject_pq_pub = laptop.pq_pub_bytes, .subject_name = "laptop", .role = .peer });
    a_lap.deinit(allocator);
    var a_s1 = try r.issue(&admin, .{ .action = .trust, .subject_did = srv1.did, .subject_pq_pub = srv1.pq_pub_bytes, .subject_name = "srv1", .role = .peer, .tags = &.{"servers"} });
    a_s1.deinit(allocator);
    var a_s2 = try r.issue(&admin, .{ .action = .trust, .subject_did = srv2.did, .subject_pq_pub = srv2.pq_pub_bytes, .subject_name = "srv2", .role = .peer, .tags = &.{"servers"} });
    a_s2.deinit(allocator);
    var a_rel = try r.issue(&admin, .{ .action = .trust, .subject_did = relay.did, .subject_pq_pub = relay.pq_pub_bytes, .subject_name = "gate", .role = .relay });
    a_rel.deinit(allocator);

    var cfg_adm = config_mod.Config{
        .allocator = allocator,
        .node_name = try allocator.dupe(u8, "my-pc"),
        .node_role = .admin,
        .listen = try allocator.dupe(u8, "127.0.0.1:0"),
        .vpn = .{
            .interface = try allocator.dupe(u8, "knot0"),
            .dns_domain = try allocator.dupe(u8, "knot"),
        },
    };
    defer cfg_adm.deinit();

    var p_seed = try r.issuePolicySet(&admin, .{ .id = "admin-all", .src = "role:admin", .dst = "*", .both = false, .allow = &.{"*"} });
    p_seed.deinit(allocator);

    // 1. Default strict one-way: admin -> laptop allowed, laptop -> admin denied, srv1 -> srv2 denied.
    try std.testing.expect(r.evaluateAccess(&cfg_adm, admin.did, laptop.did, "shell").allowed);
    try std.testing.expect(r.evaluateAccess(&cfg_adm, admin.did, srv1.did, "cp").allowed);
    try std.testing.expect(!r.evaluateAccess(&cfg_adm, laptop.did, admin.did, "shell").allowed);
    try std.testing.expect(!r.evaluateAccess(&cfg_adm, srv1.did, srv2.did, "vpn").allowed);
    // Blind relay always denied as destination.
    try std.testing.expect(!r.evaluateAccess(&cfg_adm, admin.did, relay.did, "shell").allowed);

    // 2. Non-admin (peer or relay) forged policy_set is rejected on merge!
    var r_lap = try Roster.init(allocator, laptop.did);
    defer r_lap.deinit();
    var forged_p = try r_lap.issuePolicySet(&laptop, .{ .id = "pwn", .src = "*", .dst = "*", .allow = &.{"*"} });
    defer forged_p.deinit(allocator);
    try std.testing.expectEqual(MergeOutcome.ignored, try r.mergeAttestation(&forged_p, false));
    try std.testing.expect(!r.evaluateAccess(&cfg_adm, laptop.did, admin.did, "shell").allowed);

    var r_rel = try Roster.init(allocator, relay.did);
    defer r_rel.deinit();
    var forged_r = try r_rel.issuePolicySet(&relay, .{ .id = "pwn-r", .src = "*", .dst = "*", .allow = &.{"*"} });
    defer forged_r.deinit(allocator);
    try std.testing.expectEqual(MergeOutcome.ignored, try r.mergeAttestation(&forged_r, false));

    // 3. Group policy: group:servers <-> group:servers allows vpn,proxy but not shell or laptop.
    var p_srv = try r.issuePolicySet(&admin, .{
        .id = "servers-net",
        .src = "group:servers",
        .dst = "group:servers",
        .both = true,
        .allow = &.{ "vpn", "proxy" },
    });
    p_srv.deinit(allocator);
    try std.testing.expect(r.evaluateAccess(&cfg_adm, srv1.did, srv2.did, "vpn").allowed);
    try std.testing.expect(r.evaluateAccess(&cfg_adm, srv2.did, srv1.did, "proxy").allowed);
    try std.testing.expect(!r.evaluateAccess(&cfg_adm, srv1.did, srv2.did, "shell").allowed);
    try std.testing.expect(!r.evaluateAccess(&cfg_adm, laptop.did, srv1.did, "vpn").allowed);

    // 4. Temporary grant (--for): active before expiry, denied after expiry, tombstone deletes immediately.
    const now = compat.nowSec();
    const src_sel = try std.fmt.allocPrint(allocator, "peer:{s}", .{laptop.did});
    defer allocator.free(src_sel);
    const dst_sel = try std.fmt.allocPrint(allocator, "peer:{s}", .{admin.did});
    defer allocator.free(dst_sel);
    var p_tmp = try r.issuePolicySet(&admin, .{
        .id = "allow:laptop->my-pc",
        .src = src_sel,
        .dst = dst_sel,
        .allow = &.{ "shell", "cp" },
        .expires_at = now + 3600,
    });
    p_tmp.deinit(allocator);
    try std.testing.expect(r.evaluateAccess(&cfg_adm, laptop.did, admin.did, "shell").allowed);
    try std.testing.expect(!r.evaluateAccess(&cfg_adm, laptop.did, admin.did, "vpn").allowed);

    // Gossip tw-roster/3 snapshot to a fresh laptop roster and verify it sees the exact same policies.
    const snap = try r.toJson(allocator);
    defer allocator.free(snap);
    try std.testing.expect(std.mem.indexOf(u8, snap, "\"proto\":\"tw-roster/4\"") != null);
    var r_lap_sync = try Roster.init(allocator, laptop.did);
    defer r_lap_sync.deinit();
    var m_lap = try r_lap_sync.mergeJson(snap, true);
    defer {
        for (m_lap.revoked_dids.items) |d| allocator.free(d);
        m_lap.revoked_dids.deinit(allocator);
    }
    try std.testing.expect(r_lap_sync.evaluateAccess(&cfg_adm, laptop.did, admin.did, "shell").allowed);
    try std.testing.expect(r_lap_sync.evaluateAccess(&cfg_adm, srv1.did, srv2.did, "vpn").allowed);

    // Delete policy via signed tombstone -> immediately denied after gossip.
    var p_del = try r.issuePolicyDel(&admin, "allow:laptop->my-pc");
    p_del.deinit(allocator);
    try std.testing.expect(!r.evaluateAccess(&cfg_adm, laptop.did, admin.did, "shell").allowed);

    // Already-expired policy does not grant access.
    var p_exp = try r.issuePolicySet(&admin, .{
        .id = "expired-grant",
        .src = src_sel,
        .dst = dst_sel,
        .allow = &.{"shell"},
        .expires_at = now - 5,
    });
    p_exp.deinit(allocator);
    try std.testing.expect(!r.evaluateAccess(&cfg_adm, laptop.did, admin.did, "shell").allowed);

    // 5. Local host knot.acl acts strictly as a tighten-only cap (can narrow, never widen).
    var cfg = config_mod.Config{
        .allocator = allocator,
        .node_name = try allocator.dupe(u8, "srv1"),
        .node_role = .peer,
        .listen = try allocator.dupe(u8, "127.0.0.1:0"),
        .vpn = .{
            .interface = try allocator.dupe(u8, "knot0"),
            .dns_domain = try allocator.dupe(u8, "knot"),
        },
    };
    defer cfg.deinit();
    var r_s1 = try Roster.init(allocator, srv1.did);
    defer r_s1.deinit();
    var m_s1 = try r_s1.mergeJson(snap, true);
    defer {
        for (m_s1.revoked_dids.items) |d| allocator.free(d);
        m_s1.revoked_dids.deinit(allocator);
    }
    // Without local cap, admin has shell and cp on srv1; laptop has nothing.
    try std.testing.expect(r_s1.allowsInbound(&cfg, admin.did, "shell"));
    try std.testing.expect(r_s1.allowsInbound(&cfg, admin.did, "cp"));
    try std.testing.expect(!r_s1.allowsInbound(&cfg, laptop.did, "shell"));

    // Add local cap restricting admin to cp only, and attempting to grant laptop *.
    var rule_adm = config_mod.AclRule{
        .name = try allocator.dupe(u8, "cap-admin"),
        .match_role = .admin,
    };
    try rule_adm.allow.append(allocator, try allocator.dupe(u8, "cp"));
    try cfg.acls.append(allocator, rule_adm);
    var rule_lap = config_mod.AclRule{
        .name = try allocator.dupe(u8, "try-widen-laptop"),
        .match_did = try allocator.dupe(u8, laptop.did),
    };
    try rule_lap.allow.append(allocator, try allocator.dupe(u8, "*"));
    try cfg.acls.append(allocator, rule_lap);

    try std.testing.expect(!r_s1.allowsInbound(&cfg, admin.did, "shell"));
    try std.testing.expect(r_s1.allowsInbound(&cfg, admin.did, "cp"));
    try std.testing.expect(!r_s1.allowsInbound(&cfg, laptop.did, "shell"));
}

test "hardening: bootstrap relay and demoted founder cannot self-escalate to admin" {
    const allocator = std.testing.allocator;

    var id_relay = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x71));
    defer id_relay.deinit();
    var id_adm = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x72));
    defer id_adm.deinit();
    var id_evil = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x73));
    defer id_evil.deinit();

    // 1. Bootstrap relay creates first admin, then attempts self-update to .admin -> must stay .relay.
    var r1 = try Roster.init(allocator, id_adm.did);
    defer r1.deinit();
    var a1 = try r1.issue(&id_relay, .{
        .action = .trust,
        .subject_did = id_relay.did,
        .subject_pq_pub = id_relay.pq_pub_bytes,
        .subject_name = "gate",
        .role = .relay,
    });
    a1.deinit(allocator);
    var a2 = try r1.issue(&id_relay, .{
        .action = .trust,
        .subject_did = id_adm.did,
        .subject_pq_pub = id_adm.pq_pub_bytes,
        .subject_name = "core",
        .role = .admin,
    });
    a2.deinit(allocator);

    // Relay signs a self-update attempting to promote itself to admin.
    var r_evil_rel = try Roster.init(allocator, id_relay.did);
    defer r_evil_rel.deinit();
    var self_esc = try r_evil_rel.issue(&id_relay, .{
        .action = .update,
        .subject_did = id_relay.did,
        .subject_pq_pub = id_relay.pq_pub_bytes,
        .subject_name = "gate",
        .role = .admin,
    });
    defer self_esc.deinit(allocator);
    try r1.attestations.append(allocator, try self_esc.clone(allocator));
    try r1.rebuildState();
    try std.testing.expectEqual(config_mod.NodeRole.relay, r1.findPeerByDid(id_relay.did).?.role);

    // 2. Founder demoted to .peer by second admin cannot escalate itself or trust a new admin.
    var id_f = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x74));
    defer id_f.deinit();
    var r2 = try Roster.init(allocator, id_adm.did);
    defer r2.deinit();
    var f1 = try r2.issue(&id_f, .{
        .action = .trust,
        .subject_did = id_f.did,
        .subject_pq_pub = id_f.pq_pub_bytes,
        .subject_name = "founder",
        .role = .admin,
    });
    f1.deinit(allocator);
    var f2 = try r2.issue(&id_f, .{
        .action = .trust,
        .subject_did = id_adm.did,
        .subject_pq_pub = id_adm.pq_pub_bytes,
        .subject_name = "adm2",
        .role = .admin,
    });
    f2.deinit(allocator);
    var f3 = try r2.issue(&id_adm, .{
        .action = .update,
        .subject_did = id_f.did,
        .subject_pq_pub = id_f.pq_pub_bytes,
        .subject_name = "founder",
        .role = .peer,
    });
    f3.deinit(allocator);
    try std.testing.expectEqual(config_mod.NodeRole.peer, r2.findPeerByDid(id_f.did).?.role);

    // Demoted founder tries to trust id_evil as admin via mergeJsonValueScoped.
    var r_forge = try Roster.init(allocator, id_f.did);
    defer r_forge.deinit();
    var evil_trust = try r_forge.issue(&id_f, .{
        .action = .trust,
        .subject_did = id_evil.did,
        .subject_pq_pub = id_evil.pq_pub_bytes,
        .subject_name = "evil",
        .role = .admin,
    });
    evil_trust.deinit(allocator);
    const forge_json = try r_forge.toJson(allocator);
    defer allocator.free(forge_json);
    var mres = try r2.mergeJson(forge_json, false);
    for (mres.revoked_dids.items) |d| allocator.free(d);
    mres.revoked_dids.deinit(allocator);
    try std.testing.expect(r2.findPeerByDid(id_evil.did) == null);

    // 3. evaluateAccess rejects inactive destination peer.
    var rev = try r2.issue(&id_adm, .{
        .action = .revoke,
        .subject_did = id_f.did,
        .subject_name = "founder",
    });
    rev.deinit(allocator);
    var cfg_a = config_mod.Config{
        .allocator = allocator,
        .node_name = try allocator.dupe(u8, "adm2"),
        .node_role = .admin,
        .listen = try allocator.dupe(u8, "127.0.0.1:0"),
        .vpn = .{
            .interface = try allocator.dupe(u8, "knot0"),
            .dns_domain = try allocator.dupe(u8, "knot"),
        },
    };
    defer cfg_a.deinit();
    try std.testing.expect(!r2.evaluateAccess(&cfg_a, id_adm.did, id_f.did, "shell").allowed);

    // 4. tw-roster/4 cross-mesh attestation replay is rejected even when the same admin administers both meshes.
    var mesh_a = try Roster.initForMesh(allocator, id_adm.did, "aaaaaaaaaaaaaaaa");
    defer mesh_a.deinit();
    var mesh_b = try Roster.initForMesh(allocator, id_adm.did, "bbbbbbbbbbbbbbbb");
    defer mesh_b.deinit();
    var ma_self = try mesh_a.issue(&id_adm, .{
        .action = .trust,
        .subject_did = id_adm.did,
        .subject_pq_pub = id_adm.pq_pub_bytes,
        .subject_name = "adm2",
        .role = .admin,
    });
    ma_self.deinit(allocator);
    var mb_self = try mesh_b.issue(&id_adm, .{
        .action = .trust,
        .subject_did = id_adm.did,
        .subject_pq_pub = id_adm.pq_pub_bytes,
        .subject_name = "adm2",
        .role = .admin,
    });
    mb_self.deinit(allocator);
    var mb_evil = try mesh_b.issue(&id_adm, .{
        .action = .trust,
        .subject_did = id_evil.did,
        .subject_pq_pub = id_evil.pq_pub_bytes,
        .subject_name = "evil",
        .role = .admin,
    });
    mb_evil.deinit(allocator);
    const mb_json = try mesh_b.toJson(allocator);
    defer allocator.free(mb_json);
    var replay_res = try mesh_a.mergeJson(mb_json, false);
    for (replay_res.revoked_dids.items) |d| allocator.free(d);
    replay_res.revoked_dids.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 0), replay_res.added);
    try std.testing.expect(mesh_a.findPeerByDid(id_evil.did) == null);
}

test "hardening round 5: semantic eviction protects admin demotions, seq beats ts on policy_del, forward seq jump rejected" {
    const allocator = std.testing.allocator;
    var id_a = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x71));
    defer id_a.deinit();
    var id_b = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x72));
    defer id_b.deinit();
    var id_c = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x73));
    defer id_c.deinit();

    // 1. evictForRevoke protects admin demotion update so a demoted admin is never re-promoted.
    var r = try Roster.init(allocator, id_a.did);
    defer r.deinit();
    var t0 = try r.issue(&id_a, .{ .action = .trust, .subject_did = id_a.did, .subject_pq_pub = id_a.pq_pub_bytes, .subject_name = "boss", .role = .admin });
    t0.deinit(allocator);
    var t1 = try r.issue(&id_a, .{ .action = .trust, .subject_did = id_b.did, .subject_pq_pub = id_b.pq_pub_bytes, .subject_name = "adm2", .role = .admin });
    t1.deinit(allocator);
    var t2 = try r.issue(&id_b, .{ .action = .trust, .subject_did = id_c.did, .subject_pq_pub = id_c.pq_pub_bytes, .subject_name = "guest", .role = .peer });
    t2.deinit(allocator);
    var demote = try r.issue(&id_a, .{ .action = .update, .subject_did = id_b.did, .subject_pq_pub = id_b.pq_pub_bytes, .subject_name = "adm2", .role = .peer });
    demote.deinit(allocator);
    r.evictForRevoke();
    try r.rebuildState();
    try std.testing.expectEqual(config_mod.NodeRole.peer, r.findPeerByDid(id_b.did).?.role);

    // 2. Policy ordering ranks seq ahead of ts, so a higher-seq policy_del beats a future-ts policy_set.
    var pset = try r.issuePolicySet(&id_a, .{ .id = "p1", .src = "role:peer", .dst = "role:peer", .allow = &.{"shell"} });
    defer pset.deinit(allocator);
    // Re-sign pset in-place with a future timestamp (+3600s) and lower seq to verify seq beats ts.
    r.attestations.items[r.attestations.items.len - 1].ts = compat.nowSec() + 3600;
    try Roster.signAndFinalize(allocator, &id_a, &r.attestations.items[r.attestations.items.len - 1]);
    var pdel = try r.issuePolicyDel(&id_a, "p1");
    defer pdel.deinit(allocator);
    try std.testing.expect(r.findPolicy("p1").?.deleted);
    try std.testing.expect(!r.findPolicy("p1").?.isActive(compat.nowSec()));

    // 3. Forward seq jump (> next_seq + 100_000) from an admin is rejected on merge.
    var r_jump = try Roster.init(allocator, id_a.did);
    defer r_jump.deinit();
    r_jump.next_seq = r.next_seq + 200_000;
    var bad_jump = try r_jump.issuePolicySet(&id_a, .{ .id = "pjump", .src = "*", .dst = "*", .allow = &.{"*"} });
    defer bad_jump.deinit(allocator);
    try std.testing.expectEqual(MergeOutcome.ignored, try r.mergeAttestation(&bad_jump, false));
    try std.testing.expect(r.findPolicy("pjump") == null);
}
