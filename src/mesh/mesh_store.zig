const std = @import("std");
const compat = @import("../core/compat.zig");
const paths_mod = @import("../core/paths.zig");
const config_mod = @import("../core/lua/config.zig");
const identity_mod = @import("identity.zig");
const roster_mod = @import("roster.zig");
const invite_mod = @import("invite.zig");
const wire = @import("wire.zig");

pub const MAX_MESHES: usize = 16;
pub const MAX_BRIDGES: usize = 64;
pub const MAX_BRIDGE_HOPS: u8 = 4;
pub const MAX_BRIDGE_ADS_PER_PEER: usize = 32;
pub const MAX_TOTAL_ADVERTISED: usize = 256;
pub const MAX_HOST_CAP: usize = 32;
pub const MAX_BRIDGE_ALLOW: usize = 32;
pub const MESHES_INDEX_VERSION: []const u8 = "knot-meshes/1";

pub fn computeMeshId(founder_did: []const u8, founder_pq_pub: []const u8) [16]u8 {
    return computeOwnedMeshId(founder_did, founder_pq_pub, "");
}

pub fn computeOwnedMeshId(founder_did: []const u8, founder_pq_pub: []const u8, salt: []const u8) [16]u8 {
    var h = identity_mod.Sha3.init(.{});
    h.update("knot-mesh-id/1\n");
    h.update(founder_did);
    h.update("\n");
    h.update(founder_pq_pub);
    if (salt.len > 0) {
        h.update("\n");
        h.update(salt);
    }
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

pub fn isValidMeshAlias(alias: []const u8) bool {
    if (alias.len == 0 or alias.len > 32) return false;
    for (alias) |c| {
        const ok = std.ascii.isAlphanumeric(c) or c == '-' or c == '_' or c == '.';
        if (!ok) return false;
    }
    return true;
}

pub const BridgeMode = enum {
    hop,
    e2e,

    pub fn asStr(self: BridgeMode) []const u8 {
        return switch (self) {
            .hop => "hop",
            .e2e => "e2e",
        };
    }

    pub fn parse(s: []const u8) !BridgeMode {
        if (std.mem.eql(u8, s, "hop")) return .hop;
        if (std.mem.eql(u8, s, "e2e")) return .e2e;
        return error.InvalidBridgeMode;
    }
};

pub const BridgeRule = struct {
    id: []u8,
    target_mesh_id: []u8,
    target_selector: []u8,
    upstream_mesh_id: []u8,
    upstream_src: []u8,
    alias: []u8,
    allow: std.ArrayList([]u8) = .empty,
    mode: BridgeMode = .hop,
    expires_at: i64 = 0,

    pub fn deinit(self: *BridgeRule, allocator: std.mem.Allocator) void {
        allocator.free(self.id);
        allocator.free(self.target_mesh_id);
        allocator.free(self.target_selector);
        allocator.free(self.upstream_mesh_id);
        allocator.free(self.upstream_src);
        allocator.free(self.alias);
        for (self.allow.items) |s| allocator.free(s);
        self.allow.deinit(allocator);
    }

    pub fn clone(self: *const BridgeRule, allocator: std.mem.Allocator) !BridgeRule {
        var out = BridgeRule{
            .id = try allocator.dupe(u8, self.id),
            .target_mesh_id = try allocator.dupe(u8, self.target_mesh_id),
            .target_selector = try allocator.dupe(u8, self.target_selector),
            .upstream_mesh_id = try allocator.dupe(u8, self.upstream_mesh_id),
            .upstream_src = try allocator.dupe(u8, self.upstream_src),
            .alias = try allocator.dupe(u8, self.alias),
            .mode = self.mode,
            .expires_at = self.expires_at,
        };
        errdefer out.deinit(allocator);
        for (self.allow.items) |s| try out.allow.append(allocator, try allocator.dupe(u8, s));
        return out;
    }

    pub fn isActive(self: *const BridgeRule, now_sec: i64) bool {
        return self.expires_at == 0 or now_sec < self.expires_at;
    }

    pub fn allowsCap(self: *const BridgeRule, cap: []const u8) bool {
        for (self.allow.items) |pat| {
            if (config_mod.capMatches(pat, cap)) return true;
        }
        return false;
    }

    pub fn appendJson(self: *const BridgeRule, allocator: std.mem.Allocator, out: *std.ArrayList(u8)) !void {
        var nbuf: [32]u8 = undefined;
        try out.appendSlice(allocator, "{\"id\":");
        try wire.jsonEscapeAppend(allocator, out, self.id);
        try out.appendSlice(allocator, ",\"target_mesh_id\":");
        try wire.jsonEscapeAppend(allocator, out, self.target_mesh_id);
        try out.appendSlice(allocator, ",\"target_selector\":");
        try wire.jsonEscapeAppend(allocator, out, self.target_selector);
        try out.appendSlice(allocator, ",\"upstream_mesh_id\":");
        try wire.jsonEscapeAppend(allocator, out, self.upstream_mesh_id);
        try out.appendSlice(allocator, ",\"upstream_src\":");
        try wire.jsonEscapeAppend(allocator, out, self.upstream_src);
        try out.appendSlice(allocator, ",\"alias\":");
        try wire.jsonEscapeAppend(allocator, out, self.alias);
        try out.appendSlice(allocator, ",\"mode\":");
        try wire.jsonEscapeAppend(allocator, out, self.mode.asStr());
        try out.appendSlice(allocator, ",\"expires_at\":");
        try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{self.expires_at}));
        try out.appendSlice(allocator, ",\"allow\":[");
        for (self.allow.items, 0..) |c, idx| {
            if (idx > 0) try out.append(allocator, ',');
            try wire.jsonEscapeAppend(allocator, out, c);
        }
        try out.appendSlice(allocator, "]}");
    }

    pub fn fromJsonValue(allocator: std.mem.Allocator, val: std.json.Value) !BridgeRule {
        if (val != .object) return error.InvalidBridge;
        const obj = val.object;
        const id_s = getStr(obj, "id") orelse return error.InvalidBridge;
        const tm_s = getStr(obj, "target_mesh_id") orelse return error.InvalidBridge;
        const ts_s = getStr(obj, "target_selector") orelse return error.InvalidBridge;
        const um_s = getStr(obj, "upstream_mesh_id") orelse return error.InvalidBridge;
        const us_s = getStr(obj, "upstream_src") orelse "*";
        const al_s = getStr(obj, "alias") orelse "";
        const mode_s = getStr(obj, "mode") orelse "hop";
        const exp_i: i64 = if (obj.get("expires_at")) |ev| (if (ev == .integer) ev.integer else 0) else 0;

        if (!roster_mod.isValidPolicyId(id_s)) return error.InvalidBridge;
        if (!wire.isStrictHex(tm_s, 16, 16) or !wire.isStrictHex(um_s, 16, 16)) return error.InvalidBridge;
        if (!wire.isSafeLabel(ts_s, 128) or !wire.isSafeLabel(us_s, 128)) return error.InvalidBridge;
        if (al_s.len > 0 and (!wire.isSafeLabel(al_s, 64) or std.mem.indexOfAny(u8, al_s, "/@") != null)) return error.InvalidBridge;
        const mode = try BridgeMode.parse(mode_s);

        var out = BridgeRule{
            .id = try allocator.dupe(u8, id_s),
            .target_mesh_id = try allocator.dupe(u8, tm_s),
            .target_selector = try allocator.dupe(u8, ts_s),
            .upstream_mesh_id = try allocator.dupe(u8, um_s),
            .upstream_src = try allocator.dupe(u8, us_s),
            .alias = try allocator.dupe(u8, al_s),
            .mode = mode,
            .expires_at = exp_i,
        };
        errdefer out.deinit(allocator);
        if (obj.get("allow")) |av| if (av == .array) {
            if (av.array.items.len > MAX_BRIDGE_ALLOW) return error.InvalidBridge;
            for (av.array.items) |it| {
                if (it != .string or !config_mod.isValidCapability(it.string)) return error.InvalidBridge;
                try out.allow.append(allocator, try allocator.dupe(u8, it.string));
            }
        };
        if (out.allow.items.len == 0) return error.InvalidBridge;
        return out;
    }
};

pub const AdvertisedPeer = struct {
    alias: []u8,
    upstream_mesh_id: []u8,
    via_did: []u8,
    via_name: []u8,
    hops: u8,
    mode: BridgeMode,
    allow: std.ArrayList([]u8) = .empty,
    expires_at: i64 = 0,
    updated_ms: i64 = 0,

    pub fn deinit(self: *AdvertisedPeer, allocator: std.mem.Allocator) void {
        allocator.free(self.alias);
        allocator.free(self.upstream_mesh_id);
        allocator.free(self.via_did);
        allocator.free(self.via_name);
        for (self.allow.items) |s| allocator.free(s);
        self.allow.deinit(allocator);
    }

    pub fn isActive(self: *const AdvertisedPeer, now_sec: i64) bool {
        return self.expires_at == 0 or now_sec < self.expires_at;
    }

    pub fn allowsCap(self: *const AdvertisedPeer, cap: []const u8) bool {
        for (self.allow.items) |pat| {
            if (config_mod.capMatches(pat, cap)) return true;
        }
        return false;
    }
};

pub const MeshContext = struct {
    id: []u8,
    alias: []u8,
    owned: bool,
    host_cap: std.ArrayList([]u8) = .empty,
    joined_at: i64,
    roster: roster_mod.Roster,
    invites: invite_mod.InviteStore,
    bridges: std.ArrayList(BridgeRule) = .empty,
    roster_path: ?[]u8 = null,
    invites_path: ?[]u8 = null,
    bridges_path: ?[]u8 = null,
    invites_mtime_sec: i64 = 0,
    invites_mtime_nsec: i64 = 0,
    invites_size: u64 = 0,

    pub fn deinit(self: *MeshContext, allocator: std.mem.Allocator) void {
        allocator.free(self.id);
        allocator.free(self.alias);
        for (self.host_cap.items) |c| allocator.free(c);
        self.host_cap.deinit(allocator);
        self.roster.deinit();
        self.invites.deinit();
        for (self.bridges.items) |*b| b.deinit(allocator);
        self.bridges.deinit(allocator);
        if (self.roster_path) |p| allocator.free(p);
        if (self.invites_path) |p| allocator.free(p);
        if (self.bridges_path) |p| allocator.free(p);
        allocator.destroy(self);
    }

    pub fn hostCapAllows(self: *const MeshContext, cap: []const u8) bool {
        for (self.host_cap.items) |pat| {
            if (config_mod.capMatches(pat, cap)) return true;
        }
        return false;
    }

    pub fn setHostCap(self: *MeshContext, allocator: std.mem.Allocator, caps: []const []const u8) !void {
        if (caps.len > MAX_HOST_CAP) return error.InvalidCapability;
        for (caps) |c| {
            if (!config_mod.isValidCapability(c)) return error.InvalidCapability;
        }
        for (self.host_cap.items) |old| allocator.free(old);
        self.host_cap.clearRetainingCapacity();
        for (caps) |c| try self.host_cap.append(allocator, try allocator.dupe(u8, c));
    }

    pub fn saveRoster(self: *MeshContext) !void {
        if (self.roster_path) |rp| try self.roster.save(rp);
    }

    pub fn save(self: *MeshContext, allocator: std.mem.Allocator) !void {
        if (self.roster_path) |rp| try self.roster.save(rp);
        if (self.invites_path) |ip| try self.invites.save(ip);
        if (self.bridges_path) |bp| try saveBridgesFile(allocator, bp, self.bridges.items);
    }
};

pub const ResolveResult = union(enum) {
    direct: struct {
        mesh: *MeshContext,
        peer: *const roster_mod.PeerEntry,
    },
    bridged: struct {
        ad: *const AdvertisedPeer,
    },
    explicit_chain: struct {
        first_hop: []const u8,
        rest: []const u8,
    },
    ambiguous,
    not_found,
};

pub const BridgeHopMatch = struct {
    rule: *const BridgeRule,
    target_mesh: *MeshContext,
    direct_peer: ?*const roster_mod.PeerEntry,
    next_ad: ?*const AdvertisedPeer,
};

pub const MeshStore = struct {
    allocator: std.mem.Allocator,
    self_did: []u8,
    self_pq_pub_bytes: [identity_mod.PQ_PUB_LEN]u8,
    self_pq_pub_b64: []u8,
    state_dir: ?[]u8 = null,
    default_mesh_id: []u8,
    meshes: std.ArrayList(*MeshContext) = .empty,
    advertised: std.ArrayList(AdvertisedPeer) = .empty,

    pub fn initInMemory(
        allocator: std.mem.Allocator,
        id: *const identity_mod.NodeIdentity,
        self_alias: []const u8,
    ) !MeshStore {
        return initInMemoryWithRole(allocator, id, self_alias, self_alias, .admin);
    }

    pub fn initInMemoryWithRole(
        allocator: std.mem.Allocator,
        id: *const identity_mod.NodeIdentity,
        self_alias: []const u8,
        founder_name: []const u8,
        founder_role: config_mod.NodeRole,
    ) !MeshStore {
        const personal_id = computeMeshId(id.did, &id.pq_pub_bytes);
        var store = MeshStore{
            .allocator = allocator,
            .self_did = try allocator.dupe(u8, id.did),
            .self_pq_pub_bytes = id.pq_pub_bytes,
            .self_pq_pub_b64 = try allocator.dupe(u8, id.pq_pub_b64),
            .default_mesh_id = try allocator.dupe(u8, if (self_alias.len > 0) &personal_id else ""),
        };
        errdefer store.deinit();

        if (self_alias.len > 0) {
            const alias_use = if (isValidMeshAlias(self_alias)) self_alias else "self";
            const name_use = if (founder_name.len > 0 and wire.isSafePeerName(founder_name, 64)) founder_name else alias_use;
            const caps: []const []const u8 = if (founder_role == .relay) &.{} else &.{"*"};
            const ctx = try store.createMeshContext(&personal_id, alias_use, true, caps, compat.nowSec());
            errdefer ctx.deinit(allocator);
            try seedPersonalFounderAttestation(allocator, ctx, id, name_use, founder_role);
            try store.meshes.append(allocator, ctx);
        }
        return store;
    }

    fn seedPersonalFounderAttestation(
        allocator: std.mem.Allocator,
        ctx: *MeshContext,
        id: *const identity_mod.NodeIdentity,
        name: []const u8,
        founder_role: config_mod.NodeRole,
    ) !void {
        if (ctx.roster.attestations.items.len > 0) return;
        var att = try ctx.roster.issue(id, .{
            .action = .trust,
            .subject_did = id.did,
            .subject_pq_pub = id.pq_pub_bytes,
            .subject_name = name,
            .role = if (founder_role == .relay) .relay else .admin,
            .overlay_ipv4 = id.overlayIpv4Str(),
            .overlay_ipv6 = id.overlayIpv6Str(),
        });
        att.deinit(allocator);
    }

    pub fn loadOrInit(
        allocator: std.mem.Allocator,
        paths: *const paths_mod.Paths,
        id: *const identity_mod.NodeIdentity,
        self_alias: []const u8,
    ) !MeshStore {
        return loadOrInitWithRole(allocator, paths, id, self_alias, self_alias, .admin);
    }

    pub fn loadOrInitWithRole(
        allocator: std.mem.Allocator,
        paths: *const paths_mod.Paths,
        id: *const identity_mod.NodeIdentity,
        self_alias: []const u8,
        founder_name: []const u8,
        founder_role: config_mod.NodeRole,
    ) !MeshStore {
        _ = self_alias;
        try paths.ensureStateDirs();
        var store = MeshStore{
            .allocator = allocator,
            .self_did = try allocator.dupe(u8, id.did),
            .self_pq_pub_bytes = id.pq_pub_bytes,
            .self_pq_pub_b64 = try allocator.dupe(u8, id.pq_pub_b64),
            .state_dir = try allocator.dupe(u8, paths.state_dir),
            .default_mesh_id = try allocator.dupe(u8, ""),
        };
        errdefer store.deinit();

        const idx_path = try paths.meshesIndexFile();
        defer allocator.free(idx_path);

        if (compat.fileExists(idx_path)) {
            const raw = try compat.readRegularFileNoFollow(allocator, idx_path, 512 * 1024);
            defer allocator.free(raw);
            const parsed = std.json.parseFromSlice(std.json.Value, allocator, raw, .{}) catch return error.CorruptMeshIndex;
            defer parsed.deinit();
            if (parsed.value != .object) return error.CorruptMeshIndex;
            const obj = parsed.value.object;
            if (getStr(obj, "default_mesh")) |dm| {
                if (wire.isStrictHex(dm, 16, 16)) {
                    allocator.free(store.default_mesh_id);
                    store.default_mesh_id = try allocator.dupe(u8, dm);
                }
            }
            if (obj.get("meshes")) |mv| {
                if (mv != .array) return error.CorruptMeshIndex;
                for (mv.array.items) |item| {
                    if (store.meshes.items.len >= MAX_MESHES) break;
                    if (item != .object) continue;
                    const mo = item.object;
                    const mid = getStr(mo, "id") orelse continue;
                    const malias = getStr(mo, "alias") orelse continue;
                    if (!wire.isStrictHex(mid, 16, 16) or !isValidMeshAlias(malias)) continue;
                    if (store.findMeshById(mid) != null) continue;
                    const owned = if (mo.get("owned")) |ov| (ov == .bool and ov.bool) else false;
                    const joined_at: i64 = if (mo.get("joined_at")) |jv| (if (jv == .integer) jv.integer else 0) else 0;
                    var cap_list: std.ArrayList([]const u8) = .empty;
                    defer cap_list.deinit(allocator);
                    if (mo.get("host_cap")) |hv| if (hv == .array) {
                        for (hv.array.items) |ci| {
                            if (cap_list.items.len >= MAX_HOST_CAP) break;
                            if (ci == .string and config_mod.isValidCapability(ci.string)) {
                                try cap_list.append(allocator, ci.string);
                            }
                        }
                    };
                    const ctx = try store.createMeshContext(mid, malias, owned, cap_list.items, joined_at);
                    try store.meshes.append(allocator, ctx);
                }
            }
        }

        // Repair any owned mesh whose roster is empty and normalize default_mesh_id.
        var dirty = false;
        for (store.meshes.items) |m| {
            if (m.owned and m.roster.attestations.items.len == 0) {
                const name_use = if (founder_name.len > 0 and wire.isSafePeerName(founder_name, 64)) founder_name else m.alias;
                try seedPersonalFounderAttestation(allocator, m, id, name_use, founder_role);
                dirty = true;
            }
        }
        if (store.findMeshById(store.default_mesh_id) == null) {
            allocator.free(store.default_mesh_id);
            store.default_mesh_id = try allocator.dupe(u8, if (store.meshes.items.len > 0) store.meshes.items[0].id else "");
        }
        if (dirty) try store.save();
        return store;
    }

    pub fn deinit(self: *MeshStore) void {
        for (self.meshes.items) |m| m.deinit(self.allocator);
        self.meshes.deinit(self.allocator);
        for (self.advertised.items) |*ad| ad.deinit(self.allocator);
        self.advertised.deinit(self.allocator);
        self.allocator.free(self.self_did);
        self.allocator.free(self.self_pq_pub_b64);
        self.allocator.free(self.default_mesh_id);
        if (self.state_dir) |sd| self.allocator.free(sd);
    }

    fn createMeshContext(
        self: *MeshStore,
        mesh_id: []const u8,
        alias: []const u8,
        owned: bool,
        host_cap: []const []const u8,
        joined_at: i64,
    ) !*MeshContext {
        if (!wire.isStrictHex(mesh_id, 16, 16)) return error.InvalidMeshId;
        const ctx = try self.allocator.create(MeshContext);
        errdefer self.allocator.destroy(ctx);

        var rp: ?[]u8 = null;
        var ip: ?[]u8 = null;
        var bp: ?[]u8 = null;
        errdefer {
            if (rp) |p| self.allocator.free(p);
            if (ip) |p| self.allocator.free(p);
            if (bp) |p| self.allocator.free(p);
        }

        if (self.state_dir) |sd| {
            const meshes_root = try std.fmt.allocPrint(self.allocator, "{s}/meshes", .{sd});
            defer self.allocator.free(meshes_root);
            try compat.mkdirp(meshes_root);
            try paths_mod.Paths.verifyOwnedDir(meshes_root);
            compat.chmod(meshes_root, 0o700);
            const mdir = try std.fmt.allocPrint(self.allocator, "{s}/meshes/{s}", .{ sd, mesh_id });
            defer self.allocator.free(mdir);
            try compat.mkdirp(mdir);
            try paths_mod.Paths.verifyOwnedDir(mdir);
            compat.chmod(mdir, 0o700);
            rp = try std.fmt.allocPrint(self.allocator, "{s}/roster.lock", .{mdir});
            ip = try std.fmt.allocPrint(self.allocator, "{s}/invites.json", .{mdir});
            bp = try std.fmt.allocPrint(self.allocator, "{s}/bridges.json", .{mdir});
        }

        var roster = if (rp) |rpath|
            try roster_mod.Roster.loadOrInitForMesh(self.allocator, rpath, self.self_did, mesh_id)
        else
            try roster_mod.Roster.initForMesh(self.allocator, self.self_did, mesh_id);
        errdefer roster.deinit();
        roster.setSelfPqPub(self.self_pq_pub_b64) catch {};

        var invites = if (ip) |ipath|
            try invite_mod.InviteStore.load(self.allocator, ipath)
        else
            invite_mod.InviteStore.init(self.allocator);
        errdefer invites.deinit();

        var bridges = if (bp) |bpath|
            try loadBridgesFile(self.allocator, bpath)
        else
            std.ArrayList(BridgeRule).empty;
        errdefer {
            for (bridges.items) |*b| b.deinit(self.allocator);
            bridges.deinit(self.allocator);
        }

        ctx.* = .{
            .id = try self.allocator.dupe(u8, mesh_id),
            .alias = try self.allocator.dupe(u8, alias),
            .owned = owned,
            .joined_at = joined_at,
            .roster = roster,
            .invites = invites,
            .bridges = bridges,
            .roster_path = rp,
            .invites_path = ip,
            .bridges_path = bp,
        };
        errdefer {
            self.allocator.free(ctx.id);
            self.allocator.free(ctx.alias);
            for (ctx.host_cap.items) |c| self.allocator.free(c);
            ctx.host_cap.deinit(self.allocator);
        }
        for (host_cap) |c| {
            if (config_mod.isValidCapability(c)) {
                try ctx.host_cap.append(self.allocator, try self.allocator.dupe(u8, c));
            }
        }
        return ctx;
    }

    pub fn saveRostersOnly(self: *const MeshStore) !void {
        for (self.meshes.items) |m| try m.saveRoster();
    }

    pub fn save(self: *const MeshStore) !void {
        const sd = self.state_dir orelse return;
        const idx_path = try std.fmt.allocPrint(self.allocator, "{s}/meshes.json", .{sd});
        defer self.allocator.free(idx_path);
        const lock = try compat.FileLock.acquireStrict(self.allocator, idx_path);
        defer lock.release();

        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(self.allocator);
        var nbuf: [32]u8 = undefined;
        try out.appendSlice(self.allocator, "{\"version\":");
        try wire.jsonEscapeAppend(self.allocator, &out, MESHES_INDEX_VERSION);
        try out.appendSlice(self.allocator, ",\"default_mesh\":");
        try wire.jsonEscapeAppend(self.allocator, &out, self.default_mesh_id);
        try out.appendSlice(self.allocator, ",\"meshes\":[");
        for (self.meshes.items, 0..) |m, idx| {
            if (idx > 0) try out.append(self.allocator, ',');
            try out.appendSlice(self.allocator, "{\"id\":");
            try wire.jsonEscapeAppend(self.allocator, &out, m.id);
            try out.appendSlice(self.allocator, ",\"alias\":");
            try wire.jsonEscapeAppend(self.allocator, &out, m.alias);
            try out.appendSlice(self.allocator, ",\"owned\":");
            try out.appendSlice(self.allocator, if (m.owned) "true" else "false");
            try out.appendSlice(self.allocator, ",\"joined_at\":");
            try out.appendSlice(self.allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{m.joined_at}));
            try out.appendSlice(self.allocator, ",\"host_cap\":[");
            for (m.host_cap.items, 0..) |c, ci| {
                if (ci > 0) try out.append(self.allocator, ',');
                try wire.jsonEscapeAppend(self.allocator, &out, c);
            }
            try out.appendSlice(self.allocator, "]}");
        }
        try out.appendSlice(self.allocator, "]}\n");
        try compat.writeFileAtomic(self.allocator, idx_path, out.items, 0o600);
        for (self.meshes.items) |m| try m.save(self.allocator);
    }

    pub fn personalMeshOpt(self: *MeshStore) ?*MeshContext {
        const pid = computeMeshId(self.self_did, &self.self_pq_pub_bytes);
        return self.findMeshMut(&pid);
    }

    pub fn personalMesh(self: *MeshStore) *MeshContext {
        if (self.personalMeshOpt()) |m| return m;
        return self.meshes.items[0];
    }

    pub fn defaultMesh(self: *MeshStore) ?*MeshContext {
        if (self.findMeshMut(self.default_mesh_id)) |m| return m;
        if (self.meshes.items.len > 0) return self.meshes.items[0];
        return null;
    }

    pub fn findMeshById(self: *const MeshStore, id: []const u8) ?*const MeshContext {
        if (!wire.isStrictHex(id, 16, 16)) return null;
        for (self.meshes.items) |m| {
            if (std.mem.eql(u8, m.id, id)) return m;
        }
        return null;
    }

    pub fn findMeshByIdMut(self: *MeshStore, id: []const u8) ?*MeshContext {
        if (!wire.isStrictHex(id, 16, 16)) return null;
        for (self.meshes.items) |m| {
            if (std.mem.eql(u8, m.id, id)) return m;
        }
        return null;
    }

    pub fn findMesh(self: *const MeshStore, query: []const u8) ?*const MeshContext {
        if (query.len == 0) return null;
        for (self.meshes.items) |m| {
            if (std.mem.eql(u8, m.id, query) or std.mem.eql(u8, m.alias, query)) return m;
        }
        return null;
    }

    pub fn findMeshMut(self: *MeshStore, query: []const u8) ?*MeshContext {
        if (query.len == 0) return null;
        for (self.meshes.items) |m| {
            if (std.mem.eql(u8, m.id, query) or std.mem.eql(u8, m.alias, query)) return m;
        }
        return null;
    }

    fn makeUniqueAlias(self: *const MeshStore, desired: []const u8) ![]u8 {
        const base = if (isValidMeshAlias(desired)) desired else "mesh";
        if (self.findMesh(base) == null) return self.allocator.dupe(u8, base);
        var n: usize = 2;
        while (n < 100) : (n += 1) {
            const cand = try std.fmt.allocPrint(self.allocator, "{s}-{d}", .{ base, n });
            if (self.findMesh(cand) == null) return cand;
            self.allocator.free(cand);
        }
        return error.TooManyMeshes;
    }

    pub fn ensureJoinedMesh(
        self: *MeshStore,
        mesh_id: []const u8,
        desired_alias: []const u8,
        host_cap: []const []const u8,
    ) !*MeshContext {
        if (!wire.isStrictHex(mesh_id, 16, 16)) return error.InvalidMeshId;
        if (host_cap.len > MAX_HOST_CAP) return error.InvalidCapability;
        for (host_cap) |c| {
            if (!config_mod.isValidCapability(c)) return error.InvalidCapability;
        }
        if (self.findMeshByIdMut(mesh_id)) |existing| {
            if (existing.owned) return error.CannotJoinOwnedMesh;
            try existing.setHostCap(self.allocator, host_cap);
            try self.save();
            return existing;
        }
        if (self.meshes.items.len >= MAX_MESHES) return error.TooManyMeshes;
        const uniq_alias = try self.makeUniqueAlias(desired_alias);
        defer self.allocator.free(uniq_alias);
        const ctx = try self.createMeshContext(mesh_id, uniq_alias, false, host_cap, compat.nowSec());
        try self.meshes.append(self.allocator, ctx);
        if (self.default_mesh_id.len == 0 or self.findMeshById(self.default_mesh_id) == null) {
            self.allocator.free(self.default_mesh_id);
            self.default_mesh_id = try self.allocator.dupe(u8, ctx.id);
        }
        try self.save();
        return ctx;
    }

    pub fn createOwnedMesh(
        self: *MeshStore,
        alias: []const u8,
        id: *const identity_mod.NodeIdentity,
        node_name: []const u8,
        role: config_mod.NodeRole,
        tags: []const []const u8,
    ) !*MeshContext {
        if (!isValidMeshAlias(alias)) return error.InvalidMeshAlias;
        if (self.findMesh(alias) != null) return error.MeshAliasExists;
        if (self.meshes.items.len >= MAX_MESHES) return error.TooManyMeshes;
        var rand_salt: [8]u8 = undefined;
        compat.randomBytes(&rand_salt);
        const mid = computeOwnedMeshId(id.did, &id.pq_pub_bytes, &rand_salt);
        const caps: []const []const u8 = if (role == .relay) &.{} else &.{"*"};
        const ctx = try self.createMeshContext(&mid, alias, true, caps, compat.nowSec());
        errdefer ctx.deinit(self.allocator);
        var att = try ctx.roster.issue(id, .{
            .action = .trust,
            .subject_did = id.did,
            .subject_pq_pub = id.pq_pub_bytes,
            .subject_name = node_name,
            .role = if (role == .relay) .relay else .admin,
            .tags = tags,
            .overlay_ipv4 = id.overlayIpv4Str(),
            .overlay_ipv6 = id.overlayIpv6Str(),
        });
        att.deinit(self.allocator);
        try self.meshes.append(self.allocator, ctx);
        if (self.default_mesh_id.len == 0 or self.findMeshById(self.default_mesh_id) == null) {
            self.allocator.free(self.default_mesh_id);
            self.default_mesh_id = try self.allocator.dupe(u8, ctx.id);
        }
        try self.save();
        return ctx;
    }

    pub fn renameMesh(self: *MeshStore, old_q: []const u8, new_alias: []const u8) !void {
        if (!isValidMeshAlias(new_alias)) return error.InvalidMeshAlias;
        if (self.findMesh(new_alias) != null) return error.MeshAliasExists;
        const m = self.findMeshMut(old_q) orelse return error.MeshNotFound;
        self.allocator.free(m.alias);
        m.alias = try self.allocator.dupe(u8, new_alias);
        try self.save();
    }

    pub fn setDefaultMesh(self: *MeshStore, query: []const u8) !void {
        const m = self.findMesh(query) orelse return error.MeshNotFound;
        self.allocator.free(self.default_mesh_id);
        self.default_mesh_id = try self.allocator.dupe(u8, m.id);
        try self.save();
    }

    pub fn setHostCap(self: *MeshStore, query: []const u8, caps: []const []const u8) !void {
        const m = self.findMeshMut(query) orelse return error.MeshNotFound;
        try m.setHostCap(self.allocator, caps);
        try self.save();
    }

    pub fn leaveMesh(self: *MeshStore, query: []const u8) ![]u8 {
        for (self.meshes.items, 0..) |m, idx| {
            if (std.mem.eql(u8, m.id, query) or std.mem.eql(u8, m.alias, query)) {
                const removed_id = try self.allocator.dupe(u8, m.id);
                errdefer self.allocator.free(removed_id);
                const was_default = std.mem.eql(u8, self.default_mesh_id, m.id);
                if (self.state_dir) |sd| {
                    if (wire.isStrictHex(m.id, 16, 16)) {
                        const mdir = std.fmt.allocPrint(self.allocator, "{s}/meshes/{s}", .{ sd, m.id }) catch null;
                        if (mdir) |d| {
                            defer self.allocator.free(d);
                            if (paths_mod.Paths.verifyOwnedDir(d)) {
                                compat.deleteTree(d);
                            } else |_| {}
                        }
                    }
                }
                // Drop bridge rules referencing this mesh and advertised peers from it.
                for (self.meshes.items) |other| {
                    var bi: usize = 0;
                    while (bi < other.bridges.items.len) {
                        if (std.mem.eql(u8, other.bridges.items[bi].upstream_mesh_id, m.id) or
                            std.mem.eql(u8, other.bridges.items[bi].target_mesh_id, m.id))
                        {
                            other.bridges.items[bi].deinit(self.allocator);
                            _ = other.bridges.orderedRemove(bi);
                        } else {
                            bi += 1;
                        }
                    }
                }
                var ai: usize = 0;
                while (ai < self.advertised.items.len) {
                    if (std.mem.eql(u8, self.advertised.items[ai].upstream_mesh_id, m.id)) {
                        self.advertised.items[ai].deinit(self.allocator);
                        _ = self.advertised.orderedRemove(ai);
                    } else {
                        ai += 1;
                    }
                }
                m.deinit(self.allocator);
                _ = self.meshes.orderedRemove(idx);
                if (was_default) {
                    self.allocator.free(self.default_mesh_id);
                    self.default_mesh_id = try self.allocator.dupe(u8, if (self.meshes.items.len > 0) self.meshes.items[0].id else "");
                }
                try self.save();
                return removed_id;
            }
        }
        return error.MeshNotFound;
    }

    pub fn isTrustedDidAnyMesh(self: *const MeshStore, did: []const u8) bool {
        if (std.mem.eql(u8, did, self.self_did)) return true;
        for (self.meshes.items) |m| {
            if (m.roster.isTrustedDid(did)) return true;
        }
        return false;
    }

    pub fn isRevokedAllMeshes(self: *const MeshStore, did: []const u8) bool {
        var seen = false;
        for (self.meshes.items) |m| {
            if (m.roster.findPeerByDid(did)) |p| {
                seen = true;
                if (p.status != .revoked) return false;
            }
        }
        return seen;
    }

    pub fn isExpiredAllMeshes(self: *const MeshStore, did: []const u8) bool {
        var seen = false;
        const now = compat.nowSec();
        for (self.meshes.items) |m| {
            if (m.roster.findPeerByDid(did)) |p| {
                seen = true;
                if (p.isActive(now)) return false;
            }
        }
        return seen;
    }

    pub fn matchesPqPubAnyMesh(self: *const MeshStore, did: []const u8, pq_pub: [identity_mod.PQ_PUB_LEN]u8) bool {
        const now = compat.nowSec();
        var any_match = false;
        for (self.meshes.items) |m| {
            if (m.roster.findPeerByDid(did)) |p| {
                if (!p.isActive(now)) continue;
                if (p.matchesPqPub(pq_pub)) {
                    any_match = true;
                } else if (m.owned) {
                    return false;
                }
            }
        }
        return any_match;
    }

    pub fn findPeerByDidAnyMesh(self: *const MeshStore, did: []const u8) ?*const roster_mod.PeerEntry {
        for (self.meshes.items) |m| {
            if (m.roster.findPeerByDid(did)) |p| {
                if (p.isActive(compat.nowSec())) return p;
            }
        }
        for (self.meshes.items) |m| {
            if (m.roster.findPeerByDid(did)) |p| return p;
        }
        return null;
    }

    pub fn findInviteMesh(self: *MeshStore, invite_id: []const u8) ?*MeshContext {
        if (invite_id.len == 0) return null;
        for (self.meshes.items) |m| {
            for (m.invites.tokens.items) |t| {
                if (std.mem.eql(u8, t.id, invite_id)) return m;
            }
        }
        return null;
    }

    pub fn evaluateInboundInMesh(
        self: *const MeshStore,
        cfg: *const config_mod.Config,
        m: *const MeshContext,
        src_did: []const u8,
        cap: []const u8,
    ) roster_mod.AccessDecision {
        return self.evaluateInboundInMeshForPq(cfg, m, src_did, null, cap);
    }

    pub fn evaluateInboundInMeshForPq(
        self: *const MeshStore,
        cfg: *const config_mod.Config,
        m: *const MeshContext,
        src_did: []const u8,
        peer_pq_pub: ?[identity_mod.PQ_PUB_LEN]u8,
        cap: []const u8,
    ) roster_mod.AccessDecision {
        const peer = m.roster.findPeerByDid(src_did) orelse return .{ .allowed = false, .reason = "not-in-mesh" };
        if (!peer.isActive(compat.nowSec())) return .{ .allowed = false, .reason = "inactive-peer" };
        if (peer_pq_pub) |pq| {
            if (!peer.matchesPqPub(pq)) return .{ .allowed = false, .reason = "pq-key-mismatch" };
        }
        const dec = m.roster.evaluateAccess(cfg, src_did, self.self_did, cap);
        if (!dec.allowed) return dec;
        if (!m.hostCapAllows(cap)) return .{ .allowed = false, .reason = "host-cap-deny" };
        return dec;
    }

    pub fn evaluateInboundAnyMesh(
        self: *const MeshStore,
        cfg: *const config_mod.Config,
        src_did: []const u8,
        cap: []const u8,
    ) roster_mod.AccessDecision {
        return self.evaluateInboundAnyMeshForPq(cfg, src_did, null, cap);
    }

    pub fn shareActiveMesh(self: *const MeshStore, did_a: []const u8, did_b: []const u8) bool {
        const now = compat.nowSec();
        for (self.meshes.items) |m| {
            const pa = m.roster.findPeerByDid(did_a) orelse continue;
            if (!pa.isActive(now)) continue;
            const pb = m.roster.findPeerByDid(did_b) orelse continue;
            if (!pb.isActive(now)) continue;
            return true;
        }
        return false;
    }

    pub fn isActiveRelayInMesh(
        self: *const MeshStore,
        m: *const MeshContext,
        relay_did: []const u8,
        relay_pq_pub: ?[identity_mod.PQ_PUB_LEN]u8,
    ) bool {
        _ = self;
        const p = m.roster.findPeerByDid(relay_did) orelse return false;
        if (!p.isActive(compat.nowSec()) or p.role != .relay) return false;
        if (relay_pq_pub) |pq| {
            if (!p.matchesPqPub(pq)) return false;
        }
        return true;
    }

    pub fn shareActiveMeshWithRelay(
        self: *const MeshStore,
        relay_did: []const u8,
        relay_pq_pub: ?[identity_mod.PQ_PUB_LEN]u8,
        target_did: []const u8,
    ) bool {
        const now = compat.nowSec();
        for (self.meshes.items) |m| {
            if (!self.isActiveRelayInMesh(m, relay_did, relay_pq_pub)) continue;
            const tp = m.roster.findPeerByDid(target_did) orelse continue;
            if (tp.isActive(now)) return true;
        }
        return false;
    }

    pub const InboundAuthContext = struct {
        decision: roster_mod.AccessDecision,
        mesh: ?*const MeshContext = null,
        peer: ?*const roster_mod.PeerEntry = null,
    };

    pub fn evaluateInboundWithContextForPq(
        self: *const MeshStore,
        cfg: *const config_mod.Config,
        src_did: []const u8,
        peer_pq_pub: ?[identity_mod.PQ_PUB_LEN]u8,
        cap: []const u8,
    ) InboundAuthContext {
        var last_deny = roster_mod.AccessDecision{ .allowed = false, .reason = "unknown-peer" };
        // Prefer owned meshes first so local admin/tags are never shadowed by a joined foreign mesh.
        for (self.meshes.items) |m| {
            if (!m.owned) continue;
            const peer = m.roster.findPeerByDid(src_did) orelse continue;
            const dec = self.evaluateInboundInMeshForPq(cfg, m, src_did, peer_pq_pub, cap);
            if (dec.allowed) return .{ .decision = dec, .mesh = m, .peer = peer };
            last_deny = dec;
        }
        for (self.meshes.items) |m| {
            if (m.owned) continue;
            const peer = m.roster.findPeerByDid(src_did) orelse continue;
            const dec = self.evaluateInboundInMeshForPq(cfg, m, src_did, peer_pq_pub, cap);
            if (dec.allowed) return .{ .decision = dec, .mesh = m, .peer = peer };
            last_deny = dec;
        }
        return .{ .decision = last_deny };
    }

    pub fn evaluateInboundAnyMeshForPq(
        self: *const MeshStore,
        cfg: *const config_mod.Config,
        src_did: []const u8,
        peer_pq_pub: ?[identity_mod.PQ_PUB_LEN]u8,
        cap: []const u8,
    ) roster_mod.AccessDecision {
        return self.evaluateInboundWithContextForPq(cfg, src_did, peer_pq_pub, cap).decision;
    }

    pub const BridgeParams = struct {
        id: []const u8,
        target_mesh_id: []const u8,
        target_selector: []const u8,
        upstream_mesh_id: []const u8,
        upstream_src: []const u8 = "*",
        alias: []const u8 = "",
        allow: []const []const u8,
        mode: BridgeMode = .hop,
        expires_at: i64 = 0,
    };

    pub fn addBridge(self: *MeshStore, params: BridgeParams) !void {
        if (!roster_mod.isValidPolicyId(params.id)) return error.InvalidBridgeId;
        if (!wire.isSafeLabel(params.target_selector, 128) or !wire.isSafeLabel(params.upstream_src, 128)) return error.InvalidBridge;
        if (params.alias.len > 0 and (!wire.isSafePeerName(params.alias, 64) or std.mem.indexOfAny(u8, params.alias, "/@") != null)) return error.InvalidBridge;
        if (params.allow.len == 0 or params.allow.len > MAX_BRIDGE_ALLOW) return error.InvalidBridge;
        for (params.allow) |c| {
            if (!config_mod.isValidCapability(c)) return error.InvalidCapability;
        }
        var total: usize = 0;
        for (self.meshes.items) |m| total += m.bridges.items.len;
        if (total >= MAX_BRIDGES) return error.TooManyBridges;
        const target_mesh = self.findMeshMut(params.target_mesh_id) orelse return error.MeshNotFound;
        const upstream_mesh = self.findMesh(params.upstream_mesh_id) orelse return error.MeshNotFound;
        if (std.mem.eql(u8, target_mesh.id, upstream_mesh.id)) return error.InvalidBridge;
        for (self.meshes.items) |m| {
            if (m == target_mesh) continue;
            for (m.bridges.items) |existing| {
                if (std.mem.eql(u8, existing.id, params.id)) return error.BridgeIdExists;
            }
        }

        var owned = BridgeRule{
            .id = try self.allocator.dupe(u8, params.id),
            .target_mesh_id = try self.allocator.dupe(u8, target_mesh.id),
            .target_selector = try self.allocator.dupe(u8, params.target_selector),
            .upstream_mesh_id = try self.allocator.dupe(u8, upstream_mesh.id),
            .upstream_src = try self.allocator.dupe(u8, params.upstream_src),
            .alias = try self.allocator.dupe(u8, params.alias),
            .mode = params.mode,
            .expires_at = params.expires_at,
        };
        errdefer owned.deinit(self.allocator);
        for (params.allow) |c| try owned.allow.append(self.allocator, try self.allocator.dupe(u8, c));

        for (target_mesh.bridges.items, 0..) |*existing, idx| {
            if (std.mem.eql(u8, existing.id, params.id)) {
                existing.deinit(self.allocator);
                target_mesh.bridges.items[idx] = owned;
                try self.save();
                return;
            }
        }
        try target_mesh.bridges.append(self.allocator, owned);
        try self.save();
    }

    pub fn removeBridge(self: *MeshStore, rule_id: []const u8) !bool {
        for (self.meshes.items) |m| {
            for (m.bridges.items, 0..) |*b, idx| {
                if (std.mem.eql(u8, b.id, rule_id)) {
                    b.deinit(self.allocator);
                    _ = m.bridges.orderedRemove(idx);
                    try self.save();
                    return true;
                }
            }
        }
        return false;
    }

    pub fn totalBridges(self: *const MeshStore) usize {
        var n: usize = 0;
        for (self.meshes.items) |m| n += m.bridges.items.len;
        return n;
    }

    fn selectorMatchesPeer(sel: []const u8, peer: *const roster_mod.PeerEntry) bool {
        if (std.mem.eql(u8, sel, "*")) return true;
        if (std.mem.startsWith(u8, sel, "peer:")) return std.mem.eql(u8, sel["peer:".len..], peer.did);
        if (std.mem.startsWith(u8, sel, "role:")) return std.mem.eql(u8, sel["role:".len..], peer.role.asStr());
        if (std.mem.startsWith(u8, sel, "group:")) {
            const g = sel["group:".len..];
            for (peer.tags.items) |t| if (std.mem.eql(u8, t, g)) return true;
            return false;
        }
        return std.mem.eql(u8, sel, peer.name) or std.mem.eql(u8, sel, peer.did);
    }

    /// Build JSON array of bridged aliases that `self` exposes to `peer_did` inside `upstream_mesh`.
    pub fn buildBridgeAdsJsonForPeer(
        self: *const MeshStore,
        allocator: std.mem.Allocator,
        upstream_mesh: *const MeshContext,
        peer_did: []const u8,
    ) ![]u8 {
        const now_sec = compat.nowSec();
        const upstream_peer = upstream_mesh.roster.findPeerByDid(peer_did) orelse return allocator.dupe(u8, "[]");
        if (!upstream_peer.isActive(now_sec)) return allocator.dupe(u8, "[]");

        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        var nbuf: [32]u8 = undefined;
        try out.append(allocator, '[');
        var count: usize = 0;

        for (self.meshes.items) |tm| {
            for (tm.bridges.items) |*rule| {
                if (!rule.isActive(now_sec)) continue;
                if (!std.mem.eql(u8, rule.upstream_mesh_id, upstream_mesh.id)) continue;
                if (!selectorMatchesPeer(rule.upstream_src, upstream_peer)) continue;

                // 1. Direct peers in `tm` matched by `rule.target_selector`.
                for (tm.roster.peers.items) |*tp| {
                    if (count >= MAX_BRIDGE_ADS_PER_PEER) break;
                    if (!tp.isActive(now_sec)) continue;
                    if (std.mem.eql(u8, tp.did, self.self_did)) continue;
                    if (std.mem.eql(u8, tp.did, peer_did)) continue;
                    if (tp.role == .relay) continue;
                    if (!selectorMatchesPeer(rule.target_selector, tp)) continue;
                    const exp_alias = if (rule.alias.len > 0) rule.alias else tp.name;
                    if (count > 0) try out.append(allocator, ',');
                    try appendAdEntry(allocator, &out, &nbuf, exp_alias, 1, rule.mode, rule.allow.items, rule.expires_at);
                    count += 1;
                }

                // 2. Transitive bridged peers received from `tm` (hops < MAX_BRIDGE_HOPS).
                for (self.advertised.items) |*ad| {
                    if (count >= MAX_BRIDGE_ADS_PER_PEER) break;
                    if (!ad.isActive(now_sec)) continue;
                    if (!std.mem.eql(u8, ad.upstream_mesh_id, tm.id)) continue;
                    if (std.mem.eql(u8, ad.via_did, peer_did)) continue;
                    const via_peer = tm.roster.findPeerByDid(ad.via_did) orelse continue;
                    if (!via_peer.isActive(now_sec)) continue;
                    if (ad.hops >= MAX_BRIDGE_HOPS) continue;
                    if (!std.mem.eql(u8, rule.target_selector, "*") and !std.mem.eql(u8, rule.target_selector, ad.alias)) continue;

                    // Intersect rule.allow with ad.allow.
                    var eff_caps: std.ArrayList([]u8) = .empty;
                    defer {
                        for (eff_caps.items) |c| allocator.free(c);
                        eff_caps.deinit(allocator);
                    }
                    for (rule.allow.items) |rc| {
                        if (ad.allowsCap(rc)) try eff_caps.append(allocator, try allocator.dupe(u8, rc));
                    }
                    for (ad.allow.items) |ac| {
                        if (rule.allowsCap(ac)) {
                            var dup = false;
                            for (eff_caps.items) |ec| if (std.mem.eql(u8, ec, ac)) {
                                dup = true;
                                break;
                            };
                            if (!dup) try eff_caps.append(allocator, try allocator.dupe(u8, ac));
                        }
                    }
                    if (eff_caps.items.len == 0) continue;
                    const exp_alias = if (rule.alias.len > 0) rule.alias else ad.alias;
                    const exp_ts: i64 = if (rule.expires_at > 0 and ad.expires_at > 0)
                        @min(rule.expires_at, ad.expires_at)
                    else if (rule.expires_at > 0)
                        rule.expires_at
                    else
                        ad.expires_at;
                    if (count > 0) try out.append(allocator, ',');
                    try appendAdEntry(allocator, &out, &nbuf, exp_alias, ad.hops + 1, rule.mode, eff_caps.items, exp_ts);
                    count += 1;
                }
            }
        }
        try out.append(allocator, ']');
        return out.toOwnedSlice(allocator);
    }

    fn appendAdEntry(
        allocator: std.mem.Allocator,
        out: *std.ArrayList(u8),
        nbuf: *[32]u8,
        alias: []const u8,
        hops: u8,
        mode: BridgeMode,
        caps: []const []u8,
        expires_at: i64,
    ) !void {
        try out.appendSlice(allocator, "{\"alias\":");
        try wire.jsonEscapeAppend(allocator, out, alias);
        try out.appendSlice(allocator, ",\"hops\":");
        try out.appendSlice(allocator, try std.fmt.bufPrint(nbuf, "{d}", .{hops}));
        try out.appendSlice(allocator, ",\"mode\":");
        try wire.jsonEscapeAppend(allocator, out, mode.asStr());
        try out.appendSlice(allocator, ",\"expires_at\":");
        try out.appendSlice(allocator, try std.fmt.bufPrint(nbuf, "{d}", .{expires_at}));
        try out.appendSlice(allocator, ",\"allow\":[");
        for (caps, 0..) |c, ci| {
            if (ci > 0) try out.append(allocator, ',');
            try wire.jsonEscapeAppend(allocator, out, c);
        }
        try out.appendSlice(allocator, "]}");
    }

    fn advertisedEntryEqual(a: *const AdvertisedPeer, b: *const AdvertisedPeer) bool {
        if (a.hops != b.hops or a.mode != b.mode or a.expires_at != b.expires_at) return false;
        if (!std.mem.eql(u8, a.alias, b.alias)) return false;
        if (!std.mem.eql(u8, a.via_name, b.via_name)) return false;
        if (a.allow.items.len != b.allow.items.len) return false;
        for (a.allow.items, b.allow.items) |ac, bc| {
            if (!std.mem.eql(u8, ac, bc)) return false;
        }
        return true;
    }

    pub fn applyBridgeAdsJson(
        self: *MeshStore,
        via_did: []const u8,
        via_name: []const u8,
        upstream_mesh_id: []const u8,
        peers_arr: []const std.json.Value,
    ) !bool {
        if (!wire.isStrictHex(upstream_mesh_id, 16, 16)) return false;

        const target_is_owned = if (self.findMeshById(upstream_mesh_id)) |um| um.owned else false;
        const MAX_JOINED_ADS_PER_MESH: usize = 64;

        var existing_count: usize = 0;
        var mesh_other_count: usize = 0;
        for (self.advertised.items) |*ad| {
            if (std.mem.eql(u8, ad.upstream_mesh_id, upstream_mesh_id)) {
                if (std.mem.eql(u8, ad.via_did, via_did)) {
                    existing_count += 1;
                } else {
                    mesh_other_count += 1;
                }
            }
        }
        const other_count = self.advertised.items.len - existing_count;
        // Evict oldest joined-mesh ads if an owned mesh needs capacity under MAX_TOTAL_ADVERTISED.
        if (target_is_owned and other_count + MAX_BRIDGE_ADS_PER_PEER > MAX_TOTAL_ADVERTISED) {
            var ev_i: usize = 0;
            while (ev_i < self.advertised.items.len and (self.advertised.items.len - existing_count) + MAX_BRIDGE_ADS_PER_PEER > MAX_TOTAL_ADVERTISED) {
                const ad = &self.advertised.items[ev_i];
                const ad_owned = if (self.findMeshById(ad.upstream_mesh_id)) |m| m.owned else false;
                if (!ad_owned) {
                    ad.deinit(self.allocator);
                    _ = self.advertised.orderedRemove(ev_i);
                } else {
                    ev_i += 1;
                }
            }
        }
        const cur_other = self.advertised.items.len - existing_count;
        const mesh_cap = if (target_is_owned) MAX_BRIDGE_ADS_PER_PEER else @min(MAX_BRIDGE_ADS_PER_PEER, MAX_JOINED_ADS_PER_MESH -| mesh_other_count);
        const max_new = @min(mesh_cap, MAX_TOTAL_ADVERTISED -| cur_other);

        var next_entries: std.ArrayList(AdvertisedPeer) = .empty;
        errdefer {
            for (next_entries.items) |*e| e.deinit(self.allocator);
            next_entries.deinit(self.allocator);
        }

        const now_ms = compat.monoMs();
        for (peers_arr) |item| {
            if (next_entries.items.len >= max_new) break;
            if (item != .object) continue;
            const o = item.object;
            const alias_s = getStr(o, "alias") orelse continue;
            if (!wire.isSafePeerName(alias_s, 64) or std.mem.indexOfAny(u8, alias_s, "/@") != null) continue;
            var dup_alias = false;
            for (next_entries.items) |*ne| {
                if (std.mem.eql(u8, ne.alias, alias_s)) {
                    dup_alias = true;
                    break;
                }
            }
            if (dup_alias) continue;
            const hops_i = if (o.get("hops")) |hv| (if (hv == .integer and hv.integer >= 1 and hv.integer <= MAX_BRIDGE_HOPS) @as(u8, @intCast(hv.integer)) else continue) else 1;
            const mode_s = getStr(o, "mode") orelse "hop";
            const mode = BridgeMode.parse(mode_s) catch continue;
            const exp_i: i64 = if (o.get("expires_at")) |ev| (if (ev == .integer) ev.integer else 0) else 0;

            var entry = AdvertisedPeer{
                .alias = try self.allocator.dupe(u8, alias_s),
                .upstream_mesh_id = try self.allocator.dupe(u8, upstream_mesh_id),
                .via_did = try self.allocator.dupe(u8, via_did),
                .via_name = try self.allocator.dupe(u8, via_name),
                .hops = hops_i,
                .mode = mode,
                .expires_at = exp_i,
                .updated_ms = now_ms,
            };
            errdefer entry.deinit(self.allocator);
            if (o.get("allow")) |av| if (av == .array) {
                for (av.array.items) |ci| {
                    if (entry.allow.items.len >= MAX_BRIDGE_ALLOW) break;
                    if (ci == .string and config_mod.isValidCapability(ci.string)) {
                        try entry.allow.append(self.allocator, try self.allocator.dupe(u8, ci.string));
                    }
                }
            };
            if (entry.allow.items.len == 0) {
                entry.deinit(self.allocator);
                continue;
            }
            try next_entries.append(self.allocator, entry);
        }

        var unchanged = (existing_count == next_entries.items.len);
        if (unchanged) {
            var ni: usize = 0;
            for (self.advertised.items) |*ad| {
                if (std.mem.eql(u8, ad.via_did, via_did) and std.mem.eql(u8, ad.upstream_mesh_id, upstream_mesh_id)) {
                    if (!advertisedEntryEqual(ad, &next_entries.items[ni])) {
                        unchanged = false;
                        break;
                    }
                    ni += 1;
                }
            }
        }
        if (unchanged) {
            for (next_entries.items) |*e| e.deinit(self.allocator);
            next_entries.deinit(self.allocator);
            return false;
        }

        // Replace previous ads from this (via_did, upstream_mesh_id).
        var i: usize = 0;
        while (i < self.advertised.items.len) {
            const ad = &self.advertised.items[i];
            if (std.mem.eql(u8, ad.via_did, via_did) and std.mem.eql(u8, ad.upstream_mesh_id, upstream_mesh_id)) {
                ad.deinit(self.allocator);
                _ = self.advertised.orderedRemove(i);
            } else {
                i += 1;
            }
        }
        for (next_entries.items) |entry| {
            try self.advertised.append(self.allocator, entry);
        }
        next_entries.deinit(self.allocator);
        return true;
    }

    pub fn dropAdvertisedFromPeer(self: *MeshStore, via_did: []const u8) void {
        var i: usize = 0;
        while (i < self.advertised.items.len) {
            if (std.mem.eql(u8, self.advertised.items[i].via_did, via_did)) {
                self.advertised.items[i].deinit(self.allocator);
                _ = self.advertised.orderedRemove(i);
            } else {
                i += 1;
            }
        }
    }

    pub fn dropAdvertisedFromPeerInMesh(self: *MeshStore, via_did: []const u8, mesh_id: []const u8) void {
        var i: usize = 0;
        while (i < self.advertised.items.len) {
            const ad = &self.advertised.items[i];
            if (std.mem.eql(u8, ad.via_did, via_did) and std.mem.eql(u8, ad.upstream_mesh_id, mesh_id)) {
                ad.deinit(self.allocator);
                _ = self.advertised.orderedRemove(i);
            } else {
                i += 1;
            }
        }
    }

    /// Authorize an incoming 0x60 bridge hop request from `src_did` inside `upstream_mesh_id`.
    pub fn matchBridgeForHop(
        self: *MeshStore,
        upstream_mesh_id: []const u8,
        src_did: []const u8,
        target_alias: []const u8,
        cap: []const u8,
    ) ?BridgeHopMatch {
        const now_sec = compat.nowSec();
        const um = self.findMesh(upstream_mesh_id) orelse return null;
        const src_peer = um.roster.findPeerByDid(src_did) orelse return null;
        if (!src_peer.isActive(now_sec)) return null;

        for (self.meshes.items) |tm| {
            for (tm.bridges.items) |*rule| {
                if (!rule.isActive(now_sec)) continue;
                if (!std.mem.eql(u8, rule.upstream_mesh_id, upstream_mesh_id)) continue;
                if (!selectorMatchesPeer(rule.upstream_src, src_peer)) continue;
                if (!rule.allowsCap(cap)) continue;

                // Match direct peer in `tm`.
                for (tm.roster.peers.items) |*tp| {
                    if (!tp.isActive(now_sec) or tp.role == .relay) continue;
                    if (std.mem.eql(u8, tp.did, self.self_did) or std.mem.eql(u8, tp.did, src_did)) continue;
                    if (!selectorMatchesPeer(rule.target_selector, tp)) continue;
                    const expected_alias = if (rule.alias.len > 0) rule.alias else tp.name;
                    if (std.mem.eql(u8, expected_alias, target_alias) or std.mem.eql(u8, tp.did, target_alias)) {
                        return .{
                            .rule = rule,
                            .target_mesh = tm,
                            .direct_peer = tp,
                            .next_ad = null,
                        };
                    }
                }

                // Match transitive advertised peer learned in `tm` (hop mode only).
                if (rule.mode == .hop) {
                    for (self.advertised.items) |*ad| {
                        if (!ad.isActive(now_sec) or ad.mode != .hop) continue;
                        if (!std.mem.eql(u8, ad.upstream_mesh_id, tm.id)) continue;
                        if (std.mem.eql(u8, ad.via_did, src_did)) continue;
                        const via_peer = tm.roster.findPeerByDid(ad.via_did) orelse continue;
                        if (!via_peer.isActive(now_sec)) continue;
                        if (!ad.allowsCap(cap)) continue;
                        if (!std.mem.eql(u8, rule.target_selector, "*") and !std.mem.eql(u8, rule.target_selector, ad.alias)) continue;
                        const expected_alias = if (rule.alias.len > 0) rule.alias else ad.alias;
                        if (std.mem.eql(u8, expected_alias, target_alias)) {
                            return .{
                                .rule = rule,
                                .target_mesh = tm,
                                .direct_peer = null,
                                .next_ad = ad,
                            };
                        }
                    }
                }
            }
        }
        return null;
    }

    /// Resolve `<peer>`, `<peer>@<mesh>`, or explicit chain `<hop1>/<rest>` across all meshes & bridges.
    pub fn resolvePeerTarget(self: *MeshStore, query: []const u8) ResolveResult {
        if (query.len == 0) return .not_found;
        const now_sec = compat.nowSec();

        // 1. Explicit hop chain: `tron/bob` or `tron/bob/pi`.
        if (std.mem.indexOfScalar(u8, query, '/')) |slash| {
            const first = query[0..slash];
            const rest = query[slash + 1 ..];
            if (first.len > 0 and rest.len > 0) {
                return .{ .explicit_chain = .{ .first_hop = first, .rest = rest } };
            }
            return .not_found;
        }

        // 2. Qualified mesh syntax: `srv1@core` or `bob@tron`.
        if (std.mem.indexOfScalar(u8, query, '@')) |at| {
            const name_part = query[0..at];
            const mesh_part = query[at + 1 ..];
            if (self.findMeshMut(mesh_part)) |m| {
                if (m.roster.findPeer(name_part)) |p| {
                    if (p.isActive(now_sec) and !std.mem.eql(u8, p.did, self.self_did)) {
                        return .{ .direct = .{ .mesh = m, .peer = p } };
                    }
                    return .not_found;
                }
                var mesh_ad: ?*const AdvertisedPeer = null;
                for (self.advertised.items) |*ad| {
                    if (ad.isActive(now_sec) and std.mem.eql(u8, ad.upstream_mesh_id, m.id) and std.mem.eql(u8, ad.alias, name_part)) {
                        if (mesh_ad != null) return .ambiguous;
                        mesh_ad = ad;
                    }
                }
                if (mesh_ad) |ad| return .{ .bridged = .{ .ad = ad } };
                return .not_found;
            }
            // Also allow `bob@tron` where `tron` is the bridging hop's verified roster name (preferring owned meshes).
            var owned_hop_ad: ?*const AdvertisedPeer = null;
            var owned_hop_ambig = false;
            var joined_hop_ad: ?*const AdvertisedPeer = null;
            var joined_hop_ambig = false;
            for (self.advertised.items) |*ad| {
                if (!ad.isActive(now_sec) or !std.mem.eql(u8, ad.via_name, mesh_part) or !std.mem.eql(u8, ad.alias, name_part)) continue;
                const ad_owned = if (self.findMeshById(ad.upstream_mesh_id)) |m| m.owned else false;
                if (ad_owned) {
                    if (owned_hop_ad != null) owned_hop_ambig = true else owned_hop_ad = ad;
                } else {
                    if (joined_hop_ad != null) joined_hop_ambig = true else joined_hop_ad = ad;
                }
            }
            if (owned_hop_ambig) return .ambiguous;
            if (owned_hop_ad) |ad| return .{ .bridged = .{ .ad = ad } };
            if (joined_hop_ambig) return .ambiguous;
            if (joined_hop_ad) |ad| return .{ .bridged = .{ .ad = ad } };
            return .not_found;
        }

        // 3. Exact match in personal mesh first (if present).
        if (self.personalMeshOpt()) |pm| {
            for (pm.roster.peers.items) |*p| {
                if (!p.isActive(now_sec) or std.mem.eql(u8, p.did, self.self_did)) continue;
                if (std.mem.eql(u8, p.name, query) or std.mem.eql(u8, p.did, query)) {
                    return .{ .direct = .{ .mesh = pm, .peer = p } };
                }
            }
        }

        // 4. Exact direct match across other owned meshes (deduplicated by peer DID).
        var owned_mesh: ?*MeshContext = null;
        var owned_peer: ?*const roster_mod.PeerEntry = null;
        for (self.meshes.items) |m| {
            if (!m.owned) continue;
            for (m.roster.peers.items) |*p| {
                if (!p.isActive(now_sec) or std.mem.eql(u8, p.did, self.self_did)) continue;
                if (std.mem.eql(u8, p.name, query) or std.mem.eql(u8, p.did, query)) {
                    if (owned_peer) |fp| {
                        if (!std.mem.eql(u8, fp.did, p.did)) return .ambiguous;
                    } else {
                        owned_mesh = m;
                        owned_peer = p;
                    }
                }
            }
        }
        if (owned_peer) |fp| return .{ .direct = .{ .mesh = owned_mesh.?, .peer = fp } };

        // 5. Prefix direct match across owned meshes before owned bridged ads.
        var owned_pfx_mesh: ?*MeshContext = null;
        var owned_pfx_peer: ?*const roster_mod.PeerEntry = null;
        for (self.meshes.items) |m| {
            if (!m.owned) continue;
            if (m.roster.findPeer(query)) |p| {
                if (!p.isActive(now_sec) or std.mem.eql(u8, p.did, self.self_did)) continue;
                if (owned_pfx_peer) |pp| {
                    if (!std.mem.eql(u8, pp.did, p.did)) return .ambiguous;
                } else {
                    owned_pfx_mesh = m;
                    owned_pfx_peer = p;
                }
            }
        }
        if (owned_pfx_peer) |pp| return .{ .direct = .{ .mesh = owned_pfx_mesh.?, .peer = pp } };

        // 6. Exact bridged ads from owned meshes (before any untrusted joined-mesh peers).
        var owned_ad: ?*const AdvertisedPeer = null;
        var owned_ad_ambig = false;
        for (self.advertised.items) |*ad| {
            if (!ad.isActive(now_sec) or !std.mem.eql(u8, ad.alias, query)) continue;
            const ad_owned = if (self.findMeshById(ad.upstream_mesh_id)) |m| m.owned else false;
            if (!ad_owned) continue;
            if (owned_ad != null) owned_ad_ambig = true else owned_ad = ad;
        }
        if (owned_ad_ambig) return .ambiguous;
        if (owned_ad) |ad| return .{ .bridged = .{ .ad = ad } };

        // 7. Exact direct match across joined meshes (deduplicated by peer DID).
        var joined_mesh: ?*MeshContext = null;
        var joined_peer: ?*const roster_mod.PeerEntry = null;
        for (self.meshes.items) |m| {
            if (m.owned) continue;
            for (m.roster.peers.items) |*p| {
                if (!p.isActive(now_sec) or std.mem.eql(u8, p.did, self.self_did)) continue;
                if (std.mem.eql(u8, p.name, query) or std.mem.eql(u8, p.did, query)) {
                    if (joined_peer) |fp| {
                        if (!std.mem.eql(u8, fp.did, p.did)) return .ambiguous;
                    } else {
                        joined_mesh = m;
                        joined_peer = p;
                    }
                }
            }
        }
        if (joined_peer) |fp| return .{ .direct = .{ .mesh = joined_mesh.?, .peer = fp } };

        // 8. Prefix direct match across joined meshes before joined bridged ads.
        var joined_pfx_mesh: ?*MeshContext = null;
        var joined_pfx_peer: ?*const roster_mod.PeerEntry = null;
        for (self.meshes.items) |m| {
            if (m.owned) continue;
            if (m.roster.findPeer(query)) |p| {
                if (!p.isActive(now_sec) or std.mem.eql(u8, p.did, self.self_did)) continue;
                if (joined_pfx_peer) |pp| {
                    if (!std.mem.eql(u8, pp.did, p.did)) return .ambiguous;
                } else {
                    joined_pfx_mesh = m;
                    joined_pfx_peer = p;
                }
            }
        }
        if (joined_pfx_peer) |pp| return .{ .direct = .{ .mesh = joined_pfx_mesh.?, .peer = pp } };

        // 9. Exact bridged ads from joined meshes.
        var joined_ad: ?*const AdvertisedPeer = null;
        var joined_ad_ambig = false;
        for (self.advertised.items) |*ad| {
            if (!ad.isActive(now_sec) or !std.mem.eql(u8, ad.alias, query)) continue;
            const ad_owned = if (self.findMeshById(ad.upstream_mesh_id)) |m| m.owned else false;
            if (ad_owned) continue;
            if (joined_ad != null) joined_ad_ambig = true else joined_ad = ad;
        }
        if (joined_ad_ambig) return .ambiguous;
        if (joined_ad) |ad| return .{ .bridged = .{ .ad = ad } };
        return .not_found;
    }
};

fn loadBridgesFile(allocator: std.mem.Allocator, path: []const u8) !std.ArrayList(BridgeRule) {
    var list: std.ArrayList(BridgeRule) = .empty;
    errdefer {
        for (list.items) |*b| b.deinit(allocator);
        list.deinit(allocator);
    }
    if (!compat.fileExists(path)) return list;
    const raw = compat.readRegularFileNoFollow(allocator, path, 256 * 1024) catch return list;
    defer allocator.free(raw);
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, raw, .{}) catch return list;
    defer parsed.deinit();
    if (parsed.value != .object) return list;
    const arr = parsed.value.object.get("bridges") orelse return list;
    if (arr != .array) return list;
    for (arr.array.items) |item| {
        if (list.items.len >= MAX_BRIDGES) break;
        const rule = BridgeRule.fromJsonValue(allocator, item) catch continue;
        try list.append(allocator, rule);
    }
    return list;
}

fn saveBridgesFile(allocator: std.mem.Allocator, path: []const u8, rules: []const BridgeRule) !void {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    try out.appendSlice(allocator, "{\"bridges\":[");
    for (rules, 0..) |*r, idx| {
        if (idx > 0) try out.append(allocator, ',');
        try r.appendJson(allocator, &out);
    }
    try out.appendSlice(allocator, "]}\n");
    try compat.writeFileAtomic(allocator, path, out.items, 0o600);
}

fn getStr(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = obj.get(key) orelse return null;
    if (v != .string) return null;
    return v.string;
}

test "MeshStore multi-mesh isolation, sovereign host_cap, bridges, and peer disambiguation" {
    const allocator = std.testing.allocator;

    var id_core = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x11));
    defer id_core.deinit();
    var id_tron = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x22));
    defer id_tron.deinit();
    var id_bob = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x33));
    defer id_bob.deinit();

    var store_tron = try MeshStore.initInMemory(allocator, &id_tron, "self");
    defer store_tron.deinit();

    // tron owns personal mesh and invites bob into it.
    const pm = store_tron.personalMesh();
    var a1 = try pm.roster.issue(&id_tron, .{
        .action = .trust,
        .subject_did = id_tron.did,
        .subject_pq_pub = id_tron.pq_pub_bytes,
        .subject_name = "tron",
        .role = .admin,
    });
    a1.deinit(allocator);
    var a2 = try pm.roster.issue(&id_tron, .{
        .action = .trust,
        .subject_did = id_bob.did,
        .subject_pq_pub = id_bob.pq_pub_bytes,
        .subject_name = "bob",
        .role = .peer,
    });
    a2.deinit(allocator);

    // tron also joins core's mesh with sovereign host_cap = ["cp"] only!
    const core_mesh_id = computeMeshId(id_core.did, &id_core.pq_pub_bytes);
    const cm = try store_tron.ensureJoinedMesh(&core_mesh_id, "core", &.{"cp"});
    var c1 = try cm.roster.issue(&id_core, .{
        .action = .trust,
        .subject_did = id_core.did,
        .subject_pq_pub = id_core.pq_pub_bytes,
        .subject_name = "core",
        .role = .admin,
    });
    c1.deinit(allocator);
    var c2 = try cm.roster.issue(&id_core, .{
        .action = .trust,
        .subject_did = id_tron.did,
        .subject_pq_pub = id_tron.pq_pub_bytes,
        .subject_name = "tron",
        .role = .peer,
    });
    c2.deinit(allocator);

    // 1. Strict isolation: core is not in tron's personal mesh; bob is not in core's mesh.
    try std.testing.expect(pm.roster.findPeerByDid(id_core.did) == null);
    try std.testing.expect(cm.roster.findPeerByDid(id_bob.did) == null);

    // 2. Sovereign host_cap veto: core is admin in core's mesh, yet tron capped core to "cp" only!
    var cfg_tron = config_mod.Config{
        .allocator = allocator,
        .node_name = try allocator.dupe(u8, "tron"),
        .node_role = .peer,
        .listen = try allocator.dupe(u8, "127.0.0.1:0"),
        .vpn = .{
            .interface = try allocator.dupe(u8, "knot0"),
            .dns_domain = try allocator.dupe(u8, "knot"),
        },
    };
    defer cfg_tron.deinit();
    try std.testing.expect(store_tron.evaluateInboundAnyMesh(&cfg_tron, id_core.did, "cp").allowed);
    try std.testing.expect(!store_tron.evaluateInboundAnyMesh(&cfg_tron, id_core.did, "shell").allowed);
    try std.testing.expectEqualStrings("host-cap-deny", store_tron.evaluateInboundAnyMesh(&cfg_tron, id_core.did, "shell").reason);

    // 3. Opt-in bridge exposes ONLY bob to core with allowed caps.
    try store_tron.addBridge(.{
        .id = "bob-to-core",
        .target_mesh_id = pm.id,
        .target_selector = "bob",
        .upstream_mesh_id = cm.id,
        .upstream_src = "*",
        .alias = "",
        .allow = &.{ "shell", "cp" },
        .mode = .hop,
    });

    const ads_json = try store_tron.buildBridgeAdsJsonForPeer(allocator, cm, id_core.did);
    defer allocator.free(ads_json);
    try std.testing.expect(std.mem.indexOf(u8, ads_json, "\"alias\":\"bob\"") != null);

    // Bridge hop authorization checks capability strictly.
    try std.testing.expect(store_tron.matchBridgeForHop(cm.id, id_core.did, "bob", "shell") != null);
    try std.testing.expect(store_tron.matchBridgeForHop(cm.id, id_core.did, "bob", "vpn") == null);

    // Peer resolution supports direct, qualified, and explicit chain.
    switch (store_tron.resolvePeerTarget("bob")) {
        .direct => |d| try std.testing.expectEqualStrings(id_bob.did, d.peer.did),
        else => return error.TestUnexpectedResult,
    }
    switch (store_tron.resolvePeerTarget("core@core")) {
        .direct => |d| try std.testing.expectEqualStrings(id_core.did, d.peer.did),
        else => return error.TestUnexpectedResult,
    }
    switch (store_tron.resolvePeerTarget("tron/bob")) {
        .explicit_chain => |ec| {
            try std.testing.expectEqualStrings("tron", ec.first_hop);
            try std.testing.expectEqualStrings("bob", ec.rest);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "MeshStore hardening: founder non-empty, owned collision, cross-mesh PQ lockout, ad shadowing & dedup" {
    const allocator = std.testing.allocator;

    var id_self = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x41));
    defer id_self.deinit();
    var id_peer = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x42));
    defer id_peer.deinit();
    var id_evil = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x43));
    defer id_evil.deinit();

    var store = try MeshStore.initInMemory(allocator, &id_self, "self");
    defer store.deinit();

    // 1. Personal mesh is immediately seeded with founder attestation (never empty/bootstrappable).
    const pm = store.personalMesh();
    try std.testing.expect(pm.roster.attestations.items.len >= 1);
    try std.testing.expect(pm.roster.isTrustedDid(id_self.did));

    // 2. Joining an invite whose mesh_id collides with an owned mesh is rejected.
    try std.testing.expectError(error.CannotJoinOwnedMesh, store.ensureJoinedMesh(pm.id, "hijack", &.{"*"}));

    // 3. Peer active in owned mesh A is NOT locked out when revoked in untrusted mesh B.
    var a1 = try pm.roster.issue(&id_self, .{
        .action = .trust,
        .subject_did = id_peer.did,
        .subject_pq_pub = id_peer.pq_pub_bytes,
        .subject_name = "prod-db",
        .role = .peer,
    });
    a1.deinit(allocator);
    const evil_mid = computeMeshId(id_evil.did, &id_evil.pq_pub_bytes);
    const em = try store.ensureJoinedMesh(&evil_mid, "evil", &.{});
    var e1 = try em.roster.issue(&id_evil, .{
        .action = .trust,
        .subject_did = id_evil.did,
        .subject_pq_pub = id_evil.pq_pub_bytes,
        .subject_name = "evil",
        .role = .admin,
    });
    e1.deinit(allocator);
    var e2 = try em.roster.issue(&id_evil, .{
        .action = .revoke,
        .subject_did = id_peer.did,
        .subject_name = "prod-db",
    });
    e2.deinit(allocator);
    try std.testing.expect(store.matchesPqPubAnyMesh(id_peer.did, id_peer.pq_pub_bytes));

    // 4. Malicious bridge_ads alias "prod" cannot shadow direct peer prefix "prod-db", and identical ads return changed=false.
    const ads_raw = "[{\"alias\":\"prod\",\"hops\":1,\"mode\":\"hop\",\"expires_at\":0,\"allow\":[\"shell\"]},{\"alias\":\"bad/slash\",\"hops\":1,\"mode\":\"hop\",\"expires_at\":0,\"allow\":[\"shell\"]}]";
    const parsed_ads = try std.json.parseFromSlice(std.json.Value, allocator, ads_raw, .{});
    defer parsed_ads.deinit();
    try std.testing.expect(try store.applyBridgeAdsJson(id_evil.did, "evil", em.id, parsed_ads.value.array.items));
    try std.testing.expect(!(try store.applyBridgeAdsJson(id_evil.did, "evil", em.id, parsed_ads.value.array.items)));
    try std.testing.expectEqual(@as(usize, 1), store.advertised.items.len);
    switch (store.resolvePeerTarget("prod")) {
        .direct => |d| try std.testing.expectEqualStrings(id_peer.did, d.peer.did),
        else => return error.TestUnexpectedResult,
    }

    // 5. Bridge validation rejects invalid IDs and slashes/@ in alias.
    try std.testing.expectError(error.InvalidBridgeId, store.addBridge(.{
        .id = "bad id/1",
        .target_mesh_id = pm.id,
        .target_selector = "prod-db",
        .upstream_mesh_id = em.id,
        .allow = &.{"cp"},
    }));
    try std.testing.expectError(error.InvalidBridge, store.addBridge(.{
        .id = "valid-id",
        .target_mesh_id = pm.id,
        .target_selector = "prod-db",
        .upstream_mesh_id = em.id,
        .alias = "bad@alias",
        .allow = &.{"cp"},
    }));
}

test "MeshStore starts empty without auto self mesh and allows leaving any mesh" {
    const allocator = std.testing.allocator;
    var id = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x88));
    defer id.deinit();

    var store = try MeshStore.initInMemoryWithRole(allocator, &id, "", "core", .admin);
    defer store.deinit();
    try std.testing.expectEqual(@as(usize, 0), store.meshes.items.len);
    try std.testing.expect(store.defaultMesh() == null);

    const m = try store.createOwnedMesh("main", &id, "core", .admin, &.{});
    try std.testing.expectEqual(@as(usize, 1), store.meshes.items.len);
    try std.testing.expectEqualStrings(m.id, store.defaultMesh().?.id);

    const left = try store.leaveMesh("main");
    defer allocator.free(left);
    try std.testing.expectEqual(@as(usize, 0), store.meshes.items.len);
    try std.testing.expect(store.defaultMesh() == null);
}
