const std = @import("std");
const posix = std.posix;
const compat = @import("../core/compat.zig");
const config_mod = @import("../core/lua/config.zig");
const identity_mod = @import("identity.zig");
const roster_mod = @import("roster.zig");
const invite_mod = @import("invite.zig");
const mesh_store_mod = @import("mesh_store.zig");
const wire = @import("wire.zig");
const qs = @import("quic_session.zig");

pub const CachedZeroRttTicket = struct {
    peer_did: []u8,
    peer_name: []u8,
    peer_pq_pub: [qs.PQ_PUB_LEN]u8 = @splat(0),
    has_pq_pub: bool = false,
    ticket: []u8,
    psk: [32]u8,
    expires_at: i64,

    pub fn deinit(self: *CachedZeroRttTicket, allocator: std.mem.Allocator) void {
        std.crypto.secureZero(u8, &self.psk);
        allocator.free(self.peer_did);
        allocator.free(self.peer_name);
        allocator.free(self.ticket);
    }
};

pub const PendingZeroRttDial = struct {
    client_cid: [wire.CONN_ID_LEN]u8,
    client_nonce: [16]u8,
    psk: [32]u8,
    peer_did: []u8,
    peer_name: []u8,
    peer_pq_pub: [qs.PQ_PUB_LEN]u8 = @splat(0),
    has_pq_pub: bool = false,
    peer_addr: posix.sockaddr.storage,
    completed: bool = false,
};

pub const PendingDial = struct {
    client_cid: [wire.CONN_ID_LEN]u8,
    kem_sk: qs.HybridKem.SecretKey,
    msg_id: u32,
    client_hello_raw: []u8,
    peer_addr: posix.sockaddr.storage,
    expected_did: ?[]u8 = null,
    expected_pq_pin: ?[identity_mod.PQ_PIN_LEN]u8 = null,
    intro_voucher_did: ?[]u8 = null,
    intro_mesh_id: ?[]u8 = null,
    is_join: bool = false,
    is_intro: bool = false,
    async_dial: bool = false,
    started_ms: i64,
    last_send_ms: i64 = 0,
    deadline_ms: i64 = 0,
    set_path: ?wire.PathKind = null,
    set_rtt_ms: u32 = 0,
    completed_session: ?*qs.PeerSession = null,
    rejected_status: ?qs.HandshakeStatus = null,

    pub fn deinit(self: *PendingDial, allocator: std.mem.Allocator) void {
        std.crypto.secureZero(u8, std.mem.asBytes(&self.kem_sk));
        allocator.free(self.client_hello_raw);
        if (self.expected_did) |d| allocator.free(d);
        if (self.intro_voucher_did) |d| allocator.free(d);
        if (self.intro_mesh_id) |m| allocator.free(m);
    }
};

pub const StreamHandlerFn = *const fn (ctx: ?*anyopaque, session: *qs.PeerSession, stream_id: u64, kind: wire.StreamKind) void;
pub const DatagramHandlerFn = *const fn (ctx: ?*anyopaque, session: *qs.PeerSession, kind: wire.DatagramKind, payload: []const u8) void;
pub const RawPacketHandlerFn = *const fn (ctx: ?*anyopaque, fd: posix.socket_t, data: []const u8, src: posix.sockaddr.storage) void;
pub const SessionEventFn = *const fn (ctx: ?*anyopaque, session: *qs.PeerSession) void;
pub const PumpRelaysFn = *const fn (ctx: ?*anyopaque, mgr: *PeerManager) void;

pub const SESSION_IDLE_TIMEOUT_MS: i64 = 25_000;
pub const MAX_SESSIONS: usize = 128;
pub const MAX_PEER_ENDPOINTS: usize = 16;

pub const PeerManager = struct {
    allocator: std.mem.Allocator,
    identity: *const identity_mod.NodeIdentity,
    config: *const config_mod.Config,
    roster: *roster_mod.Roster,
    invites: *invite_mod.InviteStore,
    fallback_roster: *roster_mod.Roster,
    fallback_invites: *invite_mod.InviteStore,
    mesh_store: ?*mesh_store_mod.MeshStore = null,
    active_join_mesh_id: ?[]const u8 = null,
    active_join_inviter_did: ?[]const u8 = null,
    roster_path: ?[]const u8 = null,
    invites_path: ?[]const u8 = null,
    cloak_key_path: ?[]const u8 = null,
    relays_path: ?[]const u8 = null,
    invites_mtime_sec: i64 = 0,
    invites_mtime_nsec: i64 = 0,
    invites_size: u64 = 0,
    last_invites_reload_ms: i64 = 0,

    udp_fd: posix.socket_t,
    bound_port: u16,
    listen_addr: []u8,
    rx_batch: *wire.RecvBatch,
    cloak_key: ?[wire.CLOAK_KEY_LEN]u8 = null,
    cloak_sink_fd: posix.socket_t = -1,
    cloak_sink_addr: ?posix.sockaddr.storage = null,
    cloak_tx_fd: posix.socket_t = -1,
    cloak_tx_port: u16 = 0,
    rendezvous_proxy_port: u16 = 0,

    sessions: std.AutoHashMap(u64, *qs.PeerSession),
    cid_to_session: std.AutoHashMap(u64, u64),
    pending_dials: std.AutoHashMap(u64, *PendingDial),
    configured_relay_keys: std.ArrayList(wire.SrcKey) = .empty,
    reassembler: wire.HandshakeReassembler,
    trusted_reassembler: wire.HandshakeReassembler,
    frag_rl: wire.RateLimiter = .{ .burst = 32, .refill_ms = 15, .per_port_loopback = true },
    handshake_rl: wire.RateLimiter = .{ .burst = 12, .refill_ms = 250, .per_port_loopback = true },
    global_handshake_rl: wire.GlobalRateLimiter = wire.GlobalRateLimiter.init(40, 25),
    global_frag_rl: wire.GlobalRateLimiter = wire.GlobalRateLimiter.init(256, 4),
    join_rl: wire.RateLimiter = .{ .burst = 4, .refill_ms = 1500, .per_port_loopback = true },
    reject_rl: wire.RateLimiter = .{ .burst = 3, .refill_ms = 1000, .per_port_loopback = true },
    global_reject_rl: wire.GlobalRateLimiter = wire.GlobalRateLimiter.init(8, 200),
    replay_cache: wire.ReplayCache = .{},
    intro_replay_cache: wire.ReplayCache = .{ .ttl_ms = 360_000 },
    zero_rtt_mgr: qs.ZeroRttTicketManager,
    resumption_tickets: std.ArrayList(CachedZeroRttTicket) = .empty,
    pending_zero_rtt: ?PendingZeroRttDial = null,
    last_keepalive_ms: i64 = 0,

    // Extension hooks for streams, datagrams, STUN/relay, and lifecycle events.
    hook_ctx: ?*anyopaque = null,
    on_stream: ?StreamHandlerFn = null,
    on_datagram: ?DatagramHandlerFn = null,
    on_raw_packet: ?RawPacketHandlerFn = null,
    on_session_closed: ?SessionEventFn = null,
    on_session_opened: ?SessionEventFn = null,
    on_peer_joined: ?SessionEventFn = null,
    on_roster_changed: ?*const fn (ctx: ?*anyopaque) void = null,
    on_cloak_changed: ?*const fn (ctx: ?*anyopaque, key: ?[wire.CLOAK_KEY_LEN]u8) void = null,
    on_pump_relays: ?PumpRelaysFn = null,
    is_relay_local_port: ?*const fn (ctx: ?*anyopaque, port: u16) bool = null,
    match_e2e_intro_tunnel: ?*const fn (ctx: ?*anyopaque, port: u16, src_did: ?[]const u8, voucher_did: ?[]const u8) bool = null,
    rendezvous_ctx: ?*anyopaque = null,
    rendezvous_pump: ?PumpRelaysFn = null,

    pub fn init(
        allocator: std.mem.Allocator,
        id: *const identity_mod.NodeIdentity,
        cfg: *const config_mod.Config,
        roster: *roster_mod.Roster,
        invites: *invite_mod.InviteStore,
        listen_override: ?[]const u8,
    ) !PeerManager {
        const spec = listen_override orelse cfg.listen;
        roster.setSelfPqPub(id.pq_pub_b64) catch {};
        const hp = try wire.parseHostPort(spec, 7443);
        const bound = try wire.bindUdpSocket(hp.host, hp.port);
        const listen_str = try std.fmt.allocPrint(allocator, "{s}:{d}", .{ hp.host, bound.bound_port });
        errdefer {
            compat.closeFd(bound.fd);
            allocator.free(listen_str);
        }

        var relay_keys: std.ArrayList(wire.SrcKey) = .empty;
        errdefer relay_keys.deinit(allocator);
        for (cfg.relays.items) |rel| {
            const rhp = wire.parseHostPort(rel, 7443) catch continue;
            const rsin = wire.parseIpv4Sockaddr(rhp.host, rhp.port) catch continue;
            try relay_keys.append(allocator, wire.SrcKey.fromStorage(wire.sockaddrToStorage(rsin)));
        }

        const cloak_sink_fd: posix.socket_t = -1;
        const cloak_sink_addr: ?posix.sockaddr.storage = null;
        const cloak_tx_fd: posix.socket_t = -1;
        const cloak_tx_port: u16 = 0;

        const rx_batch = try allocator.create(wire.RecvBatch);
        rx_batch.* = .{};
        errdefer allocator.destroy(rx_batch);

        return .{
            .allocator = allocator,
            .identity = id,
            .config = cfg,
            .roster = roster,
            .invites = invites,
            .fallback_roster = roster,
            .fallback_invites = invites,
            .udp_fd = bound.fd,
            .bound_port = bound.bound_port,
            .listen_addr = listen_str,
            .rx_batch = rx_batch,
            .cloak_key = cfg.cloak_key,
            .cloak_sink_fd = cloak_sink_fd,
            .cloak_sink_addr = cloak_sink_addr,
            .cloak_tx_fd = cloak_tx_fd,
            .cloak_tx_port = cloak_tx_port,
            .sessions = std.AutoHashMap(u64, *qs.PeerSession).init(allocator),
            .cid_to_session = std.AutoHashMap(u64, u64).init(allocator),
            .pending_dials = std.AutoHashMap(u64, *PendingDial).init(allocator),
            .configured_relay_keys = relay_keys,
            .reassembler = wire.HandshakeReassembler.init(allocator),
            .trusted_reassembler = wire.HandshakeReassembler.init(allocator),
            .zero_rtt_mgr = qs.ZeroRttTicketManager.init(),
            .last_keepalive_ms = compat.monoMs(),
        };
    }

    pub fn enableCloak(self: *PeerManager, key: [wire.CLOAK_KEY_LEN]u8) !void {
        self.cloak_key = key;
        if (self.on_cloak_changed) |cb| cb(self.hook_ctx, self.cloak_key);
    }

    fn disableCloak(self: *PeerManager) void {
        var cloaked_keys: std.ArrayList(u64) = .empty;
        defer cloaked_keys.deinit(self.allocator);
        var sit = self.sessions.iterator();
        while (sit.next()) |e| {
            if (e.value_ptr.*.wire_peer_addr != null) {
                cloaked_keys.append(self.allocator, e.key_ptr.*) catch {};
            }
        }
        for (cloaked_keys.items) |k| {
            if (self.sessions.fetchRemove(k)) |kv| {
                self.unregisterSessionCids(kv.value);
                if (self.on_session_closed) |cb| cb(self.hook_ctx, kv.value);
                kv.value.deinit();
            }
        }
        if (self.cloak_key) |*ck| std.crypto.secureZero(u8, ck);
        self.cloak_key = null;
        if (self.on_cloak_changed) |cb| cb(self.hook_ctx, null);
        if (self.cloak_sink_fd >= 0) {
            compat.closeFd(self.cloak_sink_fd);
            self.cloak_sink_fd = -1;
        }
        self.cloak_sink_addr = null;
        if (self.cloak_tx_fd >= 0) {
            compat.closeFd(self.cloak_tx_fd);
            self.cloak_tx_fd = -1;
        }
        self.cloak_tx_port = 0;
    }

    fn hasRemoteCid(self: *const PeerManager, cid: [wire.CONN_ID_LEN]u8) bool {
        var it = self.sessions.valueIterator();
        while (it.next()) |sp| {
            if (std.mem.eql(u8, &sp.*.remote_cid, &cid)) return true;
        }
        return false;
    }

    fn cloakKeyForDest(self: *const PeerManager, dest: posix.sockaddr.storage) ?[wire.CLOAK_KEY_LEN]u8 {
        if (self.isRelayedStorage(dest)) return null;
        return self.cloak_key;
    }

    fn sendPacketSinkCallback(ctx: ?*anyopaque, data: []const u8, dst: posix.sockaddr.storage) anyerror!void {
        const self: *PeerManager = @ptrCast(@alignCast(ctx orelse return error.InvalidState));
        if (self.cloakKeyForDest(dst)) |ck| {
            _ = try wire.sendtoStorageCloaked(self.udp_fd, data, dst, ck);
        } else {
            _ = try wire.sendtoStorage(self.udp_fd, data, dst);
        }
    }

    fn pathValidatedCallback(ctx: ?*anyopaque, path_idx: usize, addr: posix.sockaddr.storage) void {
        const sess: *qs.PeerSession = @ptrCast(@alignCast(ctx orelse return));
        sess.transport.promotePathToPrimary(path_idx);
        sess.transport.peer_address = addr;
        if (sess.wire_peer_addr != null) sess.wire_peer_addr = addr;
        if (sess.path == .relay) {
            sess.path = .direct;
            sess.transport.setPmtudEnabled(true);
        }
        sess.migrated_addr_dirty = true;
    }

    fn issueSessionAlternateCids(self: *PeerManager, sess: *qs.PeerSession) void {
        const primary_key = qs.cidToU64(sess.local_cid);
        for (0..4) |_| {
            const alt_cid = qs.randomCid();
            sess.transport.issueNewConnectionId(alt_cid, 0) catch break;
            sess.addExtraLocalCid(alt_cid);
            self.cid_to_session.put(qs.cidToU64(alt_cid), primary_key) catch {};
        }
    }

    fn unregisterSessionCids(self: *PeerManager, sess: *const qs.PeerSession) void {
        for (sess.extra_local_cids[0..sess.extra_local_cids_len]) |c| {
            _ = self.cid_to_session.remove(qs.cidToU64(c));
        }
    }

    pub fn nextTimeoutMs(self: *PeerManager) u32 {
        if (self.sessions.count() == 0 and self.pending_dials.count() == 0) return 200;
        var min_ms: u32 = if (self.pending_dials.count() > 0) 10 else 25;
        var it = self.sessions.valueIterator();
        while (it.next()) |sp| {
            const t = sp.*.transport.nextTimeoutMs();
            if (t < min_ms) min_ms = t;
        }
        return min_ms;
    }

    /// Trigger active CID rotation and path re-probing across live direct v2 sessions on interface/route change.
    pub fn onNetworkInterfaceChange(self: *PeerManager) void {
        var it = self.sessions.valueIterator();
        while (it.next()) |sp| {
            const sess = sp.*;
            if (!sess.quic_v2_active or sess.path == .relay) continue;
            if (sess.effectivePeerAddress()) |pa| {
                const new_cid = sess.transport.rotateToUnusedPeerCid();
                var tok: [8]u8 = undefined;
                compat.randomBytes(&tok);
                _ = sess.transport.addOrProbePath(pa, new_cid, tok, false) catch {};
            }
        }
    }

    fn pumpCloakTxCallback(ctx: ?*anyopaque) void {
        _ = ctx;
    }

    pub fn pumpCloakTx(self: *PeerManager) void {
        _ = self;
    }

    pub fn deinit(self: *PeerManager) void {
        self.pumpCloakTx();
        var sit = self.sessions.valueIterator();
        while (sit.next()) |s| {
            if (self.on_session_closed) |cb| cb(self.hook_ctx, s.*);
            s.*.deinit();
        }
        self.sessions.deinit();
        self.cid_to_session.deinit();

        var pit = self.pending_dials.valueIterator();
        while (pit.next()) |pd| {
            pd.*.deinit(self.allocator);
            self.allocator.destroy(pd.*);
        }
        self.pending_dials.deinit();
        self.configured_relay_keys.deinit(self.allocator);
        self.reassembler.deinit();
        self.trusted_reassembler.deinit();
        self.zero_rtt_mgr.deinit();
        for (self.resumption_tickets.items) |*t| t.deinit(self.allocator);
        self.resumption_tickets.deinit(self.allocator);

        if (self.cloak_sink_fd >= 0) compat.closeFd(self.cloak_sink_fd);
        if (self.cloak_tx_fd >= 0) compat.closeFd(self.cloak_tx_fd);
        if (self.cloak_key) |*ck| std.crypto.secureZero(u8, ck);
        compat.closeFd(self.udp_fd);
        self.allocator.destroy(self.rx_batch);
        self.allocator.free(self.listen_addr);
    }

    pub fn syncDefaultMeshPointers(self: *PeerManager) void {
        const ms = self.mesh_store orelse return;
        if (ms.defaultMesh()) |def| {
            self.roster = &def.roster;
            self.invites = &def.invites;
            self.roster_path = def.roster_path;
            self.invites_path = def.invites_path;
        } else {
            self.roster = self.fallback_roster;
            self.invites = self.fallback_invites;
            self.roster_path = null;
            self.invites_path = null;
        }
        self.invites_mtime_sec = 0;
        self.invites_mtime_nsec = 0;
        self.invites_size = 0;
    }

    pub fn isTrustedDid(self: *const PeerManager, did: []const u8) bool {
        if (self.mesh_store) |ms| return ms.isTrustedDidAnyMesh(did);
        return self.roster.isTrustedDid(did);
    }

    pub fn isRevokedDid(self: *const PeerManager, did: []const u8) bool {
        if (self.mesh_store) |ms| return ms.isRevokedAllMeshes(did);
        return self.roster.isRevokedDid(did);
    }

    pub fn isRevokedInAnyMesh(self: *const PeerManager, did: []const u8) bool {
        if (self.mesh_store) |ms| {
            for (ms.meshes.items) |m| {
                if (m.roster.findPeerByDid(did)) |p| {
                    if (p.status == .revoked) return true;
                }
            }
            return false;
        }
        return self.roster.isRevokedDid(did);
    }

    pub fn isExpiredDid(self: *const PeerManager, did: []const u8) bool {
        if (self.mesh_store) |ms| return ms.isExpiredAllMeshes(did);
        return self.roster.isExpiredDid(did);
    }

    fn isVoucherActiveAdminInMesh(self: *const PeerManager, mesh_id: []const u8, voucher_did: []const u8) bool {
        const ms = self.mesh_store orelse return false;
        const m = ms.findMeshById(mesh_id) orelse return false;
        if (m.host_cap.items.len == 0) return false;
        const vp = m.roster.findPeerByDid(voucher_did) orelse return false;
        return vp.isActive(compat.nowSec()) and vp.role == .admin;
    }

    pub fn matchesPqPub(self: *const PeerManager, did: []const u8, pq_pub: [identity_mod.PQ_PUB_LEN]u8) bool {
        if (self.mesh_store) |ms| return ms.matchesPqPubAnyMesh(did, pq_pub);
        if (self.roster.findPeerByDid(did)) |peer| return peer.matchesPqPub(pq_pub);
        return true;
    }

    pub fn findPeerByDid(self: *const PeerManager, did: []const u8) ?*const roster_mod.PeerEntry {
        if (self.mesh_store) |ms| return ms.findPeerByDidAnyMesh(did);
        return self.roster.findPeerByDid(did);
    }

    pub fn findPeer(self: *const PeerManager, query: []const u8) ?*const roster_mod.PeerEntry {
        if (self.mesh_store) |ms| {
            switch (ms.resolvePeerTarget(query)) {
                .direct => |d| return d.peer,
                else => return null,
            }
        }
        return self.roster.findPeer(query);
    }

    pub fn evaluateInbound(self: *const PeerManager, src_did: []const u8, capability: []const u8) roster_mod.AccessDecision {
        // Check ephemeral E2E IntroToken sessions first (never present in local roster),
        // and capture the authenticated peer's PQ public key for per-mesh PQ binding.
        var session_pq_pub: ?[identity_mod.PQ_PUB_LEN]u8 = null;
        var it = self.sessions.valueIterator();
        while (it.next()) |sp| {
            const s = sp.*;
            if (!s.confirmed) continue;
            if (!std.mem.eql(u8, s.peer_did, src_did)) continue;
            if (s.has_peer_pq_pub) session_pq_pub = s.peer_pq_pub;
            if (s.intro_allow.items.len > 0) {
                if (self.isRevokedInAnyMesh(src_did)) {
                    return .{ .allowed = false, .reason = "peer revoked" };
                }
                const now_sec = compat.nowSec();
                if (s.intro_expires_at > 0 and now_sec >= s.intro_expires_at) {
                    return .{ .allowed = false, .reason = "intro expired" };
                }
                if (!s.introAllows(capability)) {
                    return .{ .allowed = false, .reason = "denied by intro token scope" };
                }
                const vdid = s.intro_voucher_did orelse return .{ .allowed = false, .reason = "intro voucher missing" };
                const mid = s.intro_mesh_id orelse return .{ .allowed = false, .reason = "intro mesh missing" };
                const ms = self.mesh_store orelse return .{ .allowed = false, .reason = "multi-mesh unavailable" };
                const m = ms.findMeshById(mid) orelse return .{ .allowed = false, .reason = "intro mesh missing" };
                if (!self.isVoucherActiveAdminInMesh(mid, vdid)) {
                    return .{ .allowed = false, .reason = "intro voucher untrusted" };
                }
                // Voucher cannot delegate capabilities it does not itself hold in this mesh (also enforces host_cap).
                const vdec = ms.evaluateInboundInMesh(self.config, m, vdid, capability);
                if (!vdec.allowed) return vdec;
                if (self.config.acls.items.len > 0 and !self.config.allowsCapability(src_did, .peer, &.{}, capability)) {
                    return .{ .allowed = false, .reason = "denied by local knot.acl" };
                }
                return .{ .allowed = true, .reason = "allowed by dual-signed intro token" };
            }
        }
        if (self.mesh_store) |ms| return ms.evaluateInboundAnyMeshForPq(self.config, src_did, session_pq_pub, capability);
        return self.roster.evaluateAccess(self.config, src_did, self.identity.did, capability);
    }

    pub fn allowsInbound(self: *const PeerManager, src_did: []const u8, capability: []const u8) bool {
        return self.evaluateInbound(src_did, capability).allowed;
    }

    pub fn allowsOutbound(self: *const PeerManager, dst_did: []const u8, capability: []const u8) bool {
        if (self.mesh_store) |ms| {
            for (ms.meshes.items) |m| {
                if (m.roster.findPeerByDid(dst_did) != null) {
                    if (m.roster.evaluateAccess(self.config, self.identity.did, dst_did, capability).allowed) return true;
                }
            }
            return false;
        }
        return self.roster.evaluateAccess(self.config, self.identity.did, dst_did, capability).allowed;
    }

    pub fn findSessionByDid(self: *PeerManager, did: []const u8) ?*qs.PeerSession {
        var it = self.sessions.valueIterator();
        while (it.next()) |s| {
            if (s.*.confirmed and std.mem.eql(u8, s.*.peer_did, did)) return s.*;
        }
        return null;
    }

    pub fn findSessionByNameOrDid(self: *PeerManager, query: []const u8) ?*qs.PeerSession {
        if (self.findSessionByDid(query)) |s| return s;
        if (self.findPeer(query)) |p| {
            if (self.findSessionByDid(p.did)) |s| return s;
        }
        return null;
    }

    pub fn evaluateInboundWithContextForSession(
        self: *const PeerManager,
        sess: *const qs.PeerSession,
        capability: []const u8,
    ) mesh_store_mod.MeshStore.InboundAuthContext {
        if (sess.isIntroSession()) {
            // Delegate intro sessions through full evaluateInbound (revocation, expiry, voucher admin, host_cap, local ACL).
            return .{ .decision = self.evaluateInbound(sess.peer_did, capability) };
        }
        if (self.mesh_store) |ms| {
            const pq_opt: ?[qs.PQ_PUB_LEN]u8 = if (sess.has_peer_pq_pub) sess.peer_pq_pub else null;
            return ms.evaluateInboundWithContextForPq(self.config, sess.peer_did, pq_opt, capability);
        }
        const dec = self.roster.evaluateAccess(self.config, sess.peer_did, self.identity.did, capability);
        return .{ .decision = dec, .mesh = null, .peer = self.roster.findPeerByDid(sess.peer_did) };
    }

    pub fn addConfiguredRelayKey(self: *PeerManager, addr: []const u8) void {
        const rhp = wire.parseHostPort(addr, 7443) catch return;
        const rsin = wire.parseIpv4Sockaddr(rhp.host, rhp.port) catch return;
        const rk = wire.SrcKey.fromStorage(wire.sockaddrToStorage(rsin));
        for (self.configured_relay_keys.items) |existing| {
            if (existing.eql(rk)) return;
        }
        self.configured_relay_keys.append(self.allocator, rk) catch {};
    }

    pub fn removeConfiguredRelayKey(self: *PeerManager, addr: []const u8) void {
        const rhp = wire.parseHostPort(addr, 7443) catch return;
        const rsin = wire.parseIpv4Sockaddr(rhp.host, rhp.port) catch return;
        const rk = wire.SrcKey.fromStorage(wire.sockaddrToStorage(rsin));
        var i: usize = 0;
        while (i < self.configured_relay_keys.items.len) {
            if (self.configured_relay_keys.items[i].eql(rk)) {
                _ = self.configured_relay_keys.orderedRemove(i);
            } else {
                i += 1;
            }
        }
    }

    pub fn isConfiguredRelaySession(self: *const PeerManager, sess: *const qs.PeerSession) bool {
        if (self.config.relays.items.len == 0) return false;
        const pa = sess.effectivePeerAddress() orelse return false;
        const pa_key = wire.SrcKey.fromStorage(pa);
        for (self.configured_relay_keys.items) |rk| {
            if (rk.eql(pa_key)) return true;
        }
        const fmt = wire.formatStorage(self.allocator, pa) catch return false;
        defer self.allocator.free(fmt);
        for (self.config.relays.items) |rel| {
            if (std.mem.eql(u8, rel, fmt)) return true;
        }
        return false;
    }

    // Return the lowest-RTT live QUIC session to a trusted relay (owned-mesh or explicitly configured relays first).
    pub fn findRelaySession(self: *PeerManager) ?*qs.PeerSession {
        var best_owned: ?*qs.PeerSession = null;
        var best_configured: ?*qs.PeerSession = null;
        const now_sec = compat.nowSec();
        var it = self.sessions.valueIterator();
        while (it.next()) |s| {
            const sess = s.*;
            if (!sess.confirmed or sess.transport.isRemoteClosed() or sess.isIntroSession()) continue;
            const pq_opt: ?[qs.PQ_PUB_LEN]u8 = if (sess.has_peer_pq_pub) sess.peer_pq_pub else null;
            var is_owned_rel = false;
            if (self.mesh_store) |ms| {
                for (ms.meshes.items) |m| {
                    if (!m.owned) continue;
                    if (ms.isActiveRelayInMesh(m, sess.peer_did, pq_opt)) {
                        is_owned_rel = true;
                        break;
                    }
                }
            } else {
                if (self.roster.findPeerByDid(sess.peer_did)) |p| {
                    if (p.isActive(now_sec) and p.role == .relay and (!sess.has_peer_pq_pub or p.matchesPqPub(sess.peer_pq_pub))) {
                        is_owned_rel = true;
                    }
                }
            }
            if (is_owned_rel) {
                if (best_owned == null or (sess.rtt_ms > 0 and (best_owned.?.rtt_ms == 0 or sess.rtt_ms < best_owned.?.rtt_ms))) {
                    best_owned = sess;
                }
                continue;
            }
            if (self.isConfiguredRelaySession(sess)) {
                if (best_configured == null or (sess.rtt_ms > 0 and (best_configured.?.rtt_ms == 0 or sess.rtt_ms < best_configured.?.rtt_ms))) {
                    best_configured = sess;
                }
            }
        }
        return best_owned orelse best_configured;
    }

    pub fn findRelaySessionForPeer(self: *PeerManager, target_did: []const u8) ?*qs.PeerSession {
        if (self.mesh_store) |ms| {
            var best: ?*qs.PeerSession = null;
            var it = self.sessions.valueIterator();
            while (it.next()) |s| {
                const sess = s.*;
                if (!sess.confirmed or sess.transport.isRemoteClosed() or sess.isIntroSession()) continue;
                const pq_opt: ?[qs.PQ_PUB_LEN]u8 = if (sess.has_peer_pq_pub) sess.peer_pq_pub else null;
                if (!ms.shareActiveMeshWithRelay(sess.peer_did, pq_opt, target_did)) continue;
                if (best == null or (sess.rtt_ms > 0 and (best.?.rtt_ms == 0 or sess.rtt_ms < best.?.rtt_ms))) {
                    best = sess;
                }
            }
            if (best != null) return best;
            // Only fall back to a configured global relay when target_did belongs to an owned mesh.
            const now = compat.nowSec();
            var target_in_owned = false;
            for (ms.meshes.items) |m| {
                if (!m.owned) continue;
                if (m.roster.findPeerByDid(target_did)) |p| {
                    if (p.isActive(now)) {
                        target_in_owned = true;
                        break;
                    }
                }
            }
            if (!target_in_owned) return null;
            if (self.findRelaySession()) |rel| {
                if (self.isConfiguredRelaySession(rel)) return rel;
            }
            return null;
        }
        return self.findRelaySession();
    }

    // Update a peer's preferred endpoint in all meshes containing that DID.
    pub fn updatePeerEndpoint(self: *PeerManager, did: []const u8, endpoint: []const u8) void {
        if (endpoint.len == 0) return;
        if (self.mesh_store) |ms| {
            for (ms.meshes.items) |m| updatePeerEndpointInRoster(self.allocator, &m.roster, did, endpoint);
            return;
        }
        updatePeerEndpointInRoster(self.allocator, self.roster, did, endpoint);
    }

    fn updatePeerEndpointInRoster(allocator: std.mem.Allocator, r: *roster_mod.Roster, did: []const u8, endpoint: []const u8) void {
        const p = r.findPeerByDidMut(did) orelse return;
        for (p.endpoints.items, 0..) |ep, i| {
            if (std.mem.eql(u8, ep, endpoint)) {
                if (i != 0) {
                    const tmp = p.endpoints.items[0];
                    p.endpoints.items[0] = p.endpoints.items[i];
                    p.endpoints.items[i] = tmp;
                }
                return;
            }
        }
        const dup = allocator.dupe(u8, endpoint) catch return;
        p.endpoints.insert(allocator, 0, dup) catch {
            allocator.free(dup);
            return;
        };
        while (p.endpoints.items.len > MAX_PEER_ENDPOINTS) {
            if (p.endpoints.pop()) |old| allocator.free(old);
        }
    }

    fn disconnectOtherSessionsForDid(self: *PeerManager, did: []const u8, keep: *qs.PeerSession) void {
        var to_remove: std.ArrayList(u64) = .empty;
        defer to_remove.deinit(self.allocator);

        var it = self.sessions.iterator();
        while (it.next()) |entry| {
            if (entry.value_ptr.* != keep and std.mem.eql(u8, entry.value_ptr.*.peer_did, did)) {
                to_remove.append(self.allocator, entry.key_ptr.*) catch {};
            }
        }
        for (to_remove.items) |key| {
            if (self.sessions.get(key)) |sess| {
                sess.transport.sendClose() catch {};
            }
        }
        self.pumpCloakTx();
        for (to_remove.items) |key| {
            if (self.sessions.fetchRemove(key)) |kv| {
                self.unregisterSessionCids(kv.value);
                if (self.on_session_closed) |cb| cb(self.hook_ctx, kv.value);
                kv.value.deinit();
            }
        }
    }

    pub fn closeAllSessions(self: *PeerManager) void {
        var it = self.sessions.valueIterator();
        while (it.next()) |s| {
            s.*.transport.sendClose() catch {};
            s.*.transport.flush() catch {};
        }
        self.pumpCloakTx();
    }

    pub fn disconnectDid(self: *PeerManager, did: []const u8) void {
        var to_remove: std.ArrayList(u64) = .empty;
        defer to_remove.deinit(self.allocator);

        var it = self.sessions.iterator();
        while (it.next()) |entry| {
            if (std.mem.eql(u8, entry.value_ptr.*.peer_did, did)) {
                to_remove.append(self.allocator, entry.key_ptr.*) catch {};
            }
        }
        for (to_remove.items) |key| {
            if (self.sessions.get(key)) |sess| {
                sess.transport.sendClose() catch {};
            }
        }
        self.pumpCloakTx();
        var removed_any = false;
        for (to_remove.items) |key| {
            if (self.sessions.fetchRemove(key)) |kv| {
                self.unregisterSessionCids(kv.value);
                removed_any = true;
                if (self.on_session_closed) |cb| cb(self.hook_ctx, kv.value);
                kv.value.deinit();
            }
        }
        if (removed_any) {
            if (self.mesh_store) |ms| {
                ms.dropAdvertisedFromPeer(did);
                self.broadcastBridgeAds();
            }
        }
    }

    pub const JoinResult = struct {
        peer_did: []u8,
        peer_name: []u8,
        via_relay: bool,

        pub fn deinit(self: *JoinResult, allocator: std.mem.Allocator) void {
            allocator.free(self.peer_did);
            allocator.free(self.peer_name);
        }
    };

    /// Join via invite token: try direct UDP first, then fall back to blind relay rendezvous.
    pub fn joinWithInvite(self: *PeerManager, tok: *const invite_mod.InviteToken, timeout_ms: u32) !JoinResult {
        return self.joinWithInviteHostCap(tok, if (tok.mesh_name.len > 0) tok.mesh_name else "", &.{"*"}, timeout_ms);
    }

    fn hasOtherActiveTrustedPeer(self: *const PeerManager) bool {
        const now_sec = compat.nowSec();
        if (self.mesh_store) |ms| {
            for (ms.meshes.items) |m| {
                for (m.roster.peers.items) |p| {
                    if (!std.mem.eql(u8, p.did, self.identity.did) and p.isActive(now_sec)) return true;
                }
            }
            return false;
        }
        for (self.roster.peers.items) |p| {
            if (!std.mem.eql(u8, p.did, self.identity.did) and p.isActive(now_sec)) return true;
        }
        return false;
    }

    pub fn joinWithInviteHostCap(
        self: *PeerManager,
        tok: *const invite_mod.InviteToken,
        desired_alias: []const u8,
        host_cap: []const []const u8,
        timeout_ms: u32,
    ) !JoinResult {
        for (host_cap) |cap| {
            if (!config_mod.isValidCapability(cap)) return error.InvalidCapability;
        }

        var enabled_cloak = false;
        if (tok.cloak_key) |tok_ck| {
            if (self.cloak_key) |existing_ck| {
                if (!std.crypto.timing_safe.eql([wire.CLOAK_KEY_LEN]u8, existing_ck, tok_ck)) {
                    return error.CloakKeyMismatch;
                }
            } else {
                if (self.cloak_key_path) |cp| {
                    if (compat.readRegularFileOwnedStrict(self.allocator, cp, 256, 0o077)) |raw_disk| {
                        defer {
                            std.crypto.secureZero(u8, raw_disk);
                            self.allocator.free(raw_disk);
                        }
                        var disk_ck = try wire.parseCloakKeyHex(raw_disk);
                        defer std.crypto.secureZero(u8, &disk_ck);
                        if (!std.crypto.timing_safe.eql([wire.CLOAK_KEY_LEN]u8, disk_ck, tok_ck)) {
                            return error.CloakKeyMismatch;
                        }
                    } else |err| switch (err) {
                        error.FileNotFound => {},
                        else => return err,
                    }
                }
                if (self.sessions.count() > 0 or self.hasOtherActiveTrustedPeer()) return error.CloakActiveSessionsConflict;
                try self.enableCloak(tok_ck);
                enabled_cloak = true;
            }
        } else if (self.cloak_key != null) {
            return error.CloakKeyMismatch;
        }
        errdefer if (enabled_cloak) self.disableCloak();

        var created_mesh = false;
        var existing_joined_mesh = false;
        if (self.mesh_store) |ms| {
            if (!wire.isStrictHex(tok.mesh_id, 16, 16)) return error.InvalidMeshId;
            if (ms.findMeshById(tok.mesh_id)) |existing| {
                if (existing.owned) return error.CannotJoinOwnedMesh;
                existing_joined_mesh = true;
            } else {
                const alias = if (desired_alias.len > 0) desired_alias else if (tok.mesh_name.len > 0) tok.mesh_name else "mesh";
                _ = try ms.ensureJoinedMesh(tok.mesh_id, alias, host_cap);
                created_mesh = true;
            }
            self.active_join_mesh_id = tok.mesh_id;
            self.active_join_inviter_did = tok.inviter_did;
        }
        defer {
            self.active_join_mesh_id = null;
            self.active_join_inviter_did = null;
        }
        errdefer {
            if (created_mesh) {
                if (self.mesh_store) |ms| {
                    if (ms.leaveMesh(tok.mesh_id)) |rid| self.allocator.free(rid) else |_| {}
                    self.syncDefaultMeshPointers();
                }
            }
        }

        const has_distinct_relay = tok.relay_addr.len > 0 and !std.mem.eql(u8, tok.relay_addr, tok.inviter_addr);
        if (tok.inviter_addr.len > 0) {
            const direct_ms: u32 = if (has_distinct_relay) @min(timeout_ms, 1500) else timeout_ms;
            if (self.dialExpected(tok.inviter_addr, tok.inviter_did, tok, direct_ms)) |sess| {
                if (!sess.roster_synced) {
                    self.disconnectDid(sess.peer_did);
                    return error.DialTimeout;
                }
                if (existing_joined_mesh) {
                    if (self.mesh_store) |ms| try ms.setHostCap(tok.mesh_id, host_cap);
                }
                return .{
                    .peer_did = try self.allocator.dupe(u8, sess.peer_did),
                    .peer_name = try self.allocator.dupe(u8, sess.peer_name),
                    .via_relay = false,
                };
            } else |err| switch (err) {
                error.PeerRevoked, error.PeerUntrusted, error.InviteRejected, error.HandshakeRejected => return err,
                else => {
                    if (!has_distinct_relay) return err;
                },
            }
        }
        if (has_distinct_relay) {
            const res = try self.dialViaRelayRendezvous(tok, timeout_ms);
            if (existing_joined_mesh) {
                if (self.mesh_store) |ms| ms.setHostCap(tok.mesh_id, host_cap) catch {};
            }
            return res;
        }
        return error.DialTimeout;
    }

    fn dialViaRelayRendezvous(self: *PeerManager, tok: *const invite_mod.InviteToken, timeout_ms: u32) !JoinResult {
        const relay_hp = try wire.parseHostPort(tok.relay_addr, 7443);
        const relay_sin = try wire.parseIpv4Sockaddr(relay_hp.host, relay_hp.port);
        const relay_dest = wire.sockaddrToStorage(relay_sin);
        const relay_key = wire.SrcKey.fromStorage(relay_dest);

        const local_mgr_sin = try wire.parseIpv4Sockaddr("127.0.0.1", self.bound_port);
        const local_mgr_dest = wire.sockaddrToStorage(local_mgr_sin);
        const local_mgr_key = wire.SrcKey.fromStorage(local_mgr_dest);

        const local_proxy = try wire.bindExclusiveLoopbackUdp();
        defer compat.closeFd(local_proxy.fd);
        const ext_proxy = try wire.bindExclusiveUdp("0.0.0.0", 0);
        defer compat.closeFd(ext_proxy.fd);

        const ProxyCtx = struct {
            local_fd: posix.socket_t,
            ext_fd: posix.socket_t,
            local_mgr_dest: posix.sockaddr.storage,
            local_mgr_key: wire.SrcKey,
            relay_dest: posix.sockaddr.storage,
            relay_key: wire.SrcKey,
            token_hash: [32]u8,
            cloak_key: ?[wire.CLOAK_KEY_LEN]u8,

            fn pump(raw_ctx: ?*anyopaque, _: *PeerManager) void {
                const self_ctx: *@This() = @ptrCast(@alignCast(raw_ctx orelse return));

                var rx: [2128]u8 = undefined;
                var uncloak: [2128]u8 = undefined;
                var tx: [wire.RENDEZVOUS_HDR_LEN + 2048]u8 = undefined;
                var rounds: usize = 0;
                while (rounds < 64 and wire.pollFdReadable(self_ctx.local_fd, 0)) : (rounds += 1) {
                    const pkt = wire.recvfromStorage(self_ctx.local_fd, &rx, true) catch break;
                    if (pkt.len == 0 or pkt.len > 1900) continue;
                    if (!wire.SrcKey.fromStorage(pkt.src).eql(self_ctx.local_mgr_key)) continue;
                    tx[0] = wire.PACKET_RENDEZVOUS;
                    tx[1] = wire.RENDEZVOUS_REQ;
                    @memcpy(tx[2..34], &self_ctx.token_hash);
                    @memcpy(tx[34 .. 34 + pkt.len], rx[0..pkt.len]);
                    _ = wire.sendtoStorageCloaked(self_ctx.ext_fd, tx[0 .. 34 + pkt.len], self_ctx.relay_dest, self_ctx.cloak_key) catch {};
                }
                rounds = 0;
                while (rounds < 64 and wire.pollFdReadable(self_ctx.ext_fd, 0)) : (rounds += 1) {
                    const pkt = wire.recvfromStorage(self_ctx.ext_fd, &rx, true) catch break;
                    if (pkt.len == 0) continue;
                    if (!wire.SrcKey.fromStorage(pkt.src).eql(self_ctx.relay_key)) continue;
                    const raw_rep = if (self_ctx.cloak_key) |ck|
                        (wire.uncloakPacket(ck, rx[0..pkt.len], &uncloak) orelse continue)
                    else
                        rx[0..pkt.len];
                    if (raw_rep.len <= wire.RENDEZVOUS_HDR_LEN) continue;
                    if (raw_rep[0] != wire.PACKET_RENDEZVOUS or raw_rep[1] != wire.RENDEZVOUS_REP) continue;
                    if (!std.mem.eql(u8, raw_rep[2..34], &self_ctx.token_hash)) continue;
                    _ = wire.sendtoStorage(self_ctx.local_fd, raw_rep[wire.RENDEZVOUS_HDR_LEN..], self_ctx.local_mgr_dest) catch {};
                }
            }
        };

        var pctx = ProxyCtx{
            .local_fd = local_proxy.fd,
            .ext_fd = ext_proxy.fd,
            .local_mgr_dest = local_mgr_dest,
            .local_mgr_key = local_mgr_key,
            .relay_dest = relay_dest,
            .relay_key = relay_key,
            .token_hash = tok.tokenHash(),
            .cloak_key = self.cloak_key,
        };
        defer if (pctx.cloak_key) |*ck| std.crypto.secureZero(u8, ck);

        const saved_pump = self.rendezvous_pump;
        const saved_ctx = self.rendezvous_ctx;
        const saved_proxy_port = self.rendezvous_proxy_port;
        self.rendezvous_pump = ProxyCtx.pump;
        self.rendezvous_ctx = &pctx;
        self.rendezvous_proxy_port = local_proxy.bound_port;
        defer {
            self.rendezvous_pump = saved_pump;
            self.rendezvous_ctx = saved_ctx;
            self.rendezvous_proxy_port = saved_proxy_port;
        }

        const proxy_addr = try std.fmt.allocPrint(self.allocator, "127.0.0.1:{d}", .{local_proxy.bound_port});
        defer self.allocator.free(proxy_addr);

        const sess = try self.dialExpected(proxy_addr, tok.inviter_did, tok, timeout_ms);
        if (!sess.roster_synced) {
            self.disconnectDid(sess.peer_did);
            return error.DialTimeout;
        }
        const peer_did = try self.allocator.dupe(u8, sess.peer_did);
        errdefer self.allocator.free(peer_did);
        const peer_name = try self.allocator.dupe(u8, sess.peer_name);
        errdefer self.allocator.free(peer_name);

        // Close the temporary rendezvous session and flush CONNECTION_CLOSE reliably before tearing down the proxy.
        for (0..3) |_| {
            sess.transport.sendClose() catch {};
            sess.transport.flush() catch {};
            compat.sleepMs(15);
            ProxyCtx.pump(&pctx, self);
        }
        self.disconnectDid(peer_did);

        return .{
            .peer_did = peer_did,
            .peer_name = peer_name,
            .via_relay = true,
        };
    }

    pub fn dialWithIntro(
        self: *PeerManager,
        addr_spec: []const u8,
        expected_did: []const u8,
        expected_pq_pin: ?[identity_mod.PQ_PIN_LEN]u8,
        intro_json: []const u8,
        timeout_ms: u32,
    ) !*qs.PeerSession {
        const hp = try wire.parseHostPort(addr_spec, 7443);
        const sin = try wire.parseIpv4Sockaddr(hp.host, hp.port);
        const target_storage = wire.sockaddrToStorage(sin);

        var kp = try qs.generateKemKeyPair();
        defer std.crypto.secureZero(u8, std.mem.asBytes(&kp.secret_key));
        const kem_pub_bytes = kp.public_key.toBytes();
        const cid = qs.randomCid();
        const cid_key = qs.cidToU64(cid);
        var nonce: [16]u8 = undefined;
        compat.randomBytes(&nonce);
        var msg_id_bytes: [4]u8 = undefined;
        compat.randomBytes(&msg_id_bytes);
        const msg_id = std.mem.readInt(u32, &msg_id_bytes, .big);

        const ch_raw = try qs.ClientHello.encodeSignedWithIntro(
            self.allocator,
            self.identity,
            self.config.node_name,
            .intro,
            cid,
            kem_pub_bytes,
            nonce,
            "",
            @splat(0),
            intro_json,
        );

        const bridge_mod = @import("bridge.zig");
        var parsed_intro = bridge_mod.IntroToken.fromJson(self.allocator, intro_json) catch null;
        defer if (parsed_intro) |*pi| pi.deinit(self.allocator);

        const pd = try self.allocator.create(PendingDial);
        pd.* = .{
            .client_cid = cid,
            .kem_sk = kp.secret_key,
            .msg_id = msg_id,
            .client_hello_raw = ch_raw,
            .peer_addr = target_storage,
            .expected_did = try self.allocator.dupe(u8, expected_did),
            .expected_pq_pin = expected_pq_pin,
            .intro_voucher_did = if (parsed_intro) |*pi| try self.allocator.dupe(u8, pi.voucher_did) else null,
            .intro_mesh_id = if (parsed_intro) |*pi| try self.allocator.dupe(u8, pi.mesh_id) else null,
            .is_intro = true,
            .started_ms = compat.monoMs(),
        };
        try self.pending_dials.put(cid_key, pd);
        defer {
            if (self.pending_dials.fetchRemove(cid_key)) |kv| {
                kv.value.deinit(self.allocator);
                self.allocator.destroy(kv.value);
            }
        }

        const deadline = compat.monoMs() + @as(i64, timeout_ms);
        var last_send: i64 = 0;
        while (compat.monoMs() < deadline) {
            const now = compat.monoMs();
            if (now - last_send >= 150) {
                try wire.sendHandshakeChunkedCloaked(self.udp_fd, pd.client_hello_raw, pd.msg_id, target_storage, self.cloakKeyForDest(target_storage));
                last_send = now;
            }
            try self.tick(20);
            if (pd.rejected_status) |st| {
                return switch (st) {
                    .rejected_revoked => error.PeerRevoked,
                    .rejected_untrusted => error.PeerUntrusted,
                    .rejected_invite => error.InviteRejected,
                    else => error.HandshakeRejected,
                };
            }
            if (pd.completed_session != null) {
                return self.sessions.get(cid_key) orelse return error.ConnectionClosed;
            }
        }
        return error.DialTimeout;
    }

    /// Initiate a 1-RTT QUIC connection (or join via invite token) and wait up to timeout_ms.
    pub fn dial(
        self: *PeerManager,
        addr_spec: []const u8,
        join_token: ?*const invite_mod.InviteToken,
        timeout_ms: u32,
    ) !*qs.PeerSession {
        return self.dialExpected(addr_spec, null, join_token, timeout_ms);
    }

    pub fn hasResumptionTicket(self: *const PeerManager, peer_did: []const u8) bool {
        const now = compat.nowSec();
        for (self.resumption_tickets.items) |t| {
            if (std.mem.eql(u8, t.peer_did, peer_did) and now < t.expires_at) return true;
        }
        return false;
    }

    fn takeResumptionTicket(self: *PeerManager, peer_did: []const u8) ?CachedZeroRttTicket {
        const now = compat.nowSec();
        var i: usize = 0;
        while (i < self.resumption_tickets.items.len) {
            if (now >= self.resumption_tickets.items[i].expires_at) {
                var old = self.resumption_tickets.orderedRemove(i);
                old.deinit(self.allocator);
                continue;
            }
            if (std.mem.eql(u8, self.resumption_tickets.items[i].peer_did, peer_did)) {
                return self.resumption_tickets.orderedRemove(i);
            }
            i += 1;
        }
        return null;
    }

    fn storeResumptionTicket(
        self: *PeerManager,
        sess: *const qs.PeerSession,
        ticket: []const u8,
        psk: [32]u8,
        ttl_sec: i64,
    ) void {
        if (ticket.len == 0 or ticket.len > 512) return;
        const now = compat.nowSec();
        for (self.resumption_tickets.items, 0..) |*existing, idx| {
            if (std.mem.eql(u8, existing.peer_did, sess.peer_did)) {
                var old = self.resumption_tickets.orderedRemove(idx);
                old.deinit(self.allocator);
                break;
            }
        }
        if (self.resumption_tickets.items.len >= 64) {
            var old = self.resumption_tickets.orderedRemove(0);
            old.deinit(self.allocator);
        }
        const t_dup = self.allocator.dupe(u8, ticket) catch return;
        const d_dup = self.allocator.dupe(u8, sess.peer_did) catch {
            self.allocator.free(t_dup);
            return;
        };
        const n_dup = self.allocator.dupe(u8, sess.peer_name) catch {
            self.allocator.free(t_dup);
            self.allocator.free(d_dup);
            return;
        };
        self.resumption_tickets.append(self.allocator, .{
            .peer_did = d_dup,
            .peer_name = n_dup,
            .peer_pq_pub = sess.peer_pq_pub,
            .has_pq_pub = sess.has_peer_pq_pub,
            .ticket = t_dup,
            .psk = psk,
            .expires_at = now + @min(@max(ttl_sec, 60), 86400),
        }) catch {
            self.allocator.free(t_dup);
            self.allocator.free(d_dup);
            self.allocator.free(n_dup);
        };
    }

    fn issueZeroRttTicket(self: *PeerManager, sess: *qs.PeerSession) void {
        if (!self.config.quic.zero_rtt or sess.ticket_issued or sess.isIntroSession() or !sess.has_peer_pq_pub) return;
        const pq_pin = identity_mod.computePqPinForDid(self.allocator, sess.peer_did, &sess.peer_pq_pub) catch return;
        var psk: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &psk);
        compat.randomBytes(&psk);
        const ticket = self.zero_rtt_mgr.mintTicket(self.allocator, sess.peer_did, pq_pin, psk, 86400) catch return;
        defer self.allocator.free(ticket);

        const t_b64_len = std.base64.url_safe_no_pad.Encoder.calcSize(ticket.len);
        const t_b64 = self.allocator.alloc(u8, t_b64_len) catch return;
        defer self.allocator.free(t_b64);
        _ = std.base64.url_safe_no_pad.Encoder.encode(t_b64, ticket);

        var p_b64_buf: [64]u8 = undefined;
        defer std.crypto.secureZero(u8, &p_b64_buf);
        const p_b64 = std.base64.url_safe_no_pad.Encoder.encode(&p_b64_buf, &psk);

        var msg: std.ArrayList(u8) = .empty;
        defer msg.deinit(self.allocator);
        msg.appendSlice(self.allocator, "{\"type\":\"ticket\",\"ttl\":86400,\"ticket\":") catch return;
        wire.jsonEscapeAppend(self.allocator, &msg, t_b64) catch return;
        msg.appendSlice(self.allocator, ",\"psk\":") catch return;
        wire.jsonEscapeAppend(self.allocator, &msg, p_b64) catch return;
        msg.append(self.allocator, '}') catch return;
        sess.sendCtrlJson(msg.items) catch return;
        sess.ticket_issued = true;
    }

    /// 0-RTT 1-packet reconnect using a cached PQ resumption ticket.
    pub fn dialZeroRtt(
        self: *PeerManager,
        addr_spec: []const u8,
        expected_did: []const u8,
        timeout_ms: u32,
    ) !*qs.PeerSession {
        var cached = self.takeResumptionTicket(expected_did) orelse return error.NoResumptionTicket;
        defer cached.deinit(self.allocator);

        const hp = try wire.parseHostPort(addr_spec, 7443);
        const sin = try wire.parseIpv4Sockaddr(hp.host, hp.port);
        const target_storage = wire.sockaddrToStorage(sin);

        const cid = qs.randomCid();
        const cid_key = qs.cidToU64(cid);
        var cnonce: [16]u8 = undefined;
        compat.randomBytes(&cnonce);

        const pkt = try qs.encodeZeroRttRequest(self.allocator, cid, cnonce, cached.ticket, cached.psk);
        defer self.allocator.free(pkt);

        self.pending_zero_rtt = .{
            .client_cid = cid,
            .client_nonce = cnonce,
            .psk = cached.psk,
            .peer_did = cached.peer_did,
            .peer_name = cached.peer_name,
            .peer_pq_pub = cached.peer_pq_pub,
            .has_pq_pub = cached.has_pq_pub,
            .peer_addr = target_storage,
        };
        defer {
            if (self.pending_zero_rtt) |*pzr| std.crypto.secureZero(u8, &pzr.psk);
            self.pending_zero_rtt = null;
        }

        const deadline = compat.monoMs() + @as(i64, @max(timeout_ms, 150));
        var last_send: i64 = 0;
        while (compat.monoMs() < deadline) {
            const now = compat.monoMs();
            if (now - last_send >= 80) {
                _ = wire.sendtoStorageCloaked(self.udp_fd, pkt, target_storage, self.cloakKeyForDest(target_storage)) catch {};
                last_send = now;
            }
            try self.tick(10);
            if (self.pending_zero_rtt) |pzr| {
                if (pzr.completed) {
                    return self.sessions.get(cid_key) orelse return error.ConnectionClosed;
                }
            }
        }
        return error.DialTimeout;
    }

    pub fn dialExpected(
        self: *PeerManager,
        addr_spec: []const u8,
        expected_did: ?[]const u8,
        join_token: ?*const invite_mod.InviteToken,
        timeout_ms: u32,
    ) !*qs.PeerSession {
        if (join_token == null and self.config.quic.zero_rtt) {
            if (expected_did) |ed| {
                if (self.hasResumptionTicket(ed)) {
                    if (self.dialZeroRtt(addr_spec, ed, @min(timeout_ms, 300))) |zsess| {
                        return zsess;
                    } else |_| {}
                }
            }
        }
        const hp = try wire.parseHostPort(addr_spec, 7443);
        const sin = try wire.parseIpv4Sockaddr(hp.host, hp.port);
        const target_storage = wire.sockaddrToStorage(sin);

        var kp = try qs.generateKemKeyPair();
        defer std.crypto.secureZero(u8, std.mem.asBytes(&kp.secret_key));
        const kem_pub_bytes = kp.public_key.toBytes();
        const cid = qs.randomCid();
        const cid_key = qs.cidToU64(cid);
        var nonce: [16]u8 = undefined;
        compat.randomBytes(&nonce);
        var msg_id_bytes: [4]u8 = undefined;
        compat.randomBytes(&msg_id_bytes);
        const msg_id = std.mem.readInt(u32, &msg_id_bytes, .big);

        const mode: qs.HandshakeMode = if (join_token != null) .join else .connect;
        const inv_id = if (join_token) |t| t.id else "";
        const inv_proof = if (join_token) |t|
            invite_mod.computeJoinProof(t.secret, self.identity.did, &kem_pub_bytes, &self.identity.pq_pub_bytes, nonce)
        else
            @as([32]u8, @splat(0));

        const ch_raw = try qs.ClientHello.encodeSigned(
            self.allocator,
            self.identity,
            self.config.node_name,
            mode,
            cid,
            kem_pub_bytes,
            nonce,
            inv_id,
            inv_proof,
        );

        const exp_did_src: ?[]const u8 = if (join_token) |t| t.inviter_did else expected_did;
        const pd = try self.allocator.create(PendingDial);
        pd.* = .{
            .client_cid = cid,
            .kem_sk = kp.secret_key,
            .msg_id = msg_id,
            .client_hello_raw = ch_raw,
            .peer_addr = target_storage,
            .expected_did = if (exp_did_src) |d| try self.allocator.dupe(u8, d) else null,
            .expected_pq_pin = if (join_token) |t| t.inviter_pq_pin else null,
            .is_join = join_token != null,
            .started_ms = compat.monoMs(),
        };
        try self.pending_dials.put(cid_key, pd);
        defer {
            if (self.pending_dials.fetchRemove(cid_key)) |kv| {
                kv.value.deinit(self.allocator);
                self.allocator.destroy(kv.value);
            }
        }

        const deadline = compat.monoMs() + @as(i64, timeout_ms);
        var last_send: i64 = 0;

        while (compat.monoMs() < deadline) {
            const now = compat.monoMs();
            if (now - last_send >= 150) {
                try wire.sendHandshakeChunkedCloaked(self.udp_fd, pd.client_hello_raw, pd.msg_id, target_storage, self.cloakKeyForDest(target_storage));
                last_send = now;
            }
            try self.tick(20);
            if (pd.rejected_status) |st| {
                return switch (st) {
                    .rejected_revoked => error.PeerRevoked,
                    .rejected_untrusted => error.PeerUntrusted,
                    .rejected_invite => error.InviteRejected,
                    else => error.HandshakeRejected,
                };
            }
            if (pd.completed_session != null) {
                // Re-lookup session by cid_key across tick() boundaries to prevent UAF on disconnect.
                const sess0 = self.sessions.get(cid_key) orelse return error.ConnectionClosed;
                try self.sendRosterSync(sess0);
                const sync_deadline = compat.monoMs() + @min(@as(i64, timeout_ms), 4000);
                while (compat.monoMs() < sync_deadline) {
                    const live = self.sessions.get(cid_key) orelse return error.ConnectionClosed;
                    if (live.roster_synced) return live;
                    try self.tick(5);
                }
                return self.sessions.get(cid_key) orelse return error.ConnectionClosed;
            }
        }
        return error.DialTimeout;
    }

    // Non-blocking dial for background paths (ICE punch upgrades, relay tunnels, relay failover).
    // Accepts IPv4 literals only so getaddrinfo() never stalls the single-threaded event loop.
    pub fn startDialExpectedAsync(
        self: *PeerManager,
        addr_spec: []const u8,
        expected_did: ?[]const u8,
        timeout_ms: u32,
        set_path: ?wire.PathKind,
        set_rtt_ms: u32,
    ) !void {
        if (self.pending_dials.count() >= 32) return error.TooManyPendingDials;
        const hp = try wire.parseHostPort(addr_spec, 7443);
        const ip4 = if (std.mem.eql(u8, hp.host, "localhost"))
            [4]u8{ 127, 0, 0, 1 }
        else
            wire.parseIpv4Literal(hp.host) orelse return error.NonLiteralAsyncDial;
        const sin = posix.sockaddr.in{
            .family = posix.AF.INET,
            .port = std.mem.nativeToBig(u16, hp.port),
            .addr = @bitCast(ip4),
        };
        const target_storage = wire.sockaddrToStorage(sin);

        if (expected_did) |ed| {
            var pit = self.pending_dials.valueIterator();
            while (pit.next()) |existing| {
                if (existing.*.async_dial) {
                    if (existing.*.expected_did) |eed| {
                        if (std.mem.eql(u8, eed, ed) and wire.SrcKey.fromStorage(existing.*.peer_addr).eql(wire.SrcKey.fromStorage(target_storage))) {
                            return;
                        }
                    }
                }
            }
        }

        var kp = try qs.generateKemKeyPair();
        defer std.crypto.secureZero(u8, std.mem.asBytes(&kp.secret_key));
        const kem_pub_bytes = kp.public_key.toBytes();
        const cid = qs.randomCid();
        const cid_key = qs.cidToU64(cid);
        var nonce: [16]u8 = undefined;
        compat.randomBytes(&nonce);
        var msg_id_bytes: [4]u8 = undefined;
        compat.randomBytes(&msg_id_bytes);
        const msg_id = std.mem.readInt(u32, &msg_id_bytes, .big);

        const ch_raw = try qs.ClientHello.encodeSigned(
            self.allocator,
            self.identity,
            self.config.node_name,
            .connect,
            cid,
            kem_pub_bytes,
            nonce,
            "",
            @as([32]u8, @splat(0)),
        );

        const now = compat.monoMs();
        const pd = self.allocator.create(PendingDial) catch |err| {
            self.allocator.free(ch_raw);
            return err;
        };
        pd.* = .{
            .client_cid = cid,
            .kem_sk = kp.secret_key,
            .msg_id = msg_id,
            .client_hello_raw = ch_raw,
            .peer_addr = target_storage,
            .expected_did = if (expected_did) |d| self.allocator.dupe(u8, d) catch |err| {
                pd.deinit(self.allocator);
                self.allocator.destroy(pd);
                return err;
            } else null,
            .async_dial = true,
            .started_ms = now,
            .last_send_ms = now,
            .deadline_ms = now + @as(i64, timeout_ms),
            .set_path = set_path,
            .set_rtt_ms = set_rtt_ms,
        };
        errdefer {
            pd.deinit(self.allocator);
            self.allocator.destroy(pd);
        }
        try self.pending_dials.put(cid_key, pd);
        wire.sendHandshakeChunkedCloaked(self.udp_fd, pd.client_hello_raw, pd.msg_id, target_storage, self.cloakKeyForDest(target_storage)) catch {};
    }

    pub fn cancelPendingRelayDialsForDid(self: *PeerManager, did: []const u8) void {
        var to_drop: std.ArrayList(u64) = .empty;
        defer to_drop.deinit(self.allocator);
        var pit = self.pending_dials.iterator();
        while (pit.next()) |e| {
            const pd = e.value_ptr.*;
            if (!pd.async_dial or pd.set_path != .relay) continue;
            if (pd.expected_did) |ed| {
                if (std.mem.eql(u8, ed, did)) to_drop.append(self.allocator, e.key_ptr.*) catch {};
            }
        }
        for (to_drop.items) |k| {
            if (self.pending_dials.fetchRemove(k)) |kv| {
                kv.value.deinit(self.allocator);
                self.allocator.destroy(kv.value);
            }
        }
    }

    /// Process incoming UDP packets, Stream 0 roster gossip, pings, and remote closures.
    /// Probe additional roster endpoints as Multipath QUIC standby/active paths when multipath != single.
    fn probeMultipathCandidates(self: *PeerManager, sess: *qs.PeerSession) void {
        if (!sess.quic_v2_active or self.config.quic.multipath == .single or sess.path == .relay) return;
        if (sess.transport.activePathCount() >= 2) return;
        const peer = self.findPeerByDid(sess.peer_did) orelse return;
        const primary = sess.effectivePeerAddress() orelse return;
        const primary_key = wire.SrcKey.fromStorage(primary);
        const standby = (self.config.quic.multipath == .failover);
        for (peer.endpoints.items) |ep| {
            const hp = wire.parseHostPort(ep, 7443) catch continue;
            const ip4 = wire.parseIpv4Literal(hp.host) orelse continue;
            const sin = posix.sockaddr.in{
                .family = posix.AF.INET,
                .port = std.mem.nativeToBig(u16, hp.port),
                .addr = @bitCast(ip4),
            };
            const cand = wire.sockaddrToStorage(sin);
            if (wire.SrcKey.fromStorage(cand).eql(primary_key)) continue;
            const new_cid = sess.transport.rotateToUnusedPeerCid();
            var tok: [8]u8 = undefined;
            compat.randomBytes(&tok);
            _ = sess.transport.addOrProbePath(cand, new_cid, tok, standby) catch break;
            break;
        }
    }

    pub fn tick(self: *PeerManager, poll_ms: i32) !void {
        if (self.on_pump_relays) |cb| cb(self.hook_ctx, self);
        if (self.rendezvous_pump) |cb| cb(self.rendezvous_ctx, self);
        self.pumpCloakTx();
        const ready_a: bool = if (poll_ms > 0) blk: {
            const r = wire.pollTwoFdsReadable(self.udp_fd, self.cloak_sink_fd, poll_ms);
            if (r.b) self.pumpCloakTx();
            break :blk r.a;
        } else true;
        if (ready_a) {
            var uncloak_buf: [wire.BATCH_PKT_BUF]u8 = undefined;
            var rounds: usize = 0;
            while (rounds < 8) : (rounds += 1) {
                const n = self.rx_batch.recv(self.udp_fd);
                if (n == 0) break;
                for (0..n) |idx| {
                    const pkt_len = self.rx_batch.lens[idx];
                    if (pkt_len == 0) continue;
                    const src = self.rx_batch.srcs[idx];
                    const raw = self.rx_batch.bufs[idx][0..pkt_len];
                    const payload = if (self.cloak_key != null and !self.isRelayedStorage(src))
                        (wire.uncloakPacket(self.cloak_key.?, raw, &uncloak_buf) orelse continue)
                    else
                        raw;
                    if (payload.len == 0) continue;
                    self.handleUdpPacket(payload, src);
                }
                if (n < wire.BATCH_MAX) break;
            }
        }

        // Retransmit and expire non-blocking async dials without stalling the event loop.
        {
            const dnow = compat.monoMs();
            var expired_dials: std.ArrayList(u64) = .empty;
            defer expired_dials.deinit(self.allocator);
            var pit = self.pending_dials.iterator();
            while (pit.next()) |e| {
                const pd = e.value_ptr.*;
                if (!pd.async_dial) continue;
                if (pd.rejected_status != null or pd.completed_session != null or dnow >= pd.deadline_ms) {
                    expired_dials.append(self.allocator, e.key_ptr.*) catch {};
                } else if (dnow - pd.last_send_ms >= 150) {
                    wire.sendHandshakeChunkedCloaked(self.udp_fd, pd.client_hello_raw, pd.msg_id, pd.peer_addr, self.cloakKeyForDest(pd.peer_addr)) catch {};
                    pd.last_send_ms = dnow;
                }
            }
            for (expired_dials.items) |k| {
                if (self.pending_dials.fetchRemove(k)) |kv| {
                    kv.value.deinit(self.allocator);
                    self.allocator.destroy(kv.value);
                }
            }
        }

        // Service active sessions: Stream 0 ctrl, typed streams, datagrams, remote closes, keepalives.
        var closed_keys: std.ArrayList(u64) = .empty;
        defer closed_keys.deinit(self.allocator);

        var to_gossip: bool = false;
        var newly_revoked: std.ArrayList([]u8) = .empty;
        defer {
            for (newly_revoked.items) |d| self.allocator.free(d);
            newly_revoked.deinit(self.allocator);
        }

        const now = compat.monoMs();
        const do_ping = (now - self.last_keepalive_ms) >= 5000;
        if (do_ping) self.last_keepalive_ms = now;

        var it = self.sessions.iterator();
        while (it.next()) |entry| {
            const sess = entry.value_ptr.*;
            const idle_limit: i64 = if (sess.confirmed) SESSION_IDLE_TIMEOUT_MS else 5_000;
            if (sess.transport.isRemoteClosed() or sess.isNearPnExhaustion() or (now - sess.last_rx_ms) > idle_limit) {
                try closed_keys.append(self.allocator, entry.key_ptr.*);
                continue;
            }
            // Enforce revocation, lease expiration, or ephemeral intro expiration locally across all meshes.
            if (sess.isIntroSession()) {
                const now_sec = compat.nowSec();
                const intro_expired = sess.intro_expires_at > 0 and now_sec >= sess.intro_expires_at;
                const intro_revoked = self.isRevokedInAnyMesh(sess.peer_did);
                const voucher_bad = if (!sess.is_intro_client) blk: {
                    const vd = sess.intro_voucher_did orelse break :blk true;
                    const mid = sess.intro_mesh_id orelse break :blk true;
                    break :blk !self.isVoucherActiveAdminInMesh(mid, vd);
                } else false;
                if (intro_expired or intro_revoked or voucher_bad) {
                    sess.transport.sendClose() catch {};
                    try closed_keys.append(self.allocator, entry.key_ptr.*);
                    continue;
                }
            } else if (self.isRevokedDid(sess.peer_did) or self.isExpiredDid(sess.peer_did) or (!self.config.auto_trust and sess.roster_synced and !self.isTrustedDid(sess.peer_did))) {
                sess.transport.sendClose() catch {};
                try closed_keys.append(self.allocator, entry.key_ptr.*);
                continue;
            }

            // Drain Stream 0 control frames.
            var frames: std.ArrayList([]u8) = .empty;
            defer {
                for (frames.items) |f| self.allocator.free(f);
                frames.deinit(self.allocator);
            }
            sess.drainCtrlFrames(&frames) catch |err| {
                if (err == error.FrameTooLarge) {
                    sess.transport.sendClose() catch {};
                    try closed_keys.append(self.allocator, entry.key_ptr.*);
                    continue;
                }
            };
            for (frames.items) |f| {
                const changed = self.handleCtrlFrame(sess, f, &newly_revoked) catch false;
                if (changed) to_gossip = true;
            }

            // Dispatch newly accepted peer streams (0x10..0x50), queuing streams whose first byte is reordered.
            const accept_now = compat.monoMs();
            while (sess.transport.acceptRemoteStream()) |sid| {
                var kind_byte: [1]u8 = undefined;
                const n = sess.transport.receiveFromStream(sid, &kind_byte) catch {
                    sess.transport.closeStream(sid) catch {};
                    continue;
                };
                if (n == 1) {
                    if (wire.StreamKind.fromByte(kind_byte[0])) |kind| {
                        if (self.on_stream) |cb| cb(self.hook_ctx, sess, sid, kind);
                    } else {
                        sess.transport.closeStream(sid) catch {};
                    }
                } else if (sess.pending_accept_streams.items.len < 32) {
                    sess.pending_accept_streams.append(sess.allocator, .{ .sid = sid, .created_ms = accept_now }) catch {
                        sess.transport.closeStream(sid) catch {};
                    };
                } else {
                    sess.transport.closeStream(sid) catch {};
                }
            }
            var pi: usize = 0;
            while (pi < sess.pending_accept_streams.items.len) {
                const pa = sess.pending_accept_streams.items[pi];
                var kind_byte: [1]u8 = undefined;
                const n = sess.transport.receiveFromStream(pa.sid, &kind_byte) catch {
                    sess.transport.closeStream(pa.sid) catch {};
                    _ = sess.pending_accept_streams.orderedRemove(pi);
                    continue;
                };
                if (n == 1) {
                    _ = sess.pending_accept_streams.orderedRemove(pi);
                    if (wire.StreamKind.fromByte(kind_byte[0])) |kind| {
                        if (self.on_stream) |cb| cb(self.hook_ctx, sess, pa.sid, kind);
                    } else {
                        sess.transport.closeStream(pa.sid) catch {};
                    }
                } else if (accept_now - pa.created_ms > 2_000) {
                    sess.transport.closeStream(pa.sid) catch {};
                    _ = sess.pending_accept_streams.orderedRemove(pi);
                } else {
                    pi += 1;
                }
            }

            // Dispatch received QUIC DATAGRAMs (0x01 VPN, 0x02 UDP proxy, 0x05 term_sync, 0x06 pipe_dgram, 0x07 probe).
            while (sess.transport.recvDatagram()) |dgram| {
                defer self.allocator.free(dgram);
                if (dgram.len > 1) {
                    if (wire.DatagramKind.fromByte(dgram[0])) |dk| {
                        if (dk == .path_challenge or dk == .path_response) continue;
                        if (dk == .probe) {
                            self.handleProbeDatagram(sess, dgram[1..]);
                            continue;
                        }
                        if (self.on_datagram) |cb| cb(self.hook_ctx, sess, dk, dgram[1..]);
                    }
                }
            }

            // Send sub-ms unreliable DATAGRAM probes every 2s on v2 sessions for jitter/RTT telemetry.
            if (sess.quic_v2_active and (now - sess.last_probe_sent_ms) >= 2000) {
                sess.last_probe_sent_ms = now;
                sess.probe_seq +%= 1;
                var p_dgram: [26]u8 = undefined;
                p_dgram[0] = @backingInt(wire.DatagramKind.probe);
                p_dgram[1] = 0; // ping
                std.mem.writeInt(u64, p_dgram[2..10], sess.probe_seq, .big);
                std.mem.writeInt(u64, p_dgram[10..18], @intCast(@max(@as(i64, 0), compat.monoMs()) * 1000), .big);
                std.mem.writeInt(u64, p_dgram[18..26], 0, .big);
                sess.sendDatagram(&p_dgram) catch {};
            }

            if (do_ping) {
                sess.last_ping_sent_ms = now;
                var pbuf: [96]u8 = undefined;
                const ping_msg = std.fmt.bufPrint(&pbuf, "{{\"type\":\"ping\",\"ts\":{d}}}", .{now}) catch "";
                if (ping_msg.len > 0) sess.sendCtrlJson(ping_msg) catch {};
                self.probeMultipathCandidates(sess);
            }

            sess.transport.flush() catch {};
        }
        self.pumpCloakTx();
        if (self.rendezvous_pump) |cb| cb(self.rendezvous_ctx, self);

        var closed_any = false;
        for (closed_keys.items) |key| {
            if (self.sessions.fetchRemove(key)) |kv| {
                self.unregisterSessionCids(kv.value);
                const was_confirmed = kv.value.confirmed;
                if (was_confirmed) {
                    const still_has_live = self.findSessionByDid(kv.value.peer_did) != null;
                    if (!still_has_live) {
                        closed_any = true;
                        if (self.mesh_store) |ms| ms.dropAdvertisedFromPeer(kv.value.peer_did);
                    }
                    if (self.on_session_closed) |cb| cb(self.hook_ctx, kv.value);
                }
                kv.value.deinit();
            }
        }
        if (closed_any) self.broadcastBridgeAds();
        for (newly_revoked.items) |rev_did| {
            if (self.mesh_store) |ms| {
                for (ms.meshes.items) |m| {
                    if (!m.roster.isTrustedDid(rev_did)) {
                        ms.dropAdvertisedFromPeerInMesh(rev_did, m.id);
                        closed_any = true;
                    }
                }
            }
            if (!self.isTrustedDid(rev_did)) self.disconnectDid(rev_did);
        }
        if (closed_any) self.broadcastBridgeAds();
        if (to_gossip) {
            self.persistRoster();
            self.broadcastRoster();
            if (self.on_roster_changed) |cb| cb(self.hook_ctx);
        }
        self.pumpCloakTx();
    }

    pub fn broadcastRoster(self: *PeerManager) void {
        var it = self.sessions.valueIterator();
        while (it.next()) |s| {
            if (!s.*.confirmed) continue;
            self.sendRosterSync(s.*) catch {};
        }
    }

    pub fn broadcastBridgeAds(self: *PeerManager) void {
        if (self.mesh_store == null) return;
        var it = self.sessions.valueIterator();
        while (it.next()) |s| {
            if (!s.*.confirmed) continue;
            self.sendBridgeAds(s.*) catch {};
        }
    }

    pub fn sendBridgeAds(self: *PeerManager, sess: *qs.PeerSession) !void {
        if (sess.isIntroSession()) return;
        const ms = self.mesh_store orelse return;
        for (ms.meshes.items) |m| {
            const peer = m.roster.findPeerByDid(sess.peer_did) orelse continue;
            if (!peer.isActive(compat.nowSec())) continue;
            if (sess.has_peer_pq_pub and !peer.matchesPqPub(sess.peer_pq_pub)) continue;
            const ads = try ms.buildBridgeAdsJsonForPeer(self.allocator, m, sess.peer_did);
            defer self.allocator.free(ads);
            var out: std.ArrayList(u8) = .empty;
            defer out.deinit(self.allocator);
            try out.appendSlice(self.allocator, "{\"type\":\"bridge_ads\",\"mesh_id\":");
            try wire.jsonEscapeAppend(self.allocator, &out, m.id);
            try out.appendSlice(self.allocator, ",\"peers\":");
            try out.appendSlice(self.allocator, ads);
            try out.append(self.allocator, '}');
            try sess.sendCtrlJson(out.items);
        }
    }

    fn sendSingleMeshRosterSync(self: *PeerManager, sess: *qs.PeerSession, m: *const mesh_store_mod.MeshContext) !void {
        const is_joining_mesh = if (self.active_join_mesh_id) |jid|
            (if (self.active_join_inviter_did) |idid|
                std.mem.eql(u8, jid, m.id) and std.mem.eql(u8, idid, sess.peer_did)
            else
                false)
        else
            false;
        if (!is_joining_mesh) {
            const peer = m.roster.findPeerByDid(sess.peer_did) orelse return;
            if (!peer.isActive(compat.nowSec())) return;
            if (sess.has_peer_pq_pub and !peer.matchesPqPub(sess.peer_pq_pub)) return;
        }
        const rjson = try m.roster.toJson(self.allocator);
        defer self.allocator.free(rjson);
        var msg: std.ArrayList(u8) = .empty;
        defer msg.deinit(self.allocator);
        try msg.appendSlice(self.allocator, "{\"type\":\"roster\",\"mesh_id\":");
        try wire.jsonEscapeAppend(self.allocator, &msg, m.id);
        try msg.appendSlice(self.allocator, ",\"roster\":");
        try msg.appendSlice(self.allocator, rjson);
        try msg.append(self.allocator, '}');
        try sess.sendCtrlJson(msg.items);
    }

    pub fn sendRosterSyncWithPriority(self: *PeerManager, sess: *qs.PeerSession, priority_mesh_id: ?[]const u8) !void {
        if (sess.isIntroSession()) return;
        if (self.mesh_store) |ms| {
            if (priority_mesh_id) |pid| {
                if (ms.findMeshById(pid)) |pm| {
                    try self.sendSingleMeshRosterSync(sess, pm);
                }
            }
            for (ms.meshes.items) |m| {
                if (priority_mesh_id) |pid| {
                    if (std.mem.eql(u8, m.id, pid)) continue;
                }
                try self.sendSingleMeshRosterSync(sess, m);
            }
            self.sendBridgeAds(sess) catch {};
            return;
        }
        const rjson = try self.roster.toJson(self.allocator);
        defer self.allocator.free(rjson);
        const msg = try std.fmt.allocPrint(self.allocator, "{{\"type\":\"roster\",\"roster\":{s}}}", .{rjson});
        defer self.allocator.free(msg);
        try sess.sendCtrlJson(msg);
    }

    pub fn sendRosterSync(self: *PeerManager, sess: *qs.PeerSession) !void {
        return self.sendRosterSyncWithPriority(sess, null);
    }

    fn resolveTargetRoster(self: *PeerManager, mesh_q: ?[]const u8) !*roster_mod.Roster {
        if (self.mesh_store) |ms| {
            const m = if (mesh_q) |q|
                (if (q.len > 0) (ms.findMeshMut(q) orelse return error.MeshNotFound) else (ms.defaultMesh() orelse return error.NoMeshConfigured))
            else
                (ms.defaultMesh() orelse return error.NoMeshConfigured);
            return &m.roster;
        }
        return self.roster;
    }

    /// Issue a signed revocation, persist roster, gossip to peers, and immediately drop the revoked peer.
    pub fn revokePeer(self: *PeerManager, query: []const u8) ![]u8 {
        return self.revokePeerInMesh(null, query);
    }

    pub fn revokePeerInMesh(self: *PeerManager, mesh_q: ?[]const u8, query: []const u8) ![]u8 {
        var resolved_mesh: ?*mesh_store_mod.MeshContext = null;
        const target_roster = blk: {
            if (self.mesh_store) |ms| {
                if (mesh_q != null and mesh_q.?.len > 0) {
                    const m = ms.findMeshMut(mesh_q.?) orelse return error.MeshNotFound;
                    resolved_mesh = m;
                    break :blk &m.roster;
                }
                switch (ms.resolvePeerTarget(query)) {
                    .direct => |d| {
                        resolved_mesh = d.mesh;
                        break :blk &d.mesh.roster;
                    },
                    else => {},
                }
                const dm = ms.defaultMesh() orelse return error.NoMeshConfigured;
                resolved_mesh = dm;
                break :blk &dm.roster;
            }
            break :blk self.roster;
        };
        try self.ensureLocalAdminInRoster(target_roster);
        const target = target_roster.findPeer(query) orelse return error.PeerNotFound;
        const target_did = try self.allocator.dupe(u8, target.did);
        errdefer self.allocator.free(target_did);
        const target_name = try self.allocator.dupe(u8, target.name);
        defer self.allocator.free(target_name);

        var att = try target_roster.issue(self.identity, .{
            .action = .revoke,
            .subject_did = target_did,
            .subject_name = target_name,
        });
        att.deinit(self.allocator);
        self.persistRoster();

        if (self.mesh_store) |ms| {
            if (resolved_mesh) |rm| {
                ms.dropAdvertisedFromPeerInMesh(target_did, rm.id);
                self.broadcastBridgeAds();
            }
        }

        // Broadcast revocation to all other peers first, then close the revoked peer's session if untrusted everywhere.
        var it = self.sessions.valueIterator();
        while (it.next()) |s| {
            if (!std.mem.eql(u8, s.*.peer_did, target_did)) {
                self.sendRosterSync(s.*) catch {};
            }
        }
        if (!self.isTrustedDid(target_did)) self.disconnectDid(target_did);
        if (self.on_roster_changed) |cb| cb(self.hook_ctx);
        return target_did;
    }

    fn ensureLocalAdminInRoster(self: *const PeerManager, r: *const roster_mod.Roster) !void {
        if (r.findPeerByDid(self.identity.did)) |me| {
            if (me.role != .admin or !me.isActive(compat.nowSec())) return error.AdminRequired;
            return;
        }
        if (self.config.node_role == .relay) return error.AdminRequired;
    }

    pub fn setPolicy(self: *PeerManager, params: roster_mod.Roster.PolicyParams) !void {
        return self.setPolicyInMesh(null, params);
    }

    pub fn setPolicyInMesh(self: *PeerManager, mesh_q: ?[]const u8, params: roster_mod.Roster.PolicyParams) !void {
        const r = try self.resolveTargetRoster(mesh_q);
        try self.ensureLocalAdminInRoster(r);
        var att = try r.issuePolicySet(self.identity, params);
        att.deinit(self.allocator);
        self.persistRoster();
        self.broadcastRoster();
    }

    pub fn delPolicy(self: *PeerManager, policy_id: []const u8) !void {
        return self.delPolicyInMesh(null, policy_id);
    }

    pub fn delPolicyInMesh(self: *PeerManager, mesh_q: ?[]const u8, policy_id: []const u8) !void {
        const r = try self.resolveTargetRoster(mesh_q);
        try self.ensureLocalAdminInRoster(r);
        var att = try r.issuePolicyDel(self.identity, policy_id);
        att.deinit(self.allocator);
        self.persistRoster();
        self.broadcastRoster();
    }

    pub fn setPeerGroups(self: *PeerManager, query: []const u8, groups: []const []const u8) ![]u8 {
        return self.setPeerGroupsInMesh(null, query, groups);
    }

    pub fn setPeerGroupsInMesh(self: *PeerManager, mesh_q: ?[]const u8, query: []const u8, groups: []const []const u8) ![]u8 {
        const r = try self.resolveTargetRoster(mesh_q);
        try self.ensureLocalAdminInRoster(r);
        const target = r.findPeer(query) orelse return error.PeerNotFound;
        const target_did = try self.allocator.dupe(u8, target.did);
        errdefer self.allocator.free(target_did);
        const target_name = try self.allocator.dupe(u8, target.name);
        defer self.allocator.free(target_name);
        const target_role = target.role;
        const target_exit = target.exit_node;
        const target_exp = target.expires_at;
        const target_ip4 = try self.allocator.dupe(u8, target.overlay_ipv4);
        defer self.allocator.free(target_ip4);
        const target_ip6 = try self.allocator.dupe(u8, target.overlay_ipv6);
        defer self.allocator.free(target_ip6);
        var allow_dup: std.ArrayList([]const u8) = .empty;
        defer allow_dup.deinit(self.allocator);
        for (target.allow.items) |a| try allow_dup.append(self.allocator, a);
        var eps_dup: std.ArrayList([]const u8) = .empty;
        defer eps_dup.deinit(self.allocator);
        for (target.endpoints.items) |e| try eps_dup.append(self.allocator, e);
        var subs_dup: std.ArrayList([]const u8) = .empty;
        defer subs_dup.deinit(self.allocator);
        for (target.subnets.items) |s| try subs_dup.append(self.allocator, s);

        var att = try r.issue(self.identity, .{
            .action = .update,
            .subject_did = target_did,
            .subject_name = target_name,
            .role = target_role,
            .tags = groups,
            .allow = allow_dup.items,
            .overlay_ipv4 = target_ip4,
            .overlay_ipv6 = target_ip6,
            .endpoints = eps_dup.items,
            .subnets = subs_dup.items,
            .exit_node = target_exit,
            .expires_at = target_exp,
            .clear_tags = true,
        });
        att.deinit(self.allocator);
        self.persistRoster();
        self.broadcastRoster();
        return target_did;
    }

    fn isPendingDialSrc(self: *const PeerManager, src: posix.sockaddr.storage) bool {
        const sk = wire.SrcKey.fromStorage(src);
        var pit = self.pending_dials.valueIterator();
        while (pit.next()) |pd| {
            if (wire.SrcKey.fromStorage(pd.*.peer_addr).eql(sk)) return true;
        }
        return false;
    }

    fn verifyCachedInviteProof(
        self: *const PeerManager,
        invite_id: []const u8,
        client_did: []const u8,
        kem_pub: []const u8,
        pq_pub: []const u8,
        nonce: [16]u8,
        proof: [32]u8,
    ) bool {
        if (invite_id.len == 0) return false;
        const now = compat.nowSec();
        if (self.mesh_store) |ms| {
            for (ms.meshes.items) |m| {
                for (m.invites.tokens.items) |tok| {
                    if (!std.mem.eql(u8, tok.id, invite_id) or now >= tok.expires_at) continue;
                    const expected = invite_mod.computeJoinProof(tok.secret, client_did, kem_pub, pq_pub, nonce);
                    if (std.crypto.timing_safe.eql([32]u8, expected, proof)) return true;
                }
            }
            return false;
        }
        for (self.invites.tokens.items) |tok| {
            if (!std.mem.eql(u8, tok.id, invite_id) or now >= tok.expires_at) continue;
            const expected = invite_mod.computeJoinProof(tok.secret, client_did, kem_pub, pq_pub, nonce);
            if (std.crypto.timing_safe.eql([32]u8, expected, proof)) return true;
        }
        return false;
    }

    fn handleUdpPacket(self: *PeerManager, data: []const u8, src: posix.sockaddr.storage) void {
        const b0 = data[0];
        if (b0 == wire.PACKET_HANDSHAKE_FRAG) {
            if (!wire.HandshakeReassembler.isValidFragmentHeaderForSrc(data, src)) return;
            const now_ms = compat.monoMs();
            const is_trusted_src = self.isRelayedStorage(src) or self.isPendingDialSrc(src);
            if (!self.frag_rl.allow(src, now_ms)) return;
            if (!is_trusted_src and !self.global_frag_rl.allow(now_ms)) return;
            const reasm = if (is_trusted_src) &self.trusted_reassembler else &self.reassembler;
            if (reasm.feed(data, src) catch null) |full| {
                defer self.allocator.free(full);
                if (full.len > 0) {
                    if (full[0] == wire.PACKET_CLIENT_HELLO) {
                        self.handleClientHello(full, src);
                    } else if (full[0] == wire.PACKET_SERVER_HELLO) {
                        self.handleServerHello(full, src);
                    }
                }
            }
            return;
        }
        if (b0 == wire.PACKET_CLIENT_HELLO) {
            self.handleClientHello(data, src);
            return;
        }
        if (b0 == wire.PACKET_SERVER_HELLO) {
            self.handleServerHello(data, src);
            return;
        }
        if (b0 == wire.PACKET_ZERO_RTT and data.len >= 4) {
            if (std.mem.eql(u8, data[1..4], &qs.ZERO_RTT_REQ_MAGIC)) {
                self.handleZeroRttRequest(data, src);
            } else if (std.mem.eql(u8, data[1..4], &qs.ZERO_RTT_ACK_MAGIC)) {
                self.handleZeroRttReply(data, src);
            }
            return;
        }
        // ShortHeader QUIC 1-RTT packet: 01xxxxxx + 8-byte DCID
        if ((b0 & 0xC0) == 0x40 and data.len >= 1 + wire.CONN_ID_LEN + 1 + 16) {
            const dcid: [wire.CONN_ID_LEN]u8 = data[1..][0..wire.CONN_ID_LEN].*;
            const key = qs.cidToU64(dcid);
            const maybe_sess = self.sessions.get(key) orelse if (self.cid_to_session.get(key)) |pk| self.sessions.get(pk) else null;
            if (maybe_sess) |sess| {
                sess.feedPacketSafe(data, src) catch return;
                sess.last_rx_ms = compat.monoMs();
                sess.clearCachedServerHello();
                if (sess.migrated_addr_dirty) {
                    sess.migrated_addr_dirty = false;
                    if (sess.effectivePeerAddress()) |pa| {
                        if (!self.isRelayedStorage(pa)) {
                            if (wire.formatStorage(self.allocator, pa)) |src_ep| {
                                defer self.allocator.free(src_ep);
                                self.updatePeerEndpoint(sess.peer_did, src_ep);
                            } else |_| {}
                        }
                    }
                }
                if (!sess.confirmed) {
                    sess.confirmed = true;
                    self.disconnectOtherSessionsForDid(sess.peer_did, sess);
                    if (sess.effectivePeerAddress()) |pa| {
                        if (!self.isRelayedStorage(pa)) {
                            if (wire.formatStorage(self.allocator, pa)) |src_ep| {
                                defer self.allocator.free(src_ep);
                                self.updatePeerEndpoint(sess.peer_did, src_ep);
                            } else |_| {}
                        }
                    }
                    if (self.on_session_opened) |cb| cb(self.hook_ctx, sess);
                    if (!sess.isIntroSession()) {
                        if (sess.join_redeemed) {
                            self.sendRosterSyncWithPriority(sess, sess.pending_join_mesh_id) catch {};
                            var oit = self.sessions.valueIterator();
                            while (oit.next()) |other| {
                                if (other.* != sess and other.*.confirmed and !other.*.isIntroSession()) {
                                    self.sendRosterSync(other.*) catch {};
                                }
                            }
                            if (sess.pending_join_mesh_id) |jm| {
                                self.allocator.free(jm);
                                sess.pending_join_mesh_id = null;
                            }
                            sess.join_redeemed = false;
                        } else {
                            self.sendRosterSync(sess) catch {};
                        }
                    }
                }
            }
            return;
        }
        // STUN (0x00..0x3F) or libmesh signaling (0xD0..0xDF) routed to extension callback.
        if (self.on_raw_packet) |cb| {
            cb(self.hook_ctx, self.udp_fd, data, src);
        }
    }

    fn reloadInvitesIfChangedUnlocked(self: *PeerManager) void {
        const ip = self.invites_path orelse return;
        const st = compat.statPath(ip) orelse return;
        if (st.mtime_sec == self.invites_mtime_sec and st.mtime_nsec == self.invites_mtime_nsec and st.size == self.invites_size) {
            return;
        }
        if (invite_mod.InviteStore.load(self.allocator, ip)) |disk_store| {
            var mutable_disk = disk_store;
            defer mutable_disk.deinit();
            self.invites.deinit();
            self.invites.* = invite_mod.InviteStore.init(self.allocator);
            for (mutable_disk.tokens.items) |dt| {
                if (dt.clone(self.allocator)) |c| self.invites.add(c) catch {} else |_| {}
            }
            self.invites_mtime_sec = st.mtime_sec;
            self.invites_mtime_nsec = st.mtime_nsec;
            self.invites_size = st.size;
        } else |_| {}
    }

    fn reloadAllMeshInvites(self: *PeerManager) void {
        const ms = self.mesh_store orelse return;
        const now_ms = compat.monoMs();
        if (self.last_invites_reload_ms != 0 and (now_ms - self.last_invites_reload_ms) < 1000) return;
        self.last_invites_reload_ms = now_ms;
        for (ms.meshes.items) |m| {
            const ip = m.invites_path orelse continue;
            const st = compat.statPath(ip) orelse continue;
            if (st.mtime_sec == m.invites_mtime_sec and st.mtime_nsec == m.invites_mtime_nsec and st.size == m.invites_size) continue;
            const lock = compat.FileLock.acquire(self.allocator, ip);
            defer if (lock) |l| l.release();
            if (invite_mod.InviteStore.load(self.allocator, ip)) |fresh| {
                m.invites.deinit();
                m.invites = fresh;
                m.invites_mtime_sec = st.mtime_sec;
                m.invites_mtime_nsec = st.mtime_nsec;
                m.invites_size = st.size;
            } else |_| {}
        }
    }

    fn hasInviteId(self: *const PeerManager, id: []const u8) bool {
        if (id.len == 0) return false;
        if (self.mesh_store) |ms| {
            for (ms.meshes.items) |m| {
                for (m.invites.tokens.items) |t| {
                    if (std.mem.eql(u8, t.id, id)) return true;
                }
            }
            return false;
        }
        for (self.invites.tokens.items) |t| {
            if (std.mem.eql(u8, t.id, id)) return true;
        }
        return false;
    }

    fn handleClientHello(self: *PeerManager, data: []const u8, src: posix.sockaddr.storage) void {
        const now_ms = compat.monoMs();
        // Pre-crypto filter: check syntax, timestamp freshness, self-reflection, and known DID/invite before rate limits & PQ verify.
        const meta = qs.ClientHello.peekMeta(data) catch return;
        if (meta.mode == .share) return;
        if (std.mem.eql(u8, meta.did, self.identity.did)) return;
        // Enforce post-reassembly tunnel-type-to-mode binding on E2E intro tunnels.
        if (self.isE2eIntroTunnelStorage(src, null, null) and meta.mode != .intro) return;

        if (!self.handshake_rl.allow(src, now_ms)) return;
        var ch_hash: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(data, &ch_hash, .{});
        {
            const src_key = wire.SrcKey.fromStorage(src);
            var sit = self.sessions.valueIterator();
            while (sit.next()) |sp| {
                const existing = sp.*;
                if (!existing.is_server or existing.rx_pn_init) continue;
                const cached_hash = existing.cached_client_hello_hash orelse continue;
                const cached_sh = existing.cached_server_hello orelse continue;
                const peer_addr = existing.effectivePeerAddress() orelse continue;
                if (!wire.SrcKey.fromStorage(peer_addr).eql(src_key)) continue;
                if (std.crypto.timing_safe.eql([32]u8, cached_hash, ch_hash)) {
                    wire.sendHandshakeChunkedCloaked(self.udp_fd, cached_sh, existing.cached_server_hello_msg_id, src, self.cloakKeyForDest(src)) catch {};
                    return;
                }
            }
        }
        if (meta.mode == .join) {
            if (!self.join_rl.allow(src, now_ms)) return;
            if (self.mesh_store != null) {
                if (!self.hasInviteId(meta.invite_id)) self.reloadAllMeshInvites();
            } else if (self.invites_path) |ip| {
                if (!self.hasInviteId(meta.invite_id) and (now_ms - self.last_invites_reload_ms) >= 1_000) {
                    self.last_invites_reload_ms = now_ms;
                    const lock = compat.FileLock.acquire(self.allocator, ip);
                    defer if (lock) |l| l.release();
                    self.reloadInvitesIfChangedUnlocked();
                }
            }
            // Verify cheap 32-byte HMAC invite_proof BEFORE consuming global_handshake_rl, ML-DSA-65, or disk locks.
            if (!self.verifyCachedInviteProof(meta.invite_id, meta.did, meta.client_kem_pub, meta.client_pq_pub, meta.client_nonce, meta.invite_proof)) {
                return;
            }
        } else if (meta.mode == .intro) {
            if (self.mesh_store == null or self.config.node_role == .relay) return;
            // Only accept E2E intro handshakes arriving from an active e2e_intro loopback tunnel.
            if (!self.isE2eIntroTunnelStorage(src, null, null)) return;
            if (self.isRevokedInAnyMesh(meta.did)) return;
            if (!self.join_rl.allow(src, now_ms)) return;
        } else {
            const stealth_mode = self.config.effectiveStealth() or self.cloak_key != null;
            if (stealth_mode) {
                // In stealth/cloaked/relay mode, drop revoked/expired/unknown DIDs before global RL and ML-DSA-65.
                if (!self.config.auto_trust and !self.isTrustedDid(meta.did)) return;
            } else if (!self.config.auto_trust and
                !self.isTrustedDid(meta.did) and
                !self.isRevokedDid(meta.did) and
                !self.isExpiredDid(meta.did))
            {
                return;
            }
            // Reject spoofed DIDs whose ML-DSA-65 pubkey does not match any active roster entry before ML-DSA-65 verify.
            if (!self.config.auto_trust and self.isTrustedDid(meta.did) and meta.client_pq_pub.len == qs.PQ_PUB_LEN) {
                const pq_arr: [qs.PQ_PUB_LEN]u8 = meta.client_pq_pub[0..qs.PQ_PUB_LEN].*;
                const pq_ok = if (self.mesh_store) |ms|
                    ms.matchesPqPubAnyMesh(meta.did, pq_arr)
                else if (self.roster.findPeerByDid(meta.did)) |p|
                    p.matchesPqPub(pq_arr)
                else
                    false;
                if (!pq_ok) return;
            }
        }
        if (!self.global_handshake_rl.allow(now_ms)) return;
        if (self.sessions.count() >= MAX_SESSIONS) return;
        var unconfirmed_for_did: usize = 0;
        var uit = self.sessions.valueIterator();
        while (uit.next()) |s| {
            if (!s.*.confirmed and std.mem.eql(u8, s.*.peer_did, meta.did)) unconfirmed_for_did += 1;
        }
        if (unconfirmed_for_did >= 2) return;

        var ch = qs.ClientHello.decodeAndVerify(self.allocator, data) catch return;
        defer ch.deinit(self.allocator);

        const is_relayed_early = self.isRelayedStorage(src);
        const use_cloak_early = !is_relayed_early and self.cloak_key != null and self.cloak_sink_addr != null and self.cloak_tx_fd >= 0;
        if (use_cloak_early and self.hasRemoteCid(ch.client_cid)) return;

        const bridge_mod = @import("bridge.zig");
        var status: qs.HandshakeStatus = .ok;
        var redeemed_invite: ?invite_mod.InviteToken = null;
        defer if (redeemed_invite) |*t| t.deinit(self.allocator);
        var redeemed_mesh: ?*mesh_store_mod.MeshContext = null;
        var verified_intro: ?bridge_mod.IntroToken = null;
        defer if (verified_intro) |*vi| vi.deinit(self.allocator);
        var intro_mesh_id: ?[]const u8 = null;

        if (ch.mode == .intro) {
            const ms = self.mesh_store orelse return;
            if (self.isRevokedInAnyMesh(ch.client_did)) return;
            var itok = bridge_mod.IntroToken.fromJson(self.allocator, ch.intro_json) catch return;
            errdefer itok.deinit(self.allocator);
            const now_sec = compat.nowSec();
            // Validate cheap metadata, tunnel binding, and exact voucher mesh membership before ML-DSA-65 verification.
            if (itok.isExpired(now_sec) or
                !std.mem.eql(u8, itok.src_did, ch.client_did) or
                !std.mem.eql(u8, &itok.src_pq_pub, &ch.client_pq_pub) or
                !std.mem.eql(u8, itok.dst_did, self.identity.did) or
                !self.isE2eIntroTunnelStorage(src, itok.src_did, itok.voucher_did))
            {
                itok.deinit(self.allocator);
                return;
            }
            const m = ms.findMeshById(itok.mesh_id) orelse {
                itok.deinit(self.allocator);
                return;
            };
            if (m.host_cap.items.len == 0) {
                itok.deinit(self.allocator);
                return;
            }
            const vp = m.roster.findPeerByDid(itok.voucher_did) orelse {
                itok.deinit(self.allocator);
                return;
            };
            if (!vp.isActive(now_sec) or vp.role != .admin or !vp.matchesPqPub(itok.voucher_pq_pub)) {
                itok.deinit(self.allocator);
                return;
            }
            if (!itok.verify(self.allocator)) {
                itok.deinit(self.allocator);
                return;
            }
            if (!self.intro_replay_cache.checkAndInsert(&itok.id, now_ms)) {
                itok.deinit(self.allocator);
                return;
            }
            intro_mesh_id = m.id;
            verified_intro = itok;
        } else if (ch.mode == .join) {
            if (self.mesh_store) |ms| {
                const m = ms.findInviteMesh(ch.invite_id) orelse return;
                if (m.roster.isRevokedDid(ch.client_did)) {
                    status = .rejected_revoked;
                } else {
                    const inv_lock = if (m.invites_path) |ip| (compat.FileLock.acquireStrict(self.allocator, ip) catch return) else null;
                    defer if (inv_lock) |l| l.release();
                    if (m.invites_path) |ip| {
                        if (invite_mod.InviteStore.load(self.allocator, ip)) |fresh| {
                            m.invites.deinit();
                            m.invites = fresh;
                        } else |_| {}
                    }
                    redeemed_invite = m.invites.redeem(ch.invite_id, ch.client_did, &ch.client_kem_pub, &ch.client_pq_pub, ch.client_nonce, ch.invite_proof);
                    if (redeemed_invite == null) return;
                    if (m.invites_path) |ip| {
                        m.invites.save(ip) catch return;
                        if (compat.statPath(ip)) |st| {
                            m.invites_mtime_sec = st.mtime_sec;
                            m.invites_mtime_nsec = st.mtime_nsec;
                            m.invites_size = st.size;
                        }
                    }
                    redeemed_mesh = m;
                }
            } else {
                if (self.roster.isRevokedDid(ch.client_did)) {
                    status = .rejected_revoked;
                } else {
                    const inv_lock = if (self.invites_path) |ip| (compat.FileLock.acquireStrict(self.allocator, ip) catch return) else null;
                    defer if (inv_lock) |l| l.release();
                    self.reloadInvitesIfChangedUnlocked();
                    redeemed_invite = self.invites.redeem(ch.invite_id, ch.client_did, &ch.client_kem_pub, &ch.client_pq_pub, ch.client_nonce, ch.invite_proof);
                    if (redeemed_invite == null) return;
                    if (self.invites_path) |ip| {
                        self.invites.save(ip) catch return;
                        if (compat.statPath(ip)) |st| {
                            self.invites_mtime_sec = st.mtime_sec;
                            self.invites_mtime_nsec = st.mtime_nsec;
                            self.invites_size = st.size;
                        }
                    }
                }
            }
        } else {
            if (self.isRevokedDid(ch.client_did) or self.isExpiredDid(ch.client_did)) {
                status = .rejected_revoked;
            } else if (!self.isTrustedDid(ch.client_did) and !self.config.auto_trust) {
                return;
            } else if (self.findPeerByDid(ch.client_did) != null) {
                if (!self.matchesPqPub(ch.client_did, ch.client_pq_pub)) return;
            }
        }

        if (status != .ok) {
            // Strict silent-drop in stealth/cloaked/relay mode: emit zero response bytes to rejected handshakes.
            if (self.config.effectiveStealth() or self.cloak_key != null) return;
            if (!self.reject_rl.allow(src, now_ms) or !self.global_reject_rl.allow(now_ms)) return;
            const srv_cid = qs.randomCid();
            var srv_nonce: [16]u8 = undefined;
            compat.randomBytes(&srv_nonce);
            var srv_msg_id_bytes: [4]u8 = undefined;
            compat.randomBytes(&srv_msg_id_bytes);
            const srv_msg_id = std.mem.readInt(u32, &srv_msg_id_bytes, .big);
            const sh_raw = qs.ServerHello.encodeSigned(
                self.allocator,
                self.identity,
                self.config.node_name,
                status,
                srv_cid,
                ch.client_cid,
                @splat(0),
                srv_nonce,
                ch.raw_bytes,
            ) catch return;
            defer self.allocator.free(sh_raw);
            wire.sendHandshakeChunkedCloaked(self.udp_fd, sh_raw, srv_msg_id, src, self.cloakKeyForDest(src)) catch {};
            return;
        }

        // Insert into ReplayCache only for accepted handshakes so revoked peers cannot flush the cache.
        if (!self.replay_cache.checkAndInsert(data, now_ms)) return;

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
            self.identity,
            self.config.node_name,
            status,
            srv_cid,
            ch.client_cid,
            enc.ciphertext,
            srv_nonce,
            ch.raw_bytes,
        ) catch return;
        defer self.allocator.free(sh_raw);

        wire.sendHandshakeChunkedCloaked(self.udp_fd, sh_raw, srv_msg_id, src, self.cloakKeyForDest(src)) catch return;

        // If joined via invite, immediately sign a hybrid PQ tw-roster/3 trust attestation into the owning mesh only.
        if (redeemed_invite) |inv| {
            const target_roster: *roster_mod.Roster = if (redeemed_mesh) |rm| &rm.roster else self.roster;
            const peer_name = if (inv.name.len > 0) inv.name else ch.client_name;
            const ep_str = if (!self.isRelayedStorage(src)) wire.formatStorage(self.allocator, src) catch null else null;
            defer if (ep_str) |s| self.allocator.free(s);
            const eps: []const []const u8 = if (ep_str) |s| &.{s} else &.{};

            if (target_roster.findPeerByDid(self.identity.did)) |existing_self| {
                if (self.config.node_role == .relay and existing_self.endpoints.items.len == 0 and inv.inviter_addr.len > 0) {
                    if (target_roster.issue(self.identity, .{
                        .action = .update,
                        .subject_did = self.identity.did,
                        .subject_name = existing_self.name,
                        .role = existing_self.role,
                        .endpoints = &.{inv.inviter_addr},
                    })) |a| {
                        var ma = a;
                        ma.deinit(self.allocator);
                    } else |_| {}
                }
            } else {
                const self_ep: []const []const u8 = if (inv.inviter_addr.len > 0) &.{inv.inviter_addr} else &.{};
                if (target_roster.issue(self.identity, .{
                    .action = .trust,
                    .subject_did = self.identity.did,
                    .subject_pq_pub = self.identity.pq_pub_bytes,
                    .subject_name = self.config.node_name,
                    .role = if (self.config.node_role == .peer) .admin else self.config.node_role,
                    .tags = self.config.tags.items,
                    .overlay_ipv4 = self.identity.overlayIpv4Str(),
                    .overlay_ipv6 = self.identity.overlayIpv6Str(),
                    .endpoints = self_ep,
                    .subnets = self.config.vpn.subnets.items,
                    .exit_node = self.config.vpn.exit_node,
                })) |a| {
                    var ma = a;
                    ma.deinit(self.allocator);
                } else |_| {}
            }

            if (target_roster.policies.items.len == 0 and self.config.node_role != .relay) {
                if (target_roster.issuePolicySet(self.identity, .{
                    .id = "admin-all",
                    .src = "role:admin",
                    .dst = "*",
                    .both = false,
                    .allow = &.{"*"},
                })) |pa| {
                    var mpa = pa;
                    mpa.deinit(self.allocator);
                } else |_| {}
            }

            const expires_at: i64 = if (inv.peer_ttl_sec > 0) compat.nowSec() + inv.peer_ttl_sec else 0;
            if (target_roster.issue(self.identity, .{
                .action = .trust,
                .subject_did = ch.client_did,
                .subject_pq_pub = ch.client_pq_pub,
                .subject_name = peer_name,
                .role = inv.role,
                .tags = inv.tags.items,
                .allow = inv.allow.items,
                .endpoints = eps,
                .expires_at = expires_at,
            })) |a| {
                var ma = a;
                ma.deinit(self.allocator);
            } else |_| {}

            self.persistRoster();
        }

        var secrets = qs.deriveSecrets(enc.shared_secret, ch.raw_bytes, sh_raw);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&secrets));

        const resolved_name = if (self.findPeerByDid(ch.client_did)) |p| p.name else ch.client_name;
        const is_relayed = self.isRelayedStorage(src);
        const use_cloak = !is_relayed and self.cloak_key != null;
        const sess = qs.PeerSession.init(
            self.allocator,
            self.udp_fd,
            srv_cid,
            ch.client_cid,
            secrets,
            true,
            src,
            ch.client_did,
            resolved_name,
        ) catch return;
        sess.transport.setPacketSink(self, sendPacketSinkCallback);
        sess.transport.setPathValidatedCallback(sess, pathValidatedCallback);
        if (use_cloak) sess.wire_peer_addr = src;
        sess.peer_pq_pub = ch.client_pq_pub;
        sess.has_peer_pq_pub = true;
        sess.cached_client_hello_hash = ch_hash;
        sess.cached_server_hello = self.allocator.dupe(u8, sh_raw) catch null;
        sess.cached_server_hello_msg_id = srv_msg_id;
        // Wait for the client's first authenticated 1-RTT packet before confirming or pushing the roster.
        sess.confirmed = false;
        if (redeemed_invite != null) {
            sess.join_redeemed = true;
            if (redeemed_mesh) |rm| {
                sess.pending_join_mesh_id = self.allocator.dupe(u8, rm.id) catch null;
            }
        }
        if (is_relayed) sess.path = .relay;
        if (verified_intro) |*vi| {
            for (vi.allow.items) |c| {
                sess.intro_allow.append(self.allocator, self.allocator.dupe(u8, c) catch {
                    sess.deinit();
                    return;
                }) catch {
                    sess.deinit();
                    return;
                };
            }
            sess.intro_expires_at = vi.expires_at;
            sess.intro_voucher_did = self.allocator.dupe(u8, vi.voucher_did) catch {
                sess.deinit();
                return;
            };
            if (intro_mesh_id) |imid| {
                sess.intro_mesh_id = self.allocator.dupe(u8, imid) catch {
                    sess.deinit();
                    return;
                };
            }
        }

        self.sessions.put(qs.cidToU64(srv_cid), sess) catch {
            sess.deinit();
            return;
        };

        if (redeemed_invite != null) {
            if (self.on_peer_joined) |cb| cb(self.hook_ctx, sess);
        }
        if (sess.confirmed) {
            if (self.on_session_opened) |cb| cb(self.hook_ctx, sess);
            // Push current signed roster immediately over encrypted Stream 0 to confirmed regular sessions (never unconfirmed or intro).
            if (!sess.isIntroSession()) {
                if (redeemed_invite != null) {
                    // Send the redeemed mesh's roster FIRST so secondary-mesh joiners receive their target mesh before any other shared mesh.
                    self.sendRosterSyncWithPriority(sess, if (redeemed_mesh) |rm| rm.id else null) catch {};
                    var it = self.sessions.valueIterator();
                    while (it.next()) |other| {
                        if (other.* != sess and other.*.confirmed and !other.*.isIntroSession()) {
                            self.sendRosterSync(other.*) catch {};
                        }
                    }
                } else {
                    self.sendRosterSync(sess) catch {};
                }
            }
        }
    }

    fn handleProbeDatagram(_: *PeerManager, sess: *qs.PeerSession, payload: []const u8) void {
        if (payload.len < 25) return;
        const now_us: u64 = blk: {
            var ts: std.os.linux.timespec = undefined;
            _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
            const sec: i64 = @max(@as(i64, 0), ts.sec);
            const nsec: i64 = @max(@as(i64, 0), ts.nsec);
            break :blk @as(u64, @intCast(sec)) * 1_000_000 + @as(u64, @intCast(@divTrunc(nsec, 1_000)));
        };
        if (payload[0] == 0) {
            var pong: [26]u8 = undefined;
            pong[0] = @backingInt(wire.DatagramKind.probe);
            pong[1] = 1;
            @memcpy(pong[2..18], payload[1..17]);
            std.mem.writeInt(u64, pong[18..26], now_us, .big);
            sess.sendDatagram(&pong) catch {};
            return;
        }
        if (payload[0] == 1) {
            const tx_us = std.mem.readInt(u64, payload[9..17], .big);
            const sample = if (now_us >= tx_us) now_us - tx_us else 0;
            if (sample < 60_000_000) {
                if (sess.rtt_us > 0) {
                    const diff = if (sample >= sess.rtt_us) sample - sess.rtt_us else sess.rtt_us - sample;
                    sess.jitter_us = (sess.jitter_us * 15 + diff) / 16;
                }
                sess.rtt_us = if (sess.rtt_us == 0) sample else (sess.rtt_us * 7 + sample) / 8;
                sess.rtt_ms = @intCast(sess.rtt_us / 1000);
                sess.last_pong_ms = compat.monoMs();
            }
        }
    }

    fn handleZeroRttRequest(self: *PeerManager, data: []const u8, src: posix.sockaddr.storage) void {
        if (!self.config.quic.zero_rtt) return;
        if (data.len < 4 + 8 + 16 + 2 + 32 or data.len > 700) return;
        const now_ms = compat.monoMs();
        if (!self.handshake_rl.allow(src, now_ms) or !self.global_handshake_rl.allow(now_ms)) return;
        if (self.sessions.count() >= MAX_SESSIONS) return;

        const client_cid: [wire.CONN_ID_LEN]u8 = data[4..12].*;
        const client_nonce: [16]u8 = data[12..28].*;
        const tlen: usize = std.mem.readInt(u16, data[28..30], .big);
        if (30 + tlen + 32 != data.len) return;
        const ticket_raw = data[30 .. 30 + tlen];
        const mac_got: [32]u8 = data[30 + tlen ..][0..32].*;

        var opened = self.zero_rtt_mgr.openTicket(self.allocator, ticket_raw) catch return;
        defer opened.deinit(self.allocator);

        var mac = identity_mod.HmacSha3.init(&opened.psk);
        mac.update("knot-0rtt-req/1\n");
        mac.update(data[0 .. 30 + tlen]);
        var mac_exp: [32]u8 = undefined;
        mac.final(&mac_exp);
        if (!std.crypto.timing_safe.eql([32]u8, mac_got, mac_exp)) return;

        var req_hash: [32]u8 = undefined;
        identity_mod.Sha3.hash(data, &req_hash, .{});
        var sit_zr = self.sessions.valueIterator();
        while (sit_zr.next()) |sp| {
            const s = sp.*;
            if (!s.rx_pn_init) {
                if (s.cached_zero_rtt_req_hash) |ch| {
                    if (std.crypto.timing_safe.eql([32]u8, ch, req_hash)) {
                        _ = wire.sendtoStorageCloaked(self.udp_fd, &s.cached_zero_rtt_reply, src, self.cloakKeyForDest(src)) catch {};
                        return;
                    }
                }
            }
        }

        // Enforce single-use replay protection BEFORE mutating any session state.
        if (!self.zero_rtt_mgr.consumeNonceOnce(opened.ticket_id, client_nonce)) return;

        // Live trust, revocation, expiry, and PQ pin verification against current roster.
        if (self.isRevokedDid(opened.peer_did) or self.isExpiredDid(opened.peer_did)) return;
        if (!self.isTrustedDid(opened.peer_did) and !self.config.auto_trust) return;
        const peer = self.findPeerByDid(opened.peer_did) orelse return;
        if (peer.pq_pub_b64.len > 0) {
            const pq_bytes = identity_mod.decodePqPubB64(peer.pq_pub_b64) catch return;
            if (!identity_mod.verifyPqPin(self.allocator, opened.peer_did, &pq_bytes, opened.pq_pin)) return;
        }

        const srv_cid = qs.randomCid();
        var srv_nonce: [16]u8 = undefined;
        compat.randomBytes(&srv_nonce);
        var secrets = qs.deriveZeroRttSecrets(opened.psk, client_nonce, srv_nonce);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&secrets));

        var reply_buf: [68]u8 = undefined;
        const reply = qs.encodeZeroRttReply(srv_cid, client_cid, client_nonce, srv_nonce, opened.psk, &reply_buf);
        _ = wire.sendtoStorageCloaked(self.udp_fd, reply, src, self.cloakKeyForDest(src)) catch return;

        const is_relayed = self.isRelayedStorage(src);
        const use_cloak = !is_relayed and self.cloak_key != null;
        self.disconnectDid(opened.peer_did);
        const sess = qs.PeerSession.init(
            self.allocator,
            self.udp_fd,
            srv_cid,
            client_cid,
            secrets,
            true,
            src,
            opened.peer_did,
            peer.name,
        ) catch return;
        sess.transport.setPacketSink(self, sendPacketSinkCallback);
        sess.transport.setPathValidatedCallback(sess, pathValidatedCallback);
        if (use_cloak) sess.wire_peer_addr = src;
        if (peer.pq_pub_b64.len > 0) {
            if (identity_mod.decodePqPubB64(peer.pq_pub_b64)) |pqb| {
                sess.peer_pq_pub = pqb;
                sess.has_peer_pq_pub = true;
            } else |_| {}
        }
        sess.confirmed = true;
        sess.roster_synced = true;
        sess.cached_zero_rtt_req_hash = req_hash;
        sess.cached_zero_rtt_reply = reply_buf;
        if (is_relayed) sess.path = .relay;
        sess.enableV2WithConfig(self.config.quic, false);
        self.sessions.put(qs.cidToU64(srv_cid), sess) catch {
            sess.deinit();
            return;
        };
        self.issueSessionAlternateCids(sess);
        if (self.on_session_opened) |cb| cb(self.hook_ctx, sess);
        self.issueZeroRttTicket(sess);
        self.sendRosterSync(sess) catch {};
    }

    fn handleZeroRttReply(self: *PeerManager, data: []const u8, src: posix.sockaddr.storage) void {
        var pzr = &(self.pending_zero_rtt orelse return);
        if (pzr.completed) return;
        if (!wire.SrcKey.fromStorage(src).eql(wire.SrcKey.fromStorage(pzr.peer_addr))) return;
        const rep = qs.verifyZeroRttReply(data, pzr.client_cid, pzr.client_nonce, pzr.psk) orelse return;

        var secrets = qs.deriveZeroRttSecrets(pzr.psk, pzr.client_nonce, rep.server_nonce);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&secrets));

        const is_relayed = self.isRelayedStorage(src);
        const use_cloak = !is_relayed and self.cloak_key != null;
        self.disconnectDid(pzr.peer_did);
        const sess = qs.PeerSession.init(
            self.allocator,
            self.udp_fd,
            pzr.client_cid,
            rep.server_cid,
            secrets,
            false,
            src,
            pzr.peer_did,
            pzr.peer_name,
        ) catch return;
        sess.transport.setPacketSink(self, sendPacketSinkCallback);
        sess.transport.setPathValidatedCallback(sess, pathValidatedCallback);
        if (use_cloak) sess.wire_peer_addr = src;
        sess.peer_pq_pub = pzr.peer_pq_pub;
        sess.has_peer_pq_pub = pzr.has_pq_pub;
        sess.confirmed = true;
        sess.roster_synced = true;
        if (is_relayed) sess.path = .relay;
        sess.enableV2WithConfig(self.config.quic, false);
        self.sessions.put(qs.cidToU64(pzr.client_cid), sess) catch {
            sess.deinit();
            return;
        };
        if (self.on_session_opened) |cb| cb(self.hook_ctx, sess);
        pzr.completed = true;
    }

    fn handleServerHello(self: *PeerManager, data: []const u8, src: posix.sockaddr.storage) void {
        if (data.len < 4 + 1 + 8 + 8) return;
        const client_cid: [wire.CONN_ID_LEN]u8 = data[13..21][0..wire.CONN_ID_LEN].*;
        const key = qs.cidToU64(client_cid);
        const pd = self.pending_dials.get(key) orelse return;
        if (pd.completed_session != null or pd.rejected_status != null) return;
        if (!wire.SrcKey.fromStorage(src).eql(wire.SrcKey.fromStorage(pd.peer_addr))) return;

        var sh = qs.ServerHello.decodeAndVerify(self.allocator, data, pd.client_hello_raw) catch return;
        defer sh.deinit(self.allocator);
        if (std.mem.eql(u8, sh.server_did, self.identity.did)) return;

        if (pd.expected_did) |exp| {
            // Silently ignore rogue ServerHello packets from unexpected DIDs.
            if (!std.mem.eql(u8, exp, sh.server_did)) return;
        }
        if (pd.expected_pq_pin) |pin| {
            if (!identity_mod.verifyPqPin(self.allocator, sh.server_did, &sh.server_pq_pub, pin)) return;
        }
        if (!pd.is_join and !pd.is_intro) {
            if (self.isRevokedDid(sh.server_did) or self.isExpiredDid(sh.server_did)) {
                if (pd.expected_did != null) pd.rejected_status = .rejected_revoked;
                return;
            }
            if (!self.isTrustedDid(sh.server_did) and !self.config.auto_trust) return;
            if (self.findPeerByDid(sh.server_did) != null) {
                if (!self.matchesPqPub(sh.server_did, sh.server_pq_pub)) return;
            }
        }
        if (sh.status != .ok) {
            // Only accept rejection status from a peer we trust (or explicit expected_did / join / intro) at pd.peer_addr.
            if (pd.expected_did != null or pd.is_join or pd.is_intro or self.isTrustedDid(sh.server_did)) {
                pd.rejected_status = sh.status;
            }
            return;
        }

        var shared = qs.decapsulateFromServer(pd.kem_sk, sh.server_kem_ct) catch return;
        defer std.crypto.secureZero(u8, &shared);
        var secrets = qs.deriveSecrets(shared, pd.client_hello_raw, sh.raw_bytes);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&secrets));

        // Do not let a stale async relay ServerHello replace an already-live direct session or bind a closed tunnel.
        if (pd.async_dial and pd.set_path == .relay) {
            const direct_live = if (self.findSessionByDid(sh.server_did)) |es| es.path == .direct else false;
            if (direct_live or !self.isRelayedStorage(src)) {
                if (self.pending_dials.fetchRemove(key)) |kv| {
                    kv.value.deinit(self.allocator);
                    self.allocator.destroy(kv.value);
                }
                return;
            }
        }

        const is_relayed = self.isRelayedStorage(src);
        const use_cloak = !is_relayed and self.cloak_key != null;

        // Replace any existing session with this peer DID.
        self.disconnectDid(sh.server_did);

        const sess = qs.PeerSession.init(
            self.allocator,
            self.udp_fd,
            pd.client_cid,
            sh.server_cid,
            secrets,
            false,
            src,
            sh.server_did,
            sh.server_name,
        ) catch return;
        sess.transport.setPacketSink(self, sendPacketSinkCallback);
        sess.transport.setPathValidatedCallback(sess, pathValidatedCallback);
        if (use_cloak) sess.wire_peer_addr = src;
        sess.peer_pq_pub = sh.server_pq_pub;
        sess.has_peer_pq_pub = true;
        sess.confirmed = true;
        if (is_relayed) sess.path = .relay;
        if (pd.set_path) |sp| sess.path = sp;
        if (pd.set_rtt_ms > 0) sess.rtt_ms = pd.set_rtt_ms;
        if (pd.is_intro) {
            sess.is_intro_client = true;
            if (pd.intro_voucher_did) |vd| sess.intro_voucher_did = self.allocator.dupe(u8, vd) catch null;
            if (pd.intro_mesh_id) |mid| sess.intro_mesh_id = self.allocator.dupe(u8, mid) catch null;
        }

        self.sessions.put(key, sess) catch {
            sess.deinit();
            return;
        };
        if (self.on_session_opened) |cb| cb(self.hook_ctx, sess);
        if (!sess.quic_caps_sent) {
            sess.quic_caps_sent = true;
            const caps_msg = if (self.config.quic.header_protection)
                "{\"type\":\"caps\",\"quic_v\":2,\"hp\":true}"
            else
                "{\"type\":\"caps\",\"quic_v\":2}";
            sess.sendCtrlJson(caps_msg) catch {};
        }
        if (pd.async_dial) {
            self.sendRosterSync(sess) catch {};
            if (self.pending_dials.fetchRemove(key)) |kv| {
                kv.value.deinit(self.allocator);
                self.allocator.destroy(kv.value);
            }
            return;
        }
        pd.completed_session = sess;
    }

    fn isRelayedStorage(self: *const PeerManager, src: posix.sockaddr.storage) bool {
        if (src.family != posix.AF.INET) return false;
        const sin: *const posix.sockaddr.in = @ptrCast(@alignCast(&src));
        const ip = std.mem.bigToNative(u32, sin.addr);
        if (ip != 0x7f000001) return false;
        const port = std.mem.bigToNative(u16, sin.port);
        if (self.rendezvous_proxy_port != 0 and port == self.rendezvous_proxy_port) return true;
        const cb = self.is_relay_local_port orelse return false;
        return cb(self.hook_ctx, port);
    }

    fn isE2eIntroTunnelStorage(self: *const PeerManager, src: posix.sockaddr.storage, src_did: ?[]const u8, voucher_did: ?[]const u8) bool {
        const cb = self.match_e2e_intro_tunnel orelse return false;
        if (src.family != posix.AF.INET) return false;
        const sin: *const posix.sockaddr.in = @ptrCast(@alignCast(&src));
        const ip = std.mem.bigToNative(u32, sin.addr);
        if (ip != 0x7f000001) return false;
        return cb(self.hook_ctx, std.mem.bigToNative(u16, sin.port), src_did, voucher_did);
    }

    fn handleCtrlFrame(
        self: *PeerManager,
        sess: *qs.PeerSession,
        raw: []const u8,
        newly_revoked: *std.ArrayList([]u8),
    ) !bool {
        // Rate-limit Stream 0 control frames BEFORE JSON DOM allocation/parsing.
        const ctrl_now = compat.monoMs();
        if (sess.last_ctrl_rx_ms == 0) {
            sess.last_ctrl_rx_ms = ctrl_now;
        } else if (ctrl_now > sess.last_ctrl_rx_ms) {
            const refill: i64 = @divFloor(ctrl_now - sess.last_ctrl_rx_ms, 100);
            if (refill > 0) {
                sess.ctrl_rx_tokens = @intCast(@min(@as(i64, sess.ctrl_rx_tokens) + refill, 16));
                sess.last_ctrl_rx_ms += refill * 100;
            }
        }
        if (sess.ctrl_rx_tokens == 0) return false;
        sess.ctrl_rx_tokens -= 1;
        if (sess.isIntroSession() and raw.len > qs.PeerSession.MAX_INTRO_CTRL_FRAME_BYTES) return false;

        const parsed = std.json.parseFromSlice(std.json.Value, self.allocator, raw, .{}) catch return false;
        defer parsed.deinit();
        if (parsed.value != .object) return false;
        const t_val = parsed.value.object.get("type") orelse return false;
        if (t_val != .string) return false;

        if (std.mem.eql(u8, t_val.string, "caps")) {
            if (parsed.value.object.get("quic_v")) |qv| {
                if (qv == .integer and qv.integer >= 2) {
                    const peer_hp = if (parsed.value.object.get("hp")) |hpv| (hpv == .bool and hpv.bool) else false;
                    const use_hp = peer_hp and self.config.quic.header_protection;
                    const ack_msg = if (use_hp)
                        "{\"type\":\"caps_ok\",\"quic_v\":2,\"hp\":true}"
                    else
                        "{\"type\":\"caps_ok\",\"quic_v\":2}";
                    sess.sendCtrlJson(ack_msg) catch {};
                    sess.enableV2WithConfig(self.config.quic, use_hp);
                    self.issueSessionAlternateCids(sess);
                    self.issueZeroRttTicket(sess);
                }
            }
            return false;
        }
        if (std.mem.eql(u8, t_val.string, "caps_ok")) {
            if (parsed.value.object.get("quic_v")) |qv| {
                if (qv == .integer and qv.integer >= 2) {
                    const peer_hp = if (parsed.value.object.get("hp")) |hpv| (hpv == .bool and hpv.bool) else false;
                    const use_hp = peer_hp and self.config.quic.header_protection;
                    sess.enableV2WithConfig(self.config.quic, use_hp);
                    self.issueSessionAlternateCids(sess);
                    self.issueZeroRttTicket(sess);
                }
            }
            return false;
        }
        if (std.mem.eql(u8, t_val.string, "ticket")) {
            if (sess.isIntroSession()) return false;
            const t_v = parsed.value.object.get("ticket") orelse return false;
            const p_v = parsed.value.object.get("psk") orelse return false;
            if (t_v != .string or p_v != .string) return false;
            const ttl_sec: i64 = if (parsed.value.object.get("ttl")) |tv| (if (tv == .integer and tv.integer > 0) tv.integer else 86400) else 86400;
            const t_len = std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(t_v.string) catch return false;
            if (t_len == 0 or t_len > 512) return false;
            const p_len = std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(p_v.string) catch return false;
            if (p_len != 32) return false;
            const t_bytes = self.allocator.alloc(u8, t_len) catch return false;
            defer self.allocator.free(t_bytes);
            std.base64.url_safe_no_pad.Decoder.decode(t_bytes, t_v.string) catch return false;
            var psk: [32]u8 = undefined;
            defer std.crypto.secureZero(u8, &psk);
            std.base64.url_safe_no_pad.Decoder.decode(&psk, p_v.string) catch return false;
            self.storeResumptionTicket(sess, t_bytes, psk, ttl_sec);
            return false;
        }
        if (std.mem.eql(u8, t_val.string, "ping")) {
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
            if (sess.ping_rx_tokens == 0) return false;
            sess.ping_rx_tokens -= 1;
            if (parsed.value.object.get("ts")) |ts| {
                if (ts == .integer) {
                    var buf: [96]u8 = undefined;
                    const pong = std.fmt.bufPrint(&buf, "{{\"type\":\"pong\",\"ts\":{d}}}", .{ts.integer}) catch return false;
                    sess.sendCtrlJson(pong) catch {};
                }
            }
            return false;
        }
        if (std.mem.eql(u8, t_val.string, "pong")) {
            if (parsed.value.object.get("ts")) |ts| {
                if (ts == .integer) {
                    const now_ms = compat.monoMs();
                    if (std.math.sub(i64, now_ms, ts.integer)) |diff| {
                        sess.rtt_ms = if (diff >= 0 and diff < 60_000) @intCast(diff) else 0;
                    } else |_| {
                        sess.rtt_ms = 0;
                    }
                    sess.last_pong_ms = now_ms;
                }
            }
            return false;
        }
        if (std.mem.eql(u8, t_val.string, "bridge_ads")) {
            if (sess.isIntroSession()) return false;
            if (raw.len > 64 * 1024) return false;
            const now_ms = compat.monoMs();
            if (sess.last_bridge_ads_rx_ms == 0) {
                sess.last_bridge_ads_rx_ms = now_ms;
            } else if (now_ms > sess.last_bridge_ads_rx_ms) {
                const refill: i64 = @divFloor(now_ms - sess.last_bridge_ads_rx_ms, 500);
                if (refill > 0) {
                    const next_tok = @min(@as(i64, sess.bridge_ads_rx_tokens) + refill, 6);
                    sess.bridge_ads_rx_tokens = @intCast(next_tok);
                    sess.last_bridge_ads_rx_ms += refill * 500;
                }
            }
            if (sess.bridge_ads_rx_tokens == 0) return false;
            sess.bridge_ads_rx_tokens -= 1;

            const ms = self.mesh_store orelse return false;
            const mid_v = parsed.value.object.get("mesh_id") orelse return false;
            if (mid_v != .string) return false;
            const m = ms.findMeshById(mid_v.string) orelse return false;
            if (!m.roster.isTrustedDid(sess.peer_did)) return false;
            const verified_peer = m.roster.findPeerByDid(sess.peer_did) orelse return false;
            if (!verified_peer.isActive(compat.nowSec())) return false;
            if (sess.has_peer_pq_pub and !verified_peer.matchesPqPub(sess.peer_pq_pub)) return false;
            const peers_v = parsed.value.object.get("peers") orelse return false;
            if (peers_v != .array) return false;
            const changed = try ms.applyBridgeAdsJson(sess.peer_did, verified_peer.name, m.id, peers_v.array.items);
            if (changed) {
                // Only re-broadcast if at least one local bridge re-exports peers from this mesh.
                var reexports = false;
                for (ms.meshes.items) |tm| {
                    for (tm.bridges.items) |br| {
                        if (std.mem.eql(u8, br.target_mesh_id, m.id)) {
                            reexports = true;
                            break;
                        }
                    }
                    if (reexports) break;
                }
                if (reexports) self.broadcastBridgeAds();
            }
            return false;
        }
        if (std.mem.eql(u8, t_val.string, "roster")) {
            if (sess.isIntroSession()) return false;
            const now_ms = compat.monoMs();
            if (sess.last_roster_rx_ms == 0) {
                sess.last_roster_rx_ms = now_ms;
            } else if (now_ms > sess.last_roster_rx_ms) {
                const refill: i64 = @divFloor(now_ms - sess.last_roster_rx_ms, 500);
                if (refill > 0) {
                    const next_tok = @min(@as(i64, sess.roster_rx_tokens) + refill, 6);
                    sess.roster_rx_tokens = @intCast(next_tok);
                    sess.last_roster_rx_ms += refill * 500;
                }
            }
            if (sess.roster_rx_tokens == 0) return false;
            sess.roster_rx_tokens -= 1;
            const r_val = parsed.value.object.get("roster") orelse return false;

            if (self.mesh_store) |ms| {
                const mid_v = parsed.value.object.get("mesh_id") orelse return false;
                if (mid_v != .string) return false;
                const target_mesh = ms.findMeshByIdMut(mid_v.string) orelse return false;
                const is_active_join = !target_mesh.owned and
                    target_mesh.roster.attestations.items.len == 0 and
                    !sess.is_server and
                    self.active_join_mesh_id != null and
                    std.mem.eql(u8, target_mesh.id, self.active_join_mesh_id.?) and
                    self.active_join_inviter_did != null and
                    std.mem.eql(u8, sess.peer_did, self.active_join_inviter_did.?);
                if (!is_active_join) {
                    const sender = target_mesh.roster.findPeerByDid(sess.peer_did) orelse return false;
                    if (!sender.isActive(compat.nowSec())) return false;
                    if (sess.has_peer_pq_pub and !sender.matchesPqPub(sess.peer_pq_pub)) return false;
                }

                var res = try target_mesh.roster.mergeJsonValueScoped(r_val, is_active_join, if (is_active_join) sess.peer_did else null);
                defer {
                    for (res.revoked_dids.items) |d| self.allocator.free(d);
                    res.revoked_dids.deinit(self.allocator);
                }
                for (res.revoked_dids.items) |d| {
                    try newly_revoked.append(self.allocator, try self.allocator.dupe(u8, d));
                }
                if (self.active_join_mesh_id) |join_mid| {
                    if (std.mem.eql(u8, target_mesh.id, join_mid) and !res.truncated and
                        target_mesh.roster.attestations.items.len > 0 and target_mesh.roster.isTrustedDid(sess.peer_did))
                    {
                        sess.roster_synced = true;
                    }
                } else if (!res.truncated) {
                    sess.roster_synced = true;
                }
                if (res.added > 0) {
                    target_mesh.saveRoster() catch {};
                    self.sendBridgeAds(sess) catch {};
                }
                return res.added > 0;
            }

            // During initial join (empty roster) accept attestations issued by our authenticated inviter.
            const bootstrap = self.roster.attestations.items.len == 0;
            var res = try self.roster.mergeJsonValueScoped(r_val, bootstrap, if (bootstrap) sess.peer_did else null);
            defer {
                for (res.revoked_dids.items) |d| self.allocator.free(d);
                res.revoked_dids.deinit(self.allocator);
            }
            for (res.revoked_dids.items) |d| {
                try newly_revoked.append(self.allocator, try self.allocator.dupe(u8, d));
            }
            if (!res.truncated) sess.roster_synced = true;
            return res.added > 0;
        }
        return false;
    }

    fn persistRoster(self: *PeerManager) void {
        if (self.mesh_store) |ms| {
            ms.saveRostersOnly() catch {};
            return;
        }
        if (self.roster_path) |p| self.roster.save(p) catch {};
    }

    fn persistInvites(self: *PeerManager) void {
        if (self.invites_path) |p| self.invites.save(p) catch {};
    }
};

test "Slice 1 gate: two-node localhost UDP QUIC invite -> join -> gossip -> revoke" {
    const allocator = std.testing.allocator;

    var id_a = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0xA1));
    defer id_a.deinit();
    var id_b = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0xB2));
    defer id_b.deinit();

    var cfg_a = try makeTestConfig(allocator, "node-a", .admin);
    defer cfg_a.deinit();
    var cfg_b = try makeTestConfig(allocator, "node-b", .peer);
    defer cfg_b.deinit();

    var roster_a = try roster_mod.Roster.init(allocator, id_a.did);
    defer roster_a.deinit();
    var roster_b = try roster_mod.Roster.init(allocator, id_b.did);
    defer roster_b.deinit();

    var inv_a = invite_mod.InviteStore.init(allocator);
    defer inv_a.deinit();
    var inv_b = invite_mod.InviteStore.init(allocator);
    defer inv_b.deinit();

    var mgr_a = try PeerManager.init(allocator, &id_a, &cfg_a, &roster_a, &inv_a, "127.0.0.1:0");
    defer mgr_a.deinit();
    var mgr_b = try PeerManager.init(allocator, &id_b, &cfg_b, &roster_b, &inv_b, "127.0.0.1:0");
    defer mgr_b.deinit();

    // 1. Node A mints an invite for Node B.
    const addr_a = try std.fmt.allocPrint(allocator, "127.0.0.1:{d}", .{mgr_a.bound_port});
    defer allocator.free(addr_a);

    var tok = try invite_mod.mintInvite(allocator, &id_a, .{
        .inviter_addr = addr_a,
        .name = "laptop",
        .tags = &.{"dev"},
        .allow = &.{ "shell", "pipe:hexe" },
        .ttl_sec = 300,
    });
    defer tok.deinit(allocator);
    const uri = try tok.toUri(allocator);
    defer allocator.free(uri);
    try inv_a.add(try tok.clone(allocator));

    // Run Node A's event loop on a background thread.
    var stop_a = std.atomic.Value(bool).init(false);
    const LoopCtx = struct {
        mgr: *PeerManager,
        stop: *std.atomic.Value(bool),
        fn run(ctx: *@This()) void {
            while (!ctx.stop.load(.acquire)) {
                ctx.mgr.tick(10) catch {};
            }
        }
    };
    var loop_ctx = LoopCtx{ .mgr = &mgr_a, .stop = &stop_a };
    var thread_a: ?std.Thread = try std.Thread.spawn(.{}, LoopCtx.run, .{&loop_ctx});
    defer if (thread_a) |t| {
        stop_a.store(true, .release);
        t.join();
    };

    // 2. Node B parses invite URI and joins Node A over real localhost UDP QUIC!
    var parsed_tok = try invite_mod.InviteToken.fromUri(allocator, uri);
    defer parsed_tok.deinit(allocator);
    try std.testing.expect(parsed_tok.verify(allocator));

    const sess_b = try mgr_b.dial(parsed_tok.inviter_addr, &parsed_tok, 2000);
    try std.testing.expectEqualStrings(id_a.did, sess_b.peer_did);

    // 3. Roster gossip succeeded: Node B learned Node A and itself as trusted.
    try std.testing.expect(roster_b.isTrustedDid(id_a.did));
    try std.testing.expect(roster_b.findPeer("laptop") != null);

    // 4. Node B can reconnect without an invite using mutual did:key trust!
    mgr_b.disconnectDid(id_a.did);
    compat.sleepMs(30);
    const sess_b2 = try mgr_b.dial(addr_a, null, 2000);
    try std.testing.expectEqualStrings(id_a.did, sess_b2.peer_did);

    // 5. Node A revokes Node B -> drops active session and rejects reconnect!
    stop_a.store(true, .release);
    thread_a.?.join();
    thread_a = null;
    const rev_did = try mgr_a.revokePeer("laptop");
    defer allocator.free(rev_did);
    stop_a.store(false, .release);
    thread_a = try std.Thread.spawn(.{}, LoopCtx.run, .{&loop_ctx});

    // Let Node B observe the CONNECTION_CLOSE packet.
    for (0..20) |_| {
        try mgr_b.tick(15);
        if (mgr_b.findSessionByDid(id_a.did) == null) break;
    }
    try std.testing.expect(mgr_b.findSessionByDid(id_a.did) == null);

    // Reconnect attempt from revoked Node B must be rejected!
    try std.testing.expectError(error.PeerRevoked, mgr_b.dial(addr_a, null, 1500));
}

test "ephemeral peer with 1s lease auto-disconnects on expiry and rejects reconnect" {
    const allocator = std.testing.allocator;

    var id_a = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0xC1));
    defer id_a.deinit();
    var id_guest = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0xC2));
    defer id_guest.deinit();

    var cfg_a = try makeTestConfig(allocator, "host", .admin);
    defer cfg_a.deinit();
    var cfg_g = try makeTestConfig(allocator, "guest", .peer);
    defer cfg_g.deinit();

    var roster_a = try roster_mod.Roster.init(allocator, id_a.did);
    defer roster_a.deinit();
    var roster_g = try roster_mod.Roster.init(allocator, id_guest.did);
    defer roster_g.deinit();

    var inv_a = invite_mod.InviteStore.init(allocator);
    defer inv_a.deinit();
    var inv_g = invite_mod.InviteStore.init(allocator);
    defer inv_g.deinit();

    var mgr_a = try PeerManager.init(allocator, &id_a, &cfg_a, &roster_a, &inv_a, "127.0.0.1:0");
    defer mgr_a.deinit();
    var mgr_g = try PeerManager.init(allocator, &id_guest, &cfg_g, &roster_g, &inv_g, "127.0.0.1:0");
    defer mgr_g.deinit();

    const addr_a = try std.fmt.allocPrint(allocator, "127.0.0.1:{d}", .{mgr_a.bound_port});
    defer allocator.free(addr_a);

    var tok = try invite_mod.mintInvite(allocator, &id_a, .{
        .inviter_addr = addr_a,
        .name = "temp-pc",
        .ttl_sec = 60,
        .peer_ttl_sec = 2,
    });
    defer tok.deinit(allocator);
    try inv_a.add(try tok.clone(allocator));

    var stop_a = std.atomic.Value(bool).init(false);
    const LoopCtx = struct {
        mgr: *PeerManager,
        stop: *std.atomic.Value(bool),
        fn run(ctx: *@This()) void {
            while (!ctx.stop.load(.acquire)) {
                ctx.mgr.tick(10) catch {};
            }
        }
    };
    var loop_ctx = LoopCtx{ .mgr = &mgr_a, .stop = &stop_a };
    const thread_a = try std.Thread.spawn(.{}, LoopCtx.run, .{&loop_ctx});
    defer {
        stop_a.store(true, .release);
        thread_a.join();
    }

    const sess_g = try mgr_g.dial(addr_a, &tok, 2000);
    try std.testing.expectEqualStrings(id_a.did, sess_g.peer_did);
    try std.testing.expect(roster_g.findPeer("temp-pc").?.expires_at > 0);
    try std.testing.expect(!roster_g.isExpiredDid(id_guest.did));

    // Wait for the 2s lease to elapse and verify automatic disconnect + reconnect rejection.
    compat.sleepMs(2500);
    for (0..30) |_| {
        try mgr_g.tick(15);
        if (mgr_g.findSessionByDid(id_a.did) == null) break;
    }
    try std.testing.expect(roster_g.isExpiredDid(id_guest.did));
    try std.testing.expect(mgr_g.findSessionByDid(id_a.did) == null);
    try std.testing.expectError(error.PeerRevoked, mgr_g.dial(addr_a, null, 1500));
}

fn makeTestConfig(allocator: std.mem.Allocator, name: []const u8, role: config_mod.NodeRole) !config_mod.Config {
    return .{
        .allocator = allocator,
        .node_name = try allocator.dupe(u8, name),
        .node_role = role,
        .listen = try allocator.dupe(u8, "127.0.0.1:0"),
        .vpn = .{
            .interface = try allocator.dupe(u8, "knot0"),
            .dns_domain = try allocator.dupe(u8, "knot"),
        },
    };
}

test "hardening: self-reflection ClientHello rejected and unconfirmed ClientHello does not kill live session" {
    const allocator = std.testing.allocator;

    var id_a = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0xD1));
    defer id_a.deinit();
    var id_b = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0xD2));
    defer id_b.deinit();

    var cfg_a = try makeTestConfig(allocator, "node-a", .admin);
    defer cfg_a.deinit();
    var cfg_b = try makeTestConfig(allocator, "node-b", .admin);
    defer cfg_b.deinit();

    var roster_a = try roster_mod.Roster.init(allocator, id_a.did);
    defer roster_a.deinit();
    var att1 = try roster_a.issue(&id_a, .{
        .action = .trust,
        .subject_did = id_a.did,
        .subject_pq_pub = id_a.pq_pub_bytes,
        .subject_name = "node-a",
        .role = .admin,
    });
    att1.deinit(allocator);
    var att2 = try roster_a.issue(&id_a, .{
        .action = .trust,
        .subject_did = id_b.did,
        .subject_pq_pub = id_b.pq_pub_bytes,
        .subject_name = "node-b",
        .role = .admin,
    });
    att2.deinit(allocator);

    var roster_b = try roster_mod.Roster.init(allocator, id_b.did);
    defer roster_b.deinit();
    const rj = try roster_a.toJson(allocator);
    defer allocator.free(rj);
    var mr = try roster_b.mergeJson(rj, true);
    for (mr.revoked_dids.items) |d| allocator.free(d);
    mr.revoked_dids.deinit(allocator);

    var inv_a = invite_mod.InviteStore.init(allocator);
    defer inv_a.deinit();
    var inv_b = invite_mod.InviteStore.init(allocator);
    defer inv_b.deinit();

    var mgr_a = try PeerManager.init(allocator, &id_a, &cfg_a, &roster_a, &inv_a, "127.0.0.1:0");
    defer mgr_a.deinit();
    var mgr_b = try PeerManager.init(allocator, &id_b, &cfg_b, &roster_b, &inv_b, "127.0.0.1:0");
    defer mgr_b.deinit();

    // 1. Self-reflection ClientHello (signed by id_a sent to mgr_a) must be ignored.
    const self_kp = try qs.generateKemKeyPair();
    var self_nonce: [16]u8 = undefined;
    compat.randomBytes(&self_nonce);
    const self_ch = try qs.ClientHello.encodeSigned(
        allocator,
        &id_a,
        "node-a",
        .connect,
        qs.randomCid(),
        self_kp.public_key.toBytes(),
        self_nonce,
        "",
        @splat(0),
    );
    defer allocator.free(self_ch);
    const spoof_src = wire.sockaddrToStorage(try wire.parseIpv4Sockaddr("127.0.0.1", 55555));
    mgr_a.handleClientHello(self_ch, spoof_src);
    try std.testing.expectEqual(@as(usize, 0), mgr_a.sessions.count());

    // 2. Establish a confirmed live session from B -> A, then inject an unconfirmed ClientHello from B at a spoofed port.
    var stop_a = std.atomic.Value(bool).init(false);
    const LoopCtx = struct {
        mgr: *PeerManager,
        stop: *std.atomic.Value(bool),
        fn run(ctx: *@This()) void {
            while (!ctx.stop.load(.acquire)) ctx.mgr.tick(5) catch {};
        }
    };
    var lctx = LoopCtx{ .mgr = &mgr_a, .stop = &stop_a };
    var th: ?std.Thread = try std.Thread.spawn(.{}, LoopCtx.run, .{&lctx});
    defer if (th) |t| {
        stop_a.store(true, .release);
        t.join();
    };

    const addr_a = try std.fmt.allocPrint(allocator, "127.0.0.1:{d}", .{mgr_a.bound_port});
    defer allocator.free(addr_a);
    _ = try mgr_b.dial(addr_a, null, 2000);

    stop_a.store(true, .release);
    th.?.join();
    th = null;

    const live_sess = mgr_a.findSessionByDid(id_b.did).?;
    try std.testing.expect(live_sess.confirmed);
    const orig_cid = live_sess.local_cid;

    const fake_kp = try qs.generateKemKeyPair();
    var fake_nonce: [16]u8 = undefined;
    compat.randomBytes(&fake_nonce);
    const fake_ch = try qs.ClientHello.encodeSigned(
        allocator,
        &id_b,
        "node-b",
        .connect,
        qs.randomCid(),
        fake_kp.public_key.toBytes(),
        fake_nonce,
        "",
        @splat(0),
    );
    defer allocator.free(fake_ch);
    mgr_a.handleClientHello(fake_ch, spoof_src);

    // Live confirmed session must remain intact and preferred by findSessionByDid.
    const still_live = mgr_a.findSessionByDid(id_b.did).?;
    try std.testing.expectEqualSlices(u8, &orig_cid, &still_live.local_cid);
    try std.testing.expect(still_live.confirmed);
}

test "hardening: pre-parser UDP cloak end-to-end PQ QUIC handshake, silent drop on uncloaked probes, and stealth rejection" {
    const allocator = std.testing.allocator;

    var id_a = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0xE1));
    defer id_a.deinit();
    var id_b = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0xE2));
    defer id_b.deinit();
    var id_c = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0xE3));
    defer id_c.deinit();

    const cloak_key = wire.generateCloakKey();

    var cfg_a = try makeTestConfig(allocator, "cloaked-a", .admin);
    defer cfg_a.deinit();
    cfg_a.cloak_key = cloak_key;
    cfg_a.stealth = true;

    var cfg_b = try makeTestConfig(allocator, "cloaked-b", .peer);
    defer cfg_b.deinit();
    cfg_b.cloak_key = cloak_key;

    var cfg_c = try makeTestConfig(allocator, "uncloaked-c", .peer);
    defer cfg_c.deinit();

    var roster_a = try roster_mod.Roster.init(allocator, id_a.did);
    defer roster_a.deinit();
    var roster_b = try roster_mod.Roster.init(allocator, id_b.did);
    defer roster_b.deinit();
    var roster_c = try roster_mod.Roster.init(allocator, id_c.did);
    defer roster_c.deinit();

    var inv_a = invite_mod.InviteStore.init(allocator);
    defer inv_a.deinit();
    var inv_b = invite_mod.InviteStore.init(allocator);
    defer inv_b.deinit();
    var inv_c = invite_mod.InviteStore.init(allocator);
    defer inv_c.deinit();

    var mgr_a = try PeerManager.init(allocator, &id_a, &cfg_a, &roster_a, &inv_a, "127.0.0.1:0");
    defer mgr_a.deinit();
    var mgr_b = try PeerManager.init(allocator, &id_b, &cfg_b, &roster_b, &inv_b, "127.0.0.1:0");
    defer mgr_b.deinit();
    var mgr_c = try PeerManager.init(allocator, &id_c, &cfg_c, &roster_c, &inv_c, "127.0.0.1:0");
    defer mgr_c.deinit();

    const addr_a = try std.fmt.allocPrint(allocator, "127.0.0.1:{d}", .{mgr_a.bound_port});
    defer allocator.free(addr_a);

    var tok = try invite_mod.mintInvite(allocator, &id_a, .{
        .inviter_addr = addr_a,
        .name = "cloaked-b",
        .cloak_key = cloak_key,
        .ttl_sec = 300,
    });
    defer tok.deinit(allocator);
    try inv_a.add(try tok.clone(allocator));

    var stop_a = std.atomic.Value(bool).init(false);
    const LoopCtx = struct {
        mgr: *PeerManager,
        stop: *std.atomic.Value(bool),
        fn run(ctx: *@This()) void {
            while (!ctx.stop.load(.acquire)) ctx.mgr.tick(5) catch {};
        }
    };
    var lctx = LoopCtx{ .mgr = &mgr_a, .stop = &stop_a };
    var thread_a: ?std.Thread = try std.Thread.spawn(.{}, LoopCtx.run, .{&lctx});
    defer if (thread_a) |t| {
        stop_a.store(true, .release);
        t.join();
    };

    // 1. Uncloaked probe gets ZERO bytes back (silent drop before parser).
    const probe = try wire.bindUdpSocket("127.0.0.1", 0);
    defer compat.closeFd(probe.fd);
    const dest_a = wire.sockaddrToStorage(try wire.parseIpv4Sockaddr("127.0.0.1", mgr_a.bound_port));
    var fake_stun = [_]u8{ 0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
    _ = try wire.sendtoStorage(probe.fd, &fake_stun, dest_a);
    try std.testing.expect(!wire.pollFdReadable(probe.fd, 80));

    // 2. Cloaked peer B joins cloaked peer A over real UDP QUIC and syncs roster.
    const sess_b = try mgr_b.dial(addr_a, &tok, 2500);
    try std.testing.expectEqualStrings(id_a.did, sess_b.peer_did);
    try std.testing.expect(roster_b.isTrustedDid(id_a.did));
    // effectivePeerAddress returns A's real port, NOT the internal loopback cloak sink port.
    const eff_pa = sess_b.effectivePeerAddress().?;
    const eff_sin: *const posix.sockaddr.in = @ptrCast(@alignCast(&eff_pa));
    try std.testing.expectEqual(mgr_a.bound_port, std.mem.bigToNative(u16, eff_sin.port));

    // 3. Cloaked reconnect without invite succeeds.
    mgr_b.disconnectDid(id_a.did);
    compat.sleepMs(30);
    const sess_b2 = try mgr_b.dial(addr_a, null, 2500);
    try std.testing.expectEqualStrings(id_a.did, sess_b2.peer_did);

    // 4. Revoke B on A; with stealth enabled, B's reconnect receives 0 bytes (DialTimeout, NOT PeerRevoked reply).
    stop_a.store(true, .release);
    thread_a.?.join();
    thread_a = null;
    const rev_did = try mgr_a.revokePeer("cloaked-b");
    defer allocator.free(rev_did);
    stop_a.store(false, .release);
    thread_a = try std.Thread.spawn(.{}, LoopCtx.run, .{&lctx});

    for (0..25) |_| {
        try mgr_b.tick(15);
        if (mgr_b.findSessionByDid(id_a.did) == null) break;
    }
    try std.testing.expect(mgr_b.findSessionByDid(id_a.did) == null);
    try std.testing.expectError(error.DialTimeout, mgr_b.dial(addr_a, null, 400));

    // 5. Uncloaked peer C cannot dial cloaked peer A.
    try std.testing.expectError(error.DialTimeout, mgr_c.dial(addr_a, null, 350));

    // 6. CloakKeyMismatch: a node with a different cloak key refuses to overwrite it on join.
    var wrong_tok = try tok.clone(allocator);
    defer wrong_tok.deinit(allocator);
    wrong_tok.cloak_key.?[0] ^= 0xff;
    try std.testing.expectError(error.CloakKeyMismatch, mgr_b.joinWithInvite(&wrong_tok, 200));
}
