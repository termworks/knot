const std = @import("std");
const posix = std.posix;
const compat = @import("../core/compat.zig");
const config_mod = @import("../core/lua/config.zig");
const identity_mod = @import("identity.zig");
const roster_mod = @import("roster.zig");
const invite_mod = @import("invite.zig");
const wire = @import("wire.zig");
const qs = @import("quic_session.zig");

pub const PendingDial = struct {
    client_cid: [wire.CONN_ID_LEN]u8,
    kem_sk: qs.HybridKem.SecretKey,
    msg_id: u32,
    client_hello_raw: []u8,
    peer_addr: posix.sockaddr.storage,
    expected_did: ?[]u8 = null,
    expected_pq_pin: ?[identity_mod.PQ_PIN_LEN]u8 = null,
    is_join: bool = false,
    started_ms: i64,
    completed_session: ?*qs.PeerSession = null,
    rejected_status: ?qs.HandshakeStatus = null,

    pub fn deinit(self: *PendingDial, allocator: std.mem.Allocator) void {
        std.crypto.secureZero(u8, std.mem.asBytes(&self.kem_sk));
        allocator.free(self.client_hello_raw);
        if (self.expected_did) |d| allocator.free(d);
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
    roster_path: ?[]const u8 = null,
    invites_path: ?[]const u8 = null,
    invites_mtime_sec: i64 = 0,
    invites_mtime_nsec: i64 = 0,
    invites_size: u64 = 0,

    udp_fd: posix.socket_t,
    bound_port: u16,
    listen_addr: []u8,

    sessions: std.AutoHashMap(u64, *qs.PeerSession),
    pending_dials: std.AutoHashMap(u64, *PendingDial),
    reassembler: wire.HandshakeReassembler,
    handshake_rl: wire.RateLimiter = wire.RateLimiter.init(12, 250),
    global_handshake_rl: wire.GlobalRateLimiter = wire.GlobalRateLimiter.init(40, 25),
    global_frag_rl: wire.GlobalRateLimiter = wire.GlobalRateLimiter.init(256, 4),
    join_rl: wire.RateLimiter = wire.RateLimiter.init(4, 1500),
    reject_rl: wire.RateLimiter = wire.RateLimiter.init(3, 1000),
    replay_cache: wire.ReplayCache = .{},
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
    on_pump_relays: ?PumpRelaysFn = null,
    is_relay_local_port: ?*const fn (ctx: ?*anyopaque, port: u16) bool = null,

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

        return .{
            .allocator = allocator,
            .identity = id,
            .config = cfg,
            .roster = roster,
            .invites = invites,
            .udp_fd = bound.fd,
            .bound_port = bound.bound_port,
            .listen_addr = listen_str,
            .sessions = std.AutoHashMap(u64, *qs.PeerSession).init(allocator),
            .pending_dials = std.AutoHashMap(u64, *PendingDial).init(allocator),
            .reassembler = wire.HandshakeReassembler.init(allocator),
            .last_keepalive_ms = compat.monoMs(),
        };
    }

    pub fn deinit(self: *PeerManager) void {
        var sit = self.sessions.valueIterator();
        while (sit.next()) |s| {
            if (self.on_session_closed) |cb| cb(self.hook_ctx, s.*);
            s.*.deinit();
        }
        self.sessions.deinit();

        var pit = self.pending_dials.valueIterator();
        while (pit.next()) |pd| {
            pd.*.deinit(self.allocator);
            self.allocator.destroy(pd.*);
        }
        self.pending_dials.deinit();
        self.reassembler.deinit();

        compat.closeFd(self.udp_fd);
        self.allocator.free(self.listen_addr);
    }

    pub fn findSessionByDid(self: *PeerManager, did: []const u8) ?*qs.PeerSession {
        var it = self.sessions.valueIterator();
        while (it.next()) |s| {
            if (std.mem.eql(u8, s.*.peer_did, did)) return s.*;
        }
        return null;
    }

    pub fn findSessionByNameOrDid(self: *PeerManager, query: []const u8) ?*qs.PeerSession {
        if (self.findSessionByDid(query)) |s| return s;
        if (self.roster.findPeer(query)) |p| {
            if (self.findSessionByDid(p.did)) |s| return s;
        }
        var it = self.sessions.valueIterator();
        while (it.next()) |s| {
            if (std.mem.eql(u8, s.*.peer_name, query)) return s.*;
        }
        return null;
    }

    // Return a live QUIC session to a relay peer (role == .relay or matching configured relays).
    pub fn findRelaySession(self: *PeerManager) ?*qs.PeerSession {
        var it = self.sessions.valueIterator();
        while (it.next()) |s| {
            if (self.roster.findPeerByDid(s.*.peer_did)) |p| {
                if (p.role == .relay) return s.*;
            }
        }
        if (self.config.relays.items.len > 0) {
            var it2 = self.sessions.valueIterator();
            while (it2.next()) |s| {
                if (s.*.transport.peer_address) |pa| {
                    const fmt = wire.formatStorage(self.allocator, pa) catch continue;
                    defer self.allocator.free(fmt);
                    for (self.config.relays.items) |rel| {
                        if (std.mem.eql(u8, rel, fmt)) return s.*;
                    }
                }
            }
        }
        return null;
    }

    // Update a peer's preferred endpoint in the in-memory roster after hole-punching or reconnect.
    pub fn updatePeerEndpoint(self: *PeerManager, did: []const u8, endpoint: []const u8) void {
        if (endpoint.len == 0) return;
        const p = self.roster.findPeerByDidMut(did) orelse return;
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
        const dup = self.allocator.dupe(u8, endpoint) catch return;
        p.endpoints.insert(self.allocator, 0, dup) catch {
            self.allocator.free(dup);
            return;
        };
        while (p.endpoints.items.len > MAX_PEER_ENDPOINTS) {
            if (p.endpoints.pop()) |old| self.allocator.free(old);
        }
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
            if (self.sessions.fetchRemove(key)) |kv| {
                if (self.on_session_closed) |cb| cb(self.hook_ctx, kv.value);
                kv.value.transport.sendClose() catch {};
                kv.value.deinit();
            }
        }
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

    pub fn dialExpected(
        self: *PeerManager,
        addr_spec: []const u8,
        expected_did: ?[]const u8,
        join_token: ?*const invite_mod.InviteToken,
        timeout_ms: u32,
    ) !*qs.PeerSession {
        const hp = try wire.parseHostPort(addr_spec, 7443);
        const sin = try wire.parseIpv4Sockaddr(hp.host, hp.port);
        const target_storage = wire.sockaddrToStorage(sin);

        const kp = try qs.generateKemKeyPair();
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
                try wire.sendHandshakeChunked(self.udp_fd, pd.client_hello_raw, pd.msg_id, target_storage);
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
                const sync_deadline = compat.monoMs() + @min(@as(i64, timeout_ms), 1500);
                while (compat.monoMs() < sync_deadline) {
                    const live = self.sessions.get(cid_key) orelse return error.ConnectionClosed;
                    if (live.roster_synced) return live;
                    try self.tick(15);
                }
                return self.sessions.get(cid_key) orelse return error.ConnectionClosed;
            }
        }
        return error.DialTimeout;
    }

    /// Process incoming UDP packets, Stream 0 roster gossip, pings, and remote closures.
    pub fn tick(self: *PeerManager, poll_ms: i32) !void {
        if (self.on_pump_relays) |cb| cb(self.hook_ctx, self);
        if (wire.pollFdReadable(self.udp_fd, poll_ms)) {
            var buf: [2048]u8 = undefined;
            var count: usize = 0;
            while (count < 128) : (count += 1) {
                const pkt = wire.recvfromStorage(self.udp_fd, &buf, true) catch |err| {
                    if (err == error.WouldBlock) break;
                    break;
                };
                if (pkt.len == 0) break;
                self.handleUdpPacket(buf[0..pkt.len], pkt.src);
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
            if (sess.transport.isRemoteClosed() or sess.isNearPnExhaustion() or (now - sess.last_rx_ms) > SESSION_IDLE_TIMEOUT_MS) {
                try closed_keys.append(self.allocator, entry.key_ptr.*);
                continue;
            }
            // Enforce revocation or lease expiration locally.
            if (self.roster.isRevokedDid(sess.peer_did) or self.roster.isExpiredDid(sess.peer_did)) {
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

            // Dispatch received QUIC DATAGRAMs (0x01 VPN, 0x02 UDP proxy).
            while (sess.transport.recvDatagram()) |dgram| {
                defer self.allocator.free(dgram);
                if (dgram.len > 1) {
                    if (wire.DatagramKind.fromByte(dgram[0])) |dk| {
                        if (self.on_datagram) |cb| cb(self.hook_ctx, sess, dk, dgram[1..]);
                    }
                }
            }

            if (do_ping) {
                sess.last_ping_sent_ms = now;
                var pbuf: [96]u8 = undefined;
                const ping_msg = std.fmt.bufPrint(&pbuf, "{{\"type\":\"ping\",\"ts\":{d}}}", .{now}) catch "";
                if (ping_msg.len > 0) sess.sendCtrlJson(ping_msg) catch {};
            }

            sess.transport.flush() catch {};
        }

        for (closed_keys.items) |key| {
            if (self.sessions.fetchRemove(key)) |kv| {
                if (self.on_session_closed) |cb| cb(self.hook_ctx, kv.value);
                kv.value.deinit();
            }
        }
        for (newly_revoked.items) |rev_did| {
            self.disconnectDid(rev_did);
        }
        if (to_gossip) {
            self.persistRoster();
            self.broadcastRoster();
            if (self.on_roster_changed) |cb| cb(self.hook_ctx);
        }
    }

    pub fn broadcastRoster(self: *PeerManager) void {
        var it = self.sessions.valueIterator();
        while (it.next()) |s| {
            self.sendRosterSync(s.*) catch {};
        }
    }

    pub fn sendRosterSync(self: *PeerManager, sess: *qs.PeerSession) !void {
        const rjson = try self.roster.toJson(self.allocator);
        defer self.allocator.free(rjson);
        const msg = try std.fmt.allocPrint(self.allocator, "{{\"type\":\"roster\",\"roster\":{s}}}", .{rjson});
        defer self.allocator.free(msg);
        try sess.sendCtrlJson(msg);
    }

    /// Issue a signed revocation, persist roster, gossip to peers, and immediately drop the revoked peer.
    pub fn revokePeer(self: *PeerManager, query: []const u8) ![]u8 {
        const target = self.roster.findPeer(query) orelse return error.PeerNotFound;
        const target_did = try self.allocator.dupe(u8, target.did);
        errdefer self.allocator.free(target_did);
        const target_name = try self.allocator.dupe(u8, target.name);
        defer self.allocator.free(target_name);

        var att = try self.roster.issue(self.identity, .{
            .action = .revoke,
            .subject_did = target_did,
            .subject_name = target_name,
        });
        att.deinit(self.allocator);
        self.persistRoster();

        // Broadcast revocation to all other peers first, then close the revoked peer's session.
        var it = self.sessions.valueIterator();
        while (it.next()) |s| {
            if (!std.mem.eql(u8, s.*.peer_did, target_did)) {
                self.sendRosterSync(s.*) catch {};
            }
        }
        self.disconnectDid(target_did);
        return target_did;
    }

    fn handleUdpPacket(self: *PeerManager, data: []const u8, src: posix.sockaddr.storage) void {
        const b0 = data[0];
        if (b0 == wire.PACKET_HANDSHAKE_FRAG) {
            if (!self.global_frag_rl.allow(compat.monoMs())) return;
            if (self.reassembler.feed(data, src) catch null) |full| {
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
        // ShortHeader QUIC 1-RTT packet: 01xxxxxx + 8-byte DCID
        if ((b0 & 0xC0) == 0x40 and data.len >= 1 + wire.CONN_ID_LEN + 1 + 16) {
            const dcid: [wire.CONN_ID_LEN]u8 = data[1..][0..wire.CONN_ID_LEN].*;
            const key = qs.cidToU64(dcid);
            if (self.sessions.get(key)) |sess| {
                sess.feedPacketSafe(data, src) catch return;
                sess.last_rx_ms = compat.monoMs();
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

    fn hasInviteId(self: *const PeerManager, id: []const u8) bool {
        if (id.len == 0) return false;
        for (self.invites.tokens.items) |t| {
            if (std.mem.eql(u8, t.id, id)) return true;
        }
        return false;
    }

    fn handleClientHello(self: *PeerManager, data: []const u8, src: posix.sockaddr.storage) void {
        const now_ms = compat.monoMs();
        if (!self.global_handshake_rl.allow(now_ms)) return;
        if (!self.handshake_rl.allow(src, now_ms)) return;

        // Pre-crypto filter: check timestamp freshness and known DID/invite ID before PQ verification.
        const meta = qs.ClientHello.peekMeta(data) catch return;
        if (meta.mode == .share) return;
        if (meta.mode == .join) {
            if (!self.join_rl.allow(src, now_ms)) return;
            if (self.invites_path) |ip| {
                const lock = compat.FileLock.acquire(self.allocator, ip);
                defer if (lock) |l| l.release();
                self.reloadInvitesIfChangedUnlocked();
            }
            if (!self.hasInviteId(meta.invite_id)) return;
        } else {
            if (!self.config.auto_trust and
                !self.roster.isTrustedDid(meta.did) and
                !self.roster.isRevokedDid(meta.did) and
                !self.roster.isExpiredDid(meta.did))
            {
                return;
            }
        }
        if (self.sessions.count() >= MAX_SESSIONS and self.findSessionByDid(meta.did) == null) return;

        var ch = qs.ClientHello.decodeAndVerify(self.allocator, data) catch return;
        defer ch.deinit(self.allocator);

        var status: qs.HandshakeStatus = .ok;
        var redeemed_invite: ?invite_mod.InviteToken = null;
        defer if (redeemed_invite) |*t| t.deinit(self.allocator);

        if (self.roster.isRevokedDid(ch.client_did)) {
            status = .rejected_revoked;
        } else if (ch.mode == .join) {
            const inv_lock = if (self.invites_path) |ip| compat.FileLock.acquire(self.allocator, ip) else null;
            defer if (inv_lock) |l| l.release();
            self.reloadInvitesIfChangedUnlocked();
            redeemed_invite = self.invites.redeem(ch.invite_id, ch.client_did, &ch.client_kem_pub, &ch.client_pq_pub, ch.client_nonce, ch.invite_proof);
            if (redeemed_invite == null) {
                return;
            }
            if (self.invites_path) |ip| {
                self.invites.save(ip) catch return;
                if (compat.statPath(ip)) |st| {
                    self.invites_mtime_sec = st.mtime_sec;
                    self.invites_mtime_nsec = st.mtime_nsec;
                    self.invites_size = st.size;
                }
            }
        } else {
            if (self.roster.isExpiredDid(ch.client_did)) {
                status = .rejected_revoked;
            } else if (!self.roster.isTrustedDid(ch.client_did) and !self.config.auto_trust) {
                return;
            } else if (self.roster.findPeerByDid(ch.client_did)) |peer| {
                if (!peer.matchesPqPub(ch.client_pq_pub)) return;
            }
        }

        // Insert into ReplayCache only after full cryptographic + trust/invite verification.
        if (!self.replay_cache.checkAndInsert(data, now_ms)) return;
        if (status != .ok and !self.reject_rl.allow(src, now_ms)) return;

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

        wire.sendHandshakeChunked(self.udp_fd, sh_raw, srv_msg_id, src) catch return;
        if (status != .ok) return;

        // If joined via invite, immediately sign a hybrid PQ tw-roster/2 trust attestation for joiner and self.
        if (redeemed_invite) |inv| {
            const peer_name = if (inv.name.len > 0) inv.name else ch.client_name;
            const ep_str = wire.formatStorage(self.allocator, src) catch null;
            defer if (ep_str) |s| self.allocator.free(s);
            const eps: []const []const u8 = if (ep_str) |s| &.{s} else &.{};

            if (self.roster.findPeerByDid(self.identity.did) == null) {
                const self_ep: []const []const u8 = if (inv.inviter_addr.len > 0) &.{inv.inviter_addr} else &.{};
                if (self.roster.issue(self.identity, .{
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

            const expires_at: i64 = if (inv.peer_ttl_sec > 0) compat.nowSec() + inv.peer_ttl_sec else 0;
            if (self.roster.issue(self.identity, .{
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

        // Replace any stale session for the same DID before registering the new one.
        self.disconnectDid(ch.client_did);

        const resolved_name = if (self.roster.findPeerByDid(ch.client_did)) |p| p.name else ch.client_name;
        const is_relayed = self.isRelayedStorage(src);
        if (!is_relayed) {
            if (wire.formatStorage(self.allocator, src)) |src_ep| {
                defer self.allocator.free(src_ep);
                self.updatePeerEndpoint(ch.client_did, src_ep);
            } else |_| {}
        }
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
        if (is_relayed) sess.path = .relay;

        self.sessions.put(qs.cidToU64(srv_cid), sess) catch {
            sess.deinit();
            return;
        };

        if (redeemed_invite != null) {
            if (self.on_peer_joined) |cb| cb(self.hook_ctx, sess);
        }
        if (self.on_session_opened) |cb| cb(self.hook_ctx, sess);

        // Push current signed roster immediately over encrypted Stream 0.
        self.sendRosterSync(sess) catch {};
        self.broadcastRoster();
    }

    fn handleServerHello(self: *PeerManager, data: []const u8, src: posix.sockaddr.storage) void {
        if (data.len < 4 + 1 + 8 + 8) return;
        const client_cid: [wire.CONN_ID_LEN]u8 = data[13..21][0..wire.CONN_ID_LEN].*;
        const key = qs.cidToU64(client_cid);
        const pd = self.pending_dials.get(key) orelse return;
        if (pd.completed_session != null or pd.rejected_status != null) return;

        var sh = qs.ServerHello.decodeAndVerify(self.allocator, data, pd.client_hello_raw) catch return;
        defer sh.deinit(self.allocator);

        if (pd.expected_did) |exp| {
            // Silently ignore rogue ServerHello packets from unexpected DIDs.
            if (!std.mem.eql(u8, exp, sh.server_did)) return;
        }
        if (pd.expected_pq_pin) |pin| {
            if (!identity_mod.verifyPqPin(self.allocator, sh.server_did, &sh.server_pq_pub, pin)) return;
        }
        if (!pd.is_join) {
            if (self.roster.isRevokedDid(sh.server_did) or self.roster.isExpiredDid(sh.server_did)) {
                pd.rejected_status = .rejected_revoked;
                return;
            }
            if (!self.roster.isTrustedDid(sh.server_did) and !self.config.auto_trust) return;
            if (self.roster.findPeerByDid(sh.server_did)) |peer| {
                if (!peer.matchesPqPub(sh.server_pq_pub)) return;
            }
        }
        if (sh.status != .ok) {
            pd.rejected_status = sh.status;
            return;
        }

        var shared = qs.decapsulateFromServer(pd.kem_sk, sh.server_kem_ct) catch return;
        defer std.crypto.secureZero(u8, &shared);
        var secrets = qs.deriveSecrets(shared, pd.client_hello_raw, sh.raw_bytes);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&secrets));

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
        if (self.isRelayedStorage(src)) sess.path = .relay;

        self.sessions.put(key, sess) catch {
            sess.deinit();
            return;
        };
        if (self.on_session_opened) |cb| cb(self.hook_ctx, sess);
        pd.completed_session = sess;
    }

    fn isRelayedStorage(self: *const PeerManager, src: posix.sockaddr.storage) bool {
        const cb = self.is_relay_local_port orelse return false;
        if (src.family != posix.AF.INET) return false;
        const sin: *const posix.sockaddr.in = @ptrCast(@alignCast(&src));
        const ip = std.mem.bigToNative(u32, sin.addr);
        if (ip != 0x7f000001) return false;
        return cb(self.hook_ctx, std.mem.bigToNative(u16, sin.port));
    }

    fn handleCtrlFrame(
        self: *PeerManager,
        sess: *qs.PeerSession,
        raw: []const u8,
        newly_revoked: *std.ArrayList([]u8),
    ) !bool {
        const parsed = std.json.parseFromSlice(std.json.Value, self.allocator, raw, .{}) catch return false;
        defer parsed.deinit();
        if (parsed.value != .object) return false;
        const t_val = parsed.value.object.get("type") orelse return false;
        if (t_val != .string) return false;

        if (std.mem.eql(u8, t_val.string, "ping")) {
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
        if (std.mem.eql(u8, t_val.string, "roster")) {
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
            const r_str = std.json.Stringify.valueAlloc(self.allocator, r_val, .{}) catch return false;
            defer self.allocator.free(r_str);

            // During initial join (empty roster) accept attestations issued by our authenticated inviter.
            const bootstrap = self.roster.attestations.items.len == 0;
            var res = try self.roster.mergeJsonScoped(r_str, bootstrap, if (bootstrap) sess.peer_did else null);
            defer {
                for (res.revoked_dids.items) |d| self.allocator.free(d);
                res.revoked_dids.deinit(self.allocator);
            }
            for (res.revoked_dids.items) |d| {
                try newly_revoked.append(self.allocator, try self.allocator.dupe(u8, d));
            }
            sess.roster_synced = true;
            return res.added > 0;
        }
        return false;
    }

    fn persistRoster(self: *PeerManager) void {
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
        .allow = &.{ "ssh", "pipe:hexe" },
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
