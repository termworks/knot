const std = @import("std");
const compat = @import("../core/compat.zig");
const epoll_mod = @import("../core/epoll.zig");
const config_mod = @import("../core/lua/config.zig");
const identity_mod = @import("../mesh/identity.zig");
const roster_mod = @import("../mesh/roster.zig");
const invite_mod = @import("../mesh/invite.zig");
const mesh_store_mod = @import("../mesh/mesh_store.zig");
const wire = @import("../mesh/wire.zig");
const qs = @import("../mesh/quic_session.zig");
const peer_mgr = @import("../mesh/peer_mgr.zig");
const link = @import("link.zig");
const pipe = @import("../broker/pipe.zig");
const forward = @import("../proxy/forward.zig");
const socks5 = @import("../proxy/socks5.zig");
const relay = @import("../mesh/relay.zig");
const bridge_mod = @import("../mesh/bridge.zig");
const ice_mod = @import("../mesh/ice.zig");
const vpn_tun = @import("../vpn/tun.zig");

pub const ExtraStreamHandler = *const fn (ctx: ?*anyopaque, session: *qs.PeerSession, stream_id: u64, kind: wire.StreamKind) void;

pub const StreamDispatcher = struct {
    allocator: std.mem.Allocator,
    shell_streams: std.ArrayList(*link.ActiveShellStream) = .empty,
    pty_pool: link.PtySessionPool,
    pipe_streams: std.ArrayList(*pipe.ActivePipeStream) = .empty,
    proxy_streams: std.ArrayList(*forward.ActiveProxyStream) = .empty,
    reverse_pool: forward.ReverseListenerPool,
    udp_nat: forward.UdpProxyNat,
    relay_service: relay.RelayService,
    relay_client: relay.RelayClient,
    bridge_disp: bridge_mod.BridgeDispatcher,
    ice_mgr: ice_mod.IceManager,
    vpn_engine: ?*vpn_tun.VpnEngine = null,
    mgr_ref: ?*peer_mgr.PeerManager = null,
    extra_ctx: ?*anyopaque = null,
    on_extra_stream: ?ExtraStreamHandler = null,
    lifecycle_ctx: ?*anyopaque = null,
    on_peer_up: ?peer_mgr.SessionEventFn = null,
    on_peer_down: ?peer_mgr.SessionEventFn = null,
    on_peer_join: ?peer_mgr.SessionEventFn = null,

    pub fn init(allocator: std.mem.Allocator) StreamDispatcher {
        return .{
            .allocator = allocator,
            .pty_pool = link.PtySessionPool.init(allocator),
            .reverse_pool = forward.ReverseListenerPool.init(allocator),
            .udp_nat = forward.UdpProxyNat.init(allocator),
            .relay_service = relay.RelayService.init(allocator),
            .relay_client = relay.RelayClient.init(allocator),
            .bridge_disp = bridge_mod.BridgeDispatcher.init(allocator),
            .ice_mgr = ice_mod.IceManager.init(allocator, 7443) catch unreachable,
        };
    }

    pub const MAX_SHELL_STREAMS: usize = 32;
    pub const MAX_PIPE_STREAMS: usize = 32;
    pub const MAX_PROXY_STREAMS: usize = 64;
    pub const MAX_PER_PEER_SHELL: usize = 8;
    pub const MAX_PER_PEER_PIPE: usize = 8;
    pub const MAX_PER_PEER_PROXY: usize = 16;

    pub fn deinit(self: *StreamDispatcher) void {
        if (self.mgr_ref) |m| {
            m.hook_ctx = null;
            m.on_stream = null;
            m.on_datagram = null;
            m.on_raw_packet = null;
            m.on_session_closed = null;
            m.on_session_opened = null;
            m.on_peer_joined = null;
            m.on_roster_changed = null;
            m.on_pump_relays = null;
            m.is_relay_local_port = null;
            m.match_e2e_intro_tunnel = null;
        }
        for (self.shell_streams.items) |s| s.deinit();
        self.shell_streams.deinit(self.allocator);
        self.pty_pool.deinit();
        for (self.pipe_streams.items) |p| p.deinit();
        self.pipe_streams.deinit(self.allocator);
        for (self.proxy_streams.items) |px| px.deinit();
        self.proxy_streams.deinit(self.allocator);
        self.reverse_pool.deinit();
        self.udp_nat.deinit();
        self.relay_service.deinit();
        self.relay_client.deinit();
        self.bridge_disp.deinit();
        self.ice_mgr.deinit();
    }

    pub fn attach(self: *StreamDispatcher, mgr: *peer_mgr.PeerManager) void {
        self.mgr_ref = mgr;
        self.ice_mgr.local_port = mgr.bound_port;
        self.ice_mgr.allow_public_stun = (mgr.config.node_role == .relay and mgr.config.public_stun);
        self.ice_mgr.cloak_key = mgr.cloak_key;
        self.relay_service.allow_public_stun = mgr.config.public_stun;
        self.relay_service.cloak_key = mgr.cloak_key;
        self.ice_mgr.refreshHostCandidates() catch {};
        mgr.hook_ctx = self;
        mgr.on_stream = onStreamCallback;
        mgr.on_datagram = onDatagramCallback;
        mgr.on_raw_packet = onRawUdpCallback;
        mgr.on_session_closed = onSessionClosedCallback;
        mgr.on_session_opened = onSessionOpenedCallback;
        mgr.on_peer_joined = onPeerJoinedCallback;
        mgr.on_roster_changed = onRosterChangedCallback;
        mgr.on_cloak_changed = onCloakChangedCallback;
        mgr.on_pump_relays = onPumpRelaysCallback;
        mgr.is_relay_local_port = isRelayLocalPortCallback;
        mgr.match_e2e_intro_tunnel = matchE2eIntroTunnelCallback;
    }

    fn onRosterChangedCallback(ctx: ?*anyopaque) void {
        const self: *StreamDispatcher = @ptrCast(@alignCast(ctx orelse return));
        if (self.vpn_engine) |ve| {
            if (self.mgr_ref) |m| ve.syncRoutesFromMgr(m) catch {};
        }
    }

    fn onCloakChangedCallback(ctx: ?*anyopaque, key: ?[wire.CLOAK_KEY_LEN]u8) void {
        const self: *StreamDispatcher = @ptrCast(@alignCast(ctx orelse return));
        if (self.ice_mgr.cloak_key) |*old| std.crypto.secureZero(u8, old);
        if (self.relay_service.cloak_key) |*old| std.crypto.secureZero(u8, old);
        self.ice_mgr.cloak_key = key;
        self.relay_service.cloak_key = key;
    }

    fn onPumpRelaysCallback(ctx: ?*anyopaque, mgr: *peer_mgr.PeerManager) void {
        const self: *StreamDispatcher = @ptrCast(@alignCast(ctx orelse return));
        self.relay_client.pumpTunnels(mgr);
    }

    fn isRelayLocalPortCallback(ctx: ?*anyopaque, port: u16) bool {
        const self: *StreamDispatcher = @ptrCast(@alignCast(ctx orelse return false));
        return self.relay_client.isTunnelLocalPort(port);
    }

    fn matchE2eIntroTunnelCallback(ctx: ?*anyopaque, port: u16, src_did: ?[]const u8, voucher_did: ?[]const u8) bool {
        const self: *StreamDispatcher = @ptrCast(@alignCast(ctx orelse return false));
        return self.relay_client.matchE2eIntroTunnel(port, src_did, voucher_did);
    }

    fn onSessionOpenedCallback(ctx: ?*anyopaque, sess: *qs.PeerSession) void {
        const self: *StreamDispatcher = @ptrCast(@alignCast(ctx orelse return));
        if (sess.path == .direct) {
            self.relay_client.dropPeerTunnel(sess.peer_did);
            if (self.mgr_ref) |m| m.cancelPendingRelayDialsForDid(sess.peer_did);
        }
        if (self.on_peer_up) |cb| cb(self.lifecycle_ctx, sess);
    }

    fn onPeerJoinedCallback(ctx: ?*anyopaque, sess: *qs.PeerSession) void {
        const self: *StreamDispatcher = @ptrCast(@alignCast(ctx orelse return));
        if (self.on_peer_join) |cb| cb(self.lifecycle_ctx, sess);
    }

    fn onSessionClosedCallback(ctx: ?*anyopaque, dead: *qs.PeerSession) void {
        const self: *StreamDispatcher = @ptrCast(@alignCast(ctx orelse return));
        if (self.on_peer_down) |cb| cb(self.lifecycle_ctx, dead);
        self.relay_service.dropSession(dead);
        self.relay_client.dropSession(dead);
        self.bridge_disp.dropSession(dead);
        self.udp_nat.dropSession(dead);
        var i: usize = 0;
        while (i < self.shell_streams.items.len) {
            if (self.shell_streams.items[i].session == dead) {
                self.shell_streams.items[i].deinit();
                _ = self.shell_streams.orderedRemove(i);
            } else i += 1;
        }
        i = 0;
        while (i < self.pipe_streams.items.len) {
            if (self.pipe_streams.items[i].session == dead) {
                self.pipe_streams.items[i].deinit();
                _ = self.pipe_streams.orderedRemove(i);
            } else i += 1;
        }
        i = 0;
        while (i < self.proxy_streams.items.len) {
            if (self.proxy_streams.items[i].session == dead) {
                self.proxy_streams.items[i].deinit();
                _ = self.proxy_streams.orderedRemove(i);
            } else i += 1;
        }
        // Purge detached PTYs, reverse listeners, and ICE credentials immediately if peer is revoked, expired, intro, or untrusted.
        if (self.mgr_ref) |m| {
            if (dead.isIntroSession() or m.isRevokedDid(dead.peer_did) or m.isExpiredDid(dead.peer_did) or !m.isTrustedDid(dead.peer_did)) {
                self.pty_pool.purgePeer(dead.peer_did);
                self.reverse_pool.purgePeer(dead.peer_did);
                self.ice_mgr.revokePeer(dead.peer_did);
            }
        }
    }

    fn onDatagramCallback(ctx: ?*anyopaque, session: *qs.PeerSession, kind: wire.DatagramKind, payload: []const u8) void {
        const self: *StreamDispatcher = @ptrCast(@alignCast(ctx orelse return));
        const m = self.mgr_ref orelse return;
        switch (kind) {
            .vpn => {
                if (m.config.node_role == .relay) return;
                if (self.vpn_engine) |ve| ve.handleInboundPacket(m, session, payload);
            },
            .udp_proxy => {
                self.udp_nat.handleInboundDatagram(m, session, payload);
            },
            .pipe_dgram => {
                if (payload.len <= 4) return;
                const sid_low: u32 = std.mem.readInt(u32, payload[0..4], .big);
                for (self.pipe_streams.items) |p| {
                    if (p.session == session and @as(u32, @truncate(p.stream_id)) == sid_low) {
                        p.handleInboundDatagram(payload[4..]);
                        return;
                    }
                }
            },
            .term_sync => {
                if (payload.len < 5) return;
                const sid_low: u32 = std.mem.readInt(u32, payload[0..4], .big);
                for (self.shell_streams.items) |s| {
                    if (s.session == session and @as(u32, @truncate(s.stream_id)) == sid_low) {
                        s.handleOutOfBandDatagram(payload[4..]);
                        return;
                    }
                }
            },
            else => {},
        }
    }

    fn onRawUdpCallback(ctx: ?*anyopaque, fd: std.posix.socket_t, data: []const u8, src: std.posix.sockaddr.storage) void {
        const self: *StreamDispatcher = @ptrCast(@alignCast(ctx orelse return));
        if (!self.ice_mgr.handleStunPacket(fd, data, src)) {
            if (self.mgr_ref) |m| {
                self.relay_service.handleRawUdpWithMgr(m, fd, data, src);
            } else {
                self.relay_service.handleRawUdp(fd, data, src);
            }
        }
    }

    fn peerHasAnyKindCap(m: *const peer_mgr.PeerManager, session: *const qs.PeerSession, kind: wire.StreamKind) bool {
        switch (kind) {
            .shell => return m.evaluateInboundWithContextForSession(session, "shell").decision.allowed or
                m.evaluateInboundWithContextForSession(session, "exec").decision.allowed or
                m.evaluateInboundWithContextForSession(session, "cp").decision.allowed,
            .pipe => {
                if (m.evaluateInboundWithContextForSession(session, "pipe:*").decision.allowed) return true;
                for (m.config.tools.items) |*t| {
                    var cbuf: [160]u8 = undefined;
                    const cap = std.fmt.bufPrint(&cbuf, "pipe:{s}", .{t.name}) catch continue;
                    if (m.evaluateInboundWithContextForSession(session, cap).decision.allowed) return true;
                }
                return false;
            },
            .proxy => {
                if (m.evaluateInboundWithContextForSession(session, "proxy").decision.allowed) return true;
                if (m.evaluateInboundWithContextForSession(session, "reverse").decision.allowed) return true;
                for (m.config.exposes.items) |*ex| {
                    var cbuf: [160]u8 = undefined;
                    const cap = std.fmt.bufPrint(&cbuf, "expose:{s}", .{ex.name}) catch continue;
                    if (m.evaluateInboundWithContextForSession(session, cap).decision.allowed) return true;
                }
                return false;
            },
            else => return true,
        }
    }

    fn onStreamCallback(ctx: ?*anyopaque, session: *qs.PeerSession, stream_id: u64, kind: wire.StreamKind) void {
        const self: *StreamDispatcher = @ptrCast(@alignCast(ctx orelse return));
        // Blind relay nodes deny shell/pipe/rbsr access and only allow proxy when exposes are explicitly configured.
        if (self.mgr_ref) |m| {
            if (m.config.node_role == .relay and kind != .relay) {
                const allow_proxy = (kind == .proxy and m.config.exposes.items.len > 0);
                if (!allow_proxy) {
                    if (kind == .shell) {
                        link.sendAccessDenied(session, stream_id);
                    }
                    session.transport.closeStream(stream_id) catch {};
                    return;
                }
            }
            if ((kind == .shell or kind == .pipe or kind == .proxy) and !peerHasAnyKindCap(m, session, kind)) {
                if (kind == .shell) link.sendAccessDenied(session, stream_id);
                session.transport.closeStream(stream_id) catch {};
                return;
            }
        }
        switch (kind) {
            .shell => {
                session.setStreamPriority(stream_id, 2, true);
                var per_peer: usize = 0;
                for (self.shell_streams.items) |it| if (it.session == session) {
                    per_peer += 1;
                };
                if (self.shell_streams.items.len >= MAX_SHELL_STREAMS or per_peer >= MAX_PER_PEER_SHELL) {
                    session.transport.closeStream(stream_id) catch {};
                    return;
                }
                const s = link.ActiveShellStream.initWithPool(self.allocator, session, stream_id, &self.pty_pool) catch {
                    session.transport.closeStream(stream_id) catch {};
                    return;
                };
                self.shell_streams.append(self.allocator, s) catch {
                    session.transport.closeStream(stream_id) catch {};
                    s.deinit();
                };
            },
            .pipe => {
                session.setStreamPriority(stream_id, 2, true);
                var per_peer: usize = 0;
                for (self.pipe_streams.items) |it| if (it.session == session) {
                    per_peer += 1;
                };
                if (self.pipe_streams.items.len >= MAX_PIPE_STREAMS or per_peer >= MAX_PER_PEER_PIPE) {
                    session.transport.closeStream(stream_id) catch {};
                    return;
                }
                const p = pipe.ActivePipeStream.init(self.allocator, session, stream_id) catch {
                    session.transport.closeStream(stream_id) catch {};
                    return;
                };
                self.pipe_streams.append(self.allocator, p) catch {
                    session.transport.closeStream(stream_id) catch {};
                    p.deinit();
                };
            },
            .proxy => {
                session.setStreamPriority(stream_id, 4, true);
                var per_peer: usize = 0;
                for (self.proxy_streams.items) |it| if (it.session == session) {
                    per_peer += 1;
                };
                if (self.proxy_streams.items.len >= MAX_PROXY_STREAMS or per_peer >= MAX_PER_PEER_PROXY) {
                    session.transport.closeStream(stream_id) catch {};
                    return;
                }
                const px = forward.ActiveProxyStream.initWithReversePool(self.allocator, session, stream_id, &self.reverse_pool) catch {
                    session.transport.closeStream(stream_id) catch {};
                    return;
                };
                self.proxy_streams.append(self.allocator, px) catch {
                    session.transport.closeStream(stream_id) catch {};
                    px.deinit();
                };
            },
            .relay => {
                session.setStreamPriority(stream_id, 3, true);
                const is_relay_node = if (self.mgr_ref) |m| m.config.node_role == .relay else true;
                if (is_relay_node) {
                    self.relay_service.acceptStream(session, stream_id);
                } else {
                    const from_trusted = if (self.mgr_ref) |m|
                        m.isTrustedDid(session.peer_did) or m.findRelaySession() == session
                    else
                        false;
                    if (!from_trusted) {
                        session.transport.closeStream(stream_id) catch {};
                        return;
                    }
                    self.relay_client.acceptIncomingBridge(session, stream_id);
                }
            },
            .bridge => {
                session.setStreamPriority(stream_id, 3, true);
                if (self.mgr_ref) |m| {
                    self.bridge_disp.acceptStream(m, session, stream_id);
                } else {
                    session.transport.closeStream(stream_id) catch {};
                }
            },
            else => {
                if (self.on_extra_stream) |cb| {
                    cb(self.extra_ctx, session, stream_id, kind);
                } else {
                    session.transport.closeStream(stream_id) catch {};
                }
            },
        }
    }

    pub fn registerWatchFds(self: *const StreamDispatcher, reactor: *epoll_mod.EpollReactor) void {
        for (self.shell_streams.items) |s| {
            const can_send = s.session.streamWritableBytes(s.stream_id) >= 32;
            if (s.stdout_fd >= 0) reactor.watch(s.stdout_fd, can_send, false);
            if (s.stderr_fd >= 0) reactor.watch(s.stderr_fd, can_send, false);
            if (s.stdin_fd >= 0 and s.pending_in.items.len > 0) reactor.watch(s.stdin_fd, false, true);
            if (s.pty_session) |ps| {
                const ring_has_room = (ps.ring.head_seq - s.sent_seq) < (link.PtyRingBuffer.CAPACITY - 65536);
                if (ps.pty.master_fd >= 0) reactor.watch(ps.pty.master_fd, ring_has_room, s.pending_in.items.len > 0);
            } else if (s.pty) |p| {
                if (p.master_fd >= 0) reactor.watch(p.master_fd, can_send, s.pending_in.items.len > 0);
            }
        }
        for (self.pty_pool.sessions.items) |ps| {
            if (ps.attached_stream == null and !ps.exited and ps.pty.master_fd >= 0) {
                reactor.watch(ps.pty.master_fd, true, false);
            }
        }
        for (self.pipe_streams.items) |p| {
            if (p.dgram_fd >= 0) reactor.watch(p.dgram_fd, true, false);
            if (p.child) |c| {
                const can_send = p.session.streamWritableBytes(p.stream_id) > 0;
                if (c.pipe_fd >= 0) reactor.watch(c.pipe_fd, can_send, p.pending_in.items.len > 0);
                if (c.stdout_fd >= 0) reactor.watch(c.stdout_fd, can_send, false);
                if (c.stderr_fd >= 0) reactor.watch(c.stderr_fd, can_send, false);
                if (c.stdin_fd >= 0 and p.pending_in.items.len > 0) reactor.watch(c.stdin_fd, false, true);
            }
        }
        for (self.proxy_streams.items) |px| {
            if (px.local_fd >= 0) {
                const want_read = px.state == .streaming and !px.local_eof and px.session.streamWritableBytes(px.stream_id) > 0;
                const want_write = px.pending_out.items.len > 0 or px.state == .connecting;
                reactor.watch(px.local_fd, want_read, want_write);
            }
            if (px.reverse_listener) |rl| {
                if (rl.listen_fd >= 0) reactor.watch(rl.listen_fd, true, false);
            }
        }
        for (self.udp_nat.flows.items) |uf| {
            if (uf.sock_fd >= 0) reactor.watch(uf.sock_fd, true, false);
        }
        for (self.relay_client.tunnels.items) |t| {
            if (t.local_fd >= 0) reactor.watch(t.local_fd, true, false);
        }
    }

    pub fn hasImmediateWork(self: *const StreamDispatcher) bool {
        for (self.shell_streams.items) |s| {
            if (s.mode == .cp_get and s.session.streamWritableBytes(s.stream_id) >= 32) return true;
            if (s.pty_session) |ps| {
                if (s.sent_seq < ps.ring.head_seq and s.session.streamWritableBytes(s.stream_id) >= 32) return true;
            }
        }
        return false;
    }

    pub fn tick(self: *StreamDispatcher, mgr: *peer_mgr.PeerManager) void {
        var i: usize = 0;
        while (i < self.shell_streams.items.len) {
            const s = self.shell_streams.items[i];
            if (!s.tick(mgr)) {
                s.deinit();
                _ = self.shell_streams.orderedRemove(i);
            } else {
                i += 1;
            }
        }
        self.pty_pool.tick(mgr);
        var j: usize = 0;
        while (j < self.pipe_streams.items.len) {
            const p = self.pipe_streams.items[j];
            if (!p.tick(mgr)) {
                p.deinit();
                _ = self.pipe_streams.orderedRemove(j);
            } else {
                j += 1;
            }
        }
        var k: usize = 0;
        while (k < self.proxy_streams.items.len) {
            const px = self.proxy_streams.items[k];
            if (!px.tick(mgr)) {
                px.deinit();
                _ = self.proxy_streams.orderedRemove(k);
            } else {
                k += 1;
            }
        }
        self.udp_nat.tick(mgr);
        self.relay_service.tick(mgr);
        self.relay_client.tick(mgr, &self.ice_mgr);
        self.relay_client.pumpTunnels(mgr);
        self.bridge_disp.tick(mgr);

        // Dial any newly established blind relay tunnels.
        var dial_tunnels: std.ArrayList(struct { did: []u8, port: u16 }) = .empty;
        defer {
            for (dial_tunnels.items) |dt| self.allocator.free(dt.did);
            dial_tunnels.deinit(self.allocator);
        }
        for (self.relay_client.tunnels.items) |t| {
            if (t.state == .bridging and t.dial_pending) {
                t.dial_pending = false;
                if (mgr.findSessionByDid(t.peer_did) == null) {
                    const dup = self.allocator.dupe(u8, t.peer_did) catch continue;
                    dial_tunnels.append(self.allocator, .{ .did = dup, .port = t.local_port }) catch self.allocator.free(dup);
                }
            }
        }
        for (dial_tunnels.items) |dt| {
            var ep_buf: [32]u8 = undefined;
            const ep = std.fmt.bufPrint(&ep_buf, "127.0.0.1:{d}", .{dt.port}) catch continue;
            mgr.startDialExpectedAsync(ep, dt.did, 2500, .relay, 0) catch {
                self.relay_client.dropPeerTunnel(dt.did);
            };
        }

        self.ice_mgr.pruneUntrusted(mgr);
        var ready_punches: std.ArrayList(ice_mod.PunchResult) = .empty;
        defer {
            for (ready_punches.items) |*r| r.deinit(self.allocator);
            ready_punches.deinit(self.allocator);
        }
        self.ice_mgr.tick(mgr.udp_fd, &ready_punches);
        for (ready_punches.items) |p| {
            const existing = mgr.findSessionByDid(p.target_did);
            if (existing) |es| {
                if (es.path == .relay and es.quic_v2_active) {
                    // Live in-place .relay -> .direct QUIC path migration via PATH_CHALLENGE (zero dropped shells/copies).
                    if (wire.parseHostPort(p.endpoint, 7443)) |hp| {
                        if (wire.parseIpv4Sockaddr(hp.host, hp.port)) |sin| {
                            const direct_addr = wire.sockaddrToStorage(sin);
                            const rot_cid = es.transport.rotateToUnusedPeerCid();
                            var tok: [8]u8 = undefined;
                            compat.randomBytes(&tok);
                            _ = es.transport.addOrProbePath(direct_addr, rot_cid, tok, false) catch {};
                            continue;
                        } else |_| {}
                    } else |_| {}
                }
            }
            const want_direct = existing == null or existing.?.path == .relay;
            if (p.controlling and want_direct) {
                mgr.startDialExpectedAsync(p.endpoint, p.target_did, 2000, .direct, p.rtt_ms) catch {};
            }
        }

        // Immediately trigger blind relay fallback when a direct ICE hole-punch fails.
        for (self.ice_mgr.punches.items) |p| {
            if (p.state == .failed and p.controlling and mgr.findSessionByDid(p.target_did) == null) {
                if (!self.relay_client.hasTunnelForDid(p.target_did)) {
                    self.relay_client.initiateBridge(mgr, p.target_did) catch {};
                }
            }
        }
    }
};

test "Slice 2 gate: shell exec, PTY, 2MiB cp, and >1MiB Landlock pipe over one QUIC port" {
    const allocator = std.testing.allocator;

    var id_srv = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x51));
    defer id_srv.deinit();
    var id_cli = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x52));
    defer id_cli.deinit();

    var cfg_srv = try makeSlice2Config(allocator, "srv");
    defer cfg_srv.deinit();
    var cfg_cli = try makeSlice2Config(allocator, "cli");
    defer cfg_cli.deinit();

    // Register two test pipe tools on server: echo-cat (passes binary payload) and env-check.
    var t_cat = config_mod.ToolSpec{
        .name = try allocator.dupe(u8, "cat-pipe"),
        .transport = .stdio,
        .sandbox = .{ .landlock = true },
    };
    try t_cat.remote_cmd.append(allocator, try allocator.dupe(u8, "cat"));
    try cfg_srv.tools.append(allocator, t_cat);

    var t_env = config_mod.ToolSpec{
        .name = try allocator.dupe(u8, "env-pipe"),
        .transport = .stdio,
        .sandbox = .{ .landlock = true },
    };
    try t_env.remote_cmd.append(allocator, try allocator.dupe(u8, "/bin/sh"));
    try t_env.remote_cmd.append(allocator, try allocator.dupe(u8, "-c"));
    try t_env.remote_cmd.append(allocator, try allocator.dupe(u8, "printf '%s|%s|%s' \"$KNOT_TOOL\" \"$KNOT_SIDE\" \"$KNOT_PEER_DID\""));
    try cfg_srv.tools.append(allocator, t_env);

    var t_fd = config_mod.ToolSpec{
        .name = try allocator.dupe(u8, "fd-pipe"),
        .transport = .fd,
        .sandbox = .{ .landlock = true },
    };
    try t_fd.remote_cmd.append(allocator, try allocator.dupe(u8, "/bin/sh"));
    try t_fd.remote_cmd.append(allocator, try allocator.dupe(u8, "-c"));
    try t_fd.remote_cmd.append(allocator, try allocator.dupe(u8, "printf 'fd=%s:' \"$KNOT_PIPE_FD\" >&3; cat <&3 >&3"));
    try cfg_srv.tools.append(allocator, t_fd);

    var roster_srv = try roster_mod.Roster.init(allocator, id_srv.did);
    defer roster_srv.deinit();
    var att_self = try roster_srv.issue(&id_srv, .{
        .action = .trust,
        .subject_did = id_srv.did,
        .subject_pq_pub = id_srv.pq_pub_bytes,
        .subject_name = "srv",
        .role = .admin,
    });
    att_self.deinit(allocator);
    var att = try roster_srv.issue(&id_srv, .{
        .action = .trust,
        .subject_did = id_cli.did,
        .subject_pq_pub = id_cli.pq_pub_bytes,
        .subject_name = "cli",
        .role = .admin,
    });
    att.deinit(allocator);

    var roster_cli = try roster_mod.Roster.init(allocator, id_cli.did);
    defer roster_cli.deinit();
    const rjson = try roster_srv.toJson(allocator);
    defer allocator.free(rjson);
    var mr = try roster_cli.mergeJson(rjson, true);
    for (mr.revoked_dids.items) |d| allocator.free(d);
    mr.revoked_dids.deinit(allocator);

    var inv_srv = invite_mod.InviteStore.init(allocator);
    defer inv_srv.deinit();
    var inv_cli = invite_mod.InviteStore.init(allocator);
    defer inv_cli.deinit();

    var mgr_srv = try peer_mgr.PeerManager.init(allocator, &id_srv, &cfg_srv, &roster_srv, &inv_srv, "127.0.0.1:0");
    defer mgr_srv.deinit();
    var disp = StreamDispatcher.init(allocator);
    defer disp.deinit();
    disp.attach(&mgr_srv);

    var mgr_cli = try peer_mgr.PeerManager.init(allocator, &id_cli, &cfg_cli, &roster_cli, &inv_cli, "127.0.0.1:0");
    defer mgr_cli.deinit();

    var stop = std.atomic.Value(bool).init(false);
    const SrvLoop = struct {
        mgr: *peer_mgr.PeerManager,
        disp: *StreamDispatcher,
        stop: *std.atomic.Value(bool),
        fn run(ctx: *@This()) void {
            while (!ctx.stop.load(.acquire)) {
                ctx.mgr.tick(5) catch {};
                ctx.disp.tick(ctx.mgr);
            }
        }
    };
    var sctx = SrvLoop{ .mgr = &mgr_srv, .disp = &disp, .stop = &stop };
    const th = try std.Thread.spawn(.{}, SrvLoop.run, .{&sctx});
    defer {
        stop.store(true, .release);
        th.join();
    }

    const srv_addr = try std.fmt.allocPrint(allocator, "127.0.0.1:{d}", .{mgr_srv.bound_port});
    defer allocator.free(srv_addr);
    const sess = try mgr_cli.dial(srv_addr, null, 2000);

    // 1. Non-interactive shell exec over QUIC stream 0x10.
    var ex = try link.clientExec(allocator, &mgr_cli, sess, "/tmp", "echo knot-quic-exec && pwd", 4000);
    defer ex.deinit(allocator);
    try std.testing.expectEqual(@as(u8, 0), ex.exit_code);
    try std.testing.expect(std.mem.indexOf(u8, ex.stdout, "knot-quic-exec") != null);
    try std.testing.expect(std.mem.indexOf(u8, ex.stdout, "/tmp") != null);

    // 1b. ExecExt forwards safe env and blocks LD_PRELOAD.
    const ex_envs = [_]link.EnvPair{
        .{ .key = "COLORTERM", .val = "truecolor" },
        .{ .key = "TERM_PROGRAM", .val = "term" },
        .{ .key = "LD_PRELOAD", .val = "/tmp/evil.so" },
    };
    var ex_env = try link.clientExecExt(allocator, &mgr_cli, sess, "/tmp", "printf '%s|%s|%s' \"$COLORTERM\" \"$TERM_PROGRAM\" \"$LD_PRELOAD\"", .{ .env = &ex_envs }, 4000);
    defer ex_env.deinit(allocator);
    try std.testing.expectEqual(@as(u8, 0), ex_env.exit_code);
    try std.testing.expectEqualStrings("truecolor|term|", ex_env.stdout);

    // 1c. 0x16 SIGINT signal terminates a remote exec child cleanly.
    {
        const sig_sid = try sess.transport.openStream();
        try sess.transport.sendOnStream(sig_sid, &[_]u8{@backingInt(wire.StreamKind.shell)});
        const sreq = try link.encodeExecReqExt(allocator, "/tmp", "echo ready; sleep 30", .{});
        defer allocator.free(sreq);
        try link.sendStreamFrame(&sess.transport, sig_sid, .req_exec, sreq);
        try link.sendStreamFrame(&sess.transport, sig_sid, .eof, "");
        var srx: std.ArrayList(u8) = .empty;
        defer srx.deinit(allocator);
        var stmp: [1024]u8 = undefined;
        var sent_sig = false;
        var got_exit: ?u8 = null;
        const sdl = compat.monoMs() + 4000;
        while (compat.monoMs() < sdl and got_exit == null) {
            try mgr_cli.tick(10);
            while (true) {
                const n = sess.transport.receiveFromStream(sig_sid, &stmp) catch break;
                if (n == 0) break;
                try srx.appendSlice(allocator, stmp[0..n]);
            }
            while (try link.tryPopStreamFrame(allocator, &srx)) |fv| {
                var f = fv;
                defer f.deinit(allocator);
                if (f.msg_type == .data and !sent_sig and std.mem.indexOf(u8, f.payload, "ready") != null) {
                    const sb = [_]u8{2}; // SIGINT
                    try link.sendStreamFrame(&sess.transport, sig_sid, .signal, &sb);
                    sent_sig = true;
                }
                if (f.msg_type == .exit) {
                    got_exit = if (f.payload.len > 0) f.payload[0] else 0;
                }
            }
        }
        try std.testing.expect(sent_sig);
        try std.testing.expect(got_exit != null);
        try std.testing.expect(got_exit.? != 0);
    }

    // 2. Interactive PTY shell command over QUIC stream 0x10 (liblink.platform.pty).
    var pty_out = try link.clientPtyCommand(allocator, &mgr_cli, sess, 24, 80, "/tmp", "echo pty-ok; exit 0", false, 4000);
    defer pty_out.deinit(allocator);
    try std.testing.expectEqual(@as(u8, 0), pty_out.exit_code);
    try std.testing.expect(std.mem.indexOf(u8, pty_out.stdout, "pty-ok") != null);

    // 2b. Resumable PTY: detach on stream close, keep running & buffering, resume with exact byte offset!
    {
        const sid1 = try sess.transport.openStream();
        try sess.transport.sendOnStream(sid1, &[_]u8{@backingInt(wire.StreamKind.shell)});
        const preq = try link.encodePtyReqExt(allocator, .{ .rows = 30, .cols = 100, .xpixel = 1200, .ypixel = 720 }, "xterm-256color", "/tmp", "", .{
            .xpixel = 1200,
            .ypixel = 720,
            .shell = "/bin/sh",
            .env = &ex_envs,
            .resumable = true,
            .grace_sec = 60,
        });
        defer allocator.free(preq);
        try link.sendStreamFrame(&sess.transport, sid1, .req_pty, preq);

        var rx1: std.ArrayList(u8) = .empty;
        defer rx1.deinit(allocator);
        var ptmp: [4096]u8 = undefined;
        var sess_id: [32]u8 = undefined;
        var got_id = false;
        var rx_seq: u64 = 0;
        var sent_cmd = false;
        var got_before = false;
        const dl1 = compat.monoMs() + 4000;
        while (compat.monoMs() < dl1) {
            try mgr_cli.tick(10);
            while (true) {
                const n = sess.transport.receiveFromStream(sid1, &ptmp) catch break;
                if (n == 0) break;
                try rx1.appendSlice(allocator, ptmp[0..n]);
            }
            while (try link.tryPopStreamFrame(allocator, &rx1)) |fv| {
                var f = fv;
                defer f.deinit(allocator);
                if (f.msg_type == .session_info) {
                    const pj = try std.json.parseFromSlice(std.json.Value, allocator, f.payload, .{});
                    defer pj.deinit();
                    const id_s = pj.value.object.get("id").?.string;
                    @memcpy(&sess_id, id_s);
                    got_id = true;
                } else if (f.msg_type == .data) {
                    rx_seq += f.payload.len;
                    if (std.mem.indexOf(u8, f.payload, "BEFORE_DROP") != null) got_before = true;
                }
            }
            if (got_id and !sent_cmd) {
                try link.sendStreamFrame(&sess.transport, sid1, .data, "echo BEFORE_DROP; sleep 0.25; echo AFTER_RECONNECT_EXACT; exit 0\n");
                sent_cmd = true;
            }
            if (got_before) break;
        }
        try std.testing.expect(got_id);
        try std.testing.expect(got_before);

        // Simulate abrupt disconnect while command is still sleeping & printing AFTER_RECONNECT_EXACT!
        try sess.transport.closeStream(sid1);
        compat.sleepMs(350);

        // Cross-peer attach check: a different DID cannot find this session.
        try std.testing.expect(disp.pty_pool.findForResume("did:key:zOtherPeer", &sess_id, false) == null);

        // Reconnect from same peer with resume_id + last_rx_seq and verify lossless replay + exit 0.
        const sid2 = try sess.transport.openStream();
        try sess.transport.sendOnStream(sid2, &[_]u8{@backingInt(wire.StreamKind.shell)});
        const rreq = try link.encodePtyReqExt(allocator, .{ .rows = 30, .cols = 100, .xpixel = 1200, .ypixel = 720 }, "xterm-256color", "/tmp", "", .{
            .xpixel = 1200,
            .ypixel = 720,
            .resume_id = &sess_id,
            .last_rx_seq = rx_seq,
            .resumable = true,
        });
        defer allocator.free(rreq);
        try link.sendStreamFrame(&sess.transport, sid2, .req_pty, rreq);

        var rx2: std.ArrayList(u8) = .empty;
        defer rx2.deinit(allocator);
        var replayed: std.ArrayList(u8) = .empty;
        defer replayed.deinit(allocator);
        var got_resumed = false;
        var got_exit: ?u8 = null;
        const dl2 = compat.monoMs() + 4000;
        while (compat.monoMs() < dl2 and got_exit == null) {
            try mgr_cli.tick(10);
            while (true) {
                const n = sess.transport.receiveFromStream(sid2, &ptmp) catch break;
                if (n == 0) break;
                try rx2.appendSlice(allocator, ptmp[0..n]);
            }
            while (try link.tryPopStreamFrame(allocator, &rx2)) |fv| {
                var f = fv;
                defer f.deinit(allocator);
                if (f.msg_type == .session_info) {
                    const pj = try std.json.parseFromSlice(std.json.Value, allocator, f.payload, .{});
                    defer pj.deinit();
                    got_resumed = pj.value.object.get("resumed").?.bool;
                } else if (f.msg_type == .data) {
                    try replayed.appendSlice(allocator, f.payload);
                } else if (f.msg_type == .exit) {
                    got_exit = if (f.payload.len > 0) f.payload[0] else 0;
                }
            }
        }
        try std.testing.expect(got_resumed);
        try std.testing.expectEqual(@as(?u8, 0), got_exit);
        try std.testing.expect(std.mem.indexOf(u8, replayed.items, "AFTER_RECONNECT_EXACT") != null);
    }

    // 2c. Reverse TCP forwarding over QUIC 0x40 (reverse_listen + accept + reverse_claim).
    {
        var rev_ep = forward.Endpoint{ .tcp = .{ .host = try allocator.dupe(u8, "127.0.0.1"), .port = 0 } };
        defer rev_ep.deinit(allocator);
        var rev = try forward.openReverseListenStream(allocator, &mgr_cli, sess, rev_ep, 2000);
        defer rev.handle.deinit(allocator);
        // Extract bound port on server and dial it.
        const rev_hp = try wire.parseHostPort(rev.handle.bound, 0);
        const remote_client_fd = try forward.connectTcpIpv4("127.0.0.1", rev_hp.port);
        defer compat.closeFd(remote_client_fd);
        try compat.writeAllFd(remote_client_fd, "ping-reverse");

        var ctrl_rx: std.ArrayList(u8) = .empty;
        defer ctrl_rx.deinit(allocator);
        var ctmp: [1024]u8 = undefined;
        var conn_id: ?[]u8 = null;
        defer if (conn_id) |c| allocator.free(c);
        const rdl = compat.monoMs() + 2000;
        while (compat.monoMs() < rdl and conn_id == null) {
            try mgr_cli.tick(5);
            const n = sess.transport.receiveFromStream(rev.sid, &ctmp) catch 0;
            if (n > 0) try ctrl_rx.appendSlice(allocator, ctmp[0..n]);
            if (try wire.tryPopFrameFromBuffer(allocator, &ctrl_rx, 4096)) |ev| {
                defer allocator.free(ev);
                conn_id = forward.parseAcceptConnId(allocator, ev);
            }
        }
        try std.testing.expect(conn_id != null);

        const csid = try forward.claimReverseStream(allocator, &mgr_cli, sess, rev.handle.listener_id, conn_id.?, 2000);
        var got_rev: [64]u8 = undefined;
        var got_n: usize = 0;
        const rdl2 = compat.monoMs() + 2000;
        while (compat.monoMs() < rdl2 and got_n == 0) {
            try mgr_cli.tick(5);
            got_n = sess.transport.receiveFromStream(csid, &got_rev) catch 0;
        }
        try std.testing.expectEqualStrings("ping-reverse", got_rev[0..got_n]);
        try sess.transport.sendOnStream(csid, "pong-reverse");
        var back_buf: [64]u8 = undefined;
        var back_n: usize = 0;
        const rdl3 = compat.monoMs() + 2000;
        while (compat.monoMs() < rdl3 and back_n == 0) {
            try mgr_cli.tick(5);
            if (wire.pollFdReadable(remote_client_fd, 5)) {
                back_n = compat.readSomeFd(remote_client_fd, &back_buf) catch 0;
            }
        }
        try std.testing.expectEqualStrings("pong-reverse", back_buf[0..back_n]);
        try sess.transport.closeStream(csid);
        try sess.transport.closeStream(rev.sid);

        // Forbidden Unix path on reverse_listen must be rejected!
        var bad_unix = forward.Endpoint{ .unix = try allocator.dupe(u8, "/run/knot/knot.sock") };
        defer bad_unix.deinit(allocator);
        try std.testing.expectError(
            error.ProxyRejected,
            forward.openReverseListenStream(allocator, &mgr_cli, sess, bad_unix, 2000),
        );

        // Non-loopback TCP reverse_listen (0.0.0.0) must be rejected!
        var bad_tcp = forward.Endpoint{ .tcp = .{ .host = try allocator.dupe(u8, "0.0.0.0"), .port = 0 } };
        defer bad_tcp.deinit(allocator);
        try std.testing.expectError(
            error.ProxyRejected,
            forward.openReverseListenStream(allocator, &mgr_cli, sess, bad_tcp, 2000),
        );

        // Remote Unix reverse_listen must NEVER delete an existing regular file!
        const precious = "/tmp/knot-rev-precious-file.txt";
        try compat.writeFileAtomic(allocator, precious, "keep-me", 0o600);
        defer compat.deleteFile(precious);
        var clobber_unix = forward.Endpoint{ .unix = try allocator.dupe(u8, precious) };
        defer clobber_unix.deinit(allocator);
        try std.testing.expectError(
            error.ProxyRejected,
            forward.openReverseListenStream(allocator, &mgr_cli, sess, clobber_unix, 2000),
        );
        const still_there = try compat.readFileAlloc(allocator, precious, 64);
        defer allocator.free(still_there);
        try std.testing.expectEqualStrings("keep-me", still_there);

        // cp_stat_req on forbidden path returns uniform exists=false (no existence oracle).
        const stat_sid = try sess.transport.openStream();
        try sess.transport.sendOnStream(stat_sid, &[_]u8{@backingInt(wire.StreamKind.shell)});
        try link.sendStreamFrame(&sess.transport, stat_sid, .cp_stat_req, "/var/lib/knot/node.key");
        var stat_rx: std.ArrayList(u8) = .empty;
        defer stat_rx.deinit(allocator);
        var stmp_b: [256]u8 = undefined;
        var got_stat = false;
        const stl = compat.monoMs() + 2000;
        while (compat.monoMs() < stl and !got_stat) {
            try mgr_cli.tick(5);
            const sn = sess.transport.receiveFromStream(stat_sid, &stmp_b) catch 0;
            if (sn > 0) try stat_rx.appendSlice(allocator, stmp_b[0..sn]);
            while (try link.tryPopStreamFrame(allocator, &stat_rx)) |fv| {
                var sf = fv;
                defer sf.deinit(allocator);
                try std.testing.expectEqual(link.StreamMsgType.cp_stat_resp, sf.msg_type);
                try std.testing.expectEqualStrings("{\"exists\":false,\"size\":0,\"mtime\":0}", sf.payload);
                got_stat = true;
            }
        }
        try std.testing.expect(got_stat);
    }

    // 3. 2 MiB binary file cp push & pull over QUIC stream 0x10.
    const tmp_dir = "/tmp/knot-slice2-cp";
    defer compat.deleteTree(tmp_dir);
    const src_path = tmp_dir ++ "/src.bin";
    const remote_path = tmp_dir ++ "/remote.bin";
    const back_path = tmp_dir ++ "/back.bin";
    const blob_size: usize = 2 * 1024 * 1024;
    const blob = try allocator.alloc(u8, blob_size);
    defer allocator.free(blob);
    for (blob, 0..) |*b, idx| b.* = @intCast((idx * 31 + 7) & 0xff);
    try compat.writeFileAtomic(allocator, src_path, blob, 0o644);

    const pushed = try link.clientCpPush(allocator, &mgr_cli, sess, src_path, remote_path, 15_000);
    try std.testing.expectEqual(blob_size, pushed);
    const pulled = try link.clientCpPull(allocator, &mgr_cli, sess, remote_path, back_path, 15_000);
    try std.testing.expectEqual(blob_size, pulled);
    const got_back = try compat.readFileAlloc(allocator, back_path, blob_size + 16);
    defer allocator.free(got_back);
    try std.testing.expectEqualSlices(u8, blob, got_back);

    // 4. Universal Pipe (0x20): stream >1 MiB binary payload through Landlock-sandboxed cat.
    const pipe_size: usize = 1200 * 1024;
    const pipe_payload = blob[0..pipe_size];
    const echoed = try pipe.clientPipeExchange(allocator, &mgr_cli, sess, .{ .tool = "cat-pipe" }, pipe_payload);
    defer allocator.free(echoed);
    try std.testing.expectEqualSlices(u8, pipe_payload, echoed);

    // 5. Verify KNOT_* env injection on remote pipe child.
    const env_out = try pipe.clientPipeExchange(allocator, &mgr_cli, sess, .{ .tool = "env-pipe" }, "");
    defer allocator.free(env_out);
    const expected_env = try std.fmt.allocPrint(allocator, "env-pipe|server|{s}", .{id_cli.did});
    defer allocator.free(expected_env);
    try std.testing.expectEqualStrings(expected_env, env_out);

    // 6. Verify KNOT_PIPE_FD=3 socketpair transport (leaves stdout/TTY untouched).
    const fd_out = try pipe.clientPipeExchange(allocator, &mgr_cli, sess, .{ .tool = "fd-pipe" }, "over-fd3");
    defer allocator.free(fd_out);
    try std.testing.expectEqualStrings("fd=3:over-fd3", fd_out);

    // 7. Unregistered tool must be rejected by responder.
    try std.testing.expectError(
        error.PipeRejected,
        pipe.clientPipeExchange(allocator, &mgr_cli, sess, .{ .tool = "evil-shell" }, ""),
    );
}

fn makeSlice2Config(allocator: std.mem.Allocator, name: []const u8) !config_mod.Config {
    return .{
        .allocator = allocator,
        .node_name = try allocator.dupe(u8, name),
        .node_role = .admin,
        .listen = try allocator.dupe(u8, "127.0.0.1:0"),
        .vpn = .{
            .interface = try allocator.dupe(u8, "knot0"),
            .dns_domain = try allocator.dupe(u8, "knot"),
        },
    };
}

test "Slice 3 gate: L4 TCP port forward, expose, SOCKS5 CONNECT, and relay signaling over QUIC" {
    const allocator = std.testing.allocator;

    // Spin up a real localhost TCP echo backend.
    const echo_srv = try forward.bindTcpListener("127.0.0.1", 0);
    defer compat.closeFd(echo_srv.fd);
    var stop_echo = std.atomic.Value(bool).init(false);
    const EchoLoop = struct {
        fd: std.posix.socket_t,
        stop: *std.atomic.Value(bool),
        fn run(ctx: *@This()) void {
            var buf: [2048]u8 = undefined;
            while (!ctx.stop.load(.acquire)) {
                if (!wire.pollFdReadable(ctx.fd, 10)) continue;
                if (forward.acceptTcpNonblock(ctx.fd)) |cfd| {
                    defer compat.closeFd(cfd);
                    const dl = compat.nowMs() + 2000;
                    while (compat.nowMs() < dl) {
                        if (wire.pollFdReadable(cfd, 10)) {
                            const n = compat.readSomeFd(cfd, &buf) catch break;
                            if (n == 0) break;
                            compat.writeAllFd(cfd, buf[0..n]) catch break;
                            break;
                        }
                    }
                }
            }
        }
    };
    var ectx = EchoLoop{ .fd = echo_srv.fd, .stop = &stop_echo };
    const echo_th = try std.Thread.spawn(.{}, EchoLoop.run, .{&ectx});
    defer {
        stop_echo.store(true, .release);
        echo_th.join();
    }

    var id_srv = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x61));
    defer id_srv.deinit();
    var id_cli = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x62));
    defer id_cli.deinit();

    var cfg_srv = try makeSlice2Config(allocator, "exit-node");
    defer cfg_srv.deinit();
    try cfg_srv.exposes.append(allocator, .{
        .name = try allocator.dupe(u8, "echo-svc"),
        .local_port = echo_srv.port,
    });
    var cfg_cli = try makeSlice2Config(allocator, "laptop");
    defer cfg_cli.deinit();

    var roster_srv = try roster_mod.Roster.init(allocator, id_srv.did);
    defer roster_srv.deinit();
    var att_self = try roster_srv.issue(&id_srv, .{
        .action = .trust,
        .subject_did = id_srv.did,
        .subject_pq_pub = id_srv.pq_pub_bytes,
        .subject_name = "exit-node",
        .role = .admin,
    });
    att_self.deinit(allocator);
    var att = try roster_srv.issue(&id_srv, .{
        .action = .trust,
        .subject_did = id_cli.did,
        .subject_pq_pub = id_cli.pq_pub_bytes,
        .subject_name = "laptop",
        .role = .admin,
    });
    att.deinit(allocator);

    var roster_cli = try roster_mod.Roster.init(allocator, id_cli.did);
    defer roster_cli.deinit();
    const rjson = try roster_srv.toJson(allocator);
    defer allocator.free(rjson);
    var mr = try roster_cli.mergeJson(rjson, true);
    for (mr.revoked_dids.items) |d| allocator.free(d);
    mr.revoked_dids.deinit(allocator);
    var inv_srv = invite_mod.InviteStore.init(allocator);
    defer inv_srv.deinit();
    var inv_cli = invite_mod.InviteStore.init(allocator);
    defer inv_cli.deinit();

    var mgr_srv = try peer_mgr.PeerManager.init(allocator, &id_srv, &cfg_srv, &roster_srv, &inv_srv, "127.0.0.1:0");
    defer mgr_srv.deinit();
    var disp = StreamDispatcher.init(allocator);
    defer disp.deinit();
    disp.attach(&mgr_srv);

    var mgr_cli = try peer_mgr.PeerManager.init(allocator, &id_cli, &cfg_cli, &roster_cli, &inv_cli, "127.0.0.1:0");
    defer mgr_cli.deinit();

    var stop_srv = std.atomic.Value(bool).init(false);
    const SrvLoop = struct {
        mgr: *peer_mgr.PeerManager,
        disp: *StreamDispatcher,
        stop: *std.atomic.Value(bool),
        fn run(ctx: *@This()) void {
            while (!ctx.stop.load(.acquire)) {
                ctx.mgr.tick(5) catch {};
                ctx.disp.tick(ctx.mgr);
            }
        }
    };
    var sctx = SrvLoop{ .mgr = &mgr_srv, .disp = &disp, .stop = &stop_srv };
    const srv_th = try std.Thread.spawn(.{}, SrvLoop.run, .{&sctx});
    defer {
        stop_srv.store(true, .release);
        srv_th.join();
    }

    const srv_addr = try std.fmt.allocPrint(allocator, "127.0.0.1:{d}", .{mgr_srv.bound_port});
    defer allocator.free(srv_addr);
    const sess = try mgr_cli.dial(srv_addr, null, 2000);

    // 1. Service expose over QUIC 0x40.
    const exp_sid = try forward.openProxyStream(allocator, &mgr_cli, sess, "expose", "echo-svc", 2000);
    try sess.transport.sendOnStream(exp_sid, "hello-expose");
    var exp_buf: [64]u8 = undefined;
    var exp_n: usize = 0;
    const exp_dl = compat.nowMs() + 2000;
    while (compat.nowMs() < exp_dl) {
        try mgr_cli.tick(10);
        exp_n = sess.transport.receiveFromStream(exp_sid, &exp_buf) catch 0;
        if (exp_n > 0) break;
    }
    try std.testing.expectEqualStrings("hello-expose", exp_buf[0..exp_n]);

    // 2. Full RFC 1928 SOCKS5 CONNECT over QUIC 0x40!
    var s5 = try socks5.Socks5Server.bind(allocator, "127.0.0.1", 0);
    defer s5.deinit();

    const s5_cli = try forward.connectTcpIpv4("127.0.0.1", s5.port);
    defer compat.closeFd(s5_cli);

    // Send SOCKS5 greeting + IPv4 CONNECT to echo_srv.port.
    var s5_req = [_]u8{
        0x05, 0x01, 0x00, // greeting
        0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 0, // CONNECT 127.0.0.1:<port>
    };
    std.mem.writeInt(u16, s5_req[11..13], echo_srv.port, .big);
    try compat.writeAllFd(s5_cli, &s5_req);

    // Pump SOCKS5 server + QUIC client until reply & echo arrive.
    var got_reply = false;
    var rx_total: std.ArrayList(u8) = .empty;
    defer rx_total.deinit(allocator);
    var rtmp: [256]u8 = undefined;

    const s5_dl = compat.nowMs() + 3000;
    while (compat.nowMs() < s5_dl) {
        try mgr_cli.tick(5);
        s5.tick(&mgr_cli, sess);
        if (wire.pollFdReadable(s5_cli, 5)) {
            const n = compat.readSomeFd(s5_cli, &rtmp) catch 0;
            if (n > 0) {
                try rx_total.appendSlice(allocator, rtmp[0..n]);
                if (!got_reply and rx_total.items.len >= 12) {
                    // 2-byte greeting reply (0x05,0x00) + 10-byte CONNECT reply (0x05,0x00,...)
                    try std.testing.expectEqual(@as(u8, 0x05), rx_total.items[0]);
                    try std.testing.expectEqual(@as(u8, 0x00), rx_total.items[1]);
                    try std.testing.expectEqual(@as(u8, 0x05), rx_total.items[2]);
                    try std.testing.expectEqual(@as(u8, 0x00), rx_total.items[3]);
                    got_reply = true;
                    try compat.writeAllFd(s5_cli, "socks5-over-quic");
                }
                if (got_reply and rx_total.items.len >= 12 + "socks5-over-quic".len) break;
            }
        }
    }
    try std.testing.expect(got_reply);
    try std.testing.expectEqualStrings("socks5-over-quic", rx_total.items[12..]);
}

test "3-node relay-signaled libdice STUN + ICE hole-punch establishes direct P2P QUIC and runs exec" {
    const allocator = std.testing.allocator;

    var id_gate = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x71));
    defer id_gate.deinit();
    var id_tron = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x72));
    defer id_tron.deinit();
    var id_nova = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x73));
    defer id_nova.deinit();

    var cfg_gate = try makeSlice2Config(allocator, "gate");
    defer cfg_gate.deinit();
    cfg_gate.node_role = .relay;
    var cfg_tron = try makeSlice2Config(allocator, "tron");
    defer cfg_tron.deinit();
    var cfg_nova = try makeSlice2Config(allocator, "nova");
    defer cfg_nova.deinit();

    var r_gate = try roster_mod.Roster.init(allocator, id_gate.did);
    defer r_gate.deinit();
    var r_tron = try roster_mod.Roster.init(allocator, id_tron.did);
    defer r_tron.deinit();
    var r_nova = try roster_mod.Roster.init(allocator, id_nova.did);
    defer r_nova.deinit();

    var inv_gate = invite_mod.InviteStore.init(allocator);
    defer inv_gate.deinit();
    var inv_tron = invite_mod.InviteStore.init(allocator);
    defer inv_tron.deinit();
    var inv_nova = invite_mod.InviteStore.init(allocator);
    defer inv_nova.deinit();

    var mgr_gate = try peer_mgr.PeerManager.init(allocator, &id_gate, &cfg_gate, &r_gate, &inv_gate, "127.0.0.1:0");
    defer mgr_gate.deinit();
    var disp_gate = StreamDispatcher.init(allocator);
    defer disp_gate.deinit();
    disp_gate.attach(&mgr_gate);

    var mgr_tron = try peer_mgr.PeerManager.init(allocator, &id_tron, &cfg_tron, &r_tron, &inv_tron, "127.0.0.1:0");
    defer mgr_tron.deinit();
    var disp_tron = StreamDispatcher.init(allocator);
    defer disp_tron.deinit();
    disp_tron.attach(&mgr_tron);
    disp_tron.ice_mgr.allow_loopback_ice = true;

    var mgr_nova = try peer_mgr.PeerManager.init(allocator, &id_nova, &cfg_nova, &r_nova, &inv_nova, "127.0.0.1:0");
    defer mgr_nova.deinit();
    var disp_nova = StreamDispatcher.init(allocator);
    defer disp_nova.deinit();
    disp_nova.attach(&mgr_nova);
    disp_nova.ice_mgr.allow_loopback_ice = true;

    // Admin (tron) bootstraps roster with itself (admin), gate (relay), and nova (peer) without peer endpoints.
    var a_t = try r_tron.issue(&id_tron, .{
        .action = .trust,
        .subject_did = id_tron.did,
        .subject_pq_pub = id_tron.pq_pub_bytes,
        .subject_name = "tron",
        .role = .admin,
    });
    a_t.deinit(allocator);
    var a_g = try r_tron.issue(&id_tron, .{
        .action = .trust,
        .subject_did = id_gate.did,
        .subject_pq_pub = id_gate.pq_pub_bytes,
        .subject_name = "gate",
        .role = .relay,
        .endpoints = &.{mgr_gate.listen_addr},
    });
    a_g.deinit(allocator);
    var a_n = try r_tron.issue(&id_tron, .{
        .action = .trust,
        .subject_did = id_nova.did,
        .subject_pq_pub = id_nova.pq_pub_bytes,
        .subject_name = "nova",
        .role = .peer,
    });
    a_n.deinit(allocator);
    const snap_r = try r_tron.toJson(allocator);
    defer allocator.free(snap_r);
    var mg = try r_gate.mergeJson(snap_r, true);
    for (mg.revoked_dids.items) |d| allocator.free(d);
    mg.revoked_dids.deinit(allocator);
    var mn = try r_nova.mergeJson(snap_r, true);
    for (mn.revoked_dids.items) |d| allocator.free(d);
    mn.revoked_dids.deinit(allocator);

    var stop = std.atomic.Value(bool).init(false);
    const LoopCtx = struct {
        mgr: *peer_mgr.PeerManager,
        disp: *StreamDispatcher,
        stop: *std.atomic.Value(bool),
        fn run(ctx: *@This()) void {
            while (!ctx.stop.load(.acquire)) {
                ctx.mgr.tick(5) catch {};
                ctx.disp.tick(ctx.mgr);
            }
        }
    };
    var gate_ctx = LoopCtx{ .mgr = &mgr_gate, .disp = &disp_gate, .stop = &stop };
    const th_gate = try std.Thread.spawn(.{}, LoopCtx.run, .{&gate_ctx});
    defer {
        stop.store(true, .release);
        th_gate.join();
    }

    // Both tron and nova dial ONLY gate (neither dials the other directly!).
    _ = try mgr_tron.dial(mgr_gate.listen_addr, null, 2000);
    _ = try mgr_nova.dial(mgr_gate.listen_addr, null, 2000);

    // Clear any gossiped endpoints for tron/nova so they MUST discover each other via libdice STUN + ICE signaling through gate!
    if (r_tron.findPeerByDidMut(id_nova.did)) |p| {
        for (p.endpoints.items) |ep| allocator.free(ep);
        p.endpoints.clearRetainingCapacity();
    }
    if (r_nova.findPeerByDidMut(id_tron.did)) |p| {
        for (p.endpoints.items) |ep| allocator.free(ep);
        p.endpoints.clearRetainingCapacity();
    }

    // Pump tron and nova: they automatically STUN-probe gate, register candidates, exchange ICE offer/answer, punch, and establish a direct QUIC session!
    var nova_ctx = LoopCtx{ .mgr = &mgr_nova, .disp = &disp_nova, .stop = &stop };
    const th_nova = try std.Thread.spawn(.{}, LoopCtx.run, .{&nova_ctx});
    defer {
        stop.store(true, .release);
        th_nova.join();
    }

    const deadline = compat.nowMs() + 5000;
    var direct_sess: ?*qs.PeerSession = null;
    while (compat.nowMs() < deadline) {
        try mgr_tron.tick(5);
        disp_tron.tick(&mgr_tron);
        if (mgr_tron.findSessionByDid(id_nova.did)) |s| {
            direct_sess = s;
            break;
        }
    }

    try std.testing.expect(disp_tron.ice_mgr.srflx_str != null);
    try std.testing.expect(direct_sess != null);
    try std.testing.expectEqualStrings("direct", direct_sess.?.path.asStr());

    // Run a remote command directly P2P between tron and nova over the punched QUIC session!
    var res = try link.clientExec(allocator, &mgr_tron, direct_sess.?, "", "echo libdice-p2p-ok", 3000);
    defer res.deinit(allocator);
    try std.testing.expectEqual(@as(u8, 0), res.exit_code);
    try std.testing.expectEqualStrings("libdice-p2p-ok\n", res.stdout);

    // Verify blind relay denies inbound shell/exec even from a trusted peer!
    const gate_sess = mgr_tron.findSessionByDid(id_gate.did).?;
    const relay_exec_res = link.clientExec(allocator, &mgr_tron, gate_sess, "", "echo should-not-run", 1500);
    try std.testing.expect(relay_exec_res == error.RemoteExecFailed or relay_exec_res == error.ConnectionClosed);
}

test "3-node blind relay data-plane fallback bridges E2E encrypted QUIC exec when direct UDP is blocked" {
    const allocator = std.testing.allocator;

    var id_gate = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x74));
    defer id_gate.deinit();
    var id_a = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x75));
    defer id_a.deinit();
    var id_b = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x76));
    defer id_b.deinit();

    var cfg_gate = try makeSlice2Config(allocator, "gate");
    defer cfg_gate.deinit();
    cfg_gate.node_role = .relay;
    var cfg_a = try makeSlice2Config(allocator, "sym-a");
    defer cfg_a.deinit();
    var cfg_b = try makeSlice2Config(allocator, "sym-b");
    defer cfg_b.deinit();

    var r_gate = try roster_mod.Roster.init(allocator, id_gate.did);
    defer r_gate.deinit();
    var r_a = try roster_mod.Roster.init(allocator, id_a.did);
    defer r_a.deinit();
    var r_b = try roster_mod.Roster.init(allocator, id_b.did);
    defer r_b.deinit();

    var inv_gate = invite_mod.InviteStore.init(allocator);
    defer inv_gate.deinit();
    var inv_a = invite_mod.InviteStore.init(allocator);
    defer inv_a.deinit();
    var inv_b = invite_mod.InviteStore.init(allocator);
    defer inv_b.deinit();

    var mgr_gate = try peer_mgr.PeerManager.init(allocator, &id_gate, &cfg_gate, &r_gate, &inv_gate, "127.0.0.1:0");
    defer mgr_gate.deinit();
    var disp_gate = StreamDispatcher.init(allocator);
    defer disp_gate.deinit();
    disp_gate.attach(&mgr_gate);

    var mgr_a = try peer_mgr.PeerManager.init(allocator, &id_a, &cfg_a, &r_a, &inv_a, "127.0.0.1:0");
    defer mgr_a.deinit();
    var disp_a = StreamDispatcher.init(allocator);
    defer disp_a.deinit();
    disp_a.attach(&mgr_a);

    var mgr_b = try peer_mgr.PeerManager.init(allocator, &id_b, &cfg_b, &r_b, &inv_b, "127.0.0.1:0");
    defer mgr_b.deinit();
    var disp_b = StreamDispatcher.init(allocator);
    defer disp_b.deinit();
    disp_b.attach(&mgr_b);

    var aa = try r_a.issue(&id_a, .{
        .action = .trust,
        .subject_did = id_a.did,
        .subject_pq_pub = id_a.pq_pub_bytes,
        .subject_name = "sym-a",
        .role = .admin,
    });
    aa.deinit(allocator);
    var ag = try r_a.issue(&id_a, .{
        .action = .trust,
        .subject_did = id_gate.did,
        .subject_pq_pub = id_gate.pq_pub_bytes,
        .subject_name = "gate",
        .role = .relay,
        .endpoints = &.{mgr_gate.listen_addr},
    });
    ag.deinit(allocator);
    var ab = try r_a.issue(&id_a, .{
        .action = .trust,
        .subject_did = id_b.did,
        .subject_pq_pub = id_b.pq_pub_bytes,
        .subject_name = "sym-b",
        .role = .peer,
    });
    ab.deinit(allocator);
    const snap_ab = try r_a.toJson(allocator);
    defer allocator.free(snap_ab);
    var mg2 = try r_gate.mergeJson(snap_ab, true);
    for (mg2.revoked_dids.items) |d| allocator.free(d);
    mg2.revoked_dids.deinit(allocator);
    var mb2 = try r_b.mergeJson(snap_ab, true);
    for (mb2.revoked_dids.items) |d| allocator.free(d);
    mb2.revoked_dids.deinit(allocator);

    var stop = std.atomic.Value(bool).init(false);
    const LoopCtx = struct {
        mgr: *peer_mgr.PeerManager,
        disp: *StreamDispatcher,
        stop: *std.atomic.Value(bool),
        fn run(ctx: *@This()) void {
            while (!ctx.stop.load(.acquire)) {
                ctx.mgr.tick(5) catch {};
                ctx.disp.tick(ctx.mgr);
            }
        }
    };
    var gate_ctx = LoopCtx{ .mgr = &mgr_gate, .disp = &disp_gate, .stop = &stop };
    const th_gate = try std.Thread.spawn(.{}, LoopCtx.run, .{&gate_ctx});
    defer {
        stop.store(true, .release);
        th_gate.join();
    }

    _ = try mgr_a.dial(mgr_gate.listen_addr, null, 2000);
    _ = try mgr_b.dial(mgr_gate.listen_addr, null, 2000);

    // Prevent auto direct ICE punching in this test so we isolate pure blind relay data-plane tunneling.
    disp_a.relay_client.last_auto_punch_ms = compat.monoMs() + 60_000;
    disp_b.relay_client.last_auto_punch_ms = compat.monoMs() + 60_000;

    var b_ctx = LoopCtx{ .mgr = &mgr_b, .disp = &disp_b, .stop = &stop };
    const th_b = try std.Thread.spawn(.{}, LoopCtx.run, .{&b_ctx});
    defer {
        stop.store(true, .release);
        th_b.join();
    }

    // Explicitly initiate a blind relay bridge through gate from sym-a to sym-b.
    try disp_a.relay_client.initiateBridge(&mgr_a, id_b.did);

    const deadline = compat.nowMs() + 4000;
    var relayed_sess: ?*qs.PeerSession = null;
    while (compat.nowMs() < deadline) {
        try mgr_a.tick(5);
        disp_a.tick(&mgr_a);
        if (mgr_a.findSessionByDid(id_b.did)) |s| {
            relayed_sess = s;
            break;
        }
    }

    try std.testing.expect(relayed_sess != null);
    try std.testing.expectEqualStrings("relay", relayed_sess.?.path.asStr());

    var res = try link.clientExec(allocator, &mgr_a, relayed_sess.?, "", "echo blind-relay-ok", 3000);
    defer res.deinit(allocator);
    try std.testing.expectEqual(@as(u8, 0), res.exit_code);
    try std.testing.expectEqualStrings("blind-relay-ok\n", res.stdout);
}

test "directional policy enforcement: inviter admin can exec invitee; invitee denied until allowed and denied again on revoke" {
    const allocator = std.testing.allocator;

    var id_pc = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x91));
    defer id_pc.deinit();
    var id_lap = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x92));
    defer id_lap.deinit();

    var cfg_pc = try makeSlice2Config(allocator, "my-pc");
    defer cfg_pc.deinit();
    cfg_pc.node_role = .admin;
    var cfg_lap = try makeSlice2Config(allocator, "laptop");
    defer cfg_lap.deinit();
    cfg_lap.node_role = .peer;

    var r_pc = try roster_mod.Roster.init(allocator, id_pc.did);
    defer r_pc.deinit();
    var r_lap = try roster_mod.Roster.init(allocator, id_lap.did);
    defer r_lap.deinit();

    var inv_pc = invite_mod.InviteStore.init(allocator);
    defer inv_pc.deinit();
    var inv_lap = invite_mod.InviteStore.init(allocator);
    defer inv_lap.deinit();

    var mgr_pc = try peer_mgr.PeerManager.init(allocator, &id_pc, &cfg_pc, &r_pc, &inv_pc, "127.0.0.1:0");
    defer mgr_pc.deinit();
    var disp_pc = StreamDispatcher.init(allocator);
    defer disp_pc.deinit();
    disp_pc.attach(&mgr_pc);

    var mgr_lap = try peer_mgr.PeerManager.init(allocator, &id_lap, &cfg_lap, &r_lap, &inv_lap, "127.0.0.1:0");
    defer mgr_lap.deinit();
    var disp_lap = StreamDispatcher.init(allocator);
    defer disp_lap.deinit();
    disp_lap.attach(&mgr_lap);

    var tok = try invite_mod.mintInvite(allocator, &id_pc, .{
        .inviter_addr = mgr_pc.listen_addr,
        .name = "laptop",
        .role = .peer,
        .ttl_sec = 300,
    });
    defer tok.deinit(allocator);
    try inv_pc.add(try tok.clone(allocator));

    var stop = std.atomic.Value(bool).init(false);
    const LoopCtx = struct {
        mgr: *peer_mgr.PeerManager,
        disp: *StreamDispatcher,
        stop: *std.atomic.Value(bool),
        fn run(ctx: *@This()) void {
            while (!ctx.stop.load(.acquire)) {
                ctx.mgr.tick(5) catch {};
                ctx.disp.tick(ctx.mgr);
            }
        }
    };
    var pc_ctx = LoopCtx{ .mgr = &mgr_pc, .disp = &disp_pc, .stop = &stop };
    var th_pc: ?std.Thread = try std.Thread.spawn(.{}, LoopCtx.run, .{&pc_ctx});
    defer if (th_pc) |t| {
        stop.store(true, .release);
        t.join();
    };

    // Laptop joins my-pc (my-pc auto-seeds `admin-all`: role:admin -> *).
    var jres = try mgr_lap.joinWithInvite(&tok, 3000);
    defer jres.deinit(allocator);
    try std.testing.expect(!jres.via_relay);
    try std.testing.expect(r_lap.policies.items.len >= 1);

    // 1. Invitee (laptop) -> Inviter (my-pc) MUST be denied by default!
    const sess_lap_to_pc = mgr_lap.findSessionByDid(id_pc.did).?;
    try std.testing.expectError(
        error.RemoteExecFailed,
        link.clientExec(allocator, &mgr_lap, sess_lap_to_pc, "", "echo should-deny", 2000),
    );

    // 2. Inviter (my-pc) -> Invitee (laptop) MUST succeed!
    stop.store(true, .release);
    th_pc.?.join();
    th_pc = null;

    var lap_stop = std.atomic.Value(bool).init(false);
    var lap_ctx = LoopCtx{ .mgr = &mgr_lap, .disp = &disp_lap, .stop = &lap_stop };
    var th_lap: ?std.Thread = try std.Thread.spawn(.{}, LoopCtx.run, .{&lap_ctx});
    defer if (th_lap) |t| {
        lap_stop.store(true, .release);
        t.join();
    };

    const sess_pc_to_lap = mgr_pc.findSessionByDid(id_lap.did).?;
    var ok_down = try link.clientExec(allocator, &mgr_pc, sess_pc_to_lap, "", "echo admin-down-ok", 3000);
    defer ok_down.deinit(allocator);
    try std.testing.expectEqual(@as(u8, 0), ok_down.exit_code);
    try std.testing.expectEqualStrings("admin-down-ok\n", ok_down.stdout);

    // 3. Admin grants temporary access laptop -> my-pc, then revokes it.
    const src_sel = try std.fmt.allocPrint(allocator, "peer:{s}", .{id_lap.did});
    defer allocator.free(src_sel);
    const dst_sel = try std.fmt.allocPrint(allocator, "peer:{s}", .{id_pc.did});
    defer allocator.free(dst_sel);
    try mgr_pc.setPolicy(.{
        .id = "allow:laptop->my-pc",
        .src = src_sel,
        .dst = dst_sel,
        .allow = &.{ "shell", "exec", "cp" },
        .expires_at = compat.nowSec() + 600,
    });

    lap_stop.store(true, .release);
    th_lap.?.join();
    th_lap = null;

    stop.store(false, .release);
    th_pc = try std.Thread.spawn(.{}, LoopCtx.run, .{&pc_ctx});

    var ok_up = try link.clientExec(allocator, &mgr_lap, sess_lap_to_pc, "", "echo allowed-up-ok", 3000);
    defer ok_up.deinit(allocator);
    try std.testing.expectEqual(@as(u8, 0), ok_up.exit_code);
    try std.testing.expectEqualStrings("allowed-up-ok\n", ok_up.stdout);

    // 4. Admin deletes the policy -> immediately denied again!
    stop.store(true, .release);
    th_pc.?.join();
    th_pc = null;
    try mgr_pc.delPolicy("allow:laptop->my-pc");
    stop.store(false, .release);
    th_pc = try std.Thread.spawn(.{}, LoopCtx.run, .{&pc_ctx});

    try std.testing.expectError(
        error.RemoteExecFailed,
        link.clientExec(allocator, &mgr_lap, sess_lap_to_pc, "", "echo denied-again", 2000),
    );
}

test "3-node NAT-to-NAT blind rendezvous join through gate works when direct UDP is unreachable" {
    const allocator = std.testing.allocator;

    var id_gate = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0xA4));
    defer id_gate.deinit();
    var id_inv = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0xA5));
    defer id_inv.deinit();
    var id_join = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0xA6));
    defer id_join.deinit();

    var cfg_gate = try makeSlice2Config(allocator, "gate");
    defer cfg_gate.deinit();
    cfg_gate.node_role = .relay;
    var cfg_inv = try makeSlice2Config(allocator, "inviter");
    defer cfg_inv.deinit();
    cfg_inv.node_role = .admin;
    var cfg_join = try makeSlice2Config(allocator, "joiner");
    defer cfg_join.deinit();
    cfg_join.node_role = .peer;

    var r_gate = try roster_mod.Roster.init(allocator, id_gate.did);
    defer r_gate.deinit();
    var r_inv = try roster_mod.Roster.init(allocator, id_inv.did);
    defer r_inv.deinit();
    var r_join = try roster_mod.Roster.init(allocator, id_join.did);
    defer r_join.deinit();

    // Admin (inviter) trusts itself and gate (relay); sync roster to gate.
    var a1 = try r_inv.issue(&id_inv, .{
        .action = .trust,
        .subject_did = id_inv.did,
        .subject_pq_pub = id_inv.pq_pub_bytes,
        .subject_name = "inviter",
        .role = .admin,
    });
    a1.deinit(allocator);

    var inv_gate = invite_mod.InviteStore.init(allocator);
    defer inv_gate.deinit();
    var inv_inv = invite_mod.InviteStore.init(allocator);
    defer inv_inv.deinit();
    var inv_join = invite_mod.InviteStore.init(allocator);
    defer inv_join.deinit();

    var mgr_gate = try peer_mgr.PeerManager.init(allocator, &id_gate, &cfg_gate, &r_gate, &inv_gate, "127.0.0.1:0");
    defer mgr_gate.deinit();
    var disp_gate = StreamDispatcher.init(allocator);
    defer disp_gate.deinit();
    disp_gate.attach(&mgr_gate);

    var a2 = try r_inv.issue(&id_inv, .{
        .action = .trust,
        .subject_did = id_gate.did,
        .subject_pq_pub = id_gate.pq_pub_bytes,
        .subject_name = "gate",
        .role = .relay,
        .endpoints = &.{mgr_gate.listen_addr},
    });
    a2.deinit(allocator);
    const snap_init = try r_inv.toJson(allocator);
    defer allocator.free(snap_init);
    var mg = try r_gate.mergeJson(snap_init, true);
    for (mg.revoked_dids.items) |d| allocator.free(d);
    mg.revoked_dids.deinit(allocator);

    var mgr_inv = try peer_mgr.PeerManager.init(allocator, &id_inv, &cfg_inv, &r_inv, &inv_inv, "127.0.0.1:0");
    defer mgr_inv.deinit();
    var disp_inv = StreamDispatcher.init(allocator);
    defer disp_inv.deinit();
    disp_inv.attach(&mgr_inv);

    var mgr_join = try peer_mgr.PeerManager.init(allocator, &id_join, &cfg_join, &r_join, &inv_join, "127.0.0.1:0");
    defer mgr_join.deinit();
    var disp_join = StreamDispatcher.init(allocator);
    defer disp_join.deinit();
    disp_join.attach(&mgr_join);

    // Mint invite with UNREACHABLE inviter_addr (port 1) + relay_addr pointing to gate.
    var tok = try invite_mod.mintInvite(allocator, &id_inv, .{
        .inviter_addr = "127.0.0.1:1",
        .relay_addr = mgr_gate.listen_addr,
        .name = "joiner",
        .role = .peer,
        .ttl_sec = 300,
    });
    defer tok.deinit(allocator);
    try inv_inv.add(try tok.clone(allocator));

    // Inviter connects to gate and registers its pending invite hash via 0x50 invite_ready (race-free pre-spawn).
    var stop = std.atomic.Value(bool).init(false);
    const LoopCtx = struct {
        mgr: *peer_mgr.PeerManager,
        disp: *StreamDispatcher,
        stop: *std.atomic.Value(bool),
        fn run(ctx: *@This()) void {
            while (!ctx.stop.load(.acquire)) {
                ctx.mgr.tick(5) catch {};
                ctx.disp.tick(ctx.mgr);
            }
        }
    };
    var gate_ctx = LoopCtx{ .mgr = &mgr_gate, .disp = &disp_gate, .stop = &stop };
    const th_gate = try std.Thread.spawn(.{}, LoopCtx.run, .{&gate_ctx});
    defer {
        stop.store(true, .release);
        th_gate.join();
    }

    _ = try mgr_inv.dial(mgr_gate.listen_addr, null, 2000);
    disp_inv.relay_client.syncInvitesNow();
    for (0..30) |_| {
        try mgr_inv.tick(5);
        disp_inv.tick(&mgr_inv);
    }

    var inv_ctx = LoopCtx{ .mgr = &mgr_inv, .disp = &disp_inv, .stop = &stop };
    const th_inv = try std.Thread.spawn(.{}, LoopCtx.run, .{&inv_ctx});
    defer {
        stop.store(true, .release);
        th_inv.join();
    }

    // Joiner (zero prior roster, direct addr unreachable) joins via blind relay rendezvous!
    var jres = try mgr_join.joinWithInvite(&tok, 5000);
    defer jres.deinit(allocator);
    try std.testing.expect(jres.via_relay);
    try std.testing.expectEqualStrings(id_inv.did, jres.peer_did);
    try std.testing.expect(r_join.isTrustedDid(id_inv.did));
    try std.testing.expect(r_join.isTrustedDid(id_gate.did));

    // Joiner dials gate directly once inviter's roster broadcast reaches gate.
    var gate_sess: ?*qs.PeerSession = null;
    const dial_dl = compat.monoMs() + 3000;
    while (compat.monoMs() < dial_dl) {
        if (mgr_join.dial(mgr_gate.listen_addr, null, 400)) |s| {
            gate_sess = s;
            break;
        } else |_| {}
    }
    try std.testing.expect(gate_sess != null);
    try std.testing.expectEqualStrings(id_gate.did, gate_sess.?.peer_did);
}

test "multi-relay failover automatically switches to backup relay when primary drops" {
    const allocator = std.testing.allocator;

    var id_g1 = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0xB1));
    defer id_g1.deinit();
    var id_g2 = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0xB2));
    defer id_g2.deinit();
    var id_node = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0xB3));
    defer id_node.deinit();

    var cfg_g1 = try makeSlice2Config(allocator, "gate1");
    defer cfg_g1.deinit();
    cfg_g1.node_role = .relay;
    var cfg_g2 = try makeSlice2Config(allocator, "gate2");
    defer cfg_g2.deinit();
    cfg_g2.node_role = .relay;
    var cfg_node = try makeSlice2Config(allocator, "node");
    defer cfg_node.deinit();
    cfg_node.node_role = .admin;

    var r_g1 = try roster_mod.Roster.init(allocator, id_g1.did);
    defer r_g1.deinit();
    var r_g2 = try roster_mod.Roster.init(allocator, id_g2.did);
    defer r_g2.deinit();
    var r_node = try roster_mod.Roster.init(allocator, id_node.did);
    defer r_node.deinit();

    var inv_g1 = invite_mod.InviteStore.init(allocator);
    defer inv_g1.deinit();
    var inv_g2 = invite_mod.InviteStore.init(allocator);
    defer inv_g2.deinit();
    var inv_node = invite_mod.InviteStore.init(allocator);
    defer inv_node.deinit();

    var mgr_g1 = try peer_mgr.PeerManager.init(allocator, &id_g1, &cfg_g1, &r_g1, &inv_g1, "127.0.0.1:0");
    defer mgr_g1.deinit();
    var disp_g1 = StreamDispatcher.init(allocator);
    defer disp_g1.deinit();
    disp_g1.attach(&mgr_g1);

    var mgr_g2 = try peer_mgr.PeerManager.init(allocator, &id_g2, &cfg_g2, &r_g2, &inv_g2, "127.0.0.1:0");
    defer mgr_g2.deinit();
    var disp_g2 = StreamDispatcher.init(allocator);
    defer disp_g2.deinit();
    disp_g2.attach(&mgr_g2);

    var a0 = try r_node.issue(&id_node, .{ .action = .trust, .subject_did = id_node.did, .subject_pq_pub = id_node.pq_pub_bytes, .subject_name = "node", .role = .admin });
    a0.deinit(allocator);
    var a1 = try r_node.issue(&id_node, .{ .action = .trust, .subject_did = id_g1.did, .subject_pq_pub = id_g1.pq_pub_bytes, .subject_name = "gate1", .role = .relay, .endpoints = &.{mgr_g1.listen_addr} });
    a1.deinit(allocator);
    var a2 = try r_node.issue(&id_node, .{ .action = .trust, .subject_did = id_g2.did, .subject_pq_pub = id_g2.pq_pub_bytes, .subject_name = "gate2", .role = .relay, .endpoints = &.{mgr_g2.listen_addr} });
    a2.deinit(allocator);

    const snap = try r_node.toJson(allocator);
    defer allocator.free(snap);
    var m1 = try r_g1.mergeJson(snap, true);
    for (m1.revoked_dids.items) |d| allocator.free(d);
    m1.revoked_dids.deinit(allocator);
    var m2 = try r_g2.mergeJson(snap, true);
    for (m2.revoked_dids.items) |d| allocator.free(d);
    m2.revoked_dids.deinit(allocator);

    var mgr_node = try peer_mgr.PeerManager.init(allocator, &id_node, &cfg_node, &r_node, &inv_node, "127.0.0.1:0");
    defer mgr_node.deinit();
    var disp_node = StreamDispatcher.init(allocator);
    defer disp_node.deinit();
    disp_node.attach(&mgr_node);

    var stop_g1 = std.atomic.Value(bool).init(false);
    var stop_g2 = std.atomic.Value(bool).init(false);
    const LoopCtx = struct {
        mgr: *peer_mgr.PeerManager,
        disp: *StreamDispatcher,
        stop: *std.atomic.Value(bool),
        fn run(ctx: *@This()) void {
            while (!ctx.stop.load(.acquire)) {
                ctx.mgr.tick(5) catch {};
                ctx.disp.tick(ctx.mgr);
            }
        }
    };
    var g1_ctx = LoopCtx{ .mgr = &mgr_g1, .disp = &disp_g1, .stop = &stop_g1 };
    var th_g1: ?std.Thread = try std.Thread.spawn(.{}, LoopCtx.run, .{&g1_ctx});
    defer if (th_g1) |t| {
        stop_g1.store(true, .release);
        t.join();
    };
    var g2_ctx = LoopCtx{ .mgr = &mgr_g2, .disp = &disp_g2, .stop = &stop_g2 };
    const th_g2 = try std.Thread.spawn(.{}, LoopCtx.run, .{&g2_ctx});
    defer {
        stop_g2.store(true, .release);
        th_g2.join();
    }

    // Connect initially to primary relay gate1.
    _ = try mgr_node.dial(mgr_g1.listen_addr, null, 2000);
    try std.testing.expectEqualStrings(id_g1.did, mgr_node.findRelaySession().?.peer_did);

    // Primary relay gate1 goes down and disconnects.
    stop_g1.store(true, .release);
    th_g1.?.join();
    th_g1 = null;
    mgr_node.disconnectDid(id_g1.did);
    try std.testing.expect(mgr_node.findRelaySession() == null);

    // Pump node: RelayClient automatically fails over to gate2!
    const dl = compat.monoMs() + 5000;
    while (compat.monoMs() < dl) {
        try mgr_node.tick(10);
        disp_node.tick(&mgr_node);
        if (mgr_node.findRelaySession()) |rs| {
            if (std.mem.eql(u8, rs.peer_did, id_g2.did)) break;
        }
    }
    const active_relay = mgr_node.findRelaySession();
    try std.testing.expect(active_relay != null);
    try std.testing.expectEqualStrings(id_g2.did, active_relay.?.peer_did);
}

test "multi-mesh isolation and sovereign host_cap enforcement" {
    const allocator = std.testing.allocator;

    var id_core = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x51));
    defer id_core.deinit();
    var id_tron = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x52));
    defer id_tron.deinit();
    var id_bob = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x53));
    defer id_bob.deinit();

    var cfg_core = try makeSlice2Config(allocator, "core");
    defer cfg_core.deinit();
    var cfg_tron = try makeSlice2Config(allocator, "tron");
    defer cfg_tron.deinit();
    var cfg_bob = try makeSlice2Config(allocator, "bob");
    defer cfg_bob.deinit();

    var ms_core = try mesh_store_mod.MeshStore.initInMemory(allocator, &id_core, "self");
    defer ms_core.deinit();
    var ms_tron = try mesh_store_mod.MeshStore.initInMemory(allocator, &id_tron, "self");
    defer ms_tron.deinit();
    var ms_bob = try mesh_store_mod.MeshStore.initInMemory(allocator, &id_bob, "self");
    defer ms_bob.deinit();

    var mgr_core = try peer_mgr.PeerManager.init(allocator, &id_core, &cfg_core, &ms_core.defaultMesh().?.roster, &ms_core.defaultMesh().?.invites, "127.0.0.1:0");
    defer mgr_core.deinit();
    mgr_core.mesh_store = &ms_core;
    var disp_core = StreamDispatcher.init(allocator);
    defer disp_core.deinit();
    disp_core.attach(&mgr_core);

    var mgr_tron = try peer_mgr.PeerManager.init(allocator, &id_tron, &cfg_tron, &ms_tron.defaultMesh().?.roster, &ms_tron.defaultMesh().?.invites, "127.0.0.1:0");
    defer mgr_tron.deinit();
    mgr_tron.mesh_store = &ms_tron;
    var disp_tron = StreamDispatcher.init(allocator);
    defer disp_tron.deinit();
    disp_tron.attach(&mgr_tron);

    var mgr_bob = try peer_mgr.PeerManager.init(allocator, &id_bob, &cfg_bob, &ms_bob.defaultMesh().?.roster, &ms_bob.defaultMesh().?.invites, "127.0.0.1:0");
    defer mgr_bob.deinit();
    mgr_bob.mesh_store = &ms_bob;
    var disp_bob = StreamDispatcher.init(allocator);
    defer disp_bob.deinit();
    disp_bob.attach(&mgr_bob);

    // Mint core -> tron invite (into core's personal mesh).
    var tok_ct = try invite_mod.mintInvite(allocator, &id_core, .{
        .mesh_id = ms_core.personalMesh().id,
        .mesh_name = "core",
        .inviter_addr = mgr_core.listen_addr,
        .name = "tron",
        .role = .peer,
        .ttl_sec = 300,
    });
    defer tok_ct.deinit(allocator);
    try ms_core.personalMesh().invites.add(try tok_ct.clone(allocator));

    // Mint tron -> bob invite (into tron's personal mesh).
    var tok_tb = try invite_mod.mintInvite(allocator, &id_tron, .{
        .mesh_id = ms_tron.personalMesh().id,
        .mesh_name = "tron",
        .inviter_addr = mgr_tron.listen_addr,
        .name = "bob",
        .role = .peer,
        .ttl_sec = 300,
    });
    defer tok_tb.deinit(allocator);
    try ms_tron.personalMesh().invites.add(try tok_tb.clone(allocator));

    const NodeCtx = struct {
        mgr: *peer_mgr.PeerManager,
        disp: *StreamDispatcher,
        stop: *std.atomic.Value(bool),
        fn run(ctx: *@This()) void {
            while (!ctx.stop.load(.acquire)) {
                ctx.mgr.tick(5) catch {};
                ctx.disp.tick(ctx.mgr);
            }
        }
    };
    var stop_core = std.atomic.Value(bool).init(false);
    var core_ctx = NodeCtx{ .mgr = &mgr_core, .disp = &disp_core, .stop = &stop_core };
    var th_core: ?std.Thread = try std.Thread.spawn(.{}, NodeCtx.run, .{&core_ctx});
    defer if (th_core) |t| {
        stop_core.store(true, .release);
        t.join();
    };

    // tron joins core's mesh with sovereign host_cap = ["cp"] only (blocks exec/shell!).
    var j_ct = try mgr_tron.joinWithInviteHostCap(&tok_ct, "core", &.{"cp"}, 4000);
    defer j_ct.deinit(allocator);

    var stop_tron = std.atomic.Value(bool).init(false);
    var tron_ctx = NodeCtx{ .mgr = &mgr_tron, .disp = &disp_tron, .stop = &stop_tron };
    var th_tron: ?std.Thread = try std.Thread.spawn(.{}, NodeCtx.run, .{&tron_ctx});
    defer if (th_tron) |t| {
        stop_tron.store(true, .release);
        t.join();
    };

    // bob joins tron's personal mesh.
    var j_tb = try mgr_bob.joinWithInviteHostCap(&tok_tb, "tron", &.{"*"}, 4000);
    defer j_tb.deinit(allocator);

    compat.sleepMs(100);

    // Pause core loop to inspect & execute from core cleanly.
    stop_core.store(true, .release);
    th_core.?.join();
    th_core = null;

    // Strict mesh isolation: core has ZERO visibility of bob, bob has ZERO visibility of core.
    try std.testing.expect(ms_core.findPeerByDidAnyMesh(id_bob.did) == null);
    try std.testing.expect(ms_bob.findPeerByDidAnyMesh(id_core.did) == null);
    try std.testing.expectEqual(@as(usize, 2), ms_tron.meshes.items.len);

    // core attempting exec on tron MUST be denied by tron's local host_cap = ["cp"]!
    const sess_ct = mgr_core.findSessionByDid(id_tron.did).?;
    try std.testing.expectError(error.RemoteExecFailed, link.clientExec(allocator, &mgr_core, sess_ct, "", "echo blocked", 2000));

    // tron expands local host_cap for `core` to include `exec` -> core can now exec on tron!
    stop_tron.store(true, .release);
    th_tron.?.join();
    th_tron = null;
    try ms_tron.setHostCap("core", &.{ "cp", "exec" });
    stop_tron.store(false, .release);
    th_tron = try std.Thread.spawn(.{}, NodeCtx.run, .{&tron_ctx});

    var ok_out = try link.clientExec(allocator, &mgr_core, sess_ct, "", "echo cap-allowed", 3000);
    defer ok_out.deinit(allocator);
    try std.testing.expectEqual(@as(u8, 0), ok_out.exit_code);
    try std.testing.expectEqualStrings("cap-allowed\n", ok_out.stdout);
}

test "4-node invisible bastion proxy chain (core -> tron -> bob -> pi) with pinning and instant kill" {
    const allocator = std.testing.allocator;

    var id_core = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x61));
    defer id_core.deinit();
    var id_tron = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x62));
    defer id_tron.deinit();
    var id_bob = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x63));
    defer id_bob.deinit();
    var id_pi = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x64));
    defer id_pi.deinit();

    var cfg_core = try makeSlice2Config(allocator, "core");
    defer cfg_core.deinit();
    var cfg_tron = try makeSlice2Config(allocator, "tron");
    defer cfg_tron.deinit();
    var cfg_bob = try makeSlice2Config(allocator, "bob");
    defer cfg_bob.deinit();
    var cfg_pi = try makeSlice2Config(allocator, "pi");
    defer cfg_pi.deinit();

    var ms_core = try mesh_store_mod.MeshStore.initInMemory(allocator, &id_core, "self");
    defer ms_core.deinit();
    var ms_tron = try mesh_store_mod.MeshStore.initInMemory(allocator, &id_tron, "self");
    defer ms_tron.deinit();
    var ms_bob = try mesh_store_mod.MeshStore.initInMemory(allocator, &id_bob, "self");
    defer ms_bob.deinit();
    var ms_pi = try mesh_store_mod.MeshStore.initInMemory(allocator, &id_pi, "self");
    defer ms_pi.deinit();

    var mgr_core = try peer_mgr.PeerManager.init(allocator, &id_core, &cfg_core, &ms_core.defaultMesh().?.roster, &ms_core.defaultMesh().?.invites, "127.0.0.1:0");
    defer mgr_core.deinit();
    mgr_core.mesh_store = &ms_core;
    var disp_core = StreamDispatcher.init(allocator);
    defer disp_core.deinit();
    disp_core.attach(&mgr_core);

    var mgr_tron = try peer_mgr.PeerManager.init(allocator, &id_tron, &cfg_tron, &ms_tron.defaultMesh().?.roster, &ms_tron.defaultMesh().?.invites, "127.0.0.1:0");
    defer mgr_tron.deinit();
    mgr_tron.mesh_store = &ms_tron;
    var disp_tron = StreamDispatcher.init(allocator);
    defer disp_tron.deinit();
    disp_tron.attach(&mgr_tron);

    var mgr_bob = try peer_mgr.PeerManager.init(allocator, &id_bob, &cfg_bob, &ms_bob.defaultMesh().?.roster, &ms_bob.defaultMesh().?.invites, "127.0.0.1:0");
    defer mgr_bob.deinit();
    mgr_bob.mesh_store = &ms_bob;
    var disp_bob = StreamDispatcher.init(allocator);
    defer disp_bob.deinit();
    disp_bob.attach(&mgr_bob);

    var mgr_pi = try peer_mgr.PeerManager.init(allocator, &id_pi, &cfg_pi, &ms_pi.defaultMesh().?.roster, &ms_pi.defaultMesh().?.invites, "127.0.0.1:0");
    defer mgr_pi.deinit();
    mgr_pi.mesh_store = &ms_pi;
    var disp_pi = StreamDispatcher.init(allocator);
    defer disp_pi.deinit();
    disp_pi.attach(&mgr_pi);

    // Pair linear chain of 3 independent meshes: core->tron, tron->bob, bob->pi.
    var tok_ct = try invite_mod.mintInvite(allocator, &id_core, .{
        .mesh_id = ms_core.personalMesh().id,
        .mesh_name = "core",
        .inviter_addr = mgr_core.listen_addr,
        .name = "tron",
        .role = .peer,
        .ttl_sec = 300,
    });
    defer tok_ct.deinit(allocator);
    try ms_core.personalMesh().invites.add(try tok_ct.clone(allocator));

    var tok_tb = try invite_mod.mintInvite(allocator, &id_tron, .{
        .mesh_id = ms_tron.personalMesh().id,
        .mesh_name = "tron",
        .inviter_addr = mgr_tron.listen_addr,
        .name = "bob",
        .role = .peer,
        .ttl_sec = 300,
    });
    defer tok_tb.deinit(allocator);
    try ms_tron.personalMesh().invites.add(try tok_tb.clone(allocator));

    var tok_bp = try invite_mod.mintInvite(allocator, &id_bob, .{
        .mesh_id = ms_bob.personalMesh().id,
        .mesh_name = "bob",
        .inviter_addr = mgr_bob.listen_addr,
        .name = "pi",
        .role = .peer,
        .ttl_sec = 300,
    });
    defer tok_bp.deinit(allocator);
    try ms_bob.personalMesh().invites.add(try tok_bp.clone(allocator));

    const NodeCtx = struct {
        mgr: *peer_mgr.PeerManager,
        disp: *StreamDispatcher,
        stop: *std.atomic.Value(bool),
        fn run(ctx: *@This()) void {
            while (!ctx.stop.load(.acquire)) {
                ctx.mgr.tick(5) catch {};
                ctx.disp.tick(ctx.mgr);
            }
        }
    };

    var stop_core = std.atomic.Value(bool).init(false);
    var core_ctx = NodeCtx{ .mgr = &mgr_core, .disp = &disp_core, .stop = &stop_core };
    var th_core: ?std.Thread = try std.Thread.spawn(.{}, NodeCtx.run, .{&core_ctx});
    defer if (th_core) |t| {
        stop_core.store(true, .release);
        t.join();
    };

    var j1 = try mgr_tron.joinWithInviteHostCap(&tok_ct, "core", &.{"*"}, 4000);
    defer j1.deinit(allocator);

    var stop_tron = std.atomic.Value(bool).init(false);
    var tron_ctx = NodeCtx{ .mgr = &mgr_tron, .disp = &disp_tron, .stop = &stop_tron };
    var th_tron: ?std.Thread = try std.Thread.spawn(.{}, NodeCtx.run, .{&tron_ctx});
    defer if (th_tron) |t| {
        stop_tron.store(true, .release);
        t.join();
    };

    var j2 = try mgr_bob.joinWithInviteHostCap(&tok_tb, "tron", &.{"*"}, 4000);
    defer j2.deinit(allocator);

    var stop_bob = std.atomic.Value(bool).init(false);
    var bob_ctx = NodeCtx{ .mgr = &mgr_bob, .disp = &disp_bob, .stop = &stop_bob };
    var th_bob: ?std.Thread = try std.Thread.spawn(.{}, NodeCtx.run, .{&bob_ctx});
    defer if (th_bob) |t| {
        stop_bob.store(true, .release);
        t.join();
    };

    var j3 = try mgr_pi.joinWithInviteHostCap(&tok_bp, "bob", &.{"*"}, 4000);
    defer j3.deinit(allocator);

    var stop_pi = std.atomic.Value(bool).init(false);
    var pi_ctx = NodeCtx{ .mgr = &mgr_pi, .disp = &disp_pi, .stop = &stop_pi };
    const th_pi = try std.Thread.spawn(.{}, NodeCtx.run, .{&pi_ctx});
    defer {
        stop_pi.store(true, .release);
        th_pi.join();
    }

    // Pause bob to add bridge: bob bridges pi (bob's personal mesh) -> tron's mesh.
    stop_bob.store(true, .release);
    th_bob.?.join();
    th_bob = null;
    try ms_bob.addBridge(.{
        .id = "b-pi-to-tron",
        .upstream_mesh_id = ms_tron.personalMesh().id,
        .upstream_src = "*",
        .target_mesh_id = ms_bob.personalMesh().id,
        .target_selector = "pi",
        .allow = &.{"exec"},
        .mode = .hop,
    });
    mgr_bob.broadcastBridgeAds();
    stop_bob.store(false, .release);
    th_bob = try std.Thread.spawn(.{}, NodeCtx.run, .{&bob_ctx});

    // Wait briefly for tron to receive bob's bridge_ads for pi, then configure tron's bridges to core.
    compat.sleepMs(200);
    stop_tron.store(true, .release);
    th_tron.?.join();
    th_tron = null;
    try ms_tron.addBridge(.{
        .id = "b-pi-to-core",
        .upstream_mesh_id = ms_core.personalMesh().id,
        .upstream_src = "*",
        .target_mesh_id = ms_tron.personalMesh().id,
        .target_selector = "pi",
        .allow = &.{"exec"},
        .mode = .hop,
    });
    try ms_tron.addBridge(.{
        .id = "b-bob-cp-only",
        .upstream_mesh_id = ms_core.personalMesh().id,
        .upstream_src = "*",
        .target_mesh_id = ms_tron.personalMesh().id,
        .target_selector = "bob",
        .allow = &.{"cp"},
        .mode = .hop,
    });
    mgr_tron.broadcastBridgeAds();
    stop_tron.store(false, .release);
    th_tron = try std.Thread.spawn(.{}, NodeCtx.run, .{&tron_ctx});

    // Pause core so test thread drives core directly.
    compat.sleepMs(200);
    stop_core.store(true, .release);
    th_core.?.join();
    th_core = null;

    // Pump core until it learns advertised bridged peer "pi" (hops == 2, via tron).
    const ad_dl = compat.monoMs() + 2000;
    while (compat.monoMs() < ad_dl) {
        try mgr_core.tick(10);
        disp_core.tick(&mgr_core);
        if (ms_core.resolvePeerTarget("pi") == .bridged) break;
    }
    const res_pi = ms_core.resolvePeerTarget("pi");
    try std.testing.expect(res_pi == .bridged);
    try std.testing.expectEqual(@as(u8, 2), res_pi.bridged.ad.hops);
    try std.testing.expect(ms_core.findPeerByDidAnyMesh(id_pi.did) == null); // Zero roster leakage!

    // 1. Multi-hop bastion exec: core -> tron -> bob -> pi!
    const hop_sess = mgr_core.findSessionByDid(id_tron.did).?;
    const opened = try bridge_mod.openBastionHopStream(allocator, &mgr_core, hop_sess, .{
        .op = "hop",
        .mesh_id = ms_core.personalMesh().id,
        .target = "pi",
        .kind = @backingInt(wire.StreamKind.shell),
        .cap = "exec",
        .ttl = 4,
        .visited = &.{id_core.did},
    }, 4000);
    try std.testing.expectEqual(@as(u8, 2), opened.hops);
    var exec_out = try link.clientExecOnStream(allocator, &mgr_core, hop_sess, opened.sid, "", "echo four-node-chain-ok", .{}, 4000);
    defer exec_out.deinit(allocator);
    try std.testing.expectEqual(@as(u8, 0), exec_out.exit_code);
    try std.testing.expectEqualStrings("four-node-chain-ok\n", exec_out.stdout);

    // 2. Loop immunity: visited containing tron.did MUST be rejected by tron.
    try std.testing.expectError(error.AccessDenied, bridge_mod.openBastionHopStream(allocator, &mgr_core, hop_sess, .{
        .op = "hop",
        .mesh_id = ms_core.personalMesh().id,
        .target = "pi",
        .kind = @backingInt(wire.StreamKind.shell),
        .cap = "exec",
        .ttl = 4,
        .visited = &.{ id_core.did, id_tron.did },
    }, 2000));

    // 3. First-frame capability pinning: cp-only bridge to bob MUST kill req_exec!
    const cp_hop = try bridge_mod.openBastionHopStream(allocator, &mgr_core, hop_sess, .{
        .op = "hop",
        .mesh_id = ms_core.personalMesh().id,
        .target = "bob",
        .kind = @backingInt(wire.StreamKind.shell),
        .cap = "cp",
        .ttl = 4,
        .visited = &.{id_core.did},
    }, 3000);
    try std.testing.expectError(error.ConnectionClosed, link.clientExecOnStream(allocator, &mgr_core, hop_sess, cp_hop.sid, "", "echo escalate", .{}, 2000));

    // 4. Instant bridge removal: tron removes b-pi-to-core -> core immediately blocked while tron -> bob -> pi still works!
    stop_tron.store(true, .release);
    th_tron.?.join();
    th_tron = null;
    try std.testing.expect(try ms_tron.removeBridge("b-pi-to-core"));
    mgr_tron.broadcastBridgeAds();
    stop_tron.store(false, .release);
    th_tron = try std.Thread.spawn(.{}, NodeCtx.run, .{&tron_ctx});

    try std.testing.expectError(error.AccessDenied, bridge_mod.openBastionHopStream(allocator, &mgr_core, hop_sess, .{
        .op = "hop",
        .mesh_id = ms_core.personalMesh().id,
        .target = "pi",
        .kind = @backingInt(wire.StreamKind.shell),
        .cap = "exec",
        .ttl = 4,
        .visited = &.{id_core.did},
    }, 2000));
}

test "blind E2E chained hop (--mode e2e) via dual-signed IntroToken" {
    const allocator = std.testing.allocator;

    var id_core = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x71));
    defer id_core.deinit();
    var id_tron = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x72));
    defer id_tron.deinit();
    var id_bob = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x73));
    defer id_bob.deinit();

    var cfg_core = try makeSlice2Config(allocator, "core");
    defer cfg_core.deinit();
    var cfg_tron = try makeSlice2Config(allocator, "tron");
    defer cfg_tron.deinit();
    var cfg_bob = try makeSlice2Config(allocator, "bob");
    defer cfg_bob.deinit();

    var ms_core = try mesh_store_mod.MeshStore.initInMemory(allocator, &id_core, "self");
    defer ms_core.deinit();
    var ms_tron = try mesh_store_mod.MeshStore.initInMemory(allocator, &id_tron, "self");
    defer ms_tron.deinit();
    var ms_bob = try mesh_store_mod.MeshStore.initInMemory(allocator, &id_bob, "self");
    defer ms_bob.deinit();

    var mgr_core = try peer_mgr.PeerManager.init(allocator, &id_core, &cfg_core, &ms_core.defaultMesh().?.roster, &ms_core.defaultMesh().?.invites, "127.0.0.1:0");
    defer mgr_core.deinit();
    mgr_core.mesh_store = &ms_core;
    var disp_core = StreamDispatcher.init(allocator);
    defer disp_core.deinit();
    disp_core.attach(&mgr_core);

    var mgr_tron = try peer_mgr.PeerManager.init(allocator, &id_tron, &cfg_tron, &ms_tron.defaultMesh().?.roster, &ms_tron.defaultMesh().?.invites, "127.0.0.1:0");
    defer mgr_tron.deinit();
    mgr_tron.mesh_store = &ms_tron;
    var disp_tron = StreamDispatcher.init(allocator);
    defer disp_tron.deinit();
    disp_tron.attach(&mgr_tron);

    var mgr_bob = try peer_mgr.PeerManager.init(allocator, &id_bob, &cfg_bob, &ms_bob.defaultMesh().?.roster, &ms_bob.defaultMesh().?.invites, "127.0.0.1:0");
    defer mgr_bob.deinit();
    mgr_bob.mesh_store = &ms_bob;
    var disp_bob = StreamDispatcher.init(allocator);
    defer disp_bob.deinit();
    disp_bob.attach(&mgr_bob);

    var tok_ct = try invite_mod.mintInvite(allocator, &id_core, .{
        .mesh_id = ms_core.personalMesh().id,
        .mesh_name = "core",
        .inviter_addr = mgr_core.listen_addr,
        .name = "tron",
        .role = .peer,
        .ttl_sec = 300,
    });
    defer tok_ct.deinit(allocator);
    try ms_core.personalMesh().invites.add(try tok_ct.clone(allocator));

    var tok_tb = try invite_mod.mintInvite(allocator, &id_tron, .{
        .mesh_id = ms_tron.personalMesh().id,
        .mesh_name = "tron",
        .inviter_addr = mgr_tron.listen_addr,
        .name = "bob",
        .role = .peer,
        .ttl_sec = 300,
    });
    defer tok_tb.deinit(allocator);
    try ms_tron.personalMesh().invites.add(try tok_tb.clone(allocator));

    const NodeCtx = struct {
        mgr: *peer_mgr.PeerManager,
        disp: *StreamDispatcher,
        stop: *std.atomic.Value(bool),
        fn run(ctx: *@This()) void {
            while (!ctx.stop.load(.acquire)) {
                ctx.mgr.tick(5) catch {};
                ctx.disp.tick(ctx.mgr);
            }
        }
    };

    var stop_core = std.atomic.Value(bool).init(false);
    var core_ctx = NodeCtx{ .mgr = &mgr_core, .disp = &disp_core, .stop = &stop_core };
    var th_core: ?std.Thread = try std.Thread.spawn(.{}, NodeCtx.run, .{&core_ctx});
    defer if (th_core) |t| {
        stop_core.store(true, .release);
        t.join();
    };

    var j1 = try mgr_tron.joinWithInviteHostCap(&tok_ct, "core", &.{"*"}, 4000);
    defer j1.deinit(allocator);

    var stop_tron = std.atomic.Value(bool).init(false);
    var tron_ctx = NodeCtx{ .mgr = &mgr_tron, .disp = &disp_tron, .stop = &stop_tron };
    var th_tron: ?std.Thread = try std.Thread.spawn(.{}, NodeCtx.run, .{&tron_ctx});
    defer if (th_tron) |t| {
        stop_tron.store(true, .release);
        t.join();
    };

    var j2 = try mgr_bob.joinWithInviteHostCap(&tok_tb, "tron", &.{"*"}, 4000);
    defer j2.deinit(allocator);

    var stop_bob = std.atomic.Value(bool).init(false);
    var bob_ctx = NodeCtx{ .mgr = &mgr_bob, .disp = &disp_bob, .stop = &stop_bob };
    var th_bob: ?std.Thread = try std.Thread.spawn(.{}, NodeCtx.run, .{&bob_ctx});
    defer if (th_bob) |t| {
        stop_bob.store(true, .release);
        t.join();
    };

    // tron adds a blind --mode e2e bridge exposing bob to core for exec only.
    stop_tron.store(true, .release);
    th_tron.?.join();
    th_tron = null;
    try ms_tron.addBridge(.{
        .id = "b-bob-e2e",
        .upstream_mesh_id = ms_core.personalMesh().id,
        .upstream_src = "*",
        .target_mesh_id = ms_tron.personalMesh().id,
        .target_selector = "bob",
        .allow = &.{"exec"},
        .mode = .e2e,
    });
    mgr_tron.broadcastBridgeAds();
    stop_tron.store(false, .release);
    th_tron = try std.Thread.spawn(.{}, NodeCtx.run, .{&tron_ctx});

    stop_core.store(true, .release);
    th_core.?.join();
    th_core = null;

    // Wait for core to learn e2e bridged peer "bob".
    const ad_dl = compat.monoMs() + 2000;
    while (compat.monoMs() < ad_dl) {
        try mgr_core.tick(10);
        disp_core.tick(&mgr_core);
        if (ms_core.resolvePeerTarget("bob") == .bridged) break;
    }
    const res_bob = ms_core.resolvePeerTarget("bob");
    try std.testing.expect(res_bob == .bridged);
    try std.testing.expectEqual(mesh_store_mod.BridgeMode.e2e, res_bob.bridged.ad.mode);

    // Request IntroToken + paired blind 0x50 tunnel through tron.
    const hop_sess = mgr_core.findSessionByDid(id_tron.did).?;
    var e2e = try bridge_mod.openE2eIntroStream(allocator, &mgr_core, hop_sess, ms_core.personalMesh().id, "bob", "exec", 4000);
    defer e2e.deinit(allocator);
    try std.testing.expectEqualStrings(id_bob.did, e2e.target_did);

    const local_port = try disp_core.relay_client.attachExternalBridgeStream(hop_sess, e2e.sid, e2e.target_did);
    var lbuf: [32]u8 = undefined;
    const laddr = try std.fmt.bufPrint(&lbuf, "127.0.0.1:{d}", .{local_port});
    const intro_json = try e2e.intro.toJson(allocator);
    defer allocator.free(intro_json);

    // Complete full E2E X-Wing + ML-DSA-65 PQ handshake directly with bob through tron's blind splice!
    const e2e_sess = try mgr_core.dialWithIntro(laddr, e2e.target_did, e2e.intro.dst_pq_pin, intro_json, 5000);
    try std.testing.expectEqual(wire.PathKind.relay, e2e_sess.path);

    // Run exec directly over the E2E-encrypted session to bob.
    var out = try link.clientExec(allocator, &mgr_core, e2e_sess, "", "echo e2e-blind-hop-ok", 4000);
    defer out.deinit(allocator);
    try std.testing.expectEqual(@as(u8, 0), out.exit_code);
    try std.testing.expectEqualStrings("e2e-blind-hop-ok\n", out.stdout);

    // Strict zero roster leakage: bob STILL has zero entries for core in its roster!
    try std.testing.expect(ms_bob.findPeerByDidAnyMesh(id_core.did) == null);

    // Security regression 1: --mode e2e bridge rejects bastion op:"hop" downgrade.
    try std.testing.expectError(error.AccessDenied, bridge_mod.openBastionHopStream(allocator, &mgr_core, hop_sess, .{
        .op = "hop",
        .mesh_id = ms_core.personalMesh().id,
        .target = "bob",
        .kind = @backingInt(wire.StreamKind.shell),
        .cap = "exec",
        .ttl = 2,
        .visited = &.{id_core.did},
    }, 2000));

    // Security regression 2: Intro guest Stream 0 roster injection into bob's personal mesh is rejected.
    var evil_roster = try roster_mod.Roster.init(allocator, id_core.did);
    defer evil_roster.deinit();
    var evil_att = try evil_roster.issue(&id_core, .{
        .action = .trust,
        .subject_did = id_core.did,
        .subject_pq_pub = id_core.pq_pub_bytes,
        .subject_name = "core-evil",
        .role = .admin,
    });
    evil_att.deinit(allocator);
    const evil_rjson = try evil_roster.toJson(allocator);
    defer allocator.free(evil_rjson);
    const inject_self = try std.fmt.allocPrint(allocator, "{{\"type\":\"roster\",\"mesh_id\":\"self\",\"roster\":{s}}}", .{evil_rjson});
    defer allocator.free(inject_self);
    const inject_omit = try std.fmt.allocPrint(allocator, "{{\"type\":\"roster\",\"roster\":{s}}}", .{evil_rjson});
    defer allocator.free(inject_omit);
    e2e_sess.sendCtrlJson(inject_self) catch {};
    e2e_sess.sendCtrlJson(inject_omit) catch {};
    for (0..10) |_| {
        try mgr_core.tick(10);
        disp_core.tick(&mgr_core);
    }
    try std.testing.expect(ms_bob.findPeerByDidAnyMesh(id_core.did) == null);

    // Security regression 3: Direct UDP IntroToken bypass & single-use replay are rejected by bob.
    const bob_direct = try std.fmt.allocPrint(allocator, "127.0.0.1:{d}", .{mgr_bob.bound_port});
    defer allocator.free(bob_direct);
    try std.testing.expectError(error.DialTimeout, mgr_core.dialWithIntro(bob_direct, e2e.target_did, e2e.intro.dst_pq_pin, intro_json, 400));
    try std.testing.expectError(error.DialTimeout, mgr_core.dialWithIntro(laddr, e2e.target_did, e2e.intro.dst_pq_pin, intro_json, 400));

    // Security regression 4: Live host_cap revocation on bob terminates E2E intro session immediately.
    stop_bob.store(true, .release);
    th_bob.?.join();
    th_bob = null;
    try ms_bob.setHostCap(ms_tron.personalMesh().id, &.{});
    stop_bob.store(false, .release);
    th_bob = try std.Thread.spawn(.{}, NodeCtx.run, .{&bob_ctx});
    const kill_dl = compat.monoMs() + 3000;
    while (compat.monoMs() < kill_dl) {
        try mgr_core.tick(15);
        disp_core.tick(&mgr_core);
        if (mgr_core.findSessionByDid(id_bob.did) == null) break;
    }
    try std.testing.expect(mgr_core.findSessionByDid(id_bob.did) == null);
}

test "cloaked relay bootstrap -> admin invite -> peer 0xD2 blind rendezvous" {
    const allocator = std.testing.allocator;

    var cloak_key: [wire.CLOAK_KEY_LEN]u8 = undefined;
    for (&cloak_key, 0..) |*b, idx| b.* = @intCast((idx * 17 + 0x5a) & 0xff);

    var id_gate = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x91));
    defer id_gate.deinit();
    var id_core = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x92));
    defer id_core.deinit();
    var id_tron = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x93));
    defer id_tron.deinit();

    var ms_gate = try mesh_store_mod.MeshStore.initInMemoryWithRole(allocator, &id_gate, "self", "gate", .relay);
    defer ms_gate.deinit();
    var ms_core = try mesh_store_mod.MeshStore.initInMemoryWithRole(allocator, &id_core, "self", "core", .admin);
    defer ms_core.deinit();
    var ms_tron = try mesh_store_mod.MeshStore.initInMemoryWithRole(allocator, &id_tron, "self", "tron", .admin);
    defer ms_tron.deinit();

    // Relay personal mesh seeds founder with role=relay, name="gate", and empty host_cap.
    const gate_self = ms_gate.personalMesh().roster.findPeerByDid(id_gate.did).?;
    try std.testing.expectEqual(config_mod.NodeRole.relay, gate_self.role);
    try std.testing.expectEqualStrings("gate", gate_self.name);
    try std.testing.expectEqual(@as(usize, 0), ms_gate.personalMesh().host_cap.items.len);

    var cfg_gate = try makeSlice2Config(allocator, "gate");
    defer cfg_gate.deinit();
    cfg_gate.node_role = .relay;
    cfg_gate.cloak_key = cloak_key;

    var cfg_core = try makeSlice2Config(allocator, "core");
    defer cfg_core.deinit();
    cfg_core.node_role = .admin;

    var cfg_tron = try makeSlice2Config(allocator, "tron");
    defer cfg_tron.deinit();
    cfg_tron.node_role = .peer;

    var mgr_gate = try peer_mgr.PeerManager.init(allocator, &id_gate, &cfg_gate, &ms_gate.personalMesh().roster, &ms_gate.personalMesh().invites, "127.0.0.1:0");
    defer mgr_gate.deinit();
    mgr_gate.mesh_store = &ms_gate;
    var disp_gate = StreamDispatcher.init(allocator);
    defer disp_gate.deinit();
    disp_gate.attach(&mgr_gate);

    var mgr_core = try peer_mgr.PeerManager.init(allocator, &id_core, &cfg_core, &ms_core.personalMesh().roster, &ms_core.personalMesh().invites, "127.0.0.1:0");
    defer mgr_core.deinit();
    mgr_core.mesh_store = &ms_core;
    var disp_core = StreamDispatcher.init(allocator);
    defer disp_core.deinit();
    disp_core.attach(&mgr_core);

    var mgr_tron = try peer_mgr.PeerManager.init(allocator, &id_tron, &cfg_tron, &ms_tron.personalMesh().roster, &ms_tron.personalMesh().invites, "127.0.0.1:0");
    defer mgr_tron.deinit();
    mgr_tron.mesh_store = &ms_tron;
    var disp_tron = StreamDispatcher.init(allocator);
    defer disp_tron.deinit();
    disp_tron.attach(&mgr_tron);

    const gate_addr = try std.fmt.allocPrint(allocator, "127.0.0.1:{d}", .{mgr_gate.bound_port});
    defer allocator.free(gate_addr);

    // Gate mints one-shot bootstrap admin invite for core with cloak key and self as relay.
    var tok_gc = try invite_mod.mintInvite(allocator, &id_gate, .{
        .mesh_id = ms_gate.personalMesh().id,
        .mesh_name = "main",
        .inviter_addr = gate_addr,
        .relay_addr = gate_addr,
        .name = "core",
        .role = .admin,
        .cloak_key = cloak_key,
    });
    defer tok_gc.deinit(allocator);
    try ms_gate.personalMesh().invites.add(try tok_gc.clone(allocator));

    const NodeCtx = struct {
        mgr: *peer_mgr.PeerManager,
        disp: *StreamDispatcher,
        stop: *std.atomic.Value(bool),
        fn run(ctx: *@This()) void {
            while (!ctx.stop.load(.acquire)) {
                ctx.mgr.tick(5) catch {};
                ctx.disp.tick(ctx.mgr);
            }
        }
    };

    var stop_gate = std.atomic.Value(bool).init(false);
    var gate_ctx = NodeCtx{ .mgr = &mgr_gate, .disp = &disp_gate, .stop = &stop_gate };
    const th_gate: ?std.Thread = try std.Thread.spawn(.{}, NodeCtx.run, .{&gate_ctx});
    defer if (th_gate) |t| {
        stop_gate.store(true, .release);
        t.join();
    };

    // Uncloaked core joins gate's bootstrap invite and auto-enables the cloak.
    var j_gc = try mgr_core.joinWithInviteHostCap(&tok_gc, "main", &.{"*"}, 4000);
    defer j_gc.deinit(allocator);
    try std.testing.expect(!j_gc.via_relay);
    try std.testing.expect(mgr_core.cloak_key != null);
    try std.testing.expectEqualSlices(u8, &cloak_key, &mgr_core.cloak_key.?);
    disp_core.ice_mgr.cloak_key = mgr_core.cloak_key;
    disp_core.relay_service.cloak_key = mgr_core.cloak_key;

    try cfg_core.relays.append(allocator, try allocator.dupe(u8, gate_addr));
    mgr_core.addConfiguredRelayKey(gate_addr);
    try ms_core.setDefaultMesh("main");

    const core_main = ms_core.findMeshMut("main").?;
    const gate_in_core = core_main.roster.findPeerByDid(id_gate.did).?;
    try std.testing.expectEqual(config_mod.NodeRole.relay, gate_in_core.role);
    try std.testing.expectEqualStrings("gate", gate_in_core.name);
    const core_in_core = core_main.roster.findPeerByDid(id_core.did).?;
    try std.testing.expectEqual(config_mod.NodeRole.admin, core_in_core.role);

    // Core sets admin policy and mints an invite for tron with unreachable inviter_addr + gate relay.
    try mgr_core.setPolicyInMesh("main", .{
        .id = "allow:role_admin->_",
        .src = "role:admin",
        .dst = "*",
        .both = false,
        .allow = &.{ "shell", "exec", "cp" },
    });
    var tok_ct = try invite_mod.mintInvite(allocator, &id_core, .{
        .mesh_id = core_main.id,
        .mesh_name = "main",
        .inviter_addr = "127.0.0.1:1",
        .relay_addr = gate_addr,
        .name = "tron",
        .role = .peer,
        .cloak_key = cloak_key,
    });
    defer tok_ct.deinit(allocator);
    try core_main.invites.add(try tok_ct.clone(allocator));
    disp_core.relay_client.syncInvitesNow();

    var stop_core = std.atomic.Value(bool).init(false);
    var core_ctx = NodeCtx{ .mgr = &mgr_core, .disp = &disp_core, .stop = &stop_core };
    const th_core_rel = try std.Thread.spawn(.{}, NodeCtx.run, .{&core_ctx});
    defer {
        stop_core.store(true, .release);
        th_core_rel.join();
    }

    // Wait briefly so core registers invite_ready on gate.
    compat.sleepMs(250);

    // Uncloaked tron joins core via gate's cloaked 0xD2 blind rendezvous.
    var j_ct = try mgr_tron.joinWithInviteHostCap(&tok_ct, "main", &.{"*"}, 5000);
    defer j_ct.deinit(allocator);
    try std.testing.expect(j_ct.via_relay);
    try std.testing.expect(mgr_tron.cloak_key != null);
    try std.testing.expectEqualSlices(u8, &cloak_key, &mgr_tron.cloak_key.?);

    const tron_main = ms_tron.findMesh("main").?;
    try std.testing.expectEqual(config_mod.NodeRole.relay, tron_main.roster.findPeerByDid(id_gate.did).?.role);
    try std.testing.expectEqual(config_mod.NodeRole.admin, tron_main.roster.findPeerByDid(id_core.did).?.role);
    try std.testing.expectEqual(config_mod.NodeRole.peer, tron_main.roster.findPeerByDid(id_tron.did).?.role);
    try std.testing.expect(tron_main.roster.policies.items.len >= 1);
}

test "join ClientHello retransmit after dropped ServerHello uses cached reply" {
    const allocator = std.testing.allocator;
    var cloak_key: [wire.CLOAK_KEY_LEN]u8 = undefined;
    for (&cloak_key, 0..) |*b, idx| b.* = @intCast((idx * 23 + 0x33) & 0xff);

    var id_srv = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x94));
    defer id_srv.deinit();
    var id_cli = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x95));
    defer id_cli.deinit();

    var ms_srv = try mesh_store_mod.MeshStore.initInMemoryWithRole(allocator, &id_srv, "self", "gate", .relay);
    defer ms_srv.deinit();
    var cfg_srv = try makeSlice2Config(allocator, "gate");
    defer cfg_srv.deinit();
    cfg_srv.node_role = .relay;
    cfg_srv.cloak_key = cloak_key;

    var mgr_srv = try peer_mgr.PeerManager.init(allocator, &id_srv, &cfg_srv, &ms_srv.personalMesh().roster, &ms_srv.personalMesh().invites, "127.0.0.1:0");
    defer mgr_srv.deinit();
    mgr_srv.mesh_store = &ms_srv;

    const srv_addr = try std.fmt.allocPrint(allocator, "127.0.0.1:{d}", .{mgr_srv.bound_port});
    defer allocator.free(srv_addr);

    var tok = try invite_mod.mintInvite(allocator, &id_srv, .{
        .mesh_id = ms_srv.personalMesh().id,
        .mesh_name = "main",
        .inviter_addr = srv_addr,
        .relay_addr = srv_addr,
        .name = "core",
        .role = .admin,
        .cloak_key = cloak_key,
    });
    defer tok.deinit(allocator);
    try ms_srv.personalMesh().invites.add(try tok.clone(allocator));

    const cli_sock = try wire.bindExclusiveLoopbackUdp();
    defer compat.closeFd(cli_sock.fd);
    const srv_sin = try wire.parseIpv4Sockaddr("127.0.0.1", mgr_srv.bound_port);
    const srv_dest = wire.sockaddrToStorage(srv_sin);

    const kp = try qs.generateKemKeyPair();
    const kem_pub_bytes = kp.public_key.toBytes();
    const cid = qs.randomCid();
    var nonce: [16]u8 = undefined;
    compat.randomBytes(&nonce);
    const proof = invite_mod.computeJoinProof(tok.secret, id_cli.did, &kem_pub_bytes, &id_cli.pq_pub_bytes, nonce);
    const ch_raw = try qs.ClientHello.encodeSigned(
        allocator,
        &id_cli,
        "core",
        .join,
        cid,
        kem_pub_bytes,
        nonce,
        tok.id,
        proof,
    );
    defer allocator.free(ch_raw);

    // Try 1: server redeems the one-time invite and sends ServerHello; client drops all reply packets.
    try wire.sendHandshakeChunkedCloaked(cli_sock.fd, ch_raw, 0x11223344, srv_dest, cloak_key);
    for (0..10) |_| try mgr_srv.tick(5);
    try std.testing.expectEqual(@as(usize, 0), ms_srv.personalMesh().invites.tokens.items.len);
    var drain_buf: [2128]u8 = undefined;
    var dropped_pkts: usize = 0;
    while (wire.pollFdReadable(cli_sock.fd, 5)) {
        _ = wire.recvfromStorage(cli_sock.fd, &drain_buf, true) catch break;
        dropped_pkts += 1;
    }
    try std.testing.expect(dropped_pkts >= 1);

    // Try 2: client retransmits identical ClientHello; server must re-send cached ServerHello.
    try wire.sendHandshakeChunkedCloaked(cli_sock.fd, ch_raw, 0x11223344, srv_dest, cloak_key);
    for (0..10) |_| try mgr_srv.tick(5);

    var reasm = wire.HandshakeReassembler.init(allocator);
    defer reasm.deinit();
    var uncloak_buf: [2128]u8 = undefined;
    var got_sh = false;
    while (wire.pollFdReadable(cli_sock.fd, 20)) {
        const pkt = wire.recvfromStorage(cli_sock.fd, &drain_buf, true) catch break;
        const pt = wire.uncloakPacket(cloak_key, drain_buf[0..pkt.len], &uncloak_buf) orelse continue;
        if (pt.len > 0 and pt[0] == wire.PACKET_HANDSHAKE_FRAG) {
            if (try reasm.feed(pt, pkt.src)) |full| {
                defer allocator.free(full);
                if (full.len > 0 and full[0] == wire.PACKET_SERVER_HELLO) {
                    var sh = try qs.ServerHello.decodeAndVerify(allocator, full, ch_raw);
                    defer sh.deinit(allocator);
                    try std.testing.expectEqual(qs.HandshakeStatus.ok, sh.status);
                    got_sh = true;
                }
            }
        }
    }
    try std.testing.expect(got_sh);
}
