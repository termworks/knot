const std = @import("std");
const compat = @import("../core/compat.zig");
const config_mod = @import("../core/lua/config.zig");
const identity_mod = @import("../mesh/identity.zig");
const roster_mod = @import("../mesh/roster.zig");
const invite_mod = @import("../mesh/invite.zig");
const wire = @import("../mesh/wire.zig");
const qs = @import("../mesh/quic_session.zig");
const peer_mgr = @import("../mesh/peer_mgr.zig");
const link = @import("link.zig");
const pipe = @import("../broker/pipe.zig");
const forward = @import("../proxy/forward.zig");
const socks5 = @import("../proxy/socks5.zig");
const relay = @import("../mesh/relay.zig");
const ice_mod = @import("../mesh/ice.zig");
const vpn_tun = @import("../vpn/tun.zig");

pub const ExtraStreamHandler = *const fn (ctx: ?*anyopaque, session: *qs.PeerSession, stream_id: u64, kind: wire.StreamKind) void;

pub const StreamDispatcher = struct {
    allocator: std.mem.Allocator,
    ssh_streams: std.ArrayList(*link.ActiveSshStream) = .empty,
    pipe_streams: std.ArrayList(*pipe.ActivePipeStream) = .empty,
    proxy_streams: std.ArrayList(*forward.ActiveProxyStream) = .empty,
    relay_service: relay.RelayService,
    relay_client: relay.RelayClient,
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
            .relay_service = relay.RelayService.init(allocator),
            .relay_client = relay.RelayClient.init(allocator),
            .ice_mgr = ice_mod.IceManager.init(allocator, 7443) catch unreachable,
        };
    }

    pub const MAX_SSH_STREAMS: usize = 32;
    pub const MAX_PIPE_STREAMS: usize = 32;
    pub const MAX_PROXY_STREAMS: usize = 64;
    pub const MAX_PER_PEER_SSH: usize = 8;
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
        }
        for (self.ssh_streams.items) |s| s.deinit();
        self.ssh_streams.deinit(self.allocator);
        for (self.pipe_streams.items) |p| p.deinit();
        self.pipe_streams.deinit(self.allocator);
        for (self.proxy_streams.items) |px| px.deinit();
        self.proxy_streams.deinit(self.allocator);
        self.relay_service.deinit();
        self.relay_client.deinit();
        self.ice_mgr.deinit();
    }

    pub fn attach(self: *StreamDispatcher, mgr: *peer_mgr.PeerManager) void {
        self.mgr_ref = mgr;
        self.ice_mgr.local_port = mgr.bound_port;
        self.ice_mgr.allow_public_stun = (mgr.config.node_role == .relay);
        self.ice_mgr.refreshHostCandidates() catch {};
        mgr.hook_ctx = self;
        mgr.on_stream = onStreamCallback;
        mgr.on_datagram = onDatagramCallback;
        mgr.on_raw_packet = onRawUdpCallback;
        mgr.on_session_closed = onSessionClosedCallback;
        mgr.on_session_opened = onSessionOpenedCallback;
        mgr.on_peer_joined = onPeerJoinedCallback;
        mgr.on_roster_changed = onRosterChangedCallback;
        mgr.on_pump_relays = onPumpRelaysCallback;
        mgr.is_relay_local_port = isRelayLocalPortCallback;
    }

    fn onRosterChangedCallback(ctx: ?*anyopaque) void {
        const self: *StreamDispatcher = @ptrCast(@alignCast(ctx orelse return));
        if (self.vpn_engine) |ve| {
            if (self.mgr_ref) |m| ve.syncRoutes(m.roster, m.identity.did) catch {};
        }
    }

    fn onPumpRelaysCallback(ctx: ?*anyopaque, mgr: *peer_mgr.PeerManager) void {
        const self: *StreamDispatcher = @ptrCast(@alignCast(ctx orelse return));
        self.relay_client.pumpTunnels(mgr);
    }

    fn isRelayLocalPortCallback(ctx: ?*anyopaque, port: u16) bool {
        const self: *StreamDispatcher = @ptrCast(@alignCast(ctx orelse return false));
        return self.relay_client.isTunnelLocalPort(port);
    }

    fn onSessionOpenedCallback(ctx: ?*anyopaque, sess: *qs.PeerSession) void {
        const self: *StreamDispatcher = @ptrCast(@alignCast(ctx orelse return));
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
        var i: usize = 0;
        while (i < self.ssh_streams.items.len) {
            if (self.ssh_streams.items[i].session == dead) {
                self.ssh_streams.items[i].deinit();
                _ = self.ssh_streams.orderedRemove(i);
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
    }

    fn onDatagramCallback(ctx: ?*anyopaque, session: *qs.PeerSession, kind: wire.DatagramKind, payload: []const u8) void {
        const self: *StreamDispatcher = @ptrCast(@alignCast(ctx orelse return));
        if (kind == .vpn) {
            if (self.mgr_ref) |m| {
                if (m.config.node_role == .relay) return;
                if (self.vpn_engine) |ve| ve.handleInboundPacket(m, session, payload);
            }
        }
    }

    fn onRawUdpCallback(ctx: ?*anyopaque, fd: std.posix.socket_t, data: []const u8, src: std.posix.sockaddr.storage) void {
        const self: *StreamDispatcher = @ptrCast(@alignCast(ctx orelse return));
        if (!self.ice_mgr.handleStunPacket(fd, data, src)) {
            self.relay_service.handleRawUdp(fd, data, src);
        }
    }

    fn onStreamCallback(ctx: ?*anyopaque, session: *qs.PeerSession, stream_id: u64, kind: wire.StreamKind) void {
        const self: *StreamDispatcher = @ptrCast(@alignCast(ctx orelse return));
        // Blind relay nodes deny shell/pipe/rbsr access and only allow proxy when exposes are explicitly configured.
        if (self.mgr_ref) |m| {
            if (m.config.node_role == .relay and kind != .relay) {
                const allow_proxy = (kind == .proxy and m.config.exposes.items.len > 0);
                if (!allow_proxy) {
                    if (kind == .ssh) {
                        link.sendAccessDenied(&session.transport, stream_id);
                    }
                    session.transport.closeStream(stream_id) catch {};
                    return;
                }
            }
        }
        switch (kind) {
            .ssh => {
                var per_peer: usize = 0;
                for (self.ssh_streams.items) |it| if (it.session == session) {
                    per_peer += 1;
                };
                if (self.ssh_streams.items.len >= MAX_SSH_STREAMS or per_peer >= MAX_PER_PEER_SSH) {
                    session.transport.closeStream(stream_id) catch {};
                    return;
                }
                const s = link.ActiveSshStream.init(self.allocator, session, stream_id) catch return;
                self.ssh_streams.append(self.allocator, s) catch s.deinit();
            },
            .pipe => {
                var per_peer: usize = 0;
                for (self.pipe_streams.items) |it| if (it.session == session) {
                    per_peer += 1;
                };
                if (self.pipe_streams.items.len >= MAX_PIPE_STREAMS or per_peer >= MAX_PER_PEER_PIPE) {
                    session.transport.closeStream(stream_id) catch {};
                    return;
                }
                const p = pipe.ActivePipeStream.init(self.allocator, session, stream_id) catch return;
                self.pipe_streams.append(self.allocator, p) catch p.deinit();
            },
            .proxy => {
                var per_peer: usize = 0;
                for (self.proxy_streams.items) |it| if (it.session == session) {
                    per_peer += 1;
                };
                if (self.proxy_streams.items.len >= MAX_PROXY_STREAMS or per_peer >= MAX_PER_PEER_PROXY) {
                    session.transport.closeStream(stream_id) catch {};
                    return;
                }
                const px = forward.ActiveProxyStream.init(self.allocator, session, stream_id) catch return;
                self.proxy_streams.append(self.allocator, px) catch px.deinit();
            },
            .relay => {
                const is_relay_node = if (self.mgr_ref) |m| m.config.node_role == .relay else true;
                if (is_relay_node) {
                    self.relay_service.acceptStream(session, stream_id);
                } else {
                    const from_relay = if (self.mgr_ref) |m| blk: {
                        if (m.roster.findPeerByDid(session.peer_did)) |p| {
                            if (p.role == .relay and p.isActive(compat.nowSec())) break :blk true;
                        }
                        break :blk m.findRelaySession() == session;
                    } else false;
                    if (!from_relay) {
                        session.transport.closeStream(stream_id) catch {};
                        return;
                    }
                    self.relay_client.acceptIncomingBridge(session, stream_id);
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

    pub fn tick(self: *StreamDispatcher, mgr: *peer_mgr.PeerManager) void {
        var i: usize = 0;
        while (i < self.ssh_streams.items.len) {
            const s = self.ssh_streams.items[i];
            if (!s.tick(mgr)) {
                s.deinit();
                _ = self.ssh_streams.orderedRemove(i);
            } else {
                i += 1;
            }
        }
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
        self.relay_service.tick(mgr);
        self.relay_client.tick(mgr, &self.ice_mgr);
        self.relay_client.pumpTunnels(mgr);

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
            if (mgr.dialExpected(ep, dt.did, null, 2500)) |sess| {
                sess.path = .relay;
            } else |_| {
                self.relay_client.dropPeerTunnel(dt.did);
            }
        }

        var ready_punches: std.ArrayList(ice_mod.PunchResult) = .empty;
        defer {
            for (ready_punches.items) |*r| r.deinit(self.allocator);
            ready_punches.deinit(self.allocator);
        }
        self.ice_mgr.tick(mgr.udp_fd, &ready_punches);
        for (ready_punches.items) |p| {
            mgr.updatePeerEndpoint(p.target_did, p.endpoint);
            const existing = mgr.findSessionByDid(p.target_did);
            const want_direct = existing == null or existing.?.path == .relay;
            if (p.controlling and want_direct) {
                if (mgr.dialExpected(p.endpoint, p.target_did, null, 2000)) |sess| {
                    sess.rtt_ms = p.rtt_ms;
                    sess.path = .direct;
                    self.relay_client.dropPeerTunnel(p.target_did);
                } else |_| {}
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

test "Slice 2 gate: SSH exec, PTY, 2MiB cp, and >1MiB Landlock pipe over one QUIC port" {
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

    // 1. Non-interactive SSH exec over QUIC stream 0x10.
    var ex = try link.clientExec(allocator, &mgr_cli, sess, "/tmp", "echo knot-quic-exec && pwd", 4000);
    defer ex.deinit(allocator);
    try std.testing.expectEqual(@as(u8, 0), ex.exit_code);
    try std.testing.expect(std.mem.indexOf(u8, ex.stdout, "knot-quic-exec") != null);
    try std.testing.expect(std.mem.indexOf(u8, ex.stdout, "/tmp") != null);

    // 2. Interactive PTY shell command over QUIC stream 0x10 (liblink.platform.pty).
    var pty_out = try link.clientPtyCommand(allocator, &mgr_cli, sess, 24, 80, "/tmp", "echo pty-ok; exit 0", false, 4000);
    defer pty_out.deinit(allocator);
    try std.testing.expectEqual(@as(u8, 0), pty_out.exit_code);
    try std.testing.expect(std.mem.indexOf(u8, pty_out.stdout, "pty-ok") != null);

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

    // Mint invites on gate for tron and nova.
    var tok_tron = try invite_mod.mintInvite(allocator, &id_gate, .{
        .inviter_addr = mgr_gate.listen_addr,
        .name = "tron",
        .allow = &.{"*"},
    });
    defer tok_tron.deinit(allocator);
    try inv_gate.add(try tok_tron.clone(allocator));

    var tok_nova = try invite_mod.mintInvite(allocator, &id_gate, .{
        .inviter_addr = mgr_gate.listen_addr,
        .name = "nova",
        .allow = &.{"*"},
    });
    defer tok_nova.deinit(allocator);
    try inv_gate.add(try tok_nova.clone(allocator));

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

    // Both tron and nova join ONLY gate (neither dials the other directly!).
    _ = try mgr_tron.dial(mgr_gate.listen_addr, &tok_tron, 2000);
    _ = try mgr_nova.dial(mgr_gate.listen_addr, &tok_nova, 2000);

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

    // Verify blind relay denies inbound SSH/exec even from a trusted peer!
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

    var tok_a = try invite_mod.mintInvite(allocator, &id_gate, .{
        .inviter_addr = mgr_gate.listen_addr,
        .name = "sym-a",
        .allow = &.{"*"},
    });
    defer tok_a.deinit(allocator);
    try inv_gate.add(try tok_a.clone(allocator));

    var tok_b = try invite_mod.mintInvite(allocator, &id_gate, .{
        .inviter_addr = mgr_gate.listen_addr,
        .name = "sym-b",
        .allow = &.{"*"},
    });
    defer tok_b.deinit(allocator);
    try inv_gate.add(try tok_b.clone(allocator));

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

    _ = try mgr_a.dial(mgr_gate.listen_addr, &tok_a, 2000);
    _ = try mgr_b.dial(mgr_gate.listen_addr, &tok_b, 2000);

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
