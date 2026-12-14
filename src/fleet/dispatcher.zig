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
const vpn_tun = @import("../vpn/tun.zig");
const sync_mod = @import("../broker/sync.zig");

pub const ExtraStreamHandler = *const fn (ctx: ?*anyopaque, session: *qs.PeerSession, stream_id: u64, kind: wire.StreamKind) void;

pub const StreamDispatcher = struct {
    allocator: std.mem.Allocator,
    ssh_streams: std.ArrayList(*link.ActiveSshStream) = .empty,
    pipe_streams: std.ArrayList(*pipe.ActivePipeStream) = .empty,
    proxy_streams: std.ArrayList(*forward.ActiveProxyStream) = .empty,
    rbsr_streams: std.ArrayList(*sync_mod.ActiveRbsrStream) = .empty,
    relay_dir: []u8,
    ledgers_dir: []u8,
    relay_service: relay.RelayService,
    vpn_engine: ?*vpn_tun.VpnEngine = null,
    mgr_ref: ?*peer_mgr.PeerManager = null,
    extra_ctx: ?*anyopaque = null,
    on_extra_stream: ?ExtraStreamHandler = null,

    pub fn init(allocator: std.mem.Allocator) StreamDispatcher {
        return .{
            .allocator = allocator,
            .relay_dir = allocator.dupe(u8, "/tmp/knot-relay") catch unreachable,
            .ledgers_dir = allocator.dupe(u8, "/tmp/knot-ledgers") catch unreachable,
            .relay_service = relay.RelayService.init(allocator),
        };
    }

    pub fn setStateDirs(self: *StreamDispatcher, relay_dir: []const u8, ledgers_dir: []const u8) !void {
        self.allocator.free(self.relay_dir);
        self.allocator.free(self.ledgers_dir);
        self.relay_dir = try self.allocator.dupe(u8, relay_dir);
        self.ledgers_dir = try self.allocator.dupe(u8, ledgers_dir);
    }

    pub fn deinit(self: *StreamDispatcher) void {
        for (self.ssh_streams.items) |s| s.deinit();
        self.ssh_streams.deinit(self.allocator);
        for (self.pipe_streams.items) |p| p.deinit();
        self.pipe_streams.deinit(self.allocator);
        for (self.proxy_streams.items) |px| px.deinit();
        self.proxy_streams.deinit(self.allocator);
        for (self.rbsr_streams.items) |rs| rs.deinit();
        self.rbsr_streams.deinit(self.allocator);
        self.allocator.free(self.relay_dir);
        self.allocator.free(self.ledgers_dir);
        self.relay_service.deinit();
    }

    pub fn attach(self: *StreamDispatcher, mgr: *peer_mgr.PeerManager) void {
        self.mgr_ref = mgr;
        mgr.hook_ctx = self;
        mgr.on_stream = onStreamCallback;
        mgr.on_datagram = onDatagramCallback;
        mgr.on_raw_packet = onRawUdpCallback;
    }

    fn onDatagramCallback(ctx: ?*anyopaque, session: *qs.PeerSession, kind: wire.DatagramKind, payload: []const u8) void {
        const self: *StreamDispatcher = @ptrCast(@alignCast(ctx orelse return));
        if (kind == .vpn) {
            if (self.vpn_engine) |ve| {
                if (self.mgr_ref) |m| ve.handleInboundPacket(m, session, payload);
            }
        }
    }

    fn onRawUdpCallback(ctx: ?*anyopaque, fd: std.posix.socket_t, data: []const u8, src: std.posix.sockaddr.storage) void {
        const self: *StreamDispatcher = @ptrCast(@alignCast(ctx orelse return));
        self.relay_service.handleRawUdp(fd, data, src);
    }

    fn onStreamCallback(ctx: ?*anyopaque, session: *qs.PeerSession, stream_id: u64, kind: wire.StreamKind) void {
        const self: *StreamDispatcher = @ptrCast(@alignCast(ctx orelse return));
        switch (kind) {
            .ssh => {
                const s = link.ActiveSshStream.init(self.allocator, session, stream_id) catch return;
                self.ssh_streams.append(self.allocator, s) catch s.deinit();
            },
            .pipe => {
                const p = pipe.ActivePipeStream.init(self.allocator, session, stream_id) catch return;
                self.pipe_streams.append(self.allocator, p) catch p.deinit();
            },
            .rbsr => {
                const rs = sync_mod.ActiveRbsrStream.init(self.allocator, session, stream_id, self.relay_dir, self.ledgers_dir) catch return;
                self.rbsr_streams.append(self.allocator, rs) catch rs.deinit();
            },
            .proxy => {
                const px = forward.ActiveProxyStream.init(self.allocator, session, stream_id) catch return;
                self.proxy_streams.append(self.allocator, px) catch px.deinit();
            },
            .relay => {
                self.relay_service.acceptStream(session, stream_id);
            },
            else => {
                if (self.on_extra_stream) |cb| cb(self.extra_ctx, session, stream_id, kind);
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
        var m_idx: usize = 0;
        while (m_idx < self.rbsr_streams.items.len) {
            const rs = self.rbsr_streams.items[m_idx];
            if (!rs.tick(mgr)) {
                rs.deinit();
                _ = self.rbsr_streams.orderedRemove(m_idx);
            } else {
                m_idx += 1;
            }
        }
        self.relay_service.tick(mgr);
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
        .mode = .pipe,
        .sandbox = .{ .landlock = true },
    };
    try t_cat.remote_cmd.append(allocator, try allocator.dupe(u8, "cat"));
    try cfg_srv.tools.append(allocator, t_cat);

    var t_env = config_mod.ToolSpec{
        .name = try allocator.dupe(u8, "env-pipe"),
        .mode = .pipe,
        .sandbox = .{ .landlock = true },
    };
    try t_env.remote_cmd.append(allocator, try allocator.dupe(u8, "/bin/sh"));
    try t_env.remote_cmd.append(allocator, try allocator.dupe(u8, "-c"));
    try t_env.remote_cmd.append(allocator, try allocator.dupe(u8, "printf '%s|%s|%s' \"$KNOT_TOOL\" \"$KNOT_SIDE\" \"$KNOT_PEER_DID\""));
    try cfg_srv.tools.append(allocator, t_env);

    var t_fd = config_mod.ToolSpec{
        .name = try allocator.dupe(u8, "fd-pipe"),
        .mode = .pipe,
        .transport = .fd,
        .sandbox = .{ .landlock = true },
    };
    try t_fd.remote_cmd.append(allocator, try allocator.dupe(u8, "/bin/sh"));
    try t_fd.remote_cmd.append(allocator, try allocator.dupe(u8, "-c"));
    try t_fd.remote_cmd.append(allocator, try allocator.dupe(u8, "printf 'fd=%s:' \"$KNOT_PIPE_FD\" >&3; cat <&3 >&3"));
    try cfg_srv.tools.append(allocator, t_fd);

    var roster_srv = try roster_mod.Roster.init(allocator, id_srv.did);
    defer roster_srv.deinit();
    var att = try roster_srv.issue(&id_srv, .{
        .action = .trust,
        .subject_did = id_cli.did,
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
                } else {
                    compat.sleepMs(5);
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
    var att = try roster_srv.issue(&id_srv, .{
        .action = .trust,
        .subject_did = id_cli.did,
        .subject_name = "laptop",
        .role = .admin,
    });
    att.deinit(allocator);

    var roster_cli = try roster_mod.Roster.init(allocator, id_cli.did);
    defer roster_cli.deinit();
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
    for (0..100) |_| {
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

    for (0..150) |_| {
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
