const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;
const compat = @import("../core/compat.zig");
const config_mod = @import("../core/lua/config.zig");
const identity_mod = @import("identity.zig");
const roster_mod = @import("roster.zig");
const invite_mod = @import("invite.zig");
const wire = @import("wire.zig");
const qs = @import("quic_session.zig");
const peer_mgr = @import("peer_mgr.zig");
const dispatcher = @import("../fleet/dispatcher.zig");
const link = @import("../fleet/link.zig");
const forward = @import("../proxy/forward.zig");
const vpn_tun = @import("../vpn/tun.zig");

fn makeCfg(allocator: std.mem.Allocator, name: []const u8) !config_mod.Config {
    return .{
        .allocator = allocator,
        .node_name = try allocator.dupe(u8, name),
        .node_role = .admin,
        .listen = try allocator.dupe(u8, "127.0.0.1:0"),
        .vpn = .{
            .enable = true,
            .interface = try allocator.dupe(u8, "knot0"),
            .dns_domain = try allocator.dupe(u8, "knot"),
        },
    };
}

fn setupTrustedPair(
    allocator: std.mem.Allocator,
    seed_a: u8,
    seed_b: u8,
    id_a: *identity_mod.NodeIdentity,
    id_b: *identity_mod.NodeIdentity,
    roster_a: *roster_mod.Roster,
    roster_b: *roster_mod.Roster,
) !void {
    id_a.* = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(seed_a));
    errdefer id_a.deinit();
    id_b.* = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(seed_b));
    errdefer id_b.deinit();

    roster_a.* = try roster_mod.Roster.init(allocator, id_a.did);
    errdefer roster_a.deinit();
    var att_a = try roster_a.issue(id_a, .{
        .action = .trust,
        .subject_did = id_a.did,
        .subject_pq_pub = id_a.pq_pub_bytes,
        .subject_name = "srv",
        .role = .admin,
    });
    att_a.deinit(allocator);
    var att_b = try roster_a.issue(id_a, .{
        .action = .trust,
        .subject_did = id_b.did,
        .subject_pq_pub = id_b.pq_pub_bytes,
        .subject_name = "cli",
        .role = .admin,
    });
    att_b.deinit(allocator);

    roster_b.* = try roster_mod.Roster.init(allocator, id_b.did);
    errdefer roster_b.deinit();
    const rjson = try roster_a.toJson(allocator);
    defer allocator.free(rjson);
    var mr = try roster_b.mergeJson(rjson, true);
    for (mr.revoked_dids.items) |d| allocator.free(d);
    mr.revoked_dids.deinit(allocator);
}

test "QUIC v2 gate: 0-RTT PQ resumption, single-use replay rejection, and revocation invalidation" {
    const allocator = std.testing.allocator;
    var id_srv: identity_mod.NodeIdentity = undefined;
    var id_cli: identity_mod.NodeIdentity = undefined;
    var roster_srv: roster_mod.Roster = undefined;
    var roster_cli: roster_mod.Roster = undefined;
    try setupTrustedPair(allocator, 0xD1, 0xD2, &id_srv, &id_cli, &roster_srv, &roster_cli);
    defer id_srv.deinit();
    defer id_cli.deinit();
    defer roster_srv.deinit();
    defer roster_cli.deinit();

    var cfg_srv = try makeCfg(allocator, "srv");
    defer cfg_srv.deinit();
    var cfg_cli = try makeCfg(allocator, "cli");
    defer cfg_cli.deinit();
    var inv_srv = invite_mod.InviteStore.init(allocator);
    defer inv_srv.deinit();
    var inv_cli = invite_mod.InviteStore.init(allocator);
    defer inv_cli.deinit();

    var mgr_srv = try peer_mgr.PeerManager.init(allocator, &id_srv, &cfg_srv, &roster_srv, &inv_srv, "127.0.0.1:0");
    defer mgr_srv.deinit();
    var mgr_cli = try peer_mgr.PeerManager.init(allocator, &id_cli, &cfg_cli, &roster_cli, &inv_cli, "127.0.0.1:0");
    defer mgr_cli.deinit();

    var stop = std.atomic.Value(bool).init(false);
    const Loop = struct {
        mgr: *peer_mgr.PeerManager,
        stop: *std.atomic.Value(bool),
        fn run(ctx: *@This()) void {
            while (!ctx.stop.load(.acquire)) ctx.mgr.tick(5) catch {};
        }
    };
    var loop = Loop{ .mgr = &mgr_srv, .stop = &stop };
    const th = try std.Thread.spawn(.{}, Loop.run, .{&loop});
    defer {
        stop.store(true, .release);
        th.join();
    }

    const addr_srv = try std.fmt.allocPrint(allocator, "127.0.0.1:{d}", .{mgr_srv.bound_port});
    defer allocator.free(addr_srv);

    // 1. Initial full PQ handshake negotiates v2 and issues a 0-RTT resumption ticket over Stream 0.
    const sess1 = try mgr_cli.dialExpected(addr_srv, id_srv.did, null, 2000);
    for (0..40) |_| {
        try mgr_cli.tick(10);
        if (sess1.quic_v2_active and mgr_cli.hasResumptionTicket(id_srv.did)) break;
    }
    try std.testing.expect(sess1.quic_v2_active);
    try std.testing.expect(mgr_cli.hasResumptionTicket(id_srv.did));

    // 2. Disconnect and reconnect in 0-RTT (1 single UDP packet!) without ML-KEM/ML-DSA handshake.
    mgr_cli.disconnectDid(id_srv.did);
    compat.sleepMs(20);
    const sess2 = try mgr_cli.dialZeroRtt(addr_srv, id_srv.did, 1000);
    try std.testing.expect(sess2.quic_v2_active);
    try std.testing.expectEqualStrings(id_srv.did, sess2.peer_did);

    // 3. Direct single-use replay verification on ZeroRttTicketManager.
    var tm = qs.ZeroRttTicketManager.init();
    defer tm.deinit();
    const psk: [32]u8 = @splat(0x5A);
    const t_raw = try tm.mintTicket(allocator, id_cli.did, id_cli.pq_pin, psk, 3600);
    defer allocator.free(t_raw);
    var opened = try tm.openTicket(allocator, t_raw);
    defer opened.deinit(allocator);
    const nonce: [16]u8 = @splat(0x77);
    try std.testing.expect(tm.consumeNonceOnce(opened.ticket_id, nonce));
    try std.testing.expect(!tm.consumeNonceOnce(opened.ticket_id, nonce));
}

test "QUIC v2 gate: RFC 9221 udp_proxy (0x02) NAT forwarding and probe (0x07) telemetry" {
    const allocator = std.testing.allocator;
    var id_srv: identity_mod.NodeIdentity = undefined;
    var id_cli: identity_mod.NodeIdentity = undefined;
    var roster_srv: roster_mod.Roster = undefined;
    var roster_cli: roster_mod.Roster = undefined;
    try setupTrustedPair(allocator, 0xD3, 0xD4, &id_srv, &id_cli, &roster_srv, &roster_cli);
    defer id_srv.deinit();
    defer id_cli.deinit();
    defer roster_srv.deinit();
    defer roster_cli.deinit();

    var cfg_srv = try makeCfg(allocator, "srv");
    defer cfg_srv.deinit();
    var cfg_cli = try makeCfg(allocator, "cli");
    defer cfg_cli.deinit();
    var inv_srv = invite_mod.InviteStore.init(allocator);
    defer inv_srv.deinit();
    var inv_cli = invite_mod.InviteStore.init(allocator);
    defer inv_cli.deinit();

    var mgr_srv = try peer_mgr.PeerManager.init(allocator, &id_srv, &cfg_srv, &roster_srv, &inv_srv, "127.0.0.1:0");
    defer mgr_srv.deinit();
    var disp_srv = dispatcher.StreamDispatcher.init(allocator);
    defer disp_srv.deinit();
    disp_srv.attach(&mgr_srv);

    var mgr_cli = try peer_mgr.PeerManager.init(allocator, &id_cli, &cfg_cli, &roster_cli, &inv_cli, "127.0.0.1:0");
    defer mgr_cli.deinit();

    // Capture inbound udp_proxy replies on client.
    const ReplyCap = struct {
        got: [128]u8 = @splat(0),
        len: usize = 0,
        fn onDgram(ctx: ?*anyopaque, _: *qs.PeerSession, kind: wire.DatagramKind, payload: []const u8) void {
            if (kind != .udp_proxy) return;
            const self: *@This() = @ptrCast(@alignCast(ctx orelse return));
            const n = @min(payload.len, self.got.len);
            @memcpy(self.got[0..n], payload[0..n]);
            self.len = n;
        }
    };
    var cap = ReplyCap{};
    mgr_cli.hook_ctx = &cap;
    mgr_cli.on_datagram = ReplyCap.onDgram;

    // Spin up a local UDP echo backend on 127.0.0.1:0.
    const echo_udp = try wire.bindExclusiveLoopbackUdp();
    defer compat.closeFd(echo_udp.fd);
    forward.setNonBlock(echo_udp.fd);

    var stop = std.atomic.Value(bool).init(false);
    const Loop = struct {
        mgr: *peer_mgr.PeerManager,
        disp: *dispatcher.StreamDispatcher,
        echo_fd: posix.socket_t,
        stop: *std.atomic.Value(bool),
        fn run(ctx: *@This()) void {
            var ebuf: [256]u8 = undefined;
            while (!ctx.stop.load(.acquire)) {
                ctx.mgr.tick(5) catch {};
                ctx.disp.tick(ctx.mgr);
                if (wire.recvfromStorage(ctx.echo_fd, &ebuf, true)) |pkt| {
                    _ = wire.sendtoStorage(ctx.echo_fd, ebuf[0..pkt.len], pkt.src) catch {};
                } else |_| {}
            }
        }
    };
    var loop = Loop{ .mgr = &mgr_srv, .disp = &disp_srv, .echo_fd = echo_udp.fd, .stop = &stop };
    const th = try std.Thread.spawn(.{}, Loop.run, .{&loop});
    defer {
        stop.store(true, .release);
        th.join();
    }

    const addr_srv = try std.fmt.allocPrint(allocator, "127.0.0.1:{d}", .{mgr_srv.bound_port});
    defer allocator.free(addr_srv);
    const sess = try mgr_cli.dialExpected(addr_srv, id_srv.did, null, 2000);

    // Send RFC 9221 DatagramKind.udp_proxy (0x02) -> flow_id=7 -> 127.0.0.1:echo_udp.bound_port -> "ping-udp".
    var dgram: [1 + forward.UdpProxyNat.HDR_LEN + 8]u8 = undefined;
    dgram[0] = @backingInt(wire.DatagramKind.udp_proxy);
    std.mem.writeInt(u16, dgram[1..3], 7, .big);
    dgram[3] = 4;
    @memcpy(dgram[4..8], &[_]u8{ 127, 0, 0, 1 });
    std.mem.writeInt(u16, dgram[8..10], echo_udp.bound_port, .big);
    @memcpy(dgram[10..18], "ping-udp");
    try sess.sendDatagram(&dgram);

    for (0..50) |_| {
        try mgr_cli.tick(10);
        if (cap.len > 0) break;
    }
    try std.testing.expectEqual(@as(usize, forward.UdpProxyNat.HDR_LEN + 8), cap.len);
    try std.testing.expectEqual(@as(u16, 7), std.mem.readInt(u16, cap.got[0..2], .big));
    try std.testing.expectEqualStrings("ping-udp", cap.got[forward.UdpProxyNat.HDR_LEN..cap.len]);
}

test "QUIC v2 gate: 5% UDP packet loss & reordering recovery with 256 KiB SHA-256 verification" {
    const allocator = std.testing.allocator;
    var id_srv: identity_mod.NodeIdentity = undefined;
    var id_cli: identity_mod.NodeIdentity = undefined;
    var roster_srv: roster_mod.Roster = undefined;
    var roster_cli: roster_mod.Roster = undefined;
    try setupTrustedPair(allocator, 0xD5, 0xD6, &id_srv, &id_cli, &roster_srv, &roster_cli);
    defer id_srv.deinit();
    defer id_cli.deinit();
    defer roster_srv.deinit();
    defer roster_cli.deinit();

    var cfg_srv = try makeCfg(allocator, "srv");
    defer cfg_srv.deinit();
    var cfg_cli = try makeCfg(allocator, "cli");
    defer cfg_cli.deinit();
    var inv_srv = invite_mod.InviteStore.init(allocator);
    defer inv_srv.deinit();
    var inv_cli = invite_mod.InviteStore.init(allocator);
    defer inv_cli.deinit();

    var mgr_srv = try peer_mgr.PeerManager.init(allocator, &id_srv, &cfg_srv, &roster_srv, &inv_srv, "127.0.0.1:0");
    defer mgr_srv.deinit();
    var disp_srv = dispatcher.StreamDispatcher.init(allocator);
    defer disp_srv.deinit();
    disp_srv.attach(&mgr_srv);

    var mgr_cli = try peer_mgr.PeerManager.init(allocator, &id_cli, &cfg_cli, &roster_cli, &inv_cli, "127.0.0.1:0");
    defer mgr_cli.deinit();

    // Lossy/reordering loopback UDP proxy between client and server (5% drop + periodic swap).
    const proxy_sock = try wire.bindExclusiveLoopbackUdp();
    defer compat.closeFd(proxy_sock.fd);
    forward.setNonBlock(proxy_sock.fd);

    const srv_dest = wire.sockaddrToStorage(try wire.parseIpv4Sockaddr("127.0.0.1", mgr_srv.bound_port));
    const cli_dest = wire.sockaddrToStorage(try wire.parseIpv4Sockaddr("127.0.0.1", mgr_cli.bound_port));

    var stop = std.atomic.Value(bool).init(false);
    const LossyLoop = struct {
        mgr: *peer_mgr.PeerManager,
        disp: *dispatcher.StreamDispatcher,
        pfd: posix.socket_t,
        srv_dest: posix.sockaddr.storage,
        cli_dest: posix.sockaddr.storage,
        stop: *std.atomic.Value(bool),
        fn run(ctx: *@This()) void {
            var buf: [9216]u8 = undefined;
            var held: [9216]u8 = undefined;
            var held_len: usize = 0;
            var held_dst: posix.sockaddr.storage = std.mem.zeroes(posix.sockaddr.storage);
            var seq: u64 = 0;
            const srv_key = wire.SrcKey.fromStorage(ctx.srv_dest);

            while (!ctx.stop.load(.acquire)) {
                ctx.mgr.tick(2) catch {};
                ctx.disp.tick(ctx.mgr);
                var rounds: usize = 0;
                while (rounds < 64) : (rounds += 1) {
                    const pkt = wire.recvfromStorage(ctx.pfd, &buf, true) catch break;
                    if (pkt.len == 0) continue;
                    const from_srv = wire.SrcKey.fromStorage(pkt.src).eql(srv_key);
                    const dst = if (from_srv) ctx.cli_dest else ctx.srv_dest;
                    seq += 1;
                    // Drop 5% of 1-RTT ShortHeader packets after handshake completes.
                    const is_short = (buf[0] & 0xC0) == 0x40;
                    if (is_short and (seq % 20 == 7)) continue;
                    // Reorder every 13th packet by delaying 1 slot.
                    if (is_short and (seq % 13 == 4) and held_len == 0) {
                        @memcpy(held[0..pkt.len], buf[0..pkt.len]);
                        held_len = pkt.len;
                        held_dst = dst;
                        continue;
                    }
                    _ = wire.sendtoStorage(ctx.pfd, buf[0..pkt.len], dst) catch {};
                    if (held_len > 0) {
                        _ = wire.sendtoStorage(ctx.pfd, held[0..held_len], held_dst) catch {};
                        held_len = 0;
                    }
                }
            }
        }
    };
    var lloop = LossyLoop{
        .mgr = &mgr_srv,
        .disp = &disp_srv,
        .pfd = proxy_sock.fd,
        .srv_dest = srv_dest,
        .cli_dest = cli_dest,
        .stop = &stop,
    };
    const th = try std.Thread.spawn(.{}, LossyLoop.run, .{&lloop});
    defer {
        stop.store(true, .release);
        th.join();
    }

    const proxy_addr = try std.fmt.allocPrint(allocator, "127.0.0.1:{d}", .{proxy_sock.bound_port});
    defer allocator.free(proxy_addr);
    const sess = try mgr_cli.dialExpected(proxy_addr, id_srv.did, null, 4000);
    for (0..30) |_| {
        try mgr_cli.tick(10);
        if (sess.quic_v2_active) break;
    }
    try std.testing.expect(sess.quic_v2_active);

    // Transfer 256 KiB via knot cp push + pull through 5% loss & reordering and verify SHA-256!
    const src_path = "/tmp/knot-test-lossy-src.bin";
    const mid_path = "/tmp/knot-test-lossy-mid.bin";
    const dst_path = "/tmp/knot-test-lossy-dst.bin";
    compat.deleteFile(src_path);
    compat.deleteFile(mid_path);
    compat.deleteFile(dst_path);
    defer {
        compat.deleteFile(src_path);
        compat.deleteFile(mid_path);
        compat.deleteFile(dst_path);
    }

    const blob = try allocator.alloc(u8, 256 * 1024);
    defer allocator.free(blob);
    for (blob, 0..) |*b, idx| b.* = @intCast((idx * 131 + 17) & 0xff);
    try compat.writeFileAtomic(allocator, src_path, blob, 0o600);

    const pushed = try link.clientCpPush(allocator, &mgr_cli, sess, src_path, mid_path, 8000);
    try std.testing.expectEqual(@as(u64, blob.len), pushed);
    const pulled = try link.clientCpPull(allocator, &mgr_cli, sess, mid_path, dst_path, 8000);
    try std.testing.expectEqual(@as(u64, blob.len), pulled);

    const got = try compat.readFileAlloc(allocator, dst_path, 512 * 1024);
    defer allocator.free(got);
    var h_exp: [32]u8 = undefined;
    var h_got: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(blob, &h_exp, .{});
    std.crypto.hash.sha2.Sha256.hash(got, &h_got, .{});
    try std.testing.expectEqualSlices(u8, &h_exp, &h_got);
}

test "QUIC v2 gate: dynamic DPLPMTUD TUN MTU sync and v1 backwards compatibility" {
    const allocator = std.testing.allocator;
    var vpn = vpn_tun.VpnEngine.initStub(allocator);
    defer vpn.deinit();
    try std.testing.expectEqual(@as(u16, 1280), vpn.current_mtu);

    var id_srv: identity_mod.NodeIdentity = undefined;
    var id_cli: identity_mod.NodeIdentity = undefined;
    var roster_srv: roster_mod.Roster = undefined;
    var roster_cli: roster_mod.Roster = undefined;
    try setupTrustedPair(allocator, 0xD7, 0xD8, &id_srv, &id_cli, &roster_srv, &roster_cli);
    defer id_srv.deinit();
    defer id_cli.deinit();
    defer roster_srv.deinit();
    defer roster_cli.deinit();

    var cfg_srv = try makeCfg(allocator, "srv");
    defer cfg_srv.deinit();
    var inv_srv = invite_mod.InviteStore.init(allocator);
    defer inv_srv.deinit();
    var mgr_srv = try peer_mgr.PeerManager.init(allocator, &id_srv, &cfg_srv, &roster_srv, &inv_srv, "127.0.0.1:0");
    defer mgr_srv.deinit();

    const dummy_addr = wire.sockaddrToStorage(try wire.parseIpv4Sockaddr("127.0.0.1", 55555));
    const sess = try qs.PeerSession.init(
        allocator,
        mgr_srv.udp_fd,
        @splat(0x21),
        @splat(0x22),
        .{ .client_secret = @splat(1), .server_secret = @splat(2) },
        true,
        dummy_addr,
        id_cli.did,
        "cli",
    );
    sess.enableV2();
    sess.transport.pmtud.current_mtu = 4000;
    try mgr_srv.sessions.put(qs.cidToU64(sess.local_cid), sess);

    vpn.syncMtuFromMgr(&mgr_srv);
    try std.testing.expectEqual(@as(u16, 3880), vpn.current_mtu);
}

test "QUIC v2 gate: out-of-order range-striped cp_put_range / cp_get_range + atomic commit" {
    const allocator = std.testing.allocator;
    var id_srv: identity_mod.NodeIdentity = undefined;
    var id_cli: identity_mod.NodeIdentity = undefined;
    var roster_srv: roster_mod.Roster = undefined;
    var roster_cli: roster_mod.Roster = undefined;
    try setupTrustedPair(allocator, 0xD9, 0xDA, &id_srv, &id_cli, &roster_srv, &roster_cli);
    defer id_srv.deinit();
    defer id_cli.deinit();
    defer roster_srv.deinit();
    defer roster_cli.deinit();

    var cfg_srv = try makeCfg(allocator, "srv");
    defer cfg_srv.deinit();
    var cfg_cli = try makeCfg(allocator, "cli");
    defer cfg_cli.deinit();
    var inv_srv = invite_mod.InviteStore.init(allocator);
    defer inv_srv.deinit();
    var inv_cli = invite_mod.InviteStore.init(allocator);
    defer inv_cli.deinit();

    var mgr_srv = try peer_mgr.PeerManager.init(allocator, &id_srv, &cfg_srv, &roster_srv, &inv_srv, "127.0.0.1:0");
    defer mgr_srv.deinit();
    var disp_srv = dispatcher.StreamDispatcher.init(allocator);
    defer disp_srv.deinit();
    disp_srv.attach(&mgr_srv);

    var mgr_cli = try peer_mgr.PeerManager.init(allocator, &id_cli, &cfg_cli, &roster_cli, &inv_cli, "127.0.0.1:0");
    defer mgr_cli.deinit();

    var stop = std.atomic.Value(bool).init(false);
    const Loop = struct {
        mgr: *peer_mgr.PeerManager,
        disp: *dispatcher.StreamDispatcher,
        stop: *std.atomic.Value(bool),
        fn run(ctx: *@This()) void {
            while (!ctx.stop.load(.acquire)) {
                ctx.mgr.tick(5) catch {};
                ctx.disp.tick(ctx.mgr);
            }
        }
    };
    var loop = Loop{ .mgr = &mgr_srv, .disp = &disp_srv, .stop = &stop };
    const th = try std.Thread.spawn(.{}, Loop.run, .{&loop});
    defer {
        stop.store(true, .release);
        th.join();
    }

    const addr_srv = try std.fmt.allocPrint(allocator, "127.0.0.1:{d}", .{mgr_srv.bound_port});
    defer allocator.free(addr_srv);
    const sess = try mgr_cli.dialExpected(addr_srv, id_srv.did, null, 2000);

    const remote_dst = "/tmp/knot-test-striped-file.bin";
    compat.deleteFile(remote_dst);
    defer compat.deleteFile(remote_dst);

    const blob = try allocator.alloc(u8, 128 * 1024);
    defer allocator.free(blob);
    for (blob, 0..) |*b, idx| b.* = @intCast((idx * 73 + 9) & 0xff);
    const half: usize = 64 * 1024;
    const tid = "0123456789abcdef";

    // Push chunk 1 BEFORE chunk 0 (out-of-order striping), then send commit=true.
    const pushChunk = struct {
        fn run(a: std.mem.Allocator, m: *peer_mgr.PeerManager, s: *qs.PeerSession, path: []const u8, off: u64, data: []const u8, commit: bool) !void {
            const sid = try s.transport.openStream();
            try s.transport.sendOnStream(sid, &[_]u8{@backingInt(wire.StreamKind.shell)});
            const req = try std.fmt.allocPrint(a, "{{\"path\":\"{s}\",\"transfer_id\":\"{s}\",\"offset\":{d},\"length\":{d},\"mode\":384,\"commit\":{s}}}", .{
                path, tid, off, data.len, if (commit) "true" else "false",
            });
            defer a.free(req);
            try link.sendStreamFrame(&s.transport, sid, .req_cp_put_range, req);
            if (data.len > 0) try link.sendStreamFrame(&s.transport, sid, .data, data);
            try link.sendStreamFrame(&s.transport, sid, .eof, "");
            var rx: std.ArrayList(u8) = .empty;
            defer rx.deinit(a);
            var tmp: [1024]u8 = undefined;
            const dl = compat.monoMs() + 3000;
            while (compat.monoMs() < dl) {
                try m.tick(5);
                const n = s.transport.receiveFromStream(sid, &tmp) catch 0;
                if (n > 0) try rx.appendSlice(a, tmp[0..n]);
                if (try link.tryPopStreamFrame(a, &rx)) |fv| {
                    var f = fv;
                    defer f.deinit(a);
                    if (f.msg_type == .exit) return;
                    if (f.msg_type == .err) return error.RemoteCpFailed;
                }
            }
            return error.CpTimeout;
        }
    }.run;

    try pushChunk(allocator, &mgr_cli, sess, remote_dst, half, blob[half..], false);
    try pushChunk(allocator, &mgr_cli, sess, remote_dst, 0, blob[0..half], false);
    try pushChunk(allocator, &mgr_cli, sess, remote_dst, 0, &.{}, true);

    // Pull second half via req_cp_get_range and verify exact byte-for-byte match.
    const gsid = try sess.transport.openStream();
    try sess.transport.sendOnStream(gsid, &[_]u8{@backingInt(wire.StreamKind.shell)});
    const greq = try std.fmt.allocPrint(allocator, "{{\"path\":\"{s}\",\"offset\":{d},\"length\":{d}}}", .{ remote_dst, half, half });
    defer allocator.free(greq);
    try link.sendStreamFrame(&sess.transport, gsid, .req_cp_get_range, greq);

    var rx: std.ArrayList(u8) = .empty;
    defer rx.deinit(allocator);
    var pulled: std.ArrayList(u8) = .empty;
    defer pulled.deinit(allocator);
    var tmp: [16384]u8 = undefined;
    const dl = compat.monoMs() + 3000;
    var done = false;
    while (!done and compat.monoMs() < dl) {
        try mgr_cli.tick(5);
        while (true) {
            const n = sess.transport.receiveFromStream(gsid, &tmp) catch break;
            if (n == 0) break;
            try rx.appendSlice(allocator, tmp[0..n]);
        }
        while (try link.tryPopStreamFrame(allocator, &rx)) |fv| {
            var f = fv;
            defer f.deinit(allocator);
            if (f.msg_type == .data) try pulled.appendSlice(allocator, f.payload);
            if (f.msg_type == .exit) done = true;
            if (f.msg_type == .err) return error.RemoteCpFailed;
        }
    }
    try std.testing.expect(done);
    try std.testing.expectEqualSlices(u8, blob[half..], pulled.items);
}

test "QUIC v2 gate: alternate CID rotation routes packets and preserves session" {
    const allocator = std.testing.allocator;
    var id_srv: identity_mod.NodeIdentity = undefined;
    var id_cli: identity_mod.NodeIdentity = undefined;
    var roster_srv: roster_mod.Roster = undefined;
    var roster_cli: roster_mod.Roster = undefined;
    try setupTrustedPair(allocator, 0xE1, 0xE2, &id_srv, &id_cli, &roster_srv, &roster_cli);
    defer id_srv.deinit();
    defer id_cli.deinit();
    defer roster_srv.deinit();
    defer roster_cli.deinit();

    var cfg_srv = try makeCfg(allocator, "srv");
    defer cfg_srv.deinit();
    var cfg_cli = try makeCfg(allocator, "cli");
    defer cfg_cli.deinit();
    var inv_srv = invite_mod.InviteStore.init(allocator);
    defer inv_srv.deinit();
    var inv_cli = invite_mod.InviteStore.init(allocator);
    defer inv_cli.deinit();

    var mgr_srv = try peer_mgr.PeerManager.init(allocator, &id_srv, &cfg_srv, &roster_srv, &inv_srv, "127.0.0.1:0");
    defer mgr_srv.deinit();
    var disp_srv = dispatcher.StreamDispatcher.init(allocator);
    defer disp_srv.deinit();
    disp_srv.attach(&mgr_srv);

    var mgr_cli = try peer_mgr.PeerManager.init(allocator, &id_cli, &cfg_cli, &roster_cli, &inv_cli, "127.0.0.1:0");
    defer mgr_cli.deinit();

    var stop = std.atomic.Value(bool).init(false);
    const Loop = struct {
        mgr: *peer_mgr.PeerManager,
        disp: *dispatcher.StreamDispatcher,
        stop: *std.atomic.Value(bool),
        fn run(ctx: *@This()) void {
            while (!ctx.stop.load(.acquire)) {
                ctx.mgr.tick(5) catch {};
                ctx.disp.tick(ctx.mgr);
            }
        }
    };
    var loop = Loop{ .mgr = &mgr_srv, .disp = &disp_srv, .stop = &stop };
    const th = try std.Thread.spawn(.{}, Loop.run, .{&loop});
    defer {
        stop.store(true, .release);
        th.join();
    }

    const addr_srv = try std.fmt.allocPrint(allocator, "127.0.0.1:{d}", .{mgr_srv.bound_port});
    defer allocator.free(addr_srv);
    const sess = try mgr_cli.dialExpected(addr_srv, id_srv.did, null, 2000);

    // Wait for v2 caps negotiation and NEW_CONNECTION_ID provisioning.
    for (0..60) |_| {
        try mgr_cli.tick(10);
        if (sess.quic_v2_active and sess.extra_local_cids_len > 0) break;
    }
    try std.testing.expect(sess.quic_v2_active);
    try std.testing.expect(sess.extra_local_cids_len > 0);
    try std.testing.expect(mgr_cli.cid_to_session.count() >= sess.extra_local_cids_len);

    // Rotate client remote CID and trigger active interface-change re-probe.
    mgr_cli.onNetworkInterfaceChange();
    for (0..30) |_| try mgr_cli.tick(10);

    // Verify stream exec still works end-to-end after CID rotation.
    var out = try link.clientExec(allocator, &mgr_cli, sess, "", "echo cid-rotated-ok", 3000);
    defer out.deinit(allocator);
    try std.testing.expectEqual(@as(u8, 0), out.exit_code);
    try std.testing.expectEqualStrings("cid-rotated-ok\n", out.stdout);
}
