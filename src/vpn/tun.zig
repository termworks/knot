const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;
const libvine = @import("libvine");
const compat = @import("../core/compat.zig");
const identity_mod = @import("../mesh/identity.zig");
const roster_mod = @import("../mesh/roster.zig");
const invite_mod = @import("../mesh/invite.zig");
const config_mod = @import("../core/lua/config.zig");
const wire = @import("../mesh/wire.zig");
const qs = @import("../mesh/quic_session.zig");
const peer_mgr = @import("../mesh/peer_mgr.zig");
const routes_mod = @import("routes.zig");

const TUNSETIFF: u32 = 0x400454ca;
const SIOCSIFMTU: u32 = 0x8922;
const IFF_TUN: u16 = 0x0001;
const IFF_NO_PI: u16 = 0x1000;

const TunIfreqData = extern union {
    flags: u16,
    mtu: i32,
    padding: [24]u8,
};

const TunIfreq = extern struct {
    name: [16]u8,
    data: TunIfreqData,
};

pub const VpnEngine = struct {
    allocator: std.mem.Allocator,
    tun: libvine.linux.tun.TunDevice,
    routes: routes_mod.RouteTable,
    local_ipv4: ?[4]u8 = null,
    current_mtu: u16 = 1280,
    active: bool = false,
    // Captured packets in stub mode for rootless unit/integration tests.
    stub_delivered: std.ArrayList([]u8) = .empty,

    pub fn initStub(allocator: std.mem.Allocator) VpnEngine {
        return .{
            .allocator = allocator,
            .tun = libvine.linux.tun.TunDevice.openStub(),
            .routes = routes_mod.RouteTable.init(allocator),
            .active = true,
        };
    }

    // Open a real Linux TUN interface named `ifname` (requires CAP_NET_ADMIN) and configure IPv4/MTU/UP.
    pub fn initLive(allocator: std.mem.Allocator, ifname: []const u8, local_ipv4: [4]u8, prefix_len: u8) !VpnEngine {
        if (prefix_len == 0 or prefix_len > 32) return error.InvalidPrefix;
        const open_rc = linux.open("/dev/net/tun", .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0);
        const fd: i32 = switch (linux.errno(open_rc)) {
            .SUCCESS => @intCast(open_rc),
            .NOENT => return error.TunUnavailable,
            .ACCES, .PERM => return error.PermissionDenied,
            else => return error.TunOpenFailed,
        };
        errdefer _ = linux.close(fd);

        var ifr: TunIfreq = std.mem.zeroes(TunIfreq);
        const n = @min(ifname.len, 15);
        @memcpy(ifr.name[0..n], ifname[0..n]);
        ifr.data = .{ .flags = IFF_TUN | IFF_NO_PI };
        const ioctl_rc = linux.ioctl(fd, TUNSETIFF, @intFromPtr(&ifr));
        if (@as(isize, @bitCast(ioctl_rc)) < 0) return error.TunSetIffFailed;

        var tun = libvine.linux.tun.TunDevice{
            .fd = fd,
            .ifname = ifr.name,
            .live = true,
        };
        tun.applyConfig(.{
            .ifname = ifr.name,
            .local_address = libvine.core.types.VineAddress.init(local_ipv4),
            .prefix_len = prefix_len,
            .mtu = 1280,
        });

        const cur = linux.fcntl(tun.fd, posix.F.GETFL, @as(usize, 0));
        if (linux.errno(cur) == .SUCCESS) {
            _ = linux.fcntl(tun.fd, posix.F.SETFL, cur | 0o4000);
        }

        // Drop CAP_NET_ADMIN immediately after configuring TUN; retain UID-switch caps if running as UID 0.
        if (compat.getUid() == 0 or linux.geteuid() == 0) {
            compat.dropCapsKeepUidSwitch();
        } else {
            compat.dropAllCaps();
        }

        var routes = routes_mod.RouteTable.init(allocator);
        routes.local_ipv4 = local_ipv4;
        routes.local_overlay_net = local_ipv4;
        routes.local_overlay_prefix = prefix_len;

        return .{
            .allocator = allocator,
            .tun = tun,
            .routes = routes,
            .local_ipv4 = local_ipv4,
            .active = true,
        };
    }

    pub fn ifnameSlice(self: *const VpnEngine) []const u8 {
        return std.mem.sliceTo(&self.tun.ifname, 0);
    }

    pub fn deinit(self: *VpnEngine) void {
        for (self.stub_delivered.items) |pkt| self.allocator.free(pkt);
        self.stub_delivered.deinit(self.allocator);
        self.routes.deinit();
        self.tun.close();
    }

    pub fn syncRoutes(self: *VpnEngine, roster: *const roster_mod.Roster, self_did: []const u8) !void {
        try self.routes.rebuildFromRoster(roster, self_did);
    }

    pub fn syncRoutesFromMgr(self: *VpnEngine, mgr: *const peer_mgr.PeerManager) !void {
        if (self.routes.local_ipv4 == null) {
            self.routes.local_ipv4 = self.local_ipv4 orelse mgr.identity.overlay_ipv4;
        }
        if (mgr.mesh_store) |ms| {
            try self.routes.rebuildFromMeshStore(ms, mgr.identity.did);
        } else {
            try self.routes.rebuildFromRoster(mgr.roster, mgr.identity.did);
        }
    }

    /// Raise or lower TUN interface MTU dynamically based on DPLPMTUD across live peer sessions.
    pub fn syncMtuFromMgr(self: *VpnEngine, mgr: *const peer_mgr.PeerManager) void {
        if (!self.active) return;
        var min_pmtu: usize = 0;
        var it = mgr.sessions.valueIterator();
        while (it.next()) |sp| {
            const s = sp.*;
            const m: usize = if (!s.quic_v2_active or s.path == .relay) 1280 else s.transport.currentMtu();
            if (min_pmtu == 0 or m < min_pmtu) min_pmtu = m;
        }
        if (min_pmtu == 0) return;
        const target: u16 = if (min_pmtu <= 1400)
            1280
        else
            @intCast(@min(@as(usize, 8800), @max(@as(usize, 1280), min_pmtu - 120)));
        if (target == self.current_mtu) return;
        if (self.tun.live) {
            const sock_rc = linux.socket(posix.AF.INET, posix.SOCK.DGRAM | posix.SOCK.CLOEXEC, 0);
            if (linux.errno(sock_rc) != .SUCCESS) return;
            const sfd: posix.fd_t = @intCast(sock_rc);
            defer compat.closeFd(sfd);
            var ifr: TunIfreq = std.mem.zeroes(TunIfreq);
            ifr.name = self.tun.ifname;
            ifr.data = .{ .mtu = @intCast(target) };
            if (linux.errno(linux.ioctl(sfd, SIOCSIFMTU, @intFromPtr(&ifr))) != .SUCCESS) return;
        }
        self.current_mtu = target;
    }

    /// Encapsulate an IPv4 packet into QUIC DATAGRAM 0x01 and send to the matching peer.
    pub fn routeOutboundPacket(self: *VpnEngine, mgr: *peer_mgr.PeerManager, ip_packet: []const u8) !bool {
        if (!self.active) return false;
        const valid = libvine.data.packet_codec.decode(ip_packet) catch return false;
        if (valid.len < 20 or (valid[0] >> 4) != 4) return false;
        const dst_ip: [4]u8 = valid[16..20].*;
        const route = self.routes.lookupRoute(dst_ip) orelse return false;
        const sess = mgr.findSessionByDid(route.peer_did) orelse return false;
        if (sess.isIntroSession()) return false;

        if (mgr.mesh_store) |ms| {
            const mid = route.mesh_id orelse return false;
            const m = ms.findMeshById(mid) orelse return false;
            if (!m.hostCapAllows("vpn")) return false;
            const p = m.roster.findPeerByDid(route.peer_did) orelse return false;
            if (!p.isActive(compat.nowSec())) return false;
            if (sess.has_peer_pq_pub and !p.matchesPqPub(sess.peer_pq_pub)) return false;
            if (!m.roster.evaluateAccess(mgr.config, mgr.identity.did, route.peer_did, "vpn").allowed) return false;
        } else {
            if (!mgr.allowsOutbound(route.peer_did, "vpn")) return false;
        }

        var dgram_buf: [9000]u8 = undefined;
        if (1 + valid.len > dgram_buf.len) return error.PacketTooLarge;
        dgram_buf[0] = @backingInt(wire.DatagramKind.vpn);
        @memcpy(dgram_buf[1 .. 1 + valid.len], valid);
        try sess.sendDatagram(dgram_buf[0 .. 1 + valid.len]);
        return true;
    }

    /// Pump ready packets from the live TUN device into QUIC DATAGRAM 0x01 frames.
    pub fn pumpTunOutbound(self: *VpnEngine, mgr: *peer_mgr.PeerManager) void {
        if (!self.active or !self.tun.live or self.tun.fd < 0) return;
        var buf: [9000]u8 = undefined;
        var count: usize = 0;
        while (count < 64) : (count += 1) {
            const rc = linux.read(self.tun.fd, &buf, buf.len);
            const e = linux.errno(rc);
            if (e == .AGAIN or e == .INTR) break;
            if (e != .SUCCESS or rc == 0) break;
            _ = self.routeOutboundPacket(mgr, buf[0..rc]) catch {};
        }
    }

    /// Deliver an inbound QUIC DATAGRAM 0x01 IPv4 packet after cryptokey source-IP verification.
    pub fn handleInboundPacket(self: *VpnEngine, mgr: *peer_mgr.PeerManager, session: *qs.PeerSession, ip_packet: []const u8) void {
        if (!self.active) return;
        if (session.isIntroSession()) return;
        const valid = libvine.data.packet_codec.decode(ip_packet) catch return;
        if (valid.len < 20 or (valid[0] >> 4) != 4 or (valid[0] & 0x0F) != 5) return;
        const total_len: usize = std.mem.readInt(u16, valid[2..4], .big);
        if (total_len < 20 or total_len > valid.len) return;
        const pkt = valid[0..total_len];
        if (pkt[8] == 0) return;

        const src_ip: [4]u8 = pkt[12..16].*;
        const dst_ip: [4]u8 = pkt[16..20].*;
        if (isMartianIpv4(src_ip) or isMartianIpv4(dst_ip)) return;

        // Verify source IP owns the longest-prefix-match route for this authenticated peer and its owning mesh allows vpn.
        const src_route = self.routes.lookupRoute(src_ip) orelse return;
        if (!std.mem.eql(u8, src_route.peer_did, session.peer_did)) return;
        if (src_route.is_exit) {
            if (isOverlayOrPrivateIpv4(src_ip, self.routes.local_overlay_net, self.routes.local_overlay_prefix)) return;
        }
        var src_mesh_owned = true;
        if (mgr.mesh_store) |ms| {
            const mid = src_route.mesh_id orelse return;
            const m = ms.findMeshById(mid) orelse return;
            src_mesh_owned = m.owned;
            const pq_opt: ?[qs.PQ_PUB_LEN]u8 = if (session.has_peer_pq_pub) session.peer_pq_pub else null;
            if (!ms.evaluateInboundInMeshForPq(mgr.config, m, session.peer_did, pq_opt, "vpn").allowed) return;
        } else {
            if (!mgr.allowsInbound(session.peer_did, "vpn")) return;
        }

        const local_ip: [4]u8 = self.local_ipv4 orelse blk: {
            if (mgr.findPeerByDid(mgr.identity.did)) |me| {
                if (wire.parseIpv4Literal(me.overlay_ipv4)) |lip| break :blk lip;
            }
            break :blk mgr.identity.overlay_ipv4;
        };
        if (std.mem.eql(u8, &src_ip, &local_ip)) return;
        if (!std.mem.eql(u8, &dst_ip, &local_ip)) {
            // Only owned meshes may forward traffic beyond this host's local overlay IP.
            if (!src_mesh_owned) return;
            const matched_subnet = routes_mod.matchesAnySubnet(dst_ip, mgr.config.vpn.subnets.items);
            if (!mgr.config.vpn.exit_node and !matched_subnet) return;
            if (isCgnatOrOverlayIpv4(dst_ip, self.routes.local_overlay_net, self.routes.local_overlay_prefix)) return;
            if (!matched_subnet and isPrivateLanIpv4(dst_ip)) return;
            if (self.routes.lookupRoute(dst_ip)) |dst_route| {
                if (std.mem.eql(u8, dst_route.peer_did, session.peer_did)) return;
                if (src_route.mesh_id != null and dst_route.mesh_id != null and !std.mem.eql(u8, src_route.mesh_id.?, dst_route.mesh_id.?)) return;
            }
        }

        if (self.tun.live and self.tun.fd >= 0) {
            _ = linux.write(self.tun.fd, pkt.ptr, pkt.len);
        } else {
            if (self.allocator.dupe(u8, pkt)) |copy| {
                self.stub_delivered.append(self.allocator, copy) catch self.allocator.free(copy);
            } else |_| {}
        }
    }
};

fn isMartianIpv4(ip: [4]u8) bool {
    if (ip[0] == 0 or ip[0] == 127 or ip[0] >= 224) return true;
    if (ip[0] == 169 and ip[1] == 254) return true;
    if (ip[0] == 192 and ip[1] == 0 and ip[2] == 0) return true;
    return false;
}

fn isPrivateLanIpv4(ip: [4]u8) bool {
    if (ip[0] == 10) return true;
    if (ip[0] == 172 and (ip[1] >= 16 and ip[1] <= 31)) return true;
    if (ip[0] == 192 and ip[1] == 168) return true;
    if (ip[0] == 198 and (ip[1] == 18 or ip[1] == 19)) return true;
    return false;
}

fn isCgnatOrOverlayIpv4(ip: [4]u8, ov_net: [4]u8, ov_prefix: u8) bool {
    if (ip[0] == 100 and (ip[1] & 0xC0) == 64) return true;
    if (ov_prefix == 0) return false;
    const mask: u32 = if (ov_prefix >= 32) 0xFFFFFFFF else (@as(u32, 0xFFFFFFFF) << @intCast(32 - ov_prefix));
    const ip_u = std.mem.readInt(u32, &ip, .big);
    const net_u = std.mem.readInt(u32, &ov_net, .big);
    return (ip_u & mask) == (net_u & mask);
}

fn isOverlayOrPrivateIpv4(ip: [4]u8, ov_net: [4]u8, ov_prefix: u8) bool {
    return isCgnatOrOverlayIpv4(ip, ov_net, ov_prefix) or isPrivateLanIpv4(ip);
}

fn buildTestIpv4Packet(src: [4]u8, dst: [4]u8, payload: []const u8, out: []u8) []u8 {
    const total: u16 = @intCast(20 + payload.len);
    @memset(out[0..20], 0);
    out[0] = 0x45; // IPv4, IHL=5 (20 bytes)
    std.mem.writeInt(u16, out[2..4], total, .big);
    out[8] = 64; // TTL
    out[9] = 17; // UDP
    @memcpy(out[12..16], &src);
    @memcpy(out[16..20], &dst);
    @memcpy(out[20..total], payload);
    return out[0..total];
}

test "Slice 4: libvine TUN <-> RFC 9221 QUIC DATAGRAM 0x01 two-node loopback" {
    const allocator = std.testing.allocator;

    var id_a = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x81));
    defer id_a.deinit();
    var id_b = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x82));
    defer id_b.deinit();

    var cfg_a = config_mod.Config{
        .allocator = allocator,
        .node_name = try allocator.dupe(u8, "tron"),
        .node_role = .admin,
        .listen = try allocator.dupe(u8, "127.0.0.1:0"),
        .vpn = .{ .enable = true, .interface = try allocator.dupe(u8, "knot0"), .dns_domain = try allocator.dupe(u8, "knot") },
    };
    defer cfg_a.deinit();
    var cfg_b = config_mod.Config{
        .allocator = allocator,
        .node_name = try allocator.dupe(u8, "core"),
        .node_role = .admin,
        .listen = try allocator.dupe(u8, "127.0.0.1:0"),
        .vpn = .{ .enable = true, .interface = try allocator.dupe(u8, "knot0"), .dns_domain = try allocator.dupe(u8, "knot") },
    };
    defer cfg_b.deinit();

    var roster_a = try roster_mod.Roster.init(allocator, id_a.did);
    defer roster_a.deinit();
    var att_b = try roster_a.issue(&id_a, .{
        .action = .trust,
        .subject_did = id_b.did,
        .subject_pq_pub = id_b.pq_pub_bytes,
        .subject_name = "core",
        .role = .admin,
        .overlay_ipv4 = "100.100.2.2",
    });
    att_b.deinit(allocator);
    var att_a = try roster_a.issue(&id_a, .{
        .action = .trust,
        .subject_did = id_a.did,
        .subject_pq_pub = id_a.pq_pub_bytes,
        .subject_name = "tron",
        .role = .admin,
        .overlay_ipv4 = "100.100.1.1",
    });
    att_a.deinit(allocator);

    var roster_b = try roster_mod.Roster.init(allocator, id_b.did);
    defer roster_b.deinit();
    const rjson = try roster_a.toJson(allocator);
    defer allocator.free(rjson);
    var mr = try roster_b.mergeJson(rjson, true);
    for (mr.revoked_dids.items) |d| allocator.free(d);
    mr.revoked_dids.deinit(allocator);

    var inv_a = invite_mod.InviteStore.init(allocator);
    defer inv_a.deinit();
    var inv_b = invite_mod.InviteStore.init(allocator);
    defer inv_b.deinit();

    var mgr_a = try peer_mgr.PeerManager.init(allocator, &id_a, &cfg_a, &roster_a, &inv_a, "127.0.0.1:0");
    defer mgr_a.deinit();
    var mgr_b = try peer_mgr.PeerManager.init(allocator, &id_b, &cfg_b, &roster_b, &inv_b, "127.0.0.1:0");
    defer mgr_b.deinit();

    var vpn_a = VpnEngine.initStub(allocator);
    defer vpn_a.deinit();
    try vpn_a.syncRoutes(&roster_a, id_a.did);

    var vpn_b = VpnEngine.initStub(allocator);
    defer vpn_b.deinit();
    try vpn_b.syncRoutes(&roster_b, id_b.did);

    const DgramBridge = struct {
        vpn: *VpnEngine,
        mgr: *peer_mgr.PeerManager,
        fn onDgram(ctx: ?*anyopaque, sess: *qs.PeerSession, kind: wire.DatagramKind, payload: []const u8) void {
            if (kind != .vpn) return;
            const self: *@This() = @ptrCast(@alignCast(ctx orelse return));
            self.vpn.handleInboundPacket(self.mgr, sess, payload);
        }
    };
    var bridge_b = DgramBridge{ .vpn = &vpn_b, .mgr = &mgr_b };
    mgr_b.hook_ctx = &bridge_b;
    mgr_b.on_datagram = DgramBridge.onDgram;

    var stop_b = std.atomic.Value(bool).init(false);
    const LoopB = struct {
        mgr: *peer_mgr.PeerManager,
        stop: *std.atomic.Value(bool),
        fn run(ctx: *@This()) void {
            while (!ctx.stop.load(.acquire)) ctx.mgr.tick(5) catch {};
        }
    };
    var lb = LoopB{ .mgr = &mgr_b, .stop = &stop_b };
    const th_b = try std.Thread.spawn(.{}, LoopB.run, .{&lb});
    defer {
        stop_b.store(true, .release);
        th_b.join();
    }

    const addr_b = try std.fmt.allocPrint(allocator, "127.0.0.1:{d}", .{mgr_b.bound_port});
    defer allocator.free(addr_b);
    _ = try mgr_a.dial(addr_b, null, 2000);

    var pkt_buf: [128]u8 = undefined;
    const ip_pkt = buildTestIpv4Packet(.{ 100, 100, 1, 1 }, .{ 100, 100, 2, 2 }, "ping-over-libvine", &pkt_buf);
    const sent = try vpn_a.routeOutboundPacket(&mgr_a, ip_pkt);
    try std.testing.expect(sent);

    for (0..50) |_| {
        if (vpn_b.stub_delivered.items.len > 0) break;
        compat.sleepMs(10);
    }
    try std.testing.expectEqual(@as(usize, 1), vpn_b.stub_delivered.items.len);
    try std.testing.expectEqualSlices(u8, ip_pkt, vpn_b.stub_delivered.items[0]);
}
