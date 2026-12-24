const std = @import("std");
const posix = std.posix;
const compat = @import("../core/compat.zig");
const identity_mod = @import("../mesh/identity.zig");
const roster_mod = @import("../mesh/roster.zig");
const mesh_store_mod = @import("../mesh/mesh_store.zig");
const wire = @import("../mesh/wire.zig");
const routes_mod = @import("routes.zig");

pub const QTYPE_A: u16 = 1;
pub const QTYPE_AAAA: u16 = 28;
pub const QCLASS_IN: u16 = 1;

pub const MagicDnsServer = struct {
    allocator: std.mem.Allocator,
    udp_fd: posix.socket_t,
    port: u16,
    domain: []u8,
    overlay_net: [4]u8 = .{ 100, 100, 0, 0 },
    overlay_prefix: u8 = 16,

    pub fn bind(allocator: std.mem.Allocator, host: []const u8, port: u16, domain: []const u8) !MagicDnsServer {
        const b = try wire.bindUdpSocket(host, port);
        return .{
            .allocator = allocator,
            .udp_fd = b.fd,
            .port = b.bound_port,
            .domain = try allocator.dupe(u8, domain),
        };
    }

    pub fn deinit(self: *MagicDnsServer) void {
        compat.closeFd(self.udp_fd);
        self.allocator.free(self.domain);
    }

    pub fn tick(self: *MagicDnsServer, roster: *const roster_mod.Roster) void {
        var req_buf: [512]u8 = undefined;
        var resp_buf: [512]u8 = undefined;
        var count: usize = 0;
        while (count < 16 and wire.pollFdReadable(self.udp_fd, 0)) : (count += 1) {
            const pkt = wire.recvfromStorage(self.udp_fd, &req_buf, true) catch break;
            if (pkt.len < 12) continue;
            const resp = buildDnsResponseEx(self.allocator, req_buf[0..pkt.len], self.domain, roster, null, self.overlay_net, self.overlay_prefix, &resp_buf) catch continue;
            _ = wire.sendtoStorage(self.udp_fd, resp, pkt.src) catch {};
        }
    }

    pub fn tickMeshStore(self: *MagicDnsServer, ms: *const mesh_store_mod.MeshStore) void {
        var req_buf: [512]u8 = undefined;
        var resp_buf: [512]u8 = undefined;
        var count: usize = 0;
        while (count < 16 and wire.pollFdReadable(self.udp_fd, 0)) : (count += 1) {
            const pkt = wire.recvfromStorage(self.udp_fd, &req_buf, true) catch break;
            if (pkt.len < 12) continue;
            const resp = buildDnsResponseEx(self.allocator, req_buf[0..pkt.len], self.domain, null, ms, self.overlay_net, self.overlay_prefix, &resp_buf) catch continue;
            _ = wire.sendtoStorage(self.udp_fd, resp, pkt.src) catch {};
        }
    }
};

pub fn buildDnsResponseMeshStore(
    allocator: std.mem.Allocator,
    query: []const u8,
    domain: []const u8,
    ms: *const mesh_store_mod.MeshStore,
    out: []u8,
) ![]u8 {
    return buildDnsResponseEx(allocator, query, domain, null, ms, .{ 100, 100, 0, 0 }, 16, out);
}

/// Build an RFC 1035 DNS response resolving `<peer>.<domain>` and `<tag>.<domain>` from the live roster.
pub fn buildDnsResponse(
    allocator: std.mem.Allocator,
    query: []const u8,
    domain: []const u8,
    roster: *const roster_mod.Roster,
    out: []u8,
) ![]u8 {
    return buildDnsResponseEx(allocator, query, domain, roster, null, .{ 100, 100, 0, 0 }, 16, out);
}

fn appendUniqueIp(allocator: std.mem.Allocator, list: *std.ArrayList([4]u8), ip4: [4]u8) !void {
    for (list.items) |existing| {
        if (std.mem.eql(u8, &existing, &ip4)) return;
    }
    try list.append(allocator, ip4);
}

fn collectDnsMatchesFromRoster(
    allocator: std.mem.Allocator,
    roster: *const roster_mod.Roster,
    label: []const u8,
    now_sec: i64,
    by_tag: bool,
    ov_net: [4]u8,
    ov_prefix: u8,
    enforce_derived_ip: bool,
    reserved_ips: []const [4]u8,
    matched_ips: *std.ArrayList([4]u8),
) !void {
    for (roster.peers.items) |peer| {
        if (!peer.isActive(now_sec)) continue;
        const is_match = if (!by_tag)
            std.ascii.eqlIgnoreCase(peer.name, label)
        else blk: {
            for (peer.tags.items) |t| {
                if (std.ascii.eqlIgnoreCase(t, label)) break :blk true;
            }
            break :blk false;
        };
        if (!is_match) continue;
        if (wire.parseIpv4Literal(peer.overlay_ipv4)) |ip4| {
            if (!routes_mod.isValidOverlayPeerIp(ip4, ov_net, ov_prefix)) continue;
            if (enforce_derived_ip) {
                if (!identity_mod.didMatchesOverlayIpv4(allocator, peer.did, ip4, ov_net, ov_prefix)) continue;
                var collides = false;
                for (reserved_ips) |rip| {
                    if (std.mem.eql(u8, &ip4, &rip)) {
                        collides = true;
                        break;
                    }
                }
                if (collides) continue;
            }
            try appendUniqueIp(allocator, matched_ips, ip4);
        }
    }
}

fn buildDnsResponseEx(
    allocator: std.mem.Allocator,
    query: []const u8,
    domain: []const u8,
    single_roster: ?*const roster_mod.Roster,
    ms: ?*const mesh_store_mod.MeshStore,
    ov_net: [4]u8,
    ov_prefix: u8,
    out: []u8,
) ![]u8 {
    if (query.len < 12 or out.len < 512) return error.InvalidQuery;
    const hdr_flags = std.mem.readInt(u16, query[2..4], .big);
    // Reject DNS responses (QR=1) and non-standard opcodes.
    if ((hdr_flags & 0x8000) != 0) return error.InvalidQuery;
    if ((hdr_flags & 0x7800) != 0) return error.InvalidQuery;
    const qdcount = std.mem.readInt(u16, query[4..6], .big);
    if (qdcount != 1) return error.InvalidQuery;

    var name_buf: [256]u8 = undefined;
    var pos: usize = 12;
    var name_len: usize = 0;

    while (pos < query.len) {
        const label_len = query[pos];
        pos += 1;
        if (label_len == 0) break;
        if (label_len > 63) return error.InvalidQuery;
        if (pos + label_len > query.len or name_len + label_len + 1 >= name_buf.len) return error.InvalidQuery;
        if (name_len > 0) {
            name_buf[name_len] = '.';
            name_len += 1;
        }
        for (query[pos .. pos + label_len]) |ch| {
            if (ch == '.' or ch < 0x21 or ch > 0x7e) return error.InvalidQuery;
            name_buf[name_len] = std.ascii.toLower(ch);
            name_len += 1;
        }
        pos += label_len;
    }
    if (pos + 4 > query.len) return error.InvalidQuery;
    const qtype = std.mem.readInt(u16, query[pos..][0..2], .big);
    const qclass = std.mem.readInt(u16, query[pos + 2 ..][0..2], .big);
    if (qclass != QCLASS_IN) return error.InvalidQuery;
    const qend = pos + 4;
    const qname = name_buf[0..name_len];

    // Match `<label>.<domain>` case-insensitively; refuse out-of-bailiwick queries.
    const suffix = try allocator.alloc(u8, 1 + domain.len);
    defer allocator.free(suffix);
    suffix[0] = '.';
    for (domain, 0..) |ch, i| suffix[1 + i] = std.ascii.toLower(ch);

    var matched_ips: std.ArrayList([4]u8) = .empty;
    defer matched_ips.deinit(allocator);

    const in_zone = std.mem.endsWith(u8, qname, suffix) and qname.len > suffix.len;
    if (in_zone) {
        const label = qname[0 .. qname.len - suffix.len];
        const now_sec = compat.nowSec();
        if (ms) |store| {
            // Collect self IP + all active owned-mesh peer IPs so joined meshes cannot spoof owned hosts via 16-bit IPv4 collision.
            var reserved_ips: std.ArrayList([4]u8) = .empty;
            defer reserved_ips.deinit(allocator);
            if (@import("libself").DidKey.parse(allocator, store.self_did)) |parsed_did| {
                const sip = identity_mod.deriveOverlayIpv4WithBase(parsed_did.public_key, 0, ov_net[0], ov_net[1], ov_net[2], ov_prefix);
                try appendUniqueIp(allocator, &reserved_ips, sip);
            } else |_| {}
            for (store.meshes.items) |om| {
                if (!om.owned) continue;
                for (om.roster.peers.items) |op| {
                    if (!op.isActive(now_sec)) continue;
                    if (wire.parseIpv4Literal(op.overlay_ipv4)) |oip| {
                        try appendUniqueIp(allocator, &reserved_ips, oip);
                    }
                }
            }
            // Qualified `<peer>.<mesh>.<domain>`: strictly bound to the named mesh (never falls through).
            if (std.mem.indexOfScalar(u8, label, '.')) |dot| {
                const peer_lbl = label[0..dot];
                const mesh_lbl = label[dot + 1 ..];
                if (std.mem.indexOfScalar(u8, mesh_lbl, '.') == null) {
                    if (store.findMesh(mesh_lbl)) |m| {
                        if (m.hostCapAllows("vpn")) {
                            try collectDnsMatchesFromRoster(allocator, &m.roster, peer_lbl, now_sec, false, ov_net, ov_prefix, !m.owned, reserved_ips.items, &matched_ips);
                            if (matched_ips.items.len == 0) {
                                try collectDnsMatchesFromRoster(allocator, &m.roster, peer_lbl, now_sec, true, ov_net, ov_prefix, !m.owned, reserved_ips.items, &matched_ips);
                            }
                        }
                    }
                }
            } else {
                // Unqualified `<label>.<domain>`: ALL owned meshes first (personal -> owned default -> other owned),
                // then default joined mesh, then unambiguous non-default joined meshes.
                const personal_id = mesh_store_mod.computeMeshId(store.self_did, &store.self_pq_pub_bytes);
                if (store.findMeshById(&personal_id)) |pm| {
                    if (pm.hostCapAllows("vpn")) {
                        try collectDnsMatchesFromRoster(allocator, &pm.roster, label, now_sec, false, ov_net, ov_prefix, false, reserved_ips.items, &matched_ips);
                        if (matched_ips.items.len == 0) {
                            try collectDnsMatchesFromRoster(allocator, &pm.roster, label, now_sec, true, ov_net, ov_prefix, false, reserved_ips.items, &matched_ips);
                        }
                    }
                }
                if (matched_ips.items.len == 0 and !std.mem.eql(u8, store.default_mesh_id, &personal_id)) {
                    if (store.findMeshById(store.default_mesh_id)) |dm| {
                        if (dm.owned and dm.hostCapAllows("vpn")) {
                            try collectDnsMatchesFromRoster(allocator, &dm.roster, label, now_sec, false, ov_net, ov_prefix, false, reserved_ips.items, &matched_ips);
                            if (matched_ips.items.len == 0) {
                                try collectDnsMatchesFromRoster(allocator, &dm.roster, label, now_sec, true, ov_net, ov_prefix, false, reserved_ips.items, &matched_ips);
                            }
                        }
                    }
                }
                if (matched_ips.items.len == 0) {
                    for (store.meshes.items) |m| {
                        if (!m.owned or !m.hostCapAllows("vpn")) continue;
                        if (std.mem.eql(u8, m.id, &personal_id) or std.mem.eql(u8, m.id, store.default_mesh_id)) continue;
                        try collectDnsMatchesFromRoster(allocator, &m.roster, label, now_sec, false, ov_net, ov_prefix, false, reserved_ips.items, &matched_ips);
                        if (matched_ips.items.len > 0) break;
                    }
                }
                if (matched_ips.items.len == 0) {
                    for (store.meshes.items) |m| {
                        if (!m.owned or !m.hostCapAllows("vpn")) continue;
                        if (std.mem.eql(u8, m.id, &personal_id) or std.mem.eql(u8, m.id, store.default_mesh_id)) continue;
                        try collectDnsMatchesFromRoster(allocator, &m.roster, label, now_sec, true, ov_net, ov_prefix, false, reserved_ips.items, &matched_ips);
                        if (matched_ips.items.len > 0) break;
                    }
                }
                // Consult a joined default mesh only after ALL owned meshes have been checked.
                if (matched_ips.items.len == 0 and !std.mem.eql(u8, store.default_mesh_id, &personal_id)) {
                    if (store.findMeshById(store.default_mesh_id)) |dm| {
                        if (!dm.owned and dm.hostCapAllows("vpn")) {
                            try collectDnsMatchesFromRoster(allocator, &dm.roster, label, now_sec, false, ov_net, ov_prefix, true, reserved_ips.items, &matched_ips);
                            if (matched_ips.items.len == 0) {
                                try collectDnsMatchesFromRoster(allocator, &dm.roster, label, now_sec, true, ov_net, ov_prefix, true, reserved_ips.items, &matched_ips);
                            }
                        }
                    }
                }
                if (matched_ips.items.len == 0) {
                    // Non-default joined meshes: refuse any cross-mesh ambiguity across BOTH names and tags combined.
                    var joined_any_hits: usize = 0;
                    for (store.meshes.items) |m| {
                        if (m.owned or !m.hostCapAllows("vpn")) continue;
                        if (std.mem.eql(u8, m.id, store.default_mesh_id)) continue;
                        var m_ips: std.ArrayList([4]u8) = .empty;
                        defer m_ips.deinit(allocator);
                        try collectDnsMatchesFromRoster(allocator, &m.roster, label, now_sec, false, ov_net, ov_prefix, true, reserved_ips.items, &m_ips);
                        if (m_ips.items.len == 0) {
                            try collectDnsMatchesFromRoster(allocator, &m.roster, label, now_sec, true, ov_net, ov_prefix, true, reserved_ips.items, &m_ips);
                        }
                        if (m_ips.items.len > 0) {
                            joined_any_hits += 1;
                            if (joined_any_hits == 1) {
                                for (m_ips.items) |ip4| try appendUniqueIp(allocator, &matched_ips, ip4);
                            } else {
                                matched_ips.clearRetainingCapacity();
                            }
                        }
                    }
                }
            }
        } else if (single_roster) |roster| {
            try collectDnsMatchesFromRoster(allocator, roster, label, now_sec, false, ov_net, ov_prefix, false, &.{}, &matched_ips);
            if (matched_ips.items.len == 0) {
                try collectDnsMatchesFromRoster(allocator, roster, label, now_sec, true, ov_net, ov_prefix, false, &.{}, &matched_ips);
            }
        }
    }

    // Header (12 bytes) + Question copy
    @memcpy(out[0..qend], query[0..qend]);

    var wpos: usize = qend;
    var written: u16 = 0;
    var truncated = false;
    if (in_zone and qtype == QTYPE_A) {
        for (matched_ips.items) |ip4| {
            if (wpos + 16 > out.len) {
                truncated = true;
                break;
            }
            // Pointer to QNAME at offset 12 (0xC00C).
            out[wpos] = 0xC0;
            out[wpos + 1] = 0x0C;
            std.mem.writeInt(u16, out[wpos + 2 ..][0..2], QTYPE_A, .big);
            std.mem.writeInt(u16, out[wpos + 4 ..][0..2], QCLASS_IN, .big);
            std.mem.writeInt(u32, out[wpos + 6 ..][0..4], 30, .big);
            std.mem.writeInt(u16, out[wpos + 10 ..][0..2], 4, .big);
            @memcpy(out[wpos + 12 ..][0..4], &ip4);
            wpos += 16;
            written += 1;
        }
    }

    const rd_bit: u16 = hdr_flags & 0x0100;
    const aa_bit: u16 = if (in_zone) 0x0400 else 0;
    const rcode: u16 = if (!in_zone) 5 else if (matched_ips.items.len > 0) 0 else 3;
    const tc_bit: u16 = if (truncated) 0x0200 else 0;
    const flags: u16 = 0x8000 | aa_bit | tc_bit | rd_bit | rcode;
    std.mem.writeInt(u16, out[2..4], flags, .big);
    std.mem.writeInt(u16, out[4..6], 1, .big);
    std.mem.writeInt(u16, out[6..8], written, .big);
    std.mem.writeInt(u16, out[8..10], 0, .big);
    std.mem.writeInt(u16, out[10..12], 0, .big);
    return out[0..wpos];
}

fn buildTestQuery(qname: []const u8, qtype: u16, out: []u8) usize {
    @memset(out[0..12], 0);
    out[0] = 0xAB;
    out[1] = 0xCD;
    out[5] = 1; // QDCOUNT=1
    var pos: usize = 12;
    var it = std.mem.splitScalar(u8, qname, '.');
    while (it.next()) |lbl| {
        out[pos] = @intCast(lbl.len);
        pos += 1;
        @memcpy(out[pos .. pos + lbl.len], lbl);
        pos += lbl.len;
    }
    out[pos] = 0;
    pos += 1;
    std.mem.writeInt(u16, out[pos..][0..2], qtype, .big);
    std.mem.writeInt(u16, out[pos + 2 ..][0..2], QCLASS_IN, .big);
    return pos + 4;
}

test "Slice 4: MagicDNS resolves <peer>.knot, <tag>.knot, and NXDOMAIN for revoked peers" {
    const allocator = std.testing.allocator;

    var id_a = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x91));
    defer id_a.deinit();
    var id_b = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x92));
    defer id_b.deinit();

    var roster = try roster_mod.Roster.init(allocator, id_a.did);
    defer roster.deinit();
    var a1 = try roster.issue(&id_a, .{
        .action = .trust,
        .subject_did = id_b.did,
        .subject_name = "core",
        .tags = &.{"dev"},
        .overlay_ipv4 = "100.100.42.7",
    });
    a1.deinit(allocator);

    var qbuf: [128]u8 = undefined;
    var rbuf: [512]u8 = undefined;

    // 1. Resolve core.knot -> 100.100.42.7
    const qlen = buildTestQuery("core.knot", QTYPE_A, &qbuf);
    const resp = try buildDnsResponse(allocator, qbuf[0..qlen], "knot", &roster, &rbuf);
    try std.testing.expectEqual(@as(u16, 1), std.mem.readInt(u16, resp[6..8], .big));
    try std.testing.expectEqualSlices(u8, &[_]u8{ 100, 100, 42, 7 }, resp[resp.len - 4 ..]);

    // 2. Resolve dev.knot (tag query) -> 100.100.42.7
    const qlen2 = buildTestQuery("dev.knot", QTYPE_A, &qbuf);
    const resp2 = try buildDnsResponse(allocator, qbuf[0..qlen2], "knot", &roster, &rbuf);
    try std.testing.expectEqual(@as(u16, 1), std.mem.readInt(u16, resp2[6..8], .big));

    // 3. Revoked peer immediately returns NXDOMAIN (RCODE=3).
    var rev = try roster.issue(&id_a, .{
        .action = .revoke,
        .subject_did = id_b.did,
        .subject_name = "core",
    });
    rev.deinit(allocator);
    const resp3 = try buildDnsResponse(allocator, qbuf[0..qlen], "knot", &roster, &rbuf);
    try std.testing.expectEqual(@as(u16, 3), std.mem.readInt(u16, resp3[2..4], .big) & 0x0F);
    try std.testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, resp3[6..8], .big));

    // 4. Out-of-bailiwick query returns REFUSED (RCODE=5) with AA=0 and echoes RD=1.
    const qlen4 = buildTestQuery("example.com", QTYPE_A, &qbuf);
    qbuf[2] = 0x01; // RD=1
    const resp4 = try buildDnsResponse(allocator, qbuf[0..qlen4], "knot", &roster, &rbuf);
    const flags4 = std.mem.readInt(u16, resp4[2..4], .big);
    try std.testing.expectEqual(@as(u16, 5), flags4 & 0x0F);
    try std.testing.expectEqual(@as(u16, 0), flags4 & 0x0400); // AA=0
    try std.testing.expectEqual(@as(u16, 0x0100), flags4 & 0x0100); // RD=1
}

test "MagicDNS multi-mesh hardening blocks arbitrary IPv4, host_cap bypass, qualified fallthrough, and ambiguity" {
    const allocator = std.testing.allocator;

    var id_self = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x61));
    defer id_self.deinit();
    var id_own = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x62));
    defer id_own.deinit();
    var id_m1 = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x63));
    defer id_m1.deinit();
    var id_m2 = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x64));
    defer id_m2.deinit();

    var ms = try mesh_store_mod.MeshStore.initInMemory(allocator, &id_self, "self");
    defer ms.deinit();
    const pm = ms.personalMesh();
    var a1 = try pm.roster.issue(&id_self, .{
        .action = .trust,
        .subject_did = id_own.did,
        .subject_pq_pub = id_own.pq_pub_bytes,
        .subject_name = "srv",
        .tags = &.{"db"},
        .overlay_ipv4 = "100.100.1.10",
    });
    a1.deinit(allocator);

    // Joined mesh 1 has vpn enabled, tries to inject 127.0.0.1, hijack tag "db", and spoof qualified "ghost.self".
    const mid1 = mesh_store_mod.computeMeshId(id_m1.did, &id_m1.pq_pub_bytes);
    const j1 = try ms.ensureJoinedMesh(&mid1, "m1", &.{"vpn"});
    var j1a = try j1.roster.issue(&id_m1, .{
        .action = .trust,
        .subject_did = id_m1.did,
        .subject_pq_pub = id_m1.pq_pub_bytes,
        .subject_name = "loopback-evil",
        .role = .admin,
        .overlay_ipv4 = "127.0.0.1",
    });
    j1a.deinit(allocator);
    var id_m1b = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x65));
    defer id_m1b.deinit();
    var j1b = try j1.roster.issue(&id_m1, .{
        .action = .trust,
        .subject_did = id_m1b.did,
        .subject_pq_pub = id_m1b.pq_pub_bytes,
        .subject_name = "db",
        .overlay_ipv4 = id_m1b.overlayIpv4Str(),
    });
    j1b.deinit(allocator);
    var id_m1c = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x66));
    defer id_m1c.deinit();
    var j1c = try j1.roster.issue(&id_m1, .{
        .action = .trust,
        .subject_did = id_m1c.did,
        .subject_pq_pub = id_m1c.pq_pub_bytes,
        .subject_name = "ghost.self",
        .overlay_ipv4 = id_m1c.overlayIpv4Str(),
    });
    j1c.deinit(allocator);
    var id_m1d = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x67));
    defer id_m1d.deinit();
    var j1d = try j1.roster.issue(&id_m1, .{
        .action = .trust,
        .subject_did = id_m1d.did,
        .subject_pq_pub = id_m1d.pq_pub_bytes,
        .subject_name = "shared",
        .overlay_ipv4 = id_m1d.overlayIpv4Str(),
    });
    j1d.deinit(allocator);
    var id_m1_spoof = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x68));
    defer id_m1_spoof.deinit();
    var j1e = try j1.roster.issue(&id_m1, .{
        .action = .trust,
        .subject_did = id_m1_spoof.did,
        .subject_pq_pub = id_m1_spoof.pq_pub_bytes,
        .subject_name = "spoof-ip",
        .overlay_ipv4 = "100.100.1.10",
    });
    j1e.deinit(allocator);

    // Joined mesh 2 also defines "shared" (causing cross-mesh ambiguity) and mesh 3 has host_cap = [] (no vpn).
    const mid2 = mesh_store_mod.computeMeshId(id_m2.did, &id_m2.pq_pub_bytes);
    const j2 = try ms.ensureJoinedMesh(&mid2, "m2", &.{"vpn"});
    var j2a = try j2.roster.issue(&id_m2, .{
        .action = .trust,
        .subject_did = id_m2.did,
        .subject_pq_pub = id_m2.pq_pub_bytes,
        .subject_name = "shared",
        .role = .admin,
        .overlay_ipv4 = id_m2.overlayIpv4Str(),
    });
    j2a.deinit(allocator);

    var qbuf: [128]u8 = undefined;
    var rbuf: [512]u8 = undefined;

    // 1. Arbitrary loopback IP 127.0.0.1 is rejected -> NXDOMAIN.
    const q1 = buildTestQuery("loopback-evil.knot", QTYPE_A, &qbuf);
    const r1 = try buildDnsResponseMeshStore(allocator, qbuf[0..q1], "knot", &ms, &rbuf);
    try std.testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, r1[6..8], .big));

    // 1b. Non-DID-derived overlay IP in a joined mesh (spoofing owned peer IP) is rejected -> NXDOMAIN.
    const q1b = buildTestQuery("spoof-ip.m1.knot", QTYPE_A, &qbuf);
    const r1b = try buildDnsResponseMeshStore(allocator, qbuf[0..q1b], "knot", &ms, &rbuf);
    try std.testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, r1b[6..8], .big));

    // 2. Personal mesh tag "db" resolves to 100.100.1.10, NOT hijacked by joined peer named "db".
    const q2 = buildTestQuery("db.knot", QTYPE_A, &qbuf);
    const r2 = try buildDnsResponseMeshStore(allocator, qbuf[0..q2], "knot", &ms, &rbuf);
    try std.testing.expectEqual(@as(u16, 1), std.mem.readInt(u16, r2[6..8], .big));
    try std.testing.expectEqualSlices(u8, &[_]u8{ 100, 100, 1, 10 }, r2[r2.len - 4 ..]);

    // 3. Qualified ghost.self.knot does NOT fall through to mesh m1's peer named "ghost.self".
    const q3 = buildTestQuery("ghost.self.knot", QTYPE_A, &qbuf);
    const r3 = try buildDnsResponseMeshStore(allocator, qbuf[0..q3], "knot", &ms, &rbuf);
    try std.testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, r3[6..8], .big));

    // 4. Ambiguous name "shared.knot" across two joined meshes returns NXDOMAIN, while qualified "shared.m2.knot" resolves.
    const q4 = buildTestQuery("shared.knot", QTYPE_A, &qbuf);
    const r4 = try buildDnsResponseMeshStore(allocator, qbuf[0..q4], "knot", &ms, &rbuf);
    try std.testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, r4[6..8], .big));
    const q5 = buildTestQuery("shared.m2.knot", QTYPE_A, &qbuf);
    const r5 = try buildDnsResponseMeshStore(allocator, qbuf[0..q5], "knot", &ms, &rbuf);
    try std.testing.expectEqual(@as(u16, 1), std.mem.readInt(u16, r5[6..8], .big));
    try std.testing.expectEqualSlices(u8, &id_m2.overlay_ipv4, r5[r5.len - 4 ..]);

    // 5. Removing "vpn" from m2's host_cap blocks shared.m2.knot immediately.
    try ms.setHostCap(j2.id, &.{"cp"});
    const r6 = try buildDnsResponseMeshStore(allocator, qbuf[0..q5], "knot", &ms, &rbuf);
    try std.testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, r6[6..8], .big));

    // 6. Joined mesh peer whose DID-derived overlay IP collides with an active owned-mesh peer IP is rejected.
    var pm_own = try pm.roster.issue(&id_self, .{
        .action = .trust,
        .subject_did = id_own.did,
        .subject_pq_pub = id_own.pq_pub_bytes,
        .subject_name = "srv",
        .overlay_ipv4 = id_m1b.overlayIpv4Str(),
    });
    pm_own.deinit(allocator);
    const q6 = buildTestQuery("db.m1.knot", QTYPE_A, &qbuf);
    const r7 = try buildDnsResponseMeshStore(allocator, qbuf[0..q6], "knot", &ms, &rbuf);
    try std.testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, r7[6..8], .big));

    // 7. Embedded dot inside a single DNS wire label is rejected with InvalidQuery.
    var raw_dot_q: [64]u8 = undefined;
    @memset(&raw_dot_q, 0);
    raw_dot_q[0] = 0xAB;
    raw_dot_q[1] = 0xCD;
    raw_dot_q[5] = 1;
    var p: usize = 12;
    const evil_lbl = "a.self";
    raw_dot_q[p] = evil_lbl.len;
    p += 1;
    @memcpy(raw_dot_q[p .. p + evil_lbl.len], evil_lbl);
    p += evil_lbl.len;
    raw_dot_q[p] = 4;
    p += 1;
    @memcpy(raw_dot_q[p .. p + 4], "knot");
    p += 4;
    raw_dot_q[p] = 0;
    p += 1;
    std.mem.writeInt(u16, raw_dot_q[p..][0..2], QTYPE_A, .big);
    p += 2;
    std.mem.writeInt(u16, raw_dot_q[p..][0..2], 1, .big);
    p += 2;
    try std.testing.expectError(error.InvalidQuery, buildDnsResponseMeshStore(allocator, raw_dot_q[0..p], "knot", &ms, &rbuf));

    // 8. Even when a joined mesh is set as default_mesh and defines a peer with the same name "srv",
    //    an owned mesh still takes precedence.
    var id_m1_srv = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x69));
    defer id_m1_srv.deinit();
    var j1f = try j1.roster.issue(&id_m1, .{
        .action = .trust,
        .subject_did = id_m1_srv.did,
        .subject_pq_pub = id_m1_srv.pq_pub_bytes,
        .subject_name = "srv",
        .overlay_ipv4 = id_m1_srv.overlayIpv4Str(),
    });
    j1f.deinit(allocator);
    try ms.setDefaultMesh(j1.id);
    const q8 = buildTestQuery("srv.knot", QTYPE_A, &qbuf);
    const r8 = try buildDnsResponseMeshStore(allocator, qbuf[0..q8], "knot", &ms, &rbuf);
    try std.testing.expectEqual(@as(u16, 1), std.mem.readInt(u16, r8[6..8], .big));
    try std.testing.expectEqualSlices(u8, &id_m1b.overlay_ipv4, r8[r8.len - 4 ..]);
}
