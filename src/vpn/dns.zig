const std = @import("std");
const posix = std.posix;
const compat = @import("../core/compat.zig");
const roster_mod = @import("../mesh/roster.zig");
const wire = @import("../mesh/wire.zig");

pub const QTYPE_A: u16 = 1;
pub const QTYPE_AAAA: u16 = 28;
pub const QCLASS_IN: u16 = 1;

pub const MagicDnsServer = struct {
    allocator: std.mem.Allocator,
    udp_fd: posix.socket_t,
    port: u16,
    domain: []u8,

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
            const resp = buildDnsResponse(self.allocator, req_buf[0..pkt.len], self.domain, roster, &resp_buf) catch continue;
            _ = wire.sendtoStorage(self.udp_fd, resp, pkt.src) catch {};
        }
    }
};

/// Build an RFC 1035 DNS response resolving `<peer>.<domain>` and `<tag>.<domain>` from the live roster.
pub fn buildDnsResponse(
    allocator: std.mem.Allocator,
    query: []const u8,
    domain: []const u8,
    roster: *const roster_mod.Roster,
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
        // Prefer exact peer-name matches before falling back to tag group matches.
        for (roster.peers.items) |peer| {
            if (!peer.isActive(now_sec)) continue;
            if (std.ascii.eqlIgnoreCase(peer.name, label)) {
                if (wire.parseIpv4Literal(peer.overlay_ipv4)) |ip4| {
                    try matched_ips.append(allocator, ip4);
                }
            }
        }
        if (matched_ips.items.len == 0) {
            for (roster.peers.items) |peer| {
                if (!peer.isActive(now_sec)) continue;
                var tag_hit = false;
                for (peer.tags.items) |t| {
                    if (std.ascii.eqlIgnoreCase(t, label)) {
                        tag_hit = true;
                        break;
                    }
                }
                if (tag_hit) {
                    if (wire.parseIpv4Literal(peer.overlay_ipv4)) |ip4| {
                        try matched_ips.append(allocator, ip4);
                    }
                }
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
    const identity_mod = @import("../mesh/identity.zig");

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
