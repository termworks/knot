const std = @import("std");
const libvine = @import("libvine");
const compat = @import("../core/compat.zig");
const roster_mod = @import("../mesh/roster.zig");
const wire = @import("../mesh/wire.zig");

pub const RouteEntry = struct {
    prefix: libvine.core.types.VinePrefix,
    peer_did: []u8,
    peer_name: []u8,
    is_exit: bool = false,

    pub fn deinit(self: *RouteEntry, allocator: std.mem.Allocator) void {
        allocator.free(self.peer_did);
        allocator.free(self.peer_name);
    }
};

pub const RouteTable = struct {
    allocator: std.mem.Allocator,
    entries: std.ArrayList(RouteEntry) = .empty,
    exit_peer_did: ?[]u8 = null,
    local_overlay_net: [4]u8 = .{ 100, 100, 0, 0 },
    local_overlay_prefix: u8 = 16,

    pub fn init(allocator: std.mem.Allocator) RouteTable {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *RouteTable) void {
        for (self.entries.items) |*e| e.deinit(self.allocator);
        self.entries.deinit(self.allocator);
        if (self.exit_peer_did) |d| self.allocator.free(d);
    }

    pub fn setExitNode(self: *RouteTable, peer_did: ?[]const u8) !void {
        if (self.exit_peer_did) |d| self.allocator.free(d);
        self.exit_peer_did = if (peer_did) |d| try self.allocator.dupe(u8, d) else null;
    }

    /// Rebuild overlay /32 routes, advertised subnet routes, and optional exit default route from signed roster.
    pub fn rebuildFromRoster(self: *RouteTable, roster: *const roster_mod.Roster, self_did: []const u8) !void {
        for (self.entries.items) |*e| e.deinit(self.allocator);
        self.entries.clearRetainingCapacity();

        const now_sec = compat.nowSec();
        for (roster.peers.items) |peer| {
            if (!peer.isActive(now_sec)) continue;
            if (std.mem.eql(u8, peer.did, self_did)) continue;

            // Peer's deterministic overlay /32 route (must be inside local overlay CIDR, non-martian, and non-duplicate).
            if (wire.parseIpv4Literal(peer.overlay_ipv4)) |ip4| {
                if (isValidOverlayPeerIp(ip4, self.local_overlay_net, self.local_overlay_prefix) and !self.hasHostRoute(ip4)) {
                    try self.entries.append(self.allocator, .{
                        .prefix = .{
                            .network = libvine.core.types.VineAddress.init(ip4),
                            .prefix_len = 32,
                        },
                        .peer_did = try self.allocator.dupe(u8, peer.did),
                        .peer_name = try self.allocator.dupe(u8, peer.name),
                    });
                }
            }

            // Peer's signed advertised subnet CIDRs (rejecting catch-alls, martians, and overlay hijacks).
            for (peer.subnets.items) |cidr| {
                const parsed = libvine.core.types.VinePrefix.parse(cidr) catch continue;
                if (!isSafeSubnetPrefixForOverlay(parsed, self.local_overlay_net, self.local_overlay_prefix)) continue;
                try self.entries.append(self.allocator, .{
                    .prefix = parsed,
                    .peer_did = try self.allocator.dupe(u8, peer.did),
                    .peer_name = try self.allocator.dupe(u8, peer.name),
                });
            }

            // Default route (0.0.0.0/0) if selected as exit node and peer advertises exit_node.
            if (self.exit_peer_did) |ex_did| {
                if (peer.exit_node and std.mem.eql(u8, peer.did, ex_did)) {
                    try self.entries.append(self.allocator, .{
                        .prefix = .{
                            .network = libvine.core.types.VineAddress.init(.{ 0, 0, 0, 0 }),
                            .prefix_len = 0,
                        },
                        .peer_did = try self.allocator.dupe(u8, peer.did),
                        .peer_name = try self.allocator.dupe(u8, peer.name),
                        .is_exit = true,
                    });
                }
            }
        }
    }

    /// Longest-prefix-match lookup for an IPv4 destination address.
    pub fn lookupIpv4(self: *const RouteTable, dst: [4]u8) ?[]const u8 {
        var best_did: ?[]const u8 = null;
        var best_len: i16 = -1;
        const dst_u32 = ipv4ToU32(dst);

        for (self.entries.items) |entry| {
            if (prefixMatches(entry.prefix.network.octets, entry.prefix.prefix_len, dst_u32)) {
                const plen: i16 = @intCast(entry.prefix.prefix_len);
                if (plen > best_len) {
                    best_len = plen;
                    best_did = entry.peer_did;
                }
            }
        }
        return best_did;
    }
    // Strict longest-prefix-match reverse-path verification prevents coarser routes from spoofing /32 peers.
    pub fn isAllowedSourceForPeer(self: *const RouteTable, src: [4]u8, peer_did: []const u8) bool {
        const owner = self.lookupIpv4(src) orelse return false;
        return std.mem.eql(u8, owner, peer_did);
    }

    fn hasHostRoute(self: *const RouteTable, ip: [4]u8) bool {
        for (self.entries.items) |e| {
            if (e.prefix.prefix_len == 32 and std.mem.eql(u8, &e.prefix.network.octets, &ip)) return true;
        }
        return false;
    }
};

pub fn isValidOverlayPeerIp(ip: [4]u8, ov_net: [4]u8, ov_len: u8) bool {
    if (ip[0] == 0 or ip[0] == 127 or ip[0] >= 224) return false;
    if (ip[0] == 169 and ip[1] == 254) return false;
    if (ov_len == 0 or ov_len > 32) return false;
    return prefixMatches(ov_net, ov_len, ipv4ToU32(ip));
}

pub fn matchesAnySubnet(ip: [4]u8, subnets: []const []u8) bool {
    const dst = ipv4ToU32(ip);
    for (subnets) |cidr| {
        const parsed = libvine.core.types.VinePrefix.parse(cidr) catch continue;
        if (parsed.prefix_len == 0 or parsed.prefix_len > 32) continue;
        if (prefixMatches(parsed.network.octets, parsed.prefix_len, dst)) return true;
    }
    return false;
}

fn prefixMask(prefix_len: u8) u32 {
    if (prefix_len == 0) return 0;
    if (prefix_len >= 32) return 0xFFFF_FFFF;
    const shift: u5 = @intCast(32 - prefix_len);
    return @as(u32, 0xFFFF_FFFF) << shift;
}

fn prefixesOverlap(a_net: [4]u8, a_len: u8, b_net: [4]u8, b_len: u8) bool {
    const min_len = @min(a_len, b_len);
    if (min_len == 0) return true;
    const mask = prefixMask(min_len);
    return (ipv4ToU32(a_net) & mask) == (ipv4ToU32(b_net) & mask);
}

pub fn isSafeSubnetPrefixForOverlay(p: libvine.core.types.VinePrefix, ov_net: [4]u8, ov_len: u8) bool {
    if (p.prefix_len < 8 or p.prefix_len > 32) return false;
    const ip = p.network.octets;
    const reserved = [_]struct { net: [4]u8, len: u8 }{
        .{ .net = .{ 0, 0, 0, 0 }, .len = 8 },
        .{ .net = .{ 127, 0, 0, 0 }, .len = 8 },
        .{ .net = .{ 169, 254, 0, 0 }, .len = 16 },
        .{ .net = .{ 100, 64, 0, 0 }, .len = 10 },
        .{ .net = .{ 224, 0, 0, 0 }, .len = 4 },
        .{ .net = .{ 240, 0, 0, 0 }, .len = 4 },
        .{ .net = ov_net, .len = ov_len },
    };
    for (reserved) |r| {
        if (prefixesOverlap(ip, p.prefix_len, r.net, r.len)) return false;
    }
    return true;
}

fn isSafeSubnetPrefix(p: libvine.core.types.VinePrefix) bool {
    return isSafeSubnetPrefixForOverlay(p, .{ 100, 100, 0, 0 }, 16);
}

fn ipv4ToU32(ip: [4]u8) u32 {
    return (@as(u32, ip[0]) << 24) | (@as(u32, ip[1]) << 16) | (@as(u32, ip[2]) << 8) | @as(u32, ip[3]);
}

fn prefixMatches(net: [4]u8, prefix_len: u8, dst: u32) bool {
    if (prefix_len == 0) return true;
    const shift: u5 = @intCast(32 - @min(prefix_len, 32));
    const mask: u32 = if (prefix_len >= 32) 0xFFFF_FFFF else (@as(u32, 0xFFFF_FFFF) << shift);
    return (ipv4ToU32(net) & mask) == (dst & mask);
}

test "RouteTable longest-prefix-match for overlay, subnet, and exit node" {
    const allocator = std.testing.allocator;
    const identity_mod = @import("../mesh/identity.zig");

    var id_self = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x71));
    defer id_self.deinit();
    var id_lan = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x72));
    defer id_lan.deinit();
    var id_exit = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x73));
    defer id_exit.deinit();

    var roster = try roster_mod.Roster.init(allocator, id_self.did);
    defer roster.deinit();

    var a1 = try roster.issue(&id_self, .{
        .action = .trust,
        .subject_did = id_lan.did,
        .subject_name = "core",
        .overlay_ipv4 = "100.100.1.10",
        .subnets = &.{"192.168.10.0/24"},
    });
    a1.deinit(allocator);
    var a2 = try roster.issue(&id_self, .{
        .action = .trust,
        .subject_did = id_exit.did,
        .subject_name = "hive",
        .overlay_ipv4 = "100.100.1.20",
        .exit_node = true,
    });
    a2.deinit(allocator);

    var rt = RouteTable.init(allocator);
    defer rt.deinit();
    try rt.setExitNode(id_exit.did);
    try rt.rebuildFromRoster(&roster, id_self.did);

    // /32 overlay IP routes to core.
    try std.testing.expectEqualStrings(id_lan.did, rt.lookupIpv4(.{ 100, 100, 1, 10 }).?);
    // /24 subnet routes to core.
    try std.testing.expectEqualStrings(id_lan.did, rt.lookupIpv4(.{ 192, 168, 10, 42 }).?);
    // Internet destination routes through exit node hive.
    try std.testing.expectEqualStrings(id_exit.did, rt.lookupIpv4(.{ 1, 1, 1, 1 }).?);

    // Malicious /1 catch-all and loopback/metadata/overlapping CGNAT subnets are rejected.
    try std.testing.expect(!isSafeSubnetPrefix(try libvine.core.types.VinePrefix.parse("0.0.0.0/1")));
    try std.testing.expect(!isSafeSubnetPrefix(try libvine.core.types.VinePrefix.parse("128.0.0.0/1")));
    try std.testing.expect(!isSafeSubnetPrefix(try libvine.core.types.VinePrefix.parse("127.0.0.0/8")));
    try std.testing.expect(!isSafeSubnetPrefix(try libvine.core.types.VinePrefix.parse("169.254.0.0/16")));
    try std.testing.expect(!isSafeSubnetPrefix(try libvine.core.types.VinePrefix.parse("169.0.0.0/8")));
    try std.testing.expect(!isSafeSubnetPrefix(try libvine.core.types.VinePrefix.parse("100.0.0.0/8")));
    try std.testing.expect(!isSafeSubnetPrefix(try libvine.core.types.VinePrefix.parse("100.100.0.0/16")));
    try std.testing.expect(isSafeSubnetPrefix(try libvine.core.types.VinePrefix.parse("192.168.10.0/24")));

    // Strict LPM RPF: exit node (0.0.0.0/0) cannot spoof another peer's /32 overlay IP or /24 subnet.
    try std.testing.expect(rt.isAllowedSourceForPeer(.{ 1, 1, 1, 1 }, id_exit.did));
    try std.testing.expect(rt.isAllowedSourceForPeer(.{ 100, 100, 1, 10 }, id_lan.did));
    try std.testing.expect(!rt.isAllowedSourceForPeer(.{ 100, 100, 1, 10 }, id_exit.did));
    try std.testing.expect(!rt.isAllowedSourceForPeer(.{ 192, 168, 10, 42 }, id_exit.did));

    // Peer /32 overlay IP outside local overlay CIDR or duplicating an existing /32 is rejected.
    var id_rogue = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x74));
    defer id_rogue.deinit();
    var id_dup = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x75));
    defer id_dup.deinit();
    var a3 = try roster.issue(&id_self, .{
        .action = .trust,
        .subject_did = id_rogue.did,
        .subject_name = "rogue",
        .overlay_ipv4 = "8.8.8.8",
    });
    a3.deinit(allocator);
    var a4 = try roster.issue(&id_self, .{
        .action = .trust,
        .subject_did = id_dup.did,
        .subject_name = "dup",
        .overlay_ipv4 = "100.100.1.10",
    });
    a4.deinit(allocator);
    try rt.rebuildFromRoster(&roster, id_self.did);
    try std.testing.expectEqualStrings(id_exit.did, rt.lookupIpv4(.{ 8, 8, 8, 8 }).?);
    try std.testing.expectEqualStrings(id_lan.did, rt.lookupIpv4(.{ 100, 100, 1, 10 }).?);
}
