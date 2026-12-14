const std = @import("std");
const compat = @import("../core/compat.zig");
const paths_mod = @import("../core/paths.zig");
const cli = @import("../core/cli.zig");
const ui = @import("../core/ui.zig");
const config_mod = @import("../core/lua/config.zig");
const lua_runtime = @import("../core/lua/runtime.zig");
const identity_mod = @import("../mesh/identity.zig");
const roster_mod = @import("../mesh/roster.zig");
const invite_mod = @import("../mesh/invite.zig");
const wire = @import("../mesh/wire.zig");
const peer_mgr = @import("../mesh/peer_mgr.zig");
const client = @import("client.zig");

pub fn handleInvite(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{ "config", "name", "tags", "allow", "role", "ttl", "addr" });
    defer parsed.deinit();

    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    try p.ensureStateDirs();

    var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
    defer rt.deinit();

    var id = try identity_mod.NodeIdentity.loadOrCreate(allocator, &p);
    defer id.deinit();

    const ttl_sec = if (parsed.getValue("ttl")) |t| try invite_mod.parseTtlSec(t) else 15 * 60;
    const addr = parsed.getValue("addr") orelse blk: {
        if (rt.config.relays.items.len > 0) break :blk rt.config.relays.items[0];
        const hp = try wire.parseHostPort(rt.config.listen, 7443);
        const host = if (std.mem.eql(u8, hp.host, "0.0.0.0")) "127.0.0.1" else hp.host;
        break :blk try std.fmt.allocPrint(allocator, "{s}:{d}", .{ host, hp.port });
    };
    const addr_owned = parsed.getValue("addr") == null and rt.config.relays.items.len == 0;
    defer if (addr_owned) allocator.free(addr);

    var tags = try splitCsv(allocator, parsed.getValue("tags"));
    defer freeSliceList(allocator, &tags);
    var allow = try splitCsv(allocator, parsed.getValue("allow"));
    defer freeSliceList(allocator, &allow);

    const role = if (parsed.getValue("role")) |r| config_mod.NodeRole.parse(r) else .peer;

    var tok = try invite_mod.mintInvite(allocator, &id, .{
        .inviter_addr = addr,
        .name = parsed.getValue("name") orelse "",
        .role = role,
        .tags = tags.items,
        .allow = allow.items,
        .ttl_sec = ttl_sec,
    });
    defer tok.deinit(allocator);

    const invites_path = try std.fmt.allocPrint(allocator, "{s}/invites.json", .{p.state_dir});
    defer allocator.free(invites_path);
    var store = try invite_mod.InviteStore.load(allocator, invites_path);
    defer store.deinit();
    try store.add(try tok.clone(allocator));
    try store.save(invites_path);

    const uri = try tok.toUri(allocator);
    defer allocator.free(uri);

    if (parsed.hasFlag("json")) {
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(allocator);
        try out.appendSlice(allocator, "{\"id\":");
        try wire.jsonEscapeAppend(allocator, &out, tok.id);
        try out.appendSlice(allocator, ",\"uri\":");
        try wire.jsonEscapeAppend(allocator, &out, uri);
        try out.append(allocator, '}');
        compat.printStdout(allocator, "{s}\n", .{out.items});
        return;
    }

    compat.printStdout(allocator, "{s}\n", .{uri});
}

pub fn handleJoin(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{ "config", "timeout" });
    defer parsed.deinit();

    if (parsed.positionals.items.len == 0) {
        ui.printErr(allocator, "usage: knot join <knot://...>", .{});
        std.process.exit(2);
    }
    const uri = parsed.positionals.items[0];
    var tok = try invite_mod.InviteToken.fromUri(allocator, uri);
    defer tok.deinit(allocator);
    if (!tok.verify(allocator)) {
        ui.printErr(allocator, "invite token signature invalid or expired", .{});
        std.process.exit(1);
    }

    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    try p.ensureStateDirs();

    // If a local daemon is running, delegate join to it so the warm session persists.
    const sock = try p.socketFile();
    defer allocator.free(sock);
    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(allocator);
    try req.appendSlice(allocator, "{\"call\":\"admin.join\",\"arg\":");
    try wire.jsonEscapeAppend(allocator, &req, uri);
    try req.append(allocator, '}');

    if (client.callDaemon(allocator, sock, req.items)) |resp| {
        defer allocator.free(resp);
        ui.printOk(allocator, "joined mesh via daemon ({s})", .{tok.inviter_addr});
        return;
    } else |_| {}

    // Otherwise perform direct one-shot QUIC join and persist roster.lock.
    var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
    defer rt.deinit();
    var id = try identity_mod.NodeIdentity.loadOrCreate(allocator, &p);
    defer id.deinit();

    const roster_path = try p.rosterLockFile();
    defer allocator.free(roster_path);
    var roster = try roster_mod.Roster.loadOrInit(allocator, roster_path, id.did);
    defer roster.deinit();
    var invites = invite_mod.InviteStore.init(allocator);
    defer invites.deinit();

    var mgr = try peer_mgr.PeerManager.init(allocator, &id, &rt.config, &roster, &invites, "0.0.0.0:0");
    defer mgr.deinit();
    mgr.roster_path = roster_path;

    const timeout_ms: u32 = if (parsed.getValue("timeout")) |t| try std.fmt.parseInt(u32, t, 10) else 5000;
    const sess = try mgr.dial(tok.inviter_addr, &tok, timeout_ms);
    try roster.save(roster_path);
    ui.printOk(allocator, "joined {s} ({s}) — {d} peer(s) in roster", .{
        sess.peer_name,
        sess.peer_did,
        roster.peers.items.len,
    });
}

pub fn handlePeers(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{"config"});
    defer parsed.deinit();

    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    const show_all = parsed.hasFlag("all");

    const sock = try p.socketFile();
    defer allocator.free(sock);
    if (client.callDaemon(allocator, sock, "{\"call\":\"peers\"}")) |resp| {
        defer allocator.free(resp);
        if (parsed.hasFlag("json")) {
            compat.printStdout(allocator, "{s}\n", .{resp});
            return;
        }
        const j = try std.json.parseFromSlice(std.json.Value, allocator, resp, .{});
        defer j.deinit();
        if (j.value == .object) {
            if (j.value.object.get("result")) |res| {
                if (res == .array and res.array.items.len > 0 and res.array.items[0] == .array) {
                    ui.printHeading(allocator, "knot peers", "live mesh roster");
                    for (res.array.items[0].array.items) |item| {
                        if (item != .object) continue;
                        const status = getStr(item.object, "status") orelse "trusted";
                        if (!show_all and !std.mem.eql(u8, status, "trusted")) continue;
                        const name = getStr(item.object, "name") orelse "?";
                        const role = getStr(item.object, "role") orelse "peer";
                        const ip4 = getStr(item.object, "overlay_ipv4") orelse "-";
                        const path = getStr(item.object, "path") orelse "offline";
                        compat.printStdout(allocator, "  {s:<14} {s:<7} {s:<8} {s:<15} {s}\n", .{ name, role, status, ip4, path });
                    }
                    return;
                }
            }
        }
    } else |_| {}

    var id = try identity_mod.NodeIdentity.loadOrCreate(allocator, &p);
    defer id.deinit();
    const rp = try p.rosterLockFile();
    defer allocator.free(rp);
    var roster = try roster_mod.Roster.loadOrInit(allocator, rp, id.did);
    defer roster.deinit();

    if (parsed.hasFlag("json")) {
        const json = try roster.toJson(allocator);
        defer allocator.free(json);
        compat.printStdout(allocator, "{s}\n", .{json});
        return;
    }

    ui.printHeading(allocator, "knot peers", "persisted roster");
    if (roster.peers.items.len == 0) {
        compat.writeStdout("  (no peers — run `knot invite` or `knot join <uri>`)\n");
        return;
    }
    for (roster.peers.items) |peer| {
        if (!show_all and peer.status != .trusted) continue;
        compat.printStdout(allocator, "  {s:<14} {s:<7} {s:<8} {s:<15} {s}\n", .{
            peer.name,
            peer.role.asStr(),
            peer.status.asStr(),
            peer.overlay_ipv4,
            peer.did,
        });
    }
}

pub fn handleRevoke(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{"config"});
    defer parsed.deinit();

    if (parsed.positionals.items.len == 0) {
        ui.printErr(allocator, "usage: knot revoke <peer|did>", .{});
        std.process.exit(2);
    }
    const target = parsed.positionals.items[0];
    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();

    // Try live daemon first so active connection drops and revocations gossip immediately.
    const sock = try p.socketFile();
    defer allocator.free(sock);
    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(allocator);
    try req.appendSlice(allocator, "{\"call\":\"admin.revoke\",\"arg\":");
    try wire.jsonEscapeAppend(allocator, &req, target);
    try req.append(allocator, '}');
    if (client.callDaemon(allocator, sock, req.items)) |resp| {
        defer allocator.free(resp);
        ui.printOk(allocator, "revoked {s} (disconnected and gossiped)", .{target});
        return;
    } else |_| {}

    var id = try identity_mod.NodeIdentity.loadOrCreate(allocator, &p);
    defer id.deinit();
    const rp = try p.rosterLockFile();
    defer allocator.free(rp);
    var roster = try roster_mod.Roster.loadOrInit(allocator, rp, id.did);
    defer roster.deinit();

    const found = roster.findPeer(target) orelse {
        ui.printErr(allocator, "peer not found: {s}", .{target});
        std.process.exit(1);
    };
    const did_copy = try allocator.dupe(u8, found.did);
    defer allocator.free(did_copy);
    const name_copy = try allocator.dupe(u8, found.name);
    defer allocator.free(name_copy);

    var att = try roster.issue(&id, .{
        .action = .revoke,
        .subject_did = did_copy,
        .subject_name = name_copy,
    });
    att.deinit(allocator);
    try roster.save(rp);
    ui.printOk(allocator, "revoked {s} ({s})", .{ name_copy, did_copy });
}

pub fn handleAcl(allocator: std.mem.Allocator, args: []const []const u8) !void {
    const sub = if (args.len > 0) args[0] else "list";
    const rest = if (args.len > 0) args[1..] else args;

    var parsed = try cli.parse(allocator, rest, &.{"config"});
    defer parsed.deinit();

    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
    defer rt.deinit();

    if (std.mem.eql(u8, sub, "list")) {
        ui.printHeading(allocator, "knot acl", "zero-trust capability rules");
        if (rt.config.acls.items.len == 0) {
            compat.writeStdout("  (no explicit ACL rules in init.lua)\n");
            return;
        }
        for (rt.config.acls.items) |rule| {
            const allow_j = try std.mem.join(allocator, ", ", rule.allow.items);
            defer allocator.free(allow_j);
            compat.printStdout(allocator, "  {s:<16} allow=[{s}]\n", .{ rule.name, allow_j });
        }
        return;
    }

    if (std.mem.eql(u8, sub, "check")) {
        if (parsed.positionals.items.len < 2) {
            ui.printErr(allocator, "usage: knot acl check <peer> <capability>", .{});
            std.process.exit(2);
        }
        const peer_q = parsed.positionals.items[0];
        const cap = parsed.positionals.items[1];
        var id = try identity_mod.NodeIdentity.loadOrCreate(allocator, &p);
        defer id.deinit();
        const rp = try p.rosterLockFile();
        defer allocator.free(rp);
        var roster = try roster_mod.Roster.loadOrInit(allocator, rp, id.did);
        defer roster.deinit();

        const peer = roster.findPeer(peer_q) orelse {
            ui.printErr(allocator, "peer not found: {s}", .{peer_q});
            std.process.exit(1);
        };
        const allowed = peer.allowsCapability(&rt.config, cap);
        if (allowed) {
            ui.printOk(allocator, "ALLOW {s} -> {s}", .{ peer.name, cap });
        } else {
            ui.printErr(allocator, "DENY {s} -> {s}", .{ peer.name, cap });
            std.process.exit(1);
        }
        return;
    }

    ui.printErr(allocator, "unknown acl subcommand: {s}", .{sub});
    std.process.exit(2);
}

pub fn handleCheck(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{ "config", "timeout" });
    defer parsed.deinit();

    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
    defer rt.deinit();
    var id = try identity_mod.NodeIdentity.loadOrCreate(allocator, &p);
    defer id.deinit();
    const rp = try p.rosterLockFile();
    defer allocator.free(rp);
    var roster = try roster_mod.Roster.loadOrInit(allocator, rp, id.did);
    defer roster.deinit();
    var invites = invite_mod.InviteStore.init(allocator);
    defer invites.deinit();

    const timeout_ms: u32 = if (parsed.getValue("timeout")) |t| try std.fmt.parseInt(u32, t, 10) else 2000;
    var mgr = try peer_mgr.PeerManager.init(allocator, &id, &rt.config, &roster, &invites, "0.0.0.0:0");
    defer mgr.deinit();

    const target_q = if (parsed.positionals.items.len > 0) parsed.positionals.items[0] else null;
    var checked: usize = 0;
    var failures: usize = 0;

    for (roster.peers.items) |peer| {
        if (peer.status != .trusted) continue;
        if (std.mem.eql(u8, peer.did, id.did)) continue;
        if (target_q) |q| {
            if (!std.mem.eql(u8, peer.name, q) and !std.mem.eql(u8, peer.did, q)) continue;
        }
        if (peer.endpoints.items.len == 0) continue;
        checked += 1;
        const start = compat.nowMs();
        if (mgr.dial(peer.endpoints.items[0], null, timeout_ms)) |_| {
            const elapsed = compat.nowMs() - start;
            ui.printOk(allocator, "{s:<14} reachable ({d}ms via {s})", .{ peer.name, elapsed, peer.endpoints.items[0] });
        } else |err| {
            failures += 1;
            ui.printErr(allocator, "{s:<14} unreachable ({s})", .{ peer.name, @errorName(err) });
        }
    }
    if (checked == 0) {
        compat.writeStdout("no reachable endpoints found in roster\n");
    }
    if (failures > 0) std.process.exit(1);
}

fn splitCsv(allocator: std.mem.Allocator, raw: ?[]const u8) !std.ArrayList([]u8) {
    var out: std.ArrayList([]u8) = .empty;
    const s = raw orelse return out;
    var it = std.mem.splitScalar(u8, s, ',');
    while (it.next()) |part| {
        const trimmed = std.mem.trim(u8, part, " \t");
        if (trimmed.len > 0) try out.append(allocator, try allocator.dupe(u8, trimmed));
    }
    return out;
}

fn freeSliceList(allocator: std.mem.Allocator, list: *std.ArrayList([]u8)) void {
    for (list.items) |s| allocator.free(s);
    list.deinit(allocator);
}

fn getStr(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = obj.get(key) orelse return null;
    if (v != .string) return null;
    return v.string;
}
