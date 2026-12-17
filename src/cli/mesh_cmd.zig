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
const daemon_cmd = @import("daemon_cmd.zig");

pub fn handleInvite(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{ "config", "name", "tags", "allow", "role", "ttl", "addr", "for", "expires", "lease" });
    defer parsed.deinit();

    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    try p.ensureStateDirs();

    var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
    defer rt.deinit();

    var id = try identity_mod.NodeIdentity.loadOrCreate(allocator, &p);
    defer id.deinit();

    const ttl_label = parsed.getValue("ttl") orelse "15m";
    const ttl_sec = try invite_mod.parseTtlSec(ttl_label);
    const lease_label = parsed.getValue("for") orelse parsed.getValue("expires") orelse parsed.getValue("lease");
    const peer_ttl_sec: i64 = if (lease_label) |ll| try invite_mod.parseTtlSec(ll) else 0;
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
    const invite_name = parsed.getValue("name") orelse "";

    var tok = try invite_mod.mintInvite(allocator, &id, .{
        .inviter_addr = addr,
        .name = invite_name,
        .role = role,
        .tags = tags.items,
        .allow = allow.items,
        .ttl_sec = ttl_sec,
        .peer_ttl_sec = peer_ttl_sec,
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
        if (peer_ttl_sec > 0) {
            var nbuf: [32]u8 = undefined;
            try out.appendSlice(allocator, ",\"peer_ttl\":");
            try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{peer_ttl_sec}));
        }
        try out.append(allocator, '}');
        compat.printStdout(allocator, "{s}\n", .{out.items});
        return;
    }

    if (parsed.hasFlag("raw") or !ui.Style.isStdoutTty()) {
        compat.printStdout(allocator, "{s}\n", .{uri});
        return;
    }

    const st = ui.Style.init();
    ui.printHeadingBadge(allocator, "knot invite", role.asStr(), ui.Style.roleKind(role.asStr()), "signed one-time token");
    ui.printRule(allocator, 68);
    if (invite_name.len > 0) ui.printFactColored(allocator, "name", .accent, invite_name);
    ui.printFactColored(allocator, "address", .info, addr);
    ui.printFactColored(allocator, "invite ttl", .warn, ttl_label);
    if (lease_label) |ll| {
        var lbuf: [64]u8 = undefined;
        const ldesc = std.fmt.bufPrint(&lbuf, "{s} (auto-expires & disconnects)", .{ll}) catch ll;
        ui.printFactColored(allocator, "peer lease", .pink, ldesc);
    }
    if (tags.items.len > 0) {
        const joined = try std.mem.join(allocator, ", ", tags.items);
        defer allocator.free(joined);
        ui.printFactColored(allocator, "tags", .pink, joined);
    }
    if (allow.items.len > 0) {
        const joined = try std.mem.join(allocator, ", ", allow.items);
        defer allocator.free(joined);
        ui.printFactColored(allocator, "allow", .ok, joined);
    }
    compat.printStdout(allocator, "\n  {s}{s}{s}{s}\n\n", .{ st.ok(), st.bold(), uri, st.reset() });
    if (peer_ttl_sec > 0) {
        ui.printHint(allocator, "zero-trace guest join: knot join '{s}' --ephemeral", .{uri});
        ui.printHint(allocator, "standard join:         knot join '{s}'", .{uri});
    } else {
        ui.printHint(allocator, "run on the new machine: knot join '{s}'", .{uri});
        ui.printHint(allocator, "zero-trace guest join:  knot join '{s}' --ephemeral", .{uri});
    }
    ui.printHint(allocator, "tip: pipe directly or pass --raw for just the URI", .{});
}

pub fn handleJoin(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{ "config", "timeout", "listen", "cidr", "dns-port" });
    defer parsed.deinit();

    if (parsed.positionals.items.len == 0) {
        ui.printErr(allocator, "usage: knot join <knot://...> [--ephemeral]", .{});
        ui.printHintStderr(allocator, "run `knot join -h` for options and examples", .{});
        std.process.exit(2);
    }
    const uri = parsed.positionals.items[0];
    var tok = try invite_mod.InviteToken.fromUri(allocator, uri);
    defer tok.deinit(allocator);
    if (!tok.verify(allocator)) {
        ui.printErr(allocator, "invite token signature invalid or expired", .{});
        ui.printHintStderr(allocator, "ask the inviter to mint a fresh token with `knot invite`", .{});
        std.process.exit(1);
    }

    // Zero-trace guest mode: launch an in-memory ephemeral daemon that joins immediately and writes nothing to disk.
    if (parsed.hasFlag("ephemeral")) {
        var fwd: std.ArrayList([]const u8) = .empty;
        defer fwd.deinit(allocator);
        try fwd.append(allocator, "--ephemeral");
        try fwd.append(allocator, "--join");
        try fwd.append(allocator, uri);
        if (parsed.hasFlag("system")) try fwd.append(allocator, "--system") else try fwd.append(allocator, "--userspace");
        if (parsed.hasFlag("tun")) try fwd.append(allocator, "--tun");
        if (parsed.hasFlag("dns")) try fwd.append(allocator, "--dns");
        if (parsed.getValue("config")) |v| {
            try fwd.append(allocator, "--config");
            try fwd.append(allocator, v);
        }
        if (parsed.getValue("listen")) |v| {
            try fwd.append(allocator, "--listen");
            try fwd.append(allocator, v);
        } else {
            try fwd.append(allocator, "--listen");
            try fwd.append(allocator, "0.0.0.0:0");
        }
        if (parsed.getValue("cidr")) |v| {
            try fwd.append(allocator, "--cidr");
            try fwd.append(allocator, v);
        }
        if (parsed.getValue("dns-port")) |v| {
            try fwd.append(allocator, "--dns-port");
            try fwd.append(allocator, v);
        }
        return daemon_cmd.handleDaemon(allocator, fwd.items);
    }

    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    try p.ensureStateDirs();

    const sock = try p.socketFile();
    defer allocator.free(sock);
    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(allocator);
    try req.appendSlice(allocator, "{\"call\":\"admin.join\",\"arg\":");
    try wire.jsonEscapeAppend(allocator, &req, uri);
    try req.append(allocator, '}');

    const st = ui.Style.init();
    if (client.callDaemon(allocator, sock, req.items)) |resp| {
        defer allocator.free(resp);
        if (client.daemonReplyError(allocator, resp)) |err_msg| {
            defer allocator.free(err_msg);
            ui.printErr(allocator, "join failed: {s}", .{err_msg});
            if (std.mem.eql(u8, err_msg, "DialTimeout")) {
                ui.printHintStderr(allocator, "check that UDP is reachable on {s} (firewall / listening daemon)", .{tok.inviter_addr});
            }
            std.process.exit(1);
        }
        ui.printOk(allocator, "joined mesh via daemon ({s}{s}{s})", .{ st.info(), tok.inviter_addr, st.reset() });
        ui.printHint(allocator, "run `knot peers` to inspect the mesh", .{});
        return;
    } else |_| {}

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
    var did_buf: [40]u8 = undefined;
    ui.printOk(allocator, "joined {s}{s}{s} ({s}{s}{s}) — {d} peer(s) in roster", .{
        st.bold(), sess.peer_name, st.reset(), st.mute(), ui.shortenDid(&did_buf, sess.peer_did), st.reset(), roster.peers.items.len,
    });
}

pub fn handlePeers(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{"config"});
    defer parsed.deinit();

    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    const show_all = parsed.hasFlag("all");
    const st = ui.Style.init();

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
                    const items = res.array.items[0].array.items;
                    var visible_count: usize = 0;
                    for (items) |item| {
                        if (item != .object) continue;
                        const status = getStr(item.object, "status") orelse "trusted";
                        const expired = if (item.object.get("expired")) |ev| (ev == .bool and ev.bool) else false;
                        if (!show_all and (!std.mem.eql(u8, status, "trusted") or expired)) continue;
                        visible_count += 1;
                    }

                    var cbuf: [24]u8 = undefined;
                    ui.printHeadingBadge(
                        allocator,
                        "knot peers",
                        std.fmt.bufPrint(&cbuf, "{d} live", .{visible_count}) catch "live",
                        .ok,
                        "live mesh roster",
                    );
                    compat.writeStdout("\n");
                    if (visible_count == 0) {
                        ui.printHint(allocator, "no peers yet — run `knot invite` or `knot join <uri>`", .{});
                        return;
                    }

                    var owned: std.ArrayList([]u8) = .empty;
                    defer {
                        for (owned.items) |c| allocator.free(c);
                        owned.deinit(allocator);
                    }
                    var row_buf = try allocator.alloc([6][]const u8, visible_count);
                    defer allocator.free(row_buf);
                    var row_slices: std.ArrayList([]const []const u8) = .empty;
                    defer row_slices.deinit(allocator);

                    var idx: usize = 0;
                    const now_sec = compat.nowSec();
                    for (items) |item| {
                        if (item != .object) continue;
                        const status = getStr(item.object, "status") orelse "trusted";
                        const expired = if (item.object.get("expired")) |ev| (ev == .bool and ev.bool) else false;
                        const expires_at: i64 = if (item.object.get("expires_at")) |xv| (if (xv == .integer) xv.integer else 0) else 0;
                        if (!show_all and (!std.mem.eql(u8, status, "trusted") or expired)) continue;
                        const name = getStr(item.object, "name") orelse "?";
                        const role = getStr(item.object, "role") orelse "peer";
                        const ip4 = getStr(item.object, "overlay_ipv4") orelse "-";
                        const path = getStr(item.object, "path") orelse "offline";
                        const rtt_ms: u64 = blk: {
                            if (item.object.get("rtt_ms")) |rv| if (rv == .integer and rv.integer >= 0) break :blk @intCast(rv.integer);
                            break :blk 0;
                        };

                        const name_c = try std.fmt.allocPrint(allocator, "{s}{s}{s}{s}", .{ st.bold(), st.bright(), name, st.reset() });
                        try owned.append(allocator, name_c);
                        const role_c = try ui.badge(allocator, st, role, ui.Style.roleKind(role));
                        try owned.append(allocator, role_c);
                        const state_c = try formatPeerState(allocator, st, status, expires_at, expired, now_sec);
                        try owned.append(allocator, state_c);
                        const ip_c = try ui.paint(allocator, st, st.info(), ip4);
                        try owned.append(allocator, ip_c);

                        const is_self = blk: {
                            if (item.object.get("is_self")) |sv| if (sv == .bool) break :blk sv.bool;
                            break :blk false;
                        };
                        const path_dot = if (is_self or std.mem.eql(u8, path, "direct")) "●" else if (std.mem.eql(u8, path, "offline")) "○" else "◐";
                        const path_fg = if (is_self) st.info() else st.kindFg(ui.Style.pathKind(path));
                        const path_c = try std.fmt.allocPrint(allocator, "{s}{s} {s}{s}", .{
                            path_fg, path_dot, path, st.reset(),
                        });
                        try owned.append(allocator, path_c);

                        const rtt_c = if (is_self or std.mem.eql(u8, path, "offline"))
                            try ui.paint(allocator, st, st.mute(), "—")
                        else
                            try std.fmt.allocPrint(allocator, "{s}{d}ms{s}", .{ st.latencyFg(rtt_ms), rtt_ms, st.reset() });
                        try owned.append(allocator, rtt_c);

                        row_buf[idx] = .{ name_c, role_c, state_c, ip_c, path_c, rtt_c };
                        try row_slices.append(allocator, &row_buf[idx]);
                        idx += 1;
                    }
                    ui.printTable(allocator, &.{ "NODE", "ROLE", "STATE", "OVERLAY", "PATH", "RTT" }, row_slices.items);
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

    const now_sec = compat.nowSec();
    var visible: usize = 0;
    for (roster.peers.items) |peer| {
        if (!show_all and !peer.isActive(now_sec)) continue;
        visible += 1;
    }

    var cbuf: [24]u8 = undefined;
    ui.printHeadingBadge(
        allocator,
        "knot peers",
        std.fmt.bufPrint(&cbuf, "{d} saved", .{visible}) catch "saved",
        .mute,
        "persisted roster (daemon offline)",
    );
    compat.writeStdout("\n");

    if (visible == 0) {
        ui.printHint(allocator, "no peers in roster yet", .{});
        ui.printHint(allocator, "mint an invite with `knot invite` or join with `knot join <knot://...>`", .{});
        return;
    }

    var owned: std.ArrayList([]u8) = .empty;
    defer {
        for (owned.items) |c| allocator.free(c);
        owned.deinit(allocator);
    }
    var row_buf = try allocator.alloc([5][]const u8, visible);
    defer allocator.free(row_buf);
    var row_slices: std.ArrayList([]const []const u8) = .empty;
    defer row_slices.deinit(allocator);

    var idx: usize = 0;
    for (roster.peers.items) |peer| {
        if (!show_all and !peer.isActive(now_sec)) continue;
        const name_c = try std.fmt.allocPrint(allocator, "{s}{s}{s}{s}", .{ st.bold(), st.bright(), peer.name, st.reset() });
        try owned.append(allocator, name_c);
        const role_s = peer.role.asStr();
        const role_c = try ui.badge(allocator, st, role_s, ui.Style.roleKind(role_s));
        try owned.append(allocator, role_c);
        const state_c = try formatPeerState(allocator, st, peer.status.asStr(), peer.expires_at, peer.isExpired(now_sec), now_sec);
        try owned.append(allocator, state_c);
        const ip_c = try ui.paint(allocator, st, st.info(), peer.overlay_ipv4);
        try owned.append(allocator, ip_c);
        var did_buf: [40]u8 = undefined;
        const did_c = try ui.paint(allocator, st, st.mute(), ui.shortenDid(&did_buf, peer.did));
        try owned.append(allocator, did_c);

        row_buf[idx] = .{ name_c, role_c, state_c, ip_c, did_c };
        try row_slices.append(allocator, &row_buf[idx]);
        idx += 1;
    }
    ui.printTable(allocator, &.{ "NODE", "ROLE", "STATE", "OVERLAY", "DID" }, row_slices.items);
    compat.writeStdout("\n");
    ui.printHint(allocator, "start the daemon (`knot daemon --userspace`) to see live QUIC paths & RTT", .{});
}

pub fn handleRevoke(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{"config"});
    defer parsed.deinit();

    if (parsed.positionals.items.len == 0) {
        ui.printErr(allocator, "usage: knot revoke <peer|did>", .{});
        ui.printHintStderr(allocator, "run `knot peers` to see peer names and DIDs", .{});
        std.process.exit(2);
    }
    const target = parsed.positionals.items[0];
    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();

    const sock = try p.socketFile();
    defer allocator.free(sock);
    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(allocator);
    try req.appendSlice(allocator, "{\"call\":\"admin.revoke\",\"arg\":");
    try wire.jsonEscapeAppend(allocator, &req, target);
    try req.append(allocator, '}');
    const st = ui.Style.init();
    if (client.callDaemon(allocator, sock, req.items)) |resp| {
        defer allocator.free(resp);
        if (client.daemonReplyError(allocator, resp)) |err_msg| {
            defer allocator.free(err_msg);
            ui.printErr(allocator, "revoke failed: {s}", .{err_msg});
            std.process.exit(1);
        }
        ui.printOk(allocator, "revoked {s}{s}{s} (disconnected & gossiped)", .{ st.bad(), target, st.reset() });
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
        ui.printHintStderr(allocator, "run `knot peers --all` to list all known peers", .{});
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
    var did_buf: [40]u8 = undefined;
    ui.printOk(allocator, "revoked {s}{s}{s} ({s}{s}{s})", .{
        st.bad(), name_copy, st.reset(), st.mute(), ui.shortenDid(&did_buf, did_copy), st.reset(),
    });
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
    const st = ui.Style.init();

    if (std.mem.eql(u8, sub, "list")) {
        var cbuf: [24]u8 = undefined;
        ui.printHeadingBadge(
            allocator,
            "knot acl",
            std.fmt.bufPrint(&cbuf, "{d} rules", .{rt.config.acls.items.len}) catch "rules",
            .accent,
            "zero-trust capability rules",
        );
        compat.writeStdout("\n");
        if (rt.config.acls.items.len == 0) {
            ui.printHint(allocator, "no explicit ACL rules in init.lua", .{});
            ui.printHint(allocator, "add `knot.acl(...)` rules in ~/.config/knot/init.lua", .{});
            return;
        }

        var owned: std.ArrayList([]u8) = .empty;
        defer {
            for (owned.items) |c| allocator.free(c);
            owned.deinit(allocator);
        }
        var row_buf = try allocator.alloc([2][]const u8, rt.config.acls.items.len);
        defer allocator.free(row_buf);
        var row_slices: std.ArrayList([]const []const u8) = .empty;
        defer row_slices.deinit(allocator);

        for (rt.config.acls.items, 0..) |rule, idx| {
            const name_c = try std.fmt.allocPrint(allocator, "{s}{s}{s}{s}", .{ st.bold(), st.accent(), rule.name, st.reset() });
            try owned.append(allocator, name_c);
            const allow_j = try std.mem.join(allocator, ", ", rule.allow.items);
            defer allocator.free(allow_j);
            const allow_c = try ui.paint(allocator, st, st.ok(), allow_j);
            try owned.append(allocator, allow_c);
            row_buf[idx] = .{ name_c, allow_c };
            try row_slices.append(allocator, &row_buf[idx]);
        }
        ui.printTable(allocator, &.{ "RULE", "CAPABILITIES" }, row_slices.items);
        return;
    }

    if (std.mem.eql(u8, sub, "check")) {
        if (parsed.positionals.items.len < 2) {
            ui.printErr(allocator, "usage: knot acl check <peer> <capability>", .{});
            ui.printHintStderr(allocator, "example: knot acl check core ssh", .{});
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
        const pill = try ui.badge(allocator, st, if (allowed) "ALLOW" else "DENY", if (allowed) .ok else .bad);
        defer allocator.free(pill);
        if (allowed) {
            compat.printStdout(allocator, "{s}  {s}{s}{s} → {s}{s}{s}\n", .{
                pill, st.bold(), peer.name, st.reset(), st.info(), cap, st.reset(),
            });
        } else {
            compat.printStderr(allocator, "{s}  {s}{s}{s} → {s}{s}{s}\n", .{
                pill, st.bold(), peer.name, st.reset(), st.bad(), cap, st.reset(),
            });
            std.process.exit(1);
        }
        return;
    }

    ui.printErr(allocator, "unknown acl subcommand: {s}", .{sub});
    ui.printHintStderr(allocator, "valid subcommands: list, check", .{});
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
    const st = ui.Style.init();
    ui.printHeadingBadge(allocator, "knot check", "QUIC", .accent, "peer reachability probe");
    ui.printRule(allocator, 64);

    var checked: usize = 0;
    var failures: usize = 0;

    const now_sec = compat.nowSec();
    for (roster.peers.items) |peer| {
        if (!peer.isActive(now_sec)) continue;
        if (std.mem.eql(u8, peer.did, id.did)) continue;
        if (target_q) |q| {
            if (!std.mem.eql(u8, peer.name, q) and !std.mem.eql(u8, peer.did, q)) continue;
        }
        if (peer.endpoints.items.len == 0) continue;
        checked += 1;
        const start = compat.nowMs();
        if (mgr.dial(peer.endpoints.items[0], null, timeout_ms)) |_| {
            const elapsed: u64 = @intCast(@max(0, compat.nowMs() - start));
            compat.printStdout(allocator, "  {s}●{s} {s}{s:<14}{s} {s}{d:>4}ms{s}  {s}{s}{s}\n", .{
                st.ok(),               st.reset(), st.bold(),  peer.name, st.reset(),
                st.latencyFg(elapsed), elapsed,    st.reset(), st.mute(), peer.endpoints.items[0],
                st.reset(),
            });
        } else |err| {
            failures += 1;
            compat.printStderr(allocator, "  {s}✗{s} {s}{s:<14}{s} {s}unreachable{s}  {s}({s}){s}\n", .{
                st.bad(), st.reset(), st.bold(), peer.name,       st.reset(),
                st.bad(), st.reset(), st.mute(), @errorName(err), st.reset(),
            });
        }
    }
    if (checked == 0) {
        ui.printHint(allocator, "no peer endpoints found in roster", .{});
        ui.printHint(allocator, "run `knot peers` or join a peer first with `knot join <uri>`", .{});
        return;
    }
    compat.writeStdout("\n");
    if (failures == 0) {
        ui.printOk(allocator, "{d}/{d} peers reachable", .{ checked, checked });
    } else {
        ui.printErr(allocator, "{d}/{d} peers reachable ({d} failed)", .{ checked - failures, checked, failures });
        std.process.exit(1);
    }
}

fn formatPeerState(
    allocator: std.mem.Allocator,
    st: ui.Style,
    status: []const u8,
    expires_at: i64,
    expired: bool,
    now_sec: i64,
) ![]u8 {
    if (std.mem.eql(u8, status, "revoked")) {
        return ui.paint(allocator, st, st.bad(), "✗ revoked");
    }
    if (expired or std.mem.eql(u8, status, "expired")) {
        return ui.paint(allocator, st, st.bad(), "✗ expired");
    }
    if (expires_at > 0) {
        var dbuf: [32]u8 = undefined;
        const lbl = try std.fmt.allocPrint(allocator, "◐ {s}", .{ui.formatDuration(&dbuf, expires_at - now_sec)});
        defer allocator.free(lbl);
        return ui.paint(allocator, st, st.warn(), lbl);
    }
    return ui.paint(allocator, st, st.ok(), "● trusted");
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
