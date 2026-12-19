const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;
const compat = @import("../core/compat.zig");
const paths_mod = @import("../core/paths.zig");
const cli = @import("../core/cli.zig");
const ui = @import("../core/ui.zig");
const qr = @import("../core/qr.zig");
const config_mod = @import("../core/lua/config.zig");
const lua_runtime = @import("../core/lua/runtime.zig");
const identity_mod = @import("../mesh/identity.zig");
const roster_mod = @import("../mesh/roster.zig");
const invite_mod = @import("../mesh/invite.zig");
const wire = @import("../mesh/wire.zig");
const peer_mgr = @import("../mesh/peer_mgr.zig");
const client = @import("client.zig");
const daemon_cmd = @import("daemon_cmd.zig");
const top_cmd = @import("top_cmd.zig");

var g_ping_stop = std.atomic.Value(bool).init(false);

fn handlePingSig(_: posix.SIG) callconv(.c) void {
    g_ping_stop.store(true, .release);
}

fn detectDaemonPublicAddr(allocator: std.mem.Allocator, sock: []const u8) ?[]u8 {
    const resp = client.callDaemon(allocator, sock, "{\"call\":\"status\"}") catch return null;
    defer allocator.free(resp);
    const j = std.json.parseFromSlice(std.json.Value, allocator, resp, .{}) catch return null;
    defer j.deinit();
    if (j.value != .object) return null;
    const res = j.value.object.get("result") orelse return null;
    if (res != .array or res.array.items.len == 0 or res.array.items[0] != .object) return null;
    const obj = res.array.items[0].object;
    if (getStr(obj, "srflx")) |srflx| {
        if (srflx.len > 0) return allocator.dupe(u8, srflx) catch null;
    }
    return null;
}

pub fn handleInvite(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{ "config", "name", "tags", "allow", "role", "ttl", "addr", "for", "expires", "lease" });
    defer parsed.deinit();

    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();

    const ttl_label = parsed.getValue("ttl") orelse "15m";
    const ttl_sec = try invite_mod.parseTtlSec(ttl_label);
    const lease_label = parsed.getValue("for") orelse parsed.getValue("expires") orelse parsed.getValue("lease");
    const peer_ttl_sec: i64 = if (lease_label) |ll| try invite_mod.parseTtlSec(ll) else 0;

    var tags = try splitCsv(allocator, parsed.getValue("tags"));
    defer freeSliceList(allocator, &tags);
    var allow = try splitCsv(allocator, parsed.getValue("allow"));
    defer freeSliceList(allocator, &allow);

    const role = if (parsed.getValue("role")) |r| config_mod.NodeRole.parse(r) else .peer;
    const invite_name = parsed.getValue("name") orelse "";
    const sock = try p.socketFile();
    defer allocator.free(sock);

    var tok_id_owned: []u8 = undefined;
    var uri_owned: []u8 = undefined;
    var addr_owned: []u8 = undefined;

    // Prefer minting via the live daemon so system-mode state ownership stays under the `knot` user.
    const minted_via_daemon = blk: {
        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(allocator);
        var nbuf: [32]u8 = undefined;
        try req.appendSlice(allocator, "{\"call\":\"admin.invite\",\"arg\":{\"addr\":");
        try wire.jsonEscapeAppend(allocator, &req, parsed.getValue("addr") orelse "");
        try req.appendSlice(allocator, ",\"name\":");
        try wire.jsonEscapeAppend(allocator, &req, invite_name);
        try req.appendSlice(allocator, ",\"role\":");
        try wire.jsonEscapeAppend(allocator, &req, role.asStr());
        try req.appendSlice(allocator, ",\"ttl_sec\":");
        try req.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{ttl_sec}));
        try req.appendSlice(allocator, ",\"peer_ttl_sec\":");
        try req.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{peer_ttl_sec}));
        try req.appendSlice(allocator, ",\"tags\":[");
        for (tags.items, 0..) |t, ti| {
            if (ti > 0) try req.append(allocator, ',');
            try wire.jsonEscapeAppend(allocator, &req, t);
        }
        try req.appendSlice(allocator, "],\"allow\":[");
        for (allow.items, 0..) |a, ai| {
            if (ai > 0) try req.append(allocator, ',');
            try wire.jsonEscapeAppend(allocator, &req, a);
        }
        try req.appendSlice(allocator, "]}}");

        const resp = client.callDaemon(allocator, sock, req.items) catch break :blk false;
        defer allocator.free(resp);
        if (client.daemonReplyError(allocator, resp)) |err_msg| {
            defer allocator.free(err_msg);
            ui.printErr(allocator, "invite mint failed: {s}", .{err_msg});
            std.process.exit(1);
        }
        const j = std.json.parseFromSlice(std.json.Value, allocator, resp, .{}) catch break :blk false;
        defer j.deinit();
        if (j.value != .object) break :blk false;
        const res = j.value.object.get("result") orelse break :blk false;
        if (res != .array or res.array.items.len == 0 or res.array.items[0] != .object) break :blk false;
        const robj = res.array.items[0].object;
        const rid = getStr(robj, "id") orelse break :blk false;
        const ruri = getStr(robj, "uri") orelse break :blk false;
        const raddr = getStr(robj, "addr") orelse "";
        tok_id_owned = try allocator.dupe(u8, rid);
        errdefer allocator.free(tok_id_owned);
        uri_owned = try allocator.dupe(u8, ruri);
        errdefer allocator.free(uri_owned);
        addr_owned = try allocator.dupe(u8, raddr);
        break :blk true;
    };

    if (!minted_via_daemon) {
        try p.ensureStateDirs();
        var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
        defer rt.deinit();
        var id = try identity_mod.NodeIdentity.loadOrCreate(allocator, &p);
        defer id.deinit();

        const addr_res: []u8 = if (parsed.getValue("addr")) |av|
            try allocator.dupe(u8, av)
        else if (detectDaemonPublicAddr(allocator, sock)) |pub_ep|
            pub_ep
        else if (rt.config.relays.items.len > 0)
            try allocator.dupe(u8, rt.config.relays.items[0])
        else blk: {
            const hp = try wire.parseHostPort(rt.config.listen, 7443);
            const host = if (std.mem.eql(u8, hp.host, "0.0.0.0")) "127.0.0.1" else hp.host;
            break :blk try std.fmt.allocPrint(allocator, "{s}:{d}", .{ host, hp.port });
        };
        errdefer allocator.free(addr_res);

        var tok = try invite_mod.mintInvite(allocator, &id, .{
            .inviter_addr = addr_res,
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
        const inv_lock = compat.FileLock.acquire(allocator, invites_path);
        defer if (inv_lock) |l| l.release();
        var store = try invite_mod.InviteStore.load(allocator, invites_path);
        defer store.deinit();
        try store.add(try tok.clone(allocator));
        try store.save(invites_path);

        tok_id_owned = try allocator.dupe(u8, tok.id);
        errdefer allocator.free(tok_id_owned);
        uri_owned = try tok.toUri(allocator);
        addr_owned = addr_res;
    }
    defer allocator.free(tok_id_owned);
    defer {
        std.crypto.secureZero(u8, uri_owned);
        allocator.free(uri_owned);
    }
    defer allocator.free(addr_owned);

    const uri = uri_owned;
    const addr = addr_owned;

    if (parsed.hasFlag("json")) {
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(allocator);
        try out.appendSlice(allocator, "{\"id\":");
        try wire.jsonEscapeAppend(allocator, &out, tok_id_owned);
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

    if (parsed.hasFlag("copy") or parsed.hasFlag("c")) {
        if (compat.copyToClipboard(uri)) {
            if (!parsed.hasFlag("raw") and !parsed.hasFlag("json")) {
                ui.printOk(allocator, "copied invite URI to clipboard", .{});
            }
        } else {
            ui.printWarn(allocator, "clipboard tool not found (install wl-copy or xclip)", .{});
        }
    }

    if (parsed.hasFlag("raw") or !ui.Style.isStdoutTty()) {
        compat.printStdout(allocator, "{s}\n", .{uri});
        return;
    }

    const st = ui.Style.init();
    ui.printHeadingBadge(allocator, "knot invite", role.asStr(), ui.Style.roleKind(role.asStr()), "signed PQ one-time token");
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
    if (parsed.hasFlag("qr")) {
        compat.writeStdout("\n");
        if (qr.encode(allocator, uri)) |mat_v| {
            var mat = mat_v;
            defer mat.deinit();
            if (mat.renderHalfBlocks(allocator, 2)) |qr_txt| {
                defer allocator.free(qr_txt);
                compat.writeStdout(qr_txt);
            } else |_| {}
        } else |_| {
            ui.printWarn(allocator, "invite URI too large for QR code", .{});
        }
    }
    compat.printStdout(allocator, "\n  {s}{s}{s}{s}\n\n", .{ st.ok(), st.bold(), uri, st.reset() });
    if (peer_ttl_sec > 0) {
        ui.printHint(allocator, "zero-trace guest join: knot m join '{s}' --ephemeral", .{uri});
        ui.printHint(allocator, "standard join:         knot m join '{s}'", .{uri});
    } else {
        ui.printHint(allocator, "run on the new machine: knot m join '{s}'", .{uri});
        ui.printHint(allocator, "zero-trace guest join:  knot m join '{s}' --ephemeral", .{uri});
    }
    ui.printHint(allocator, "tip: pass --copy (-c), --qr, or --raw for scripts", .{});
}

pub fn handleJoin(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{ "config", "timeout", "listen", "cidr", "dns-port" });
    defer parsed.deinit();

    var owned_uri: ?[]u8 = null;
    defer if (owned_uri) |u| {
        std.crypto.secureZero(u8, u);
        allocator.free(u);
    };

    const uri = if (parsed.positionals.items.len > 0 and !std.mem.eql(u8, parsed.positionals.items[0], "-"))
        parsed.positionals.items[0]
    else blk: {
        const explicit_stdin = parsed.positionals.items.len > 0 and std.mem.eql(u8, parsed.positionals.items[0], "-");
        if (!explicit_stdin) {
            if (compat.getenv("KNOT_INVITE_URI")) |ev| {
                const trimmed = std.mem.trim(u8, ev, " \t\r\n'\"");
                if (std.mem.startsWith(u8, trimmed, "knot://")) break :blk trimmed;
            }
        }
        // Read invite URI from piped stdin or clipboard when omitted or '-'.
        const stdin_tty = (posix.tcgetattr(posix.STDIN_FILENO) catch null) != null;
        if (explicit_stdin or !stdin_tty) {
            if (compat.readAllFd(allocator, posix.STDIN_FILENO, 16 * 1024)) |raw| {
                const trimmed = std.mem.trim(u8, raw, " \t\r\n'\"");
                if (std.mem.startsWith(u8, trimmed, "knot://")) {
                    owned_uri = raw;
                    break :blk trimmed;
                }
                std.crypto.secureZero(u8, raw);
                allocator.free(raw);
            } else |_| {}
        }
        if (!explicit_stdin) {
            if (compat.readFromClipboard(allocator)) |clip| {
                const trimmed = std.mem.trim(u8, clip, " \t\r\n'\"");
                if (std.mem.startsWith(u8, trimmed, "knot://")) {
                    owned_uri = clip;
                    ui.printInfo(allocator, "read invite URI from clipboard", .{});
                    break :blk trimmed;
                }
                std.crypto.secureZero(u8, clip);
                allocator.free(clip);
            }
        }
        ui.printErr(allocator, "usage: knot m join [knot://...|-] [--ephemeral]", .{});
        ui.printHintStderr(allocator, "pass a URI, set KNOT_INVITE_URI, pipe via stdin, or copy to clipboard", .{});
        std.process.exit(2);
    };
    if (std.mem.startsWith(u8, std.mem.trim(u8, uri, " \t\r\n'\""), "knot-share://")) {
        ui.printErr(allocator, "that URI is a zero-roster share token, not a mesh invite", .{});
        ui.printHintStderr(allocator, "connect with `knot p share connect '<uri>'` or pipe raw stdio with `knot p nc '<uri>'`", .{});
        std.process.exit(2);
    }
    var tok = try invite_mod.InviteToken.fromUri(allocator, uri);
    defer tok.deinit(allocator);
    if (!tok.verify(allocator)) {
        ui.printErr(allocator, "invite token signature invalid or expired", .{});
        ui.printHintStderr(allocator, "ask the inviter to mint a fresh token with `knot m invite`", .{});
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
        ui.printHint(allocator, "run `knot m ls` to inspect the mesh", .{});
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

    if (parsed.hasFlag("watch") or parsed.hasFlag("w")) {
        return top_cmd.handleTop(allocator, args);
    }
    if (parsed.positionals.items.len > 0) {
        return showPeerDetail(allocator, parsed.positionals.items[0], parsed.hasFlag("system"), parsed.hasFlag("json"));
    }

    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    const show_all = parsed.hasFlag("all");
    const wide = parsed.hasFlag("wide") or parsed.hasFlag("W");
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
                        if (wide) "live mesh roster (wide)" else "live mesh roster",
                    );
                    compat.writeStdout("\n");
                    if (visible_count == 0) {
                        ui.printHint(allocator, "no peers yet — run `knot m invite` or `knot m join <uri>`", .{});
                        return;
                    }

                    var owned: std.ArrayList([]u8) = .empty;
                    defer {
                        for (owned.items) |c| allocator.free(c);
                        owned.deinit(allocator);
                    }
                    var row_buf_std: [][6][]const u8 = if (!wide) try allocator.alloc([6][]const u8, visible_count) else &.{};
                    defer if (!wide) allocator.free(row_buf_std);
                    var row_buf_wide: [][10][]const u8 = if (wide) try allocator.alloc([10][]const u8, visible_count) else &.{};
                    defer if (wide) allocator.free(row_buf_wide);
                    var row_slices: std.ArrayList([]const []const u8) = .empty;
                    defer row_slices.deinit(allocator);

                    var idx: usize = 0;
                    const now_sec = compat.nowSec();
                    const now_ms = compat.nowMs();
                    for (items) |item| {
                        if (item != .object) continue;
                        const obj = item.object;
                        const status = getStr(obj, "status") orelse "trusted";
                        const expired = if (obj.get("expired")) |ev| (ev == .bool and ev.bool) else false;
                        const expires_at: i64 = if (obj.get("expires_at")) |xv| (if (xv == .integer) xv.integer else 0) else 0;
                        if (!show_all and (!std.mem.eql(u8, status, "trusted") or expired)) continue;
                        const name = getStr(obj, "name") orelse "?";
                        const role = getStr(obj, "role") orelse "peer";
                        const ip4 = getStr(obj, "overlay_ipv4") orelse "-";
                        const path = getStr(obj, "path") orelse "offline";
                        const rtt_ms: u64 = blk: {
                            if (obj.get("rtt_ms")) |rv| if (rv == .integer and rv.integer >= 0) break :blk @intCast(rv.integer);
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
                            if (obj.get("is_self")) |sv| if (sv == .bool) break :blk sv.bool;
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

                        if (wide) {
                            const ep = getStr(obj, "endpoint") orelse "";
                            const ep_c = try ui.paint(allocator, st, st.mute(), if (ep.len > 0) ep else "—");
                            try owned.append(allocator, ep_c);

                            const tags_s = try joinJsonStrArray(allocator, obj.get("tags"));
                            defer allocator.free(tags_s);
                            const tags_c = try ui.paint(allocator, st, st.pink(), if (tags_s.len > 0) tags_s else "—");
                            try owned.append(allocator, tags_c);

                            const conn_ms: i64 = if (obj.get("connected_at_ms")) |cv| (if (cv == .integer) cv.integer else 0) else 0;
                            const up_c = if (conn_ms > 0 and now_ms >= conn_ms) blk: {
                                var ubuf: [32]u8 = undefined;
                                break :blk try ui.paint(allocator, st, st.mute(), ui.formatDuration(&ubuf, @divTrunc(now_ms - conn_ms, 1000)));
                            } else try ui.paint(allocator, st, st.mute(), "—");
                            try owned.append(allocator, up_c);

                            const pin = getStr(obj, "pq_pin") orelse "";
                            const short_pin = if (pin.len > 12) pin[0..12] else if (pin.len > 0) pin else "—";
                            const pin_c = try ui.paint(allocator, st, st.accent(), short_pin);
                            try owned.append(allocator, pin_c);

                            row_buf_wide[idx] = .{ name_c, role_c, state_c, ip_c, path_c, rtt_c, ep_c, tags_c, up_c, pin_c };
                            try row_slices.append(allocator, &row_buf_wide[idx]);
                        } else {
                            row_buf_std[idx] = .{ name_c, role_c, state_c, ip_c, path_c, rtt_c };
                            try row_slices.append(allocator, &row_buf_std[idx]);
                        }
                        idx += 1;
                    }
                    if (wide) {
                        ui.printTable(allocator, &.{ "NODE", "ROLE", "STATE", "OVERLAY", "PATH", "RTT", "ENDPOINT", "TAGS", "UPTIME", "PQ PIN" }, row_slices.items);
                    } else {
                        ui.printTable(allocator, &.{ "NODE", "ROLE", "STATE", "OVERLAY", "PATH", "RTT" }, row_slices.items);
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
    const roster_lock = compat.FileLock.acquire(allocator, rp);
    defer if (roster_lock) |l| l.release();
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
        ui.printHint(allocator, "mint an invite with `knot m invite` or join with `knot m join <knot://...>`", .{});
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
    ui.printHint(allocator, "start the daemon (`knot n run --userspace`) to see live QUIC paths & RTT", .{});
}

pub fn handleRevoke(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{"config"});
    defer parsed.deinit();

    if (parsed.positionals.items.len == 0) {
        ui.printErr(allocator, "usage: knot m revoke <peer|did> [--yes]", .{});
        ui.printHintStderr(allocator, "run `knot m ls` to see peer names and DIDs", .{});
        std.process.exit(2);
    }
    const target = parsed.positionals.items[0];
    const skip_confirm = parsed.hasFlag("yes") or parsed.hasFlag("y");
    if (!skip_confirm and ui.Style.isStdoutTty() and (posix.tcgetattr(posix.STDIN_FILENO) catch null) != null) {
        const st_c = ui.Style.init();
        compat.printStdout(allocator, "  {s}!{s} permanently revoke {s}{s}{s} across the entire mesh? [y/N] ", .{
            st_c.warn(), st_c.reset(), st_c.bad(), target, st_c.reset(),
        });
        var ans: [16]u8 = undefined;
        const n = compat.readSomeFd(posix.STDIN_FILENO, &ans) catch 0;
        const reply = std.mem.trim(u8, ans[0..n], " \t\r\n");
        if (reply.len == 0 or (reply[0] != 'y' and reply[0] != 'Y')) {
            ui.printHint(allocator, "cancelled (pass --yes to skip confirmation)", .{});
            return;
        }
    }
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
    const roster_lock = compat.FileLock.acquire(allocator, rp);
    defer if (roster_lock) |l| l.release();
    var roster = try roster_mod.Roster.loadOrInit(allocator, rp, id.did);
    defer roster.deinit();

    const found = roster.findPeer(target) orelse {
        ui.printErr(allocator, "peer not found: {s}", .{target});
        ui.printHintStderr(allocator, "run `knot m ls --all` to list all known peers", .{});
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
    const sub = if (args.len > 0) args[0] else "ls";
    const rest = if (args.len > 0) args[1..] else args;

    var parsed = try cli.parse(allocator, rest, &.{"config"});
    defer parsed.deinit();

    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
    defer rt.deinit();
    const st = ui.Style.init();

    if (std.mem.eql(u8, sub, "ls") or std.mem.eql(u8, sub, "list")) {
        var cbuf: [24]u8 = undefined;
        ui.printHeadingBadge(
            allocator,
            "knot m acl",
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
            ui.printErr(allocator, "usage: knot m acl check <peer> <capability>", .{});
            ui.printHintStderr(allocator, "example: knot m acl check nova ssh", .{});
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
    ui.printHintStderr(allocator, "valid subcommands: ls, check", .{});
    std.process.exit(2);
}

pub fn handlePing(allocator: std.mem.Allocator, args: []const []const u8) !void {
    return runCheckOrPing(allocator, args, true);
}

pub fn handleCheck(allocator: std.mem.Allocator, args: []const []const u8) !void {
    return runCheckOrPing(allocator, args, false);
}

fn runCheckOrPing(allocator: std.mem.Allocator, args: []const []const u8, is_ping_cmd: bool) !void {
    var parsed = try cli.parse(allocator, args, &.{ "config", "timeout", "c", "count" });
    defer parsed.deinit();

    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    const sock = try p.socketFile();
    defer allocator.free(sock);
    const st = ui.Style.init();

    const target_q = if (parsed.positionals.items.len > 0) parsed.positionals.items[0] else null;
    const count_opt: ?usize = blk: {
        if (parsed.getValue("c") orelse parsed.getValue("count")) |cv| {
            break :blk try std.fmt.parseInt(usize, cv, 10);
        }
        break :blk null;
    };

    // Continuous daemon-routed ping when invoked as `knot ping <peer>` (or `-c N`).
    if (target_q != null and (is_ping_cmd or count_opt != null)) {
        const peer_q = target_q.?;
        const max_count = count_opt orelse 0;
        g_ping_stop.store(false, .release);
        const sa = posix.Sigaction{
            .handler = .{ .handler = handlePingSig },
            .mask = posix.sigemptyset(),
            .flags = 0,
        };
        posix.sigaction(posix.SIG.INT, &sa, null);
        posix.sigaction(posix.SIG.TERM, &sa, null);

        ui.printHeadingBadge(allocator, "knot m ping", peer_q, .accent, "PQ QUIC latency probe");
        ui.printRule(allocator, 64);

        var sent: usize = 0;
        var ok_n: usize = 0;
        var min_rtt: u64 = std.math.maxInt(u64);
        var max_rtt: u64 = 0;
        var sum_rtt: u64 = 0;

        while (!g_ping_stop.load(.acquire)) {
            if (max_count > 0 and sent >= max_count) break;
            sent += 1;

            var req: std.ArrayList(u8) = .empty;
            defer req.deinit(allocator);
            try req.appendSlice(allocator, "{\"call\":\"ping\",\"arg\":");
            try wire.jsonEscapeAppend(allocator, &req, peer_q);
            try req.append(allocator, '}');

            if (client.callDaemon(allocator, sock, req.items)) |resp| {
                defer allocator.free(resp);
                if (client.daemonReplyError(allocator, resp)) |e| {
                    defer allocator.free(e);
                    compat.printStderr(allocator, "  {s}✗{s} seq={d:<3}  {s}{s}{s}\n", .{
                        st.bad(), st.reset(), sent, st.bad(), e, st.reset(),
                    });
                } else {
                    const j = std.json.parseFromSlice(std.json.Value, allocator, resp, .{}) catch null;
                    defer if (j) |jv| jv.deinit();
                    var path_s: []const u8 = "direct";
                    var ep_s: []const u8 = "";
                    var rtt: u64 = 0;
                    if (j) |jv| {
                        if (jv.value == .object) if (jv.value.object.get("result")) |rv| if (rv == .array and rv.array.items.len > 0 and rv.array.items[0] == .object) {
                            const obj = rv.array.items[0].object;
                            path_s = getStr(obj, "path") orelse "direct";
                            ep_s = getStr(obj, "endpoint") orelse "";
                            if (obj.get("rtt_ms")) |tv| if (tv == .integer and tv.integer >= 0) {
                                rtt = @intCast(tv.integer);
                            };
                        };
                    }
                    ok_n += 1;
                    if (rtt < min_rtt) min_rtt = rtt;
                    if (rtt > max_rtt) max_rtt = rtt;
                    sum_rtt += rtt;
                    compat.printStdout(allocator, "  {s}●{s} seq={d:<3}  {s}{s:<7}{s}  {s}{d:>4}ms{s}  {s}{s}{s}\n", .{
                        st.ok(),                              st.reset(), sent,
                        st.kindFg(ui.Style.pathKind(path_s)), path_s,     st.reset(),
                        st.latencyFg(rtt),                    rtt,        st.reset(),
                        st.mute(),                            ep_s,       st.reset(),
                    });
                }
            } else |_| {
                ui.printErr(allocator, "knot daemon is not running (required for NAT-traversed ping)", .{});
                std.process.exit(1);
            }
            if (max_count > 0 and sent >= max_count) break;
            var waited: usize = 0;
            while (waited < 1000 and !g_ping_stop.load(.acquire)) : (waited += 50) {
                compat.sleepMs(50);
            }
        }
        compat.writeStdout("\n");
        if (ok_n > 0) {
            ui.printOk(allocator, "{s}: {d}/{d} ok · min/avg/max = {d}/{d}/{d}ms", .{
                peer_q, ok_n, sent, min_rtt, sum_rtt / ok_n, max_rtt,
            });
        } else {
            ui.printErr(allocator, "{s}: 0/{d} replies received", .{ peer_q, sent });
            std.process.exit(1);
        }
        return;
    }

    // One-shot fleet reachability probe (daemon-first so it traverses NATs!).
    if (client.callDaemon(allocator, sock, "{\"call\":\"peers\"}")) |peers_resp| {
        defer allocator.free(peers_resp);
        const j = try std.json.parseFromSlice(std.json.Value, allocator, peers_resp, .{});
        defer j.deinit();
        if (j.value == .object) if (j.value.object.get("result")) |rv| if (rv == .array and rv.array.items.len > 0 and rv.array.items[0] == .array) {
            ui.printHeadingBadge(allocator, "knot m ping", "PQ QUIC", .accent, "peer reachability probe");
            ui.printRule(allocator, 64);

            var checked: usize = 0;
            var failures: usize = 0;
            for (rv.array.items[0].array.items) |item| {
                if (item != .object) continue;
                const obj = item.object;
                if (obj.get("is_self")) |sv| if (sv == .bool and sv.bool) continue;
                const status = getStr(obj, "status") orelse "trusted";
                const expired = if (obj.get("expired")) |ev| (ev == .bool and ev.bool) else false;
                if (!std.mem.eql(u8, status, "trusted") or expired) continue;
                const name = getStr(obj, "name") orelse continue;
                if (target_q) |q| {
                    if (!std.mem.eql(u8, name, q)) continue;
                }
                checked += 1;

                var req: std.ArrayList(u8) = .empty;
                defer req.deinit(allocator);
                try req.appendSlice(allocator, "{\"call\":\"ping\",\"arg\":");
                try wire.jsonEscapeAppend(allocator, &req, name);
                try req.append(allocator, '}');
                if (client.callDaemon(allocator, sock, req.items)) |presp| {
                    defer allocator.free(presp);
                    if (client.daemonReplyError(allocator, presp)) |e| {
                        defer allocator.free(e);
                        failures += 1;
                        compat.printStderr(allocator, "  {s}✗{s} {s}{s:<14}{s} {s}unreachable{s}  {s}({s}){s}\n", .{
                            st.bad(), st.reset(), st.bold(), name, st.reset(),
                            st.bad(), st.reset(), st.mute(), e,    st.reset(),
                        });
                    } else {
                        const pj = std.json.parseFromSlice(std.json.Value, allocator, presp, .{}) catch null;
                        defer if (pj) |pv| pv.deinit();
                        var rtt: u64 = 0;
                        var path_s: []const u8 = "direct";
                        var ep_s: []const u8 = "";
                        if (pj) |pv| if (pv.value == .object) if (pv.value.object.get("result")) |prv| if (prv == .array and prv.array.items.len > 0 and prv.array.items[0] == .object) {
                            const po = prv.array.items[0].object;
                            path_s = getStr(po, "path") orelse "direct";
                            ep_s = getStr(po, "endpoint") orelse "";
                            if (po.get("rtt_ms")) |tv| if (tv == .integer and tv.integer >= 0) {
                                rtt = @intCast(tv.integer);
                            };
                        };
                        compat.printStdout(allocator, "  {s}●{s} {s}{s:<14}{s} {s}{d:>4}ms{s}  {s}{s:<7}{s}  {s}{s}{s}\n", .{
                            st.ok(),           st.reset(), st.bold(),  name,                                 st.reset(),
                            st.latencyFg(rtt), rtt,        st.reset(), st.kindFg(ui.Style.pathKind(path_s)), path_s,
                            st.reset(),        st.mute(),  ep_s,       st.reset(),
                        });
                    }
                } else |_| {
                    failures += 1;
                }
            }
            if (checked == 0) {
                ui.printHint(allocator, "no active peers found in roster", .{});
                return;
            }
            compat.writeStdout("\n");
            if (failures == 0) {
                ui.printOk(allocator, "{d}/{d} peers reachable", .{ checked, checked });
            } else {
                ui.printErr(allocator, "{d}/{d} peers reachable ({d} failed)", .{ checked - failures, checked, failures });
                std.process.exit(1);
            }
            return;
        };
    } else |_| {}

    var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
    defer rt.deinit();
    var id = try identity_mod.NodeIdentity.loadOrCreate(allocator, &p);
    defer id.deinit();
    const rp = try p.rosterLockFile();
    defer allocator.free(rp);
    const roster_lock = compat.FileLock.acquire(allocator, rp);
    defer if (roster_lock) |l| l.release();
    var roster = try roster_mod.Roster.loadOrInit(allocator, rp, id.did);
    defer roster.deinit();
    var invites = invite_mod.InviteStore.init(allocator);
    defer invites.deinit();

    const timeout_ms: u32 = if (parsed.getValue("timeout")) |t| try std.fmt.parseInt(u32, t, 10) else 2000;
    var mgr = try peer_mgr.PeerManager.init(allocator, &id, &rt.config, &roster, &invites, "0.0.0.0:0");
    defer mgr.deinit();

    ui.printHeadingBadge(allocator, "knot m ping", "QUIC", .accent, "peer reachability probe (offline)");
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
        ui.printHint(allocator, "run `knot m ls` or join a peer first with `knot m join <uri>`", .{});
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

fn showPeerDetail(allocator: std.mem.Allocator, query: []const u8, is_system: bool, as_json: bool) !void {
    var p = try paths_mod.Paths.resolve(allocator, is_system);
    defer p.deinit();
    const sock = try p.socketFile();
    defer allocator.free(sock);
    const st = ui.Style.init();

    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(allocator);
    try req.appendSlice(allocator, "{\"call\":\"peer\",\"arg\":");
    try wire.jsonEscapeAppend(allocator, &req, query);
    try req.append(allocator, '}');

    if (client.callDaemon(allocator, sock, req.items)) |resp| {
        defer allocator.free(resp);
        if (as_json) {
            compat.printStdout(allocator, "{s}\n", .{resp});
            return;
        }
        const j = try std.json.parseFromSlice(std.json.Value, allocator, resp, .{});
        defer j.deinit();
        if (j.value == .object) if (j.value.object.get("result")) |rv| if (rv == .array and rv.array.items.len > 0 and rv.array.items[0] == .object) {
            const obj = rv.array.items[0].object;
            const name = getStr(obj, "name") orelse query;
            const role = getStr(obj, "role") orelse "peer";
            const status = getStr(obj, "status") orelse "trusted";
            const expired = if (obj.get("expired")) |ev| (ev == .bool and ev.bool) else false;
            const expires_at: i64 = if (obj.get("expires_at")) |xv| (if (xv == .integer) xv.integer else 0) else 0;
            const path = getStr(obj, "path") orelse "offline";
            const rtt: u64 = if (obj.get("rtt_ms")) |tv| (if (tv == .integer and tv.integer >= 0) @intCast(tv.integer) else 0) else 0;
            const conn_ms: i64 = if (obj.get("connected_at_ms")) |cv| (if (cv == .integer) cv.integer else 0) else 0;

            ui.printHeadingBadge(allocator, name, role, ui.Style.roleKind(role), "peer details");
            ui.printRule(allocator, 64);
            const state_c = try formatPeerState(allocator, st, status, expires_at, expired, compat.nowSec());
            defer allocator.free(state_c);
            ui.printFact(allocator, "state", state_c);
            if (getStr(obj, "did")) |v| ui.printFactColored(allocator, "did", .accent, v);
            if (getStr(obj, "pq_pin")) |v| if (v.len > 0) ui.printFactColored(allocator, "pq pin", .pink, v);
            if (getStr(obj, "overlay_ipv4")) |v| ui.printFactColored(allocator, "overlay v4", .info, v);
            if (getStr(obj, "overlay_ipv6")) |v| if (v.len > 0) ui.printFactColored(allocator, "overlay v6", .info, v);
            if (getStr(obj, "endpoint")) |v| if (v.len > 0) ui.printFactColored(allocator, "endpoint", .mute, v);

            var pbuf: [64]u8 = undefined;
            const path_str = if (std.mem.eql(u8, path, "offline") or std.mem.eql(u8, path, "self"))
                path
            else
                std.fmt.bufPrint(&pbuf, "{s} ({d}ms)", .{ path, rtt }) catch path;
            ui.printFactColored(allocator, "path", ui.Style.pathKind(path), path_str);

            if (conn_ms > 0) {
                var ubuf: [32]u8 = undefined;
                ui.printFactColored(allocator, "uptime", .ok, ui.formatDuration(&ubuf, @divTrunc(compat.nowMs() - conn_ms, 1000)));
            }
            const tags_s = try joinJsonStrArray(allocator, obj.get("tags"));
            defer allocator.free(tags_s);
            if (tags_s.len > 0) ui.printFactColored(allocator, "tags", .pink, tags_s);
            const allow_s = try joinJsonStrArray(allocator, obj.get("allow"));
            defer allocator.free(allow_s);
            if (allow_s.len > 0) ui.printFactColored(allocator, "allow", .ok, allow_s);
            const sub_s = try joinJsonStrArray(allocator, obj.get("subnets"));
            defer allocator.free(sub_s);
            if (sub_s.len > 0) ui.printFactColored(allocator, "subnets", .warn, sub_s);
            return;
        };
    } else |_| {}

    var id = try identity_mod.NodeIdentity.loadOrCreate(allocator, &p);
    defer id.deinit();
    const rp = try p.rosterLockFile();
    defer allocator.free(rp);
    const roster_lock = compat.FileLock.acquire(allocator, rp);
    defer if (roster_lock) |l| l.release();
    var roster = try roster_mod.Roster.loadOrInit(allocator, rp, id.did);
    defer roster.deinit();
    const peer = roster.findPeer(query) orelse {
        ui.printErr(allocator, "peer not found: {s}", .{query});
        if (roster.suggestPeer(query)) |sug| {
            ui.printHintStderr(allocator, "did you mean `{s}`?", .{sug});
        }
        std.process.exit(1);
    };
    const now_sec = compat.nowSec();
    ui.printHeadingBadge(allocator, peer.name, peer.role.asStr(), ui.Style.roleKind(peer.role.asStr()), "peer details (offline)");
    ui.printRule(allocator, 64);
    const state_c = try formatPeerState(allocator, st, peer.status.asStr(), peer.expires_at, peer.isExpired(now_sec), now_sec);
    defer allocator.free(state_c);
    ui.printFact(allocator, "state", state_c);
    ui.printFactColored(allocator, "did", .accent, peer.did);
    var pin_buf: [64]u8 = undefined;
    if (peer.pqPinB64(allocator, &pin_buf)) |pin| ui.printFactColored(allocator, "pq pin", .pink, pin);
    ui.printFactColored(allocator, "overlay v4", .info, peer.overlay_ipv4);
    if (peer.endpoints.items.len > 0) ui.printFactColored(allocator, "endpoint", .mute, peer.endpoints.items[0]);
}

fn joinJsonStrArray(allocator: std.mem.Allocator, val: ?std.json.Value) ![]u8 {
    const v = val orelse return allocator.dupe(u8, "");
    if (v != .array or v.array.items.len == 0) return allocator.dupe(u8, "");
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (v.array.items, 0..) |it, i| {
        if (it != .string) continue;
        if (i > 0) try out.appendSlice(allocator, ", ");
        try out.appendSlice(allocator, it.string);
    }
    return out.toOwnedSlice(allocator);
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
