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
const mesh_store_mod = @import("../mesh/mesh_store.zig");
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
    var parsed = try cli.parse(allocator, args, &.{ "config", "net", "name", "tags", "group", "groups", "allow", "role", "ttl", "addr", "relay", "for", "expires", "lease" });
    defer parsed.deinit();

    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();

    const net_filter = parsed.getValue("net") orelse "";
    const ttl_label = parsed.getValue("ttl") orelse "15m";
    const ttl_sec = try invite_mod.parseTtlSec(ttl_label);
    const lease_label = parsed.getValue("for") orelse parsed.getValue("expires") orelse parsed.getValue("lease");
    const peer_ttl_sec: i64 = if (lease_label) |ll| try invite_mod.parseTtlSec(ll) else 0;

    var tags = try splitCsv(allocator, parsed.getValue("tags"));
    defer freeSliceList(allocator, &tags);
    if (parsed.getValue("group") orelse parsed.getValue("groups")) |gv| {
        var extra = try splitCsv(allocator, gv);
        defer freeSliceList(allocator, &extra);
        for (extra.items) |g| try tags.append(allocator, try allocator.dupe(u8, g));
    }
    var allow = try splitCsv(allocator, parsed.getValue("allow"));
    defer freeSliceList(allocator, &allow);
    for (allow.items) |cap| {
        if (!config_mod.isValidCapability(cap)) {
            ui.printErr(allocator, "invalid capability: {s}", .{cap});
            ui.printHintStderr(allocator, "valid capabilities: shell, exec, cp, vpn, proxy, pipe:<tool>, pipe:*, expose:<name>, *", .{});
            std.process.exit(2);
        }
    }

    const role = if (parsed.getValue("role")) |r| config_mod.NodeRole.parse(r) else .peer;
    const invite_name = parsed.getValue("name") orelse "";
    const sock = try p.socketFile();
    defer allocator.free(sock);

    var tok_id_owned: []u8 = undefined;
    var uri_owned: []u8 = undefined;
    var addr_owned: []u8 = undefined;
    var relay_owned: []u8 = undefined;
    var mesh_id_owned: []u8 = undefined;
    var mesh_name_owned: []u8 = undefined;

    // Prefer minting via the live daemon so system-mode state ownership stays under the `knot` user.
    const minted_via_daemon = blk: {
        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(allocator);
        var nbuf: [32]u8 = undefined;
        try req.appendSlice(allocator, "{\"call\":\"admin.invite\",\"arg\":{\"mesh\":");
        try wire.jsonEscapeAppend(allocator, &req, net_filter);
        try req.appendSlice(allocator, ",\"addr\":");
        try wire.jsonEscapeAppend(allocator, &req, parsed.getValue("addr") orelse "");
        try req.appendSlice(allocator, ",\"relay\":");
        try wire.jsonEscapeAppend(allocator, &req, parsed.getValue("relay") orelse "");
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
        defer {
            std.crypto.secureZero(u8, resp);
            allocator.free(resp);
        }
        if (client.daemonReplyError(allocator, resp)) |err_msg| {
            defer allocator.free(err_msg);
            if (std.mem.eql(u8, err_msg, "NoMeshConfigured")) {
                ui.printErr(allocator, "no mesh exists yet — create one first before inviting", .{});
                ui.printHintStderr(allocator, "run `knot m net create <name>` first, then `knot m invite`", .{});
                std.process.exit(1);
            }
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
        const rrelay = getStr(robj, "relay") orelse "";
        const rmid = getStr(robj, "mesh_id") orelse "";
        const rmname = getStr(robj, "mesh_name") orelse "";
        tok_id_owned = try allocator.dupe(u8, rid);
        errdefer allocator.free(tok_id_owned);
        uri_owned = try allocator.dupe(u8, ruri);
        errdefer allocator.free(uri_owned);
        addr_owned = try allocator.dupe(u8, raddr);
        errdefer allocator.free(addr_owned);
        relay_owned = try allocator.dupe(u8, rrelay);
        errdefer allocator.free(relay_owned);
        mesh_id_owned = try allocator.dupe(u8, rmid);
        errdefer allocator.free(mesh_id_owned);
        mesh_name_owned = try allocator.dupe(u8, rmname);
        break :blk true;
    };

    if (!minted_via_daemon) {
        try p.ensureStateDirs();
        var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
        defer rt.deinit();
        var id = try identity_mod.NodeIdentity.loadOrCreate(allocator, &p);
        defer id.deinit();

        var ms = try mesh_store_mod.MeshStore.loadOrInit(allocator, &p, &id, "");
        defer ms.deinit();
        const target_mesh = if (net_filter.len > 0)
            (ms.findMeshMut(net_filter) orelse {
                ui.printErr(allocator, "mesh not found: {s}", .{net_filter});
                std.process.exit(1);
            })
        else
            (ms.defaultMesh() orelse {
                ui.printErr(allocator, "no mesh exists yet — create one first before inviting", .{});
                ui.printHintStderr(allocator, "run `knot m net create <name>` first, then `knot m invite`", .{});
                std.process.exit(1);
            });
        if (rt.config.node_role == .relay) {
            if (target_mesh.roster.hasAnyAdmin()) {
                ui.printErr(allocator, "relay mesh already has an admin — mint invites from an admin node", .{});
                std.process.exit(1);
            }
            if (role != .admin) {
                ui.printErr(allocator, "a relay can only bootstrap its first `--role admin` invite", .{});
                std.process.exit(1);
            }
        }

        const addr_res: []u8 = if (parsed.getValue("addr")) |av|
            try allocator.dupe(u8, av)
        else if (detectDaemonPublicAddr(allocator, sock)) |pub_ep|
            pub_ep
        else blk: {
            const hp = try wire.parseHostPort(rt.config.listen, 7443);
            const host = if (std.mem.eql(u8, hp.host, "0.0.0.0")) "127.0.0.1" else hp.host;
            break :blk try std.fmt.allocPrint(allocator, "{s}:{d}", .{ host, hp.port });
        };
        errdefer allocator.free(addr_res);

        const relay_res: []u8 = if (parsed.getValue("relay")) |rv|
            try allocator.dupe(u8, rv)
        else if (rt.config.relays.items.len > 0)
            try allocator.dupe(u8, rt.config.relays.items[0])
        else
            try allocator.dupe(u8, "");
        errdefer allocator.free(relay_res);

        var tok = try invite_mod.mintInvite(allocator, &id, .{
            .mesh_id = target_mesh.id,
            .mesh_name = target_mesh.alias,
            .inviter_addr = addr_res,
            .relay_addr = relay_res,
            .name = invite_name,
            .role = role,
            .tags = tags.items,
            .allow = allow.items,
            .ttl_sec = ttl_sec,
            .peer_ttl_sec = peer_ttl_sec,
            .cloak_key = rt.config.cloak_key,
        });
        defer tok.deinit(allocator);

        try target_mesh.invites.add(try tok.clone(allocator));
        try target_mesh.save(allocator);

        tok_id_owned = try allocator.dupe(u8, tok.id);
        errdefer allocator.free(tok_id_owned);
        uri_owned = try tok.toUri(allocator);
        errdefer allocator.free(uri_owned);
        addr_owned = addr_res;
        relay_owned = relay_res;
        mesh_id_owned = try allocator.dupe(u8, target_mesh.id);
        errdefer allocator.free(mesh_id_owned);
        mesh_name_owned = try allocator.dupe(u8, target_mesh.alias);
    }
    defer allocator.free(tok_id_owned);
    defer {
        std.crypto.secureZero(u8, uri_owned);
        allocator.free(uri_owned);
    }
    defer allocator.free(addr_owned);
    defer allocator.free(relay_owned);
    defer allocator.free(mesh_id_owned);
    defer allocator.free(mesh_name_owned);

    const uri = uri_owned;
    const addr = addr_owned;

    if (parsed.hasFlag("json")) {
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(allocator);
        try out.appendSlice(allocator, "{\"id\":");
        try wire.jsonEscapeAppend(allocator, &out, tok_id_owned);
        try out.appendSlice(allocator, ",\"mesh_id\":");
        try wire.jsonEscapeAppend(allocator, &out, mesh_id_owned);
        try out.appendSlice(allocator, ",\"mesh_name\":");
        try wire.jsonEscapeAppend(allocator, &out, mesh_name_owned);
        try out.appendSlice(allocator, ",\"uri\":");
        try wire.jsonEscapeAppend(allocator, &out, uri);
        if (relay_owned.len > 0) {
            try out.appendSlice(allocator, ",\"relay\":");
            try wire.jsonEscapeAppend(allocator, &out, relay_owned);
        }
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
    if (mesh_name_owned.len > 0 or mesh_id_owned.len > 0) {
        var mbuf: [96]u8 = undefined;
        const mlbl = std.fmt.bufPrint(&mbuf, "{s} ({s})", .{ mesh_name_owned, mesh_id_owned }) catch mesh_name_owned;
        ui.printFactColored(allocator, "mesh", .accent, mlbl);
    }
    if (invite_name.len > 0) ui.printFactColored(allocator, "name", .accent, invite_name);
    ui.printFactColored(allocator, "address", .info, addr);
    if (relay_owned.len > 0) ui.printFactColored(allocator, "relay", .pink, relay_owned);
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
    var parsed = try cli.parse(allocator, args, &.{ "config", "timeout", "listen", "cidr", "dns-port", "as", "allow" });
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
        ui.printErr(allocator, "usage: knot m join [knot://...|-] [--as ALIAS] [--allow CSV|none|*] [--yes] [--ephemeral]", .{});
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

    const desired_alias = parsed.getValue("as") orelse (if (tok.mesh_name.len > 0) tok.mesh_name else "");
    var host_caps: std.ArrayList([]u8) = .empty;
    defer freeSliceList(allocator, &host_caps);
    const st = ui.Style.init();

    if (parsed.getValue("allow")) |allow_raw| {
        const tr = std.mem.trim(u8, allow_raw, " \t");
        if (!std.mem.eql(u8, tr, "none")) {
            var parsed_caps = try splitCsv(allocator, tr);
            defer freeSliceList(allocator, &parsed_caps);
            for (parsed_caps.items) |cap| {
                if (!config_mod.isValidCapability(cap)) {
                    ui.printErr(allocator, "invalid capability in --allow: {s}", .{cap});
                    std.process.exit(2);
                }
                try host_caps.append(allocator, try allocator.dupe(u8, cap));
            }
        }
    } else if (!parsed.hasFlag("yes") and !parsed.hasFlag("y") and ui.Style.isStdoutTty() and (posix.tcgetattr(posix.STDIN_FILENO) catch null) != null) {
        ui.printHeadingBadge(allocator, "knot join consent", if (tok.mesh_name.len > 0) tok.mesh_name else "mesh", .accent, "sovereign local host_cap");
        ui.printRule(allocator, 64);
        if (tok.mesh_id.len > 0) ui.printFactColored(allocator, "mesh id", .accent, tok.mesh_id);
        ui.printFactColored(allocator, "inviter", .info, tok.inviter_addr);
        var dbuf: [40]u8 = undefined;
        ui.printFactColored(allocator, "inviter did", .mute, ui.shortenDid(&dbuf, tok.inviter_did));
        ui.printFactColored(allocator, "assigned role", .pink, tok.role.asStr());
        compat.printStdout(allocator, "\n  allow inbound from this mesh? [1] full (*)  [2] cp only  [3] none (outbound-only)  [q] cancel: ", .{});
        var ans: [16]u8 = undefined;
        const n = compat.readSomeFd(posix.STDIN_FILENO, &ans) catch 0;
        const reply = std.mem.trim(u8, ans[0..n], " \t\r\n");
        if (reply.len == 0 or reply[0] == '1') {
            try host_caps.append(allocator, try allocator.dupe(u8, "*"));
        } else if (reply[0] == '2') {
            try host_caps.append(allocator, try allocator.dupe(u8, "cp"));
        } else if (reply[0] == '3') {
            // empty host_caps = outbound-only
        } else {
            ui.printHint(allocator, "join cancelled", .{});
            return;
        }
    } else {
        try host_caps.append(allocator, try allocator.dupe(u8, "*"));
    }

    // Zero-trace guest mode: launch an in-memory ephemeral daemon that joins immediately and writes nothing to disk.
    if (parsed.hasFlag("ephemeral")) {
        var fwd: std.ArrayList([]const u8) = .empty;
        defer fwd.deinit(allocator);
        try fwd.append(allocator, "--ephemeral");
        try fwd.append(allocator, "--join");
        try fwd.append(allocator, uri);
        if (desired_alias.len > 0) {
            try fwd.append(allocator, "--as");
            try fwd.append(allocator, desired_alias);
        }
        const allow_fwd = if (host_caps.items.len == 0) try allocator.dupe(u8, "none") else try std.mem.join(allocator, ",", host_caps.items);
        defer allocator.free(allow_fwd);
        try fwd.append(allocator, "--allow");
        try fwd.append(allocator, allow_fwd);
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
    defer {
        std.crypto.secureZero(u8, req.items);
        req.deinit(allocator);
    }
    try req.appendSlice(allocator, "{\"call\":\"admin.join\",\"arg\":{\"uri\":");
    try wire.jsonEscapeAppend(allocator, &req, uri);
    try req.appendSlice(allocator, ",\"alias\":");
    try wire.jsonEscapeAppend(allocator, &req, desired_alias);
    try req.appendSlice(allocator, ",\"host_cap\":[");
    for (host_caps.items, 0..) |c, ci| {
        if (ci > 0) try req.append(allocator, ',');
        try wire.jsonEscapeAppend(allocator, &req, c);
    }
    try req.appendSlice(allocator, "]}}");

    const cap_disp = if (host_caps.items.len == 0) try allocator.dupe(u8, "none (outbound-only)") else try std.mem.join(allocator, ",", host_caps.items);
    defer allocator.free(cap_disp);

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
        ui.printOk(allocator, "joined mesh via daemon ({s}{s}{s}, host_cap: {s})", .{ st.info(), tok.inviter_addr, st.reset(), cap_disp });
        ui.printHint(allocator, "run `knot m net ls` or `knot m ls` to inspect your meshes", .{});
        return;
    } else |_| {}

    var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
    defer rt.deinit();
    var id = try identity_mod.NodeIdentity.loadOrCreate(allocator, &p);
    defer id.deinit();

    var ms = try mesh_store_mod.MeshStore.loadOrInit(allocator, &p, &id, "");
    defer ms.deinit();
    var fallback_roster = try roster_mod.Roster.init(allocator, id.did);
    defer fallback_roster.deinit();
    var fallback_invites = invite_mod.InviteStore.init(allocator);
    defer fallback_invites.deinit();
    const def_m = ms.defaultMesh();

    const cloak_path = try p.cloakKeyFile();
    defer allocator.free(cloak_path);

    var mgr = try peer_mgr.PeerManager.init(
        allocator,
        &id,
        &rt.config,
        if (def_m) |dm| &dm.roster else &fallback_roster,
        if (def_m) |dm| &dm.invites else &fallback_invites,
        "0.0.0.0:0",
    );
    defer mgr.deinit();
    mgr.fallback_roster = &fallback_roster;
    mgr.fallback_invites = &fallback_invites;
    mgr.mesh_store = &ms;
    mgr.roster_path = if (def_m) |dm| dm.roster_path else null;
    mgr.cloak_key_path = cloak_path;

    const timeout_ms: u32 = if (parsed.getValue("timeout")) |t| try std.fmt.parseInt(u32, t, 10) else 6000;
    var jres = try mgr.joinWithInviteHostCap(&tok, desired_alias, host_caps.items, timeout_ms);
    defer jres.deinit(allocator);
    try ms.save();
    if (tok.cloak_key) |ck| {
        if (rt.config.cloak_key == null) {
            const ck_lock = try compat.FileLock.acquireStrict(allocator, cloak_path);
            defer ck_lock.release();
            if (!compat.fileExists(cloak_path)) {
                var line_buf: [wire.CLOAK_KEY_LEN * 2 + 1]u8 = undefined;
                defer std.crypto.secureZero(u8, &line_buf);
                var hex = wire.formatCloakKeyHex(ck);
                defer std.crypto.secureZero(u8, &hex);
                @memcpy(line_buf[0 .. wire.CLOAK_KEY_LEN * 2], &hex);
                line_buf[wire.CLOAK_KEY_LEN * 2] = '\n';
                try compat.writeFileAtomic(allocator, cloak_path, &line_buf, 0o600);
            }
        }
    }
    if (tok.relay_addr.len > 0 and rt.config.node_role != .relay) {
        const relays_path = try p.relaysFile();
        defer allocator.free(relays_path);
        _ = lua_runtime.addRelayToFile(allocator, relays_path, tok.relay_addr) catch {};
    }
    var did_buf: [40]u8 = undefined;
    ui.printOk(allocator, "joined {s}{s}{s} ({s}{s}{s}){s} — host_cap: {s}", .{
        st.bold(),
        jres.peer_name,
        st.reset(),
        st.mute(),
        ui.shortenDid(&did_buf, jres.peer_did),
        st.reset(),
        if (jres.via_relay) " via relay" else "",
        cap_disp,
    });
}

pub fn handlePeers(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{ "config", "net" });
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
    const net_filter = parsed.getValue("net") orelse "";
    const st = ui.Style.init();

    const sock = try p.socketFile();
    defer allocator.free(sock);
    var req: std.ArrayList(u8) = .empty;
    defer {
        std.crypto.secureZero(u8, req.items);
        req.deinit(allocator);
    }
    if (net_filter.len > 0) {
        try req.appendSlice(allocator, "{\"call\":\"peers\",\"arg\":{\"mesh\":");
        try wire.jsonEscapeAppend(allocator, &req, net_filter);
        try req.appendSlice(allocator, "}}");
    } else {
        try req.appendSlice(allocator, "{\"call\":\"peers\"}");
    }
    if (client.callDaemon(allocator, sock, req.items)) |resp| {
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
                        ui.printHint(allocator, "no peers yet — run `knot m net create <name>` or `knot m join <uri>`", .{});
                        return;
                    }

                    var owned: std.ArrayList([]u8) = .empty;
                    defer {
                        for (owned.items) |c| allocator.free(c);
                        owned.deinit(allocator);
                    }
                    var row_buf_std: [][7][]const u8 = if (!wide) try allocator.alloc([7][]const u8, visible_count) else &.{};
                    defer if (!wide) allocator.free(row_buf_std);
                    var row_buf_wide: [][11][]const u8 = if (wide) try allocator.alloc([11][]const u8, visible_count) else &.{};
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
                        const mesh_alias = getStr(obj, "mesh_alias") orelse "self";
                        const role = getStr(obj, "role") orelse "peer";
                        const ip4 = getStr(obj, "overlay_ipv4") orelse "-";
                        const path = getStr(obj, "path") orelse "offline";
                        const bridged = if (obj.get("bridged")) |bv| (bv == .bool and bv.bool) else false;
                        const via_s = getStr(obj, "via") orelse "";
                        const rtt_ms: u64 = blk: {
                            if (obj.get("rtt_ms")) |rv| if (rv == .integer and rv.integer >= 0) break :blk @intCast(rv.integer);
                            break :blk 0;
                        };

                        const name_c = try std.fmt.allocPrint(allocator, "{s}{s}{s}{s}", .{ st.bold(), st.bright(), name, st.reset() });
                        try owned.append(allocator, name_c);
                        const mesh_c = try ui.paint(allocator, st, st.accent(), mesh_alias);
                        try owned.append(allocator, mesh_c);
                        const role_c = try ui.badge(allocator, st, if (bridged) "bridge" else role, if (bridged) .pink else ui.Style.roleKind(role));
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
                        const path_c = if (bridged and via_s.len > 0)
                            try std.fmt.allocPrint(allocator, "{s}{s} {s} via {s}{s}", .{ path_fg, path_dot, path, via_s, st.reset() })
                        else
                            try std.fmt.allocPrint(allocator, "{s}{s} {s}{s}", .{ path_fg, path_dot, path, st.reset() });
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

                            row_buf_wide[idx] = .{ name_c, mesh_c, role_c, state_c, ip_c, path_c, rtt_c, ep_c, tags_c, up_c, pin_c };
                            try row_slices.append(allocator, &row_buf_wide[idx]);
                        } else {
                            row_buf_std[idx] = .{ name_c, mesh_c, role_c, state_c, ip_c, path_c, rtt_c };
                            try row_slices.append(allocator, &row_buf_std[idx]);
                        }
                        idx += 1;
                    }
                    if (wide) {
                        ui.printTable(allocator, &.{ "NODE", "MESH", "ROLE", "STATE", "OVERLAY", "PATH", "RTT", "ENDPOINT", "GROUPS", "UPTIME", "PQ PIN" }, row_slices.items);
                    } else {
                        ui.printTable(allocator, &.{ "NODE", "MESH", "ROLE", "STATE", "OVERLAY", "PATH", "RTT" }, row_slices.items);
                    }
                    return;
                }
            }
        }
    } else |_| {}

    var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
    defer rt.deinit();
    var id = try identity_mod.NodeIdentity.loadOrCreate(allocator, &p);
    defer id.deinit();
    var ms = try mesh_store_mod.MeshStore.loadOrInit(allocator, &p, &id, "");
    defer ms.deinit();

    if (parsed.hasFlag("json")) {
        const target_m = if (net_filter.len > 0) (ms.findMesh(net_filter) orelse ms.defaultMesh()) else ms.defaultMesh();
        if (target_m) |tm| {
            const json = try tm.roster.toJson(allocator);
            defer allocator.free(json);
            compat.printStdout(allocator, "{s}\n", .{json});
        } else {
            compat.writeStdout("{\"attestations\":[]}\n");
        }
        return;
    }

    const now_sec = compat.nowSec();
    var visible: usize = 0;
    for (ms.meshes.items) |m| {
        if (net_filter.len > 0 and !std.mem.eql(u8, m.id, net_filter) and !std.mem.eql(u8, m.alias, net_filter)) continue;
        for (m.roster.peers.items) |peer| {
            if (!show_all and !peer.isActive(now_sec)) continue;
            visible += 1;
        }
    }

    var cbuf: [24]u8 = undefined;
    ui.printHeadingBadge(
        allocator,
        "knot peers",
        std.fmt.bufPrint(&cbuf, "{d} saved", .{visible}) catch "saved",
        .mute,
        "persisted meshes (daemon offline)",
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
    var row_buf = try allocator.alloc([6][]const u8, visible);
    defer allocator.free(row_buf);
    var row_slices: std.ArrayList([]const []const u8) = .empty;
    defer row_slices.deinit(allocator);

    var idx: usize = 0;
    for (ms.meshes.items) |m| {
        if (net_filter.len > 0 and !std.mem.eql(u8, m.id, net_filter) and !std.mem.eql(u8, m.alias, net_filter)) continue;
        for (m.roster.peers.items) |peer| {
            if (!show_all and !peer.isActive(now_sec)) continue;
            const name_c = try std.fmt.allocPrint(allocator, "{s}{s}{s}{s}", .{ st.bold(), st.bright(), peer.name, st.reset() });
            try owned.append(allocator, name_c);
            const mesh_c = try ui.paint(allocator, st, st.accent(), m.alias);
            try owned.append(allocator, mesh_c);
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

            row_buf[idx] = .{ name_c, mesh_c, role_c, state_c, ip_c, did_c };
            try row_slices.append(allocator, &row_buf[idx]);
            idx += 1;
        }
    }
    ui.printTable(allocator, &.{ "NODE", "MESH", "ROLE", "STATE", "OVERLAY", "DID" }, row_slices.items);
    compat.writeStdout("\n");
    ui.printHint(allocator, "start the daemon (`knot n run --userspace`) to see live QUIC paths & RTT", .{});
}

pub fn handleNet(allocator: std.mem.Allocator, args: []const []const u8) !void {
    const sub = if (args.len > 0) args[0] else "ls";
    const rest = if (args.len > 0) args[1..] else args;

    var parsed = try cli.parse(allocator, rest, &.{"config"});
    defer parsed.deinit();
    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    const sock = try p.socketFile();
    defer allocator.free(sock);
    const st = ui.Style.init();

    if (std.mem.eql(u8, sub, "ls") or std.mem.eql(u8, sub, "list")) {
        if (client.callDaemon(allocator, sock, "{\"call\":\"mesh.list\"}")) |resp| {
            defer allocator.free(resp);
            if (parsed.hasFlag("json")) {
                compat.printStdout(allocator, "{s}\n", .{resp});
                return;
            }
            const j = try std.json.parseFromSlice(std.json.Value, allocator, resp, .{});
            defer j.deinit();
            if (j.value == .object) if (j.value.object.get("result")) |rv| if (rv == .array and rv.array.items.len > 0 and rv.array.items[0] == .array) {
                const items = rv.array.items[0].array.items;
                var cbuf: [24]u8 = undefined;
                ui.printHeadingBadge(allocator, "knot meshes", std.fmt.bufPrint(&cbuf, "{d} nets", .{items.len}) catch "nets", .accent, "independent multi-mesh overlays");
                compat.writeStdout("\n");
                var owned: std.ArrayList([]u8) = .empty;
                defer {
                    for (owned.items) |s| allocator.free(s);
                    owned.deinit(allocator);
                }
                var rows = try allocator.alloc([6][]const u8, items.len);
                defer allocator.free(rows);
                var slices: std.ArrayList([]const []const u8) = .empty;
                defer slices.deinit(allocator);
                var idx: usize = 0;
                for (items) |it| {
                    if (it != .object) continue;
                    const o = it.object;
                    const alias = getStr(o, "alias") orelse "?";
                    const mid = getStr(o, "id") orelse "";
                    const is_owned = if (o.get("owned")) |v| (v == .bool and v.bool) else false;
                    const is_def = if (o.get("default")) |v| (v == .bool and v.bool) else false;
                    const peers_n: i64 = if (o.get("peers")) |v| (if (v == .integer) v.integer else 0) else 0;
                    const caps_s = try joinJsonStrArray(allocator, o.get("host_cap"));
                    defer allocator.free(caps_s);

                    const a_c = try std.fmt.allocPrint(allocator, "{s}{s}{s}{s}{s}", .{ st.bold(), st.bright(), alias, if (is_def) " *" else "", st.reset() });
                    try owned.append(allocator, a_c);
                    const id_c = try ui.paint(allocator, st, st.mute(), mid);
                    try owned.append(allocator, id_c);
                    const own_c = try ui.badge(allocator, st, if (is_owned) "owner" else "joined", if (is_owned) .ok else .info);
                    try owned.append(allocator, own_c);
                    const p_c = try std.fmt.allocPrint(allocator, "{d}", .{peers_n});
                    try owned.append(allocator, p_c);
                    const cap_c = try ui.paint(allocator, st, if (caps_s.len == 0) st.warn() else st.ok(), if (caps_s.len == 0) "none (outbound)" else caps_s);
                    try owned.append(allocator, cap_c);
                    const br_n: i64 = if (o.get("bridges")) |v| (if (v == .integer) v.integer else 0) else 0;
                    const br_c = try std.fmt.allocPrint(allocator, "{d}", .{br_n});
                    try owned.append(allocator, br_c);
                    rows[idx] = .{ a_c, id_c, own_c, p_c, cap_c, br_c };
                    try slices.append(allocator, &rows[idx]);
                    idx += 1;
                }
                ui.printTable(allocator, &.{ "ALIAS", "MESH ID", "MODE", "PEERS", "HOST CAP", "BRIDGES" }, slices.items);
                return;
            };
        } else |_| {}

        var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
        defer rt.deinit();
        var id = try identity_mod.NodeIdentity.loadOrCreate(allocator, &p);
        defer id.deinit();
        var ms = try mesh_store_mod.MeshStore.loadOrInit(allocator, &p, &id, "");
        defer ms.deinit();

        var cbuf: [24]u8 = undefined;
        ui.printHeadingBadge(allocator, "knot meshes", std.fmt.bufPrint(&cbuf, "{d} saved", .{ms.meshes.items.len}) catch "saved", .mute, "persisted meshes (daemon offline)");
        compat.writeStdout("\n");
        var owned: std.ArrayList([]u8) = .empty;
        defer {
            for (owned.items) |s| allocator.free(s);
            owned.deinit(allocator);
        }
        var rows = try allocator.alloc([6][]const u8, ms.meshes.items.len);
        defer allocator.free(rows);
        var slices: std.ArrayList([]const []const u8) = .empty;
        defer slices.deinit(allocator);
        for (ms.meshes.items, 0..) |m, idx| {
            const is_def = std.mem.eql(u8, ms.default_mesh_id, m.id);
            const a_c = try std.fmt.allocPrint(allocator, "{s}{s}{s}{s}{s}", .{ st.bold(), st.bright(), m.alias, if (is_def) " *" else "", st.reset() });
            try owned.append(allocator, a_c);
            const id_c = try ui.paint(allocator, st, st.mute(), m.id);
            try owned.append(allocator, id_c);
            const own_c = try ui.badge(allocator, st, if (m.owned) "owner" else "joined", if (m.owned) .ok else .info);
            try owned.append(allocator, own_c);
            const p_c = try std.fmt.allocPrint(allocator, "{d}", .{m.roster.peers.items.len});
            try owned.append(allocator, p_c);
            const cap_j = if (m.host_cap.items.len == 0) try allocator.dupe(u8, "none (outbound)") else try std.mem.join(allocator, ",", m.host_cap.items);
            defer allocator.free(cap_j);
            const cap_c = try ui.paint(allocator, st, if (m.host_cap.items.len == 0) st.warn() else st.ok(), cap_j);
            try owned.append(allocator, cap_c);
            const br_c = try std.fmt.allocPrint(allocator, "{d}", .{m.bridges.items.len});
            try owned.append(allocator, br_c);
            rows[idx] = .{ a_c, id_c, own_c, p_c, cap_c, br_c };
            try slices.append(allocator, &rows[idx]);
        }
        ui.printTable(allocator, &.{ "ALIAS", "MESH ID", "MODE", "PEERS", "HOST CAP", "BRIDGES" }, slices.items);
        return;
    }

    if (std.mem.eql(u8, sub, "new") or std.mem.eql(u8, sub, "create")) {
        if (parsed.positionals.items.len < 1) {
            ui.printErr(allocator, "usage: knot m net new <name>", .{});
            std.process.exit(2);
        }
        const name = parsed.positionals.items[0];
        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(allocator);
        try req.appendSlice(allocator, "{\"call\":\"mesh.create\",\"arg\":");
        try wire.jsonEscapeAppend(allocator, &req, name);
        try req.append(allocator, '}');
        if (client.callDaemon(allocator, sock, req.items)) |resp| {
            defer allocator.free(resp);
            if (client.daemonReplyError(allocator, resp)) |e| {
                defer allocator.free(e);
                ui.printErr(allocator, "create mesh failed: {s}", .{e});
                std.process.exit(1);
            }
            ui.printOk(allocator, "created owned mesh `{s}`", .{name});
            return;
        } else |_| {}
        try p.ensureStateDirs();
        var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
        defer rt.deinit();
        var id = try identity_mod.NodeIdentity.loadOrCreate(allocator, &p);
        defer id.deinit();
        var ms = try mesh_store_mod.MeshStore.loadOrInit(allocator, &p, &id, "");
        defer ms.deinit();
        const m = try ms.createOwnedMesh(name, &id, rt.config.node_name, rt.config.node_role, rt.config.tags.items);
        ui.printOk(allocator, "created owned mesh `{s}` ({s})", .{ m.alias, m.id });
        return;
    }

    if (std.mem.eql(u8, sub, "rename")) {
        if (parsed.positionals.items.len < 2) {
            ui.printErr(allocator, "usage: knot m net rename <old> <new>", .{});
            std.process.exit(2);
        }
        const old_q = parsed.positionals.items[0];
        const new_a = parsed.positionals.items[1];
        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(allocator);
        try req.appendSlice(allocator, "{\"call\":\"mesh.rename\",\"arg\":{\"mesh\":");
        try wire.jsonEscapeAppend(allocator, &req, old_q);
        try req.appendSlice(allocator, ",\"alias\":");
        try wire.jsonEscapeAppend(allocator, &req, new_a);
        try req.appendSlice(allocator, "}}");
        if (client.callDaemon(allocator, sock, req.items)) |resp| {
            defer allocator.free(resp);
            if (client.daemonReplyError(allocator, resp)) |e| {
                defer allocator.free(e);
                ui.printErr(allocator, "rename failed: {s}", .{e});
                std.process.exit(1);
            }
            ui.printOk(allocator, "renamed mesh `{s}` -> `{s}`", .{ old_q, new_a });
            return;
        } else |_| {}
        var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
        defer rt.deinit();
        var id = try identity_mod.NodeIdentity.loadOrCreate(allocator, &p);
        defer id.deinit();
        var ms = try mesh_store_mod.MeshStore.loadOrInit(allocator, &p, &id, "");
        defer ms.deinit();
        try ms.renameMesh(old_q, new_a);
        ui.printOk(allocator, "renamed mesh `{s}` -> `{s}`", .{ old_q, new_a });
        return;
    }

    if (std.mem.eql(u8, sub, "default")) {
        if (parsed.positionals.items.len < 1) {
            ui.printErr(allocator, "usage: knot m net default <mesh>", .{});
            std.process.exit(2);
        }
        const mq = parsed.positionals.items[0];
        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(allocator);
        try req.appendSlice(allocator, "{\"call\":\"mesh.default\",\"arg\":");
        try wire.jsonEscapeAppend(allocator, &req, mq);
        try req.append(allocator, '}');
        if (client.callDaemon(allocator, sock, req.items)) |resp| {
            defer allocator.free(resp);
            if (client.daemonReplyError(allocator, resp)) |e| {
                defer allocator.free(e);
                ui.printErr(allocator, "set default mesh failed: {s}", .{e});
                std.process.exit(1);
            }
            ui.printOk(allocator, "default mesh set to `{s}`", .{mq});
            return;
        } else |_| {}
        var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
        defer rt.deinit();
        var id = try identity_mod.NodeIdentity.loadOrCreate(allocator, &p);
        defer id.deinit();
        var ms = try mesh_store_mod.MeshStore.loadOrInit(allocator, &p, &id, "");
        defer ms.deinit();
        try ms.setDefaultMesh(mq);
        ui.printOk(allocator, "default mesh set to `{s}`", .{mq});
        return;
    }

    if (std.mem.eql(u8, sub, "leave")) {
        if (parsed.positionals.items.len < 1) {
            ui.printErr(allocator, "usage: knot m net leave <mesh> [--yes]", .{});
            std.process.exit(2);
        }
        const mq = parsed.positionals.items[0];
        const skip_confirm = parsed.hasFlag("yes") or parsed.hasFlag("y");
        if (!skip_confirm and ui.Style.isStdoutTty() and (posix.tcgetattr(posix.STDIN_FILENO) catch null) != null) {
            compat.printStdout(allocator, "  {s}!{s} leave mesh {s}{s}{s} and remove its local roster? [y/N] ", .{
                st.warn(), st.reset(), st.bad(), mq, st.reset(),
            });
            var ans: [16]u8 = undefined;
            const n = compat.readSomeFd(posix.STDIN_FILENO, &ans) catch 0;
            const reply = std.mem.trim(u8, ans[0..n], " \t\r\n");
            if (reply.len == 0 or (reply[0] != 'y' and reply[0] != 'Y')) {
                ui.printHint(allocator, "cancelled", .{});
                return;
            }
        }
        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(allocator);
        try req.appendSlice(allocator, "{\"call\":\"mesh.leave\",\"arg\":");
        try wire.jsonEscapeAppend(allocator, &req, mq);
        try req.append(allocator, '}');
        if (client.callDaemon(allocator, sock, req.items)) |resp| {
            defer allocator.free(resp);
            if (client.daemonReplyError(allocator, resp)) |e| {
                defer allocator.free(e);
                ui.printErr(allocator, "leave mesh failed: {s}", .{e});
                std.process.exit(1);
            }
            ui.printOk(allocator, "left mesh `{s}`", .{mq});
            return;
        } else |_| {}
        var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
        defer rt.deinit();
        var id = try identity_mod.NodeIdentity.loadOrCreate(allocator, &p);
        defer id.deinit();
        var ms = try mesh_store_mod.MeshStore.loadOrInit(allocator, &p, &id, "");
        defer ms.deinit();
        const rem_id = try ms.leaveMesh(mq);
        defer allocator.free(rem_id);
        ui.printOk(allocator, "left mesh `{s}` ({s})", .{ mq, rem_id });
        return;
    }

    ui.printErr(allocator, "unknown net subcommand: {s} (expected ls, new, rename, default, leave)", .{sub});
    std.process.exit(2);
}

pub fn handleCap(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{"config"});
    defer parsed.deinit();
    if (parsed.positionals.items.len < 2) {
        ui.printErr(allocator, "usage: knot m cap <mesh> <CSV | none | *>", .{});
        std.process.exit(2);
    }
    const mq = parsed.positionals.items[0];
    const cap_raw = std.mem.trim(u8, parsed.positionals.items[1], " \t");
    var caps: std.ArrayList([]u8) = .empty;
    defer freeSliceList(allocator, &caps);
    if (!std.mem.eql(u8, cap_raw, "none")) {
        var sp = try splitCsv(allocator, cap_raw);
        defer freeSliceList(allocator, &sp);
        for (sp.items) |c| {
            if (!config_mod.isValidCapability(c)) {
                ui.printErr(allocator, "invalid capability: {s}", .{c});
                std.process.exit(2);
            }
            try caps.append(allocator, try allocator.dupe(u8, c));
        }
    }

    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    const sock = try p.socketFile();
    defer allocator.free(sock);
    var req: std.ArrayList(u8) = .empty;
    defer {
        std.crypto.secureZero(u8, req.items);
        req.deinit(allocator);
    }
    try req.appendSlice(allocator, "{\"call\":\"mesh.cap.set\",\"arg\":{\"mesh\":");
    try wire.jsonEscapeAppend(allocator, &req, mq);
    try req.appendSlice(allocator, ",\"caps\":[");
    for (caps.items, 0..) |c, ci| {
        if (ci > 0) try req.append(allocator, ',');
        try wire.jsonEscapeAppend(allocator, &req, c);
    }
    try req.appendSlice(allocator, "]}}");

    if (client.callDaemon(allocator, sock, req.items)) |resp| {
        defer allocator.free(resp);
        if (client.daemonReplyError(allocator, resp)) |e| {
            defer allocator.free(e);
            ui.printErr(allocator, "host_cap update failed: {s}", .{e});
            std.process.exit(1);
        }
        ui.printOk(allocator, "updated local host_cap for `{s}`: {s}", .{ mq, cap_raw });
        return;
    } else |_| {}

    var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
    defer rt.deinit();
    var id = try identity_mod.NodeIdentity.loadOrCreate(allocator, &p);
    defer id.deinit();
    var ms = try mesh_store_mod.MeshStore.loadOrInit(allocator, &p, &id, "");
    defer ms.deinit();
    try ms.setHostCap(mq, caps.items);
    ui.printOk(allocator, "updated local host_cap for `{s}`: {s}", .{ mq, cap_raw });
}

fn splitMeshAndSelector(raw: []const u8) struct { mesh: []const u8, sel: []const u8 } {
    if (std.mem.indexOfScalar(u8, raw, ':')) |colon| {
        return .{ .mesh = raw[0..colon], .sel = raw[colon + 1 ..] };
    }
    return .{ .mesh = raw, .sel = "*" };
}

pub fn handleBridge(allocator: std.mem.Allocator, args: []const []const u8) !void {
    const sub = if (args.len > 0) args[0] else "ls";
    const rest = if (args.len > 0) args[1..] else args;

    var parsed = try cli.parse(allocator, rest, &.{ "config", "from", "to", "allow", "cap", "mode", "as", "for", "expires" });
    defer parsed.deinit();
    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    const sock = try p.socketFile();
    defer allocator.free(sock);
    const st = ui.Style.init();

    if (std.mem.eql(u8, sub, "ls") or std.mem.eql(u8, sub, "list")) {
        if (client.callDaemon(allocator, sock, "{\"call\":\"bridge.list\"}")) |resp| {
            defer allocator.free(resp);
            if (parsed.hasFlag("json")) {
                compat.printStdout(allocator, "{s}\n", .{resp});
                return;
            }
            const j = try std.json.parseFromSlice(std.json.Value, allocator, resp, .{});
            defer j.deinit();
            if (j.value == .object) if (j.value.object.get("result")) |rv| if (rv == .array and rv.array.items.len > 0 and rv.array.items[0] == .array) {
                const items = rv.array.items[0].array.items;
                var cbuf: [24]u8 = undefined;
                ui.printHeadingBadge(allocator, "knot bridges", std.fmt.bufPrint(&cbuf, "{d} rules", .{items.len}) catch "rules", .pink, "opt-in invisible proxy chains");
                compat.writeStdout("\n");
                if (items.len == 0) {
                    ui.printHint(allocator, "no bridges configured (meshes are strictly isolated by default)", .{});
                    ui.printHint(allocator, "add one: knot m bridge add b1 --from core:core --to self:bob --allow shell,exec,cp", .{});
                    return;
                }
                var owned: std.ArrayList([]u8) = .empty;
                defer {
                    for (owned.items) |s| allocator.free(s);
                    owned.deinit(allocator);
                }
                var rows = try allocator.alloc([6][]const u8, items.len);
                defer allocator.free(rows);
                var slices: std.ArrayList([]const []const u8) = .empty;
                defer slices.deinit(allocator);
                const now_sec = compat.nowSec();
                var idx: usize = 0;
                for (items) |it| {
                    if (it != .object) continue;
                    const o = it.object;
                    const bid = getStr(o, "id") orelse "?";
                    const up_m = getStr(o, "upstream_mesh") orelse "?";
                    const up_s = getStr(o, "upstream_src") orelse "*";
                    const tg_m = getStr(o, "target_mesh") orelse "?";
                    const tg_s = getStr(o, "target") orelse "*";
                    const mode_s = getStr(o, "mode") orelse "hop";
                    const exp: i64 = if (o.get("expires_at")) |ev| (if (ev == .integer) ev.integer else 0) else 0;
                    const allow_s = try joinJsonStrArray(allocator, o.get("allow"));
                    defer allocator.free(allow_s);

                    const id_c = try std.fmt.allocPrint(allocator, "{s}{s}{s}{s}", .{ st.bold(), st.accent(), bid, st.reset() });
                    try owned.append(allocator, id_c);
                    const from_c = try std.fmt.allocPrint(allocator, "{s}:{s}", .{ up_m, up_s });
                    try owned.append(allocator, from_c);
                    const to_c = try std.fmt.allocPrint(allocator, "{s}:{s}", .{ tg_m, tg_s });
                    try owned.append(allocator, to_c);
                    const mode_c = try ui.badge(allocator, st, mode_s, if (std.mem.eql(u8, mode_s, "e2e")) .ok else .info);
                    try owned.append(allocator, mode_c);
                    const allow_c = try ui.paint(allocator, st, st.ok(), allow_s);
                    try owned.append(allocator, allow_c);
                    const exp_c = if (exp == 0)
                        try allocator.dupe(u8, "permanent")
                    else if (exp <= now_sec)
                        try ui.paint(allocator, st, st.bad(), "expired")
                    else blk: {
                        var dbuf: [32]u8 = undefined;
                        break :blk try ui.paint(allocator, st, st.warn(), ui.formatDuration(&dbuf, exp - now_sec));
                    };
                    try owned.append(allocator, exp_c);
                    rows[idx] = .{ id_c, from_c, to_c, mode_c, allow_c, exp_c };
                    try slices.append(allocator, &rows[idx]);
                    idx += 1;
                }
                ui.printTable(allocator, &.{ "ID", "FROM", "TO", "MODE", "ALLOW", "EXPIRES" }, slices.items);
                return;
            };
        } else |_| {}

        var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
        defer rt.deinit();
        var id = try identity_mod.NodeIdentity.loadOrCreate(allocator, &p);
        defer id.deinit();
        var ms = try mesh_store_mod.MeshStore.loadOrInit(allocator, &p, &id, "");
        defer ms.deinit();
        var count: usize = 0;
        for (ms.meshes.items) |m| count += m.bridges.items.len;
        if (count == 0) {
            ui.printHint(allocator, "no bridges configured (daemon offline)", .{});
            return;
        }
        for (ms.meshes.items) |m| {
            for (m.bridges.items) |r| {
                const up_a = if (ms.findMesh(r.upstream_mesh_id)) |um| um.alias else r.upstream_mesh_id;
                const al = try std.mem.join(allocator, ",", r.allow.items);
                defer allocator.free(al);
                compat.printStdout(allocator, "  {s:<12} {s}:{s} -> {s}:{s}  [{s}]  allow={s}\n", .{
                    r.id, up_a, r.upstream_src, m.alias, r.target_selector, r.mode.asStr(), al,
                });
            }
        }
        return;
    }

    if (std.mem.eql(u8, sub, "add") or std.mem.eql(u8, sub, "set")) {
        if (parsed.positionals.items.len < 1) {
            ui.printErr(allocator, "usage: knot m bridge add <id> --from MESH[:SEL] --to MESH[:SEL] --allow CSV [--mode hop|e2e] [--as ALIAS] [--for DUR]", .{});
            std.process.exit(2);
        }
        const bid = parsed.positionals.items[0];
        const from_raw = parsed.getValue("from") orelse {
            ui.printErr(allocator, "missing --from MESH[:SEL]", .{});
            std.process.exit(2);
        };
        const to_raw = parsed.getValue("to") orelse {
            ui.printErr(allocator, "missing --to MESH[:SEL]", .{});
            std.process.exit(2);
        };
        const allow_raw = parsed.getValue("allow") orelse parsed.getValue("cap") orelse {
            ui.printErr(allocator, "missing --allow CSV", .{});
            std.process.exit(2);
        };
        const mode_s = parsed.getValue("mode") orelse "hop";
        const mode = mesh_store_mod.BridgeMode.parse(mode_s) catch {
            ui.printErr(allocator, "invalid --mode: {s} (expected hop or e2e)", .{mode_s});
            std.process.exit(2);
        };
        const alias_s = parsed.getValue("as") orelse "";
        const dur_label = parsed.getValue("for") orelse parsed.getValue("expires");
        const exp: i64 = if (dur_label) |dl| compat.nowSec() + try invite_mod.parseTtlSec(dl) else 0;

        var caps = try splitCsv(allocator, allow_raw);
        defer freeSliceList(allocator, &caps);
        for (caps.items) |c| {
            if (!config_mod.isValidCapability(c)) {
                ui.printErr(allocator, "invalid capability: {s}", .{c});
                std.process.exit(2);
            }
        }
        const up = splitMeshAndSelector(from_raw);
        const tg = splitMeshAndSelector(to_raw);

        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(allocator);
        var nbuf: [32]u8 = undefined;
        try req.appendSlice(allocator, "{\"call\":\"bridge.add\",\"arg\":{\"id\":");
        try wire.jsonEscapeAppend(allocator, &req, bid);
        try req.appendSlice(allocator, ",\"upstream_mesh\":");
        try wire.jsonEscapeAppend(allocator, &req, up.mesh);
        try req.appendSlice(allocator, ",\"upstream_src\":");
        try wire.jsonEscapeAppend(allocator, &req, up.sel);
        try req.appendSlice(allocator, ",\"target_mesh\":");
        try wire.jsonEscapeAppend(allocator, &req, tg.mesh);
        try req.appendSlice(allocator, ",\"target\":");
        try wire.jsonEscapeAppend(allocator, &req, tg.sel);
        try req.appendSlice(allocator, ",\"mode\":");
        try wire.jsonEscapeAppend(allocator, &req, mode.asStr());
        try req.appendSlice(allocator, ",\"alias\":");
        try wire.jsonEscapeAppend(allocator, &req, alias_s);
        try req.appendSlice(allocator, ",\"expires_at\":");
        try req.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{exp}));
        try req.appendSlice(allocator, ",\"allow\":[");
        for (caps.items, 0..) |c, ci| {
            if (ci > 0) try req.append(allocator, ',');
            try wire.jsonEscapeAppend(allocator, &req, c);
        }
        try req.appendSlice(allocator, "]}}");

        if (client.callDaemon(allocator, sock, req.items)) |resp| {
            defer allocator.free(resp);
            if (client.daemonReplyError(allocator, resp)) |e| {
                defer allocator.free(e);
                ui.printErr(allocator, "bridge add failed: {s}", .{e});
                std.process.exit(1);
            }
            ui.printOk(allocator, "added bridge `{s}` ({s} -> {s}, mode={s}, allow={s})", .{ bid, from_raw, to_raw, mode.asStr(), allow_raw });
            return;
        } else |_| {}

        var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
        defer rt.deinit();
        var id = try identity_mod.NodeIdentity.loadOrCreate(allocator, &p);
        defer id.deinit();
        var ms = try mesh_store_mod.MeshStore.loadOrInit(allocator, &p, &id, "");
        defer ms.deinit();
        const up_m = ms.findMesh(up.mesh) orelse {
            ui.printErr(allocator, "upstream mesh not found: {s}", .{up.mesh});
            std.process.exit(1);
        };
        const tg_m = ms.findMesh(tg.mesh) orelse {
            ui.printErr(allocator, "target mesh not found: {s}", .{tg.mesh});
            std.process.exit(1);
        };
        try ms.addBridge(.{
            .id = bid,
            .upstream_mesh_id = up_m.id,
            .upstream_src = up.sel,
            .target_mesh_id = tg_m.id,
            .target_selector = tg.sel,
            .allow = caps.items,
            .mode = mode,
            .alias = alias_s,
            .expires_at = exp,
        });
        ui.printOk(allocator, "added bridge `{s}` ({s} -> {s}, mode={s})", .{ bid, from_raw, to_raw, mode.asStr() });
        return;
    }

    if (std.mem.eql(u8, sub, "rm") or std.mem.eql(u8, sub, "del")) {
        if (parsed.positionals.items.len < 1) {
            ui.printErr(allocator, "usage: knot m bridge rm <id>", .{});
            std.process.exit(2);
        }
        const bid = parsed.positionals.items[0];
        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(allocator);
        try req.appendSlice(allocator, "{\"call\":\"bridge.rm\",\"arg\":");
        try wire.jsonEscapeAppend(allocator, &req, bid);
        try req.append(allocator, '}');
        if (client.callDaemon(allocator, sock, req.items)) |resp| {
            defer allocator.free(resp);
            if (client.daemonReplyError(allocator, resp)) |e| {
                defer allocator.free(e);
                ui.printErr(allocator, "bridge rm failed: {s}", .{e});
                std.process.exit(1);
            }
            ui.printOk(allocator, "removed bridge `{s}` (active bridged streams cut off)", .{bid});
            return;
        } else |_| {}
        var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
        defer rt.deinit();
        var id = try identity_mod.NodeIdentity.loadOrCreate(allocator, &p);
        defer id.deinit();
        var ms = try mesh_store_mod.MeshStore.loadOrInit(allocator, &p, &id, "");
        defer ms.deinit();
        if (!try ms.removeBridge(bid)) {
            ui.printErr(allocator, "bridge not found: {s}", .{bid});
            std.process.exit(1);
        }
        ui.printOk(allocator, "removed bridge `{s}`", .{bid});
        return;
    }

    ui.printErr(allocator, "unknown bridge subcommand: {s} (expected ls, add, rm)", .{sub});
    std.process.exit(2);
}

pub fn handleRevoke(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{ "config", "net" });
    defer parsed.deinit();

    if (parsed.positionals.items.len == 0) {
        ui.printErr(allocator, "usage: knot m revoke <peer|did> [--net MESH] [--yes]", .{});
        ui.printHintStderr(allocator, "run `knot m ls` to see peer names and DIDs", .{});
        std.process.exit(2);
    }
    const target = parsed.positionals.items[0];
    const net_filter = parsed.getValue("net") orelse "";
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
    defer {
        std.crypto.secureZero(u8, req.items);
        req.deinit(allocator);
    }
    try req.appendSlice(allocator, "{\"call\":\"admin.revoke\",\"arg\":{\"peer\":");
    try wire.jsonEscapeAppend(allocator, &req, target);
    try req.appendSlice(allocator, ",\"mesh\":");
    try wire.jsonEscapeAppend(allocator, &req, net_filter);
    try req.appendSlice(allocator, "}}");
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

    var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
    defer rt.deinit();
    var id = try identity_mod.NodeIdentity.loadOrCreate(allocator, &p);
    defer id.deinit();
    var ms = try mesh_store_mod.MeshStore.loadOrInit(allocator, &p, &id, "");
    defer ms.deinit();
    const m = if (net_filter.len > 0) (ms.findMeshMut(net_filter) orelse {
        ui.printErr(allocator, "mesh not found: {s}", .{net_filter});
        std.process.exit(1);
    }) else (ms.defaultMesh() orelse {
        ui.printErr(allocator, "no mesh exists yet", .{});
        std.process.exit(1);
    });

    const found = m.roster.findPeer(target) orelse {
        ui.printErr(allocator, "peer not found: {s}", .{target});
        ui.printHintStderr(allocator, "run `knot m ls --all` to list all known peers", .{});
        std.process.exit(1);
    };
    const did_copy = try allocator.dupe(u8, found.did);
    defer allocator.free(did_copy);
    const name_copy = try allocator.dupe(u8, found.name);
    defer allocator.free(name_copy);

    var att = try m.roster.issue(&id, .{
        .action = .revoke,
        .subject_did = did_copy,
        .subject_name = name_copy,
    });
    att.deinit(allocator);
    try m.save(allocator);
    var did_buf: [40]u8 = undefined;
    ui.printOk(allocator, "revoked {s}{s}{s} ({s}{s}{s})", .{
        st.bad(), name_copy, st.reset(), st.mute(), ui.shortenDid(&did_buf, did_copy), st.reset(),
    });
}

fn resolveMeshRosterPath(allocator: std.mem.Allocator, p: *const paths_mod.Paths, net_filter: ?[]const u8) ![]u8 {
    const idx_path = try p.meshesIndexFile();
    defer allocator.free(idx_path);
    if (compat.readRegularFileNoFollow(allocator, idx_path, 512 * 1024)) |raw| {
        defer allocator.free(raw);
        if (std.json.parseFromSlice(std.json.Value, allocator, raw, .{})) |jv| {
            defer jv.deinit();
            if (jv.value == .object) {
                const def_id = getStr(jv.value.object, "default_mesh") orelse "";
                if (jv.value.object.get("meshes")) |mv| if (mv == .array) {
                    const want = if (net_filter) |nf| (if (nf.len > 0) nf else def_id) else def_id;
                    for (mv.array.items) |it| {
                        if (it != .object) continue;
                        const mid = getStr(it.object, "id") orelse continue;
                        if (!wire.isStrictHex(mid, 16, 16)) continue;
                        const mal = getStr(it.object, "alias") orelse "";
                        if (std.mem.eql(u8, mid, want) or (want.len > 0 and std.mem.eql(u8, mal, want))) {
                            return p.meshRosterFile(mid);
                        }
                    }
                    if (net_filter) |nf| if (nf.len > 0) return error.MeshNotFound;
                    if (mv.array.items.len > 0 and mv.array.items[0] == .object) {
                        if (getStr(mv.array.items[0].object, "id")) |mid0| {
                            if (wire.isStrictHex(mid0, 16, 16)) return p.meshRosterFile(mid0);
                        }
                    }
                };
            }
        } else |_| {}
    } else |_| {}
    return p.rosterLockFile();
}

pub fn handleAcl(allocator: std.mem.Allocator, args: []const []const u8) !void {
    const sub = if (args.len > 0) args[0] else "ls";
    const rest = if (args.len > 0) args[1..] else args;

    var parsed = try cli.parse(allocator, rest, &.{ "config", "net" });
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
        if (parsed.positionals.items.len < 2 or parsed.positionals.items.len > 3) {
            ui.printErr(allocator, "usage: knot m acl check <src> [dst] <capability>", .{});
            ui.printHintStderr(allocator, "example: knot m acl check nova shell", .{});
            std.process.exit(2);
        }
        const src_q = parsed.positionals.items[0];
        const dst_q: ?[]const u8 = if (parsed.positionals.items.len == 3) parsed.positionals.items[1] else null;
        const cap = if (parsed.positionals.items.len == 3) parsed.positionals.items[2] else parsed.positionals.items[1];
        if (!config_mod.isValidCapability(cap)) {
            ui.printErr(allocator, "invalid capability: {s}", .{cap});
            ui.printHintStderr(allocator, "valid capabilities: shell, exec, cp, vpn, proxy, pipe:<tool>, expose:<name>, *", .{});
            std.process.exit(2);
        }
        const self_did = try resolveSelfDid(allocator, &p);
        defer allocator.free(self_did);
        const rp = try resolveMeshRosterPath(allocator, &p, parsed.getValue("net"));
        defer allocator.free(rp);
        var roster = try roster_mod.Roster.loadOrInit(allocator, rp, self_did);
        defer roster.deinit();

        const src_did: []const u8 = if (std.mem.eql(u8, src_q, "self") or std.mem.eql(u8, src_q, rt.config.node_name) or std.mem.eql(u8, src_q, self_did))
            self_did
        else if (roster.findPeer(src_q)) |sp|
            sp.did
        else {
            ui.printErr(allocator, "source peer not found: {s}", .{src_q});
            std.process.exit(1);
        };
        const dst_did: []const u8 = if (dst_q) |dq| blk: {
            if (std.mem.eql(u8, dq, "self") or std.mem.eql(u8, dq, rt.config.node_name) or std.mem.eql(u8, dq, self_did)) break :blk self_did;
            if (roster.findPeer(dq)) |dp| break :blk dp.did;
            ui.printErr(allocator, "destination peer not found: {s}", .{dq});
            std.process.exit(1);
        } else self_did;

        const dec = roster.evaluateAccess(&rt.config, src_did, dst_did, cap);
        const pill = try ui.badge(allocator, st, if (dec.allowed) "ALLOW" else "DENY", if (dec.allowed) .ok else .bad);
        defer allocator.free(pill);
        const dst_label = dst_q orelse rt.config.node_name;
        if (dec.allowed) {
            compat.printStdout(allocator, "{s}  {s}{s}{s} → {s}{s}{s}  {s}{s}{s}  {s}({s}){s}\n", .{
                pill,      st.bold(), src_q,      st.reset(), st.bold(),  dst_label,  st.reset(),
                st.info(), cap,       st.reset(), st.mute(),  dec.reason, st.reset(),
            });
        } else {
            compat.printStderr(allocator, "{s}  {s}{s}{s} → {s}{s}{s}  {s}{s}{s}  {s}({s}){s}\n", .{
                pill,     st.bold(), src_q,      st.reset(), st.bold(),  dst_label,  st.reset(),
                st.bad(), cap,       st.reset(), st.mute(),  dec.reason, st.reset(),
            });
            std.process.exit(1);
        }
        return;
    }

    ui.printErr(allocator, "unknown acl subcommand: {s}", .{sub});
    ui.printHintStderr(allocator, "valid subcommands: ls, check", .{});
    std.process.exit(2);
}

fn resolveSelfDid(allocator: std.mem.Allocator, p: *const paths_mod.Paths) ![]u8 {
    const sock = try p.socketFile();
    defer allocator.free(sock);
    if (client.callDaemon(allocator, sock, "{\"call\":\"id\"}")) |resp| {
        defer allocator.free(resp);
        if (std.json.parseFromSlice(std.json.Value, allocator, resp, .{})) |pv| {
            defer pv.deinit();
            if (pv.value == .object) if (pv.value.object.get("result")) |rv|
                if (rv == .array and rv.array.items.len > 0 and rv.array.items[0] == .object)
                    if (getStr(rv.array.items[0].object, "did")) |d| return allocator.dupe(u8, d);
        } else |_| {}
    } else |_| {}
    var id = try identity_mod.NodeIdentity.loadOrCreate(allocator, p);
    defer id.deinit();
    return allocator.dupe(u8, id.did);
}

fn resolveSelector(
    allocator: std.mem.Allocator,
    roster: *const roster_mod.Roster,
    self_did: []const u8,
    cfg: *const config_mod.Config,
    raw: []const u8,
) ![]u8 {
    if (roster_mod.isValidSelector(raw)) return allocator.dupe(u8, raw);
    if (std.mem.eql(u8, raw, "self") or std.mem.eql(u8, raw, cfg.node_name) or std.mem.eql(u8, raw, self_did)) {
        return std.fmt.allocPrint(allocator, "peer:{s}", .{self_did});
    }
    if (roster.findPeer(raw)) |peer| {
        return std.fmt.allocPrint(allocator, "peer:{s}", .{peer.did});
    }
    return error.InvalidSelector;
}

fn formatAllowPolicyId(allocator: std.mem.Allocator, src_label: []const u8, dst_label: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.appendSlice(allocator, "allow:");
    for (src_label) |c| {
        if (out.items.len >= 30) break;
        const ok = std.ascii.isAlphanumeric(c) or c == '-' or c == '_' or c == '.';
        try out.append(allocator, if (ok) c else '_');
    }
    try out.appendSlice(allocator, "->");
    for (dst_label) |c| {
        if (out.items.len >= 62) break;
        const ok = std.ascii.isAlphanumeric(c) or c == '-' or c == '_' or c == '.';
        try out.append(allocator, if (ok) c else '_');
    }
    return out.toOwnedSlice(allocator);
}

fn submitPolicySet(
    allocator: std.mem.Allocator,
    p: *const paths_mod.Paths,
    mesh_q: ?[]const u8,
    params: roster_mod.Roster.PolicyParams,
) !void {
    const sock = try p.socketFile();
    defer allocator.free(sock);
    var req: std.ArrayList(u8) = .empty;
    defer {
        std.crypto.secureZero(u8, req.items);
        req.deinit(allocator);
    }
    var nbuf: [32]u8 = undefined;
    try req.appendSlice(allocator, "{\"call\":\"admin.policy.set\",\"arg\":{\"mesh\":");
    try wire.jsonEscapeAppend(allocator, &req, mesh_q orelse "");
    try req.appendSlice(allocator, ",\"id\":");
    try wire.jsonEscapeAppend(allocator, &req, params.id);
    try req.appendSlice(allocator, ",\"src\":");
    try wire.jsonEscapeAppend(allocator, &req, params.src);
    try req.appendSlice(allocator, ",\"dst\":");
    try wire.jsonEscapeAppend(allocator, &req, params.dst);
    try req.appendSlice(allocator, ",\"both\":");
    try req.appendSlice(allocator, if (params.both) "true" else "false");
    try req.appendSlice(allocator, ",\"expires_at\":");
    try req.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{params.expires_at}));
    try req.appendSlice(allocator, ",\"allow\":[");
    for (params.allow, 0..) |c, ci| {
        if (ci > 0) try req.append(allocator, ',');
        try wire.jsonEscapeAppend(allocator, &req, c);
    }
    try req.appendSlice(allocator, "]}}");

    if (client.callDaemon(allocator, sock, req.items)) |resp| {
        defer allocator.free(resp);
        if (client.daemonReplyError(allocator, resp)) |err_msg| {
            defer allocator.free(err_msg);
            ui.printErr(allocator, "policy update failed: {s}", .{err_msg});
            std.process.exit(1);
        }
        return;
    } else |_| {}

    var id = try identity_mod.NodeIdentity.loadOrCreate(allocator, p);
    defer id.deinit();
    const rp = try resolveMeshRosterPath(allocator, p, mesh_q);
    defer allocator.free(rp);
    const lock = try compat.FileLock.acquireStrict(allocator, rp);
    defer lock.release();
    var roster = try roster_mod.Roster.loadOrInit(allocator, rp, id.did);
    defer roster.deinit();
    var att = try roster.issuePolicySet(&id, params);
    att.deinit(allocator);
    try roster.save(rp);
}

fn submitPolicyDel(
    allocator: std.mem.Allocator,
    p: *const paths_mod.Paths,
    mesh_q: ?[]const u8,
    policy_id: []const u8,
) !void {
    const sock = try p.socketFile();
    defer allocator.free(sock);
    var req: std.ArrayList(u8) = .empty;
    defer {
        std.crypto.secureZero(u8, req.items);
        req.deinit(allocator);
    }
    try req.appendSlice(allocator, "{\"call\":\"admin.policy.del\",\"arg\":{\"mesh\":");
    try wire.jsonEscapeAppend(allocator, &req, mesh_q orelse "");
    try req.appendSlice(allocator, ",\"id\":");
    try wire.jsonEscapeAppend(allocator, &req, policy_id);
    try req.appendSlice(allocator, "}}");

    if (client.callDaemon(allocator, sock, req.items)) |resp| {
        defer allocator.free(resp);
        if (client.daemonReplyError(allocator, resp)) |err_msg| {
            defer allocator.free(err_msg);
            ui.printErr(allocator, "policy delete failed: {s}", .{err_msg});
            std.process.exit(1);
        }
        return;
    } else |_| {}

    var id = try identity_mod.NodeIdentity.loadOrCreate(allocator, p);
    defer id.deinit();
    const rp = try resolveMeshRosterPath(allocator, p, mesh_q);
    defer allocator.free(rp);
    const lock = try compat.FileLock.acquireStrict(allocator, rp);
    defer lock.release();
    var roster = try roster_mod.Roster.loadOrInit(allocator, rp, id.did);
    defer roster.deinit();
    var att = try roster.issuePolicyDel(&id, policy_id);
    att.deinit(allocator);
    try roster.save(rp);
}

pub fn handleAllow(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{ "config", "net", "cap", "allow", "for", "expires" });
    defer parsed.deinit();
    if (parsed.positionals.items.len < 2) {
        ui.printErr(allocator, "usage: knot m allow <src> <dst> [--net MESH] [--cap shell,cp] [--both] [--for DUR]", .{});
        std.process.exit(2);
    }
    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
    defer rt.deinit();
    const net_filter = parsed.getValue("net");
    const self_did = try resolveSelfDid(allocator, &p);
    defer allocator.free(self_did);
    const rp = try resolveMeshRosterPath(allocator, &p, net_filter);
    defer allocator.free(rp);
    var roster = try roster_mod.Roster.loadOrInit(allocator, rp, self_did);
    defer roster.deinit();

    const src_arg = parsed.positionals.items[0];
    const dst_arg = parsed.positionals.items[1];
    const src_sel = resolveSelector(allocator, &roster, self_did, &rt.config, src_arg) catch {
        ui.printErr(allocator, "unknown source selector or peer: {s}", .{src_arg});
        std.process.exit(1);
    };
    defer allocator.free(src_sel);
    const dst_sel = resolveSelector(allocator, &roster, self_did, &rt.config, dst_arg) catch {
        ui.printErr(allocator, "unknown destination selector or peer: {s}", .{dst_arg});
        std.process.exit(1);
    };
    defer allocator.free(dst_sel);

    const caps_csv = parsed.getValue("cap") orelse parsed.getValue("allow") orelse "shell,exec,cp";
    var caps = try splitCsv(allocator, caps_csv);
    defer freeSliceList(allocator, &caps);
    for (caps.items) |c| {
        if (!config_mod.isValidCapability(c)) {
            ui.printErr(allocator, "invalid capability: {s}", .{c});
            ui.printHintStderr(allocator, "valid: shell, exec, cp, vpn, proxy, pipe:<tool>, pipe:*, expose:<name>, *", .{});
            std.process.exit(2);
        }
    }

    const dur_label = parsed.getValue("for") orelse parsed.getValue("expires");
    const expires_at: i64 = if (dur_label) |dl| compat.nowSec() + try invite_mod.parseTtlSec(dl) else 0;
    const pid = try formatAllowPolicyId(allocator, src_arg, dst_arg);
    defer allocator.free(pid);

    try submitPolicySet(allocator, &p, net_filter, .{
        .id = pid,
        .src = src_sel,
        .dst = dst_sel,
        .both = parsed.hasFlag("both"),
        .allow = caps.items,
        .expires_at = expires_at,
    });

    const st = ui.Style.init();
    const arrow = if (parsed.hasFlag("both")) "↔" else "→";
    if (dur_label) |dl| {
        ui.printOk(allocator, "allowed {s}{s}{s} {s} {s}{s}{s} ({s}) for {s}  [{s}]", .{
            st.bold(), src_arg, st.reset(), arrow, st.bold(), dst_arg, st.reset(), caps_csv, dl, pid,
        });
    } else {
        ui.printOk(allocator, "allowed {s}{s}{s} {s} {s}{s}{s} ({s})  [{s}]", .{
            st.bold(), src_arg, st.reset(), arrow, st.bold(), dst_arg, st.reset(), caps_csv, pid,
        });
    }
}

pub fn handleDeny(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{ "config", "net" });
    defer parsed.deinit();
    if (parsed.positionals.items.len < 2) {
        ui.printErr(allocator, "usage: knot m deny <src> <dst> [--net MESH]", .{});
        std.process.exit(2);
    }
    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    const pid = try formatAllowPolicyId(allocator, parsed.positionals.items[0], parsed.positionals.items[1]);
    defer allocator.free(pid);
    try submitPolicyDel(allocator, &p, parsed.getValue("net"), pid);
    ui.printOk(allocator, "revoked policy {s}", .{pid});
}

pub fn handlePolicy(allocator: std.mem.Allocator, args: []const []const u8) !void {
    const sub = if (args.len > 0) args[0] else "ls";
    const rest = if (args.len > 0) args[1..] else args;

    var parsed = try cli.parse(allocator, rest, &.{ "config", "net", "from", "to", "allow", "cap", "for", "expires" });
    defer parsed.deinit();
    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
    defer rt.deinit();
    const net_filter = parsed.getValue("net");
    const self_did = try resolveSelfDid(allocator, &p);
    defer allocator.free(self_did);
    const rp = try resolveMeshRosterPath(allocator, &p, net_filter);
    defer allocator.free(rp);
    var roster = try roster_mod.Roster.loadOrInit(allocator, rp, self_did);
    defer roster.deinit();
    const st = ui.Style.init();

    if (std.mem.eql(u8, sub, "ls") or std.mem.eql(u8, sub, "list")) {
        const show_all = parsed.hasFlag("all");
        const now_sec = compat.nowSec();
        if (parsed.hasFlag("json")) {
            var out: std.ArrayList(u8) = .empty;
            defer out.deinit(allocator);
            var nbuf: [32]u8 = undefined;
            try out.append(allocator, '[');
            var first = true;
            for (roster.policies.items) |pol| {
                if (!show_all and !pol.isActive(now_sec)) continue;
                if (!first) try out.append(allocator, ',');
                first = false;
                try out.appendSlice(allocator, "{\"id\":");
                try wire.jsonEscapeAppend(allocator, &out, pol.id);
                try out.appendSlice(allocator, ",\"src\":");
                try wire.jsonEscapeAppend(allocator, &out, pol.src);
                try out.appendSlice(allocator, ",\"dst\":");
                try wire.jsonEscapeAppend(allocator, &out, pol.dst);
                try out.appendSlice(allocator, ",\"both\":");
                try out.appendSlice(allocator, if (pol.both) "true" else "false");
                try out.appendSlice(allocator, ",\"deleted\":");
                try out.appendSlice(allocator, if (pol.deleted) "true" else "false");
                try out.appendSlice(allocator, ",\"expires_at\":");
                try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{pol.expires_at}));
                try out.appendSlice(allocator, ",\"allow\":[");
                for (pol.allow.items, 0..) |c, ci| {
                    if (ci > 0) try out.append(allocator, ',');
                    try wire.jsonEscapeAppend(allocator, &out, c);
                }
                try out.appendSlice(allocator, "]}");
            }
            try out.appendSlice(allocator, "]\n");
            compat.writeStdout(out.items);
            return;
        }

        var count: usize = 0;
        for (roster.policies.items) |pol| {
            if (show_all or pol.isActive(now_sec)) count += 1;
        }
        var cbuf: [24]u8 = undefined;
        ui.printHeadingBadge(
            allocator,
            "knot m policy",
            std.fmt.bufPrint(&cbuf, "{d} policies", .{count}) catch "policies",
            .accent,
            "signed mesh directional rules",
        );
        compat.writeStdout("\n");
        if (count == 0) {
            ui.printHint(allocator, "no signed policies yet (implicit default: role:admin -> * allowing *)", .{});
            ui.printHint(allocator, "add one: knot m policy add servers-net --from group:servers --to group:servers --both --allow vpn,proxy", .{});
            return;
        }

        var owned: std.ArrayList([]u8) = .empty;
        defer {
            for (owned.items) |s| allocator.free(s);
            owned.deinit(allocator);
        }
        var rows = try allocator.alloc([5][]const u8, count);
        defer allocator.free(rows);
        var slices: std.ArrayList([]const []const u8) = .empty;
        defer slices.deinit(allocator);
        var idx: usize = 0;
        for (roster.policies.items) |pol| {
            if (!show_all and !pol.isActive(now_sec)) continue;
            const id_c = try std.fmt.allocPrint(allocator, "{s}{s}{s}{s}", .{ st.bold(), st.accent(), pol.id, st.reset() });
            try owned.append(allocator, id_c);
            const arrow = if (pol.both) "↔" else "→";
            const rule_c = try std.fmt.allocPrint(allocator, "{s} {s} {s}", .{ pol.src, arrow, pol.dst });
            try owned.append(allocator, rule_c);
            const allow_j = try std.mem.join(allocator, ",", pol.allow.items);
            defer allocator.free(allow_j);
            const allow_c = try ui.paint(allocator, st, st.ok(), allow_j);
            try owned.append(allocator, allow_c);
            const exp_s = if (pol.deleted)
                try ui.paint(allocator, st, st.bad(), "deleted")
            else if (pol.expires_at == 0)
                try allocator.dupe(u8, "permanent")
            else if (pol.isExpired(now_sec))
                try ui.paint(allocator, st, st.warn(), "expired")
            else blk: {
                const rem = pol.expires_at - now_sec;
                break :blk try std.fmt.allocPrint(allocator, "in {d}s", .{rem});
            };
            try owned.append(allocator, exp_s);
            var did_buf: [40]u8 = undefined;
            const iss_s = try allocator.dupe(u8, ui.shortenDid(&did_buf, pol.issuer_did));
            try owned.append(allocator, iss_s);
            rows[idx] = .{ id_c, rule_c, allow_c, exp_s, iss_s };
            try slices.append(allocator, &rows[idx]);
            idx += 1;
        }
        ui.printTable(allocator, &.{ "ID", "DIRECTION", "ALLOW", "EXPIRES", "ISSUER" }, slices.items);
        return;
    }

    if (std.mem.eql(u8, sub, "add") or std.mem.eql(u8, sub, "set")) {
        if (parsed.positionals.items.len < 1) {
            ui.printErr(allocator, "usage: knot m policy add <id> --from SEL --to SEL --allow CSV [--both] [--for DUR]", .{});
            std.process.exit(2);
        }
        const pid = parsed.positionals.items[0];
        if (!roster_mod.isValidPolicyId(pid)) {
            ui.printErr(allocator, "invalid policy id: {s}", .{pid});
            std.process.exit(2);
        }
        const from_raw = parsed.getValue("from") orelse {
            ui.printErr(allocator, "missing --from selector", .{});
            std.process.exit(2);
        };
        const to_raw = parsed.getValue("to") orelse {
            ui.printErr(allocator, "missing --to selector", .{});
            std.process.exit(2);
        };
        const allow_raw = parsed.getValue("allow") orelse parsed.getValue("cap") orelse {
            ui.printErr(allocator, "missing --allow capabilities", .{});
            std.process.exit(2);
        };
        const src_sel = resolveSelector(allocator, &roster, self_did, &rt.config, from_raw) catch {
            ui.printErr(allocator, "invalid --from selector or peer: {s}", .{from_raw});
            std.process.exit(2);
        };
        defer allocator.free(src_sel);
        const dst_sel = resolveSelector(allocator, &roster, self_did, &rt.config, to_raw) catch {
            ui.printErr(allocator, "invalid --to selector or peer: {s}", .{to_raw});
            std.process.exit(2);
        };
        defer allocator.free(dst_sel);
        var caps = try splitCsv(allocator, allow_raw);
        defer freeSliceList(allocator, &caps);
        for (caps.items) |c| {
            if (!config_mod.isValidCapability(c)) {
                ui.printErr(allocator, "invalid capability: {s}", .{c});
                std.process.exit(2);
            }
        }
        const dur_label = parsed.getValue("for") orelse parsed.getValue("expires");
        const expires_at: i64 = if (dur_label) |dl| compat.nowSec() + try invite_mod.parseTtlSec(dl) else 0;
        try submitPolicySet(allocator, &p, net_filter, .{
            .id = pid,
            .src = src_sel,
            .dst = dst_sel,
            .both = parsed.hasFlag("both"),
            .allow = caps.items,
            .expires_at = expires_at,
        });
        ui.printOk(allocator, "saved signed policy {s} ({s} {s} {s}: {s})", .{
            pid,     src_sel,
            if (parsed.hasFlag("both")) "↔" else "→",
            dst_sel, allow_raw,
        });
        return;
    }

    if (std.mem.eql(u8, sub, "rm") or std.mem.eql(u8, sub, "del")) {
        if (parsed.positionals.items.len < 1) {
            ui.printErr(allocator, "usage: knot m policy rm <id> [--net MESH]", .{});
            std.process.exit(2);
        }
        try submitPolicyDel(allocator, &p, net_filter, parsed.positionals.items[0]);
        ui.printOk(allocator, "deleted signed policy {s}", .{parsed.positionals.items[0]});
        return;
    }

    ui.printErr(allocator, "unknown policy subcommand: {s}", .{sub});
    ui.printHintStderr(allocator, "valid subcommands: ls, add, rm", .{});
    std.process.exit(2);
}

pub fn handleGroup(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{ "config", "net" });
    defer parsed.deinit();
    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    const net_filter = parsed.getValue("net");
    const self_did = try resolveSelfDid(allocator, &p);
    defer allocator.free(self_did);
    const rp = try resolveMeshRosterPath(allocator, &p, net_filter);
    defer allocator.free(rp);
    var roster = try roster_mod.Roster.loadOrInit(allocator, rp, self_did);
    defer roster.deinit();
    const st = ui.Style.init();

    if (parsed.positionals.items.len == 0 or std.mem.eql(u8, parsed.positionals.items[0], "ls")) {
        ui.printHeadingBadge(allocator, "knot m group", "groups", .accent, "peer group memberships");
        compat.writeStdout("\n");
        var shown: usize = 0;
        for (roster.peers.items) |peer| {
            if (!peer.isActive(compat.nowSec())) continue;
            const g_str = if (peer.tags.items.len > 0) try std.mem.join(allocator, ", ", peer.tags.items) else try allocator.dupe(u8, "-");
            defer allocator.free(g_str);
            compat.printStdout(allocator, "  {s}{s:<14}{s}  {s}{s:<6}{s}  {s}\n", .{
                st.bold(), peer.name, st.reset(), st.mute(), peer.role.asStr(), st.reset(), g_str,
            });
            shown += 1;
        }
        if (shown == 0) ui.printHint(allocator, "no active peers in roster", .{});
        return;
    }

    if (parsed.positionals.items.len < 3) {
        ui.printErr(allocator, "usage: knot m group <ls | <peer> <set|add|rm> <groups>>", .{});
        std.process.exit(2);
    }
    const peer_q = parsed.positionals.items[0];
    const op = parsed.positionals.items[1];
    const csv = parsed.positionals.items[2];
    const peer = roster.findPeer(peer_q) orelse {
        ui.printErr(allocator, "peer not found: {s}", .{peer_q});
        std.process.exit(1);
    };

    var input_groups = try splitCsv(allocator, csv);
    defer freeSliceList(allocator, &input_groups);
    var next_groups: std.ArrayList([]u8) = .empty;
    defer freeSliceList(allocator, &next_groups);

    if (std.mem.eql(u8, op, "set")) {
        for (input_groups.items) |g| try next_groups.append(allocator, try allocator.dupe(u8, g));
    } else if (std.mem.eql(u8, op, "add")) {
        for (peer.tags.items) |g| try next_groups.append(allocator, try allocator.dupe(u8, g));
        for (input_groups.items) |g| {
            var exists = false;
            for (next_groups.items) |eg| if (std.mem.eql(u8, eg, g)) {
                exists = true;
                break;
            };
            if (!exists) try next_groups.append(allocator, try allocator.dupe(u8, g));
        }
    } else if (std.mem.eql(u8, op, "rm")) {
        for (peer.tags.items) |g| {
            var drop = false;
            for (input_groups.items) |rg| if (std.mem.eql(u8, rg, g)) {
                drop = true;
                break;
            };
            if (!drop) try next_groups.append(allocator, try allocator.dupe(u8, g));
        }
    } else {
        ui.printErr(allocator, "unknown group operation: {s} (expected set, add, or rm)", .{op});
        std.process.exit(2);
    }

    const sock = try p.socketFile();
    defer allocator.free(sock);
    var req: std.ArrayList(u8) = .empty;
    defer {
        std.crypto.secureZero(u8, req.items);
        req.deinit(allocator);
    }
    try req.appendSlice(allocator, "{\"call\":\"admin.group.set\",\"arg\":{\"mesh\":");
    try wire.jsonEscapeAppend(allocator, &req, net_filter orelse "");
    try req.appendSlice(allocator, ",\"peer\":");
    try wire.jsonEscapeAppend(allocator, &req, peer.did);
    try req.appendSlice(allocator, ",\"groups\":[");
    for (next_groups.items, 0..) |g, gi| {
        if (gi > 0) try req.append(allocator, ',');
        try wire.jsonEscapeAppend(allocator, &req, g);
    }
    try req.appendSlice(allocator, "]}}");

    var updated_via_daemon = false;
    if (client.callDaemon(allocator, sock, req.items)) |resp| {
        defer allocator.free(resp);
        if (client.daemonReplyError(allocator, resp)) |err_msg| {
            defer allocator.free(err_msg);
            ui.printErr(allocator, "group update failed: {s}", .{err_msg});
            std.process.exit(1);
        }
        updated_via_daemon = true;
    } else |_| {}

    if (!updated_via_daemon) {
        const lock = try compat.FileLock.acquireStrict(allocator, rp);
        defer lock.release();
        var fresh_roster = try roster_mod.Roster.loadOrInit(allocator, rp, self_did);
        defer fresh_roster.deinit();
        const fresh_peer = fresh_roster.findPeer(peer_q) orelse return error.PeerNotFound;
        var id = try identity_mod.NodeIdentity.loadOrCreate(allocator, &p);
        defer id.deinit();
        const peer_did = try allocator.dupe(u8, fresh_peer.did);
        defer allocator.free(peer_did);
        const peer_name = try allocator.dupe(u8, fresh_peer.name);
        defer allocator.free(peer_name);
        var att = try fresh_roster.issue(&id, .{
            .action = .update,
            .subject_did = peer_did,
            .subject_name = peer_name,
            .role = fresh_peer.role,
            .tags = next_groups.items,
            .allow = fresh_peer.allow.items,
            .overlay_ipv4 = fresh_peer.overlay_ipv4,
            .overlay_ipv6 = fresh_peer.overlay_ipv6,
            .endpoints = fresh_peer.endpoints.items,
            .subnets = fresh_peer.subnets.items,
            .exit_node = fresh_peer.exit_node,
            .expires_at = fresh_peer.expires_at,
            .clear_tags = true,
        });
        att.deinit(allocator);
        try fresh_roster.save(rp);
    }

    const joined = if (next_groups.items.len > 0) try std.mem.join(allocator, ",", next_groups.items) else try allocator.dupe(u8, "(none)");
    defer allocator.free(joined);
    ui.printOk(allocator, "updated groups for {s}: {s}", .{ peer_q, joined });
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
        if (mgr.dialExpected(peer.endpoints.items[0], peer.did, null, timeout_ms)) |_| {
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
    defer {
        std.crypto.secureZero(u8, req.items);
        req.deinit(allocator);
    }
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

pub fn handleRelay(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{"config"});
    defer parsed.deinit();

    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    const sock = try p.socketFile();
    defer allocator.free(sock);

    const sub = if (parsed.positionals.items.len > 0) parsed.positionals.items[0] else "ls";
    const json_mode = parsed.hasFlag("json");

    if (std.mem.eql(u8, sub, "ls") or std.mem.eql(u8, sub, "list")) {
        if (client.callDaemon(allocator, sock, "{\"call\":\"admin.relay.list\"}")) |resp| {
            defer allocator.free(resp);
            if (json_mode) {
                compat.printStdout(allocator, "{s}\n", .{resp});
                return;
            }
            const j = try std.json.parseFromSlice(std.json.Value, allocator, resp, .{});
            defer j.deinit();
            ui.printHeadingBadge(allocator, "knot relays", "live", .ok, "configured blind relays");
            ui.printRule(allocator, 64);
            var count: usize = 0;
            if (j.value == .object) {
                if (j.value.object.get("result")) |res| {
                    if (res == .array and res.array.items.len > 0 and res.array.items[0] == .array) {
                        for (res.array.items[0].array.items) |it| {
                            if (it != .object) continue;
                            const addr = getStr(it.object, "addr") orelse continue;
                            const conn = if (it.object.get("connected")) |c| (c == .bool and c.bool) else false;
                            ui.printFactBadge(allocator, "relay", if (conn) "connected" else "offline", if (conn) .ok else .warn, addr);
                            count += 1;
                        }
                    }
                }
            }
            if (count == 0) {
                ui.printHint(allocator, "no relays configured; add one with `knot m relay add <host:port>`", .{});
            }
            return;
        } else |_| {}

        var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
        defer rt.deinit();
        if (json_mode) {
            var out: std.ArrayList(u8) = .empty;
            defer out.deinit(allocator);
            try out.appendSlice(allocator, "{\"relays\":[");
            for (rt.config.relays.items, 0..) |rel, idx| {
                if (idx > 0) try out.append(allocator, ',');
                try wire.jsonEscapeAppend(allocator, &out, rel);
            }
            try out.appendSlice(allocator, "]}\n");
            compat.writeStdout(out.items);
            return;
        }
        ui.printHeadingBadge(allocator, "knot relays", "offline", .warn, "saved in state_dir/relays.json + init.lua");
        ui.printRule(allocator, 64);
        if (rt.config.relays.items.len == 0) {
            ui.printHint(allocator, "no relays configured; add one with `knot m relay add <host:port>`", .{});
            return;
        }
        for (rt.config.relays.items) |rel| {
            ui.printFactColored(allocator, "relay", .pink, rel);
        }
        return;
    }

    if (std.mem.eql(u8, sub, "add")) {
        if (parsed.positionals.items.len < 2) {
            ui.printErr(allocator, "usage: knot m relay add <host:port>", .{});
            std.process.exit(2);
        }
        const addr = lua_runtime.validateRelayAddr(parsed.positionals.items[1]) catch {
            ui.printErr(allocator, "invalid relay address: {s} (expected host:port)", .{parsed.positionals.items[1]});
            std.process.exit(2);
        };
        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(allocator);
        try req.appendSlice(allocator, "{\"call\":\"admin.relay.add\",\"arg\":");
        try wire.jsonEscapeAppend(allocator, &req, addr);
        try req.append(allocator, '}');
        if (client.callDaemon(allocator, sock, req.items)) |resp| {
            defer allocator.free(resp);
            if (client.daemonReplyError(allocator, resp)) |err_msg| {
                defer allocator.free(err_msg);
                ui.printErr(allocator, "relay add failed: {s}", .{err_msg});
                std.process.exit(1);
            }
            if (json_mode) {
                compat.printStdout(allocator, "{s}\n", .{resp});
            } else {
                ui.printOk(allocator, "saved & dialed relay {s} (in state_dir/relays.json)", .{addr});
            }
            return;
        } else |_| {}

        try p.ensureStateDirs();
        const rp = try p.relaysFile();
        defer allocator.free(rp);
        const added = try lua_runtime.addRelayToFile(allocator, rp, addr);
        if (json_mode) {
            var out: std.ArrayList(u8) = .empty;
            defer out.deinit(allocator);
            try out.appendSlice(allocator, "{\"addr\":");
            try wire.jsonEscapeAppend(allocator, &out, addr);
            try out.appendSlice(allocator, ",\"added\":");
            try out.appendSlice(allocator, if (added) "true" else "false");
            try out.appendSlice(allocator, "}\n");
            compat.writeStdout(out.items);
        } else if (added) {
            ui.printOk(allocator, "saved relay {s} to {s} (0600)", .{ addr, rp });
        } else {
            ui.printInfo(allocator, "relay {s} is already saved in {s}", .{ addr, rp });
        }
        return;
    }

    if (std.mem.eql(u8, sub, "rm") or std.mem.eql(u8, sub, "del") or std.mem.eql(u8, sub, "remove")) {
        if (parsed.positionals.items.len < 2) {
            ui.printErr(allocator, "usage: knot m relay rm <host:port>", .{});
            std.process.exit(2);
        }
        const addr = std.mem.trim(u8, parsed.positionals.items[1], " \t\r\n");
        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(allocator);
        try req.appendSlice(allocator, "{\"call\":\"admin.relay.rm\",\"arg\":");
        try wire.jsonEscapeAppend(allocator, &req, addr);
        try req.append(allocator, '}');
        if (client.callDaemon(allocator, sock, req.items)) |resp| {
            defer allocator.free(resp);
            if (client.daemonReplyError(allocator, resp)) |err_msg| {
                defer allocator.free(err_msg);
                ui.printErr(allocator, "relay rm failed: {s}", .{err_msg});
                std.process.exit(1);
            }
            if (json_mode) {
                compat.printStdout(allocator, "{s}\n", .{resp});
            } else {
                ui.printOk(allocator, "removed relay {s}", .{addr});
            }
            return;
        } else |_| {}

        const rp = try p.relaysFile();
        defer allocator.free(rp);
        const removed = try lua_runtime.removeRelayFromFile(allocator, rp, addr);
        if (!removed) {
            ui.printErr(allocator, "relay not found in {s}: {s}", .{ rp, addr });
            std.process.exit(1);
        }
        ui.printOk(allocator, "removed relay {s} from {s}", .{ addr, rp });
        return;
    }

    ui.printErr(allocator, "unknown relay subcommand: {s} (expected ls, add, or rm)", .{sub});
    std.process.exit(2);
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
