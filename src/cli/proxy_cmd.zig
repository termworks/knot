const std = @import("std");
const posix = std.posix;
const compat = @import("../core/compat.zig");
const paths_mod = @import("../core/paths.zig");
const cli = @import("../core/cli.zig");
const ui = @import("../core/ui.zig");
const lua_runtime = @import("../core/lua/runtime.zig");
const identity_mod = @import("../mesh/identity.zig");
const roster_mod = @import("../mesh/roster.zig");
const invite_mod = @import("../mesh/invite.zig");
const wire = @import("../mesh/wire.zig");
const peer_mgr = @import("../mesh/peer_mgr.zig");
const forward = @import("../proxy/forward.zig");
const socks5 = @import("../proxy/socks5.zig");

pub fn handleTunnel(allocator: std.mem.Allocator, args: []const []const u8) !void {
    const sub = if (args.len > 0) args[0] else "list";
    const rest = if (args.len > 0) args[1..] else args;

    var parsed = try cli.parse(allocator, rest, &.{ "config", "peer", "spec" });
    defer parsed.deinit();

    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
    defer rt.deinit();

    if (std.mem.eql(u8, sub, "list")) {
        ui.printHeading(allocator, "knot tunnels", "configured L4 QUIC port forwards");
        if (rt.config.tunnels.items.len == 0) {
            compat.writeStdout("  (no tunnels in init.lua; use `knot tunnel up <peer> <local_port:host:port>`)\n");
            return;
        }
        for (rt.config.tunnels.items) |t| {
            compat.printStdout(allocator, "  {s:<14} {s:<12} {s:<8} {s}\n", .{ t.name, t.peer, t.kind.asStr(), t.spec });
        }
        return;
    }

    if (std.mem.eql(u8, sub, "up")) {
        var peer_q: []const u8 = "";
        var spec: []const u8 = "";
        if (parsed.positionals.items.len == 1) {
            const found = rt.config.findTunnel(parsed.positionals.items[0]) orelse {
                ui.printErr(allocator, "unknown tunnel: {s}", .{parsed.positionals.items[0]});
                std.process.exit(1);
            };
            peer_q = found.peer;
            spec = found.spec;
        } else if (parsed.positionals.items.len >= 2) {
            peer_q = parsed.positionals.items[0];
            spec = parsed.positionals.items[1];
        } else {
            ui.printErr(allocator, "usage: knot tunnel up <name> | knot tunnel up <peer> <local_port:target_host:target_port>", .{});
            std.process.exit(2);
        }

        // Parse local_port:target_host:target_port
        const first_colon = std.mem.indexOfScalar(u8, spec, ':') orelse {
            ui.printErr(allocator, "invalid tunnel spec: {s} (expected local_port:host:port)", .{spec});
            std.process.exit(2);
        };
        const local_port = try std.fmt.parseInt(u16, spec[0..first_colon], 10);
        const target = spec[first_colon + 1 ..];

        var id = try identity_mod.NodeIdentity.loadOrCreate(allocator, &p);
        defer id.deinit();
        const rp = try p.rosterLockFile();
        defer allocator.free(rp);
        var roster = try roster_mod.Roster.loadOrInit(allocator, rp, id.did);
        defer roster.deinit();
        var invites = invite_mod.InviteStore.init(allocator);
        defer invites.deinit();

        const ep = resolveEndpoint(&roster, peer_q) orelse {
            ui.printErr(allocator, "unknown peer: {s}", .{peer_q});
            std.process.exit(1);
        };
        var mgr = try peer_mgr.PeerManager.init(allocator, &id, &rt.config, &roster, &invites, "0.0.0.0:0");
        defer mgr.deinit();
        const sess = try mgr.dial(ep, null, 5000);

        const listener = try forward.bindTcpListener("127.0.0.1", local_port);
        defer compat.closeFd(listener.fd);
        ui.printOk(allocator, "tunnel up: 127.0.0.1:{d} -> {s} ({s})", .{ listener.port, peer_q, target });

        const ActiveFwd = struct { fd: posix.socket_t, sid: u64 };
        var active: std.ArrayList(ActiveFwd) = .empty;
        defer {
            for (active.items) |c| compat.closeFd(c.fd);
            active.deinit(allocator);
        }

        while (true) {
            try mgr.tick(10);
            while (forward.acceptTcpNonblock(listener.fd)) |cfd| {
                const sid = forward.openProxyStream(allocator, &mgr, sess, "tcp", target, 5000) catch {
                    compat.closeFd(cfd);
                    continue;
                };
                try active.append(allocator, .{ .fd = cfd, .sid = sid });
            }
            var i: usize = 0;
            while (i < active.items.len) {
                const c = active.items[i];
                if (!forward.pumpTcpAndQuicOnce(c.fd, sess, c.sid)) {
                    compat.closeFd(c.fd);
                    _ = active.orderedRemove(i);
                } else {
                    i += 1;
                }
            }
        }
    }

    ui.printErr(allocator, "unknown tunnel subcommand: {s}", .{sub});
    std.process.exit(2);
}

pub fn handleExpose(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{ "config", "as", "allow" });
    defer parsed.deinit();
    if (parsed.positionals.items.len == 0) {
        ui.printErr(allocator, "usage: knot expose <local_port> --as <name> [--allow TAG]", .{});
        std.process.exit(2);
    }
    const port = try std.fmt.parseInt(u16, parsed.positionals.items[0], 10);
    const name = parsed.getValue("as") orelse "svc";
    const allow = parsed.getValue("allow") orelse "*";
    ui.printOk(allocator, "add to ~/.config/knot/init.lua: knot.expose[{s}] = {{ port = {d}, allow = {{ \"{s}\" }} }}", .{ name, port, allow });
}

pub fn handleProxy(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{ "config", "socks5", "via" });
    defer parsed.deinit();

    const listen = parsed.getValue("socks5") orelse "127.0.0.1:1080";
    const peer_q = parsed.getValue("via") orelse {
        ui.printErr(allocator, "usage: knot proxy --socks5 127.0.0.1:1080 --via <peer>", .{});
        std.process.exit(2);
    };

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

    const ep = resolveEndpoint(&roster, peer_q) orelse {
        ui.printErr(allocator, "unknown peer: {s}", .{peer_q});
        std.process.exit(1);
    };
    var mgr = try peer_mgr.PeerManager.init(allocator, &id, &rt.config, &roster, &invites, "0.0.0.0:0");
    defer mgr.deinit();
    const sess = try mgr.dial(ep, null, 5000);

    const hp = try wire.parseHostPort(listen, 1080);
    var srv = try socks5.Socks5Server.bind(allocator, hp.host, hp.port);
    defer srv.deinit();
    ui.printOk(allocator, "SOCKS5 proxy listening on {s}:{d} via {s} (QUIC)", .{ hp.host, srv.port, peer_q });

    while (true) {
        try mgr.tick(10);
        srv.tick(&mgr, sess);
    }
}

fn resolveEndpoint(roster: *const roster_mod.Roster, query: []const u8) ?[]const u8 {
    if (roster.findPeer(query)) |peer| {
        if (peer.endpoints.items.len > 0) return peer.endpoints.items[0];
    }
    if (std.mem.indexOfScalar(u8, query, ':') != null) return query;
    return null;
}
