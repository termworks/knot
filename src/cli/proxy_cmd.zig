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
const client = @import("client.zig");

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
        const st = ui.Style.init();
        var cbuf: [24]u8 = undefined;
        ui.printHeadingBadge(
            allocator,
            "knot tunnels",
            std.fmt.bufPrint(&cbuf, "{d} tunnels", .{rt.config.tunnels.items.len}) catch "tunnels",
            .warn,
            "configured L4 QUIC port forwards",
        );
        compat.writeStdout("\n");
        if (rt.config.tunnels.items.len == 0) {
            ui.printHint(allocator, "no tunnels configured in ~/.config/knot/init.lua", .{});
            ui.printHint(allocator, "ad-hoc forward: knot tunnel up <peer> <local_port:host:port>", .{});
            return;
        }
        var owned: std.ArrayList([]u8) = .empty;
        defer {
            for (owned.items) |c| allocator.free(c);
            owned.deinit(allocator);
        }
        var row_buf = try allocator.alloc([4][]const u8, rt.config.tunnels.items.len);
        defer allocator.free(row_buf);
        var row_slices: std.ArrayList([]const []const u8) = .empty;
        defer row_slices.deinit(allocator);

        for (rt.config.tunnels.items, 0..) |t, idx| {
            const name_c = try std.fmt.allocPrint(allocator, "{s}{s}{s}{s}", .{ st.bold(), st.bright(), t.name, st.reset() });
            try owned.append(allocator, name_c);
            const peer_c = try ui.paint(allocator, st, st.accent(), t.peer);
            try owned.append(allocator, peer_c);
            const kind_s = t.kind.asStr();
            const kind_c = try ui.badge(allocator, st, kind_s, if (std.mem.eql(u8, kind_s, "tcp")) .info else .warn);
            try owned.append(allocator, kind_c);
            const spec_c = try ui.paint(allocator, st, st.ok(), t.spec);
            try owned.append(allocator, spec_c);
            row_buf[idx] = .{ name_c, peer_c, kind_c, spec_c };
            try row_slices.append(allocator, &row_buf[idx]);
        }
        ui.printTable(allocator, &.{ "NAME", "PEER", "PROTO", "MAPPING" }, row_slices.items);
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

        // Expand shorthands: "5432" -> "5432:127.0.0.1:5432", "8080:3000" -> "8080:127.0.0.1:3000".
        var expanded_spec: ?[]u8 = null;
        defer if (expanded_spec) |s| allocator.free(s);
        const eff_spec = blk: {
            var colons: usize = 0;
            for (spec) |ch| if (ch == ':') {
                colons += 1;
            };
            if (colons == 0) {
                const port = try std.fmt.parseInt(u16, spec, 10);
                expanded_spec = try std.fmt.allocPrint(allocator, "{d}:127.0.0.1:{d}", .{ port, port });
                break :blk expanded_spec.?;
            }
            if (colons == 1) {
                const c = std.mem.indexOfScalar(u8, spec, ':').?;
                const lp = try std.fmt.parseInt(u16, spec[0..c], 10);
                const rp = try std.fmt.parseInt(u16, spec[c + 1 ..], 10);
                expanded_spec = try std.fmt.allocPrint(allocator, "{d}:127.0.0.1:{d}", .{ lp, rp });
                break :blk expanded_spec.?;
            }
            break :blk spec;
        };

        const first_colon = std.mem.indexOfScalar(u8, eff_spec, ':') orelse {
            ui.printErr(allocator, "invalid tunnel spec: {s} (expected port, local:remote, or local:host:remote)", .{spec});
            std.process.exit(2);
        };
        const local_port = try std.fmt.parseInt(u16, eff_spec[0..first_colon], 10);
        const target = eff_spec[first_colon + 1 ..];

        const listener = try forward.bindTcpListener("127.0.0.1", local_port);
        defer compat.closeFd(listener.fd);
        const sock = try p.socketFile();
        defer allocator.free(sock);
        const use_daemon = blk: {
            if (client.callDaemon(allocator, sock, "{\"call\":\"status\"}")) |r| {
                allocator.free(r);
                break :blk true;
            } else |_| break :blk false;
        };

        const st = ui.Style.init();
        ui.printHeadingBadge(allocator, "knot tunnel", if (use_daemon) "QUIC daemon" else "QUIC L4", .warn, "port forward active");
        var lbuf: [32]u8 = undefined;
        ui.printFactColored(allocator, "listen", .ok, std.fmt.bufPrint(&lbuf, "127.0.0.1:{d}", .{listener.port}) catch "127.0.0.1");
        compat.printStdout(allocator, "  {s}route{s}          {s}127.0.0.1:{d}{s} {s}→{s} {s}{s}{s} ({s}{s}{s})\n", .{
            st.mute(), st.reset(), st.ok(),     listener.port, st.reset(),
            st.warn(), st.reset(), st.accent(), peer_q,        st.reset(),
            st.info(), target,     st.reset(),
        });

        if (use_daemon) {
            const ActiveBridge = struct { tcp_fd: posix.socket_t, stream_fd: posix.socket_t };
            var active: std.ArrayList(ActiveBridge) = .empty;
            defer {
                for (active.items) |c| {
                    compat.closeFd(c.tcp_fd);
                    compat.closeFd(c.stream_fd);
                }
                active.deinit(allocator);
            }
            while (true) {
                while (forward.acceptTcpNonblock(listener.fd)) |cfd| {
                    var ds = client.openDaemonStream(allocator, sock, peer_q, .proxy) catch {
                        compat.closeFd(cfd);
                        continue;
                    };
                    forward.openProxyOverFd(allocator, ds.fd, "tcp", target) catch {
                        ds.deinit(allocator);
                        compat.closeFd(cfd);
                        continue;
                    };
                    const sfd = ds.fd;
                    allocator.free(ds.endpoint);
                    try active.append(allocator, .{ .tcp_fd = cfd, .stream_fd = sfd });
                }
                var i: usize = 0;
                while (i < active.items.len) {
                    const c = active.items[i];
                    if (!forward.pumpFdPairOnce(c.tcp_fd, c.stream_fd)) {
                        compat.closeFd(c.tcp_fd);
                        compat.closeFd(c.stream_fd);
                        _ = active.orderedRemove(i);
                    } else {
                        i += 1;
                    }
                }
                compat.sleepMs(if (active.items.len > 0) 2 else 10);
            }
        }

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
        ui.printHintStderr(allocator, "example: knot expose 8080 --as api --allow dev", .{});
        std.process.exit(2);
    }
    const port = try std.fmt.parseInt(u16, parsed.positionals.items[0], 10);
    const name = parsed.getValue("as") orelse "svc";
    const allow = parsed.getValue("allow") orelse "*";
    const st = ui.Style.init();
    ui.printHeadingBadge(allocator, "knot expose", name, .warn, "Lua configuration snippet");
    ui.printRule(allocator, 64);
    compat.printStdout(allocator, "  {s}knot.expose{s}[{s}\"{s}\"{s}] = {{ port = {s}{d}{s}, allow = {{ {s}\"{s}\"{s} }} }}\n\n", .{
        st.accent(), st.reset(), st.ok(), name, st.reset(), st.info(), port, st.reset(), st.pink(), allow, st.reset(),
    });
    ui.printHint(allocator, "add this line to ~/.config/knot/init.lua and verify with `knot config check`", .{});
}

pub fn handleProxy(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{ "config", "socks5", "via" });
    defer parsed.deinit();

    const peer_q = parsed.getValue("via") orelse blk: {
        if (parsed.positionals.items.len > 0) break :blk parsed.positionals.items[0];
        ui.printErr(allocator, "usage: knot proxy <peer> [port|addr]  |  knot proxy --via <peer> [--socks5 127.0.0.1:1080]", .{});
        ui.printHintStderr(allocator, "example: knot proxy nova 1080", .{});
        std.process.exit(2);
    };
    var listen_owned: ?[]u8 = null;
    defer if (listen_owned) |lo| allocator.free(lo);
    const listen = parsed.getValue("socks5") orelse blk: {
        const pos_listen_idx: usize = if (parsed.getValue("via") == null) 1 else 0;
        if (parsed.positionals.items.len > pos_listen_idx) {
            const raw_l = parsed.positionals.items[pos_listen_idx];
            if (std.mem.indexOfScalar(u8, raw_l, ':') == null) {
                const port = try std.fmt.parseInt(u16, raw_l, 10);
                listen_owned = try std.fmt.allocPrint(allocator, "127.0.0.1:{d}", .{port});
                break :blk listen_owned.?;
            }
            break :blk raw_l;
        }
        break :blk "127.0.0.1:1080";
    };

    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    const hp = try wire.parseHostPort(listen, 1080);
    var srv = try socks5.Socks5Server.bind(allocator, hp.host, hp.port);
    defer srv.deinit();

    const sock = try p.socketFile();
    defer allocator.free(sock);
    const use_daemon = blk: {
        if (client.callDaemon(allocator, sock, "{\"call\":\"status\"}")) |r| {
            allocator.free(r);
            break :blk true;
        } else |_| break :blk false;
    };

    const st = ui.Style.init();
    ui.printHeadingBadge(allocator, "knot proxy", "SOCKS5", .warn, if (use_daemon) "tunneled over daemon QUIC" else "tunneled over QUIC");
    ui.printRule(allocator, 64);
    compat.printStdout(allocator, "  {s}listen{s}         {s}{s}:{d}{s}\n", .{ st.mute(), st.reset(), st.ok(), hp.host, srv.port, st.reset() });
    ui.printFactColored(allocator, "via peer", .accent, peer_q);
    compat.writeStdout("\n");
    ui.printHint(allocator, "use with: ALL_PROXY=socks5h://{s}:{d} curl https://ifconfig.me", .{ hp.host, srv.port });

    if (use_daemon) {
        const ActiveSocks = struct { tcp_fd: posix.socket_t, stream_fd: posix.socket_t };
        var active: std.ArrayList(ActiveSocks) = .empty;
        defer {
            for (active.items) |c| {
                compat.closeFd(c.tcp_fd);
                compat.closeFd(c.stream_fd);
            }
            active.deinit(allocator);
        }
        while (true) {
            while (forward.acceptTcpNonblock(srv.listen_fd)) |cfd| {
                var target = socks5.handshakeServer(allocator, cfd) catch {
                    compat.closeFd(cfd);
                    continue;
                };
                defer target.deinit(allocator);
                const target_str = target.formatHostPort(allocator) catch {
                    compat.closeFd(cfd);
                    continue;
                };
                defer allocator.free(target_str);

                var ds = client.openDaemonStream(allocator, sock, peer_q, .proxy) catch {
                    socks5.sendReply(cfd, 0x05) catch {};
                    compat.closeFd(cfd);
                    continue;
                };
                forward.openProxyOverFd(allocator, ds.fd, "tcp", target_str) catch {
                    ds.deinit(allocator);
                    socks5.sendReply(cfd, 0x05) catch {};
                    compat.closeFd(cfd);
                    continue;
                };
                socks5.sendReply(cfd, 0x00) catch {
                    ds.deinit(allocator);
                    compat.closeFd(cfd);
                    continue;
                };
                const sfd = ds.fd;
                allocator.free(ds.endpoint);
                try active.append(allocator, .{ .tcp_fd = cfd, .stream_fd = sfd });
            }
            var i: usize = 0;
            while (i < active.items.len) {
                const c = active.items[i];
                if (!forward.pumpFdPairOnce(c.tcp_fd, c.stream_fd)) {
                    compat.closeFd(c.tcp_fd);
                    compat.closeFd(c.stream_fd);
                    _ = active.orderedRemove(i);
                } else {
                    i += 1;
                }
            }
            compat.sleepMs(if (active.items.len > 0) 2 else 10);
        }
    }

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
