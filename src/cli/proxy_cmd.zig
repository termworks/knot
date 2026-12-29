const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;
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

var g_tunnel_stop = std.atomic.Value(bool).init(false);

fn handleTunnelSignal(_: posix.SIG) callconv(.c) void {
    g_tunnel_stop.store(true, .release);
}

fn installTunnelSignals() void {
    g_tunnel_stop.store(false, .release);
    const sa = posix.Sigaction{
        .handler = .{ .handler = handleTunnelSignal },
        .mask = posix.sigemptyset(),
        .flags = 0,
    };
    posix.sigaction(posix.SIG.INT, &sa, null);
    posix.sigaction(posix.SIG.TERM, &sa, null);
    const ign = posix.Sigaction{
        .handler = .{ .handler = posix.SIG.IGN },
        .mask = posix.sigemptyset(),
        .flags = 0,
    };
    posix.sigaction(posix.SIG.PIPE, &ign, null);
}

pub fn handleTunnel(allocator: std.mem.Allocator, args: []const []const u8) !void {
    const sub = if (args.len > 0) args[0] else "ls";
    const rest = if (args.len > 0) args[1..] else args;

    if (std.mem.eql(u8, sub, "expose")) {
        return handleExpose(allocator, rest);
    }

    var parsed = try cli.parse(allocator, rest, &.{ "config", "peer", "spec" });
    defer parsed.deinit();

    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
    defer rt.deinit();

    if (std.mem.eql(u8, sub, "ls") or std.mem.eql(u8, sub, "list")) {
        const st = ui.Style.init();
        var cbuf: [24]u8 = undefined;
        ui.printHeadingBadge(
            allocator,
            "knot w tun",
            std.fmt.bufPrint(&cbuf, "{d} tunnels", .{rt.config.tunnels.items.len}) catch "tunnels",
            .warn,
            "configured L4 QUIC forwards",
        );
        compat.writeStdout("\n");
        if (rt.config.tunnels.items.len == 0) {
            ui.printHint(allocator, "no tunnels configured in ~/.config/knot/init.lua", .{});
            ui.printHint(allocator, "ad-hoc forward: knot w tun up <peer> <port|local:remote|unix:/a:unix:/b>", .{});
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
            ui.printErr(allocator, "usage: knot w tun up <name> | knot w tun up <peer> <spec>", .{});
            std.process.exit(2);
        }

        var mapping = forward.parseTunnelSpec(allocator, spec) catch {
            ui.printErr(allocator, "invalid tunnel spec: {s}", .{spec});
            ui.printHintStderr(allocator, "examples: 5432, 8080:3000, unix:/tmp/a.sock:unix:/run/b.sock, 2375:unix:/var/run/docker.sock", .{});
            std.process.exit(2);
        };
        defer mapping.deinit(allocator);

        const is_reverse = parsed.hasFlag("reverse") or parsed.hasFlag("R");
        const sock = try p.socketFile();
        defer allocator.free(sock);
        const use_daemon = blk: {
            if (client.callDaemon(allocator, sock, "{\"call\":\"status\"}")) |r| {
                allocator.free(r);
                break :blk true;
            } else |_| break :blk false;
        };

        installTunnelSignals();

        if (is_reverse) {
            const local_target_display = try mapping.remote.formatDisplay(allocator);
            defer allocator.free(local_target_display);
            const st = ui.Style.init();

            if (use_daemon) {
                var ctrl = try client.openDaemonStream(allocator, sock, peer_q, .proxy);
                defer ctrl.deinit(allocator);
                var rhandle = try forward.openReverseListenOverFd(allocator, ctrl.fd, mapping.local);
                defer rhandle.deinit(allocator);

                ui.printHeadingBadge(allocator, "knot tunnel", "QUIC reverse", .pink, "reverse forward active");
                ui.printFactColored(allocator, "remote listen", .ok, rhandle.bound);
                compat.printStdout(allocator, "  {s}route{s}          {s}{s}{s}:{s}{s}{s} {s}→{s} local {s}{s}{s}\n", .{
                    st.mute(), st.reset(),           st.accent(), peer_q,    st.reset(),
                    st.ok(),   rhandle.bound,        st.reset(),  st.warn(), st.reset(),
                    st.info(), local_target_display, st.reset(),
                });

                try runReverseDaemonLoop(allocator, sock, peer_q, ctrl.fd, rhandle.listener_id, mapping.remote, &g_tunnel_stop);
                return;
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
            const sess = try mgr.dialExpected(ep.endpoint, ep.did, null, 5000);
            const cid_key = wire.cidKey(sess.local_cid);

            var rev = try forward.openReverseListenStream(allocator, &mgr, sess, mapping.local, 5000);
            defer rev.handle.deinit(allocator);

            ui.printHeadingBadge(allocator, "knot tunnel", "QUIC reverse", .pink, "reverse forward active");
            ui.printFactColored(allocator, "remote listen", .ok, rev.handle.bound);
            compat.printStdout(allocator, "  {s}route{s}          {s}{s}{s}:{s}{s}{s} {s}→{s} local {s}{s}{s}\n", .{
                st.mute(), st.reset(),           st.accent(), peer_q,    st.reset(),
                st.ok(),   rev.handle.bound,     st.reset(),  st.warn(), st.reset(),
                st.info(), local_target_display, st.reset(),
            });

            var active: std.ArrayList(forward.QuicBridge) = .empty;
            defer {
                for (active.items) |c| compat.closeFd(c.local_fd);
                active.deinit(allocator);
            }
            var ctrl_rx: std.ArrayList(u8) = .empty;
            defer ctrl_rx.deinit(allocator);
            var rtmp: [4096]u8 = undefined;

            while (!g_tunnel_stop.load(.acquire)) {
                try mgr.tick(10);
                const cur = mgr.sessions.get(cid_key) orelse break;
                var ctrl_closed = false;
                var r_rounds: usize = 0;
                while (r_rounds < 16) : (r_rounds += 1) {
                    const n = cur.transport.receiveFromStream(rev.sid, &rtmp) catch |err| {
                        if (err == error.StreamClosed or err == error.StreamNotFound) ctrl_closed = true;
                        break;
                    };
                    if (n == 0) break;
                    if (ctrl_rx.items.len + n > 64 * 1024 + 4) return error.FrameTooLarge;
                    try ctrl_rx.appendSlice(allocator, rtmp[0..n]);
                }
                while (try wire.tryPopFrameFromBuffer(allocator, &ctrl_rx, 64 * 1024)) |ev_raw| {
                    defer allocator.free(ev_raw);
                    if (forward.parseAcceptConnId(allocator, ev_raw)) |conn_id| {
                        defer allocator.free(conn_id);
                        if (active.items.len >= 64) continue;
                        const live = mgr.sessions.get(cid_key) orelse break;
                        const lfd = forward.connectLocalTarget(allocator, mapping.remote) catch continue;
                        const csid = forward.claimReverseStream(allocator, &mgr, live, rev.handle.listener_id, conn_id, 5000) catch {
                            compat.closeFd(lfd);
                            continue;
                        };
                        try active.append(allocator, .{ .local_fd = lfd, .sid = csid });
                    }
                }
                const live = mgr.sessions.get(cid_key) orelse break;
                var i: usize = 0;
                while (i < active.items.len) {
                    if (!active.items[i].pumpOnce(live)) {
                        compat.closeFd(active.items[i].local_fd);
                        _ = active.orderedRemove(i);
                    } else i += 1;
                }
                if (ctrl_closed) break;
            }
            return;
        }

        var listen_fd: posix.socket_t = -1;
        var listen_display: []u8 = undefined;
        var unix_cleanup_path: ?[]u8 = null;
        switch (mapping.local) {
            .tcp => |t| {
                const l = try forward.bindTcpListener(t.host, t.port);
                listen_fd = l.fd;
                listen_display = try std.fmt.allocPrint(allocator, "{s}:{d}", .{ t.host, l.port });
            },
            .unix => |u| {
                const l = try forward.bindUnixListener(allocator, u);
                listen_fd = l.fd;
                unix_cleanup_path = l.path;
                listen_display = try std.fmt.allocPrint(allocator, "unix:{s}", .{l.path});
            },
        }
        defer {
            compat.closeFd(listen_fd);
            allocator.free(listen_display);
            if (unix_cleanup_path) |up| {
                compat.deleteFile(up);
                allocator.free(up);
            }
        }

        const remote_display = try mapping.remote.formatDisplay(allocator);
        defer allocator.free(remote_display);

        const st = ui.Style.init();
        ui.printHeadingBadge(allocator, "knot tunnel", if (use_daemon) "QUIC daemon" else "QUIC L4", .warn, "forward active");
        ui.printFactColored(allocator, "listen", .ok, listen_display);
        compat.printStdout(allocator, "  {s}route{s}          {s}{s}{s} {s}→{s} {s}{s}{s} ({s}{s}{s})\n", .{
            st.mute(), st.reset(),     st.ok(),     listen_display, st.reset(),
            st.warn(), st.reset(),     st.accent(), peer_q,         st.reset(),
            st.info(), remote_display, st.reset(),
        });

        if (use_daemon) {
            try runForwardDaemonLoop(allocator, sock, peer_q, listen_fd, mapping.remote, &g_tunnel_stop);
            return;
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
        const sess = try mgr.dialExpected(ep.endpoint, ep.did, null, 5000);
        const cid_key = wire.cidKey(sess.local_cid);

        var active: std.ArrayList(forward.QuicBridge) = .empty;
        defer {
            for (active.items) |c| compat.closeFd(c.local_fd);
            active.deinit(allocator);
        }

        while (!g_tunnel_stop.load(.acquire)) {
            try mgr.tick(10);
            const cur = mgr.sessions.get(cid_key) orelse break;
            while (forward.acceptNonblock(listen_fd)) |cfd| {
                if (active.items.len >= 64) {
                    compat.closeFd(cfd);
                    continue;
                }
                const live = mgr.sessions.get(cid_key) orelse {
                    compat.closeFd(cfd);
                    break;
                };
                const sid = forward.openProxyStream(allocator, &mgr, live, mapping.remote.kind, mapping.remote.target, 5000) catch {
                    compat.closeFd(cfd);
                    continue;
                };
                try active.append(allocator, .{ .local_fd = cfd, .sid = sid });
            }
            const live = mgr.sessions.get(cid_key) orelse break;
            var i: usize = 0;
            while (i < active.items.len) {
                if (!active.items[i].pumpOnce(live)) {
                    compat.closeFd(active.items[i].local_fd);
                    _ = active.orderedRemove(i);
                } else {
                    i += 1;
                }
            }
            _ = cur;
        }
        return;
    }

    ui.printErr(allocator, "unknown tunnel subcommand: {s} (expected ls, up, or expose)", .{sub});
    std.process.exit(2);
}

pub fn handleExpose(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{ "config", "as", "allow" });
    defer parsed.deinit();
    if (parsed.positionals.items.len == 0) {
        ui.printErr(allocator, "usage: knot w tun expose <local_port|unix:/path.sock> --as <name> [--allow TAG]", .{});
        ui.printHintStderr(allocator, "examples: knot w tun expose 8080 --as api  |  knot w tun expose unix:/run/app.sock --as app", .{});
        std.process.exit(2);
    }
    const raw_target = parsed.positionals.items[0];
    const name = parsed.getValue("as") orelse "svc";
    const allow = parsed.getValue("allow") orelse "*";
    const st = ui.Style.init();
    ui.printHeadingBadge(allocator, "knot w tun expose", name, .warn, "Lua configuration snippet");
    ui.printRule(allocator, 64);
    if (forward.isUnixSpec(raw_target)) {
        const sock_path = forward.stripUnixPrefix(raw_target);
        compat.printStdout(allocator, "  {s}knot.expose{s}[{s}\"{s}\"{s}] = {{ socket = {s}\"{s}\"{s}, allow = {{ {s}\"{s}\"{s} }} }}\n\n", .{
            st.accent(), st.reset(), st.ok(), name, st.reset(), st.info(), sock_path, st.reset(), st.pink(), allow, st.reset(),
        });
    } else {
        const port = try std.fmt.parseInt(u16, raw_target, 10);
        compat.printStdout(allocator, "  {s}knot.expose{s}[{s}\"{s}\"{s}] = {{ port = {s}{d}{s}, allow = {{ {s}\"{s}\"{s} }} }}\n\n", .{
            st.accent(), st.reset(), st.ok(), name, st.reset(), st.info(), port, st.reset(), st.pink(), allow, st.reset(),
        });
    }
    ui.printHint(allocator, "add this line to ~/.config/knot/init.lua and verify with `knot n config check`", .{});
}

pub fn handleProxy(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{ "config", "socks5", "via" });
    defer parsed.deinit();

    const peer_q = parsed.getValue("via") orelse blk: {
        if (parsed.positionals.items.len > 0) break :blk parsed.positionals.items[0];
        ui.printErr(allocator, "usage: knot w proxy <peer> [port|addr]  |  knot w proxy --via <peer> [--socks5 127.0.0.1:1080]", .{});
        ui.printHintStderr(allocator, "example: knot w proxy nova 1080", .{});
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
    installTunnelSignals();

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
    ui.printHint(allocator, "use with: ALL_PROXY=socks5://{s}:{d} curl https://ifconfig.me", .{ hp.host, srv.port });

    if (use_daemon) {
        const PendingDaemonSocks = struct {
            fd: posix.socket_t,
            started_ms: i64,
            stage: enum { greeting, request } = .greeting,
            buf: [512]u8 = undefined,
            len: usize = 0,
        };
        var pending: std.ArrayList(PendingDaemonSocks) = .empty;
        defer {
            for (pending.items) |pc| compat.closeFd(pc.fd);
            pending.deinit(allocator);
        }
        var active: std.ArrayList(forward.FdBridge) = .empty;
        defer {
            for (active.items) |c| {
                compat.closeFd(c.local_fd);
                compat.closeFd(c.stream_fd);
            }
            active.deinit(allocator);
        }
        while (!g_tunnel_stop.load(.acquire)) {
            const now = compat.monoMs();
            var accepted: usize = 0;
            while (accepted < 8) : (accepted += 1) {
                const cfd = forward.acceptTcpNonblock(srv.listen_fd) orelse break;
                if (active.items.len + pending.items.len >= 64) {
                    compat.closeFd(cfd);
                    continue;
                }
                pending.append(allocator, .{ .fd = cfd, .started_ms = now }) catch {
                    compat.closeFd(cfd);
                };
            }
            var pi: usize = 0;
            while (pi < pending.items.len) {
                const pc = &pending.items[pi];
                if (now - pc.started_ms > 5_000) {
                    compat.closeFd(pc.fd);
                    _ = pending.orderedRemove(pi);
                    continue;
                }
                if (pc.len < pc.buf.len) {
                    const rc = linux.read(pc.fd, pc.buf[pc.len..].ptr, pc.buf.len - pc.len);
                    const e = linux.errno(rc);
                    if (e == .SUCCESS) {
                        if (rc == 0) {
                            compat.closeFd(pc.fd);
                            _ = pending.orderedRemove(pi);
                            continue;
                        }
                        pc.len += rc;
                    } else if (e != .AGAIN and e != .INTR) {
                        compat.closeFd(pc.fd);
                        _ = pending.orderedRemove(pi);
                        continue;
                    }
                }
                if (pc.stage == .greeting) {
                    if (pc.len >= 2) {
                        if (pc.buf[0] != 0x05) {
                            compat.closeFd(pc.fd);
                            _ = pending.orderedRemove(pi);
                            continue;
                        }
                        const need: usize = 2 + @as(usize, pc.buf[1]);
                        if (pc.len >= need) {
                            forward.writeNonblockWithRetry(pc.fd, &[_]u8{ 0x05, 0x00 }) catch {
                                compat.closeFd(pc.fd);
                                _ = pending.orderedRemove(pi);
                                continue;
                            };
                            const rem = pc.len - need;
                            if (rem > 0) std.mem.copyForwards(u8, pc.buf[0..rem], pc.buf[need..pc.len]);
                            pc.len = rem;
                            pc.stage = .request;
                        }
                    }
                    pi += 1;
                    continue;
                }
                if (pc.len >= 4) {
                    if (pc.buf[0] != 0x05 or pc.buf[1] != 0x01) {
                        socks5.sendReply(pc.fd, 0x07) catch {};
                        compat.closeFd(pc.fd);
                        _ = pending.orderedRemove(pi);
                        continue;
                    }
                    const atyp = pc.buf[3];
                    var tbuf: [300]u8 = undefined;
                    var target_opt: ?[]const u8 = null;
                    var need: usize = 0;
                    if (atyp == 0x01) {
                        need = 10;
                        if (pc.len >= need) {
                            const port = std.mem.readInt(u16, pc.buf[8..10], .big);
                            if (port == 0) {
                                socks5.sendReply(pc.fd, 0x05) catch {};
                                compat.closeFd(pc.fd);
                                _ = pending.orderedRemove(pi);
                                continue;
                            }
                            target_opt = std.fmt.bufPrint(&tbuf, "{d}.{d}.{d}.{d}:{d}", .{ pc.buf[4], pc.buf[5], pc.buf[6], pc.buf[7], port }) catch null;
                        }
                    } else if (atyp == 0x03) {
                        if (pc.len >= 5) {
                            const dlen: usize = pc.buf[4];
                            if (dlen == 0) {
                                socks5.sendReply(pc.fd, 0x08) catch {};
                                compat.closeFd(pc.fd);
                                _ = pending.orderedRemove(pi);
                                continue;
                            }
                            need = 5 + dlen + 2;
                            if (pc.len >= need) {
                                const dom = pc.buf[5 .. 5 + dlen];
                                const dom_ok = std.mem.eql(u8, dom, "localhost") or wire.parseIpv4Literal(dom) != null;
                                const port = std.mem.readInt(u16, pc.buf[5 + dlen ..][0..2], .big);
                                if (!dom_ok or port == 0) {
                                    socks5.sendReply(pc.fd, if (!dom_ok) 0x08 else 0x05) catch {};
                                    compat.closeFd(pc.fd);
                                    _ = pending.orderedRemove(pi);
                                    continue;
                                }
                                target_opt = std.fmt.bufPrint(&tbuf, "{s}:{d}", .{ dom, port }) catch null;
                            }
                        }
                    } else {
                        socks5.sendReply(pc.fd, 0x08) catch {};
                        compat.closeFd(pc.fd);
                        _ = pending.orderedRemove(pi);
                        continue;
                    }
                    if (target_opt) |target_str| {
                        const cfd = pc.fd;
                        const extra_len = pc.len - need;
                        var extra_copy: [512]u8 = undefined;
                        if (extra_len > 0) @memcpy(extra_copy[0..extra_len], pc.buf[need..pc.len]);
                        _ = pending.orderedRemove(pi);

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
                        if (extra_len > 0) {
                            forward.writeNonblockWithRetry(ds.fd, extra_copy[0..extra_len]) catch {
                                ds.deinit(allocator);
                                compat.closeFd(cfd);
                                continue;
                            };
                        }
                        const sfd = ds.fd;
                        allocator.free(ds.endpoint);
                        allocator.free(ds.peer_did);
                        try active.append(allocator, .{ .local_fd = cfd, .stream_fd = sfd });
                        continue;
                    }
                }
                pi += 1;
            }
            var i: usize = 0;
            while (i < active.items.len) {
                if (!active.items[i].pumpOnce()) {
                    compat.closeFd(active.items[i].local_fd);
                    compat.closeFd(active.items[i].stream_fd);
                    _ = active.orderedRemove(i);
                } else {
                    i += 1;
                }
            }
            compat.sleepMs(if (active.items.len > 0 or pending.items.len > 0) 2 else 10);
        }
        return;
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
    const sess = try mgr.dialExpected(ep.endpoint, ep.did, null, 5000);
    const cid_key = wire.cidKey(sess.local_cid);

    while (!g_tunnel_stop.load(.acquire)) {
        try mgr.tick(10);
        const cur = mgr.sessions.get(cid_key) orelse break;
        srv.tick(&mgr, cur);
    }
}

pub fn runForwardDaemonLoop(
    allocator: std.mem.Allocator,
    sock: []const u8,
    peer_q: []const u8,
    listen_fd: posix.socket_t,
    remote: forward.RemoteTarget,
    stop: *const std.atomic.Value(bool),
) !void {
    var active: std.ArrayList(forward.FdBridge) = .empty;
    defer {
        for (active.items) |c| {
            compat.closeFd(c.local_fd);
            compat.closeFd(c.stream_fd);
        }
        active.deinit(allocator);
    }
    while (!stop.load(.acquire)) {
        while (forward.acceptNonblock(listen_fd)) |cfd| {
            if (active.items.len >= 64) {
                compat.closeFd(cfd);
                continue;
            }
            var ds = client.openDaemonStream(allocator, sock, peer_q, .proxy) catch {
                compat.closeFd(cfd);
                continue;
            };
            forward.openProxyOverFd(allocator, ds.fd, remote.kind, remote.target) catch {
                ds.deinit(allocator);
                compat.closeFd(cfd);
                continue;
            };
            const sfd = ds.fd;
            allocator.free(ds.endpoint);
            allocator.free(ds.peer_did);
            try active.append(allocator, .{ .local_fd = cfd, .stream_fd = sfd });
        }
        var i: usize = 0;
        while (i < active.items.len) {
            if (!active.items[i].pumpOnce()) {
                compat.closeFd(active.items[i].local_fd);
                compat.closeFd(active.items[i].stream_fd);
                _ = active.orderedRemove(i);
            } else {
                i += 1;
            }
        }
        compat.sleepMs(if (active.items.len > 0) 2 else 10);
    }
}

pub fn runReverseDaemonLoop(
    allocator: std.mem.Allocator,
    sock: []const u8,
    peer_q: []const u8,
    ctrl_fd: posix.socket_t,
    listener_id: []const u8,
    local_target: forward.RemoteTarget,
    stop: *const std.atomic.Value(bool),
) !void {
    var active: std.ArrayList(forward.FdBridge) = .empty;
    defer {
        for (active.items) |c| {
            compat.closeFd(c.local_fd);
            compat.closeFd(c.stream_fd);
        }
        active.deinit(allocator);
    }
    var rx_buf: std.ArrayList(u8) = .empty;
    defer rx_buf.deinit(allocator);
    var tmp: [4096]u8 = undefined;

    while (!stop.load(.acquire)) {
        var ctrl_dead = false;
        var rounds: usize = 0;
        while (rounds < 8) : (rounds += 1) {
            const rc = linux.read(ctrl_fd, &tmp, tmp.len);
            const e = linux.errno(rc);
            if (e == .AGAIN or e == .INTR) break;
            if (e != .SUCCESS or rc == 0) {
                ctrl_dead = true;
                break;
            }
            if (rx_buf.items.len + rc > 64 * 1024 + 4) return error.FrameTooLarge;
            try rx_buf.appendSlice(allocator, tmp[0..rc]);
        }
        while (try wire.tryPopFrameFromBuffer(allocator, &rx_buf, 64 * 1024)) |ev_raw| {
            defer allocator.free(ev_raw);
            if (forward.parseAcceptConnId(allocator, ev_raw)) |conn_id| {
                defer allocator.free(conn_id);
                if (active.items.len >= 64) continue;
                const lfd = forward.connectLocalTarget(allocator, local_target) catch continue;
                var ds = client.openDaemonStream(allocator, sock, peer_q, .proxy) catch {
                    compat.closeFd(lfd);
                    continue;
                };
                forward.claimReverseOverFd(allocator, ds.fd, listener_id, conn_id) catch {
                    ds.deinit(allocator);
                    compat.closeFd(lfd);
                    continue;
                };
                const sfd = ds.fd;
                allocator.free(ds.endpoint);
                allocator.free(ds.peer_did);
                try active.append(allocator, .{ .local_fd = lfd, .stream_fd = sfd });
            }
        }
        var i: usize = 0;
        while (i < active.items.len) {
            if (!active.items[i].pumpOnce()) {
                compat.closeFd(active.items[i].local_fd);
                compat.closeFd(active.items[i].stream_fd);
                _ = active.orderedRemove(i);
            } else {
                i += 1;
            }
        }
        if (ctrl_dead) break;
        compat.sleepMs(if (active.items.len > 0) 2 else 10);
    }
}

fn resolveEndpoint(roster: *const roster_mod.Roster, query: []const u8) ?struct { endpoint: []const u8, did: ?[]const u8 } {
    if (roster.findPeer(query)) |peer| {
        if (peer.endpoints.items.len > 0) return .{ .endpoint = peer.endpoints.items[0], .did = peer.did };
    }
    if (std.mem.indexOfScalar(u8, query, ':') != null) return .{ .endpoint = query, .did = null };
    return null;
}
