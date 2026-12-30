const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;
const compat = @import("../core/compat.zig");
const paths_mod = @import("../core/paths.zig");
const cli = @import("../core/cli.zig");
const ui = @import("../core/ui.zig");
const qr = @import("../core/qr.zig");
const lua_runtime = @import("../core/lua/runtime.zig");
const identity_mod = @import("../mesh/identity.zig");
const roster_mod = @import("../mesh/roster.zig");
const invite_mod = @import("../mesh/invite.zig");
const wire = @import("../mesh/wire.zig");
const peer_mgr = @import("../mesh/peer_mgr.zig");
const share_mod = @import("../mesh/share.zig");
const forward = @import("../proxy/forward.zig");
const link = @import("../fleet/link.zig");
const client = @import("client.zig");

var g_share_stop = std.atomic.Value(bool).init(false);

fn handleStopSignal(_: posix.SIG) callconv(.c) void {
    g_share_stop.store(true, .release);
}

fn installSignals() void {
    g_share_stop.store(false, .release);
    const sa = posix.Sigaction{
        .handler = .{ .handler = handleStopSignal },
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

fn detectTerminalSize() struct { rows: u16, cols: u16 } {
    const Winsize = extern struct { rows: u16, cols: u16, xpixel: u16, ypixel: u16 };
    var ws: Winsize = .{ .rows = 24, .cols = 80, .xpixel = 0, .ypixel = 0 };
    const rc = linux.ioctl(posix.STDIN_FILENO, linux.T.IOCGWINSZ, @intFromPtr(&ws));
    if (linux.errno(rc) == .SUCCESS and ws.rows > 0 and ws.cols > 0) {
        return .{ .rows = ws.rows, .cols = ws.cols };
    }
    return .{ .rows = 24, .cols = 80 };
}

fn resolveEndpoint(roster: *const roster_mod.Roster, query: []const u8) ?struct { endpoint: []const u8, did: ?[]const u8 } {
    if (roster.findPeer(query)) |peer| {
        if (peer.endpoints.items.len > 0) return .{ .endpoint = peer.endpoints.items[0], .did = peer.did };
    }
    if (std.mem.indexOfScalar(u8, query, ':') != null) return .{ .endpoint = query, .did = null };
    return null;
}

pub fn handleNc(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{ "config", "bind", "listen", "addr", "for", "ttl", "timeout" });
    defer parsed.deinit();

    installSignals();
    const timeout_ms: u32 = if (parsed.getValue("timeout")) |t| try std.fmt.parseInt(u32, t, 10) else 10_000;

    // Ad-hoc rosterless listener: `knot nc -l`
    if (parsed.hasFlag("l")) {
        const ttl_label = parsed.getValue("for") orelse parsed.getValue("ttl") orelse "15m";
        const ttl_sec = try invite_mod.parseTtlSec(ttl_label);
        const bind_spec = parsed.getValue("bind") orelse parsed.getValue("listen") orelse "0.0.0.0:0";

        var p_nc = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
        defer p_nc.deinit();
        var rt_nc = try lua_runtime.LuaRuntime.init(allocator, &p_nc, parsed.getValue("config"));
        defer rt_nc.deinit();

        var srv = try share_mod.ShareServer.initWithCloak(
            allocator,
            bind_spec,
            parsed.getValue("addr"),
            .{ .nc = .{ .in_fd = posix.STDIN_FILENO, .out_fd = posix.STDOUT_FILENO } },
            ttl_sec,
            true,
            rt_nc.config.cloak_key,
            rt_nc.config.effectiveStealth(),
        );
        defer srv.deinit();

        const uri = try srv.token.toUri(allocator);
        defer {
            std.crypto.secureZero(u8, uri);
            allocator.free(uri);
        }

        if (parsed.hasFlag("copy") or parsed.hasFlag("c")) {
            if (compat.copyToClipboard(uri)) {
                if (!parsed.hasFlag("raw")) {
                    compat.printStderr(allocator, "knot nc: copied share URI to clipboard\n", .{});
                }
            }
        }

        // Emit listen metadata to stderr to keep stdout binary-clean.
        if (parsed.hasFlag("raw")) {
            compat.printStderr(allocator, "{s}\n", .{uri});
        } else {
            const st = ui.Style.init();
            compat.printStderr(allocator, "{s}{s}◈ knot p nc{s}  {s}rosterless PQ pipe listening on {s} (expires {s}){s}\n", .{
                st.accent(), st.bold(), st.reset(), st.mute(), srv.token.host_addr, ttl_label, st.reset(),
            });
            if (parsed.hasFlag("qr")) {
                if (qr.encode(allocator, uri)) |mat_v| {
                    var mat = mat_v;
                    defer mat.deinit();
                    if (mat.renderHalfBlocks(allocator, 2)) |qr_txt| {
                        defer allocator.free(qr_txt);
                        compat.writeStderr("\n");
                        compat.writeStderr(qr_txt);
                    } else |_| {}
                } else |_| {}
            }
            compat.printStderr(allocator, "\n  {s}{s}{s}{s}\n\n", .{ st.ok(), st.bold(), uri, st.reset() });
            compat.printStderr(allocator, "  {s}connect with:{s} knot p nc '{s}'\n", .{ st.mute(), st.reset(), uri });
        }

        while (!g_share_stop.load(.acquire)) {
            if (!srv.tick(5)) break;
        }
        return;
    }

    if (parsed.positionals.items.len == 0) {
        if (compat.getenv("KNOT_SHARE_URI")) |ev| {
            const trimmed = std.mem.trim(u8, ev, " \t\r\n'\"");
            if (share_mod.ShareToken.isShareUri(trimmed)) {
                var tok = try share_mod.ShareToken.fromUri(allocator, trimmed);
                defer tok.deinit(allocator);
                if (tok.kind == .sh) {
                    ui.printErr(allocator, "this share token is for a shell (`--sh`); connect with `knot p share connect`", .{});
                    std.process.exit(2);
                }
                var sc = try share_mod.ShareClient.connect(allocator, &tok, timeout_ms);
                defer sc.deinit();
                try sc.runStdioPipe(posix.STDIN_FILENO, posix.STDOUT_FILENO, &g_share_stop);
                return;
            }
        }
        if ((posix.tcgetattr(posix.STDIN_FILENO) catch null) != null) {
            if (compat.readFromClipboard(allocator)) |clip| {
                defer {
                    std.crypto.secureZero(u8, clip);
                    allocator.free(clip);
                }
                const trimmed = std.mem.trim(u8, clip, " \t\r\n'\"");
                if (share_mod.ShareToken.isShareUri(trimmed)) {
                    var tok = try share_mod.ShareToken.fromUri(allocator, trimmed);
                    defer tok.deinit(allocator);
                    if (tok.kind != .sh) {
                        var sc = try share_mod.ShareClient.connect(allocator, &tok, timeout_ms);
                        defer sc.deinit();
                        try sc.runStdioPipe(posix.STDIN_FILENO, posix.STDOUT_FILENO, &g_share_stop);
                        return;
                    }
                }
            }
        }
        ui.printErr(allocator, "usage: knot p nc <peer> <port|host:port|unix:/path>  |  knot p nc -l  |  knot p nc [knot-share://...]", .{});
        ui.printHintStderr(allocator, "pass a share URI, set KNOT_SHARE_URI, or run `knot p nc -h` for examples", .{});
        std.process.exit(2);
    }

    // Rosterless ad-hoc connector: `knot p nc knot-share://...`
    if (share_mod.ShareToken.isShareUri(parsed.positionals.items[0])) {
        var tok = try share_mod.ShareToken.fromUri(allocator, parsed.positionals.items[0]);
        defer tok.deinit(allocator);
        if (tok.kind == .sh) {
            ui.printErr(allocator, "this share token is for a shell (`--sh`); connect with `knot p share connect '<uri>'`", .{});
            std.process.exit(2);
        }
        var sc = try share_mod.ShareClient.connect(allocator, &tok, timeout_ms);
        defer sc.deinit();
        try sc.runStdioPipe(posix.STDIN_FILENO, posix.STDOUT_FILENO, &g_share_stop);
        return;
    }

    // Mesh netcat: `knot p nc <peer> <port|host:port|unix:/path|expose:name>`
    if (parsed.positionals.items.len < 2) {
        ui.printErr(allocator, "usage: knot p nc <peer> <port|host:port|unix:/path.sock|expose:name>", .{});
        ui.printHintStderr(allocator, "example: knot p nc nova 5432  or  knot p nc nova unix:/run/user/1000/hexe/daemon.sock", .{});
        std.process.exit(2);
    }

    const peer_q = parsed.positionals.items[0];
    var remote = try forward.parseRemoteTarget(allocator, parsed.positionals.items[1]);
    defer remote.deinit(allocator);

    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    const sock = try p.socketFile();
    defer allocator.free(sock);

    const orig_in_fl = linux.fcntl(posix.STDIN_FILENO, posix.F.GETFL, @as(usize, 0));
    const has_orig_in = linux.errno(orig_in_fl) == .SUCCESS;
    forward.setNonBlock(posix.STDIN_FILENO);
    defer if (has_orig_in) {
        _ = linux.fcntl(posix.STDIN_FILENO, posix.F.SETFL, orig_in_fl);
    };

    // Use live daemon stream when available.
    if (client.openDaemonStream(allocator, sock, peer_q, .proxy)) |ds_val| {
        var ds = ds_val;
        defer ds.deinit(allocator);
        try forward.openProxyOverFd(allocator, ds.fd, remote.kind, remote.target);
        try pumpStdioOverFd(ds.fd);
        return;
    } else |_| {}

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

    const ep = resolveEndpoint(&roster, peer_q) orelse return error.PeerEndpointUnknown;
    var mgr = try peer_mgr.PeerManager.init(allocator, &id, &rt.config, &roster, &invites, "0.0.0.0:0");
    defer mgr.deinit();
    const sess = try mgr.dialExpected(ep.endpoint, ep.did, null, timeout_ms);
    const cid_key = wire.cidKey(sess.local_cid);
    const sid = try forward.openProxyStream(allocator, &mgr, sess, remote.kind, remote.target, timeout_ms);

    const in_is_tty = (posix.tcgetattr(posix.STDIN_FILENO) catch null) != null;
    var local_eof = false;
    var quic_eof = false;
    var done_since_ms: i64 = 0;
    var tmp: [16384]u8 = undefined;
    while (!g_share_stop.load(.acquire)) {
        try mgr.tick(5);
        const cur = mgr.sessions.get(cid_key) orelse break;
        if (cur.transport.isRemoteClosed()) break;

        if (!local_eof) {
            var rounds: usize = 0;
            while (rounds < 4) : (rounds += 1) {
                const avail = cur.streamWritableBytes(sid);
                if (avail == 0) break;
                const cap = @min(tmp.len, avail);
                const rc = linux.read(posix.STDIN_FILENO, &tmp, cap);
                const e = linux.errno(rc);
                if (e == .AGAIN or e == .INTR) break;
                if (e != .SUCCESS or rc == 0) {
                    local_eof = true;
                    cur.transport.closeStream(sid) catch {};
                    break;
                }
                try cur.sendOnStreamNonblock(sid, tmp[0..rc]);
            }
        }

        if (!quic_eof) {
            var rounds: usize = 0;
            while (rounds < 8) : (rounds += 1) {
                const n = cur.transport.receiveFromStream(sid, &tmp) catch |err| {
                    if (err == error.StreamClosed or err == error.StreamNotFound) {
                        quic_eof = true;
                        if (in_is_tty and !local_eof) {
                            local_eof = true;
                            cur.transport.closeStream(sid) catch {};
                        }
                    }
                    break;
                };
                if (n == 0) break;
                try compat.writeAllFd(posix.STDOUT_FILENO, tmp[0..n]);
            }
        }
        cur.transport.flush() catch {};
        if (quic_eof and (local_eof or in_is_tty)) {
            if (cur.transport.unacked_frames.items.len == 0) break;
            const now = compat.monoMs();
            if (done_since_ms == 0) done_since_ms = now;
            if (now - done_since_ms >= 500) break;
        }
    }
}

fn pumpStdioOverFd(stream_fd: posix.socket_t) !void {
    const in_is_tty = (posix.tcgetattr(posix.STDIN_FILENO) catch null) != null;
    var local_eof = false;
    var remote_eof = false;
    var shutdown_sent = false;
    var tmp: [16384]u8 = undefined;
    var pending_to_stream: [16384]u8 = undefined;
    var pending_len: usize = 0;

    while (!g_share_stop.load(.acquire)) {
        const stream_ev: i16 = (if (!remote_eof) @as(i16, posix.POLL.IN) else @as(i16, 0)) |
            (if (pending_len > 0) @as(i16, posix.POLL.OUT) else @as(i16, 0));
        const want_stdin = !local_eof and pending_len == 0;
        var fds: [2]posix.pollfd = undefined;
        var nfds: usize = 0;
        if (stream_ev != 0) {
            fds[nfds] = .{ .fd = stream_fd, .events = stream_ev, .revents = 0 };
            nfds += 1;
        }
        const stdin_idx = nfds;
        if (want_stdin) {
            fds[nfds] = .{ .fd = posix.STDIN_FILENO, .events = posix.POLL.IN, .revents = 0 };
            nfds += 1;
        }
        if (nfds == 0) break;
        const prc = linux.poll(&fds, nfds, 25);
        if (linux.errno(prc) == .INTR) continue;

        if (pending_len > 0) {
            const wrc = linux.write(stream_fd, &pending_to_stream, pending_len);
            const we = linux.errno(wrc);
            if (we == .SUCCESS and wrc > 0) {
                const written: usize = @intCast(wrc);
                if (written >= pending_len) {
                    pending_len = 0;
                } else {
                    const rem = pending_len - written;
                    std.mem.copyForwards(u8, pending_to_stream[0..rem], pending_to_stream[written..pending_len]);
                    pending_len = rem;
                }
            } else if (we != .AGAIN and we != .INTR) {
                pending_len = 0;
                local_eof = true;
            }
        }

        if (stream_ev != 0 and !remote_eof and (fds[0].revents & (posix.POLL.IN | posix.POLL.HUP | posix.POLL.ERR | posix.POLL.NVAL)) != 0) {
            var rounds: usize = 0;
            while (rounds < 16) : (rounds += 1) {
                const rc = linux.read(stream_fd, &tmp, tmp.len);
                const e = linux.errno(rc);
                if (e == .AGAIN or e == .INTR) break;
                if (e != .SUCCESS or rc == 0) {
                    remote_eof = true;
                    if (in_is_tty and !local_eof) local_eof = true;
                    break;
                }
                compat.writeAllFd(posix.STDOUT_FILENO, tmp[0..rc]) catch return;
            }
        }

        if (want_stdin and (fds[stdin_idx].revents & (posix.POLL.IN | posix.POLL.HUP | posix.POLL.ERR | posix.POLL.NVAL)) != 0) {
            const rc = linux.read(posix.STDIN_FILENO, &pending_to_stream, pending_to_stream.len);
            const e = linux.errno(rc);
            if (e != .AGAIN and e != .INTR) {
                if (e != .SUCCESS or rc == 0) {
                    local_eof = true;
                } else {
                    pending_len = rc;
                    const wrc = linux.write(stream_fd, &pending_to_stream, pending_len);
                    const we = linux.errno(wrc);
                    if (we == .SUCCESS and wrc > 0) {
                        const written: usize = @intCast(wrc);
                        if (written >= pending_len) {
                            pending_len = 0;
                        } else {
                            const rem = pending_len - written;
                            std.mem.copyForwards(u8, pending_to_stream[0..rem], pending_to_stream[written..pending_len]);
                            pending_len = rem;
                        }
                    } else if (we != .AGAIN and we != .INTR) {
                        pending_len = 0;
                        local_eof = true;
                    }
                }
            }
        }

        if (local_eof and pending_len == 0 and !shutdown_sent) {
            shutdown_sent = true;
            _ = linux.shutdown(stream_fd, posix.SHUT.WR);
        }
        if (remote_eof and (local_eof or in_is_tty) and pending_len == 0) return;
    }
}

pub fn handleShare(allocator: std.mem.Allocator, args: []const []const u8) !void {
    if (args.len == 0) {
        ui.printErr(allocator, "usage: knot p share <serve | connect> ...", .{});
        ui.printHintStderr(allocator, "run `knot p share -h` for examples", .{});
        std.process.exit(2);
    }
    const sub = args[0];
    const rest = args[1..];
    if (std.mem.eql(u8, sub, "serve")) return handleShareServe(allocator, rest);
    if (std.mem.eql(u8, sub, "connect")) return handleShareConnect(allocator, rest);
    ui.printErr(allocator, "unknown share subcommand: {s} (expected `serve` or `connect`)", .{sub});
    ui.printHintStderr(allocator, "run `knot p share -h` for usage", .{});
    std.process.exit(2);
}

pub fn handleShareConnect(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{ "config", "bind", "timeout" });
    defer parsed.deinit();

    installSignals();
    const timeout_ms: u32 = if (parsed.getValue("timeout")) |t| try std.fmt.parseInt(u32, t, 10) else 10_000;

    if (parsed.positionals.items.len > 0 and !std.mem.eql(u8, parsed.positionals.items[0], "-")) {
        const bind_opt = parsed.getValue("bind") orelse if (parsed.positionals.items.len >= 2) parsed.positionals.items[1] else null;
        return runShareGuest(allocator, parsed.positionals.items[0], bind_opt, parsed.hasFlag("stdio"), parsed.passthrough.items, timeout_ms);
    }
    const explicit_stdin = parsed.positionals.items.len > 0 and std.mem.eql(u8, parsed.positionals.items[0], "-");
    if (!explicit_stdin) {
        if (compat.getenv("KNOT_SHARE_URI")) |ev| {
            const trimmed = std.mem.trim(u8, ev, " \t\r\n'\"");
            if (share_mod.ShareToken.isShareUri(trimmed)) {
                return runShareGuest(allocator, trimmed, parsed.getValue("bind"), parsed.hasFlag("stdio"), parsed.passthrough.items, timeout_ms);
            }
        }
    }
    const stdin_tty = (posix.tcgetattr(posix.STDIN_FILENO) catch null) != null;
    if (explicit_stdin or (!stdin_tty and !parsed.hasFlag("stdio"))) {
        if (compat.readAllFd(allocator, posix.STDIN_FILENO, 16 * 1024)) |raw| {
            defer {
                std.crypto.secureZero(u8, raw);
                allocator.free(raw);
            }
            const trimmed = std.mem.trim(u8, raw, " \t\r\n'\"");
            if (share_mod.ShareToken.isShareUri(trimmed)) {
                return runShareGuest(allocator, trimmed, parsed.getValue("bind"), parsed.hasFlag("stdio"), parsed.passthrough.items, timeout_ms);
            }
        } else |_| {}
    }
    if (!explicit_stdin) {
        if (compat.readFromClipboard(allocator)) |clip| {
            defer {
                std.crypto.secureZero(u8, clip);
                allocator.free(clip);
            }
            const trimmed = std.mem.trim(u8, clip, " \t\r\n'\"");
            if (share_mod.ShareToken.isShareUri(trimmed)) {
                ui.printInfo(allocator, "read share URI from clipboard", .{});
                return runShareGuest(allocator, trimmed, parsed.getValue("bind"), parsed.hasFlag("stdio"), parsed.passthrough.items, timeout_ms);
            }
        }
    }
    ui.printErr(allocator, "usage: knot p share connect [knot-share://...|-] [local_port|unix:/path.sock] [--stdio]", .{});
    ui.printHintStderr(allocator, "pass a share URI, set KNOT_SHARE_URI, pipe via stdin, or copy to clipboard", .{});
    std.process.exit(2);
}

pub fn handleShareServe(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{ "config", "for", "ttl", "listen", "addr", "cd", "timeout" });
    defer parsed.deinit();

    installSignals();

    if (parsed.positionals.items.len == 0 and !parsed.hasFlag("sh")) {
        ui.printErr(allocator, "usage: knot p share serve <port|host:port|unix:/path.sock|--sh> [--for 1h] [--once] [--qr] [-c]", .{});
        ui.printHintStderr(allocator, "examples: knot p share serve 3000 --for 2h --qr  |  knot p share serve --sh --once", .{});
        std.process.exit(2);
    }

    // Host mode: create a zero-roster single-target PQ share server.
    const ttl_label = parsed.getValue("for") orelse parsed.getValue("ttl") orelse "1h";
    const ttl_sec = try invite_mod.parseTtlSec(ttl_label);
    const once = parsed.hasFlag("once");
    const listen_spec = parsed.getValue("listen") orelse "0.0.0.0:0";

    var target_display: []u8 = undefined;
    var target: share_mod.ShareTarget = undefined;
    if (parsed.hasFlag("sh")) {
        const cd = parsed.getValue("cd") orelse "";
        target = .{ .sh = .{ .cd = try allocator.dupe(u8, cd) } };
        target_display = if (cd.len > 0)
            try std.fmt.allocPrint(allocator, "shell (cd {s})", .{cd})
        else
            try allocator.dupe(u8, "interactive shell");
    } else {
        const ep = try forward.parseEndpoint(allocator, parsed.positionals.items[0]);
        switch (ep) {
            .tcp => |t| {
                target = .{ .tcp = .{ .host = t.host, .port = t.port } };
                target_display = try std.fmt.allocPrint(allocator, "{s}:{d}", .{ t.host, t.port });
            },
            .unix => |u| {
                target = .{ .unix = u };
                target_display = try std.fmt.allocPrint(allocator, "unix:{s}", .{u});
            },
        }
    }
    defer allocator.free(target_display);
    var target_owned = true;
    errdefer if (target_owned) target.deinit(allocator);

    var p_sh = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p_sh.deinit();
    var rt_sh = try lua_runtime.LuaRuntime.init(allocator, &p_sh, parsed.getValue("config"));
    defer rt_sh.deinit();

    target_owned = false;
    var srv = try share_mod.ShareServer.initWithCloak(
        allocator,
        listen_spec,
        parsed.getValue("addr"),
        target,
        ttl_sec,
        once,
        rt_sh.config.cloak_key,
        rt_sh.config.effectiveStealth(),
    );
    defer srv.deinit();

    const uri = try srv.token.toUri(allocator);
    defer {
        std.crypto.secureZero(u8, uri);
        allocator.free(uri);
    }

    if (parsed.hasFlag("copy") or parsed.hasFlag("c")) {
        if (compat.copyToClipboard(uri)) {
            if (!parsed.hasFlag("raw") and !parsed.hasFlag("json")) {
                ui.printOk(allocator, "copied share URI to clipboard", .{});
            }
        } else {
            ui.printWarn(allocator, "clipboard tool not found (install wl-copy or xclip)", .{});
        }
    }

    const raw_mode = parsed.hasFlag("raw") or !ui.Style.isStdoutTty();
    if (parsed.hasFlag("json")) {
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(allocator);
        try out.appendSlice(allocator, "{\"id\":");
        try wire.jsonEscapeAppend(allocator, &out, srv.token.id);
        try out.appendSlice(allocator, ",\"kind\":");
        try wire.jsonEscapeAppend(allocator, &out, srv.token.kind.asStr());
        try out.appendSlice(allocator, ",\"addr\":");
        try wire.jsonEscapeAppend(allocator, &out, srv.token.host_addr);
        try out.appendSlice(allocator, ",\"uri\":");
        try wire.jsonEscapeAppend(allocator, &out, uri);
        try out.append(allocator, '}');
        compat.printStdout(allocator, "{s}\n", .{out.items});
    } else if (raw_mode) {
        compat.printStdout(allocator, "{s}\n", .{uri});
    } else {
        const st = ui.Style.init();
        ui.printHeadingBadge(allocator, "knot p share", srv.token.kind.asStr(), .pink, "zero-roster PQ single-target share");
        ui.printRule(allocator, 68);
        ui.printFactColored(allocator, "target", .ok, target_display);
        ui.printFactColored(allocator, "address", .info, srv.token.host_addr);
        ui.printFactColored(allocator, "expires in", .warn, ttl_label);
        ui.printFactColored(allocator, "access", .accent, if (once) "one-time (--once) · zero roster" else "reusable until expiry · zero roster");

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
                ui.printWarn(allocator, "share URI too large for QR code", .{});
            }
        }

        compat.printStdout(allocator, "\n  {s}{s}{s}{s}\n\n", .{ st.ok(), st.bold(), uri, st.reset() });
        ui.printHint(allocator, "guest connect: knot p share connect '{s}'", .{uri});
        if (srv.token.kind != .sh) {
            ui.printHint(allocator, "raw stdio:     knot p nc '{s}'", .{uri});
        }
        compat.writeStdout("\n");
    }

    const EventCtx = struct {
        alloc: std.mem.Allocator,
        quiet: bool,
        fn onConn(ctx: ?*anyopaque, active: usize) void {
            const self: *@This() = @ptrCast(@alignCast(ctx orelse return));
            if (self.quiet) return;
            ui.printOk(self.alloc, "guest connected ({d} active)", .{active});
        }
        fn onDisc(ctx: ?*anyopaque, active: usize) void {
            const self: *@This() = @ptrCast(@alignCast(ctx orelse return));
            if (self.quiet) return;
            ui.printInfo(self.alloc, "guest disconnected ({d} active)", .{active});
        }
    };
    var ectx = EventCtx{ .alloc = allocator, .quiet = raw_mode or parsed.hasFlag("json") };
    srv.on_event_ctx = &ectx;
    srv.on_connect = EventCtx.onConn;
    srv.on_disconnect = EventCtx.onDisc;

    while (!g_share_stop.load(.acquire)) {
        if (!srv.tick(10)) break;
    }

    if (!raw_mode and !parsed.hasFlag("json")) {
        if (srv.isExpired()) {
            ui.printWarn(allocator, "share expired — closed all guest sessions", .{});
        } else if (once and srv.consumed) {
            ui.printInfo(allocator, "one-time share completed", .{});
        }
    }
}

fn runShareGuest(
    allocator: std.mem.Allocator,
    uri: []const u8,
    bind_opt: ?[]const u8,
    stdio_mode: bool,
    passthrough_cmd: []const []const u8,
    timeout_ms: u32,
) !void {
    var tok = try share_mod.ShareToken.fromUri(allocator, uri);
    defer tok.deinit(allocator);
    if (!tok.verify(allocator)) {
        if (compat.nowSec() > tok.expires_at) return error.ShareExpired;
        return error.InvalidShareToken;
    }

    var sc = try share_mod.ShareClient.connect(allocator, &tok, timeout_ms);
    defer sc.deinit();

    if (tok.kind == .nc or (stdio_mode and tok.kind != .sh)) {
        return sc.runStdioPipe(posix.STDIN_FILENO, posix.STDOUT_FILENO, &g_share_stop);
    }

    if (tok.kind == .sh) {
        if (passthrough_cmd.len > 0) {
            const cmd = try std.mem.join(allocator, " ", passthrough_cmd);
            defer allocator.free(cmd);
            const res = try sc.runExec("", cmd, timeout_ms);
            defer {
                allocator.free(res.stdout);
                allocator.free(res.stderr);
            }
            if ((posix.tcgetattr(posix.STDOUT_FILENO) catch null) != null) {
                var out_f = link.Osc44xxxFilter{};
                out_f.writeFiltered(allocator, res.stdout);
            } else {
                compat.writeStdout(res.stdout);
            }
            if ((posix.tcgetattr(posix.STDERR_FILENO) catch null) != null) {
                var err_f = link.Osc44xxxFilter{};
                err_f.writeFilteredStderr(allocator, res.stderr);
            } else {
                compat.writeStderr(res.stderr);
            }
            if (res.exit_code != 0) {
                sc.session.transport.sendClose() catch {};
                if (sc.cloak) |cl| cl.pump();
                std.process.exit(res.exit_code);
            }
            return;
        }

        const exit_code: u8 = blk: {
            var orig_termios: posix.termios = undefined;
            const is_tty = posix.tcgetattr(posix.STDIN_FILENO) catch null;
            if (is_tty) |t| {
                orig_termios = t;
                posix.tcsetattr(posix.STDIN_FILENO, .NOW, compat.makeRawTermios(t)) catch {};
            }
            defer if (is_tty != null) {
                posix.tcsetattr(posix.STDIN_FILENO, .NOW, orig_termios) catch {};
            };

            const sz = detectTerminalSize();
            const res = try sc.runPty(sz.rows, sz.cols, "", "", true, timeout_ms);
            defer allocator.free(res.stdout);
            break :blk res.exit_code;
        };
        if (exit_code != 0) {
            sc.session.transport.sendClose() catch {};
            if (sc.cloak) |cl| cl.pump();
            std.process.exit(exit_code);
        }
        return;
    }

    // TCP or Unix socket share -> bind a local listener and forward connections over PQ QUIC.
    var listen_fd: posix.socket_t = -1;
    var listen_display: []u8 = undefined;
    var unix_cleanup_path: ?[]u8 = null;

    if (bind_opt) |bs| {
        var ep = try forward.parseEndpoint(allocator, bs);
        defer ep.deinit(allocator);
        switch (ep) {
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
    } else if (tok.kind == .unix) {
        if (!wire.isStrictHex(tok.id, 8, 64)) return error.InvalidShareToken;
        var p = try paths_mod.Paths.resolve(allocator, false);
        defer p.deinit();
        try p.ensureRuntimeDir();
        const default_path = try std.fmt.allocPrint(allocator, "{s}/share-{s}.sock", .{ p.runtime_dir, tok.id });
        defer allocator.free(default_path);
        const l = try forward.bindUnixListener(allocator, default_path);
        listen_fd = l.fd;
        unix_cleanup_path = l.path;
        listen_display = try std.fmt.allocPrint(allocator, "unix:{s}", .{l.path});
    } else {
        const l = forward.bindTcpListener("127.0.0.1", tok.port_hint) catch try forward.bindTcpListener("127.0.0.1", 0);
        listen_fd = l.fd;
        listen_display = try std.fmt.allocPrint(allocator, "127.0.0.1:{d}", .{l.port});
    }
    defer {
        compat.closeFd(listen_fd);
        allocator.free(listen_display);
        if (unix_cleanup_path) |up| {
            compat.deleteFile(up);
            allocator.free(up);
        }
    }

    const st = ui.Style.init();
    ui.printHeadingBadge(allocator, "knot p share", tok.kind.asStr(), .pink, "connected (zero-roster PQ)");
    ui.printRule(allocator, 64);
    ui.printFactColored(allocator, "listen", .ok, listen_display);
    const safe_addr = try compat.sanitizeTerminalSlice(allocator, tok.host_addr, 128);
    defer allocator.free(safe_addr);
    compat.printStdout(allocator, "  {s}route{s}          {s}{s}{s} {s}→{s} {s}{s}{s} ({s}shared {s}{s})\n", .{
        st.mute(), st.reset(),       st.ok(),     listen_display, st.reset(),
        st.warn(), st.reset(),       st.accent(), safe_addr,      st.reset(),
        st.info(), tok.kind.asStr(), st.reset(),
    });

    var active: std.ArrayList(forward.QuicBridge) = .empty;
    defer {
        for (active.items) |c| compat.closeFd(c.local_fd);
        active.deinit(allocator);
    }

    while (!g_share_stop.load(.acquire)) {
        if (!try sc.tick(10)) {
            ui.printWarn(allocator, "host closed share session", .{});
            break;
        }
        while (forward.acceptNonblock(listen_fd)) |cfd| {
            if (active.items.len >= 64) {
                compat.closeFd(cfd);
                continue;
            }
            const sid = sc.openDataStream() catch {
                compat.closeFd(cfd);
                continue;
            };
            active.append(allocator, .{ .local_fd = cfd, .sid = sid }) catch {
                sc.session.transport.closeStream(sid) catch {};
                compat.closeFd(cfd);
            };
        }
        var i: usize = 0;
        while (i < active.items.len) {
            if (!active.items[i].pumpOnce(sc.session)) {
                compat.closeFd(active.items[i].local_fd);
                _ = active.orderedRemove(i);
            } else i += 1;
        }
    }
}
