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
const pipe = @import("../broker/pipe.zig");
const sync_mod = @import("../broker/sync.zig");
const lua_rpc = @import("../core/lua/rpc.zig");
const client = @import("client.zig");

pub fn handlePipe(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{ "config", "scopes", "direction", "timeout" });
    defer parsed.deinit();

    if (parsed.positionals.items.len < 2) {
        ui.printErr(allocator, "usage: knot pipe <peer> <tool> [--stdio] [-- ARGS...]", .{});
        ui.printHintStderr(allocator, "run `knot pipe -h` or `knot tools` to see available tools", .{});
        std.process.exit(2);
    }
    const peer_q = parsed.positionals.items[0];
    const tool_name = parsed.positionals.items[1];
    const timeout_ms: u32 = if (parsed.getValue("timeout")) |t| try std.fmt.parseInt(u32, t, 10) else 30_000;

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

    const opts = pipe.PipeClientOpts{
        .tool = tool_name,
        .scopes = parsed.getValue("scopes") orelse "",
        .direction = parsed.getValue("direction") orelse "both",
        .dry_run = parsed.hasFlag("dry-run"),
        .args = parsed.passthrough.items,
        .timeout_ms = timeout_ms,
    };

    const tool_spec = rt.config.findTool(tool_name);
    const use_stdio = parsed.hasFlag("stdio") or tool_spec == null or tool_spec.?.local_cmd.items.len == 0;

    // Prefer daemon-bridged QUIC stream (reuses NAT-punched P2P socket!).
    const sock = try p.socketFile();
    defer allocator.free(sock);
    if (client.openDaemonStream(allocator, sock, peer_q, .pipe)) |ds_val| {
        var ds = ds_val;
        defer ds.deinit(allocator);
        if (use_stdio) {
            try pipe.openPipeOverFd(allocator, ds.fd, opts);
            var buf: [16384]u8 = undefined;
            var stdin_eof = false;
            while (true) {
                var fds = [_]posix.pollfd{
                    .{ .fd = if (!stdin_eof) posix.STDIN_FILENO else -1, .events = posix.POLL.IN, .revents = 0 },
                    .{ .fd = ds.fd, .events = posix.POLL.IN, .revents = 0 },
                };
                _ = linux.poll(&fds, fds.len, 25);
                if (!stdin_eof and (fds[0].revents & (posix.POLL.IN | posix.POLL.HUP)) != 0) {
                    const rc = linux.read(posix.STDIN_FILENO, &buf, buf.len);
                    if (linux.errno(rc) == .SUCCESS) {
                        if (rc == 0) {
                            stdin_eof = true;
                            _ = linux.shutdown(ds.fd, posix.SHUT.WR);
                        } else {
                            try compat.writeAllFd(ds.fd, buf[0..rc]);
                        }
                    }
                }
                if ((fds[1].revents & (posix.POLL.IN | posix.POLL.HUP | posix.POLL.ERR)) != 0) {
                    const rc = linux.read(ds.fd, &buf, buf.len);
                    if (linux.errno(rc) != .SUCCESS or rc == 0) return;
                    compat.writeStdout(buf[0..rc]);
                }
            }
        }
        const peer_did = if (roster.findPeer(peer_q)) |pr| pr.did else peer_q;
        const peer_name = if (roster.findPeer(peer_q)) |pr| pr.name else peer_q;
        const code = try pipe.clientPipeLocalCmdOverFd(
            allocator,
            ds.fd,
            id.did,
            rt.config.node_name,
            rt.config.node_role.asStr(),
            peer_did,
            peer_name,
            opts,
            tool_spec.?.local_cmd.items,
            tool_spec.?.transport,
        );
        if (code != 0) std.process.exit(code);
        return;
    } else |_| {}

    const endpoint = blk: {
        if (roster.findPeer(peer_q)) |peer| {
            if (peer.endpoints.items.len > 0) break :blk peer.endpoints.items[0];
        }
        if (std.mem.indexOfScalar(u8, peer_q, ':') != null) break :blk peer_q;
        ui.printErr(allocator, "unknown peer or missing endpoint: {s}", .{peer_q});
        std.process.exit(1);
    };

    var mgr = try peer_mgr.PeerManager.init(allocator, &id, &rt.config, &roster, &invites, "0.0.0.0:0");
    defer mgr.deinit();
    const sess = try mgr.dial(endpoint, null, 5000);

    // If --stdio or tool has no local_cmd, bridge current stdin/stdout directly to the QUIC pipe.
    if (use_stdio) {
        const sid = try pipe.openPipeStream(allocator, &mgr, sess, opts);
        var buf: [16384]u8 = undefined;
        var stdin_eof = false;
        while (true) {
            try mgr.tick(5);
            if (!stdin_eof and wire.pollFdReadable(posix.STDIN_FILENO, 0)) {
                const rc = linux.read(posix.STDIN_FILENO, &buf, buf.len);
                if (linux.errno(rc) == .SUCCESS) {
                    if (rc == 0) {
                        stdin_eof = true;
                        sess.transport.closeStream(sid) catch {};
                    } else {
                        try sess.transport.sendOnStream(sid, buf[0..rc]);
                    }
                }
            }
            while (true) {
                const n = sess.transport.receiveFromStream(sid, &buf) catch |err| {
                    if (err == error.StreamClosed) return;
                    return err;
                };
                if (n == 0) break;
                compat.writeStdout(buf[0..n]);
            }
        }
    }

    const code = try pipe.clientPipeLocalCmd(allocator, &mgr, sess, opts, tool_spec.?.local_cmd.items, tool_spec.?.transport);
    if (code != 0) std.process.exit(code);
}

pub fn handleSync(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{ "config", "only", "timeout" });
    defer parsed.deinit();

    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    try p.ensureStateDirs();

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

    const rdir = try p.relayDir();
    defer allocator.free(rdir);
    const ldir = try p.ledgersDir();
    defer allocator.free(ldir);

    const allow_pull = !parsed.hasFlag("push") or parsed.hasFlag("pull");
    const allow_push = !parsed.hasFlag("pull") or parsed.hasFlag("push");
    const dry_run = parsed.hasFlag("dry-run");
    const only_scope = parsed.getValue("only");

    // Determine target tools and peers from positionals.
    var tools_to_sync: std.ArrayList([]const u8) = .empty;
    defer tools_to_sync.deinit(allocator);
    var peer_query: ?[]const u8 = null;

    for (parsed.positionals.items) |arg| {
        if (rt.config.findTool(arg) != null) {
            try tools_to_sync.append(allocator, arg);
        } else {
            peer_query = arg;
        }
    }
    if (tools_to_sync.items.len == 0) {
        for (rt.config.tools.items) |t| {
            if (t.enabled and !std.mem.eql(u8, t.name, "hexe")) {
                try tools_to_sync.append(allocator, t.name);
            }
        }
    }

    var mgr = try peer_mgr.PeerManager.init(allocator, &id, &rt.config, &roster, &invites, "0.0.0.0:0");
    defer mgr.deinit();

    const st = ui.Style.init();
    ui.printHeadingBadge(
        allocator,
        "knot sync",
        if (dry_run) "DRY RUN" else "QUIC",
        if (dry_run) .warn else .pink,
        "peer tool synchronization",
    );
    ui.printRule(allocator, 64);

    const sock = try p.socketFile();
    defer allocator.free(sock);

    var synced_peers: usize = 0;
    for (roster.peers.items) |peer| {
        if (peer.status != .trusted or std.mem.eql(u8, peer.did, id.did)) continue;
        if (peer.role == .relay and peer_query == null) continue;
        if (peer_query) |q| {
            if (!std.mem.eql(u8, peer.name, q) and !std.mem.eql(u8, peer.did, q)) continue;
        }

        // Try daemon-bridged NAT-punched QUIC streams first!
        var used_daemon = false;
        for (tools_to_sync.items) |tname| {
            const tool = rt.config.findTool(tname) orelse continue;
            if (tool.mode == .rbsr) {
                for (tool.scopes.items) |sc| {
                    if (only_scope) |o| if (!std.mem.eql(u8, sc, o)) continue;
                    if (client.openDaemonStream(allocator, sock, peer.name, .rbsr)) |ds_val| {
                        var ds = ds_val;
                        defer ds.deinit(allocator);
                        used_daemon = true;
                        const rep = sync_mod.syncAdapterToolOverFd(
                            allocator,
                            ds.fd,
                            &id.node_id_hex,
                            tool,
                            sc,
                            ldir,
                            rdir,
                            allow_pull,
                            allow_push,
                            dry_run,
                        ) catch |err| {
                            ui.printErr(allocator, "{s} {s}/{s}: {s}", .{ peer.name, tname, sc, @errorName(err) });
                            continue;
                        };
                        ui.printOk(allocator, "{s}{s}{s} {s}{s}/{s}{s}  {s}+{d} pulled{s}  {s}↑{d} pushed{s}", .{
                            st.bold(), peer.name, st.reset(),
                            st.pink(), tname, sc, st.reset(),
                            st.ok(), rep.pulled, st.reset(),
                            st.info(), rep.pushed, st.reset(),
                        });
                    } else |_| {}
                }
            } else if (tool.mode == .pipe and tool.local_cmd.items.len > 0) {
                if (client.openDaemonStream(allocator, sock, peer.name, .pipe)) |ds_val| {
                    var ds = ds_val;
                    defer ds.deinit(allocator);
                    used_daemon = true;
                    const code = pipe.clientPipeLocalCmdOverFd(
                        allocator,
                        ds.fd,
                        id.did,
                        rt.config.node_name,
                        rt.config.node_role.asStr(),
                        peer.did,
                        peer.name,
                        .{
                            .tool = tname,
                            .scopes = only_scope orelse "",
                            .direction = if (allow_pull and allow_push) "both" else if (allow_pull) "pull" else "push",
                            .dry_run = dry_run,
                        },
                        tool.local_cmd.items,
                        tool.transport,
                    ) catch |err| {
                        ui.printErr(allocator, "{s} {s} (pipe): {s}", .{ peer.name, tname, @errorName(err) });
                        continue;
                    };
                    if (code == 0) {
                        ui.printOk(allocator, "{s}{s}{s} {s}{s}{s}  {s}(pipe synced){s}", .{
                            st.bold(), peer.name, st.reset(),
                            st.pink(), tname, st.reset(),
                            st.ok(), st.reset(),
                        });
                    } else {
                        ui.printErr(allocator, "{s} {s} (pipe): exit {d}", .{ peer.name, tname, code });
                    }
                } else |_| {}
            }
        }
        if (used_daemon) {
            synced_peers += 1;
            continue;
        }

        if (peer.endpoints.items.len == 0) continue;

        const sess = mgr.dial(peer.endpoints.items[0], null, 4000) catch |err| {
            ui.printErr(allocator, "{s}: dial failed ({s})", .{ peer.name, @errorName(err) });
            continue;
        };
        synced_peers += 1;

        for (tools_to_sync.items) |tname| {
            const tool = rt.config.findTool(tname) orelse continue;
            if (tool.mode == .rbsr) {
                for (tool.scopes.items) |sc| {
                    if (only_scope) |o| if (!std.mem.eql(u8, sc, o)) continue;
                    const rep = sync_mod.syncAdapterToolOverQuic(
                        allocator,
                        &mgr,
                        sess,
                        tool,
                        sc,
                        ldir,
                        rdir,
                        allow_pull,
                        allow_push,
                        dry_run,
                    ) catch |err| {
                        ui.printErr(allocator, "{s} {s}/{s}: {s}", .{ peer.name, tname, sc, @errorName(err) });
                        continue;
                    };
                    ui.printOk(allocator, "{s}{s}{s} {s}{s}/{s}{s}  {s}+{d} pulled{s}  {s}↑{d} pushed{s}", .{
                        st.bold(), peer.name, st.reset(),
                        st.pink(), tname, sc, st.reset(),
                        st.ok(), rep.pulled, st.reset(),
                        st.info(), rep.pushed, st.reset(),
                    });
                }
            } else if (tool.mode == .pipe and tool.local_cmd.items.len > 0) {
                const code = pipe.clientPipeLocalCmd(allocator, &mgr, sess, .{
                    .tool = tname,
                    .scopes = only_scope orelse "",
                    .direction = if (allow_pull and allow_push) "both" else if (allow_pull) "pull" else "push",
                    .dry_run = dry_run,
                }, tool.local_cmd.items, tool.transport) catch |err| {
                    ui.printErr(allocator, "{s} {s} (pipe): {s}", .{ peer.name, tname, @errorName(err) });
                    continue;
                };
                if (code == 0) {
                    ui.printOk(allocator, "{s}{s}{s} {s}{s}{s}  {s}(pipe synced){s}", .{
                        st.bold(), peer.name, st.reset(),
                        st.pink(), tname, st.reset(),
                        st.ok(), st.reset(),
                    });
                } else {
                    ui.printErr(allocator, "{s} {s} (pipe): exit {d}", .{ peer.name, tname, code });
                }
            }
        }
    }

    if (synced_peers == 0) {
        ui.printHint(allocator, "no online peers matched for sync", .{});
        ui.printHint(allocator, "run `knot peers` to inspect roster or `knot join <uri>` to add a peer", .{});
    }
}

pub fn handleLuaApi(_: std.mem.Allocator, _: []const []const u8) !void {
    compat.writeStdout(lua_rpc.CLIENT_LUA);
}

pub fn handleRpc(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{"socket"});
    defer parsed.deinit();
    if (parsed.positionals.items.len == 0) {
        ui.printErr(allocator, "usage: knot _rpc [--socket PATH] <json>", .{});
        std.process.exit(2);
    }
    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    const default_sock = try p.socketFile();
    defer allocator.free(default_sock);
    const sock = parsed.getValue("socket") orelse default_sock;
    const resp = try client.callDaemon(allocator, sock, parsed.positionals.items[0]);
    defer allocator.free(resp);
    compat.writeStdout(resp);
}
