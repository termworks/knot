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
const lua_rpc = @import("../core/lua/rpc.zig");
const client = @import("client.zig");

pub fn handlePipe(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{ "config", "timeout" });
    defer parsed.deinit();

    if (parsed.positionals.items.len < 2) {
        ui.printErr(allocator, "usage: knot p open <peer> <tool> [--stdio] [--timeout MS] [-- ARGS...]", .{});
        ui.printHintStderr(allocator, "run `knot p ls` to list registered pipe tools", .{});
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
        .args = parsed.passthrough.items,
        .timeout_ms = timeout_ms,
    };

    const tool_spec = rt.config.findTool(tool_name);
    const use_stdio = parsed.hasFlag("stdio") or tool_spec == null or tool_spec.?.local_cmd.items.len == 0;

    // Prefer daemon-bridged QUIC stream (reuses NAT-punched P2P socket!).
    const sock = try p.socketFile();
    defer allocator.free(sock);
    var cap_buf: [160]u8 = undefined;
    const pipe_cap = try std.fmt.bufPrint(&cap_buf, "pipe:{s}", .{tool_name});
    if (client.openDaemonStreamWithCap(allocator, sock, peer_q, .pipe, pipe_cap)) |ds_val| {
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

    const target: struct { endpoint: []const u8, did: ?[]const u8 } = blk: {
        if (roster.findPeer(peer_q)) |peer| {
            if (peer.endpoints.items.len > 0) break :blk .{ .endpoint = peer.endpoints.items[0], .did = peer.did };
        }
        if (std.mem.indexOfScalar(u8, peer_q, ':') != null) break :blk .{ .endpoint = peer_q, .did = null };
        ui.printErr(allocator, "unknown peer or missing endpoint: {s}", .{peer_q});
        std.process.exit(1);
    };

    var mgr = try peer_mgr.PeerManager.init(allocator, &id, &rt.config, &roster, &invites, "0.0.0.0:0");
    defer mgr.deinit();
    const sess = try mgr.dialExpected(target.endpoint, target.did, null, 5000);

    // If --stdio or tool has no local_cmd, bridge current stdin/stdout directly to the QUIC pipe.
    if (use_stdio) {
        const sid = try pipe.openPipeStream(allocator, &mgr, sess, opts);
        var buf: [16384]u8 = undefined;
        var stdin_eof = false;
        while (true) {
            try mgr.tick(5);
            if (!stdin_eof and wire.pollFdReadable(posix.STDIN_FILENO, 0)) {
                const avail = sess.streamWritableBytes(sid);
                if (avail > 0) {
                    const rc = linux.read(posix.STDIN_FILENO, &buf, @min(buf.len, avail));
                    if (linux.errno(rc) == .SUCCESS) {
                        if (rc == 0) {
                            stdin_eof = true;
                            sess.transport.closeStream(sid) catch {};
                        } else {
                            try sess.sendOnStreamNonblock(sid, buf[0..rc]);
                        }
                    }
                }
            }
            while (true) {
                const n = sess.transport.receiveFromStream(sid, &buf) catch |err| {
                    if (err == error.StreamClosed or err == error.StreamNotFound) return;
                    return err;
                };
                if (n == 0) break;
                compat.writeStdout(buf[0..n]);
            }
        }
    }

    const code = try pipe.clientPipeLocalCmd(allocator, &mgr, sess, opts, tool_spec.?.local_cmd.items, tool_spec.?.transport);
    mgr.pumpCloakTx();
    if (code != 0) std.process.exit(code);
}

pub fn handlePipeList(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{"config"});
    defer parsed.deinit();

    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();

    var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
    defer rt.deinit();

    const st = ui.Style.init();
    var count_buf: [24]u8 = undefined;
    const count_str = std.fmt.bufPrint(&count_buf, "{d} tools", .{rt.config.tools.items.len}) catch "";
    ui.printHeadingBadge(allocator, "knot p ls", count_str, .pink, "registered QUIC pipe tools");
    compat.writeStdout("\n");

    if (rt.config.tools.items.len == 0) {
        ui.printHint(allocator, "no pipe tools registered — add knot.tool[\"<name>\"] in ~/.config/knot/init.lua", .{});
        return;
    }

    var owned_cells: std.ArrayList([]u8) = .empty;
    defer {
        for (owned_cells.items) |c| allocator.free(c);
        owned_cells.deinit(allocator);
    }
    var row_slices: std.ArrayList([]const []const u8) = .empty;
    defer row_slices.deinit(allocator);
    var rows_storage = try allocator.alloc([4][]const u8, rt.config.tools.items.len);
    defer allocator.free(rows_storage);

    for (rt.config.tools.items, 0..) |t, idx| {
        const name_c = try std.fmt.allocPrint(allocator, "{s}{s}{s}{s}", .{ st.bold(), st.bright(), t.name, st.reset() });
        try owned_cells.append(allocator, name_c);

        const transport_c = try ui.badge(allocator, st, t.transport.asStr(), .info);
        try owned_cells.append(allocator, transport_c);

        const sb_c = if (t.sandbox.landlock)
            try ui.paint(allocator, st, st.ok(), "✓ landlock")
        else
            try ui.paint(allocator, st, st.warn(), "! unsandboxed");
        try owned_cells.append(allocator, sb_c);

        const cmd_joined = if (t.remote_cmd.items.len > 0)
            try std.mem.join(allocator, " ", t.remote_cmd.items)
        else
            try allocator.dupe(u8, "—");
        defer allocator.free(cmd_joined);
        const cmd_c = try ui.paint(allocator, st, st.mute(), cmd_joined);
        try owned_cells.append(allocator, cmd_c);

        rows_storage[idx] = .{ name_c, transport_c, sb_c, cmd_c };
        try row_slices.append(allocator, &rows_storage[idx]);
    }

    ui.printTable(allocator, &.{ "TOOL", "TRANSPORT", "SANDBOX", "COMMAND" }, row_slices.items);
}

pub fn handleLuaApi(_: std.mem.Allocator, _: []const []const u8) !void {
    compat.writeStdout(lua_rpc.CLIENT_LUA);
}

pub fn handleRpc(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{"socket"});
    defer parsed.deinit();
    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    const default_sock = try p.socketFile();
    defer allocator.free(default_sock);
    const sock = parsed.getValue("socket") orelse default_sock;

    var owned_req: ?[]u8 = null;
    defer if (owned_req) |r| {
        std.crypto.secureZero(u8, r);
        allocator.free(r);
    };
    const req_json: []const u8 = if (parsed.hasFlag("stdin") or (parsed.positionals.items.len == 1 and std.mem.eql(u8, parsed.positionals.items[0], "-"))) blk: {
        const raw = try compat.readAllFd(allocator, posix.STDIN_FILENO, 64 * 1024);
        owned_req = raw;
        break :blk std.mem.trim(u8, raw, " \t\r\n");
    } else if (parsed.positionals.items.len > 0)
        parsed.positionals.items[0]
    else {
        ui.printErr(allocator, "usage: knot _rpc [--socket PATH] [--stdin | <json>]", .{});
        std.process.exit(2);
    };

    const resp = try client.callDaemon(allocator, sock, req_json);
    defer allocator.free(resp);
    compat.writeStdout(resp);
}
