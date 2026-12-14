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
const peer_mgr = @import("../mesh/peer_mgr.zig");
const link = @import("../fleet/link.zig");

const PeerTarget = struct {
    name: []u8,
    endpoint: []u8,

    fn deinit(self: *PeerTarget, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        allocator.free(self.endpoint);
    }
};

fn resolvePeerEndpoint(allocator: std.mem.Allocator, roster: *const roster_mod.Roster, query: []const u8) !PeerTarget {
    if (roster.findPeer(query)) |p| {
        if (p.endpoints.items.len > 0) {
            return .{
                .name = try allocator.dupe(u8, p.name),
                .endpoint = try allocator.dupe(u8, p.endpoints.items[0]),
            };
        }
    }
    if (std.mem.indexOfScalar(u8, query, ':') != null) {
        return .{
            .name = try allocator.dupe(u8, query),
            .endpoint = try allocator.dupe(u8, query),
        };
    }
    return error.PeerEndpointUnknown;
}

pub fn handleSsh(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{ "config", "cd", "timeout" });
    defer parsed.deinit();

    if (parsed.positionals.items.len == 0) {
        ui.printErr(allocator, "usage: knot ssh <peer> [--cd DIR] [-- CMD...]", .{});
        ui.printHintStderr(allocator, "run `knot ssh -h` for examples", .{});
        std.process.exit(2);
    }
    const peer_q = parsed.positionals.items[0];
    const cd = parsed.getValue("cd") orelse "";
    const timeout_ms: u32 = if (parsed.getValue("timeout")) |t| try std.fmt.parseInt(u32, t, 10) else 30_000;

    var cmd_parts: std.ArrayList([]const u8) = .empty;
    defer cmd_parts.deinit(allocator);
    for (parsed.positionals.items[1..]) |a| try cmd_parts.append(allocator, a);
    for (parsed.passthrough.items) |a| try cmd_parts.append(allocator, a);
    const cmd = try std.mem.join(allocator, " ", cmd_parts.items);
    defer allocator.free(cmd);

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

    var target = try resolvePeerEndpoint(allocator, &roster, peer_q);
    defer target.deinit(allocator);

    var mgr = try peer_mgr.PeerManager.init(allocator, &id, &rt.config, &roster, &invites, "0.0.0.0:0");
    defer mgr.deinit();
    const sess = try mgr.dial(target.endpoint, null, 5000);

    if (cmd.len > 0 and !parsed.hasFlag("tty")) {
        var res = try link.clientExec(allocator, &mgr, sess, cd, cmd, timeout_ms);
        defer res.deinit(allocator);
        compat.writeStdout(res.stdout);
        compat.writeStderr(res.stderr);
        if (res.exit_code != 0) std.process.exit(res.exit_code);
        return;
    }

    // Interactive PTY session over QUIC stream 0x10.
    var orig_termios: posix.termios = undefined;
    const is_tty = posix.tcgetattr(posix.STDIN_FILENO) catch null;
    if (is_tty) |t| {
        orig_termios = t;
        var raw = t;
        raw.lflag.ICANON = false;
        raw.lflag.ECHO = false;
        raw.lflag.ISIG = false;
        raw.iflag.ICRNL = false;
        raw.iflag.IXON = false;
        posix.tcsetattr(posix.STDIN_FILENO, .NOW, raw) catch {};
    }
    defer if (is_tty != null) {
        posix.tcsetattr(posix.STDIN_FILENO, .NOW, orig_termios) catch {};
    };

    var res = try link.clientPtyCommand(allocator, &mgr, sess, 24, 80, cd, cmd, true, timeout_ms);
    defer res.deinit(allocator);
    if (res.exit_code != 0) std.process.exit(res.exit_code);
}

pub fn handleRun(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{ "config", "tag", "cd", "timeout" });
    defer parsed.deinit();

    const cmd = try std.mem.join(allocator, " ", parsed.passthrough.items);
    defer allocator.free(cmd);
    if (cmd.len == 0) {
        ui.printErr(allocator, "usage: knot run <peer|--all|--tag TAG> -- <command>", .{});
        ui.printHintStderr(allocator, "example: knot run --all -- uptime", .{});
        std.process.exit(2);
    }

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

    var targets: std.ArrayList(PeerTarget) = .empty;
    defer {
        for (targets.items) |*t| t.deinit(allocator);
        targets.deinit(allocator);
    }

    const filter_tag = parsed.getValue("tag");
    if (parsed.hasFlag("all") or filter_tag != null) {
        for (roster.peers.items) |peer| {
            if (peer.status != .trusted or std.mem.eql(u8, peer.did, id.did)) continue;
            if (filter_tag) |tag| if (!peer.hasTag(tag)) continue;
            if (peer.endpoints.items.len == 0) continue;
            try targets.append(allocator, .{
                .name = try allocator.dupe(u8, peer.name),
                .endpoint = try allocator.dupe(u8, peer.endpoints.items[0]),
            });
        }
    } else if (parsed.positionals.items.len > 0) {
        try targets.append(allocator, try resolvePeerEndpoint(allocator, &roster, parsed.positionals.items[0]));
    } else {
        ui.printErr(allocator, "specify a peer, --all, or --tag TAG", .{});
        std.process.exit(2);
    }

    const timeout_ms: u32 = if (parsed.getValue("timeout")) |t| try std.fmt.parseInt(u32, t, 10) else 15_000;
    const cd = parsed.getValue("cd") orelse "";
    var failed: usize = 0;

    for (targets.items) |t| {
        var invites = invite_mod.InviteStore.init(allocator);
        defer invites.deinit();
        var mgr = try peer_mgr.PeerManager.init(allocator, &id, &rt.config, &roster, &invites, "0.0.0.0:0");
        defer mgr.deinit();

        const sess = mgr.dial(t.endpoint, null, 4000) catch |err| {
            ui.printErr(allocator, "[{s}] dial failed: {s}", .{ t.name, @errorName(err) });
            failed += 1;
            continue;
        };
        var res = link.clientExec(allocator, &mgr, sess, cd, cmd, timeout_ms) catch |err| {
            ui.printErr(allocator, "[{s}] exec failed: {s}", .{ t.name, @errorName(err) });
            failed += 1;
            continue;
        };
        defer res.deinit(allocator);
        var exit_buf: [24]u8 = undefined;
        const exit_label = if (res.exit_code == 0)
            "ok"
        else
            std.fmt.bufPrint(&exit_buf, "exit {d}", .{res.exit_code}) catch "failed";
        ui.printHeadingBadge(
            allocator,
            t.name,
            exit_label,
            if (res.exit_code == 0) .ok else .bad,
            t.endpoint,
        );
        compat.writeStdout(res.stdout);
        compat.writeStderr(res.stderr);
        if (res.exit_code != 0) failed += 1;
    }

    if (targets.items.len > 1) {
        compat.writeStdout("\n");
        if (failed == 0) {
            ui.printOk(allocator, "{d}/{d} peers succeeded", .{ targets.items.len, targets.items.len });
        } else {
            ui.printErr(allocator, "{d}/{d} peers succeeded ({d} failed)", .{ targets.items.len - failed, targets.items.len, failed });
        }
    }

    if (failed > 0) std.process.exit(1);
}

pub fn handleCp(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{ "config", "timeout" });
    defer parsed.deinit();

    if (parsed.positionals.items.len < 2) {
        ui.printErr(allocator, "usage: knot cp <local> <peer:remote> | <peer:remote> <local>", .{});
        ui.printHintStderr(allocator, "run `knot cp -h` for examples", .{});
        std.process.exit(2);
    }
    const src = parsed.positionals.items[0];
    const dst = parsed.positionals.items[1];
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

    var mgr = try peer_mgr.PeerManager.init(allocator, &id, &rt.config, &roster, &invites, "0.0.0.0:0");
    defer mgr.deinit();

    const st = ui.Style.init();
    var sz_buf: [32]u8 = undefined;
    if (std.mem.indexOfScalar(u8, dst, ':')) |colon| {
        const peer_q = dst[0..colon];
        const remote_path = dst[colon + 1 ..];
        var target = try resolvePeerEndpoint(allocator, &roster, peer_q);
        defer target.deinit(allocator);
        const start = compat.nowMs();
        const sess = try mgr.dial(target.endpoint, null, 5000);
        const bytes = try link.clientCpPush(allocator, &mgr, sess, src, remote_path, timeout_ms);
        const elapsed: u64 = @intCast(@max(0, compat.nowMs() - start));
        ui.printOk(allocator, "pushed {s}{s}{s} {s}→{s} {s}{s}{s}:{s}  {s}({d}ms){s}", .{
            st.ok(), ui.formatBytes(&sz_buf, bytes), st.reset(),
            st.info(), st.reset(),
            st.bold(), target.name, st.reset(), remote_path,
            st.mute(), elapsed, st.reset(),
        });
    } else if (std.mem.indexOfScalar(u8, src, ':')) |colon| {
        const peer_q = src[0..colon];
        const remote_path = src[colon + 1 ..];
        var target = try resolvePeerEndpoint(allocator, &roster, peer_q);
        defer target.deinit(allocator);
        const start = compat.nowMs();
        const sess = try mgr.dial(target.endpoint, null, 5000);
        const bytes = try link.clientCpPull(allocator, &mgr, sess, remote_path, dst, timeout_ms);
        const elapsed: u64 = @intCast(@max(0, compat.nowMs() - start));
        ui.printOk(allocator, "pulled {s}{s}{s} {s}←{s} {s}{s}{s}:{s}  {s}({d}ms){s}", .{
            st.ok(), ui.formatBytes(&sz_buf, bytes), st.reset(),
            st.ok(), st.reset(),
            st.bold(), target.name, st.reset(), remote_path,
            st.mute(), elapsed, st.reset(),
        });
    } else {
        ui.printErr(allocator, "one of source or destination must be <peer:path>", .{});
        ui.printHintStderr(allocator, "example: knot cp ./file.txt core:/tmp/file.txt", .{});
        std.process.exit(2);
    }
}

pub fn handleFacts(allocator: std.mem.Allocator, args: []const []const u8) !void {
    const facts_cmd = "uname -srm; nproc; free -h 2>/dev/null | awk 'NR==2{print $2,$3}'";
    var forward_args: std.ArrayList([]const u8) = .empty;
    defer forward_args.deinit(allocator);
    for (args) |a| try forward_args.append(allocator, a);
    try forward_args.append(allocator, "--");
    try forward_args.append(allocator, facts_cmd);
    try handleRun(allocator, forward_args.items);
}
