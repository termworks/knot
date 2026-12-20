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
const wire = @import("../mesh/wire.zig");
const link = @import("../fleet/link.zig");
const client = @import("client.zig");

const DaemonExecReply = struct {
    exit_code: u8,
    stdout: []u8,
    stderr: []u8,
    endpoint: []u8,
    path: []u8,

    fn deinit(self: *DaemonExecReply, allocator: std.mem.Allocator) void {
        allocator.free(self.stdout);
        allocator.free(self.stderr);
        allocator.free(self.endpoint);
        allocator.free(self.path);
    }
};

fn tryDaemonExec(
    allocator: std.mem.Allocator,
    sock_path: []const u8,
    peer_q: []const u8,
    cd: []const u8,
    cmd: []const u8,
    timeout_ms: u32,
) ?DaemonExecReply {
    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(allocator);
    req.appendSlice(allocator, "{\"call\":\"fleet.exec\",\"arg\":{\"peer\":") catch return null;
    wire.jsonEscapeAppend(allocator, &req, peer_q) catch return null;
    req.appendSlice(allocator, ",\"cd\":") catch return null;
    wire.jsonEscapeAppend(allocator, &req, cd) catch return null;
    req.appendSlice(allocator, ",\"cmd\":") catch return null;
    wire.jsonEscapeAppend(allocator, &req, cmd) catch return null;
    var tbuf: [32]u8 = undefined;
    req.appendSlice(allocator, ",\"timeout_ms\":") catch return null;
    req.appendSlice(allocator, std.fmt.bufPrint(&tbuf, "{d}", .{timeout_ms}) catch "15000") catch return null;
    req.appendSlice(allocator, "}}") catch return null;

    const resp = client.callDaemon(allocator, sock_path, req.items) catch return null;
    defer allocator.free(resp);

    const parsed = std.json.parseFromSlice(std.json.Value, allocator, resp, .{}) catch return null;
    defer parsed.deinit();
    if (parsed.value != .object) return null;
    if (parsed.value.object.get("ok")) |ok_v| {
        if (ok_v != .bool or !ok_v.bool) return null;
    } else return null;
    const res = parsed.value.object.get("result") orelse return null;
    if (res != .array or res.array.items.len == 0 or res.array.items[0] != .object) return null;
    const obj = res.array.items[0].object;

    const ec: u8 = blk: {
        if (obj.get("exit_code")) |v| if (v == .integer and v.integer >= 0 and v.integer <= 255) break :blk @intCast(v.integer);
        break :blk 1;
    };
    const out_s = if (obj.get("stdout")) |v| (if (v == .string) v.string else "") else "";
    const err_s = if (obj.get("stderr")) |v| (if (v == .string) v.string else "") else "";
    const ep_s = if (obj.get("endpoint")) |v| (if (v == .string) v.string else peer_q) else peer_q;
    const path_s = if (obj.get("path")) |v| (if (v == .string) v.string else "direct") else "direct";

    return .{
        .exit_code = ec,
        .stdout = allocator.dupe(u8, out_s) catch return null,
        .stderr = allocator.dupe(u8, err_s) catch return null,
        .endpoint = allocator.dupe(u8, ep_s) catch return null,
        .path = allocator.dupe(u8, path_s) catch return null,
    };
}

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
        return .{
            .name = try allocator.dupe(u8, p.name),
            .endpoint = try allocator.dupe(u8, if (p.endpoints.items.len > 0) p.endpoints.items[0] else ""),
        };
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
        ui.printErr(allocator, "usage: knot <peer> [--cd DIR] [-- CMD...]", .{});
        ui.printHintStderr(allocator, "run `knot -h` for examples", .{});
        std.process.exit(2);
    }
    const peer_q = parsed.positionals.items[0];
    if (parsed.positionals.items.len > 1) {
        const extra = parsed.positionals.items[1];
        ui.printErr(allocator, "unexpected argument '{s}' for peer '{s}' (missing `--`)", .{ extra, peer_q });
        ui.printHintStderr(allocator, "use `knot {s} -- {s}` to run a command, or `knot {s}` for an interactive shell", .{ peer_q, extra, peer_q });
        std.process.exit(2);
    }
    const cd = parsed.getValue("cd") orelse "";
    const timeout_ms: u32 = if (parsed.getValue("timeout")) |t| try std.fmt.parseInt(u32, t, 10) else 30_000;

    const cmd = try std.mem.join(allocator, " ", parsed.passthrough.items);
    defer allocator.free(cmd);

    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();

    // Try daemon-bridged raw QUIC stream first (reuses NAT-punched P2P socket!).
    const sock = try p.socketFile();
    defer allocator.free(sock);
    if (cmd.len > 0 and !parsed.hasFlag("tty")) {
        if (tryDaemonExec(allocator, sock, peer_q, cd, cmd, timeout_ms)) |res_val| {
            var res = res_val;
            defer res.deinit(allocator);
            compat.writeStdout(res.stdout);
            compat.writeStderr(res.stderr);
            if (res.exit_code != 0) std.process.exit(res.exit_code);
            return;
        }
    } else if (client.openDaemonStream(allocator, sock, peer_q, .ssh)) |ds_val| {
        var ds = ds_val;
        defer ds.deinit(allocator);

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

        const code = try link.clientPtyOverFd(allocator, ds.fd, cd, cmd);
        if (code != 0) std.process.exit(code);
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
        ui.printErr(allocator, "usage: knot [-1] [--tag TAG] [--cd DIR] -- <command>", .{});
        ui.printHintStderr(allocator, "example: knot -- uname -sm  |  knot --tag gpu -- nvidia-smi", .{});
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
    if (parsed.positionals.items.len == 0 or filter_tag != null) {
        const now_sec = compat.nowSec();
        for (roster.peers.items) |peer| {
            if (!peer.isActive(now_sec) or std.mem.eql(u8, peer.did, id.did)) continue;
            if (peer.role == .relay) continue;
            if (filter_tag) |tag| if (!peer.hasTag(tag)) continue;
            try targets.append(allocator, .{
                .name = try allocator.dupe(u8, peer.name),
                .endpoint = try allocator.dupe(u8, if (peer.endpoints.items.len > 0) peer.endpoints.items[0] else ""),
            });
        }
    } else {
        try targets.append(allocator, try resolvePeerEndpoint(allocator, &roster, parsed.positionals.items[0]));
    }

    const timeout_ms: u32 = if (parsed.getValue("timeout")) |t| try std.fmt.parseInt(u32, t, 10) else 15_000;
    const cd = parsed.getValue("cd") orelse "";
    const compact = parsed.hasFlag("compact") or parsed.hasFlag("1");
    const sock = try p.socketFile();
    defer allocator.free(sock);

    const RunOutcome = struct {
        ok: bool = false,
        exit_code: u8 = 1,
        stdout: []u8 = &.{},
        stderr: []u8 = &.{},
        endpoint: []u8 = &.{},
        err_msg: []u8 = &.{},
        owned: bool = false,

        fn deinit(self: *@This(), alloc: std.mem.Allocator) void {
            if (!self.owned) return;
            if (self.stdout.len > 0) alloc.free(self.stdout);
            if (self.stderr.len > 0) alloc.free(self.stderr);
            if (self.endpoint.len > 0) alloc.free(self.endpoint);
            if (self.err_msg.len > 0) alloc.free(self.err_msg);
        }
    };

    const outcomes = try allocator.alloc(RunOutcome, targets.items.len);
    defer {
        for (outcomes) |*o| o.deinit(allocator);
        allocator.free(outcomes);
    }
    @memset(outcomes, .{});

    const WorkerCtx = struct {
        target: PeerTarget,
        sock_path: []const u8,
        cd: []const u8,
        cmd: []const u8,
        timeout_ms: u32,
        out: *RunOutcome,

        fn run(ctx: *@This()) void {
            const alloc = std.heap.page_allocator;
            if (tryDaemonExec(alloc, ctx.sock_path, ctx.target.name, ctx.cd, ctx.cmd, ctx.timeout_ms)) |dres| {
                ctx.out.* = .{
                    .ok = true,
                    .exit_code = dres.exit_code,
                    .stdout = dres.stdout,
                    .stderr = dres.stderr,
                    .endpoint = dres.endpoint,
                    .owned = false,
                };
                alloc.free(dres.path);
                return;
            }
            ctx.out.* = .{
                .ok = false,
                .err_msg = alloc.dupe(u8, if (ctx.target.endpoint.len == 0) "offline" else "daemon_miss") catch "",
                .owned = false,
            };
        }
    };

    // Execute across multiple peers in parallel via daemon socket when available.
    if (targets.items.len > 1 and !parsed.hasFlag("serial")) {
        const ctxs = try allocator.alloc(WorkerCtx, targets.items.len);
        defer allocator.free(ctxs);
        var threads: std.ArrayList(std.Thread) = .empty;
        defer threads.deinit(allocator);
        for (targets.items, 0..) |t, i| {
            ctxs[i] = .{
                .target = t,
                .sock_path = sock,
                .cd = cd,
                .cmd = cmd,
                .timeout_ms = timeout_ms,
                .out = &outcomes[i],
            };
            if (std.Thread.spawn(.{}, WorkerCtx.run, .{&ctxs[i]})) |th| {
                try threads.append(allocator, th);
            } else |_| {
                WorkerCtx.run(&ctxs[i]);
            }
        }
        for (threads.items) |th| th.join();
    } else {
        for (targets.items, 0..) |t, i| {
            if (tryDaemonExec(allocator, sock, t.name, cd, cmd, timeout_ms)) |dres| {
                outcomes[i] = .{
                    .ok = true,
                    .exit_code = dres.exit_code,
                    .stdout = dres.stdout,
                    .stderr = dres.stderr,
                    .endpoint = dres.endpoint,
                    .owned = true,
                };
                allocator.free(dres.path);
            }
        }
    }

    const st = ui.Style.init();
    var failed: usize = 0;
    for (targets.items, 0..) |t, i| {
        if (!outcomes[i].ok) {
            // Direct-dial fallback when daemon is stopped.
            if (t.endpoint.len > 0) {
                var invites = invite_mod.InviteStore.init(allocator);
                defer invites.deinit();
                if (peer_mgr.PeerManager.init(allocator, &id, &rt.config, &roster, &invites, "0.0.0.0:0")) |mgr_v| {
                    var mgr = mgr_v;
                    defer mgr.deinit();
                    if (mgr.dial(t.endpoint, null, 4000)) |sess| {
                        if (link.clientExec(allocator, &mgr, sess, cd, cmd, timeout_ms)) |res| {
                            outcomes[i] = .{
                                .ok = true,
                                .exit_code = res.exit_code,
                                .stdout = res.stdout,
                                .stderr = res.stderr,
                                .endpoint = try allocator.dupe(u8, t.endpoint),
                                .owned = true,
                            };
                        } else |err| {
                            outcomes[i].err_msg = try allocator.dupe(u8, @errorName(err));
                            outcomes[i].owned = true;
                        }
                    } else |err| {
                        outcomes[i].err_msg = try allocator.dupe(u8, @errorName(err));
                        outcomes[i].owned = true;
                    }
                } else |_| {}
            }
        }

        if (!outcomes[i].ok) {
            const reason = if (outcomes[i].err_msg.len > 0) outcomes[i].err_msg else "offline / unreachable";
            if (compact) {
                compat.printStderr(allocator, "  {s}✗{s} {s}{s:<12}{s} {s}{s}{s}\n", .{
                    st.bad(), st.reset(), st.bold(), t.name, st.reset(), st.bad(), reason, st.reset(),
                });
            } else {
                ui.printErr(allocator, "[{s}] {s}", .{ t.name, reason });
            }
            failed += 1;
            continue;
        }

        const ec = outcomes[i].exit_code;
        if (ec != 0) failed += 1;
        if (compact) {
            const trimmed = std.mem.trim(u8, outcomes[i].stdout, " \t\r\n");
            const first_line = if (std.mem.indexOfScalar(u8, trimmed, '\n')) |nl| trimmed[0..nl] else trimmed;
            const safe_line = try sanitizeTerminalText(allocator, first_line, 256);
            defer allocator.free(safe_line);
            const icon = if (ec == 0) "✓" else "✗";
            const col = if (ec == 0) st.ok() else st.bad();
            compat.printStdout(allocator, "  {s}{s}{s} {s}{s:<12}{s} {s}\n", .{
                col, icon, st.reset(), st.bold(), t.name, st.reset(), safe_line,
            });
        } else {
            var exit_buf: [24]u8 = undefined;
            const exit_label = if (ec == 0)
                "ok"
            else
                std.fmt.bufPrint(&exit_buf, "exit {d}", .{ec}) catch "failed";
            ui.printHeadingBadge(allocator, t.name, exit_label, if (ec == 0) .ok else .bad, outcomes[i].endpoint);
            compat.writeStdout(outcomes[i].stdout);
            compat.writeStderr(outcomes[i].stderr);
        }
    }

    if (targets.items.len > 1 and !compact) {
        compat.writeStdout("\n");
        if (failed == 0) {
            ui.printOk(allocator, "{d}/{d} peers succeeded", .{ targets.items.len, targets.items.len });
        } else {
            ui.printErr(allocator, "{d}/{d} peers succeeded ({d} failed)", .{ targets.items.len - failed, targets.items.len, failed });
        }
    }

    if (failed > 0) std.process.exit(1);
}

fn collectLocalFiles(allocator: std.mem.Allocator, base_dir: []const u8, rel_prefix: []const u8, out: *std.ArrayList([]u8)) !void {
    const open_path = if (rel_prefix.len == 0)
        try allocator.dupe(u8, base_dir)
    else
        try std.fmt.allocPrint(allocator, "{s}/{s}", .{ base_dir, rel_prefix });
    defer allocator.free(open_path);

    var dir = try std.Io.Dir.cwd().openDir(compat.io(), open_path, .{ .iterate = true });
    defer dir.close(compat.io());
    var it = dir.iterate();
    while (try it.next(compat.io())) |entry| {
        const child_rel = if (rel_prefix.len == 0)
            try allocator.dupe(u8, entry.name)
        else
            try std.fmt.allocPrint(allocator, "{s}/{s}", .{ rel_prefix, entry.name });
        if (entry.kind == .directory) {
            defer allocator.free(child_rel);
            try collectLocalFiles(allocator, base_dir, child_rel, out);
        } else if (entry.kind == .file) {
            try out.append(allocator, child_rel);
        } else {
            allocator.free(child_rel);
        }
    }
}

pub fn handleCp(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{ "config", "timeout" });
    defer parsed.deinit();

    if (parsed.positionals.items.len < 2) {
        ui.printErr(allocator, "usage: knot p cp [-r] <local> <peer:remote> | <peer:remote> <local>", .{});
        ui.printHintStderr(allocator, "run `knot p cp -h` for examples", .{});
        std.process.exit(2);
    }
    const recursive = parsed.hasFlag("r") or parsed.hasFlag("recursive");
    const src = parsed.positionals.items[0];
    const dst = parsed.positionals.items[1];
    const timeout_ms: u32 = if (parsed.getValue("timeout")) |t| try std.fmt.parseInt(u32, t, 10) else 30_000;

    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    const st = ui.Style.init();
    var sz_buf: [32]u8 = undefined;
    const sock = try p.socketFile();
    defer allocator.free(sock);

    if (std.mem.indexOfScalar(u8, dst, ':')) |colon| {
        const peer_q = dst[0..colon];
        const remote_path = dst[colon + 1 ..];
        const start = compat.nowMs();
        if (recursive and compat.dirExists(src)) {
            var rels: std.ArrayList([]u8) = .empty;
            defer {
                for (rels.items) |r| allocator.free(r);
                rels.deinit(allocator);
            }
            try collectLocalFiles(allocator, src, "", &rels);
            var total_bytes: usize = 0;
            for (rels.items, 0..) |rel, fi| {
                const lpath = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ src, rel });
                defer allocator.free(lpath);
                const rpath = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ remote_path, rel });
                defer allocator.free(rpath);
                var lbuf: [64]u8 = undefined;
                const lbl = std.fmt.bufPrint(&lbuf, "[{d}/{d}]", .{ fi + 1, rels.items.len }) catch "push";
                var ds = try client.openDaemonStream(allocator, sock, peer_q, .ssh);
                defer ds.deinit(allocator);
                total_bytes += try link.clientCpPushOverFdLabeled(allocator, ds.fd, lpath, rpath, lbl);
            }
            const elapsed: u64 = @intCast(@max(0, compat.nowMs() - start));
            ui.printOk(allocator, "pushed {d} files ({s}{s}{s}) {s}→{s} {s}{s}{s}:{s}  {s}({d}ms){s}", .{
                rels.items.len, st.ok(),     ui.formatBytes(&sz_buf, total_bytes), st.reset(),
                st.info(),      st.reset(),  st.bold(),                            peer_q,
                st.reset(),     remote_path, st.mute(),                            elapsed,
                st.reset(),
            });
            return;
        }
        if (client.openDaemonStream(allocator, sock, peer_q, .ssh)) |ds_val| {
            var ds = ds_val;
            defer ds.deinit(allocator);
            const bytes = try link.clientCpPushOverFd(allocator, ds.fd, src, remote_path);
            const elapsed: u64 = @intCast(@max(0, compat.nowMs() - start));
            ui.printOk(allocator, "pushed {s}{s}{s} {s}→{s} {s}{s}{s}:{s}  {s}({d}ms){s}", .{
                st.ok(),   ui.formatBytes(&sz_buf, bytes), st.reset(),
                st.info(), st.reset(),                     st.bold(),
                peer_q,    st.reset(),                     remote_path,
                st.mute(), elapsed,                        st.reset(),
            });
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
        var mgr = try peer_mgr.PeerManager.init(allocator, &id, &rt.config, &roster, &invites, "0.0.0.0:0");
        defer mgr.deinit();

        var target = try resolvePeerEndpoint(allocator, &roster, peer_q);
        defer target.deinit(allocator);
        const sess = try mgr.dial(target.endpoint, null, 5000);
        const bytes = try link.clientCpPush(allocator, &mgr, sess, src, remote_path, timeout_ms);
        const elapsed: u64 = @intCast(@max(0, compat.nowMs() - start));
        ui.printOk(allocator, "pushed {s}{s}{s} {s}→{s} {s}{s}{s}:{s}  {s}({d}ms){s}", .{
            st.ok(),     ui.formatBytes(&sz_buf, bytes), st.reset(),
            st.info(),   st.reset(),                     st.bold(),
            target.name, st.reset(),                     remote_path,
            st.mute(),   elapsed,                        st.reset(),
        });
    } else if (std.mem.indexOfScalar(u8, src, ':')) |colon| {
        const peer_q = src[0..colon];
        const remote_path = src[colon + 1 ..];
        const start = compat.nowMs();
        if (recursive) {
            if (tryDaemonExec(allocator, sock, peer_q, remote_path, "find . -type f | sed 's|^\\./||'", timeout_ms)) |list_val| {
                var list_res = list_val;
                defer list_res.deinit(allocator);
                if (list_res.exit_code != 0) return error.RemoteCpFailed;
                var total_bytes: usize = 0;
                var file_count: usize = 0;
                var it = std.mem.splitScalar(u8, list_res.stdout, '\n');
                while (it.next()) |raw_rel| {
                    if (file_count >= 4096) return error.TooManyFiles;
                    const rel = std.mem.trim(u8, raw_rel, " \t\r");
                    if (!isSafeRelativePath(rel)) continue;
                    if (hasSymlinkSegment(allocator, dst, rel)) continue;
                    const rpath = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ remote_path, rel });
                    defer allocator.free(rpath);
                    const lpath = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ dst, rel });
                    defer allocator.free(lpath);
                    var ds = try client.openDaemonStream(allocator, sock, peer_q, .ssh);
                    defer ds.deinit(allocator);
                    total_bytes += try link.clientCpPullOverFd(allocator, ds.fd, rpath, lpath);
                    file_count += 1;
                }
                const elapsed: u64 = @intCast(@max(0, compat.nowMs() - start));
                ui.printOk(allocator, "pulled {d} files ({s}{s}{s}) {s}←{s} {s}{s}{s}:{s}  {s}({d}ms){s}", .{
                    file_count, st.ok(),     ui.formatBytes(&sz_buf, total_bytes), st.reset(),
                    st.ok(),    st.reset(),  st.bold(),                            peer_q,
                    st.reset(), remote_path, st.mute(),                            elapsed,
                    st.reset(),
                });
                return;
            }
        }
        if (client.openDaemonStream(allocator, sock, peer_q, .ssh)) |ds_val| {
            var ds = ds_val;
            defer ds.deinit(allocator);
            const bytes = try link.clientCpPullOverFd(allocator, ds.fd, remote_path, dst);
            const elapsed: u64 = @intCast(@max(0, compat.nowMs() - start));
            if (!std.mem.eql(u8, dst, "-")) {
                ui.printOk(allocator, "pulled {s}{s}{s} {s}←{s} {s}{s}{s}:{s}  {s}({d}ms){s}", .{
                    st.ok(),   ui.formatBytes(&sz_buf, bytes), st.reset(),
                    st.ok(),   st.reset(),                     st.bold(),
                    peer_q,    st.reset(),                     remote_path,
                    st.mute(), elapsed,                        st.reset(),
                });
            }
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
        var mgr = try peer_mgr.PeerManager.init(allocator, &id, &rt.config, &roster, &invites, "0.0.0.0:0");
        defer mgr.deinit();

        var target = try resolvePeerEndpoint(allocator, &roster, peer_q);
        defer target.deinit(allocator);
        const sess = try mgr.dial(target.endpoint, null, 5000);
        const bytes = try link.clientCpPull(allocator, &mgr, sess, remote_path, dst, timeout_ms);
        const elapsed: u64 = @intCast(@max(0, compat.nowMs() - start));
        ui.printOk(allocator, "pulled {s}{s}{s} {s}←{s} {s}{s}{s}:{s}  {s}({d}ms){s}", .{
            st.ok(),     ui.formatBytes(&sz_buf, bytes), st.reset(),
            st.ok(),     st.reset(),                     st.bold(),
            target.name, st.reset(),                     remote_path,
            st.mute(),   elapsed,                        st.reset(),
        });
    } else {
        ui.printErr(allocator, "one of source or destination must be <peer:path>", .{});
        ui.printHintStderr(allocator, "example: knot p cp ./file.txt core:/tmp/file.txt", .{});
        std.process.exit(2);
    }
}

pub fn handleFacts(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{ "config", "tag", "timeout" });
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

    var targets: std.ArrayList([]u8) = .empty;
    defer {
        for (targets.items) |t| allocator.free(t);
        targets.deinit(allocator);
    }

    const filter_tag = parsed.getValue("tag");
    if (filter_tag != null or parsed.positionals.items.len == 0) {
        const now_sec = compat.nowSec();
        for (roster.peers.items) |peer| {
            if (!peer.isActive(now_sec) or std.mem.eql(u8, peer.did, id.did) or peer.role == .relay) continue;
            if (filter_tag) |tag| if (!peer.hasTag(tag)) continue;
            try targets.append(allocator, try allocator.dupe(u8, peer.name));
        }
    } else {
        for (parsed.positionals.items) |pos| {
            const name = if (roster.findPeer(pos)) |peer| peer.name else pos;
            try targets.append(allocator, try allocator.dupe(u8, name));
        }
    }

    const sock = try p.socketFile();
    defer allocator.free(sock);
    const timeout_ms: u32 = if (parsed.getValue("timeout")) |t| try std.fmt.parseInt(u32, t, 10) else 10_000;
    const facts_cmd = "printf '%s\\t%s\\t%s\\t%s\\t%s\\n' \"$(uname -m)\" \"$(uname -r)\" \"$(nproc)\" \"$(free -h 2>/dev/null | awk 'NR==2{print $3\"/\"$2}')\" \"$(awk '{d=int($1/86400);h=int(($1%86400)/3600);m=int(($1%3600)/60);if(d>0)printf \"%dd %dh\",d,h;else if(h>0)printf \"%dh %dm\",h,m;else printf \"%dm\",m}' /proc/uptime 2>/dev/null)\"";

    const FactResult = struct {
        ok: bool = false,
        arch: []const u8 = "—",
        kernel: []const u8 = "—",
        cores: []const u8 = "—",
        ram: []const u8 = "—",
        uptime: []const u8 = "—",
        path: []const u8 = "offline",
        raw_out: []u8 = &.{},
        raw_path: []u8 = &.{},
    };
    const results = try allocator.alloc(FactResult, targets.items.len);
    defer {
        for (results) |r| {
            if (r.raw_out.len > 0) std.heap.page_allocator.free(r.raw_out);
            if (r.raw_path.len > 0) std.heap.page_allocator.free(r.raw_path);
        }
        allocator.free(results);
    }
    @memset(results, .{});

    const FactWorker = struct {
        name: []const u8,
        sock_path: []const u8,
        cmd: []const u8,
        timeout_ms: u32,
        out: *FactResult,

        fn run(ctx: *@This()) void {
            const alloc = std.heap.page_allocator;
            if (tryDaemonExec(alloc, ctx.sock_path, ctx.name, "", ctx.cmd, ctx.timeout_ms)) |dres| {
                alloc.free(dres.stderr);
                alloc.free(dres.endpoint);
                const trimmed = std.mem.trim(u8, dres.stdout, " \t\r\n");
                var it = std.mem.splitScalar(u8, trimmed, '\t');
                ctx.out.* = .{
                    .ok = dres.exit_code == 0,
                    .arch = it.next() orelse "—",
                    .kernel = it.next() orelse "—",
                    .cores = it.next() orelse "—",
                    .ram = it.next() orelse "—",
                    .uptime = it.next() orelse "—",
                    .path = dres.path,
                    .raw_out = dres.stdout,
                    .raw_path = dres.path,
                };
            }
        }
    };

    const workers = try allocator.alloc(FactWorker, targets.items.len);
    defer allocator.free(workers);
    var threads: std.ArrayList(std.Thread) = .empty;
    defer threads.deinit(allocator);
    for (targets.items, 0..) |name, i| {
        workers[i] = .{
            .name = name,
            .sock_path = sock,
            .cmd = facts_cmd,
            .timeout_ms = timeout_ms,
            .out = &results[i],
        };
        if (std.Thread.spawn(.{}, FactWorker.run, .{&workers[i]})) |th| {
            try threads.append(allocator, th);
        } else |_| {
            FactWorker.run(&workers[i]);
        }
    }
    for (threads.items) |th| th.join();

    const st = ui.Style.init();
    var cbuf: [24]u8 = undefined;
    ui.printHeadingBadge(
        allocator,
        "knot m facts",
        std.fmt.bufPrint(&cbuf, "{d} peers", .{targets.items.len}) catch "fleet",
        .ok,
        "remote host inventory",
    );
    compat.writeStdout("\n");
    if (targets.items.len == 0) {
        ui.printHint(allocator, "no active peers found — run `knot m ls` to inspect your mesh", .{});
        return;
    }

    var owned: std.ArrayList([]u8) = .empty;
    defer {
        for (owned.items) |c| allocator.free(c);
        owned.deinit(allocator);
    }
    var row_buf = try allocator.alloc([7][]const u8, targets.items.len);
    defer allocator.free(row_buf);
    var row_slices: std.ArrayList([]const []const u8) = .empty;
    defer row_slices.deinit(allocator);

    for (targets.items, 0..) |name, i| {
        const r = results[i];
        const name_c = try std.fmt.allocPrint(allocator, "{s}{s}{s}{s}", .{ st.bold(), st.bright(), name, st.reset() });
        try owned.append(allocator, name_c);
        const arch_s = try sanitizeTerminalText(allocator, r.arch, 32);
        defer allocator.free(arch_s);
        const kern_s = try sanitizeTerminalText(allocator, r.kernel, 48);
        defer allocator.free(kern_s);
        const cores_s = try sanitizeTerminalText(allocator, r.cores, 16);
        defer allocator.free(cores_s);
        const ram_s = try sanitizeTerminalText(allocator, r.ram, 32);
        defer allocator.free(ram_s);
        const up_s = try sanitizeTerminalText(allocator, r.uptime, 32);
        defer allocator.free(up_s);

        const arch_c = try ui.paint(allocator, st, st.accent(), arch_s);
        try owned.append(allocator, arch_c);
        const kern_c = try ui.paint(allocator, st, st.mute(), kern_s);
        try owned.append(allocator, kern_c);
        const cores_c = try ui.paint(allocator, st, st.info(), cores_s);
        try owned.append(allocator, cores_c);
        const ram_c = try ui.paint(allocator, st, st.pink(), ram_s);
        try owned.append(allocator, ram_c);
        const up_c = try ui.paint(allocator, st, st.mute(), up_s);
        try owned.append(allocator, up_c);
        const path_c = if (r.ok)
            try std.fmt.allocPrint(allocator, "{s}● {s}{s}", .{ st.kindFg(ui.Style.pathKind(r.path)), r.path, st.reset() })
        else
            try ui.paint(allocator, st, st.bad(), "✗ offline");
        try owned.append(allocator, path_c);

        row_buf[i] = .{ name_c, arch_c, kern_c, cores_c, ram_c, up_c, path_c };
        try row_slices.append(allocator, &row_buf[i]);
    }
    ui.printTable(allocator, &.{ "NODE", "ARCH", "KERNEL", "CPU", "RAM", "UPTIME", "PATH" }, row_slices.items);
}

fn sanitizeTerminalText(allocator: std.mem.Allocator, raw: []const u8, max_len: usize) ![]u8 {
    const n = @min(raw.len, max_len);
    const out = try allocator.alloc(u8, n);
    for (raw[0..n], 0..) |c, idx| {
        out[idx] = if (c >= 0x20 and c < 0x7f) c else ' ';
    }
    return out;
}

fn hasSymlinkSegment(allocator: std.mem.Allocator, dst: []const u8, rel: []const u8) bool {
    var cur: std.ArrayList(u8) = .empty;
    defer cur.deinit(allocator);
    cur.appendSlice(allocator, dst) catch return true;
    var segs = std.mem.splitScalar(u8, rel, '/');
    while (segs.next()) |seg| {
        if (seg.len == 0) continue;
        cur.append(allocator, '/') catch return true;
        cur.appendSlice(allocator, seg) catch return true;
        if (compat.lstatPath(cur.items)) |st| {
            if (st.isLink()) return true;
        }
    }
    return false;
}

fn isSafeRelativePath(rel: []const u8) bool {
    if (rel.len == 0 or rel.len > 1024) return false;
    if (rel[0] == '/' or rel[0] == '\\') return false;
    if (std.mem.indexOfScalar(u8, rel, 0) != null) return false;
    var segs = std.mem.splitScalar(u8, rel, '/');
    while (segs.next()) |seg| {
        if (seg.len == 0 or std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")) return false;
    }
    return true;
}
