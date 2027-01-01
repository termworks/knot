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
const predict = @import("../fleet/predict.zig");
const forward = @import("../proxy/forward.zig");
const proxy_cmd = @import("proxy_cmd.zig");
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
    did: ?[]u8 = null,

    fn deinit(self: *PeerTarget, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        allocator.free(self.endpoint);
        if (self.did) |d| allocator.free(d);
    }
};

fn resolvePeerEndpoint(allocator: std.mem.Allocator, roster: *const roster_mod.Roster, query: []const u8) !PeerTarget {
    if (roster.findPeer(query)) |p| {
        const name = try allocator.dupe(u8, p.name);
        errdefer allocator.free(name);
        const ep = try allocator.dupe(u8, if (p.endpoints.items.len > 0) p.endpoints.items[0] else "");
        errdefer allocator.free(ep);
        const did = try allocator.dupe(u8, p.did);
        return .{
            .name = name,
            .endpoint = ep,
            .did = did,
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

const SessionForwardTask = struct {
    sock: []u8,
    peer_q: []u8,
    spec: []u8,
    reverse: bool,
    stop: *const std.atomic.Value(bool),

    fn run(self: *SessionForwardTask) void {
        const alloc = std.heap.c_allocator;
        var mapping = forward.parseTunnelSpec(alloc, self.spec) catch return;
        defer mapping.deinit(alloc);
        if (self.reverse) {
            var ctrl = client.openDaemonStream(alloc, self.sock, self.peer_q, .proxy) catch return;
            defer ctrl.deinit(alloc);
            var rh = forward.openReverseListenOverFd(alloc, ctrl.fd, mapping.local) catch return;
            defer rh.deinit(alloc);
            proxy_cmd.runReverseDaemonLoop(alloc, self.sock, self.peer_q, ctrl.fd, rh.listener_id, mapping.remote, self.stop) catch {};
        } else {
            var listen_fd: posix.socket_t = -1;
            var unix_path: ?[]u8 = null;
            switch (mapping.local) {
                .tcp => |t| {
                    const l = forward.bindTcpListener(t.host, t.port) catch return;
                    listen_fd = l.fd;
                },
                .unix => |u| {
                    const l = forward.bindUnixListener(alloc, u) catch return;
                    listen_fd = l.fd;
                    unix_path = l.path;
                },
            }
            defer {
                compat.closeFd(listen_fd);
                if (unix_path) |up| {
                    compat.deleteFile(up);
                    alloc.free(up);
                }
            }
            proxy_cmd.runForwardDaemonLoop(alloc, self.sock, self.peer_q, listen_fd, mapping.remote, self.stop) catch {};
        }
    }
};

const SessionForwards = struct {
    const MAX_SESSION_FORWARDS: usize = 16;

    allocator: std.mem.Allocator,
    stop: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    tasks: std.ArrayList(*SessionForwardTask) = .empty,
    threads: std.ArrayList(std.Thread) = .empty,

    fn start(
        allocator: std.mem.Allocator,
        sock: []const u8,
        peer_q: []const u8,
        forwards: []const []const u8,
        exposes: []const []const u8,
    ) !*SessionForwards {
        const total = forwards.len + exposes.len;
        if (total > MAX_SESSION_FORWARDS) return error.TooManyForwards;

        const sf = try allocator.create(SessionForwards);
        sf.* = .{ .allocator = allocator };
        errdefer sf.deinit();

        try sf.tasks.ensureTotalCapacity(allocator, total);
        try sf.threads.ensureTotalCapacity(allocator, total);

        for (forwards) |spec| {
            const t = try allocTask(allocator, sock, peer_q, spec, false, &sf.stop);
            sf.tasks.appendAssumeCapacity(t);
            const th = try std.Thread.spawn(.{}, SessionForwardTask.run, .{t});
            sf.threads.appendAssumeCapacity(th);
        }
        for (exposes) |spec| {
            const t = try allocTask(allocator, sock, peer_q, spec, true, &sf.stop);
            sf.tasks.appendAssumeCapacity(t);
            const th = try std.Thread.spawn(.{}, SessionForwardTask.run, .{t});
            sf.threads.appendAssumeCapacity(th);
        }
        return sf;
    }

    fn allocTask(
        allocator: std.mem.Allocator,
        sock: []const u8,
        peer_q: []const u8,
        spec: []const u8,
        reverse: bool,
        stop: *const std.atomic.Value(bool),
    ) !*SessionForwardTask {
        const t = try allocator.create(SessionForwardTask);
        errdefer allocator.destroy(t);
        const s_dup = try allocator.dupe(u8, sock);
        errdefer allocator.free(s_dup);
        const p_dup = try allocator.dupe(u8, peer_q);
        errdefer allocator.free(p_dup);
        const sp_dup = try allocator.dupe(u8, spec);
        t.* = .{
            .sock = s_dup,
            .peer_q = p_dup,
            .spec = sp_dup,
            .reverse = reverse,
            .stop = stop,
        };
        return t;
    }

    fn deinit(self: *SessionForwards) void {
        self.stop.store(true, .release);
        for (self.threads.items) |th| th.join();
        self.threads.deinit(self.allocator);
        for (self.tasks.items) |t| {
            self.allocator.free(t.sock);
            self.allocator.free(t.peer_q);
            self.allocator.free(t.spec);
            self.allocator.destroy(t);
        }
        self.tasks.deinit(self.allocator);
        self.allocator.destroy(self);
    }
};

fn parseGraceSec(raw: []const u8) !u32 {
    const ttl = try invite_mod.parseTtlSec(raw);
    if (ttl <= 0 or ttl > 86400) return error.InvalidDuration;
    return @intCast(ttl);
}

pub fn handleShell(allocator: std.mem.Allocator, args: []const []const u8) !void {
    const code = try handleShellInner(allocator, null, args);
    if (code != 0) std.process.exit(code);
}

pub fn handleShellForPeer(allocator: std.mem.Allocator, explicit_peer: []const u8, args: []const []const u8) !void {
    const code = try handleShellInner(allocator, explicit_peer, args);
    if (code != 0) std.process.exit(code);
}

fn handleShellInner(allocator: std.mem.Allocator, explicit_peer: ?[]const u8, args: []const []const u8) !u8 {
    var parsed = try cli.parse(allocator, args, &.{ "config", "cd", "timeout", "shell", "env", "grace", "forward", "expose", "predict" });
    defer parsed.deinit();

    const peer_q = if (explicit_peer) |ep| ep else blk: {
        if (parsed.positionals.items.len == 0) {
            ui.printErr(allocator, "usage: knot <peer> [--cd DIR] [--shell SH] [--env K=V] [--resume [ID]] [--forward SPEC] [--expose SPEC] [-- CMD...]", .{});
            ui.printHintStderr(allocator, "run `knot -h` for examples", .{});
            return 2;
        }
        break :blk parsed.positionals.items[0];
    };
    const extra_start: usize = if (explicit_peer != null) 0 else 1;
    var resume_id: []const u8 = parsed.getValue("resume") orelse "";
    var resume_latest = parsed.hasFlag("resume");
    if (parsed.positionals.items.len > extra_start) {
        const extra = parsed.positionals.items[extra_start];
        if (resume_latest and resume_id.len == 0 and parsed.positionals.items.len == extra_start + 1 and wire.isStrictHex(extra, 32, 32)) {
            resume_id = extra;
            resume_latest = false;
        } else {
            ui.printErr(allocator, "unexpected argument '{s}' for peer '{s}' (missing `--`)", .{ extra, peer_q });
            ui.printHintStderr(allocator, "use `knot {s} -- {s}` to run a command, or `knot {s}` for an interactive shell", .{ peer_q, extra, peer_q });
            return 2;
        }
    }

    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();

    // Load optional host preset defaults from init.lua before applying CLI overrides.
    const explicit_cfg = parsed.getValue("config");
    var preset_rt: ?lua_runtime.LuaRuntime = if (explicit_cfg != null)
        try lua_runtime.LuaRuntime.init(allocator, &p, explicit_cfg)
    else
        (lua_runtime.LuaRuntime.init(allocator, &p, null) catch null);
    defer if (preset_rt) |*rt| rt.deinit();
    const host_preset = if (preset_rt) |*rt| rt.config.findHost(peer_q) else null;

    const cd = parsed.getValue("cd") orelse (if (host_preset) |hp| (hp.cd orelse "") else "");
    const shell = parsed.getValue("shell") orelse (if (host_preset) |hp| (hp.shell orelse "") else "");
    const timeout_ms: u32 = if (parsed.getValue("timeout")) |t| try std.fmt.parseInt(u32, t, 10) else 30_000;
    const grace_sec: u32 = if (parsed.getValue("grace")) |g| try parseGraceSec(g) else 0;
    const predict_mode: predict.PredictMode = if (parsed.getValue("predict")) |pm| predict.PredictMode.parse(pm) else .adaptive;
    const raw_mode = parsed.hasFlag("raw");

    var resumable = true;
    if (host_preset) |hp| {
        if (hp.resume_enabled) |re| resumable = re;
    }
    if (parsed.hasFlag("no-resume")) resumable = false;
    if (parsed.hasFlag("new")) {
        resume_id = "";
        resume_latest = false;
    }

    // Collect auto-forwarded terminal env + host preset env + CLI --env overrides.
    var preset_env_pairs: std.ArrayList(link.EnvPair) = .empty;
    defer preset_env_pairs.deinit(allocator);
    if (host_preset) |hp| {
        for (hp.env.items) |kv| {
            try preset_env_pairs.append(allocator, .{ .key = kv.key, .val = kv.val });
        }
    }
    var env_owned = try link.collectLocalTerminalEnv(allocator, preset_env_pairs.items, parsed.getMulti("env"));
    defer {
        for (env_owned.items) |*e| e.deinit(allocator);
        env_owned.deinit(allocator);
    }
    var env_pairs: std.ArrayList(link.EnvPair) = .empty;
    defer env_pairs.deinit(allocator);
    for (env_owned.items) |e| {
        try env_pairs.append(allocator, .{ .key = e.key, .val = e.val });
    }

    // Merge host preset forwards/exposes with CLI --forward/--expose.
    var all_forwards: std.ArrayList([]const u8) = .empty;
    defer all_forwards.deinit(allocator);
    var all_exposes: std.ArrayList([]const u8) = .empty;
    defer all_exposes.deinit(allocator);
    if (host_preset) |hp| {
        for (hp.forward.items) |f| try all_forwards.append(allocator, f);
        for (hp.expose.items) |e| try all_exposes.append(allocator, e);
    }
    for (parsed.getMulti("forward")) |f| try all_forwards.append(allocator, f);
    for (parsed.getMulti("expose")) |e| try all_exposes.append(allocator, e);

    const cmd = try std.mem.join(allocator, " ", parsed.passthrough.items);
    defer allocator.free(cmd);

    const want_tty = parsed.hasFlag("tty") or (cmd.len == 0 and !parsed.hasFlag("no-tty"));

    const sock = try p.socketFile();
    defer allocator.free(sock);

    // Start session-bound --forward / --expose helpers when daemon is running.
    var sess_forwards: ?*SessionForwards = null;
    defer if (sess_forwards) |sf| sf.deinit();
    if (all_forwards.items.len > 0 or all_exposes.items.len > 0) {
        if (client.callDaemon(allocator, sock, "{\"call\":\"status\"}")) |r| {
            allocator.free(r);
            sess_forwards = try SessionForwards.start(allocator, sock, peer_q, all_forwards.items, all_exposes.items);
        } else |_| {}
    }

    // Try daemon-bridged raw QUIC stream first (reuses NAT-punched P2P socket!).
    if (!want_tty and cmd.len > 0) {
        if (client.openDaemonStreamWithCap(allocator, sock, peer_q, .shell, "exec")) |ds_val| {
            var ds = ds_val;
            defer ds.deinit(allocator);
            return link.clientExecStreamOverFd(allocator, ds.fd, cd, cmd, .{
                .shell = shell,
                .env = env_pairs.items,
            });
        } else |err| {
            if (err != error.DaemonNotRunning) {
                ui.printErr(allocator, "failed to reach peer `{s}` via daemon ({s})", .{ peer_q, @errorName(err) });
                return 1;
            }
        }
    } else if (client.openDaemonStream(allocator, sock, peer_q, .shell)) |ds_val| {
        var ds = ds_val;
        defer ds.deinit(allocator);

        var orig_termios: posix.termios = undefined;
        const is_tty = posix.tcgetattr(posix.STDIN_FILENO) catch null;
        if (is_tty) |t| {
            orig_termios = t;
            posix.tcsetattr(posix.STDIN_FILENO, .NOW, compat.makeRawTermios(t)) catch {};
        }
        defer if (is_tty != null) {
            posix.tcsetattr(posix.STDIN_FILENO, .NOW, orig_termios) catch {};
        };

        const ReconnectCtx = struct {
            sock_path: []const u8,
            peer: []const u8,
            fn reopen(ctx_ptr: ?*anyopaque) ?posix.socket_t {
                const self: *@This() = @ptrCast(@alignCast(ctx_ptr orelse return null));
                const alloc = std.heap.c_allocator;
                const reopened = client.openDaemonStream(alloc, self.sock_path, self.peer, .shell) catch return null;
                alloc.free(reopened.endpoint);
                alloc.free(reopened.peer_did);
                return reopened.fd;
            }
        };
        var rctx = ReconnectCtx{ .sock_path = sock, .peer = peer_q };

        const eff_resumable = resumable and cmd.len == 0 and !ds.is_hop;
        return link.clientPtyOverFdExt(allocator, ds.fd, .{
            .cd = cd,
            .cmd = cmd,
            .shell = shell,
            .env = env_pairs.items,
            .resumable = eff_resumable,
            .resume_id = if (ds.is_hop) "" else resume_id,
            .resume_latest = if (ds.is_hop) false else resume_latest,
            .grace_sec = grace_sec,
            .peer_label = peer_q,
            .peer_did = ds.peer_did,
            .predict_mode = predict_mode,
            .raw_mode = raw_mode,
            .reconnect_ctx = &rctx,
            .reconnect_fn = if (eff_resumable) ReconnectCtx.reopen else null,
        });
    } else |err| {
        if (err != error.DaemonNotRunning) {
            ui.printErr(allocator, "failed to reach peer `{s}` via daemon ({s})", .{ peer_q, @errorName(err) });
            return 1;
        }
    }

    var rt = if (preset_rt) |r| blk: {
        preset_rt = null;
        break :blk r;
    } else try lua_runtime.LuaRuntime.init(allocator, &p, explicit_cfg);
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
    const sess = try mgr.dialExpected(target.endpoint, target.did, null, 5000);

    if (!want_tty and cmd.len > 0) {
        var res = try link.clientExecExt(allocator, &mgr, sess, cd, cmd, .{
            .shell = shell,
            .env = env_pairs.items,
        }, timeout_ms);
        defer res.deinit(allocator);
        if ((posix.tcgetattr(posix.STDOUT_FILENO) catch null) != null) {
            var out_f = link.Osc44xxxFilter.forTrustedPeer();
            out_f.writeFiltered(allocator, res.stdout);
        } else {
            compat.writeStdout(res.stdout);
        }
        if ((posix.tcgetattr(posix.STDERR_FILENO) catch null) != null) {
            var err_f = link.Osc44xxxFilter.forTrustedPeer();
            err_f.writeFilteredStderr(allocator, res.stderr);
        } else {
            compat.writeStderr(res.stderr);
        }
        return res.exit_code;
    }

    // Interactive PTY session over QUIC stream 0x10.
    var orig_termios: posix.termios = undefined;
    const is_tty = posix.tcgetattr(posix.STDIN_FILENO) catch null;
    if (is_tty) |t| {
        orig_termios = t;
        posix.tcsetattr(posix.STDIN_FILENO, .NOW, compat.makeRawTermios(t)) catch {};
    }
    defer if (is_tty != null) {
        posix.tcsetattr(posix.STDIN_FILENO, .NOW, orig_termios) catch {};
    };

    const sz = link.queryTerminalSize();
    var res = try link.clientPtyCommandExt(allocator, &mgr, sess, sz, cd, cmd, .{
        .xpixel = sz.xpixel,
        .ypixel = sz.ypixel,
        .shell = shell,
        .env = env_pairs.items,
        .resumable = false,
        .peer_label = peer_q,
    }, true, timeout_ms);
    defer res.deinit(allocator);
    return res.exit_code;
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
                .did = try allocator.dupe(u8, peer.did),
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
        worker_owned: bool = false,

        fn deinit(self: *@This(), alloc: std.mem.Allocator) void {
            const a = if (self.worker_owned) std.heap.c_allocator else if (self.owned) alloc else return;
            if (self.stdout.len > 0) a.free(self.stdout);
            if (self.stderr.len > 0) a.free(self.stderr);
            if (self.endpoint.len > 0) a.free(self.endpoint);
            if (self.err_msg.len > 0) a.free(self.err_msg);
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
            const alloc = std.heap.c_allocator;
            if (tryDaemonExec(alloc, ctx.sock_path, ctx.target.name, ctx.cd, ctx.cmd, ctx.timeout_ms)) |dres| {
                ctx.out.* = .{
                    .ok = true,
                    .exit_code = dres.exit_code,
                    .stdout = dres.stdout,
                    .stderr = dres.stderr,
                    .endpoint = dres.endpoint,
                    .worker_owned = true,
                };
                alloc.free(dres.path);
                return;
            }
            ctx.out.* = .{
                .ok = false,
                .err_msg = alloc.dupe(u8, if (ctx.target.endpoint.len == 0) "offline" else "daemon_miss") catch "",
                .worker_owned = true,
            };
        }
    };

    // Execute across multiple peers in parallel via daemon socket when available.
    if (targets.items.len > 1 and !parsed.hasFlag("serial")) {
        const ctxs = try allocator.alloc(WorkerCtx, targets.items.len);
        defer allocator.free(ctxs);
        var threads: std.ArrayList(std.Thread) = .empty;
        try threads.ensureTotalCapacity(allocator, targets.items.len);
        defer {
            for (threads.items) |th| th.join();
            threads.deinit(allocator);
        }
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
                threads.appendAssumeCapacity(th);
            } else |_| {
                WorkerCtx.run(&ctxs[i]);
            }
        }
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
                    if (mgr.dialExpected(t.endpoint, t.did, null, 4000)) |sess| {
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
            const stdout_tty = (posix.tcgetattr(posix.STDOUT_FILENO) catch null) != null;
            const stderr_tty = (posix.tcgetattr(posix.STDERR_FILENO) catch null) != null;
            if (targets.items.len > 1) {
                if (stdout_tty) {
                    const safe_out = try sanitizeMultilineTerminalOutput(allocator, outcomes[i].stdout);
                    defer allocator.free(safe_out);
                    compat.writeStdout(safe_out);
                } else {
                    compat.writeStdout(outcomes[i].stdout);
                }
                if (stderr_tty) {
                    const safe_err = try sanitizeMultilineTerminalOutput(allocator, outcomes[i].stderr);
                    defer allocator.free(safe_err);
                    compat.writeStderr(safe_err);
                } else {
                    compat.writeStderr(outcomes[i].stderr);
                }
            } else {
                if (stdout_tty) {
                    var out_f = link.Osc44xxxFilter.forTrustedPeer();
                    out_f.writeFiltered(allocator, outcomes[i].stdout);
                } else {
                    compat.writeStdout(outcomes[i].stdout);
                }
                if (stderr_tty) {
                    var err_f = link.Osc44xxxFilter.forTrustedPeer();
                    err_f.writeFilteredStderr(allocator, outcomes[i].stderr);
                } else {
                    compat.writeStderr(outcomes[i].stderr);
                }
            }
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

pub const RemoteSpec = struct {
    peer: []const u8,
    path: []const u8,
};

pub fn splitRemoteSpec(spec: []const u8) ?RemoteSpec {
    if (spec.len == 0) return null;
    if (spec[0] == '/' or std.mem.startsWith(u8, spec, "./") or std.mem.startsWith(u8, spec, "../") or std.mem.startsWith(u8, spec, "~/")) {
        return null;
    }
    if (std.mem.startsWith(u8, spec, "did:key:")) {
        const colon = std.mem.indexOfScalarPos(u8, spec, 8, ':') orelse return null;
        if (colon == 8 or colon + 1 >= spec.len) return null;
        return .{ .peer = spec[0..colon], .path = spec[colon + 1 ..] };
    }
    const colon = std.mem.indexOfScalar(u8, spec, ':') orelse return null;
    if (colon == 0 or colon + 1 >= spec.len) return null;
    return .{ .peer = spec[0..colon], .path = spec[colon + 1 ..] };
}

fn emitCpJsonSummary(allocator: std.mem.Allocator, bytes: u64, files: usize, elapsed_ms: u64) void {
    compat.printStdout(allocator, "{{\"ok\":true,\"bytes\":{d},\"files\":{d},\"elapsed_ms\":{d}}}\n", .{ bytes, files, elapsed_ms });
}

fn remoteStat(allocator: std.mem.Allocator, sock: []const u8, peer: []const u8, path: []const u8) ?link.CpStatResult {
    var ds = client.openDaemonStreamWithCap(allocator, sock, peer, .shell, "cp") catch return null;
    defer ds.deinit(allocator);
    return link.clientCpStatOverFd(allocator, ds.fd, path) catch null;
}

fn remoteIsDir(allocator: std.mem.Allocator, sock: []const u8, peer: []const u8, path: []const u8) bool {
    const rst = remoteStat(allocator, sock, peer, path) orelse return false;
    return rst.exists and rst.kind == .dir;
}

const linux = std.os.linux;

fn computeTransferIdHex(path: []const u8, size: u64) [16]u8 {
    var h = std.crypto.hash.sha3.Sha3_256.init(.{});
    h.update("knot-cp-tid/1\n");
    h.update(path);
    var sbuf: [8]u8 = undefined;
    std.mem.writeInt(u64, &sbuf, size, .big);
    h.update(&sbuf);
    var dig: [32]u8 = undefined;
    h.final(&dig);
    const hex = "0123456789abcdef";
    var out: [16]u8 = undefined;
    for (0..8) |i| {
        out[i * 2] = hex[dig[i] >> 4];
        out[i * 2 + 1] = hex[dig[i] & 0x0f];
    }
    return out;
}

const STRIPE_THRESHOLD_BYTES: u64 = 4 * 1024 * 1024;
const STRIPE_CHUNK_BYTES: u64 = 1024 * 1024;

fn stripedPushFile(
    allocator: std.mem.Allocator,
    sock: []const u8,
    peer: []const u8,
    local_path: []const u8,
    remote_path: []const u8,
    total_size: u64,
    mode: u32,
    concurrency: usize,
    json_out: bool,
    timeout_ms: u32,
) !u64 {
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    if (local_path.len == 0 or local_path.len >= pbuf.len) return error.NameTooLong;
    @memcpy(pbuf[0..local_path.len], local_path);
    pbuf[local_path.len] = 0;
    const orc = linux.open(pbuf[0..local_path.len :0], .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(orc) != .SUCCESS) return error.OpenFailed;
    const lfd: posix.fd_t = @intCast(orc);
    defer compat.closeFd(lfd);

    const tid = computeTransferIdHex(remote_path, total_size);
    const n_chunks: usize = @intCast((total_size + STRIPE_CHUNK_BYTES - 1) / STRIPE_CHUNK_BYTES);
    const workers_n: usize = @min(concurrency, @max(@as(usize, 1), n_chunks));

    var next_chunk = std.atomic.Value(usize).init(0);
    var completed_chunks = std.atomic.Value(usize).init(0);
    var done_bytes = std.atomic.Value(u64).init(0);
    var failed = std.atomic.Value(bool).init(false);
    var daemon_missing = std.atomic.Value(bool).init(false);

    const WorkerCtx = struct {
        sock: []const u8,
        peer: []const u8,
        lfd: posix.fd_t,
        remote_path: []const u8,
        tid: *const [16]u8,
        total_size: u64,
        mode: u32,
        n_chunks: usize,
        timeout_ms: u32,
        next_chunk: *std.atomic.Value(usize),
        completed_chunks: *std.atomic.Value(usize),
        done_bytes: *std.atomic.Value(u64),
        failed: *std.atomic.Value(bool),
        daemon_missing: *std.atomic.Value(bool),

        fn run(self: *@This()) void {
            const alloc = std.heap.c_allocator;
            while (!self.failed.load(.acquire)) {
                const idx = self.next_chunk.fetchAdd(1, .acq_rel);
                if (idx >= self.n_chunks) break;
                const off: u64 = @as(u64, idx) * STRIPE_CHUNK_BYTES;
                const len: u64 = @min(STRIPE_CHUNK_BYTES, self.total_size - off);
                var ds = client.openDaemonStreamWithCap(alloc, self.sock, self.peer, .shell, "cp") catch |err| {
                    if (err == error.DaemonNotRunning) self.daemon_missing.store(true, .release);
                    self.failed.store(true, .release);
                    return;
                };
                defer ds.deinit(alloc);
                _ = link.clientCpPushRangeOverFd(
                    alloc,
                    ds.fd,
                    self.lfd,
                    self.remote_path,
                    self.tid,
                    off,
                    len,
                    self.mode,
                    false,
                    self.timeout_ms,
                    self.done_bytes,
                ) catch {
                    self.failed.store(true, .release);
                    return;
                };
                _ = self.completed_chunks.fetchAdd(1, .acq_rel);
            }
        }
    };

    var wctx = WorkerCtx{
        .sock = sock,
        .peer = peer,
        .lfd = lfd,
        .remote_path = remote_path,
        .tid = &tid,
        .total_size = total_size,
        .mode = mode,
        .n_chunks = n_chunks,
        .timeout_ms = timeout_ms,
        .next_chunk = &next_chunk,
        .completed_chunks = &completed_chunks,
        .done_bytes = &done_bytes,
        .failed = &failed,
        .daemon_missing = &daemon_missing,
    };

    {
        var threads: std.ArrayList(std.Thread) = .empty;
        try threads.ensureTotalCapacity(allocator, workers_n);
        defer {
            for (threads.items) |th| th.join();
            threads.deinit(allocator);
        }
        for (0..workers_n) |_| {
            const th = try std.Thread.spawn(.{}, WorkerCtx.run, .{&wctx});
            threads.appendAssumeCapacity(th);
        }
        while (completed_chunks.load(.acquire) < n_chunks and !failed.load(.acquire)) {
            if (json_out) {
                link.emitAggregateJsonProgress(allocator, done_bytes.load(.monotonic), total_size, 0, 1, local_path);
            }
            compat.sleepMs(100);
        }
    }
    if (daemon_missing.load(.acquire)) return error.DaemonNotRunning;
    if (failed.load(.acquire)) return error.RemoteCpFailed;

    var commit_ds = try client.openDaemonStreamWithCap(allocator, sock, peer, .shell, "cp");
    defer commit_ds.deinit(allocator);
    _ = try link.clientCpPushRangeOverFd(allocator, commit_ds.fd, lfd, remote_path, &tid, 0, 0, mode, true, timeout_ms, null);
    if (json_out) link.emitAggregateJsonProgress(allocator, total_size, total_size, 1, 1, local_path);
    return total_size;
}

fn stripedPullFile(
    allocator: std.mem.Allocator,
    sock: []const u8,
    peer: []const u8,
    remote_path: []const u8,
    local_path: []const u8,
    total_size: u64,
    concurrency: usize,
    resume_transfer: bool,
    json_out: bool,
    timeout_ms: u32,
) !u64 {
    const exp = try compat.expandTilde(allocator, local_path);
    defer allocator.free(exp);
    if (std.fs.path.dirname(exp)) |parent| try compat.mkdirpNoFollow(parent);
    var pinned = try compat.pinParentDirNoFollow(allocator, exp);
    defer pinned.deinit(allocator);
    const tid = computeTransferIdHex(remote_path, total_size);
    const part_name = try std.fmt.allocPrint(allocator, ".knot-cp-part-{s}.tmp", .{tid});
    defer allocator.free(part_name);
    const bmp_name = try std.fmt.allocPrint(allocator, ".knot-cp-part-{s}.bitmap", .{tid});
    defer allocator.free(bmp_name);

    const fd = try compat.openAtNoFollow(pinned.dirfd, part_name, .{ .ACCMODE = .RDWR, .CREAT = true }, 0o644);
    var fd_open = true;
    defer if (fd_open) compat.closeFd(fd);

    const n_chunks: usize = @intCast((total_size + STRIPE_CHUNK_BYTES - 1) / STRIPE_CHUNK_BYTES);
    const bmp_bytes_len: usize = (n_chunks + 7) / 8;
    const bmp_atomic = try allocator.alloc(std.atomic.Value(u8), bmp_bytes_len);
    defer allocator.free(bmp_atomic);
    for (bmp_atomic) |*b| b.* = std.atomic.Value(u8).init(0);

    var initial_done_bytes: u64 = 0;
    var remaining_chunks: usize = n_chunks;
    if (!resume_transfer) {
        _ = linux.ftruncate(fd, 0);
        compat.unlinkAt(pinned.dirfd, bmp_name);
    } else {
        var loaded_bmp = false;
        if (compat.openAtNoFollow(pinned.dirfd, bmp_name, .{ .ACCMODE = .RDONLY }, 0)) |bfd| {
            defer compat.closeFd(bfd);
            if (compat.fstatFd(bfd)) |bst| {
                if (bst.isReg() and bst.size == bmp_bytes_len) {
                    const raw_bmp = try allocator.alloc(u8, bmp_bytes_len);
                    defer allocator.free(raw_bmp);
                    if (compat.readExactFd(bfd, raw_bmp)) |_| {
                        for (raw_bmp, 0..) |v, bi| bmp_atomic[bi].store(v, .monotonic);
                        loaded_bmp = true;
                    } else |_| {}
                }
            }
        } else |_| {}
        if (!loaded_bmp) {
            const existing_len: u64 = if (compat.fstatFd(fd)) |fst| fst.size else 0;
            const prefix_chunks: usize = if (existing_len < total_size) @intCast(existing_len / STRIPE_CHUNK_BYTES) else 0;
            for (0..prefix_chunks) |ci| {
                _ = bmp_atomic[ci >> 3].fetchOr(@as(u8, 1) << @intCast(ci & 7), .monotonic);
            }
        }
        remaining_chunks = 0;
        for (0..n_chunks) |ci| {
            if ((bmp_atomic[ci >> 3].load(.monotonic) & (@as(u8, 1) << @intCast(ci & 7))) != 0) {
                const off: u64 = @as(u64, ci) * STRIPE_CHUNK_BYTES;
                initial_done_bytes += @min(STRIPE_CHUNK_BYTES, total_size - off);
            } else {
                remaining_chunks += 1;
            }
        }
    }

    const bmp_fd = try compat.openAtNoFollow(pinned.dirfd, bmp_name, .{ .ACCMODE = .RDWR, .CREAT = true }, 0o600);
    defer compat.closeFd(bmp_fd);
    if (bmp_bytes_len > 0) {
        const init_bmp = try allocator.alloc(u8, bmp_bytes_len);
        defer allocator.free(init_bmp);
        for (bmp_atomic, 0..) |*b, bi| init_bmp[bi] = b.load(.monotonic);
        _ = linux.pwrite(bmp_fd, init_bmp.ptr, init_bmp.len, 0);
    }

    const workers_n: usize = @min(concurrency, @max(@as(usize, 1), remaining_chunks));
    var next_chunk = std.atomic.Value(usize).init(0);
    var completed_chunks = std.atomic.Value(usize).init(n_chunks - remaining_chunks);
    var done_bytes = std.atomic.Value(u64).init(initial_done_bytes);
    var failed = std.atomic.Value(bool).init(false);
    var daemon_missing = std.atomic.Value(bool).init(false);
    const BmpLock = struct {
        locked: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        fn lock(self: *@This()) void {
            while (self.locked.swap(true, .acquire)) std.atomic.spinLoopHint();
        }
        fn unlock(self: *@This()) void {
            self.locked.store(false, .release);
        }
    };
    var bmp_mu: BmpLock = .{};

    const WorkerCtx = struct {
        sock: []const u8,
        peer: []const u8,
        remote_path: []const u8,
        dst_fd: posix.fd_t,
        bmp_fd: posix.fd_t,
        bmp_mu: *BmpLock,
        bmp_atomic: []std.atomic.Value(u8),
        total_size: u64,
        n_chunks: usize,
        timeout_ms: u32,
        next_chunk: *std.atomic.Value(usize),
        completed_chunks: *std.atomic.Value(usize),
        done_bytes: *std.atomic.Value(u64),
        failed: *std.atomic.Value(bool),
        daemon_missing: *std.atomic.Value(bool),

        fn run(self: *@This()) void {
            const alloc = std.heap.c_allocator;
            while (!self.failed.load(.acquire)) {
                const idx = self.next_chunk.fetchAdd(1, .acq_rel);
                if (idx >= self.n_chunks) break;
                const mask: u8 = @as(u8, 1) << @intCast(idx & 7);
                if ((self.bmp_atomic[idx >> 3].load(.acquire) & mask) != 0) continue;
                const off: u64 = @as(u64, idx) * STRIPE_CHUNK_BYTES;
                const len: u64 = @min(STRIPE_CHUNK_BYTES, self.total_size - off);
                var ds = client.openDaemonStreamWithCap(alloc, self.sock, self.peer, .shell, "cp") catch |err| {
                    if (err == error.DaemonNotRunning) self.daemon_missing.store(true, .release);
                    self.failed.store(true, .release);
                    return;
                };
                defer ds.deinit(alloc);
                _ = link.clientCpPullRangeOverFd(
                    alloc,
                    ds.fd,
                    self.remote_path,
                    self.dst_fd,
                    off,
                    len,
                    self.timeout_ms,
                    self.done_bytes,
                ) catch {
                    self.failed.store(true, .release);
                    return;
                };
                self.bmp_mu.lock();
                const prev = self.bmp_atomic[idx >> 3].fetchOr(mask, .acq_rel);
                const updated = [_]u8{prev | mask};
                _ = linux.pwrite(self.bmp_fd, &updated, 1, @intCast(idx >> 3));
                self.bmp_mu.unlock();
                _ = self.completed_chunks.fetchAdd(1, .acq_rel);
            }
        }
    };

    var wctx = WorkerCtx{
        .sock = sock,
        .peer = peer,
        .remote_path = remote_path,
        .dst_fd = fd,
        .bmp_fd = bmp_fd,
        .bmp_mu = &bmp_mu,
        .bmp_atomic = bmp_atomic,
        .total_size = total_size,
        .n_chunks = n_chunks,
        .timeout_ms = timeout_ms,
        .next_chunk = &next_chunk,
        .completed_chunks = &completed_chunks,
        .done_bytes = &done_bytes,
        .failed = &failed,
        .daemon_missing = &daemon_missing,
    };

    if (remaining_chunks > 0) {
        var threads: std.ArrayList(std.Thread) = .empty;
        try threads.ensureTotalCapacity(allocator, workers_n);
        defer {
            for (threads.items) |th| th.join();
            threads.deinit(allocator);
        }
        for (0..workers_n) |_| {
            const th = try std.Thread.spawn(.{}, WorkerCtx.run, .{&wctx});
            threads.appendAssumeCapacity(th);
        }
        while (completed_chunks.load(.acquire) < n_chunks and !failed.load(.acquire)) {
            if (json_out) {
                link.emitAggregateJsonProgress(allocator, done_bytes.load(.monotonic), total_size, 0, 1, remote_path);
            }
            compat.sleepMs(100);
        }
    }
    if (daemon_missing.load(.acquire)) {
        compat.closeFd(fd);
        fd_open = false;
        if (!resume_transfer) {
            compat.unlinkAt(pinned.dirfd, part_name);
            compat.unlinkAt(pinned.dirfd, bmp_name);
        }
        return error.DaemonNotRunning;
    }
    if (failed.load(.acquire)) {
        compat.closeFd(fd);
        fd_open = false;
        if (!resume_transfer) {
            compat.unlinkAt(pinned.dirfd, part_name);
            compat.unlinkAt(pinned.dirfd, bmp_name);
        }
        return error.RemoteCpFailed;
    }

    _ = linux.ftruncate(fd, @intCast(total_size));
    _ = linux.fsync(fd);
    compat.closeFd(fd);
    fd_open = false;
    try compat.renameAt(pinned.dirfd, part_name, pinned.dirfd, pinned.base);
    compat.unlinkAt(pinned.dirfd, bmp_name);
    if (json_out) link.emitAggregateJsonProgress(allocator, total_size, total_size, 1, 1, remote_path);
    return total_size;
}

pub fn handleCp(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{ "config", "timeout", "concurrency", "j" });
    defer parsed.deinit();

    const stat_only = parsed.hasFlag("stat");
    const json_out = parsed.hasFlag("json");
    const to_stdout = parsed.hasFlag("stdout");
    const recursive = parsed.hasFlag("r") or parsed.hasFlag("recursive");
    const update_only = parsed.hasFlag("update") or parsed.hasFlag("u");
    const resume_transfer = parsed.hasFlag("resume");
    const conc_raw = parsed.getValue("concurrency") orelse parsed.getValue("j");
    const concurrency: usize = blk: {
        if (conc_raw) |cs| {
            const v = std.fmt.parseInt(usize, cs, 10) catch 4;
            break :blk @max(@as(usize, 1), @min(v, 6));
        }
        break :blk 4;
    };
    const timeout_ms: u32 = if (parsed.getValue("timeout")) |t| try std.fmt.parseInt(u32, t, 10) else 30_000;

    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    const st = ui.Style.init();
    var sz_buf: [32]u8 = undefined;
    const sock = try p.socketFile();
    defer allocator.free(sock);

    var operands: std.ArrayList([]const u8) = .empty;
    defer operands.deinit(allocator);
    for (parsed.positionals.items) |it| try operands.append(allocator, it);
    for (parsed.passthrough.items) |it| try operands.append(allocator, it);

    if (stat_only) {
        if (operands.items.len < 1) {
            ui.printErr(allocator, "usage: knot p cp --stat <peer:remote>", .{});
            std.process.exit(2);
        }
        const spec = splitRemoteSpec(operands.items[0]) orelse {
            ui.printErr(allocator, "--stat requires <peer:path>", .{});
            std.process.exit(2);
        };
        var ds = try client.openDaemonStreamWithCap(allocator, sock, spec.peer, .shell, "cp");
        defer ds.deinit(allocator);
        const rst = try link.clientCpStatOverFd(allocator, ds.fd, spec.path);
        const kind_s: []const u8 = switch (rst.kind) {
            .none => "none",
            .file => "file",
            .dir => "dir",
        };
        compat.printStdout(allocator, "{{\"exists\":{s},\"kind\":\"{s}\",\"size\":{d},\"mtime\":{d}}}\n", .{
            if (rst.exists) "true" else "false",
            kind_s,
            rst.size,
            rst.mtime,
        });
        return;
    }

    if (to_stdout) {
        if (operands.items.len < 1) {
            ui.printErr(allocator, "usage: knot p cp --stdout <peer:remote>", .{});
            std.process.exit(2);
        }
        const spec = splitRemoteSpec(operands.items[0]) orelse {
            ui.printErr(allocator, "--stdout requires <peer:path>", .{});
            std.process.exit(2);
        };
        var ds = try client.openDaemonStreamWithCap(allocator, sock, spec.peer, .shell, "cp");
        defer ds.deinit(allocator);
        _ = try link.clientCpPullOverFdExt(allocator, ds.fd, spec.path, "-", .{
            .label = "pull",
            .json_progress = json_out,
            .file_label = spec.path,
            .timeout_ms = timeout_ms,
        });
        return;
    }

    if (operands.items.len < 2) {
        ui.printErr(allocator, "usage: knot p cp [-r] <local> <peer:remote> | <peer:remote> <local> | <peerA:src> <peerB:dst>", .{});
        ui.printHintStderr(allocator, "run `knot p cp -h` for examples", .{});
        std.process.exit(2);
    }
    const src = operands.items[0];
    const dst = operands.items[1];
    const src_remote = splitRemoteSpec(src);
    const dst_remote = splitRemoteSpec(dst);

    if (src_remote != null and dst_remote != null) {
        const sr = src_remote.?;
        const dr = dst_remote.?;
        const start = compat.nowMs();
        if (recursive and remoteIsDir(allocator, sock, sr.peer, sr.path)) {
            var list_res = tryDaemonExec(allocator, sock, sr.peer, sr.path, "find . -type f -print0", timeout_ms) orelse return error.RemoteCpFailed;
            defer list_res.deinit(allocator);
            if (list_res.exit_code != 0) return error.RemoteCpFailed;
            if (list_res.stdout.len > 512 * 1024) return error.TooManyFiles;
            var total_bytes: u64 = 0;
            var file_count: usize = 0;
            var skipped_count: usize = 0;
            var entries_seen: usize = 0;
            var it = std.mem.splitScalar(u8, list_res.stdout, 0);
            while (it.next()) |raw_rel| {
                entries_seen += 1;
                if (entries_seen > 4096) return error.TooManyFiles;
                const rel = if (std.mem.startsWith(u8, raw_rel, "./")) raw_rel[2..] else raw_rel;
                if (!isSafeRelativePath(rel)) continue;
                const spath = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ sr.path, rel });
                defer allocator.free(spath);
                const dpath = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ dr.path, rel });
                defer allocator.free(dpath);
                var size_hint: u64 = 0;
                if (update_only) {
                    var s_stat: ?link.CpStatResult = null;
                    if (client.openDaemonStreamWithCap(allocator, sock, sr.peer, .shell, "cp")) |sds_val| {
                        var sds = sds_val;
                        defer sds.deinit(allocator);
                        s_stat = link.clientCpStatOverFd(allocator, sds.fd, spath) catch null;
                    } else |_| {}
                    if (s_stat) |ss| {
                        size_hint = ss.size;
                        if (client.openDaemonStreamWithCap(allocator, sock, dr.peer, .shell, "cp")) |dds_val| {
                            var dds = dds_val;
                            defer dds.deinit(allocator);
                            if (link.clientCpStatOverFd(allocator, dds.fd, dpath)) |ds_st| {
                                if (ds_st.exists and ds_st.size == ss.size and ds_st.mtime >= ss.mtime) {
                                    skipped_count += 1;
                                    continue;
                                }
                            } else |_| {}
                        } else |_| {}
                    }
                }
                if (total_bytes >= link.ActiveShellStream.MAX_CP_BYTES) return error.FileTooLarge;
                const remaining_budget = link.ActiveShellStream.MAX_CP_BYTES - total_bytes;
                var s_stream = try client.openDaemonStreamWithCap(allocator, sock, sr.peer, .shell, "cp");
                defer s_stream.deinit(allocator);
                var d_stream = try client.openDaemonStreamWithCap(allocator, sock, dr.peer, .shell, "cp");
                defer d_stream.deinit(allocator);
                total_bytes += try link.clientCpRelayOverFd(allocator, s_stream.fd, spath, d_stream.fd, dpath, 0o644, .{
                    .label = "relay",
                    .json_progress = json_out,
                    .file_label = rel,
                    .total_hint = size_hint,
                    .timeout_ms = timeout_ms,
                    .max_bytes = remaining_budget,
                });
                file_count += 1;
            }
            const elapsed: u64 = @intCast(@max(0, compat.nowMs() - start));
            if (json_out) {
                emitCpJsonSummary(allocator, total_bytes, file_count, elapsed);
            } else if (skipped_count > 0) {
                ui.printOk(allocator, "relayed {d} files ({d} unchanged skipped, {s}{s}{s}) {s}:{s} {s}→{s} {s}:{s}  {s}({d}ms){s}", .{
                    file_count, skipped_count, st.ok(),   ui.formatBytes(&sz_buf, total_bytes), st.reset(),
                    sr.peer,    sr.path,       st.info(), st.reset(),                           dr.peer,
                    dr.path,    st.mute(),     elapsed,   st.reset(),
                });
            } else {
                ui.printOk(allocator, "relayed {d} files ({s}{s}{s}) {s}:{s} {s}→{s} {s}:{s}  {s}({d}ms){s}", .{
                    file_count, st.ok(), ui.formatBytes(&sz_buf, total_bytes), st.reset(),
                    sr.peer,    sr.path, st.info(),                            st.reset(),
                    dr.peer,    dr.path, st.mute(),                            elapsed,
                    st.reset(),
                });
            }
            return;
        }
        const eff_dr_path_owned: ?[]u8 = if (remoteIsDir(allocator, sock, dr.peer, dr.path))
            try std.fmt.allocPrint(allocator, "{s}/{s}", .{ std.mem.trimEnd(u8, dr.path, "/"), std.fs.path.basename(sr.path) })
        else
            null;
        defer if (eff_dr_path_owned) |p_o| allocator.free(p_o);
        const eff_dr_path = eff_dr_path_owned orelse dr.path;
        var size_hint: u64 = 0;
        if (client.openDaemonStreamWithCap(allocator, sock, sr.peer, .shell, "cp")) |sds_val| {
            var sds = sds_val;
            defer sds.deinit(allocator);
            if (link.clientCpStatOverFd(allocator, sds.fd, sr.path)) |ss| {
                size_hint = ss.size;
                if (update_only) {
                    if (client.openDaemonStreamWithCap(allocator, sock, dr.peer, .shell, "cp")) |dds_val| {
                        var dds = dds_val;
                        defer dds.deinit(allocator);
                        if (link.clientCpStatOverFd(allocator, dds.fd, eff_dr_path)) |ds_st| {
                            if (ds_st.exists and ds_st.size == ss.size and ds_st.mtime >= ss.mtime) {
                                if (json_out) {
                                    emitCpJsonSummary(allocator, 0, 0, 0);
                                } else {
                                    ui.printOk(allocator, "unchanged (skipped) {s}:{s}", .{ dr.peer, eff_dr_path });
                                }
                                return;
                            }
                        } else |_| {}
                    } else |_| {}
                }
            } else |_| {}
        } else |_| {}
        var s_stream = try client.openDaemonStreamWithCap(allocator, sock, sr.peer, .shell, "cp");
        defer s_stream.deinit(allocator);
        var d_stream = try client.openDaemonStreamWithCap(allocator, sock, dr.peer, .shell, "cp");
        defer d_stream.deinit(allocator);
        const bytes = try link.clientCpRelayOverFd(allocator, s_stream.fd, sr.path, d_stream.fd, eff_dr_path, 0o644, .{
            .label = "relay",
            .json_progress = json_out,
            .file_label = sr.path,
            .total_hint = size_hint,
            .timeout_ms = timeout_ms,
        });
        const elapsed: u64 = @intCast(@max(0, compat.nowMs() - start));
        if (json_out) {
            emitCpJsonSummary(allocator, bytes, 1, elapsed);
        } else {
            ui.printOk(allocator, "relayed {s}{s}{s} {s}:{s} {s}→{s} {s}:{s}  {s}({d}ms){s}", .{
                st.ok(),    ui.formatBytes(&sz_buf, bytes), st.reset(),
                sr.peer,    sr.path,                        st.info(),
                st.reset(), dr.peer,                        eff_dr_path,
                st.mute(),  elapsed,                        st.reset(),
            });
        }
        return;
    }

    if (dst_remote) |dr| {
        const peer_q = dr.peer;
        const remote_path = dr.path;
        const start = compat.nowMs();
        if (recursive and compat.dirExists(src)) {
            var rels: std.ArrayList([]u8) = .empty;
            defer {
                for (rels.items) |r| allocator.free(r);
                rels.deinit(allocator);
            }
            try collectLocalFiles(allocator, src, "", &rels);
            var total_expected: u64 = 0;
            for (rels.items) |rel| {
                const lpath = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ src, rel });
                defer allocator.free(lpath);
                if (compat.lstatPath(lpath)) |lst| total_expected += lst.size;
            }
            var next_idx = std.atomic.Value(usize).init(0);
            var total_bytes_a = std.atomic.Value(u64).init(0);
            var pushed_count_a = std.atomic.Value(usize).init(0);
            var skipped_count_a = std.atomic.Value(usize).init(0);
            var failed_a = std.atomic.Value(bool).init(false);

            const PushWorker = struct {
                sock: []const u8,
                peer: []const u8,
                src: []const u8,
                remote_path: []const u8,
                rels: []const []u8,
                update_only: bool,
                json_out: bool,
                total_expected: u64,
                timeout_ms: u32,
                next_idx: *std.atomic.Value(usize),
                total_bytes: *std.atomic.Value(u64),
                pushed_count: *std.atomic.Value(usize),
                skipped_count: *std.atomic.Value(usize),
                failed: *std.atomic.Value(bool),

                fn run(self: *@This()) void {
                    const alloc = std.heap.c_allocator;
                    while (!self.failed.load(.acquire)) {
                        const fi = self.next_idx.fetchAdd(1, .acq_rel);
                        if (fi >= self.rels.len) break;
                        const rel = self.rels[fi];
                        const lpath = std.fmt.allocPrint(alloc, "{s}/{s}", .{ self.src, rel }) catch {
                            self.failed.store(true, .release);
                            return;
                        };
                        defer alloc.free(lpath);
                        const rpath = std.fmt.allocPrint(alloc, "{s}/{s}", .{ self.remote_path, rel }) catch {
                            self.failed.store(true, .release);
                            return;
                        };
                        defer alloc.free(rpath);
                        if (self.update_only) {
                            if (compat.lstatPath(lpath)) |lst| {
                                if (client.openDaemonStreamWithCap(alloc, self.sock, self.peer, .shell, "cp")) |sds_val| {
                                    var sds = sds_val;
                                    defer sds.deinit(alloc);
                                    if (link.clientCpStatOverFd(alloc, sds.fd, rpath)) |rst| {
                                        if (rst.exists and rst.size == lst.size and rst.mtime >= lst.mtime_sec) {
                                            _ = self.skipped_count.fetchAdd(1, .acq_rel);
                                            continue;
                                        }
                                    } else |_| {}
                                } else |_| {}
                            }
                        }
                        var ds = client.openDaemonStreamWithCap(alloc, self.sock, self.peer, .shell, "cp") catch {
                            self.failed.store(true, .release);
                            return;
                        };
                        defer ds.deinit(alloc);
                        const b = link.clientCpPushOverFdExt(alloc, ds.fd, lpath, rpath, .{
                            .label = "push",
                            .json_progress = false,
                            .file_label = rel,
                            .timeout_ms = self.timeout_ms,
                        }) catch {
                            self.failed.store(true, .release);
                            return;
                        };
                        const done_now = self.total_bytes.fetchAdd(b, .acq_rel) + b;
                        const files_now = self.pushed_count.fetchAdd(1, .acq_rel) + 1;
                        if (self.json_out) {
                            link.emitAggregateJsonProgress(alloc, done_now, self.total_expected, files_now, self.rels.len, rel);
                        }
                    }
                }
            };

            var pw = PushWorker{
                .sock = sock,
                .peer = peer_q,
                .src = src,
                .remote_path = remote_path,
                .rels = rels.items,
                .update_only = update_only,
                .json_out = json_out,
                .total_expected = total_expected,
                .timeout_ms = timeout_ms,
                .next_idx = &next_idx,
                .total_bytes = &total_bytes_a,
                .pushed_count = &pushed_count_a,
                .skipped_count = &skipped_count_a,
                .failed = &failed_a,
            };
            const workers_n = @min(concurrency, @max(@as(usize, 1), rels.items.len));
            {
                var threads: std.ArrayList(std.Thread) = .empty;
                try threads.ensureTotalCapacity(allocator, workers_n);
                defer {
                    for (threads.items) |th| th.join();
                    threads.deinit(allocator);
                }
                for (0..workers_n) |_| {
                    threads.appendAssumeCapacity(try std.Thread.spawn(.{}, PushWorker.run, .{&pw}));
                }
            }
            if (failed_a.load(.acquire)) return error.RemoteCpFailed;
            const total_bytes = total_bytes_a.load(.acquire);
            const pushed_count = pushed_count_a.load(.acquire);
            const skipped_count = skipped_count_a.load(.acquire);
            const elapsed: u64 = @intCast(@max(0, compat.nowMs() - start));
            if (json_out) {
                emitCpJsonSummary(allocator, total_bytes, pushed_count, elapsed);
            } else if (skipped_count > 0) {
                ui.printOk(allocator, "pushed {d} files ({d} unchanged skipped, {s}{s}{s}) {s}→{s} {s}{s}{s}:{s}  {s}({d}ms){s}", .{
                    pushed_count, skipped_count, st.ok(),   ui.formatBytes(&sz_buf, total_bytes), st.reset(),
                    st.info(),    st.reset(),    st.bold(), peer_q,                               st.reset(),
                    remote_path,  st.mute(),     elapsed,   st.reset(),
                });
            } else {
                ui.printOk(allocator, "pushed {d} files ({s}{s}{s}) {s}→{s} {s}{s}{s}:{s}  {s}({d}ms){s}", .{
                    pushed_count, st.ok(),     ui.formatBytes(&sz_buf, total_bytes), st.reset(),
                    st.info(),    st.reset(),  st.bold(),                            peer_q,
                    st.reset(),   remote_path, st.mute(),                            elapsed,
                    st.reset(),
                });
            }
            return;
        }
        const eff_remote_owned: ?[]u8 = if (!std.mem.eql(u8, src, "-") and remoteIsDir(allocator, sock, peer_q, remote_path))
            try std.fmt.allocPrint(allocator, "{s}/{s}", .{ std.mem.trimEnd(u8, remote_path, "/"), std.fs.path.basename(src) })
        else
            null;
        defer if (eff_remote_owned) |ro| allocator.free(ro);
        const eff_remote_path = eff_remote_owned orelse remote_path;
        if (update_only and !std.mem.eql(u8, src, "-")) {
            if (compat.lstatPath(src)) |lst| {
                if (client.openDaemonStreamWithCap(allocator, sock, peer_q, .shell, "cp")) |sds_val| {
                    var sds = sds_val;
                    defer sds.deinit(allocator);
                    if (link.clientCpStatOverFd(allocator, sds.fd, eff_remote_path)) |rst| {
                        if (rst.exists and rst.size == lst.size and rst.mtime >= lst.mtime_sec) {
                            if (json_out) {
                                emitCpJsonSummary(allocator, 0, 0, 0);
                            } else {
                                ui.printOk(allocator, "unchanged (skipped) {s}:{s}", .{ peer_q, eff_remote_path });
                            }
                            return;
                        }
                    } else |_| {}
                } else |_| {}
            }
        }
        if (!std.mem.eql(u8, src, "-") and (concurrency > 1 or resume_transfer)) {
            if (compat.lstatPath(src)) |lst| {
                if (lst.isReg() and lst.size >= STRIPE_THRESHOLD_BYTES) {
                    const mode: u32 = if ((lst.perm() & 0o777) != 0) lst.perm() & 0o777 else 0o644;
                    if (stripedPushFile(allocator, sock, peer_q, src, eff_remote_path, lst.size, mode, concurrency, json_out, timeout_ms)) |bytes| {
                        const elapsed: u64 = @intCast(@max(0, compat.nowMs() - start));
                        if (json_out) {
                            emitCpJsonSummary(allocator, bytes, 1, elapsed);
                        } else {
                            ui.printOk(allocator, "pushed {s}{s}{s} ({d}x striped) {s}→{s} {s}{s}{s}:{s}  {s}({d}ms){s}", .{
                                st.ok(),         ui.formatBytes(&sz_buf, bytes), st.reset(),
                                concurrency,     st.info(),                      st.reset(),
                                st.bold(),       peer_q,                         st.reset(),
                                eff_remote_path, st.mute(),                      elapsed,
                                st.reset(),
                            });
                        }
                        return;
                    } else |err| {
                        if (err != error.DaemonNotRunning) return err;
                    }
                }
            }
        }
        if (client.openDaemonStreamWithCap(allocator, sock, peer_q, .shell, "cp")) |ds_val| {
            var ds = ds_val;
            defer ds.deinit(allocator);
            const bytes = try link.clientCpPushOverFdExt(allocator, ds.fd, src, eff_remote_path, .{
                .label = "push",
                .json_progress = json_out,
                .file_label = src,
                .timeout_ms = timeout_ms,
            });
            const elapsed: u64 = @intCast(@max(0, compat.nowMs() - start));
            if (json_out) {
                emitCpJsonSummary(allocator, bytes, 1, elapsed);
            } else {
                ui.printOk(allocator, "pushed {s}{s}{s} {s}→{s} {s}{s}{s}:{s}  {s}({d}ms){s}", .{
                    st.ok(),         ui.formatBytes(&sz_buf, bytes), st.reset(),
                    st.info(),       st.reset(),                     st.bold(),
                    peer_q,          st.reset(),                     eff_remote_path,
                    st.mute(),       elapsed,                        st.reset(),
                });
            }
            return;
        } else |err| {
            if (err != error.DaemonNotRunning) return err;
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
        var mgr = try peer_mgr.PeerManager.init(allocator, &id, &rt.config, &roster, &invites, "0.0.0.0:0");
        defer mgr.deinit();

        var target = try resolvePeerEndpoint(allocator, &roster, peer_q);
        defer target.deinit(allocator);
        const sess = try mgr.dialExpected(target.endpoint, target.did, null, 5000);
        const bytes = try link.clientCpPush(allocator, &mgr, sess, src, remote_path, timeout_ms);
        const elapsed: u64 = @intCast(@max(0, compat.nowMs() - start));
        if (json_out) {
            emitCpJsonSummary(allocator, bytes, 1, elapsed);
        } else {
            ui.printOk(allocator, "pushed {s}{s}{s} {s}→{s} {s}{s}{s}:{s}  {s}({d}ms){s}", .{
                st.ok(),     ui.formatBytes(&sz_buf, bytes), st.reset(),
                st.info(),   st.reset(),                     st.bold(),
                target.name, st.reset(),                     remote_path,
                st.mute(),   elapsed,                        st.reset(),
            });
        }
    } else if (src_remote) |sr| {
        const peer_q = sr.peer;
        const remote_path = sr.path;
        const start = compat.nowMs();
        const src_stat: ?link.CpStatResult = if (recursive or update_only or json_out or resume_transfer or concurrency > 1 or (posix.tcgetattr(posix.STDERR_FILENO) catch null) != null)
            remoteStat(allocator, sock, peer_q, remote_path)
        else
            null;
        if (recursive and src_stat != null and src_stat.?.exists and src_stat.?.kind == .dir) {
            const clean_dst = std.mem.trimEnd(u8, dst, "/");
            if (clean_dst.len == 0) return error.InvalidPath;
            if (compat.lstatPath(clean_dst)) |dst_st| {
                if (dst_st.isLink()) return error.AccessDenied;
            }
            try compat.mkdirpNoFollow(clean_dst);
            var list_res = tryDaemonExec(allocator, sock, peer_q, remote_path, "find . -type f -print0", timeout_ms) orelse return error.RemoteCpFailed;
            defer list_res.deinit(allocator);
            if (list_res.exit_code != 0) return error.RemoteCpFailed;
            if (list_res.stdout.len > 512 * 1024) return error.TooManyFiles;
            var rels: std.ArrayList([]u8) = .empty;
            defer {
                for (rels.items) |r| allocator.free(r);
                rels.deinit(allocator);
            }
            var entries_seen: usize = 0;
            var it = std.mem.splitScalar(u8, list_res.stdout, 0);
            while (it.next()) |raw_rel| {
                entries_seen += 1;
                if (entries_seen > 4096) return error.TooManyFiles;
                const rel = if (std.mem.startsWith(u8, raw_rel, "./")) raw_rel[2..] else raw_rel;
                if (!isSafeRelativePath(rel)) continue;
                if (hasSymlinkSegment(allocator, clean_dst, rel)) continue;
                const lpath_chk = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ clean_dst, rel });
                defer allocator.free(lpath_chk);
                if (link.isForbiddenLocalCpPath(allocator, lpath_chk)) continue;
                try rels.append(allocator, try allocator.dupe(u8, rel));
            }

            var next_idx = std.atomic.Value(usize).init(0);
            var total_bytes_a = std.atomic.Value(u64).init(0);
            var file_count_a = std.atomic.Value(usize).init(0);
            var skipped_count_a = std.atomic.Value(usize).init(0);
            var failed_a = std.atomic.Value(bool).init(false);

            const PullWorker = struct {
                sock: []const u8,
                peer: []const u8,
                remote_path: []const u8,
                clean_dst: []const u8,
                rels: []const []u8,
                update_only: bool,
                json_out: bool,
                timeout_ms: u32,
                next_idx: *std.atomic.Value(usize),
                total_bytes: *std.atomic.Value(u64),
                file_count: *std.atomic.Value(usize),
                skipped_count: *std.atomic.Value(usize),
                failed: *std.atomic.Value(bool),

                fn run(self: *@This()) void {
                    const alloc = std.heap.c_allocator;
                    while (!self.failed.load(.acquire)) {
                        const fi = self.next_idx.fetchAdd(1, .acq_rel);
                        if (fi >= self.rels.len) break;
                        const rel = self.rels[fi];
                        const rpath = std.fmt.allocPrint(alloc, "{s}/{s}", .{ self.remote_path, rel }) catch {
                            self.failed.store(true, .release);
                            return;
                        };
                        defer alloc.free(rpath);
                        const lpath = std.fmt.allocPrint(alloc, "{s}/{s}", .{ self.clean_dst, rel }) catch {
                            self.failed.store(true, .release);
                            return;
                        };
                        defer alloc.free(lpath);
                        const cur_total = self.total_bytes.load(.acquire);
                        if (cur_total >= link.ActiveShellStream.MAX_CP_BYTES) {
                            self.failed.store(true, .release);
                            return;
                        }
                        const rem_budget = link.ActiveShellStream.MAX_CP_BYTES - cur_total;
                        if (self.update_only) {
                            if (compat.lstatPath(lpath)) |lst| {
                                if (client.openDaemonStreamWithCap(alloc, self.sock, self.peer, .shell, "cp")) |sds_val| {
                                    var sds = sds_val;
                                    defer sds.deinit(alloc);
                                    if (link.clientCpStatOverFd(alloc, sds.fd, rpath)) |rst| {
                                        if (rst.exists and rst.size == lst.size and lst.mtime_sec >= rst.mtime) {
                                            _ = self.skipped_count.fetchAdd(1, .acq_rel);
                                            continue;
                                        }
                                    } else |_| {}
                                } else |_| {}
                            }
                        }
                        var ds = client.openDaemonStreamWithCap(alloc, self.sock, self.peer, .shell, "cp") catch {
                            self.failed.store(true, .release);
                            return;
                        };
                        defer ds.deinit(alloc);
                        const b = link.clientCpPullOverFdExt(alloc, ds.fd, rpath, lpath, .{
                            .label = "pull",
                            .json_progress = false,
                            .file_label = rel,
                            .timeout_ms = self.timeout_ms,
                            .max_bytes = rem_budget,
                        }) catch {
                            self.failed.store(true, .release);
                            return;
                        };
                        const done_now = self.total_bytes.fetchAdd(b, .acq_rel) + b;
                        const files_now = self.file_count.fetchAdd(1, .acq_rel) + 1;
                        if (self.json_out) {
                            link.emitAggregateJsonProgress(alloc, done_now, 0, files_now, self.rels.len, rel);
                        }
                    }
                }
            };

            var plw = PullWorker{
                .sock = sock,
                .peer = peer_q,
                .remote_path = remote_path,
                .clean_dst = clean_dst,
                .rels = rels.items,
                .update_only = update_only,
                .json_out = json_out,
                .timeout_ms = timeout_ms,
                .next_idx = &next_idx,
                .total_bytes = &total_bytes_a,
                .file_count = &file_count_a,
                .skipped_count = &skipped_count_a,
                .failed = &failed_a,
            };
            const workers_n = @min(concurrency, @max(@as(usize, 1), rels.items.len));
            {
                var threads: std.ArrayList(std.Thread) = .empty;
                try threads.ensureTotalCapacity(allocator, workers_n);
                defer {
                    for (threads.items) |th| th.join();
                    threads.deinit(allocator);
                }
                for (0..workers_n) |_| {
                    threads.appendAssumeCapacity(try std.Thread.spawn(.{}, PullWorker.run, .{&plw}));
                }
            }
            if (failed_a.load(.acquire)) return error.RemoteCpFailed;
            const total_bytes = total_bytes_a.load(.acquire);
            const file_count = file_count_a.load(.acquire);
            const skipped_count = skipped_count_a.load(.acquire);
            const elapsed: u64 = @intCast(@max(0, compat.nowMs() - start));
            if (json_out) {
                emitCpJsonSummary(allocator, total_bytes, file_count, elapsed);
            } else if (skipped_count > 0) {
                ui.printOk(allocator, "pulled {d} files ({d} unchanged skipped, {s}{s}{s}) {s}←{s} {s}{s}{s}:{s}  {s}({d}ms){s}", .{
                    file_count,  skipped_count, st.ok(),   ui.formatBytes(&sz_buf, total_bytes), st.reset(),
                    st.ok(),     st.reset(),    st.bold(), peer_q,                               st.reset(),
                    remote_path, st.mute(),     elapsed,   st.reset(),
                });
            } else {
                ui.printOk(allocator, "pulled {d} files ({s}{s}{s}) {s}←{s} {s}{s}{s}:{s}  {s}({d}ms){s}", .{
                    file_count, st.ok(),     ui.formatBytes(&sz_buf, total_bytes), st.reset(),
                    st.ok(),    st.reset(),  st.bold(),                            peer_q,
                    st.reset(), remote_path, st.mute(),                            elapsed,
                    st.reset(),
                });
            }
            return;
        }
        const eff_local_owned: ?[]u8 = if (!std.mem.eql(u8, dst, "-")) blk_ld: {
            const exp_d = try compat.expandTilde(allocator, dst);
            defer allocator.free(exp_d);
            const clean_d = std.mem.trimEnd(u8, exp_d, "/");
            if (clean_d.len > 0 and compat.dirExists(clean_d)) {
                break :blk_ld try std.fmt.allocPrint(allocator, "{s}/{s}", .{ clean_d, std.fs.path.basename(remote_path) });
            }
            break :blk_ld null;
        } else null;
        defer if (eff_local_owned) |lo| allocator.free(lo);
        const eff_dst = eff_local_owned orelse dst;
        if (!std.mem.eql(u8, eff_dst, "-")) {
            const clean_dst = std.mem.trimEnd(u8, eff_dst, "/");
            if (compat.lstatPath(clean_dst)) |dst_st| {
                if (dst_st.isLink()) return error.AccessDenied;
            }
            if (link.isForbiddenLocalCpPath(allocator, clean_dst)) return error.AccessDenied;
            if (update_only) {
                if (src_stat) |ss| {
                    if (ss.exists and ss.kind == .file) {
                        if (compat.lstatPath(clean_dst)) |dst_st| {
                            if (dst_st.isReg() and dst_st.size == ss.size and dst_st.mtime_sec >= ss.mtime) {
                                if (json_out) {
                                    emitCpJsonSummary(allocator, 0, 0, 0);
                                } else {
                                    ui.printOk(allocator, "unchanged (skipped) {s}", .{eff_dst});
                                }
                                return;
                            }
                        }
                    }
                }
            }
        }
        if (!std.mem.eql(u8, eff_dst, "-") and (concurrency > 1 or resume_transfer)) {
            const size_hint_s: u64 = if (src_stat) |ss| (if (ss.exists and ss.kind == .file) ss.size else 0) else 0;
            if (size_hint_s >= STRIPE_THRESHOLD_BYTES) {
                if (stripedPullFile(allocator, sock, peer_q, remote_path, eff_dst, size_hint_s, concurrency, resume_transfer, json_out, timeout_ms)) |bytes| {
                    const elapsed: u64 = @intCast(@max(0, compat.nowMs() - start));
                    if (json_out) {
                        emitCpJsonSummary(allocator, bytes, 1, elapsed);
                    } else {
                        ui.printOk(allocator, "pulled {s}{s}{s} ({d}x striped) {s}←{s} {s}{s}{s}:{s}  {s}({d}ms){s}", .{
                            st.ok(),     ui.formatBytes(&sz_buf, bytes), st.reset(),
                            concurrency, st.ok(),                        st.reset(),
                            st.bold(),   peer_q,                         st.reset(),
                            remote_path, st.mute(),                      elapsed,
                            st.reset(),
                        });
                    }
                    return;
                } else |err| {
                    if (err != error.DaemonNotRunning) return err;
                }
            }
        }
        if (client.openDaemonStreamWithCap(allocator, sock, peer_q, .shell, "cp")) |ds_val| {
            var ds = ds_val;
            defer ds.deinit(allocator);
            const size_hint: u64 = if (src_stat) |ss| (if (ss.exists and ss.kind == .file) ss.size else 0) else 0;
            const bytes = try link.clientCpPullOverFdExt(allocator, ds.fd, remote_path, eff_dst, .{
                .label = "pull",
                .json_progress = json_out,
                .file_label = remote_path,
                .total_hint = size_hint,
                .timeout_ms = timeout_ms,
            });
            const elapsed: u64 = @intCast(@max(0, compat.nowMs() - start));
            if (json_out and !std.mem.eql(u8, eff_dst, "-")) {
                emitCpJsonSummary(allocator, bytes, 1, elapsed);
            } else if (!std.mem.eql(u8, eff_dst, "-")) {
                ui.printOk(allocator, "pulled {s}{s}{s} {s}←{s} {s}{s}{s}:{s}  {s}({d}ms){s}", .{
                    st.ok(),   ui.formatBytes(&sz_buf, bytes), st.reset(),
                    st.ok(),   st.reset(),                     st.bold(),
                    peer_q,    st.reset(),                     remote_path,
                    st.mute(), elapsed,                        st.reset(),
                });
            }
            return;
        } else |err| {
            if (err != error.DaemonNotRunning) return err;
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
        var mgr = try peer_mgr.PeerManager.init(allocator, &id, &rt.config, &roster, &invites, "0.0.0.0:0");
        defer mgr.deinit();

        var target = try resolvePeerEndpoint(allocator, &roster, peer_q);
        defer target.deinit(allocator);
        const sess = try mgr.dialExpected(target.endpoint, target.did, null, 5000);
        const bytes = try link.clientCpPull(allocator, &mgr, sess, remote_path, eff_dst, timeout_ms);
        const elapsed: u64 = @intCast(@max(0, compat.nowMs() - start));
        if (json_out) {
            emitCpJsonSummary(allocator, bytes, 1, elapsed);
        } else {
            ui.printOk(allocator, "pulled {s}{s}{s} {s}←{s} {s}{s}{s}:{s}  {s}({d}ms){s}", .{
                st.ok(),     ui.formatBytes(&sz_buf, bytes), st.reset(),
                st.ok(),     st.reset(),                     st.bold(),
                target.name, st.reset(),                     remote_path,
                st.mute(),   elapsed,                        st.reset(),
            });
        }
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
            if (r.raw_out.len > 0) std.heap.c_allocator.free(r.raw_out);
            if (r.raw_path.len > 0) std.heap.c_allocator.free(r.raw_path);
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
            const alloc = std.heap.c_allocator;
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
    {
        var threads: std.ArrayList(std.Thread) = .empty;
        try threads.ensureTotalCapacity(allocator, targets.items.len);
        defer {
            for (threads.items) |th| th.join();
            threads.deinit(allocator);
        }
        for (targets.items, 0..) |name, i| {
            workers[i] = .{
                .name = name,
                .sock_path = sock,
                .cmd = facts_cmd,
                .timeout_ms = timeout_ms,
                .out = &results[i],
            };
            if (std.Thread.spawn(.{}, FactWorker.run, .{&workers[i]})) |th| {
                threads.appendAssumeCapacity(th);
            } else |_| {
                FactWorker.run(&workers[i]);
            }
        }
    }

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
        const safe_path = try sanitizeTerminalText(allocator, r.path, 32);
        defer allocator.free(safe_path);
        const path_c = if (r.ok)
            try std.fmt.allocPrint(allocator, "{s}● {s}{s}", .{ st.kindFg(ui.Style.pathKind(safe_path)), safe_path, st.reset() })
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

fn sanitizeMultilineTerminalOutput(allocator: std.mem.Allocator, raw: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.ensureTotalCapacity(allocator, raw.len);
    var i: usize = 0;
    while (i < raw.len) : (i += 1) {
        const c = raw[i];
        if (c == 0x1b) {
            if (i + 1 < raw.len) {
                const n = raw[i + 1];
                if (n == '[') {
                    i += 2;
                    while (i < raw.len and !(raw[i] >= 0x40 and raw[i] <= 0x7e)) : (i += 1) {}
                    continue;
                } else if (n == ']' or n == 'P' or n == '_' or n == '^') {
                    i += 2;
                    while (i < raw.len) : (i += 1) {
                        if (raw[i] == 0x07) break;
                        if (raw[i] == 0x1b and i + 1 < raw.len and raw[i + 1] == '\\') {
                            i += 1;
                            break;
                        }
                    }
                    continue;
                }
            }
            continue;
        }
        // Strip UTF-8 encoded C1 controls (U+0080..U+009F = 0xC2 0x80..0x9F).
        if (c == 0xC2 and i + 1 < raw.len and raw[i + 1] >= 0x80 and raw[i + 1] <= 0x9f) {
            i += 1;
            continue;
        }
        // Preserve valid multi-byte UTF-8 sequences intact (including continuation bytes in 0x80..0x9F).
        if (c >= 0xC2) {
            const seq_len: usize = if ((c & 0xE0) == 0xC0) 2 else if ((c & 0xF0) == 0xE0) 3 else if ((c & 0xF8) == 0xF0) 4 else 0;
            if (seq_len >= 2 and i + seq_len <= raw.len) {
                var valid_utf8 = true;
                for (raw[i + 1 .. i + seq_len]) |cb| {
                    if ((cb & 0xC0) != 0x80) {
                        valid_utf8 = false;
                        break;
                    }
                }
                if (valid_utf8) {
                    try out.appendSlice(allocator, raw[i .. i + seq_len]);
                    i += seq_len - 1;
                    continue;
                }
            }
            continue;
        }
        if (c == '\n' or c == '\t' or (c >= 0x20 and c < 0x7f)) {
            try out.append(allocator, c);
        }
    }
    return out.toOwnedSlice(allocator);
}

fn hasSymlinkSegment(allocator: std.mem.Allocator, dst: []const u8, rel: []const u8) bool {
    const clean_dst = std.mem.trimEnd(u8, dst, "/");
    if (clean_dst.len == 0) return true;
    if (compat.lstatPath(clean_dst)) |dst_st| {
        if (dst_st.isLink()) return true;
    }
    var cur: std.ArrayList(u8) = .empty;
    defer cur.deinit(allocator);
    cur.appendSlice(allocator, clean_dst) catch return true;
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
    var i: usize = 0;
    while (i < rel.len) : (i += 1) {
        const c = rel[i];
        if (c < 0x20 or c == 0x7f) return false;
        if (c == 0xC2 and i + 1 < rel.len and rel[i + 1] >= 0x80 and rel[i + 1] <= 0x9f) return false;
        if (c >= 0xC2) {
            const seq_len: usize = if ((c & 0xE0) == 0xC0) 2 else if ((c & 0xF0) == 0xE0) 3 else if ((c & 0xF8) == 0xF0) 4 else return false;
            if (i + seq_len > rel.len) return false;
            for (rel[i + 1 .. i + seq_len]) |cb| {
                if ((cb & 0xC0) != 0x80) return false;
            }
            i += seq_len - 1;
        } else if (c >= 0x80) {
            return false;
        }
    }
    var segs = std.mem.splitScalar(u8, rel, '/');
    while (segs.next()) |seg| {
        if (seg.len == 0 or std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")) return false;
    }
    return true;
}

test "splitRemoteSpec parses peer names, did:key targets, and rejects local paths" {
    const a = splitRemoteSpec("nova:/home/u/file.png").?;
    try std.testing.expectEqualStrings("nova", a.peer);
    try std.testing.expectEqualStrings("/home/u/file.png", a.path);

    const b = splitRemoteSpec("did:key:z6MkTestPeer123:/tmp/a:b.txt").?;
    try std.testing.expectEqualStrings("did:key:z6MkTestPeer123", b.peer);
    try std.testing.expectEqualStrings("/tmp/a:b.txt", b.path);

    try std.testing.expect(splitRemoteSpec("/tmp/foo:bar") == null);
    try std.testing.expect(splitRemoteSpec("./foo:bar") == null);
    try std.testing.expect(splitRemoteSpec("../foo:bar") == null);
    try std.testing.expect(splitRemoteSpec("~/foo:bar") == null);
    try std.testing.expect(splitRemoteSpec("localfile.txt") == null);
    try std.testing.expect(splitRemoteSpec("did:key:onlydid") == null);
    try std.testing.expect(splitRemoteSpec("nova:") == null);
}
