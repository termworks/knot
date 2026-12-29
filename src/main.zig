const std = @import("std");
const build_options = @import("build_options");

pub const libsafe = @import("libsafe");
pub const libfast = @import("libfast");
pub const libself = @import("libself");
pub const libmesh = @import("libmesh");
pub const libdice = @import("libdice");
pub const liblink = @import("liblink");
pub const libvoid = @import("libvoid");
pub const libflux = @import("libflux");
pub const libvine = @import("libvine");
pub const zlua = @import("zlua");

pub const compat = @import("core/compat.zig");
pub const epoll = @import("core/epoll.zig");
pub const paths = @import("core/paths.zig");
pub const ui = @import("core/ui.zig");
pub const qr = @import("core/qr.zig");
pub const cli = @import("core/cli.zig");
pub const config = @import("core/lua/config.zig");
pub const lua_runtime = @import("core/lua/runtime.zig");
pub const identity = @import("mesh/identity.zig");
pub const wire = @import("mesh/wire.zig");
pub const roster = @import("mesh/roster.zig");
pub const invite = @import("mesh/invite.zig");
pub const mesh_store = @import("mesh/mesh_store.zig");
pub const bridge = @import("mesh/bridge.zig");
pub const quic_session = @import("mesh/quic_session.zig");
pub const peer_mgr = @import("mesh/peer_mgr.zig");
pub const quic_v2_tests = @import("mesh/quic_v2_tests.zig");
pub const client = @import("cli/client.zig");
pub const daemon_cmd = @import("cli/daemon_cmd.zig");
pub const mesh_cmd = @import("cli/mesh_cmd.zig");
pub const privilege = @import("fleet/privilege.zig");
pub const predict = @import("fleet/predict.zig");
pub const ssp = @import("fleet/ssp.zig");
pub const link = @import("fleet/link.zig");
pub const dispatcher = @import("fleet/dispatcher.zig");
pub const sandbox = @import("broker/sandbox.zig");
pub const pipe = @import("broker/pipe.zig");
pub const fleet_cmd = @import("cli/fleet_cmd.zig");
pub const broker_cmd = @import("cli/broker_cmd.zig");
pub const relay = @import("mesh/relay.zig");
pub const ice = @import("mesh/ice.zig");
pub const share = @import("mesh/share.zig");
pub const forward = @import("proxy/forward.zig");
pub const socks5 = @import("proxy/socks5.zig");
pub const proxy_cmd = @import("cli/proxy_cmd.zig");
pub const share_cmd = @import("cli/share_cmd.zig");
pub const top_cmd = @import("cli/top_cmd.zig");
pub const help_cmd = @import("cli/help_cmd.zig");
pub const vpn_routes = @import("vpn/routes.zig");
pub const vpn_tun = @import("vpn/tun.zig");
pub const vpn_dns = @import("vpn/dns.zig");
pub const lua_rpc = @import("core/lua/rpc.zig");

pub fn main(init: std.process.Init.Minimal) !void {
    const ign_pipe = std.posix.Sigaction{
        .handler = .{ .handler = std.posix.SIG.IGN },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(std.posix.SIG.PIPE, &ign_pipe, null);

    var gpa = std.heap.DebugAllocator(.{}).init;
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    var raw_args: std.ArrayList([]const u8) = .empty;
    defer raw_args.deinit(allocator);
    var it = std.process.Args.Iterator.init(init.args);
    _ = it.skip();
    var saw_sep = false;
    while (it.next()) |arg| {
        if (!saw_sep and std.mem.eql(u8, arg, "--")) {
            saw_sep = true;
            try raw_args.append(allocator, arg);
            continue;
        }
        if (!saw_sep and std.mem.eql(u8, arg, "--no-color")) {
            ui.g_force_no_color = true;
            continue;
        }
        try raw_args.append(allocator, arg);
    }

    if (raw_args.items.len == 0) {
        help_cmd.printOverview(allocator);
        return;
    }

    const first = raw_args.items[0];
    const rest = raw_args.items[1..];

    if (std.mem.eql(u8, first, "-h") or std.mem.eql(u8, first, "--help")) {
        help_cmd.printOverview(allocator);
        return;
    }
    if (std.mem.eql(u8, first, "-V") or std.mem.eql(u8, first, "--version")) {
        const st = ui.Style.init();
        const b = ui.badge(allocator, st, build_options.version, .accent) catch {
            compat.printStdout(allocator, "knot {s}\n", .{build_options.version});
            return;
        };
        defer allocator.free(b);
        compat.printStdout(allocator, "{s}{s}◈ knot{s} {s}  {s}pure-QUIC mesh & byte-pipe broker{s}\n", .{
            st.accent(), st.bold(), st.reset(), b, st.mute(), st.reset(),
        });
        return;
    }

    // Drop file capabilities (e.g. CAP_NET_ADMIN) immediately for all non-daemon commands.
    const needs_caps = std.mem.eql(u8, first, "n") and rest.len > 0 and std.mem.eql(u8, rest[0], "run");
    if (!needs_caps) {
        compat.dropAllCaps();
    }

    dispatchRoot(allocator, raw_args.items, first, rest) catch |err| {
        reportCliError(allocator, first, err);
        std.process.exit(1);
    };
}

fn hasSeparator(args: []const []const u8) bool {
    for (args) |a| {
        if (std.mem.eql(u8, a, "--")) return true;
    }
    return false;
}

fn dispatchRoot(
    allocator: std.mem.Allocator,
    all_args: []const []const u8,
    first: []const u8,
    rest: []const []const u8,
) !void {
    if (std.mem.eql(u8, first, "_rpc")) return broker_cmd.handleRpc(allocator, rest);
    if (std.mem.eql(u8, first, "_complete")) return handleComplete(allocator, rest);

    if (help_cmd.findGroup(first)) |group| {
        if (rest.len == 0 or std.mem.eql(u8, rest[0], "-h") or std.mem.eql(u8, rest[0], "--help")) {
            help_cmd.printGroupHelp(allocator, group);
            return;
        }
        const sub = rest[0];
        const sub_rest = rest[1..];
        if (help_cmd.hasHelpFlag(sub_rest)) {
            if (help_cmd.findSubcommand(group, sub)) |sc| {
                help_cmd.printSubcommandHelp(allocator, group, sc);
                return;
            }
        }
        if (std.mem.eql(u8, first, "n")) return dispatchNode(allocator, group, sub, sub_rest);
        if (std.mem.eql(u8, first, "m")) return dispatchMesh(allocator, group, sub, sub_rest);
        if (std.mem.eql(u8, first, "w")) return dispatchWire(allocator, group, sub, sub_rest);
        if (std.mem.eql(u8, first, "p")) return dispatchPipe(allocator, group, sub, sub_rest);
    }

    // Parallel exec across all peers (or filtered by --tag) when no peer is given before `--`.
    if ((std.mem.eql(u8, first, "--") or first[0] == '-') and hasSeparator(all_args)) {
        return fleet_cmd.handleRun(allocator, all_args);
    }

    // Direct peer connection: `knot <peer>` (interactive PTY) or `knot <peer> -- <cmd...>`.
    if (tryResolveDirectPeer(allocator, first)) |peer_name| {
        defer allocator.free(peer_name);
        return fleet_cmd.handleShellForPeer(allocator, peer_name, rest);
    }

    ui.printErr(allocator, "unknown peer or command: {s}", .{first});
    if (trySuggestPeer(allocator, first)) |psug| {
        defer allocator.free(psug);
        ui.printHintStderr(allocator, "did you mean peer `knot {s}`?", .{psug});
    } else if (help_cmd.movedCommandHint(first)) |moved| {
        ui.printHintStderr(allocator, "moved to `{s}`  (top-level groups are `n`, `m`, `w`, `p`)", .{moved});
    } else {
        ui.printHintStderr(allocator, "run `knot -h` for commands (`n`, `m`, `w`, `p`) or `knot m ls` for peers", .{});
    }
    std.process.exit(2);
}

fn dispatchNode(allocator: std.mem.Allocator, group: *const help_cmd.GroupDoc, sub: []const u8, rest: []const []const u8) !void {
    if (std.mem.eql(u8, sub, "run")) return daemon_cmd.handleDaemon(allocator, rest);
    if (std.mem.eql(u8, sub, "status")) return daemon_cmd.handleStatus(allocator, rest);
    if (std.mem.eql(u8, sub, "key")) return daemon_cmd.handleKey(allocator, rest);
    if (std.mem.eql(u8, sub, "cloak")) return daemon_cmd.handleCloak(allocator, rest);
    if (std.mem.eql(u8, sub, "doctor")) return handleDoctor(allocator, rest);
    if (std.mem.eql(u8, sub, "logs")) return top_cmd.handleEvents(allocator, rest);
    if (std.mem.eql(u8, sub, "config")) return handleConfig(allocator, rest);
    reportUnknownSubcommand(allocator, group, sub);
}

fn dispatchMesh(allocator: std.mem.Allocator, group: *const help_cmd.GroupDoc, sub: []const u8, rest: []const []const u8) !void {
    if (std.mem.eql(u8, sub, "ls")) return mesh_cmd.handlePeers(allocator, rest);
    if (std.mem.eql(u8, sub, "net")) return mesh_cmd.handleNet(allocator, rest);
    if (std.mem.eql(u8, sub, "cap")) return mesh_cmd.handleCap(allocator, rest);
    if (std.mem.eql(u8, sub, "bridge")) return mesh_cmd.handleBridge(allocator, rest);
    if (std.mem.eql(u8, sub, "top")) return top_cmd.handleTop(allocator, rest);
    if (std.mem.eql(u8, sub, "invite")) return mesh_cmd.handleInvite(allocator, rest);
    if (std.mem.eql(u8, sub, "join")) return mesh_cmd.handleJoin(allocator, rest);
    if (std.mem.eql(u8, sub, "revoke")) return mesh_cmd.handleRevoke(allocator, rest);
    if (std.mem.eql(u8, sub, "allow")) return mesh_cmd.handleAllow(allocator, rest);
    if (std.mem.eql(u8, sub, "deny")) return mesh_cmd.handleDeny(allocator, rest);
    if (std.mem.eql(u8, sub, "policy")) return mesh_cmd.handlePolicy(allocator, rest);
    if (std.mem.eql(u8, sub, "group")) return mesh_cmd.handleGroup(allocator, rest);
    if (std.mem.eql(u8, sub, "relay")) return mesh_cmd.handleRelay(allocator, rest);
    if (std.mem.eql(u8, sub, "ping")) return mesh_cmd.handlePing(allocator, rest);
    if (std.mem.eql(u8, sub, "facts")) return fleet_cmd.handleFacts(allocator, rest);
    if (std.mem.eql(u8, sub, "acl")) return mesh_cmd.handleAcl(allocator, rest);
    reportUnknownSubcommand(allocator, group, sub);
}

fn dispatchWire(allocator: std.mem.Allocator, group: *const help_cmd.GroupDoc, sub: []const u8, rest: []const []const u8) !void {
    if (std.mem.eql(u8, sub, "vpn")) return handleVpn(allocator, rest);
    if (std.mem.eql(u8, sub, "tun")) return proxy_cmd.handleTunnel(allocator, rest);
    if (std.mem.eql(u8, sub, "proxy")) return proxy_cmd.handleProxy(allocator, rest);
    reportUnknownSubcommand(allocator, group, sub);
}

fn dispatchPipe(allocator: std.mem.Allocator, group: *const help_cmd.GroupDoc, sub: []const u8, rest: []const []const u8) !void {
    if (std.mem.eql(u8, sub, "open")) return broker_cmd.handlePipe(allocator, rest);
    if (std.mem.eql(u8, sub, "ls")) return broker_cmd.handlePipeList(allocator, rest);
    if (std.mem.eql(u8, sub, "cp")) return fleet_cmd.handleCp(allocator, rest);
    if (std.mem.eql(u8, sub, "nc")) return share_cmd.handleNc(allocator, rest);
    if (std.mem.eql(u8, sub, "share")) return share_cmd.handleShare(allocator, rest);
    reportUnknownSubcommand(allocator, group, sub);
}

fn handleVpn(allocator: std.mem.Allocator, args: []const []const u8) !void {
    if (args.len == 0) {
        if (help_cmd.findGroup("w")) |g| {
            if (help_cmd.findSubcommand(g, "vpn")) |sc| {
                help_cmd.printSubcommandHelp(allocator, g, sc);
                return;
            }
        }
        return;
    }
    const sub = args[0];
    const rest = args[1..];
    if (std.mem.eql(u8, sub, "up")) return daemon_cmd.handleUpDown(allocator, rest, true);
    if (std.mem.eql(u8, sub, "down")) return daemon_cmd.handleUpDown(allocator, rest, false);
    if (std.mem.eql(u8, sub, "exit")) return daemon_cmd.handleExitNode(allocator, rest);
    ui.printErr(allocator, "unknown vpn subcommand: {s} (expected up, down, or exit)", .{sub});
    ui.printHintStderr(allocator, "run `knot w vpn -h` for usage", .{});
    std.process.exit(2);
}

fn reportUnknownSubcommand(allocator: std.mem.Allocator, group: *const help_cmd.GroupDoc, sub: []const u8) noreturn {
    ui.printErr(allocator, "unknown `{s}` ({s}) subcommand: {s}", .{ group.key, group.title, sub });
    if (help_cmd.suggestSubcommand(group, sub)) |sug| {
        ui.printHintStderr(allocator, "did you mean `knot {s} {s}`?", .{ group.key, sug });
    } else {
        ui.printHintStderr(allocator, "run `knot {s} -h` to list available subcommands", .{group.key});
    }
    std.process.exit(2);
}

fn tryResolveDirectPeer(allocator: std.mem.Allocator, query: []const u8) ?[]u8 {
    if (query.len == 0 or query[0] == '-') return null;
    var p = paths.Paths.resolve(allocator, false) catch return null;
    defer p.deinit();
    const sock = p.socketFile() catch return null;
    defer allocator.free(sock);

    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(allocator);
    req.appendSlice(allocator, "{\"call\":\"peer\",\"arg\":") catch return null;
    wire.jsonEscapeAppend(allocator, &req, query) catch return null;
    req.append(allocator, '}') catch return null;

    if (client.callDaemon(allocator, sock, req.items)) |resp| {
        defer allocator.free(resp);
        const j = std.json.parseFromSlice(std.json.Value, allocator, resp, .{}) catch return null;
        defer j.deinit();
        if (j.value == .object) if (j.value.object.get("result")) |rv| if (rv == .array and rv.array.items.len > 0 and rv.array.items[0] == .object) {
            const obj = rv.array.items[0].object;
            if (obj.get("is_self")) |sv| if (sv == .bool and sv.bool) return null;
            if (std.mem.indexOfScalar(u8, query, '@') != null or std.mem.indexOfScalar(u8, query, '/') != null) {
                return allocator.dupe(u8, query) catch null;
            }
            if (obj.get("name")) |nv| if (nv == .string) return allocator.dupe(u8, nv.string) catch null;
        };
    } else |_| {}

    const rp = p.rosterLockFile() catch return null;
    defer allocator.free(rp);
    if (compat.fileExists(rp)) {
        var r = roster.Roster.loadOrInit(allocator, rp, "") catch return null;
        defer r.deinit();
        if (r.findPeer(query)) |peer| {
            if (peer.isActive(compat.nowSec())) return allocator.dupe(u8, peer.name) catch null;
        }
    }
    return null;
}

fn trySuggestPeer(allocator: std.mem.Allocator, query: []const u8) ?[]u8 {
    var p = paths.Paths.resolve(allocator, false) catch return null;
    defer p.deinit();
    const rp = p.rosterLockFile() catch return null;
    defer allocator.free(rp);
    if (!compat.fileExists(rp)) return null;
    var r = roster.Roster.loadOrInit(allocator, rp, "") catch return null;
    defer r.deinit();
    if (r.suggestPeer(query)) |sug| return allocator.dupe(u8, sug) catch null;
    return null;
}

fn handleComplete(allocator: std.mem.Allocator, args: []const []const u8) !void {
    const kind = if (args.len > 0) args[0] else "groups";
    if (std.mem.eql(u8, kind, "groups") or std.mem.eql(u8, kind, "commands")) {
        for (help_cmd.ALL_GROUPS) |g| {
            compat.printStdout(allocator, "{s}\n", .{g.key});
        }
        return;
    }
    if (std.mem.eql(u8, kind, "subcommands")) {
        if (args.len > 1) {
            if (help_cmd.findGroup(args[1])) |g| {
                for (g.subcommands) |sc| {
                    compat.printStdout(allocator, "{s}\n", .{sc.name});
                }
            }
        }
        return;
    }

    var p = try paths.Paths.resolve(allocator, false);
    defer p.deinit();

    if (std.mem.eql(u8, kind, "peers") or std.mem.eql(u8, kind, "peers-colon")) {
        const suffix: []const u8 = if (std.mem.eql(u8, kind, "peers-colon")) ":" else "";
        const sock = try p.socketFile();
        defer allocator.free(sock);
        if (client.callDaemon(allocator, sock, "{\"call\":\"peers\"}")) |resp| {
            defer allocator.free(resp);
            const j = std.json.parseFromSlice(std.json.Value, allocator, resp, .{}) catch return;
            defer j.deinit();
            if (j.value == .object) if (j.value.object.get("result")) |rv| if (rv == .array and rv.array.items.len > 0 and rv.array.items[0] == .array) {
                for (rv.array.items[0].array.items) |it| {
                    if (it != .object) continue;
                    if (it.object.get("is_self")) |sv| if (sv == .bool and sv.bool) continue;
                    const st_s = if (it.object.get("status")) |v| (if (v == .string) v.string else "") else "";
                    const exp = if (it.object.get("expired")) |v| (v == .bool and v.bool) else false;
                    if (!std.mem.eql(u8, st_s, "trusted") or exp) continue;
                    if (it.object.get("name")) |nv| if (nv == .string) {
                        compat.printStdout(allocator, "{s}{s}\n", .{ nv.string, suffix });
                    };
                }
                return;
            };
        } else |_| {}

        const rp = try p.rosterLockFile();
        defer allocator.free(rp);
        if (compat.fileExists(rp)) {
            var r = try roster.Roster.loadOrInit(allocator, rp, "");
            defer r.deinit();
            const now_sec = compat.nowSec();
            for (r.peers.items) |peer| {
                if (peer.isActive(now_sec)) compat.printStdout(allocator, "{s}{s}\n", .{ peer.name, suffix });
            }
        }
        return;
    }

    if (std.mem.eql(u8, kind, "tools") or std.mem.eql(u8, kind, "tunnels")) {
        var rt = try lua_runtime.LuaRuntime.init(allocator, &p, null);
        defer rt.deinit();
        if (std.mem.eql(u8, kind, "tools")) {
            for (rt.config.tools.items) |t| compat.printStdout(allocator, "{s}\n", .{t.name});
        } else {
            for (rt.config.tunnels.items) |t| compat.printStdout(allocator, "{s}\n", .{t.name});
            const sub = [_][]const u8{"peers"};
            try handleComplete(allocator, &sub);
        }
    }
}

fn reportCliError(allocator: std.mem.Allocator, cmd: []const u8, err: anyerror) void {
    switch (err) {
        error.MissingOptionValue => {
            ui.printErr(allocator, "missing value for option in `knot {s}`", .{cmd});
            ui.printHintStderr(allocator, "run `knot -h` to see option usage", .{});
        },
        error.PeerEndpointUnknown, error.PeerNotFound => {
            ui.printErr(allocator, "peer not found or no endpoint known", .{});
            ui.printHintStderr(allocator, "run `knot m ls` to inspect your roster", .{});
        },
        error.PeerOffline => {
            ui.printErr(allocator, "peer is offline or unreachable", .{});
            ui.printHintStderr(allocator, "check `knot m ls` or run `knot m ping <peer>`", .{});
        },
        error.DialTimeout, error.PingTimeout => {
            ui.printErr(allocator, "QUIC handshake timed out", .{});
            ui.printHintStderr(allocator, "verify the remote knot daemon is running and UDP/relay is reachable", .{});
        },
        error.PeerRevoked => {
            ui.printErr(allocator, "peer trust revoked or lease expired", .{});
            ui.printHintStderr(allocator, "issue a new invite with `knot m invite --for 3d` to renew access", .{});
        },
        error.PeerUntrusted => {
            ui.printErr(allocator, "peer is not in the trusted roster", .{});
            ui.printHintStderr(allocator, "pair the nodes with `knot m invite` and `knot m join` first", .{});
        },
        error.InviteRejected => {
            ui.printErr(allocator, "invite token rejected (already redeemed or expired)", .{});
            ui.printHintStderr(allocator, "mint a fresh one-time invite with `knot m invite`", .{});
        },
        error.PermissionDenied => {
            ui.printErr(allocator, "permission denied", .{});
            ui.printHintStderr(allocator, "for knot0 L3 TUN without root, run: sudo setcap cap_net_admin+ep ~/.local/bin/knot", .{});
        },
        error.InvalidInviteUri, error.InvalidInviteSignature => {
            ui.printErr(allocator, "invalid or expired invite URI ({s})", .{@errorName(err)});
            ui.printHintStderr(allocator, "ask the inviter for a fresh `knot m invite` token", .{});
        },
        error.InvalidShareUri, error.InvalidShareToken => {
            ui.printErr(allocator, "invalid share URI ({s})", .{@errorName(err)});
            ui.printHintStderr(allocator, "ask the host for a fresh `knot p share serve` or `knot p nc -l` token", .{});
        },
        error.ShareExpired => {
            ui.printErr(allocator, "share token has expired", .{});
            ui.printHintStderr(allocator, "ask the host to start a new `knot p share serve`", .{});
        },
        error.ShareRejected => {
            ui.printErr(allocator, "share token rejected (already consumed or invalid)", .{});
            ui.printHintStderr(allocator, "one-time (--once) shares accept only a single guest connection", .{});
        },
        else => {
            ui.printErr(allocator, "`knot {s}` failed: {s}", .{ cmd, @errorName(err) });
            ui.printHintStderr(allocator, "run `knot -h` or `knot n doctor` for diagnostics", .{});
        },
    }
}

fn auditFilePerms(allocator: std.mem.Allocator, st: ui.Style, label: []const u8, path: []const u8, expect_dir: bool, allow_group: bool, warnings: *usize) void {
    const info = compat.lstatPath(path) orelse return;
    if (info.isLink()) {
        warnings.* += 1;
        compat.printStdout(allocator, "  {s}!{s} {s:<12} {s}symlink detected ({s}){s}\n", .{
            st.warn(), st.reset(), label, st.warn(), path, st.reset(),
        });
        return;
    }
    const my_uid = compat.getUid();
    if (info.uid != my_uid and info.uid != 0) {
        warnings.* += 1;
        compat.printStdout(allocator, "  {s}!{s} {s:<12} {s}owned by uid {d} (expected {d}): {s}{s}\n", .{
            st.warn(), st.reset(), label, st.warn(), info.uid, my_uid, path, st.reset(),
        });
    }
    const perm = info.perm();
    const mask: u32 = if (allow_group) 0o007 else 0o077;
    if (expect_dir and (perm & mask) != 0) {
        warnings.* += 1;
        compat.printStdout(allocator, "  {s}!{s} {s:<12} {s}mode {o:0>4} too open (expect {s}): {s}{s}\n", .{
            st.warn(), st.reset(), label, st.warn(), perm, if (allow_group) "0750" else "0700", path, st.reset(),
        });
    } else if (!expect_dir and (perm & mask) != 0) {
        warnings.* += 1;
        compat.printStdout(allocator, "  {s}!{s} {s:<12} {s}mode {o:0>4} too open (expect {s}): {s}{s}\n", .{
            st.warn(), st.reset(), label, st.warn(), perm, if (allow_group) "0660" else "0600", path, st.reset(),
        });
    }
}

fn auditConfigPerms(allocator: std.mem.Allocator, st: ui.Style, path: []const u8, warnings: *usize) void {
    const info = compat.lstatPath(path) orelse return;
    if (info.isLink()) {
        warnings.* += 1;
        compat.printStdout(allocator, "  {s}!{s} {s:<12} {s}config is a symlink ({s}){s}\n", .{
            st.warn(), st.reset(), "cfg perms", st.warn(), path, st.reset(),
        });
        return;
    }
    const my_uid = compat.getUid();
    if (info.uid != my_uid and info.uid != 0) {
        warnings.* += 1;
        compat.printStdout(allocator, "  {s}!{s} {s:<12} {s}config owned by uid {d}: {s}{s}\n", .{
            st.warn(), st.reset(), "cfg owner", st.warn(), info.uid, path, st.reset(),
        });
    }
    if ((info.perm() & 0o022) != 0) {
        warnings.* += 1;
        compat.printStdout(allocator, "  {s}!{s} {s:<12} {s}config writable by group/other ({o:0>4}): {s}{s}\n", .{
            st.warn(), st.reset(), "cfg perms", st.warn(), info.perm(), path, st.reset(),
        });
    }
}

fn handleDoctor(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{"config"});
    defer parsed.deinit();

    const is_system = parsed.hasFlag("system");
    var p = try paths.Paths.resolve(allocator, is_system);
    defer p.deinit();

    ui.printHeadingBadge(
        allocator,
        "knot n doctor",
        if (is_system) "system" else "userspace",
        if (is_system) .warn else .info,
        "node & security diagnostics",
    );
    ui.printRule(allocator, 68);

    const st = ui.Style.init();
    var warnings: usize = 0;

    if (compat.getUid() == 0) {
        warnings += 1;
        compat.printStdout(allocator, "  {s}!{s} {s:<12} {s}running as root (prefer dedicated `knot` user or --userspace){s}\n", .{
            st.warn(), st.reset(), "privilege", st.warn(), st.reset(),
        });
    }
    if (compat.getenv("HOME") == null) {
        warnings += 1;
        compat.printStdout(allocator, "  {s}!{s} {s:<12} {s}HOME environment variable is unset{s}\n", .{
            st.warn(), st.reset(), "env home", st.warn(), st.reset(),
        });
    }

    const key_path = try p.nodeKeyFile();
    defer allocator.free(key_path);
    const has_key = compat.fileExists(key_path);
    if (!has_key) {
        compat.printStdout(allocator, "  {s}●{s} {s:<12} {s}not initialized yet{s}  {s}(created on first `knot n run`){s}\n", .{
            st.info(), st.reset(), "identity", st.info(), st.reset(), st.mute(), st.reset(),
        });
    } else if (identity.NodeIdentity.loadOrCreate(allocator, &p)) |id_val| {
        var id = id_val;
        defer id.deinit();
        var did_buf: [40]u8 = undefined;
        compat.printStdout(allocator, "  {s}✓{s} {s:<12} {s}{s}{s}  {s}({s}){s}\n", .{
            st.ok(), st.reset(), "identity", st.accent(), ui.shortenDid(&did_buf, id.did), st.reset(), st.info(), id.overlayIpv4Str(), st.reset(),
        });
        compat.printStdout(allocator, "  {s}✓{s} {s:<12} {s}{s}{s}\n", .{
            st.ok(), st.reset(), "pq crypto", st.ok(), identity.PQ_SUITE_NAME, st.reset(),
        });
        auditFilePerms(allocator, st, "key perms", key_path, false, false, &warnings);

        const rp = try p.rosterLockFile();
        defer allocator.free(rp);
        auditFilePerms(allocator, st, "roster perm", rp, false, false, &warnings);
        if (roster.Roster.loadOrInit(allocator, rp, id.did)) |r_val| {
            var r = r_val;
            defer r.deinit();
            const now_sec = compat.nowSec();
            var active: usize = 0;
            var expired: usize = 0;
            var revoked: usize = 0;
            var admins: usize = 0;
            var unpinned: usize = 0;
            for (r.peers.items) |peer| {
                if (peer.status == .revoked) {
                    revoked += 1;
                } else if (peer.isExpired(now_sec)) {
                    expired += 1;
                } else {
                    active += 1;
                    if (peer.role == .admin) admins += 1;
                    if (peer.pq_pub == null) unpinned += 1;
                }
            }
            compat.printStdout(allocator, "  {s}✓{s} {s:<12} {s}{d} active{s} ({d} admin), {s}{d} expired{s}, {s}{d} revoked{s}\n", .{
                st.ok(), st.reset(), "roster", st.ok(), active, st.reset(), admins, st.warn(), expired, st.reset(), st.mute(), revoked, st.reset(),
            });
            if (unpinned > 0) {
                warnings += 1;
                compat.printStdout(allocator, "  {s}!{s} {s:<12} {s}{d} active peer(s) missing ML-DSA-65 pin (will fail closed){s}\n", .{
                    st.warn(), st.reset(), "pq pinning", st.warn(), unpinned, st.reset(),
                });
            }
        } else |err| {
            warnings += 1;
            compat.printStdout(allocator, "  {s}!{s} {s:<12} {s}unreadable ({s}){s}\n", .{
                st.warn(), st.reset(), "roster", st.warn(), @errorName(err), st.reset(),
            });
        }
    } else |err| {
        warnings += 1;
        compat.printStdout(allocator, "  {s}✗{s} {s:<12} {s}failed ({s}){s}\n", .{
            st.bad(), st.reset(), "identity", st.bad(), @errorName(err), st.reset(),
        });
    }

    const inv_path = try std.fmt.allocPrint(allocator, "{s}/invites.json", .{p.state_dir});
    defer allocator.free(inv_path);
    if (compat.fileExists(inv_path)) {
        auditFilePerms(allocator, st, "invite perm", inv_path, false, false, &warnings);
        if (invite.InviteStore.load(allocator, inv_path)) |iv_val| {
            var iv = iv_val;
            defer iv.deinit();
            iv.pruneExpired();
            if (iv.tokens.items.len > 0) {
                compat.printStdout(allocator, "  {s}●{s} {s:<12} {s}{d} active unredeemed invite(s){s}\n", .{
                    st.info(), st.reset(), "invites", st.info(), iv.tokens.items.len, st.reset(),
                });
            }
        } else |_| {}
    }

    const cfg_path = try p.userConfigFile();
    defer allocator.free(cfg_path);
    const has_cfg = compat.fileExists(cfg_path);
    if (parsed.getValue("config")) |explicit_cfg| {
        auditConfigPerms(allocator, st, explicit_cfg, &warnings);
    } else {
        if (compat.fileExists("/etc/knot/init.lua")) auditConfigPerms(allocator, st, "/etc/knot/init.lua", &warnings);
        if (has_cfg and !std.mem.eql(u8, cfg_path, "/etc/knot/init.lua")) auditConfigPerms(allocator, st, cfg_path, &warnings);
    }
    if (lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"))) |rt_val| {
        var rt = rt_val;
        defer rt.deinit();
        if (has_cfg) {
            compat.printStdout(allocator, "  {s}✓{s} {s:<12} {s}{s}{s}  {s}({d} file(s), {d} tools, {d} acls){s}\n", .{
                st.ok(),                          st.reset(),                "config",                 st.info(),  cfg_path, st.reset(), st.mute(),
                rt.config.loaded_files.items.len, rt.config.tools.items.len, rt.config.acls.items.len, st.reset(),
            });
        } else {
            compat.printStdout(allocator, "  {s}●{s} {s:<12} {s}defaults active{s}  {s}(run `knot n config init` to customize){s}\n", .{
                st.info(), st.reset(), "config", st.info(), st.reset(), st.mute(), st.reset(),
            });
        }
        for (rt.config.loaded_files.items) |lf| {
            if (!std.mem.eql(u8, lf, cfg_path) and !std.mem.eql(u8, lf, "/etc/knot/init.lua")) {
                auditConfigPerms(allocator, st, lf, &warnings);
            }
        }
        if (rt.config.auto_trust) {
            warnings += 1;
            compat.printStdout(allocator, "  {s}!{s} {s:<12} {s}knot.auto_trust = true (DISABLE on internet-exposed hosts!){s}\n", .{
                st.bad(), st.reset(), "auto_trust", st.bad(), st.reset(),
            });
        }
        if (rt.config.acls.items.len == 0 and rt.config.node_role != .relay) {
            warnings += 1;
            compat.printStdout(allocator, "  {s}!{s} {s:<12} {s}no knot.acl rules configured (trusted peers allowed by default){s}\n", .{
                st.warn(), st.reset(), "acl policy", st.warn(), st.reset(),
            });
        }
        if (rt.config.node_role == .relay and (rt.config.vpn.enable or rt.config.vpn.dns_enable or rt.config.vpn.exit_node)) {
            warnings += 1;
            compat.printStdout(allocator, "  {s}!{s} {s:<12} {s}relay has vpn/dns/exit_node enabled in config (forced off at runtime){s}\n", .{
                st.warn(), st.reset(), "relay vpn", st.warn(), st.reset(),
            });
        }
        if (rt.config.vpn.exit_node) {
            warnings += 1;
            compat.printStdout(allocator, "  {s}!{s} {s:<12} {s}vpn.exit_node = true (peers can route internet traffic through this host){s}\n", .{
                st.warn(), st.reset(), "exit node", st.warn(), st.reset(),
            });
        }
        for (rt.config.tools.items) |t| {
            if (!t.sandbox.landlock) {
                warnings += 1;
                compat.printStdout(allocator, "  {s}!{s} {s:<12} {s}tool `{s}` has sandbox.landlock = false{s}\n", .{
                    st.warn(), st.reset(), "tool sandbox", st.warn(), t.name, st.reset(),
                });
            }
            if (t.allow_args) {
                warnings += 1;
                compat.printStdout(allocator, "  {s}!{s} {s:<12} {s}tool `{s}` has allow_args = true{s}\n", .{
                    st.warn(), st.reset(), "tool args", st.warn(), t.name, st.reset(),
                });
            }
        }
        for (rt.config.exposes.items) |ex| {
            var wide_open = (ex.allow_tags.items.len == 0);
            for (ex.allow_tags.items) |tg| if (std.mem.eql(u8, tg, "*")) {
                wide_open = true;
            };
            if (wide_open) {
                warnings += 1;
                compat.printStdout(allocator, "  {s}!{s} {s:<12} {s}expose `{s}` allows wildcard/all peers (restrict via allow = {{\"tag\"}}){s}\n", .{
                    st.warn(), st.reset(), "expose acl", st.warn(), ex.name, st.reset(),
                });
            }
        }
    } else |err| {
        warnings += 1;
        compat.printStdout(allocator, "  {s}✗{s} {s:<12} {s}error loading Lua config ({s}){s}\n", .{
            st.bad(), st.reset(), "config", st.bad(), @errorName(err), st.reset(),
        });
    }

    if (sandbox.landlockAvailable()) {
        compat.printStdout(allocator, "  {s}✓{s} {s:<12} {s}Landlock LSM active (fail-closed pipe sandbox){s}\n", .{
            st.ok(), st.reset(), "landlock", st.ok(), st.reset(),
        });
    } else {
        warnings += 1;
        compat.printStdout(allocator, "  {s}!{s} {s:<12} {s}Landlock LSM unavailable on this kernel{s}\n", .{
            st.warn(), st.reset(), "landlock", st.warn(), st.reset(),
        });
    }

    const sock = try p.socketFile();
    defer allocator.free(sock);
    if (client.callDaemon(allocator, sock, "{\"call\":\"status\"}")) |resp| {
        defer allocator.free(resp);
        compat.printStdout(allocator, "  {s}✓{s} {s:<12} {s}running{s}  {s}({s}){s}\n", .{
            st.ok(), st.reset(), "daemon", st.ok(), st.reset(), st.mute(), sock, st.reset(),
        });
        auditFilePerms(allocator, st, "sock perms", sock, false, is_system, &warnings);
    } else |_| {
        warnings += 1;
        compat.printStdout(allocator, "  {s}!{s} {s:<12} {s}stopped{s}  {s}(start with `knot n run --userspace`){s}\n", .{
            st.warn(), st.reset(), "daemon", st.warn(), st.reset(), st.mute(), st.reset(),
        });
    }

    if (compat.fileExists("/dev/net/tun")) {
        compat.printStdout(allocator, "  {s}✓{s} {s:<12} {s}/dev/net/tun available{s}  {s}(L3 VPN ready with --tun / --system){s}\n", .{
            st.ok(), st.reset(), "vpn tun", st.ok(), st.reset(), st.mute(), st.reset(),
        });
    } else {
        compat.printStdout(allocator, "  {s}●{s} {s:<12} {s}/dev/net/tun absent{s}  {s}(userspace tunnels & SOCKS5 still work){s}\n", .{
            st.info(), st.reset(), "vpn tun", st.mute(), st.reset(), st.mute(), st.reset(),
        });
    }

    auditFilePerms(allocator, st, "state perms", p.state_dir, true, false, &warnings);
    auditFilePerms(allocator, st, "run perms", p.runtime_dir, true, is_system, &warnings);
    if (std.mem.startsWith(u8, p.runtime_dir, "/tmp/")) {
        warnings += 1;
        compat.printStdout(allocator, "  {s}!{s} {s:<12} {s}runtime_dir in /tmp (set XDG_RUNTIME_DIR){s}\n", .{
            st.warn(), st.reset(), "runtime dir", st.warn(), st.reset(),
        });
    }
    compat.printStdout(allocator, "  {s}✓{s} {s:<12} {s}{s}{s}\n", .{
        st.ok(), st.reset(), "state dir", st.mute(), p.state_dir, st.reset(),
    });

    compat.writeStdout("\n");
    if (warnings == 0) {
        ui.printOk(allocator, "all checks passed — knot is hardened and ready", .{});
    } else {
        ui.printHint(allocator, "{d} item(s) need attention — see notes above", .{warnings});
    }
}

fn handleConfig(allocator: std.mem.Allocator, args: []const []const u8) !void {
    const sub = if (args.len > 0) args[0] else "show";
    const rest = if (args.len > 0) args[1..] else args;

    if (std.mem.eql(u8, sub, "completions")) {
        help_cmd.handleCompletions(allocator, rest);
        return;
    }
    if (std.mem.eql(u8, sub, "lua-api")) {
        return broker_cmd.handleLuaApi(allocator, rest);
    }

    var parsed = try cli.parse(allocator, rest, &.{"config"});
    defer parsed.deinit();

    var p = try paths.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();

    const cfg_path = try p.userConfigFile();
    defer allocator.free(cfg_path);

    if (std.mem.eql(u8, sub, "path")) {
        compat.printStdout(allocator, "{s}\n", .{cfg_path});
        return;
    }
    if (std.mem.eql(u8, sub, "init")) {
        if (compat.fileExists(cfg_path) and !parsed.hasFlag("force")) {
            ui.printErr(allocator, "config already exists at {s}", .{cfg_path});
            ui.printHintStderr(allocator, "pass --force to overwrite it", .{});
            std.process.exit(2);
        }
        try compat.writeFileAtomic(allocator, cfg_path, lua_runtime.StarterInitLua, 0o600);
        ui.printOk(allocator, "wrote starter config to {s}", .{cfg_path});
        ui.printHint(allocator, "validate anytime with `knot n config check`", .{});
        return;
    }
    if (std.mem.eql(u8, sub, "check")) {
        var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
        defer rt.deinit();
        ui.printOk(allocator, "config OK ({d} file(s) loaded, {d} tools, {d} acls)", .{
            rt.config.loaded_files.items.len,
            rt.config.tools.items.len,
            rt.config.acls.items.len,
        });
        return;
    }
    if (std.mem.eql(u8, sub, "show")) {
        var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
        defer rt.deinit();
        const exists = compat.fileExists(cfg_path);
        ui.printHeadingBadge(
            allocator,
            "knot n config",
            if (exists) "loaded" else "defaults",
            if (exists) .ok else .info,
            cfg_path,
        );
        ui.printRule(allocator, 64);
        ui.printFactColored(allocator, "node", .accent, rt.config.node_name);
        ui.printFactBadge(allocator, "role", rt.config.node_role.asStr(), ui.Style.roleKind(rt.config.node_role.asStr()), "");
        ui.printFactColored(allocator, "listen", .pink, rt.config.listen);
        ui.printFactBadge(
            allocator,
            "vpn",
            if (rt.config.vpn.enable) rt.config.vpn.interface else "disabled",
            if (rt.config.vpn.enable) .ok else .mute,
            "",
        );
        ui.printFactBadge(
            allocator,
            "http3 fallback",
            if (rt.config.fallback_http3) "enabled" else "disabled",
            if (rt.config.fallback_http3) .info else .mute,
            "",
        );
        const st = ui.Style.init();
        const counts = try std.fmt.allocPrint(
            allocator,
            "{s}{d} tools{s} · {s}{d} acls{s} · {s}{d} tunnels{s}",
            .{
                st.pink(),   rt.config.tools.items.len,   st.reset(),
                st.accent(), rt.config.acls.items.len,    st.reset(),
                st.warn(),   rt.config.tunnels.items.len, st.reset(),
            },
        );
        defer allocator.free(counts);
        ui.printFact(allocator, "registered", counts);
        if (!exists) {
            compat.writeStdout("\n");
            ui.printHint(allocator, "run `knot n config init` to generate ~/.config/knot/init.lua", .{});
        }
        return;
    }
    ui.printErr(allocator, "unknown config subcommand: {s}", .{sub});
    ui.printHintStderr(allocator, "valid subcommands: show, check, init, path, completions, lua-api", .{});
    std.process.exit(2);
}

test {
    _ = compat;
    _ = epoll;
    _ = paths;
    _ = ui;
    _ = cli;
    _ = config;
    _ = lua_runtime;
    _ = identity;
    _ = wire;
    _ = roster;
    _ = invite;
    _ = quic_session;
    _ = peer_mgr;
    _ = quic_v2_tests;
    _ = client;
    _ = daemon_cmd;
    _ = mesh_cmd;
    _ = privilege;
    _ = predict;
    _ = ssp;
    _ = link;
    _ = dispatcher;
    _ = sandbox;
    _ = pipe;
    _ = fleet_cmd;
    _ = broker_cmd;
    _ = relay;
    _ = ice;
    _ = share;
    _ = forward;
    _ = socks5;
    _ = proxy_cmd;
    _ = share_cmd;
    _ = help_cmd;
    _ = vpn_routes;
    _ = vpn_tun;
    _ = vpn_dns;
    _ = lua_rpc;
    _ = libsafe;
    _ = libfast;
    _ = libself;
    _ = libmesh;
    _ = libdice;
    _ = liblink;
    _ = libvoid;
    _ = libflux;
    _ = libvine;
}
