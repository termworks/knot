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
pub const quic_session = @import("mesh/quic_session.zig");
pub const peer_mgr = @import("mesh/peer_mgr.zig");
pub const client = @import("cli/client.zig");
pub const daemon_cmd = @import("cli/daemon_cmd.zig");
pub const mesh_cmd = @import("cli/mesh_cmd.zig");
pub const privilege = @import("fleet/privilege.zig");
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

    const raw_cmd = raw_args.items[0];
    const rest = raw_args.items[1..];

    if (std.mem.eql(u8, raw_cmd, "-h") or std.mem.eql(u8, raw_cmd, "--help") or std.mem.eql(u8, raw_cmd, "help")) {
        help_cmd.handleHelp(allocator, rest);
        return;
    }
    if (std.mem.eql(u8, raw_cmd, "-V") or std.mem.eql(u8, raw_cmd, "--version") or std.mem.eql(u8, raw_cmd, "version")) {
        const st = ui.Style.init();
        const b = ui.badge(allocator, st, build_options.version, .accent) catch {
            compat.printStdout(allocator, "knot {s}\n", .{build_options.version});
            return;
        };
        defer allocator.free(b);
        compat.printStdout(allocator, "{s}{s}◈ knot{s} {s}  {s}pure-QUIC mesh & pipe broker{s}\n", .{
            st.accent(), st.bold(), st.reset(), b, st.mute(), st.reset(),
        });
        return;
    }

    const cmd = help_cmd.resolveAlias(raw_cmd);

    if (help_cmd.hasHelpFlag(rest)) {
        if (help_cmd.printCommandHelp(allocator, cmd)) return;
    }

    dispatchCommand(allocator, cmd, rest) catch |err| {
        reportCliError(allocator, cmd, err);
        std.process.exit(1);
    };
}

fn dispatchCommand(allocator: std.mem.Allocator, cmd: []const u8, rest: []const []const u8) !void {
    if (std.mem.eql(u8, cmd, "id")) return handleId(allocator, rest);
    if (std.mem.eql(u8, cmd, "doctor")) return handleDoctor(allocator, rest);
    if (std.mem.eql(u8, cmd, "daemon")) return daemon_cmd.handleDaemon(allocator, rest);
    if (std.mem.eql(u8, cmd, "status")) return daemon_cmd.handleStatus(allocator, rest);
    if (std.mem.eql(u8, cmd, "invite")) return mesh_cmd.handleInvite(allocator, rest);
    if (std.mem.eql(u8, cmd, "join")) return mesh_cmd.handleJoin(allocator, rest);
    if (std.mem.eql(u8, cmd, "peers")) return mesh_cmd.handlePeers(allocator, rest);
    if (std.mem.eql(u8, cmd, "top")) return top_cmd.handleTop(allocator, rest);
    if (std.mem.eql(u8, cmd, "events")) return top_cmd.handleEvents(allocator, rest);
    if (std.mem.eql(u8, cmd, "revoke")) return mesh_cmd.handleRevoke(allocator, rest);
    if (std.mem.eql(u8, cmd, "acl")) return mesh_cmd.handleAcl(allocator, rest);
    if (std.mem.eql(u8, cmd, "ping")) return mesh_cmd.handlePing(allocator, rest);
    if (std.mem.eql(u8, cmd, "check")) return mesh_cmd.handleCheck(allocator, rest);
    if (std.mem.eql(u8, cmd, "ssh")) return fleet_cmd.handleSsh(allocator, rest);
    if (std.mem.eql(u8, cmd, "run")) return fleet_cmd.handleRun(allocator, rest);
    if (std.mem.eql(u8, cmd, "cp")) return fleet_cmd.handleCp(allocator, rest);
    if (std.mem.eql(u8, cmd, "facts")) return fleet_cmd.handleFacts(allocator, rest);
    if (std.mem.eql(u8, cmd, "pipe")) return broker_cmd.handlePipe(allocator, rest);
    if (std.mem.eql(u8, cmd, "sync")) return broker_cmd.handleSync(allocator, rest);
    if (std.mem.eql(u8, cmd, "lua-api")) return broker_cmd.handleLuaApi(allocator, rest);
    if (std.mem.eql(u8, cmd, "_rpc")) return broker_cmd.handleRpc(allocator, rest);
    if (std.mem.eql(u8, cmd, "_complete")) return handleComplete(allocator, rest);
    if (std.mem.eql(u8, cmd, "tunnel")) return proxy_cmd.handleTunnel(allocator, rest);
    if (std.mem.eql(u8, cmd, "expose")) return proxy_cmd.handleExpose(allocator, rest);
    if (std.mem.eql(u8, cmd, "proxy")) return proxy_cmd.handleProxy(allocator, rest);
    if (std.mem.eql(u8, cmd, "nc")) return share_cmd.handleNc(allocator, rest);
    if (std.mem.eql(u8, cmd, "share")) return share_cmd.handleShare(allocator, rest);
    if (std.mem.eql(u8, cmd, "up")) return daemon_cmd.handleUpDown(allocator, rest, true);
    if (std.mem.eql(u8, cmd, "down")) return daemon_cmd.handleUpDown(allocator, rest, false);
    if (std.mem.eql(u8, cmd, "exit")) return daemon_cmd.handleExitNode(allocator, rest);
    if (std.mem.eql(u8, cmd, "config")) return handleConfig(allocator, rest);
    if (std.mem.eql(u8, cmd, "tools")) return handleTools(allocator, rest);
    if (std.mem.eql(u8, cmd, "completions")) {
        help_cmd.handleCompletions(allocator, rest);
        return;
    }

    // Direct peer shorthand: `knot nova` or `knot nova uptime` -> `knot ssh nova [cmd...]`.
    if (tryResolveDirectPeer(allocator, cmd)) |peer_name| {
        defer allocator.free(peer_name);
        var ssh_args: std.ArrayList([]const u8) = .empty;
        defer ssh_args.deinit(allocator);
        try ssh_args.append(allocator, peer_name);
        for (rest) |a| try ssh_args.append(allocator, a);
        return fleet_cmd.handleSsh(allocator, ssh_args.items);
    }

    ui.printErr(allocator, "unknown command or peer: {s}", .{cmd});
    if (trySuggestPeer(allocator, cmd)) |psug| {
        defer allocator.free(psug);
        ui.printHintStderr(allocator, "did you mean peer `knot {s}`?", .{psug});
    } else if (help_cmd.suggestCommand(cmd)) |sug| {
        ui.printHintStderr(allocator, "did you mean `knot {s}`?  (run `knot --help` for all commands)", .{sug});
    } else {
        ui.printHintStderr(allocator, "run `knot --help` for commands or `knot ls` for peers", .{});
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
            if (obj.get("name")) |nv| if (nv == .string) return allocator.dupe(u8, nv.string) catch null;
        };
    } else |_| {}

    const rp = p.rosterLockFile() catch return null;
    defer allocator.free(rp);
    if (!compat.fileExists(rp)) return null;
    var r = roster.Roster.loadOrInit(allocator, rp, "") catch return null;
    defer r.deinit();
    if (r.findPeer(query)) |peer| {
        if (peer.isActive(compat.nowSec())) return allocator.dupe(u8, peer.name) catch null;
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
    const kind = if (args.len > 0) args[0] else "commands";
    if (std.mem.eql(u8, kind, "commands")) {
        for (help_cmd.ALL_COMMANDS) |c| {
            compat.printStdout(allocator, "{s}\n", .{c.name});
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
            ui.printHintStderr(allocator, "run `knot {s} -h` to see option usage", .{cmd});
        },
        error.PeerEndpointUnknown, error.PeerNotFound => {
            ui.printErr(allocator, "peer not found or no endpoint known", .{});
            ui.printHintStderr(allocator, "run `knot ls` to inspect your roster, or pass HOST:PORT directly", .{});
        },
        error.PeerOffline => {
            ui.printErr(allocator, "peer is offline or unreachable", .{});
            ui.printHintStderr(allocator, "check `knot ls` or run `knot ping <peer>` to probe connectivity", .{});
        },
        error.DialTimeout, error.PingTimeout => {
            ui.printErr(allocator, "QUIC handshake timed out", .{});
            ui.printHintStderr(allocator, "verify the remote knot daemon is running and UDP/relay is reachable", .{});
        },
        error.PeerRevoked => {
            ui.printErr(allocator, "peer trust revoked or lease expired", .{});
            ui.printHintStderr(allocator, "issue a new invite with `knot invite --for 3d` to renew access", .{});
        },
        error.PeerUntrusted => {
            ui.printErr(allocator, "peer is not in the trusted roster", .{});
            ui.printHintStderr(allocator, "pair the nodes with `knot invite` and `knot join` first", .{});
        },
        error.InviteRejected => {
            ui.printErr(allocator, "invite token rejected (already redeemed or expired)", .{});
            ui.printHintStderr(allocator, "mint a fresh one-time invite with `knot invite`", .{});
        },
        error.PermissionDenied => {
            ui.printErr(allocator, "permission denied", .{});
            ui.printHintStderr(allocator, "for knot0 L3 TUN without root, run: sudo setcap cap_net_admin+ep ~/.local/bin/knot", .{});
        },
        error.InvalidInviteUri, error.InvalidInviteSignature => {
            ui.printErr(allocator, "invalid or expired invite URI ({s})", .{@errorName(err)});
            ui.printHintStderr(allocator, "ask the inviter for a fresh `knot invite` token", .{});
        },
        error.InvalidShareUri, error.InvalidShareToken => {
            ui.printErr(allocator, "invalid share URI ({s})", .{@errorName(err)});
            ui.printHintStderr(allocator, "ask the host for a fresh `knot share` or `knot nc -l` token", .{});
        },
        error.ShareExpired => {
            ui.printErr(allocator, "share token has expired", .{});
            ui.printHintStderr(allocator, "ask the host to start a new `knot share`", .{});
        },
        error.ShareRejected => {
            ui.printErr(allocator, "share token rejected (already consumed or invalid)", .{});
            ui.printHintStderr(allocator, "one-time (--once) shares accept only a single guest connection", .{});
        },
        else => {
            ui.printErr(allocator, "`knot {s}` failed: {s}", .{ cmd, @errorName(err) });
            ui.printHintStderr(allocator, "run `knot {s} -h` or `knot doctor` for diagnostics", .{cmd});
        },
    }
}

fn handleId(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{"config"});
    defer parsed.deinit();

    var p = try paths.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();

    var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
    defer rt.deinit();

    var id = try identity.NodeIdentity.loadOrCreate(allocator, &p);
    defer id.deinit();

    if (parsed.hasFlag("json")) {
        compat.printStdout(allocator,
            \\{{"name":"{s}","role":"{s}","node_id":"{s}","did":"{s}","pq_pin":"{s}","crypto":"{s}","overlay_ipv4":"{s}","overlay_ipv6":"{s}"}}
            \\
        , .{
            rt.config.node_name,
            rt.config.node_role.asStr(),
            id.node_id_hex,
            id.did,
            id.pq_pin_b64,
            identity.PQ_SUITE_NAME,
            id.overlayIpv4Str(),
            id.overlayIpv6Str(),
        });
        return;
    }

    const role_str = rt.config.node_role.asStr();
    ui.printHeadingBadge(allocator, rt.config.node_name, role_str, ui.Style.roleKind(role_str), "local identity");
    ui.printRule(allocator, 64);
    ui.printFactColored(allocator, "did", .accent, id.did);
    ui.printFactColored(allocator, "pq pin", .pink, id.pq_pin_b64);
    ui.printFactColored(allocator, "crypto", .ok, identity.PQ_SUITE_NAME);
    ui.printFactColored(allocator, "node_id", .mute, &id.node_id_hex);
    ui.printFactColored(allocator, "overlay v4", .info, id.overlayIpv4Str());
    ui.printFactColored(allocator, "overlay v6", .info, id.overlayIpv6Str());
    ui.printFactColored(allocator, "listen", .pink, rt.config.listen);
    ui.printFact(allocator, "state dir", p.state_dir);
}

fn handleDoctor(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{"config"});
    defer parsed.deinit();

    const is_system = parsed.hasFlag("system");
    var p = try paths.Paths.resolve(allocator, is_system);
    defer p.deinit();

    ui.printHeadingBadge(
        allocator,
        "knot doctor",
        if (is_system) "system" else "userspace",
        if (is_system) .warn else .info,
        "node diagnostics",
    );
    ui.printRule(allocator, 68);

    const st = ui.Style.init();
    var warnings: usize = 0;

    // 1. Identity
    if (identity.NodeIdentity.loadOrCreate(allocator, &p)) |id_val| {
        var id = id_val;
        defer id.deinit();
        var did_buf: [40]u8 = undefined;
        compat.printStdout(allocator, "  {s}✓{s} {s:<12} {s}{s}{s}  {s}({s}){s}\n", .{
            st.ok(), st.reset(), "identity", st.accent(), ui.shortenDid(&did_buf, id.did), st.reset(), st.info(), id.overlayIpv4Str(), st.reset(),
        });
        compat.printStdout(allocator, "  {s}✓{s} {s:<12} {s}{s}{s}\n", .{
            st.ok(), st.reset(), "pq crypto", st.ok(), identity.PQ_SUITE_NAME, st.reset(),
        });

        // 4. Roster
        const rp = try p.rosterLockFile();
        defer allocator.free(rp);
        if (roster.Roster.loadOrInit(allocator, rp, id.did)) |r_val| {
            var r = r_val;
            defer r.deinit();
            var trusted: usize = 0;
            var revoked: usize = 0;
            for (r.peers.items) |peer| {
                if (peer.status == .trusted) trusted += 1 else revoked += 1;
            }
            compat.printStdout(allocator, "  {s}✓{s} {s:<12} {s}{d} trusted{s}, {s}{d} revoked{s}\n", .{
                st.ok(), st.reset(), "roster", st.ok(), trusted, st.reset(), st.mute(), revoked, st.reset(),
            });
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

    // 2. Lua config
    const cfg_path = try p.userConfigFile();
    defer allocator.free(cfg_path);
    const has_cfg = compat.fileExists(cfg_path);
    if (lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"))) |rt_val| {
        var rt = rt_val;
        defer rt.deinit();
        if (has_cfg) {
            compat.printStdout(allocator, "  {s}✓{s} {s:<12} {s}{s}{s}  {s}({d} file(s), {d} tools, {d} acls){s}\n", .{
                st.ok(),                          st.reset(),                "config",                 st.info(),  cfg_path, st.reset(), st.mute(),
                rt.config.loaded_files.items.len, rt.config.tools.items.len, rt.config.acls.items.len, st.reset(),
            });
        } else {
            compat.printStdout(allocator, "  {s}●{s} {s:<12} {s}defaults active{s}  {s}({d} built-in tools; run `knot config init` to customize){s}\n", .{
                st.info(), st.reset(), "config", st.info(), st.reset(), st.mute(), rt.config.tools.items.len, st.reset(),
            });
        }
    } else |err| {
        warnings += 1;
        compat.printStdout(allocator, "  {s}✗{s} {s:<12} {s}error loading Lua config ({s}){s}\n", .{
            st.bad(), st.reset(), "config", st.bad(), @errorName(err), st.reset(),
        });
    }

    // 3. Daemon socket
    const sock = try p.socketFile();
    defer allocator.free(sock);
    if (client.callDaemon(allocator, sock, "{\"call\":\"status\"}")) |resp| {
        defer allocator.free(resp);
        compat.printStdout(allocator, "  {s}✓{s} {s:<12} {s}running{s}  {s}({s}){s}\n", .{
            st.ok(), st.reset(), "daemon", st.ok(), st.reset(), st.mute(), sock, st.reset(),
        });
    } else |_| {
        warnings += 1;
        compat.printStdout(allocator, "  {s}!{s} {s:<12} {s}stopped{s}  {s}(start with `knot daemon --userspace`){s}\n", .{
            st.warn(), st.reset(), "daemon", st.warn(), st.reset(), st.mute(), st.reset(),
        });
    }

    // 5. /dev/net/tun check
    if (compat.fileExists("/dev/net/tun")) {
        compat.printStdout(allocator, "  {s}✓{s} {s:<12} {s}/dev/net/tun available{s}  {s}(L3 VPN ready in --system mode){s}\n", .{
            st.ok(), st.reset(), "vpn tun", st.ok(), st.reset(), st.mute(), st.reset(),
        });
    } else {
        compat.printStdout(allocator, "  {s}●{s} {s:<12} {s}/dev/net/tun absent{s}  {s}(userspace tunnels & SOCKS5 still work){s}\n", .{
            st.info(), st.reset(), "vpn tun", st.mute(), st.reset(), st.mute(), st.reset(),
        });
    }

    // 6. State dir
    compat.printStdout(allocator, "  {s}✓{s} {s:<12} {s}{s}{s}\n", .{
        st.ok(), st.reset(), "state dir", st.mute(), p.state_dir, st.reset(),
    });

    compat.writeStdout("\n");
    if (warnings == 0) {
        ui.printOk(allocator, "all checks passed — knot is ready", .{});
    } else {
        ui.printHint(allocator, "{d} item(s) need attention — see notes above", .{warnings});
    }
}

fn handleConfig(allocator: std.mem.Allocator, args: []const []const u8) !void {
    const sub = if (args.len > 0) args[0] else "show";
    const rest = if (args.len > 0) args[1..] else args;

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
        try compat.writeFileAtomic(allocator, cfg_path, lua_runtime.StarterInitLua, 0o644);
        ui.printOk(allocator, "wrote starter config to {s}", .{cfg_path});
        ui.printHint(allocator, "validate anytime with `knot config check`", .{});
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
            "knot config",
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
            ui.printHint(allocator, "run `knot config init` to generate ~/.config/knot/init.lua", .{});
        }
        return;
    }
    ui.printErr(allocator, "unknown config subcommand: {s}", .{sub});
    ui.printHintStderr(allocator, "valid subcommands: show, check, init, path", .{});
    std.process.exit(2);
}

fn handleTools(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{"config"});
    defer parsed.deinit();

    var p = try paths.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();

    var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
    defer rt.deinit();

    const st = ui.Style.init();
    var count_buf: [24]u8 = undefined;
    const count_str = std.fmt.bufPrint(&count_buf, "{d} tools", .{rt.config.tools.items.len}) catch "";
    ui.printHeadingBadge(allocator, "knot tools", count_str, .pink, "registered QUIC pipe tools");
    compat.writeStdout("\n");

    if (rt.config.tools.items.len == 0) {
        ui.printHint(allocator, "no tools registered — add them in ~/.config/knot/init.lua", .{});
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

test {
    _ = compat;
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
    _ = client;
    _ = daemon_cmd;
    _ = mesh_cmd;
    _ = privilege;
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
