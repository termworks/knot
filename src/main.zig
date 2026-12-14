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
pub const forward = @import("proxy/forward.zig");
pub const socks5 = @import("proxy/socks5.zig");
pub const proxy_cmd = @import("cli/proxy_cmd.zig");
pub const vpn_routes = @import("vpn/routes.zig");
pub const vpn_tun = @import("vpn/tun.zig");
pub const vpn_dns = @import("vpn/dns.zig");
pub const lua_rpc = @import("core/lua/rpc.zig");
pub const rbsr = @import("broker/rbsr.zig");
pub const ledger = @import("broker/ledger.zig");
pub const adapter = @import("broker/adapter.zig");
pub const sync = @import("broker/sync.zig");

pub fn main(init: std.process.Init.Minimal) !void {
    var gpa = std.heap.DebugAllocator(.{}).init;
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    var raw_args: std.ArrayList([]const u8) = .empty;
    defer raw_args.deinit(allocator);
    var it = std.process.Args.Iterator.init(init.args);
    _ = it.skip();
    while (it.next()) |arg| {
        try raw_args.append(allocator, arg);
    }

    if (raw_args.items.len == 0) {
        printHelp(allocator);
        return;
    }

    const cmd = raw_args.items[0];
    const rest = raw_args.items[1..];

    if (std.mem.eql(u8, cmd, "-h") or std.mem.eql(u8, cmd, "--help") or std.mem.eql(u8, cmd, "help")) {
        printHelp(allocator);
        return;
    }
    if (std.mem.eql(u8, cmd, "-V") or std.mem.eql(u8, cmd, "--version") or std.mem.eql(u8, cmd, "version")) {
        compat.printStdout(allocator, "knot {s}\n", .{build_options.version});
        return;
    }

    if (std.mem.eql(u8, cmd, "id")) {
        try handleId(allocator, rest);
        return;
    }
    if (std.mem.eql(u8, cmd, "daemon")) {
        try daemon_cmd.handleDaemon(allocator, rest);
        return;
    }
    if (std.mem.eql(u8, cmd, "status")) {
        try daemon_cmd.handleStatus(allocator, rest);
        return;
    }
    if (std.mem.eql(u8, cmd, "invite")) {
        try mesh_cmd.handleInvite(allocator, rest);
        return;
    }
    if (std.mem.eql(u8, cmd, "join")) {
        try mesh_cmd.handleJoin(allocator, rest);
        return;
    }
    if (std.mem.eql(u8, cmd, "peers")) {
        try mesh_cmd.handlePeers(allocator, rest);
        return;
    }
    if (std.mem.eql(u8, cmd, "revoke")) {
        try mesh_cmd.handleRevoke(allocator, rest);
        return;
    }
    if (std.mem.eql(u8, cmd, "acl")) {
        try mesh_cmd.handleAcl(allocator, rest);
        return;
    }
    if (std.mem.eql(u8, cmd, "check")) {
        try mesh_cmd.handleCheck(allocator, rest);
        return;
    }
    if (std.mem.eql(u8, cmd, "ssh")) {
        try fleet_cmd.handleSsh(allocator, rest);
        return;
    }
    if (std.mem.eql(u8, cmd, "run")) {
        try fleet_cmd.handleRun(allocator, rest);
        return;
    }
    if (std.mem.eql(u8, cmd, "cp")) {
        try fleet_cmd.handleCp(allocator, rest);
        return;
    }
    if (std.mem.eql(u8, cmd, "facts")) {
        try fleet_cmd.handleFacts(allocator, rest);
        return;
    }
    if (std.mem.eql(u8, cmd, "pipe")) {
        try broker_cmd.handlePipe(allocator, rest);
        return;
    }
    if (std.mem.eql(u8, cmd, "sync")) {
        try broker_cmd.handleSync(allocator, rest);
        return;
    }
    if (std.mem.eql(u8, cmd, "lua-api")) {
        try broker_cmd.handleLuaApi(allocator, rest);
        return;
    }
    if (std.mem.eql(u8, cmd, "_rpc")) {
        try broker_cmd.handleRpc(allocator, rest);
        return;
    }
    if (std.mem.eql(u8, cmd, "tunnel")) {
        try proxy_cmd.handleTunnel(allocator, rest);
        return;
    }
    if (std.mem.eql(u8, cmd, "expose")) {
        try proxy_cmd.handleExpose(allocator, rest);
        return;
    }
    if (std.mem.eql(u8, cmd, "proxy")) {
        try proxy_cmd.handleProxy(allocator, rest);
        return;
    }
    if (std.mem.eql(u8, cmd, "up")) {
        try daemon_cmd.handleUpDown(allocator, rest, true);
        return;
    }
    if (std.mem.eql(u8, cmd, "down")) {
        try daemon_cmd.handleUpDown(allocator, rest, false);
        return;
    }
    if (std.mem.eql(u8, cmd, "exit")) {
        try daemon_cmd.handleExitNode(allocator, rest);
        return;
    }
    if (std.mem.eql(u8, cmd, "config") or std.mem.eql(u8, cmd, "cfg")) {
        try handleConfig(allocator, rest);
        return;
    }
    if (std.mem.eql(u8, cmd, "tools")) {
        try handleTools(allocator, rest);
        return;
    }

    ui.printErr(allocator, "unknown command: {s} (run `knot --help`)", .{cmd});
    std.process.exit(2);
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
            \\{{"name":"{s}","role":"{s}","node_id":"{s}","did":"{s}","overlay_ipv4":"{s}","overlay_ipv6":"{s}"}}
            \\
        , .{
            rt.config.node_name,
            rt.config.node_role.asStr(),
            id.node_id_hex,
            id.did,
            id.overlayIpv4Str(),
            id.overlayIpv6Str(),
        });
        return;
    }

    ui.printHeading(allocator, rt.config.node_name, rt.config.node_role.asStr());
    ui.printFact(allocator, "did", id.did);
    ui.printFact(allocator, "node_id", &id.node_id_hex);
    ui.printFact(allocator, "overlay_v4", id.overlayIpv4Str());
    ui.printFact(allocator, "overlay_v6", id.overlayIpv6Str());
    ui.printFact(allocator, "listen", rt.config.listen);
    ui.printFact(allocator, "state_dir", p.state_dir);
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
            ui.printErr(allocator, "config already exists at {s} (use --force to overwrite)", .{cfg_path});
            std.process.exit(2);
        }
        try compat.writeFileAtomic(allocator, cfg_path, lua_runtime.StarterInitLua, 0o644);
        ui.printOk(allocator, "wrote {s}", .{cfg_path});
        return;
    }
    if (std.mem.eql(u8, sub, "check")) {
        var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
        defer rt.deinit();
        ui.printOk(allocator, "config OK ({d} file(s) loaded)", .{rt.config.loaded_files.items.len});
        return;
    }
    if (std.mem.eql(u8, sub, "show")) {
        var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
        defer rt.deinit();
        ui.printHeading(allocator, "knot config", cfg_path);
        ui.printFact(allocator, "node", rt.config.node_name);
        ui.printFact(allocator, "role", rt.config.node_role.asStr());
        ui.printFact(allocator, "listen", rt.config.listen);
        ui.printFact(allocator, "vpn", if (rt.config.vpn.enable) rt.config.vpn.interface else "disabled");
        ui.printFact(allocator, "http3 fallback", if (rt.config.fallback_http3) "enabled" else "disabled");
        var buf: [64]u8 = undefined;
        const counts = std.fmt.bufPrint(&buf, "{d} tools · {d} acls · {d} tunnels", .{
            rt.config.tools.items.len,
            rt.config.acls.items.len,
            rt.config.tunnels.items.len,
        }) catch "";
        ui.printFact(allocator, "registered", counts);
        return;
    }
    ui.printErr(allocator, "unknown config subcommand: {s}", .{sub});
    std.process.exit(2);
}

fn handleTools(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{"config"});
    defer parsed.deinit();

    var p = try paths.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();

    var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
    defer rt.deinit();

    ui.printHeading(allocator, "knot tools", "registered pipe and RBSR tools");
    for (rt.config.tools.items) |t| {
        const sb_str = if (t.sandbox.landlock) "landlock" else "unsandboxed";
        const relay_str = if (t.relay) "relay" else "direct";
        compat.printStdout(allocator, "  {s:<12} {s:<6} {s:<8} {s}\n", .{
            t.name,
            t.mode.asStr(),
            relay_str,
            sb_str,
        });
    }
}

fn printHelp(allocator: std.mem.Allocator) void {
    ui.printHeading(allocator, "knot", "pure-QUIC zero-trust mesh, SSH-over-QUIC & universal pipe broker");
    compat.writeStdout(
        \\
        \\Usage: knot <command> [options]
        \\
        \\Daemon & Status:
        \\  daemon [--userspace] [--relay] [--listen ADDR]  run knot QUIC daemon
        \\  status [--json]                     show node status, overlay IP & connected peers
        \\  id [--json]                         show local did:key, node_id & overlay IP
        \\
        \\Mesh & Zero-Trust:
        \\  invite [--name N] [--tags T] [--allow CAPS] [--ttl 15m] [--addr HOST:PORT]
        \\  join <knot://...>                   join mesh with a signed invite token
        \\  peers [--all] [--json]              list trusted/revoked peers & paths
        \\  revoke <peer|did>                   sign & gossip revocation immediately
        \\  acl [list | check PEER CAP]         inspect zero-trust capability rules
        \\  check [peer] [--timeout MS]         probe peer QUIC reachability
        \\
        \\Fleet (SSH-over-QUIC via liblink):
        \\  ssh <peer> [--cd DIR] [-- CMD]      interactive PTY shell or exec over QUIC
        \\  run <peer|--all|--tag T> -- CMD     execute command across peers over QUIC
        \\  cp <src> <peer:dst> | <peer:src> <dst>  fast file copy over QUIC streams
        \\  facts <peer|--all|--tag T>          gather remote host facts over QUIC
        \\
        \\Proxying & Tunnels (Works in System & --userspace):
        \\  up | down                           bring libvine L3 TUN + MagicDNS up/down
        \\  exit <peer | off>                   route default traffic through an exit node
        \\  tunnel list|up <name|peer spec>     L4 TCP/UDP port forwards over QUIC
        \\  expose <port> --as NAME             expose a local service to authorized peers
        \\  proxy --socks5 ADDR --via PEER      local SOCKS5 proxy over QUIC
        \\
        \\Pipes & Sync:
        \\  pipe <peer> <tool> [--stdio] [-- ARGS]  open authenticated QUIC pipe (Landlock)
        \\  sync [TOOL...] [PEER] [--only S] [--pull|--push] [--dry-run]
        \\  config [show|check|init|path]       manage Lua configuration (init.lua)
        \\  lua-api                             print Lua client stub (`knot.live`)
        \\  tools                               list registered pipe & RBSR tools
        \\  --version, -V                       show version
        \\  --help, -h                          show this help
        \\
    );
}

test {
    _ = compat;
    _ = paths;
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
    _ = forward;
    _ = socks5;
    _ = proxy_cmd;
    _ = vpn_routes;
    _ = vpn_tun;
    _ = vpn_dns;
    _ = lua_rpc;
    _ = rbsr;
    _ = ledger;
    _ = adapter;
    _ = sync;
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
