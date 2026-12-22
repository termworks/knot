const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;
const compat = @import("../core/compat.zig");
const paths_mod = @import("../core/paths.zig");
const cli = @import("../core/cli.zig");
const ui = @import("../core/ui.zig");
const lua_runtime = @import("../core/lua/runtime.zig");
const lua_rpc = @import("../core/lua/rpc.zig");
const config_mod = @import("../core/lua/config.zig");
const identity_mod = @import("../mesh/identity.zig");
const roster_mod = @import("../mesh/roster.zig");
const invite_mod = @import("../mesh/invite.zig");
const wire = @import("../mesh/wire.zig");
const qs = @import("../mesh/quic_session.zig");
const peer_mgr = @import("../mesh/peer_mgr.zig");
const dispatcher = @import("../fleet/dispatcher.zig");
const link = @import("../fleet/link.zig");
const vpn_tun = @import("../vpn/tun.zig");
const vpn_dns = @import("../vpn/dns.zig");
const client = @import("client.zig");

var g_stop_requested = std.atomic.Value(bool).init(false);

pub const EventEntry = struct {
    id: u64,
    ts_sec: i64,
    kind: []u8,
    peer: []u8,
    msg: []u8,

    fn deinit(self: *EventEntry, allocator: std.mem.Allocator) void {
        allocator.free(self.kind);
        allocator.free(self.peer);
        allocator.free(self.msg);
    }
};

pub const EventLog = struct {
    const MAX_EVENTS = 200;

    allocator: std.mem.Allocator,
    next_id: u64 = 1,
    entries: std.ArrayList(EventEntry) = .empty,

    pub fn init(allocator: std.mem.Allocator) EventLog {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *EventLog) void {
        for (self.entries.items) |*e| e.deinit(self.allocator);
        self.entries.deinit(self.allocator);
    }

    fn dupeSanitized(allocator: std.mem.Allocator, s: []const u8, max_len: usize) ![]u8 {
        const n = @min(s.len, max_len);
        const out = try allocator.alloc(u8, n);
        for (s[0..n], 0..) |c, idx| {
            out[idx] = if (c >= 0x20 and c < 0x7f) c else ' ';
        }
        return out;
    }

    pub fn push(self: *EventLog, kind: []const u8, peer: []const u8, msg: []const u8) void {
        if (self.entries.items.len >= MAX_EVENTS) {
            self.entries.items[0].deinit(self.allocator);
            _ = self.entries.orderedRemove(0);
        }
        const k = dupeSanitized(self.allocator, kind, 32) catch return;
        const p = dupeSanitized(self.allocator, peer, 64) catch {
            self.allocator.free(k);
            return;
        };
        const m = dupeSanitized(self.allocator, msg, 160) catch {
            self.allocator.free(k);
            self.allocator.free(p);
            return;
        };
        const entry = EventEntry{
            .id = self.next_id,
            .ts_sec = compat.nowSec(),
            .kind = k,
            .peer = p,
            .msg = m,
        };
        self.entries.append(self.allocator, entry) catch {
            self.allocator.free(k);
            self.allocator.free(p);
            self.allocator.free(m);
            return;
        };
        self.next_id += 1;
    }
};

const BridgedUnixStream = struct {
    cfd: posix.socket_t,
    sess_key: u64,
    sid: u64,
    pending_to_cfd: std.ArrayList(u8) = .empty,
    cfd_eof: bool = false,
    quic_eof: bool = false,

    fn deinit(self: *BridgedUnixStream, allocator: std.mem.Allocator) void {
        compat.closeFd(self.cfd);
        self.pending_to_cfd.deinit(allocator);
    }
};

fn setFdNonBlock(fd: posix.socket_t) void {
    const cur = linux.fcntl(fd, posix.F.GETFL, @as(usize, 0));
    if (linux.errno(cur) == .SUCCESS) {
        _ = linux.fcntl(fd, posix.F.SETFL, cur | 0o4000);
    }
}

fn findSessionKey(mgr: *peer_mgr.PeerManager, target: *qs.PeerSession) ?u64 {
    var it = mgr.sessions.iterator();
    while (it.next()) |e| {
        if (e.value_ptr.* == target) return e.key_ptr.*;
    }
    return null;
}

fn pumpBridgedStreams(allocator: std.mem.Allocator, mgr: *peer_mgr.PeerManager, list: *std.ArrayList(BridgedUnixStream)) void {
    var buf: [16384]u8 = undefined;
    var i: usize = 0;
    while (i < list.items.len) {
        var b = &list.items[i];
        const sess = mgr.sessions.get(b.sess_key) orelse {
            b.deinit(allocator);
            _ = list.orderedRemove(i);
            continue;
        };

        // 1. Local CLI Unix fd -> remote QUIC stream.
        if (!b.cfd_eof) {
            var rounds: usize = 0;
            while (rounds < 8) : (rounds += 1) {
                const avail = sess.streamWritableBytes(b.sid);
                if (avail == 0) break;
                const cap = @min(buf.len, avail);
                const rc = linux.read(b.cfd, &buf, cap);
                const e = linux.errno(rc);
                if (e == .AGAIN or e == .INTR) break;
                if (e != .SUCCESS or rc == 0) {
                    b.cfd_eof = true;
                    sess.transport.closeStream(b.sid) catch {};
                    break;
                }
                sess.sendOnStreamNonblock(b.sid, buf[0..rc]) catch {
                    b.cfd_eof = true;
                    break;
                };
            }
        }

        // 2. Remote QUIC stream -> pending_to_cfd -> local CLI Unix fd.
        const MAX_BRIDGE_PENDING: usize = 2 * 1024 * 1024;
        var overflow = false;
        if (!b.quic_eof) {
            var rounds: usize = 0;
            while (rounds < 8) : (rounds += 1) {
                const n = sess.transport.receiveFromStream(b.sid, &buf) catch |err| {
                    if (err == error.StreamClosed) b.quic_eof = true;
                    break;
                };
                if (n == 0) break;
                if (b.pending_to_cfd.items.len + n > MAX_BRIDGE_PENDING) {
                    overflow = true;
                    break;
                }
                b.pending_to_cfd.appendSlice(allocator, buf[0..n]) catch {
                    overflow = true;
                    break;
                };
            }
        }
        if (overflow) {
            sess.transport.closeStream(b.sid) catch {};
            b.deinit(allocator);
            _ = list.orderedRemove(i);
            continue;
        }

        if (b.pending_to_cfd.items.len > 0) {
            const rc = linux.write(b.cfd, b.pending_to_cfd.items.ptr, b.pending_to_cfd.items.len);
            const e = linux.errno(rc);
            if (e == .SUCCESS and rc > 0) {
                const written: usize = @intCast(rc);
                if (written >= b.pending_to_cfd.items.len) {
                    b.pending_to_cfd.clearRetainingCapacity();
                } else {
                    const rem = b.pending_to_cfd.items.len - written;
                    std.mem.copyForwards(u8, b.pending_to_cfd.items[0..rem], b.pending_to_cfd.items[written..]);
                    b.pending_to_cfd.items.len = rem;
                }
            } else if (e != .AGAIN and e != .INTR) {
                sess.transport.closeStream(b.sid) catch {};
                b.deinit(allocator);
                _ = list.orderedRemove(i);
                continue;
            }
        }

        if (b.quic_eof and b.pending_to_cfd.items.len == 0) {
            if (!b.cfd_eof) sess.transport.closeStream(b.sid) catch {};
            b.deinit(allocator);
            _ = list.orderedRemove(i);
            continue;
        }
        i += 1;
    }
}

fn ensurePeerSession(
    mgr: *peer_mgr.PeerManager,
    disp: *dispatcher.StreamDispatcher,
    peer_q: []const u8,
) !*qs.PeerSession {
    if (mgr.findSessionByNameOrDid(peer_q)) |s| return s;
    if (mgr.roster.findPeer(peer_q)) |peer| {
        if (peer.endpoints.items.len > 0) {
            if (mgr.dialExpected(peer.endpoints.items[0], peer.did, null, 2500)) |s| return s else |_| {}
        }
        if (disp.relay_client.triggerPunch(mgr, &disp.ice_mgr, peer.did)) |_| {
            const deadline = compat.monoMs() + 3500;
            while (compat.monoMs() < deadline) {
                try mgr.tick(15);
                disp.tick(mgr);
                if (mgr.findSessionByDid(peer.did)) |s| return s;
            }
        } else |_| {}
        // Direct ICE failed or timed out: fall back to blind E2E relay tunnel through gate.
        if (disp.relay_client.initiateBridge(mgr, peer.did)) |_| {
            const rdl = compat.monoMs() + 4000;
            while (compat.monoMs() < rdl) {
                try mgr.tick(15);
                disp.tick(mgr);
                if (mgr.findSessionByDid(peer.did)) |s| return s;
            }
        } else |_| {}
    }
    if (!std.mem.startsWith(u8, peer_q, "did:") and std.mem.indexOfScalar(u8, peer_q, ':') != null) {
        return try mgr.dial(peer_q, null, 3000);
    }
    return error.PeerOffline;
}

const MAX_BRIDGED_STREAMS: usize = 64;

const StreamOpenOutcome = enum {
    not_stream_open,
    promoted,
    errored,
};

fn tryHandleStreamOpen(
    allocator: std.mem.Allocator,
    mgr: *peer_mgr.PeerManager,
    disp: *dispatcher.StreamDispatcher,
    cfd: posix.socket_t,
    bridged: *std.ArrayList(BridgedUnixStream),
    req_json: []const u8,
) StreamOpenOutcome {
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, req_json, .{}) catch return .not_stream_open;
    defer parsed.deinit();
    if (parsed.value != .object) return .not_stream_open;
    const call_v = parsed.value.object.get("call") orelse return .not_stream_open;
    if (call_v != .string or !std.mem.eql(u8, call_v.string, "stream.open")) return .not_stream_open;

    tryHandleStreamOpenInner(allocator, mgr, disp, cfd, bridged, parsed.value.object) catch |err| {
        const emsg = std.fmt.allocPrint(allocator, "{{\"ok\":false,\"error\":\"{s}\"}}", .{@errorName(err)}) catch "{\"ok\":false}";
        defer if (emsg.len > 12) allocator.free(emsg);
        wire.writeFrameFd(cfd, emsg) catch {};
        return .errored;
    };
    return .promoted;
}

fn tryHandleStreamOpenInner(
    allocator: std.mem.Allocator,
    mgr: *peer_mgr.PeerManager,
    disp: *dispatcher.StreamDispatcher,
    cfd: posix.socket_t,
    bridged: *std.ArrayList(BridgedUnixStream),
    root_obj: std.json.ObjectMap,
) !void {
    if (bridged.items.len >= MAX_BRIDGED_STREAMS) return error.TooManyStreams;
    const arg_v = root_obj.get("arg") orelse return error.MissingArg;
    if (arg_v != .object) return error.InvalidArg;
    const peer_q = getStr(arg_v.object, "peer") orelse return error.MissingPeer;
    const kind_int: u8 = blk: {
        if (arg_v.object.get("kind")) |kv| if (kv == .integer and kv.integer >= 0 and kv.integer <= 255) break :blk @intCast(kv.integer);
        return error.InvalidKind;
    };
    const kind = wire.StreamKind.fromByte(kind_int) orelse return error.InvalidKind;
    switch (kind) {
        .ssh, .pipe, .proxy => {},
        else => return error.InvalidKind,
    }

    const sess = try ensurePeerSession(mgr, disp, peer_q);

    const sess_key = findSessionKey(mgr, sess) orelse return error.SessionNotFound;
    const sid = try sess.transport.openStream();
    errdefer sess.transport.closeStream(sid) catch {};
    try sess.transport.sendOnStream(sid, &[_]u8{@backingInt(kind)});

    const ep_str = if (sess.transport.peer_address) |pa|
        wire.formatStorage(allocator, pa) catch try allocator.dupe(u8, sess.peer_name)
    else
        try allocator.dupe(u8, sess.peer_name);
    defer allocator.free(ep_str);

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    var nbuf: [32]u8 = undefined;
    try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[{\"stream_id\":");
    try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{sid}));
    try out.appendSlice(allocator, ",\"endpoint\":");
    try wire.jsonEscapeAppend(allocator, &out, ep_str);
    try out.appendSlice(allocator, ",\"path\":");
    try wire.jsonEscapeAppend(allocator, &out, sess.path.asStr());
    try out.appendSlice(allocator, "}]}");

    try wire.writeFrameFd(cfd, out.items);
    setFdNonBlock(cfd);
    try bridged.append(allocator, .{
        .cfd = cfd,
        .sess_key = sess_key,
        .sid = sid,
    });
}

fn handleSignal(_: linux.SIG) callconv(.c) void {
    g_stop_requested.store(true, .release);
}

fn installSignalHandlers() void {
    var sa: linux.Sigaction = .{
        .handler = .{ .handler = handleSignal },
        .mask = linux.sigemptyset(),
        .flags = 0,
    };
    _ = linux.sigaction(linux.SIG.INT, &sa, null);
    _ = linux.sigaction(linux.SIG.TERM, &sa, null);

    // Ignore SIGPIPE so disconnected CLI Unix sockets never kill the daemon.
    var ign: linux.Sigaction = .{
        .handler = .{ .handler = linux.SIG.IGN },
        .mask = linux.sigemptyset(),
        .flags = 0,
    };
    _ = linux.sigaction(linux.SIG.PIPE, &ign, null);
}

fn dialConfiguredRelays(mgr: *peer_mgr.PeerManager, rt: *const lua_runtime.LuaRuntime, roster: *const roster_mod.Roster, self_did: []const u8) void {
    if (rt.config.node_role == .relay) return;
    for (rt.config.relays.items) |rel| {
        _ = mgr.dial(rel, null, 800) catch {};
    }
    const now_sec = compat.nowSec();
    for (roster.peers.items) |peer| {
        if (!peer.isActive(now_sec) or peer.role != .relay) continue;
        if (std.mem.eql(u8, peer.did, self_did)) continue;
        if (peer.endpoints.items.len > 0 and mgr.findSessionByDid(peer.did) == null) {
            _ = mgr.dialExpected(peer.endpoints.items[0], peer.did, null, 1500) catch {};
        }
    }
}

const LuaHookCtx = struct {
    rt: *lua_runtime.LuaRuntime,
    vpn: *?vpn_tun.VpnEngine,
    roster: *roster_mod.Roster,
    events: *EventLog,
    self_did: []const u8,

    fn onPeerUp(ctx: ?*anyopaque, sess: *qs.PeerSession) void {
        const self: *@This() = @ptrCast(@alignCast(ctx orelse return));
        if (self.vpn.*) |*ve| ve.syncRoutes(self.roster, self.self_did) catch {};
        self.events.push("up", sess.peer_name, sess.path.asStr());
        const fields = .{
            .{ "name", sess.peer_name },
            .{ "did", sess.peer_did },
            .{ "path", sess.path.asStr() },
        };
        self.rt.fireHook("_peer_up", &fields);
        self.rt.fireHook("_peer_connect", &fields);
    }

    fn onPeerDown(ctx: ?*anyopaque, sess: *qs.PeerSession) void {
        const self: *@This() = @ptrCast(@alignCast(ctx orelse return));
        if (self.vpn.*) |*ve| ve.syncRoutes(self.roster, self.self_did) catch {};
        const reason = if (self.roster.isRevokedDid(sess.peer_did))
            "revoked"
        else if (self.roster.isExpiredDid(sess.peer_did))
            "lease expired"
        else
            "disconnected";
        self.events.push("down", sess.peer_name, reason);
        self.rt.fireHook("_peer_down", &.{
            .{ "name", sess.peer_name },
            .{ "did", sess.peer_did },
            .{ "path", sess.path.asStr() },
        });
    }

    fn onPeerJoin(ctx: ?*anyopaque, sess: *qs.PeerSession) void {
        const self: *@This() = @ptrCast(@alignCast(ctx orelse return));
        if (self.vpn.*) |*ve| ve.syncRoutes(self.roster, self.self_did) catch {};
        self.events.push("join", sess.peer_name, "enrolled via PQ invite");
        self.rt.fireHook("_peer_join", &.{
            .{ "name", sess.peer_name },
            .{ "did", sess.peer_did },
        });
    }
};

pub fn handleDaemon(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{ "config", "listen", "dns-port", "cidr", "join" });
    defer parsed.deinit();

    const userspace = parsed.hasFlag("userspace") or !parsed.hasFlag("system");
    const ephemeral = parsed.hasFlag("ephemeral");
    var p = try paths_mod.Paths.resolve(allocator, !userspace);
    defer p.deinit();
    if (ephemeral) {
        try p.ensureRuntimeDir();
    } else {
        try p.ensureStateDirs();
    }

    var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
    defer rt.deinit();

    if (parsed.hasFlag("relay")) {
        rt.config.node_role = .relay;
    }
    if (parsed.hasFlag("tun")) {
        rt.config.vpn.enable = true;
    }
    if (parsed.getValue("cidr")) |c_val| {
        if (rt.config.vpn.cidr) |old| allocator.free(old);
        rt.config.vpn.cidr = try allocator.dupe(u8, c_val);
    }
    if (parsed.hasFlag("dns")) {
        rt.config.vpn.dns_enable = true;
    }
    if (parsed.getValue("dns-port")) |dp_str| {
        if (std.fmt.parseInt(u16, dp_str, 10)) |dp| {
            rt.config.vpn.dns_port = dp;
        } else |_| {}
    }
    // Blind relay nodes never expose L3 TUN, MagicDNS, or exit-node routing.
    if (rt.config.node_role == .relay) {
        rt.config.vpn.enable = false;
        rt.config.vpn.dns_enable = false;
        rt.config.vpn.exit_node = false;
    }

    var id = if (ephemeral) blk: {
        var seed: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &seed);
        compat.randomBytes(&seed);
        break :blk try identity_mod.NodeIdentity.fromSeed(allocator, seed);
    } else try identity_mod.NodeIdentity.loadOrCreate(allocator, &p);
    defer id.deinit();
    id.applyCidr(rt.config.vpn.cidrStr());

    const roster_path: ?[]u8 = if (ephemeral) null else try p.rosterLockFile();
    defer if (roster_path) |rp| allocator.free(rp);
    const invites_path: ?[]u8 = if (ephemeral) null else try std.fmt.allocPrint(allocator, "{s}/invites.json", .{p.state_dir});
    defer if (invites_path) |ip| allocator.free(ip);

    var roster = if (roster_path) |rp|
        try roster_mod.Roster.loadOrInit(allocator, rp, id.did)
    else
        try roster_mod.Roster.init(allocator, id.did);
    defer roster.deinit();

    var invites = if (invites_path) |ip|
        try invite_mod.InviteStore.load(allocator, ip)
    else
        invite_mod.InviteStore.init(allocator);
    defer invites.deinit();
    defer {
        if (roster_path) |rp| {
            const rl = compat.FileLock.acquire(allocator, rp);
            defer if (rl) |l| l.release();
            roster.save(rp) catch {};
        }
        if (invites_path) |ip| {
            const il = compat.FileLock.acquire(allocator, ip);
            defer if (il) |l| l.release();
            invites.save(ip) catch {};
        }
    }

    var mgr = try peer_mgr.PeerManager.init(allocator, &id, &rt.config, &roster, &invites, parsed.getValue("listen"));
    defer mgr.deinit();
    mgr.roster_path = roster_path;
    mgr.invites_path = invites_path;

    var disp = dispatcher.StreamDispatcher.init(allocator);
    defer disp.deinit();
    disp.attach(&mgr);

    // Optional libvine L3 TUN overlay VPN (--system / --tun). MagicDNS is strictly opt-in (--dns).
    var vpn_engine: ?vpn_tun.VpnEngine = null;
    defer if (vpn_engine) |*v| v.deinit();
    var magic_dns: ?vpn_dns.MagicDnsServer = null;
    defer if (magic_dns) |*d| d.deinit();

    var event_log = EventLog.init(allocator);
    defer event_log.deinit();
    event_log.push("start", rt.config.node_name, if (ephemeral) "ephemeral PQ daemon ready" else "PQ daemon ready");

    var hook_ctx = LuaHookCtx{
        .rt = &rt,
        .vpn = &vpn_engine,
        .roster = &roster,
        .events = &event_log,
        .self_did = id.did,
    };
    disp.lifecycle_ctx = &hook_ctx;
    disp.on_peer_up = LuaHookCtx.onPeerUp;
    disp.on_peer_down = LuaHookCtx.onPeerDown;
    disp.on_peer_join = LuaHookCtx.onPeerJoin;

    const want_tun = rt.config.node_role != .relay and ((!userspace and rt.config.vpn.enable) or parsed.hasFlag("tun"));
    if (want_tun) {
        const cidr_base = identity_mod.parseCidrBase(rt.config.vpn.cidrStr());
        if (vpn_tun.VpnEngine.initLive(allocator, rt.config.vpn.interface, id.overlay_ipv4, cidr_base.prefix)) |ve| {
            vpn_engine = ve;
            vpn_engine.?.syncRoutes(&roster, id.did) catch {};
            disp.vpn_engine = &vpn_engine.?;
        } else |err| {
            ui.printErr(allocator, "vpn tun unavailable ({s}); continuing without TUN", .{@errorName(err)});
        }
    }
    // Always drop Linux capabilities (CAP_NET_ADMIN) after TUN initialization attempt.
    compat.dropAllCaps();
    if (rt.config.vpn.dns_enable) {
        if (vpn_dns.MagicDnsServer.bind(allocator, "127.0.0.1", rt.config.vpn.dns_port, rt.config.vpn.dns_domain)) |dns_srv| {
            magic_dns = dns_srv;
        } else |err| {
            ui.printErr(allocator, "magic dns bind failed ({s}); continuing without DNS", .{@errorName(err)});
        }
    }

    const sock_path = try p.socketFile();
    defer allocator.free(sock_path);
    const ipc_fd = try client.bindUnixSocketMode(sock_path, !userspace);
    defer {
        compat.closeFd(ipc_fd);
        compat.deleteFile(sock_path);
    }

    g_stop_requested.store(false, .release);
    installSignalHandlers();

    const role_s = rt.config.node_role.asStr();
    const mode_badge = if (ephemeral) "ephemeral" else if (userspace) "userspace" else "system";
    const mode_kind: ui.BadgeKind = if (ephemeral) .warn else if (userspace) .info else .warn;
    const mode_sub = if (ephemeral) "zero-trace in-memory session (no state written to disk)" else "listening on QUIC";
    ui.printHeadingBadge(allocator, "knot daemon", mode_badge, mode_kind, mode_sub);
    ui.printRule(allocator, 64);
    ui.printFactColored(allocator, "node", .accent, rt.config.node_name);
    ui.printFactBadge(allocator, "role", role_s, ui.Style.roleKind(role_s), "");
    ui.printFactColored(allocator, "crypto", .ok, identity_mod.PQ_SUITE_NAME);
    ui.printFactColored(allocator, "did", .mute, id.did);
    ui.printFactColored(allocator, "pq pin", .pink, id.pq_pin_b64);
    ui.printFactColored(allocator, "overlay", .info, id.overlayIpv4Str());
    ui.printFactColored(allocator, "quic udp", .pink, mgr.listen_addr);
    if (vpn_engine) |*ve| ui.printFactColored(allocator, "vpn tun", .ok, ve.ifnameSlice());
    if (magic_dns) |*md| {
        var dbuf: [48]u8 = undefined;
        const dstr = std.fmt.bufPrint(&dbuf, "127.0.0.1:{d} (*.{s})", .{ md.port, md.domain }) catch "127.0.0.1";
        ui.printFactColored(allocator, "magic dns", .warn, dstr);
    }
    ui.printFact(allocator, "socket", sock_path);

    // Optional startup --join <uri|-|env> (ideal for one-command --ephemeral guest sessions).
    if (parsed.getValue("join")) |raw_join| {
        var owned_join: ?[]u8 = null;
        defer if (owned_join) |oj| {
            std.crypto.secureZero(u8, oj);
            allocator.free(oj);
        };
        const join_uri: []const u8 = if (std.mem.eql(u8, raw_join, "-")) blk: {
            const raw = try compat.readAllFd(allocator, posix.STDIN_FILENO, 16 * 1024);
            owned_join = raw;
            break :blk std.mem.trim(u8, raw, " \t\r\n'\"");
        } else if (std.mem.eql(u8, raw_join, "env")) blk: {
            const ev = compat.getenv("KNOT_INVITE_URI") orelse return error.MissingInviteUri;
            break :blk std.mem.trim(u8, ev, " \t\r\n'\"");
        } else raw_join;

        var tok = try invite_mod.InviteToken.fromUri(allocator, join_uri);
        defer tok.deinit(allocator);
        if (!tok.verify(allocator)) {
            ui.printErr(allocator, "invite token signature invalid or expired", .{});
            return error.InvalidInviteSignature;
        }
        const sess = mgr.dial(tok.inviter_addr, &tok, 5000) catch |err| {
            ui.printErr(allocator, "startup join failed ({s}): {s}", .{ tok.inviter_addr, @errorName(err) });
            return err;
        };
        if (tok.peer_ttl_sec > 0) {
            var dbuf: [32]u8 = undefined;
            ui.printOk(allocator, "joined {s} ({s}) — peer lease: {s}", .{
                sess.peer_name,
                tok.inviter_addr,
                ui.formatDuration(&dbuf, tok.peer_ttl_sec),
            });
        } else {
            ui.printOk(allocator, "joined {s} ({s})", .{ sess.peer_name, tok.inviter_addr });
        }
        if (vpn_engine) |*ve| ve.syncRoutes(&roster, id.did) catch {};
    }

    // Dial configured relays and persisted roster relays on startup (non-relay nodes only).
    dialConfiguredRelays(&mgr, &rt, &roster, id.did);

    var ipc_clients: std.ArrayList(client.AcceptedIpc) = .empty;
    defer {
        for (ipc_clients.items) |ic| compat.closeFd(ic.fd);
        ipc_clients.deinit(allocator);
    }
    var bridged_streams: std.ArrayList(BridgedUnixStream) = .empty;
    defer {
        for (bridged_streams.items) |*b| b.deinit(allocator);
        bridged_streams.deinit(allocator);
    }

    var last_loop_ms = compat.monoMs();
    var last_relay_retry_ms = last_loop_ms;
    var last_iface_refresh_ms = last_loop_ms;

    while (!g_stop_requested.load(.acquire)) {
        const now = compat.monoMs();
        // Detect system sleep/wake jumps (>5s stall) and re-probe network immediately.
        if (now - last_loop_ms > 5_000) {
            disp.ice_mgr.refreshHostCandidates() catch {};
            disp.relay_client.forceRefresh();
            dialConfiguredRelays(&mgr, &rt, &roster, id.did);
            last_relay_retry_ms = now;
            last_iface_refresh_ms = now;
        }
        last_loop_ms = now;

        // Periodically refresh local interfaces for Wi-Fi / LAN roaming without restart.
        if (now - last_iface_refresh_ms >= 30_000) {
            last_iface_refresh_ms = now;
            disp.ice_mgr.refreshHostCandidates() catch {};
        }

        // Auto-reconnect relays if disconnected.
        if (rt.config.node_role != .relay and mgr.findRelaySession() == null and now - last_relay_retry_ms >= 15_000) {
            last_relay_retry_ms = now;
            dialConfiguredRelays(&mgr, &rt, &roster, id.did);
        }

        try mgr.tick(if (bridged_streams.items.len > 0) 4 else 20);
        disp.tick(&mgr);
        pumpBridgedStreams(allocator, &mgr, &bridged_streams);
        if (vpn_engine) |*ve| ve.pumpTunOutbound(&mgr);
        if (magic_dns) |*md| md.tick(&roster);

        // Auto-exit cleanly when an ephemeral session's own trust lease expires.
        if (ephemeral and roster.isExpiredDid(id.did)) {
            ui.printWarn(allocator, "ephemeral peer lease expired — disconnecting cleanly", .{});
            break;
        }

        // Accept new local Unix-socket IPC clients (non-blocking, capped at 8).
        while (client.acceptUnixVerifiedCred(ipc_fd, true, !userspace) catch null) |acc| {
            if (ipc_clients.items.len >= 8) {
                compat.closeFd(acc.fd);
                continue;
            }
            try ipc_clients.append(allocator, acc);
        }

        // Service ready IPC clients (persistent connections supporting multiple requests).
        var i: usize = 0;
        while (i < ipc_clients.items.len) {
            const ic = ipc_clients.items[i];
            const cfd = ic.fd;
            if (!wire.pollFdReadable(cfd, 0)) {
                i += 1;
                continue;
            }
            const req = wire.readFrameFd(allocator, cfd, 64 * 1024) catch {
                compat.closeFd(cfd);
                _ = ipc_clients.orderedRemove(i);
                continue;
            };
            defer allocator.free(req);

            switch (tryHandleStreamOpen(allocator, &mgr, &disp, cfd, &bridged_streams, req)) {
                .promoted => {
                    _ = ipc_clients.orderedRemove(i);
                    continue;
                },
                .errored => {
                    i += 1;
                    continue;
                },
                .not_stream_open => {},
            }

            const resp = dispatchIpcRequest(allocator, &mgr, &disp, &rt, &event_log, sock_path, userspace, ephemeral, if (vpn_engine != null) &vpn_engine.? else null, ic.uid, req) catch |err|
                try std.fmt.allocPrint(allocator, "{{\"ok\":false,\"error\":\"{s}\"}}", .{@errorName(err)});
            defer allocator.free(resp);

            wire.writeFrameFd(cfd, resp) catch {
                compat.closeFd(cfd);
                _ = ipc_clients.orderedRemove(i);
                continue;
            };
            i += 1;
        }
    }

    ui.printOk(allocator, "{s}", .{if (ephemeral) "ephemeral knot session closed (zero trace left on disk)" else "knot daemon stopped cleanly"});
}

fn isAdminIpcCaller(caller_uid: u32) bool {
    return caller_uid == compat.getUid() or caller_uid == 0;
}

pub fn dispatchIpcRequest(
    allocator: std.mem.Allocator,
    mgr: *peer_mgr.PeerManager,
    disp: *dispatcher.StreamDispatcher,
    rt: *const lua_runtime.LuaRuntime,
    events: *EventLog,
    sock_path: []const u8,
    userspace: bool,
    ephemeral: bool,
    vpn_engine: ?*vpn_tun.VpnEngine,
    caller_uid: u32,
    req_json: []const u8,
) ![]u8 {
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, req_json, .{});
    defer parsed.deinit();
    if (parsed.value != .object) return error.InvalidRequest;
    const call_v = parsed.value.object.get("call") orelse return error.MissingCall;
    if (call_v != .string) return error.InvalidCall;
    const call_name = call_v.string;
    const arg_v = parsed.value.object.get("arg") orelse blk: {
        if (parsed.value.object.get("args")) |av| {
            if (av == .array and av.array.items.len > 0) break :blk av.array.items[0];
        }
        break :blk null;
    };

    // Check existing live daemon session or trigger ICE hole-punch when checking a peer.
    if (std.mem.eql(u8, call_name, "verbs")) {
        return allocator.dupe(u8, "{\"ok\":true,\"n\":1,\"result\":[[\"verbs\",\"client\",\"session\",\"status\",\"id\",\"peers\",\"peer\",\"events\",\"ping\",\"routes\",\"tunnels\",\"tools\",\"admin.invite\",\"admin.punch\",\"fleet.exec\"]]}");
    }
    if (std.mem.eql(u8, call_name, "client")) {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[");
        try wire.jsonEscapeAppend(allocator, &out, lua_rpc.CLIENT_LUA);
        try out.appendSlice(allocator, "]}");
        return out.toOwnedSlice(allocator);
    }
    if (std.mem.eql(u8, call_name, "session")) {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[{\"id\":");
        try wire.jsonEscapeAppend(allocator, &out, &mgr.identity.node_id_hex);
        try out.appendSlice(allocator, ",\"name\":");
        try wire.jsonEscapeAppend(allocator, &out, rt.config.node_name);
        try out.appendSlice(allocator, ",\"role\":");
        try wire.jsonEscapeAppend(allocator, &out, rt.config.node_role.asStr());
        try out.appendSlice(allocator, ",\"did\":");
        try wire.jsonEscapeAppend(allocator, &out, mgr.identity.did);
        try out.appendSlice(allocator, ",\"socket\":");
        try wire.jsonEscapeAppend(allocator, &out, sock_path);
        try out.appendSlice(allocator, "}]}");
        return out.toOwnedSlice(allocator);
    }
    if (std.mem.eql(u8, call_name, "id")) {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[{\"name\":");
        try wire.jsonEscapeAppend(allocator, &out, rt.config.node_name);
        try out.appendSlice(allocator, ",\"role\":");
        try wire.jsonEscapeAppend(allocator, &out, rt.config.node_role.asStr());
        try out.appendSlice(allocator, ",\"did\":");
        try wire.jsonEscapeAppend(allocator, &out, mgr.identity.did);
        try out.appendSlice(allocator, ",\"node_id\":");
        try wire.jsonEscapeAppend(allocator, &out, &mgr.identity.node_id_hex);
        try out.appendSlice(allocator, ",\"overlay_ipv4\":");
        try wire.jsonEscapeAppend(allocator, &out, mgr.identity.overlayIpv4Str());
        try out.appendSlice(allocator, ",\"overlay_ipv6\":");
        try wire.jsonEscapeAppend(allocator, &out, mgr.identity.overlayIpv6Str());
        try out.appendSlice(allocator, "}]}");
        return out.toOwnedSlice(allocator);
    }
    if (std.mem.eql(u8, call_name, "status")) {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[{\"name\":");
        try wire.jsonEscapeAppend(allocator, &out, rt.config.node_name);
        try out.appendSlice(allocator, ",\"role\":");
        try wire.jsonEscapeAppend(allocator, &out, rt.config.node_role.asStr());
        try out.appendSlice(allocator, ",\"did\":");
        try wire.jsonEscapeAppend(allocator, &out, mgr.identity.did);
        try out.appendSlice(allocator, ",\"overlay_ipv4\":");
        try wire.jsonEscapeAppend(allocator, &out, mgr.identity.overlayIpv4Str());
        try out.appendSlice(allocator, ",\"listen\":");
        try wire.jsonEscapeAppend(allocator, &out, mgr.listen_addr);
        try out.appendSlice(allocator, ",\"socket\":");
        try wire.jsonEscapeAppend(allocator, &out, sock_path);
        try out.appendSlice(allocator, ",\"userspace\":");
        try out.appendSlice(allocator, if (userspace) "true" else "false");
        try out.appendSlice(allocator, ",\"ephemeral\":");
        try out.appendSlice(allocator, if (ephemeral) "true" else "false");
        try out.appendSlice(allocator, ",\"connected_peers\":");
        var nbuf: [32]u8 = undefined;
        try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{mgr.sessions.count()}));
        try out.appendSlice(allocator, ",\"roster_peers\":");
        try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{mgr.roster.peers.items.len}));
        try out.appendSlice(allocator, ",\"srflx\":");
        try wire.jsonEscapeAppend(allocator, &out, disp.ice_mgr.srflx_str orelse "");
        try out.appendSlice(allocator, ",\"nat_type\":");
        try wire.jsonEscapeAppend(allocator, &out, disp.ice_mgr.nat_type.asStr());
        try out.appendSlice(allocator, ",\"vpn_active\":");
        try out.appendSlice(allocator, if (vpn_engine != null and vpn_engine.?.active) "true" else "false");
        try out.appendSlice(allocator, ",\"dns_enabled\":");
        try out.appendSlice(allocator, if (rt.config.vpn.dns_enable) "true" else "false");
        try out.appendSlice(allocator, ",\"crypto\":");
        try wire.jsonEscapeAppend(allocator, &out, identity_mod.PQ_SUITE_NAME);
        try out.appendSlice(allocator, ",\"pq_pin\":");
        try wire.jsonEscapeAppend(allocator, &out, mgr.identity.pq_pin_b64);
        try out.appendSlice(allocator, "}]}");
        return out.toOwnedSlice(allocator);
    }
    if (std.mem.eql(u8, call_name, "peers")) {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[[");
        for (mgr.roster.peers.items, 0..) |p, idx| {
            if (idx > 0) try out.append(allocator, ',');
            try appendPeerJson(allocator, &out, mgr, &p);
        }
        try out.appendSlice(allocator, "]]}");
        return out.toOwnedSlice(allocator);
    }
    if (std.mem.eql(u8, call_name, "peer")) {
        const query = if (arg_v) |a| (if (a == .string) a.string else "") else "";
        const found = mgr.roster.findPeer(query) orelse return allocator.dupe(u8, "{\"ok\":true,\"n\":1,\"result\":[null]}");
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[");
        try appendPeerJson(allocator, &out, mgr, found);
        try out.appendSlice(allocator, "]}");
        return out.toOwnedSlice(allocator);
    }
    if (std.mem.eql(u8, call_name, "tools")) {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[[");
        for (rt.config.tools.items, 0..) |t, idx| {
            if (idx > 0) try out.append(allocator, ',');
            try out.appendSlice(allocator, "{\"name\":");
            try wire.jsonEscapeAppend(allocator, &out, t.name);
            try out.appendSlice(allocator, ",\"transport\":");
            try wire.jsonEscapeAppend(allocator, &out, t.transport.asStr());
            try out.appendSlice(allocator, ",\"landlock\":");
            try wire.jsonEscapeAppend(allocator, &out, if (t.sandbox.landlock) "true" else "false");
            try out.append(allocator, '}');
        }
        try out.appendSlice(allocator, "]]}");
        return out.toOwnedSlice(allocator);
    }
    if (std.mem.eql(u8, call_name, "tunnels")) {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[[");
        for (rt.config.tunnels.items, 0..) |t, idx| {
            if (idx > 0) try out.append(allocator, ',');
            try out.appendSlice(allocator, "{\"name\":");
            try wire.jsonEscapeAppend(allocator, &out, t.name);
            try out.appendSlice(allocator, ",\"peer\":");
            try wire.jsonEscapeAppend(allocator, &out, t.peer);
            try out.appendSlice(allocator, ",\"kind\":");
            try wire.jsonEscapeAppend(allocator, &out, t.kind.asStr());
            try out.appendSlice(allocator, ",\"spec\":");
            try wire.jsonEscapeAppend(allocator, &out, t.spec);
            try out.append(allocator, '}');
        }
        try out.appendSlice(allocator, "]]}");
        return out.toOwnedSlice(allocator);
    }
    if (std.mem.eql(u8, call_name, "routes")) {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[[");
        var first = true;
        const now_sec = compat.nowSec();
        for (mgr.roster.peers.items) |p| {
            if (!p.isActive(now_sec)) continue;
            for (p.subnets.items) |cidr| {
                if (!first) try out.append(allocator, ',');
                first = false;
                try out.appendSlice(allocator, "{\"cidr\":");
                try wire.jsonEscapeAppend(allocator, &out, cidr);
                try out.appendSlice(allocator, ",\"via\":");
                try wire.jsonEscapeAppend(allocator, &out, p.name);
                try out.append(allocator, '}');
            }
        }
        try out.appendSlice(allocator, "]]}");
        return out.toOwnedSlice(allocator);
    }
    if (std.mem.eql(u8, call_name, "events")) {
        const since_id: u64 = blk: {
            if (arg_v) |a| if (a == .integer and a.integer >= 0) break :blk @intCast(a.integer);
            break :blk 0;
        };
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[[");
        var first = true;
        var nbuf: [32]u8 = undefined;
        for (events.entries.items) |ev| {
            if (ev.id <= since_id) continue;
            if (!first) try out.append(allocator, ',');
            first = false;
            try out.appendSlice(allocator, "{\"id\":");
            try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{ev.id}));
            try out.appendSlice(allocator, ",\"ts\":");
            try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{ev.ts_sec}));
            try out.appendSlice(allocator, ",\"kind\":");
            try wire.jsonEscapeAppend(allocator, &out, ev.kind);
            try out.appendSlice(allocator, ",\"peer\":");
            try wire.jsonEscapeAppend(allocator, &out, ev.peer);
            try out.appendSlice(allocator, ",\"msg\":");
            try wire.jsonEscapeAppend(allocator, &out, ev.msg);
            try out.append(allocator, '}');
        }
        try out.appendSlice(allocator, "]]}");
        return out.toOwnedSlice(allocator);
    }
    if (std.mem.eql(u8, call_name, "ping")) {
        const query = if (arg_v) |a| (if (a == .string) a.string else if (a == .object) (getStr(a.object, "peer") orelse "") else "") else "";
        const sess = try ensurePeerSession(mgr, disp, query);
        const cid_key = wire.cidKey(sess.local_cid);
        const start_ms = compat.monoMs();
        var pbuf: [96]u8 = undefined;
        const ping_msg = try std.fmt.bufPrint(&pbuf, "{{\"type\":\"ping\",\"ts\":{d}}}", .{start_ms});
        try sess.sendCtrlJson(ping_msg);
        const deadline = start_ms + 2500;
        var pong_sess: ?*qs.PeerSession = null;
        while (compat.monoMs() < deadline) {
            try mgr.tick(10);
            disp.tick(mgr);
            const cur = mgr.sessions.get(cid_key) orelse return error.SessionClosed;
            if (cur.last_pong_ms >= start_ms) {
                pong_sess = cur;
                break;
            }
        }
        const live = pong_sess orelse return error.PingTimeout;
        const ep_str = if (live.transport.peer_address) |pa|
            wire.formatStorage(allocator, pa) catch try allocator.dupe(u8, live.peer_name)
        else
            try allocator.dupe(u8, live.peer_name);
        defer allocator.free(ep_str);
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        var nbuf: [32]u8 = undefined;
        try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[{\"peer\":");
        try wire.jsonEscapeAppend(allocator, &out, live.peer_name);
        try out.appendSlice(allocator, ",\"path\":");
        try wire.jsonEscapeAppend(allocator, &out, live.path.asStr());
        try out.appendSlice(allocator, ",\"rtt_ms\":");
        try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{live.rtt_ms}));
        try out.appendSlice(allocator, ",\"endpoint\":");
        try wire.jsonEscapeAppend(allocator, &out, ep_str);
        try out.appendSlice(allocator, "}]}");
        return out.toOwnedSlice(allocator);
    }
    if (std.mem.eql(u8, call_name, "admin.invite")) {
        if (!isAdminIpcCaller(caller_uid)) return error.AccessDenied;
        const obj = if (arg_v) |a| (if (a == .object) a.object else return error.InvalidArg) else return error.MissingArg;
        const req_addr = getStr(obj, "addr") orelse "";
        const req_name = getStr(obj, "name") orelse "";
        const req_role = if (getStr(obj, "role")) |r| config_mod.NodeRole.parse(r) else .peer;
        const ttl_sec: i64 = blk: {
            if (obj.get("ttl_sec")) |v| if (v == .integer and v.integer > 0 and v.integer <= 365 * 86400 * 10) break :blk v.integer;
            break :blk 15 * 60;
        };
        const peer_ttl_sec: i64 = blk: {
            if (obj.get("peer_ttl_sec")) |v| if (v == .integer and v.integer > 0 and v.integer <= 365 * 86400 * 10) break :blk v.integer;
            break :blk 0;
        };

        var tags_list: std.ArrayList([]const u8) = .empty;
        defer tags_list.deinit(allocator);
        if (obj.get("tags")) |tv| if (tv == .array) {
            for (tv.array.items) |it| if (it == .string) try tags_list.append(allocator, it.string);
        };
        var allow_list: std.ArrayList([]const u8) = .empty;
        defer allow_list.deinit(allocator);
        if (obj.get("allow")) |av| if (av == .array) {
            for (av.array.items) |it| if (it == .string) try allow_list.append(allocator, it.string);
        };

        var auto_addr: ?[]u8 = null;
        defer if (auto_addr) |a| allocator.free(a);
        const resolved_addr: []const u8 = if (req_addr.len > 0) req_addr else blk: {
            if (disp.ice_mgr.srflx_str) |sr| if (sr.len > 0) break :blk sr;
            if (rt.config.relays.items.len > 0) break :blk rt.config.relays.items[0];
            const hp = try wire.parseHostPort(mgr.listen_addr, 7443);
            const host = if (std.mem.eql(u8, hp.host, "0.0.0.0")) "127.0.0.1" else hp.host;
            auto_addr = try std.fmt.allocPrint(allocator, "{s}:{d}", .{ host, hp.port });
            break :blk auto_addr.?;
        };

        var tok = try invite_mod.mintInvite(allocator, mgr.identity, .{
            .inviter_addr = resolved_addr,
            .name = req_name,
            .role = req_role,
            .tags = tags_list.items,
            .allow = allow_list.items,
            .ttl_sec = ttl_sec,
            .peer_ttl_sec = peer_ttl_sec,
        });
        defer tok.deinit(allocator);

        if (mgr.invites_path) |ip| {
            const inv_lock = compat.FileLock.acquire(allocator, ip);
            defer if (inv_lock) |l| l.release();
            if (invite_mod.InviteStore.load(allocator, ip)) |fresh| {
                mgr.invites.deinit();
                mgr.invites.* = fresh;
            } else |_| {}
            try mgr.invites.add(try tok.clone(allocator));
            try mgr.invites.save(ip);
        } else {
            try mgr.invites.add(try tok.clone(allocator));
        }

        const uri = try tok.toUri(allocator);
        defer {
            std.crypto.secureZero(u8, uri);
            allocator.free(uri);
        }
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        var nbuf: [32]u8 = undefined;
        try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[{\"id\":");
        try wire.jsonEscapeAppend(allocator, &out, tok.id);
        try out.appendSlice(allocator, ",\"uri\":");
        try wire.jsonEscapeAppend(allocator, &out, uri);
        try out.appendSlice(allocator, ",\"addr\":");
        try wire.jsonEscapeAppend(allocator, &out, resolved_addr);
        try out.appendSlice(allocator, ",\"peer_ttl\":");
        try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{peer_ttl_sec}));
        try out.appendSlice(allocator, "}]}");
        return out.toOwnedSlice(allocator);
    }
    if (std.mem.eql(u8, call_name, "admin.revoke")) {
        if (!isAdminIpcCaller(caller_uid)) return error.AccessDenied;
        const query = if (arg_v) |a| (if (a == .string) a.string else "") else "";
        const did = try mgr.revokePeer(query);
        defer allocator.free(did);
        events.push("revoke", query, "revoked & gossiped");
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[{\"revoked\":");
        try wire.jsonEscapeAppend(allocator, &out, did);
        try out.appendSlice(allocator, "}]}");
        return out.toOwnedSlice(allocator);
    }
    if (std.mem.eql(u8, call_name, "admin.dial")) {
        if (!isAdminIpcCaller(caller_uid)) return error.AccessDenied;
        const addr = if (arg_v) |a| (if (a == .string) a.string else "") else "";
        const sess = try mgr.dial(addr, null, 3000);
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[{\"peer_did\":");
        try wire.jsonEscapeAppend(allocator, &out, sess.peer_did);
        try out.appendSlice(allocator, ",\"peer_name\":");
        try wire.jsonEscapeAppend(allocator, &out, sess.peer_name);
        try out.appendSlice(allocator, "}]}");
        return out.toOwnedSlice(allocator);
    }
    if (std.mem.eql(u8, call_name, "admin.join")) {
        if (!isAdminIpcCaller(caller_uid)) return error.AccessDenied;
        const uri = if (arg_v) |a| (if (a == .string) a.string else "") else "";
        var tok = try invite_mod.InviteToken.fromUri(allocator, uri);
        defer tok.deinit(allocator);
        if (!tok.verify(allocator)) return error.InvalidInviteSignature;
        const sess = try mgr.dial(tok.inviter_addr, &tok, 3000);
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[{\"peer_did\":");
        try wire.jsonEscapeAppend(allocator, &out, sess.peer_did);
        try out.appendSlice(allocator, ",\"peer_name\":");
        try wire.jsonEscapeAppend(allocator, &out, sess.peer_name);
        try out.appendSlice(allocator, "}]}");
        return out.toOwnedSlice(allocator);
    }

    if (std.mem.eql(u8, call_name, "admin.punch")) {
        const query = if (arg_v) |a| (if (a == .string) a.string else "") else "";
        const peer = mgr.roster.findPeer(query) orelse return error.PeerNotFound;
        if (mgr.findSessionByDid(peer.did)) |existing| {
            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(allocator);
            try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[{\"peer\":");
            try wire.jsonEscapeAppend(allocator, &out, peer.name);
            try out.appendSlice(allocator, ",\"path\":");
            try wire.jsonEscapeAppend(allocator, &out, existing.path.asStr());
            var nbuf: [32]u8 = undefined;
            try out.appendSlice(allocator, ",\"rtt_ms\":");
            try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{existing.rtt_ms}));
            try out.appendSlice(allocator, "}]}");
            return out.toOwnedSlice(allocator);
        }
        try disp.relay_client.triggerPunch(mgr, &disp.ice_mgr, peer.did);
        const deadline = compat.monoMs() + 4500;
        while (compat.monoMs() < deadline) {
            try mgr.tick(15);
            disp.tick(mgr);
            if (mgr.findSessionByDid(peer.did)) |sess| {
                var out: std.ArrayList(u8) = .empty;
                errdefer out.deinit(allocator);
                try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[{\"peer\":");
                try wire.jsonEscapeAppend(allocator, &out, peer.name);
                try out.appendSlice(allocator, ",\"path\":");
                try wire.jsonEscapeAppend(allocator, &out, sess.path.asStr());
                var nbuf: [32]u8 = undefined;
                try out.appendSlice(allocator, ",\"rtt_ms\":");
                try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{sess.rtt_ms}));
                try out.appendSlice(allocator, "}]}");
                return out.toOwnedSlice(allocator);
            }
        }
        return error.PunchTimeout;
    }

    if (std.mem.eql(u8, call_name, "fleet.exec")) {
        const obj = if (arg_v) |a| (if (a == .object) a.object else return error.InvalidArg) else return error.MissingArg;
        const peer_q = getStr(obj, "peer") orelse return error.MissingPeer;
        const cmd = getStr(obj, "cmd") orelse return error.MissingCmd;
        const cd = getStr(obj, "cd") orelse "";
        const timeout_ms: u32 = blk: {
            if (obj.get("timeout_ms")) |tv| if (tv == .integer and tv.integer > 0) {
                const clamped = @min(@max(tv.integer, 100), 60_000);
                break :blk @intCast(clamped);
            };
            break :blk 15_000;
        };

        const sess = try ensurePeerSession(mgr, disp, peer_q);
        const cid_key = wire.cidKey(sess.local_cid);

        var res = try link.clientExec(allocator, mgr, sess, cd, cmd, timeout_ms);
        defer res.deinit(allocator);

        const live = mgr.sessions.get(cid_key);
        const ep_str = if (live) |s| (if (s.transport.peer_address) |pa|
            wire.formatStorage(allocator, pa) catch try allocator.dupe(u8, s.peer_name)
        else
            try allocator.dupe(u8, s.peer_name)) else try allocator.dupe(u8, peer_q);
        defer allocator.free(ep_str);
        const path_str = if (live) |s| s.path.asStr() else "offline";

        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        var nbuf: [32]u8 = undefined;
        try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[{\"exit_code\":");
        try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{res.exit_code}));
        try out.appendSlice(allocator, ",\"stdout\":");
        try wire.jsonEscapeAppend(allocator, &out, res.stdout);
        try out.appendSlice(allocator, ",\"stderr\":");
        try wire.jsonEscapeAppend(allocator, &out, res.stderr);
        try out.appendSlice(allocator, ",\"endpoint\":");
        try wire.jsonEscapeAppend(allocator, &out, ep_str);
        try out.appendSlice(allocator, ",\"path\":");
        try wire.jsonEscapeAppend(allocator, &out, path_str);
        try out.appendSlice(allocator, "}]}");
        return out.toOwnedSlice(allocator);
    }

    if (std.mem.eql(u8, call_name, "vpn.up")) {
        if (!isAdminIpcCaller(caller_uid)) return error.AccessDenied;
        if (vpn_engine) |ve| {
            ve.active = true;
            ve.syncRoutes(mgr.roster, mgr.identity.did) catch {};
        }
        return allocator.dupe(u8, "{\"ok\":true,\"n\":1,\"result\":[true]}");
    }
    if (std.mem.eql(u8, call_name, "vpn.down")) {
        if (!isAdminIpcCaller(caller_uid)) return error.AccessDenied;
        if (vpn_engine) |ve| ve.active = false;
        return allocator.dupe(u8, "{\"ok\":true,\"n\":1,\"result\":[true]}");
    }
    if (std.mem.eql(u8, call_name, "vpn.exit")) {
        if (!isAdminIpcCaller(caller_uid)) return error.AccessDenied;
        const target = if (arg_v) |a| (if (a == .string) a.string else "off") else "off";
        if (vpn_engine) |ve| {
            if (std.mem.eql(u8, target, "off")) {
                try ve.routes.setExitNode(null);
            } else {
                const peer = mgr.roster.findPeer(target) orelse return error.PeerNotFound;
                try ve.routes.setExitNode(peer.did);
            }
            try ve.syncRoutes(mgr.roster, mgr.identity.did);
        }
        return allocator.dupe(u8, "{\"ok\":true,\"n\":1,\"result\":[true]}");
    }

    return error.UnknownVerb;
}

fn appendPeerJson(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    mgr: *peer_mgr.PeerManager,
    p: *const roster_mod.PeerEntry,
) !void {
    const is_self = std.mem.eql(u8, p.did, mgr.identity.did);
    const live = mgr.findSessionByDid(p.did);
    const expired = p.isExpired(compat.nowSec());
    var nbuf: [32]u8 = undefined;
    var pin_buf: [64]u8 = undefined;
    const ep_owned: ?[]u8 = if (live) |s| (if (s.transport.peer_address) |pa| wire.formatStorage(allocator, pa) catch null else null) else null;
    defer if (ep_owned) |e| allocator.free(e);
    const ep_str = ep_owned orelse (if (p.endpoints.items.len > 0) p.endpoints.items[0] else "");

    try out.appendSlice(allocator, "{\"name\":");
    try wire.jsonEscapeAppend(allocator, out, p.name);
    try out.appendSlice(allocator, ",\"did\":");
    try wire.jsonEscapeAppend(allocator, out, p.did);
    try out.appendSlice(allocator, ",\"pq_pin\":");
    try wire.jsonEscapeAppend(allocator, out, if (is_self) mgr.identity.pq_pin_b64 else (p.pqPinB64(allocator, &pin_buf) orelse ""));
    try out.appendSlice(allocator, ",\"role\":");
    try wire.jsonEscapeAppend(allocator, out, p.role.asStr());
    try out.appendSlice(allocator, ",\"status\":");
    try wire.jsonEscapeAppend(allocator, out, if (p.status == .trusted and expired) "expired" else p.status.asStr());
    try out.appendSlice(allocator, ",\"expires_at\":");
    try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{p.expires_at}));
    try out.appendSlice(allocator, ",\"expired\":");
    try out.appendSlice(allocator, if (expired) "true" else "false");
    try out.appendSlice(allocator, ",\"overlay_ipv4\":");
    try wire.jsonEscapeAppend(allocator, out, p.overlay_ipv4);
    try out.appendSlice(allocator, ",\"overlay_ipv6\":");
    try wire.jsonEscapeAppend(allocator, out, p.overlay_ipv6);
    try out.appendSlice(allocator, ",\"endpoint\":");
    try wire.jsonEscapeAppend(allocator, out, ep_str);
    try out.appendSlice(allocator, ",\"tags\":[");
    for (p.tags.items, 0..) |t, ti| {
        if (ti > 0) try out.append(allocator, ',');
        try wire.jsonEscapeAppend(allocator, out, t);
    }
    try out.appendSlice(allocator, "],\"allow\":[");
    for (p.allow.items, 0..) |a, ai| {
        if (ai > 0) try out.append(allocator, ',');
        try wire.jsonEscapeAppend(allocator, out, a);
    }
    try out.appendSlice(allocator, "],\"subnets\":[");
    for (p.subnets.items, 0..) |sub, si| {
        if (si > 0) try out.append(allocator, ',');
        try wire.jsonEscapeAppend(allocator, out, sub);
    }
    try out.appendSlice(allocator, "],\"is_self\":");
    try out.appendSlice(allocator, if (is_self) "true" else "false");
    try out.appendSlice(allocator, ",\"connected\":");
    try out.appendSlice(allocator, if (live != null or is_self) "true" else "false");
    try out.appendSlice(allocator, ",\"connected_at_ms\":");
    try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{if (live) |s| s.connected_at_ms else 0}));
    try out.appendSlice(allocator, ",\"path\":");
    try wire.jsonEscapeAppend(allocator, out, if (is_self) "self" else if (live) |s| s.path.asStr() else "offline");
    try out.appendSlice(allocator, ",\"rtt_ms\":");
    try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{if (live) |s| s.rtt_ms else 0}));
    try out.append(allocator, '}');
}

pub fn handleStatus(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{"config"});
    defer parsed.deinit();

    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    const sock = try p.socketFile();
    defer allocator.free(sock);

    if (client.callDaemon(allocator, sock, "{\"call\":\"status\"}")) |resp| {
        defer allocator.free(resp);
        if (parsed.hasFlag("json")) {
            compat.printStdout(allocator, "{s}\n", .{resp});
            return;
        }
        const j = try std.json.parseFromSlice(std.json.Value, allocator, resp, .{});
        defer j.deinit();
        if (j.value == .object) {
            if (j.value.object.get("result")) |res| {
                if (res == .array and res.array.items.len > 0 and res.array.items[0] == .object) {
                    const obj = res.array.items[0].object;
                    const name = getStr(obj, "name") orelse "knot";
                    const role = getStr(obj, "role") orelse "peer";
                    const is_userspace = if (obj.get("userspace")) |u| (u == .bool and u.bool) else true;
                    const is_ephemeral = if (obj.get("ephemeral")) |e| (e == .bool and e.bool) else false;
                    ui.printHeadingBadge(allocator, name, role, ui.Style.roleKind(role), "node status");
                    ui.printRule(allocator, 64);
                    ui.printFactBadge(
                        allocator,
                        "daemon",
                        if (is_ephemeral) "ephemeral" else "running",
                        if (is_ephemeral) .warn else .ok,
                        if (is_ephemeral) "zero-trace in-memory mode" else if (is_userspace) "userspace mode" else "system mode",
                    );
                    if (getStr(obj, "crypto")) |v| ui.printFactColored(allocator, "crypto", .ok, v);
                    if (getStr(obj, "did")) |v| {
                        var dbuf: [40]u8 = undefined;
                        ui.printFactColored(allocator, "did", .accent, ui.shortenDid(&dbuf, v));
                    }
                    if (getStr(obj, "pq_pin")) |v| ui.printFactColored(allocator, "pq pin", .pink, v);
                    if (getStr(obj, "overlay_ipv4")) |v| ui.printFactColored(allocator, "overlay", .info, v);
                    if (getStr(obj, "listen")) |v| ui.printFactColored(allocator, "quic udp", .pink, v);
                    if (getStr(obj, "srflx")) |srflx| if (srflx.len > 0) {
                        const nat_t = getStr(obj, "nat_type") orelse "cone-nat";
                        ui.printFactBadge(allocator, "public (ice)", nat_t, if (std.mem.eql(u8, nat_t, "symmetric-nat")) .warn else .ok, srflx);
                    };
                    const connected: i64 = if (obj.get("connected_peers")) |cp| (if (cp == .integer) cp.integer else 0) else 0;
                    const total: i64 = if (obj.get("roster_peers")) |rp| (if (rp == .integer) rp.integer else 0) else 0;
                    const st = ui.Style.init();
                    const peer_summary = try std.fmt.allocPrint(allocator, "{s}{d} connected{s} {s}/ {d} in roster{s}", .{
                        if (connected > 0) st.ok() else st.mute(), connected, st.reset(), st.mute(), total, st.reset(),
                    });
                    defer allocator.free(peer_summary);
                    ui.printFact(allocator, "peers", peer_summary);
                    if (total == 0) {
                        compat.writeStdout("\n");
                        ui.printHint(allocator, "pair another machine with `knot m invite` or `knot m join <uri>`", .{});
                    }
                    return;
                }
            }
        }
    } else |_| {}

    // Offline fallback: show local identity & persisted roster summary.
    var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
    defer rt.deinit();
    var id = try identity_mod.NodeIdentity.loadOrCreate(allocator, &p);
    defer id.deinit();
    const rp = try p.rosterLockFile();
    defer allocator.free(rp);
    var roster = try roster_mod.Roster.loadOrInit(allocator, rp, id.did);
    defer roster.deinit();

    if (parsed.hasFlag("json")) {
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(allocator);
        var nbuf: [32]u8 = undefined;
        try out.appendSlice(allocator, "{\"daemon\":\"stopped\",\"name\":");
        try wire.jsonEscapeAppend(allocator, &out, rt.config.node_name);
        try out.appendSlice(allocator, ",\"role\":");
        try wire.jsonEscapeAppend(allocator, &out, rt.config.node_role.asStr());
        try out.appendSlice(allocator, ",\"node_id\":");
        try wire.jsonEscapeAppend(allocator, &out, &id.node_id_hex);
        try out.appendSlice(allocator, ",\"did\":");
        try wire.jsonEscapeAppend(allocator, &out, id.did);
        try out.appendSlice(allocator, ",\"pq_pin\":");
        try wire.jsonEscapeAppend(allocator, &out, id.pq_pin_b64);
        try out.appendSlice(allocator, ",\"crypto\":");
        try wire.jsonEscapeAppend(allocator, &out, identity_mod.PQ_SUITE_NAME);
        try out.appendSlice(allocator, ",\"overlay_ipv4\":");
        try wire.jsonEscapeAppend(allocator, &out, id.overlayIpv4Str());
        try out.appendSlice(allocator, ",\"overlay_ipv6\":");
        try wire.jsonEscapeAppend(allocator, &out, id.overlayIpv6Str());
        try out.appendSlice(allocator, ",\"roster_peers\":");
        try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{roster.peers.items.len}));
        try out.appendSlice(allocator, "}\n");
        compat.writeStdout(out.items);
        return;
    }
    const role_s = rt.config.node_role.asStr();
    ui.printHeadingBadge(allocator, rt.config.node_name, role_s, ui.Style.roleKind(role_s), "node status");
    ui.printRule(allocator, 64);
    ui.printFactBadge(allocator, "daemon", "stopped", .warn, "offline");
    ui.printFactColored(allocator, "crypto", .ok, identity_mod.PQ_SUITE_NAME);
    ui.printFactColored(allocator, "did", .accent, id.did);
    ui.printFactColored(allocator, "pq pin", .pink, id.pq_pin_b64);
    ui.printFactColored(allocator, "node_id", .mute, &id.node_id_hex);
    ui.printFactColored(allocator, "overlay v4", .info, id.overlayIpv4Str());
    ui.printFactColored(allocator, "overlay v6", .info, id.overlayIpv6Str());
    ui.printFactColored(allocator, "listen", .pink, rt.config.listen);
    ui.printFact(allocator, "state dir", p.state_dir);
    var b: [32]u8 = undefined;
    ui.printFactColored(
        allocator,
        "roster peers",
        if (roster.peers.items.len > 0) .ok else .mute,
        std.fmt.bufPrint(&b, "{d}", .{roster.peers.items.len}) catch "0",
    );
    compat.writeStdout("\n");
    ui.printHint(allocator, "start daemon: knot n run --userspace", .{});
    if (roster.peers.items.len == 0) {
        ui.printHint(allocator, "pair a peer:  knot m invite  or  knot m join <knot://...>", .{});
    }
}

pub fn handleUpDown(allocator: std.mem.Allocator, args: []const []const u8, bring_up: bool) !void {
    var parsed = try cli.parse(allocator, args, &.{"config"});
    defer parsed.deinit();
    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    const sock = try p.socketFile();
    defer allocator.free(sock);
    const verb = if (bring_up) "{\"call\":\"vpn.up\"}" else "{\"call\":\"vpn.down\"}";
    if (client.callDaemon(allocator, sock, verb)) |resp| {
        defer allocator.free(resp);
        if (client.daemonReplyError(allocator, resp)) |err_msg| {
            defer allocator.free(err_msg);
            ui.printErr(allocator, "vpn {s} failed: {s}", .{ if (bring_up) "up" else "down", err_msg });
            std.process.exit(1);
        }
        ui.printOk(allocator, "vpn overlay {s}", .{if (bring_up) "up" else "down"});
    } else |_| {
        ui.printErr(allocator, "knot daemon is not running", .{});
        ui.printHintStderr(allocator, "start with `knot n run --system` to enable the libvine TUN VPN", .{});
        std.process.exit(1);
    }
}

pub fn handleExitNode(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{"config"});
    defer parsed.deinit();
    if (parsed.positionals.items.len == 0) {
        ui.printErr(allocator, "usage: knot w vpn exit <peer | off>", .{});
        ui.printHintStderr(allocator, "run `knot w vpn -h` for examples", .{});
        std.process.exit(2);
    }
    const target = parsed.positionals.items[0];
    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    const sock = try p.socketFile();
    defer allocator.free(sock);
    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(allocator);
    try req.appendSlice(allocator, "{\"call\":\"vpn.exit\",\"arg\":");
    try wire.jsonEscapeAppend(allocator, &req, target);
    try req.append(allocator, '}');
    if (client.callDaemon(allocator, sock, req.items)) |resp| {
        defer allocator.free(resp);
        if (client.daemonReplyError(allocator, resp)) |err_msg| {
            defer allocator.free(err_msg);
            ui.printErr(allocator, "exit node update failed: {s}", .{err_msg});
            std.process.exit(1);
        }
        ui.printOk(allocator, "exit node set to: {s}", .{target});
    } else |_| {
        ui.printErr(allocator, "knot daemon is not running", .{});
        ui.printHintStderr(allocator, "start with `knot n run --system` first", .{});
        std.process.exit(1);
    }
}

fn getStr(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = obj.get(key) orelse return null;
    if (v != .string) return null;
    return v.string;
}
