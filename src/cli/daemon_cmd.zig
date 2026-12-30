const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;
const compat = @import("../core/compat.zig");
const epoll_mod = @import("../core/epoll.zig");
const paths_mod = @import("../core/paths.zig");
const cli = @import("../core/cli.zig");
const ui = @import("../core/ui.zig");
const lua_runtime = @import("../core/lua/runtime.zig");
const lua_rpc = @import("../core/lua/rpc.zig");
const config_mod = @import("../core/lua/config.zig");
const identity_mod = @import("../mesh/identity.zig");
const roster_mod = @import("../mesh/roster.zig");
const invite_mod = @import("../mesh/invite.zig");
const mesh_store_mod = @import("../mesh/mesh_store.zig");
const bridge_mod = @import("../mesh/bridge.zig");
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
    const HALF_CLOSE_TIMEOUT_MS: i64 = 10_000;
    const IDLE_TIMEOUT_MS: i64 = 600_000;
    const BRIDGE_HIGH_WATER: usize = 256 * 1024;

    cfd: posix.socket_t,
    uid: u32 = 0,
    sess_key: u64,
    sid: u64,
    is_shell: bool = false,
    pending_to_cfd: std.ArrayList(u8) = .empty,
    pending_to_quic: std.ArrayList(u8) = .empty,
    cfd_eof: bool = false,
    quic_eof: bool = false,
    cfd_shutdown_sent: bool = false,
    half_closed_ms: i64 = 0,
    last_active_ms: i64 = 0,

    fn deinit(self: *BridgedUnixStream, allocator: std.mem.Allocator) void {
        compat.closeFd(self.cfd);
        self.pending_to_cfd.deinit(allocator);
        self.pending_to_quic.deinit(allocator);
    }
};

const IpcClient = struct {
    const MAX_REQ_BYTES: usize = 64 * 1024;
    const MAX_TX_BYTES: usize = 8 * 1024 * 1024;
    const PARTIAL_TIMEOUT_MS: i64 = 2_000;
    const IDLE_TIMEOUT_MS: i64 = 15_000;

    fd: posix.socket_t,
    uid: u32,
    rx_buf: std.ArrayList(u8) = .empty,
    tx_buf: std.ArrayList(u8) = .empty,
    rx_eof: bool = false,
    last_active_ms: i64,
    req_start_ms: i64 = 0,

    fn deinit(self: *IpcClient, allocator: std.mem.Allocator) void {
        compat.closeFd(self.fd);
        self.rx_buf.deinit(allocator);
        self.tx_buf.deinit(allocator);
    }

    fn queueFrame(self: *IpcClient, allocator: std.mem.Allocator, payload: []const u8) !void {
        if (payload.len > MAX_TX_BYTES or self.tx_buf.items.len + 4 + payload.len > MAX_TX_BYTES) return error.FrameTooLarge;
        var hdr: [4]u8 = undefined;
        std.mem.writeInt(u32, &hdr, @intCast(payload.len), .big);
        try self.tx_buf.appendSlice(allocator, &hdr);
        if (payload.len > 0) try self.tx_buf.appendSlice(allocator, payload);
    }

    fn flushTx(self: *IpcClient, now: i64) bool {
        if (self.tx_buf.items.len == 0) return true;
        const rc = linux.write(self.fd, self.tx_buf.items.ptr, self.tx_buf.items.len);
        const e = linux.errno(rc);
        if (e == .AGAIN or e == .INTR) return true;
        if (e != .SUCCESS or rc == 0) return false;
        self.last_active_ms = now;
        const written: usize = @intCast(rc);
        if (written >= self.tx_buf.items.len) {
            self.tx_buf.clearRetainingCapacity();
        } else {
            const rem = self.tx_buf.items.len - written;
            std.mem.copyForwards(u8, self.tx_buf.items[0..rem], self.tx_buf.items[written..]);
            self.tx_buf.items.len = rem;
        }
        return true;
    }
};

fn writeIpcFrameBounded(fd: posix.socket_t, payload: []const u8) !void {
    if (payload.len > 16 * 1024 * 1024) return error.FrameTooLarge;
    var hdr: [4]u8 = undefined;
    std.mem.writeInt(u32, &hdr, @intCast(payload.len), .big);
    const deadline = compat.monoMs() + 250;
    try writeAllFdBounded(fd, &hdr, deadline);
    if (payload.len > 0) try writeAllFdBounded(fd, payload, deadline);
}

fn writeAllFdBounded(fd: posix.socket_t, data: []const u8, deadline_ms: i64) !void {
    var off: usize = 0;
    while (off < data.len) {
        const rc = linux.write(fd, data[off..].ptr, data.len - off);
        const e = linux.errno(rc);
        if (e == .INTR) continue;
        if (e == .AGAIN) {
            const rem = deadline_ms - compat.monoMs();
            if (rem <= 0) return error.WriteFailed;
            var fds = [_]posix.pollfd{.{ .fd = fd, .events = posix.POLL.OUT, .revents = 0 }};
            const prc = linux.poll(&fds, 1, @intCast(@min(rem, 50)));
            if (linux.errno(prc) == .INTR) continue;
            if ((fds[0].revents & (posix.POLL.ERR | posix.POLL.HUP | posix.POLL.NVAL)) != 0) return error.WriteFailed;
            continue;
        }
        if (e != .SUCCESS or rc == 0) return error.WriteFailed;
        off += rc;
    }
}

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

fn flushPendingToCfd(b: *BridgedUnixStream, now: i64) bool {
    var rounds: usize = 0;
    while (b.pending_to_cfd.items.len > 0 and rounds < 8) : (rounds += 1) {
        const rc = linux.write(b.cfd, b.pending_to_cfd.items.ptr, b.pending_to_cfd.items.len);
        const e = linux.errno(rc);
        if (e == .AGAIN or e == .INTR) return true;
        if (e != .SUCCESS or rc == 0) return false;
        b.last_active_ms = now;
        const written: usize = @intCast(rc);
        if (written >= b.pending_to_cfd.items.len) {
            b.pending_to_cfd.clearRetainingCapacity();
            break;
        }
        const rem = b.pending_to_cfd.items.len - written;
        std.mem.copyForwards(u8, b.pending_to_cfd.items[0..rem], b.pending_to_cfd.items[written..]);
        b.pending_to_cfd.items.len = rem;
    }
    return true;
}

fn pumpBridgedStreams(allocator: std.mem.Allocator, mgr: *peer_mgr.PeerManager, list: *std.ArrayList(BridgedUnixStream)) void {
    const now = compat.monoMs();
    var buf: [16384]u8 = undefined;
    var i: usize = 0;
    while (i < list.items.len) {
        var b = &list.items[i];
        const sess = mgr.sessions.get(b.sess_key) orelse {
            b.quic_eof = true;
            b.cfd_eof = true;
            b.pending_to_quic.clearRetainingCapacity();
            if (b.pending_to_cfd.items.len > 0) {
                if (!flushPendingToCfd(b, now) or b.pending_to_cfd.items.len == 0 or
                    (b.last_active_ms > 0 and (now - b.last_active_ms) > BridgedUnixStream.HALF_CLOSE_TIMEOUT_MS))
                {
                    b.deinit(allocator);
                    _ = list.orderedRemove(i);
                    continue;
                }
                i += 1;
                continue;
            }
            b.deinit(allocator);
            _ = list.orderedRemove(i);
            continue;
        };
        if ((b.half_closed_ms > 0 and (now - b.last_active_ms) > BridgedUnixStream.HALF_CLOSE_TIMEOUT_MS) or
            (!b.is_shell and b.last_active_ms > 0 and (now - b.last_active_ms) > BridgedUnixStream.IDLE_TIMEOUT_MS))
        {
            sess.transport.closeStream(b.sid) catch {};
            b.deinit(allocator);
            _ = list.orderedRemove(i);
            continue;
        }

        // 1. Flush queued QUIC -> Unix bytes first so backpressure drains promptly.
        if (!flushPendingToCfd(b, now)) {
            sess.stopSending(b.sid, 0x01);
            sess.resetStream(b.sid, 0x01);
            sess.transport.closeStream(b.sid) catch {};
            b.deinit(allocator);
            _ = list.orderedRemove(i);
            continue;
        }

        // 2. Local CLI Unix fd -> remote QUIC stream.
        if (b.pending_to_quic.items.len > 0) {
            const avail = sess.streamWritableBytes(b.sid);
            if (avail > 0) {
                const take = @min(b.pending_to_quic.items.len, avail);
                sess.sendOnStreamNonblock(b.sid, b.pending_to_quic.items[0..take]) catch {
                    b.cfd_eof = true;
                    b.pending_to_quic.clearRetainingCapacity();
                    if (b.half_closed_ms == 0) b.half_closed_ms = now;
                    sess.transport.closeStream(b.sid) catch {};
                };
                if (!b.cfd_eof) {
                    b.last_active_ms = now;
                    const rem = b.pending_to_quic.items.len - take;
                    if (rem > 0) std.mem.copyForwards(u8, b.pending_to_quic.items[0..rem], b.pending_to_quic.items[take..]);
                    b.pending_to_quic.items.len = rem;
                }
            }
        }
        if (!b.cfd_eof and b.pending_to_quic.items.len == 0) {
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
                    if (b.half_closed_ms == 0) b.half_closed_ms = now;
                    sess.transport.closeStream(b.sid) catch {};
                    break;
                }
                b.last_active_ms = now;
                sess.sendOnStreamNonblock(b.sid, buf[0..rc]) catch {
                    b.cfd_eof = true;
                    if (b.half_closed_ms == 0) b.half_closed_ms = now;
                    sess.transport.closeStream(b.sid) catch {};
                    break;
                };
            }
        }

        // 3. Remote QUIC stream -> pending_to_cfd (bounded by QUIC flow-control backpressure).
        if (!b.quic_eof) {
            var rounds: usize = 0;
            while (rounds < 8 and b.pending_to_cfd.items.len < BridgedUnixStream.BRIDGE_HIGH_WATER) : (rounds += 1) {
                const n = sess.transport.receiveFromStream(b.sid, &buf) catch |err| {
                    if (err == error.StreamClosed or err == error.StreamNotFound) {
                        b.quic_eof = true;
                        if (b.half_closed_ms == 0) b.half_closed_ms = now;
                    }
                    break;
                };
                if (n == 0) break;
                b.last_active_ms = now;
                b.pending_to_cfd.appendSlice(allocator, buf[0..n]) catch break;
            }
        }

        if (!flushPendingToCfd(b, now)) {
            sess.stopSending(b.sid, 0x01);
            sess.resetStream(b.sid, 0x01);
            sess.transport.closeStream(b.sid) catch {};
            b.deinit(allocator);
            _ = list.orderedRemove(i);
            continue;
        }

        if (b.quic_eof and b.pending_to_cfd.items.len == 0 and !b.cfd_shutdown_sent) {
            _ = linux.shutdown(b.cfd, posix.SHUT.WR);
            b.cfd_shutdown_sent = true;
        }

        if (b.quic_eof and b.cfd_eof and b.pending_to_quic.items.len == 0 and b.pending_to_cfd.items.len == 0) {
            b.deinit(allocator);
            _ = list.orderedRemove(i);
            continue;
        }
        i += 1;
    }
}

fn ensurePeerSession(
    allocator: std.mem.Allocator,
    mgr: *peer_mgr.PeerManager,
    disp: *dispatcher.StreamDispatcher,
    peer_q: []const u8,
    allow_raw_dial: bool,
    timeout_ms: u32,
    bridged: ?*std.ArrayList(BridgedUnixStream),
) !*qs.PeerSession {
    if (mgr.findSessionByNameOrDid(peer_q)) |s| return s;
    const budget_ms: i64 = @max(@as(i64, timeout_ms), 500);
    const overall_deadline = compat.monoMs() + budget_ms;

    if (mgr.findPeer(peer_q)) |peer| {
        const peer_did = try allocator.dupe(u8, peer.did);
        defer allocator.free(peer_did);
        const first_ep: ?[]u8 = if (peer.endpoints.items.len > 0) try allocator.dupe(u8, peer.endpoints.items[0]) else null;
        defer if (first_ep) |ep| allocator.free(ep);

        if (first_ep) |ep| {
            const rem = overall_deadline - compat.monoMs();
            if (rem > 100) {
                const d_ms: u32 = @intCast(@min(rem, 1500));
                if (mgr.dialExpected(ep, peer_did, null, d_ms)) |s| return s else |_| {}
            }
        }
        if (compat.monoMs() < overall_deadline) {
            if (disp.relay_client.triggerPunch(mgr, &disp.ice_mgr, peer_did)) |_| {
                const deadline = @min(overall_deadline, compat.monoMs() + 2000);
                while (compat.monoMs() < deadline) {
                    try mgr.tick(15);
                    disp.tick(mgr);
                    if (bridged) |b| pumpBridgedStreams(allocator, mgr, b);
                    if (mgr.findSessionByDid(peer_did)) |s| return s;
                }
            } else |_| {}
        }
        if (compat.monoMs() < overall_deadline) {
            if (disp.relay_client.initiateBridge(mgr, peer_did)) |_| {
                while (compat.monoMs() < overall_deadline) {
                    try mgr.tick(15);
                    disp.tick(mgr);
                    if (bridged) |b| pumpBridgedStreams(allocator, mgr, b);
                    if (mgr.findSessionByDid(peer_did)) |s| return s;
                }
            } else |_| {}
        }
    }
    const rem_raw = overall_deadline - compat.monoMs();
    if (allow_raw_dial and rem_raw > 100 and !std.mem.startsWith(u8, peer_q, "did:") and std.mem.indexOfScalar(u8, peer_q, ':') != null) {
        return try mgr.dial(peer_q, null, @intCast(@min(rem_raw, 2500)));
    }
    return error.PeerOffline;
}

const MAX_BRIDGED_STREAMS: usize = 128;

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
    caller_uid: u32,
    req_json: []const u8,
) StreamOpenOutcome {
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, req_json, .{}) catch return .not_stream_open;
    defer parsed.deinit();
    if (parsed.value != .object) return .not_stream_open;
    const call_v = parsed.value.object.get("call") orelse return .not_stream_open;
    if (call_v != .string or !std.mem.eql(u8, call_v.string, "stream.open")) return .not_stream_open;

    tryHandleStreamOpenInner(allocator, mgr, disp, cfd, bridged, caller_uid, parsed.value.object) catch |err| {
        const emsg = std.fmt.allocPrint(allocator, "{{\"ok\":false,\"error\":\"{s}\"}}", .{@errorName(err)}) catch "{\"ok\":false}";
        defer if (emsg.len > 12) allocator.free(emsg);
        writeIpcFrameBounded(cfd, emsg) catch {};
        return .errored;
    };
    return .promoted;
}

const OpenedResolvedStream = struct {
    sess_key: u64,
    sid: u64,
    endpoint: []u8,
    path: []u8,
    peer_did: []u8,

    fn deinit(self: *OpenedResolvedStream, allocator: std.mem.Allocator) void {
        allocator.free(self.endpoint);
        allocator.free(self.path);
        allocator.free(self.peer_did);
    }
};

fn defaultCapForKind(kind: wire.StreamKind) []const u8 {
    return switch (kind) {
        .shell => "shell",
        .pipe => "pipe:*",
        .proxy => "proxy",
        else => "shell",
    };
}

fn applyClientStreamPriority(sess: *qs.PeerSession, sid: u64, kind: wire.StreamKind, cap: []const u8) void {
    switch (kind) {
        .shell => {
            if (std.mem.eql(u8, cap, "cp")) {
                sess.setStreamPriority(sid, 4, true);
            } else if (std.mem.eql(u8, cap, "exec")) {
                sess.setStreamPriority(sid, 2, true);
            } else {
                sess.setStreamPriority(sid, 1, true);
            }
        },
        .pipe => sess.setStreamPriority(sid, 2, true),
        .proxy => sess.setStreamPriority(sid, 4, true),
        .relay, .bridge => sess.setStreamPriority(sid, 3, true),
        .ctrl => sess.setStreamPriority(sid, 0, false),
    }
}

fn openResolvedStream(
    allocator: std.mem.Allocator,
    mgr: *peer_mgr.PeerManager,
    disp: *dispatcher.StreamDispatcher,
    peer_q: []const u8,
    kind: wire.StreamKind,
    cap_opt: ?[]const u8,
    allow_raw_dial: bool,
    timeout_ms: u32,
    bridged: ?*std.ArrayList(BridgedUnixStream),
) !OpenedResolvedStream {
    const eff_cap = if (cap_opt) |c| (if (c.len > 0) c else defaultCapForKind(kind)) else defaultCapForKind(kind);

    if (mgr.mesh_store) |ms| {
        switch (ms.resolvePeerTarget(peer_q)) {
            .direct => |d| {
                const target_did = try allocator.dupe(u8, d.peer.did);
                defer allocator.free(target_did);
                const sess = try ensurePeerSession(allocator, mgr, disp, target_did, allow_raw_dial, timeout_ms, bridged);
                const sess_key = findSessionKey(mgr, sess) orelse return error.SessionNotFound;
                const sid = try sess.transport.openStream();
                errdefer sess.transport.closeStream(sid) catch {};
                applyClientStreamPriority(sess, sid, kind, eff_cap);
                try sess.sendOnStreamNonblock(sid, &[_]u8{@backingInt(kind)});
                const ep_str = if (sess.effectivePeerAddress()) |pa|
                    wire.formatStorage(allocator, pa) catch try allocator.dupe(u8, sess.peer_name)
                else
                    try allocator.dupe(u8, sess.peer_name);
                errdefer allocator.free(ep_str);
                const path_s = try allocator.dupe(u8, sess.path.asStr());
                errdefer allocator.free(path_s);
                return .{
                    .sess_key = sess_key,
                    .sid = sid,
                    .endpoint = ep_str,
                    .path = path_s,
                    .peer_did = try allocator.dupe(u8, sess.peer_did),
                };
            },
            .bridged => |b| {
                const via_did = try allocator.dupe(u8, b.ad.via_did);
                defer allocator.free(via_did);
                const via_name = try allocator.dupe(u8, b.ad.via_name);
                defer allocator.free(via_name);
                const up_mesh_id = try allocator.dupe(u8, b.ad.upstream_mesh_id);
                defer allocator.free(up_mesh_id);
                const ad_alias = try allocator.dupe(u8, b.ad.alias);
                defer allocator.free(ad_alias);
                const ad_mode = b.ad.mode;

                const hop_sess = try ensurePeerSession(allocator, mgr, disp, via_did, false, timeout_ms, bridged);
                const hop_key = findSessionKey(mgr, hop_sess) orelse return error.SessionNotFound;
                if (ad_mode == .e2e) {
                    var e2e = try bridge_mod.openE2eIntroStream(allocator, mgr, hop_sess, up_mesh_id, ad_alias, eff_cap, timeout_ms);
                    defer e2e.deinit(allocator);
                    // Refuse confused-deputy redirection to self or any peer already trusted in any local mesh.
                    if (std.mem.eql(u8, e2e.target_did, mgr.identity.did) or ms.findPeerByDidAnyMesh(e2e.target_did) != null) {
                        if (mgr.sessions.get(hop_key)) |live_hop| live_hop.transport.closeStream(e2e.sid) catch {};
                        return error.AccessDenied;
                    }
                    const e2e_sess = blk: {
                        const live_hop = mgr.sessions.get(hop_key) orelse return error.SessionClosed;
                        if (mgr.findSessionByDid(e2e.target_did)) |existing| {
                            const voucher_match = existing.intro_voucher_did != null and std.mem.eql(u8, existing.intro_voucher_did.?, live_hop.peer_did);
                            const mesh_match = existing.intro_mesh_id != null and std.mem.eql(u8, existing.intro_mesh_id.?, e2e.intro.mesh_id);
                            const pq_match = existing.has_peer_pq_pub and identity_mod.verifyPqPin(allocator, existing.peer_did, &existing.peer_pq_pub, e2e.intro.dst_pq_pin);
                            if (!existing.is_server and existing.is_intro_client and voucher_match and mesh_match and pq_match) {
                                live_hop.transport.closeStream(e2e.sid) catch {};
                                break :blk existing;
                            }
                            live_hop.transport.closeStream(e2e.sid) catch {};
                            return error.AccessDenied;
                        }
                        const local_port = try disp.relay_client.attachExternalBridgeStream(live_hop, e2e.sid, e2e.target_did);
                        errdefer disp.relay_client.detachExternalBridgeByPort(local_port);
                        var lbuf: [32]u8 = undefined;
                        const laddr = try std.fmt.bufPrint(&lbuf, "127.0.0.1:{d}", .{local_port});
                        const intro_json = try e2e.intro.toJson(allocator);
                        defer allocator.free(intro_json);
                        break :blk try mgr.dialWithIntro(laddr, e2e.target_did, e2e.intro.dst_pq_pin, intro_json, timeout_ms);
                    };
                    const e2e_key = findSessionKey(mgr, e2e_sess) orelse return error.SessionNotFound;
                    const sid = try e2e_sess.transport.openStream();
                    errdefer e2e_sess.transport.closeStream(sid) catch {};
                    try e2e_sess.sendOnStreamNonblock(sid, &[_]u8{@backingInt(kind)});
                    return .{
                        .sess_key = e2e_key,
                        .sid = sid,
                        .endpoint = try std.fmt.allocPrint(allocator, "e2e via {s}", .{via_name}),
                        .path = try allocator.dupe(u8, "e2e"),
                        .peer_did = try allocator.dupe(u8, e2e_sess.peer_did),
                    };
                }
                const opened = try bridge_mod.openBastionHopStream(allocator, mgr, hop_sess, .{
                    .op = "hop",
                    .mesh_id = up_mesh_id,
                    .target = ad_alias,
                    .kind = @backingInt(kind),
                    .cap = eff_cap,
                    .ttl = mesh_store_mod.MAX_BRIDGE_HOPS,
                    .visited = &.{mgr.identity.did},
                }, timeout_ms);
                return .{
                    .sess_key = hop_key,
                    .sid = opened.sid,
                    .endpoint = try std.fmt.allocPrint(allocator, "via {s}", .{via_name}),
                    .path = try std.fmt.allocPrint(allocator, "hop:{d}", .{opened.hops}),
                    .peer_did = try allocator.dupe(u8, ""),
                };
            },
            .explicit_chain => |ec| {
                const hop_dir = switch (ms.resolvePeerTarget(ec.first_hop)) {
                    .direct => |d| d,
                    else => return error.PeerNotFound,
                };
                const hop_did = try allocator.dupe(u8, hop_dir.peer.did);
                defer allocator.free(hop_did);
                const hop_mesh_id = try allocator.dupe(u8, hop_dir.mesh.id);
                defer allocator.free(hop_mesh_id);
                const hop_name = try allocator.dupe(u8, hop_dir.peer.name);
                defer allocator.free(hop_name);

                const hop_sess = try ensurePeerSession(allocator, mgr, disp, hop_did, false, timeout_ms, bridged);
                const hop_key = findSessionKey(mgr, hop_sess) orelse return error.SessionNotFound;
                const opened = try bridge_mod.openBastionHopStream(allocator, mgr, hop_sess, .{
                    .op = "hop",
                    .mesh_id = hop_mesh_id,
                    .target = ec.rest,
                    .kind = @backingInt(kind),
                    .cap = eff_cap,
                    .ttl = mesh_store_mod.MAX_BRIDGE_HOPS,
                    .visited = &.{mgr.identity.did},
                }, timeout_ms);
                return .{
                    .sess_key = hop_key,
                    .sid = opened.sid,
                    .endpoint = try std.fmt.allocPrint(allocator, "via {s}", .{hop_name}),
                    .path = try std.fmt.allocPrint(allocator, "hop:{d}", .{opened.hops}),
                    .peer_did = try allocator.dupe(u8, ""),
                };
            },
            .ambiguous => return error.AmbiguousPeer,
            .not_found => {},
        }
    }

    const sess = try ensurePeerSession(allocator, mgr, disp, peer_q, allow_raw_dial, timeout_ms, bridged);
    const sess_key = findSessionKey(mgr, sess) orelse return error.SessionNotFound;
    const sid = try sess.transport.openStream();
    errdefer sess.transport.closeStream(sid) catch {};
    applyClientStreamPriority(sess, sid, kind, eff_cap);
    try sess.sendOnStreamNonblock(sid, &[_]u8{@backingInt(kind)});
    const ep_str = if (sess.effectivePeerAddress()) |pa|
        wire.formatStorage(allocator, pa) catch try allocator.dupe(u8, sess.peer_name)
    else
        try allocator.dupe(u8, sess.peer_name);
    errdefer allocator.free(ep_str);
    const path_s = try allocator.dupe(u8, sess.path.asStr());
    errdefer allocator.free(path_s);
    return .{
        .sess_key = sess_key,
        .sid = sid,
        .endpoint = ep_str,
        .path = path_s,
        .peer_did = try allocator.dupe(u8, sess.peer_did),
    };
}

fn tryHandleStreamOpenInner(
    allocator: std.mem.Allocator,
    mgr: *peer_mgr.PeerManager,
    disp: *dispatcher.StreamDispatcher,
    cfd: posix.socket_t,
    bridged: *std.ArrayList(BridgedUnixStream),
    caller_uid: u32,
    root_obj: std.json.ObjectMap,
) !void {
    if (!isAdminIpcCaller(caller_uid)) return error.AccessDenied;
    if (bridged.items.len >= MAX_BRIDGED_STREAMS) return error.TooManyStreams;
    const arg_v = root_obj.get("arg") orelse return error.MissingArg;
    if (arg_v != .object) return error.InvalidArg;
    const peer_q = getStr(arg_v.object, "peer") orelse return error.MissingPeer;
    const cap_opt = getStr(arg_v.object, "cap");
    const kind_int: u8 = blk: {
        if (arg_v.object.get("kind")) |kv| if (kv == .integer and kv.integer >= 0 and kv.integer <= 255) break :blk @intCast(kv.integer);
        return error.InvalidKind;
    };
    const kind = wire.StreamKind.fromByte(kind_int) orelse return error.InvalidKind;
    switch (kind) {
        .shell, .pipe, .proxy => {},
        else => return error.InvalidKind,
    }
    if (cap_opt) |c| {
        if (c.len > 0 and !bridge_mod.validateKindMatchesCap(kind, c)) return error.InvalidCapability;
    }

    var opened = try openResolvedStream(allocator, mgr, disp, peer_q, kind, cap_opt, true, 5000, bridged);
    defer opened.deinit(allocator);
    errdefer {
        if (mgr.sessions.get(opened.sess_key)) |live| live.transport.closeStream(opened.sid) catch {};
    }

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    var nbuf: [32]u8 = undefined;
    try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[{\"stream_id\":");
    try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{opened.sid}));
    try out.appendSlice(allocator, ",\"endpoint\":");
    try wire.jsonEscapeAppend(allocator, &out, opened.endpoint);
    try out.appendSlice(allocator, ",\"path\":");
    try wire.jsonEscapeAppend(allocator, &out, opened.path);
    try out.appendSlice(allocator, ",\"peer_did\":");
    try wire.jsonEscapeAppend(allocator, &out, opened.peer_did);
    try out.appendSlice(allocator, "}]}");

    try writeIpcFrameBounded(cfd, out.items);
    setFdNonBlock(cfd);
    try bridged.append(allocator, .{
        .cfd = cfd,
        .uid = caller_uid,
        .sess_key = opened.sess_key,
        .sid = opened.sid,
        .is_shell = (kind == .shell),
        .last_active_ms = compat.monoMs(),
    });
}

fn handleSignal(_: posix.SIG) callconv(.c) void {
    g_stop_requested.store(true, .release);
}

fn installSignalHandlers() void {
    const sa = posix.Sigaction{
        .handler = .{ .handler = handleSignal },
        .mask = posix.sigemptyset(),
        .flags = 0,
    };
    posix.sigaction(posix.SIG.INT, &sa, null);
    posix.sigaction(posix.SIG.TERM, &sa, null);

    // Ignore SIGPIPE so disconnected CLI Unix sockets never kill the daemon.
    const ign = posix.Sigaction{
        .handler = .{ .handler = posix.SIG.IGN },
        .mask = posix.sigemptyset(),
        .flags = 0,
    };
    posix.sigaction(posix.SIG.PIPE, &ign, null);
}

fn dialRelayNonblock(mgr: *peer_mgr.PeerManager, ep: []const u8, expected_did: ?[]const u8) void {
    mgr.startDialExpectedAsync(ep, expected_did, 2500, null, 0) catch |err| {
        if (err == error.NonLiteralAsyncDial) {
            if (expected_did) |did| {
                _ = mgr.dialExpected(ep, did, null, 600) catch {};
            } else {
                _ = mgr.dial(ep, null, 500) catch {};
            }
        }
    };
}

fn dialConfiguredRelays(mgr: *peer_mgr.PeerManager, rt: *const lua_runtime.LuaRuntime) void {
    if (rt.config.node_role == .relay) return;
    var dialed: usize = 0;
    for (rt.config.relays.items) |rel| {
        if (dialed >= 2) return;
        dialRelayNonblock(mgr, rel, null);
        dialed += 1;
    }
    const now_sec = compat.nowSec();
    if (mgr.mesh_store) |ms| {
        for (ms.meshes.items) |m| {
            // Never auto-dial relays advertised by untrusted foreign joined meshes.
            if (!m.owned) continue;
            for (m.roster.peers.items) |peer| {
                if (dialed >= 2) return;
                if (!peer.isActive(now_sec) or peer.role != .relay) continue;
                if (std.mem.eql(u8, peer.did, mgr.identity.did)) continue;
                if (peer.endpoints.items.len > 0 and mgr.findSessionByDid(peer.did) == null) {
                    dialRelayNonblock(mgr, peer.endpoints.items[0], peer.did);
                    dialed += 1;
                }
            }
        }
        return;
    }
    for (mgr.roster.peers.items) |peer| {
        if (dialed >= 2) return;
        if (!peer.isActive(now_sec) or peer.role != .relay) continue;
        if (std.mem.eql(u8, peer.did, mgr.identity.did)) continue;
        if (peer.endpoints.items.len > 0 and mgr.findSessionByDid(peer.did) == null) {
            dialRelayNonblock(mgr, peer.endpoints.items[0], peer.did);
            dialed += 1;
        }
    }
}

const LuaHookCtx = struct {
    rt: *lua_runtime.LuaRuntime,
    vpn: *?vpn_tun.VpnEngine,
    mgr: *peer_mgr.PeerManager,
    events: *EventLog,

    fn onPeerUp(ctx: ?*anyopaque, sess: *qs.PeerSession) void {
        const self: *@This() = @ptrCast(@alignCast(ctx orelse return));
        if (self.vpn.*) |*ve| ve.syncRoutesFromMgr(self.mgr) catch {};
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
        if (self.vpn.*) |*ve| ve.syncRoutesFromMgr(self.mgr) catch {};
        const reason = if (self.mgr.isRevokedDid(sess.peer_did))
            "revoked"
        else if (self.mgr.isExpiredDid(sess.peer_did))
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
        if (self.vpn.*) |*ve| ve.syncRoutesFromMgr(self.mgr) catch {};
        self.events.push("join", sess.peer_name, "enrolled via PQ invite");
        self.rt.fireHook("_peer_join", &.{
            .{ "name", sess.peer_name },
            .{ "did", sess.peer_did },
        });
    }
};

fn isValidVpnInterfaceName(name: []const u8) bool {
    if (name.len < 4 or name.len > 15 or !std.mem.startsWith(u8, name, "knot")) return false;
    for (name) |ch| {
        if (!(std.ascii.isLower(ch) or std.ascii.isDigit(ch) or ch == '_' or ch == '-')) return false;
    }
    return true;
}

fn isSafeNonRootCidr(cidr_str: []const u8) bool {
    const base = identity_mod.parseCidrBase(cidr_str);
    if (base.prefix > 30) return false;
    // Enforce per-range minimum prefix lengths so non-root TUN cannot hijack public IPv4 space.
    if (base.a == 100 and (base.b & 0xC0) == 64) return base.prefix >= 10;
    if (base.a == 10) return base.prefix >= 10;
    if (base.a == 172 and (base.b >= 16 and base.b <= 31)) return base.prefix >= 12;
    if (base.a == 192 and base.b == 168) return base.prefix >= 16;
    return false;
}

pub fn handleDaemon(allocator: std.mem.Allocator, args: []const []const u8) !void {
    compat.setNonDumpable();
    var parsed = try cli.parse(allocator, args, &.{ "config", "listen", "dns-port", "cidr", "join", "key-fd", "as", "allow" });
    defer parsed.deinit();

    const userspace = parsed.hasFlag("userspace") or !parsed.hasFlag("system");
    // Drop file capabilities BEFORE executing user-supplied Lua when TUN is not requested.
    if (userspace and !parsed.hasFlag("tun")) {
        if (compat.getUid() == 0 or linux.geteuid() == 0) {
            compat.dropCapsKeepUidSwitch();
        } else {
            compat.dropAllCaps();
        }
    }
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

    // Ephemeral guest joins must not inherit the host's personal persistent cloak.key or relays.json.
    const has_cloak_env = if (compat.getenv("KNOT_CLOAK")) |ev| std.mem.trim(u8, ev, " \t\r\n").len > 0 else false;
    if (ephemeral and parsed.getValue("join") != null) {
        if (!has_cloak_env) {
            if (rt.config.cloak_key) |*ck| std.crypto.secureZero(u8, ck);
            rt.config.cloak_key = null;
        }
        for (rt.config.relays.items) |r| allocator.free(r);
        rt.config.relays.clearRetainingCapacity();
    }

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

    const key_fd: ?i32 = if (parsed.getValue("key-fd")) |kf| try std.fmt.parseInt(i32, kf, 10) else null;

    var id = if (ephemeral) blk: {
        var seed: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &seed);
        compat.randomBytes(&seed);
        break :blk try identity_mod.NodeIdentity.fromSeed(allocator, seed);
    } else try identity_mod.NodeIdentity.loadOrCreateWithKeyFd(allocator, &p, key_fd);
    defer id.deinit();
    id.applyCidr(rt.config.vpn.cidrStr());

    const founder_role: config_mod.NodeRole = if (rt.config.node_role == .relay) .relay else .admin;
    var ms = if (ephemeral)
        try mesh_store_mod.MeshStore.initInMemoryWithRole(allocator, &id, "", rt.config.node_name, founder_role)
    else
        try mesh_store_mod.MeshStore.loadOrInitWithRole(allocator, &p, &id, "", rt.config.node_name, founder_role);
    defer ms.deinit();
    defer if (!ephemeral) {
        ms.save() catch {};
    };

    var fallback_roster = try roster_mod.Roster.init(allocator, id.did);
    defer fallback_roster.deinit();
    var fallback_invites = invite_mod.InviteStore.init(allocator);
    defer fallback_invites.deinit();
    const def_mesh = ms.defaultMesh();
    const cloak_path = if (!ephemeral) try p.cloakKeyFile() else null;
    defer if (cloak_path) |cp| allocator.free(cp);
    const relays_path = if (!ephemeral) try p.relaysFile() else null;
    defer if (relays_path) |rp| allocator.free(rp);
    var mgr = try peer_mgr.PeerManager.init(
        allocator,
        &id,
        &rt.config,
        if (def_mesh) |dm| &dm.roster else &fallback_roster,
        if (def_mesh) |dm| &dm.invites else &fallback_invites,
        parsed.getValue("listen"),
    );
    defer mgr.deinit();
    mgr.fallback_roster = &fallback_roster;
    mgr.fallback_invites = &fallback_invites;
    mgr.mesh_store = &ms;
    mgr.roster_path = if (def_mesh) |dm| dm.roster_path else null;
    mgr.invites_path = if (def_mesh) |dm| dm.invites_path else null;
    mgr.cloak_key_path = cloak_path;
    mgr.relays_path = relays_path;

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
        .mgr = &mgr,
        .events = &event_log,
    };
    disp.lifecycle_ctx = &hook_ctx;
    disp.on_peer_up = LuaHookCtx.onPeerUp;
    disp.on_peer_down = LuaHookCtx.onPeerDown;
    disp.on_peer_join = LuaHookCtx.onPeerJoin;

    const want_tun = rt.config.node_role != .relay and ((!userspace and rt.config.vpn.enable) or parsed.hasFlag("tun"));
    if (want_tun) {
        if (!isValidVpnInterfaceName(rt.config.vpn.interface)) {
            ui.printErr(allocator, "vpn tun rejected: invalid interface name (must start with 'knot')", .{});
        } else if (compat.getUid() != 0 and !isSafeNonRootCidr(rt.config.vpn.cidrStr())) {
            ui.printErr(allocator, "vpn tun rejected: non-root CIDR must be within CGNAT or RFC1918", .{});
        } else {
            const cidr_base = identity_mod.parseCidrBase(rt.config.vpn.cidrStr());
            if (vpn_tun.VpnEngine.initLive(allocator, rt.config.vpn.interface, id.overlay_ipv4, cidr_base.prefix)) |ve| {
                vpn_engine = ve;
                vpn_engine.?.syncRoutesFromMgr(&mgr) catch {};
                disp.vpn_engine = &vpn_engine.?;
            } else |err| {
                ui.printErr(allocator, "vpn tun unavailable ({s}); continuing without TUN", .{@errorName(err)});
            }
        }
    }
    // Always drop CAP_NET_ADMIN / CAP_DAC_OVERRIDE after TUN setup; retain only UID-switch caps when running as UID 0.
    if (compat.getUid() == 0 or linux.geteuid() == 0) {
        compat.dropCapsKeepUidSwitch();
    } else {
        compat.dropAllCaps();
    }
    if (rt.config.vpn.dns_enable) {
        if (vpn_dns.MagicDnsServer.bind(allocator, "127.0.0.1", rt.config.vpn.dns_port, rt.config.vpn.dns_domain)) |dns_srv| {
            const cidr_base = identity_mod.parseCidrBase(rt.config.vpn.cidrStr());
            var md = dns_srv;
            md.overlay_net = .{ cidr_base.a, cidr_base.b, cidr_base.c, 0 };
            md.overlay_prefix = cidr_base.prefix;
            magic_dns = md;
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
    if (mgr.cloak_key) |ck| {
        const fp = wire.cloakKeyFingerprint(ck);
        ui.printFactBadge(allocator, "udp cloak", "enabled", .ok, &fp);
    }
    if (rt.config.effectiveStealth() or mgr.cloak_key != null) {
        ui.printFactBadge(allocator, "stealth", "silent-drop", .ok, "0 bytes to unauth/rejected peers");
    }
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
        var startup_caps: std.ArrayList([]const u8) = .empty;
        defer startup_caps.deinit(allocator);
        if (parsed.getValue("allow")) |av| {
            if (!std.mem.eql(u8, av, "none")) {
                var it = std.mem.splitScalar(u8, av, ',');
                while (it.next()) |part| {
                    const tr = std.mem.trim(u8, part, " \t");
                    if (tr.len > 0) try startup_caps.append(allocator, tr);
                }
            }
        } else {
            try startup_caps.append(allocator, "*");
        }
        var jres = mgr.joinWithInviteHostCap(&tok, parsed.getValue("as") orelse "", startup_caps.items, 6000) catch |err| {
            ui.printErr(allocator, "startup join failed ({s}): {s}", .{ tok.inviter_addr, @errorName(err) });
            return err;
        };
        defer jres.deinit(allocator);
        if (tok.cloak_key) |ck| {
            disp.ice_mgr.cloak_key = mgr.cloak_key;
            disp.relay_service.cloak_key = mgr.cloak_key;
            if (!ephemeral) {
                if (mgr.cloak_key_path) |cp| {
                    if (rt.config.cloak_key == null) {
                        const ck_lock = try compat.FileLock.acquireStrict(allocator, cp);
                        defer ck_lock.release();
                        if (!compat.fileExists(cp)) {
                            var line_buf: [wire.CLOAK_KEY_LEN * 2 + 1]u8 = undefined;
                            defer std.crypto.secureZero(u8, &line_buf);
                            var hex = wire.formatCloakKeyHex(ck);
                            defer std.crypto.secureZero(u8, &hex);
                            @memcpy(line_buf[0 .. wire.CLOAK_KEY_LEN * 2], &hex);
                            line_buf[wire.CLOAK_KEY_LEN * 2] = '\n';
                            compat.writeFileAtomic(allocator, cp, &line_buf, 0o600) catch |err| {
                                ui.printErr(allocator, "joined mesh, but failed to persist cloak key to {s}: {s}", .{ cp, @errorName(err) });
                                return err;
                            };
                        }
                    }
                }
            }
        }
        if (tok.relay_addr.len > 0 and rt.config.node_role != .relay) {
            if (!ephemeral) {
                if (mgr.relays_path) |rp| {
                    _ = lua_runtime.addRelayToFile(allocator, rp, tok.relay_addr) catch {};
                }
            }
            _ = lua_runtime.appendUniqueRelay(allocator, &rt.config.relays, tok.relay_addr) catch {};
            mgr.addConfiguredRelayKey(tok.relay_addr);
        }
        const via_label = if (jres.via_relay) tok.relay_addr else tok.inviter_addr;
        if (tok.peer_ttl_sec > 0) {
            var dbuf: [32]u8 = undefined;
            ui.printOk(allocator, "joined {s} ({s}{s}) — peer lease: {s}", .{
                jres.peer_name,
                via_label,
                if (jres.via_relay) " via relay" else "",
                ui.formatDuration(&dbuf, tok.peer_ttl_sec),
            });
        } else {
            ui.printOk(allocator, "joined {s} ({s}{s})", .{
                jres.peer_name,
                via_label,
                if (jres.via_relay) " via relay" else "",
            });
        }
        if (jres.via_relay and tok.relay_addr.len > 0) {
            _ = mgr.dial(tok.relay_addr, null, 2000) catch {};
        }
        if (vpn_engine) |*ve| ve.syncRoutesFromMgr(&mgr) catch {};
    }

    // Dial configured relays and persisted roster relays on startup (non-relay nodes only).
    dialConfiguredRelays(&mgr, &rt);

    var ipc_clients: std.ArrayList(IpcClient) = .empty;
    defer {
        for (ipc_clients.items) |*ic| ic.deinit(allocator);
        ipc_clients.deinit(allocator);
    }
    var bridged_streams: std.ArrayList(BridgedUnixStream) = .empty;
    defer {
        for (bridged_streams.items) |*b| b.deinit(allocator);
        bridged_streams.deinit(allocator);
    }

    var reactor = try epoll_mod.EpollReactor.init();
    defer reactor.deinit();
    var nl_watcher = epoll_mod.NetlinkWatcher.init();
    defer nl_watcher.deinit();

    var last_loop_ms = compat.monoMs();
    var last_relay_retry_ms = last_loop_ms;
    var last_iface_refresh_ms = last_loop_ms;

    while (!g_stop_requested.load(.acquire)) {
        const now = compat.monoMs();
        // Detect system sleep/wake jumps (>5s stall) and re-probe network immediately.
        if (now - last_loop_ms > 5_000) {
            disp.ice_mgr.refreshHostCandidates() catch {};
            disp.relay_client.forceRefresh();
            mgr.onNetworkInterfaceChange();
            dialConfiguredRelays(&mgr, &rt);
            last_relay_retry_ms = now;
            last_iface_refresh_ms = now;
        }
        last_loop_ms = now;

        // Instant interface/route roaming via Linux NETLINK_ROUTE.
        if (nl_watcher.drainChanged()) {
            last_iface_refresh_ms = now;
            disp.ice_mgr.refreshHostCandidates() catch {};
            mgr.onNetworkInterfaceChange();
            if (rt.config.node_role != .relay and mgr.findRelaySession() == null) {
                dialConfiguredRelays(&mgr, &rt);
            }
        }

        // Periodically refresh local interfaces for Wi-Fi / LAN roaming without restart.
        if (now - last_iface_refresh_ms >= 30_000) {
            last_iface_refresh_ms = now;
            disp.ice_mgr.refreshHostCandidates() catch {};
        }

        // Auto-reconnect relays if disconnected.
        if (rt.config.node_role != .relay and mgr.findRelaySession() == null and now - last_relay_retry_ms >= 15_000) {
            last_relay_retry_ms = now;
            dialConfiguredRelays(&mgr, &rt);
        }

        // Unified epoll wait across UDP, IPC, TUN, DNS, netlink, bridged CLI streams, and active PTY/pipe/proxy fds.
        reactor.beginSync();
        reactor.watch(mgr.udp_fd, true, false);
        reactor.watch(ipc_fd, true, false);
        if (nl_watcher.fd >= 0) reactor.watch(nl_watcher.fd, true, false);
        if (vpn_engine) |*ve| {
            if (ve.active and ve.tun.live and ve.tun.fd >= 0) reactor.watch(ve.tun.fd, true, false);
        }
        if (magic_dns) |*md| reactor.watch(md.udp_fd, true, false);
        for (ipc_clients.items) |ic| {
            reactor.watch(ic.fd, !ic.rx_eof and ic.tx_buf.items.len == 0, ic.tx_buf.items.len > 0);
        }
        var has_immediate_work = disp.hasImmediateWork();
        for (bridged_streams.items) |b| {
            const writable = if (mgr.sessions.get(b.sess_key)) |s| s.streamWritableBytes(b.sid) else 0;
            const want_read = !b.cfd_eof and b.pending_to_quic.items.len == 0 and writable > 0;
            const want_write = b.pending_to_cfd.items.len > 0;
            reactor.watch(b.cfd, want_read, want_write);
            if (b.pending_to_quic.items.len > 0 and writable > 0) has_immediate_work = true;
            if (!b.quic_eof and b.pending_to_cfd.items.len < BridgedUnixStream.BRIDGE_HIGH_WATER) {
                if (mgr.sessions.get(b.sess_key)) |s| {
                    if (s.transport.connection.getStream(b.sid)) |st| {
                        if (st.recvPendingLen() > 0) has_immediate_work = true;
                    }
                }
            }
        }
        disp.registerWatchFds(&reactor);
        reactor.endSync();

        const wait_ms: i32 = if (has_immediate_work) 0 else @intCast(mgr.nextTimeoutMs());
        _ = reactor.wait(wait_ms);

        try mgr.tick(0);
        disp.tick(&mgr);
        pumpBridgedStreams(allocator, &mgr, &bridged_streams);
        if (vpn_engine) |*ve| {
            ve.syncMtuFromMgr(&mgr);
            ve.pumpTunOutbound(&mgr);
        }
        if (magic_dns) |*md| md.tickMeshStore(&ms);

        // Auto-exit cleanly when an ephemeral session's own trust lease expires.
        if (ephemeral and mgr.isExpiredDid(id.did)) {
            ui.printWarn(allocator, "ephemeral peer lease expired — disconnecting cleanly", .{});
            break;
        }

        // Accept new local Unix-socket IPC clients (non-blocking, bounded per tick, capped at 8, prioritizing admin callers).
        var accepted_this_tick: usize = 0;
        while (accepted_this_tick < 16) : (accepted_this_tick += 1) {
            const maybe_acc = client.acceptUnixVerifiedCred(ipc_fd, true, !userspace) catch continue;
            const acc = maybe_acc orelse break;
            if (ipc_clients.items.len >= 8) {
                var evict_idx: ?usize = null;
                if (isAdminIpcCaller(acc.uid)) {
                    var oldest_ms: i64 = std.math.maxInt(i64);
                    for (ipc_clients.items, 0..) |existing, ei| {
                        if (!isAdminIpcCaller(existing.uid) and existing.last_active_ms < oldest_ms) {
                            oldest_ms = existing.last_active_ms;
                            evict_idx = ei;
                        }
                    }
                }
                if (evict_idx) |ei| {
                    ipc_clients.items[ei].deinit(allocator);
                    _ = ipc_clients.orderedRemove(ei);
                } else {
                    compat.closeFd(acc.fd);
                    continue;
                }
            }
            try ipc_clients.append(allocator, .{
                .fd = acc.fd,
                .uid = acc.uid,
                .last_active_ms = now,
            });
        }

        // Service IPC clients non-blockingly so slow readers or partial frames never stall the main loop.
        var ipc_tmp: [4096]u8 = undefined;
        var i: usize = 0;
        while (i < ipc_clients.items.len) {
            var ic = &ipc_clients.items[i];
            if ((ic.req_start_ms > 0 and (now - ic.req_start_ms) > IpcClient.PARTIAL_TIMEOUT_MS) or
                (now - ic.last_active_ms) > IpcClient.IDLE_TIMEOUT_MS)
            {
                ic.deinit(allocator);
                _ = ipc_clients.orderedRemove(i);
                continue;
            }
            if (!ic.flushTx(now)) {
                ic.deinit(allocator);
                _ = ipc_clients.orderedRemove(i);
                continue;
            }
            if (ic.tx_buf.items.len > 0) {
                i += 1;
                continue;
            }
            var read_err = false;
            if (!ic.rx_eof) {
                var reads: usize = 0;
                while (reads < 8) : (reads += 1) {
                    const rc = linux.read(ic.fd, &ipc_tmp, ipc_tmp.len);
                    const e = linux.errno(rc);
                    if (e == .AGAIN or e == .INTR) break;
                    if (e != .SUCCESS) {
                        read_err = true;
                        break;
                    }
                    if (rc == 0) {
                        ic.rx_eof = true;
                        break;
                    }
                    if (ic.rx_buf.items.len == 0) ic.req_start_ms = now;
                    ic.last_active_ms = now;
                    if (ic.rx_buf.items.len + rc > IpcClient.MAX_REQ_BYTES + 4) {
                        read_err = true;
                        break;
                    }
                    ic.rx_buf.appendSlice(allocator, ipc_tmp[0..rc]) catch {
                        read_err = true;
                        break;
                    };
                }
            }
            if (read_err) {
                ic.deinit(allocator);
                _ = ipc_clients.orderedRemove(i);
                continue;
            }

            const maybe_req = wire.tryPopFrameFromBuffer(allocator, &ic.rx_buf, IpcClient.MAX_REQ_BYTES) catch {
                ic.deinit(allocator);
                _ = ipc_clients.orderedRemove(i);
                continue;
            };
            const req = maybe_req orelse {
                if (ic.rx_eof and ic.tx_buf.items.len == 0) {
                    ic.deinit(allocator);
                    _ = ipc_clients.orderedRemove(i);
                    continue;
                }
                i += 1;
                continue;
            };
            defer {
                std.crypto.secureZero(u8, req);
                allocator.free(req);
            }
            ic.req_start_ms = if (ic.rx_buf.items.len > 0) now else 0;

            const cfd = ic.fd;
            const cuid = ic.uid;
            const dispatch_start = compat.monoMs();
            switch (tryHandleStreamOpen(allocator, &mgr, &disp, cfd, &bridged_streams, cuid, req)) {
                .promoted => {
                    if (ic.rx_buf.items.len > 0 and bridged_streams.items.len > 0) {
                        bridged_streams.items[bridged_streams.items.len - 1].pending_to_quic.appendSlice(allocator, ic.rx_buf.items) catch {};
                    }
                    ic.rx_buf.deinit(allocator);
                    ic.tx_buf.deinit(allocator);
                    _ = ipc_clients.orderedRemove(i);
                    const open_elapsed = compat.monoMs() - dispatch_start;
                    if (open_elapsed > 50) {
                        for (ipc_clients.items) |*other_ic| {
                            other_ic.last_active_ms += open_elapsed;
                            if (other_ic.req_start_ms > 0) other_ic.req_start_ms += open_elapsed;
                        }
                    }
                    continue;
                },
                .errored => {
                    // Close socket after stream.open error so a partial write can never desync the framing.
                    ipc_clients.items[i].deinit(allocator);
                    _ = ipc_clients.orderedRemove(i);
                    const open_elapsed = compat.monoMs() - dispatch_start;
                    if (open_elapsed > 50) {
                        for (ipc_clients.items) |*other_ic| {
                            other_ic.last_active_ms += open_elapsed;
                            if (other_ic.req_start_ms > 0) other_ic.req_start_ms += open_elapsed;
                        }
                    }
                    continue;
                },
                .not_stream_open => {},
            }

            const resp = dispatchIpcRequest(allocator, &mgr, &disp, &rt, &event_log, sock_path, userspace, ephemeral, if (vpn_engine != null) &vpn_engine.? else null, &bridged_streams, cuid, req) catch |err|
                try std.fmt.allocPrint(allocator, "{{\"ok\":false,\"error\":\"{s}\"}}", .{@errorName(err)});
            defer {
                std.crypto.secureZero(u8, resp);
                allocator.free(resp);
            }

            const dispatch_elapsed = compat.monoMs() - dispatch_start;
            if (dispatch_elapsed > 50) {
                for (ipc_clients.items) |*other_ic| {
                    other_ic.last_active_ms += dispatch_elapsed;
                    if (other_ic.req_start_ms > 0) other_ic.req_start_ms += dispatch_elapsed;
                }
            }

            ipc_clients.items[i].queueFrame(allocator, resp) catch |qerr| {
                if (qerr == error.FrameTooLarge) {
                    ipc_clients.items[i].queueFrame(allocator, "{\"ok\":false,\"error\":\"ResponseTooLarge\"}") catch {
                        ipc_clients.items[i].deinit(allocator);
                        _ = ipc_clients.orderedRemove(i);
                        continue;
                    };
                } else {
                    ipc_clients.items[i].deinit(allocator);
                    _ = ipc_clients.orderedRemove(i);
                    continue;
                }
            };
            if (!ipc_clients.items[i].flushTx(compat.monoMs())) {
                ipc_clients.items[i].deinit(allocator);
                _ = ipc_clients.orderedRemove(i);
                continue;
            }
            i += 1;
        }
    }

    mgr.closeAllSessions();
    ui.printOk(allocator, "{s}", .{if (ephemeral) "ephemeral knot session closed (zero trace left on disk)" else "knot daemon stopped cleanly"});
}

fn isAdminIpcCaller(caller_uid: u32) bool {
    return caller_uid == compat.getUid() or caller_uid == 0;
}

pub fn dispatchIpcRequest(
    allocator: std.mem.Allocator,
    mgr: *peer_mgr.PeerManager,
    disp: *dispatcher.StreamDispatcher,
    rt: *lua_runtime.LuaRuntime,
    events: *EventLog,
    sock_path: []const u8,
    userspace: bool,
    ephemeral: bool,
    vpn_engine: ?*vpn_tun.VpnEngine,
    bridged_streams: ?*std.ArrayList(BridgedUnixStream),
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
        return allocator.dupe(u8, "{\"ok\":true,\"n\":1,\"result\":[[\"verbs\",\"client\",\"session\",\"status\",\"id\",\"peers\",\"peer\",\"events\",\"ping\",\"routes\",\"tunnels\",\"tools\",\"mesh.list\",\"mesh.create\",\"mesh.rename\",\"mesh.default\",\"mesh.leave\",\"mesh.cap.set\",\"bridge.list\",\"bridge.add\",\"bridge.rm\",\"admin.relay.list\",\"admin.relay.add\",\"admin.relay.rm\",\"admin.invite\",\"admin.join\",\"admin.punch\",\"fleet.exec\"]]}");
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
        const total_peers: usize = blk: {
            if (mgr.mesh_store) |ms| {
                var sum: usize = 0;
                for (ms.meshes.items) |m| sum += m.roster.peers.items.len;
                break :blk sum;
            }
            break :blk mgr.roster.peers.items.len;
        };
        try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{total_peers}));
        try out.appendSlice(allocator, ",\"meshes\":");
        const mesh_count: usize = if (mgr.mesh_store) |ms| ms.meshes.items.len else 1;
        try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{mesh_count}));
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
        try out.appendSlice(allocator, ",\"cloak\":");
        try out.appendSlice(allocator, if (mgr.cloak_key != null) "true" else "false");
        if (mgr.cloak_key) |ck| {
            const fp = wire.cloakKeyFingerprint(ck);
            try out.appendSlice(allocator, ",\"cloak_fp\":");
            try wire.jsonEscapeAppend(allocator, &out, &fp);
        }
        try out.appendSlice(allocator, ",\"stealth\":");
        try out.appendSlice(allocator, if (rt.config.effectiveStealth() or mgr.cloak_key != null) "true" else "false");
        try out.appendSlice(allocator, ",\"public_stun\":");
        try out.appendSlice(allocator, if (rt.config.public_stun) "true" else "false");
        try out.appendSlice(allocator, ",\"quic_cc\":");
        try wire.jsonEscapeAppend(allocator, &out, rt.config.quic.cc.asStr());
        try out.appendSlice(allocator, ",\"multipath\":");
        try wire.jsonEscapeAppend(allocator, &out, rt.config.quic.multipath.asStr());
        try out.appendSlice(allocator, ",\"zero_rtt\":");
        try out.appendSlice(allocator, if (rt.config.quic.zero_rtt) "true" else "false");
        try out.appendSlice(allocator, "}]}");
        return out.toOwnedSlice(allocator);
    }
    if (std.mem.eql(u8, call_name, "peers")) {
        const mesh_filter: ?[]const u8 = blk: {
            if (arg_v) |a| {
                if (a == .string and a.string.len > 0) break :blk a.string;
                if (a == .object) if (getStr(a.object, "mesh")) |ms_s| if (ms_s.len > 0) break :blk ms_s;
            }
            break :blk null;
        };
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[[");
        var first = true;
        if (mgr.mesh_store) |ms| {
            for (ms.meshes.items) |m| {
                if (mesh_filter) |mf| {
                    if (!std.mem.eql(u8, m.id, mf) and !std.mem.eql(u8, m.alias, mf)) continue;
                }
                for (m.roster.peers.items) |p| {
                    if (!first) try out.append(allocator, ',');
                    first = false;
                    try appendPeerJsonEx(allocator, &out, mgr, &p, m.id, m.alias);
                }
            }
            const now_sec = compat.nowSec();
            for (ms.advertised.items) |*ad| {
                if (!ad.isActive(now_sec)) continue;
                const um = ms.findMesh(ad.upstream_mesh_id);
                const um_alias = if (um) |m| m.alias else ad.upstream_mesh_id;
                if (mesh_filter) |mf| {
                    if (!std.mem.eql(u8, ad.upstream_mesh_id, mf) and !std.mem.eql(u8, um_alias, mf)) continue;
                }
                if (!first) try out.append(allocator, ',');
                first = false;
                try appendAdvertisedPeerJson(allocator, &out, mgr, ad, um_alias);
            }
        } else {
            for (mgr.roster.peers.items) |p| {
                if (!first) try out.append(allocator, ',');
                first = false;
                try appendPeerJsonEx(allocator, &out, mgr, &p, "", "self");
            }
        }
        try out.appendSlice(allocator, "]]}");
        return out.toOwnedSlice(allocator);
    }
    if (std.mem.eql(u8, call_name, "peer")) {
        const query = if (arg_v) |a| (if (a == .string) a.string else "") else "";
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        if (mgr.mesh_store) |ms| {
            switch (ms.resolvePeerTarget(query)) {
                .direct => |d| {
                    try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[");
                    try appendPeerJsonEx(allocator, &out, mgr, d.peer, d.mesh.id, d.mesh.alias);
                    try out.appendSlice(allocator, "]}");
                    return out.toOwnedSlice(allocator);
                },
                .bridged => |b| {
                    const um_alias = if (ms.findMesh(b.ad.upstream_mesh_id)) |m| m.alias else b.ad.upstream_mesh_id;
                    try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[");
                    try appendAdvertisedPeerJson(allocator, &out, mgr, b.ad, um_alias);
                    try out.appendSlice(allocator, "]}");
                    return out.toOwnedSlice(allocator);
                },
                .explicit_chain => |ec| {
                    const hop_dir = switch (ms.resolvePeerTarget(ec.first_hop)) {
                        .direct => |d| d,
                        else => return allocator.dupe(u8, "{\"ok\":true,\"n\":1,\"result\":[null]}"),
                    };
                    try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[{\"name\":");
                    try wire.jsonEscapeAppend(allocator, &out, query);
                    try out.appendSlice(allocator, ",\"role\":\"peer\",\"status\":\"trusted\",\"bridged\":true,\"via\":");
                    try wire.jsonEscapeAppend(allocator, &out, hop_dir.peer.name);
                    try out.appendSlice(allocator, ",\"mesh_id\":");
                    try wire.jsonEscapeAppend(allocator, &out, hop_dir.mesh.id);
                    try out.appendSlice(allocator, ",\"mesh_alias\":");
                    try wire.jsonEscapeAppend(allocator, &out, hop_dir.mesh.alias);
                    try out.appendSlice(allocator, ",\"is_self\":false,\"connected\":true,\"path\":\"hop\"}]}");
                    return out.toOwnedSlice(allocator);
                },
                .ambiguous => return error.AmbiguousPeer,
                .not_found => return allocator.dupe(u8, "{\"ok\":true,\"n\":1,\"result\":[null]}"),
            }
        }
        const found = mgr.roster.findPeer(query) orelse return allocator.dupe(u8, "{\"ok\":true,\"n\":1,\"result\":[null]}");
        try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[");
        try appendPeerJsonEx(allocator, &out, mgr, found, "", "self");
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
        if (mgr.mesh_store) |ms| {
            for (ms.meshes.items) |m| {
                for (m.roster.peers.items) |p| {
                    if (!p.isActive(now_sec)) continue;
                    for (p.subnets.items) |cidr| {
                        if (!first) try out.append(allocator, ',');
                        first = false;
                        try out.appendSlice(allocator, "{\"cidr\":");
                        try wire.jsonEscapeAppend(allocator, &out, cidr);
                        try out.appendSlice(allocator, ",\"via\":");
                        try wire.jsonEscapeAppend(allocator, &out, p.name);
                        try out.appendSlice(allocator, ",\"mesh\":");
                        try wire.jsonEscapeAppend(allocator, &out, m.alias);
                        try out.append(allocator, '}');
                    }
                }
            }
        } else {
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
        const is_admin = isAdminIpcCaller(caller_uid);
        const query = if (arg_v) |a| (if (a == .string) a.string else if (a == .object) (getStr(a.object, "peer") orelse "") else "") else "";
        const live = if (is_admin) blk: {
            const sess = try ensurePeerSession(allocator, mgr, disp, query, true, 2500, bridged_streams);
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
                if (bridged_streams) |bs| pumpBridgedStreams(allocator, mgr, bs);
                if (vpn_engine) |ve| ve.pumpTunOutbound(mgr);
                const cur = mgr.sessions.get(cid_key) orelse return error.SessionClosed;
                if (cur.last_pong_ms >= start_ms) {
                    pong_sess = cur;
                    break;
                }
            }
            break :blk pong_sess orelse return error.PingTimeout;
        } else mgr.findSessionByNameOrDid(query) orelse return error.PeerOffline;
        const ep_str = if (live.effectivePeerAddress()) |pa|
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
    if (std.mem.eql(u8, call_name, "mesh.list")) {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        var nbuf: [32]u8 = undefined;
        try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[[");
        if (mgr.mesh_store) |ms| {
            const now_sec = compat.nowSec();
            for (ms.meshes.items, 0..) |m, idx| {
                if (idx > 0) try out.append(allocator, ',');
                var active_peers: usize = 0;
                for (m.roster.peers.items) |p| if (p.isActive(now_sec)) {
                    active_peers += 1;
                };
                try out.appendSlice(allocator, "{\"id\":");
                try wire.jsonEscapeAppend(allocator, &out, m.id);
                try out.appendSlice(allocator, ",\"alias\":");
                try wire.jsonEscapeAppend(allocator, &out, m.alias);
                try out.appendSlice(allocator, ",\"owned\":");
                try out.appendSlice(allocator, if (m.owned) "true" else "false");
                try out.appendSlice(allocator, ",\"default\":");
                try out.appendSlice(allocator, if (std.mem.eql(u8, ms.default_mesh_id, m.id)) "true" else "false");
                try out.appendSlice(allocator, ",\"peers\":");
                try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{active_peers}));
                try out.appendSlice(allocator, ",\"bridges\":");
                try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{m.bridges.items.len}));
                try out.appendSlice(allocator, ",\"host_cap\":[");
                for (m.host_cap.items, 0..) |c, ci| {
                    if (ci > 0) try out.append(allocator, ',');
                    try wire.jsonEscapeAppend(allocator, &out, c);
                }
                try out.appendSlice(allocator, "]}");
            }
        }
        try out.appendSlice(allocator, "]]}");
        return out.toOwnedSlice(allocator);
    }
    if (std.mem.eql(u8, call_name, "mesh.create")) {
        if (!isAdminIpcCaller(caller_uid)) return error.AccessDenied;
        const ms = mgr.mesh_store orelse return error.MultiMeshUnavailable;
        const name = if (arg_v) |a| (if (a == .string) a.string else if (a == .object) (getStr(a.object, "name") orelse "") else "") else "";
        const m = try ms.createOwnedMesh(name, mgr.identity, rt.config.node_name, rt.config.node_role, rt.config.tags.items);
        mgr.syncDefaultMeshPointers();
        events.push("mesh", m.alias, "created owned mesh");
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[{\"id\":");
        try wire.jsonEscapeAppend(allocator, &out, m.id);
        try out.appendSlice(allocator, ",\"alias\":");
        try wire.jsonEscapeAppend(allocator, &out, m.alias);
        try out.appendSlice(allocator, "}]}");
        return out.toOwnedSlice(allocator);
    }
    if (std.mem.eql(u8, call_name, "mesh.rename")) {
        if (!isAdminIpcCaller(caller_uid)) return error.AccessDenied;
        const ms = mgr.mesh_store orelse return error.MultiMeshUnavailable;
        const obj = if (arg_v) |a| (if (a == .object) a.object else return error.InvalidArg) else return error.MissingArg;
        const old_q = getStr(obj, "mesh") orelse return error.MissingArg;
        const new_a = getStr(obj, "alias") orelse return error.MissingArg;
        try ms.renameMesh(old_q, new_a);
        return allocator.dupe(u8, "{\"ok\":true,\"n\":1,\"result\":[true]}");
    }
    if (std.mem.eql(u8, call_name, "mesh.default")) {
        if (!isAdminIpcCaller(caller_uid)) return error.AccessDenied;
        const ms = mgr.mesh_store orelse return error.MultiMeshUnavailable;
        const q = if (arg_v) |a| (if (a == .string) a.string else if (a == .object) (getStr(a.object, "mesh") orelse "") else "") else "";
        try ms.setDefaultMesh(q);
        mgr.syncDefaultMeshPointers();
        return allocator.dupe(u8, "{\"ok\":true,\"n\":1,\"result\":[true]}");
    }
    if (std.mem.eql(u8, call_name, "mesh.leave")) {
        if (!isAdminIpcCaller(caller_uid)) return error.AccessDenied;
        const ms = mgr.mesh_store orelse return error.MultiMeshUnavailable;
        const q = if (arg_v) |a| (if (a == .string) a.string else if (a == .object) (getStr(a.object, "mesh") orelse "") else "") else "";
        defer mgr.syncDefaultMeshPointers();
        const removed_id = try ms.leaveMesh(q);
        defer allocator.free(removed_id);
        mgr.syncDefaultMeshPointers();
        if (vpn_engine) |ve| ve.syncRoutesFromMgr(mgr) catch {};
        // Disconnect sessions whose DID is no longer trusted in any remaining mesh.
        var to_drop: std.ArrayList([]u8) = .empty;
        defer {
            for (to_drop.items) |d| allocator.free(d);
            to_drop.deinit(allocator);
        }
        var sit = mgr.sessions.valueIterator();
        while (sit.next()) |sp| {
            if (!mgr.isTrustedDid(sp.*.peer_did)) {
                try to_drop.append(allocator, try allocator.dupe(u8, sp.*.peer_did));
            }
        }
        for (to_drop.items) |d| mgr.disconnectDid(d);
        mgr.broadcastBridgeAds();
        events.push("mesh", q, "left mesh");
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[{\"left\":");
        try wire.jsonEscapeAppend(allocator, &out, removed_id);
        try out.appendSlice(allocator, "}]}");
        return out.toOwnedSlice(allocator);
    }
    if (std.mem.eql(u8, call_name, "mesh.cap.set")) {
        if (!isAdminIpcCaller(caller_uid)) return error.AccessDenied;
        const ms = mgr.mesh_store orelse return error.MultiMeshUnavailable;
        const obj = if (arg_v) |a| (if (a == .object) a.object else return error.InvalidArg) else return error.MissingArg;
        const q = getStr(obj, "mesh") orelse return error.MissingArg;
        var caps: std.ArrayList([]const u8) = .empty;
        defer caps.deinit(allocator);
        if (obj.get("caps")) |cv| if (cv == .array) {
            for (cv.array.items) |it| if (it == .string) try caps.append(allocator, it.string);
        };
        try ms.setHostCap(q, caps.items);
        if (vpn_engine) |ve| ve.syncRoutesFromMgr(mgr) catch {};
        events.push("cap", q, "updated local host_cap");
        return allocator.dupe(u8, "{\"ok\":true,\"n\":1,\"result\":[true]}");
    }
    if (std.mem.eql(u8, call_name, "bridge.list")) {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        var nbuf: [32]u8 = undefined;
        try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[[");
        if (mgr.mesh_store) |ms| {
            var first = true;
            for (ms.meshes.items) |m| {
                for (m.bridges.items) |rule| {
                    if (!first) try out.append(allocator, ',');
                    first = false;
                    const up_alias = if (ms.findMesh(rule.upstream_mesh_id)) |um| um.alias else rule.upstream_mesh_id;
                    try out.appendSlice(allocator, "{\"id\":");
                    try wire.jsonEscapeAppend(allocator, &out, rule.id);
                    try out.appendSlice(allocator, ",\"upstream_mesh_id\":");
                    try wire.jsonEscapeAppend(allocator, &out, rule.upstream_mesh_id);
                    try out.appendSlice(allocator, ",\"upstream_mesh\":");
                    try wire.jsonEscapeAppend(allocator, &out, up_alias);
                    try out.appendSlice(allocator, ",\"upstream_src\":");
                    try wire.jsonEscapeAppend(allocator, &out, rule.upstream_src);
                    try out.appendSlice(allocator, ",\"target_mesh_id\":");
                    try wire.jsonEscapeAppend(allocator, &out, rule.target_mesh_id);
                    try out.appendSlice(allocator, ",\"target_mesh\":");
                    try wire.jsonEscapeAppend(allocator, &out, m.alias);
                    try out.appendSlice(allocator, ",\"target\":");
                    try wire.jsonEscapeAppend(allocator, &out, rule.target_selector);
                    try out.appendSlice(allocator, ",\"mode\":");
                    try wire.jsonEscapeAppend(allocator, &out, rule.mode.asStr());
                    try out.appendSlice(allocator, ",\"alias\":");
                    try wire.jsonEscapeAppend(allocator, &out, rule.alias);
                    try out.appendSlice(allocator, ",\"expires_at\":");
                    try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{rule.expires_at}));
                    try out.appendSlice(allocator, ",\"allow\":[");
                    for (rule.allow.items, 0..) |c, ci| {
                        if (ci > 0) try out.append(allocator, ',');
                        try wire.jsonEscapeAppend(allocator, &out, c);
                    }
                    try out.appendSlice(allocator, "]}");
                }
            }
        }
        try out.appendSlice(allocator, "]]}");
        return out.toOwnedSlice(allocator);
    }
    if (std.mem.eql(u8, call_name, "bridge.add")) {
        if (!isAdminIpcCaller(caller_uid)) return error.AccessDenied;
        const ms = mgr.mesh_store orelse return error.MultiMeshUnavailable;
        const obj = if (arg_v) |a| (if (a == .object) a.object else return error.InvalidArg) else return error.MissingArg;
        const bid = getStr(obj, "id") orelse return error.MissingArg;
        const up_mesh_q = getStr(obj, "upstream_mesh") orelse return error.MissingArg;
        const up_src = getStr(obj, "upstream_src") orelse "*";
        const tgt_mesh_q = getStr(obj, "target_mesh") orelse return error.MissingArg;
        const tgt_sel = getStr(obj, "target") orelse "*";
        const mode_s = getStr(obj, "mode") orelse "hop";
        const mode = try mesh_store_mod.BridgeMode.parse(mode_s);
        const alias_s = getStr(obj, "alias") orelse "";
        const exp: i64 = blk: {
            if (obj.get("expires_at")) |ev| if (ev == .integer and ev.integer > 0) break :blk ev.integer;
            break :blk 0;
        };
        var allow_list: std.ArrayList([]const u8) = .empty;
        defer allow_list.deinit(allocator);
        if (obj.get("allow")) |av| if (av == .array) {
            for (av.array.items) |it| if (it == .string) try allow_list.append(allocator, it.string);
        };
        const up_m = ms.findMesh(up_mesh_q) orelse return error.MeshNotFound;
        const tgt_m = ms.findMesh(tgt_mesh_q) orelse return error.MeshNotFound;
        try ms.addBridge(.{
            .id = bid,
            .upstream_mesh_id = up_m.id,
            .upstream_src = up_src,
            .target_mesh_id = tgt_m.id,
            .target_selector = tgt_sel,
            .allow = allow_list.items,
            .mode = mode,
            .alias = alias_s,
            .expires_at = exp,
        });
        mgr.broadcastBridgeAds();
        events.push("bridge", bid, "added & advertised");
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[{\"id\":");
        try wire.jsonEscapeAppend(allocator, &out, bid);
        try out.appendSlice(allocator, "}]}");
        return out.toOwnedSlice(allocator);
    }
    if (std.mem.eql(u8, call_name, "bridge.rm")) {
        if (!isAdminIpcCaller(caller_uid)) return error.AccessDenied;
        const ms = mgr.mesh_store orelse return error.MultiMeshUnavailable;
        const bid = if (arg_v) |a| (if (a == .string) a.string else if (a == .object) (getStr(a.object, "id") orelse "") else "") else "";
        const removed = try ms.removeBridge(bid);
        if (!removed) return error.BridgeNotFound;
        mgr.broadcastBridgeAds();
        events.push("bridge", bid, "removed");
        return allocator.dupe(u8, "{\"ok\":true,\"n\":1,\"result\":[true]}");
    }
    if (std.mem.eql(u8, call_name, "admin.invite")) {
        if (!isAdminIpcCaller(caller_uid)) return error.AccessDenied;
        const obj = if (arg_v) |a| (if (a == .object) a.object else return error.InvalidArg) else return error.MissingArg;
        const req_mesh = getStr(obj, "mesh");
        const req_addr = getStr(obj, "addr") orelse "";
        const req_relay = getStr(obj, "relay") orelse "";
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

        const target_mesh: ?*mesh_store_mod.MeshContext = if (mgr.mesh_store) |ms| blk: {
            if (req_mesh) |mq| if (mq.len > 0) {
                break :blk ms.findMeshMut(mq) orelse return error.MeshNotFound;
            };
            break :blk ms.defaultMesh() orelse return error.NoMeshConfigured;
        } else null;
        const target_roster: *const roster_mod.Roster = if (target_mesh) |tm| &tm.roster else mgr.roster;
        if (rt.config.node_role == .relay) {
            if (target_roster.hasAnyAdmin()) return error.AdminRequired;
            if (req_role != .admin) return error.InvalidArg;
        }
        const target_invites: *invite_mod.InviteStore = if (target_mesh) |tm| &tm.invites else mgr.invites;
        const target_invites_path: ?[]const u8 = if (target_mesh) |tm| tm.invites_path else mgr.invites_path;
        const mesh_id_s: []const u8 = if (target_mesh) |tm| tm.id else "";
        const mesh_name_s: []const u8 = if (target_mesh) |tm| tm.alias else rt.config.node_name;

        var auto_addr: ?[]u8 = null;
        defer if (auto_addr) |a| allocator.free(a);
        const resolved_addr: []const u8 = if (req_addr.len > 0) req_addr else blk: {
            if (disp.ice_mgr.srflx_str) |sr| if (sr.len > 0) break :blk sr;
            const hp = try wire.parseHostPort(mgr.listen_addr, 7443);
            const host = if (std.mem.eql(u8, hp.host, "0.0.0.0")) "127.0.0.1" else hp.host;
            auto_addr = try std.fmt.allocPrint(allocator, "{s}:{d}", .{ host, hp.port });
            break :blk auto_addr.?;
        };

        var auto_relay: ?[]u8 = null;
        defer if (auto_relay) |r| allocator.free(r);
        const resolved_relay: []const u8 = if (req_relay.len > 0) req_relay else blk: {
            if (rt.config.node_role == .relay and resolved_addr.len > 0) break :blk resolved_addr;
            if (mgr.findRelaySession()) |rs| {
                if (rs.effectivePeerAddress()) |pa| {
                    auto_relay = wire.formatStorage(allocator, pa) catch null;
                    if (auto_relay) |ar| break :blk ar;
                }
            }
            const now_sec = compat.nowSec();
            for (target_roster.peers.items) |rp| {
                if (rp.isActive(now_sec) and rp.role == .relay and rp.endpoints.items.len > 0) {
                    break :blk rp.endpoints.items[0];
                }
            }
            if (rt.config.relays.items.len > 0) break :blk rt.config.relays.items[0];
            break :blk "";
        };

        var tok = try invite_mod.mintInvite(allocator, mgr.identity, .{
            .mesh_id = mesh_id_s,
            .mesh_name = mesh_name_s,
            .inviter_addr = resolved_addr,
            .relay_addr = resolved_relay,
            .name = req_name,
            .role = req_role,
            .tags = tags_list.items,
            .allow = allow_list.items,
            .ttl_sec = ttl_sec,
            .peer_ttl_sec = peer_ttl_sec,
            .cloak_key = mgr.cloak_key,
        });
        defer tok.deinit(allocator);

        if (target_invites_path) |ip| {
            const inv_lock = try compat.FileLock.acquireStrict(allocator, ip);
            defer inv_lock.release();
            if (invite_mod.InviteStore.load(allocator, ip)) |fresh| {
                target_invites.deinit();
                target_invites.* = fresh;
            } else |_| {}
            try target_invites.add(try tok.clone(allocator));
            try target_invites.save(ip);
        } else {
            try target_invites.add(try tok.clone(allocator));
        }
        disp.relay_client.syncInvitesNow();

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
        try out.appendSlice(allocator, ",\"mesh_id\":");
        try wire.jsonEscapeAppend(allocator, &out, tok.mesh_id);
        try out.appendSlice(allocator, ",\"mesh_name\":");
        try wire.jsonEscapeAppend(allocator, &out, tok.mesh_name);
        try out.appendSlice(allocator, ",\"uri\":");
        try wire.jsonEscapeAppend(allocator, &out, uri);
        try out.appendSlice(allocator, ",\"addr\":");
        try wire.jsonEscapeAppend(allocator, &out, resolved_addr);
        try out.appendSlice(allocator, ",\"relay\":");
        try wire.jsonEscapeAppend(allocator, &out, resolved_relay);
        try out.appendSlice(allocator, ",\"peer_ttl\":");
        try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{peer_ttl_sec}));
        try out.appendSlice(allocator, "}]}");
        return out.toOwnedSlice(allocator);
    }
    if (std.mem.eql(u8, call_name, "admin.revoke")) {
        if (!isAdminIpcCaller(caller_uid)) return error.AccessDenied;
        const query = if (arg_v) |a| (if (a == .string) a.string else if (a == .object) (getStr(a.object, "peer") orelse "") else "") else "";
        const mesh_q: ?[]const u8 = if (arg_v) |a| (if (a == .object) getStr(a.object, "mesh") else null) else null;
        const did = try mgr.revokePeerInMesh(mesh_q, query);
        defer allocator.free(did);
        events.push("revoke", query, "revoked & gossiped");
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[{\"revoked\":");
        try wire.jsonEscapeAppend(allocator, &out, did);
        try out.appendSlice(allocator, "}]}");
        return out.toOwnedSlice(allocator);
    }
    if (std.mem.eql(u8, call_name, "admin.policy.list")) {
        const mesh_q: ?[]const u8 = if (arg_v) |a| (if (a == .string) a.string else if (a == .object) getStr(a.object, "mesh") else null) else null;
        const target_roster: ?*const roster_mod.Roster = if (mgr.mesh_store) |ms| blk: {
            if (mesh_q) |mq| if (mq.len > 0) {
                const m = ms.findMesh(mq) orelse return error.MeshNotFound;
                break :blk &m.roster;
            };
            break :blk if (ms.defaultMesh()) |dm| &dm.roster else null;
        } else mgr.roster;
        if (target_roster == null) return allocator.dupe(u8, "{\"ok\":true,\"n\":1,\"result\":[[]]}");
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        var nbuf: [32]u8 = undefined;
        try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[[");
        for (target_roster.?.policies.items, 0..) |pol, idx| {
            if (idx > 0) try out.append(allocator, ',');
            try out.appendSlice(allocator, "{\"id\":");
            try wire.jsonEscapeAppend(allocator, &out, pol.id);
            try out.appendSlice(allocator, ",\"src\":");
            try wire.jsonEscapeAppend(allocator, &out, pol.src);
            try out.appendSlice(allocator, ",\"dst\":");
            try wire.jsonEscapeAppend(allocator, &out, pol.dst);
            try out.appendSlice(allocator, ",\"both\":");
            try out.appendSlice(allocator, if (pol.both) "true" else "false");
            try out.appendSlice(allocator, ",\"deleted\":");
            try out.appendSlice(allocator, if (pol.deleted) "true" else "false");
            try out.appendSlice(allocator, ",\"expires_at\":");
            try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{pol.expires_at}));
            try out.appendSlice(allocator, ",\"issuer\":");
            try wire.jsonEscapeAppend(allocator, &out, pol.issuer_did);
            try out.appendSlice(allocator, ",\"allow\":[");
            for (pol.allow.items, 0..) |c, ci| {
                if (ci > 0) try out.append(allocator, ',');
                try wire.jsonEscapeAppend(allocator, &out, c);
            }
            try out.appendSlice(allocator, "]}");
        }
        try out.appendSlice(allocator, "]]}");
        return out.toOwnedSlice(allocator);
    }
    if (std.mem.eql(u8, call_name, "admin.policy.set")) {
        if (!isAdminIpcCaller(caller_uid)) return error.AccessDenied;
        const obj = if (arg_v) |a| (if (a == .object) a.object else return error.InvalidArg) else return error.MissingArg;
        const mesh_q = getStr(obj, "mesh");
        const pid = getStr(obj, "id") orelse return error.MissingPolicyId;
        const psrc = getStr(obj, "src") orelse return error.MissingSelector;
        const pdst = getStr(obj, "dst") orelse return error.MissingSelector;
        const pboth = if (obj.get("both")) |b| (b == .bool and b.bool) else false;
        const exp: i64 = blk: {
            if (obj.get("expires_at")) |v| if (v == .integer and v.integer > 0) break :blk v.integer;
            break :blk 0;
        };
        var allow_list: std.ArrayList([]const u8) = .empty;
        defer allow_list.deinit(allocator);
        if (obj.get("allow")) |av| if (av == .array) {
            for (av.array.items) |it| if (it == .string) try allow_list.append(allocator, it.string);
        };
        try mgr.setPolicyInMesh(mesh_q, .{
            .id = pid,
            .src = psrc,
            .dst = pdst,
            .both = pboth,
            .allow = allow_list.items,
            .expires_at = exp,
        });
        events.push("policy", pid, "set & gossiped");
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[{\"id\":");
        try wire.jsonEscapeAppend(allocator, &out, pid);
        try out.appendSlice(allocator, "}]}");
        return out.toOwnedSlice(allocator);
    }
    if (std.mem.eql(u8, call_name, "admin.policy.del")) {
        if (!isAdminIpcCaller(caller_uid)) return error.AccessDenied;
        const pid = if (arg_v) |a| (if (a == .string) a.string else if (a == .object) (getStr(a.object, "id") orelse "") else "") else "";
        const mesh_q: ?[]const u8 = if (arg_v) |a| (if (a == .object) getStr(a.object, "mesh") else null) else null;
        try mgr.delPolicyInMesh(mesh_q, pid);
        events.push("policy", pid, "deleted & gossiped");
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[{\"deleted\":");
        try wire.jsonEscapeAppend(allocator, &out, pid);
        try out.appendSlice(allocator, "}]}");
        return out.toOwnedSlice(allocator);
    }
    if (std.mem.eql(u8, call_name, "admin.group.set")) {
        if (!isAdminIpcCaller(caller_uid)) return error.AccessDenied;
        const obj = if (arg_v) |a| (if (a == .object) a.object else return error.InvalidArg) else return error.MissingArg;
        const mesh_q = getStr(obj, "mesh");
        const query = getStr(obj, "peer") orelse return error.MissingPeer;
        var g_list: std.ArrayList([]const u8) = .empty;
        defer g_list.deinit(allocator);
        if (obj.get("groups")) |gv| if (gv == .array) {
            for (gv.array.items) |it| if (it == .string) try g_list.append(allocator, it.string);
        };
        const did = try mgr.setPeerGroupsInMesh(mesh_q, query, g_list.items);
        defer allocator.free(did);
        events.push("group", query, "updated & gossiped");
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[{\"did\":");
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
        var uri: []const u8 = "";
        var alias_opt: ?[]const u8 = null;
        var host_cap_list: std.ArrayList([]const u8) = .empty;
        defer host_cap_list.deinit(allocator);
        var host_cap_specified = false;
        if (arg_v) |a| {
            if (a == .string) {
                uri = a.string;
            } else if (a == .object) {
                uri = getStr(a.object, "uri") orelse "";
                alias_opt = getStr(a.object, "alias");
                if (a.object.get("host_cap")) |hv| if (hv == .array) {
                    host_cap_specified = true;
                    for (hv.array.items) |it| if (it == .string) try host_cap_list.append(allocator, it.string);
                };
            }
        }
        if (!host_cap_specified) try host_cap_list.append(allocator, "*");
        var tok = try invite_mod.InviteToken.fromUri(allocator, uri);
        defer tok.deinit(allocator);
        if (!tok.verify(allocator)) return error.InvalidInviteSignature;
        var jres = try mgr.joinWithInviteHostCap(&tok, alias_opt orelse "", host_cap_list.items, 6000);
        defer jres.deinit(allocator);
        mgr.syncDefaultMeshPointers();
        if (tok.cloak_key) |ck| {
            disp.ice_mgr.cloak_key = mgr.cloak_key;
            disp.relay_service.cloak_key = mgr.cloak_key;
            if (!ephemeral) {
                if (mgr.cloak_key_path) |cp| {
                    if (rt.config.cloak_key == null) {
                        const ck_lock = try compat.FileLock.acquireStrict(allocator, cp);
                        defer ck_lock.release();
                        if (!compat.fileExists(cp)) {
                            var line_buf: [wire.CLOAK_KEY_LEN * 2 + 1]u8 = undefined;
                            defer std.crypto.secureZero(u8, &line_buf);
                            var hex = wire.formatCloakKeyHex(ck);
                            defer std.crypto.secureZero(u8, &hex);
                            @memcpy(line_buf[0 .. wire.CLOAK_KEY_LEN * 2], &hex);
                            line_buf[wire.CLOAK_KEY_LEN * 2] = '\n';
                            compat.writeFileAtomic(allocator, cp, &line_buf, 0o600) catch |err| {
                                ui.printErr(allocator, "joined mesh, but failed to persist cloak key to {s}: {s}", .{ cp, @errorName(err) });
                                return err;
                            };
                        }
                    }
                }
            }
        }
        if (tok.relay_addr.len > 0 and rt.config.node_role != .relay) {
            if (!ephemeral) {
                if (mgr.relays_path) |rp| {
                    _ = lua_runtime.addRelayToFile(allocator, rp, tok.relay_addr) catch {};
                }
            }
            _ = lua_runtime.appendUniqueRelay(allocator, &rt.config.relays, tok.relay_addr) catch {};
            mgr.addConfiguredRelayKey(tok.relay_addr);
            dialConfiguredRelays(mgr, rt);
            if (mgr.findRelaySession() == null) {
                _ = mgr.dial(tok.relay_addr, null, 2000) catch {};
            }
        } else if (jres.via_relay) {
            dialConfiguredRelays(mgr, rt);
        }
        const joined_alias: []const u8 = if (mgr.mesh_store) |ms| blk: {
            if (ms.findMesh(tok.mesh_id)) |jm| break :blk jm.alias;
            break :blk tok.mesh_name;
        } else tok.mesh_name;
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[{\"peer_did\":");
        try wire.jsonEscapeAppend(allocator, &out, jres.peer_did);
        try out.appendSlice(allocator, ",\"peer_name\":");
        try wire.jsonEscapeAppend(allocator, &out, jres.peer_name);
        try out.appendSlice(allocator, ",\"mesh_id\":");
        try wire.jsonEscapeAppend(allocator, &out, tok.mesh_id);
        try out.appendSlice(allocator, ",\"mesh_alias\":");
        try wire.jsonEscapeAppend(allocator, &out, joined_alias);
        try out.appendSlice(allocator, ",\"via_relay\":");
        try out.appendSlice(allocator, if (jres.via_relay) "true" else "false");
        try out.appendSlice(allocator, "}]}");
        return out.toOwnedSlice(allocator);
    }

    if (std.mem.eql(u8, call_name, "admin.relay.list")) {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[[");
        for (rt.config.relays.items, 0..) |rel, idx| {
            if (idx > 0) try out.append(allocator, ',');
            const connected = blk: {
                const rhp = wire.parseHostPort(rel, 7443) catch break :blk false;
                const rsin = wire.parseIpv4Sockaddr(rhp.host, rhp.port) catch break :blk false;
                const rk = wire.SrcKey.fromStorage(wire.sockaddrToStorage(rsin));
                var sit = mgr.sessions.valueIterator();
                while (sit.next()) |sp| {
                    if (!sp.*.confirmed or sp.*.transport.isRemoteClosed()) continue;
                    if (sp.*.effectivePeerAddress()) |pa| {
                        if (wire.SrcKey.fromStorage(pa).eql(rk)) break :blk true;
                    }
                }
                break :blk false;
            };
            try out.appendSlice(allocator, "{\"addr\":");
            try wire.jsonEscapeAppend(allocator, &out, rel);
            try out.appendSlice(allocator, ",\"connected\":");
            try out.appendSlice(allocator, if (connected) "true" else "false");
            try out.append(allocator, '}');
        }
        try out.appendSlice(allocator, "]]}");
        return out.toOwnedSlice(allocator);
    }
    if (std.mem.eql(u8, call_name, "admin.relay.add")) {
        if (!isAdminIpcCaller(caller_uid)) return error.AccessDenied;
        const raw = if (arg_v) |a| (if (a == .string) a.string else if (a == .object) (getStr(a.object, "addr") orelse "") else "") else "";
        const addr = try lua_runtime.validateRelayAddr(raw);
        if (!ephemeral) {
            if (mgr.relays_path) |rp| {
                _ = try lua_runtime.addRelayToFile(allocator, rp, addr);
            }
        }
        const added = try lua_runtime.appendUniqueRelay(allocator, &rt.config.relays, addr);
        mgr.addConfiguredRelayKey(addr);
        if (rt.config.node_role != .relay) {
            _ = mgr.dial(addr, null, 1500) catch {};
        }
        events.push("relay", addr, if (added) "added relay" else "re-dialed relay");
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[{\"addr\":");
        try wire.jsonEscapeAppend(allocator, &out, addr);
        try out.appendSlice(allocator, ",\"added\":");
        try out.appendSlice(allocator, if (added) "true" else "false");
        try out.appendSlice(allocator, "}]}");
        return out.toOwnedSlice(allocator);
    }
    if (std.mem.eql(u8, call_name, "admin.relay.rm")) {
        if (!isAdminIpcCaller(caller_uid)) return error.AccessDenied;
        const raw = if (arg_v) |a| (if (a == .string) a.string else if (a == .object) (getStr(a.object, "addr") orelse "") else "") else "";
        const tr = std.mem.trim(u8, raw, " \t\r\n");
        if (tr.len == 0) return error.InvalidRelayAddr;
        var removed_disk = false;
        if (!ephemeral) {
            if (mgr.relays_path) |rp| {
                removed_disk = try lua_runtime.removeRelayFromFile(allocator, rp, tr);
            }
        }
        var removed_mem = false;
        var ri: usize = 0;
        while (ri < rt.config.relays.items.len) {
            if (std.mem.eql(u8, rt.config.relays.items[ri], tr)) {
                allocator.free(rt.config.relays.items[ri]);
                _ = rt.config.relays.orderedRemove(ri);
                removed_mem = true;
            } else {
                ri += 1;
            }
        }
        mgr.removeConfiguredRelayKey(tr);
        if (!removed_disk and !removed_mem) return error.RelayNotFound;
        events.push("relay", tr, "removed relay");
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[{\"removed\":");
        try wire.jsonEscapeAppend(allocator, &out, tr);
        try out.appendSlice(allocator, "}]}");
        return out.toOwnedSlice(allocator);
    }

    if (std.mem.eql(u8, call_name, "admin.punch")) {
        if (!isAdminIpcCaller(caller_uid)) return error.AccessDenied;
        const query = if (arg_v) |a| (if (a == .string) a.string else "") else "";
        const peer = mgr.findPeer(query) orelse return error.PeerNotFound;
        const peer_did = try allocator.dupe(u8, peer.did);
        defer allocator.free(peer_did);
        const peer_name = try allocator.dupe(u8, peer.name);
        defer allocator.free(peer_name);
        if (mgr.findSessionByDid(peer_did)) |existing| {
            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(allocator);
            try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[{\"peer\":");
            try wire.jsonEscapeAppend(allocator, &out, peer_name);
            try out.appendSlice(allocator, ",\"path\":");
            try wire.jsonEscapeAppend(allocator, &out, existing.path.asStr());
            var nbuf: [32]u8 = undefined;
            try out.appendSlice(allocator, ",\"rtt_ms\":");
            try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{existing.rtt_ms}));
            try out.appendSlice(allocator, "}]}");
            return out.toOwnedSlice(allocator);
        }
        try disp.relay_client.triggerPunch(mgr, &disp.ice_mgr, peer_did);
        const deadline = compat.monoMs() + 4500;
        while (compat.monoMs() < deadline) {
            try mgr.tick(15);
            disp.tick(mgr);
            if (mgr.findSessionByDid(peer_did)) |sess| {
                var out: std.ArrayList(u8) = .empty;
                errdefer out.deinit(allocator);
                try out.appendSlice(allocator, "{\"ok\":true,\"n\":1,\"result\":[{\"peer\":");
                try wire.jsonEscapeAppend(allocator, &out, peer_name);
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
        if (!isAdminIpcCaller(caller_uid)) return error.AccessDenied;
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

        var opened = try openResolvedStream(allocator, mgr, disp, peer_q, .shell, "exec", isAdminIpcCaller(caller_uid), @min(timeout_ms, 5000), bridged_streams);
        defer opened.deinit(allocator);
        defer if (mgr.sessions.get(opened.sess_key)) |live| live.transport.closeStream(opened.sid) catch {};
        const sess = mgr.sessions.get(opened.sess_key) orelse return error.SessionClosed;

        const ExecPumpCtx = struct {
            allocator: std.mem.Allocator,
            mgr: *peer_mgr.PeerManager,
            disp: *dispatcher.StreamDispatcher,
            bridged: ?*std.ArrayList(BridgedUnixStream),
            vpn: ?*vpn_tun.VpnEngine,

            fn pump(raw_ctx: ?*anyopaque) void {
                const self: *@This() = @ptrCast(@alignCast(raw_ctx orelse return));
                self.disp.tick(self.mgr);
                if (self.bridged) |bs| pumpBridgedStreams(self.allocator, self.mgr, bs);
                if (self.vpn) |ve| ve.pumpTunOutbound(self.mgr);
            }
        };
        var pctx = ExecPumpCtx{
            .allocator = allocator,
            .mgr = mgr,
            .disp = disp,
            .bridged = bridged_streams,
            .vpn = vpn_engine,
        };
        var res = try link.clientExecOnStreamWithPump(allocator, mgr, sess, opened.sid, cd, cmd, .{}, timeout_ms, &pctx, ExecPumpCtx.pump);
        defer res.deinit(allocator);
        if (res.stdout.len + res.stderr.len > 3 * 1024 * 1024) return error.ResponseTooLarge;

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
        try wire.jsonEscapeAppend(allocator, &out, opened.endpoint);
        try out.appendSlice(allocator, ",\"path\":");
        try wire.jsonEscapeAppend(allocator, &out, opened.path);
        try out.appendSlice(allocator, "}]}");
        return out.toOwnedSlice(allocator);
    }

    if (std.mem.eql(u8, call_name, "vpn.up")) {
        if (!isAdminIpcCaller(caller_uid)) return error.AccessDenied;
        if (vpn_engine) |ve| {
            ve.active = true;
            ve.syncRoutesFromMgr(mgr) catch {};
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
                const peer = mgr.findPeer(target) orelse return error.PeerNotFound;
                try ve.routes.setExitNode(peer.did);
            }
            try ve.syncRoutesFromMgr(mgr);
        }
        return allocator.dupe(u8, "{\"ok\":true,\"n\":1,\"result\":[true]}");
    }

    return error.UnknownVerb;
}

fn appendAdvertisedPeerJson(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    mgr: *peer_mgr.PeerManager,
    ad: *const mesh_store_mod.AdvertisedPeer,
    mesh_alias: []const u8,
) !void {
    const hop_live = mgr.findSessionByDid(ad.via_did);
    var nbuf: [32]u8 = undefined;
    try out.appendSlice(allocator, "{\"name\":");
    try wire.jsonEscapeAppend(allocator, out, ad.alias);
    try out.appendSlice(allocator, ",\"did\":\"\",\"pq_pin\":\"\",\"role\":\"peer\",\"status\":\"trusted\"");
    try out.appendSlice(allocator, ",\"expires_at\":");
    try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{ad.expires_at}));
    try out.appendSlice(allocator, ",\"expired\":false,\"overlay_ipv4\":\"-\",\"overlay_ipv6\":\"\",\"endpoint\":\"\"");
    try out.appendSlice(allocator, ",\"mesh_id\":");
    try wire.jsonEscapeAppend(allocator, out, ad.upstream_mesh_id);
    try out.appendSlice(allocator, ",\"mesh_alias\":");
    try wire.jsonEscapeAppend(allocator, out, mesh_alias);
    try out.appendSlice(allocator, ",\"bridged\":true,\"via\":");
    try wire.jsonEscapeAppend(allocator, out, ad.via_name);
    try out.appendSlice(allocator, ",\"via_did\":");
    try wire.jsonEscapeAppend(allocator, out, ad.via_did);
    try out.appendSlice(allocator, ",\"hops\":");
    try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{ad.hops}));
    try out.appendSlice(allocator, ",\"mode\":");
    try wire.jsonEscapeAppend(allocator, out, ad.mode.asStr());
    try out.appendSlice(allocator, ",\"tags\":[],\"allow\":[");
    for (ad.allow.items, 0..) |c, ci| {
        if (ci > 0) try out.append(allocator, ',');
        try wire.jsonEscapeAppend(allocator, out, c);
    }
    try out.appendSlice(allocator, "],\"subnets\":[],\"is_self\":false,\"connected\":");
    try out.appendSlice(allocator, if (hop_live != null) "true" else "false");
    try out.appendSlice(allocator, ",\"connected_at_ms\":");
    try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{if (hop_live) |s| s.connected_at_ms else 0}));
    try out.appendSlice(allocator, ",\"path\":");
    try wire.jsonEscapeAppend(allocator, out, if (hop_live == null) "offline" else ad.mode.asStr());
    try out.appendSlice(allocator, ",\"rtt_ms\":");
    try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{if (hop_live) |s| s.rtt_ms else 0}));
    try out.append(allocator, '}');
}

fn appendPeerJsonEx(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    mgr: *peer_mgr.PeerManager,
    p: *const roster_mod.PeerEntry,
    mesh_id: []const u8,
    mesh_alias: []const u8,
) !void {
    const is_self = std.mem.eql(u8, p.did, mgr.identity.did);
    const live = mgr.findSessionByDid(p.did);
    const expired = p.isExpired(compat.nowSec());
    var nbuf: [32]u8 = undefined;
    var pin_buf: [64]u8 = undefined;
    const ep_owned: ?[]u8 = if (live) |s| (if (s.effectivePeerAddress()) |pa| wire.formatStorage(allocator, pa) catch null else null) else null;
    defer if (ep_owned) |e| allocator.free(e);
    const ep_str = ep_owned orelse (if (p.endpoints.items.len > 0) p.endpoints.items[0] else "");

    try out.appendSlice(allocator, "{\"name\":");
    try wire.jsonEscapeAppend(allocator, out, p.name);
    try out.appendSlice(allocator, ",\"did\":");
    try wire.jsonEscapeAppend(allocator, out, p.did);
    try out.appendSlice(allocator, ",\"mesh_id\":");
    try wire.jsonEscapeAppend(allocator, out, mesh_id);
    try out.appendSlice(allocator, ",\"mesh_alias\":");
    try wire.jsonEscapeAppend(allocator, out, mesh_alias);
    try out.appendSlice(allocator, ",\"bridged\":false,\"via\":\"\",\"hops\":0");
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
    try out.appendSlice(allocator, ",\"rtt_us\":");
    try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{if (live) |s| (if (s.rtt_us > 0) s.rtt_us else s.transport.srttUs()) else 0}));
    try out.appendSlice(allocator, ",\"jitter_us\":");
    try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{if (live) |s| s.jitter_us else 0}));
    try out.appendSlice(allocator, ",\"quic_v\":");
    try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{if (live) |s| s.transport.protocol_version else 0}));
    try out.appendSlice(allocator, ",\"mtu\":");
    try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{if (live) |s| s.transport.currentMtu() else 0}));
    try out.appendSlice(allocator, ",\"bw_bps\":");
    try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{if (live) |s| s.transport.bandwidthBps() else 0}));
    try out.appendSlice(allocator, ",\"loss_ppm\":");
    try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{if (live) |s| s.transport.lossRatePpm() else 0}));
    try out.appendSlice(allocator, ",\"paths\":");
    try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{if (live) |s| s.transport.activePathCount() else 0}));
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
                    const is_cloaked = if (obj.get("cloak")) |c| (c == .bool and c.bool) else false;
                    if (is_cloaked) {
                        const fp = getStr(obj, "cloak_fp") orelse "";
                        ui.printFactBadge(allocator, "udp cloak", "enabled", .ok, fp);
                    }
                    const is_stealth = if (obj.get("stealth")) |s| (s == .bool and s.bool) else false;
                    if (is_stealth) {
                        ui.printFactBadge(allocator, "stealth", "silent-drop", .ok, "");
                    }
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

    // Offline fallback: show local identity & persisted meshes summary.
    var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
    defer rt.deinit();
    var id = try identity_mod.NodeIdentity.loadOrCreate(allocator, &p);
    defer id.deinit();
    const status_role: config_mod.NodeRole = if (rt.config.node_role == .relay) .relay else .admin;
    var ms = try mesh_store_mod.MeshStore.loadOrInitWithRole(allocator, &p, &id, "", rt.config.node_name, status_role);
    defer ms.deinit();
    var total_peers: usize = 0;
    for (ms.meshes.items) |m| total_peers += m.roster.peers.items.len;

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
        try out.appendSlice(allocator, ",\"meshes\":");
        try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{ms.meshes.items.len}));
        try out.appendSlice(allocator, ",\"roster_peers\":");
        try out.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{total_peers}));
        try out.appendSlice(allocator, ",\"cloak\":");
        try out.appendSlice(allocator, if (rt.config.cloak_key != null) "true" else "false");
        if (rt.config.cloak_key) |ck| {
            const fp = wire.cloakKeyFingerprint(ck);
            try out.appendSlice(allocator, ",\"cloak_fp\":");
            try wire.jsonEscapeAppend(allocator, &out, &fp);
        }
        try out.appendSlice(allocator, ",\"stealth\":");
        try out.appendSlice(allocator, if (rt.config.effectiveStealth()) "true" else "false");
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
    if (rt.config.cloak_key) |ck| {
        const fp = wire.cloakKeyFingerprint(ck);
        ui.printFactBadge(allocator, "udp cloak", "enabled", .ok, &fp);
    }
    if (rt.config.effectiveStealth()) {
        ui.printFactBadge(allocator, "stealth", "silent-drop", .ok, "");
    }
    ui.printFact(allocator, "state dir", p.state_dir);
    var mb: [32]u8 = undefined;
    ui.printFactColored(allocator, "meshes", .accent, std.fmt.bufPrint(&mb, "{d}", .{ms.meshes.items.len}) catch "1");
    var b: [32]u8 = undefined;
    ui.printFactColored(
        allocator,
        "roster peers",
        if (total_peers > 0) .ok else .mute,
        std.fmt.bufPrint(&b, "{d}", .{total_peers}) catch "0",
    );
    compat.writeStdout("\n");
    ui.printHint(allocator, "start daemon: knot n run --userspace", .{});
    if (total_peers <= 1) {
        ui.printHint(allocator, "pair a peer:  knot m invite  or  knot m join <knot://...>", .{});
    }
}

pub fn handleKey(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{ "config", "key-fd" });
    defer parsed.deinit();

    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    try p.ensureStateDirs();
    const key_path = try p.nodeKeyFile();
    defer allocator.free(key_path);

    const sub = if (parsed.positionals.items.len > 0) parsed.positionals.items[0] else "status";
    const key_fd: ?i32 = if (parsed.getValue("key-fd")) |kf| try std.fmt.parseInt(i32, kf, 10) else null;

    if (std.mem.eql(u8, sub, "status")) {
        const exists = compat.fileExists(key_path);
        const encrypted = exists and identity_mod.isEncryptedKeyFile(allocator, key_path);
        if (parsed.hasFlag("json")) {
            var out: std.ArrayList(u8) = .empty;
            defer out.deinit(allocator);
            try out.appendSlice(allocator, "{\"path\":");
            try wire.jsonEscapeAppend(allocator, &out, key_path);
            try out.appendSlice(allocator, ",\"exists\":");
            try out.appendSlice(allocator, if (exists) "true" else "false");
            try out.appendSlice(allocator, ",\"encrypted\":");
            try out.appendSlice(allocator, if (encrypted) "true" else "false");
            try out.appendSlice(allocator, ",\"format\":");
            try wire.jsonEscapeAppend(allocator, &out, if (!exists) "none" else if (encrypted) identity_mod.KEY_V2_VERSION else "plaintext");
            try out.appendSlice(allocator, "}\n");
            compat.writeStdout(out.items);
            return;
        }
        ui.printHeadingBadge(
            allocator,
            "knot key",
            if (!exists) "missing" else if (encrypted) "encrypted" else "plaintext",
            if (!exists) .warn else if (encrypted) .ok else .info,
            "node identity key status",
        );
        ui.printRule(allocator, 64);
        ui.printFact(allocator, "path", key_path);
        ui.printFactColored(allocator, "format", if (encrypted) .ok else .warn, if (!exists) "not created yet" else if (encrypted) "knot-key/2 (Argon2id + AES-256-GCM)" else "plaintext base64 (0600)");
        return;
    }

    if (std.mem.eql(u8, sub, "encrypt")) {
        if (!compat.fileExists(key_path)) {
            var id = try identity_mod.NodeIdentity.loadOrCreate(allocator, &p);
            id.deinit();
        }
        if (identity_mod.isEncryptedKeyFile(allocator, key_path)) {
            ui.printWarn(allocator, "node key is already encrypted ({s})", .{key_path});
            return;
        }
        const pass = try identity_mod.resolvePassphrase(allocator, key_fd, "new passphrase: ");
        defer {
            std.crypto.secureZero(u8, pass);
            allocator.free(pass);
        }
        if (key_fd == null and compat.getenv("KNOT_KEY_PASS") == null) {
            const confirm = try identity_mod.promptPassphraseTty(allocator, "confirm passphrase: ");
            defer {
                std.crypto.secureZero(u8, confirm);
                allocator.free(confirm);
            }
            if (!std.mem.eql(u8, pass, confirm)) {
                ui.printErr(allocator, "passphrases do not match", .{});
                std.process.exit(1);
            }
        }
        try identity_mod.encryptKeyFile(allocator, key_path, pass, identity_mod.DEFAULT_KEY_KDF_PARAMS);
        ui.printOk(allocator, "encrypted {s} ({s})", .{ key_path, identity_mod.KEY_V2_VERSION });
        ui.printHint(allocator, "unlock daemon with `--key-fd N`, `KNOT_KEY_PASS`, or interactive TTY prompt", .{});
        return;
    }

    if (std.mem.eql(u8, sub, "decrypt")) {
        if (!identity_mod.isEncryptedKeyFile(allocator, key_path)) {
            ui.printWarn(allocator, "node key is already plaintext ({s})", .{key_path});
            return;
        }
        const pass = try identity_mod.resolvePassphrase(allocator, key_fd, "current passphrase: ");
        defer {
            std.crypto.secureZero(u8, pass);
            allocator.free(pass);
        }
        try identity_mod.decryptKeyFile(allocator, key_path, pass);
        ui.printOk(allocator, "decrypted {s} back to plaintext (0600)", .{key_path});
        return;
    }

    if (std.mem.eql(u8, sub, "passwd")) {
        if (!identity_mod.isEncryptedKeyFile(allocator, key_path)) {
            ui.printErr(allocator, "node key is not encrypted; run `knot n key encrypt` first", .{});
            std.process.exit(1);
        }
        const old_pass = try identity_mod.resolvePassphrase(allocator, key_fd, "current passphrase: ");
        defer {
            std.crypto.secureZero(u8, old_pass);
            allocator.free(old_pass);
        }
        const new_pass = if (compat.getenv("KNOT_KEY_NEW_PASS")) |np|
            try allocator.dupe(u8, std.mem.trimEnd(u8, np, "\r\n"))
        else blk: {
            const np1 = try identity_mod.promptPassphraseTty(allocator, "new passphrase: ");
            errdefer {
                std.crypto.secureZero(u8, np1);
                allocator.free(np1);
            }
            const np2 = try identity_mod.promptPassphraseTty(allocator, "confirm new passphrase: ");
            defer {
                std.crypto.secureZero(u8, np2);
                allocator.free(np2);
            }
            if (!std.mem.eql(u8, np1, np2)) {
                std.crypto.secureZero(u8, np1);
                allocator.free(np1);
                ui.printErr(allocator, "passphrases do not match", .{});
                std.process.exit(1);
            }
            break :blk np1;
        };
        defer {
            std.crypto.secureZero(u8, new_pass);
            allocator.free(new_pass);
        }
        try identity_mod.changeKeyPassphrase(allocator, key_path, old_pass, new_pass, identity_mod.DEFAULT_KEY_KDF_PARAMS);
        ui.printOk(allocator, "updated passphrase for {s}", .{key_path});
        return;
    }

    ui.printErr(allocator, "unknown key subcommand: {s} (expected status, encrypt, decrypt, or passwd)", .{sub});
    std.process.exit(2);
}

pub fn handleCloak(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{"config"});
    defer parsed.deinit();

    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    const cloak_path = try p.cloakKeyFile();
    defer allocator.free(cloak_path);

    const do_init = parsed.hasFlag("init");
    const do_show = parsed.hasFlag("show");
    const do_raw = parsed.hasFlag("raw");
    const do_json = parsed.hasFlag("json");

    if (do_init) {
        try p.ensureStateDirs();
        const lock = try compat.FileLock.acquireStrict(allocator, cloak_path);
        defer lock.release();
        if (compat.fileExists(cloak_path) and !parsed.hasFlag("force")) {
            ui.printErr(allocator, "cloak key already exists at {s}", .{cloak_path});
            ui.printHintStderr(allocator, "pass --force to rotate and overwrite it (all peers must update their key)", .{});
            std.process.exit(2);
        }
        var key = wire.generateCloakKey();
        defer std.crypto.secureZero(u8, &key);
        var hex = wire.formatCloakKeyHex(key);
        defer std.crypto.secureZero(u8, &hex);
        var line: [wire.CLOAK_KEY_LEN * 2 + 1]u8 = undefined;
        defer std.crypto.secureZero(u8, &line);
        @memcpy(line[0 .. wire.CLOAK_KEY_LEN * 2], &hex);
        line[wire.CLOAK_KEY_LEN * 2] = '\n';
        try compat.writeFileAtomic(allocator, cloak_path, &line, 0o600);
        const fp = wire.cloakKeyFingerprint(key);

        if (do_raw) {
            compat.printStdout(allocator, "{s}\n", .{hex});
            return;
        }
        if (do_json) {
            var out: std.ArrayList(u8) = .empty;
            defer out.deinit(allocator);
            try out.appendSlice(allocator, "{\"path\":");
            try wire.jsonEscapeAppend(allocator, &out, cloak_path);
            try out.appendSlice(allocator, ",\"fingerprint\":");
            try wire.jsonEscapeAppend(allocator, &out, &fp);
            try out.appendSlice(allocator, "}\n");
            compat.writeStdout(out.items);
            return;
        }
        ui.printOk(allocator, "wrote 0600 cloak key to {s} (fp: {s})", .{ cloak_path, fp });
        ui.printHint(allocator, "restart daemon to activate; `knot m invite` will embed it automatically", .{});
        ui.printHint(allocator, "export raw key for a relay with `knot n cloak --show --raw`", .{});
        return;
    }

    if (do_show) {
        var rt = try lua_runtime.LuaRuntime.init(allocator, &p, parsed.getValue("config"));
        defer rt.deinit();
        const ck = rt.config.cloak_key orelse {
            if (do_json) {
                compat.writeStdout("{\"enabled\":false}\n");
                return;
            }
            ui.printWarn(allocator, "UDP cloak is not configured", .{});
            ui.printHint(allocator, "initialize a cloak key with `knot n cloak --init`", .{});
            return;
        };
        const fp = wire.cloakKeyFingerprint(ck);
        if (do_raw) {
            var hex = wire.formatCloakKeyHex(ck);
            defer std.crypto.secureZero(u8, &hex);
            compat.printStdout(allocator, "{s}\n", .{hex});
            return;
        }
        if (do_json) {
            var out: std.ArrayList(u8) = .empty;
            defer out.deinit(allocator);
            try out.appendSlice(allocator, "{\"enabled\":true,\"fingerprint\":");
            try wire.jsonEscapeAppend(allocator, &out, &fp);
            try out.appendSlice(allocator, ",\"default_path\":");
            try wire.jsonEscapeAppend(allocator, &out, cloak_path);
            try out.appendSlice(allocator, "}\n");
            compat.writeStdout(out.items);
            return;
        }
        ui.printHeadingBadge(allocator, "knot cloak", "enabled", .ok, "pre-parser XChaCha20-Poly1305 UDP wrap");
        ui.printRule(allocator, 64);
        ui.printFactColored(allocator, "fingerprint", .accent, &fp);
        ui.printFact(allocator, "default path", cloak_path);
        ui.printHint(allocator, "pass --raw to print the raw 64-hex key", .{});
        return;
    }

    // Default: generate and print a fresh random 32-byte key (64 hex chars).
    var key = wire.generateCloakKey();
    defer std.crypto.secureZero(u8, &key);
    var hex = wire.formatCloakKeyHex(key);
    defer std.crypto.secureZero(u8, &hex);
    compat.printStdout(allocator, "{s}\n", .{hex});
    if (!do_raw and ui.Style.isStdoutTty()) {
        ui.printHint(allocator, "save locally with `knot n cloak --init`, or put in a 0600 file and set `knot.cloak_file = \"...\"`", .{});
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

test "hardening: vpn interface name and non-root CIDR validation" {
    try std.testing.expect(isValidVpnInterfaceName("knot0"));
    try std.testing.expect(isValidVpnInterfaceName("knot_dev-1"));
    try std.testing.expect(!isValidVpnInterfaceName("eth0"));
    try std.testing.expect(!isValidVpnInterfaceName("knot/0"));
    try std.testing.expect(!isValidVpnInterfaceName("knot0123456789ab"));

    try std.testing.expect(isSafeNonRootCidr("100.100.0.0/16"));
    try std.testing.expect(isSafeNonRootCidr("100.64.0.0/10"));
    try std.testing.expect(isSafeNonRootCidr("172.16.0.0/12"));
    try std.testing.expect(isSafeNonRootCidr("192.168.1.0/24"));
    try std.testing.expect(!isSafeNonRootCidr("192.168.0.0/10"));
    try std.testing.expect(!isSafeNonRootCidr("172.16.0.0/10"));
    try std.testing.expect(!isSafeNonRootCidr("127.0.0.0/8"));
    try std.testing.expect(!isSafeNonRootCidr("8.8.8.0/24"));
}
