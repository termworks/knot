const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;
const libmesh = @import("libmesh");
const libdice = @import("libdice");
const libflux = @import("libflux");
const compat = @import("../core/compat.zig");
const wire = @import("wire.zig");
const qs = @import("quic_session.zig");
const peer_mgr = @import("peer_mgr.zig");
const ice_mod = @import("ice.zig");

pub const PeerRecordEntry = struct {
    did: []u8,
    name: []u8,
    endpoint: []u8,
    ice_desc: []u8,
    updated_ms: i64,

    pub fn deinit(self: *PeerRecordEntry, allocator: std.mem.Allocator) void {
        allocator.free(self.did);
        allocator.free(self.name);
        allocator.free(self.endpoint);
        allocator.free(self.ice_desc);
    }
};

pub const RelayBridge = struct {
    a_sess: *qs.PeerSession,
    a_sid: u64,
    b_sess: *qs.PeerSession,
    b_sid: u64,
    active: bool = true,
};

pub const ActiveRelayStream = struct {
    allocator: std.mem.Allocator,
    session: *qs.PeerSession,
    stream_id: u64,
    rx_buf: std.ArrayList(u8) = .empty,
    partner_sess: ?*qs.PeerSession = null,
    partner_sid: u64 = 0,
    is_control: bool = false,
    bridging: bool = false,
    done: bool = false,
    last_active_ms: i64 = 0,

    pub fn init(allocator: std.mem.Allocator, session: *qs.PeerSession, stream_id: u64) !*ActiveRelayStream {
        const s = try allocator.create(ActiveRelayStream);
        s.* = .{
            .allocator = allocator,
            .session = session,
            .stream_id = stream_id,
            .last_active_ms = compat.monoMs(),
        };
        return s;
    }

    pub fn deinit(self: *ActiveRelayStream) void {
        self.rx_buf.deinit(self.allocator);
        self.allocator.destroy(self);
    }
};

/// Relay, STUN, ICE signaling, and libflux HTTP/3-443 fallback service.
pub const RelayService = struct {
    const MAX_RELAY_STREAMS: usize = 128;
    const MAX_RELAY_STREAMS_PER_PEER: usize = 16;
    const MAX_BRIDGES_PER_TARGET: usize = 8;
    const MAX_SIGNALS_TOTAL: usize = 256;
    const MAX_SIGNALS_PER_TARGET: usize = 16;
    const MAX_SIGNALS_PER_SENDER: usize = 16;
    const MAX_SIGNAL_PAYLOAD: usize = 32 * 1024;
    const MAX_RELAY_RECORDS: usize = 256;
    const RECORD_TTL_MS: i64 = 300_000;
    const MAX_CTRL_FRAME: usize = 64 * 1024;
    const MAX_TICK_BYTES: usize = 64 * 1024;
    const STREAM_IDLE_TIMEOUT_MS: i64 = 120_000;
    const SIGNAL_TTL_MS: i64 = 30_000;
    const MAX_PENDING_INVITES: usize = 64;
    const MAX_PENDING_INVITES_PER_PEER: usize = 8;
    const MAX_RENDEZVOUS_BRIDGES: usize = 16;
    const RENDEZVOUS_TTL_MS: i64 = 30_000;

    allocator: std.mem.Allocator,
    records: std.ArrayList(PeerRecordEntry) = .empty,
    streams: std.ArrayList(*ActiveRelayStream) = .empty,
    pending_signals: std.ArrayList(QueuedSignal) = .empty,
    pending_invites: std.ArrayList(PendingInviteSlot) = .empty,
    rendezvous_bridges: std.ArrayList(*RendezvousBridge) = .empty,
    discovery_store: libmesh.discovery.store.InMemoryStore,
    stun_rl: wire.RateLimiter = wire.RateLimiter.init(12, 200),
    global_stun_rl: wire.GlobalRateLimiter = wire.GlobalRateLimiter.init(60, 120),
    rendezvous_rl: wire.RateLimiter = wire.RateLimiter.init(128, 10),
    global_rendezvous_rl: wire.GlobalRateLimiter = wire.GlobalRateLimiter.init(512, 3),
    allow_public_stun: bool = false,
    cloak_key: ?[wire.CLOAK_KEY_LEN]u8 = null,

    const QueuedSignal = struct {
        target_did: []u8,
        from_did: []u8,
        payload: []u8,
        created_ms: i64,
    };

    const PendingInviteSlot = struct {
        token_hash: [32]u8,
        inviter_did: []u8,
        expires_at: i64,
    };

    const RendezvousBridge = struct {
        allocator: std.mem.Allocator,
        token_hash: [32]u8,
        inviter_sess: *qs.PeerSession,
        inviter_sid: u64,
        joiner_src: posix.sockaddr.storage,
        relay_fd: posix.socket_t,
        created_ms: i64,
        last_active_ms: i64,
        rx_buf: std.ArrayList(u8) = .empty,
        done: bool = false,

        fn deinit(self: *RendezvousBridge) void {
            self.rx_buf.deinit(self.allocator);
            self.allocator.destroy(self);
        }
    };

    pub fn init(allocator: std.mem.Allocator) RelayService {
        return .{
            .allocator = allocator,
            .discovery_store = libmesh.discovery.store.InMemoryStore.init(allocator),
        };
    }

    pub fn deinit(self: *RelayService) void {
        if (self.cloak_key) |*ck| std.crypto.secureZero(u8, ck);
        for (self.records.items) |*r| r.deinit(self.allocator);
        self.records.deinit(self.allocator);
        for (self.streams.items) |s| s.deinit();
        self.streams.deinit(self.allocator);
        for (self.pending_signals.items) |sig| {
            self.allocator.free(sig.target_did);
            self.allocator.free(sig.from_did);
            self.allocator.free(sig.payload);
        }
        self.pending_signals.deinit(self.allocator);
        for (self.pending_invites.items) |slot| self.allocator.free(slot.inviter_did);
        self.pending_invites.deinit(self.allocator);
        for (self.rendezvous_bridges.items) |rb| rb.deinit();
        self.rendezvous_bridges.deinit(self.allocator);
        self.discovery_store.deinit();
    }

    /// Handle incoming STUN (0x00..0x3F) and blind rendezvous (0xD2) UDP packets.
    pub fn handleRawUdpWithMgr(self: *RelayService, mgr: *peer_mgr.PeerManager, fd: posix.socket_t, data: []const u8, src: posix.sockaddr.storage) void {
        if (mgr.config.node_role != .relay) return;
        if (data.len >= 20 and (data[0] & 0xC0) == 0) {
            self.handleRawUdp(fd, data, src);
            return;
        }
        if (data.len <= wire.RENDEZVOUS_HDR_LEN) return;
        if (data[0] != wire.PACKET_RENDEZVOUS or data[1] != wire.RENDEZVOUS_REQ) return;

        const token_hash: [32]u8 = data[2..34].*;
        const inner = data[wire.RENDEZVOUS_HDR_LEN..];
        if (inner.len == 0 or inner.len > 2048) return;
        const b0 = inner[0];
        const is_valid_inner = b0 == wire.PACKET_CLIENT_HELLO or
            b0 == wire.PACKET_SERVER_HELLO or
            b0 == wire.PACKET_HANDSHAKE_FRAG or
            ((b0 & 0xC0) == 0x40 and inner.len >= 1 + wire.CONN_ID_LEN + 1 + 16);
        if (!is_valid_inner) return;

        const now = compat.monoMs();
        if (!self.rendezvous_rl.allow(src, now)) return;

        const src_key = wire.SrcKey.fromStorage(src);
        var bridge: ?*RendezvousBridge = null;
        var same_token_count: usize = 0;
        var same_ip_count: usize = 0;
        for (self.rendezvous_bridges.items) |rb| {
            if (rb.done) continue;
            const eq_tok = std.mem.eql(u8, &rb.token_hash, &token_hash);
            const eq_ip = wire.SrcKey.fromStorage(rb.joiner_src).sameIp(src_key);
            if (eq_tok) same_token_count += 1;
            if (eq_ip) same_ip_count += 1;
            if (eq_tok and wire.SrcKey.fromStorage(rb.joiner_src).eql(src_key)) {
                bridge = rb;
                break;
            }
        }

        if (bridge == null) {
            if (self.rendezvous_bridges.items.len >= MAX_RENDEZVOUS_BRIDGES) return;
            if (same_token_count >= 2 or same_ip_count >= 2) return;
            // Opening packet for a new rendezvous bridge must be a valid ClientHello or handshake fragment carrying HANDSHAKE_MAGIC.
            if (inner.len < 4 or !std.mem.eql(u8, inner[1..4], &wire.HANDSHAKE_MAGIC)) return;
            if (b0 != wire.PACKET_CLIENT_HELLO and b0 != wire.PACKET_HANDSHAKE_FRAG) return;

            const now_sec = compat.nowSec();
            var inviter_did: ?[]const u8 = null;
            for (self.pending_invites.items) |slot| {
                if (now_sec < slot.expires_at and std.mem.eql(u8, &slot.token_hash, &token_hash)) {
                    inviter_did = slot.inviter_did;
                    break;
                }
            }
            const idid = inviter_did orelse return;
            if (!self.global_rendezvous_rl.allow(now)) return;
            if (!mgr.isTrustedDid(idid)) return;
            const inviter_sess = mgr.findSessionByDid(idid) orelse return;
            if (inviter_sess.transport.isRemoteClosed()) return;

            const inv_sid = inviter_sess.transport.openStream() catch return;
            inviter_sess.sendOnStreamNonblock(inv_sid, &[_]u8{@backingInt(wire.StreamKind.relay)}) catch {
                inviter_sess.transport.closeStream(inv_sid) catch {};
                return;
            };
            const hex_chars = "0123456789abcdef";
            var hex_buf: [64]u8 = undefined;
            for (token_hash, 0..) |b, hi| {
                hex_buf[hi * 2] = hex_chars[b >> 4];
                hex_buf[hi * 2 + 1] = hex_chars[b & 0x0f];
            }
            var hdr_buf: [192]u8 = undefined;
            const hdr = std.fmt.bufPrint(&hdr_buf, "{{\"op\":\"incoming_bridge\",\"rendezvous\":true,\"token_hash\":\"{s}\"}}", .{hex_buf}) catch {
                inviter_sess.transport.closeStream(inv_sid) catch {};
                return;
            };
            inviter_sess.writeFrameNonblock(inv_sid, hdr) catch {
                inviter_sess.transport.closeStream(inv_sid) catch {};
                return;
            };

            const rb = self.allocator.create(RendezvousBridge) catch {
                inviter_sess.transport.closeStream(inv_sid) catch {};
                return;
            };
            rb.* = .{
                .allocator = self.allocator,
                .token_hash = token_hash,
                .inviter_sess = inviter_sess,
                .inviter_sid = inv_sid,
                .joiner_src = src,
                .relay_fd = fd,
                .created_ms = now,
                .last_active_ms = now,
            };
            self.rendezvous_bridges.append(self.allocator, rb) catch {
                inviter_sess.transport.closeStream(inv_sid) catch {};
                rb.deinit();
                return;
            };
            bridge = rb;
        } else {
            if (!self.global_rendezvous_rl.allow(now)) return;
        }

        const rb = bridge.?;
        rb.last_active_ms = now;
        const need_bytes = 2 + inner.len;
        if (rb.inviter_sess.streamWritableBytes(rb.inviter_sid) < need_bytes) return;
        var frame_buf: [2050]u8 = undefined;
        std.mem.writeInt(u16, frame_buf[0..2], @intCast(inner.len), .big);
        @memcpy(frame_buf[2 .. 2 + inner.len], inner);
        rb.inviter_sess.sendOnStreamNonblock(rb.inviter_sid, frame_buf[0..need_bytes]) catch {
            rb.done = true;
        };
    }

    /// Handle incoming STUN packets (0x00..0x3F) on the unified UDP port via libdice (opt-in only).
    pub fn handleRawUdp(self: *RelayService, fd: posix.socket_t, data: []const u8, src: posix.sockaddr.storage) void {
        if (!self.allow_public_stun) return;
        // Require >= 32B request for 32B response so reflection is <= 1.0x.
        if (data.len < 32 or (data[0] & 0xC0) != 0) return;
        const now = compat.monoMs();
        if (!self.stun_rl.allow(src, now)) return;
        if (!self.global_stun_rl.allow(now)) return;
        const view = libdice.parse_stun_message(data) catch return;
        if (!libdice.stun_is_binding_request(view)) return;

        if (src.family != posix.AF.INET) return;
        const sin: *const posix.sockaddr.in = @ptrCast(@alignCast(&src));
        const ip_n = std.mem.bigToNative(u32, sin.addr);
        const port = std.mem.bigToNative(u16, sin.port);
        const mapped = libdice.StunAddress{
            .ipv4 = .{
                .port = port,
                .ip = .{
                    @intCast((ip_n >> 24) & 0xff),
                    @intCast((ip_n >> 16) & 0xff),
                    @intCast((ip_n >> 8) & 0xff),
                    @intCast(ip_n & 0xff),
                },
            },
        };

        var resp_buf: [256]u8 = undefined;
        const resp = libdice.stun_build_binding_success_response(&resp_buf, view.header.transaction_id, .{
            .xor_mapped_address = mapped,
            .include_fingerprint = false,
        }) catch return;
        _ = wire.sendtoStorageCloaked(fd, resp, src, self.cloak_key) catch {};
    }

    pub fn acceptStream(self: *RelayService, session: *qs.PeerSession, stream_id: u64) void {
        if (self.streams.items.len >= MAX_RELAY_STREAMS) {
            session.transport.closeStream(stream_id) catch {};
            return;
        }
        var per_peer: usize = 0;
        for (self.streams.items) |existing| {
            if (existing.session == session) per_peer += 1;
        }
        if (per_peer >= MAX_RELAY_STREAMS_PER_PEER) {
            session.transport.closeStream(stream_id) catch {};
            return;
        }
        const s = ActiveRelayStream.init(self.allocator, session, stream_id) catch return;
        self.streams.append(self.allocator, s) catch s.deinit();
    }

    // Purge any relay streams and rendezvous state referencing a session about to be freed.
    pub fn dropSession(self: *RelayService, dead: *qs.PeerSession) void {
        var i: usize = 0;
        while (i < self.streams.items.len) {
            const s = self.streams.items[i];
            if (s.partner_sess == dead) {
                s.partner_sess = null;
                s.bridging = false;
                s.done = true;
            }
            if (s.session == dead) {
                s.deinit();
                _ = self.streams.orderedRemove(i);
            } else {
                i += 1;
            }
        }
        var rbi: usize = 0;
        while (rbi < self.rendezvous_bridges.items.len) {
            if (self.rendezvous_bridges.items[rbi].inviter_sess == dead) {
                self.rendezvous_bridges.items[rbi].deinit();
                _ = self.rendezvous_bridges.orderedRemove(rbi);
            } else {
                rbi += 1;
            }
        }
        if (dead.confirmed) {
            var pi: usize = 0;
            while (pi < self.pending_invites.items.len) {
                if (std.mem.eql(u8, self.pending_invites.items[pi].inviter_did, dead.peer_did)) {
                    self.allocator.free(self.pending_invites.items[pi].inviter_did);
                    _ = self.pending_invites.orderedRemove(pi);
                } else {
                    pi += 1;
                }
            }
        }
    }

    fn markPartnerDone(self: *RelayService, partner_sess: ?*qs.PeerSession, partner_sid: u64) void {
        const ps = partner_sess orelse return;
        ps.transport.closeStream(partner_sid) catch {};
        for (self.streams.items) |other| {
            if (other.session == ps and other.stream_id == partner_sid) {
                other.partner_sess = null;
                other.bridging = false;
                other.done = true;
                break;
            }
        }
    }

    pub fn tick(self: *RelayService, mgr: *peer_mgr.PeerManager) void {
        const now = compat.monoMs();
        var si: usize = 0;
        while (si < self.pending_signals.items.len) {
            const sig = self.pending_signals.items[si];
            const cross_mesh = if (mgr.mesh_store) |ms| !ms.shareActiveMesh(sig.from_did, sig.target_did) else false;
            if (now - sig.created_ms > SIGNAL_TTL_MS or !mgr.isTrustedDid(sig.from_did) or cross_mesh) {
                const old = self.pending_signals.orderedRemove(si);
                self.allocator.free(old.target_did);
                self.allocator.free(old.from_did);
                self.allocator.free(old.payload);
            } else {
                si += 1;
            }
        }
        var ri: usize = 0;
        while (ri < self.records.items.len) {
            if (!mgr.isTrustedDid(self.records.items[ri].did) or (now - self.records.items[ri].updated_ms) > RECORD_TTL_MS) {
                var old = self.records.orderedRemove(ri);
                old.deinit(self.allocator);
            } else {
                ri += 1;
            }
        }

        // Expire stale pending rendezvous invite slots.
        const now_sec = compat.nowSec();
        var pii: usize = 0;
        while (pii < self.pending_invites.items.len) {
            const slot = self.pending_invites.items[pii];
            if (now_sec >= slot.expires_at or !mgr.isTrustedDid(slot.inviter_did)) {
                self.allocator.free(slot.inviter_did);
                _ = self.pending_invites.orderedRemove(pii);
            } else {
                pii += 1;
            }
        }

        // Pump active blind rendezvous bridges (inviter 0x50 stream -> 0xD2 UDP reply to joiner).
        var rb_tmp: [16384]u8 = undefined;
        var rb_out: [wire.RENDEZVOUS_HDR_LEN + 2048]u8 = undefined;
        var rbi: usize = 0;
        while (rbi < self.rendezvous_bridges.items.len) {
            const rb = self.rendezvous_bridges.items[rbi];
            if (rb.done or (now - rb.created_ms) > RENDEZVOUS_TTL_MS or (now - rb.last_active_ms) > 15_000 or rb.inviter_sess.transport.isRemoteClosed()) {
                rb.inviter_sess.transport.closeStream(rb.inviter_sid) catch {};
                rb.deinit();
                _ = self.rendezvous_bridges.orderedRemove(rbi);
                continue;
            }
            var eof = false;
            var rb_drained: usize = 0;
            while (rb_drained < MAX_TICK_BYTES) {
                const n = rb.inviter_sess.transport.receiveFromStream(rb.inviter_sid, &rb_tmp) catch |err| {
                    if (err == error.StreamClosed or err == error.StreamNotFound) eof = true;
                    break;
                };
                if (n == 0) break;
                rb_drained += n;
                rb.last_active_ms = now;
                if (rb.rx_buf.items.len + n > 256 * 1024) {
                    rb.done = true;
                    break;
                }
                rb.rx_buf.appendSlice(self.allocator, rb_tmp[0..n]) catch {
                    rb.done = true;
                    break;
                };
            }
            var sent_pkts: usize = 0;
            while (!rb.done and sent_pkts < 64 and rb.rx_buf.items.len >= 2) : (sent_pkts += 1) {
                const pkt_len: usize = std.mem.readInt(u16, rb.rx_buf.items[0..2], .big);
                if (pkt_len == 0 or pkt_len > 2048) {
                    rb.done = true;
                    break;
                }
                if (rb.rx_buf.items.len < 2 + pkt_len) break;
                rb_out[0] = wire.PACKET_RENDEZVOUS;
                rb_out[1] = wire.RENDEZVOUS_REP;
                @memcpy(rb_out[2..34], &rb.token_hash);
                @memcpy(rb_out[34 .. 34 + pkt_len], rb.rx_buf.items[2 .. 2 + pkt_len]);
                _ = wire.sendtoStorageCloaked(rb.relay_fd, rb_out[0 .. 34 + pkt_len], rb.joiner_src, self.cloak_key) catch {};
                const rem = rb.rx_buf.items.len - (2 + pkt_len);
                if (rem > 0) std.mem.copyForwards(u8, rb.rx_buf.items[0..rem], rb.rx_buf.items[2 + pkt_len ..]);
                rb.rx_buf.items.len = rem;
            }
            if (eof) rb.done = true;
            if (rb.done) {
                rb.inviter_sess.transport.closeStream(rb.inviter_sid) catch {};
                rb.deinit();
                _ = self.rendezvous_bridges.orderedRemove(rbi);
            } else {
                rbi += 1;
            }
        }

        var tmp: [16384]u8 = undefined;
        var i: usize = 0;
        while (i < self.streams.items.len) {
            const s = self.streams.items[i];
            if (s.bridging and !s.done) {
                if (s.partner_sess) |ps| {
                    const pair_ok = if (mgr.mesh_store) |ms|
                        ms.shareActiveMesh(s.session.peer_did, ps.peer_did)
                    else
                        mgr.isTrustedDid(s.session.peer_did) and mgr.isTrustedDid(ps.peer_did);
                    if (!pair_ok) {
                        self.markPartnerDone(s.partner_sess, s.partner_sid);
                        s.done = true;
                    }
                }
            }
            if (s.done or (now - s.last_active_ms) > STREAM_IDLE_TIMEOUT_MS) {
                if (s.bridging) self.markPartnerDone(s.partner_sess, s.partner_sid);
                s.session.transport.closeStream(s.stream_id) catch {};
                s.deinit();
                _ = self.streams.orderedRemove(i);
                continue;
            }

            var eof = false;
            var drained: usize = 0;
            while (drained < MAX_TICK_BYTES) {
                var read_cap: usize = tmp.len;
                if (s.bridging) {
                    if (s.partner_sess) |ps| {
                        const avail = ps.streamWritableBytes(s.partner_sid);
                        if (avail == 0) break;
                        read_cap = @min(read_cap, avail);
                    }
                }
                const n = s.session.transport.receiveFromStream(s.stream_id, tmp[0..read_cap]) catch |err| {
                    if (err == error.StreamClosed or err == error.StreamNotFound) eof = true;
                    break;
                };
                if (n == 0) break;
                drained += n;
                s.last_active_ms = now;
                if (s.bridging) {
                    if (s.partner_sess) |ps| {
                        ps.sendOnStreamNonblock(s.partner_sid, tmp[0..n]) catch {
                            self.markPartnerDone(s.partner_sess, s.partner_sid);
                            s.done = true;
                            break;
                        };
                    }
                } else {
                    if (s.rx_buf.items.len + n > MAX_CTRL_FRAME + 4) {
                        s.done = true;
                        break;
                    }
                    s.rx_buf.appendSlice(self.allocator, tmp[0..n]) catch {
                        s.done = true;
                        break;
                    };
                }
            }

            if (!s.bridging and !s.done) {
                while (true) {
                    const maybe_frame = wire.tryPopFrameFromBuffer(self.allocator, &s.rx_buf, MAX_CTRL_FRAME) catch {
                        s.done = true;
                        break;
                    };
                    const frame = maybe_frame orelse break;
                    defer self.allocator.free(frame);
                    self.handleControlFrame(mgr, s, frame) catch |err| {
                        const emsg = std.fmt.allocPrint(self.allocator, "{{\"ok\":false,\"error\":\"{s}\"}}", .{@errorName(err)}) catch "{\"ok\":false}";
                        defer if (emsg.len > 12) self.allocator.free(emsg);
                        s.session.writeFrameNonblock(s.stream_id, emsg) catch {};
                        s.done = true;
                    };
                    if (s.bridging) {
                        if (s.rx_buf.items.len > 0) {
                            if (s.partner_sess) |ps| {
                                ps.sendOnStreamNonblock(s.partner_sid, s.rx_buf.items) catch {
                                    self.markPartnerDone(s.partner_sess, s.partner_sid);
                                    s.done = true;
                                };
                            }
                            s.rx_buf.clearRetainingCapacity();
                        }
                        break;
                    }
                }
            }

            if (eof) {
                if (s.bridging) self.markPartnerDone(s.partner_sess, s.partner_sid);
                s.done = true;
            }

            if (s.done) {
                if (s.bridging or s.partner_sess != null) self.markPartnerDone(s.partner_sess, s.partner_sid);
                s.session.transport.closeStream(s.stream_id) catch {};
                s.deinit();
                _ = self.streams.orderedRemove(i);
            } else {
                i += 1;
            }
        }
    }

    fn handleControlFrame(self: *RelayService, mgr: *peer_mgr.PeerManager, s: *ActiveRelayStream, raw: []const u8) !void {
        if (!mgr.isTrustedDid(s.session.peer_did)) return error.AccessDenied;
        const parsed = try std.json.parseFromSlice(std.json.Value, self.allocator, raw, .{});
        defer parsed.deinit();
        if (parsed.value != .object) return error.InvalidRelayFrame;
        const obj = parsed.value.object;
        const op = getStr(obj, "op") orelse return error.MissingOp;

        if (std.mem.eql(u8, op, "register")) {
            s.is_control = true;
            const ice_desc = getStr(obj, "ice") orelse "";
            if (ice_desc.len > 8192) return error.FrameTooLarge;
            const observed_owned: ?[]u8 = if (s.session.effectivePeerAddress()) |pa|
                (wire.formatStorage(self.allocator, pa) catch null)
            else
                null;
            defer if (observed_owned) |o| self.allocator.free(o);
            const ep_req = getStr(obj, "endpoint") orelse "";
            if (ep_req.len > 0 and !wire.isSafeLabel(ep_req, 128)) return error.InvalidRelayFrame;
            const stored_ep = if (ep_req.len > 0) ep_req else (observed_owned orelse "");
            try self.upsertRecord(s.session.peer_did, s.session.peer_name, stored_ep, ice_desc);
            if (observed_owned) |obs| {
                var resp: std.ArrayList(u8) = .empty;
                defer resp.deinit(self.allocator);
                try resp.appendSlice(self.allocator, "{\"ok\":true,\"observed_addr\":");
                try wire.jsonEscapeAppend(self.allocator, &resp, obs);
                try resp.append(self.allocator, '}');
                try s.session.writeFrameNonblock(s.stream_id, resp.items);
            } else {
                try s.session.writeFrameNonblock(s.stream_id, "{\"ok\":true}");
            }
            return;
        }

        if (std.mem.eql(u8, op, "lookup")) {
            const target = getStr(obj, "target") orelse return error.MissingTarget;
            for (self.records.items) |r| {
                if (std.mem.eql(u8, r.did, target) or std.mem.eql(u8, r.name, target)) {
                    if (mgr.mesh_store) |ms| {
                        if (!ms.shareActiveMesh(s.session.peer_did, r.did)) continue;
                    }
                    var out: std.ArrayList(u8) = .empty;
                    defer out.deinit(self.allocator);
                    try out.appendSlice(self.allocator, "{\"ok\":true,\"did\":");
                    try wire.jsonEscapeAppend(self.allocator, &out, r.did);
                    try out.appendSlice(self.allocator, ",\"endpoint\":");
                    try wire.jsonEscapeAppend(self.allocator, &out, r.endpoint);
                    try out.appendSlice(self.allocator, ",\"ice\":\"\"}");
                    try s.session.writeFrameNonblock(s.stream_id, out.items);
                    return;
                }
            }
            try s.session.writeFrameNonblock(s.stream_id, "{\"ok\":false,\"error\":\"not_found\"}");
            return;
        }

        if (std.mem.eql(u8, op, "signal_send")) {
            const target = getStr(obj, "target") orelse return error.MissingTarget;
            const payload = getStr(obj, "payload") orelse "";
            if (payload.len > MAX_SIGNAL_PAYLOAD) return error.FrameTooLarge;
            if (!mgr.isTrustedDid(target)) return error.TargetOffline;
            if (mgr.mesh_store) |ms| {
                if (!ms.shareActiveMesh(s.session.peer_did, target)) return error.TargetOffline;
            }
            // Rate-limit signal_send per sender session even across stream cycling and immediate pushes.
            const sig_now = compat.monoMs();
            if (s.session.last_sig_ms == 0) {
                s.session.last_sig_ms = sig_now;
            } else if (sig_now > s.session.last_sig_ms) {
                const refill: i64 = @divFloor(sig_now - s.session.last_sig_ms, 250);
                if (refill > 0) {
                    s.session.sig_tokens = @intCast(@min(@as(i64, s.session.sig_tokens) + refill, 8));
                    s.session.last_sig_ms += refill * 250;
                }
            }
            if (s.session.sig_tokens == 0) {
                try s.session.writeFrameNonblock(s.stream_id, "{\"ok\":false,\"error\":\"rate_limited\"}");
                return;
            }
            s.session.sig_tokens -= 1;

            // Push immediately ONLY onto a target's registered control stream (never onto an in-flight bridge stream).
            var pushed = false;
            for (self.streams.items) |other| {
                if (!other.is_control or other.bridging or other.done) continue;
                if (std.mem.eql(u8, other.session.peer_did, target)) {
                    var push_msg: std.ArrayList(u8) = .empty;
                    defer push_msg.deinit(self.allocator);
                    try push_msg.appendSlice(self.allocator, "{\"op\":\"signal\",\"from\":");
                    try wire.jsonEscapeAppend(self.allocator, &push_msg, s.session.peer_did);
                    try push_msg.appendSlice(self.allocator, ",\"from_name\":");
                    try wire.jsonEscapeAppend(self.allocator, &push_msg, s.session.peer_name);
                    try push_msg.appendSlice(self.allocator, ",\"payload\":");
                    try wire.jsonEscapeAppend(self.allocator, &push_msg, payload);
                    try push_msg.append(self.allocator, '}');
                    other.session.writeFrameNonblock(other.stream_id, push_msg.items) catch break;
                    pushed = true;
                    break;
                }
            }
            if (!pushed) {
                var target_count: usize = 0;
                var sender_count: usize = 0;
                for (self.pending_signals.items) |psig| {
                    if (std.mem.eql(u8, psig.target_did, target)) target_count += 1;
                    if (std.mem.eql(u8, psig.from_did, s.session.peer_did)) sender_count += 1;
                }
                if (target_count < MAX_SIGNALS_PER_TARGET and sender_count < MAX_SIGNALS_PER_SENDER and self.pending_signals.items.len < MAX_SIGNALS_TOTAL) {
                    try self.pending_signals.append(self.allocator, .{
                        .target_did = try self.allocator.dupe(u8, target),
                        .from_did = try self.allocator.dupe(u8, s.session.peer_did),
                        .payload = try self.allocator.dupe(u8, payload),
                        .created_ms = compat.monoMs(),
                    });
                }
            }
            try s.session.writeFrameNonblock(s.stream_id, "{\"ok\":true}");
            return;
        }

        if (std.mem.eql(u8, op, "signal_poll")) {
            s.is_control = true;
            var idx: usize = 0;
            while (idx < self.pending_signals.items.len) {
                const sig = self.pending_signals.items[idx];
                if (std.mem.eql(u8, sig.target_did, s.session.peer_did)) {
                    const taken = self.pending_signals.orderedRemove(idx);
                    defer {
                        self.allocator.free(taken.target_did);
                        self.allocator.free(taken.from_did);
                        self.allocator.free(taken.payload);
                    }
                    if (!mgr.isTrustedDid(taken.from_did)) continue;
                    if (mgr.mesh_store) |ms| {
                        if (!ms.shareActiveMesh(taken.from_did, s.session.peer_did)) continue;
                    }
                    var out: std.ArrayList(u8) = .empty;
                    defer out.deinit(self.allocator);
                    try out.appendSlice(self.allocator, "{\"ok\":true,\"from\":");
                    try wire.jsonEscapeAppend(self.allocator, &out, taken.from_did);
                    try out.appendSlice(self.allocator, ",\"payload\":");
                    try wire.jsonEscapeAppend(self.allocator, &out, taken.payload);
                    try out.append(self.allocator, '}');
                    try s.session.writeFrameNonblock(s.stream_id, out.items);
                    return;
                }
                idx += 1;
            }
            try s.session.writeFrameNonblock(s.stream_id, "{\"ok\":true,\"empty\":true}");
            return;
        }

        if (std.mem.eql(u8, op, "invite_ready")) {
            const hex_hash = getStr(obj, "token_hash") orelse return error.InvalidRelayFrame;
            if (hex_hash.len != 64) return error.InvalidRelayFrame;
            var th: [32]u8 = undefined;
            _ = std.fmt.hexToBytes(&th, hex_hash) catch return error.InvalidRelayFrame;
            const now_sec = compat.nowSec();
            const exp: i64 = blk: {
                if (obj.get("expires_at")) |ev| if (ev == .integer and ev.integer > now_sec) break :blk @min(ev.integer, now_sec + 86400);
                break :blk now_sec + 900;
            };
            for (self.pending_invites.items) |*slot| {
                if (std.mem.eql(u8, &slot.token_hash, &th)) {
                    if (!std.mem.eql(u8, slot.inviter_did, s.session.peer_did)) return error.AccessDenied;
                    slot.expires_at = exp;
                    try s.session.writeFrameNonblock(s.stream_id, "{\"ok\":true}");
                    return;
                }
            }
            var per_peer: usize = 0;
            for (self.pending_invites.items) |slot| {
                if (std.mem.eql(u8, slot.inviter_did, s.session.peer_did)) per_peer += 1;
            }
            if (per_peer >= MAX_PENDING_INVITES_PER_PEER or self.pending_invites.items.len >= MAX_PENDING_INVITES) {
                return error.TooManyStreams;
            }
            try self.pending_invites.append(self.allocator, .{
                .token_hash = th,
                .inviter_did = try self.allocator.dupe(u8, s.session.peer_did),
                .expires_at = exp,
            });
            try s.session.writeFrameNonblock(s.stream_id, "{\"ok\":true}");
            return;
        }

        if (std.mem.eql(u8, op, "invite_done")) {
            const hex_hash = getStr(obj, "token_hash") orelse return error.InvalidRelayFrame;
            if (hex_hash.len != 64) return error.InvalidRelayFrame;
            var th: [32]u8 = undefined;
            _ = std.fmt.hexToBytes(&th, hex_hash) catch return error.InvalidRelayFrame;
            var idx: usize = 0;
            while (idx < self.pending_invites.items.len) {
                const slot = self.pending_invites.items[idx];
                if (std.mem.eql(u8, &slot.token_hash, &th) and std.mem.eql(u8, slot.inviter_did, s.session.peer_did)) {
                    self.allocator.free(slot.inviter_did);
                    _ = self.pending_invites.orderedRemove(idx);
                } else {
                    idx += 1;
                }
            }
            try s.session.writeFrameNonblock(s.stream_id, "{\"ok\":true}");
            return;
        }

        if (std.mem.eql(u8, op, "bridge")) {
            if (self.streams.items.len + 1 >= MAX_RELAY_STREAMS) return error.TooManyStreams;
            const target = getStr(obj, "target") orelse return error.MissingTarget;
            const target_sess = mgr.findSessionByNameOrDid(target) orelse return error.TargetOffline;
            if (target_sess == s.session) return error.InvalidBridgeTarget;
            if (!mgr.isTrustedDid(target_sess.peer_did)) return error.TargetOffline;
            if (mgr.mesh_store) |ms| {
                if (!ms.shareActiveMesh(s.session.peer_did, target_sess.peer_did)) return error.TargetOffline;
            }

            var target_bridges: usize = 0;
            for (self.streams.items) |existing| {
                if (existing.bridging and existing.session == target_sess) target_bridges += 1;
            }
            if (target_bridges >= MAX_BRIDGES_PER_TARGET) return error.TooManyStreams;

            // Open a paired 0x50 relay stream to the target peer and splice full-duplex bytes.
            const b_sid = try target_sess.transport.openStream();
            errdefer target_sess.transport.closeStream(b_sid) catch {};
            try target_sess.sendOnStreamNonblock(b_sid, &[_]u8{@backingInt(wire.StreamKind.relay)});
            var hdr: std.ArrayList(u8) = .empty;
            defer hdr.deinit(self.allocator);
            try hdr.appendSlice(self.allocator, "{\"op\":\"incoming_bridge\",\"from\":");
            try wire.jsonEscapeAppend(self.allocator, &hdr, s.session.peer_did);
            try hdr.append(self.allocator, '}');
            try target_sess.writeFrameNonblock(b_sid, hdr.items);

            const b_stream = try ActiveRelayStream.init(self.allocator, target_sess, b_sid);
            errdefer b_stream.deinit();
            b_stream.partner_sess = s.session;
            b_stream.partner_sid = s.stream_id;
            b_stream.bridging = true;
            try self.streams.append(self.allocator, b_stream);

            s.partner_sess = target_sess;
            s.partner_sid = b_sid;
            s.bridging = true;
            try s.session.writeFrameNonblock(s.stream_id, "{\"ok\":true,\"bridged\":true}");
            return;
        }
    }

    fn upsertRecord(self: *RelayService, did: []const u8, name: []const u8, endpoint: []const u8, ice_desc: []const u8) !void {
        for (self.records.items) |*r| {
            if (std.mem.eql(u8, r.did, did)) {
                self.allocator.free(r.endpoint);
                self.allocator.free(r.ice_desc);
                r.endpoint = try self.allocator.dupe(u8, endpoint);
                r.ice_desc = try self.allocator.dupe(u8, ice_desc);
                r.updated_ms = compat.monoMs();
                return;
            }
        }
        if (self.records.items.len >= MAX_RELAY_RECORDS) {
            var oldest = self.records.orderedRemove(0);
            oldest.deinit(self.allocator);
        }
        try self.records.append(self.allocator, .{
            .did = try self.allocator.dupe(u8, did),
            .name = try self.allocator.dupe(u8, name),
            .endpoint = try self.allocator.dupe(u8, endpoint),
            .ice_desc = try self.allocator.dupe(u8, ice_desc),
            .updated_ms = compat.monoMs(),
        });
    }
};

const TunnelState = enum {
    awaiting_ack,
    awaiting_incoming_hdr,
    bridging,
    done,
};

// Local loopback UDP proxy bridging E2E-encrypted peer QUIC packets over a blind relay 0x50 stream.
pub const RelayTunnel = struct {
    allocator: std.mem.Allocator,
    relay_sess: *qs.PeerSession,
    stream_id: u64,
    peer_did: []u8,
    local_fd: posix.socket_t,
    local_port: u16,
    state: TunnelState,
    is_initiator: bool,
    is_rendezvous: bool = false,
    is_e2e_intro: bool = false,
    dial_pending: bool = false,
    expires_at: i64 = 0,
    hs_frag_tokens: u8 = 24,
    last_hs_frag_ms: i64 = 0,
    started_ms: i64,
    last_active_ms: i64 = 0,
    rx_buf: std.ArrayList(u8) = .empty,

    pub fn deinit(self: *RelayTunnel) void {
        compat.closeFd(self.local_fd);
        self.allocator.free(self.peer_did);
        self.rx_buf.deinit(self.allocator);
        self.allocator.destroy(self);
    }
};

// Persistent relay client maintaining STUN probes, candidate registration, ICE signaling, and blind relay tunnels.
pub const RelayClient = struct {
    const OfferCooldown = struct {
        did_hash: u64 = 0,
        last_ms: i64 = 0,
    };

    const OrphanedRelayDid = struct {
        did: []u8,
        port: u16,
    };

    allocator: std.mem.Allocator,
    relay_did: ?[]u8 = null,
    stream_id: ?u64 = null,
    rx_buf: std.ArrayList(u8) = .empty,
    tunnels: std.ArrayList(*RelayTunnel) = .empty,
    orphaned_relay_dids: std.ArrayList(OrphanedRelayDid) = .empty,
    offer_rl: [32]OfferCooldown = @splat(.{}),
    offer_rl_next: usize = 0,
    pending_offers: [32]OfferCooldown = @splat(.{}),
    pending_offers_next: usize = 0,
    last_stun_ms: i64 = 0,
    last_register_ms: i64 = 0,
    last_srflx_reg_ms: i64 = 0,
    register_pending: bool = false,
    last_poll_ms: i64 = 0,
    last_auto_punch_ms: i64 = 0,
    last_direct_upgrade_ms: i64 = 0,
    last_invite_sync_ms: i64 = 0,
    last_relay_failover_ms: i64 = 0,
    last_stream_reset_ms: i64 = 0,
    failover_idx: usize = 0,

    pub fn init(allocator: std.mem.Allocator) RelayClient {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *RelayClient) void {
        if (self.relay_did) |d| self.allocator.free(d);
        self.rx_buf.deinit(self.allocator);
        for (self.tunnels.items) |t| t.deinit();
        self.tunnels.deinit(self.allocator);
        for (self.orphaned_relay_dids.items) |o| self.allocator.free(o.did);
        self.orphaned_relay_dids.deinit(self.allocator);
    }

    pub fn forceRefresh(self: *RelayClient) void {
        self.last_stun_ms = 0;
        self.last_register_ms = 0;
        self.last_auto_punch_ms = 0;
        self.last_invite_sync_ms = 0;
    }

    pub fn syncInvitesNow(self: *RelayClient) void {
        self.last_invite_sync_ms = 0;
    }

    pub fn dropSession(self: *RelayClient, dead: *qs.PeerSession) void {
        if (dead.confirmed) {
            if (self.relay_did) |rd| {
                if (std.mem.eql(u8, rd, dead.peer_did)) self.resetStream(null, false);
            }
        }
        const dead_loopback_port: ?u16 = blk: {
            if (dead.path != .relay) break :blk null;
            const pa = dead.effectivePeerAddress() orelse break :blk null;
            if (pa.family != posix.AF.INET) break :blk null;
            const sin: *const posix.sockaddr.in = @ptrCast(@alignCast(&pa));
            if (std.mem.bigToNative(u32, sin.addr) != 0x7f000001) break :blk null;
            break :blk std.mem.bigToNative(u16, sin.port);
        };
        var i: usize = 0;
        while (i < self.tunnels.items.len) {
            const t = self.tunnels.items[i];
            const matches_dead_port = if (dead_loopback_port) |p| p == t.local_port else false;
            if (t.relay_sess == dead or matches_dead_port) {
                if (t.relay_sess == dead and t.peer_did.len > 0) {
                    if (self.allocator.dupe(u8, t.peer_did)) |did_dup| {
                        self.orphaned_relay_dids.append(self.allocator, .{ .did = did_dup, .port = t.local_port }) catch self.allocator.free(did_dup);
                    } else |_| {}
                }
                if (t.relay_sess != dead) t.relay_sess.transport.closeStream(t.stream_id) catch {};
                t.deinit();
                _ = self.tunnels.orderedRemove(i);
            } else {
                i += 1;
            }
        }
    }

    pub fn dropPeerTunnel(self: *RelayClient, peer_did: []const u8) void {
        var i: usize = 0;
        while (i < self.tunnels.items.len) {
            if (std.mem.eql(u8, self.tunnels.items[i].peer_did, peer_did)) {
                self.tunnels.items[i].relay_sess.transport.closeStream(self.tunnels.items[i].stream_id) catch {};
                self.tunnels.items[i].deinit();
                _ = self.tunnels.orderedRemove(i);
            } else {
                i += 1;
            }
        }
    }

    pub fn isTunnelLocalPort(self: *const RelayClient, port: u16) bool {
        for (self.tunnels.items) |t| {
            if (t.local_port == port) return true;
        }
        return false;
    }

    pub fn matchE2eIntroTunnel(self: *const RelayClient, port: u16, src_did: ?[]const u8, voucher_did: ?[]const u8) bool {
        for (self.tunnels.items) |t| {
            if (t.state != .bridging or !t.is_e2e_intro or t.local_port != port) continue;
            if (src_did) |sd| {
                if (!std.mem.eql(u8, t.peer_did, sd)) continue;
            }
            if (voucher_did) |vd| {
                if (!std.mem.eql(u8, t.relay_sess.peer_did, vd)) continue;
            }
            return true;
        }
        return false;
    }

    pub fn detachExternalBridgeByPort(self: *RelayClient, port: u16) void {
        var i: usize = 0;
        while (i < self.tunnels.items.len) {
            const t = self.tunnels.items[i];
            if (t.local_port == port) {
                t.relay_sess.transport.closeStream(t.stream_id) catch {};
                t.deinit();
                _ = self.tunnels.orderedRemove(i);
                return;
            }
            i += 1;
        }
    }

    pub fn hasTunnelForDid(self: *const RelayClient, peer_did: []const u8) bool {
        for (self.tunnels.items) |t| {
            if (t.state != .done and std.mem.eql(u8, t.peer_did, peer_did)) return true;
        }
        return false;
    }

    /// Attach an already-acked blind stream (e.g. 0x60 e2e_intro) to a local loopback UDP proxy.
    pub fn attachExternalBridgeStream(
        self: *RelayClient,
        hop_sess: *qs.PeerSession,
        stream_id: u64,
        target_did: []const u8,
    ) !u16 {
        if (self.tunnels.items.len >= MAX_RELAY_TUNNELS) return error.TooManyStreams;
        const bound = try wire.bindExclusiveLoopbackUdp();
        errdefer compat.closeFd(bound.fd);
        const t = try self.allocator.create(RelayTunnel);
        errdefer self.allocator.destroy(t);
        const now = compat.monoMs();
        t.* = .{
            .allocator = self.allocator,
            .relay_sess = hop_sess,
            .stream_id = stream_id,
            .peer_did = try self.allocator.dupe(u8, target_did),
            .local_fd = bound.fd,
            .local_port = bound.bound_port,
            .state = .bridging,
            .is_initiator = true,
            .is_e2e_intro = true,
            .started_ms = now,
            .last_active_ms = now,
        };
        try self.tunnels.append(self.allocator, t);
        return bound.bound_port;
    }

    // Open a blind E2E relay bridge stream through a mesh-authorized relay toward `target_did`.
    pub fn initiateBridge(self: *RelayClient, mgr: *peer_mgr.PeerManager, target_did: []const u8) !void {
        if (self.hasTunnelForDid(target_did)) return;
        if (self.tunnels.items.len >= MAX_RELAY_TUNNELS) return error.TooManyStreams;
        const relay_sess = mgr.findRelaySessionForPeer(target_did) orelse return error.NoRelayConnected;
        const sid = try relay_sess.transport.openStream();
        errdefer relay_sess.transport.closeStream(sid) catch {};
        try relay_sess.sendOnStreamNonblock(sid, &[_]u8{@backingInt(wire.StreamKind.relay)});

        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(self.allocator);
        try req.appendSlice(self.allocator, "{\"op\":\"bridge\",\"target\":");
        try wire.jsonEscapeAppend(self.allocator, &req, target_did);
        try req.append(self.allocator, '}');
        try relay_sess.writeFrameNonblock(sid, req.items);

        const bound = try wire.bindExclusiveLoopbackUdp();
        errdefer compat.closeFd(bound.fd);
        const t = try self.allocator.create(RelayTunnel);
        errdefer self.allocator.destroy(t);
        t.* = .{
            .allocator = self.allocator,
            .relay_sess = relay_sess,
            .stream_id = sid,
            .peer_did = try self.allocator.dupe(u8, target_did),
            .local_fd = bound.fd,
            .local_port = bound.bound_port,
            .state = .awaiting_ack,
            .is_initiator = true,
            .started_ms = compat.monoMs(),
        };
        try self.tunnels.append(self.allocator, t);
    }

    // Accept an inbound paired relay bridge stream opened by the relay on behalf of another trusted peer.
    const MAX_RELAY_TUNNELS: usize = 32;
    const MAX_TUNNELS_PER_PEER: usize = 4;
    const TUNNEL_IDLE_TIMEOUT_MS: i64 = 90_000;
    const MAX_TUNNEL_RX_BUF: usize = 256 * 1024;

    pub fn acceptIncomingBridge(self: *RelayClient, relay_sess: *qs.PeerSession, stream_id: u64) void {
        if (self.tunnels.items.len >= MAX_RELAY_TUNNELS) {
            relay_sess.transport.closeStream(stream_id) catch {};
            return;
        }
        var per_peer: usize = 0;
        for (self.tunnels.items) |existing| {
            if (existing.relay_sess == relay_sess) per_peer += 1;
        }
        if (per_peer >= MAX_TUNNELS_PER_PEER) {
            relay_sess.transport.closeStream(stream_id) catch {};
            return;
        }
        const bound = wire.bindExclusiveLoopbackUdp() catch {
            relay_sess.transport.closeStream(stream_id) catch {};
            return;
        };
        const t = self.allocator.create(RelayTunnel) catch {
            compat.closeFd(bound.fd);
            return;
        };
        const now = compat.monoMs();
        t.* = .{
            .allocator = self.allocator,
            .relay_sess = relay_sess,
            .stream_id = stream_id,
            .peer_did = self.allocator.dupe(u8, "") catch {
                compat.closeFd(bound.fd);
                self.allocator.destroy(t);
                return;
            },
            .local_fd = bound.fd,
            .local_port = bound.bound_port,
            .state = .awaiting_incoming_hdr,
            .is_initiator = false,
            .started_ms = now,
            .last_active_ms = now,
        };
        self.tunnels.append(self.allocator, t) catch t.deinit();
    }

    // Pump all active blind relay UDP<->QUIC tunnels (safe to call from PeerManager.tick).
    pub fn pumpTunnels(self: *RelayClient, mgr: *peer_mgr.PeerManager) void {
        const now = compat.monoMs();
        const local_mgr_sin = wire.parseIpv4Sockaddr("127.0.0.1", mgr.bound_port) catch return;
        const local_mgr_dest = wire.sockaddrToStorage(local_mgr_sin);
        const local_mgr_key = wire.SrcKey.fromStorage(local_mgr_dest);

        var tmp: [16384]u8 = undefined;
        var udp_buf: [2048]u8 = undefined;
        var frame_buf: [2050]u8 = undefined;
        var to_disconnect: std.ArrayList(OrphanedRelayDid) = .empty;
        defer {
            for (to_disconnect.items) |td| self.allocator.free(td.did);
            to_disconnect.deinit(self.allocator);
        }

        var i: usize = 0;
        while (i < self.tunnels.items.len) {
            const t = self.tunnels.items[i];
            if (t.state == .done) {
                t.deinit();
                _ = self.tunnels.orderedRemove(i);
                continue;
            }
            if ((t.state == .awaiting_ack or t.state == .awaiting_incoming_hdr) and now - t.started_ms > 5000) {
                t.relay_sess.transport.closeStream(t.stream_id) catch {};
                t.state = .done;
                t.deinit();
                _ = self.tunnels.orderedRemove(i);
                continue;
            }
            const idle_limit: i64 = if (t.is_rendezvous) 5_000 else TUNNEL_IDLE_TIMEOUT_MS;
            if (t.state == .bridging and t.last_active_ms > 0 and now - t.last_active_ms > idle_limit) {
                t.relay_sess.transport.closeStream(t.stream_id) catch {};
                t.state = .done;
            }

            // 1. Drain inbound bytes from the relay 0x50 stream.
            var stream_eof = false;
            var drained: usize = 0;
            while (drained < 64 * 1024) {
                const n = t.relay_sess.transport.receiveFromStream(t.stream_id, &tmp) catch |err| {
                    if (err == error.StreamClosed or err == error.StreamNotFound) stream_eof = true;
                    break;
                };
                if (n == 0) break;
                drained += n;
                t.last_active_ms = now;
                if (t.rx_buf.items.len + n > MAX_TUNNEL_RX_BUF) {
                    t.state = .done;
                    break;
                }
                t.rx_buf.appendSlice(self.allocator, tmp[0..n]) catch {
                    t.state = .done;
                    break;
                };
            }

            if (t.state == .awaiting_ack) {
                const maybe_ack = wire.tryPopFrameFromBuffer(self.allocator, &t.rx_buf, 64 * 1024) catch blk: {
                    t.state = .done;
                    break :blk null;
                };
                if (maybe_ack) |ack| {
                    defer self.allocator.free(ack);
                    const parsed = std.json.parseFromSlice(std.json.Value, self.allocator, ack, .{}) catch null;
                    defer if (parsed) |p| p.deinit();
                    var ok = false;
                    if (parsed) |p| {
                        if (p.value == .object) {
                            if (p.value.object.get("ok")) |ov| {
                                if (ov == .bool and ov.bool) ok = true;
                            }
                        }
                    }
                    if (ok) {
                        t.state = .bridging;
                        t.last_active_ms = now;
                        t.dial_pending = true;
                    } else {
                        t.state = .done;
                    }
                }
            } else if (t.state == .awaiting_incoming_hdr) {
                const maybe_hdr = wire.tryPopFrameFromBuffer(self.allocator, &t.rx_buf, 64 * 1024) catch blk: {
                    t.state = .done;
                    break :blk null;
                };
                if (maybe_hdr) |hdr| {
                    defer self.allocator.free(hdr);
                    const parsed = std.json.parseFromSlice(std.json.Value, self.allocator, hdr, .{}) catch null;
                    defer if (parsed) |p| p.deinit();
                    var accepted = false;
                    if (parsed) |p| {
                        if (p.value == .object) {
                            const is_rdv = if (p.value.object.get("rendezvous")) |rv| (rv == .bool and rv.bool) else false;
                            const is_e2e = if (p.value.object.get("e2e_intro")) |ev| (ev == .bool and ev.bool) else false;
                            if (is_e2e) {
                                if (getStr(p.value.object, "from")) |from_did| {
                                    if (wire.isSafeLabel(from_did, 128) and
                                        !std.mem.eql(u8, from_did, mgr.identity.did) and
                                        !std.mem.eql(u8, from_did, t.relay_sess.peer_did))
                                    {
                                        // Accept E2E intro tunnel only from an active PQ-verified admin in a mesh with non-empty host_cap.
                                        var admin_ok = false;
                                        if (mgr.mesh_store) |ms| {
                                            const now_sec = compat.nowSec();
                                            for (ms.meshes.items) |m| {
                                                if (m.host_cap.items.len == 0) continue;
                                                if (m.roster.findPeerByDid(t.relay_sess.peer_did)) |vp| {
                                                    if (vp.isActive(now_sec) and vp.role == .admin and
                                                        (!t.relay_sess.has_peer_pq_pub or vp.matchesPqPub(t.relay_sess.peer_pq_pub)))
                                                    {
                                                        admin_ok = true;
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                        if (admin_ok) {
                                            self.allocator.free(t.peer_did);
                                            t.peer_did = self.allocator.dupe(u8, from_did) catch "";
                                            t.is_e2e_intro = true;
                                            t.expires_at = compat.nowSec() + 305;
                                            t.state = .bridging;
                                            t.last_active_ms = now;
                                            accepted = true;
                                        }
                                    }
                                }
                            } else if (is_rdv) {
                                if (getStr(p.value.object, "token_hash")) |th_hex| {
                                    const now_sec = compat.nowSec();
                                    const relay_pq: ?[qs.PQ_PUB_LEN]u8 = if (t.relay_sess.has_peer_pq_pub) t.relay_sess.peer_pq_pub else null;
                                    if (mgr.mesh_store) |ms| {
                                        outer: for (ms.meshes.items) |m| {
                                            const mesh_rel_ok = ms.isActiveRelayInMesh(m, t.relay_sess.peer_did, relay_pq) or
                                                (m.owned and mgr.isConfiguredRelaySession(t.relay_sess));
                                            if (!mesh_rel_ok) continue;
                                            for (m.invites.tokens.items) |tok| {
                                                if (now_sec < tok.expires_at) {
                                                    const expected_hex = tok.tokenHashHex();
                                                    if (std.mem.eql(u8, &expected_hex, th_hex)) {
                                                        t.is_rendezvous = true;
                                                        t.state = .bridging;
                                                        t.last_active_ms = now;
                                                        accepted = true;
                                                        break :outer;
                                                    }
                                                }
                                            }
                                        }
                                    } else {
                                        const from_relay = mgr.findRelaySession() == t.relay_sess or
                                            (if (mgr.findPeerByDid(t.relay_sess.peer_did)) |rp| rp.isActive(now_sec) and rp.role == .relay else false);
                                        if (from_relay) {
                                            for (mgr.invites.tokens.items) |tok| {
                                                if (now_sec < tok.expires_at) {
                                                    const expected_hex = tok.tokenHashHex();
                                                    if (std.mem.eql(u8, &expected_hex, th_hex)) {
                                                        t.is_rendezvous = true;
                                                        t.state = .bridging;
                                                        t.last_active_ms = now;
                                                        accepted = true;
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            } else if (getStr(p.value.object, "from")) |from_did| {
                                const relay_pq: ?[qs.PQ_PUB_LEN]u8 = if (t.relay_sess.has_peer_pq_pub) t.relay_sess.peer_pq_pub else null;
                                const allowed_bridge = if (mgr.mesh_store) |ms|
                                    ms.shareActiveMeshWithRelay(t.relay_sess.peer_did, relay_pq, from_did) or
                                        (mgr.isConfiguredRelaySession(t.relay_sess) and isPeerInOwnedMesh(ms, from_did))
                                else
                                    (mgr.findRelaySession() == t.relay_sess or
                                        (if (mgr.findPeerByDid(t.relay_sess.peer_did)) |rp| rp.isActive(compat.nowSec()) and rp.role == .relay else false)) and
                                        mgr.isTrustedDid(from_did);
                                if (allowed_bridge) {
                                    self.allocator.free(t.peer_did);
                                    t.peer_did = self.allocator.dupe(u8, from_did) catch "";
                                    t.state = .bridging;
                                    t.last_active_ms = now;
                                    accepted = true;
                                }
                            }
                        }
                    }
                    if (!accepted) {
                        t.relay_sess.transport.closeStream(t.stream_id) catch {};
                        t.state = .done;
                    }
                }
            }

            if (t.state == .bridging) {
                // Enforce revocation, trust removal, E2E intro expiry, and handshake timeout on unestablished initiator tunnels.
                if (t.is_e2e_intro) {
                    if (mgr.isRevokedInAnyMesh(t.peer_did) or (t.expires_at > 0 and compat.nowSec() >= t.expires_at)) {
                        t.relay_sess.transport.closeStream(t.stream_id) catch {};
                        t.state = .done;
                    }
                } else if (!t.is_rendezvous and t.peer_did.len > 0) {
                    if (!mgr.isTrustedDid(t.peer_did) or
                        (t.is_initiator and !t.dial_pending and (now - t.started_ms) > 8_000 and mgr.findSessionByDid(t.peer_did) == null))
                    {
                        t.relay_sess.transport.closeStream(t.stream_id) catch {};
                        t.state = .done;
                    }
                }
            }

            if (t.state == .bridging) {
                // Deliver complete [2B len][pkt] QUIC/handshake frames to our local PeerManager UDP socket.
                var delivered: usize = 0;
                while (delivered < 64 and t.rx_buf.items.len >= 2) : (delivered += 1) {
                    const pkt_len: usize = std.mem.readInt(u16, t.rx_buf.items[0..2], .big);
                    if (pkt_len == 0 or pkt_len > 2048) {
                        t.state = .done;
                        break;
                    }
                    if (t.rx_buf.items.len < 2 + pkt_len) break;
                    const pkt_slice = t.rx_buf.items[2 .. 2 + pkt_len];
                    const b0 = pkt_slice[0];
                    const is_quic_1rtt = (b0 & 0xC0) == 0x40 and pkt_slice.len >= 1 + wire.CONN_ID_LEN + 1 + 16;
                    const is_hs = b0 == wire.PACKET_CLIENT_HELLO or b0 == wire.PACKET_SERVER_HELLO or b0 == wire.PACKET_HANDSHAKE_FRAG;
                    if (is_quic_1rtt) {
                        const dcid_key = qs.cidToU64(pkt_slice[1..][0..wire.CONN_ID_LEN].*);
                        const dcid_ok = if (mgr.sessions.get(dcid_key)) |existing| blk: {
                            if (t.is_rendezvous and t.peer_did.len == 0) {
                                self.allocator.free(t.peer_did);
                                t.peer_did = self.allocator.dupe(u8, existing.peer_did) catch "";
                                break :blk true;
                            }
                            break :blk std.mem.eql(u8, existing.peer_did, t.peer_did);
                        } else true;
                        if (dcid_ok) {
                            _ = wire.sendtoStorage(t.local_fd, pkt_slice, local_mgr_dest) catch {};
                        }
                    } else if (is_hs) {
                        // Enforce handshake packet direction and inner HandshakeMode (including fragment 0 of 0xC3).
                        const expected_mode: u8 = if (t.is_e2e_intro)
                            @backingInt(qs.HandshakeMode.intro)
                        else if (t.is_rendezvous)
                            @backingInt(qs.HandshakeMode.join)
                        else
                            @backingInt(qs.HandshakeMode.connect);
                        const mode_ok = blk: {
                            if (b0 == wire.PACKET_SERVER_HELLO) break :blk t.is_initiator;
                            if (b0 == wire.PACKET_CLIENT_HELLO) {
                                if (t.is_initiator or pkt_slice.len < 5) break :blk false;
                                break :blk pkt_slice[4] == expected_mode;
                            }
                            if (b0 == wire.PACKET_HANDSHAKE_FRAG) {
                                if (!wire.HandshakeReassembler.isValidFragmentHeader(pkt_slice)) break :blk false;
                                if (pkt_slice[8] == 0) {
                                    if (pkt_slice.len < wire.HANDSHAKE_FRAG_HDR_LEN + 5) break :blk false;
                                    const inner_b0 = pkt_slice[wire.HANDSHAKE_FRAG_HDR_LEN];
                                    if (t.is_initiator) break :blk inner_b0 == wire.PACKET_SERVER_HELLO;
                                    if (inner_b0 != wire.PACKET_CLIENT_HELLO) break :blk false;
                                    break :blk pkt_slice[wire.HANDSHAKE_FRAG_HDR_LEN + 4] == expected_mode;
                                }
                                break :blk true;
                            }
                            break :blk false;
                        };
                        if (mode_ok) {
                            if (t.last_hs_frag_ms == 0) {
                                t.last_hs_frag_ms = now;
                            } else if (now > t.last_hs_frag_ms) {
                                const refill: i64 = @divFloor(now - t.last_hs_frag_ms, 25);
                                if (refill > 0) {
                                    t.hs_frag_tokens = @intCast(@min(@as(i64, t.hs_frag_tokens) + refill, 24));
                                    t.last_hs_frag_ms += refill * 25;
                                }
                            }
                            if (t.hs_frag_tokens > 0) {
                                t.hs_frag_tokens -= 1;
                                _ = wire.sendtoStorage(t.local_fd, pkt_slice, local_mgr_dest) catch {};
                            }
                        }
                    }
                    const rem = t.rx_buf.items.len - (2 + pkt_len);
                    if (rem > 0) {
                        std.mem.copyForwards(u8, t.rx_buf.items[0..rem], t.rx_buf.items[2 + pkt_len ..]);
                    }
                    t.rx_buf.items.len = rem;
                }

                // Forward outbound UDP packets from PeerManager into the relay 0x50 stream (non-blocking).
                var rounds: usize = 0;
                while (rounds < 32 and wire.pollFdReadable(t.local_fd, 0)) : (rounds += 1) {
                    const pkt = wire.recvfromStorage(t.local_fd, &udp_buf, true) catch break;
                    if (pkt.len == 0 or pkt.len > 2048) continue;
                    if (!wire.SrcKey.fromStorage(pkt.src).eql(local_mgr_key)) continue;
                    t.last_active_ms = now;
                    const need_bytes = 2 + pkt.len;
                    if (t.relay_sess.streamWritableBytes(t.stream_id) < need_bytes) continue;
                    std.mem.writeInt(u16, frame_buf[0..2], @intCast(pkt.len), .big);
                    @memcpy(frame_buf[2 .. 2 + pkt.len], udp_buf[0..pkt.len]);
                    t.relay_sess.sendOnStreamNonblock(t.stream_id, frame_buf[0..need_bytes]) catch |err| {
                        if (err != error.WouldBlock) {
                            t.state = .done;
                            break;
                        }
                    };
                }
            }

            if (stream_eof) t.state = .done;
            if (t.state == .done) {
                if (!stream_eof) t.relay_sess.transport.closeStream(t.stream_id) catch {};
                if (t.peer_did.len > 0) {
                    if (self.allocator.dupe(u8, t.peer_did)) |did_dup| {
                        to_disconnect.append(self.allocator, .{ .did = did_dup, .port = t.local_port }) catch self.allocator.free(did_dup);
                    } else |_| {}
                }
                _ = self.tunnels.orderedRemove(i);
                t.deinit();
            } else {
                i += 1;
            }
        }

        while (self.orphaned_relay_dids.items.len > 0) {
            const ord = self.orphaned_relay_dids.orderedRemove(0);
            to_disconnect.append(self.allocator, ord) catch self.allocator.free(ord.did);
        }

        // Disconnect any relay session bound to a closed tunnel AFTER mutating self.tunnels to prevent re-entrant UAF/OOB.
        for (to_disconnect.items) |td| {
            if (mgr.findSessionByDid(td.did)) |existing| {
                if (existing.path == .relay) {
                    if (existing.effectivePeerAddress()) |pa| {
                        if (pa.family == posix.AF.INET) {
                            const sin: *const posix.sockaddr.in = @ptrCast(@alignCast(&pa));
                            if (std.mem.bigToNative(u16, sin.port) == td.port) {
                                mgr.disconnectDid(td.did);
                            }
                        }
                    }
                }
            }
        }
    }

    fn resetStream(self: *RelayClient, sess_opt: ?*qs.PeerSession, backoff: bool) void {
        if (self.stream_id) |old_sid| {
            if (sess_opt) |s| s.transport.closeStream(old_sid) catch {};
        }
        if (self.relay_did) |d| self.allocator.free(d);
        self.relay_did = null;
        self.stream_id = null;
        self.register_pending = false;
        self.rx_buf.clearRetainingCapacity();
        if (backoff) self.last_stream_reset_ms = compat.monoMs();
    }

    pub fn tick(self: *RelayClient, mgr: *peer_mgr.PeerManager, ice: *ice_mod.IceManager) void {
        if (mgr.config.node_role == .relay) return;
        const now = compat.monoMs();

        const relay_sess = mgr.findRelaySession() orelse {
            self.resetStream(null, false);
            // Fire legacy unauthenticated STUN probes only when explicitly opted in via public_stun.
            if (mgr.config.public_stun and mgr.config.relays.items.len > 0 and (self.last_stun_ms == 0 or now - self.last_stun_ms >= 15_000)) {
                self.last_stun_ms = now;
                for (mgr.config.relays.items) |rel| {
                    ice.sendStunProbe(mgr.udp_fd, rel) catch {};
                }
            }
            // Multi-relay failover: try next known relay peer or configured relay every 2s.
            if (self.last_relay_failover_ms == 0 or now - self.last_relay_failover_ms >= 2_000) {
                self.last_relay_failover_ms = now;
                self.tryFailoverRelay(mgr);
            }
            return;
        };

        // Periodically refresh STUN reflexive address via public STUN only when opted in; otherwise register returns observed_addr over PQ QUIC.
        if (mgr.config.public_stun and (self.last_stun_ms == 0 or now - self.last_stun_ms >= 25_000)) {
            self.last_stun_ms = now;
            if (relay_sess.effectivePeerAddress()) |pa| {
                if (wire.formatStorage(self.allocator, pa)) |rel_ep| {
                    defer self.allocator.free(rel_ep);
                    ice.sendStunProbe(mgr.udp_fd, rel_ep) catch {};
                } else |_| {}
            }
        }

        // Open persistent 0x50 control stream to relay if needed (with 2s backoff after stream errors).
        const need_open = self.stream_id == null or self.relay_did == null or !std.mem.eql(u8, self.relay_did.?, relay_sess.peer_did);
        if (need_open) {
            if (self.last_stream_reset_ms > 0 and (now - self.last_stream_reset_ms) < 2_000) return;
            const prev_sess = if (self.relay_did) |old_did| mgr.findSessionByDid(old_did) else null;
            self.resetStream(prev_sess, false);
            const sid = relay_sess.transport.openStream() catch return;
            relay_sess.sendOnStreamNonblock(sid, &[_]u8{@backingInt(wire.StreamKind.relay)}) catch {
                relay_sess.transport.closeStream(sid) catch {};
                self.last_stream_reset_ms = now;
                return;
            };
            self.relay_did = self.allocator.dupe(u8, relay_sess.peer_did) catch return;
            self.stream_id = sid;
            self.last_register_ms = 0;
            self.last_stream_reset_ms = 0;
        }
        const sid = self.stream_id orelse return;

        // Register our srflx endpoint on the relay (without exposing ICE credentials).
        const srflx_re_reg = ice.srflx_dirty and (self.last_srflx_reg_ms == 0 or now - self.last_srflx_reg_ms >= 2_000);
        if (self.last_register_ms == 0 or srflx_re_reg or now - self.last_register_ms >= 25_000) {
            if (self.sendRegister(relay_sess, sid, ice)) |_| {
                self.register_pending = true;
                if (srflx_re_reg) {
                    ice.srflx_dirty = false;
                    self.last_srflx_reg_ms = now;
                }
                self.last_register_ms = now;
            } else |_| {}
        }

        // Register active pending invite hashes ONLY for meshes authorized on this relay.
        if (self.last_invite_sync_ms == 0 or now - self.last_invite_sync_ms >= 5_000) {
            self.last_invite_sync_ms = now;
            const now_sec = compat.nowSec();
            const relay_pq: ?[qs.PQ_PUB_LEN]u8 = if (relay_sess.has_peer_pq_pub) relay_sess.peer_pq_pub else null;
            if (mgr.mesh_store) |ms| {
                for (ms.meshes.items) |m| {
                    const mesh_rel_ok = ms.isActiveRelayInMesh(m, relay_sess.peer_did, relay_pq) or
                        (m.owned and mgr.isConfiguredRelaySession(relay_sess));
                    if (!mesh_rel_ok) continue;
                    for (m.invites.tokens.items) |tok| {
                        if (now_sec >= tok.expires_at) continue;
                        const hex_hash = tok.tokenHashHex();
                        var ibuf: [192]u8 = undefined;
                        const imsg = std.fmt.bufPrint(&ibuf, "{{\"op\":\"invite_ready\",\"token_hash\":\"{s}\",\"expires_at\":{d}}}", .{
                            hex_hash,
                            tok.expires_at,
                        }) catch continue;
                        relay_sess.writeFrameNonblock(sid, imsg) catch {
                            self.resetStream(relay_sess, true);
                            return;
                        };
                    }
                }
            } else {
                for (mgr.invites.tokens.items) |tok| {
                    if (now_sec >= tok.expires_at) continue;
                    const hex_hash = tok.tokenHashHex();
                    var ibuf: [192]u8 = undefined;
                    const imsg = std.fmt.bufPrint(&ibuf, "{{\"op\":\"invite_ready\",\"token_hash\":\"{s}\",\"expires_at\":{d}}}", .{
                        hex_hash,
                        tok.expires_at,
                    }) catch continue;
                    relay_sess.writeFrameNonblock(sid, imsg) catch {
                        self.resetStream(relay_sess, true);
                        return;
                    };
                }
            }
        }

        // Poll queued signals if any arrived before our control stream opened.
        if (self.last_poll_ms == 0 or now - self.last_poll_ms >= 1000) {
            relay_sess.writeFrameNonblock(sid, "{\"op\":\"signal_poll\"}") catch {
                self.resetStream(relay_sess, true);
                return;
            };
            self.last_poll_ms = now;
        }

        // Drain incoming frames from relay stream 0x50.
        var tmp: [8192]u8 = undefined;
        var drained: usize = 0;
        while (drained < 64 * 1024) {
            const n = relay_sess.transport.receiveFromStream(sid, &tmp) catch |err| {
                if (err == error.StreamClosed or err == error.StreamNotFound) self.resetStream(relay_sess, true);
                return;
            };
            if (n == 0) break;
            drained += n;
            if (self.rx_buf.items.len + n > 256 * 1024 + 4) {
                self.resetStream(relay_sess, true);
                return;
            }
            self.rx_buf.appendSlice(self.allocator, tmp[0..n]) catch break;
        }
        while (true) {
            const maybe_frame = wire.tryPopFrameFromBuffer(self.allocator, &self.rx_buf, 256 * 1024) catch {
                self.resetStream(relay_sess, true);
                return;
            };
            const frame = maybe_frame orelse break;
            defer self.allocator.free(frame);
            self.handleRelayMessage(mgr, relay_sess, sid, ice, frame) catch {};
        }

        // Proactively initiate ICE hole-punching to offline peers ONLY in meshes authorized on this relay.
        if (self.last_auto_punch_ms == 0 or now - self.last_auto_punch_ms >= 10_000) {
            self.last_auto_punch_ms = now;
            const now_sec = compat.nowSec();
            const relay_pq: ?[qs.PQ_PUB_LEN]u8 = if (relay_sess.has_peer_pq_pub) relay_sess.peer_pq_pub else null;
            if (mgr.mesh_store) |ms| {
                for (ms.meshes.items) |m| {
                    const mesh_rel_ok = ms.isActiveRelayInMesh(m, relay_sess.peer_did, relay_pq) or
                        (m.owned and mgr.isConfiguredRelaySession(relay_sess));
                    if (!mesh_rel_ok) continue;
                    self.autoPunchRoster(mgr, relay_sess, sid, ice, &m.roster, now_sec);
                }
            } else {
                self.autoPunchRoster(mgr, relay_sess, sid, ice, mgr.roster, now_sec);
            }
        }

        // Periodically attempt direct ICE upgrade for relayed peers ONLY in meshes authorized on this relay.
        if (now - self.last_direct_upgrade_ms >= 30_000) {
            self.last_direct_upgrade_ms = now;
            const now_sec = compat.nowSec();
            const relay_pq: ?[qs.PQ_PUB_LEN]u8 = if (relay_sess.has_peer_pq_pub) relay_sess.peer_pq_pub else null;
            if (mgr.mesh_store) |ms| {
                for (ms.meshes.items) |m| {
                    const mesh_rel_ok = ms.isActiveRelayInMesh(m, relay_sess.peer_did, relay_pq) or
                        (m.owned and mgr.isConfiguredRelaySession(relay_sess));
                    if (!mesh_rel_ok) continue;
                    self.directUpgradeRoster(mgr, relay_sess, sid, ice, &m.roster, now_sec);
                }
            } else {
                self.directUpgradeRoster(mgr, relay_sess, sid, ice, mgr.roster, now_sec);
            }
        }
    }

    fn autoPunchRoster(
        self: *RelayClient,
        mgr: *peer_mgr.PeerManager,
        relay_sess: *qs.PeerSession,
        sid: u64,
        ice: *ice_mod.IceManager,
        r: *const @import("roster.zig").Roster,
        now_sec: i64,
    ) void {
        for (r.peers.items) |peer| {
            if (!peer.isActive(now_sec)) continue;
            if (std.mem.eql(u8, peer.did, mgr.identity.did)) continue;
            if (peer.role == .relay) continue;
            if (mgr.findSessionByDid(peer.did) != null) continue;
            if (ice.hasActivePunch(peer.did)) continue;
            if (std.mem.order(u8, mgr.identity.did, peer.did) == .lt) {
                if (ice.lastPunchFailed(peer.did)) {
                    self.initiateBridge(mgr, peer.did) catch {};
                } else {
                    self.sendIceSignal(mgr, relay_sess, sid, ice, peer.did, "ice_offer") catch {};
                }
            }
        }
    }

    fn directUpgradeRoster(
        self: *RelayClient,
        mgr: *peer_mgr.PeerManager,
        relay_sess: *qs.PeerSession,
        sid: u64,
        ice: *ice_mod.IceManager,
        r: *const @import("roster.zig").Roster,
        now_sec: i64,
    ) void {
        for (r.peers.items) |peer| {
            if (!peer.isActive(now_sec) or peer.role == .relay) continue;
            if (std.mem.eql(u8, peer.did, mgr.identity.did)) continue;
            if (mgr.findSessionByDid(peer.did)) |sess| {
                if (sess.path == .relay and !ice.hasActivePunch(peer.did) and std.mem.order(u8, mgr.identity.did, peer.did) == .lt) {
                    self.sendIceSignal(mgr, relay_sess, sid, ice, peer.did, "ice_offer") catch {};
                }
            }
        }
    }

    fn tryFailoverRelay(self: *RelayClient, mgr: *peer_mgr.PeerManager) void {
        const now_sec = compat.nowSec();
        var candidates: std.ArrayList(struct { ep: []const u8, did: ?[]const u8 }) = .empty;
        defer candidates.deinit(self.allocator);
        if (mgr.mesh_store) |ms| {
            // Only auto-dial relays from owned meshes (never let untrusted foreign meshes hijack the global relay).
            for (ms.meshes.items) |m| {
                if (!m.owned) continue;
                for (m.roster.peers.items) |p| {
                    if (!p.isActive(now_sec) or p.role != .relay) continue;
                    if (std.mem.eql(u8, p.did, mgr.identity.did)) continue;
                    if (p.endpoints.items.len > 0) {
                        candidates.append(self.allocator, .{ .ep = p.endpoints.items[0], .did = p.did }) catch {};
                    }
                }
            }
        } else {
            for (mgr.roster.peers.items) |p| {
                if (!p.isActive(now_sec) or p.role != .relay) continue;
                if (std.mem.eql(u8, p.did, mgr.identity.did)) continue;
                if (p.endpoints.items.len > 0) {
                    candidates.append(self.allocator, .{ .ep = p.endpoints.items[0], .did = p.did }) catch {};
                }
            }
        }
        var resolved_eps: std.ArrayList([]u8) = .empty;
        defer {
            for (resolved_eps.items) |ep| self.allocator.free(ep);
            resolved_eps.deinit(self.allocator);
        }
        for (mgr.configured_relay_keys.items) |rk| {
            if (rk.family != posix.AF.INET) continue;
            const ep = std.fmt.allocPrint(self.allocator, "{d}.{d}.{d}.{d}:{d}", .{ rk.ip[0], rk.ip[1], rk.ip[2], rk.ip[3], rk.port }) catch continue;
            resolved_eps.append(self.allocator, ep) catch {
                self.allocator.free(ep);
                continue;
            };
            candidates.append(self.allocator, .{ .ep = ep, .did = null }) catch {};
        }
        for (mgr.config.relays.items) |rel| {
            candidates.append(self.allocator, .{ .ep = rel, .did = null }) catch {};
        }
        if (candidates.items.len == 0) return;
        const idx = self.failover_idx % candidates.items.len;
        self.failover_idx +%= 1;
        const c = candidates.items[idx];
        mgr.startDialExpectedAsync(c.ep, c.did, 1500, null, 0) catch {};
    }

    pub fn triggerPunch(self: *RelayClient, mgr: *peer_mgr.PeerManager, ice: *ice_mod.IceManager, target_did: []const u8) !void {
        const relay_sess = mgr.findRelaySession() orelse return error.NoRelayConnected;
        const rdid = self.relay_did orelse return error.NoRelayStream;
        if (!std.mem.eql(u8, rdid, relay_sess.peer_did)) return error.NoRelayStream;
        const sid = self.stream_id orelse return error.NoRelayStream;
        if (mgr.mesh_store) |ms| {
            const relay_pq: ?[qs.PQ_PUB_LEN]u8 = if (relay_sess.has_peer_pq_pub) relay_sess.peer_pq_pub else null;
            const authorized = ms.shareActiveMeshWithRelay(relay_sess.peer_did, relay_pq, target_did) or
                (mgr.isConfiguredRelaySession(relay_sess) and isPeerInOwnedMesh(ms, target_did));
            if (!authorized) return error.NoRelayConnected;
        }
        try self.sendIceSignal(mgr, relay_sess, sid, ice, target_did, "ice_offer");
    }

    fn sendRegister(self: *RelayClient, sess: *qs.PeerSession, sid: u64, ice: *const ice_mod.IceManager) !void {
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(self.allocator);
        try out.appendSlice(self.allocator, "{\"op\":\"register\"");
        if (ice.srflx_str) |ep| {
            try out.appendSlice(self.allocator, ",\"endpoint\":");
            try wire.jsonEscapeAppend(self.allocator, &out, ep);
        }
        try out.appendSlice(self.allocator, ",\"ice\":\"\"}");
        try sess.writeFrameNonblock(sid, out.items);
    }

    fn sendIceSignal(
        self: *RelayClient,
        mgr: *const peer_mgr.PeerManager,
        sess: *qs.PeerSession,
        sid: u64,
        ice: *ice_mod.IceManager,
        target_did: []const u8,
        kind: []const u8,
    ) !void {
        const desc = try ice.encodeLocalDescriptionForPeer(self.allocator, target_did);
        defer self.allocator.free(desc);
        const ts = compat.nowSec();
        const sig_input = try std.fmt.allocPrint(self.allocator, "knot-ice/1\n{s}\n{s}\n{s}\n{d}\n{s}", .{
            mgr.identity.did, target_did, kind, ts, desc,
        });
        defer self.allocator.free(sig_input);
        const sig = try mgr.identity.sign(sig_input);
        var sig_b64_buf: [128]u8 = undefined;
        const sig_b64 = std.base64.standard.Encoder.encode(&sig_b64_buf, &sig);

        var nbuf: [32]u8 = undefined;
        var payload: std.ArrayList(u8) = .empty;
        defer payload.deinit(self.allocator);
        try payload.appendSlice(self.allocator, "{\"type\":");
        try wire.jsonEscapeAppend(self.allocator, &payload, kind);
        try payload.appendSlice(self.allocator, ",\"ts\":");
        try payload.appendSlice(self.allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{ts}));
        try payload.appendSlice(self.allocator, ",\"ice\":");
        try wire.jsonEscapeAppend(self.allocator, &payload, desc);
        try payload.appendSlice(self.allocator, ",\"sig\":");
        try wire.jsonEscapeAppend(self.allocator, &payload, sig_b64);
        try payload.append(self.allocator, '}');

        var frame: std.ArrayList(u8) = .empty;
        defer frame.deinit(self.allocator);
        try frame.appendSlice(self.allocator, "{\"op\":\"signal_send\",\"target\":");
        try wire.jsonEscapeAppend(self.allocator, &frame, target_did);
        try frame.appendSlice(self.allocator, ",\"payload\":");
        try wire.jsonEscapeAppend(self.allocator, &frame, payload.items);
        try frame.append(self.allocator, '}');
        try sess.writeFrameNonblock(sid, frame.items);
        if (std.mem.eql(u8, kind, "ice_offer")) {
            self.recordPendingOffer(target_did, compat.monoMs());
        }
    }

    fn recordPendingOffer(self: *RelayClient, target_did: []const u8, now_ms: i64) void {
        const h = std.hash.Wyhash.hash(0, target_did);
        for (&self.pending_offers) |*slot| {
            if (slot.did_hash == h and slot.last_ms != 0) {
                slot.last_ms = now_ms;
                return;
            }
        }
        self.pending_offers[self.pending_offers_next] = .{ .did_hash = h, .last_ms = now_ms };
        self.pending_offers_next = (self.pending_offers_next + 1) % self.pending_offers.len;
    }

    fn hasRecentOffer(self: *const RelayClient, from_did: []const u8, now_ms: i64) bool {
        const h = std.hash.Wyhash.hash(0, from_did);
        for (self.pending_offers) |slot| {
            if (slot.did_hash == h and slot.last_ms != 0 and (now_ms - slot.last_ms) <= 30_000) {
                return true;
            }
        }
        return false;
    }

    fn handleRelayMessage(
        self: *RelayClient,
        mgr: *peer_mgr.PeerManager,
        relay_sess: *qs.PeerSession,
        sid: u64,
        ice: *ice_mod.IceManager,
        raw: []const u8,
    ) !void {
        const parsed = std.json.parseFromSlice(std.json.Value, self.allocator, raw, .{}) catch return;
        defer parsed.deinit();
        if (parsed.value != .object) return;
        const obj = parsed.value.object;

        // Authenticated reflexive address returned by the relay over the PQ QUIC register reply.
        if (self.register_pending) {
            const reply_ok = if (obj.get("ok")) |ov| (ov == .bool and ov.bool) else false;
            const is_poll_empty = obj.get("empty") != null;
            if (obj.get("ok") != null and !is_poll_empty) {
                self.register_pending = false;
                if (reply_ok) {
                    if (getStr(obj, "observed_addr")) |obs| {
                        ice.observeReflexiveAddr(obs);
                    }
                }
            }
        }

        const from_did = getStr(obj, "from") orelse return;
        const payload_str = getStr(obj, "payload") orelse return;
        const from_name = getStr(obj, "from_name") orelse blk: {
            if (mgr.findPeerByDid(from_did)) |p| break :blk p.name;
            break :blk from_did;
        };

        // Ignore self-signals, untrusted DIDs, and cross-mesh signals from unauthorized relays.
        if (std.mem.eql(u8, from_did, mgr.identity.did)) return;
        if (!mgr.isTrustedDid(from_did)) return;
        if (mgr.mesh_store) |ms| {
            const relay_pq: ?[qs.PQ_PUB_LEN]u8 = if (relay_sess.has_peer_pq_pub) relay_sess.peer_pq_pub else null;
            const authorized_rel = ms.shareActiveMeshWithRelay(relay_sess.peer_did, relay_pq, from_did) or
                (mgr.isConfiguredRelaySession(relay_sess) and isPeerInOwnedMesh(ms, from_did));
            if (!authorized_rel) return;
        }

        const inner = std.json.parseFromSlice(std.json.Value, self.allocator, payload_str, .{}) catch return;
        defer inner.deinit();
        if (inner.value != .object) return;
        const kind = getStr(inner.value.object, "type") orelse return;
        const remote_ice = getStr(inner.value.object, "ice") orelse return;
        const sig_b64 = getStr(inner.value.object, "sig") orelse return;
        const ts_v = inner.value.object.get("ts") orelse return;
        if (ts_v != .integer) return;
        const now_sec = compat.nowSec();
        const ts_diff = std.math.sub(i64, now_sec, ts_v.integer) catch return;
        if (ts_diff > 60 or ts_diff < -60) return;

        // Verify sender's Ed25519 signature so a compromised blind relay cannot forge ICE offers/answers.
        var sig: [64]u8 = undefined;
        const dec_len = std.base64.standard.Decoder.calcSizeForSlice(sig_b64) catch return;
        if (dec_len != 64) return;
        std.base64.standard.Decoder.decode(&sig, sig_b64) catch return;
        const sig_input = std.fmt.allocPrint(self.allocator, "knot-ice/1\n{s}\n{s}\n{s}\n{d}\n{s}", .{
            from_did, mgr.identity.did, kind, ts_v.integer, remote_ice,
        }) catch return;
        defer self.allocator.free(sig_input);
        const identity_mod = @import("identity.zig");
        if (!identity_mod.verifyDidSignature(self.allocator, from_did, sig_input, sig)) return;

        if (std.mem.eql(u8, kind, "ice_offer")) {
            if (ice.hasActivePunch(from_did)) return;
            if (!self.allowOffer(from_did, compat.monoMs())) return;
            self.sendIceSignal(mgr, relay_sess, sid, ice, from_did, "ice_answer") catch {};
            ice.startPunch(mgr.identity.did, from_did, from_name, remote_ice) catch {};
        } else if (std.mem.eql(u8, kind, "ice_answer")) {
            const now_ms = compat.monoMs();
            if (!self.hasRecentOffer(from_did, now_ms)) return;
            if (ice.hasActivePunch(from_did)) return;
            if (!self.allowOffer(from_did, now_ms)) return;
            ice.startPunch(mgr.identity.did, from_did, from_name, remote_ice) catch {};
        }
    }

    fn allowOffer(self: *RelayClient, from_did: []const u8, now_ms: i64) bool {
        const h = std.hash.Wyhash.hash(0, from_did);
        for (&self.offer_rl) |*slot| {
            if (slot.did_hash == h and slot.last_ms != 0) {
                if (now_ms - slot.last_ms < 5000) return false;
                slot.last_ms = now_ms;
                return true;
            }
        }
        self.offer_rl[self.offer_rl_next] = .{ .did_hash = h, .last_ms = now_ms };
        self.offer_rl_next = (self.offer_rl_next + 1) % self.offer_rl.len;
        return true;
    }
};

fn isPeerInOwnedMesh(ms: *const @import("mesh_store.zig").MeshStore, peer_did: []const u8) bool {
    const now = compat.nowSec();
    for (ms.meshes.items) |m| {
        if (!m.owned) continue;
        if (m.roster.findPeerByDid(peer_did)) |p| {
            if (p.isActive(now)) return true;
        }
    }
    return false;
}

/// Probe our reflexive IP:port via STUN binding request to a knot relay using libdice.
pub fn stunDiscoverSelf(allocator: std.mem.Allocator, udp_fd: posix.socket_t, relay_addr: []const u8, timeout_ms: u32) ![]u8 {
    const hp = try wire.parseHostPort(relay_addr, 7443);
    const sin = try wire.parseIpv4Sockaddr(hp.host, hp.port);
    const dest = wire.sockaddrToStorage(sin);
    const dest_key = wire.SrcKey.fromStorage(dest);

    var tx_id: libdice.StunTransactionId = undefined;
    compat.randomBytes(&tx_id);

    var req_buf: [128]u8 = undefined;
    const req = try libdice.stun_build_binding_request(&req_buf, tx_id, null, "knot/libdice");
    _ = try wire.sendtoStorage(udp_fd, req, dest);

    const deadline = compat.monoMs() + @as(i64, timeout_ms);
    var rx_buf: [512]u8 = undefined;
    while (compat.monoMs() < deadline) {
        if (wire.pollFdReadable(udp_fd, 20)) {
            const pkt = wire.recvfromStorage(udp_fd, &rx_buf, true) catch continue;
            if (!wire.SrcKey.fromStorage(pkt.src).eql(dest_key)) continue;
            const view = libdice.parse_stun_message(rx_buf[0..pkt.len]) catch continue;
            if (!libdice.stun_is_binding_response(view)) continue;
            if (!libdice.stun_tx_equals(view.header.transaction_id, tx_id)) continue;
            const parsed = libdice.stun_parse_binding_response(view, null) catch continue;
            if (parsed.xor_mapped_address) |addr| {
                switch (addr) {
                    .ipv4 => |v4| return std.fmt.allocPrint(allocator, "{d}.{d}.{d}.{d}:{d}", .{
                        v4.ip[0], v4.ip[1], v4.ip[2], v4.ip[3], v4.port,
                    }),
                    .ipv6 => return error.Ipv6Unsupported,
                }
            }
        }
    }
    return error.StunTimeout;
}

/// Encode a local ICE candidate description via libdice for signaling over a relay.
pub fn encodeLocalIceDescription(allocator: std.mem.Allocator, ip: [4]u8, port: u16) ![]u8 {
    const addr = libdice.CandidateAddress{ .ipv4 = .{ .ip = ip, .port = port } };
    const cand = libdice.Candidate{
        .id = 1,
        .component_id = 1,
        .candidate_type = .srflx,
        .transport = .udp,
        .foundation = libdice.candidate_compute_foundation(.udp, .srflx, addr),
        .priority = libdice.candidate_compute_priority(.srflx, 100, 1),
        .address = addr,
    };
    const creds = try libdice.Credentials.from_slices("knot", "knoticepwd000000000000");
    return libdice.candidate_exchange_encode_description(allocator, creds, &[_]libdice.Candidate{cand});
}

/// libflux HTTP/3-WebTransport capsule framing for hostile UDP-blocked networks (TCP-443 fallback).
pub fn encodeFluxFallbackPacket(allocator: std.mem.Allocator, inner_payload: []const u8) ![]u8 {
    const cap_bytes = try libflux.wt_capsule.encode_capsule(
        allocator,
        @backingInt(libflux.wt_capsule.CapsuleType.datagram),
        inner_payload,
    );
    defer allocator.free(cap_bytes);
    return libflux.h3_framing.encode_data(allocator, cap_bytes);
}

pub fn decodeFluxFallbackPacket(allocator: std.mem.Allocator, wire_bytes: []const u8) ![]u8 {
    var h3_dec = libflux.h3_framing.Decoder.init(allocator);
    defer h3_dec.deinit();
    try h3_dec.feed(wire_bytes);
    var frame = h3_dec.next_frame() orelse return error.InvalidFluxFrame;
    defer h3_dec.release_frame(&frame);
    const data_payload = switch (frame) {
        .data => |d| d,
        else => return error.InvalidFluxFrame,
    };

    var wt_dec = libflux.wt_capsule.Decoder.init(allocator, 0);
    defer wt_dec.deinit();
    try wt_dec.feed(0, data_payload);
    var cap = wt_dec.next_capsule() orelse return error.InvalidFluxCapsule;
    defer wt_dec.release_capsule(&cap);
    return allocator.dupe(u8, cap.payload);
}

fn getStr(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = obj.get(key) orelse return null;
    if (v != .string) return null;
    return v.string;
}

test "Slice 3: libdice STUN self-discovery, ICE candidate exchange, and libflux HTTP/3 fallback framing" {
    const allocator = std.testing.allocator;

    // 1. Live localhost STUN responder on a knot relay socket -> libdice client discovers exact port.
    const srv = try wire.bindUdpSocket("127.0.0.1", 0);
    defer compat.closeFd(srv.fd);
    const cli = try wire.bindUdpSocket("127.0.0.1", 0);
    defer compat.closeFd(cli.fd);

    var relay_svc = RelayService.init(allocator);
    defer relay_svc.deinit();
    relay_svc.allow_public_stun = true;

    var stop = std.atomic.Value(bool).init(false);
    const StunLoop = struct {
        svc: *RelayService,
        fd: posix.socket_t,
        stop: *std.atomic.Value(bool),
        fn run(ctx: *@This()) void {
            var buf: [512]u8 = undefined;
            while (!ctx.stop.load(.acquire)) {
                if (wire.pollFdReadable(ctx.fd, 10)) {
                    const pkt = wire.recvfromStorage(ctx.fd, &buf, true) catch continue;
                    ctx.svc.handleRawUdp(ctx.fd, buf[0..pkt.len], pkt.src);
                }
            }
        }
    };
    var sctx = StunLoop{ .svc = &relay_svc, .fd = srv.fd, .stop = &stop };
    const th = try std.Thread.spawn(.{}, StunLoop.run, .{&sctx});
    defer {
        stop.store(true, .release);
        th.join();
    }

    const relay_ep = try std.fmt.allocPrint(allocator, "127.0.0.1:{d}", .{srv.bound_port});
    defer allocator.free(relay_ep);
    const discovered = try stunDiscoverSelf(allocator, cli.fd, relay_ep, 1000);
    defer allocator.free(discovered);
    const expected = try std.fmt.allocPrint(allocator, "127.0.0.1:{d}", .{cli.bound_port});
    defer allocator.free(expected);
    try std.testing.expectEqualStrings(expected, discovered);

    // 2. libdice ICE candidate description round-trip.
    const desc = try encodeLocalIceDescription(allocator, .{ 127, 0, 0, 1 }, cli.bound_port);
    defer allocator.free(desc);
    var parsed_desc = try libdice.candidate_exchange_parse_description(allocator, desc);
    defer parsed_desc.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), parsed_desc.candidates.len);

    // 3. libflux HTTP/3 WebTransport fallback capsule round-trip.
    var flux_rt = libflux.Runtime.init(allocator);
    try flux_rt.start_with_alpn("h3");
    const wrapped = try encodeFluxFallbackPacket(allocator, "knot-udp-blocked-payload");
    defer allocator.free(wrapped);
    const unwrapped = try decodeFluxFallbackPacket(allocator, wrapped);
    defer allocator.free(unwrapped);
    try std.testing.expectEqualStrings("knot-udp-blocked-payload", unwrapped);
}

test "hardening: unauthenticated public STUN is silently dropped by default and authenticated observeReflexiveAddr works" {
    const allocator = std.testing.allocator;

    const srv = try wire.bindUdpSocket("127.0.0.1", 0);
    defer compat.closeFd(srv.fd);
    const cli = try wire.bindUdpSocket("127.0.0.1", 0);
    defer compat.closeFd(cli.fd);

    // Default RelayService has allow_public_stun = false.
    var relay_svc = RelayService.init(allocator);
    defer relay_svc.deinit();
    try std.testing.expect(!relay_svc.allow_public_stun);

    var stop = std.atomic.Value(bool).init(false);
    const Loop = struct {
        svc: *RelayService,
        fd: posix.socket_t,
        stop: *std.atomic.Value(bool),
        fn run(ctx: *@This()) void {
            var buf: [512]u8 = undefined;
            while (!ctx.stop.load(.acquire)) {
                if (wire.pollFdReadable(ctx.fd, 10)) {
                    const pkt = wire.recvfromStorage(ctx.fd, &buf, true) catch continue;
                    ctx.svc.handleRawUdp(ctx.fd, buf[0..pkt.len], pkt.src);
                }
            }
        }
    };
    var sctx = Loop{ .svc = &relay_svc, .fd = srv.fd, .stop = &stop };
    const th = try std.Thread.spawn(.{}, Loop.run, .{&sctx});
    defer {
        stop.store(true, .release);
        th.join();
    }

    const relay_ep = try std.fmt.allocPrint(allocator, "127.0.0.1:{d}", .{srv.bound_port});
    defer allocator.free(relay_ep);
    // Unauthenticated STUN probe must get zero response bytes.
    try std.testing.expectError(error.StunTimeout, stunDiscoverSelf(allocator, cli.fd, relay_ep, 250));

    // Authenticated observed_addr updates IceManager reflexive address cleanly.
    var ice_mgr = try ice_mod.IceManager.init(allocator, cli.bound_port);
    defer ice_mgr.deinit();
    ice_mgr.observeReflexiveAddr("203.0.113.42:51827");
    try std.testing.expect(ice_mgr.srflx_str != null);
    try std.testing.expectEqualStrings("203.0.113.42:51827", ice_mgr.srflx_str.?);
    try std.testing.expectEqual(ice_mod.NatType.cone, ice_mgr.nat_type);
    ice_mgr.observeReflexiveAddr("203.0.113.42:51999");
    try std.testing.expectEqual(ice_mod.NatType.symmetric, ice_mgr.nat_type);
}
