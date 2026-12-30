const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;
const libdice = @import("libdice");
const compat = @import("../core/compat.zig");
const config_mod = @import("../core/lua/config.zig");
const identity_mod = @import("../mesh/identity.zig");
const roster_mod = @import("../mesh/roster.zig");
const invite_mod = @import("../mesh/invite.zig");
const wire = @import("../mesh/wire.zig");
const qs = @import("../mesh/quic_session.zig");
const peer_mgr = @import("../mesh/peer_mgr.zig");
const link = @import("../fleet/link.zig");

pub const Endpoint = union(enum) {
    tcp: struct { host: []u8, port: u16 },
    unix: []u8,

    pub fn deinit(self: *Endpoint, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .tcp => |t| allocator.free(t.host),
            .unix => |u| allocator.free(u),
        }
    }

    pub fn formatDisplay(self: *const Endpoint, allocator: std.mem.Allocator) ![]u8 {
        return switch (self.*) {
            .tcp => |t| std.fmt.allocPrint(allocator, "{s}:{d}", .{ t.host, t.port }),
            .unix => |u| std.fmt.allocPrint(allocator, "unix:{s}", .{u}),
        };
    }
};

pub const RemoteTarget = struct {
    kind: []u8,
    target: []u8,

    pub fn deinit(self: *RemoteTarget, allocator: std.mem.Allocator) void {
        allocator.free(self.kind);
        allocator.free(self.target);
    }

    pub fn formatDisplay(self: *const RemoteTarget, allocator: std.mem.Allocator) ![]u8 {
        if (std.mem.eql(u8, self.kind, "unix")) {
            return std.fmt.allocPrint(allocator, "unix:{s}", .{self.target});
        }
        if (std.mem.eql(u8, self.kind, "expose")) {
            return std.fmt.allocPrint(allocator, "expose:{s}", .{self.target});
        }
        return allocator.dupe(u8, self.target);
    }
};

pub const TunnelMapping = struct {
    local: Endpoint,
    remote: RemoteTarget,

    pub fn deinit(self: *TunnelMapping, allocator: std.mem.Allocator) void {
        self.local.deinit(allocator);
        self.remote.deinit(allocator);
    }
};

pub fn isUnixSpec(s: []const u8) bool {
    return std.mem.startsWith(u8, s, "unix:") or
        std.mem.startsWith(u8, s, "/") or
        std.mem.startsWith(u8, s, "~/") or
        std.mem.startsWith(u8, s, "./");
}

pub fn stripUnixPrefix(s: []const u8) []const u8 {
    if (std.mem.startsWith(u8, s, "unix:")) return s["unix:".len..];
    return s;
}

pub fn parseEndpoint(allocator: std.mem.Allocator, raw: []const u8) !Endpoint {
    const s = std.mem.trim(u8, raw, " \t\r\n");
    if (s.len == 0) return error.InvalidEndpoint;
    if (isUnixSpec(s)) {
        const path = stripUnixPrefix(s);
        if (path.len == 0) return error.InvalidEndpoint;
        return .{ .unix = try allocator.dupe(u8, path) };
    }
    if (std.mem.indexOfScalar(u8, s, ':') == null) {
        const port = try std.fmt.parseInt(u16, s, 10);
        return .{ .tcp = .{ .host = try allocator.dupe(u8, "127.0.0.1"), .port = port } };
    }
    if (s[0] == ':') {
        const port = try std.fmt.parseInt(u16, s[1..], 10);
        return .{ .tcp = .{ .host = try allocator.dupe(u8, "127.0.0.1"), .port = port } };
    }
    const hp = try wire.parseHostPort(s, 0);
    const host = if (std.mem.eql(u8, hp.host, "*")) "0.0.0.0" else hp.host;
    return .{ .tcp = .{ .host = try allocator.dupe(u8, host), .port = hp.port } };
}

pub fn parseRemoteTarget(allocator: std.mem.Allocator, raw: []const u8) !RemoteTarget {
    const s = std.mem.trim(u8, raw, " \t\r\n");
    if (s.len == 0) return error.InvalidTarget;
    if (std.mem.startsWith(u8, s, "expose:")) {
        const svc = s["expose:".len..];
        if (svc.len == 0) return error.InvalidTarget;
        return .{
            .kind = try allocator.dupe(u8, "expose"),
            .target = try allocator.dupe(u8, svc),
        };
    }
    if (isUnixSpec(s)) {
        const path = stripUnixPrefix(s);
        if (path.len == 0) return error.InvalidTarget;
        return .{
            .kind = try allocator.dupe(u8, "unix"),
            .target = try allocator.dupe(u8, path),
        };
    }
    if (std.mem.indexOfScalar(u8, s, ':') == null) {
        const port = try std.fmt.parseInt(u16, s, 10);
        return .{
            .kind = try allocator.dupe(u8, "tcp"),
            .target = try std.fmt.allocPrint(allocator, "127.0.0.1:{d}", .{port}),
        };
    }
    const hp = try wire.parseHostPort(s, 80);
    return .{
        .kind = try allocator.dupe(u8, "tcp"),
        .target = try std.fmt.allocPrint(allocator, "{s}:{d}", .{ hp.host, hp.port }),
    };
}

// Parse local->remote tunnel specs supporting TCP ports, host:port, unix:/path, and expose:name.
pub fn parseTunnelSpec(allocator: std.mem.Allocator, raw: []const u8) !TunnelMapping {
    const spec = std.mem.trim(u8, raw, " \t\r\n");
    if (spec.len == 0) return error.InvalidTunnelSpec;

    if (std.mem.startsWith(u8, spec, "unix:")) {
        const rest = spec["unix:".len..];
        if (std.mem.indexOfScalar(u8, rest, ':')) |sep| {
            const local_path = rest[0..sep];
            const remote_raw = rest[sep + 1 ..];
            if (local_path.len == 0 or remote_raw.len == 0) return error.InvalidTunnelSpec;
            var local = Endpoint{ .unix = try allocator.dupe(u8, local_path) };
            errdefer local.deinit(allocator);
            const remote = try parseRemoteTarget(allocator, remote_raw);
            return .{ .local = local, .remote = remote };
        }
        if (rest.len == 0) return error.InvalidTunnelSpec;
        return .{
            .local = .{ .unix = try allocator.dupe(u8, rest) },
            .remote = .{
                .kind = try allocator.dupe(u8, "unix"),
                .target = try allocator.dupe(u8, rest),
            },
        };
    }

    if (std.mem.startsWith(u8, spec, "/") or std.mem.startsWith(u8, spec, "~/") or std.mem.startsWith(u8, spec, "./")) {
        if (std.mem.indexOfScalar(u8, spec, ':')) |sep| {
            const local_path = spec[0..sep];
            const remote_raw = spec[sep + 1 ..];
            if (local_path.len == 0 or remote_raw.len == 0) return error.InvalidTunnelSpec;
            var local = Endpoint{ .unix = try allocator.dupe(u8, local_path) };
            errdefer local.deinit(allocator);
            const remote = try parseRemoteTarget(allocator, remote_raw);
            return .{ .local = local, .remote = remote };
        }
        return .{
            .local = .{ .unix = try allocator.dupe(u8, spec) },
            .remote = .{
                .kind = try allocator.dupe(u8, "unix"),
                .target = try allocator.dupe(u8, spec),
            },
        };
    }

    const remote_markers = [_][]const u8{ ":unix:", ":expose:", ":/", ":~/", ":./" };
    for (remote_markers) |marker| {
        if (std.mem.indexOf(u8, spec, marker)) |idx| {
            const local_raw = spec[0..idx];
            const remote_raw = spec[idx + 1 ..];
            var local = try parseEndpoint(allocator, local_raw);
            errdefer local.deinit(allocator);
            const remote = try parseRemoteTarget(allocator, remote_raw);
            return .{ .local = local, .remote = remote };
        }
    }

    var colons: usize = 0;
    for (spec) |ch| if (ch == ':') {
        colons += 1;
    };
    if (colons == 0) {
        const port = try std.fmt.parseInt(u16, spec, 10);
        return .{
            .local = .{ .tcp = .{ .host = try allocator.dupe(u8, "127.0.0.1"), .port = port } },
            .remote = .{
                .kind = try allocator.dupe(u8, "tcp"),
                .target = try std.fmt.allocPrint(allocator, "127.0.0.1:{d}", .{port}),
            },
        };
    }
    if (colons == 1) {
        const c = std.mem.indexOfScalar(u8, spec, ':').?;
        const lp = try std.fmt.parseInt(u16, spec[0..c], 10);
        const rp = try std.fmt.parseInt(u16, spec[c + 1 ..], 10);
        return .{
            .local = .{ .tcp = .{ .host = try allocator.dupe(u8, "127.0.0.1"), .port = lp } },
            .remote = .{
                .kind = try allocator.dupe(u8, "tcp"),
                .target = try std.fmt.allocPrint(allocator, "127.0.0.1:{d}", .{rp}),
            },
        };
    }
    if (colons == 2) {
        const first = std.mem.indexOfScalar(u8, spec, ':').?;
        const lp = try std.fmt.parseInt(u16, spec[0..first], 10);
        const remote = try parseRemoteTarget(allocator, spec[first + 1 ..]);
        return .{
            .local = .{ .tcp = .{ .host = try allocator.dupe(u8, "127.0.0.1"), .port = lp } },
            .remote = remote,
        };
    }
    if (colons == 3) {
        const first = std.mem.indexOfScalar(u8, spec, ':').?;
        const second = std.mem.indexOfScalarPos(u8, spec, first + 1, ':').?;
        var local = try parseEndpoint(allocator, spec[0..second]);
        errdefer local.deinit(allocator);
        const remote = try parseRemoteTarget(allocator, spec[second + 1 ..]);
        return .{ .local = local, .remote = remote };
    }
    return error.InvalidTunnelSpec;
}

const ProxyState = enum {
    awaiting_header,
    connecting,
    streaming,
    reverse_control,
    done,
};

pub const PendingReverseConn = struct {
    conn_id: [32]u8,
    fd: posix.socket_t,
    created_ms: i64,
};

pub const ReverseListener = struct {
    allocator: std.mem.Allocator,
    listener_id: [32]u8,
    owner_did: []u8,
    attached_stream: ?*ActiveProxyStream = null,
    listen_fd: posix.socket_t,
    unix_path: ?[]u8 = null,
    unix_dirfd: posix.fd_t = -1,
    unix_base: ?[]u8 = null,
    pending: std.ArrayList(PendingReverseConn) = .empty,

    pub fn deinit(self: *ReverseListener) void {
        if (self.attached_stream) |as| {
            as.reverse_listener = null;
            as.state = .done;
            self.attached_stream = null;
        }
        for (self.pending.items) |p| compat.closeFd(p.fd);
        self.pending.deinit(self.allocator);
        if (self.listen_fd >= 0) compat.closeFd(self.listen_fd);
        if (self.unix_dirfd >= 0) {
            if (self.unix_base) |ub| {
                compat.unlinkAt(self.unix_dirfd, ub);
                self.allocator.free(ub);
            }
            compat.closeFd(self.unix_dirfd);
        } else if (self.unix_base) |ub| {
            self.allocator.free(ub);
        }
        if (self.unix_path) |up| self.allocator.free(up);
        self.allocator.free(self.owner_did);
        self.allocator.destroy(self);
    }

    pub fn takePending(self: *ReverseListener, conn_id: []const u8) ?posix.socket_t {
        if (conn_id.len != 32) return null;
        for (self.pending.items, 0..) |p, i| {
            if (std.mem.eql(u8, &p.conn_id, conn_id)) {
                const fd = p.fd;
                _ = self.pending.orderedRemove(i);
                return fd;
            }
        }
        return null;
    }

    pub fn expireStale(self: *ReverseListener, now_ms: i64) void {
        var i: usize = 0;
        while (i < self.pending.items.len) {
            if (now_ms - self.pending.items[i].created_ms > 5_000) {
                compat.closeFd(self.pending.items[i].fd);
                _ = self.pending.orderedRemove(i);
            } else {
                i += 1;
            }
        }
    }
};

pub const ReverseListenerPool = struct {
    pub const MAX_PER_PEER: usize = 8;
    pub const MAX_GLOBAL: usize = 32;
    pub const MAX_PENDING_PER_LISTENER: usize = 8;
    pub const MAX_GLOBAL_PENDING: usize = 64;

    allocator: std.mem.Allocator,
    listeners: std.ArrayList(*ReverseListener) = .empty,

    pub fn init(allocator: std.mem.Allocator) ReverseListenerPool {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *ReverseListenerPool) void {
        for (self.listeners.items) |rl| rl.deinit();
        self.listeners.deinit(self.allocator);
    }

    pub fn totalPending(self: *const ReverseListenerPool) usize {
        var sum: usize = 0;
        for (self.listeners.items) |rl| sum += rl.pending.items.len;
        return sum;
    }

    fn randomHex(comptime len: usize) [len]u8 {
        var raw: [len / 2]u8 = undefined;
        compat.randomBytes(&raw);
        const chars = "0123456789abcdef";
        var out: [len]u8 = undefined;
        for (raw, 0..) |b, i| {
            out[i * 2] = chars[b >> 4];
            out[i * 2 + 1] = chars[b & 0x0f];
        }
        return out;
    }

    pub fn add(
        self: *ReverseListenerPool,
        owner_did: []const u8,
        listen_fd: posix.socket_t,
        unix_path: ?[]u8,
        unix_dirfd: posix.fd_t,
        unix_base: ?[]u8,
    ) !*ReverseListener {
        var per_peer: usize = 0;
        for (self.listeners.items) |rl| {
            if (std.mem.eql(u8, rl.owner_did, owner_did)) per_peer += 1;
        }
        if (per_peer >= MAX_PER_PEER or self.listeners.items.len >= MAX_GLOBAL) {
            return error.TooManyListeners;
        }
        try self.listeners.ensureUnusedCapacity(self.allocator, 1);
        const rl = try self.allocator.create(ReverseListener);
        errdefer self.allocator.destroy(rl);
        const did_dup = try self.allocator.dupe(u8, owner_did);
        rl.* = .{
            .allocator = self.allocator,
            .listener_id = randomHex(32),
            .owner_did = did_dup,
            .listen_fd = listen_fd,
            .unix_path = unix_path,
            .unix_dirfd = unix_dirfd,
            .unix_base = unix_base,
        };
        self.listeners.appendAssumeCapacity(rl);
        return rl;
    }

    pub fn claim(self: *ReverseListenerPool, owner_did: []const u8, listener_id: []const u8, conn_id: []const u8) ?posix.socket_t {
        if (listener_id.len != 32) return null;
        for (self.listeners.items) |rl| {
            if (!std.mem.eql(u8, rl.owner_did, owner_did)) continue;
            if (!std.mem.eql(u8, &rl.listener_id, listener_id)) continue;
            return rl.takePending(conn_id);
        }
        return null;
    }

    pub fn remove(self: *ReverseListenerPool, target: *ReverseListener) void {
        for (self.listeners.items, 0..) |rl, i| {
            if (rl == target) {
                _ = self.listeners.orderedRemove(i);
                rl.deinit();
                return;
            }
        }
    }

    pub fn purgePeer(self: *ReverseListenerPool, owner_did: []const u8) void {
        var i: usize = 0;
        while (i < self.listeners.items.len) {
            const rl = self.listeners.items[i];
            if (std.mem.eql(u8, rl.owner_did, owner_did)) {
                if (rl.attached_stream) |as| {
                    as.session.transport.closeStream(as.stream_id) catch {};
                    as.reverse_listener = null;
                    as.state = .done;
                    rl.attached_stream = null;
                }
                rl.deinit();
                _ = self.listeners.orderedRemove(i);
            } else {
                i += 1;
            }
        }
    }
};

pub const ActiveProxyStream = struct {
    pub const MAX_HEADER_BYTES: usize = 64 * 1024;
    const MAX_PENDING_OUT: usize = 64 * 1024;
    const HEADER_TIMEOUT_MS: i64 = 10_000;
    const CONNECT_TIMEOUT_MS: i64 = 5_000;
    const IDLE_TIMEOUT_MS: i64 = 300_000;

    allocator: std.mem.Allocator,
    session: *qs.PeerSession,
    stream_id: u64,
    reverse_pool: ?*ReverseListenerPool = null,
    reverse_listener: ?*ReverseListener = null,
    state: ProxyState = .awaiting_header,
    auth_cap: ?[]u8 = null,
    auth_fallback_proxy: bool = false,
    created_ms: i64,
    connect_started_ms: i64 = 0,
    last_active_ms: i64,
    rx_buf: std.ArrayList(u8) = .empty,
    pending_out: std.ArrayList(u8) = .empty,
    local_fd: posix.socket_t = -1,
    expose_name: ?[]u8 = null,
    quic_eof: bool = false,
    local_eof: bool = false,
    local_shutdown_sent: bool = false,

    pub fn init(allocator: std.mem.Allocator, session: *qs.PeerSession, stream_id: u64) !*ActiveProxyStream {
        return initWithReversePool(allocator, session, stream_id, null);
    }

    pub fn initWithReversePool(
        allocator: std.mem.Allocator,
        session: *qs.PeerSession,
        stream_id: u64,
        reverse_pool: ?*ReverseListenerPool,
    ) !*ActiveProxyStream {
        const s = try allocator.create(ActiveProxyStream);
        const now = compat.monoMs();
        s.* = .{
            .allocator = allocator,
            .session = session,
            .stream_id = stream_id,
            .reverse_pool = reverse_pool,
            .created_ms = now,
            .last_active_ms = now,
        };
        return s;
    }

    pub fn deinit(self: *ActiveProxyStream) void {
        if (self.reverse_listener) |rl| {
            if (self.reverse_pool) |pool| pool.remove(rl) else rl.deinit();
            self.reverse_listener = null;
        }
        if (self.auth_cap) |c| self.allocator.free(c);
        if (self.expose_name) |en| self.allocator.free(en);
        self.rx_buf.deinit(self.allocator);
        self.pending_out.deinit(self.allocator);
        if (self.local_fd >= 0) compat.closeFd(self.local_fd);
        self.allocator.destroy(self);
    }

    fn flushPendingOut(self: *ActiveProxyStream) bool {
        if (self.pending_out.items.len == 0 or self.local_fd < 0) return true;
        const rc = linux.write(self.local_fd, self.pending_out.items.ptr, self.pending_out.items.len);
        const e = linux.errno(rc);
        if (e == .AGAIN or e == .INTR) return true;
        if (e != .SUCCESS or rc == 0) return false;
        const written: usize = @intCast(rc);
        if (written >= self.pending_out.items.len) {
            self.pending_out.clearRetainingCapacity();
        } else {
            const rem = self.pending_out.items.len - written;
            std.mem.copyForwards(u8, self.pending_out.items[0..rem], self.pending_out.items[written..]);
            self.pending_out.items.len = rem;
        }
        return true;
    }

    fn writeOrBufferOut(self: *ActiveProxyStream, data: []const u8) bool {
        if (data.len == 0) return true;
        if (!self.flushPendingOut()) return false;
        if (self.pending_out.items.len > 0) {
            if (self.pending_out.items.len + data.len > MAX_PENDING_OUT) return false;
            self.pending_out.appendSlice(self.allocator, data) catch return false;
            return true;
        }
        const rc = linux.write(self.local_fd, data.ptr, data.len);
        const e = linux.errno(rc);
        if (e == .AGAIN or e == .INTR) {
            if (data.len > MAX_PENDING_OUT) return false;
            self.pending_out.appendSlice(self.allocator, data) catch return false;
            return true;
        }
        if (e != .SUCCESS or rc == 0) return false;
        const written: usize = @intCast(rc);
        if (written < data.len) {
            if (data.len - written > MAX_PENDING_OUT) return false;
            self.pending_out.appendSlice(self.allocator, data[written..]) catch return false;
        }
        return true;
    }

    fn failAndClose(self: *ActiveProxyStream) bool {
        self.session.stopSending(self.stream_id, 0x01);
        self.session.resetStream(self.stream_id, 0x01);
        self.session.transport.closeStream(self.stream_id) catch {};
        self.state = .done;
        return false;
    }

    fn isStillAuthorized(self: *const ActiveProxyStream, mgr: *const peer_mgr.PeerManager) bool {
        const cap = self.auth_cap orelse return true;
        var auth = mgr.evaluateInboundWithContextForSession(self.session, cap);
        if (!auth.decision.allowed and self.auth_fallback_proxy) {
            auth = mgr.evaluateInboundWithContextForSession(self.session, "proxy");
        }
        if (!auth.decision.allowed) return false;
        if (self.expose_name) |svc| {
            var found: ?*const config_mod.ExposeSpec = null;
            for (mgr.config.exposes.items) |*ex| {
                if (std.mem.eql(u8, ex.name, svc)) {
                    found = ex;
                    break;
                }
            }
            const ex = found orelse return false;
            if (ex.allow_tags.items.len > 0) {
                const owned_mesh = auth.mesh == null or auth.mesh.?.owned;
                const is_owned_admin = if (auth.peer) |p| (p.role == .admin and owned_mesh) else false;
                if (!is_owned_admin) {
                    var tag_ok = false;
                    for (ex.allow_tags.items) |req_tag| {
                        if (std.mem.eql(u8, req_tag, "*") or (owned_mesh and (if (auth.peer) |p| p.hasTag(req_tag) else false))) {
                            tag_ok = true;
                            break;
                        }
                    }
                    if (!tag_ok) return false;
                }
            }
        }
        return true;
    }

    pub fn tick(self: *ActiveProxyStream, mgr: *peer_mgr.PeerManager) bool {
        if (self.state == .done) return false;
        const now = compat.monoMs();
        if (self.state == .awaiting_header and (now - self.created_ms) > HEADER_TIMEOUT_MS) {
            self.session.transport.closeStream(self.stream_id) catch {};
            self.state = .done;
            return false;
        }
        if (self.state != .reverse_control and (now - self.last_active_ms) > IDLE_TIMEOUT_MS) {
            self.session.transport.closeStream(self.stream_id) catch {};
            self.state = .done;
            return false;
        }
        if (self.state == .connecting) {
            if (!self.isStillAuthorized(mgr) or (now - self.connect_started_ms) > CONNECT_TIMEOUT_MS) {
                self.session.writeFrameNonblock(self.stream_id, "{\"ok\":false,\"error\":\"ConnectFailed\"}") catch {};
                return self.failAndClose();
            }
            var fds = [_]posix.pollfd{.{ .fd = self.local_fd, .events = posix.POLL.OUT, .revents = 0 }};
            const prc = linux.poll(&fds, 1, 0);
            if (linux.errno(prc) == .SUCCESS and prc > 0) {
                var so_err: c_int = 0;
                var optlen: posix.socklen_t = @sizeOf(c_int);
                const grc = linux.getsockopt(self.local_fd, posix.SOL.SOCKET, posix.SO.ERROR, std.mem.asBytes(&so_err).ptr, &optlen);
                if (linux.errno(grc) != .SUCCESS or so_err != 0) {
                    self.session.writeFrameNonblock(self.stream_id, "{\"ok\":false,\"error\":\"ConnectFailed\"}") catch {};
                    return self.failAndClose();
                }
                self.session.writeFrameNonblock(self.stream_id, "{\"ok\":true}") catch return self.failAndClose();
                self.state = .streaming;
                self.last_active_ms = now;
                if (self.rx_buf.items.len > 0) {
                    if (!self.writeOrBufferOut(self.rx_buf.items)) return self.failAndClose();
                    self.rx_buf.clearRetainingCapacity();
                }
            }
            return true;
        }
        if ((self.state == .streaming or self.state == .reverse_control) and !self.isStillAuthorized(mgr)) {
            return self.failAndClose();
        }
        if (self.state == .streaming and !self.flushPendingOut()) {
            return self.failAndClose();
        }

        var tmp: [16384]u8 = undefined;
        if (!self.quic_eof) {
            var rounds: usize = 0;
            while (rounds < 16) : (rounds += 1) {
                if (self.state == .streaming and self.pending_out.items.len > 0) break;
                const n = self.session.transport.receiveFromStream(self.stream_id, &tmp) catch |err| {
                    if (err == error.StreamClosed or err == error.StreamNotFound) self.quic_eof = true;
                    break;
                };
                if (n == 0) break;
                self.last_active_ms = now;
                if (self.state == .awaiting_header) {
                    if (self.rx_buf.items.len + n > MAX_HEADER_BYTES + 4) {
                        return self.failAndClose();
                    }
                    self.rx_buf.appendSlice(self.allocator, tmp[0..n]) catch return self.failAndClose();
                } else if (self.state == .streaming and self.local_fd >= 0) {
                    if (!self.writeOrBufferOut(tmp[0..n])) return self.failAndClose();
                }
            }
        }

        if (self.state == .awaiting_header) {
            const maybe_hdr = wire.tryPopFrameFromBuffer(self.allocator, &self.rx_buf, MAX_HEADER_BYTES) catch {
                return self.failAndClose();
            };
            if (maybe_hdr) |hdr| {
                defer self.allocator.free(hdr);
                self.handleHeader(mgr, hdr) catch |err| {
                    const emsg = std.fmt.allocPrint(self.allocator, "{{\"ok\":false,\"error\":\"{s}\"}}", .{@errorName(err)}) catch "{\"ok\":false}";
                    defer if (emsg.len > 12) self.allocator.free(emsg);
                    self.session.writeFrameNonblock(self.stream_id, emsg) catch {};
                    return self.failAndClose();
                };
                if (self.state == .streaming and self.rx_buf.items.len > 0 and self.local_fd >= 0) {
                    if (!self.writeOrBufferOut(self.rx_buf.items)) return self.failAndClose();
                    self.rx_buf.clearRetainingCapacity();
                }
            } else if (self.quic_eof) {
                return self.failAndClose();
            }
        }

        if (self.state == .reverse_control) {
            if (self.quic_eof or mgr.isRevokedDid(self.session.peer_did) or mgr.isExpiredDid(self.session.peer_did)) {
                self.state = .done;
                return false;
            }
            if (self.reverse_listener) |rl| {
                rl.expireStale(now);
                var accepts: usize = 0;
                while (accepts < 8) : (accepts += 1) {
                    if (rl.pending.items.len >= ReverseListenerPool.MAX_PENDING_PER_LISTENER) break;
                    if (self.reverse_pool) |pool| {
                        if (pool.totalPending() >= ReverseListenerPool.MAX_GLOBAL_PENDING) break;
                    }
                    if (self.session.streamWritableBytes(self.stream_id) < 128) break;
                    const cfd = acceptNonblock(rl.listen_fd) orelse break;
                    const cid = ReverseListenerPool.randomHex(32);
                    var frame_buf: [128]u8 = undefined;
                    const ev = std.fmt.bufPrint(frame_buf[4..], "{{\"event\":\"accept\",\"conn_id\":\"{s}\"}}", .{cid}) catch {
                        compat.closeFd(cfd);
                        break;
                    };
                    std.mem.writeInt(u32, frame_buf[0..4], @intCast(ev.len), .big);
                    rl.pending.append(rl.allocator, .{
                        .conn_id = cid,
                        .fd = cfd,
                        .created_ms = now,
                    }) catch {
                        compat.closeFd(cfd);
                        break;
                    };
                    self.session.sendOnStreamNonblock(self.stream_id, frame_buf[0 .. 4 + ev.len]) catch {
                        self.state = .done;
                        return false;
                    };
                }
            } else {
                self.state = .done;
                return false;
            }
            return true;
        }

        if (self.state == .streaming and self.local_fd >= 0) {
            if (self.quic_eof and self.pending_out.items.len == 0 and !self.local_shutdown_sent) {
                self.local_shutdown_sent = true;
                _ = linux.shutdown(self.local_fd, posix.SHUT.WR);
            }
            if (!self.local_eof) {
                var rounds: usize = 0;
                while (rounds < 16) : (rounds += 1) {
                    const avail = self.session.streamWritableBytes(self.stream_id);
                    if (avail == 0) break;
                    const cap = @min(tmp.len, avail);
                    const rc = linux.read(self.local_fd, &tmp, cap);
                    const e = linux.errno(rc);
                    if (e == .AGAIN or e == .INTR) break;
                    if (e != .SUCCESS or rc == 0) {
                        self.local_eof = true;
                        self.session.transport.closeStream(self.stream_id) catch {};
                        break;
                    }
                    self.last_active_ms = now;
                    self.session.sendOnStreamNonblock(self.stream_id, tmp[0..rc]) catch {
                        return self.failAndClose();
                    };
                }
            }
            if (self.local_eof and self.quic_eof and self.pending_out.items.len == 0) {
                self.state = .done;
            }
        }

        return self.state != .done;
    }

    fn handleHeader(self: *ActiveProxyStream, mgr: *peer_mgr.PeerManager, raw: []const u8) !void {
        const parsed = try std.json.parseFromSlice(std.json.Value, self.allocator, raw, .{});
        defer parsed.deinit();
        if (parsed.value != .object) return error.InvalidProxyHeader;
        const obj = parsed.value.object;

        const kind = getStr(obj, "kind") orelse "tcp";
        // Blind relays only serve explicitly exposed services, never arbitrary TCP or Unix sockets.
        if (mgr.config.node_role == .relay and !std.mem.eql(u8, kind, "expose")) {
            return error.AccessDenied;
        }
        // Fail-closed authorization: peer must be an active trusted roster member or verified intro session.
        const peer = mgr.findPeerByDid(self.session.peer_did);
        if (peer == null and !self.session.isIntroSession()) return error.AccessDenied;
        const peer_did = self.session.peer_did;

        if (std.mem.eql(u8, kind, "expose")) {
            const svc = getStr(obj, "service") orelse return error.MissingService;
            var cap_buf: [160]u8 = undefined;
            const cap = try std.fmt.bufPrint(&cap_buf, "expose:{s}", .{svc});
            var auth = mgr.evaluateInboundWithContextForSession(self.session, cap);
            if (!auth.decision.allowed) {
                auth = mgr.evaluateInboundWithContextForSession(self.session, "proxy");
            }
            if (!auth.decision.allowed) return error.AccessDenied;
            const auth_peer = auth.peer;
            if (auth_peer == null and !self.session.isIntroSession()) return error.AccessDenied;
            const is_owned_admin = if (auth_peer) |p|
                (p.role == .admin and (auth.mesh == null or auth.mesh.?.owned))
            else
                false;
            if (self.auth_cap) |old| self.allocator.free(old);
            self.auth_cap = try self.allocator.dupe(u8, cap);
            self.auth_fallback_proxy = true;
            var found: ?*const config_mod.ExposeSpec = null;
            for (mgr.config.exposes.items) |*ex| {
                if (std.mem.eql(u8, ex.name, svc)) {
                    found = ex;
                    break;
                }
            }
            const ex = found orelse return error.ServiceNotExposed;
            const owned_mesh = auth.mesh == null or auth.mesh.?.owned;
            if (ex.allow_tags.items.len > 0 and !is_owned_admin) {
                var tag_ok = false;
                for (ex.allow_tags.items) |req_tag| {
                    if (std.mem.eql(u8, req_tag, "*") or (owned_mesh and (if (auth_peer) |p| p.hasTag(req_tag) else false))) {
                        tag_ok = true;
                        break;
                    }
                }
                if (!tag_ok) return error.AccessDenied;
            }
            if (self.expose_name) |old_en| self.allocator.free(old_en);
            self.expose_name = try self.allocator.dupe(u8, svc);
            if (ex.local_socket) |sock_path| {
                const canon = try resolveSafeUnixTarget(self.allocator, sock_path);
                defer self.allocator.free(canon);
                const started = try startConnectUnixNonblock(self.allocator, canon);
                self.local_fd = started.fd;
                if (started.in_progress) {
                    self.connect_started_ms = compat.monoMs();
                    self.state = .connecting;
                    return;
                }
            } else if (ex.local_port > 0) {
                const sin = posix.sockaddr.in{
                    .family = posix.AF.INET,
                    .port = std.mem.nativeToBig(u16, ex.local_port),
                    .addr = @bitCast([4]u8{ 127, 0, 0, 1 }),
                };
                const started = try startConnectTcpNonblock(sin);
                self.local_fd = started.fd;
                if (started.in_progress) {
                    self.connect_started_ms = compat.monoMs();
                    self.state = .connecting;
                    return;
                }
            } else {
                return error.ServiceNotExposed;
            }
        } else if (std.mem.eql(u8, kind, "unix")) {
            if (compat.getUid() == 0) return error.AccessDenied;
            if (!mgr.allowsInbound(peer_did, "proxy")) return error.AccessDenied;
            if (self.auth_cap) |old| self.allocator.free(old);
            self.auth_cap = try self.allocator.dupe(u8, "proxy");
            self.auth_fallback_proxy = false;
            const target = getStr(obj, "target") orelse return error.MissingTarget;
            const stripped = stripUnixPrefix(target);
            const canon = try resolveSafeUnixTarget(self.allocator, stripped);
            defer self.allocator.free(canon);
            // Force peers through `kind: "expose"` tag ACLs for any socket registered in knot.expose.
            for (mgr.config.exposes.items) |*ex| {
                if (ex.local_socket) |es| {
                    const exp_es = compat.expandTilde(self.allocator, es) catch continue;
                    defer self.allocator.free(exp_es);
                    if (isPathPrefixOrReal(self.allocator, canon, exp_es)) return error.AccessDenied;
                }
            }
            const started = try startConnectUnixNonblock(self.allocator, canon);
            self.local_fd = started.fd;
            if (started.in_progress) {
                self.connect_started_ms = compat.monoMs();
                self.state = .connecting;
                return;
            }
        } else if (std.mem.eql(u8, kind, "tcp")) {
            const tcp_auth = mgr.evaluateInboundWithContextForSession(self.session, "proxy");
            if (!tcp_auth.decision.allowed) return error.AccessDenied;
            const tcp_owned_admin = if (tcp_auth.peer) |p|
                (p.role == .admin and (tcp_auth.mesh == null or tcp_auth.mesh.?.owned))
            else
                false;
            if (self.auth_cap) |old| self.allocator.free(old);
            self.auth_cap = try self.allocator.dupe(u8, "proxy");
            self.auth_fallback_proxy = false;
            const target = getStr(obj, "target") orelse return error.MissingTarget;
            const hp = try wire.parseHostPort(target, 80);
            // Require IPv4 literals or "localhost" to prevent blocking getaddrinfo() on the single-threaded event loop.
            const ip = if (std.mem.eql(u8, hp.host, "localhost"))
                [4]u8{ 127, 0, 0, 1 }
            else
                wire.parseIpv4Literal(hp.host) orelse return error.InvalidProxyTarget;
            const sin = posix.sockaddr.in{
                .family = posix.AF.INET,
                .port = std.mem.nativeToBig(u16, hp.port),
                .addr = @bitCast(ip),
            };
            if (isBlockedProxyIpv4(sin.addr)) return error.AccessDenied;
            // Force non-admin peers through `kind: "expose"` tag ACLs for tag-restricted local TCP ports in knot.expose.
            const is_self_ip = ip[0] == 127 or std.mem.eql(u8, &ip, &mgr.identity.overlay_ipv4) or isLocalInterfaceIpv4(self.allocator, ip);
            if (!tcp_owned_admin and (is_self_ip or isPrivateOrLinkIpv4(ip))) {
                for (mgr.config.exposes.items) |*ex| {
                    if (ex.local_port > 0 and ex.local_port == hp.port and ex.allow_tags.items.len > 0) return error.AccessDenied;
                }
            }
            const started = try startConnectTcpNonblock(sin);
            self.local_fd = started.fd;
            if (started.in_progress) {
                self.connect_started_ms = compat.monoMs();
                self.state = .connecting;
                return;
            }
        } else if (std.mem.eql(u8, kind, "reverse_listen")) {
            const rev_auth = mgr.evaluateInboundWithContextForSession(self.session, "proxy");
            if (!rev_auth.decision.allowed) return error.AccessDenied;
            const rev_owned_admin = if (rev_auth.peer) |p|
                (p.role == .admin and (rev_auth.mesh == null or rev_auth.mesh.?.owned))
            else
                false;
            if (self.auth_cap) |old| self.allocator.free(old);
            self.auth_cap = try self.allocator.dupe(u8, "proxy");
            self.auth_fallback_proxy = false;
            const pool = self.reverse_pool orelse return error.ReverseUnsupported;
            const proto = getStr(obj, "proto") orelse "tcp";
            const bind_s = getStr(obj, "bind") orelse return error.MissingBind;
            var listen_fd: posix.socket_t = -1;
            var unix_path: ?[]u8 = null;
            var unix_dirfd: posix.fd_t = -1;
            var unix_base: ?[]u8 = null;
            errdefer {
                if (listen_fd >= 0) compat.closeFd(listen_fd);
                if (unix_dirfd >= 0) {
                    if (unix_base) |ub| {
                        compat.unlinkAt(unix_dirfd, ub);
                        self.allocator.free(ub);
                    }
                    compat.closeFd(unix_dirfd);
                } else if (unix_base) |ub| {
                    self.allocator.free(ub);
                }
                if (unix_path) |up| self.allocator.free(up);
            }
            var bound_disp: []u8 = undefined;
            if (std.mem.eql(u8, proto, "unix")) {
                if (compat.getUid() == 0) return error.AccessDenied;
                const canon = try resolveSafeUnixTarget(self.allocator, stripUnixPrefix(bind_s));
                defer self.allocator.free(canon);
                const l = try bindUnixListenerRemote(self.allocator, canon);
                listen_fd = l.fd;
                unix_path = l.path;
                unix_dirfd = l.dirfd;
                unix_base = l.base;
                bound_disp = try std.fmt.allocPrint(self.allocator, "unix:{s}", .{l.path});
            } else if (std.mem.eql(u8, proto, "tcp")) {
                var bind_host: []const u8 = "127.0.0.1";
                var bind_port: u16 = 0;
                if (std.mem.indexOfScalar(u8, bind_s, ':') != null) {
                    const hp = try wire.parseHostPort(bind_s, 0);
                    bind_host = hp.host;
                    bind_port = hp.port;
                } else {
                    bind_port = try std.fmt.parseInt(u16, bind_s, 10);
                }
                const ip = if (std.mem.eql(u8, bind_host, "localhost"))
                    [4]u8{ 127, 0, 0, 1 }
                else
                    wire.parseIpv4Literal(bind_host) orelse return error.AccessDenied;
                if (ip[0] != 127) return error.AccessDenied;
                if (bind_port > 0 and bind_port < 1024 and !rev_owned_admin) return error.AccessDenied;
                var ip_buf: [20]u8 = undefined;
                const lit_host = try std.fmt.bufPrint(&ip_buf, "{d}.{d}.{d}.{d}", .{ ip[0], ip[1], ip[2], ip[3] });
                const l = try bindTcpListenerOpts(lit_host, bind_port, false);
                listen_fd = l.fd;
                bound_disp = try std.fmt.allocPrint(self.allocator, "{s}:{d}", .{ lit_host, l.port });
            } else {
                return error.InvalidProxyHeader;
            }
            defer self.allocator.free(bound_disp);
            const rl = try pool.add(self.session.peer_did, listen_fd, unix_path, unix_dirfd, unix_base);
            // Ownership of listen_fd and pinned Unix socket metadata transferred to ReverseListenerPool.
            listen_fd = -1;
            unix_path = null;
            unix_dirfd = -1;
            unix_base = null;
            rl.attached_stream = self;
            self.reverse_listener = rl;
            var resp: std.ArrayList(u8) = .empty;
            defer resp.deinit(self.allocator);
            try resp.appendSlice(self.allocator, "{\"ok\":true,\"listener_id\":");
            try wire.jsonEscapeAppend(self.allocator, &resp, &rl.listener_id);
            try resp.appendSlice(self.allocator, ",\"bound\":");
            try wire.jsonEscapeAppend(self.allocator, &resp, bound_disp);
            try resp.append(self.allocator, '}');
            try self.session.writeFrameNonblock(self.stream_id, resp.items);
            self.state = .reverse_control;
            return;
        } else if (std.mem.eql(u8, kind, "reverse_claim")) {
            if (!mgr.allowsInbound(peer_did, "proxy")) return error.AccessDenied;
            if (self.auth_cap) |old| self.allocator.free(old);
            self.auth_cap = try self.allocator.dupe(u8, "proxy");
            self.auth_fallback_proxy = false;
            const pool = self.reverse_pool orelse return error.ReverseUnsupported;
            const lid = getStr(obj, "listener_id") orelse return error.MissingListenerId;
            const cid = getStr(obj, "conn_id") orelse return error.MissingConnId;
            const claimed = pool.claim(self.session.peer_did, lid, cid) orelse return error.ConnNotFound;
            self.local_fd = claimed;
        } else {
            return error.InvalidProxyHeader;
        }

        try self.session.writeFrameNonblock(self.stream_id, "{\"ok\":true}");
        self.state = .streaming;
    }
};

pub const BoundTcpListener = struct { fd: posix.socket_t, port: u16 };

pub fn bindTcpListener(host: []const u8, port: u16) !BoundTcpListener {
    return bindTcpListenerOpts(host, port, true);
}

pub fn bindTcpListenerOpts(host: []const u8, port: u16, reuse_addr: bool) !BoundTcpListener {
    const rc = linux.socket(posix.AF.INET, posix.SOCK.STREAM | posix.SOCK.CLOEXEC | posix.SOCK.NONBLOCK, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SocketFailed;
    const fd: posix.socket_t = @intCast(rc);
    errdefer compat.closeFd(fd);

    if (reuse_addr) {
        var reuse: c_int = 1;
        _ = linux.setsockopt(fd, posix.SOL.SOCKET, posix.SO.REUSEADDR, std.mem.asBytes(&reuse).ptr, @sizeOf(c_int));
    }

    const sin = try wire.parseIpv4Sockaddr(host, port);
    if (linux.errno(linux.bind(fd, @ptrCast(&sin), @sizeOf(posix.sockaddr.in))) != .SUCCESS) return error.BindFailed;
    if (linux.errno(linux.listen(fd, 64)) != .SUCCESS) return error.ListenFailed;

    var actual: posix.sockaddr.storage = std.mem.zeroes(posix.sockaddr.storage);
    var actual_len: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
    if (linux.errno(linux.getsockname(fd, @ptrCast(&actual), &actual_len)) != .SUCCESS) return error.GetsocknameFailed;
    const asin: *const posix.sockaddr.in = @ptrCast(@alignCast(&actual));
    return .{ .fd = fd, .port = std.mem.bigToNative(u16, asin.port) };
}

fn isSharedDir(p: []const u8) bool {
    return std.mem.eql(u8, p, "/tmp") or std.mem.eql(u8, p, "/var/tmp") or std.mem.eql(u8, p, "/dev/shm") or std.mem.eql(u8, p, "/run") or std.mem.eql(u8, p, "/");
}

var g_umask_lock = std.atomic.Value(bool).init(false);

fn bindUnixLocked(fd: posix.socket_t, addr: *const posix.sockaddr.un) linux.E {
    while (g_umask_lock.cmpxchgWeak(false, true, .acquire, .monotonic) != null) {}
    defer g_umask_lock.store(false, .release);
    const old_mask = compat.setUmask(0o077);
    const rc = linux.bind(fd, @ptrCast(addr), @sizeOf(posix.sockaddr.un));
    _ = compat.setUmask(old_mask);
    return linux.errno(rc);
}

pub fn bindUnixListener(allocator: std.mem.Allocator, raw_path: []const u8) !struct { fd: posix.socket_t, path: []u8 } {
    const path = try compat.expandTilde(allocator, stripUnixPrefix(raw_path));
    errdefer allocator.free(path);

    if (std.fs.path.dirname(path)) |parent| {
        try compat.mkdirp(parent);
        const st = compat.lstatPath(parent) orelse return error.InvalidRuntimeDir;
        if (!st.isDir() or st.isLink()) return error.InvalidRuntimeDir;
        if (!isSharedDir(parent)) {
            const my_uid = compat.getUid();
            if (st.uid != my_uid) return error.InvalidRuntimeDir;
        }
    }
    if (compat.lstatPath(path)) |existing| {
        if (!existing.isSock()) return error.InvalidPath;
        compat.deleteFile(path);
    }

    const rc = linux.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.CLOEXEC | posix.SOCK.NONBLOCK, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SocketFailed;
    const fd: posix.socket_t = @intCast(rc);
    errdefer compat.closeFd(fd);

    var addr = try makeUnixAddr(path);
    if (bindUnixLocked(fd, &addr) != .SUCCESS) return error.BindFailed;
    errdefer compat.deleteFile(path);
    try compat.chmodStrict(path, 0o600);
    if (linux.errno(linux.listen(fd, 64)) != .SUCCESS) return error.ListenFailed;

    return .{ .fd = fd, .path = path };
}

// Remote reverse_listen Unix bind: pins private parent dirfd without following symlinks and returns it for pinned cleanup.
fn bindUnixListenerRemote(allocator: std.mem.Allocator, canon_path: []const u8) !struct { fd: posix.socket_t, path: []u8, dirfd: posix.fd_t, base: []u8 } {
    var pinned = compat.pinParentDirNoFollow(allocator, canon_path) catch return error.AccessDenied;
    errdefer pinned.deinit(allocator);
    if (isSharedDir(pinned.canon_dir)) return error.AccessDenied;
    const pst = compat.fstatFd(pinned.dirfd) orelse return error.InvalidRuntimeDir;
    if (!pst.isDir() or pst.uid != compat.getUid()) return error.AccessDenied;
    const verified_path = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ std.mem.trimEnd(u8, pinned.canon_dir, "/"), pinned.base });
    errdefer allocator.free(verified_path);
    if (isForbiddenUnixPath(allocator, verified_path) or link.isProtectedKnotPath(allocator, verified_path)) return error.AccessDenied;
    if (compat.lstatPath(verified_path) != null) return error.PathExists;

    const rc = linux.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.CLOEXEC | posix.SOCK.NONBLOCK, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SocketFailed;
    const fd: posix.socket_t = @intCast(rc);
    errdefer compat.closeFd(fd);

    var addr = try makeUnixAddr(verified_path);
    if (bindUnixLocked(fd, &addr) != .SUCCESS) return error.BindFailed;
    errdefer compat.unlinkAt(pinned.dirfd, pinned.base);
    try compat.fchmodAtStrict(pinned.dirfd, pinned.base, 0o600);
    if (linux.errno(linux.listen(fd, 64)) != .SUCCESS) return error.ListenFailed;

    const dirfd = pinned.dirfd;
    const base = pinned.base;
    allocator.free(pinned.canon_dir);
    return .{ .fd = fd, .path = verified_path, .dirfd = dirfd, .base = base };
}

pub fn acceptNonblock(listen_fd: posix.socket_t) ?posix.socket_t {
    var addr: posix.sockaddr.storage = undefined;
    var addr_len: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
    const rc = linux.accept4(listen_fd, @ptrCast(&addr), &addr_len, posix.SOCK.CLOEXEC | posix.SOCK.NONBLOCK);
    if (linux.errno(rc) != .SUCCESS) return null;
    return @intCast(rc);
}

pub fn acceptTcpNonblock(listen_fd: posix.socket_t) ?posix.socket_t {
    return acceptNonblock(listen_fd);
}

pub fn isBlockedProxyIpv4(addr_be: u32) bool {
    const ip: [4]u8 = @bitCast(addr_be);
    // Block cloud metadata / link-local (169.254.0.0/16, 100.100.100.200, 192.0.0.0/24), unspecified (0/8), and multicast/broadcast.
    if (ip[0] == 169 and ip[1] == 254) return true;
    if (ip[0] == 100 and ip[1] == 100 and ip[2] == 100 and ip[3] == 200) return true;
    if (ip[0] == 192 and ip[1] == 0 and ip[2] == 0) return true;
    if (ip[0] == 0 or ip[0] >= 224) return true;
    return false;
}

fn isPrivateOrLinkIpv4(ip: [4]u8) bool {
    if (ip[0] == 10) return true;
    if (ip[0] == 172 and (ip[1] >= 16 and ip[1] <= 31)) return true;
    if (ip[0] == 192 and ip[1] == 168) return true;
    if (ip[0] == 100 and (ip[1] & 0xC0) == 64) return true;
    return false;
}

fn isLocalInterfaceIpv4(allocator: std.mem.Allocator, ip: [4]u8) bool {
    const ifaces = libdice.discover_local_interfaces(allocator, 0, .{}) catch return false;
    defer allocator.free(ifaces);
    for (ifaces) |iface| {
        switch (iface.address) {
            .ipv4 => |v4| if (std.mem.eql(u8, &v4.ip, &ip)) return true,
            else => {},
        }
    }
    return false;
}

fn isPathPrefix(path: []const u8, root: []const u8) bool {
    const clean = std.mem.trimEnd(u8, root, "/");
    if (clean.len == 0) return false;
    if (std.mem.eql(u8, path, clean)) return true;
    return path.len > clean.len and std.mem.startsWith(u8, path, clean) and path[clean.len] == '/';
}

fn isPathPrefixOrReal(allocator: std.mem.Allocator, path: []const u8, root: []const u8) bool {
    if (isPathPrefix(path, root)) return true;
    if (compat.realpathAlloc(allocator, root)) |real_root| {
        defer allocator.free(real_root);
        if (isPathPrefix(path, real_root)) return true;
    }
    return false;
}

fn isForbiddenRuntimeSubpath(sub: []const u8) bool {
    return isPathPrefix(sub, "/knot") or
        std.mem.eql(u8, sub, "/bus") or
        isPathPrefix(sub, "/keyring") or
        isPathPrefix(sub, "/gcr") or
        isPathPrefix(sub, "/hypr") or
        isPathPrefix(sub, "/hexe") or
        isPathPrefix(sub, "/pulse") or
        isPathPrefix(sub, "/at-spi") or
        isPathPrefix(sub, "/podman") or
        isPathPrefix(sub, "/systemd") or
        isPathPrefix(sub, "/gnupg") or
        std.mem.eql(u8, sub, "/docker.sock") or
        std.mem.startsWith(u8, sub, "/sway-ipc") or
        std.mem.startsWith(u8, sub, "/pipewire-") or
        std.mem.startsWith(u8, sub, "/wayland-") or
        std.mem.startsWith(u8, sub, "/tmux-") or
        std.mem.startsWith(u8, sub, "/nvim.") or
        std.mem.startsWith(u8, sub, "/emacs") or
        std.mem.startsWith(u8, sub, "/kitty") or
        std.mem.startsWith(u8, sub, "/wezterm");
}

fn isForbiddenUnixPath(allocator: std.mem.Allocator, path: []const u8) bool {
    if (link.isSensitiveSystemOrCredPath(allocator, path)) return true;
    if (std.mem.endsWith(u8, path, "/knot.sock") or std.mem.eql(u8, path, "knot.sock")) return true;
    if (isPathPrefix(path, "/run/knot") or std.mem.indexOf(u8, path, "/run/knot/") != null) return true;
    if (std.mem.indexOf(u8, path, "/knot/knot.sock") != null) return true;
    if (std.mem.indexOf(u8, path, "/.ssh/") != null or std.mem.endsWith(u8, path, "/.ssh")) return true;
    var tmp_rt_buf: [48]u8 = undefined;
    if (std.fmt.bufPrint(&tmp_rt_buf, "/tmp/knot-{d}", .{compat.getUid()})) |tmp_rt| {
        if (isPathPrefix(path, tmp_rt)) return true;
    } else |_| {}
    const sys_socks = [_][]const u8{
        "/var/run/docker.sock",     "/run/docker.sock",
        "/run/docker",              "/var/run/docker",
        "/run/snapd.socket",        "/run/tailscale",
        "/run/containerd",          "/var/run/containerd",
        "/run/podman",              "/var/run/podman",
        "/run/libvirt",             "/var/run/libvirt",
        "/run/lxd",                 "/var/lib/lxd",
        "/run/incus",               "/var/lib/incus",
        "/run/crio",                "/var/run/crio",
        "/run/k3s",                 "/run/systemd",
        "/var/run/systemd",         "/run/dbus",
        "/var/run/dbus",            "/run/postgresql",
        "/var/run/postgresql",      "/run/mysqld",
        "/var/run/mysqld",          "/run/redis",
        "/var/run/redis",           "/run/supervisor.sock",
        "/var/run/supervisor.sock", "/run/cups",
        "/var/run/cups",            "/run/php",
        "/var/run/php",             "/proc",
        "/sys",                     "/tmp/.X11-unix",
    };
    for (sys_socks) |sp| {
        if (isPathPrefix(path, sp)) return true;
    }
    if (std.mem.startsWith(u8, path, "/tmp/tmux-") or
        std.mem.startsWith(u8, path, "/tmp/ssh-") or
        std.mem.startsWith(u8, path, "/tmp/screen-") or
        std.mem.startsWith(u8, path, "/tmp/nvim"))
    {
        return true;
    }
    const base = std.fs.path.basename(path);
    if (std.mem.startsWith(u8, base, "S.gpg-agent") or
        std.mem.startsWith(u8, base, "gpg-agent") or
        std.mem.startsWith(u8, base, "ssh-agent") or
        std.mem.startsWith(u8, base, "openssh_agent") or
        std.mem.startsWith(u8, base, "p11-kit") or
        std.mem.startsWith(u8, base, "wayland-") or
        std.mem.startsWith(u8, base, "kitty") or
        std.mem.startsWith(u8, base, "wezterm") or
        std.mem.startsWith(u8, base, "nvim."))
    {
        return true;
    }
    if (std.mem.startsWith(u8, path, "/run/user/")) {
        const rest = path["/run/user/".len..];
        if (std.mem.indexOfScalar(u8, rest, '/')) |slash| {
            if (isForbiddenRuntimeSubpath(rest[slash..])) return true;
        }
    }
    if (compat.getenv("KNOT_RUNTIME_DIR")) |rd| {
        if (rd.len > 0 and isPathPrefixOrReal(allocator, path, rd)) return true;
    }
    if (compat.getenv("KNOT_SOCKET")) |ks| {
        if (ks.len > 0 and isPathPrefixOrReal(allocator, path, ks)) return true;
    }
    if (compat.getenv("SSH_AUTH_SOCK")) |sa| {
        if (sa.len > 0 and isPathPrefixOrReal(allocator, path, sa)) return true;
    }
    if (compat.getenv("XDG_RUNTIME_DIR")) |xr| {
        const clean_xr = std.mem.trimEnd(u8, xr, "/");
        if (clean_xr.len > 0 and isPathPrefix(path, clean_xr)) {
            if (isForbiddenRuntimeSubpath(path[clean_xr.len..])) return true;
        }
        if (clean_xr.len > 0) {
            if (compat.realpathAlloc(allocator, clean_xr)) |rxr| {
                defer allocator.free(rxr);
                const clean_rxr = std.mem.trimEnd(u8, rxr, "/");
                if (clean_rxr.len > 0 and isPathPrefix(path, clean_rxr)) {
                    if (isForbiddenRuntimeSubpath(path[clean_rxr.len..])) return true;
                }
            }
        }
    }
    return false;
}

pub fn resolveSafeUnixTarget(allocator: std.mem.Allocator, raw_path: []const u8) ![]u8 {
    if (raw_path.len == 0 or std.mem.indexOfScalar(u8, raw_path, 0) != null) return error.AccessDenied;
    const expanded = compat.expandTilde(allocator, raw_path) catch return error.AccessDenied;
    defer allocator.free(expanded);
    if (isForbiddenUnixPath(allocator, expanded) or link.isProtectedKnotPath(allocator, expanded)) return error.AccessDenied;
    if (compat.lstatPath(expanded)) |lst| {
        if (lst.isLink()) return error.AccessDenied;
    }
    const canon = link.canonicalizePathWithAncestor(allocator, expanded) catch return error.AccessDenied;
    errdefer allocator.free(canon);
    if (isForbiddenUnixPath(allocator, canon) or link.isProtectedKnotPath(allocator, canon)) return error.AccessDenied;
    if (compat.lstatPath(canon)) |lst| {
        if (lst.isLink()) return error.AccessDenied;
    }
    return canon;
}

pub fn isForbiddenUnixTarget(allocator: std.mem.Allocator, raw_path: []const u8) bool {
    const canon = resolveSafeUnixTarget(allocator, raw_path) catch return true;
    allocator.free(canon);
    return false;
}

pub fn startConnectTcpNonblock(sin: posix.sockaddr.in) !struct { fd: posix.socket_t, in_progress: bool } {
    const rc = linux.socket(posix.AF.INET, posix.SOCK.STREAM | posix.SOCK.CLOEXEC | posix.SOCK.NONBLOCK, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SocketFailed;
    const fd: posix.socket_t = @intCast(rc);
    errdefer compat.closeFd(fd);

    const crc = linux.connect(fd, @ptrCast(&sin), @sizeOf(posix.sockaddr.in));
    const err = linux.errno(crc);
    if (err == .SUCCESS) return .{ .fd = fd, .in_progress = false };
    if (err == .INPROGRESS) return .{ .fd = fd, .in_progress = true };
    return error.ConnectFailed;
}

pub fn startConnectUnixNonblock(allocator: std.mem.Allocator, raw_path: []const u8) !struct { fd: posix.socket_t, in_progress: bool } {
    const path = try compat.expandTilde(allocator, stripUnixPrefix(raw_path));
    defer allocator.free(path);
    var pinned = compat.pinParentDirNoFollow(allocator, path) catch return error.AccessDenied;
    defer pinned.deinit(allocator);
    const verified = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ std.mem.trimEnd(u8, pinned.canon_dir, "/"), pinned.base });
    defer allocator.free(verified);
    if (isForbiddenUnixPath(allocator, verified) or link.isProtectedKnotPath(allocator, verified)) return error.AccessDenied;

    const pfd = compat.openAtNoFollow(pinned.dirfd, pinned.base, .{ .PATH = true }, 0) catch return error.ConnectFailed;
    defer compat.closeFd(pfd);
    const st = compat.fstatFd(pfd) orelse return error.ConnectFailed;
    if (!st.isSock()) return error.AccessDenied;

    var fd_path_buf: [64]u8 = undefined;
    const fd_path = std.fmt.bufPrint(&fd_path_buf, "/proc/self/fd/{d}", .{pfd}) catch return error.PathTooLong;

    const rc = linux.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.CLOEXEC | posix.SOCK.NONBLOCK, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SocketFailed;
    const fd: posix.socket_t = @intCast(rc);
    errdefer compat.closeFd(fd);

    var addr = try makeUnixAddr(fd_path);
    const crc = linux.connect(fd, @ptrCast(&addr), @sizeOf(posix.sockaddr.un));
    const err = linux.errno(crc);
    if (err == .SUCCESS) return .{ .fd = fd, .in_progress = false };
    if (err == .INPROGRESS) return .{ .fd = fd, .in_progress = true };
    return error.ConnectFailed;
}

fn connectTcpSockaddr(sin: posix.sockaddr.in) !posix.socket_t {
    const rc = linux.socket(posix.AF.INET, posix.SOCK.STREAM | posix.SOCK.CLOEXEC | posix.SOCK.NONBLOCK, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SocketFailed;
    const fd: posix.socket_t = @intCast(rc);
    errdefer compat.closeFd(fd);

    const crc = linux.connect(fd, @ptrCast(&sin), @sizeOf(posix.sockaddr.in));
    const err = linux.errno(crc);
    if (err != .SUCCESS) {
        if (err != .INPROGRESS) return error.ConnectFailed;
        var fds = [_]posix.pollfd{.{ .fd = fd, .events = posix.POLL.OUT, .revents = 0 }};
        const prc = linux.poll(&fds, 1, 500);
        if (linux.errno(prc) != .SUCCESS or prc <= 0) return error.ConnectFailed;
        var so_err: c_int = 0;
        var optlen: posix.socklen_t = @sizeOf(c_int);
        const grc = linux.getsockopt(fd, posix.SOL.SOCKET, posix.SO.ERROR, std.mem.asBytes(&so_err).ptr, &optlen);
        if (linux.errno(grc) != .SUCCESS or so_err != 0) return error.ConnectFailed;
    }
    return fd;
}

pub fn connectTcpIpv4(host: []const u8, port: u16) !posix.socket_t {
    const sin = try wire.parseIpv4Sockaddr(host, port);
    return connectTcpSockaddr(sin);
}

pub fn connectUnixSocket(allocator: std.mem.Allocator, raw_path: []const u8) !posix.socket_t {
    const path = try compat.expandTilde(allocator, stripUnixPrefix(raw_path));
    defer allocator.free(path);

    const rc = linux.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.CLOEXEC | posix.SOCK.NONBLOCK, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SocketFailed;
    const fd: posix.socket_t = @intCast(rc);
    errdefer compat.closeFd(fd);

    var addr = try makeUnixAddr(path);
    const crc = linux.connect(fd, @ptrCast(&addr), @sizeOf(posix.sockaddr.un));
    const err = linux.errno(crc);
    if (err != .SUCCESS and err != .INPROGRESS) {
        return error.ConnectFailed;
    }
    if (err == .INPROGRESS) {
        var fds = [_]posix.pollfd{.{ .fd = fd, .events = posix.POLL.OUT, .revents = 0 }};
        const prc = linux.poll(&fds, 1, 500);
        if (linux.errno(prc) != .SUCCESS or prc <= 0) return error.ConnectFailed;
        var so_err: c_int = 0;
        var optlen: posix.socklen_t = @sizeOf(c_int);
        const grc = linux.getsockopt(fd, posix.SOL.SOCKET, posix.SO.ERROR, std.mem.asBytes(&so_err).ptr, &optlen);
        if (linux.errno(grc) != .SUCCESS or so_err != 0) return error.ConnectFailed;
    }
    return fd;
}

pub fn writeNonblockWithRetry(fd: posix.fd_t, data: []const u8) !void {
    var off: usize = 0;
    var retries: usize = 0;
    while (off < data.len) {
        const rc = linux.write(fd, data[off..].ptr, data.len - off);
        const e = linux.errno(rc);
        if (e == .INTR) continue;
        if (e == .AGAIN) {
            if (retries >= 3) return error.WriteFailed;
            retries += 1;
            var fds = [_]posix.pollfd{.{ .fd = fd, .events = posix.POLL.OUT, .revents = 0 }};
            _ = linux.poll(&fds, 1, 5);
            continue;
        }
        if (e != .SUCCESS or rc == 0) return error.WriteFailed;
        off += rc;
    }
}

fn makeUnixAddr(path: []const u8) !posix.sockaddr.un {
    var addr: posix.sockaddr.un = std.mem.zeroes(posix.sockaddr.un);
    addr.family = posix.AF.UNIX;
    if (path.len == 0 or path.len >= addr.path.len) return error.PathTooLong;
    if (std.mem.indexOfScalar(u8, path, 0) != null) return error.InvalidPath;
    @memcpy(addr.path[0..path.len], path);
    addr.path[path.len] = 0;
    return addr;
}

// Open a QUIC proxy stream (0x40) to a TCP host:port, Unix socket path, or exposed service.
pub fn openProxyStream(
    allocator: std.mem.Allocator,
    mgr: *peer_mgr.PeerManager,
    sess: *qs.PeerSession,
    kind: []const u8,
    target_or_service: []const u8,
    timeout_ms: u32,
) !u64 {
    const sid = try sess.transport.openStream();
    try sess.transport.sendOnStream(sid, &[_]u8{@backingInt(wire.StreamKind.proxy)});

    var hdr: std.ArrayList(u8) = .empty;
    defer hdr.deinit(allocator);
    try hdr.appendSlice(allocator, "{\"kind\":");
    try wire.jsonEscapeAppend(allocator, &hdr, kind);
    if (std.mem.eql(u8, kind, "expose")) {
        try hdr.appendSlice(allocator, ",\"service\":");
    } else {
        try hdr.appendSlice(allocator, ",\"target\":");
    }
    try wire.jsonEscapeAppend(allocator, &hdr, target_or_service);
    try hdr.append(allocator, '}');
    try wire.writeFrameQuic(&sess.transport, sid, hdr.items);

    const cid_key = wire.cidKey(sess.local_cid);
    const resp = try readExactQuicFrame(allocator, mgr, cid_key, sid, 64 * 1024, timeout_ms);
    defer allocator.free(resp);
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, resp, .{});
    defer parsed.deinit();
    if (parsed.value == .object) {
        if (parsed.value.object.get("ok")) |ok| {
            if (ok == .bool and ok.bool) return sid;
        }
    }
    return error.ProxyRejected;
}

fn flushInlineBuf(fd: posix.fd_t, buf: []u8, len: *usize) bool {
    var rounds: usize = 0;
    while (len.* > 0 and rounds < 8) : (rounds += 1) {
        const rc = linux.write(fd, buf.ptr, len.*);
        const e = linux.errno(rc);
        if (e == .AGAIN or e == .INTR) return true;
        if (e != .SUCCESS or rc == 0) return false;
        const written: usize = @intCast(rc);
        if (written >= len.*) {
            len.* = 0;
            break;
        }
        const rem = len.* - written;
        std.mem.copyForwards(u8, buf[0..rem], buf[written..len.*]);
        len.* = rem;
    }
    return true;
}

pub const QuicBridge = struct {
    const HALF_CLOSE_TIMEOUT_MS: i64 = 10_000;
    const IDLE_TIMEOUT_MS: i64 = 300_000;

    local_fd: posix.socket_t,
    sid: u64,
    local_eof: bool = false,
    quic_eof: bool = false,
    local_shutdown_sent: bool = false,
    half_closed_ms: i64 = 0,
    last_active_ms: i64 = 0,
    pending_to_local: [16384]u8 = undefined,
    pending_to_local_len: usize = 0,

    pub fn pumpOnce(self: *QuicBridge, sess: *qs.PeerSession) bool {
        const now = compat.monoMs();
        if (self.last_active_ms == 0) self.last_active_ms = now;
        if ((self.half_closed_ms > 0 and (now - self.last_active_ms) > HALF_CLOSE_TIMEOUT_MS) or
            (now - self.last_active_ms) > IDLE_TIMEOUT_MS)
        {
            sess.transport.closeStream(self.sid) catch {};
            return false;
        }
        if (self.pending_to_local_len > 0) {
            const before = self.pending_to_local_len;
            if (!flushInlineBuf(self.local_fd, &self.pending_to_local, &self.pending_to_local_len)) {
                sess.transport.closeStream(self.sid) catch {};
                return false;
            }
            if (self.pending_to_local_len < before) self.last_active_ms = now;
        }

        var tmp: [16384]u8 = undefined;
        if (!self.local_eof) {
            var rounds: usize = 0;
            while (rounds < 16) : (rounds += 1) {
                const avail = sess.streamWritableBytes(self.sid);
                if (avail == 0) break;
                const cap = @min(tmp.len, avail);
                const rc = linux.read(self.local_fd, &tmp, cap);
                const e = linux.errno(rc);
                if (e == .AGAIN or e == .INTR) break;
                if (e != .SUCCESS or rc == 0) {
                    self.local_eof = true;
                    if (self.half_closed_ms == 0) self.half_closed_ms = now;
                    sess.transport.closeStream(self.sid) catch {};
                    break;
                }
                self.last_active_ms = now;
                sess.sendOnStreamNonblock(self.sid, tmp[0..rc]) catch {
                    sess.transport.closeStream(self.sid) catch {};
                    return false;
                };
            }
        }
        if (!self.quic_eof and self.pending_to_local_len == 0) {
            var rounds: usize = 0;
            while (rounds < 16 and self.pending_to_local_len == 0) : (rounds += 1) {
                const n = sess.transport.receiveFromStream(self.sid, &self.pending_to_local) catch |err| {
                    if (err == error.StreamClosed or err == error.StreamNotFound) {
                        self.quic_eof = true;
                        if (self.half_closed_ms == 0) self.half_closed_ms = now;
                    }
                    break;
                };
                if (n == 0) break;
                self.last_active_ms = now;
                self.pending_to_local_len = n;
                if (!flushInlineBuf(self.local_fd, &self.pending_to_local, &self.pending_to_local_len)) {
                    sess.transport.closeStream(self.sid) catch {};
                    return false;
                }
            }
        }
        if (self.quic_eof and self.pending_to_local_len == 0 and !self.local_shutdown_sent) {
            _ = linux.shutdown(self.local_fd, posix.SHUT.WR);
            self.local_shutdown_sent = true;
        }
        return !(self.local_eof and self.quic_eof and self.pending_to_local_len == 0);
    }
};

pub const FdBridge = struct {
    local_fd: posix.socket_t,
    stream_fd: posix.socket_t,
    local_eof: bool = false,
    stream_eof: bool = false,
    local_shutdown_sent: bool = false,
    stream_shutdown_sent: bool = false,
    pending_to_stream: [16384]u8 = undefined,
    pending_to_stream_len: usize = 0,
    pending_to_local: [16384]u8 = undefined,
    pending_to_local_len: usize = 0,

    pub fn pumpOnce(self: *FdBridge) bool {
        if (self.pending_to_stream_len > 0) {
            if (!flushInlineBuf(self.stream_fd, &self.pending_to_stream, &self.pending_to_stream_len)) return false;
        }
        if (self.pending_to_local_len > 0) {
            if (!flushInlineBuf(self.local_fd, &self.pending_to_local, &self.pending_to_local_len)) return false;
        }
        if (!self.local_eof and self.pending_to_stream_len == 0) {
            var rounds: usize = 0;
            while (rounds < 16 and self.pending_to_stream_len == 0) : (rounds += 1) {
                const rc = linux.read(self.local_fd, &self.pending_to_stream, self.pending_to_stream.len);
                const e = linux.errno(rc);
                if (e == .AGAIN or e == .INTR) break;
                if (e != .SUCCESS or rc == 0) {
                    self.local_eof = true;
                    break;
                }
                self.pending_to_stream_len = rc;
                if (!flushInlineBuf(self.stream_fd, &self.pending_to_stream, &self.pending_to_stream_len)) return false;
            }
        }
        if (self.local_eof and self.pending_to_stream_len == 0 and !self.stream_shutdown_sent) {
            _ = linux.shutdown(self.stream_fd, posix.SHUT.WR);
            self.stream_shutdown_sent = true;
        }
        if (!self.stream_eof and self.pending_to_local_len == 0) {
            var rounds: usize = 0;
            while (rounds < 16 and self.pending_to_local_len == 0) : (rounds += 1) {
                const rc = linux.read(self.stream_fd, &self.pending_to_local, self.pending_to_local.len);
                const e = linux.errno(rc);
                if (e == .AGAIN or e == .INTR) break;
                if (e != .SUCCESS or rc == 0) {
                    self.stream_eof = true;
                    break;
                }
                self.pending_to_local_len = rc;
                if (!flushInlineBuf(self.local_fd, &self.pending_to_local, &self.pending_to_local_len)) return false;
            }
        }
        if (self.stream_eof and self.pending_to_local_len == 0 and !self.local_shutdown_sent) {
            _ = linux.shutdown(self.local_fd, posix.SHUT.WR);
            self.local_shutdown_sent = true;
        }
        return !(self.local_eof and self.stream_eof and self.pending_to_stream_len == 0 and self.pending_to_local_len == 0);
    }
};

// Bridge one local socket full-duplex to an open QUIC proxy stream (0x40).
pub fn pumpTcpAndQuicOnce(tcp_fd: posix.socket_t, sess: *qs.PeerSession, sid: u64) bool {
    var b = QuicBridge{ .local_fd = tcp_fd, .sid = sid };
    const alive = b.pumpOnce(sess);
    return alive and !b.local_eof and !b.quic_eof;
}

// Send an L4 UDP proxy datagram (0x02 + flow_id + payload) over QUIC DATAGRAMs.
pub fn sendUdpProxyDatagram(allocator: std.mem.Allocator, sess: *qs.PeerSession, flow_id: u32, payload: []const u8) !void {
    const buf = try allocator.alloc(u8, 5 + payload.len);
    defer allocator.free(buf);
    buf[0] = @backingInt(wire.DatagramKind.udp_proxy);
    std.mem.writeInt(u32, buf[1..5], flow_id, .big);
    @memcpy(buf[5..], payload);
    try sess.transport.sendDatagram(buf);
}

pub const ReverseListenHandle = struct {
    listener_id: []u8,
    bound: []u8,

    pub fn deinit(self: *ReverseListenHandle, allocator: std.mem.Allocator) void {
        allocator.free(self.listener_id);
        allocator.free(self.bound);
    }
};

pub fn connectLocalTarget(allocator: std.mem.Allocator, target: RemoteTarget) !posix.socket_t {
    if (std.mem.eql(u8, target.kind, "unix")) {
        return connectUnixSocket(allocator, target.target);
    }
    const hp = try wire.parseHostPort(target.target, 80);
    return connectTcpIpv4(hp.host, hp.port);
}

pub fn openReverseListenOverFd(
    allocator: std.mem.Allocator,
    stream_fd: posix.socket_t,
    remote_bind: Endpoint,
) !ReverseListenHandle {
    var hdr: std.ArrayList(u8) = .empty;
    defer hdr.deinit(allocator);
    try hdr.appendSlice(allocator, "{\"kind\":\"reverse_listen\",\"proto\":");
    switch (remote_bind) {
        .tcp => |t| {
            try hdr.appendSlice(allocator, "\"tcp\",\"bind\":");
            const b = try std.fmt.allocPrint(allocator, "{s}:{d}", .{ t.host, t.port });
            defer allocator.free(b);
            try wire.jsonEscapeAppend(allocator, &hdr, b);
        },
        .unix => |u| {
            try hdr.appendSlice(allocator, "\"unix\",\"bind\":");
            try wire.jsonEscapeAppend(allocator, &hdr, u);
        },
    }
    try hdr.append(allocator, '}');
    try wire.writeFrameFd(stream_fd, hdr.items);

    const resp = try wire.readFrameFdTimeout(allocator, stream_fd, 64 * 1024, 5000, null);
    defer allocator.free(resp);
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, resp, .{});
    defer parsed.deinit();
    if (parsed.value != .object) return error.ProxyRejected;
    const obj = parsed.value.object;
    if (obj.get("ok")) |ok| {
        if (ok != .bool or !ok.bool) return error.ProxyRejected;
    } else return error.ProxyRejected;
    const lid = getStr(obj, "listener_id") orelse return error.ProxyRejected;
    const bound = getStr(obj, "bound") orelse "";
    const safe_bound = try compat.sanitizeTerminalSlice(allocator, bound, 256);
    errdefer allocator.free(safe_bound);
    setNonBlock(stream_fd);
    return .{
        .listener_id = try allocator.dupe(u8, lid),
        .bound = safe_bound,
    };
}

pub fn claimReverseOverFd(
    allocator: std.mem.Allocator,
    stream_fd: posix.socket_t,
    listener_id: []const u8,
    conn_id: []const u8,
) !void {
    var hdr: std.ArrayList(u8) = .empty;
    defer hdr.deinit(allocator);
    try hdr.appendSlice(allocator, "{\"kind\":\"reverse_claim\",\"listener_id\":");
    try wire.jsonEscapeAppend(allocator, &hdr, listener_id);
    try hdr.appendSlice(allocator, ",\"conn_id\":");
    try wire.jsonEscapeAppend(allocator, &hdr, conn_id);
    try hdr.append(allocator, '}');
    try wire.writeFrameFd(stream_fd, hdr.items);

    const resp = try wire.readFrameFdTimeout(allocator, stream_fd, 64 * 1024, 5000, null);
    defer allocator.free(resp);
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, resp, .{});
    defer parsed.deinit();
    if (parsed.value == .object) {
        if (parsed.value.object.get("ok")) |ok| {
            if (ok == .bool and ok.bool) {
                setNonBlock(stream_fd);
                return;
            }
        }
    }
    return error.ProxyRejected;
}

pub fn openReverseListenStream(
    allocator: std.mem.Allocator,
    mgr: *peer_mgr.PeerManager,
    sess: *qs.PeerSession,
    remote_bind: Endpoint,
    timeout_ms: u32,
) !struct { sid: u64, handle: ReverseListenHandle } {
    const sid = try sess.transport.openStream();
    try sess.transport.sendOnStream(sid, &[_]u8{@backingInt(wire.StreamKind.proxy)});

    var hdr: std.ArrayList(u8) = .empty;
    defer hdr.deinit(allocator);
    try hdr.appendSlice(allocator, "{\"kind\":\"reverse_listen\",\"proto\":");
    switch (remote_bind) {
        .tcp => |t| {
            try hdr.appendSlice(allocator, "\"tcp\",\"bind\":");
            const b = try std.fmt.allocPrint(allocator, "{s}:{d}", .{ t.host, t.port });
            defer allocator.free(b);
            try wire.jsonEscapeAppend(allocator, &hdr, b);
        },
        .unix => |u| {
            try hdr.appendSlice(allocator, "\"unix\",\"bind\":");
            try wire.jsonEscapeAppend(allocator, &hdr, u);
        },
    }
    try hdr.append(allocator, '}');
    try wire.writeFrameQuic(&sess.transport, sid, hdr.items);

    const cid_key = wire.cidKey(sess.local_cid);
    const resp = try readExactQuicFrame(allocator, mgr, cid_key, sid, 64 * 1024, timeout_ms);
    defer allocator.free(resp);
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, resp, .{});
    defer parsed.deinit();
    if (parsed.value == .object) {
        const obj = parsed.value.object;
        if (obj.get("ok")) |ok| {
            if (ok == .bool and ok.bool) {
                const lid = getStr(obj, "listener_id") orelse return error.ProxyRejected;
                const bound = getStr(obj, "bound") orelse "";
                const safe_bound = try compat.sanitizeTerminalSlice(allocator, bound, 256);
                errdefer allocator.free(safe_bound);
                return .{
                    .sid = sid,
                    .handle = .{
                        .listener_id = try allocator.dupe(u8, lid),
                        .bound = safe_bound,
                    },
                };
            }
        }
    }
    return error.ProxyRejected;
}

fn readExactQuicFrame(
    allocator: std.mem.Allocator,
    mgr: *peer_mgr.PeerManager,
    cid_key: u64,
    sid: u64,
    max_bytes: usize,
    timeout_ms: u32,
) ![]u8 {
    var hdr: [4]u8 = undefined;
    var hdr_got: usize = 0;
    const deadline = compat.monoMs() + @as(i64, timeout_ms);
    while (hdr_got < 4) {
        if (compat.monoMs() >= deadline) return error.ProxyTimeout;
        try mgr.tick(5);
        const cur = mgr.sessions.get(cid_key) orelse return error.SessionClosed;
        const n = cur.transport.receiveFromStream(sid, hdr[hdr_got..]) catch |err| {
            if (err == error.StreamClosed or err == error.StreamNotFound) return error.SessionClosed;
            continue;
        };
        hdr_got += n;
    }
    const plen = std.mem.readInt(u32, &hdr, .big);
    if (plen > max_bytes) return error.ProxyRejected;
    const payload = try allocator.alloc(u8, plen);
    errdefer allocator.free(payload);
    var got: usize = 0;
    while (got < plen) {
        if (compat.monoMs() >= deadline) return error.ProxyTimeout;
        try mgr.tick(5);
        const cur = mgr.sessions.get(cid_key) orelse return error.SessionClosed;
        const n = cur.transport.receiveFromStream(sid, payload[got..]) catch |err| {
            if (err == error.StreamClosed or err == error.StreamNotFound) return error.SessionClosed;
            continue;
        };
        got += n;
    }
    return payload;
}

pub fn claimReverseStream(
    allocator: std.mem.Allocator,
    mgr: *peer_mgr.PeerManager,
    sess: *qs.PeerSession,
    listener_id: []const u8,
    conn_id: []const u8,
    timeout_ms: u32,
) !u64 {
    const sid = try sess.transport.openStream();
    try sess.transport.sendOnStream(sid, &[_]u8{@backingInt(wire.StreamKind.proxy)});

    var hdr: std.ArrayList(u8) = .empty;
    defer hdr.deinit(allocator);
    try hdr.appendSlice(allocator, "{\"kind\":\"reverse_claim\",\"listener_id\":");
    try wire.jsonEscapeAppend(allocator, &hdr, listener_id);
    try hdr.appendSlice(allocator, ",\"conn_id\":");
    try wire.jsonEscapeAppend(allocator, &hdr, conn_id);
    try hdr.append(allocator, '}');
    try wire.writeFrameQuic(&sess.transport, sid, hdr.items);

    const cid_key = wire.cidKey(sess.local_cid);
    const resp = try readExactQuicFrame(allocator, mgr, cid_key, sid, 64 * 1024, timeout_ms);
    defer allocator.free(resp);
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, resp, .{});
    defer parsed.deinit();
    if (parsed.value == .object) {
        if (parsed.value.object.get("ok")) |ok| {
            if (ok == .bool and ok.bool) return sid;
        }
    }
    return error.ProxyRejected;
}

pub fn parseAcceptConnId(allocator: std.mem.Allocator, raw: []const u8) ?[]u8 {
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, raw, .{}) catch return null;
    defer parsed.deinit();
    if (parsed.value != .object) return null;
    const ev = getStr(parsed.value.object, "event") orelse return null;
    if (!std.mem.eql(u8, ev, "accept")) return null;
    const cid = getStr(parsed.value.object, "conn_id") orelse return null;
    return allocator.dupe(u8, cid) catch null;
}

// Perform proxy stream header handshake over a daemon-bridged raw QUIC stream fd.
pub fn openProxyOverFd(
    allocator: std.mem.Allocator,
    stream_fd: posix.socket_t,
    kind: []const u8,
    target_or_service: []const u8,
) !void {
    var hdr: std.ArrayList(u8) = .empty;
    defer hdr.deinit(allocator);
    try hdr.appendSlice(allocator, "{\"kind\":");
    try wire.jsonEscapeAppend(allocator, &hdr, kind);
    if (std.mem.eql(u8, kind, "expose")) {
        try hdr.appendSlice(allocator, ",\"service\":");
    } else {
        try hdr.appendSlice(allocator, ",\"target\":");
    }
    try wire.jsonEscapeAppend(allocator, &hdr, target_or_service);
    try hdr.append(allocator, '}');
    try wire.writeFrameFd(stream_fd, hdr.items);

    const resp = try wire.readFrameFdTimeout(allocator, stream_fd, 64 * 1024, 5000, null);
    defer allocator.free(resp);
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, resp, .{});
    defer parsed.deinit();
    if (parsed.value == .object) {
        if (parsed.value.object.get("ok")) |ok| {
            if (ok == .bool and ok.bool) {
                setNonBlock(stream_fd);
                return;
            }
        }
    }
    return error.ProxyRejected;
}

// Bridge a local fd and a daemon-bridged QUIC stream fd full-duplex (non-blocking).
pub fn pumpFdPairOnce(tcp_fd: posix.socket_t, stream_fd: posix.socket_t) bool {
    var b = FdBridge{ .local_fd = tcp_fd, .stream_fd = stream_fd };
    const alive = b.pumpOnce();
    return alive and !b.local_eof and !b.stream_eof;
}

pub fn setNonBlock(fd: posix.fd_t) void {
    const cur = linux.fcntl(fd, posix.F.GETFL, @as(usize, 0));
    if (linux.errno(cur) == .SUCCESS) {
        _ = linux.fcntl(fd, posix.F.SETFL, cur | 0o4000);
    }
}

fn getStr(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = obj.get(key) orelse return null;
    if (v != .string) return null;
    return v.string;
}

test "parseTunnelSpec handles TCP, Unix sockets, mixed pairs, and expose targets" {
    const allocator = std.testing.allocator;

    var m1 = try parseTunnelSpec(allocator, "5432");
    defer m1.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 5432), m1.local.tcp.port);
    try std.testing.expectEqualStrings("tcp", m1.remote.kind);
    try std.testing.expectEqualStrings("127.0.0.1:5432", m1.remote.target);

    var m2 = try parseTunnelSpec(allocator, "8080:3000");
    defer m2.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 8080), m2.local.tcp.port);
    try std.testing.expectEqualStrings("127.0.0.1:3000", m2.remote.target);

    var m3 = try parseTunnelSpec(allocator, "unix:/tmp/local.sock:unix:/run/remote.sock");
    defer m3.deinit(allocator);
    try std.testing.expectEqualStrings("/tmp/local.sock", m3.local.unix);
    try std.testing.expectEqualStrings("unix", m3.remote.kind);
    try std.testing.expectEqualStrings("/run/remote.sock", m3.remote.target);

    var m4 = try parseTunnelSpec(allocator, "2375:unix:/var/run/docker.sock");
    defer m4.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 2375), m4.local.tcp.port);
    try std.testing.expectEqualStrings("unix", m4.remote.kind);
    try std.testing.expectEqualStrings("/var/run/docker.sock", m4.remote.target);

    var m5 = try parseTunnelSpec(allocator, "unix:/tmp/pg.sock:5432");
    defer m5.deinit(allocator);
    try std.testing.expectEqualStrings("/tmp/pg.sock", m5.local.unix);
    try std.testing.expectEqualStrings("tcp", m5.remote.kind);
    try std.testing.expectEqualStrings("127.0.0.1:5432", m5.remote.target);

    var m6 = try parseTunnelSpec(allocator, "/tmp/a.sock:/tmp/b.sock");
    defer m6.deinit(allocator);
    try std.testing.expectEqualStrings("/tmp/a.sock", m6.local.unix);
    try std.testing.expectEqualStrings("unix", m6.remote.kind);
    try std.testing.expectEqualStrings("/tmp/b.sock", m6.remote.target);

    var m7 = try parseTunnelSpec(allocator, "8080:expose:api");
    defer m7.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 8080), m7.local.tcp.port);
    try std.testing.expectEqualStrings("expose", m7.remote.kind);
    try std.testing.expectEqualStrings("api", m7.remote.target);
}

test "Unix domain socket proxy stream forwards bytes and half-closes cleanly over PQ QUIC" {
    const allocator = std.testing.allocator;
    const remote_sock = "/tmp/knot-test-remote-unix.sock";
    defer compat.deleteFile(remote_sock);

    const backend = try bindUnixListener(allocator, remote_sock);
    defer {
        compat.closeFd(backend.fd);
        allocator.free(backend.path);
    }

    var id_srv = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x71));
    defer id_srv.deinit();
    var id_cli = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0x72));
    defer id_cli.deinit();

    var cfg_srv = config_mod.Config{
        .allocator = allocator,
        .node_name = try allocator.dupe(u8, "srv"),
        .node_role = .admin,
        .listen = try allocator.dupe(u8, "127.0.0.1:0"),
        .vpn = .{
            .interface = try allocator.dupe(u8, "knot0"),
            .dns_domain = try allocator.dupe(u8, "knot"),
        },
    };
    defer cfg_srv.deinit();
    var cfg_cli = config_mod.Config{
        .allocator = allocator,
        .node_name = try allocator.dupe(u8, "cli"),
        .node_role = .admin,
        .listen = try allocator.dupe(u8, "127.0.0.1:0"),
        .vpn = .{
            .interface = try allocator.dupe(u8, "knot0"),
            .dns_domain = try allocator.dupe(u8, "knot"),
        },
    };
    defer cfg_cli.deinit();

    var roster_srv = try roster_mod.Roster.init(allocator, id_srv.did);
    defer roster_srv.deinit();
    var att_self = try roster_srv.issue(&id_srv, .{
        .action = .trust,
        .subject_did = id_srv.did,
        .subject_pq_pub = id_srv.pq_pub_bytes,
        .subject_name = "srv",
        .role = .admin,
    });
    att_self.deinit(allocator);
    var att = try roster_srv.issue(&id_srv, .{
        .action = .trust,
        .subject_did = id_cli.did,
        .subject_pq_pub = id_cli.pq_pub_bytes,
        .subject_name = "cli",
        .role = .admin,
    });
    att.deinit(allocator);

    var roster_cli = try roster_mod.Roster.init(allocator, id_cli.did);
    defer roster_cli.deinit();
    const rjson = try roster_srv.toJson(allocator);
    defer allocator.free(rjson);
    var mr = try roster_cli.mergeJson(rjson, true);
    for (mr.revoked_dids.items) |d| allocator.free(d);
    mr.revoked_dids.deinit(allocator);

    var inv_srv = invite_mod.InviteStore.init(allocator);
    defer inv_srv.deinit();
    var inv_cli = invite_mod.InviteStore.init(allocator);
    defer inv_cli.deinit();

    var mgr_srv = try peer_mgr.PeerManager.init(allocator, &id_srv, &cfg_srv, &roster_srv, &inv_srv, "127.0.0.1:0");
    defer mgr_srv.deinit();

    var proxy_streams: std.ArrayList(*ActiveProxyStream) = .empty;
    defer {
        for (proxy_streams.items) |px| px.deinit();
        proxy_streams.deinit(allocator);
    }

    const HookCtx = struct {
        alloc: std.mem.Allocator,
        list: *std.ArrayList(*ActiveProxyStream),
        fn onStream(ctx: ?*anyopaque, sess: *qs.PeerSession, sid: u64, kind: wire.StreamKind) void {
            const self: *@This() = @ptrCast(@alignCast(ctx orelse return));
            if (kind != .proxy) return;
            const px = ActiveProxyStream.init(self.alloc, sess, sid) catch return;
            self.list.append(self.alloc, px) catch px.deinit();
        }
    };
    var hctx = HookCtx{ .alloc = allocator, .list = &proxy_streams };
    mgr_srv.hook_ctx = &hctx;
    mgr_srv.on_stream = HookCtx.onStream;

    var mgr_cli = try peer_mgr.PeerManager.init(allocator, &id_cli, &cfg_cli, &roster_cli, &inv_cli, "127.0.0.1:0");
    defer mgr_cli.deinit();

    var stop = std.atomic.Value(bool).init(false);
    const SrvThread = struct {
        mgr: *peer_mgr.PeerManager,
        list: *std.ArrayList(*ActiveProxyStream),
        backend_fd: posix.socket_t,
        stop: *std.atomic.Value(bool),

        fn run(ctx: *@This()) void {
            var accepted_fd: posix.socket_t = -1;
            defer if (accepted_fd >= 0) compat.closeFd(accepted_fd);
            var buf: [1024]u8 = undefined;
            while (!ctx.stop.load(.acquire)) {
                ctx.mgr.tick(5) catch {};
                var i: usize = 0;
                while (i < ctx.list.items.len) {
                    if (!ctx.list.items[i].tick(ctx.mgr)) {
                        ctx.list.items[i].deinit();
                        _ = ctx.list.orderedRemove(i);
                    } else i += 1;
                }
                if (accepted_fd < 0) {
                    if (acceptNonblock(ctx.backend_fd)) |cfd| accepted_fd = cfd;
                } else {
                    const rc = linux.read(accepted_fd, &buf, buf.len);
                    const e = linux.errno(rc);
                    if (e == .SUCCESS and rc > 0) {
                        compat.writeAllFd(accepted_fd, "echo:") catch {};
                        compat.writeAllFd(accepted_fd, buf[0..rc]) catch {};
                    } else if (e == .SUCCESS and rc == 0) {
                        compat.closeFd(accepted_fd);
                        accepted_fd = -1;
                    }
                }
            }
        }
    };
    var st = SrvThread{ .mgr = &mgr_srv, .list = &proxy_streams, .backend_fd = backend.fd, .stop = &stop };
    const th = try std.Thread.spawn(.{}, SrvThread.run, .{&st});
    defer {
        stop.store(true, .release);
        th.join();
    }

    const addr = try std.fmt.allocPrint(allocator, "127.0.0.1:{d}", .{mgr_srv.bound_port});
    defer allocator.free(addr);
    const sess = try mgr_cli.dial(addr, null, 2000);
    const sid = try openProxyStream(allocator, &mgr_cli, sess, "unix", remote_sock, 2000);

    try sess.transport.sendOnStream(sid, "hello-unix");
    try sess.transport.closeStream(sid);

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    var rbuf: [256]u8 = undefined;
    const dl = compat.nowMs() + 2000;
    while (compat.nowMs() < dl) {
        try mgr_cli.tick(5);
        const n = sess.transport.receiveFromStream(sid, &rbuf) catch |err| {
            if (err == error.StreamClosed or err == error.StreamNotFound) break;
            continue;
        };
        if (n > 0) try out.appendSlice(allocator, rbuf[0..n]);
    }
    try std.testing.expectEqualStrings("echo:hello-unix", out.items);
}

/// Per-flow L4 UDP proxy NAT table backed by RFC 9221 QUIC DATAGRAM 0x02.
/// Wire payload: [2B flow_id BE][1B addr_type=4][4B ipv4][2B port BE][udp_payload...]
pub const UdpProxyNat = struct {
    pub const MAX_FLOWS: usize = 64;
    pub const FLOW_IDLE_MS: i64 = 60_000;
    pub const HDR_LEN: usize = 9;

    pub const Flow = struct {
        flow_id: u16,
        session: *qs.PeerSession,
        peer_did: []u8,
        sock_fd: posix.socket_t,
        target_ip: [4]u8,
        target_port: u16,
        last_active_ms: i64,
    };

    allocator: std.mem.Allocator,
    flows: std.ArrayList(Flow) = .empty,

    pub fn init(allocator: std.mem.Allocator) UdpProxyNat {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *UdpProxyNat) void {
        for (self.flows.items) |f| {
            compat.closeFd(f.sock_fd);
            self.allocator.free(f.peer_did);
        }
        self.flows.deinit(self.allocator);
    }

    pub fn dropSession(self: *UdpProxyNat, dead: *qs.PeerSession) void {
        var i: usize = 0;
        while (i < self.flows.items.len) {
            if (self.flows.items[i].session == dead) {
                compat.closeFd(self.flows.items[i].sock_fd);
                self.allocator.free(self.flows.items[i].peer_did);
                _ = self.flows.orderedRemove(i);
            } else {
                i += 1;
            }
        }
    }

    pub fn handleInboundDatagram(self: *UdpProxyNat, mgr: *const peer_mgr.PeerManager, session: *qs.PeerSession, payload: []const u8) void {
        if (payload.len <= HDR_LEN) return;
        if (mgr.config.node_role == .relay) return;
        if (!mgr.evaluateInboundWithContextForSession(session, "proxy").decision.allowed) return;
        if (payload[2] != 4) return;
        const flow_id = std.mem.readInt(u16, payload[0..2], .big);
        const dst_ip: [4]u8 = payload[3..7].*;
        const dst_port = std.mem.readInt(u16, payload[7..9], .big);
        if (dst_port == 0) return;
        const ip_be: u32 = @bitCast(dst_ip);
        if (isBlockedProxyIpv4(ip_be)) return;

        const now = compat.monoMs();
        var flow_ptr: ?*Flow = null;
        for (self.flows.items) |*f| {
            if (f.session == session and f.flow_id == flow_id) {
                flow_ptr = f;
                break;
            }
        }
        if (flow_ptr == null) {
            if (self.flows.items.len >= MAX_FLOWS) return;
            const fd = wire.createUdpSocket() catch return;
            setNonBlock(fd);
            const did_dup = self.allocator.dupe(u8, session.peer_did) catch {
                compat.closeFd(fd);
                return;
            };
            self.flows.append(self.allocator, .{
                .flow_id = flow_id,
                .session = session,
                .peer_did = did_dup,
                .sock_fd = fd,
                .target_ip = dst_ip,
                .target_port = dst_port,
                .last_active_ms = now,
            }) catch {
                compat.closeFd(fd);
                self.allocator.free(did_dup);
                return;
            };
            flow_ptr = &self.flows.items[self.flows.items.len - 1];
        }
        const f = flow_ptr.?;
        f.last_active_ms = now;
        const dest_sin = posix.sockaddr.in{
            .family = posix.AF.INET,
            .port = std.mem.nativeToBig(u16, dst_port),
            .addr = ip_be,
        };
        _ = wire.sendtoStorage(f.sock_fd, payload[HDR_LEN..], wire.sockaddrToStorage(dest_sin)) catch {};
    }

    pub fn tick(self: *UdpProxyNat, mgr: *const peer_mgr.PeerManager) void {
        const now = compat.monoMs();
        var rx_buf: [1400]u8 = undefined;
        var out_buf: [1 + HDR_LEN + 1400]u8 = undefined;
        var i: usize = 0;
        while (i < self.flows.items.len) {
            var f = &self.flows.items[i];
            if ((now - f.last_active_ms) > FLOW_IDLE_MS or !mgr.evaluateInboundWithContextForSession(f.session, "proxy").decision.allowed) {
                compat.closeFd(f.sock_fd);
                self.allocator.free(f.peer_did);
                _ = self.flows.orderedRemove(i);
                continue;
            }
            var rounds: usize = 0;
            while (rounds < 16) : (rounds += 1) {
                const pkt = wire.recvfromStorage(f.sock_fd, &rx_buf, true) catch break;
                if (pkt.len == 0 or pkt.src.family != posix.AF.INET) continue;
                const sin: *const posix.sockaddr.in = @ptrCast(@alignCast(&pkt.src));
                const src_ip: [4]u8 = @bitCast(sin.addr);
                const src_port = std.mem.bigToNative(u16, sin.port);
                f.last_active_ms = now;
                out_buf[0] = @backingInt(wire.DatagramKind.udp_proxy);
                std.mem.writeInt(u16, out_buf[1..3], f.flow_id, .big);
                out_buf[3] = 4;
                @memcpy(out_buf[4..8], &src_ip);
                std.mem.writeInt(u16, out_buf[8..10], src_port, .big);
                @memcpy(out_buf[10 .. 10 + pkt.len], rx_buf[0..pkt.len]);
                f.session.sendDatagram(out_buf[0 .. 10 + pkt.len]) catch {};
            }
            i += 1;
        }
    }
};

test "isForbiddenUnixTarget blocks symlinks, knot.sock, docker.sock, and dbus" {
    const allocator = std.testing.allocator;
    try std.testing.expect(isForbiddenUnixTarget(allocator, "/run/knot/knot.sock"));
    try std.testing.expect(isForbiddenUnixTarget(allocator, "/var/run/docker.sock"));
    try std.testing.expect(isForbiddenUnixTarget(allocator, "/run/dbus/system_bus_socket"));
    try std.testing.expect(isForbiddenUnixTarget(allocator, "/proc/1/fd/3"));
    try std.testing.expect(!isForbiddenUnixTarget(allocator, "/tmp/normal-app-test.sock"));

    const sym = "/tmp/knot-test-evil-symlink.sock";
    compat.deleteFile(sym);
    defer compat.deleteFile(sym);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.symlink("/run/knot/knot.sock", sym)));
    try std.testing.expect(isForbiddenUnixTarget(allocator, sym));

    // Expanded Unix denylist (multiplexers, WMs, agents, container runtimes) and cloud IMDS IPv4 ranges.
    try std.testing.expect(isForbiddenUnixTarget(allocator, "/tmp/tmux-1000/default"));
    try std.testing.expect(isForbiddenUnixTarget(allocator, "/run/podman/podman.sock"));
    try std.testing.expect(isForbiddenUnixTarget(allocator, "/run/docker/containerd/containerd.sock"));
    try std.testing.expect(isForbiddenUnixTarget(allocator, "/run/user/1000/wayland-0"));
    try std.testing.expect(isForbiddenUnixTarget(allocator, "/run/user/1000/gcr/ssh"));
    try std.testing.expect(isForbiddenUnixTarget(allocator, "/run/user/1000/hypr/sig/.socket.sock"));
    try std.testing.expect(isForbiddenUnixTarget(allocator, "/run/user/1000/hexe/daemon.sock"));
    try std.testing.expect(isForbiddenUnixTarget(allocator, "/run/snapd.socket"));
    try std.testing.expect(isForbiddenUnixTarget(allocator, "/run/tailscale/tailscaled.sock"));
    try std.testing.expect(isForbiddenUnixTarget(allocator, "/tmp/S.gpg-agent"));
    try std.testing.expect(isForbiddenUnixTarget(allocator, "/run/postgresql/.s.PGSQL.5432"));
    try std.testing.expect(isForbiddenUnixTarget(allocator, "/run/supervisor.sock"));
    try std.testing.expect(isForbiddenUnixTarget(allocator, "/tmp/openssh_agent.1234"));
    try std.testing.expect(isForbiddenUnixTarget(allocator, "~/.ssh/cm-1"));

    try std.testing.expect(isBlockedProxyIpv4(@bitCast([4]u8{ 192, 0, 0, 192 })));
    try std.testing.expect(isBlockedProxyIpv4(@bitCast([4]u8{ 169, 254, 169, 254 })));
    try std.testing.expect(isBlockedProxyIpv4(@bitCast([4]u8{ 100, 100, 100, 200 })));
    try std.testing.expect(isBlockedProxyIpv4(@bitCast([4]u8{ 0, 0, 0, 0 })));
    try std.testing.expect(isBlockedProxyIpv4(@bitCast([4]u8{ 224, 0, 0, 1 })));
    try std.testing.expect(!isBlockedProxyIpv4(@bitCast([4]u8{ 127, 0, 0, 1 })));

    var ep_default = try parseEndpoint(allocator, ":8080");
    defer ep_default.deinit(allocator);
    try std.testing.expectEqualStrings("127.0.0.1", ep_default.tcp.host);
    try std.testing.expectEqual(@as(u16, 8080), ep_default.tcp.port);

    var ep_wild = try parseEndpoint(allocator, "*:8080");
    defer ep_wild.deinit(allocator);
    try std.testing.expectEqualStrings("0.0.0.0", ep_wild.tcp.host);
    try std.testing.expectEqual(@as(u16, 8080), ep_wild.tcp.port);
}
