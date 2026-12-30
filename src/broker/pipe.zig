const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;
const compat = @import("../core/compat.zig");
const config_mod = @import("../core/lua/config.zig");
const wire = @import("../mesh/wire.zig");
const qs = @import("../mesh/quic_session.zig");
const peer_mgr = @import("../mesh/peer_mgr.zig");
const sandbox_mod = @import("sandbox.zig");

const PipeState = enum {
    awaiting_header,
    streaming,
    done,
};

pub const ActivePipeStream = struct {
    const MAX_PIPE_HEADER_BYTES: usize = 256 * 1024;
    const HEADER_TIMEOUT_MS: i64 = 10_000;
    const IDLE_TIMEOUT_MS: i64 = 300_000;

    allocator: std.mem.Allocator,
    session: *qs.PeerSession,
    stream_id: u64,
    state: PipeState = .awaiting_header,
    auth_cap: ?[]u8 = null,
    created_ms: i64,
    last_active_ms: i64,
    transport: config_mod.PipeTransport = .stdio,
    rx_buf: std.ArrayList(u8) = .empty,
    pending_in: std.ArrayList(u8) = .empty,
    child: ?sandbox_mod.ChildProcess = null,
    dgram_fd: posix.fd_t = -1,
    quic_eof: bool = false,
    child_read_eof: bool = false,
    remote_eof_sent: bool = false,
    child_exited: bool = false,
    child_exited_ms: i64 = 0,

    pub fn init(allocator: std.mem.Allocator, session: *qs.PeerSession, stream_id: u64) !*ActivePipeStream {
        const s = try allocator.create(ActivePipeStream);
        const now = compat.monoMs();
        s.* = .{
            .allocator = allocator,
            .session = session,
            .stream_id = stream_id,
            .created_ms = now,
            .last_active_ms = now,
        };
        return s;
    }

    pub fn deinit(self: *ActivePipeStream) void {
        if (self.auth_cap) |c| self.allocator.free(c);
        self.rx_buf.deinit(self.allocator);
        self.pending_in.deinit(self.allocator);
        if (self.dgram_fd >= 0) compat.closeFd(self.dgram_fd);
        if (self.child) |*c| c.terminateAndClose();
        self.allocator.destroy(self);
    }

    /// Deliver an inbound RFC 9221 pipe datagram (0x06) to the tool's SEQPACKET fd if present.
    pub fn handleInboundDatagram(self: *ActivePipeStream, payload: []const u8) void {
        if (self.state != .streaming or self.dgram_fd < 0 or payload.len == 0) return;
        _ = linux.sendto(self.dgram_fd, payload.ptr, payload.len, posix.MSG.DONTWAIT, null, 0);
        self.last_active_ms = compat.monoMs();
    }

    fn pumpOutboundDatagrams(self: *ActivePipeStream) void {
        if (self.dgram_fd < 0) return;
        var out: [1400]u8 = undefined;
        out[0] = @backingInt(wire.DatagramKind.pipe_dgram);
        std.mem.writeInt(u32, out[1..5], @truncate(self.stream_id), .big);
        var rounds: usize = 0;
        while (rounds < 16) : (rounds += 1) {
            const rc = linux.recvfrom(self.dgram_fd, out[5..].ptr, out.len - 5, posix.MSG.DONTWAIT, null, null);
            const e = linux.errno(rc);
            if (e == .AGAIN or e == .INTR) break;
            if (e != .SUCCESS or rc == 0) break;
            self.session.sendDatagram(out[0 .. 5 + rc]) catch break;
        }
    }

    fn flushPendingIn(self: *ActivePipeStream, wr_fd: posix.fd_t) bool {
        if (self.pending_in.items.len == 0) return true;
        const rc = linux.write(wr_fd, self.pending_in.items.ptr, self.pending_in.items.len);
        const e = linux.errno(rc);
        if (e == .AGAIN or e == .INTR) return true;
        if (e != .SUCCESS or rc == 0) return false;
        const written: usize = @intCast(rc);
        if (written >= self.pending_in.items.len) {
            self.pending_in.clearRetainingCapacity();
        } else {
            const rem = self.pending_in.items.len - written;
            std.mem.copyForwards(u8, self.pending_in.items[0..rem], self.pending_in.items[written..]);
            self.pending_in.items.len = rem;
        }
        return true;
    }

    fn writeOrBufferIn(self: *ActivePipeStream, wr_fd: posix.fd_t, data: []const u8) bool {
        if (data.len == 0) return true;
        if (!self.flushPendingIn(wr_fd)) return false;
        if (self.pending_in.items.len > 0) {
            self.pending_in.appendSlice(self.allocator, data) catch return false;
            return true;
        }
        const rc = linux.write(wr_fd, data.ptr, data.len);
        const e = linux.errno(rc);
        if (e == .AGAIN or e == .INTR) {
            self.pending_in.appendSlice(self.allocator, data) catch return false;
            return true;
        }
        if (e != .SUCCESS or rc == 0) return false;
        const written: usize = @intCast(rc);
        if (written < data.len) {
            self.pending_in.appendSlice(self.allocator, data[written..]) catch return false;
        }
        return true;
    }

    pub fn tick(self: *ActivePipeStream, mgr: *peer_mgr.PeerManager) bool {
        if (self.state == .done) return false;
        const now = compat.monoMs();
        if (self.state == .awaiting_header and (now - self.created_ms) > HEADER_TIMEOUT_MS) {
            self.session.transport.closeStream(self.stream_id) catch {};
            self.state = .done;
            return false;
        }
        if ((now - self.last_active_ms) > IDLE_TIMEOUT_MS) {
            self.session.transport.closeStream(self.stream_id) catch {};
            self.state = .done;
            return false;
        }
        if (self.state == .streaming) {
            if (self.auth_cap) |cap| {
                if (!mgr.allowsInbound(self.session.peer_did, cap)) {
                    self.session.stopSending(self.stream_id, 0x01);
                    self.session.resetStream(self.stream_id, 0x01);
                    self.session.transport.closeStream(self.stream_id) catch {};
                    self.state = .done;
                    return false;
                }
            }
        }

        if (self.state == .streaming) {
            if (self.child) |*c| {
                const wr_fd = if (self.transport == .fd) c.pipe_fd else c.stdin_fd;
                if (wr_fd >= 0 and !self.flushPendingIn(wr_fd)) {
                    self.session.transport.closeStream(self.stream_id) catch {};
                    self.state = .done;
                    return false;
                }
            }
        }

        var tmp: [16384]u8 = undefined;
        var rounds: usize = 0;
        while (rounds < 16 and !self.quic_eof) : (rounds += 1) {
            if (self.state == .streaming and self.pending_in.items.len > 0) break;
            const n = self.session.transport.receiveFromStream(self.stream_id, &tmp) catch |err| {
                if (err == error.StreamClosed or err == error.StreamNotFound) self.quic_eof = true;
                break;
            };
            if (n == 0) break;
            self.last_active_ms = now;
            if (self.state == .awaiting_header) {
                if (self.rx_buf.items.len + n > MAX_PIPE_HEADER_BYTES + 4) {
                    self.session.transport.closeStream(self.stream_id) catch {};
                    self.state = .done;
                    return false;
                }
                self.rx_buf.appendSlice(self.allocator, tmp[0..n]) catch {
                    self.session.transport.closeStream(self.stream_id) catch {};
                    self.state = .done;
                    return false;
                };
            } else if (self.state == .streaming) {
                if (self.child) |*c| {
                    const wr_fd = if (self.transport == .fd) c.pipe_fd else c.stdin_fd;
                    if (wr_fd >= 0 and !self.writeOrBufferIn(wr_fd, tmp[0..n])) {
                        self.session.transport.closeStream(self.stream_id) catch {};
                        self.state = .done;
                        break;
                    }
                }
            }
        }

        if (self.state == .awaiting_header) {
            const maybe_hdr = wire.tryPopFrameFromBuffer(self.allocator, &self.rx_buf, MAX_PIPE_HEADER_BYTES) catch {
                self.session.transport.closeStream(self.stream_id) catch {};
                self.state = .done;
                return false;
            };
            if (maybe_hdr) |hdr_json| {
                defer self.allocator.free(hdr_json);
                self.handleHeader(mgr, hdr_json) catch |err| {
                    const emsg = std.fmt.allocPrint(self.allocator, "{{\"ok\":false,\"error\":\"{s}\"}}", .{@errorName(err)}) catch "{\"ok\":false}";
                    defer if (emsg.len > 12) self.allocator.free(emsg);
                    self.session.writeFrameNonblock(self.stream_id, emsg) catch {};
                    self.session.transport.closeStream(self.stream_id) catch {};
                    self.state = .done;
                    return false;
                };
                // Forward any bytes that arrived right after the header frame.
                if (self.rx_buf.items.len > 0) {
                    if (self.child) |*c| {
                        const wr_fd = if (self.transport == .fd) c.pipe_fd else c.stdin_fd;
                        if (wr_fd >= 0 and !self.writeOrBufferIn(wr_fd, self.rx_buf.items)) {
                            self.session.transport.closeStream(self.stream_id) catch {};
                            self.state = .done;
                            return false;
                        }
                    }
                    self.rx_buf.clearRetainingCapacity();
                }
            } else if (self.quic_eof) {
                self.session.transport.closeStream(self.stream_id) catch {};
                self.state = .done;
                return false;
            }
        }

        if (self.state == .streaming) {
            self.pumpOutboundDatagrams();
            if (self.quic_eof and self.pending_in.items.len == 0 and !self.remote_eof_sent) {
                self.remote_eof_sent = true;
                if (self.child) |*c| {
                    if (self.transport == .fd) {
                        if (c.pipe_fd >= 0) _ = linux.shutdown(c.pipe_fd, posix.SHUT.WR);
                    } else if (c.stdin_fd >= 0) {
                        compat.closeFd(c.stdin_fd);
                        c.stdin_fd = -1;
                    }
                }
            }
            if (self.child) |*c| {
                // Drain child stderr in stdio mode.
                if (self.transport == .stdio and c.stderr_fd >= 0) {
                    var err_r: usize = 0;
                    while (err_r < 8) : (err_r += 1) {
                        const erc = linux.read(c.stderr_fd, &tmp, tmp.len);
                        const ee = linux.errno(erc);
                        if (ee == .AGAIN or ee == .INTR) break;
                        if (ee != .SUCCESS or erc == 0) {
                            compat.closeFd(c.stderr_fd);
                            c.stderr_fd = -1;
                            break;
                        }
                    }
                }
                const rd_fd_ptr = if (self.transport == .fd) &c.pipe_fd else &c.stdout_fd;
                if (!self.child_read_eof and rd_fd_ptr.* >= 0) {
                    var rd_r: usize = 0;
                    while (rd_r < 16) : (rd_r += 1) {
                        const avail = self.session.streamWritableBytes(self.stream_id);
                        if (avail == 0) break;
                        const cap = @min(tmp.len, avail);
                        const rc = linux.read(rd_fd_ptr.*, &tmp, cap);
                        const e = linux.errno(rc);
                        if (e == .AGAIN or e == .INTR) break;
                        if (e != .SUCCESS or rc == 0) {
                            self.child_read_eof = true;
                            if (self.transport != .fd) {
                                compat.closeFd(rd_fd_ptr.*);
                                rd_fd_ptr.* = -1;
                            }
                            self.session.transport.closeStream(self.stream_id) catch {};
                            break;
                        }
                        self.last_active_ms = now;
                        self.session.sendOnStreamNonblock(self.stream_id, tmp[0..rc]) catch break;
                    }
                }
                if (!self.child_exited and c.pollExit() != null) {
                    self.child_exited = true;
                    self.child_exited_ms = now;
                }
                if (self.child_exited) {
                    const drain_expired = (now - self.child_exited_ms) > 10_000;
                    if (self.child_read_eof or rd_fd_ptr.* < 0 or drain_expired) {
                        if (rd_fd_ptr.* >= 0) {
                            compat.closeFd(rd_fd_ptr.*);
                            rd_fd_ptr.* = -1;
                        }
                        self.session.transport.closeStream(self.stream_id) catch {};
                        self.state = .done;
                    }
                }
            }
        }

        return self.state != .done;
    }

    fn writePipeWithRetry(fd: posix.fd_t, data: []const u8) !void {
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

    fn handleHeader(self: *ActivePipeStream, mgr: *peer_mgr.PeerManager, raw: []const u8) !void {
        const parsed = try std.json.parseFromSlice(std.json.Value, self.allocator, raw, .{});
        defer parsed.deinit();
        if (parsed.value != .object) return error.InvalidPipeHeader;
        const obj = parsed.value.object;

        const tool_name = getJsonStr(obj, "tool") orelse return error.MissingToolName;

        // Only dispatch registered local tools after fail-closed ACL authorization.
        const tool = mgr.config.findTool(tool_name) orelse return error.ToolNotRegistered;
        if (!tool.enabled or tool.remote_cmd.items.len == 0) return error.ToolDisabled;

        var cap_buf: [160]u8 = undefined;
        const cap = try std.fmt.bufPrint(&cap_buf, "pipe:{s}", .{tool_name});
        const auth = mgr.evaluateInboundWithContextForSession(self.session, cap);
        if (!auth.decision.allowed) return error.AccessDenied;
        if (self.auth_cap) |old| self.allocator.free(old);
        self.auth_cap = try self.allocator.dupe(u8, cap);
        const peer = auth.peer;
        if (peer == null and !self.session.isIntroSession()) return error.AccessDenied;

        var argv: std.ArrayList([]const u8) = .empty;
        defer argv.deinit(self.allocator);
        for (tool.remote_cmd.items) |part| try argv.append(self.allocator, part);
        if (obj.get("args")) |a| if (a == .array and a.array.items.len > 0) {
            if (!tool.allow_args) return error.ArgsNotAllowed;
            if (a.array.items.len > 32) return error.TooManyArgs;
            for (a.array.items) |it| {
                if (it != .string) return error.InvalidArg;
                if (it.string.len > 256 or std.mem.indexOfScalar(u8, it.string, 0) != null) return error.InvalidArg;
                try argv.append(self.allocator, it.string);
            }
        };

        const peer_tags_str = if (peer) |p| try std.mem.join(self.allocator, ",", p.tags.items) else try self.allocator.dupe(u8, "");
        defer self.allocator.free(peer_tags_str);

        const env = [_]sandbox_mod.EnvPair{
            .{ .key = "KNOT_PROTO", .val = "knot-pipe/1" },
            .{ .key = "KNOT_TOOL", .val = tool_name },
            .{ .key = "KNOT_SIDE", .val = "server" },
            .{ .key = "KNOT_SELF_DID", .val = mgr.identity.did },
            .{ .key = "KNOT_SELF_NAME", .val = mgr.config.node_name },
            .{ .key = "KNOT_SELF_ROLE", .val = mgr.config.node_role.asStr() },
            .{ .key = "KNOT_PEER_DID", .val = self.session.peer_did },
            .{ .key = "KNOT_PEER_NAME", .val = self.session.peer_name },
            .{ .key = "KNOT_PEER_TAGS", .val = peer_tags_str },
        };

        self.transport = tool.transport;
        self.child = if (tool.transport == .fd)
            try sandbox_mod.spawnSocketPair(self.allocator, argv.items, &env, &tool.sandbox, false)
        else
            try sandbox_mod.spawnPiped(self.allocator, argv.items, &env, &tool.sandbox);
        try self.session.writeFrameNonblock(self.stream_id, "{\"ok\":true}");
        self.state = .streaming;
    }
};

pub const PipeClientOpts = struct {
    tool: []const u8,
    args: []const []const u8 = &.{},
    timeout_ms: u32 = 15_000,
};

pub const MAX_PIPE_CAPTURE_BYTES: usize = 16 * 1024 * 1024;

/// Open a raw full-duplex pipe stream (0x20), negotiate tool header, and pump `input` -> remote -> returned bytes.
pub fn clientPipeExchange(
    allocator: std.mem.Allocator,
    mgr: *peer_mgr.PeerManager,
    sess: *qs.PeerSession,
    opts: PipeClientOpts,
    input_data: []const u8,
) ![]u8 {
    const cid_key = wire.cidKey(sess.local_cid);
    const sid = try openPipeStream(allocator, mgr, sess, opts);

    // Pump input_data in chunks while simultaneously draining remote output so flow control never stalls.
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var tmp: [16384]u8 = undefined;

    var sent: usize = 0;
    var fin_sent = false;
    const deadline = compat.monoMs() + @as(i64, opts.timeout_ms);

    while (compat.monoMs() < deadline) {
        const cur = mgr.sessions.get(cid_key) orelse return error.SessionClosed;
        if (sent < input_data.len) {
            const avail = cur.streamWritableBytes(sid);
            if (avail > 0) {
                const chunk = @min(@min(input_data.len - sent, 16 * 1024), avail);
                try cur.sendOnStreamNonblock(sid, input_data[sent .. sent + chunk]);
                sent += chunk;
            }
        } else if (!fin_sent) {
            try cur.transport.closeStream(sid);
            fin_sent = true;
        }

        try mgr.tick(5);
        const live = mgr.sessions.get(cid_key) orelse return error.SessionClosed;

        while (true) {
            const n = live.transport.receiveFromStream(sid, &tmp) catch |err| {
                if (err == error.StreamClosed or err == error.StreamNotFound) return out.toOwnedSlice(allocator);
                return err;
            };
            if (n == 0) break;
            if (out.items.len + n > MAX_PIPE_CAPTURE_BYTES) return error.OutputTooLarge;
            try out.appendSlice(allocator, tmp[0..n]);
        }
    }
    return error.PipeTimeout;
}

/// Open a pipe stream (0x20) and bridge it full-duplex to a local spawned command.
/// When `transport == .fd`, the child inherits fd 3 (`KNOT_PIPE_FD=3`) and keeps the user's real TTY.
pub fn clientPipeLocalCmd(
    allocator: std.mem.Allocator,
    mgr: *peer_mgr.PeerManager,
    sess: *qs.PeerSession,
    opts: PipeClientOpts,
    local_cmd: []const []const u8,
    transport: config_mod.PipeTransport,
) !u8 {
    const cid_key = wire.cidKey(sess.local_cid);
    const sid = try openPipeStream(allocator, mgr, sess, opts);
    const init_sess = mgr.sessions.get(cid_key) orelse return error.SessionClosed;

    const env = [_]sandbox_mod.EnvPair{
        .{ .key = "KNOT_PROTO", .val = "knot-pipe/1" },
        .{ .key = "KNOT_TOOL", .val = opts.tool },
        .{ .key = "KNOT_SIDE", .val = "client" },
        .{ .key = "KNOT_SELF_DID", .val = mgr.identity.did },
        .{ .key = "KNOT_SELF_NAME", .val = mgr.config.node_name },
        .{ .key = "KNOT_SELF_ROLE", .val = mgr.config.node_role.asStr() },
        .{ .key = "KNOT_PEER_DID", .val = init_sess.peer_did },
        .{ .key = "KNOT_PEER_NAME", .val = init_sess.peer_name },
    };

    var child = if (transport == .fd)
        try sandbox_mod.spawnSocketPair(allocator, local_cmd, &env, null, true)
    else
        try sandbox_mod.spawnPiped(allocator, local_cmd, &env, null);
    defer child.closeAll();

    var tmp: [16384]u8 = undefined;
    var pending_to_child: [16384]u8 = undefined;
    var pending_to_child_len: usize = 0;
    var local_eof = false;
    var remote_eof = false;
    var child_shutdown_sent = false;
    var child_exit: ?u8 = null;

    while (true) {
        try mgr.tick(5);
        const cur = mgr.sessions.get(cid_key) orelse return error.SessionClosed;

        const wr_fd = if (transport == .fd) child.pipe_fd else child.stdin_fd;
        if (pending_to_child_len > 0 and wr_fd >= 0) {
            const rc = linux.write(wr_fd, &pending_to_child, pending_to_child_len);
            const e = linux.errno(rc);
            if (e == .SUCCESS and rc > 0) {
                const written: usize = @intCast(rc);
                if (written >= pending_to_child_len) {
                    pending_to_child_len = 0;
                } else {
                    const rem = pending_to_child_len - written;
                    std.mem.copyForwards(u8, pending_to_child[0..rem], pending_to_child[written..pending_to_child_len]);
                    pending_to_child_len = rem;
                }
            } else if (e != .AGAIN and e != .INTR) {
                pending_to_child_len = 0;
            }
        }

        const rd_fd_ptr = if (transport == .fd) &child.pipe_fd else &child.stdout_fd;
        if (!local_eof and rd_fd_ptr.* >= 0) {
            while (true) {
                const avail = cur.streamWritableBytes(sid);
                if (avail == 0) break;
                const cap = @min(tmp.len, avail);
                const rc = linux.read(rd_fd_ptr.*, &tmp, cap);
                const e = linux.errno(rc);
                if (e == .AGAIN or e == .INTR) break;
                if (e != .SUCCESS or rc == 0) {
                    if (transport != .fd) {
                        compat.closeFd(rd_fd_ptr.*);
                        rd_fd_ptr.* = -1;
                    }
                    local_eof = true;
                    cur.transport.closeStream(sid) catch {};
                    break;
                }
                try cur.sendOnStreamNonblock(sid, tmp[0..rc]);
            }
        }
        if (transport == .stdio and child.stderr_fd >= 0) {
            while (true) {
                const rc = linux.read(child.stderr_fd, &tmp, tmp.len);
                const e = linux.errno(rc);
                if (e == .AGAIN or e == .INTR) break;
                if (e != .SUCCESS or rc == 0) {
                    compat.closeFd(child.stderr_fd);
                    child.stderr_fd = -1;
                    break;
                }
                compat.writeStderr(tmp[0..rc]);
            }
        }
        if (!remote_eof and pending_to_child_len == 0) {
            while (pending_to_child_len == 0) {
                const n = cur.transport.receiveFromStream(sid, &pending_to_child) catch |err| {
                    if (err == error.StreamClosed or err == error.StreamNotFound) {
                        remote_eof = true;
                    }
                    break;
                };
                if (n == 0) break;
                if (wr_fd >= 0) {
                    pending_to_child_len = n;
                    const wrc = linux.write(wr_fd, &pending_to_child, pending_to_child_len);
                    const we = linux.errno(wrc);
                    if (we == .SUCCESS and wrc > 0) {
                        const written: usize = @intCast(wrc);
                        if (written >= pending_to_child_len) {
                            pending_to_child_len = 0;
                        } else {
                            const rem = pending_to_child_len - written;
                            std.mem.copyForwards(u8, pending_to_child[0..rem], pending_to_child[written..pending_to_child_len]);
                            pending_to_child_len = rem;
                        }
                    } else if (we != .AGAIN and we != .INTR) {
                        pending_to_child_len = 0;
                    }
                }
            }
        }
        if (remote_eof and pending_to_child_len == 0 and !child_shutdown_sent) {
            child_shutdown_sent = true;
            if (transport == .fd) {
                if (child.pipe_fd >= 0) _ = linux.shutdown(child.pipe_fd, posix.SHUT.WR);
            } else if (child.stdin_fd >= 0) {
                compat.closeFd(child.stdin_fd);
                child.stdin_fd = -1;
            }
        }
        if (child_exit == null) child_exit = child.pollExit();
        if (child_exit) |code| {
            if (local_eof and child.stderr_fd < 0) {
                cur.transport.flush() catch {};
                return code;
            }
        }
        if (local_eof and remote_eof and pending_to_child_len == 0) return child_exit orelse child.waitExit();
    }
}

pub fn openPipeStream(
    allocator: std.mem.Allocator,
    mgr: *peer_mgr.PeerManager,
    sess: *qs.PeerSession,
    opts: PipeClientOpts,
) !u64 {
    const cid_key = wire.cidKey(sess.local_cid);
    const sid = try sess.transport.openStream();
    try sess.transport.sendOnStream(sid, &[_]u8{@backingInt(wire.StreamKind.pipe)});

    var hdr: std.ArrayList(u8) = .empty;
    defer hdr.deinit(allocator);
    try hdr.appendSlice(allocator, "{\"tool\":");
    try wire.jsonEscapeAppend(allocator, &hdr, opts.tool);
    try hdr.appendSlice(allocator, ",\"args\":[");
    for (opts.args, 0..) |a, i| {
        if (i > 0) try hdr.append(allocator, ',');
        try wire.jsonEscapeAppend(allocator, &hdr, a);
    }
    try hdr.appendSlice(allocator, "]}");

    try wire.writeFrameQuic(&sess.transport, sid, hdr.items);

    const deadline = compat.monoMs() + @as(i64, opts.timeout_ms);
    var len_buf: [4]u8 = undefined;
    var len_got: usize = 0;
    while (len_got < 4) {
        if (compat.monoMs() >= deadline) return error.PipeTimeout;
        try mgr.tick(10);
        const cur = mgr.sessions.get(cid_key) orelse return error.SessionClosed;
        const n = cur.transport.receiveFromStream(sid, len_buf[len_got..]) catch |err| {
            if (err == error.StreamClosed or err == error.StreamNotFound) return error.PipeRejected;
            return err;
        };
        len_got += n;
    }
    const plen: usize = std.mem.readInt(u32, &len_buf, .big);
    if (plen == 0 or plen > 64 * 1024) return error.PipeRejected;
    const resp = try allocator.alloc(u8, plen);
    defer allocator.free(resp);
    var body_got: usize = 0;
    while (body_got < plen) {
        if (compat.monoMs() >= deadline) return error.PipeTimeout;
        try mgr.tick(10);
        const cur = mgr.sessions.get(cid_key) orelse return error.SessionClosed;
        const n = cur.transport.receiveFromStream(sid, resp[body_got..]) catch |err| {
            if (err == error.StreamClosed or err == error.StreamNotFound) return error.PipeRejected;
            return err;
        };
        body_got += n;
    }
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, resp, .{});
    defer parsed.deinit();
    if (parsed.value == .object) {
        if (parsed.value.object.get("ok")) |ok| {
            if (ok == .bool and ok.bool) return sid;
        }
    }
    return error.PipeRejected;
}

fn getJsonStr(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = obj.get(key) orelse return null;
    if (v != .string) return null;
    return v.string;
}

// Negotiate pipe open over a daemon-bridged QUIC stream fd.
pub fn openPipeOverFd(allocator: std.mem.Allocator, stream_fd: posix.socket_t, opts: PipeClientOpts) !void {
    var hdr: std.ArrayList(u8) = .empty;
    defer hdr.deinit(allocator);
    try hdr.appendSlice(allocator, "{\"tool\":");
    try wire.jsonEscapeAppend(allocator, &hdr, opts.tool);
    try hdr.appendSlice(allocator, ",\"args\":[");
    for (opts.args, 0..) |a, i| {
        if (i > 0) try hdr.append(allocator, ',');
        try wire.jsonEscapeAppend(allocator, &hdr, a);
    }
    try hdr.appendSlice(allocator, "]}");

    try wire.writeFrameFd(stream_fd, hdr.items);
    const resp = try wire.readFrameFd(allocator, stream_fd, 64 * 1024);
    defer allocator.free(resp);

    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, resp, .{});
    defer parsed.deinit();
    if (parsed.value == .object) {
        if (parsed.value.object.get("ok")) |ok| {
            if (ok == .bool and ok.bool) return;
        }
    }
    return error.PipeRejected;
}

// Bridge a local tool process directly to a daemon-bridged QUIC stream fd.
pub fn clientPipeLocalCmdOverFd(
    allocator: std.mem.Allocator,
    stream_fd: posix.socket_t,
    self_did: []const u8,
    self_name: []const u8,
    self_role: []const u8,
    peer_did: []const u8,
    peer_name: []const u8,
    opts: PipeClientOpts,
    local_cmd: []const []const u8,
    transport: config_mod.PipeTransport,
) !u8 {
    try openPipeOverFd(allocator, stream_fd, opts);

    const env = [_]sandbox_mod.EnvPair{
        .{ .key = "KNOT_PROTO", .val = "knot-pipe/1" },
        .{ .key = "KNOT_TOOL", .val = opts.tool },
        .{ .key = "KNOT_SIDE", .val = "client" },
        .{ .key = "KNOT_SELF_DID", .val = self_did },
        .{ .key = "KNOT_SELF_NAME", .val = self_name },
        .{ .key = "KNOT_SELF_ROLE", .val = self_role },
        .{ .key = "KNOT_PEER_DID", .val = peer_did },
        .{ .key = "KNOT_PEER_NAME", .val = peer_name },
    };

    var child = if (transport == .fd)
        try sandbox_mod.spawnSocketPair(allocator, local_cmd, &env, null, true)
    else
        try sandbox_mod.spawnPiped(allocator, local_cmd, &env, null);
    defer child.closeAll();

    // Set stream_fd non-blocking for full-duplex splice with child.
    const cur = linux.fcntl(stream_fd, posix.F.GETFL, @as(usize, 0));
    if (linux.errno(cur) == .SUCCESS) {
        _ = linux.fcntl(stream_fd, posix.F.SETFL, cur | 0o4000);
    }

    var tmp: [16384]u8 = undefined;
    var pending_to_stream: [16384]u8 = undefined;
    var pending_to_stream_len: usize = 0;
    var pending_to_child: [16384]u8 = undefined;
    var pending_to_child_len: usize = 0;
    var local_eof = false;
    var remote_eof = false;
    var stream_shutdown_sent = false;
    var child_shutdown_sent = false;
    var child_exit: ?u8 = null;

    while (true) {
        const rd_fd = if (transport == .fd) child.pipe_fd else child.stdout_fd;
        const wr_fd = if (transport == .fd) child.pipe_fd else child.stdin_fd;
        const stream_ev: i16 = (if (!remote_eof and pending_to_child_len == 0) @as(i16, posix.POLL.IN) else @as(i16, 0)) |
            (if (pending_to_stream_len > 0) @as(i16, posix.POLL.OUT) else @as(i16, 0));
        var fds = [_]posix.pollfd{
            .{ .fd = if (!local_eof and rd_fd >= 0 and pending_to_stream_len == 0) rd_fd else -1, .events = posix.POLL.IN, .revents = 0 },
            .{ .fd = if (stream_ev != 0) stream_fd else -1, .events = stream_ev, .revents = 0 },
            .{ .fd = if (transport == .stdio and child.stderr_fd >= 0) child.stderr_fd else -1, .events = posix.POLL.IN, .revents = 0 },
            .{ .fd = if (pending_to_child_len > 0 and wr_fd >= 0) wr_fd else -1, .events = posix.POLL.OUT, .revents = 0 },
        };
        _ = linux.poll(&fds, fds.len, 15);

        if (pending_to_stream_len > 0) {
            const wrc = linux.write(stream_fd, &pending_to_stream, pending_to_stream_len);
            const we = linux.errno(wrc);
            if (we == .SUCCESS and wrc > 0) {
                const written: usize = @intCast(wrc);
                if (written >= pending_to_stream_len) {
                    pending_to_stream_len = 0;
                } else {
                    const rem = pending_to_stream_len - written;
                    std.mem.copyForwards(u8, pending_to_stream[0..rem], pending_to_stream[written..pending_to_stream_len]);
                    pending_to_stream_len = rem;
                }
            } else if (we != .AGAIN and we != .INTR) {
                pending_to_stream_len = 0;
                local_eof = true;
            }
        }
        if (pending_to_child_len > 0 and wr_fd >= 0) {
            const wrc = linux.write(wr_fd, &pending_to_child, pending_to_child_len);
            const we = linux.errno(wrc);
            if (we == .SUCCESS and wrc > 0) {
                const written: usize = @intCast(wrc);
                if (written >= pending_to_child_len) {
                    pending_to_child_len = 0;
                } else {
                    const rem = pending_to_child_len - written;
                    std.mem.copyForwards(u8, pending_to_child[0..rem], pending_to_child[written..pending_to_child_len]);
                    pending_to_child_len = rem;
                }
            } else if (we != .AGAIN and we != .INTR) {
                pending_to_child_len = 0;
            }
        }

        const rd_fd_ptr = if (transport == .fd) &child.pipe_fd else &child.stdout_fd;
        if (!local_eof and rd_fd_ptr.* >= 0 and pending_to_stream_len == 0 and (fds[0].revents & (posix.POLL.IN | posix.POLL.HUP | posix.POLL.ERR | posix.POLL.NVAL)) != 0) {
            while (pending_to_stream_len == 0) {
                const rc = linux.read(rd_fd_ptr.*, &pending_to_stream, pending_to_stream.len);
                const e = linux.errno(rc);
                if (e == .AGAIN or e == .INTR) break;
                if (e != .SUCCESS or rc == 0) {
                    if (transport != .fd) {
                        compat.closeFd(rd_fd_ptr.*);
                        rd_fd_ptr.* = -1;
                    }
                    local_eof = true;
                    break;
                }
                pending_to_stream_len = rc;
                const wrc = linux.write(stream_fd, &pending_to_stream, pending_to_stream_len);
                const we = linux.errno(wrc);
                if (we == .SUCCESS and wrc > 0) {
                    const written: usize = @intCast(wrc);
                    if (written >= pending_to_stream_len) {
                        pending_to_stream_len = 0;
                    } else {
                        const rem = pending_to_stream_len - written;
                        std.mem.copyForwards(u8, pending_to_stream[0..rem], pending_to_stream[written..pending_to_stream_len]);
                        pending_to_stream_len = rem;
                    }
                } else if (we != .AGAIN and we != .INTR) {
                    pending_to_stream_len = 0;
                    local_eof = true;
                    break;
                }
            }
        }
        if (local_eof and pending_to_stream_len == 0 and !stream_shutdown_sent) {
            stream_shutdown_sent = true;
            _ = linux.shutdown(stream_fd, posix.SHUT.WR);
        }
        if (transport == .stdio and child.stderr_fd >= 0 and (fds[2].revents & (posix.POLL.IN | posix.POLL.HUP | posix.POLL.ERR | posix.POLL.NVAL)) != 0) {
            while (true) {
                const rc = linux.read(child.stderr_fd, &tmp, tmp.len);
                const e = linux.errno(rc);
                if (e == .AGAIN or e == .INTR) break;
                if (e != .SUCCESS or rc == 0) {
                    compat.closeFd(child.stderr_fd);
                    child.stderr_fd = -1;
                    break;
                }
                compat.writeStderr(tmp[0..rc]);
            }
        }
        if (!remote_eof and pending_to_child_len == 0 and (fds[1].revents & (posix.POLL.IN | posix.POLL.HUP | posix.POLL.ERR | posix.POLL.NVAL)) != 0) {
            while (pending_to_child_len == 0) {
                const rc = linux.read(stream_fd, &pending_to_child, pending_to_child.len);
                const e = linux.errno(rc);
                if (e == .AGAIN or e == .INTR) break;
                if (e != .SUCCESS or rc == 0) {
                    remote_eof = true;
                    break;
                }
                if (wr_fd >= 0) {
                    pending_to_child_len = rc;
                    const wrc = linux.write(wr_fd, &pending_to_child, pending_to_child_len);
                    const we = linux.errno(wrc);
                    if (we == .SUCCESS and wrc > 0) {
                        const written: usize = @intCast(wrc);
                        if (written >= pending_to_child_len) {
                            pending_to_child_len = 0;
                        } else {
                            const rem = pending_to_child_len - written;
                            std.mem.copyForwards(u8, pending_to_child[0..rem], pending_to_child[written..pending_to_child_len]);
                            pending_to_child_len = rem;
                        }
                    } else if (we != .AGAIN and we != .INTR) {
                        pending_to_child_len = 0;
                    }
                }
            }
        }
        if (remote_eof and pending_to_child_len == 0 and !child_shutdown_sent) {
            child_shutdown_sent = true;
            if (transport == .fd) {
                if (child.pipe_fd >= 0) _ = linux.shutdown(child.pipe_fd, posix.SHUT.WR);
            } else if (child.stdin_fd >= 0) {
                compat.closeFd(child.stdin_fd);
                child.stdin_fd = -1;
            }
        }
        if (child_exit == null) child_exit = child.pollExit();
        if (child_exit) |code| {
            if (local_eof and pending_to_stream_len == 0 and child.stderr_fd < 0) return code;
        }
        if (local_eof and remote_eof and pending_to_stream_len == 0 and pending_to_child_len == 0) return child_exit orelse child.waitExit();
    }
}
