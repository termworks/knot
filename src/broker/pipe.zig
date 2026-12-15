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
    allocator: std.mem.Allocator,
    session: *qs.PeerSession,
    stream_id: u64,
    state: PipeState = .awaiting_header,
    transport: config_mod.PipeTransport = .stdio,
    rx_buf: std.ArrayList(u8) = .empty,
    child: ?sandbox_mod.ChildProcess = null,
    remote_eof_sent: bool = false,

    pub fn init(allocator: std.mem.Allocator, session: *qs.PeerSession, stream_id: u64) !*ActivePipeStream {
        const s = try allocator.create(ActivePipeStream);
        s.* = .{
            .allocator = allocator,
            .session = session,
            .stream_id = stream_id,
        };
        return s;
    }

    pub fn deinit(self: *ActivePipeStream) void {
        self.rx_buf.deinit(self.allocator);
        if (self.child) |*c| c.closeAll();
        self.allocator.destroy(self);
    }

    pub fn tick(self: *ActivePipeStream, mgr: *peer_mgr.PeerManager) bool {
        if (self.state == .done) return false;

        var tmp: [16384]u8 = undefined;
        var stream_eof = false;
        while (true) {
            const n = self.session.transport.receiveFromStream(self.stream_id, &tmp) catch |err| {
                if (err == error.StreamClosed) stream_eof = true;
                break;
            };
            if (n == 0) break;
            if (self.state == .awaiting_header) {
                self.rx_buf.appendSlice(self.allocator, tmp[0..n]) catch break;
            } else if (self.state == .streaming) {
                if (self.child) |*c| {
                    const wr_fd = if (self.transport == .fd) c.pipe_fd else c.stdin_fd;
                    if (wr_fd >= 0) compat.writeAllFd(wr_fd, tmp[0..n]) catch {};
                }
            }
        }

        if (self.state == .awaiting_header) {
            if (wire.tryPopFrameFromBuffer(self.allocator, &self.rx_buf, 256 * 1024) catch null) |hdr_json| {
                defer self.allocator.free(hdr_json);
                self.handleHeader(mgr, hdr_json) catch |err| {
                    const emsg = std.fmt.allocPrint(self.allocator, "{{\"ok\":false,\"error\":\"{s}\"}}", .{@errorName(err)}) catch "{\"ok\":false}";
                    defer if (emsg.len > 12) self.allocator.free(emsg);
                    wire.writeFrameQuic(&self.session.transport, self.stream_id, emsg) catch {};
                    self.session.transport.closeStream(self.stream_id) catch {};
                    self.state = .done;
                    return false;
                };
                // Forward any bytes that arrived right after the header frame.
                if (self.rx_buf.items.len > 0) {
                    if (self.child) |*c| {
                        const wr_fd = if (self.transport == .fd) c.pipe_fd else c.stdin_fd;
                        if (wr_fd >= 0) compat.writeAllFd(wr_fd, self.rx_buf.items) catch {};
                    }
                    self.rx_buf.clearRetainingCapacity();
                }
            }
        }

        if (self.state == .streaming) {
            if (stream_eof and !self.remote_eof_sent) {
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
                const rd_fd_ptr = if (self.transport == .fd) &c.pipe_fd else &c.stdout_fd;
                if (rd_fd_ptr.* >= 0) {
                    while (true) {
                        const rc = linux.read(rd_fd_ptr.*, &tmp, tmp.len);
                        const e = linux.errno(rc);
                        if (e == .AGAIN or e == .INTR) break;
                        if (e != .SUCCESS or rc == 0) {
                            compat.closeFd(rd_fd_ptr.*);
                            rd_fd_ptr.* = -1;
                            break;
                        }
                        self.session.transport.sendOnStream(self.stream_id, tmp[0..rc]) catch break;
                    }
                }
                if (c.pollExit() != null) {
                    if (rd_fd_ptr.* >= 0) {
                        while (true) {
                            const rc = linux.read(rd_fd_ptr.*, &tmp, tmp.len);
                            if (linux.errno(rc) != .SUCCESS or rc == 0) break;
                            self.session.transport.sendOnStream(self.stream_id, tmp[0..rc]) catch break;
                        }
                        compat.closeFd(rd_fd_ptr.*);
                        rd_fd_ptr.* = -1;
                    }
                    self.session.transport.closeStream(self.stream_id) catch {};
                    self.state = .done;
                }
            }
        }

        return self.state != .done;
    }

    fn handleHeader(self: *ActivePipeStream, mgr: *peer_mgr.PeerManager, raw: []const u8) !void {
        const parsed = try std.json.parseFromSlice(std.json.Value, self.allocator, raw, .{});
        defer parsed.deinit();
        if (parsed.value != .object) return error.InvalidPipeHeader;
        const obj = parsed.value.object;

        const tool_name = getJsonStr(obj, "tool") orelse return error.MissingToolName;
        const direction = getJsonStr(obj, "direction") orelse "both";
        const dry_run = if (obj.get("dry_run")) |v| (v == .bool and v.bool) else false;
        const scopes_s = getJsonStr(obj, "scopes") orelse "";

        // Never execute arbitrary commands: only dispatch registered local tools + check ACL.
        const tool = mgr.config.findTool(tool_name) orelse return error.ToolNotRegistered;
        if (!tool.enabled or tool.remote_cmd.items.len == 0) return error.ToolDisabled;

        var cap_buf: [160]u8 = undefined;
        const cap = try std.fmt.bufPrint(&cap_buf, "pipe:{s}", .{tool_name});
        if (mgr.roster.findPeerByDid(self.session.peer_did)) |peer| {
            if (!peer.allowsCapability(mgr.config, cap)) return error.AccessDenied;
        }

        var argv: std.ArrayList([]const u8) = .empty;
        defer argv.deinit(self.allocator);
        for (tool.remote_cmd.items) |part| try argv.append(self.allocator, part);
        if (obj.get("args")) |a| if (a == .array) {
            for (a.array.items) |it| if (it == .string) try argv.append(self.allocator, it.string);
        };

        var peer_tags_str: []u8 = try self.allocator.dupe(u8, "");
        defer self.allocator.free(peer_tags_str);
        if (mgr.roster.findPeerByDid(self.session.peer_did)) |peer| {
            self.allocator.free(peer_tags_str);
            peer_tags_str = try std.mem.join(self.allocator, ",", peer.tags.items);
        }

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
            .{ .key = "KNOT_SCOPES", .val = scopes_s },
            .{ .key = "KNOT_DIRECTION", .val = direction },
            .{ .key = "KNOT_DRY_RUN", .val = if (dry_run) "1" else "0" },
        };

        self.transport = tool.transport;
        self.child = if (tool.transport == .fd)
            try sandbox_mod.spawnSocketPair(self.allocator, argv.items, &env, &tool.sandbox, false)
        else
            try sandbox_mod.spawnPiped(self.allocator, argv.items, &env, &tool.sandbox);
        try wire.writeFrameQuic(&self.session.transport, self.stream_id, "{\"ok\":true}");
        self.state = .streaming;
    }
};

pub const PipeClientOpts = struct {
    tool: []const u8,
    scopes: []const u8 = "",
    direction: []const u8 = "both",
    dry_run: bool = false,
    args: []const []const u8 = &.{},
    timeout_ms: u32 = 15_000,
};

/// Open a raw full-duplex pipe stream (0x20), negotiate tool header, and pump `input` -> remote -> returned bytes.
pub fn clientPipeExchange(
    allocator: std.mem.Allocator,
    mgr: *peer_mgr.PeerManager,
    sess: *qs.PeerSession,
    opts: PipeClientOpts,
    input_data: []const u8,
) ![]u8 {
    const sid = try openPipeStream(allocator, mgr, sess, opts);

    // Pump input_data in chunks while simultaneously draining remote output so flow control never stalls.
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var tmp: [16384]u8 = undefined;

    var sent: usize = 0;
    var fin_sent = false;
    const deadline = compat.nowMs() + @as(i64, opts.timeout_ms);

    while (compat.nowMs() < deadline) {
        if (sent < input_data.len) {
            const chunk = @min(input_data.len - sent, 16 * 1024);
            try sess.transport.sendOnStream(sid, input_data[sent .. sent + chunk]);
            sent += chunk;
        } else if (!fin_sent) {
            try sess.transport.closeStream(sid);
            fin_sent = true;
        }

        try mgr.tick(5);

        while (true) {
            const n = sess.transport.receiveFromStream(sid, &tmp) catch |err| {
                if (err == error.StreamClosed) return out.toOwnedSlice(allocator);
                return err;
            };
            if (n == 0) break;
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
    const sid = try openPipeStream(allocator, mgr, sess, opts);

    const env = [_]sandbox_mod.EnvPair{
        .{ .key = "KNOT_PROTO", .val = "knot-pipe/1" },
        .{ .key = "KNOT_TOOL", .val = opts.tool },
        .{ .key = "KNOT_SIDE", .val = "client" },
        .{ .key = "KNOT_SELF_DID", .val = mgr.identity.did },
        .{ .key = "KNOT_SELF_NAME", .val = mgr.config.node_name },
        .{ .key = "KNOT_SELF_ROLE", .val = mgr.config.node_role.asStr() },
        .{ .key = "KNOT_PEER_DID", .val = sess.peer_did },
        .{ .key = "KNOT_PEER_NAME", .val = sess.peer_name },
        .{ .key = "KNOT_SCOPES", .val = opts.scopes },
        .{ .key = "KNOT_DIRECTION", .val = opts.direction },
        .{ .key = "KNOT_DRY_RUN", .val = if (opts.dry_run) "1" else "0" },
    };

    var child = if (transport == .fd)
        try sandbox_mod.spawnSocketPair(allocator, local_cmd, &env, null, true)
    else
        try sandbox_mod.spawnPiped(allocator, local_cmd, &env, null);
    defer child.closeAll();

    var tmp: [16384]u8 = undefined;
    var local_eof = false;
    var remote_eof = false;

    while (true) {
        try mgr.tick(5);

        const rd_fd_ptr = if (transport == .fd) &child.pipe_fd else &child.stdout_fd;
        if (rd_fd_ptr.* >= 0) {
            while (true) {
                const rc = linux.read(rd_fd_ptr.*, &tmp, tmp.len);
                const e = linux.errno(rc);
                if (e == .AGAIN or e == .INTR) break;
                if (e != .SUCCESS or rc == 0) {
                    if (transport != .fd) {
                        compat.closeFd(rd_fd_ptr.*);
                        rd_fd_ptr.* = -1;
                    }
                    local_eof = true;
                    sess.transport.closeStream(sid) catch {};
                    break;
                }
                try sess.transport.sendOnStream(sid, tmp[0..rc]);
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
        if (!remote_eof) {
            while (true) {
                const n = sess.transport.receiveFromStream(sid, &tmp) catch |err| {
                    if (err == error.StreamClosed) {
                        remote_eof = true;
                        if (transport == .fd) {
                            if (child.pipe_fd >= 0) _ = linux.shutdown(child.pipe_fd, posix.SHUT.WR);
                        } else if (child.stdin_fd >= 0) {
                            compat.closeFd(child.stdin_fd);
                            child.stdin_fd = -1;
                        }
                    }
                    break;
                };
                if (n == 0) break;
                const wr_fd = if (transport == .fd) child.pipe_fd else child.stdin_fd;
                if (wr_fd >= 0) compat.writeAllFd(wr_fd, tmp[0..n]) catch {};
            }
        }
        if (child.pollExit()) |code| return code;
        if (local_eof and remote_eof) return child.waitExit();
    }
}

pub fn openPipeStream(
    allocator: std.mem.Allocator,
    mgr: *peer_mgr.PeerManager,
    sess: *qs.PeerSession,
    opts: PipeClientOpts,
) !u64 {
    const sid = try sess.transport.openStream();
    try sess.transport.sendOnStream(sid, &[_]u8{@backingInt(wire.StreamKind.pipe)});

    var hdr: std.ArrayList(u8) = .empty;
    defer hdr.deinit(allocator);
    try hdr.appendSlice(allocator, "{\"tool\":");
    try wire.jsonEscapeAppend(allocator, &hdr, opts.tool);
    try hdr.appendSlice(allocator, ",\"scopes\":");
    try wire.jsonEscapeAppend(allocator, &hdr, opts.scopes);
    try hdr.appendSlice(allocator, ",\"direction\":");
    try wire.jsonEscapeAppend(allocator, &hdr, opts.direction);
    try hdr.appendSlice(allocator, ",\"dry_run\":");
    try hdr.appendSlice(allocator, if (opts.dry_run) "true" else "false");
    try hdr.appendSlice(allocator, ",\"args\":[");
    for (opts.args, 0..) |a, i| {
        if (i > 0) try hdr.append(allocator, ',');
        try wire.jsonEscapeAppend(allocator, &hdr, a);
    }
    try hdr.appendSlice(allocator, "]}");

    try wire.writeFrameQuic(&sess.transport, sid, hdr.items);

    var rx_buf: std.ArrayList(u8) = .empty;
    defer rx_buf.deinit(allocator);
    const deadline = compat.nowMs() + @as(i64, opts.timeout_ms);
    var tmp: [4096]u8 = undefined;

    while (compat.nowMs() < deadline) {
        try mgr.tick(10);
        while (true) {
            const n = sess.transport.receiveFromStream(sid, &tmp) catch break;
            if (n == 0) break;
            try rx_buf.appendSlice(allocator, tmp[0..n]);
        }
        if (try wire.tryPopFrameFromBuffer(allocator, &rx_buf, 64 * 1024)) |resp| {
            defer allocator.free(resp);
            const parsed = try std.json.parseFromSlice(std.json.Value, allocator, resp, .{});
            defer parsed.deinit();
            if (parsed.value == .object) {
                if (parsed.value.object.get("ok")) |ok| {
                    if (ok == .bool and ok.bool) return sid;
                }
            }
            return error.PipeRejected;
        }
    }
    return error.PipeTimeout;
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
    try hdr.appendSlice(allocator, ",\"scopes\":");
    try wire.jsonEscapeAppend(allocator, &hdr, opts.scopes);
    try hdr.appendSlice(allocator, ",\"direction\":");
    try wire.jsonEscapeAppend(allocator, &hdr, opts.direction);
    try hdr.appendSlice(allocator, ",\"dry_run\":");
    try wire.jsonEscapeAppend(allocator, &hdr, if (opts.dry_run) "true" else "false");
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
        .{ .key = "KNOT_SCOPES", .val = opts.scopes },
        .{ .key = "KNOT_DIRECTION", .val = opts.direction },
        .{ .key = "KNOT_DRY_RUN", .val = if (opts.dry_run) "1" else "0" },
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
    var local_eof = false;
    var remote_eof = false;

    while (true) {
        const rd_fd = if (transport == .fd) child.pipe_fd else child.stdout_fd;
        var fds = [_]posix.pollfd{
            .{ .fd = if (!local_eof and rd_fd >= 0) rd_fd else -1, .events = posix.POLL.IN, .revents = 0 },
            .{ .fd = if (!remote_eof) stream_fd else -1, .events = posix.POLL.IN, .revents = 0 },
            .{ .fd = if (transport == .stdio and child.stderr_fd >= 0) child.stderr_fd else -1, .events = posix.POLL.IN, .revents = 0 },
        };
        _ = linux.poll(&fds, fds.len, 15);

        const rd_fd_ptr = if (transport == .fd) &child.pipe_fd else &child.stdout_fd;
        if (!local_eof and rd_fd_ptr.* >= 0 and (fds[0].revents & (posix.POLL.IN | posix.POLL.HUP)) != 0) {
            while (true) {
                const rc = linux.read(rd_fd_ptr.*, &tmp, tmp.len);
                const e = linux.errno(rc);
                if (e == .AGAIN or e == .INTR) break;
                if (e != .SUCCESS or rc == 0) {
                    if (transport != .fd) {
                        compat.closeFd(rd_fd_ptr.*);
                        rd_fd_ptr.* = -1;
                    }
                    local_eof = true;
                    _ = linux.shutdown(stream_fd, posix.SHUT.WR);
                    break;
                }
                compat.writeAllFd(stream_fd, tmp[0..rc]) catch {
                    local_eof = true;
                    break;
                };
            }
        }
        if (transport == .stdio and child.stderr_fd >= 0 and (fds[2].revents & (posix.POLL.IN | posix.POLL.HUP)) != 0) {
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
        if (!remote_eof and (fds[1].revents & (posix.POLL.IN | posix.POLL.HUP | posix.POLL.ERR)) != 0) {
            while (true) {
                const rc = linux.read(stream_fd, &tmp, tmp.len);
                const e = linux.errno(rc);
                if (e == .AGAIN or e == .INTR) break;
                if (e != .SUCCESS or rc == 0) {
                    remote_eof = true;
                    if (transport == .fd) {
                        if (child.pipe_fd >= 0) _ = linux.shutdown(child.pipe_fd, posix.SHUT.WR);
                    } else if (child.stdin_fd >= 0) {
                        compat.closeFd(child.stdin_fd);
                        child.stdin_fd = -1;
                    }
                    break;
                }
                const wr_fd = if (transport == .fd) child.pipe_fd else child.stdin_fd;
                if (wr_fd >= 0) compat.writeAllFd(wr_fd, tmp[0..rc]) catch {};
            }
        }
        if (child.pollExit()) |code| return code;
        if (local_eof and remote_eof) return child.waitExit();
    }
}
