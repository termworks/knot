const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;
const liblink = @import("liblink");
const ui = @import("../core/ui.zig");
const compat = @import("../core/compat.zig");
const config_mod = @import("../core/lua/config.zig");
const wire = @import("../mesh/wire.zig");
const qs = @import("../mesh/quic_session.zig");
const peer_mgr = @import("../mesh/peer_mgr.zig");
const forward = @import("../proxy/forward.zig");

const attached = liblink.attached;

extern "c" fn setenv(name: [*:0]const u8, value: [*:0]const u8, overwrite: c_int) c_int;
extern "c" fn unsetenv(name: [*:0]const u8) c_int;
extern "c" fn execv(path: [*:0]const u8, argv: [*:null]const ?[*:0]const u8) c_int;

pub const SafeExecResult = struct {
    pid: posix.pid_t,
    stdin_fd: posix.fd_t,
    stdout_fd: posix.fd_t,
    stderr_fd: posix.fd_t,
};

pub const SafePtyResult = struct {
    pid: posix.pid_t,
    pty: liblink.platform.pty.Pty,
};

fn validateShellStrings(cd: []const u8, cmd: []const u8) !void {
    if (cd.len >= 4096 or cmd.len >= 16384) return error.InvalidRequest;
    if (std.mem.indexOfScalar(u8, cd, 0) != null) return error.InvalidRequest;
    if (std.mem.indexOfScalar(u8, cmd, 0) != null) return error.InvalidRequest;
}

fn stripKnotSecretEnv() void {
    _ = unsetenv("KNOT_INVITE_URI");
    _ = unsetenv("KNOT_SHARE_URI");
}

pub fn spawnExecSafe(cd: []const u8, cmd: []const u8) !SafeExecResult {
    try validateShellStrings(cd, cmd);

    var in_pipe: [2]i32 = undefined;
    var out_pipe: [2]i32 = undefined;
    var err_pipe: [2]i32 = undefined;
    if (linux.errno(linux.pipe2(&in_pipe, .{ .CLOEXEC = true })) != .SUCCESS) return error.PipeFailed;
    errdefer {
        compat.closeFd(in_pipe[0]);
        compat.closeFd(in_pipe[1]);
    }
    if (linux.errno(linux.pipe2(&out_pipe, .{ .CLOEXEC = true })) != .SUCCESS) return error.PipeFailed;
    errdefer {
        compat.closeFd(out_pipe[0]);
        compat.closeFd(out_pipe[1]);
    }
    if (linux.errno(linux.pipe2(&err_pipe, .{ .CLOEXEC = true })) != .SUCCESS) return error.PipeFailed;
    errdefer {
        compat.closeFd(err_pipe[0]);
        compat.closeFd(err_pipe[1]);
    }

    var cd_buf: [4096]u8 = undefined;
    if (cd.len > 0) {
        @memcpy(cd_buf[0..cd.len], cd);
        cd_buf[cd.len] = 0;
    }
    var cmd_buf: [16384]u8 = undefined;
    @memcpy(cmd_buf[0..cmd.len], cmd);
    cmd_buf[cmd.len] = 0;

    const pid_rc = linux.fork();
    if (linux.errno(pid_rc) != .SUCCESS) return error.ForkFailed;
    const pid: posix.pid_t = @intCast(pid_rc);

    if (pid == 0) {
        _ = linux.setpgid(0, 0);
        if (in_pipe[0] != 0) _ = linux.dup2(in_pipe[0], 0);
        if (out_pipe[1] != 1) _ = linux.dup2(out_pipe[1], 1);
        if (err_pipe[1] != 2) _ = linux.dup2(err_pipe[1], 2);
        _ = linux.fcntl(0, posix.F.SETFD, @as(usize, 0));
        _ = linux.fcntl(1, posix.F.SETFD, @as(usize, 0));
        _ = linux.fcntl(2, posix.F.SETFD, @as(usize, 0));
        compat.closeFdsFrom(3);
        compat.dropAllCaps();
        stripKnotSecretEnv();
        if (cd.len > 0) {
            if (linux.errno(linux.chdir(cd_buf[0..cd.len :0])) != .SUCCESS) linux.exit_group(126);
        }
        const argv = [_:null]?[*:0]const u8{ "/bin/sh", "-c", cmd_buf[0..cmd.len :0] };
        _ = execv("/bin/sh", &argv);
        linux.exit_group(127);
    }

    compat.closeFd(in_pipe[0]);
    compat.closeFd(out_pipe[1]);
    compat.closeFd(err_pipe[1]);
    forward.setNonBlock(in_pipe[1]);
    forward.setNonBlock(out_pipe[0]);
    forward.setNonBlock(err_pipe[0]);
    return .{
        .pid = pid,
        .stdin_fd = in_pipe[1],
        .stdout_fd = out_pipe[0],
        .stderr_fd = err_pipe[0],
    };
}

fn createPtySafe(allocator: std.mem.Allocator) !liblink.platform.pty.Pty {
    const open_rc = linux.open("/dev/ptmx", .{ .ACCMODE = .RDWR, .NOCTTY = true, .CLOEXEC = true }, 0);
    if (linux.errno(open_rc) != .SUCCESS) return error.PtyOpenFailed;
    const master_fd: posix.fd_t = @intCast(open_rc);
    errdefer compat.closeFd(master_fd);

    // TIOCSPTLCK (0x40045431) unlocks slave PTY; TIOCGPTN (0x80045430) reads its pts number.
    var unlock: c_int = 0;
    if (linux.errno(linux.ioctl(master_fd, 0x40045431, @intFromPtr(&unlock))) != .SUCCESS) return error.UnlockPtFailed;
    var ptn: c_uint = 0;
    if (linux.errno(linux.ioctl(master_fd, 0x80045430, @intFromPtr(&ptn))) != .SUCCESS) return error.PtyNameFailed;

    const slave_path = try std.fmt.allocPrint(allocator, "/dev/pts/{d}", .{ptn});
    return .{
        .master_fd = master_fd,
        .slave_path = slave_path,
        .allocator = allocator,
    };
}

pub fn spawnPtySafe(
    allocator: std.mem.Allocator,
    rows: u16,
    cols: u16,
    term: []const u8,
    cd: []const u8,
    cmd: []const u8,
) !SafePtyResult {
    try validateShellStrings(cd, cmd);

    var pty = try createPtySafe(allocator);
    errdefer pty.deinit();
    pty.setWindowSize(if (rows == 0) 24 else rows, if (cols == 0) 80 else cols) catch {};
    forward.setNonBlock(pty.master_fd);

    var slave_z_buf: [64]u8 = undefined;
    if (pty.slave_path.len >= slave_z_buf.len) return error.PtyNameFailed;
    @memcpy(slave_z_buf[0..pty.slave_path.len], pty.slave_path);
    slave_z_buf[pty.slave_path.len] = 0;

    var term_buf: [65]u8 = undefined;
    const tlen = @min(term.len, 64);
    @memcpy(term_buf[0..tlen], term[0..tlen]);
    term_buf[tlen] = 0;

    var cd_buf: [4096]u8 = undefined;
    if (cd.len > 0) {
        @memcpy(cd_buf[0..cd.len], cd);
        cd_buf[cd.len] = 0;
    }
    var cmd_buf: [16384]u8 = undefined;
    if (cmd.len > 0) {
        @memcpy(cmd_buf[0..cmd.len], cmd);
        cmd_buf[cmd.len] = 0;
    }

    const shell_slice = compat.getenv("SHELL") orelse "/bin/sh";
    var shell_buf: [256]u8 = undefined;
    const slen = @min(shell_slice.len, shell_buf.len - 1);
    @memcpy(shell_buf[0..slen], shell_slice[0..slen]);
    shell_buf[slen] = 0;

    const pid_rc = linux.fork();
    if (linux.errno(pid_rc) != .SUCCESS) return error.ForkFailed;
    const pid: posix.pid_t = @intCast(pid_rc);

    if (pid == 0) {
        _ = linux.setsid();
        const s_rc = linux.open(slave_z_buf[0..pty.slave_path.len :0], .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0);
        if (linux.errno(s_rc) != .SUCCESS) linux.exit_group(126);
        const slave_fd: posix.fd_t = @intCast(s_rc);
        _ = linux.ioctl(slave_fd, 0x540E, 0); // TIOCSCTTY
        if (slave_fd != 0) _ = linux.dup2(slave_fd, 0);
        if (slave_fd != 1) _ = linux.dup2(slave_fd, 1);
        if (slave_fd != 2) _ = linux.dup2(slave_fd, 2);
        _ = linux.fcntl(0, posix.F.SETFD, @as(usize, 0));
        _ = linux.fcntl(1, posix.F.SETFD, @as(usize, 0));
        _ = linux.fcntl(2, posix.F.SETFD, @as(usize, 0));
        compat.closeFdsFrom(3);
        compat.dropAllCaps();
        stripKnotSecretEnv();
        if (tlen > 0) _ = setenv("TERM", term_buf[0..tlen :0], 1);
        if (cd.len > 0) {
            if (linux.errno(linux.chdir(cd_buf[0..cd.len :0])) != .SUCCESS) linux.exit_group(126);
        }
        const sh_z: [*:0]const u8 = shell_buf[0..slen :0];
        if (cmd.len > 0) {
            const argv = [_:null]?[*:0]const u8{ sh_z, "-c", cmd_buf[0..cmd.len :0] };
            _ = execv(sh_z, &argv);
        } else {
            const argv = [_:null]?[*:0]const u8{sh_z};
            _ = execv(sh_z, &argv);
        }
        const fb_argv = [_:null]?[*:0]const u8{"/bin/sh"};
        _ = execv("/bin/sh", &fb_argv);
        linux.exit_group(127);
    }

    return .{ .pid = pid, .pty = pty };
}

pub fn sendAccessDenied(transport: anytype, stream_id: u64) void {
    attached.sendFrame(transport, stream_id, .err, "RelayNoShellAccess") catch {};
}

const SshMode = enum {
    awaiting_req,
    exec_running,
    pty_running,
    cp_put,
    done,
};

pub const ActiveSshStream = struct {
    const MAX_SSH_RX_BUF: usize = 256 * 1024;
    const MAX_CP_BYTES: usize = 32 * 1024 * 1024;
    const REQ_TIMEOUT_MS: i64 = 10_000;
    const IDLE_TIMEOUT_MS: i64 = 300_000;

    allocator: std.mem.Allocator,
    session: *qs.PeerSession,
    stream_id: u64,
    mode: SshMode = .awaiting_req,
    created_ms: i64,
    last_active_ms: i64,
    rx_buf: std.ArrayList(u8) = .empty,

    // Active child state (exec or pty)
    child_pid: posix.pid_t = 0,
    stdin_fd: posix.fd_t = -1,
    stdout_fd: posix.fd_t = -1,
    stderr_fd: posix.fd_t = -1,
    pty: ?liblink.platform.pty.Pty = null,

    // Active cp_put state
    cp_path: ?[]u8 = null,
    cp_mode: u32 = 0o644,
    cp_data: std.ArrayList(u8) = .empty,

    pub fn init(allocator: std.mem.Allocator, session: *qs.PeerSession, stream_id: u64) !*ActiveSshStream {
        const s = try allocator.create(ActiveSshStream);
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

    pub fn deinit(self: *ActiveSshStream) void {
        if (self.child_pid > 0) {
            compat.killAndReap(self.child_pid);
            self.child_pid = -1;
        }
        self.rx_buf.deinit(self.allocator);
        if (self.stdin_fd >= 0) compat.closeFd(self.stdin_fd);
        if (self.stdout_fd >= 0) compat.closeFd(self.stdout_fd);
        if (self.stderr_fd >= 0) compat.closeFd(self.stderr_fd);
        if (self.pty) |*p| p.deinit();
        if (self.cp_path) |p| self.allocator.free(p);
        self.cp_data.deinit(self.allocator);
        self.allocator.destroy(self);
    }

    pub fn tick(self: *ActiveSshStream, mgr: *peer_mgr.PeerManager) bool {
        if (self.mode == .done) return false;
        const now = compat.monoMs();
        if (self.mode == .awaiting_req and (now - self.created_ms) > REQ_TIMEOUT_MS) {
            self.session.transport.closeStream(self.stream_id) catch {};
            self.mode = .done;
            return false;
        }
        if ((now - self.last_active_ms) > IDLE_TIMEOUT_MS) {
            self.session.transport.closeStream(self.stream_id) catch {};
            self.mode = .done;
            return false;
        }

        // Pull available bytes from QUIC stream.
        var tmp: [8192]u8 = undefined;
        var stream_eof = false;
        var rounds: usize = 0;
        while (rounds < 32) : (rounds += 1) {
            const n = self.session.transport.receiveFromStream(self.stream_id, &tmp) catch |err| {
                if (err == error.StreamClosed) stream_eof = true;
                break;
            };
            if (n == 0) break;
            self.last_active_ms = now;
            if (self.rx_buf.items.len + n > MAX_SSH_RX_BUF) {
                self.session.transport.closeStream(self.stream_id) catch {};
                self.mode = .done;
                return false;
            }
            self.rx_buf.appendSlice(self.allocator, tmp[0..n]) catch break;
        }

        // Handle incoming frames.
        while (true) {
            const maybe_frame = attached.tryPopFrame(self.allocator, &self.rx_buf) catch {
                self.session.transport.closeStream(self.stream_id) catch {};
                self.mode = .done;
                return false;
            };
            const frame_val = maybe_frame orelse break;
            var frame = frame_val;
            defer frame.deinit(self.allocator);
            self.handleFrame(mgr, frame) catch |err| {
                attached.sendFrame(&self.session.transport, self.stream_id, .err, @errorName(err)) catch {};
                self.session.transport.closeStream(self.stream_id) catch {};
                self.mode = .done;
                return false;
            };
        }

        // Pump child output back over QUIC stream.
        switch (self.mode) {
            .exec_running => self.pumpExec(),
            .pty_running => self.pumpPty(),
            else => {},
        }

        if (stream_eof) {
            if (self.mode == .awaiting_req or self.mode == .cp_put) {
                self.mode = .done;
            } else if (self.mode == .exec_running and self.stdin_fd >= 0) {
                compat.closeFd(self.stdin_fd);
                self.stdin_fd = -1;
            }
        }
        return self.mode != .done;
    }

    fn handleFrame(self: *ActiveSshStream, mgr: *peer_mgr.PeerManager, frame: attached.Frame) !void {
        const peer = mgr.roster.findPeerByDid(self.session.peer_did) orelse return error.AccessDenied;

        switch (self.mode) {
            .awaiting_req => switch (frame.msg_type) {
                .req_exec => {
                    if (!peer.allowsCapability(mgr.config, "exec")) return error.AccessDenied;
                    const req = try attached.decodeExecReq(frame.payload);
                    const spawned = try spawnExecSafe(req.cd, req.cmd);
                    self.child_pid = spawned.pid;
                    self.stdin_fd = spawned.stdin_fd;
                    self.stdout_fd = spawned.stdout_fd;
                    self.stderr_fd = spawned.stderr_fd;
                    self.mode = .exec_running;
                },
                .req_pty => {
                    if (!peer.allowsCapability(mgr.config, "ssh")) return error.AccessDenied;
                    const req = try attached.decodePtyReq(frame.payload);
                    const safe_term = if (isSafeTerm(req.term)) req.term else "xterm-256color";
                    const spawned = try spawnPtySafe(self.allocator, req.rows, req.cols, safe_term, req.cd, req.cmd);
                    self.child_pid = spawned.pid;
                    self.pty = spawned.pty;
                    self.mode = .pty_running;
                },
                .req_cp_put => {
                    if (!peer.allowsCapability(mgr.config, "sftp")) return error.AccessDenied;
                    const req = try attached.decodeCpPutReq(frame.payload);
                    if (isForbiddenSftpPath(self.allocator, req.path)) return error.AccessDenied;
                    self.cp_path = try compat.expandTilde(self.allocator, req.path);
                    self.cp_mode = (if (req.mode == 0) @as(u32, 0o644) else req.mode) & 0o777;
                    self.mode = .cp_put;
                },
                .req_cp_get => {
                    if (!peer.allowsCapability(mgr.config, "sftp")) return error.AccessDenied;
                    if (isForbiddenSftpPath(self.allocator, frame.payload)) return error.AccessDenied;
                    const exp = try compat.expandTilde(self.allocator, frame.payload);
                    defer self.allocator.free(exp);
                    const data = try compat.readRegularFileNoFollow(self.allocator, exp, MAX_CP_BYTES);
                    defer self.allocator.free(data);

                    var off: usize = 0;
                    while (off < data.len) {
                        const chunk = @min(data.len - off, 32 * 1024);
                        try attached.sendFrame(&self.session.transport, self.stream_id, .data, data[off .. off + chunk]);
                        off += chunk;
                    }
                    try attached.sendFrame(&self.session.transport, self.stream_id, .eof, "");
                    const exit_b = [_]u8{0};
                    try attached.sendFrame(&self.session.transport, self.stream_id, .exit, &exit_b);
                    try self.session.transport.closeStream(self.stream_id);
                    self.mode = .done;
                },
                else => return error.UnexpectedFrame,
            },
            .exec_running => switch (frame.msg_type) {
                .data => {
                    if (self.stdin_fd >= 0 and frame.payload.len > 0) {
                        forward.writeNonblockWithRetry(self.stdin_fd, frame.payload) catch {};
                    }
                },
                .eof => {
                    if (self.stdin_fd >= 0) {
                        compat.closeFd(self.stdin_fd);
                        self.stdin_fd = -1;
                    }
                },
                else => {},
            },
            .pty_running => switch (frame.msg_type) {
                .data => {
                    if (self.pty) |*p| {
                        if (frame.payload.len > 0) _ = p.write(frame.payload) catch {};
                    }
                },
                .winch => {
                    if (frame.payload.len >= 4) {
                        const rows = std.mem.readInt(u16, frame.payload[0..2], .big);
                        const cols = std.mem.readInt(u16, frame.payload[2..4], .big);
                        if (self.pty) |*p| p.setWindowSize(rows, cols) catch {};
                    }
                },
                .eof => {
                    if (self.pty) |*p| _ = p.write(&[_]u8{0x04}) catch {};
                },
                else => {},
            },
            .cp_put => switch (frame.msg_type) {
                .data => {
                    if (self.cp_data.items.len + frame.payload.len > MAX_CP_BYTES) return error.FileTooLarge;
                    try self.cp_data.appendSlice(self.allocator, frame.payload);
                },
                .eof => {
                    if (isForbiddenSftpPath(self.allocator, self.cp_path.?)) return error.AccessDenied;
                    try compat.writeFileAtomic(self.allocator, self.cp_path.?, self.cp_data.items, self.cp_mode & 0o777);
                    const exit_b = [_]u8{0};
                    try attached.sendFrame(&self.session.transport, self.stream_id, .exit, &exit_b);
                    try self.session.transport.closeStream(self.stream_id);
                    self.mode = .done;
                },
                else => {},
            },
            .done => {},
        }
    }

    fn isSafeTerm(t: []const u8) bool {
        if (t.len == 0 or t.len > 64) return false;
        for (t) |c| {
            const ok = std.ascii.isAlphanumeric(c) or c == '-' or c == '_' or c == '.' or c == '+' or c == '/';
            if (!ok) return false;
        }
        return true;
    }

    fn pumpExec(self: *ActiveSshStream) void {
        var buf: [8192]u8 = undefined;
        if (self.stdout_fd >= 0) {
            var rounds: usize = 0;
            while (rounds < 16) : (rounds += 1) {
                if (!self.session.streamWritable(self.stream_id, buf.len + 16)) break;
                const rc = linux.read(self.stdout_fd, &buf, buf.len);
                const e = linux.errno(rc);
                if (e == .AGAIN or e == .INTR) break;
                if (e != .SUCCESS or rc == 0) {
                    compat.closeFd(self.stdout_fd);
                    self.stdout_fd = -1;
                    break;
                }
                self.last_active_ms = compat.monoMs();
                attached.sendFrame(&self.session.transport, self.stream_id, .data, buf[0..rc]) catch {};
            }
        }
        if (self.stderr_fd >= 0) {
            var rounds: usize = 0;
            while (rounds < 16) : (rounds += 1) {
                if (!self.session.streamWritable(self.stream_id, buf.len + 16)) break;
                const rc = linux.read(self.stderr_fd, &buf, buf.len);
                const e = linux.errno(rc);
                if (e == .AGAIN or e == .INTR) break;
                if (e != .SUCCESS or rc == 0) {
                    compat.closeFd(self.stderr_fd);
                    self.stderr_fd = -1;
                    break;
                }
                self.last_active_ms = compat.monoMs();
                attached.sendFrame(&self.session.transport, self.stream_id, .stderr, buf[0..rc]) catch {};
            }
        }
        var status: i32 = 0;
        const wrc = linux.waitpid(self.child_pid, &status, linux.W.NOHANG);
        if (linux.errno(wrc) == .SUCCESS and wrc > 0) {
            self.child_pid = -1;
            if (self.stdout_fd >= 0) {
                var fin: usize = 0;
                while (fin < 64) : (fin += 1) {
                    const rc = linux.read(self.stdout_fd, &buf, buf.len);
                    if (linux.errno(rc) != .SUCCESS or rc == 0) break;
                    attached.sendFrame(&self.session.transport, self.stream_id, .data, buf[0..rc]) catch {};
                }
                compat.closeFd(self.stdout_fd);
                self.stdout_fd = -1;
            }
            if (self.stderr_fd >= 0) {
                var fin: usize = 0;
                while (fin < 64) : (fin += 1) {
                    const rc = linux.read(self.stderr_fd, &buf, buf.len);
                    if (linux.errno(rc) != .SUCCESS or rc == 0) break;
                    attached.sendFrame(&self.session.transport, self.stream_id, .stderr, buf[0..rc]) catch {};
                }
                compat.closeFd(self.stderr_fd);
                self.stderr_fd = -1;
            }
            const ustatus: u32 = @bitCast(status);
            const code: u8 = if ((ustatus & 0x7f) == 0) @intCast((ustatus >> 8) & 0xff) else @intCast(128 + (ustatus & 0x7f));
            const exit_b = [_]u8{code};
            attached.sendFrame(&self.session.transport, self.stream_id, .eof, "") catch {};
            attached.sendFrame(&self.session.transport, self.stream_id, .exit, &exit_b) catch {};
            self.session.transport.closeStream(self.stream_id) catch {};
            self.mode = .done;
        }
    }

    fn pumpPty(self: *ActiveSshStream) void {
        var buf: [8192]u8 = undefined;
        if (self.pty) |*p| {
            var rounds: usize = 0;
            while (rounds < 16) : (rounds += 1) {
                if (!self.session.streamWritable(self.stream_id, buf.len + 16)) break;
                const rc = linux.read(p.master_fd, &buf, buf.len);
                const e = linux.errno(rc);
                if (e == .AGAIN or e == .INTR) break;
                if (e != .SUCCESS or rc == 0) break;
                self.last_active_ms = compat.monoMs();
                attached.sendFrame(&self.session.transport, self.stream_id, .data, buf[0..rc]) catch {};
            }
        }
        var status: i32 = 0;
        const wrc = linux.waitpid(self.child_pid, &status, linux.W.NOHANG);
        if (linux.errno(wrc) == .SUCCESS and wrc > 0) {
            self.child_pid = -1;
            if (self.pty) |*p| {
                var fin: usize = 0;
                while (fin < 64) : (fin += 1) {
                    const rc = linux.read(p.master_fd, &buf, buf.len);
                    if (linux.errno(rc) != .SUCCESS or rc == 0) break;
                    attached.sendFrame(&self.session.transport, self.stream_id, .data, buf[0..rc]) catch {};
                }
            }
            const ustatus: u32 = @bitCast(status);
            const code: u8 = if ((ustatus & 0x7f) == 0) @intCast((ustatus >> 8) & 0xff) else @intCast(128 + (ustatus & 0x7f));
            const exit_b = [_]u8{code};
            attached.sendFrame(&self.session.transport, self.stream_id, .eof, "") catch {};
            attached.sendFrame(&self.session.transport, self.stream_id, .exit, &exit_b) catch {};
            self.session.transport.closeStream(self.stream_id) catch {};
            self.mode = .done;
        }
    }
};

fn pathMatchesDir(path: []const u8, dir: []const u8) bool {
    if (dir.len == 0) return false;
    const clean = std.mem.trimEnd(u8, dir, "/");
    if (clean.len == 0) return false;
    if (std.mem.eql(u8, path, clean)) return true;
    return path.len > clean.len and std.mem.startsWith(u8, path, clean) and path[clean.len] == '/';
}

fn pathMatchesDirOrReal(allocator: std.mem.Allocator, path: []const u8, dir: []const u8) bool {
    if (pathMatchesDir(path, dir)) return true;
    if (compat.realpathAlloc(allocator, dir)) |rdir| {
        defer allocator.free(rdir);
        if (pathMatchesDir(path, rdir)) return true;
    }
    return false;
}

fn isProtectedKnotPath(allocator: std.mem.Allocator, path: []const u8) bool {
    if (std.mem.startsWith(u8, path, "/proc/") or std.mem.startsWith(u8, path, "/sys/") or std.mem.startsWith(u8, path, "/dev/")) return true;
    if (pathMatchesDirOrReal(allocator, path, "/etc/knot") or
        pathMatchesDirOrReal(allocator, path, "/var/lib/knot") or
        pathMatchesDirOrReal(allocator, path, "/run/knot")) return true;
    var tmp_rt_buf: [48]u8 = undefined;
    if (std.fmt.bufPrint(&tmp_rt_buf, "/tmp/knot-{d}", .{compat.getUid()})) |tmp_rt| {
        if (pathMatchesDirOrReal(allocator, path, tmp_rt)) return true;
    } else |_| {}

    const env_dirs = [_][:0]const u8{ "KNOT_STATE_DIR", "KNOT_CONFIG_DIR", "KNOT_DATA_DIR", "KNOT_RUNTIME_DIR" };
    for (env_dirs) |k| {
        if (compat.getenv(k)) |v| if (v.len > 0) {
            const exp = compat.expandTilde(allocator, std.mem.trimEnd(u8, v, "/")) catch continue;
            defer allocator.free(exp);
            if (pathMatchesDirOrReal(allocator, path, exp)) return true;
        };
    }
    const env_files = [_][:0]const u8{ "KNOT_CONFIG", "KNOT_SOCKET" };
    for (env_files) |k| {
        if (compat.getenv(k)) |v| if (v.len > 0) {
            const exp = compat.expandTilde(allocator, v) catch continue;
            defer allocator.free(exp);
            if (std.mem.eql(u8, path, exp)) return true;
            if (compat.realpathAlloc(allocator, exp)) |rexp| {
                defer allocator.free(rexp);
                if (std.mem.eql(u8, path, rexp)) return true;
            }
        };
    }
    const xdg_vars = [_][:0]const u8{ "XDG_STATE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_RUNTIME_DIR" };
    for (xdg_vars) |k| {
        if (compat.getenv(k)) |v| if (v.len > 0) {
            const clean = std.mem.trimEnd(u8, v, "/");
            const d = std.fmt.allocPrint(allocator, "{s}/knot", .{clean}) catch return true;
            defer allocator.free(d);
            if (pathMatchesDirOrReal(allocator, path, d)) return true;
        };
    }
    const home = std.mem.trimEnd(u8, compat.getHome(), "/");
    if (home.len > 0 and !std.mem.eql(u8, home, "/nonexistent")) {
        const home_subs = [_][]const u8{ "/.local/state/knot", "/.config/knot", "/.local/share/knot" };
        for (home_subs) |sub| {
            const d = std.fmt.allocPrint(allocator, "{s}{s}", .{ home, sub }) catch return true;
            defer allocator.free(d);
            if (pathMatchesDirOrReal(allocator, path, d)) return true;
        }
        if (compat.realpathAlloc(allocator, home)) |rhome| {
            defer allocator.free(rhome);
            for (home_subs) |sub| {
                const d = std.fmt.allocPrint(allocator, "{s}{s}", .{ rhome, sub }) catch return true;
                defer allocator.free(d);
                if (pathMatchesDir(path, d)) return true;
            }
        }
    }
    return false;
}

// Resolve deepest existing ancestor via realpath and lexically normalize remaining path segments.
pub fn canonicalizePathWithAncestor(allocator: std.mem.Allocator, expanded: []const u8) ![]u8 {
    if (expanded.len == 0 or expanded[0] != '/') return error.RelativePathForbidden;
    var segs = std.mem.splitScalar(u8, expanded, '/');
    while (segs.next()) |seg| {
        if (std.mem.eql(u8, seg, "..")) return error.PathTraversal;
    }
    if (compat.realpathAlloc(allocator, expanded)) |real| return real;

    var cur: []const u8 = expanded;
    var tail: std.ArrayList([]const u8) = .empty;
    defer tail.deinit(allocator);
    while (true) {
        const base = std.fs.path.basename(cur);
        const parent = std.fs.path.dirname(cur) orelse return error.InvalidPath;
        if (base.len > 0 and !std.mem.eql(u8, base, ".")) {
            try tail.append(allocator, base);
        }
        if (std.mem.eql(u8, parent, cur)) return error.InvalidPath;
        if (compat.realpathAlloc(allocator, parent)) |rparent| {
            defer allocator.free(rparent);
            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(allocator);
            const clean_p = std.mem.trimEnd(u8, rparent, "/");
            try out.appendSlice(allocator, clean_p);
            var ti = tail.items.len;
            while (ti > 0) {
                ti -= 1;
                try out.append(allocator, '/');
                try out.appendSlice(allocator, tail.items[ti]);
            }
            if (out.items.len == 0) try out.append(allocator, '/');
            return out.toOwnedSlice(allocator);
        }
        cur = parent;
    }
}

pub fn isForbiddenSftpPath(allocator: std.mem.Allocator, raw_path: []const u8) bool {
    if (raw_path.len == 0 or std.mem.indexOfScalar(u8, raw_path, 0) != null) return true;
    const expanded = compat.expandTilde(allocator, raw_path) catch return true;
    defer allocator.free(expanded);
    if (expanded.len == 0 or expanded[0] != '/') return true;
    if (compat.lstatPath(expanded)) |lst| {
        if (lst.isLink() or lst.isSock()) return true;
    }
    const canon = canonicalizePathWithAncestor(allocator, expanded) catch return true;
    defer allocator.free(canon);
    if (isProtectedKnotPath(allocator, expanded)) return true;
    if (isProtectedKnotPath(allocator, canon)) return true;
    return false;
}

pub const ExecOutput = struct {
    exit_code: u8 = 0,
    stdout: []u8,
    stderr: []u8,

    pub fn deinit(self: *ExecOutput, allocator: std.mem.Allocator) void {
        allocator.free(self.stdout);
        allocator.free(self.stderr);
    }
};

const MAX_CLIENT_RX_BUF: usize = 256 * 1024;
const MAX_CLIENT_CAPTURE_BYTES: usize = 16 * 1024 * 1024;

pub fn clientExec(
    allocator: std.mem.Allocator,
    mgr: *peer_mgr.PeerManager,
    sess: *qs.PeerSession,
    cd: []const u8,
    cmd: []const u8,
    timeout_ms: u32,
) !ExecOutput {
    const cid_key = qs.cidToU64(sess.local_cid);
    const sid = try sess.transport.openStream();
    try sess.transport.sendOnStream(sid, &[_]u8{@backingInt(wire.StreamKind.ssh)});
    const req = try attached.encodeExecReq(allocator, cd, cmd);
    defer allocator.free(req);
    try attached.sendFrame(&sess.transport, sid, .req_exec, req);
    try attached.sendFrame(&sess.transport, sid, .eof, "");

    var rx_buf: std.ArrayList(u8) = .empty;
    defer rx_buf.deinit(allocator);
    var out_buf: std.ArrayList(u8) = .empty;
    errdefer out_buf.deinit(allocator);
    var err_buf: std.ArrayList(u8) = .empty;
    errdefer err_buf.deinit(allocator);

    const deadline = compat.monoMs() + @as(i64, timeout_ms);
    var tmp: [8192]u8 = undefined;
    while (compat.monoMs() < deadline) {
        try mgr.tick(10);
        const live = mgr.sessions.get(cid_key) orelse return error.ConnectionClosed;
        var stream_closed = false;
        while (true) {
            const n = live.transport.receiveFromStream(sid, &tmp) catch |err| {
                if (err == error.StreamClosed) stream_closed = true;
                break;
            };
            if (n == 0) break;
            if (rx_buf.items.len + n > MAX_CLIENT_RX_BUF) return error.FrameTooLarge;
            try rx_buf.appendSlice(allocator, tmp[0..n]);
        }
        while (try attached.tryPopFrame(allocator, &rx_buf)) |fv| {
            var frame = fv;
            defer frame.deinit(allocator);
            switch (frame.msg_type) {
                .data => {
                    if (out_buf.items.len + frame.payload.len > MAX_CLIENT_CAPTURE_BYTES) return error.FrameTooLarge;
                    try out_buf.appendSlice(allocator, frame.payload);
                },
                .stderr => {
                    if (err_buf.items.len + frame.payload.len > MAX_CLIENT_CAPTURE_BYTES) return error.FrameTooLarge;
                    try err_buf.appendSlice(allocator, frame.payload);
                },
                .err => return error.RemoteExecFailed,
                .exit => {
                    const code: u8 = if (frame.payload.len > 0) frame.payload[0] else 0;
                    return .{
                        .exit_code = code,
                        .stdout = try out_buf.toOwnedSlice(allocator),
                        .stderr = try err_buf.toOwnedSlice(allocator),
                    };
                },
                else => {},
            }
        }
        if (stream_closed or live.transport.isRemoteClosed()) return error.ConnectionClosed;
    }
    return error.ExecTimeout;
}

pub fn clientPtyCommand(
    allocator: std.mem.Allocator,
    mgr: *peer_mgr.PeerManager,
    sess: *qs.PeerSession,
    rows: u16,
    cols: u16,
    cd: []const u8,
    cmd: []const u8,
    interactive_stdio: bool,
    timeout_ms: u32,
) !ExecOutput {
    const cid_key = qs.cidToU64(sess.local_cid);
    const sid = try sess.transport.openStream();
    try sess.transport.sendOnStream(sid, &[_]u8{@backingInt(wire.StreamKind.ssh)});
    const term = compat.getenv("TERM") orelse "xterm-256color";
    const req = try attached.encodePtyReq(allocator, rows, cols, term, cd, cmd);
    defer allocator.free(req);
    try attached.sendFrame(&sess.transport, sid, .req_pty, req);

    var rx_buf: std.ArrayList(u8) = .empty;
    defer rx_buf.deinit(allocator);
    var out_buf: std.ArrayList(u8) = .empty;
    errdefer out_buf.deinit(allocator);

    const deadline = compat.monoMs() + @as(i64, timeout_ms);
    var tmp: [8192]u8 = undefined;
    var in_tmp: [1024]u8 = undefined;
    var stdin_eof = false;

    while (interactive_stdio or compat.monoMs() < deadline) {
        try mgr.tick(10);
        const live = mgr.sessions.get(cid_key) orelse return error.ConnectionClosed;

        if (interactive_stdio and !stdin_eof and wire.pollFdReadable(posix.STDIN_FILENO, 0)) {
            const rc = linux.read(posix.STDIN_FILENO, &in_tmp, in_tmp.len);
            if (linux.errno(rc) == .SUCCESS) {
                if (rc == 0) {
                    stdin_eof = true;
                    try attached.sendFrame(&live.transport, sid, .eof, "");
                } else {
                    try attached.sendFrame(&live.transport, sid, .data, in_tmp[0..rc]);
                }
            }
        }

        var stream_closed = false;
        while (true) {
            const n = live.transport.receiveFromStream(sid, &tmp) catch |err| {
                if (err == error.StreamClosed) stream_closed = true;
                break;
            };
            if (n == 0) break;
            if (rx_buf.items.len + n > MAX_CLIENT_RX_BUF) return error.FrameTooLarge;
            try rx_buf.appendSlice(allocator, tmp[0..n]);
        }
        while (try attached.tryPopFrame(allocator, &rx_buf)) |fv| {
            var frame = fv;
            defer frame.deinit(allocator);
            switch (frame.msg_type) {
                .data => {
                    if (interactive_stdio) {
                        compat.writeStdout(frame.payload);
                    } else {
                        if (out_buf.items.len + frame.payload.len > MAX_CLIENT_CAPTURE_BYTES) return error.FrameTooLarge;
                        try out_buf.appendSlice(allocator, frame.payload);
                    }
                },
                .err => return error.RemotePtyFailed,
                .exit => {
                    const code: u8 = if (frame.payload.len > 0) frame.payload[0] else 0;
                    return .{
                        .exit_code = code,
                        .stdout = try out_buf.toOwnedSlice(allocator),
                        .stderr = try allocator.dupe(u8, ""),
                    };
                },
                else => {},
            }
        }
        if (stream_closed or live.transport.isRemoteClosed()) return error.ConnectionClosed;
    }
    return error.PtyTimeout;
}

pub fn clientCpPush(
    allocator: std.mem.Allocator,
    mgr: *peer_mgr.PeerManager,
    sess: *qs.PeerSession,
    local_path: []const u8,
    remote_path: []const u8,
    timeout_ms: u32,
) !usize {
    const cid_key = qs.cidToU64(sess.local_cid);
    const data = try compat.readFileAlloc(allocator, local_path, ActiveSshStream.MAX_CP_BYTES);
    defer allocator.free(data);

    const sid = try sess.transport.openStream();
    try sess.transport.sendOnStream(sid, &[_]u8{@backingInt(wire.StreamKind.ssh)});
    const req = try attached.encodeCpPutReq(allocator, 0o644, remote_path);
    defer allocator.free(req);
    try attached.sendFrame(&sess.transport, sid, .req_cp_put, req);

    var off: usize = 0;
    while (off < data.len) {
        const live = mgr.sessions.get(cid_key) orelse return error.ConnectionClosed;
        const chunk = @min(data.len - off, 32 * 1024);
        try attached.sendFrame(&live.transport, sid, .data, data[off .. off + chunk]);
        off += chunk;
        try mgr.tick(1);
    }
    const live_fin = mgr.sessions.get(cid_key) orelse return error.ConnectionClosed;
    try attached.sendFrame(&live_fin.transport, sid, .eof, "");

    var rx_buf: std.ArrayList(u8) = .empty;
    defer rx_buf.deinit(allocator);
    const deadline = compat.monoMs() + @as(i64, timeout_ms);
    var tmp: [4096]u8 = undefined;
    while (compat.monoMs() < deadline) {
        try mgr.tick(10);
        const live = mgr.sessions.get(cid_key) orelse return error.ConnectionClosed;
        while (true) {
            const n = live.transport.receiveFromStream(sid, &tmp) catch break;
            if (n == 0) break;
            if (rx_buf.items.len + n > MAX_CLIENT_RX_BUF) return error.FrameTooLarge;
            try rx_buf.appendSlice(allocator, tmp[0..n]);
        }
        while (try attached.tryPopFrame(allocator, &rx_buf)) |fv| {
            var frame = fv;
            defer frame.deinit(allocator);
            if (frame.msg_type == .err) return error.RemoteCpFailed;
            if (frame.msg_type == .exit) return data.len;
        }
    }
    return error.CpTimeout;
}

pub fn clientCpPull(
    allocator: std.mem.Allocator,
    mgr: *peer_mgr.PeerManager,
    sess: *qs.PeerSession,
    remote_path: []const u8,
    local_path: []const u8,
    timeout_ms: u32,
) !usize {
    const cid_key = qs.cidToU64(sess.local_cid);
    const sid = try sess.transport.openStream();
    try sess.transport.sendOnStream(sid, &[_]u8{@backingInt(wire.StreamKind.ssh)});
    try attached.sendFrame(&sess.transport, sid, .req_cp_get, remote_path);

    var rx_buf: std.ArrayList(u8) = .empty;
    defer rx_buf.deinit(allocator);
    var file_buf: std.ArrayList(u8) = .empty;
    defer file_buf.deinit(allocator);

    const deadline = compat.monoMs() + @as(i64, timeout_ms);
    var tmp: [8192]u8 = undefined;
    while (compat.monoMs() < deadline) {
        try mgr.tick(10);
        const live = mgr.sessions.get(cid_key) orelse return error.ConnectionClosed;
        while (true) {
            const n = live.transport.receiveFromStream(sid, &tmp) catch break;
            if (n == 0) break;
            if (rx_buf.items.len + n > MAX_CLIENT_RX_BUF) return error.FrameTooLarge;
            try rx_buf.appendSlice(allocator, tmp[0..n]);
        }
        while (try attached.tryPopFrame(allocator, &rx_buf)) |fv| {
            var frame = fv;
            defer frame.deinit(allocator);
            switch (frame.msg_type) {
                .data => {
                    if (file_buf.items.len + frame.payload.len > ActiveSshStream.MAX_CP_BYTES) return error.FileTooLarge;
                    try file_buf.appendSlice(allocator, frame.payload);
                },
                .err => return error.RemoteCpFailed,
                .exit => {
                    try compat.writeFileAtomic(allocator, local_path, file_buf.items, 0o644);
                    return file_buf.items.len;
                },
                else => {},
            }
        }
    }
    return error.CpTimeout;
}

fn writeAttachedFrameFd(fd: posix.socket_t, msg_type: attached.MsgType, payload: []const u8) !void {
    if (payload.len > 4 * 1024 * 1024) return error.FrameTooLarge;
    var hdr: [5]u8 = undefined;
    hdr[0] = @backingInt(msg_type);
    std.mem.writeInt(u32, hdr[1..5], @intCast(payload.len), .big);
    try compat.writeAllFd(fd, &hdr);
    if (payload.len > 0) try compat.writeAllFd(fd, payload);
}

const Winsize = extern struct {
    ws_row: u16,
    ws_col: u16,
    ws_xpixel: u16,
    ws_ypixel: u16,
};

pub fn queryTerminalSize() struct { rows: u16, cols: u16 } {
    var ws: Winsize = .{ .ws_row = 24, .ws_col = 80, .ws_xpixel = 0, .ws_ypixel = 0 };
    const rc = linux.ioctl(posix.STDIN_FILENO, 0x5413, @intFromPtr(&ws));
    if (linux.errno(rc) == .SUCCESS and ws.ws_row > 0 and ws.ws_col > 0) {
        return .{ .rows = ws.ws_row, .cols = ws.ws_col };
    }
    return .{ .rows = 24, .cols = 80 };
}

var g_winch_pending = std.atomic.Value(bool).init(false);

fn handleWinchSignal(_: linux.SIG) callconv(.c) void {
    g_winch_pending.store(true, .release);
}

// Interactive PTY session streamed through the daemon's live NAT-punched QUIC socket.
pub fn clientPtyOverFd(
    allocator: std.mem.Allocator,
    stream_fd: posix.socket_t,
    cd: []const u8,
    cmd: []const u8,
) !u8 {
    g_winch_pending.store(false, .release);
    var prev_sa: linux.Sigaction = undefined;
    var sa: linux.Sigaction = .{
        .handler = .{ .handler = handleWinchSignal },
        .mask = linux.sigemptyset(),
        .flags = 0,
    };
    _ = linux.sigaction(linux.SIG.WINCH, &sa, &prev_sa);
    defer _ = linux.sigaction(linux.SIG.WINCH, &prev_sa, null);

    var cur_sz = queryTerminalSize();
    const term = compat.getenv("TERM") orelse "xterm-256color";
    const req = try attached.encodePtyReq(allocator, cur_sz.rows, cur_sz.cols, term, cd, cmd);
    defer allocator.free(req);
    try writeAttachedFrameFd(stream_fd, .req_pty, req);

    var rx_buf: std.ArrayList(u8) = .empty;
    defer rx_buf.deinit(allocator);
    var tmp: [8192]u8 = undefined;
    var in_tmp: [1024]u8 = undefined;

    while (true) {
        if (g_winch_pending.swap(false, .acq_rel)) {
            const new_sz = queryTerminalSize();
            if (new_sz.rows != cur_sz.rows or new_sz.cols != cur_sz.cols) {
                cur_sz = new_sz;
                var wbuf: [4]u8 = undefined;
                std.mem.writeInt(u16, wbuf[0..2], cur_sz.rows, .big);
                std.mem.writeInt(u16, wbuf[2..4], cur_sz.cols, .big);
                writeAttachedFrameFd(stream_fd, .winch, &wbuf) catch {};
            }
        }

        var fds = [_]posix.pollfd{
            .{ .fd = posix.STDIN_FILENO, .events = posix.POLL.IN, .revents = 0 },
            .{ .fd = stream_fd, .events = posix.POLL.IN, .revents = 0 },
        };
        const prc = linux.poll(&fds, fds.len, 25);
        if (linux.errno(prc) == .INTR) continue;

        if ((fds[0].revents & posix.POLL.IN) != 0) {
            const rc = linux.read(posix.STDIN_FILENO, &in_tmp, in_tmp.len);
            if (linux.errno(rc) == .SUCCESS) {
                if (rc == 0) {
                    writeAttachedFrameFd(stream_fd, .eof, "") catch {};
                } else {
                    writeAttachedFrameFd(stream_fd, .data, in_tmp[0..rc]) catch return error.ConnectionClosed;
                }
            }
        }

        if ((fds[1].revents & (posix.POLL.IN | posix.POLL.HUP | posix.POLL.ERR)) != 0) {
            const rc = linux.read(stream_fd, &tmp, tmp.len);
            const e = linux.errno(rc);
            if (e != .SUCCESS or rc == 0) return error.ConnectionClosed;
            if (rx_buf.items.len + rc > MAX_CLIENT_RX_BUF) return error.FrameTooLarge;
            try rx_buf.appendSlice(allocator, tmp[0..rc]);
            while (try attached.tryPopFrame(allocator, &rx_buf)) |fv| {
                var frame = fv;
                defer frame.deinit(allocator);
                switch (frame.msg_type) {
                    .data => compat.writeStdout(frame.payload),
                    .err => return error.RemotePtyFailed,
                    .exit => return if (frame.payload.len > 0) frame.payload[0] else 0,
                    else => {},
                }
            }
        }
    }
}

fn renderProgressBar(allocator: std.mem.Allocator, label: []const u8, done: usize, total: usize, start_ms: i64) void {
    const st = ui.Style.initStderr();
    const width: usize = 16;
    const elapsed_ms: f64 = @floatFromInt(@max(1, compat.nowMs() - start_ms));
    const bps: u64 = @intFromFloat(@as(f64, @floatFromInt(done)) * 1000.0 / elapsed_ms);
    var d_buf: [32]u8 = undefined;
    var t_buf: [32]u8 = undefined;
    var r_buf: [32]u8 = undefined;

    if (total > 0) {
        const pct: usize = @min(100, (done * 100) / total);
        const filled: usize = (pct * width) / 100;
        var bar: std.ArrayList(u8) = .empty;
        defer bar.deinit(allocator);
        bar.appendSlice(allocator, st.ok()) catch return;
        for (0..filled) |_| bar.appendSlice(allocator, "█") catch return;
        bar.appendSlice(allocator, st.mute()) catch return;
        for (filled..width) |_| bar.appendSlice(allocator, "░") catch return;
        bar.appendSlice(allocator, st.reset()) catch return;
        compat.printStderr(allocator, "\r\x1b[2K  {s}{s}{s} [{s}] {s}{d:>3}%{s} · {s}/{s} · {s}/s", .{
            st.accent(),                 label,                        st.reset(),
            bar.items,                   st.bold(),                    pct,
            st.reset(),                  ui.formatBytes(&d_buf, done), ui.formatBytes(&t_buf, total),
            ui.formatBytes(&r_buf, bps),
        });
    } else {
        compat.printStderr(allocator, "\r\x1b[2K  {s}{s}{s} {s} · {s}/s", .{
            st.accent(), label, st.reset(), ui.formatBytes(&d_buf, done), ui.formatBytes(&r_buf, bps),
        });
    }
}

pub fn clientCpPushOverFd(
    allocator: std.mem.Allocator,
    stream_fd: posix.socket_t,
    local_path: []const u8,
    remote_path: []const u8,
) !usize {
    return clientCpPushOverFdLabeled(allocator, stream_fd, local_path, remote_path, "push");
}

pub fn clientCpPushOverFdLabeled(
    allocator: std.mem.Allocator,
    stream_fd: posix.socket_t,
    local_path: []const u8,
    remote_path: []const u8,
    label: []const u8,
) !usize {
    const is_stdin = std.mem.eql(u8, local_path, "-");
    const data = if (is_stdin)
        try compat.readAllFd(allocator, posix.STDIN_FILENO, 128 * 1024 * 1024)
    else
        try compat.readFileAlloc(allocator, local_path, 128 * 1024 * 1024);
    defer allocator.free(data);

    const mode: u32 = if (is_stdin) 0o644 else blk: {
        const st = std.Io.Dir.cwd().statFile(compat.io(), local_path, .{}) catch break :blk 0o644;
        const perms = @as(u32, @backingInt(st.permissions)) & 0o777;
        break :blk if (perms != 0) perms else 0o644;
    };
    const req = try attached.encodeCpPutReq(allocator, mode, remote_path);
    defer allocator.free(req);
    try writeAttachedFrameFd(stream_fd, .req_cp_put, req);

    const show_prog = data.len >= 64 * 1024 and (posix.tcgetattr(posix.STDERR_FILENO) catch null) != null;
    const start_ms = compat.nowMs();
    var last_draw: i64 = 0;
    var off: usize = 0;
    while (off < data.len) {
        const chunk = @min(data.len - off, 32 * 1024);
        try writeAttachedFrameFd(stream_fd, .data, data[off .. off + chunk]);
        off += chunk;
        if (show_prog) {
            const now = compat.nowMs();
            if (off == data.len or now - last_draw >= 60) {
                last_draw = now;
                renderProgressBar(allocator, label, off, data.len, start_ms);
            }
        }
    }
    if (show_prog) compat.writeStderr("\r\x1b[2K");
    try writeAttachedFrameFd(stream_fd, .eof, "");

    var rx_buf: std.ArrayList(u8) = .empty;
    defer rx_buf.deinit(allocator);
    var tmp: [4096]u8 = undefined;
    while (true) {
        const rc = linux.read(stream_fd, &tmp, tmp.len);
        if (linux.errno(rc) != .SUCCESS or rc == 0) return error.ConnectionClosed;
        try rx_buf.appendSlice(allocator, tmp[0..rc]);
        while (try attached.tryPopFrame(allocator, &rx_buf)) |fv| {
            var frame = fv;
            defer frame.deinit(allocator);
            if (frame.msg_type == .err) return error.RemoteCpFailed;
            if (frame.msg_type == .exit) return data.len;
        }
    }
}

pub fn clientCpPullOverFd(
    allocator: std.mem.Allocator,
    stream_fd: posix.socket_t,
    remote_path: []const u8,
    local_path: []const u8,
) !usize {
    return clientCpPullOverFdLabeled(allocator, stream_fd, remote_path, local_path, "pull");
}

pub fn clientCpPullOverFdLabeled(
    allocator: std.mem.Allocator,
    stream_fd: posix.socket_t,
    remote_path: []const u8,
    local_path: []const u8,
    label: []const u8,
) !usize {
    const is_stdout = std.mem.eql(u8, local_path, "-");
    try writeAttachedFrameFd(stream_fd, .req_cp_get, remote_path);

    const show_prog = !is_stdout and (posix.tcgetattr(posix.STDERR_FILENO) catch null) != null;
    const start_ms = compat.nowMs();
    var last_draw: i64 = 0;

    var rx_buf: std.ArrayList(u8) = .empty;
    defer rx_buf.deinit(allocator);
    var file_buf: std.ArrayList(u8) = .empty;
    defer file_buf.deinit(allocator);
    var tmp: [16384]u8 = undefined;
    while (true) {
        const rc = linux.read(stream_fd, &tmp, tmp.len);
        if (linux.errno(rc) != .SUCCESS or rc == 0) return error.ConnectionClosed;
        try rx_buf.appendSlice(allocator, tmp[0..rc]);
        while (try attached.tryPopFrame(allocator, &rx_buf)) |fv| {
            var frame = fv;
            defer frame.deinit(allocator);
            switch (frame.msg_type) {
                .data => {
                    if (file_buf.items.len + frame.payload.len > ActiveSshStream.MAX_CP_BYTES) return error.FileTooLarge;
                    try file_buf.appendSlice(allocator, frame.payload);
                    if (show_prog and file_buf.items.len >= 64 * 1024) {
                        const now = compat.nowMs();
                        if (now - last_draw >= 60) {
                            last_draw = now;
                            renderProgressBar(allocator, label, file_buf.items.len, 0, start_ms);
                        }
                    }
                },
                .err => {
                    if (show_prog) compat.writeStderr("\r\x1b[2K");
                    return error.RemoteCpFailed;
                },
                .exit => {
                    if (show_prog) compat.writeStderr("\r\x1b[2K");
                    if (is_stdout) {
                        compat.writeStdout(file_buf.items);
                    } else {
                        try compat.writeFileAtomic(allocator, local_path, file_buf.items, 0o644);
                    }
                    return file_buf.items.len;
                },
                else => {},
            }
        }
    }
}

test "isForbiddenSftpPath blocks knot state/config secrets, procfs, and symlinks" {
    const allocator = std.testing.allocator;
    try std.testing.expect(isForbiddenSftpPath(allocator, "/var/lib/knot/node.key"));
    try std.testing.expect(isForbiddenSftpPath(allocator, "/etc/knot/init.lua"));
    try std.testing.expect(isForbiddenSftpPath(allocator, "/run/knot/knot.sock"));
    try std.testing.expect(isForbiddenSftpPath(allocator, "~/.local/state/knot/node.key"));
    try std.testing.expect(isForbiddenSftpPath(allocator, "~/.config/knot/init.lua"));
    try std.testing.expect(isForbiddenSftpPath(allocator, "/proc/self/environ"));
    try std.testing.expect(isForbiddenSftpPath(allocator, "/tmp/nonexistent-parent/../../var/lib/knot/node.key"));
    try std.testing.expect(isForbiddenSftpPath(allocator, "~/.config/./knot/plugin/evil.lua"));
    try std.testing.expect(isForbiddenSftpPath(allocator, ".config/knot/init.lua"));
    try std.testing.expect(isForbiddenSftpPath(allocator, "/run/user/1000/knot/knot.sock"));
    try std.testing.expect(!isForbiddenSftpPath(allocator, "/tmp/normal-transfer-test.txt"));

    const sym = "/tmp/knot-test-sftp-link";
    compat.deleteFile(sym);
    defer compat.deleteFile(sym);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.symlink("/var/lib/knot/node.key", sym)));
    try std.testing.expect(isForbiddenSftpPath(allocator, sym));
}
