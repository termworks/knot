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
const privilege = @import("privilege.zig");
const predict = @import("predict.zig");
const ssp = @import("ssp.zig");

const attached = liblink.attached;

extern "c" fn setenv(name: [*:0]const u8, value: [*:0]const u8, overwrite: c_int) c_int;
extern "c" fn unsetenv(name: [*:0]const u8) c_int;
extern "c" fn execv(path: [*:0]const u8, argv: [*:null]const ?[*:0]const u8) c_int;
extern "c" fn execvp(file: [*:0]const u8, argv: [*:null]const ?[*:0]const u8) c_int;

pub const StreamMsgType = enum(u8) {
    req_exec = 0x01,
    req_pty = 0x02,
    req_cp_put = 0x03,
    req_cp_get = 0x04,
    data = 0x10,
    stderr = 0x11,
    winch = 0x12,
    eof = 0x13,
    exit = 0x14,
    err = 0x15,
    signal = 0x16,
    keepalive = 0x17,
    session_info = 0x18,
    cp_stat_req = 0x19,
    cp_stat_resp = 0x1A,
    req_cp_put_range = 0x1B,
    req_cp_get_range = 0x1C,
    tty_state = 0x1D,

    pub fn fromByte(b: u8) ?StreamMsgType {
        return switch (b) {
            0x01 => .req_exec,
            0x02 => .req_pty,
            0x03 => .req_cp_put,
            0x04 => .req_cp_get,
            0x10 => .data,
            0x11 => .stderr,
            0x12 => .winch,
            0x13 => .eof,
            0x14 => .exit,
            0x15 => .err,
            0x16 => .signal,
            0x17 => .keepalive,
            0x18 => .session_info,
            0x19 => .cp_stat_req,
            0x1A => .cp_stat_resp,
            0x1B => .req_cp_put_range,
            0x1C => .req_cp_get_range,
            0x1D => .tty_state,
            else => null,
        };
    }
};

pub const StreamFrame = struct {
    msg_type: StreamMsgType,
    payload: []u8,

    pub fn deinit(self: *StreamFrame, allocator: std.mem.Allocator) void {
        allocator.free(self.payload);
    }
};

pub const MAX_STREAM_FRAME_LEN: usize = 4 * 1024 * 1024;
const KNTX_MAGIC = "KNTX";

pub fn sendStreamFrame(transport: anytype, stream_id: u64, msg_type: StreamMsgType, payload: []const u8) !void {
    if (payload.len > MAX_STREAM_FRAME_LEN) return error.FrameTooLarge;
    var hdr: [5]u8 = undefined;
    hdr[0] = @backingInt(msg_type);
    std.mem.writeInt(u32, hdr[1..5], @intCast(payload.len), .big);
    try transport.sendOnStream(stream_id, &hdr);
    if (payload.len > 0) try transport.sendOnStream(stream_id, payload);
}

pub fn sendStreamFrameNonblock(sess: *qs.PeerSession, stream_id: u64, msg_type: StreamMsgType, payload: []const u8) !void {
    try sess.writeStreamFrameNonblock(stream_id, @backingInt(msg_type), payload);
}

pub fn tryPopStreamFrame(allocator: std.mem.Allocator, rx_buf: *std.ArrayList(u8)) !?StreamFrame {
    if (rx_buf.items.len < 5) return null;
    const msg_type = StreamMsgType.fromByte(rx_buf.items[0]) orelse return error.InvalidMsgType;
    const plen = std.mem.readInt(u32, rx_buf.items[1..5], .big);
    if (plen > MAX_STREAM_FRAME_LEN) return error.FrameTooLarge;
    const total: usize = 5 + @as(usize, plen);
    if (rx_buf.items.len < total) return null;

    const payload = try allocator.alloc(u8, plen);
    @memcpy(payload, rx_buf.items[5..total]);
    const rem = rx_buf.items.len - total;
    if (rem > 0) {
        std.mem.copyForwards(u8, rx_buf.items[0..rem], rx_buf.items[total..]);
    }
    rx_buf.items.len = rem;
    return .{ .msg_type = msg_type, .payload = payload };
}

fn writeAllStreamFd(fd: posix.socket_t, data: []const u8) !void {
    const deadline = compat.monoMs() + 30_000;
    var off: usize = 0;
    while (off < data.len) {
        const rc = linux.write(fd, data[off..].ptr, data.len - off);
        const e = linux.errno(rc);
        if (e == .INTR) continue;
        if (e == .AGAIN) {
            if (compat.monoMs() >= deadline) return error.WriteFailed;
            var fds = [_]posix.pollfd{.{ .fd = fd, .events = posix.POLL.OUT, .revents = 0 }};
            const prc = linux.poll(&fds, 1, 100);
            if (linux.errno(prc) == .INTR) continue;
            if ((fds[0].revents & (posix.POLL.ERR | posix.POLL.HUP | posix.POLL.NVAL)) != 0) return error.WriteFailed;
            continue;
        }
        if (e != .SUCCESS or rc == 0) return error.WriteFailed;
        off += rc;
    }
}

pub fn writeStreamFrameFd(fd: posix.socket_t, msg_type: StreamMsgType, payload: []const u8) !void {
    if (payload.len > MAX_STREAM_FRAME_LEN) return error.FrameTooLarge;
    var hdr: [5]u8 = undefined;
    hdr[0] = @backingInt(msg_type);
    std.mem.writeInt(u32, hdr[1..5], @intCast(payload.len), .big);
    try writeAllStreamFd(fd, &hdr);
    if (payload.len > 0) try writeAllStreamFd(fd, payload);
}

pub const TerminalSize = struct {
    rows: u16 = 24,
    cols: u16 = 80,
    xpixel: u16 = 0,
    ypixel: u16 = 0,

    pub fn eql(a: TerminalSize, b: TerminalSize) bool {
        return a.rows == b.rows and a.cols == b.cols and a.xpixel == b.xpixel and a.ypixel == b.ypixel;
    }
};

const Winsize = extern struct {
    ws_row: u16,
    ws_col: u16,
    ws_xpixel: u16,
    ws_ypixel: u16,
};

pub fn queryTerminalSize() TerminalSize {
    var ws: Winsize = .{ .ws_row = 24, .ws_col = 80, .ws_xpixel = 0, .ws_ypixel = 0 };
    const rc = linux.ioctl(posix.STDIN_FILENO, 0x5413, @intFromPtr(&ws));
    if (linux.errno(rc) == .SUCCESS and ws.ws_row > 0 and ws.ws_col > 0) {
        return .{
            .rows = ws.ws_row,
            .cols = ws.ws_col,
            .xpixel = ws.ws_xpixel,
            .ypixel = ws.ws_ypixel,
        };
    }
    return .{};
}

pub fn setPtyWindowSize(master_fd: posix.fd_t, sz: TerminalSize) void {
    var ws: Winsize = .{
        .ws_row = if (sz.rows == 0) 24 else sz.rows,
        .ws_col = if (sz.cols == 0) 80 else sz.cols,
        .ws_xpixel = sz.xpixel,
        .ws_ypixel = sz.ypixel,
    };
    _ = linux.ioctl(master_fd, 0x5414, @intFromPtr(&ws));
}

pub fn encodeWinch(sz: TerminalSize) [8]u8 {
    var buf: [8]u8 = undefined;
    std.mem.writeInt(u16, buf[0..2], sz.rows, .big);
    std.mem.writeInt(u16, buf[2..4], sz.cols, .big);
    std.mem.writeInt(u16, buf[4..6], sz.xpixel, .big);
    std.mem.writeInt(u16, buf[6..8], sz.ypixel, .big);
    return buf;
}

pub fn decodeWinch(payload: []const u8) ?TerminalSize {
    if (payload.len >= 8) {
        return .{
            .rows = std.mem.readInt(u16, payload[0..2], .big),
            .cols = std.mem.readInt(u16, payload[2..4], .big),
            .xpixel = std.mem.readInt(u16, payload[4..6], .big),
            .ypixel = std.mem.readInt(u16, payload[6..8], .big),
        };
    }
    if (payload.len >= 4) {
        return .{
            .rows = std.mem.readInt(u16, payload[0..2], .big),
            .cols = std.mem.readInt(u16, payload[2..4], .big),
            .xpixel = 0,
            .ypixel = 0,
        };
    }
    return null;
}

pub const EnvPair = struct {
    key: []const u8,
    val: []const u8,
};

pub const OwnedEnvPair = struct {
    key: []u8,
    val: []u8,

    pub fn deinit(self: *OwnedEnvPair, allocator: std.mem.Allocator) void {
        allocator.free(self.key);
        allocator.free(self.val);
    }
};

pub const MAX_FORWARDED_ENV: usize = 32;
pub const MAX_ENV_KEY_LEN: usize = 64;
pub const MAX_ENV_VAL_LEN: usize = 1024;

pub const AUTO_FORWARD_ENV_KEYS = [_][:0]const u8{
    "COLORTERM",
    "TERM_PROGRAM",
    "TERM_PROGRAM_VERSION",
    "LANG",
    "LC_CTYPE",
    "LC_ALL",
    "NO_COLOR",
    "FORCE_COLOR",
};

fn startsWithIgnoreCase(haystack: []const u8, prefix: []const u8) bool {
    if (haystack.len < prefix.len) return false;
    return std.ascii.eqlIgnoreCase(haystack[0..prefix.len], prefix);
}

pub fn isSafeForwardedEnv(key: []const u8, val: []const u8) bool {
    if (key.len == 0 or key.len > MAX_ENV_KEY_LEN) return false;
    if (val.len > MAX_ENV_VAL_LEN) return false;
    if (!(std.ascii.isAlphabetic(key[0]) or key[0] == '_')) return false;
    for (key[1..]) |c| {
        if (!(std.ascii.isAlphanumeric(c) or c == '_')) return false;
    }
    for (val) |c| {
        if (c == 0 or c == '\r' or c == '\n' or (c < 0x20 and c != '\t') or c == 0x7f) return false;
    }

    const blocked_prefixes = [_][]const u8{
        "LD_",      "DYLD_",  "KNOT_", "BASH_",    "PYTHON",
        "PERL",     "RUBY",   "NODE_", "JAVA_",    "_JAVA_",
        "JDK_",     "LUA_",   "GIT_",  "OPENSSL_", "SSL_",
        "SUDO_",    "SSH_",   "XDG_",  "MALLOC_",  "GLIBC_",
        "TERMINFO", "CARGO_", "RUST",  "GCONV_",   "RESOLV_",
        "CURL_",    "WGET_",
    };
    for (blocked_prefixes) |p| {
        if (startsWithIgnoreCase(key, p)) return false;
    }
    const blocked_exact = [_][]const u8{
        "PATH",        "IFS",         "ENV",        "PROMPT_COMMAND",
        "ZDOTDIR",     "SHELLOPTS",   "BASHOPTS",   "FPATH",
        "MODULE_PATH", "PS0",         "PS1",        "PS2",
        "PS3",         "PS4",         "HISTFILE",   "CDPATH",
        "GLOBIGNORE",  "HOME",        "USER",       "LOGNAME",
        "SHELL",       "MAIL",        "TMPDIR",     "TERM",
        "NLSPATH",     "GETCONF_DIR", "TZDIR",      "LOCPATH",
        "HOSTALIASES", "RES_OPTIONS", "HTTP_PROXY", "HTTPS_PROXY",
        "ALL_PROXY",   "FTP_PROXY",   "NO_PROXY",   "LESSOPEN",
        "LESSCLOSE",   "MANPATH",     "CC",         "CXX",
        "CFLAGS",      "LDFLAGS",     "MAKEFLAGS",  "PAGER",
        "GOFLAGS",     "GOPATH",      "GOROOT",
    };
    for (blocked_exact) |b| {
        if (std.ascii.eqlIgnoreCase(key, b)) return false;
    }
    return true;
}

pub fn putEnvOverride(allocator: std.mem.Allocator, list: *std.ArrayList(OwnedEnvPair), key: []const u8, val: []const u8) !void {
    if (!isSafeForwardedEnv(key, val)) return;
    for (list.items) |*item| {
        if (std.mem.eql(u8, item.key, key)) {
            const nv = try allocator.dupe(u8, val);
            allocator.free(item.val);
            item.val = nv;
            return;
        }
    }
    if (list.items.len >= MAX_FORWARDED_ENV) return;
    const dk = try allocator.dupe(u8, key);
    errdefer allocator.free(dk);
    const dv = try allocator.dupe(u8, val);
    try list.append(allocator, .{ .key = dk, .val = dv });
}

pub fn collectLocalTerminalEnv(
    allocator: std.mem.Allocator,
    preset_env: []const EnvPair,
    cli_specs: []const []const u8,
) !std.ArrayList(OwnedEnvPair) {
    var out: std.ArrayList(OwnedEnvPair) = .empty;
    errdefer {
        for (out.items) |*e| e.deinit(allocator);
        out.deinit(allocator);
    }
    for (AUTO_FORWARD_ENV_KEYS) |k| {
        if (compat.getenv(k)) |v| {
            if (v.len > 0) try putEnvOverride(allocator, &out, k, v);
        }
    }
    if (noOsc44xxx()) {
        if (compat.getenv("NO_OSC44XXX")) |v| {
            if (v.len > 0) try putEnvOverride(allocator, &out, "NO_OSC44XXX", v);
        }
    } else if (compat.getenv("TERM_EXT_OSC")) |v| {
        if (v.len > 0) try putEnvOverride(allocator, &out, "TERM_EXT_OSC", v);
    }
    for (preset_env) |kv| {
        try putEnvOverride(allocator, &out, kv.key, kv.val);
    }
    for (cli_specs) |spec| {
        if (std.mem.indexOfScalar(u8, spec, '=')) |eq| {
            try putEnvOverride(allocator, &out, spec[0..eq], spec[eq + 1 ..]);
        } else if (spec.len > 0 and spec.len <= MAX_ENV_KEY_LEN) {
            var kbuf: [MAX_ENV_KEY_LEN + 1]u8 = undefined;
            @memcpy(kbuf[0..spec.len], spec);
            kbuf[spec.len] = 0;
            if (compat.getenv(kbuf[0..spec.len :0])) |v| {
                try putEnvOverride(allocator, &out, spec, v);
            }
        }
    }
    return out;
}

pub fn isSafeTerm(t: []const u8) bool {
    if (t.len == 0 or t.len > 64) return false;
    if (!std.ascii.isAlphanumeric(t[0])) return false;
    if (std.mem.indexOf(u8, t, "..") != null) return false;
    for (t) |c| {
        const ok = std.ascii.isAlphanumeric(c) or c == '-' or c == '_' or c == '.' or c == '+';
        if (!ok) return false;
    }
    return true;
}

fn terminfoExistsInDir(dir: []const u8, term: []const u8) bool {
    if (dir.len == 0 or term.len == 0) return false;
    var pbuf: [512]u8 = undefined;
    const p1 = std.fmt.bufPrint(&pbuf, "{s}/{c}/{s}", .{ dir, term[0], term }) catch return false;
    if (compat.statPath(p1)) |st| if (st.isReg()) return true;
    const p2 = std.fmt.bufPrint(&pbuf, "{s}/{x:0>2}/{s}", .{ dir, term[0], term }) catch return false;
    if (compat.statPath(p2)) |st| if (st.isReg()) return true;
    return false;
}

pub fn resolveRemoteTerm(allocator: std.mem.Allocator, raw_term: []const u8) ![]u8 {
    if (!isSafeTerm(raw_term)) return allocator.dupe(u8, "xterm-256color");
    if (std.mem.eql(u8, raw_term, "xterm-256color") or
        std.mem.eql(u8, raw_term, "xterm") or
        std.mem.eql(u8, raw_term, "vt100") or
        std.mem.eql(u8, raw_term, "linux") or
        std.mem.eql(u8, raw_term, "dumb"))
    {
        return allocator.dupe(u8, raw_term);
    }
    if (compat.getenv("TERMINFO")) |ti| {
        if (terminfoExistsInDir(ti, raw_term)) return allocator.dupe(u8, raw_term);
    }
    if (compat.getenv("TERMINFO_DIRS")) |tdirs| {
        var it = std.mem.splitScalar(u8, tdirs, ':');
        while (it.next()) |seg| {
            const dir = if (seg.len == 0) "/usr/share/terminfo" else seg;
            if (terminfoExistsInDir(dir, raw_term)) return allocator.dupe(u8, raw_term);
        }
    }
    const home = compat.getHome();
    if (home.len > 0 and !std.mem.eql(u8, home, "/nonexistent")) {
        const htrim = std.mem.trimEnd(u8, home, "/");
        var hbuf: [384]u8 = undefined;
        if (std.fmt.bufPrint(&hbuf, "{s}/.terminfo", .{htrim})) |ht| {
            if (terminfoExistsInDir(ht, raw_term)) return allocator.dupe(u8, raw_term);
        } else |_| {}
        if (std.fmt.bufPrint(&hbuf, "{s}/.nix-profile/share/terminfo", .{htrim})) |ht| {
            if (terminfoExistsInDir(ht, raw_term)) return allocator.dupe(u8, raw_term);
        } else |_| {}
    }
    const user = compat.getUserName();
    if (user.len > 0) {
        var ubuf: [256]u8 = undefined;
        if (std.fmt.bufPrint(&ubuf, "/etc/profiles/per-user/{s}/share/terminfo", .{user})) |ut| {
            if (terminfoExistsInDir(ut, raw_term)) return allocator.dupe(u8, raw_term);
        } else |_| {}
    }
    const std_dirs = [_][]const u8{
        "/etc/terminfo",
        "/usr/share/terminfo",
        "/usr/lib/terminfo",
        "/lib/terminfo",
        "/run/current-system/sw/share/terminfo",
        "/nix/var/nix/profiles/default/share/terminfo",
    };
    for (std_dirs) |d| {
        if (terminfoExistsInDir(d, raw_term)) return allocator.dupe(u8, raw_term);
    }
    return allocator.dupe(u8, "xterm-256color");
}

pub fn isValidShellSpec(shell: []const u8) bool {
    if (shell.len == 0 or shell.len > 255) return false;
    if (shell[0] == '/') {
        if (shell.len < 2) return false;
        var segs = std.mem.splitScalar(u8, shell, '/');
        while (segs.next()) |seg| {
            if (std.mem.eql(u8, seg, "..")) return false;
        }
        for (shell) |c| {
            if (c <= 0x20 or c >= 0x7f) return false;
        }
        return true;
    }
    if (!std.ascii.isAlphanumeric(shell[0])) return false;
    if (std.mem.indexOf(u8, shell, "..") != null) return false;
    for (shell) |c| {
        const ok = std.ascii.isAlphanumeric(c) or c == '-' or c == '_' or c == '.' or c == '+';
        if (!ok) return false;
    }
    return true;
}

pub const PtyExt = struct {
    xpixel: u16 = 0,
    ypixel: u16 = 0,
    shell: []const u8 = "",
    env: []const EnvPair = &.{},
    resume_id: []const u8 = "",
    resume_latest: bool = false,
    last_rx_seq: u64 = 0,
    resumable: bool = true,
    grace_sec: u32 = 0,
    peer_label: []const u8 = "",
    raw_mode: bool = false,
};

pub const DecodedPtyExt = struct {
    has_ext: bool = false,
    xpixel: u16 = 0,
    ypixel: u16 = 0,
    shell: []u8 = &.{},
    env: std.ArrayList(OwnedEnvPair) = .empty,
    resume_id: []u8 = &.{},
    resume_latest: bool = false,
    last_rx_seq: u64 = 0,
    resumable: bool = false,
    grace_sec: u32 = 0,

    pub fn deinit(self: *DecodedPtyExt, allocator: std.mem.Allocator) void {
        if (self.shell.len > 0) allocator.free(self.shell);
        if (self.resume_id.len > 0) allocator.free(self.resume_id);
        for (self.env.items) |*e| e.deinit(allocator);
        self.env.deinit(allocator);
    }
};

pub const ExecExt = struct {
    shell: []const u8 = "",
    env: []const EnvPair = &.{},
};

pub const DecodedExecExt = struct {
    has_ext: bool = false,
    shell: []u8 = &.{},
    env: std.ArrayList(OwnedEnvPair) = .empty,

    pub fn deinit(self: *DecodedExecExt, allocator: std.mem.Allocator) void {
        if (self.shell.len > 0) allocator.free(self.shell);
        for (self.env.items) |*e| e.deinit(allocator);
        self.env.deinit(allocator);
    }
};

pub fn encodePtyReqExt(
    allocator: std.mem.Allocator,
    sz: TerminalSize,
    term: []const u8,
    cd: []const u8,
    cmd: []const u8,
    ext: PtyExt,
) ![]u8 {
    const base = try attached.encodePtyReq(allocator, sz.rows, sz.cols, term, cd, cmd);
    defer allocator.free(base);

    var j: std.ArrayList(u8) = .empty;
    defer j.deinit(allocator);
    var nbuf: [32]u8 = undefined;
    try j.appendSlice(allocator, "{\"xpixel\":");
    try j.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{ext.xpixel}));
    try j.appendSlice(allocator, ",\"ypixel\":");
    try j.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{ext.ypixel}));
    try j.appendSlice(allocator, ",\"resumable\":");
    try j.appendSlice(allocator, if (ext.resumable) "true" else "false");
    if (ext.raw_mode) {
        try j.appendSlice(allocator, ",\"sync\":[\"raw\"]");
    } else {
        try j.appendSlice(allocator, ",\"sync\":[\"ssp/1\",\"raw\"]");
    }
    if (ext.resume_latest) try j.appendSlice(allocator, ",\"resume_latest\":true");
    if (ext.resume_id.len > 0) {
        try j.appendSlice(allocator, ",\"resume_id\":");
        try wire.jsonEscapeAppend(allocator, &j, ext.resume_id);
    }
    if (ext.last_rx_seq > 0) {
        try j.appendSlice(allocator, ",\"last_rx_seq\":");
        try j.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{ext.last_rx_seq}));
    }
    if (ext.grace_sec > 0) {
        try j.appendSlice(allocator, ",\"grace_sec\":");
        try j.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{ext.grace_sec}));
    }
    if (ext.shell.len > 0) {
        try j.appendSlice(allocator, ",\"shell\":");
        try wire.jsonEscapeAppend(allocator, &j, ext.shell);
    }
    if (ext.env.len > 0) {
        try j.appendSlice(allocator, ",\"env\":{");
        var first = true;
        for (ext.env) |kv| {
            if (!isSafeForwardedEnv(kv.key, kv.val)) continue;
            if (!first) try j.append(allocator, ',');
            first = false;
            try wire.jsonEscapeAppend(allocator, &j, kv.key);
            try j.append(allocator, ':');
            try wire.jsonEscapeAppend(allocator, &j, kv.val);
        }
        try j.append(allocator, '}');
    }
    try j.append(allocator, '}');

    const out = try allocator.alloc(u8, base.len + 8 + j.items.len);
    @memcpy(out[0..base.len], base);
    @memcpy(out[base.len .. base.len + 4], KNTX_MAGIC);
    std.mem.writeInt(u32, out[base.len + 4 ..][0..4], @intCast(j.items.len), .big);
    @memcpy(out[base.len + 8 ..], j.items);
    return out;
}

pub const DecodedPtyReq = struct {
    rows: u16,
    cols: u16,
    term: []const u8,
    cd: []const u8,
    cmd: []const u8,
};

pub fn decodePtyReqExt(allocator: std.mem.Allocator, payload: []const u8) !struct { base: DecodedPtyReq, ext: DecodedPtyExt } {
    const base = try attached.decodePtyReq(payload);
    const offset = 12 + base.term.len + base.cd.len + base.cmd.len;
    var ext: DecodedPtyExt = .{};
    errdefer ext.deinit(allocator);

    if (payload.len >= offset + 8 and std.mem.eql(u8, payload[offset .. offset + 4], KNTX_MAGIC)) {
        const jlen = std.mem.readInt(u32, payload[offset + 4 ..][0..4], .big);
        if (jlen <= 32 * 1024 and offset + 8 + jlen <= payload.len) {
            const jslice = payload[offset + 8 .. offset + 8 + jlen];
            if (std.json.parseFromSlice(std.json.Value, allocator, jslice, .{})) |parsed| {
                defer parsed.deinit();
                if (parsed.value == .object) {
                    const obj = parsed.value.object;
                    ext.has_ext = true;
                    ext.resumable = true;
                    if (obj.get("xpixel")) |v| if (v == .integer and v.integer >= 0 and v.integer <= 65535) {
                        ext.xpixel = @intCast(v.integer);
                    };
                    if (obj.get("ypixel")) |v| if (v == .integer and v.integer >= 0 and v.integer <= 65535) {
                        ext.ypixel = @intCast(v.integer);
                    };
                    if (obj.get("resumable")) |v| if (v == .bool) {
                        ext.resumable = v.bool;
                    };
                    if (obj.get("resume_latest")) |v| if (v == .bool) {
                        ext.resume_latest = v.bool;
                    };
                    if (obj.get("last_rx_seq")) |v| if (v == .integer and v.integer >= 0) {
                        ext.last_rx_seq = @intCast(v.integer);
                    };
                    if (obj.get("grace_sec")) |v| if (v == .integer and v.integer >= 0 and v.integer <= 86400) {
                        ext.grace_sec = @intCast(v.integer);
                    };
                    if (obj.get("shell")) |v| if (v == .string and isValidShellSpec(v.string)) {
                        ext.shell = try allocator.dupe(u8, v.string);
                    };
                    if (obj.get("resume_id")) |v| if (v == .string and v.string.len > 0 and v.string.len <= 64) {
                        ext.resume_id = try allocator.dupe(u8, v.string);
                    };
                    if (obj.get("env")) |ev| if (ev == .object) {
                        var it = ev.object.iterator();
                        while (it.next()) |entry| {
                            if (ext.env.items.len >= MAX_FORWARDED_ENV) break;
                            if (entry.value_ptr.* == .string) {
                                try putEnvOverride(allocator, &ext.env, entry.key_ptr.*, entry.value_ptr.string);
                            }
                        }
                    };
                }
            } else |_| {}
        }
    }
    return .{ .base = .{ .rows = base.rows, .cols = base.cols, .term = base.term, .cd = base.cd, .cmd = base.cmd }, .ext = ext };
}

pub fn encodeExecReqExt(allocator: std.mem.Allocator, cd: []const u8, cmd: []const u8, ext: ExecExt) ![]u8 {
    const base = try attached.encodeExecReq(allocator, cd, cmd);
    defer allocator.free(base);
    if (ext.shell.len == 0 and ext.env.len == 0) {
        return allocator.dupe(u8, base);
    }

    var j: std.ArrayList(u8) = .empty;
    defer j.deinit(allocator);
    try j.append(allocator, '{');
    var need_comma = false;
    if (ext.shell.len > 0) {
        try j.appendSlice(allocator, "\"shell\":");
        try wire.jsonEscapeAppend(allocator, &j, ext.shell);
        need_comma = true;
    }
    if (ext.env.len > 0) {
        if (need_comma) try j.append(allocator, ',');
        try j.appendSlice(allocator, "\"env\":{");
        var first = true;
        for (ext.env) |kv| {
            if (!isSafeForwardedEnv(kv.key, kv.val)) continue;
            if (!first) try j.append(allocator, ',');
            first = false;
            try wire.jsonEscapeAppend(allocator, &j, kv.key);
            try j.append(allocator, ':');
            try wire.jsonEscapeAppend(allocator, &j, kv.val);
        }
        try j.append(allocator, '}');
    }
    try j.append(allocator, '}');

    const out = try allocator.alloc(u8, base.len + 8 + j.items.len);
    @memcpy(out[0..base.len], base);
    @memcpy(out[base.len .. base.len + 4], KNTX_MAGIC);
    std.mem.writeInt(u32, out[base.len + 4 ..][0..4], @intCast(j.items.len), .big);
    @memcpy(out[base.len + 8 ..], j.items);
    return out;
}

pub const DecodedExecReq = struct {
    cd: []const u8,
    cmd: []const u8,
};

pub fn decodeExecReqExt(allocator: std.mem.Allocator, payload: []const u8) !struct { base: DecodedExecReq, ext: DecodedExecExt } {
    const base = try attached.decodeExecReq(payload);
    const offset = 6 + base.cd.len + base.cmd.len;
    var ext: DecodedExecExt = .{};
    errdefer ext.deinit(allocator);

    if (payload.len >= offset + 8 and std.mem.eql(u8, payload[offset .. offset + 4], KNTX_MAGIC)) {
        const jlen = std.mem.readInt(u32, payload[offset + 4 ..][0..4], .big);
        if (jlen <= 32 * 1024 and offset + 8 + jlen <= payload.len) {
            const jslice = payload[offset + 8 .. offset + 8 + jlen];
            if (std.json.parseFromSlice(std.json.Value, allocator, jslice, .{})) |parsed| {
                defer parsed.deinit();
                if (parsed.value == .object) {
                    const obj = parsed.value.object;
                    ext.has_ext = true;
                    if (obj.get("shell")) |v| if (v == .string and isValidShellSpec(v.string)) {
                        ext.shell = try allocator.dupe(u8, v.string);
                    };
                    if (obj.get("env")) |ev| if (ev == .object) {
                        var it = ev.object.iterator();
                        while (it.next()) |entry| {
                            if (ext.env.items.len >= MAX_FORWARDED_ENV) break;
                            if (entry.value_ptr.* == .string) {
                                try putEnvOverride(allocator, &ext.env, entry.key_ptr.*, entry.value_ptr.string);
                            }
                        }
                    };
                }
            } else |_| {}
        }
    }
    return .{ .base = .{ .cd = base.cd, .cmd = base.cmd }, .ext = ext };
}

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
    _ = unsetenv("KNOT_KEY_PASS");
    _ = unsetenv("KNOT_KEY_NEW_PASS");
    _ = unsetenv("KNOT_CLOAK");
    _ = unsetenv("TMUX");
    _ = unsetenv("TMUX_PANE");
    _ = unsetenv("STY");
    _ = unsetenv("TERM_PROGRAM");
    _ = unsetenv("TERM_PROGRAM_VERSION");
    _ = unsetenv("COLORTERM");
    _ = unsetenv("TERM_EXT_OSC");
    _ = unsetenv("NO_OSC44XXX");
}

fn resetChildSignals() void {
    const dfl = posix.Sigaction{
        .handler = .{ .handler = posix.SIG.DFL },
        .mask = posix.sigemptyset(),
        .flags = 0,
    };
    const sigs = [_]posix.SIG{
        posix.SIG.PIPE,
        posix.SIG.INT,
        posix.SIG.TERM,
        posix.SIG.HUP,
        posix.SIG.QUIT,
        posix.SIG.TSTP,
        posix.SIG.TTIN,
        posix.SIG.TTOU,
        posix.SIG.CHLD,
    };
    for (sigs) |s| posix.sigaction(s, &dfl, null);
    var empty_mask = linux.sigemptyset();
    _ = linux.sigprocmask(linux.SIG.SETMASK, &empty_mask, null);
}

fn expandCdIntoBuf(cd: []const u8, out: *[4096]u8) usize {
    if (cd.len == 0) return 0;
    if (std.mem.eql(u8, cd, "~") or std.mem.startsWith(u8, cd, "~/")) {
        const h = compat.getHome();
        if (h.len > 0 and !std.mem.eql(u8, h, "/nonexistent")) {
            const rest = cd[1..];
            if (h.len + rest.len < out.len) {
                @memcpy(out[0..h.len], h);
                @memcpy(out[h.len .. h.len + rest.len], rest);
                out[h.len + rest.len] = 0;
                return h.len + rest.len;
            }
        }
    }
    const n = @min(cd.len, out.len - 1);
    @memcpy(out[0..n], cd[0..n]);
    out[n] = 0;
    return n;
}

fn applySafeChildEnv(env_pairs: []const OwnedEnvPair) void {
    var kbuf: [MAX_ENV_KEY_LEN + 1]u8 = undefined;
    var vbuf: [MAX_ENV_VAL_LEN + 1]u8 = undefined;
    const count = @min(env_pairs.len, MAX_FORWARDED_ENV);
    for (env_pairs[0..count]) |kv| {
        if (!isSafeForwardedEnv(kv.key, kv.val)) continue;
        @memcpy(kbuf[0..kv.key.len], kv.key);
        kbuf[kv.key.len] = 0;
        @memcpy(vbuf[0..kv.val.len], kv.val);
        vbuf[kv.val.len] = 0;
        _ = setenv(kbuf[0..kv.key.len :0], vbuf[0..kv.val.len :0], 1);
    }
}

fn pathHasDir(path: []const u8, dir: []const u8) bool {
    var it = std.mem.splitScalar(u8, path, ':');
    while (it.next()) |seg| {
        if (std.mem.eql(u8, seg, dir)) return true;
    }
    return false;
}

fn ensureUsableChildPath() void {
    const cur = compat.getenv("PATH") orelse "";
    var buf: [4096]u8 = undefined;
    if (compat.fileExists("/run/current-system/sw/bin")) {
        if (pathHasDir(cur, "/run/current-system/sw/bin")) return;
        const home = compat.getHome();
        const user = compat.getUserName();
        var pos: usize = 0;
        const append = struct {
            fn f(dst: []u8, p: *usize, s: []const u8) void {
                if (s.len == 0 or p.* + s.len + 2 >= dst.len) return;
                if (p.* > 0) {
                    dst[p.*] = ':';
                    p.* += 1;
                }
                @memcpy(dst[p.* .. p.* + s.len], s);
                p.* += s.len;
            }
        }.f;
        append(&buf, &pos, "/run/wrappers/bin");
        if (home.len > 0 and !std.mem.eql(u8, home, "/nonexistent")) {
            var hbuf: [512]u8 = undefined;
            if (std.fmt.bufPrint(&hbuf, "{s}/.local/bin", .{home})) |s| append(&buf, &pos, s) else |_| {}
            if (std.fmt.bufPrint(&hbuf, "{s}/.nix-profile/bin", .{home})) |s| append(&buf, &pos, s) else |_| {}
            if (std.fmt.bufPrint(&hbuf, "{s}/.local/state/nix/profile/bin", .{home})) |s| append(&buf, &pos, s) else |_| {}
        }
        if (user.len > 0) {
            var ubuf: [256]u8 = undefined;
            if (std.fmt.bufPrint(&ubuf, "/etc/profiles/per-user/{s}/bin", .{user})) |s| append(&buf, &pos, s) else |_| {}
        }
        append(&buf, &pos, "/nix/var/nix/profiles/default/bin");
        append(&buf, &pos, "/run/current-system/sw/bin");
        if (cur.len > 0) append(&buf, &pos, cur);
        buf[pos] = 0;
        _ = setenv("PATH", buf[0..pos :0], 1);
        return;
    }
    if (cur.len == 0) {
        _ = setenv("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", 1);
    }
}

fn buildLoginArgv0(shell_slice: []const u8, out: *[256]u8) [*:0]const u8 {
    const base = std.fs.path.basename(shell_slice);
    const use_base = if (base.len > 0) base else "sh";
    const n = @min(use_base.len, out.len - 2);
    out[0] = '-';
    @memcpy(out[1 .. 1 + n], use_base[0..n]);
    out[1 + n] = 0;
    return out[0 .. 1 + n :0];
}

pub fn spawnExecSafe(cd: []const u8, cmd: []const u8) !SafeExecResult {
    return spawnExecSafeExt(cd, cmd, "", &.{});
}

pub fn spawnExecSafeExt(
    cd: []const u8,
    cmd: []const u8,
    shell: []const u8,
    env_pairs: []const OwnedEnvPair,
) !SafeExecResult {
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
    const cd_len = expandCdIntoBuf(cd, &cd_buf);
    var cmd_buf: [16384]u8 = undefined;
    @memcpy(cmd_buf[0..cmd.len], cmd);
    cmd_buf[cmd.len] = 0;

    const use_shell = if (shell.len > 0 and isValidShellSpec(shell)) shell else "/bin/sh";
    var sh_buf: [256]u8 = undefined;
    @memcpy(sh_buf[0..use_shell.len], use_shell);
    sh_buf[use_shell.len] = 0;
    const sh_has_slash = std.mem.indexOfScalar(u8, use_shell, '/') != null;

    const pid_rc = linux.fork();
    if (linux.errno(pid_rc) != .SUCCESS) return error.ForkFailed;
    const pid: posix.pid_t = @intCast(pid_rc);

    if (pid == 0) {
        _ = linux.setsid();
        resetChildSignals();
        var in_r = in_pipe[0];
        var out_w = out_pipe[1];
        var err_w = err_pipe[1];
        if (in_r <= 2) {
            const moved = linux.fcntl(in_r, linux.F.DUPFD_CLOEXEC, @as(usize, 3));
            if (linux.errno(moved) != .SUCCESS) linux.exit_group(126);
            in_r = @intCast(moved);
        }
        if (out_w <= 2) {
            const moved = linux.fcntl(out_w, linux.F.DUPFD_CLOEXEC, @as(usize, 3));
            if (linux.errno(moved) != .SUCCESS) linux.exit_group(126);
            out_w = @intCast(moved);
        }
        if (err_w <= 2) {
            const moved = linux.fcntl(err_w, linux.F.DUPFD_CLOEXEC, @as(usize, 3));
            if (linux.errno(moved) != .SUCCESS) linux.exit_group(126);
            err_w = @intCast(moved);
        }
        if (linux.errno(linux.dup2(in_r, 0)) != .SUCCESS) linux.exit_group(126);
        if (linux.errno(linux.dup2(out_w, 1)) != .SUCCESS) linux.exit_group(126);
        if (linux.errno(linux.dup2(err_w, 2)) != .SUCCESS) linux.exit_group(126);
        _ = linux.fcntl(0, posix.F.SETFD, @as(usize, 0));
        _ = linux.fcntl(1, posix.F.SETFD, @as(usize, 0));
        _ = linux.fcntl(2, posix.F.SETFD, @as(usize, 0));
        compat.closeFdsFrom(3);
        privilege.dropRootInChildOrExit();
        compat.dropAllCaps();
        stripKnotSecretEnv();
        ensureUsableChildPath();
        applySafeChildEnv(env_pairs);
        if (cd_len > 0) {
            if (linux.errno(linux.chdir(cd_buf[0..cd_len :0])) != .SUCCESS) linux.exit_group(126);
        }
        const sh_z: [*:0]const u8 = sh_buf[0..use_shell.len :0];
        const argv = [_:null]?[*:0]const u8{ sh_z, "-c", cmd_buf[0..cmd.len :0] };
        if (sh_has_slash) {
            _ = execv(sh_z, &argv);
        } else {
            _ = execvp(sh_z, &argv);
        }
        const fb = [_:null]?[*:0]const u8{ "/bin/sh", "-c", cmd_buf[0..cmd.len :0] };
        _ = execv("/bin/sh", &fb);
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
    const open_rc = blk: {
        const fsuid = try privilege.FsUidGuard.enter();
        defer fsuid.leave();
        break :blk linux.open("/dev/ptmx", .{ .ACCMODE = .RDWR, .NOCTTY = true, .CLOEXEC = true }, 0);
    };
    if (linux.errno(open_rc) != .SUCCESS) return error.PtyOpenFailed;
    const master_fd: posix.fd_t = @intCast(open_rc);
    errdefer compat.closeFd(master_fd);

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
    return spawnPtySafeExt(
        allocator,
        .{ .rows = rows, .cols = cols, .xpixel = 0, .ypixel = 0 },
        term,
        cd,
        cmd,
        "",
        &.{},
    );
}

pub fn spawnPtySafeExt(
    allocator: std.mem.Allocator,
    sz: TerminalSize,
    term: []const u8,
    cd: []const u8,
    cmd: []const u8,
    shell_override: []const u8,
    env_pairs: []const OwnedEnvPair,
) !SafePtyResult {
    try validateShellStrings(cd, cmd);

    var pty = try createPtySafe(allocator);
    errdefer pty.deinit();
    setPtyWindowSize(pty.master_fd, sz);
    forward.setNonBlock(pty.master_fd);

    var slave_z_buf: [64]u8 = undefined;
    if (pty.slave_path.len >= slave_z_buf.len) return error.PtyNameFailed;
    @memcpy(slave_z_buf[0..pty.slave_path.len], pty.slave_path);
    slave_z_buf[pty.slave_path.len] = 0;

    const resolved_term = try resolveRemoteTerm(allocator, term);
    defer allocator.free(resolved_term);
    var term_buf: [65]u8 = undefined;
    const tlen = @min(resolved_term.len, 64);
    @memcpy(term_buf[0..tlen], resolved_term[0..tlen]);
    term_buf[tlen] = 0;

    var cd_buf: [4096]u8 = undefined;
    const cd_len = expandCdIntoBuf(cd, &cd_buf);
    var cmd_buf: [16384]u8 = undefined;
    if (cmd.len > 0) {
        @memcpy(cmd_buf[0..cmd.len], cmd);
        cmd_buf[cmd.len] = 0;
    }

    const raw_shell = if (shell_override.len > 0 and isValidShellSpec(shell_override))
        shell_override
    else
        compat.getUserShell();
    const shell_slice = if (raw_shell.len > 0 and raw_shell.len <= 255) raw_shell else "/bin/sh";
    var shell_buf: [256]u8 = undefined;
    const slen = shell_slice.len;
    @memcpy(shell_buf[0..slen], shell_slice);
    shell_buf[slen] = 0;
    var login_argv0_buf: [256]u8 = undefined;
    const login_z = buildLoginArgv0(shell_slice, &login_argv0_buf);
    const sh_has_slash = std.mem.indexOfScalar(u8, shell_slice, '/') != null;
    var home_buf: [4096]u8 = undefined;
    var home_len: usize = 0;
    if (cd_len == 0 and cmd.len == 0) {
        const h = compat.getHome();
        if (h.len > 0 and h.len < home_buf.len and !std.mem.eql(u8, h, "/nonexistent")) {
            @memcpy(home_buf[0..h.len], h);
            home_buf[h.len] = 0;
            home_len = h.len;
        }
    }

    const pid_rc = linux.fork();
    if (linux.errno(pid_rc) != .SUCCESS) return error.ForkFailed;
    const pid: posix.pid_t = @intCast(pid_rc);

    if (pid == 0) {
        _ = linux.setsid();
        resetChildSignals();
        privilege.dropRootInChildOrExit();
        compat.dropAllCaps();
        const s_rc = linux.open(slave_z_buf[0..pty.slave_path.len :0], .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0);
        if (linux.errno(s_rc) != .SUCCESS) linux.exit_group(126);
        const slave_fd: posix.fd_t = @intCast(s_rc);
        _ = linux.fchmod(slave_fd, 0o600);
        _ = linux.ioctl(slave_fd, 0x540E, 0);
        if (slave_fd != 0) _ = linux.dup2(slave_fd, 0);
        if (slave_fd != 1) _ = linux.dup2(slave_fd, 1);
        if (slave_fd != 2) _ = linux.dup2(slave_fd, 2);
        _ = linux.fcntl(0, posix.F.SETFD, @as(usize, 0));
        _ = linux.fcntl(1, posix.F.SETFD, @as(usize, 0));
        _ = linux.fcntl(2, posix.F.SETFD, @as(usize, 0));
        compat.closeFdsFrom(3);
        stripKnotSecretEnv();
        ensureUsableChildPath();
        const sh_z: [*:0]const u8 = shell_buf[0..slen :0];
        _ = setenv("SHELL", sh_z, 1);
        _ = setenv("KNOT_SESSION", "1", 1);
        if (tlen > 0) _ = setenv("TERM", term_buf[0..tlen :0], 1);
        applySafeChildEnv(env_pairs);
        if (cd_len > 0) {
            if (linux.errno(linux.chdir(cd_buf[0..cd_len :0])) != .SUCCESS) linux.exit_group(126);
        } else if (home_len > 0) {
            _ = linux.chdir(home_buf[0..home_len :0]);
        }
        if (cmd.len > 0) {
            const argv = [_:null]?[*:0]const u8{ sh_z, "-c", cmd_buf[0..cmd.len :0] };
            if (sh_has_slash) _ = execv(sh_z, &argv) else _ = execvp(sh_z, &argv);
            const fb_cmd = [_:null]?[*:0]const u8{ "/bin/sh", "-c", cmd_buf[0..cmd.len :0] };
            _ = execv("/bin/sh", &fb_cmd);
        } else {
            const argv = [_:null]?[*:0]const u8{login_z};
            if (sh_has_slash) _ = execv(sh_z, &argv) else _ = execvp(sh_z, &argv);
            const fb_argv = [_:null]?[*:0]const u8{"-sh"};
            _ = execv("/bin/sh", &fb_argv);
        }
        linux.exit_group(127);
    }

    return .{ .pid = pid, .pty = pty };
}

pub fn sendAccessDenied(sess: *qs.PeerSession, stream_id: u64) void {
    sendStreamFrameNonblock(sess, stream_id, .err, "RelayNoShellAccess") catch {};
}

// 1 MiB circular byte-exact replay ring for lossless roaming PTY resume.
pub const PtyRingBuffer = struct {
    pub const CAPACITY: usize = 1024 * 1024;

    data: []u8,
    head_seq: u64 = 0,
    len: usize = 0,

    pub fn init(allocator: std.mem.Allocator) !PtyRingBuffer {
        return .{ .data = try allocator.alloc(u8, CAPACITY) };
    }

    pub fn deinit(self: *PtyRingBuffer, allocator: std.mem.Allocator) void {
        allocator.free(self.data);
    }

    pub fn baseSeq(self: *const PtyRingBuffer) u64 {
        return self.head_seq - self.len;
    }

    pub fn push(self: *PtyRingBuffer, bytes: []const u8) void {
        if (bytes.len == 0) return;
        const cap = self.data.len;
        if (bytes.len >= cap) {
            const tail = bytes[bytes.len - cap ..];
            const start_pos: usize = @intCast((self.head_seq + bytes.len - cap) % cap);
            const first = @min(cap - start_pos, cap);
            @memcpy(self.data[start_pos .. start_pos + first], tail[0..first]);
            if (first < cap) {
                @memcpy(self.data[0 .. cap - first], tail[first..]);
            }
            self.head_seq += bytes.len;
            self.len = cap;
            return;
        }
        const write_pos: usize = @intCast(self.head_seq % cap);
        const first = @min(bytes.len, cap - write_pos);
        @memcpy(self.data[write_pos .. write_pos + first], bytes[0..first]);
        if (first < bytes.len) {
            @memcpy(self.data[0 .. bytes.len - first], bytes[first..]);
        }
        self.head_seq += bytes.len;
        self.len = @min(cap, self.len + bytes.len);
    }

    pub fn copyRange(self: *const PtyRingBuffer, from_seq: u64, out: []u8) struct { copied: usize, start_seq: u64, next_seq: u64 } {
        const base = self.baseSeq();
        const start = @max(from_seq, base);
        if (start >= self.head_seq or out.len == 0) {
            return .{ .copied = 0, .start_seq = self.head_seq, .next_seq = self.head_seq };
        }
        const avail: usize = @intCast(self.head_seq - start);
        const to_copy = @min(avail, out.len);
        const cap = self.data.len;
        const read_pos: usize = @intCast(start % cap);
        const first = @min(to_copy, cap - read_pos);
        @memcpy(out[0..first], self.data[read_pos .. read_pos + first]);
        if (first < to_copy) {
            @memcpy(out[first..to_copy], self.data[0 .. to_copy - first]);
        }
        return .{ .copied = to_copy, .start_seq = start, .next_seq = start + to_copy };
    }
};

pub const DetachedPty = struct {
    allocator: std.mem.Allocator,
    id: [16]u8,
    id_hex: [32]u8,
    owner_did: []u8,
    pid: posix.pid_t,
    pty: liblink.platform.pty.Pty,
    ring: PtyRingBuffer,
    attached_stream: ?*ActiveShellStream = null,
    detached_at_ms: i64 = 0,
    grace_ms: i64 = 30 * 60 * 1000,
    exited: bool = false,
    exit_code: u8 = 0,

    pub fn init(
        allocator: std.mem.Allocator,
        owner_did: []const u8,
        pid: posix.pid_t,
        pty: liblink.platform.pty.Pty,
        grace_ms: i64,
    ) !*DetachedPty {
        const s = try allocator.create(DetachedPty);
        errdefer allocator.destroy(s);
        var id: [16]u8 = undefined;
        compat.randomBytes(&id);
        const hex_chars = "0123456789abcdef";
        var id_hex: [32]u8 = undefined;
        for (id, 0..) |b, i| {
            id_hex[i * 2] = hex_chars[b >> 4];
            id_hex[i * 2 + 1] = hex_chars[b & 0x0f];
        }
        const did_dup = try allocator.dupe(u8, owner_did);
        errdefer allocator.free(did_dup);
        const ring = try PtyRingBuffer.init(allocator);
        s.* = .{
            .allocator = allocator,
            .id = id,
            .id_hex = id_hex,
            .owner_did = did_dup,
            .pid = pid,
            .pty = pty,
            .ring = ring,
            .grace_ms = grace_ms,
        };
        return s;
    }

    pub fn deinit(self: *DetachedPty) void {
        if (self.attached_stream) |as| {
            as.pty_session = null;
            self.attached_stream = null;
        }
        if (self.pid > 0 and !self.exited) {
            compat.killAndReap(self.pid);
            self.pid = -1;
        }
        self.pty.deinit();
        self.ring.deinit(self.allocator);
        self.allocator.free(self.owner_did);
        self.allocator.destroy(self);
    }

    pub fn pumpMaster(self: *DetachedPty) void {
        var buf: [16384]u8 = undefined;
        var rounds: usize = 0;
        while (rounds < 16) : (rounds += 1) {
            if (self.attached_stream) |as| {
                if ((self.ring.head_seq - as.sent_seq) >= (PtyRingBuffer.CAPACITY - 65536)) break;
            }
            const rc = linux.read(self.pty.master_fd, &buf, buf.len);
            const e = linux.errno(rc);
            if (e == .AGAIN or e == .INTR) break;
            if (e != .SUCCESS or rc == 0) break;
            self.ring.push(buf[0..rc]);
        }
        if (!self.exited and self.pid > 0) {
            var status: i32 = 0;
            const wrc = linux.waitpid(self.pid, &status, linux.W.NOHANG);
            if (linux.errno(wrc) == .SUCCESS and wrc > 0) {
                self.pid = -1;
                var fin: usize = 0;
                while (fin < 64) : (fin += 1) {
                    if (self.attached_stream) |as| {
                        if ((self.ring.head_seq - as.sent_seq) >= (PtyRingBuffer.CAPACITY - 65536)) break;
                    }
                    const rc = linux.read(self.pty.master_fd, &buf, buf.len);
                    if (linux.errno(rc) != .SUCCESS or rc == 0) break;
                    self.ring.push(buf[0..rc]);
                }
                const ustatus: u32 = @bitCast(status);
                self.exit_code = if ((ustatus & 0x7f) == 0)
                    @intCast((ustatus >> 8) & 0xff)
                else
                    @intCast(128 + (ustatus & 0x7f));
                self.exited = true;
                if (self.attached_stream == null and self.detached_at_ms == 0) {
                    self.detached_at_ms = compat.monoMs();
                }
            }
        }
    }
};

pub const PtySessionPool = struct {
    pub const MAX_PER_PEER: usize = 8;
    pub const MAX_GLOBAL: usize = 32;
    pub const DEFAULT_GRACE_MS: i64 = 30 * 60 * 1000;

    allocator: std.mem.Allocator,
    sessions: std.ArrayList(*DetachedPty) = .empty,

    pub fn init(allocator: std.mem.Allocator) PtySessionPool {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *PtySessionPool) void {
        for (self.sessions.items) |s| s.deinit();
        self.sessions.deinit(self.allocator);
    }

    pub fn canCreate(self: *PtySessionPool, owner_did: []const u8) bool {
        var per_peer: usize = 0;
        for (self.sessions.items) |s| {
            if (std.mem.eql(u8, s.owner_did, owner_did)) per_peer += 1;
        }
        if (per_peer >= MAX_PER_PEER) {
            var i: usize = 0;
            while (i < self.sessions.items.len) : (i += 1) {
                const s = self.sessions.items[i];
                if (s.attached_stream == null and s.exited and std.mem.eql(u8, s.owner_did, owner_did)) {
                    s.deinit();
                    _ = self.sessions.orderedRemove(i);
                    per_peer -= 1;
                    break;
                }
            }
            if (per_peer >= MAX_PER_PEER) return false;
        }
        if (self.sessions.items.len >= MAX_GLOBAL) {
            var i: usize = 0;
            while (i < self.sessions.items.len) : (i += 1) {
                const s = self.sessions.items[i];
                if (s.attached_stream == null and s.exited) {
                    s.deinit();
                    _ = self.sessions.orderedRemove(i);
                    break;
                }
            }
            if (self.sessions.items.len >= MAX_GLOBAL) return false;
        }
        return true;
    }

    pub fn create(
        self: *PtySessionPool,
        owner_did: []const u8,
        pid: posix.pid_t,
        pty: liblink.platform.pty.Pty,
        grace_ms: i64,
    ) !*DetachedPty {
        if (!self.canCreate(owner_did)) return error.TooManySessions;
        try self.sessions.ensureUnusedCapacity(self.allocator, 1);
        const sess = try DetachedPty.init(self.allocator, owner_did, pid, pty, grace_ms);
        self.sessions.appendAssumeCapacity(sess);
        return sess;
    }

    pub fn findForResume(self: *PtySessionPool, owner_did: []const u8, resume_id: []const u8, resume_latest: bool) ?*DetachedPty {
        if (resume_id.len > 0) {
            for (self.sessions.items) |s| {
                if (!std.mem.eql(u8, s.owner_did, owner_did)) continue;
                if (std.mem.eql(u8, &s.id_hex, resume_id)) return s;
            }
            return null;
        }
        if (resume_latest) {
            var best: ?*DetachedPty = null;
            for (self.sessions.items) |s| {
                if (!std.mem.eql(u8, s.owner_did, owner_did)) continue;
                if (s.exited) continue;
                if (s.attached_stream == null) {
                    if (best == null or s.detached_at_ms >= best.?.detached_at_ms) best = s;
                }
            }
            if (best != null) return best;
            for (self.sessions.items) |s| {
                if (std.mem.eql(u8, s.owner_did, owner_did) and !s.exited) return s;
            }
        }
        return null;
    }

    pub fn removeAndDestroy(self: *PtySessionPool, target: *DetachedPty) void {
        for (self.sessions.items, 0..) |s, i| {
            if (s == target) {
                _ = self.sessions.orderedRemove(i);
                s.deinit();
                return;
            }
        }
    }

    pub fn purgePeer(self: *PtySessionPool, owner_did: []const u8) void {
        var i: usize = 0;
        while (i < self.sessions.items.len) {
            const s = self.sessions.items[i];
            if (std.mem.eql(u8, s.owner_did, owner_did)) {
                if (s.attached_stream) |as| {
                    as.session.transport.closeStream(as.stream_id) catch {};
                    as.pty_session = null;
                    as.mode = .done;
                    s.attached_stream = null;
                }
                s.deinit();
                _ = self.sessions.orderedRemove(i);
            } else {
                i += 1;
            }
        }
    }

    pub fn tick(self: *PtySessionPool, mgr: *peer_mgr.PeerManager) void {
        const now = compat.monoMs();
        var i: usize = 0;
        while (i < self.sessions.items.len) {
            const s = self.sessions.items[i];
            if (mgr.isRevokedDid(s.owner_did) or mgr.isExpiredDid(s.owner_did) or !mgr.allowsInbound(s.owner_did, "shell")) {
                if (s.attached_stream) |as| {
                    as.session.transport.closeStream(as.stream_id) catch {};
                    as.pty_session = null;
                    as.mode = .done;
                    s.attached_stream = null;
                }
                s.deinit();
                _ = self.sessions.orderedRemove(i);
                continue;
            }
            if (s.attached_stream == null) {
                s.pumpMaster();
                const limit = if (s.exited) @min(s.grace_ms, @as(i64, 60_000)) else s.grace_ms;
                if (s.detached_at_ms > 0 and (now - s.detached_at_ms) > limit) {
                    s.deinit();
                    _ = self.sessions.orderedRemove(i);
                    continue;
                }
            }
            i += 1;
        }
    }
};

const ShellMode = enum {
    awaiting_req,
    exec_running,
    pty_running,
    cp_put,
    cp_get,
    done,
};

const PinnedAtomicTemp = struct {
    dirfd: posix.fd_t,
    fd: posix.fd_t,
    base_name: []u8,
    tmp_name: []u8,

    fn open(allocator: std.mem.Allocator, dest_path: []const u8, mode: u32) !PinnedAtomicTemp {
        const exp_path = try compat.expandTilde(allocator, dest_path);
        defer allocator.free(exp_path);
        const safe_mode = mode & 0o777;
        if (compat.lstatPath(exp_path)) |existing| {
            if (!existing.isReg()) return error.AccessDenied;
        }
        if (std.fs.path.dirname(exp_path)) |parent| {
            try compat.mkdirpNoFollow(parent);
        }
        var pinned = try compat.pinParentDirNoFollow(allocator, exp_path);
        errdefer pinned.deinit(allocator);

        var rand_bytes: [8]u8 = undefined;
        compat.randomBytes(&rand_bytes);
        const tmp_name = try std.fmt.allocPrint(allocator, ".knot-cp-{d}-{x}.tmp", .{
            compat.getPid(),
            std.mem.readInt(u64, &rand_bytes, .big),
        });
        errdefer allocator.free(tmp_name);

        const fd = try compat.openAtNoFollow(
            pinned.dirfd,
            tmp_name,
            .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true },
            safe_mode,
        );
        const dirfd = pinned.dirfd;
        const base_name = pinned.base;
        allocator.free(pinned.canon_dir);
        return .{ .dirfd = dirfd, .fd = fd, .base_name = base_name, .tmp_name = tmp_name };
    }

    fn commit(self: *PinnedAtomicTemp, allocator: std.mem.Allocator) !void {
        if (self.fd >= 0) {
            _ = linux.fsync(self.fd);
            compat.closeFd(self.fd);
            self.fd = -1;
        }
        try compat.renameAt(self.dirfd, self.tmp_name, self.dirfd, self.base_name);
        compat.closeFd(self.dirfd);
        self.dirfd = -1;
        allocator.free(self.base_name);
        self.base_name = &.{};
        allocator.free(self.tmp_name);
        self.tmp_name = &.{};
    }

    fn deinitAbort(self: *PinnedAtomicTemp, allocator: std.mem.Allocator) void {
        if (self.fd >= 0) {
            compat.closeFd(self.fd);
            self.fd = -1;
        }
        if (self.dirfd >= 0) {
            if (self.tmp_name.len > 0) compat.unlinkAt(self.dirfd, self.tmp_name);
            compat.closeFd(self.dirfd);
            self.dirfd = -1;
        }
        if (self.base_name.len > 0) {
            allocator.free(self.base_name);
            self.base_name = &.{};
        }
        if (self.tmp_name.len > 0) {
            allocator.free(self.tmp_name);
            self.tmp_name = &.{};
        }
    }
};

pub const ActiveShellStream = struct {
    const MAX_SHELL_RX_BUF: usize = 512 * 1024;
    pub const MAX_CP_BYTES: u64 = 4 * 1024 * 1024 * 1024;
    const REQ_TIMEOUT_MS: i64 = 10_000;
    const IDLE_TIMEOUT_MS: i64 = 300_000;

    allocator: std.mem.Allocator,
    session: *qs.PeerSession,
    stream_id: u64,
    pty_pool: ?*PtySessionPool = null,
    mode: ShellMode = .awaiting_req,
    auth_cap: ?[]const u8 = null,
    created_ms: i64,
    last_active_ms: i64,
    rx_buf: std.ArrayList(u8) = .empty,
    pending_in: std.ArrayList(u8) = .empty,
    stdin_eof_pending: bool = false,

    child_pid: posix.pid_t = 0,
    stdin_fd: posix.fd_t = -1,
    stdout_fd: posix.fd_t = -1,
    stderr_fd: posix.fd_t = -1,
    pty: ?liblink.platform.pty.Pty = null,

    pty_session: ?*DetachedPty = null,
    sent_seq: u64 = 0,
    resumable: bool = false,
    modern_client: bool = false,
    last_tty_flags: u8 = 0xFF,
    last_tty_poll_ms: i64 = 0,
    pending_pong: ?[17]u8 = null,
    pending_reset_parser: bool = false,

    cp_path: ?[]u8 = null,
    cp_tmp_path: ?[]u8 = null,
    cp_dirfd: posix.fd_t = -1,
    cp_tmp_name: ?[]u8 = null,
    cp_base_name: ?[]u8 = null,
    cp_fd: posix.fd_t = -1,
    cp_mode: u32 = 0o644,
    cp_bytes: u64 = 0,
    cp_range_mode: bool = false,
    cp_offset: u64 = 0,
    cp_range_len: u64 = 0,
    cp_commit: bool = true,
    cp_keep_tmp: bool = false,
    child_exited: bool = false,
    child_exit_code: u8 = 0,
    child_exited_ms: i64 = 0,

    pub fn init(allocator: std.mem.Allocator, session: *qs.PeerSession, stream_id: u64) !*ActiveShellStream {
        return initWithPool(allocator, session, stream_id, null);
    }

    pub fn initWithPool(
        allocator: std.mem.Allocator,
        session: *qs.PeerSession,
        stream_id: u64,
        pool: ?*PtySessionPool,
    ) !*ActiveShellStream {
        const s = try allocator.create(ActiveShellStream);
        const now = compat.monoMs();
        s.* = .{
            .allocator = allocator,
            .session = session,
            .stream_id = stream_id,
            .pty_pool = pool,
            .created_ms = now,
            .last_active_ms = now,
        };
        return s;
    }

    pub fn deinit(self: *ActiveShellStream) void {
        if (self.pty_session) |ps| {
            if (self.resumable and (!ps.exited or self.sent_seq < ps.ring.head_seq)) {
                if (ps.attached_stream == self) {
                    ps.attached_stream = null;
                    ps.detached_at_ms = compat.monoMs();
                }
                self.pty_session = null;
            } else {
                if (ps.attached_stream == self) ps.attached_stream = null;
                if (self.pty_pool) |pool| pool.removeAndDestroy(ps) else ps.deinit();
                self.pty_session = null;
            }
        }
        if (self.child_pid > 0) {
            compat.killAndReap(self.child_pid);
            self.child_pid = -1;
        }
        self.rx_buf.deinit(self.allocator);
        self.pending_in.deinit(self.allocator);
        if (self.stdin_fd >= 0) compat.closeFd(self.stdin_fd);
        if (self.stdout_fd >= 0) compat.closeFd(self.stdout_fd);
        if (self.stderr_fd >= 0) compat.closeFd(self.stderr_fd);
        if (self.pty) |*p| p.deinit();
        if (self.cp_fd >= 0) {
            compat.closeFd(self.cp_fd);
            self.cp_fd = -1;
        }
        if (self.cp_dirfd >= 0) {
            if (!self.cp_keep_tmp) {
                if (self.cp_tmp_name) |tn| {
                    if (privilege.FsUidGuard.enter()) |g| {
                        defer g.leave();
                        compat.unlinkAt(self.cp_dirfd, tn);
                    } else |_| {}
                }
            }
            compat.closeFd(self.cp_dirfd);
            self.cp_dirfd = -1;
        }
        if (self.cp_tmp_name) |tn| self.allocator.free(tn);
        if (self.cp_base_name) |bn| self.allocator.free(bn);
        if (self.cp_tmp_path) |tp| {
            compat.deleteFile(tp);
            self.allocator.free(tp);
        }
        if (self.cp_path) |p| self.allocator.free(p);
        self.allocator.destroy(self);
    }

    fn ptyMasterFd(self: *const ActiveShellStream) posix.fd_t {
        if (self.pty_session) |ps| return ps.pty.master_fd;
        if (self.pty) |p| return p.master_fd;
        return -1;
    }

    fn flushPendingIn(self: *ActiveShellStream) void {
        const fd: posix.fd_t = if (self.mode == .pty_running) self.ptyMasterFd() else self.stdin_fd;
        if (fd < 0) {
            self.pending_in.clearRetainingCapacity();
            return;
        }
        var rounds: usize = 0;
        while (self.pending_in.items.len > 0 and rounds < 16) : (rounds += 1) {
            const rc = linux.write(fd, self.pending_in.items.ptr, self.pending_in.items.len);
            const e = linux.errno(rc);
            if (e == .AGAIN or e == .INTR) break;
            if (e != .SUCCESS or rc == 0) {
                self.pending_in.clearRetainingCapacity();
                if (self.mode == .exec_running and self.stdin_fd >= 0) {
                    compat.closeFd(self.stdin_fd);
                    self.stdin_fd = -1;
                }
                return;
            }
            const written: usize = @intCast(rc);
            if (written >= self.pending_in.items.len) {
                self.pending_in.clearRetainingCapacity();
                break;
            }
            const rem = self.pending_in.items.len - written;
            std.mem.copyForwards(u8, self.pending_in.items[0..rem], self.pending_in.items[written..]);
            self.pending_in.items.len = rem;
        }
        if (self.mode == .exec_running and self.stdin_eof_pending and self.pending_in.items.len == 0 and self.stdin_fd >= 0) {
            compat.closeFd(self.stdin_fd);
            self.stdin_fd = -1;
            self.stdin_eof_pending = false;
        }
    }

    fn writePtyInputNonblock(self: *ActiveShellStream, fd: posix.fd_t, data: []const u8) void {
        if (fd < 0 or data.len == 0) return;
        if (self.pending_in.items.len > 0) {
            if (self.pending_in.items.len + data.len <= MAX_SHELL_RX_BUF) {
                self.pending_in.appendSlice(self.allocator, data) catch {};
            }
            return;
        }
        const wrc = linux.write(fd, data.ptr, data.len);
        const we = linux.errno(wrc);
        if (we == .AGAIN or we == .INTR) {
            if (data.len <= MAX_SHELL_RX_BUF) {
                self.pending_in.appendSlice(self.allocator, data) catch {};
            }
        } else if (we == .SUCCESS and wrc > 0) {
            const written: usize = @intCast(wrc);
            if (written < data.len and (data.len - written) <= MAX_SHELL_RX_BUF) {
                self.pending_in.appendSlice(self.allocator, data[written..]) catch {};
            }
        }
    }

    pub fn tick(self: *ActiveShellStream, mgr: *peer_mgr.PeerManager) bool {
        if (self.mode == .done) return false;
        const now = compat.monoMs();
        if (self.mode == .awaiting_req and (now - self.created_ms) > REQ_TIMEOUT_MS) {
            self.session.transport.closeStream(self.stream_id) catch {};
            self.mode = .done;
            return false;
        }
        // Keep interactive PTY shells and live exec children alive indefinitely.
        if (self.mode != .pty_running and self.mode != .exec_running and (now - self.last_active_ms) > IDLE_TIMEOUT_MS) {
            self.session.transport.closeStream(self.stream_id) catch {};
            self.mode = .done;
            return false;
        }
        // Re-check live capability authorization so host_cap / policy / leave changes terminate active streams immediately.
        if (self.mode != .awaiting_req) {
            if (self.auth_cap) |cap| {
                if (!mgr.allowsInbound(self.session.peer_did, cap)) {
                    self.resumable = false;
                    self.session.transport.closeStream(self.stream_id) catch {};
                    self.mode = .done;
                    return false;
                }
            }
        }

        if (self.mode == .exec_running or self.mode == .pty_running) self.flushPendingIn();

        var tmp: [16384]u8 = undefined;
        var stream_eof = false;
        var rounds: usize = 0;
        while (rounds < 32) : (rounds += 1) {
            if (self.rx_buf.items.len >= MAX_SHELL_RX_BUF) break;
            const cap = @min(tmp.len, MAX_SHELL_RX_BUF - self.rx_buf.items.len);
            const n = self.session.transport.receiveFromStream(self.stream_id, tmp[0..cap]) catch |err| {
                if (err == error.StreamClosed or err == error.StreamNotFound) stream_eof = true;
                break;
            };
            if (n == 0) break;
            self.last_active_ms = now;
            self.rx_buf.appendSlice(self.allocator, tmp[0..n]) catch break;
        }

        var popped: usize = 0;
        while (popped < 32) : (popped += 1) {
            if (self.rx_buf.items.len >= 1) {
                const next_kind = StreamMsgType.fromByte(self.rx_buf.items[0]);
                const is_input_frame = next_kind == null or next_kind.? == .data or next_kind.? == .eof;
                if (is_input_frame and ((self.mode == .exec_running and self.pending_in.items.len > 0) or
                    (self.mode == .pty_running and self.pending_in.items.len >= 256 * 1024)))
                {
                    break;
                }
            }
            const maybe_frame = tryPopStreamFrame(self.allocator, &self.rx_buf) catch {
                self.session.transport.closeStream(self.stream_id) catch {};
                if (self.session.on_cloak_flush) |cb| cb(self.session.cloak_ctx);
                self.mode = .done;
                return false;
            };
            const frame_val = maybe_frame orelse break;
            var frame = frame_val;
            defer frame.deinit(self.allocator);
            self.handleFrame(mgr, frame) catch |err| {
                sendStreamFrameNonblock(self.session, self.stream_id, .err, @errorName(err)) catch {};
                self.session.stopSending(self.stream_id, 0x01);
                self.session.resetStream(self.stream_id, 0x01);
                self.session.transport.closeStream(self.stream_id) catch {};
                if (self.session.on_cloak_flush) |cb| cb(self.session.cloak_ctx);
                self.mode = .done;
                return false;
            };
        }

        switch (self.mode) {
            .exec_running => self.pumpExec(),
            .pty_running => self.pumpPty(),
            .cp_get => self.pumpCpGet(),
            else => {},
        }

        if (stream_eof) {
            if (self.mode == .awaiting_req or self.mode == .cp_put) {
                self.mode = .done;
            } else if (self.mode == .exec_running and self.stdin_fd >= 0) {
                if (self.pending_in.items.len == 0) {
                    compat.closeFd(self.stdin_fd);
                    self.stdin_fd = -1;
                } else {
                    self.stdin_eof_pending = true;
                }
            } else if (self.mode == .pty_running) {
                // Client disconnected: detach resumable session cleanly or end non-resumable stream.
                self.mode = .done;
            }
        }
        return self.mode != .done;
    }

    /// Handle out-of-band RFC 9221 term_sync (0x05) datagrams (Ctrl-C, winch, keepalive) without stream HoL.
    pub fn handleOutOfBandDatagram(self: *ActiveShellStream, payload: []const u8) void {
        if (self.mode != .pty_running or payload.len < 1) return;
        self.last_active_ms = compat.monoMs();
        const sub = payload[0];
        switch (sub) {
            ssp.OOB_SIGNAL => {
                if (payload.len < 2) return;
                const master_fd: posix.fd_t = if (self.pty_session) |ps| ps.pty.master_fd else if (self.pty) |*p| p.master_fd else -1;
                const target_pid = if (self.pty_session) |ps| ps.pid else self.child_pid;
                sendAllowedPtySignal(master_fd, target_pid, payload[1]);
                if (payload[1] == 2) self.shedPtyFloodIfNeeded();
            },
            ssp.OOB_WINCH => {
                if (decodeWinch(payload[1..])) |sz| {
                    if (self.pty_session) |ps| {
                        setPtyWindowSize(ps.pty.master_fd, sz);
                    } else if (self.pty) |*p| {
                        setPtyWindowSize(p.master_fd, sz);
                    }
                }
            },
            ssp.OOB_KEEPALIVE => {
                if (payload.len >= 9) {
                    var pong: [14]u8 = undefined;
                    pong[0] = @backingInt(wire.DatagramKind.term_sync);
                    std.mem.writeInt(u32, pong[1..5], @truncate(self.stream_id), .big);
                    pong[5] = ssp.OOB_KEEPALIVE;
                    @memcpy(pong[6..14], payload[1..9]);
                    self.session.sendDatagram(&pong) catch {};
                }
            },
            else => {},
        }
    }

    fn shedPtyFloodIfNeeded(self: *ActiveShellStream) void {
        if ((self.last_tty_flags & predict.FLAG_ISIG) == 0) return;
        const ps = self.pty_session orelse return;
        if (ps.ring.head_seq > self.sent_seq and (ps.ring.head_seq - self.sent_seq) > 64 * 1024) {
            self.sent_seq = ps.ring.head_seq;
            self.pending_reset_parser = true;
            self.flushPendingControlFrames();
        }
    }

    fn flushPendingControlFrames(self: *ActiveShellStream) void {
        if (self.pending_pong) |pong| {
            if (self.session.streamWritableBytes(self.stream_id) >= 32) {
                if (sendStreamFrameNonblock(self.session, self.stream_id, .keepalive, &pong)) |_| {
                    self.pending_pong = null;
                } else |_| {}
            }
        }
        if (self.pending_reset_parser) {
            if (self.pty_session) |ps| {
                if (self.session.streamWritableBytes(self.stream_id) >= 160) {
                    var msg: [128]u8 = undefined;
                    if (std.fmt.bufPrint(&msg, "{{\"id\":\"{s}\",\"seq\":{d},\"reset_parser\":true}}", .{ &ps.id_hex, self.sent_seq })) |s| {
                        if (sendStreamFrameNonblock(self.session, self.stream_id, .session_info, s)) |_| {
                            self.pending_reset_parser = false;
                        } else |_| {}
                    } else |_| {
                        self.pending_reset_parser = false;
                    }
                }
            } else {
                self.pending_reset_parser = false;
            }
        }
    }

    fn maybeSendTtyState(self: *ActiveShellStream, master_fd: posix.fd_t, force: bool) void {
        if (!self.modern_client or master_fd < 0) return;
        const now = compat.monoMs();
        if (!force and (now - self.last_tty_poll_ms) < 20) return;
        self.last_tty_poll_ms = now;
        const flags = predict.pollTtyFlags(master_fd);
        if (flags != self.last_tty_flags) {
            self.last_tty_flags = flags;
            const fb = [_]u8{flags};
            sendStreamFrameNonblock(self.session, self.stream_id, .tty_state, &fb) catch {};
        }
    }

    fn sendSessionInfo(self: *ActiveShellStream, mgr: *peer_mgr.PeerManager, id_hex: []const u8, seq: u64, resumed: bool, reset_parser: bool) !void {
        var msg: std.ArrayList(u8) = .empty;
        defer msg.deinit(self.allocator);
        try msg.appendSlice(self.allocator, "{\"id\":");
        try wire.jsonEscapeAppend(self.allocator, &msg, id_hex);
        var sbuf: [96]u8 = undefined;
        const tail = try std.fmt.bufPrint(&sbuf, ",\"seq\":{d},\"resumed\":{s},\"reset_parser\":{s},\"did\":", .{
            seq,
            if (resumed) "true" else "false",
            if (reset_parser) "true" else "false",
        });
        try msg.appendSlice(self.allocator, tail);
        try wire.jsonEscapeAppend(self.allocator, &msg, mgr.identity.did);
        try msg.appendSlice(self.allocator, ",\"home\":");
        try wire.jsonEscapeAppend(self.allocator, &msg, compat.getHome());
        try msg.append(self.allocator, '}');
        try sendStreamFrameNonblock(self.session, self.stream_id, .session_info, msg.items);
    }

    fn handleFrame(self: *ActiveShellStream, mgr: *peer_mgr.PeerManager, frame: StreamFrame) !void {
        const peer_did = self.session.peer_did;
        if (mgr.findPeerByDid(peer_did) == null and !self.session.isIntroSession()) return error.AccessDenied;

        switch (self.mode) {
            .awaiting_req => switch (frame.msg_type) {
                .req_exec => {
                    if (!mgr.allowsInbound(peer_did, "exec")) return error.AccessDenied;
                    self.session.setStreamPriority(self.stream_id, 2, true);
                    var dec = try decodeExecReqExt(self.allocator, frame.payload);
                    defer dec.ext.deinit(self.allocator);
                    const spawned = try spawnExecSafeExt(dec.base.cd, dec.base.cmd, dec.ext.shell, dec.ext.env.items);
                    self.child_pid = spawned.pid;
                    self.stdin_fd = spawned.stdin_fd;
                    self.stdout_fd = spawned.stdout_fd;
                    self.stderr_fd = spawned.stderr_fd;
                    self.auth_cap = "exec";
                    self.mode = .exec_running;
                },
                .req_pty => {
                    if (!mgr.allowsInbound(peer_did, "shell")) return error.AccessDenied;
                    self.session.setStreamPriority(self.stream_id, 1, true);
                    self.auth_cap = "shell";
                    var dec = try decodePtyReqExt(self.allocator, frame.payload);
                    defer dec.ext.deinit(self.allocator);
                    const sz = TerminalSize{
                        .rows = dec.base.rows,
                        .cols = dec.base.cols,
                        .xpixel = dec.ext.xpixel,
                        .ypixel = dec.ext.ypixel,
                    };
                    self.modern_client = dec.ext.has_ext;

                    // Attempt resume if requested and pool is available.
                    if (self.pty_pool) |pool| {
                        if (dec.ext.resume_id.len > 0 or dec.ext.resume_latest) {
                            const ps = pool.findForResume(self.session.peer_did, dec.ext.resume_id, dec.ext.resume_latest) orelse {
                                if (dec.ext.resume_id.len > 0) return error.SessionNotFound;
                                return self.startFreshPty(mgr, dec.base, dec.ext, sz);
                            };
                            if (ps.attached_stream) |old_s| {
                                if (old_s != self) {
                                    sendStreamFrameNonblock(old_s.session, old_s.stream_id, .err, "SessionTakenOver") catch {};
                                    old_s.pty_session = null;
                                    old_s.mode = .done;
                                    old_s.session.transport.closeStream(old_s.stream_id) catch {};
                                }
                            }
                            ps.attached_stream = self;
                            ps.detached_at_ms = 0;
                            self.pty_session = ps;
                            self.resumable = true;
                            const ring_base = ps.ring.baseSeq();
                            const wrapped = dec.ext.last_rx_seq > 0 and dec.ext.last_rx_seq < ring_base;
                            var start_seq = @min(@max(dec.ext.last_rx_seq, ring_base), ps.ring.head_seq);
                            if (wrapped and start_seq < ps.ring.head_seq) {
                                // Align truncated replay to a clean line boundary so mid-CSI/UTF-8 bytes never corrupt client parser.
                                var probe: [4096]u8 = undefined;
                                const ch = ps.ring.copyRange(start_seq, &probe);
                                if (std.mem.indexOfScalar(u8, probe[0..ch.copied], '\n')) |nl| {
                                    start_seq += nl + 1;
                                }
                            }
                            self.sent_seq = start_seq;
                            if (wrapped and sz.cols > 2) {
                                var bounce_sz = sz;
                                bounce_sz.cols = sz.cols - 1;
                                setPtyWindowSize(ps.pty.master_fd, bounce_sz);
                            }
                            setPtyWindowSize(ps.pty.master_fd, sz);
                            try self.sendSessionInfo(mgr, &ps.id_hex, start_seq, true, wrapped);
                            self.maybeSendTtyState(ps.pty.master_fd, true);
                            self.mode = .pty_running;
                            return;
                        }
                    }
                    try self.startFreshPty(mgr, dec.base, dec.ext, sz);
                },
                .req_cp_put => {
                    if (!mgr.allowsInbound(peer_did, "cp")) return error.AccessDenied;
                    self.session.setStreamPriority(self.stream_id, 4, true);
                    const req = try attached.decodeCpPutReq(frame.payload);
                    const fsuid = try privilege.FsUidGuard.enter();
                    defer fsuid.leave();
                    const canon = resolveSafeCpPathForConfig(self.allocator, req.path, mgr.config.loaded_files.items) catch return error.AccessDenied;
                    defer self.allocator.free(canon);
                    if (std.fs.path.dirname(canon)) |parent| {
                        try compat.mkdirpNoFollow(parent);
                    }
                    var pinned = compat.pinParentDirNoFollow(self.allocator, canon) catch return error.AccessDenied;
                    errdefer pinned.deinit(self.allocator);
                    const verified_dest = try std.fmt.allocPrint(self.allocator, "{s}/{s}", .{ std.mem.trimEnd(u8, pinned.canon_dir, "/"), pinned.base });
                    defer self.allocator.free(verified_dest);
                    if (isForbiddenCpPathForConfig(self.allocator, verified_dest, mgr.config.loaded_files.items)) return error.AccessDenied;

                    const safe_mode = (if (req.mode == 0) @as(u32, 0o644) else req.mode) & 0o777;
                    var rand_bytes: [8]u8 = undefined;
                    compat.randomBytes(&rand_bytes);
                    const tmp_name = try std.fmt.allocPrint(self.allocator, ".knot-cp-{d}-{x}.tmp", .{
                        compat.getPid(),
                        std.mem.readInt(u64, &rand_bytes, .big),
                    });
                    errdefer self.allocator.free(tmp_name);
                    const fd = try compat.openAtNoFollow(
                        pinned.dirfd,
                        tmp_name,
                        .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true },
                        safe_mode,
                    );
                    self.cp_dirfd = pinned.dirfd;
                    self.cp_base_name = pinned.base;
                    self.allocator.free(pinned.canon_dir);
                    self.cp_tmp_name = tmp_name;
                    self.cp_fd = fd;
                    self.cp_mode = safe_mode;
                    self.cp_bytes = 0;
                    self.auth_cap = "cp";
                    self.mode = .cp_put;
                },
                .req_cp_get => {
                    if (!mgr.allowsInbound(peer_did, "cp")) return error.AccessDenied;
                    self.session.setStreamPriority(self.stream_id, 4, true);
                    const fsuid = try privilege.FsUidGuard.enter();
                    defer fsuid.leave();
                    const canon = resolveSafeCpPathForConfig(self.allocator, frame.payload, mgr.config.loaded_files.items) catch return error.AccessDenied;
                    defer self.allocator.free(canon);
                    var pinned = compat.pinParentDirNoFollow(self.allocator, canon) catch return error.AccessDenied;
                    defer pinned.deinit(self.allocator);
                    const verified_src = try std.fmt.allocPrint(self.allocator, "{s}/{s}", .{ std.mem.trimEnd(u8, pinned.canon_dir, "/"), pinned.base });
                    defer self.allocator.free(verified_src);
                    if (isForbiddenCpPathForConfig(self.allocator, verified_src, mgr.config.loaded_files.items)) return error.AccessDenied;

                    const fd = try compat.openAtNoFollow(
                        pinned.dirfd,
                        pinned.base,
                        .{ .ACCMODE = .RDONLY, .NONBLOCK = true },
                        0,
                    );
                    errdefer compat.closeFd(fd);
                    const st = compat.fstatFd(fd) orelse return error.OpenFailed;
                    if (!st.isReg()) return error.NotRegularFile;
                    if (st.size > MAX_CP_BYTES) return error.FileTooLarge;
                    self.cp_fd = fd;
                    self.cp_bytes = 0;
                    self.auth_cap = "cp";
                    self.mode = .cp_get;
                },
                .req_cp_put_range => {
                    if (!mgr.allowsInbound(peer_did, "cp")) return error.AccessDenied;
                    self.session.setStreamPriority(self.stream_id, 4, true);
                    const parsed = std.json.parseFromSlice(std.json.Value, self.allocator, frame.payload, .{}) catch return error.InvalidRequest;
                    defer parsed.deinit();
                    if (parsed.value != .object) return error.InvalidRequest;
                    const o = parsed.value.object;
                    const path_v = o.get("path") orelse return error.InvalidRequest;
                    if (path_v != .string) return error.InvalidRequest;
                    const tid_v = o.get("transfer_id") orelse return error.InvalidRequest;
                    if (tid_v != .string or !wire.isStrictHex(tid_v.string, 16, 32)) return error.InvalidRequest;
                    const off_i = if (o.get("offset")) |v| (if (v == .integer and v.integer >= 0) v.integer else return error.InvalidRequest) else 0;
                    const len_i = if (o.get("length")) |v| (if (v == .integer and v.integer >= 0) v.integer else return error.InvalidRequest) else 0;
                    const mode_i = if (o.get("mode")) |v| (if (v == .integer and v.integer >= 0) v.integer else 0o644) else 0o644;
                    const commit_b = if (o.get("commit")) |v| (v == .bool and v.bool) else false;
                    const req_off: u64 = @intCast(off_i);
                    const req_len: u64 = @intCast(len_i);
                    if (req_off > MAX_CP_BYTES or req_len > MAX_CP_BYTES or req_off + req_len > MAX_CP_BYTES) return error.FileTooLarge;

                    const fsuid = try privilege.FsUidGuard.enter();
                    defer fsuid.leave();
                    const canon = resolveSafeCpPathForConfig(self.allocator, path_v.string, mgr.config.loaded_files.items) catch return error.AccessDenied;
                    defer self.allocator.free(canon);
                    if (std.fs.path.dirname(canon)) |parent| {
                        try compat.mkdirpNoFollow(parent);
                    }
                    var pinned = compat.pinParentDirNoFollow(self.allocator, canon) catch return error.AccessDenied;
                    errdefer pinned.deinit(self.allocator);
                    const verified_dest = try std.fmt.allocPrint(self.allocator, "{s}/{s}", .{ std.mem.trimEnd(u8, pinned.canon_dir, "/"), pinned.base });
                    defer self.allocator.free(verified_dest);
                    if (isForbiddenCpPathForConfig(self.allocator, verified_dest, mgr.config.loaded_files.items)) return error.AccessDenied;

                    const safe_mode: u32 = @intCast((@as(u64, @intCast(mode_i)) & 0o777));
                    const eff_mode: u32 = if (safe_mode == 0) 0o644 else safe_mode;
                    const tmp_name = try std.fmt.allocPrint(self.allocator, ".knot-cp-part-{s}.tmp", .{tid_v.string});
                    errdefer self.allocator.free(tmp_name);
                    const fd = try compat.openAtNoFollow(
                        pinned.dirfd,
                        tmp_name,
                        .{ .ACCMODE = .RDWR, .CREAT = true },
                        0o600,
                    );
                    errdefer compat.closeFd(fd);
                    const fst = compat.fstatFd(fd) orelse return error.OpenFailed;
                    const expected_uid: u32 = if (fsuid.active) privilege.resolveDropTarget().uid else compat.getUid();
                    if (!fst.isReg() or fst.uid != expected_uid) return error.AccessDenied;

                    self.cp_dirfd = pinned.dirfd;
                    self.cp_base_name = pinned.base;
                    self.allocator.free(pinned.canon_dir);
                    self.cp_tmp_name = tmp_name;
                    self.cp_fd = fd;
                    self.cp_mode = eff_mode;
                    self.cp_bytes = 0;
                    self.cp_range_mode = true;
                    self.cp_offset = req_off;
                    self.cp_range_len = req_len;
                    self.cp_commit = commit_b;
                    self.cp_keep_tmp = !commit_b;
                    self.auth_cap = "cp";
                    self.mode = .cp_put;
                },
                .req_cp_get_range => {
                    if (!mgr.allowsInbound(peer_did, "cp")) return error.AccessDenied;
                    self.session.setStreamPriority(self.stream_id, 4, true);
                    const parsed = std.json.parseFromSlice(std.json.Value, self.allocator, frame.payload, .{}) catch return error.InvalidRequest;
                    defer parsed.deinit();
                    if (parsed.value != .object) return error.InvalidRequest;
                    const o = parsed.value.object;
                    const path_v = o.get("path") orelse return error.InvalidRequest;
                    if (path_v != .string) return error.InvalidRequest;
                    const off_i = if (o.get("offset")) |v| (if (v == .integer and v.integer >= 0) v.integer else return error.InvalidRequest) else 0;
                    const len_i = if (o.get("length")) |v| (if (v == .integer and v.integer >= 0) v.integer else return error.InvalidRequest) else 0;

                    const fsuid = try privilege.FsUidGuard.enter();
                    defer fsuid.leave();
                    const canon = resolveSafeCpPathForConfig(self.allocator, path_v.string, mgr.config.loaded_files.items) catch return error.AccessDenied;
                    defer self.allocator.free(canon);
                    var pinned = compat.pinParentDirNoFollow(self.allocator, canon) catch return error.AccessDenied;
                    defer pinned.deinit(self.allocator);
                    const verified_src = try std.fmt.allocPrint(self.allocator, "{s}/{s}", .{ std.mem.trimEnd(u8, pinned.canon_dir, "/"), pinned.base });
                    defer self.allocator.free(verified_src);
                    if (isForbiddenCpPathForConfig(self.allocator, verified_src, mgr.config.loaded_files.items)) return error.AccessDenied;

                    const fd = try compat.openAtNoFollow(
                        pinned.dirfd,
                        pinned.base,
                        .{ .ACCMODE = .RDONLY, .NONBLOCK = true },
                        0,
                    );
                    errdefer compat.closeFd(fd);
                    const st = compat.fstatFd(fd) orelse return error.OpenFailed;
                    if (!st.isReg()) return error.NotRegularFile;
                    if (st.size > MAX_CP_BYTES) return error.FileTooLarge;
                    const req_off: u64 = @intCast(off_i);
                    const req_len: u64 = @intCast(len_i);
                    const avail_from_off = if (st.size > req_off) st.size - req_off else 0;
                    self.cp_fd = fd;
                    self.cp_bytes = 0;
                    self.cp_range_mode = true;
                    self.cp_offset = req_off;
                    self.cp_range_len = if (req_len == 0) avail_from_off else @min(req_len, avail_from_off);
                    self.auth_cap = "cp";
                    self.mode = .cp_get;
                },
                .cp_stat_req => {
                    if (!mgr.allowsInbound(peer_did, "cp")) return error.AccessDenied;
                    self.session.setStreamPriority(self.stream_id, 2, true);
                    const fsuid = try privilege.FsUidGuard.enter();
                    defer fsuid.leave();
                    var buf: [192]u8 = undefined;
                    const msg: []const u8 = if (isForbiddenCpPathForConfig(self.allocator, frame.payload, mgr.config.loaded_files.items))
                        "{\"exists\":false,\"size\":0,\"mtime\":0}"
                    else blk: {
                        const exp = compat.expandTilde(self.allocator, frame.payload) catch break :blk "{\"exists\":false,\"size\":0,\"mtime\":0}";
                        defer self.allocator.free(exp);
                        if (compat.lstatPath(exp)) |st| {
                            if (st.isReg()) {
                                break :blk try std.fmt.bufPrint(&buf, "{{\"exists\":true,\"kind\":\"file\",\"size\":{d},\"mtime\":{d}}}", .{ st.size, st.mtime_sec });
                            }
                            if (st.isDir()) {
                                break :blk try std.fmt.bufPrint(&buf, "{{\"exists\":true,\"kind\":\"dir\",\"size\":0,\"mtime\":{d}}}", .{st.mtime_sec});
                            }
                        }
                        break :blk "{\"exists\":false,\"size\":0,\"mtime\":0}";
                    };
                    sendStreamFrameNonblock(self.session, self.stream_id, .cp_stat_resp, msg) catch {};
                    self.session.transport.closeStream(self.stream_id) catch {};
                    if (self.session.on_cloak_flush) |cb| cb(self.session.cloak_ctx);
                    self.mode = .done;
                },
                else => return error.UnexpectedFrame,
            },
            .exec_running => switch (frame.msg_type) {
                .data => {
                    if (self.stdin_fd >= 0 and frame.payload.len > 0) {
                        if (self.pending_in.items.len > 0) {
                            if (self.pending_in.items.len + frame.payload.len <= MAX_SHELL_RX_BUF) {
                                self.pending_in.appendSlice(self.allocator, frame.payload) catch {};
                            }
                        } else {
                            const wrc = linux.write(self.stdin_fd, frame.payload.ptr, frame.payload.len);
                            const we = linux.errno(wrc);
                            if (we == .AGAIN or we == .INTR) {
                                if (frame.payload.len <= MAX_SHELL_RX_BUF) {
                                    self.pending_in.appendSlice(self.allocator, frame.payload) catch {};
                                }
                            } else if (we == .SUCCESS and wrc > 0) {
                                const written: usize = @intCast(wrc);
                                if (written < frame.payload.len and (frame.payload.len - written) <= MAX_SHELL_RX_BUF) {
                                    self.pending_in.appendSlice(self.allocator, frame.payload[written..]) catch {};
                                }
                            } else {
                                compat.closeFd(self.stdin_fd);
                                self.stdin_fd = -1;
                            }
                        }
                    }
                },
                .eof => {
                    if (self.stdin_fd >= 0) {
                        if (self.pending_in.items.len == 0) {
                            compat.closeFd(self.stdin_fd);
                            self.stdin_fd = -1;
                        } else {
                            self.stdin_eof_pending = true;
                        }
                    }
                },
                .signal => {
                    if (frame.payload.len >= 1 and self.child_pid > 0) {
                        sendAllowedSignal(self.child_pid, frame.payload[0]);
                    }
                },
                else => {},
            },
            .pty_running => switch (frame.msg_type) {
                .data => {
                    if (self.pty_session) |ps| {
                        if (frame.payload.len > 0) {
                            self.writePtyInputNonblock(ps.pty.master_fd, frame.payload);
                            if (std.mem.indexOfScalar(u8, frame.payload, 0x03) != null) {
                                self.shedPtyFloodIfNeeded();
                            }
                            self.maybeSendTtyState(ps.pty.master_fd, true);
                        }
                    } else if (self.pty) |*p| {
                        if (frame.payload.len > 0) {
                            self.writePtyInputNonblock(p.master_fd, frame.payload);
                            self.maybeSendTtyState(p.master_fd, true);
                        }
                    }
                },
                .winch => {
                    if (decodeWinch(frame.payload)) |sz| {
                        if (self.pty_session) |ps| {
                            setPtyWindowSize(ps.pty.master_fd, sz);
                        } else if (self.pty) |*p| {
                            setPtyWindowSize(p.master_fd, sz);
                        }
                    }
                },
                .eof => {
                    const master_fd = self.ptyMasterFd();
                    if (master_fd >= 0 and (predict.pollTtyFlags(master_fd) & predict.FLAG_ICANON) != 0) {
                        self.writePtyInputNonblock(master_fd, &[_]u8{0x04});
                    }
                },
                .signal => {
                    if (frame.payload.len >= 1) {
                        const master_fd: posix.fd_t = if (self.pty_session) |ps| ps.pty.master_fd else if (self.pty) |*p| p.master_fd else -1;
                        const target_pid = if (self.pty_session) |ps| ps.pid else self.child_pid;
                        sendAllowedPtySignal(master_fd, target_pid, frame.payload[0]);
                        if (frame.payload[0] == 2) self.shedPtyFloodIfNeeded();
                    }
                },
                .keepalive => {
                    if (self.modern_client and frame.payload.len >= 17 and frame.payload[0] == 0) {
                        var pong: [17]u8 = undefined;
                        pong[0] = 1;
                        @memcpy(pong[1..9], frame.payload[1..9]);
                        const cur_seq = if (self.pty_session) |ps| ps.ring.head_seq else self.sent_seq;
                        std.mem.writeInt(u64, pong[9..17], cur_seq, .big);
                        sendStreamFrameNonblock(self.session, self.stream_id, .keepalive, &pong) catch {
                            self.pending_pong = pong;
                        };
                    }
                },
                else => {},
            },
            .cp_put => switch (frame.msg_type) {
                .data => {
                    if (self.cp_fd < 0) return error.WriteFailed;
                    if (self.cp_range_mode) {
                        if (self.cp_bytes + frame.payload.len > self.cp_range_len) return error.FileTooLarge;
                        var off: usize = 0;
                        while (off < frame.payload.len) {
                            const wpos: i64 = @intCast(self.cp_offset + self.cp_bytes + off);
                            const wrc = linux.pwrite(self.cp_fd, frame.payload[off..].ptr, frame.payload.len - off, wpos);
                            const we = linux.errno(wrc);
                            if (we == .INTR) continue;
                            if (we != .SUCCESS or wrc == 0) return error.WriteFailed;
                            off += wrc;
                        }
                        self.cp_bytes += frame.payload.len;
                    } else {
                        if (self.cp_bytes + frame.payload.len > MAX_CP_BYTES) return error.FileTooLarge;
                        try compat.writeAllFd(self.cp_fd, frame.payload);
                        self.cp_bytes += frame.payload.len;
                    }
                },
                .eof => {
                    if (self.cp_dirfd < 0) return error.InvalidPath;
                    const fsuid = try privilege.FsUidGuard.enter();
                    defer fsuid.leave();
                    const tmp_name = self.cp_tmp_name orelse return error.InvalidPath;
                    const base_name = self.cp_base_name orelse return error.InvalidPath;
                    if (self.cp_range_mode and !self.cp_commit and self.cp_bytes != self.cp_range_len) return error.UnexpectedEof;
                    if (!self.cp_commit) {
                        if (self.cp_fd >= 0) {
                            compat.closeFd(self.cp_fd);
                            self.cp_fd = -1;
                        }
                        self.cp_keep_tmp = true;
                        const exit_b = [_]u8{0};
                        sendStreamFrameNonblock(self.session, self.stream_id, .exit, &exit_b) catch {};
                        self.session.transport.closeStream(self.stream_id) catch {};
                        if (self.session.on_cloak_flush) |cb| cb(self.session.cloak_ctx);
                        self.mode = .done;
                        return;
                    }
                    const live_dir = compat.fdPathAlloc(self.allocator, self.cp_dirfd) catch return error.AccessDenied;
                    defer self.allocator.free(live_dir);
                    const live_dest = try std.fmt.allocPrint(self.allocator, "{s}/{s}", .{ std.mem.trimEnd(u8, live_dir, "/"), base_name });
                    defer self.allocator.free(live_dest);
                    if (isForbiddenCpPathForConfig(self.allocator, live_dest, mgr.config.loaded_files.items)) return error.AccessDenied;
                    if (self.cp_fd >= 0) {
                        if (linux.errno(linux.fchmod(self.cp_fd, self.cp_mode & 0o777)) != .SUCCESS) return error.ChmodFailed;
                        _ = linux.fsync(self.cp_fd);
                        compat.closeFd(self.cp_fd);
                        self.cp_fd = -1;
                    }
                    try compat.renameAt(self.cp_dirfd, tmp_name, self.cp_dirfd, base_name);
                    self.allocator.free(tmp_name);
                    self.cp_tmp_name = null;
                    const exit_b = [_]u8{0};
                    sendStreamFrameNonblock(self.session, self.stream_id, .exit, &exit_b) catch {};
                    self.session.transport.closeStream(self.stream_id) catch {};
                    if (self.session.on_cloak_flush) |cb| cb(self.session.cloak_ctx);
                    self.mode = .done;
                },
                else => {},
            },
            .cp_get, .done => {},
        }
    }

    fn startFreshPty(
        self: *ActiveShellStream,
        mgr: *peer_mgr.PeerManager,
        base: DecodedPtyReq,
        ext: DecodedPtyExt,
        sz: TerminalSize,
    ) !void {
        const want_pool = self.pty_pool != null and ext.has_ext and ext.resumable and mgr.config.shell_detach_ttl_sec > 0;
        if (want_pool) {
            if (!self.pty_pool.?.canCreate(self.session.peer_did)) return error.TooManySessions;
        }
        const spawned = try spawnPtySafeExt(self.allocator, sz, base.term, base.cd, base.cmd, ext.shell, ext.env.items);
        if (want_pool) {
            const pool = self.pty_pool.?;
            const default_grace_ms: i64 = @as(i64, mgr.config.shell_detach_ttl_sec) * 1000;
            const req_grace_ms: i64 = if (ext.grace_sec > 0) @as(i64, ext.grace_sec) * 1000 else default_grace_ms;
            const grace_ms: i64 = @min(req_grace_ms, default_grace_ms);
            const ps = pool.create(self.session.peer_did, spawned.pid, spawned.pty, grace_ms) catch |err| {
                var p_mut = spawned.pty;
                compat.killAndReap(spawned.pid);
                p_mut.deinit();
                return err;
            };
            ps.attached_stream = self;
            self.pty_session = ps;
            self.resumable = true;
            self.sent_seq = 0;
            self.sendSessionInfo(mgr, &ps.id_hex, 0, false, false) catch |err| {
                self.resumable = false;
                ps.attached_stream = null;
                pool.removeAndDestroy(ps);
                self.pty_session = null;
                return err;
            };
            self.maybeSendTtyState(ps.pty.master_fd, true);
            self.mode = .pty_running;
            return;
        }
        self.child_pid = spawned.pid;
        self.pty = spawned.pty;
        self.resumable = false;
        if (ext.has_ext) {
            self.sendSessionInfo(mgr, "", 0, false, false) catch {};
        }
        self.maybeSendTtyState(spawned.pty.master_fd, true);
        self.mode = .pty_running;
    }

    fn sendAllowedSignal(pid: posix.pid_t, sig_byte: u8) void {
        if (pid <= 1) return;
        const sig: linux.SIG = switch (sig_byte) {
            2 => linux.SIG.INT,
            15 => linux.SIG.TERM,
            1 => linux.SIG.HUP,
            9 => linux.SIG.KILL,
            else => return,
        };
        _ = linux.kill(-pid, sig);
        _ = linux.kill(pid, sig);
    }

    fn sendAllowedPtySignal(master_fd: posix.fd_t, shell_pid: posix.pid_t, sig_byte: u8) void {
        const sig: linux.SIG = switch (sig_byte) {
            2 => linux.SIG.INT,
            15 => linux.SIG.TERM,
            1 => linux.SIG.HUP,
            9 => linux.SIG.KILL,
            else => return,
        };
        if (master_fd >= 0) {
            var fg_pgrp: posix.pid_t = 0;
            if (linux.errno(linux.ioctl(master_fd, 0x540F, @intFromPtr(&fg_pgrp))) == .SUCCESS and fg_pgrp > 1) {
                _ = linux.kill(-fg_pgrp, sig);
            }
        }
        if (sig_byte != 2 and shell_pid > 1) {
            _ = linux.kill(-shell_pid, sig);
            _ = linux.kill(shell_pid, sig);
        }
    }

    fn pumpExec(self: *ActiveShellStream) void {
        var buf: [16384]u8 = undefined;
        if (self.stdout_fd >= 0) {
            var rounds: usize = 0;
            while (rounds < 16) : (rounds += 1) {
                const avail = self.session.streamWritableBytes(self.stream_id);
                if (avail < 32) break;
                const cap = @min(buf.len, avail - 16);
                const rc = linux.read(self.stdout_fd, &buf, cap);
                const e = linux.errno(rc);
                if (e == .AGAIN or e == .INTR) break;
                if (e != .SUCCESS or rc == 0) {
                    compat.closeFd(self.stdout_fd);
                    self.stdout_fd = -1;
                    break;
                }
                self.last_active_ms = compat.monoMs();
                sendStreamFrameNonblock(self.session, self.stream_id, .data, buf[0..rc]) catch break;
            }
        }
        if (self.stderr_fd >= 0) {
            var rounds: usize = 0;
            while (rounds < 16) : (rounds += 1) {
                const avail = self.session.streamWritableBytes(self.stream_id);
                if (avail < 32) break;
                const cap = @min(buf.len, avail - 16);
                const rc = linux.read(self.stderr_fd, &buf, cap);
                const e = linux.errno(rc);
                if (e == .AGAIN or e == .INTR) break;
                if (e != .SUCCESS or rc == 0) {
                    compat.closeFd(self.stderr_fd);
                    self.stderr_fd = -1;
                    break;
                }
                self.last_active_ms = compat.monoMs();
                sendStreamFrameNonblock(self.session, self.stream_id, .stderr, buf[0..rc]) catch break;
            }
        }
        if (!self.child_exited and self.child_pid > 0) {
            var status: i32 = 0;
            const wrc = linux.waitpid(self.child_pid, &status, linux.W.NOHANG);
            if (linux.errno(wrc) == .SUCCESS and wrc > 0) {
                self.child_pid = -1;
                const ustatus: u32 = @bitCast(status);
                self.child_exit_code = if ((ustatus & 0x7f) == 0) @intCast((ustatus >> 8) & 0xff) else @intCast(128 + (ustatus & 0x7f));
                self.child_exited = true;
                self.child_exited_ms = compat.monoMs();
            }
        }
        if (self.child_exited) {
            const drain_expired = (compat.monoMs() - self.child_exited_ms) > 10_000;
            if ((self.stdout_fd < 0 and self.stderr_fd < 0) or drain_expired) {
                const sent_fin = blk: {
                    self.session.writeStreamEofAndExitNonblock(
                        self.stream_id,
                        @backingInt(StreamMsgType.eof),
                        @backingInt(StreamMsgType.exit),
                        self.child_exit_code,
                    ) catch break :blk false;
                    break :blk true;
                };
                if (sent_fin or drain_expired) {
                    self.session.transport.closeStream(self.stream_id) catch {};
                    if (self.session.on_cloak_flush) |cb| cb(self.session.cloak_ctx);
                    self.mode = .done;
                }
            }
        }
    }

    fn pumpPty(self: *ActiveShellStream) void {
        self.flushPendingControlFrames();
        var buf: [16384]u8 = undefined;
        if (self.pty_session) |ps| {
            const prev_head = ps.ring.head_seq;
            ps.pumpMaster();
            self.maybeSendTtyState(ps.pty.master_fd, ps.ring.head_seq != prev_head);
            if (self.pending_reset_parser) return;
            var rounds: usize = 0;
            while (rounds < 16 and self.sent_seq < ps.ring.head_seq) : (rounds += 1) {
                const avail = self.session.streamWritableBytes(self.stream_id);
                if (avail < 32) break;
                const cap = @min(buf.len, avail - 16);
                const chunk = ps.ring.copyRange(self.sent_seq, buf[0..cap]);
                if (chunk.copied == 0) break;
                self.last_active_ms = compat.monoMs();
                sendStreamFrameNonblock(self.session, self.stream_id, .data, buf[0..chunk.copied]) catch break;
                self.sent_seq = chunk.next_seq;
            }
            if (ps.exited and self.sent_seq >= ps.ring.head_seq) {
                const drain_expired = (compat.monoMs() - self.last_active_ms) > 10_000;
                const sent_fin = blk: {
                    self.session.writeStreamEofAndExitNonblock(
                        self.stream_id,
                        @backingInt(StreamMsgType.eof),
                        @backingInt(StreamMsgType.exit),
                        ps.exit_code,
                    ) catch break :blk false;
                    break :blk true;
                };
                if (sent_fin or drain_expired) {
                    self.session.transport.closeStream(self.stream_id) catch {};
                    if (self.session.on_cloak_flush) |cb| cb(self.session.cloak_ctx);
                    self.resumable = false;
                    if (ps.attached_stream == self) ps.attached_stream = null;
                    if (self.pty_pool) |pool| pool.removeAndDestroy(ps) else ps.deinit();
                    self.pty_session = null;
                    self.mode = .done;
                }
            }
            return;
        }

        var pty_eof = false;
        if (self.pty) |*p| {
            var rounds: usize = 0;
            while (rounds < 16) : (rounds += 1) {
                const avail = self.session.streamWritableBytes(self.stream_id);
                if (avail < 32) break;
                const cap = @min(buf.len, avail - 16);
                const rc = linux.read(p.master_fd, &buf, cap);
                const e = linux.errno(rc);
                if (e == .AGAIN or e == .INTR) break;
                if (e != .SUCCESS or rc == 0) {
                    pty_eof = true;
                    break;
                }
                self.maybeSendTtyState(p.master_fd, true);
                self.last_active_ms = compat.monoMs();
                sendStreamFrameNonblock(self.session, self.stream_id, .data, buf[0..rc]) catch break;
            }
            if (rounds == 0) self.maybeSendTtyState(p.master_fd, false);
        } else {
            pty_eof = true;
        }
        if (!self.child_exited and self.child_pid > 0) {
            var status: i32 = 0;
            const wrc = linux.waitpid(self.child_pid, &status, linux.W.NOHANG);
            if (linux.errno(wrc) == .SUCCESS and wrc > 0) {
                self.child_pid = -1;
                const ustatus: u32 = @bitCast(status);
                self.child_exit_code = if ((ustatus & 0x7f) == 0) @intCast((ustatus >> 8) & 0xff) else @intCast(128 + (ustatus & 0x7f));
                self.child_exited = true;
                self.child_exited_ms = compat.monoMs();
            }
        }
        if (self.child_exited) {
            const drain_expired = (compat.monoMs() - self.child_exited_ms) > 10_000;
            if (pty_eof or drain_expired) {
                const sent_fin = blk: {
                    self.session.writeStreamEofAndExitNonblock(
                        self.stream_id,
                        @backingInt(StreamMsgType.eof),
                        @backingInt(StreamMsgType.exit),
                        self.child_exit_code,
                    ) catch break :blk false;
                    break :blk true;
                };
                if (sent_fin or drain_expired) {
                    self.session.transport.closeStream(self.stream_id) catch {};
                    if (self.session.on_cloak_flush) |cb| cb(self.session.cloak_ctx);
                    self.mode = .done;
                }
            }
        }
    }

    fn pumpCpGet(self: *ActiveShellStream) void {
        if (self.cp_fd < 0) {
            const sent_fin = blk: {
                self.session.writeStreamEofAndExitNonblock(
                    self.stream_id,
                    @backingInt(StreamMsgType.eof),
                    @backingInt(StreamMsgType.exit),
                    0,
                ) catch break :blk false;
                break :blk true;
            };
            if (sent_fin or (compat.monoMs() - self.last_active_ms) > 10_000) {
                self.session.transport.closeStream(self.stream_id) catch {};
                if (self.session.on_cloak_flush) |cb| cb(self.session.cloak_ctx);
                self.mode = .done;
            }
            return;
        }
        var buf: [32768]u8 = undefined;
        var rounds: usize = 0;
        while (rounds < 8) : (rounds += 1) {
            const avail = self.session.streamWritableBytes(self.stream_id);
            if (avail < 128) break;
            var to_read = @min(buf.len, avail - 16);
            if (self.cp_range_mode) {
                if (self.cp_bytes >= self.cp_range_len) {
                    compat.closeFd(self.cp_fd);
                    self.cp_fd = -1;
                    const sent_fin = blk: {
                        self.session.writeStreamEofAndExitNonblock(
                            self.stream_id,
                            @backingInt(StreamMsgType.eof),
                            @backingInt(StreamMsgType.exit),
                            0,
                        ) catch break :blk false;
                        break :blk true;
                    };
                    if (sent_fin) {
                        self.session.transport.closeStream(self.stream_id) catch {};
                        if (self.session.on_cloak_flush) |cb| cb(self.session.cloak_ctx);
                        self.mode = .done;
                    }
                    return;
                }
                to_read = @min(to_read, @as(usize, @intCast(self.cp_range_len - self.cp_bytes)));
            }
            const rc = if (self.cp_range_mode)
                linux.pread(self.cp_fd, &buf, to_read, @intCast(self.cp_offset + self.cp_bytes))
            else
                linux.read(self.cp_fd, &buf, to_read);
            const e = linux.errno(rc);
            if (e == .INTR) continue;
            if (e != .SUCCESS) {
                sendStreamFrameNonblock(self.session, self.stream_id, .err, "ReadFailed") catch {};
                self.session.transport.closeStream(self.stream_id) catch {};
                if (self.session.on_cloak_flush) |cb| cb(self.session.cloak_ctx);
                compat.closeFd(self.cp_fd);
                self.cp_fd = -1;
                self.mode = .done;
                return;
            }
            if (rc == 0) {
                compat.closeFd(self.cp_fd);
                self.cp_fd = -1;
                const sent_fin = blk: {
                    self.session.writeStreamEofAndExitNonblock(
                        self.stream_id,
                        @backingInt(StreamMsgType.eof),
                        @backingInt(StreamMsgType.exit),
                        0,
                    ) catch break :blk false;
                    break :blk true;
                };
                if (sent_fin) {
                    self.session.transport.closeStream(self.stream_id) catch {};
                    if (self.session.on_cloak_flush) |cb| cb(self.session.cloak_ctx);
                    self.mode = .done;
                }
                return;
            }
            if (self.cp_bytes + rc > MAX_CP_BYTES) {
                compat.closeFd(self.cp_fd);
                self.cp_fd = -1;
                sendStreamFrameNonblock(self.session, self.stream_id, .err, "FileTooLarge") catch {};
                self.session.transport.closeStream(self.stream_id) catch {};
                if (self.session.on_cloak_flush) |cb| cb(self.session.cloak_ctx);
                self.mode = .done;
                return;
            }
            self.cp_bytes += rc;
            self.last_active_ms = compat.monoMs();
            sendStreamFrameNonblock(self.session, self.stream_id, .data, buf[0..rc]) catch {
                self.mode = .done;
                return;
            };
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

pub fn isProtectedKnotPath(allocator: std.mem.Allocator, path: []const u8) bool {
    if (std.mem.startsWith(u8, path, "/proc/") or std.mem.startsWith(u8, path, "/sys/") or std.mem.startsWith(u8, path, "/dev/")) return true;
    if (pathMatchesDirOrReal(allocator, path, "/etc/knot") or
        pathMatchesDirOrReal(allocator, path, "/var/lib/knot") or
        pathMatchesDirOrReal(allocator, path, "/run/knot")) return true;
    var tmp_rt_buf: [64]u8 = undefined;
    if (std.fmt.bufPrint(&tmp_rt_buf, "/tmp/knot-{d}", .{compat.getUid()})) |tmp_rt| {
        if (pathMatchesDirOrReal(allocator, path, tmp_rt)) return true;
    } else |_| {}
    if (std.fmt.bufPrint(&tmp_rt_buf, "/run/user/{d}/knot", .{compat.getUid()})) |usr_rt| {
        if (pathMatchesDirOrReal(allocator, path, usr_rt)) return true;
    } else |_| {}
    if (compat.getUid() == 0) {
        if (std.mem.startsWith(u8, path, "/tmp/knot-")) return true;
        if (std.mem.startsWith(u8, path, "/run/user/")) {
            const rest = path["/run/user/".len..];
            if (std.mem.indexOfScalar(u8, rest, '/')) |slash| {
                if (pathMatchesDir(rest[slash..], "/knot")) return true;
            }
        }
        if (std.mem.startsWith(u8, path, "/home/")) {
            const rest = path["/home/".len..];
            if (std.mem.indexOfScalar(u8, rest, '/')) |slash| {
                const sub = rest[slash..];
                if (pathMatchesDir(sub, "/.local/state/knot") or pathMatchesDir(sub, "/.config/knot") or pathMatchesDir(sub, "/.local/share/knot")) {
                    return true;
                }
            }
        }
    }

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

pub fn isForbiddenCpPath(allocator: std.mem.Allocator, raw_path: []const u8) bool {
    return isForbiddenCpPathForConfig(allocator, raw_path, &.{});
}

pub fn isSensitiveSystemOrCredPath(allocator: std.mem.Allocator, path: []const u8) bool {
    if (compat.getUid() == 0) {
        const root_sys_dirs = [_][]const u8{
            "/etc", "/usr", "/lib", "/lib64", "/bin", "/sbin", "/boot", "/root", "/run",
        };
        for (root_sys_dirs) |rsd| {
            if (pathMatchesDirOrReal(allocator, path, rsd)) return true;
        }
    }
    const sys_paths = [_][]const u8{
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/passwd",
        "/etc/group",
        "/etc/sudoers",
        "/etc/sudoers.d",
        "/etc/pam.d",
        "/etc/systemd",
        "/etc/profile",
        "/etc/profile.d",
        "/etc/bash.bashrc",
        "/etc/zsh",
        "/etc/environment",
        "/etc/cron.d",
        "/etc/cron.hourly",
        "/etc/cron.daily",
        "/etc/cron.weekly",
        "/etc/cron.monthly",
        "/etc/crontab",
        "/etc/anacrontab",
        "/var/spool/cron",
        "/etc/ld.so.preload",
        "/etc/ld.so.conf",
        "/etc/ld.so.conf.d",
        "/etc/udev",
        "/etc/logrotate.d",
        "/etc/modprobe.d",
        "/etc/polkit-1",
        "/etc/NetworkManager/dispatcher.d",
        "/etc/init.d",
        "/etc/rc.local",
        "/etc/ssh",
        "/usr/lib/systemd",
        "/lib/systemd",
        "/usr/local/bin",
        "/usr/bin",
        "/sbin",
        "/usr/sbin",
        "/boot",
        "/root/.ssh",
        "/root/.gnupg",
        "/root/.bashrc",
        "/root/.profile",
        "/root/.config",
    };
    for (sys_paths) |sp| {
        if (pathMatchesDirOrReal(allocator, path, sp)) return true;
    }
    const user_subs = [_][]const u8{
        "/.ssh",
        "/.gnupg",
        "/.aws",
        "/.kube",
        "/.docker",
        "/.netrc",
        "/.npmrc",
        "/.pypirc",
        "/.git-credentials",
        "/.gitconfig",
        "/.bashrc",
        "/.bash_profile",
        "/.bash_login",
        "/.profile",
        "/.zshrc",
        "/.zshenv",
        "/.zprofile",
        "/.zlogin",
        "/.xprofile",
        "/.xinitrc",
        "/.pam_environment",
        "/.tmux.conf",
        "/bin",
        "/.local/bin",
        "/.local/share/systemd",
        "/.local/share/dbus-1",
        "/.local/share/keyrings",
        "/.cargo/credentials",
        "/.cargo/credentials.toml",
        "/.config/systemd",
        "/.config/autostart",
        "/.config/environment.d",
        "/.config/git",
        "/.config/fish",
        "/.config/gh",
        "/.config/oslo",
        "/.config/nvim",
    };
    const home = std.mem.trimEnd(u8, compat.getHome(), "/");
    if (home.len > 0 and !std.mem.eql(u8, home, "/nonexistent")) {
        for (user_subs) |sub| {
            const d = std.fmt.allocPrint(allocator, "{s}{s}", .{ home, sub }) catch return true;
            defer allocator.free(d);
            if (pathMatchesDirOrReal(allocator, path, d)) return true;
        }
        if (compat.realpathAlloc(allocator, home)) |rhome| {
            defer allocator.free(rhome);
            const clean_rhome = std.mem.trimEnd(u8, rhome, "/");
            for (user_subs) |sub| {
                const d = std.fmt.allocPrint(allocator, "{s}{s}", .{ clean_rhome, sub }) catch return true;
                defer allocator.free(d);
                if (pathMatchesDir(path, d)) return true;
            }
        }
    }
    if (compat.getUid() == 0 and std.mem.startsWith(u8, path, "/home/")) {
        const rest = path["/home/".len..];
        if (std.mem.indexOfScalar(u8, rest, '/')) |slash| {
            const sub = rest[slash..];
            for (user_subs) |usub| {
                if (pathMatchesDir(sub, usub)) return true;
            }
        }
    }
    return false;
}

pub fn resolveSafeCpPathForConfig(allocator: std.mem.Allocator, raw_path: []const u8, extra_protected: []const []u8) ![]u8 {
    if (raw_path.len == 0 or std.mem.indexOfScalar(u8, raw_path, 0) != null) return error.AccessDenied;
    const expanded = compat.expandTilde(allocator, raw_path) catch return error.AccessDenied;
    defer allocator.free(expanded);
    if (expanded.len == 0 or expanded[0] != '/') return error.AccessDenied;
    if (compat.lstatPath(expanded)) |lst| {
        if (lst.isLink() or lst.isSock() or lst.isFifo()) return error.AccessDenied;
    }
    const canon = canonicalizePathWithAncestor(allocator, expanded) catch return error.AccessDenied;
    errdefer allocator.free(canon);
    if (compat.lstatPath(canon)) |lst| {
        if (lst.isLink() or lst.isSock() or lst.isFifo()) return error.AccessDenied;
    }
    if (isProtectedKnotPath(allocator, expanded) or isProtectedKnotPath(allocator, canon)) return error.AccessDenied;
    if (isSensitiveSystemOrCredPath(allocator, expanded) or isSensitiveSystemOrCredPath(allocator, canon)) return error.AccessDenied;
    for (extra_protected) |cfg_file| {
        if (pathMatchesDirOrReal(allocator, expanded, cfg_file) or pathMatchesDirOrReal(allocator, canon, cfg_file)) return error.AccessDenied;
    }
    return canon;
}

pub fn isForbiddenCpPathForConfig(allocator: std.mem.Allocator, raw_path: []const u8, extra_protected: []const []u8) bool {
    const canon = resolveSafeCpPathForConfig(allocator, raw_path, extra_protected) catch return true;
    allocator.free(canon);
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

const MAX_CLIENT_RX_BUF: usize = 512 * 1024;
const MAX_CLIENT_CAPTURE_BYTES: usize = 16 * 1024 * 1024;

pub fn clientExec(
    allocator: std.mem.Allocator,
    mgr: *peer_mgr.PeerManager,
    sess: *qs.PeerSession,
    cd: []const u8,
    cmd: []const u8,
    timeout_ms: u32,
) !ExecOutput {
    return clientExecExt(allocator, mgr, sess, cd, cmd, .{}, timeout_ms);
}

pub fn clientExecExt(
    allocator: std.mem.Allocator,
    mgr: *peer_mgr.PeerManager,
    sess: *qs.PeerSession,
    cd: []const u8,
    cmd: []const u8,
    ext: ExecExt,
    timeout_ms: u32,
) !ExecOutput {
    const sid = try sess.transport.openStream();
    try sess.transport.sendOnStream(sid, &[_]u8{@backingInt(wire.StreamKind.shell)});
    return clientExecOnStream(allocator, mgr, sess, sid, cd, cmd, ext, timeout_ms);
}

pub fn clientExecOnStream(
    allocator: std.mem.Allocator,
    mgr: *peer_mgr.PeerManager,
    sess: *qs.PeerSession,
    sid: u64,
    cd: []const u8,
    cmd: []const u8,
    ext: ExecExt,
    timeout_ms: u32,
) !ExecOutput {
    return clientExecOnStreamWithPump(allocator, mgr, sess, sid, cd, cmd, ext, timeout_ms, null, null);
}

pub fn clientExecOnStreamWithPump(
    allocator: std.mem.Allocator,
    mgr: *peer_mgr.PeerManager,
    sess: *qs.PeerSession,
    sid: u64,
    cd: []const u8,
    cmd: []const u8,
    ext: ExecExt,
    timeout_ms: u32,
    pump_ctx: ?*anyopaque,
    on_pump: ?*const fn (?*anyopaque) void,
) !ExecOutput {
    const cid_key = qs.cidToU64(sess.local_cid);
    const req = try encodeExecReqExt(allocator, cd, cmd, ext);
    defer allocator.free(req);
    try sendStreamFrame(&sess.transport, sid, .req_exec, req);
    try sendStreamFrame(&sess.transport, sid, .eof, "");

    var rx_buf: std.ArrayList(u8) = .empty;
    defer rx_buf.deinit(allocator);
    var out_buf: std.ArrayList(u8) = .empty;
    errdefer out_buf.deinit(allocator);
    var err_buf: std.ArrayList(u8) = .empty;
    errdefer err_buf.deinit(allocator);

    const deadline = compat.monoMs() + @as(i64, timeout_ms);
    var tmp: [16384]u8 = undefined;
    while (compat.monoMs() < deadline) {
        try mgr.tick(10);
        if (on_pump) |cb| cb(pump_ctx);
        const live = mgr.sessions.get(cid_key) orelse return error.ConnectionClosed;
        var stream_closed = false;
        while (rx_buf.items.len < MAX_CLIENT_RX_BUF) {
            const cap = @min(tmp.len, MAX_CLIENT_RX_BUF - rx_buf.items.len);
            const n = live.transport.receiveFromStream(sid, tmp[0..cap]) catch |err| {
                if (err == error.StreamClosed or err == error.StreamNotFound) stream_closed = true;
                break;
            };
            if (n == 0) break;
            try rx_buf.appendSlice(allocator, tmp[0..n]);
        }
        while (try tryPopStreamFrame(allocator, &rx_buf)) |fv| {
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

var g_winch_pending = std.atomic.Value(bool).init(false);
var g_exec_pending_sig = std.atomic.Value(u8).init(0);
var g_pty_term_sig = std.atomic.Value(u8).init(0);

fn handleWinchSignal(_: posix.SIG) callconv(.c) void {
    g_winch_pending.store(true, .release);
}

fn handlePtyTermSignal(sig: posix.SIG) callconv(.c) void {
    g_pty_term_sig.store(if (sig == .HUP) 1 else 15, .release);
}

fn handleExecForwardSignal(sig: posix.SIG) callconv(.c) void {
    const code: u8 = switch (sig) {
        .INT => 2,
        .TERM => 15,
        .HUP => 1,
        else => 15,
    };
    g_exec_pending_sig.store(code, .release);
}

fn queueStreamFrame(allocator: std.mem.Allocator, tx_buf: *std.ArrayList(u8), msg_type: StreamMsgType, payload: []const u8) !void {
    if (payload.len > 4 * 1024 * 1024) return error.FrameTooLarge;
    var hdr: [5]u8 = undefined;
    hdr[0] = @backingInt(msg_type);
    std.mem.writeInt(u32, hdr[1..5], @intCast(payload.len), .big);
    try tx_buf.ensureUnusedCapacity(allocator, 5 + payload.len);
    tx_buf.appendSliceAssumeCapacity(&hdr);
    if (payload.len > 0) tx_buf.appendSliceAssumeCapacity(payload);
}

fn flushStreamTx(fd: posix.fd_t, tx_buf: *std.ArrayList(u8)) bool {
    var rounds: usize = 0;
    while (tx_buf.items.len > 0 and rounds < 16) : (rounds += 1) {
        const rc = linux.write(fd, tx_buf.items.ptr, tx_buf.items.len);
        const e = linux.errno(rc);
        if (e == .AGAIN or e == .INTR) return true;
        if (e != .SUCCESS or rc == 0) return false;
        const written: usize = @intCast(rc);
        if (written >= tx_buf.items.len) {
            tx_buf.clearRetainingCapacity();
            break;
        }
        const rem = tx_buf.items.len - written;
        std.mem.copyForwards(u8, tx_buf.items[0..rem], tx_buf.items[written..]);
        tx_buf.items.len = rem;
    }
    return true;
}

// Stream binary stdin, real-time stdout/stderr, and SIGINT/SIGTERM over a daemon-bridged QUIC fd.
pub fn clientExecStreamOverFd(
    allocator: std.mem.Allocator,
    stream_fd: posix.socket_t,
    cd: []const u8,
    cmd: []const u8,
    ext: ExecExt,
) !u8 {
    g_exec_pending_sig.store(0, .release);
    var prev_int: posix.Sigaction = undefined;
    var prev_term: posix.Sigaction = undefined;
    const sa = posix.Sigaction{
        .handler = .{ .handler = handleExecForwardSignal },
        .mask = posix.sigemptyset(),
        .flags = 0,
    };
    posix.sigaction(posix.SIG.INT, &sa, &prev_int);
    posix.sigaction(posix.SIG.TERM, &sa, &prev_term);
    defer {
        posix.sigaction(posix.SIG.INT, &prev_int, null);
        posix.sigaction(posix.SIG.TERM, &prev_term, null);
    }

    const req = try encodeExecReqExt(allocator, cd, cmd, ext);
    defer allocator.free(req);
    try writeStreamFrameFd(stream_fd, .req_exec, req);
    forward.setNonBlock(stream_fd);

    var stdin_eof = false;
    var last_sig_ms: i64 = 0;
    const stdout_tty = (posix.tcgetattr(posix.STDOUT_FILENO) catch null) != null;
    const stderr_tty = (posix.tcgetattr(posix.STDERR_FILENO) catch null) != null;
    var out_osc_filter = Osc44xxxFilter.forTrustedPeer();
    var err_osc_filter = Osc44xxxFilter.forTrustedPeer();

    var rx_buf: std.ArrayList(u8) = .empty;
    defer rx_buf.deinit(allocator);
    var tx_buf: std.ArrayList(u8) = .empty;
    defer tx_buf.deinit(allocator);
    var tmp: [16384]u8 = undefined;
    var in_tmp: [16384]u8 = undefined;

    while (true) {
        const psig = g_exec_pending_sig.swap(0, .acq_rel);
        if (psig != 0) {
            const now = compat.monoMs();
            if (last_sig_ms > 0 and (now - last_sig_ms) <= 1500) {
                return 128 + psig;
            }
            last_sig_ms = now;
            const sb = [_]u8{psig};
            queueStreamFrame(allocator, &tx_buf, .signal, &sb) catch {};
            _ = flushStreamTx(stream_fd, &tx_buf);
        }

        const want_stdin = !stdin_eof and tx_buf.items.len < 64 * 1024;
        var fds: [2]posix.pollfd = undefined;
        var nfds: usize = 0;
        const stream_ev: i16 = @as(i16, posix.POLL.IN) | (if (tx_buf.items.len > 0) @as(i16, posix.POLL.OUT) else @as(i16, 0));
        fds[nfds] = .{ .fd = stream_fd, .events = stream_ev, .revents = 0 };
        nfds += 1;
        if (want_stdin) {
            fds[nfds] = .{ .fd = posix.STDIN_FILENO, .events = posix.POLL.IN, .revents = 0 };
            nfds += 1;
        }
        const prc = linux.poll(&fds, nfds, 25);
        if (linux.errno(prc) == .INTR) continue;

        if (tx_buf.items.len > 0 and (fds[0].revents & (posix.POLL.OUT | posix.POLL.ERR | posix.POLL.HUP | posix.POLL.NVAL)) != 0) {
            if (!flushStreamTx(stream_fd, &tx_buf)) {
                tx_buf.clearRetainingCapacity();
                stdin_eof = true;
            }
        }

        if ((fds[0].revents & (posix.POLL.IN | posix.POLL.HUP | posix.POLL.ERR | posix.POLL.NVAL)) != 0) {
            var stream_closed = false;
            var rounds: usize = 0;
            while (rounds < 32 and rx_buf.items.len < MAX_CLIENT_RX_BUF) : (rounds += 1) {
                const cap = @min(tmp.len, MAX_CLIENT_RX_BUF - rx_buf.items.len);
                const rc = linux.read(stream_fd, &tmp, cap);
                const e = linux.errno(rc);
                if (e == .AGAIN or e == .INTR) break;
                if (e != .SUCCESS or rc == 0) {
                    stream_closed = true;
                    break;
                }
                try rx_buf.appendSlice(allocator, tmp[0..rc]);
            }
            while (try tryPopStreamFrame(allocator, &rx_buf)) |fv| {
                var frame = fv;
                defer frame.deinit(allocator);
                switch (frame.msg_type) {
                    .data => {
                        const write_ok = if (stdout_tty) blk: {
                            const clean = out_osc_filter.filterSlice(allocator, frame.payload) catch break :blk true;
                            defer allocator.free(clean);
                            if (clean.len > 0) compat.writeAllFd(posix.STDOUT_FILENO, clean) catch break :blk false;
                            break :blk true;
                        } else blk: {
                            compat.writeAllFd(posix.STDOUT_FILENO, frame.payload) catch break :blk false;
                            break :blk true;
                        };
                        if (!write_ok) {
                            const sb = [_]u8{15};
                            writeStreamFrameFd(stream_fd, .signal, &sb) catch {};
                            return 141;
                        }
                    },
                    .stderr => {
                        if (stderr_tty) {
                            err_osc_filter.writeFilteredStderr(allocator, frame.payload);
                        } else {
                            compat.writeStderr(frame.payload);
                        }
                    },
                    .err => {
                        const safe = compat.sanitizeTerminalSlice(allocator, frame.payload, 256) catch "";
                        defer if (safe.len > 0) allocator.free(safe);
                        compat.printStderr(allocator, "knot: remote exec error: {s}\n", .{safe});
                        return error.RemoteExecFailed;
                    },
                    .exit => return if (frame.payload.len > 0) frame.payload[0] else 0,
                    else => {},
                }
            }
            if (stream_closed) return error.ConnectionClosed;
        }

        if (want_stdin and nfds > 1 and (fds[1].revents & (posix.POLL.IN | posix.POLL.HUP | posix.POLL.ERR | posix.POLL.NVAL)) != 0) {
            const rc = linux.read(posix.STDIN_FILENO, &in_tmp, in_tmp.len);
            const e = linux.errno(rc);
            if (e != .AGAIN and e != .INTR) {
                if (e != .SUCCESS or rc == 0) {
                    stdin_eof = true;
                    queueStreamFrame(allocator, &tx_buf, .eof, "") catch {};
                } else {
                    queueStreamFrame(allocator, &tx_buf, .data, in_tmp[0..rc]) catch {
                        stdin_eof = true;
                    };
                }
                if (!flushStreamTx(stream_fd, &tx_buf)) {
                    tx_buf.clearRetainingCapacity();
                    stdin_eof = true;
                }
            }
        }
    }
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
    return clientPtyCommandExt(allocator, mgr, sess, .{ .rows = rows, .cols = cols }, cd, cmd, .{}, interactive_stdio, timeout_ms);
}

pub fn clientPtyCommandExt(
    allocator: std.mem.Allocator,
    mgr: *peer_mgr.PeerManager,
    sess: *qs.PeerSession,
    initial_sz: TerminalSize,
    cd: []const u8,
    cmd: []const u8,
    ext: PtyExt,
    interactive_stdio: bool,
    timeout_ms: u32,
) !ExecOutput {
    g_winch_pending.store(false, .release);
    g_pty_term_sig.store(0, .release);
    var prev_sa: posix.Sigaction = undefined;
    var prev_term: posix.Sigaction = undefined;
    var prev_hup: posix.Sigaction = undefined;
    if (interactive_stdio) {
        const sa = posix.Sigaction{
            .handler = .{ .handler = handleWinchSignal },
            .mask = posix.sigemptyset(),
            .flags = 0,
        };
        const term_sa = posix.Sigaction{
            .handler = .{ .handler = handlePtyTermSignal },
            .mask = posix.sigemptyset(),
            .flags = 0,
        };
        posix.sigaction(posix.SIG.WINCH, &sa, &prev_sa);
        posix.sigaction(posix.SIG.TERM, &term_sa, &prev_term);
        posix.sigaction(posix.SIG.HUP, &term_sa, &prev_hup);
    }
    defer if (interactive_stdio) {
        posix.sigaction(posix.SIG.WINCH, &prev_sa, null);
        posix.sigaction(posix.SIG.TERM, &prev_term, null);
        posix.sigaction(posix.SIG.HUP, &prev_hup, null);
    };

    var cur_sz = if (interactive_stdio) queryTerminalSize() else initial_sz;
    var req_ext = ext;
    req_ext.xpixel = cur_sz.xpixel;
    req_ext.ypixel = cur_sz.ypixel;

    const cid_key = qs.cidToU64(sess.local_cid);
    const sid = try sess.transport.openStream();
    try sess.transport.sendOnStream(sid, &[_]u8{@backingInt(wire.StreamKind.shell)});
    const term = compat.getenv("TERM") orelse "xterm-256color";
    const req = try encodePtyReqExt(allocator, cur_sz, term, cd, cmd, req_ext);
    defer allocator.free(req);
    try sendStreamFrame(&sess.transport, sid, .req_pty, req);

    var rx_buf: std.ArrayList(u8) = .empty;
    defer rx_buf.deinit(allocator);
    var out_buf: std.ArrayList(u8) = .empty;
    errdefer out_buf.deinit(allocator);

    const deadline = compat.monoMs() + @as(i64, timeout_ms);
    var tmp: [16384]u8 = undefined;
    var in_tmp: [16384]u8 = undefined;
    var stdin_eof = false;
    var emitted_knot_osc = false;
    var osc_filter = Osc44xxxFilter.forTrustedPeer();
    const auth_peer_did = try allocator.dupe(u8, sess.peer_did);
    defer allocator.free(auth_peer_did);
    const stdout_tty = (posix.tcgetattr(posix.STDOUT_FILENO) catch null) != null;
    const allow_knot_osc = interactive_stdio and stdout_tty and !noOsc44xxx() and termExtOscHas(compat.getenv("TERM_EXT_OSC") orelse "", "44401");
    var clean_remote_exit = false;
    defer {
        if (interactive_stdio and stdout_tty and !clean_remote_exit) {
            compat.writeStdout("\x1b\\\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?1015l\x1b[?1004l\x1b[?2004l\x1b[?2026l\x1b[?1049l\x1b[?25h\x1b[<u\x1b[0m");
        }
        if (emitted_knot_osc) {
            if (formatKnotSessionOsc(allocator, false, "", "", "")) |seq| {
                defer allocator.free(seq);
                compat.writeStdout(seq);
            } else |_| {}
        }
    }

    while (interactive_stdio or compat.monoMs() < deadline) {
        if (interactive_stdio) {
            const tsig = g_pty_term_sig.swap(0, .acq_rel);
            if (tsig != 0) {
                return .{
                    .exit_code = 128 + tsig,
                    .stdout = try out_buf.toOwnedSlice(allocator),
                    .stderr = try allocator.dupe(u8, ""),
                };
            }
        }
        try mgr.tick(10);
        const live = mgr.sessions.get(cid_key) orelse return error.ConnectionClosed;

        if (interactive_stdio and g_winch_pending.swap(false, .acq_rel)) {
            const new_sz = queryTerminalSize();
            if (!cur_sz.eql(new_sz)) {
                cur_sz = new_sz;
                const wb = encodeWinch(cur_sz);
                sendStreamFrame(&live.transport, sid, .winch, &wb) catch {};
            }
        }

        if (interactive_stdio and !stdin_eof and wire.pollFdReadable(posix.STDIN_FILENO, 0)) {
            const rc = linux.read(posix.STDIN_FILENO, &in_tmp, in_tmp.len);
            const e = linux.errno(rc);
            if (e != .AGAIN and e != .INTR) {
                if (e != .SUCCESS or rc == 0) {
                    stdin_eof = true;
                    sendStreamFrame(&live.transport, sid, .eof, "") catch {};
                } else {
                    try sendStreamFrame(&live.transport, sid, .data, in_tmp[0..rc]);
                }
            }
        }

        var stream_closed = false;
        while (rx_buf.items.len < MAX_CLIENT_RX_BUF) {
            const cap = @min(tmp.len, MAX_CLIENT_RX_BUF - rx_buf.items.len);
            const n = live.transport.receiveFromStream(sid, tmp[0..cap]) catch |err| {
                if (err == error.StreamClosed or err == error.StreamNotFound) stream_closed = true;
                break;
            };
            if (n == 0) break;
            try rx_buf.appendSlice(allocator, tmp[0..n]);
        }
        while (try tryPopStreamFrame(allocator, &rx_buf)) |fv| {
            var frame = fv;
            defer frame.deinit(allocator);
            switch (frame.msg_type) {
                .data => {
                    if (interactive_stdio) {
                        if (stdout_tty) {
                            osc_filter.writeFiltered(allocator, frame.payload);
                        } else {
                            compat.writeStdout(frame.payload);
                        }
                    } else {
                        if (out_buf.items.len + frame.payload.len > MAX_CLIENT_CAPTURE_BYTES) return error.FrameTooLarge;
                        try out_buf.appendSlice(allocator, frame.payload);
                    }
                },
                .session_info => {
                    if (allow_knot_osc and !emitted_knot_osc) {
                        if (emitKnotSessionFromJson(allocator, frame.payload, ext.peer_label, auth_peer_did)) emitted_knot_osc = true;
                    }
                },
                .err => return error.RemotePtyFailed,
                .exit => {
                    clean_remote_exit = true;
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

pub const ReconnectStreamFn = *const fn (ctx: ?*anyopaque) ?posix.socket_t;

pub const PtyClientOptions = struct {
    cd: []const u8 = "",
    cmd: []const u8 = "",
    shell: []const u8 = "",
    env: []const EnvPair = &.{},
    resumable: bool = true,
    resume_id: []const u8 = "",
    resume_latest: bool = false,
    grace_sec: u32 = 0,
    peer_label: []const u8 = "",
    peer_did: []const u8 = "",
    predict_mode: predict.PredictMode = .adaptive,
    raw_mode: bool = false,
    reconnect_ctx: ?*anyopaque = null,
    reconnect_fn: ?ReconnectStreamFn = null,
};

pub fn clientPtyOverFd(
    allocator: std.mem.Allocator,
    stream_fd: posix.socket_t,
    cd: []const u8,
    cmd: []const u8,
) !u8 {
    return clientPtyOverFdExt(allocator, stream_fd, .{ .cd = cd, .cmd = cmd, .resumable = false });
}

// Interactive roaming PTY session streamed through the daemon's QUIC socket.
pub fn clientPtyOverFdExt(
    allocator: std.mem.Allocator,
    initial_stream_fd: posix.socket_t,
    opts: PtyClientOptions,
) !u8 {
    g_winch_pending.store(false, .release);
    g_pty_term_sig.store(0, .release);
    var prev_sa: posix.Sigaction = undefined;
    var prev_term: posix.Sigaction = undefined;
    var prev_hup: posix.Sigaction = undefined;
    const sa = posix.Sigaction{
        .handler = .{ .handler = handleWinchSignal },
        .mask = posix.sigemptyset(),
        .flags = 0,
    };
    const term_sa = posix.Sigaction{
        .handler = .{ .handler = handlePtyTermSignal },
        .mask = posix.sigemptyset(),
        .flags = 0,
    };
    posix.sigaction(posix.SIG.WINCH, &sa, &prev_sa);
    posix.sigaction(posix.SIG.TERM, &term_sa, &prev_term);
    posix.sigaction(posix.SIG.HUP, &term_sa, &prev_hup);
    defer {
        posix.sigaction(posix.SIG.WINCH, &prev_sa, null);
        posix.sigaction(posix.SIG.TERM, &prev_term, null);
        posix.sigaction(posix.SIG.HUP, &prev_hup, null);
    }

    var cur_fd: posix.socket_t = initial_stream_fd;
    var owns_cur_fd = false;
    defer if (owns_cur_fd and cur_fd >= 0) compat.closeFd(cur_fd);

    var cur_sz = queryTerminalSize();
    const term = compat.getenv("TERM") orelse "xterm-256color";
    {
        const req = try encodePtyReqExt(allocator, cur_sz, term, opts.cd, opts.cmd, .{
            .xpixel = cur_sz.xpixel,
            .ypixel = cur_sz.ypixel,
            .shell = opts.shell,
            .env = opts.env,
            .resume_id = opts.resume_id,
            .resume_latest = opts.resume_latest,
            .last_rx_seq = 0,
            .resumable = opts.resumable,
            .grace_sec = opts.grace_sec,
            .raw_mode = opts.raw_mode,
        });
        defer allocator.free(req);
        try writeStreamFrameFd(cur_fd, .req_pty, req);
    }
    forward.setNonBlock(cur_fd);

    var session_id: [32]u8 = @splat(0);
    var has_session_id = false;
    var rx_seq: u64 = 0;
    var emitted_knot_osc = false;
    var osc_filter = Osc44xxxFilter.forTrustedPeer();
    const stdout_tty = (posix.tcgetattr(posix.STDOUT_FILENO) catch null) != null;
    const ext_osc_env = compat.getenv("TERM_EXT_OSC") orelse "";
    const allow_knot_osc = stdout_tty and !noOsc44xxx() and termExtOscHas(ext_osc_env, "44401");
    const allow_hud_osc = stdout_tty and !noOsc44xxx() and termExtOscHas(ext_osc_env, "44503");
    const allow_pred_overlay = stdout_tty and !noOsc44xxx() and termExtOscHas(ext_osc_env, "44200");
    var hud_reconnect_shown = false;
    var clean_remote_exit = false;
    var pred_engine = predict.LocalEchoEngine.init(opts.predict_mode, allow_pred_overlay);
    var pred_out: std.ArrayList(u8) = .empty;
    defer pred_out.deinit(allocator);
    defer {
        if (stdout_tty and !clean_remote_exit) {
            compat.writeStdout("\x1b\\\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?1015l\x1b[?1004l\x1b[?2004l\x1b[?2026l\x1b[?1049l\x1b[?25h\x1b[<u\x1b[0m");
        }
        pred_out.clearRetainingCapacity();
        pred_engine.freeRendered(&pred_out, allocator);
        if (pred_out.items.len > 0) compat.writeStdout(pred_out.items);
        if (allow_hud_osc and hud_reconnect_shown) {
            compat.writeStdout("\x1b]44503;remove;id=knot.reconnect\x1b\\");
            hud_reconnect_shown = false;
        }
        if (emitted_knot_osc) {
            if (formatKnotSessionOsc(allocator, false, "", "", "")) |seq| {
                defer allocator.free(seq);
                compat.writeStdout(seq);
            } else |_| {}
        }
    }

    var rx_buf: std.ArrayList(u8) = .empty;
    defer rx_buf.deinit(allocator);
    var tx_buf: std.ArrayList(u8) = .empty;
    defer tx_buf.deinit(allocator);
    var unacked_in: std.ArrayList(u8) = .empty;
    defer unacked_in.deinit(allocator);

    const stderr_tty = (posix.tcgetattr(posix.STDERR_FILENO) catch null) != null;
    var disconnected = false;
    var awaiting_resume_ack = false;
    var disconnected_since_ms: i64 = 0;
    const max_reconnect_ms: i64 = if (opts.grace_sec > 0) @as(i64, opts.grace_sec) * 1000 else 10 * 60 * 1000;
    var reconnect_backoff_ms: i64 = 250;
    var next_reconnect_ms: i64 = 0;
    var last_ctrl_c_ms: i64 = 0;
    var stdin_eof = false;
    var pending_stdin_eof = false;
    var last_rx_ms = compat.monoMs();
    var last_ping_ms = last_rx_ms;
    var awaiting_pong_since: i64 = 0;

    var tmp: [16384]u8 = undefined;
    var in_tmp: [16384]u8 = undefined;

    while (true) {
        const term_sig = g_pty_term_sig.swap(0, .acq_rel);
        if (term_sig != 0) {
            if (stderr_tty) compat.writeStderr("\r\x1b[2K");
            return 128 + term_sig;
        }
        const now = compat.monoMs();

        if (disconnected) {
            if (disconnected_since_ms > 0 and (now - disconnected_since_ms) > max_reconnect_ms) {
                if (stderr_tty) compat.writeStderr("\r\x1b[2K");
                return error.ConnectionClosed;
            }
            if (!stdin_eof and wire.pollFdReadable(posix.STDIN_FILENO, 50)) {
                const rc = linux.read(posix.STDIN_FILENO, &in_tmp, in_tmp.len);
                const e = linux.errno(rc);
                if (e == .SUCCESS and rc == 0) {
                    stdin_eof = true;
                    pending_stdin_eof = true;
                } else if (e == .SUCCESS and rc > 0) {
                    const chunk = in_tmp[0..rc];
                    var ci: usize = 0;
                    while (ci < chunk.len) {
                        const kcc = parseKittyCtrlC(chunk[ci..]);
                        if (chunk[ci] == 0x03 or kcc.len > 0) {
                            if (chunk[ci] == 0x03 or kcc.is_press) {
                                if (last_ctrl_c_ms > 0 and (now - last_ctrl_c_ms) <= 1500) {
                                    if (stderr_tty) compat.writeStderr("\r\x1b[2K");
                                    return 130;
                                }
                                last_ctrl_c_ms = now;
                            }
                            ci += if (kcc.len > 0) kcc.len else 1;
                            continue;
                        }
                        if (unacked_in.items.len < 16384) {
                            unacked_in.append(allocator, chunk[ci]) catch {};
                        }
                        ci += 1;
                    }
                }
            } else if (stdin_eof) {
                compat.sleepMs(50);
            }
            if (now >= next_reconnect_ms) {
                if (opts.reconnect_fn) |rfn| {
                    if (rfn(opts.reconnect_ctx)) |new_fd| {
                        cur_sz = queryTerminalSize();
                        const req = encodePtyReqExt(allocator, cur_sz, term, opts.cd, "", .{
                            .xpixel = cur_sz.xpixel,
                            .ypixel = cur_sz.ypixel,
                            .resume_id = &session_id,
                            .last_rx_seq = rx_seq,
                            .resumable = true,
                            .grace_sec = opts.grace_sec,
                            .raw_mode = opts.raw_mode,
                        }) catch {
                            compat.closeFd(new_fd);
                            next_reconnect_ms = now + reconnect_backoff_ms;
                            continue;
                        };
                        defer allocator.free(req);
                        if (writeStreamFrameFd(new_fd, .req_pty, req)) |_| {
                            if (owns_cur_fd and cur_fd >= 0) compat.closeFd(cur_fd);
                            cur_fd = new_fd;
                            owns_cur_fd = true;
                            forward.setNonBlock(cur_fd);
                            rx_buf.clearRetainingCapacity();
                            tx_buf.clearRetainingCapacity();
                            disconnected = false;
                            awaiting_resume_ack = true;
                            last_rx_ms = compat.monoMs();
                            last_ping_ms = last_rx_ms;
                            awaiting_pong_since = last_rx_ms;
                            continue;
                        } else |_| {
                            compat.closeFd(new_fd);
                        }
                    }
                }
                next_reconnect_ms = now + reconnect_backoff_ms;
                reconnect_backoff_ms = @min(2000, reconnect_backoff_ms * 2);
            }
            continue;
        }

        if (g_winch_pending.swap(false, .acq_rel)) {
            const new_sz = queryTerminalSize();
            if (!cur_sz.eql(new_sz)) {
                cur_sz = new_sz;
                const wb = encodeWinch(cur_sz);
                queueStreamFrame(allocator, &tx_buf, .winch, &wb) catch {};
                _ = flushStreamTx(cur_fd, &tx_buf);
            }
        }

        // Send 2s keepalive ping for fast dead-path detection on resumable sessions.
        if (has_session_id and opts.resumable and opts.reconnect_fn != null) {
            if (now - last_ping_ms >= 2000) {
                last_ping_ms = now;
                var ping: [17]u8 = undefined;
                ping[0] = 0;
                std.mem.writeInt(i64, ping[1..9], now, .big);
                std.mem.writeInt(u64, ping[9..17], rx_seq, .big);
                queueStreamFrame(allocator, &tx_buf, .keepalive, &ping) catch {};
                if (flushStreamTx(cur_fd, &tx_buf)) {
                    if (awaiting_pong_since == 0) awaiting_pong_since = now;
                } else {
                    tx_buf.clearRetainingCapacity();
                    awaiting_resume_ack = false;
                    enterReconnectState(allocator, &disconnected, &disconnected_since_ms, &owns_cur_fd, &cur_fd, &next_reconnect_ms, &hud_reconnect_shown, &pred_engine, &pred_out, reconnect_backoff_ms, opts.peer_label, stdout_tty, stderr_tty);
                    continue;
                }
            }
            if (awaiting_pong_since > 0 and (now - awaiting_pong_since) >= 4500 and (now - last_rx_ms) >= 4500) {
                tx_buf.clearRetainingCapacity();
                awaiting_resume_ack = false;
                enterReconnectState(allocator, &disconnected, &disconnected_since_ms, &owns_cur_fd, &cur_fd, &next_reconnect_ms, &hud_reconnect_shown, &pred_engine, &pred_out, reconnect_backoff_ms, opts.peer_label, stdout_tty, stderr_tty);
                continue;
            }
        }

        const want_stdin = !stdin_eof and tx_buf.items.len < 64 * 1024;
        var fds: [2]posix.pollfd = undefined;
        var nfds: usize = 0;
        const stream_ev: i16 = @as(i16, posix.POLL.IN) | (if (tx_buf.items.len > 0) @as(i16, posix.POLL.OUT) else @as(i16, 0));
        fds[nfds] = .{ .fd = cur_fd, .events = stream_ev, .revents = 0 };
        nfds += 1;
        if (want_stdin) {
            fds[nfds] = .{ .fd = posix.STDIN_FILENO, .events = posix.POLL.IN, .revents = 0 };
            nfds += 1;
        }
        const prc = linux.poll(&fds, nfds, 25);
        if (linux.errno(prc) == .INTR) continue;

        if (tx_buf.items.len > 0 and (fds[0].revents & (posix.POLL.OUT | posix.POLL.ERR | posix.POLL.HUP | posix.POLL.NVAL)) != 0) {
            if (!flushStreamTx(cur_fd, &tx_buf)) {
                tx_buf.clearRetainingCapacity();
                if (has_session_id and opts.resumable and opts.reconnect_fn != null) {
                    awaiting_resume_ack = false;
                    enterReconnectState(allocator, &disconnected, &disconnected_since_ms, &owns_cur_fd, &cur_fd, &next_reconnect_ms, &hud_reconnect_shown, &pred_engine, &pred_out, reconnect_backoff_ms, opts.peer_label, stdout_tty, stderr_tty);
                    continue;
                }
                return error.ConnectionClosed;
            }
        }

        if ((fds[0].revents & (posix.POLL.IN | posix.POLL.HUP | posix.POLL.ERR | posix.POLL.NVAL)) != 0) {
            var stream_dead = false;
            var rounds: usize = 0;
            while (rounds < 32 and rx_buf.items.len < MAX_CLIENT_RX_BUF) : (rounds += 1) {
                const cap = @min(tmp.len, MAX_CLIENT_RX_BUF - rx_buf.items.len);
                const rc = linux.read(cur_fd, &tmp, cap);
                const e = linux.errno(rc);
                if (e == .AGAIN or e == .INTR) break;
                if (e != .SUCCESS or rc == 0) {
                    stream_dead = true;
                    break;
                }
                last_rx_ms = compat.monoMs();
                awaiting_pong_since = 0;
                try rx_buf.appendSlice(allocator, tmp[0..rc]);
            }
            while (try tryPopStreamFrame(allocator, &rx_buf)) |fv| {
                var frame = fv;
                defer frame.deinit(allocator);
                switch (frame.msg_type) {
                    .data => {
                        reconnect_backoff_ms = 250;
                        disconnected_since_ms = 0;
                        pred_out.clearRetainingCapacity();
                        pred_engine.onServerOutput(&pred_out, allocator);
                        if (pred_out.items.len > 0) compat.writeStdout(pred_out.items);
                        if (stdout_tty) {
                            osc_filter.writeFiltered(allocator, frame.payload);
                        } else {
                            compat.writeStdout(frame.payload);
                        }
                        rx_seq += frame.payload.len;
                    },
                    .tty_state => {
                        if (frame.payload.len >= 1) {
                            pred_out.clearRetainingCapacity();
                            pred_engine.updateTtyFlags(frame.payload[0], &pred_out, allocator);
                            if (pred_out.items.len > 0) compat.writeStdout(pred_out.items);
                        }
                    },
                    .session_info => {
                        reconnect_backoff_ms = 250;
                        disconnected_since_ms = 0;
                        if (awaiting_resume_ack) {
                            awaiting_resume_ack = false;
                            if (allow_hud_osc and hud_reconnect_shown) {
                                compat.writeStdout("\x1b]44503;remove;id=knot.reconnect\x1b\\");
                                hud_reconnect_shown = false;
                            } else if (stderr_tty) {
                                compat.writeStderr("\r\x1b[2K");
                            }
                            if (unacked_in.items.len > 0) {
                                queueStreamFrame(allocator, &tx_buf, .data, unacked_in.items) catch {};
                                unacked_in.clearRetainingCapacity();
                                _ = flushStreamTx(cur_fd, &tx_buf);
                            }
                            if (pending_stdin_eof) {
                                pending_stdin_eof = false;
                                queueStreamFrame(allocator, &tx_buf, .eof, "") catch {};
                                _ = flushStreamTx(cur_fd, &tx_buf);
                            }
                        }
                        if (std.json.parseFromSlice(std.json.Value, allocator, frame.payload, .{})) |parsed| {
                            defer parsed.deinit();
                            if (parsed.value == .object) {
                                if (parsed.value.object.get("id")) |idv| {
                                    if (idv == .string and idv.string.len == 32) {
                                        @memcpy(&session_id, idv.string);
                                        has_session_id = true;
                                    }
                                }
                                if (parsed.value.object.get("seq")) |sv| {
                                    if (sv == .integer and sv.integer >= 0) rx_seq = @intCast(sv.integer);
                                }
                                if (parsed.value.object.get("reset_parser")) |rv| {
                                    if (rv == .bool and rv.bool) {
                                        osc_filter = Osc44xxxFilter.forTrustedPeer();
                                        if (stdout_tty) compat.writeStdout("\x1b\\\x1b[0m");
                                        pred_engine.resetInputState();
                                        pred_out.clearRetainingCapacity();
                                        pred_engine.clearRendered(&pred_out, allocator);
                                        if (pred_out.items.len > 0) compat.writeStdout(pred_out.items);
                                    }
                                }
                                if (allow_knot_osc and !emitted_knot_osc and opts.peer_did.len > 0) {
                                    const home_raw = if (parsed.value.object.get("home")) |v| (if (v == .string) v.string else "") else "";
                                    const safe_home = sanitizeRemoteHome(home_raw);
                                    if (formatKnotSessionOsc(allocator, true, opts.peer_label, opts.peer_did, safe_home)) |osc_seq| {
                                        defer allocator.free(osc_seq);
                                        compat.writeStdout(osc_seq);
                                        emitted_knot_osc = true;
                                    } else |_| {}
                                }
                            }
                        } else |_| {}
                    },
                    .keepalive => {
                        if (frame.payload.len >= 9 and frame.payload[0] == 1) {
                            const sent_ts = std.mem.readInt(i64, frame.payload[1..9], .big);
                            const rtt = compat.monoMs() - sent_ts;
                            if (rtt >= 0 and rtt < 60_000) pred_engine.rtt_ms = @intCast(rtt);
                        }
                        awaiting_pong_since = 0;
                    },
                    .err => {
                        if (std.mem.eql(u8, frame.payload, "SessionTakenOver")) return 0;
                        if (std.mem.eql(u8, frame.payload, "SessionNotFound")) return error.SessionNotFound;
                        return error.RemotePtyFailed;
                    },
                    .exit => {
                        clean_remote_exit = true;
                        return if (frame.payload.len > 0) frame.payload[0] else 0;
                    },
                    else => {},
                }
            }
            if (stream_dead) {
                tx_buf.clearRetainingCapacity();
                if (has_session_id and opts.resumable and opts.reconnect_fn != null) {
                    awaiting_resume_ack = false;
                    enterReconnectState(allocator, &disconnected, &disconnected_since_ms, &owns_cur_fd, &cur_fd, &next_reconnect_ms, &hud_reconnect_shown, &pred_engine, &pred_out, reconnect_backoff_ms, opts.peer_label, stdout_tty, stderr_tty);
                    continue;
                }
                return error.ConnectionClosed;
            }
        }

        if (want_stdin and nfds > 1 and (fds[1].revents & (posix.POLL.IN | posix.POLL.HUP | posix.POLL.ERR | posix.POLL.NVAL)) != 0) {
            const rc = linux.read(posix.STDIN_FILENO, &in_tmp, in_tmp.len);
            const e = linux.errno(rc);
            if (e != .AGAIN and e != .INTR) {
                if (e != .SUCCESS or rc == 0) {
                    stdin_eof = true;
                    if (awaiting_resume_ack) {
                        pending_stdin_eof = true;
                    } else {
                        queueStreamFrame(allocator, &tx_buf, .eof, "") catch {};
                        _ = flushStreamTx(cur_fd, &tx_buf);
                    }
                } else if (awaiting_resume_ack) {
                    const room = 16384 -| unacked_in.items.len;
                    if (room > 0) unacked_in.appendSlice(allocator, in_tmp[0..@min(room, rc)]) catch {};
                } else {
                    if (stdout_tty and pred_engine.isEnabled()) {
                        pred_out.clearRetainingCapacity();
                        pred_engine.onUserInput(in_tmp[0..rc], &pred_out, allocator);
                        if (pred_out.items.len > 0) compat.writeStdout(pred_out.items);
                    }
                    queueStreamFrame(allocator, &tx_buf, .data, in_tmp[0..rc]) catch {};
                    if (!flushStreamTx(cur_fd, &tx_buf)) {
                        tx_buf.clearRetainingCapacity();
                        if (has_session_id and opts.resumable and opts.reconnect_fn != null) {
                            const room = 16384 -| unacked_in.items.len;
                            if (room > 0) unacked_in.appendSlice(allocator, in_tmp[0..@min(room, rc)]) catch {};
                            awaiting_resume_ack = false;
                            enterReconnectState(allocator, &disconnected, &disconnected_since_ms, &owns_cur_fd, &cur_fd, &next_reconnect_ms, &hud_reconnect_shown, &pred_engine, &pred_out, reconnect_backoff_ms, opts.peer_label, stdout_tty, stderr_tty);
                            continue;
                        }
                        return error.ConnectionClosed;
                    }
                }
            }
        }
    }
}

pub fn formatReconnectHudOsc(allocator: std.mem.Allocator, active: bool, peer_label: []const u8) ![]u8 {
    if (!active) return allocator.dupe(u8, "\x1b]44503;remove;id=knot.reconnect\x1b\\");
    const raw_lbl = if (peer_label.len > 0) peer_label else "peer";
    var clean: std.ArrayList(u8) = .empty;
    defer clean.deinit(allocator);
    for (raw_lbl) |c| {
        if (clean.items.len >= 64) break;
        if (c < 0x20 or c == 0x7f or c == ';' or c == '=' or c == '\\') continue;
        try clean.append(allocator, c);
    }
    const safe = if (clean.items.len > 0) clean.items else "peer";
    return std.fmt.allocPrint(
        allocator,
        "\x1b]44503;set;id=knot.reconnect;icon=⟳;label=reconnecting;value={s};anchor=top-right;accent=#f9e2af;clickable=0\x1b\\",
        .{safe},
    );
}

const KittyCtrlC = struct {
    len: usize = 0,
    is_press: bool = false,
};

fn parseKittyCtrlC(s: []const u8) KittyCtrlC {
    if (s.len < 7 or !std.mem.startsWith(u8, s, "\x1b[99;5")) return .{};
    if (s[6] == 'u') return .{ .len = 7, .is_press = true };
    if (s[6] == ';') {
        var i: usize = 7;
        while (i < s.len and i < 24) : (i += 1) {
            if (s[i] == 'u') return .{ .len = i + 1, .is_press = true };
            if (!((s[i] >= '0' and s[i] <= '9') or s[i] == ':' or s[i] == ';')) return .{};
        }
        return .{};
    }
    if (s[6] == ':') {
        if (s.len < 8 or s[7] < '0' or s[7] > '9') return .{};
        const is_press = s[7] == '1';
        var i: usize = 8;
        while (i < s.len and i < 24) : (i += 1) {
            if (s[i] == 'u') return .{ .len = i + 1, .is_press = is_press };
            if (!((s[i] >= '0' and s[i] <= '9') or s[i] == ':' or s[i] == ';')) return .{};
        }
    }
    return .{};
}

fn enterReconnectState(
    allocator: std.mem.Allocator,
    disconnected: *bool,
    disconnected_since_ms: *i64,
    owns_cur_fd: *bool,
    cur_fd: *posix.socket_t,
    next_reconnect_ms: *i64,
    hud_reconnect_shown: *bool,
    pred_engine: *predict.LocalEchoEngine,
    pred_out: *std.ArrayList(u8),
    backoff_ms: i64,
    peer_label: []const u8,
    stdout_tty: bool,
    stderr_tty: bool,
) void {
    const now = compat.monoMs();
    disconnected.* = true;
    if (disconnected_since_ms.* == 0) disconnected_since_ms.* = now;
    pred_engine.resetInputState();
    pred_out.clearRetainingCapacity();
    pred_engine.clearRendered(pred_out, allocator);
    if (pred_out.items.len > 0) compat.writeStdout(pred_out.items);
    if (owns_cur_fd.* and cur_fd.* >= 0) {
        compat.closeFd(cur_fd.*);
        cur_fd.* = -1;
        owns_cur_fd.* = false;
    } else if (cur_fd.* >= 0) {
        _ = linux.shutdown(cur_fd.*, posix.SHUT.RDWR);
    }
    next_reconnect_ms.* = now + backoff_ms;
    const ext_osc = compat.getenv("TERM_EXT_OSC") orelse "";
    const use_hud = stdout_tty and !noOsc44xxx() and termExtOscHas(ext_osc, "44503");
    if (use_hud) {
        if (formatReconnectHudOsc(allocator, true, peer_label)) |seq| {
            defer allocator.free(seq);
            compat.writeStdout(seq);
            hud_reconnect_shown.* = true;
        } else |_| {}
    } else if (stderr_tty) {
        const raw_lbl = if (peer_label.len > 0) peer_label else "peer";
        const owned = compat.sanitizeTerminalSlice(allocator, raw_lbl, 64) catch null;
        defer if (owned) |o| allocator.free(o);
        const safe_lbl = owned orelse "peer";
        compat.printStderr(allocator, "\r\x1b[2K\x1b[33m[knot] reconnecting to {s}... (Ctrl+C twice to abort)\x1b[0m", .{safe_lbl});
    }
}

pub fn noOsc44xxxValue(val: ?[]const u8) bool {
    const raw = val orelse return false;
    const s = std.mem.trim(u8, raw, " \t\r\n");
    if (s.len == 0) return false;
    if (std.ascii.eqlIgnoreCase(s, "0") or std.ascii.eqlIgnoreCase(s, "false") or
        std.ascii.eqlIgnoreCase(s, "no") or std.ascii.eqlIgnoreCase(s, "off"))
    {
        return false;
    }
    return true;
}

fn noOsc44xxx() bool {
    return noOsc44xxxValue(compat.getenv("NO_OSC44XXX"));
}

fn termExtOscHas(spec: []const u8, code: []const u8) bool {
    if (spec.len == 0 or code.len == 0) return false;
    var it = std.mem.splitScalar(u8, spec, ',');
    while (it.next()) |raw_entry| {
        const entry = std.mem.trim(u8, raw_entry, " \t");
        const colon = std.mem.indexOfScalar(u8, entry, ':') orelse continue;
        const k = entry[0..colon];
        const v = entry[colon + 1 ..];
        if (std.mem.eql(u8, k, code) and v.len > 0) return true;
    }
    return false;
}

fn appendSanitizedOscJsonString(allocator: std.mem.Allocator, out: *std.ArrayList(u8), raw: []const u8, max_len: usize) !void {
    const clean = try compat.sanitizeTerminalSlice(allocator, raw, max_len);
    defer allocator.free(clean);
    try wire.jsonEscapeAppend(allocator, out, clean);
}

pub fn formatKnotSessionOsc(
    allocator: std.mem.Allocator,
    active: bool,
    peer: []const u8,
    did: []const u8,
    home: []const u8,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    if (!active) {
        try out.appendSlice(allocator, "\x1b]44401;event;remote.session;{\"active\":false}\x1b\\");
        return out.toOwnedSlice(allocator);
    }
    try out.appendSlice(allocator, "\x1b]44401;event;remote.session;{\"active\":true,\"scheme\":\"knot\",\"host\":");
    try appendSanitizedOscJsonString(allocator, &out, did, 256);
    try out.appendSlice(allocator, ",\"label\":");
    try appendSanitizedOscJsonString(allocator, &out, peer, 128);
    try out.appendSlice(allocator, ",\"did\":");
    try appendSanitizedOscJsonString(allocator, &out, did, 256);
    try out.appendSlice(allocator, ",\"peer\":");
    try appendSanitizedOscJsonString(allocator, &out, peer, 128);
    try out.appendSlice(allocator, ",\"home\":");
    try appendSanitizedOscJsonString(allocator, &out, home, 512);
    try out.appendSlice(allocator, "}\x1b\\");
    return out.toOwnedSlice(allocator);
}

pub fn isForbiddenLocalCpPath(allocator: std.mem.Allocator, raw_path: []const u8) bool {
    if (raw_path.len == 0 or std.mem.indexOfScalar(u8, raw_path, 0) != null) return true;
    const trimmed = std.mem.trimEnd(u8, raw_path, "/");
    if (trimmed.len == 0) return true;
    if (trimmed[0] == '/' or trimmed[0] == '~') return isForbiddenCpPath(allocator, trimmed);
    var cwd_buf: [std.fs.max_path_bytes]u8 = undefined;
    const rc = linux.getcwd(&cwd_buf, cwd_buf.len);
    if (linux.errno(rc) != .SUCCESS or rc <= 1) return true;
    const cwd = std.mem.sliceTo(&cwd_buf, 0);
    const full = std.fmt.allocPrint(allocator, "{s}/{s}", .{ std.mem.trimEnd(u8, cwd, "/"), trimmed }) catch return true;
    defer allocator.free(full);
    return isForbiddenCpPath(allocator, full);
}

// Streaming filter stripping untrusted OSC 44xxx (or only spoofed remote.session/knot.session events on trusted peers).
pub const Osc44xxxFilter = struct {
    pub const Mode = enum { strip_all_44xxx, protect_session_only };
    const State = enum {
        normal,
        saw_esc,
        saw_c2,
        in_osc_prefix,
        in_osc_prefix_esc,
        in_44401_topic,
        drop_osc,
        drop_osc_esc,
        in_string_passthrough,
        in_string_passthrough_esc,
    };

    mode: Mode = .strip_all_44xxx,
    state: State = .normal,
    utf8_cont: u8 = 0,
    utf8_min: u8 = 0x80,
    utf8_max: u8 = 0xBF,
    zero_count: usize = 0,
    sig_digits: [9]u8 = undefined,
    sig_len: usize = 0,
    topic_buf: [64]u8 = undefined,
    topic_len: usize = 0,
    topic_seps: u8 = 0,
    started_with: enum { esc, c1, utf8_c1 } = .esc,
    dropped_len: usize = 0,
    passthrough_len: usize = 0,

    fn advanceUtf8(self: *Osc44xxxFilter, b: u8) bool {
        if (self.utf8_cont > 0) {
            if (b >= self.utf8_min and b <= self.utf8_max) {
                self.utf8_cont -= 1;
                self.utf8_min = 0x80;
                self.utf8_max = 0xBF;
                return true;
            }
            self.utf8_cont = 0;
            self.utf8_min = 0x80;
            self.utf8_max = 0xBF;
        }
        return false;
    }

    fn noteUtf8Lead(self: *Osc44xxxFilter, b: u8) void {
        if (b >= 0xC2 and b <= 0xDF) {
            self.utf8_cont = 1;
            self.utf8_min = 0x80;
            self.utf8_max = 0xBF;
        } else if (b == 0xE0) {
            self.utf8_cont = 2;
            self.utf8_min = 0xA0;
            self.utf8_max = 0xBF;
        } else if ((b >= 0xE1 and b <= 0xEC) or b == 0xEE or b == 0xEF) {
            self.utf8_cont = 2;
            self.utf8_min = 0x80;
            self.utf8_max = 0xBF;
        } else if (b == 0xED) {
            self.utf8_cont = 2;
            self.utf8_min = 0x80;
            self.utf8_max = 0x9F;
        } else if (b == 0xF0) {
            self.utf8_cont = 3;
            self.utf8_min = 0x90;
            self.utf8_max = 0xBF;
        } else if (b >= 0xF1 and b <= 0xF3) {
            self.utf8_cont = 3;
            self.utf8_min = 0x80;
            self.utf8_max = 0xBF;
        } else if (b == 0xF4) {
            self.utf8_cont = 3;
            self.utf8_min = 0x80;
            self.utf8_max = 0x8F;
        }
    }

    pub fn forTrustedPeer() Osc44xxxFilter {
        return .{ .mode = if (noOsc44xxx()) .strip_all_44xxx else .protect_session_only };
    }

    fn isProtectedSessionTopic(topic: []const u8) bool {
        return std.ascii.eqlIgnoreCase(topic, "remote.session") or
            std.ascii.eqlIgnoreCase(topic, "knot.session");
    }

    fn flushPrefix(self: *Osc44xxxFilter, allocator: std.mem.Allocator, out: *std.ArrayList(u8)) !void {
        switch (self.started_with) {
            .esc => try out.appendSlice(allocator, "\x1b]"),
            .c1 => try out.append(allocator, 0x9d),
            .utf8_c1 => try out.appendSlice(allocator, "\xc2\x9d"),
        }
        const emit_zeros = @min(self.zero_count, 4096);
        var zi: usize = 0;
        while (zi < emit_zeros) : (zi += 1) try out.append(allocator, '0');
        try out.appendSlice(allocator, self.sig_digits[0..self.sig_len]);
        self.zero_count = 0;
        self.sig_len = 0;
    }

    pub fn filterSlice(self: *Osc44xxxFilter, allocator: std.mem.Allocator, data: []const u8) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.ensureTotalCapacity(allocator, data.len);
        for (data) |b| {
            if (self.state == .normal) {
                if (self.utf8_cont > 0) {
                    if (b >= self.utf8_min and b <= self.utf8_max) {
                        self.utf8_cont -= 1;
                        self.utf8_min = 0x80;
                        self.utf8_max = 0xBF;
                        try out.append(allocator, b);
                        continue;
                    }
                    self.utf8_cont = 0;
                    self.utf8_min = 0x80;
                    self.utf8_max = 0xBF;
                }
                if (b == 0x1b) {
                    self.state = .saw_esc;
                } else if (b == 0xC2) {
                    self.state = .saw_c2;
                } else if (b == 0x9d) {
                    self.state = .in_osc_prefix;
                    self.zero_count = 0;
                    self.sig_len = 0;
                    self.started_with = .c1;
                } else {
                    if (b >= 0xC3 and b <= 0xDF) {
                        self.utf8_cont = 1;
                        self.utf8_min = 0x80;
                        self.utf8_max = 0xBF;
                    } else if (b == 0xE0) {
                        self.utf8_cont = 2;
                        self.utf8_min = 0xA0;
                        self.utf8_max = 0xBF;
                    } else if ((b >= 0xE1 and b <= 0xEC) or b == 0xEE or b == 0xEF) {
                        self.utf8_cont = 2;
                        self.utf8_min = 0x80;
                        self.utf8_max = 0xBF;
                    } else if (b == 0xED) {
                        self.utf8_cont = 2;
                        self.utf8_min = 0x80;
                        self.utf8_max = 0x9F;
                    } else if (b == 0xF0) {
                        self.utf8_cont = 3;
                        self.utf8_min = 0x90;
                        self.utf8_max = 0xBF;
                    } else if (b >= 0xF1 and b <= 0xF3) {
                        self.utf8_cont = 3;
                        self.utf8_min = 0x80;
                        self.utf8_max = 0xBF;
                    } else if (b == 0xF4) {
                        self.utf8_cont = 3;
                        self.utf8_min = 0x80;
                        self.utf8_max = 0x8F;
                    }
                    try out.append(allocator, b);
                }
                continue;
            }
            switch (self.state) {
                .normal => unreachable,
                .saw_c2 => {
                    if (b == 0x9d) {
                        self.state = .in_osc_prefix;
                        self.zero_count = 0;
                        self.sig_len = 0;
                        self.started_with = .utf8_c1;
                    } else if (b == 0x1b) {
                        self.state = .saw_esc;
                    } else if (b == 0xC2) {
                        self.state = .saw_c2;
                    } else {
                        try out.append(allocator, 0xC2);
                        try out.append(allocator, b);
                        self.state = .normal;
                    }
                },
                .saw_esc => {
                    // VT parsers execute/ignore non-canceling C0 controls and DEL inside ESC dispatch without leaving ESC state.
                    if ((b < 0x20 and b != 0x18 and b != 0x1a and b != 0x1b) or b == 0x7f) {
                        if (b == '\r' or b == '\n' or b == '\t' or b == 0x08 or b == 0x07) {
                            try out.append(allocator, b);
                        }
                        continue;
                    }
                    if (b == ']') {
                        self.state = .in_osc_prefix;
                        self.zero_count = 0;
                        self.sig_len = 0;
                        self.started_with = .esc;
                    } else if (self.mode == .protect_session_only and (b == 'P' or b == '_' or b == '^' or b == 'X')) {
                        try out.append(allocator, 0x1b);
                        try out.append(allocator, b);
                        self.utf8_cont = 0;
                        self.passthrough_len = 0;
                        self.state = .in_string_passthrough;
                    } else if (b == 0x1b) {
                        // Drop superseded ESC; stay in .saw_esc to prevent splice.
                    } else if (b == 0x9d) {
                        self.state = .in_osc_prefix;
                        self.zero_count = 0;
                        self.sig_len = 0;
                        self.started_with = .c1;
                    } else if (b == 0xC2) {
                        self.state = .saw_c2;
                    } else {
                        try out.append(allocator, 0x1b);
                        try out.append(allocator, b);
                        self.state = .normal;
                    }
                },
                .in_osc_prefix => {
                    if (b == 0x1b) {
                        self.state = .in_osc_prefix_esc;
                        continue;
                    }
                    if (b == 0x9d) {
                        self.zero_count = 0;
                        self.sig_len = 0;
                        self.started_with = .c1;
                        continue;
                    }
                    if (b == 0xC2) {
                        self.zero_count = 0;
                        self.sig_len = 0;
                        self.state = .saw_c2;
                        continue;
                    }
                    // Terminals ignore non-terminating C0 controls and DEL inside OSC strings; drop without leaving prefix state.
                    if ((b < 0x20 and b != 0x07 and b != 0x18 and b != 0x1a and b != 0x1b) or b == 0x7f) {
                        continue;
                    }
                    if (b == '0' and self.sig_len == 0) {
                        self.zero_count +|= 1;
                        continue;
                    }
                    if (b >= '0' and b <= '9') {
                        if (self.mode == .strip_all_44xxx and self.sig_len == 1 and self.sig_digits[0] == '4' and b == '4') {
                            self.state = .drop_osc;
                            self.utf8_cont = 0;
                            self.dropped_len = 0;
                            self.zero_count = 0;
                            self.sig_len = 0;
                            continue;
                        }
                        if (self.sig_len >= self.sig_digits.len) {
                            self.state = .drop_osc;
                            self.utf8_cont = 0;
                            self.dropped_len = 0;
                            self.zero_count = 0;
                            self.sig_len = 0;
                            continue;
                        }
                        self.sig_digits[self.sig_len] = b;
                        self.sig_len += 1;
                        continue;
                    }
                    if (b == ';') {
                        if (self.mode == .protect_session_only and std.mem.eql(u8, self.sig_digits[0..self.sig_len], "44401")) {
                            self.topic_len = 0;
                            self.topic_seps = 0;
                            self.utf8_cont = 0;
                            self.state = .in_44401_topic;
                            continue;
                        }
                        try self.flushPrefix(allocator, &out);
                        try out.append(allocator, b);
                        self.state = .normal;
                        continue;
                    }
                    if (b == 0x07 or b == 0x9c) {
                        try self.flushPrefix(allocator, &out);
                        try out.append(allocator, b);
                        self.state = .normal;
                        continue;
                    }
                    if (b == 0x18 or b == 0x1a) {
                        self.zero_count = 0;
                        self.sig_len = 0;
                        try out.append(allocator, b);
                        self.state = .normal;
                        continue;
                    }
                    if (self.sig_len == 0 and self.zero_count == 0 and (b == 'P' or b == 'R')) {
                        try self.flushPrefix(allocator, &out);
                        try out.append(allocator, b);
                        self.state = .normal;
                        continue;
                    }
                    self.zero_count = 0;
                    self.sig_len = 0;
                    self.utf8_cont = 0;
                    self.state = .drop_osc;
                    self.dropped_len = 0;
                },
                .in_osc_prefix_esc => {
                    if (b == '\\') {
                        const is_44 = self.sig_len >= 2 and self.sig_digits[0] == '4' and self.sig_digits[1] == '4';
                        if ((self.sig_len > 0 or self.zero_count > 0) and !(self.mode == .strip_all_44xxx and is_44)) {
                            try self.flushPrefix(allocator, &out);
                            try out.appendSlice(allocator, "\x1b\\");
                        } else {
                            self.zero_count = 0;
                            self.sig_len = 0;
                        }
                        self.state = .normal;
                    } else if (b == ']') {
                        self.zero_count = 0;
                        self.sig_len = 0;
                        self.started_with = .esc;
                        self.state = .in_osc_prefix;
                    } else if (b == 0x1b) {
                        self.zero_count = 0;
                        self.sig_len = 0;
                        self.state = .saw_esc;
                    } else if (b == 0x9d) {
                        self.zero_count = 0;
                        self.sig_len = 0;
                        self.started_with = .c1;
                        self.state = .in_osc_prefix;
                    } else if (b == 0xC2) {
                        self.zero_count = 0;
                        self.sig_len = 0;
                        self.state = .saw_c2;
                    } else if ((b < 0x20 and b != 0x18 and b != 0x1a) or b == 0x7f) {
                        self.zero_count = 0;
                        self.sig_len = 0;
                        self.state = .saw_esc;
                    } else {
                        self.zero_count = 0;
                        self.sig_len = 0;
                        try out.append(allocator, 0x1b);
                        try out.append(allocator, b);
                        self.state = .normal;
                    }
                },
                .in_44401_topic => {
                    if (self.advanceUtf8(b)) {
                        if (self.topic_len < self.topic_buf.len) {
                            self.topic_buf[self.topic_len] = b;
                            self.topic_len += 1;
                        }
                        continue;
                    }
                    if ((b < 0x20 and b != 0x07 and b != 0x18 and b != 0x1a and b != 0x1b) or b == 0x7f) {
                        continue;
                    }
                    if (b == 0x1b or b == 0x07 or b == 0x9c or b == 0x18 or b == 0x1a) {
                        const blocked = if (self.topic_seps == 0)
                            isProtectedSessionTopic(self.topic_buf[0..self.topic_len])
                        else blk: {
                            const sep = std.mem.indexOfScalar(u8, self.topic_buf[0..self.topic_len], ';') orelse 0;
                            break :blk isProtectedSessionTopic(self.topic_buf[sep + 1 .. self.topic_len]);
                        };
                        if (blocked) {
                            self.zero_count = 0;
                            self.sig_len = 0;
                            self.topic_len = 0;
                            self.topic_seps = 0;
                            self.utf8_cont = 0;
                            if (b == 0x1b) {
                                self.state = .drop_osc_esc;
                            } else {
                                self.state = .normal;
                            }
                            continue;
                        }
                        try self.flushPrefix(allocator, &out);
                        try out.append(allocator, ';');
                        try out.appendSlice(allocator, self.topic_buf[0..self.topic_len]);
                        self.topic_len = 0;
                        self.topic_seps = 0;
                        self.utf8_cont = 0;
                        if (b == 0x1b) {
                            self.state = .saw_esc;
                        } else {
                            try out.append(allocator, b);
                            self.state = .normal;
                        }
                        continue;
                    }
                    if (b == ';') {
                        if (self.topic_seps == 0) {
                            const tok0 = self.topic_buf[0..self.topic_len];
                            if (isProtectedSessionTopic(tok0)) {
                                self.zero_count = 0;
                                self.sig_len = 0;
                                self.topic_len = 0;
                                self.topic_seps = 0;
                                self.utf8_cont = 0;
                                self.state = .drop_osc;
                                self.dropped_len = 0;
                                continue;
                            }
                            if ((std.ascii.eqlIgnoreCase(tok0, "event") or std.ascii.eqlIgnoreCase(tok0, "emit")) and self.topic_len < self.topic_buf.len) {
                                self.topic_buf[self.topic_len] = ';';
                                self.topic_len += 1;
                                self.topic_seps = 1;
                                continue;
                            }
                        } else {
                            const sep = std.mem.indexOfScalar(u8, self.topic_buf[0..self.topic_len], ';') orelse 0;
                            const tok1 = self.topic_buf[sep + 1 .. self.topic_len];
                            if (isProtectedSessionTopic(tok1)) {
                                self.zero_count = 0;
                                self.sig_len = 0;
                                self.topic_len = 0;
                                self.topic_seps = 0;
                                self.utf8_cont = 0;
                                self.state = .drop_osc;
                                self.dropped_len = 0;
                                continue;
                            }
                        }
                        try self.flushPrefix(allocator, &out);
                        try out.append(allocator, ';');
                        try out.appendSlice(allocator, self.topic_buf[0..self.topic_len]);
                        try out.append(allocator, ';');
                        self.topic_len = 0;
                        self.topic_seps = 0;
                        self.utf8_cont = 0;
                        self.state = .normal;
                        continue;
                    }
                    self.noteUtf8Lead(b);
                    if (self.topic_len < self.topic_buf.len) {
                        self.topic_buf[self.topic_len] = b;
                        self.topic_len += 1;
                    } else {
                        try self.flushPrefix(allocator, &out);
                        try out.append(allocator, ';');
                        try out.appendSlice(allocator, self.topic_buf[0..self.topic_len]);
                        try out.append(allocator, b);
                        self.topic_len = 0;
                        self.topic_seps = 0;
                        self.utf8_cont = 0;
                        self.state = .normal;
                    }
                },
                .drop_osc => {
                    self.dropped_len += 1;
                    if (self.advanceUtf8(b)) {
                        if (self.dropped_len > 262144) {
                            self.utf8_cont = 0;
                            self.state = .normal;
                        }
                        continue;
                    }
                    if (b == 0x07 or b == 0x9c or b == 0x18 or b == 0x1a or self.dropped_len > 262144) {
                        self.utf8_cont = 0;
                        self.state = .normal;
                    } else if (b == 0x1b) {
                        self.utf8_cont = 0;
                        self.state = .drop_osc_esc;
                    } else {
                        self.noteUtf8Lead(b);
                    }
                },
                .drop_osc_esc => {
                    if (b == '\\' or b == 0x07) {
                        self.state = .normal;
                    } else if (b == 0x1b) {
                        self.state = .drop_osc_esc;
                    } else if (b == ']') {
                        self.zero_count = 0;
                        self.sig_len = 0;
                        self.started_with = .esc;
                        self.state = .in_osc_prefix;
                    } else if (b == 0x9d) {
                        self.zero_count = 0;
                        self.sig_len = 0;
                        self.started_with = .c1;
                        self.state = .in_osc_prefix;
                    } else if (b == 0xC2) {
                        self.state = .saw_c2;
                    } else {
                        try out.append(allocator, 0x1b);
                        try out.append(allocator, b);
                        self.state = .normal;
                    }
                },
                .in_string_passthrough => {
                    try out.append(allocator, b);
                    self.passthrough_len += 1;
                    if (self.advanceUtf8(b)) continue;
                    if (b == 0x9c or b == 0x18 or b == 0x1a or self.passthrough_len > 4 * 1024 * 1024) {
                        self.utf8_cont = 0;
                        self.state = .normal;
                    } else if (b == 0x1b) {
                        self.utf8_cont = 0;
                        self.state = .in_string_passthrough_esc;
                    } else {
                        self.noteUtf8Lead(b);
                    }
                },
                .in_string_passthrough_esc => {
                    try out.append(allocator, b);
                    self.passthrough_len += 1;
                    if (b == '\\') {
                        self.state = .normal;
                    } else if (b == 0x1b) {
                        self.state = .in_string_passthrough_esc;
                    } else {
                        self.state = .in_string_passthrough;
                    }
                },
            }
        }
        return out.toOwnedSlice(allocator);
    }

    pub fn writeFiltered(self: *Osc44xxxFilter, allocator: std.mem.Allocator, data: []const u8) void {
        const clean = self.filterSlice(allocator, data) catch return;
        defer allocator.free(clean);
        if (clean.len > 0) compat.writeStdout(clean);
    }

    pub fn writeFilteredStderr(self: *Osc44xxxFilter, allocator: std.mem.Allocator, data: []const u8) void {
        const clean = self.filterSlice(allocator, data) catch return;
        defer allocator.free(clean);
        if (clean.len > 0) compat.writeStderr(clean);
    }
};

fn sanitizeRemoteHome(raw: []const u8) []const u8 {
    if (raw.len == 0 or raw.len > 512 or raw[0] != '/') return "";
    if (std.mem.indexOf(u8, raw, "..") != null) return "";
    for (raw) |c| {
        if (c < 0x20 or c >= 0x7f) return "";
    }
    return raw;
}

fn emitKnotSessionFromJson(allocator: std.mem.Allocator, payload: []const u8, peer_label: []const u8, auth_did: []const u8) bool {
    if (auth_did.len == 0) return false;
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, payload, .{}) catch return false;
    defer parsed.deinit();
    if (parsed.value != .object) return false;
    const home_raw = if (parsed.value.object.get("home")) |v| (if (v == .string) v.string else "") else "";
    const safe_home = sanitizeRemoteHome(home_raw);
    const seq = formatKnotSessionOsc(allocator, true, peer_label, auth_did, safe_home) catch return false;
    defer allocator.free(seq);
    compat.writeStdout(seq);
    return true;
}

pub const CpStatKind = enum { none, file, dir };

pub const CpStatResult = struct {
    exists: bool = false,
    kind: CpStatKind = .none,
    size: u64 = 0,
    mtime: i64 = 0,
};

pub fn clientCpStatOverFd(allocator: std.mem.Allocator, stream_fd: posix.socket_t, remote_path: []const u8) !CpStatResult {
    try writeStreamFrameFd(stream_fd, .cp_stat_req, remote_path);
    var rx_buf: std.ArrayList(u8) = .empty;
    defer rx_buf.deinit(allocator);
    var tmp: [1024]u8 = undefined;
    const deadline = compat.monoMs() + 10_000;
    while (compat.monoMs() < deadline) {
        if (!wire.pollFdReadable(stream_fd, 100)) continue;
        const rc = linux.read(stream_fd, &tmp, tmp.len);
        const e = linux.errno(rc);
        if (e == .INTR) continue;
        if (e != .SUCCESS or rc == 0) return error.ConnectionClosed;
        if (rx_buf.items.len + rc > MAX_CLIENT_RX_BUF) return error.FrameTooLarge;
        try rx_buf.appendSlice(allocator, tmp[0..rc]);
        while (try tryPopStreamFrame(allocator, &rx_buf)) |fv| {
            var frame = fv;
            defer frame.deinit(allocator);
            if (frame.msg_type == .err) return error.RemoteCpFailed;
            if (frame.msg_type == .cp_stat_resp) {
                const parsed = try std.json.parseFromSlice(std.json.Value, allocator, frame.payload, .{});
                defer parsed.deinit();
                var res: CpStatResult = .{};
                if (parsed.value == .object) {
                    if (parsed.value.object.get("exists")) |v| if (v == .bool) {
                        res.exists = v.bool;
                    };
                    if (parsed.value.object.get("kind")) |v| if (v == .string) {
                        if (std.mem.eql(u8, v.string, "file")) {
                            res.kind = .file;
                        } else if (std.mem.eql(u8, v.string, "dir")) {
                            res.kind = .dir;
                        }
                    };
                    if (res.exists and res.kind == .none) res.kind = .file;
                    if (parsed.value.object.get("size")) |v| if (v == .integer and v.integer >= 0) {
                        res.size = @intCast(v.integer);
                    };
                    if (parsed.value.object.get("mtime")) |v| if (v == .integer) {
                        res.mtime = v.integer;
                    };
                }
                return res;
            }
        }
    }
    return error.CpTimeout;
}

pub fn clientCpPush(
    allocator: std.mem.Allocator,
    mgr: *peer_mgr.PeerManager,
    sess: *qs.PeerSession,
    local_path: []const u8,
    remote_path: []const u8,
    timeout_ms: u32,
) !u64 {
    const is_stdin = std.mem.eql(u8, local_path, "-");
    var fd: posix.fd_t = posix.STDIN_FILENO;
    var close_src = false;
    var mode: u32 = 0o644;
    if (!is_stdin) {
        var pbuf: [std.fs.max_path_bytes]u8 = undefined;
        if (local_path.len == 0 or local_path.len >= pbuf.len) return error.NameTooLong;
        @memcpy(pbuf[0..local_path.len], local_path);
        pbuf[local_path.len] = 0;
        const orc = linux.open(pbuf[0..local_path.len :0], .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
        if (linux.errno(orc) != .SUCCESS) return error.OpenFailed;
        fd = @intCast(orc);
        close_src = true;
    }
    defer if (close_src) compat.closeFd(fd);
    if (!is_stdin) {
        const st = compat.fstatFd(fd) orelse return error.OpenFailed;
        if (!st.isReg()) return error.NotRegularFile;
        if (st.size > ActiveShellStream.MAX_CP_BYTES) return error.FileTooLarge;
        mode = if ((st.perm() & 0o777) != 0) st.perm() & 0o777 else 0o644;
    }

    const cid_key = qs.cidToU64(sess.local_cid);
    const sid = try sess.transport.openStream();
    try sess.transport.sendOnStream(sid, &[_]u8{@backingInt(wire.StreamKind.shell)});
    const req = try attached.encodeCpPutReq(allocator, mode, remote_path);
    defer allocator.free(req);
    try sendStreamFrame(&sess.transport, sid, .req_cp_put, req);

    const deadline = compat.monoMs() + @as(i64, timeout_ms);
    var buf: [32768]u8 = undefined;
    var total_sent: u64 = 0;
    while (true) {
        if (compat.monoMs() >= deadline) return error.CpTimeout;
        const live = mgr.sessions.get(cid_key) orelse return error.ConnectionClosed;
        const avail = live.streamWritableBytes(sid);
        if (avail < 128) {
            try mgr.tick(2);
            continue;
        }
        const to_read = @min(buf.len, avail - 16);
        const rc = linux.read(fd, &buf, to_read);
        const e = linux.errno(rc);
        if (e == .INTR) continue;
        if (e != .SUCCESS) return error.ReadFailed;
        if (rc == 0) break;
        if (total_sent + rc > ActiveShellStream.MAX_CP_BYTES) return error.FileTooLarge;
        try sendStreamFrame(&live.transport, sid, .data, buf[0..rc]);
        total_sent += rc;
        try mgr.tick(1);
    }
    const live_fin = mgr.sessions.get(cid_key) orelse return error.ConnectionClosed;
    try sendStreamFrame(&live_fin.transport, sid, .eof, "");

    var rx_buf: std.ArrayList(u8) = .empty;
    defer rx_buf.deinit(allocator);
    var tmp: [4096]u8 = undefined;
    while (compat.monoMs() < deadline) {
        try mgr.tick(10);
        const live = mgr.sessions.get(cid_key) orelse return error.ConnectionClosed;
        while (rx_buf.items.len < MAX_CLIENT_RX_BUF) {
            const cap = @min(tmp.len, MAX_CLIENT_RX_BUF - rx_buf.items.len);
            const n = live.transport.receiveFromStream(sid, tmp[0..cap]) catch break;
            if (n == 0) break;
            try rx_buf.appendSlice(allocator, tmp[0..n]);
        }
        while (try tryPopStreamFrame(allocator, &rx_buf)) |fv| {
            var frame = fv;
            defer frame.deinit(allocator);
            if (frame.msg_type == .err) return error.RemoteCpFailed;
            if (frame.msg_type == .exit) return total_sent;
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
) !u64 {
    const is_stdout = std.mem.eql(u8, local_path, "-");
    const cid_key = qs.cidToU64(sess.local_cid);
    const sid = try sess.transport.openStream();
    try sess.transport.sendOnStream(sid, &[_]u8{@backingInt(wire.StreamKind.shell)});
    try sendStreamFrame(&sess.transport, sid, .req_cp_get, remote_path);

    var staged: ?PinnedAtomicTemp = null;
    defer if (staged) |*s| s.deinitAbort(allocator);

    var rx_buf: std.ArrayList(u8) = .empty;
    defer rx_buf.deinit(allocator);
    var total_bytes: u64 = 0;

    const deadline = compat.monoMs() + @as(i64, timeout_ms);
    var tmp: [32768]u8 = undefined;
    while (compat.monoMs() < deadline) {
        try mgr.tick(5);
        const live = mgr.sessions.get(cid_key) orelse return error.ConnectionClosed;
        while (rx_buf.items.len < MAX_CLIENT_RX_BUF) {
            const cap = @min(tmp.len, MAX_CLIENT_RX_BUF - rx_buf.items.len);
            const n = live.transport.receiveFromStream(sid, tmp[0..cap]) catch break;
            if (n == 0) break;
            try rx_buf.appendSlice(allocator, tmp[0..n]);
        }
        while (try tryPopStreamFrame(allocator, &rx_buf)) |fv| {
            var frame = fv;
            defer frame.deinit(allocator);
            switch (frame.msg_type) {
                .data => {
                    if (total_bytes + frame.payload.len > ActiveShellStream.MAX_CP_BYTES) return error.FileTooLarge;
                    if (is_stdout) {
                        try compat.writeAllFd(posix.STDOUT_FILENO, frame.payload);
                    } else {
                        if (staged == null) staged = try PinnedAtomicTemp.open(allocator, local_path, 0o644);
                        try compat.writeAllFd(staged.?.fd, frame.payload);
                    }
                    total_bytes += frame.payload.len;
                },
                .err => {
                    logRemoteCpErr(allocator, frame.payload);
                    return error.RemoteCpFailed;
                },
                .exit => {
                    if (!is_stdout) {
                        if (staged == null) staged = try PinnedAtomicTemp.open(allocator, local_path, 0o644);
                        try staged.?.commit(allocator);
                        staged = null;
                    }
                    return total_bytes;
                },
                else => {},
            }
        }
    }
    return error.CpTimeout;
}

fn renderProgressBar(allocator: std.mem.Allocator, label: []const u8, done: u64, total: u64, start_ms: i64) void {
    const st = ui.Style.initStderr();
    const width: usize = 16;
    const elapsed_ms: f64 = @floatFromInt(@max(1, compat.nowMs() - start_ms));
    const bps: u64 = @intFromFloat(@as(f64, @floatFromInt(done)) * 1000.0 / elapsed_ms);
    var d_buf: [32]u8 = undefined;
    var t_buf: [32]u8 = undefined;
    var r_buf: [32]u8 = undefined;
    var eta_buf: [24]u8 = undefined;

    if (total > 0) {
        const pct: usize = @min(100, @as(usize, @intCast((done * 100) / total)));
        const filled: usize = (pct * width) / 100;
        var bar: std.ArrayList(u8) = .empty;
        defer bar.deinit(allocator);
        bar.appendSlice(allocator, st.ok()) catch return;
        for (0..filled) |_| bar.appendSlice(allocator, "█") catch return;
        bar.appendSlice(allocator, st.mute()) catch return;
        for (filled..width) |_| bar.appendSlice(allocator, "░") catch return;
        bar.appendSlice(allocator, st.reset()) catch return;

        const eta_str = if (bps > 0 and done < total) blk: {
            const rem_sec: i64 = @intCast((total - done) / bps);
            break :blk ui.formatDuration(&eta_buf, rem_sec);
        } else "0s";
        compat.printStderr(allocator, "\r\x1b[2K  {s}{s}{s} [{s}] {s}{d:>3}%{s} · {s}/{s} · {s}/s · eta {s}", .{
            st.accent(),                 label,                        st.reset(),
            bar.items,                   st.bold(),                    pct,
            st.reset(),                  ui.formatBytes(&d_buf, done), ui.formatBytes(&t_buf, total),
            ui.formatBytes(&r_buf, bps), eta_str,
        });
    } else {
        compat.printStderr(allocator, "\r\x1b[2K  {s}{s}{s} {s} · {s}/s", .{
            st.accent(), label, st.reset(), ui.formatBytes(&d_buf, done), ui.formatBytes(&r_buf, bps),
        });
    }
}

const SpinLock = struct {
    locked: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    fn lock(self: *SpinLock) void {
        while (self.locked.swap(true, .acquire)) std.atomic.spinLoopHint();
    }
    fn unlock(self: *SpinLock) void {
        self.locked.store(false, .release);
    }
};

var g_cp_stderr_mu: SpinLock = .{};

fn logRemoteCpErr(allocator: std.mem.Allocator, payload: []const u8) void {
    if (payload.len == 0) return;
    const safe = compat.sanitizeTerminalSlice(allocator, payload, 160) catch return;
    defer allocator.free(safe);
    if (safe.len > 0) {
        g_cp_stderr_mu.lock();
        defer g_cp_stderr_mu.unlock();
        compat.printStderr(allocator, "knot: remote cp error: {s}\n", .{safe});
    }
}

fn drainRemoteCpErr(allocator: std.mem.Allocator, fd: posix.socket_t) bool {
    var rx_buf: std.ArrayList(u8) = .empty;
    defer rx_buf.deinit(allocator);
    var tmp: [4096]u8 = undefined;
    var rounds: usize = 0;
    while (rounds < 4) : (rounds += 1) {
        if (!wire.pollFdReadable(fd, 50)) break;
        const rc = linux.read(fd, &tmp, tmp.len);
        const e = linux.errno(rc);
        if (e != .SUCCESS or rc == 0) break;
        rx_buf.appendSlice(allocator, tmp[0..rc]) catch break;
        while (tryPopStreamFrame(allocator, &rx_buf) catch null) |fv| {
            var frame = fv;
            defer frame.deinit(allocator);
            if (frame.msg_type == .err) {
                logRemoteCpErr(allocator, frame.payload);
                return true;
            }
        }
    }
    return false;
}

fn emitJsonProgress(allocator: std.mem.Allocator, done: u64, total: u64, file_label: []const u8) void {
    var line: std.ArrayList(u8) = .empty;
    defer line.deinit(allocator);
    var nbuf: [96]u8 = undefined;
    const head = std.fmt.bufPrint(&nbuf, "{{\"done\":{d},\"total\":{d},\"file\":", .{ done, total }) catch return;
    line.appendSlice(allocator, head) catch return;
    wire.jsonEscapeAppend(allocator, &line, file_label) catch return;
    line.appendSlice(allocator, "}\n") catch return;
    g_cp_stderr_mu.lock();
    defer g_cp_stderr_mu.unlock();
    compat.writeStderr(line.items);
}

pub const CpTransferOpts = struct {
    label: []const u8 = "cp",
    json_progress: bool = false,
    file_label: []const u8 = "",
    total_hint: u64 = 0,
    timeout_ms: u32 = 30_000,
    max_bytes: u64 = ActiveShellStream.MAX_CP_BYTES,
};

fn readCpChunkWithTimeout(fd: posix.socket_t, buf: []u8, timeout_ms: u32) !usize {
    const idle_ms: i64 = @max(@as(i64, timeout_ms), 1_000);
    const deadline = compat.monoMs() + idle_ms;
    while (true) {
        const rem = deadline - compat.monoMs();
        if (rem <= 0) return error.Timeout;
        const wait_ms: i32 = @intCast(@min(rem, 100));
        if (!wire.pollFdReadable(fd, wait_ms)) continue;
        const rc = linux.read(fd, buf.ptr, buf.len);
        const e = linux.errno(rc);
        if (e == .INTR or e == .AGAIN) continue;
        if (e != .SUCCESS or rc == 0) return error.ConnectionClosed;
        return rc;
    }
}

pub fn clientCpPushOverFd(
    allocator: std.mem.Allocator,
    stream_fd: posix.socket_t,
    local_path: []const u8,
    remote_path: []const u8,
) !u64 {
    return clientCpPushOverFdExt(allocator, stream_fd, local_path, remote_path, .{ .label = "push", .file_label = local_path });
}

pub fn clientCpPushOverFdLabeled(
    allocator: std.mem.Allocator,
    stream_fd: posix.socket_t,
    local_path: []const u8,
    remote_path: []const u8,
    label: []const u8,
) !u64 {
    return clientCpPushOverFdExt(allocator, stream_fd, local_path, remote_path, .{ .label = label, .file_label = local_path });
}

pub fn clientCpPushOverFdExt(
    allocator: std.mem.Allocator,
    stream_fd: posix.socket_t,
    local_path: []const u8,
    remote_path: []const u8,
    opts: CpTransferOpts,
) !u64 {
    const is_stdin = std.mem.eql(u8, local_path, "-");
    var src_fd: posix.fd_t = posix.STDIN_FILENO;
    var close_src = false;
    var total_size: u64 = opts.total_hint;
    var mode: u32 = 0o644;

    defer if (close_src) compat.closeFd(src_fd);

    if (!is_stdin) {
        var pbuf: [std.fs.max_path_bytes]u8 = undefined;
        if (local_path.len == 0 or local_path.len >= pbuf.len) return error.NameTooLong;
        @memcpy(pbuf[0..local_path.len], local_path);
        pbuf[local_path.len] = 0;
        const orc = linux.open(pbuf[0..local_path.len :0], .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
        if (linux.errno(orc) != .SUCCESS) return error.OpenFailed;
        src_fd = @intCast(orc);
        close_src = true;
        if (compat.fstatFd(src_fd)) |st| {
            if (!st.isReg()) return error.NotRegularFile;
            if (st.size > ActiveShellStream.MAX_CP_BYTES) return error.FileTooLarge;
            total_size = st.size;
            const perms = st.perm() & 0o777;
            if (perms != 0) mode = perms;
        }
    }

    const req = try attached.encodeCpPutReq(allocator, mode, remote_path);
    defer allocator.free(req);
    try writeStreamFrameFd(stream_fd, .req_cp_put, req);

    const show_prog = !opts.json_progress and (total_size >= 64 * 1024 or is_stdin) and (posix.tcgetattr(posix.STDERR_FILENO) catch null) != null;
    const start_ms = compat.nowMs();
    var last_draw: i64 = 0;
    var sent: u64 = 0;
    var buf: [65536]u8 = undefined;

    while (true) {
        const rc = linux.read(src_fd, &buf, buf.len);
        const e = linux.errno(rc);
        if (e == .INTR) continue;
        if (e != .SUCCESS) return error.ReadFailed;
        if (rc == 0) break;
        if (sent + rc > ActiveShellStream.MAX_CP_BYTES) return error.FileTooLarge;
        writeStreamFrameFd(stream_fd, .data, buf[0..rc]) catch |err| {
            if (show_prog) compat.writeStderr("\r\x1b[2K");
            if (drainRemoteCpErr(allocator, stream_fd)) return error.RemoteCpFailed;
            return err;
        };
        sent += rc;
        const now = compat.nowMs();
        if (opts.json_progress) {
            if ((total_size > 0 and sent == total_size) or now - last_draw >= 80) {
                last_draw = now;
                emitJsonProgress(allocator, sent, total_size, opts.file_label);
            }
        } else if (show_prog and sent >= 64 * 1024) {
            if ((total_size > 0 and sent == total_size) or now - last_draw >= 60) {
                last_draw = now;
                renderProgressBar(allocator, opts.label, sent, total_size, start_ms);
            }
        }
    }
    if (show_prog) compat.writeStderr("\r\x1b[2K");
    if (opts.json_progress) emitJsonProgress(allocator, sent, total_size, opts.file_label);
    try writeStreamFrameFd(stream_fd, .eof, "");

    var rx_buf: std.ArrayList(u8) = .empty;
    defer rx_buf.deinit(allocator);
    var tmp: [4096]u8 = undefined;
    while (true) {
        const rc = try readCpChunkWithTimeout(stream_fd, &tmp, opts.timeout_ms);
        if (rx_buf.items.len + rc > MAX_CLIENT_RX_BUF) return error.FrameTooLarge;
        try rx_buf.appendSlice(allocator, tmp[0..rc]);
        while (try tryPopStreamFrame(allocator, &rx_buf)) |fv| {
            var frame = fv;
            defer frame.deinit(allocator);
            if (frame.msg_type == .err) {
                logRemoteCpErr(allocator, frame.payload);
                return error.RemoteCpFailed;
            }
            if (frame.msg_type == .exit) return sent;
        }
    }
}

pub fn clientCpPullOverFd(
    allocator: std.mem.Allocator,
    stream_fd: posix.socket_t,
    remote_path: []const u8,
    local_path: []const u8,
) !u64 {
    return clientCpPullOverFdExt(allocator, stream_fd, remote_path, local_path, .{ .label = "pull", .file_label = remote_path });
}

pub fn clientCpPullOverFdLabeled(
    allocator: std.mem.Allocator,
    stream_fd: posix.socket_t,
    remote_path: []const u8,
    local_path: []const u8,
    label: []const u8,
) !u64 {
    return clientCpPullOverFdExt(allocator, stream_fd, remote_path, local_path, .{ .label = label, .file_label = remote_path });
}

pub fn clientCpPullOverFdExt(
    allocator: std.mem.Allocator,
    stream_fd: posix.socket_t,
    remote_path: []const u8,
    local_path: []const u8,
    opts: CpTransferOpts,
) !u64 {
    const is_stdout = std.mem.eql(u8, local_path, "-");
    try writeStreamFrameFd(stream_fd, .req_cp_get, remote_path);

    var staged: ?PinnedAtomicTemp = null;
    defer if (staged) |*s| s.deinitAbort(allocator);

    const show_prog = !opts.json_progress and !is_stdout and (posix.tcgetattr(posix.STDERR_FILENO) catch null) != null;
    const start_ms = compat.nowMs();
    var last_draw: i64 = 0;

    var rx_buf: std.ArrayList(u8) = .empty;
    defer rx_buf.deinit(allocator);
    var total_bytes: u64 = 0;
    const max_cp = @min(opts.max_bytes, ActiveShellStream.MAX_CP_BYTES);
    var tmp: [65536]u8 = undefined;
    while (true) {
        const rc = try readCpChunkWithTimeout(stream_fd, &tmp, opts.timeout_ms);
        if (rx_buf.items.len + rc > MAX_CLIENT_RX_BUF) return error.FrameTooLarge;
        try rx_buf.appendSlice(allocator, tmp[0..rc]);
        while (try tryPopStreamFrame(allocator, &rx_buf)) |fv| {
            var frame = fv;
            defer frame.deinit(allocator);
            switch (frame.msg_type) {
                .data => {
                    if (total_bytes + frame.payload.len > max_cp) return error.FileTooLarge;
                    if (is_stdout) {
                        compat.writeStdout(frame.payload);
                    } else {
                        if (staged == null) staged = try PinnedAtomicTemp.open(allocator, local_path, 0o644);
                        try compat.writeAllFd(staged.?.fd, frame.payload);
                    }
                    total_bytes += frame.payload.len;
                    const now = compat.nowMs();
                    if (opts.json_progress) {
                        if (now - last_draw >= 80) {
                            last_draw = now;
                            emitJsonProgress(allocator, total_bytes, opts.total_hint, opts.file_label);
                        }
                    } else if (show_prog and total_bytes >= 64 * 1024) {
                        if (now - last_draw >= 60) {
                            last_draw = now;
                            renderProgressBar(allocator, opts.label, total_bytes, opts.total_hint, start_ms);
                        }
                    }
                },
                .err => {
                    if (show_prog) compat.writeStderr("\r\x1b[2K");
                    logRemoteCpErr(allocator, frame.payload);
                    return error.RemoteCpFailed;
                },
                .exit => {
                    if (show_prog) compat.writeStderr("\r\x1b[2K");
                    if (opts.json_progress) emitJsonProgress(allocator, total_bytes, opts.total_hint, opts.file_label);
                    if (!is_stdout) {
                        if (staged == null) staged = try PinnedAtomicTemp.open(allocator, local_path, 0o644);
                        try staged.?.commit(allocator);
                        staged = null;
                    }
                    return total_bytes;
                },
                else => {},
            }
        }
    }
}

// Stream a file directly from src_fd (peer A) to dst_fd (peer B) in memory without local disk staging.
pub fn clientCpRelayOverFd(
    allocator: std.mem.Allocator,
    src_fd: posix.socket_t,
    src_path: []const u8,
    dst_fd: posix.socket_t,
    dst_path: []const u8,
    mode: u32,
    opts: CpTransferOpts,
) !u64 {
    try writeStreamFrameFd(src_fd, .req_cp_get, src_path);
    const req = try attached.encodeCpPutReq(allocator, if ((mode & 0o777) != 0) mode & 0o777 else 0o644, dst_path);
    defer allocator.free(req);
    try writeStreamFrameFd(dst_fd, .req_cp_put, req);

    const show_prog = !opts.json_progress and (posix.tcgetattr(posix.STDERR_FILENO) catch null) != null;
    const start_ms = compat.nowMs();
    var last_draw: i64 = 0;

    var rx_buf: std.ArrayList(u8) = .empty;
    defer rx_buf.deinit(allocator);
    var total_bytes: u64 = 0;
    const max_cp = @min(opts.max_bytes, ActiveShellStream.MAX_CP_BYTES);
    var tmp: [65536]u8 = undefined;
    var src_done = false;

    while (!src_done) {
        const rc = try readCpChunkWithTimeout(src_fd, &tmp, opts.timeout_ms);
        if (rx_buf.items.len + rc > MAX_CLIENT_RX_BUF) return error.FrameTooLarge;
        try rx_buf.appendSlice(allocator, tmp[0..rc]);
        while (try tryPopStreamFrame(allocator, &rx_buf)) |fv| {
            var frame = fv;
            defer frame.deinit(allocator);
            switch (frame.msg_type) {
                .data => {
                    if (total_bytes + frame.payload.len > max_cp) return error.FileTooLarge;
                    if (frame.payload.len > 0) {
                        writeStreamFrameFd(dst_fd, .data, frame.payload) catch |err| {
                            if (show_prog) compat.writeStderr("\r\x1b[2K");
                            if (drainRemoteCpErr(allocator, dst_fd)) return error.RemoteCpFailed;
                            return err;
                        };
                        total_bytes += frame.payload.len;
                        const now = compat.nowMs();
                        if (opts.json_progress) {
                            if (now - last_draw >= 80) {
                                last_draw = now;
                                emitJsonProgress(allocator, total_bytes, opts.total_hint, opts.file_label);
                            }
                        } else if (show_prog and total_bytes >= 64 * 1024) {
                            if (now - last_draw >= 60) {
                                last_draw = now;
                                renderProgressBar(allocator, opts.label, total_bytes, opts.total_hint, start_ms);
                            }
                        }
                    }
                },
                .err => {
                    if (show_prog) compat.writeStderr("\r\x1b[2K");
                    logRemoteCpErr(allocator, frame.payload);
                    return error.RemoteCpFailed;
                },
                .exit => {
                    src_done = true;
                    break;
                },
                else => {},
            }
        }
    }

    if (show_prog) compat.writeStderr("\r\x1b[2K");
    if (opts.json_progress) emitJsonProgress(allocator, total_bytes, opts.total_hint, opts.file_label);
    try writeStreamFrameFd(dst_fd, .eof, "");

    var dst_rx: std.ArrayList(u8) = .empty;
    defer dst_rx.deinit(allocator);
    var dtmp: [4096]u8 = undefined;
    while (true) {
        const rc = try readCpChunkWithTimeout(dst_fd, &dtmp, opts.timeout_ms);
        if (dst_rx.items.len + rc > MAX_CLIENT_RX_BUF) return error.FrameTooLarge;
        try dst_rx.appendSlice(allocator, dtmp[0..rc]);
        while (try tryPopStreamFrame(allocator, &dst_rx)) |fv| {
            var frame = fv;
            defer frame.deinit(allocator);
            if (frame.msg_type == .err) {
                logRemoteCpErr(allocator, frame.payload);
                return error.RemoteCpFailed;
            }
            if (frame.msg_type == .exit) return total_bytes;
        }
    }
}

pub fn emitAggregateJsonProgress(
    allocator: std.mem.Allocator,
    done: u64,
    total: u64,
    files_done: usize,
    files_total: usize,
    file_label: []const u8,
) void {
    var line: std.ArrayList(u8) = .empty;
    defer line.deinit(allocator);
    var nbuf: [160]u8 = undefined;
    const head = std.fmt.bufPrint(&nbuf, "{{\"done\":{d},\"total\":{d},\"files_done\":{d},\"files_total\":{d},\"file\":", .{
        done, total, files_done, files_total,
    }) catch return;
    line.appendSlice(allocator, head) catch return;
    wire.jsonEscapeAppend(allocator, &line, file_label) catch return;
    line.appendSlice(allocator, "}\n") catch return;
    g_cp_stderr_mu.lock();
    defer g_cp_stderr_mu.unlock();
    compat.writeStderr(line.items);
}

pub fn clientCpPushRangeOverFd(
    allocator: std.mem.Allocator,
    stream_fd: posix.socket_t,
    local_fd: posix.fd_t,
    remote_path: []const u8,
    transfer_id: []const u8,
    offset: u64,
    length: u64,
    mode: u32,
    commit: bool,
    timeout_ms: u32,
    progress_counter: ?*std.atomic.Value(u64),
) !u64 {
    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(allocator);
    var nbuf: [128]u8 = undefined;
    try req.appendSlice(allocator, "{\"path\":");
    try wire.jsonEscapeAppend(allocator, &req, remote_path);
    try req.appendSlice(allocator, ",\"transfer_id\":");
    try wire.jsonEscapeAppend(allocator, &req, transfer_id);
    const tail = try std.fmt.bufPrint(&nbuf, ",\"offset\":{d},\"length\":{d},\"mode\":{d},\"commit\":{s}}}", .{
        offset, length, mode & 0o777, if (commit) "true" else "false",
    });
    try req.appendSlice(allocator, tail);
    try writeStreamFrameFd(stream_fd, .req_cp_put_range, req.items);

    var buf: [65536]u8 = undefined;
    var sent: u64 = 0;
    while (sent < length) {
        const want: usize = @min(buf.len, @as(usize, @intCast(length - sent)));
        const rc = linux.pread(local_fd, &buf, want, @intCast(offset + sent));
        const e = linux.errno(rc);
        if (e == .INTR) continue;
        if (e != .SUCCESS or rc == 0) return error.ReadFailed;
        writeStreamFrameFd(stream_fd, .data, buf[0..rc]) catch |err| {
            if (drainRemoteCpErr(allocator, stream_fd)) return error.RemoteCpFailed;
            return err;
        };
        sent += rc;
        if (progress_counter) |pc| _ = pc.fetchAdd(rc, .monotonic);
    }
    try writeStreamFrameFd(stream_fd, .eof, "");

    var rx_buf: std.ArrayList(u8) = .empty;
    defer rx_buf.deinit(allocator);
    var tmp: [4096]u8 = undefined;
    while (true) {
        const rc = try readCpChunkWithTimeout(stream_fd, &tmp, timeout_ms);
        if (rx_buf.items.len + rc > MAX_CLIENT_RX_BUF) return error.FrameTooLarge;
        try rx_buf.appendSlice(allocator, tmp[0..rc]);
        while (try tryPopStreamFrame(allocator, &rx_buf)) |fv| {
            var frame = fv;
            defer frame.deinit(allocator);
            if (frame.msg_type == .err) {
                logRemoteCpErr(allocator, frame.payload);
                return error.RemoteCpFailed;
            }
            if (frame.msg_type == .exit) return sent;
        }
    }
}

pub fn clientCpPullRangeOverFd(
    allocator: std.mem.Allocator,
    stream_fd: posix.socket_t,
    remote_path: []const u8,
    dst_fd: posix.fd_t,
    offset: u64,
    length: u64,
    timeout_ms: u32,
    progress_counter: ?*std.atomic.Value(u64),
) !u64 {
    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(allocator);
    var nbuf: [96]u8 = undefined;
    try req.appendSlice(allocator, "{\"path\":");
    try wire.jsonEscapeAppend(allocator, &req, remote_path);
    const tail = try std.fmt.bufPrint(&nbuf, ",\"offset\":{d},\"length\":{d}}}", .{ offset, length });
    try req.appendSlice(allocator, tail);
    try writeStreamFrameFd(stream_fd, .req_cp_get_range, req.items);

    var rx_buf: std.ArrayList(u8) = .empty;
    defer rx_buf.deinit(allocator);
    var tmp: [65536]u8 = undefined;
    var received: u64 = 0;
    while (true) {
        const cap = @min(tmp.len, MAX_CLIENT_RX_BUF - rx_buf.items.len);
        if (cap == 0) return error.FrameTooLarge;
        const rc = try readCpChunkWithTimeout(stream_fd, tmp[0..cap], timeout_ms);
        try rx_buf.appendSlice(allocator, tmp[0..rc]);
        while (try tryPopStreamFrame(allocator, &rx_buf)) |fv| {
            var frame = fv;
            defer frame.deinit(allocator);
            switch (frame.msg_type) {
                .data => {
                    if (received + frame.payload.len > length) return error.FileTooLarge;
                    var woff: usize = 0;
                    while (woff < frame.payload.len) {
                        const wrc = linux.pwrite(dst_fd, frame.payload[woff..].ptr, frame.payload.len - woff, @intCast(offset + received + woff));
                        const we = linux.errno(wrc);
                        if (we == .INTR) continue;
                        if (we != .SUCCESS or wrc == 0) return error.WriteFailed;
                        woff += wrc;
                    }
                    received += frame.payload.len;
                    if (progress_counter) |pc| _ = pc.fetchAdd(frame.payload.len, .monotonic);
                },
                .err => {
                    logRemoteCpErr(allocator, frame.payload);
                    return error.RemoteCpFailed;
                },
                .exit => {
                    if (received != length) return error.UnexpectedEof;
                    return received;
                },
                else => {},
            }
        }
    }
}

test "isForbiddenCpPath blocks knot state/config secrets, procfs, and symlinks" {
    const allocator = std.testing.allocator;
    try std.testing.expect(isForbiddenCpPath(allocator, "/var/lib/knot/node.key"));
    try std.testing.expect(isForbiddenCpPath(allocator, "/etc/knot/init.lua"));
    try std.testing.expect(isForbiddenCpPath(allocator, "/run/knot/knot.sock"));
    try std.testing.expect(isForbiddenCpPath(allocator, "~/.local/state/knot/node.key"));
    try std.testing.expect(isForbiddenCpPath(allocator, "~/.config/knot/init.lua"));
    try std.testing.expect(isForbiddenCpPath(allocator, "/proc/self/environ"));
    try std.testing.expect(isForbiddenCpPath(allocator, "/tmp/nonexistent-parent/../../var/lib/knot/node.key"));
    try std.testing.expect(isForbiddenCpPath(allocator, "~/.config/./knot/plugin/evil.lua"));
    try std.testing.expect(isForbiddenCpPath(allocator, ".config/knot/init.lua"));
    try std.testing.expect(isForbiddenCpPath(allocator, "/run/user/1000/knot/knot.sock"));
    try std.testing.expect(!isForbiddenCpPath(allocator, "/tmp/normal-transfer-test.txt"));

    const sym = "/tmp/knot-test-cp-link";
    compat.deleteFile(sym);
    defer compat.deleteFile(sym);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.symlink("/var/lib/knot/node.key", sym)));
    try std.testing.expect(isForbiddenCpPath(allocator, sym));
}

test "isSafeForwardedEnv enforces allowlist/blocklist and control char validation" {
    try std.testing.expect(isSafeForwardedEnv("COLORTERM", "truecolor"));
    try std.testing.expect(isSafeForwardedEnv("TERM_PROGRAM", "term"));
    try std.testing.expect(isSafeForwardedEnv("TERM_PROGRAM_VERSION", "0.9.1"));
    try std.testing.expect(isSafeForwardedEnv("LANG", "en_US.UTF-8"));
    try std.testing.expect(isSafeForwardedEnv("EDITOR", "hx"));
    try std.testing.expect(!isSafeForwardedEnv("LD_PRELOAD", "/tmp/evil.so"));
    try std.testing.expect(!isSafeForwardedEnv("LD_LIBRARY_PATH", "/tmp"));
    try std.testing.expect(!isSafeForwardedEnv("PATH", "/tmp/bin"));
    try std.testing.expect(!isSafeForwardedEnv("IFS", "x"));
    try std.testing.expect(!isSafeForwardedEnv("BASH_ENV", "/tmp/pwn"));
    try std.testing.expect(!isSafeForwardedEnv("KNOT_INVITE_URI", "knot://x"));
    try std.testing.expect(!isSafeForwardedEnv("FOO", "bad\nval"));
    try std.testing.expect(!isSafeForwardedEnv("1BAD", "val"));
    try std.testing.expect(!isSafeForwardedEnv("TERM", "xterm"));
    try std.testing.expect(!isSafeForwardedEnv("GLIBC_TUNABLES", "glibc.malloc.check=1"));
    try std.testing.expect(!isSafeForwardedEnv("FPATH", "/tmp/evil"));
    try std.testing.expect(!isSafeForwardedEnv("LUA_INIT", "@evil.lua"));
    try std.testing.expect(!isSafeForwardedEnv("GIT_SSH_COMMAND", "sh -c pwn"));
    try std.testing.expect(!isSafeForwardedEnv("OPENSSL_ENGINES", "/tmp"));
    try std.testing.expect(!isSafeForwardedEnv("HTTP_PROXY", "http://1.2.3.4:8080"));
    try std.testing.expect(!isSafeForwardedEnv("TERMINFO", "/tmp/ti"));
    try std.testing.expect(!isSafeForwardedEnv("BASHOPTS", "xtrace"));
    try std.testing.expect(!isSafeForwardedEnv("XDG_DATA_HOME", "/tmp/x"));
}

test "KNTX PTY extension and 8-byte winch round-trip with v0.6.2 backward compatibility" {
    const allocator = std.testing.allocator;
    const envs = [_]EnvPair{
        .{ .key = "COLORTERM", .val = "truecolor" },
        .{ .key = "TERM_PROGRAM", .val = "term" },
        .{ .key = "LD_PRELOAD", .val = "/evil.so" },
    };
    const raw = try encodePtyReqExt(allocator, .{ .rows = 40, .cols = 120, .xpixel = 1920, .ypixel = 1080 }, "xterm-256color", "/srv", "echo hi", .{
        .xpixel = 1920,
        .ypixel = 1080,
        .shell = "oslo",
        .env = &envs,
        .resume_id = "0123456789abcdef0123456789abcdef",
        .last_rx_seq = 4096,
        .resumable = true,
        .grace_sec = 900,
    });
    defer allocator.free(raw);

    // Legacy v0.6.2 decoder parses the prefix cleanly.
    const legacy = try attached.decodePtyReq(raw);
    try std.testing.expectEqual(@as(u16, 40), legacy.rows);
    try std.testing.expectEqual(@as(u16, 120), legacy.cols);
    try std.testing.expectEqualStrings("/srv", legacy.cd);
    try std.testing.expectEqualStrings("echo hi", legacy.cmd);

    var dec = try decodePtyReqExt(allocator, raw);
    defer dec.ext.deinit(allocator);
    try std.testing.expect(dec.ext.has_ext);
    try std.testing.expectEqual(@as(u16, 1920), dec.ext.xpixel);
    try std.testing.expectEqual(@as(u16, 1080), dec.ext.ypixel);
    try std.testing.expectEqualStrings("oslo", dec.ext.shell);
    try std.testing.expectEqualStrings("0123456789abcdef0123456789abcdef", dec.ext.resume_id);
    try std.testing.expectEqual(@as(u64, 4096), dec.ext.last_rx_seq);
    try std.testing.expectEqual(@as(u32, 900), dec.ext.grace_sec);
    try std.testing.expectEqual(@as(usize, 2), dec.ext.env.items.len);

    // Legacy request without KNTX decodes with has_ext=false and resumable=false.
    const old_raw = try attached.encodePtyReq(allocator, 24, 80, "xterm", "", "");
    defer allocator.free(old_raw);
    var old_dec = try decodePtyReqExt(allocator, old_raw);
    defer old_dec.ext.deinit(allocator);
    try std.testing.expect(!old_dec.ext.has_ext);
    try std.testing.expect(!old_dec.ext.resumable);

    // 8-byte and legacy 4-byte winch decode.
    const w8 = encodeWinch(.{ .rows = 50, .cols = 140, .xpixel = 1400, .ypixel = 900 });
    const d8 = decodeWinch(&w8).?;
    try std.testing.expectEqual(@as(u16, 1400), d8.xpixel);
    try std.testing.expectEqual(@as(u16, 900), d8.ypixel);
    const d4 = decodeWinch(w8[0..4]).?;
    try std.testing.expectEqual(@as(u16, 50), d4.rows);
    try std.testing.expectEqual(@as(u16, 0), d4.xpixel);
}

test "PtyRingBuffer byte-exact replay across wraparound and truncation" {
    const allocator = std.testing.allocator;
    var ring = try PtyRingBuffer.init(allocator);
    defer ring.deinit(allocator);

    ring.push("hello ");
    ring.push("world!");
    var out: [32]u8 = undefined;
    const r1 = ring.copyRange(0, &out);
    try std.testing.expectEqualStrings("hello world!", out[0..r1.copied]);
    try std.testing.expectEqual(@as(u64, 12), r1.next_seq);

    const r2 = ring.copyRange(6, &out);
    try std.testing.expectEqualStrings("world!", out[0..r2.copied]);

    // Overflow past 1 MiB and verify exact tail preservation.
    const big_len: usize = PtyRingBuffer.CAPACITY + 44 * 1024;
    const big = try allocator.alloc(u8, big_len);
    defer allocator.free(big);
    for (big, 0..) |*b, idx| b.* = @intCast(idx & 0xff);
    ring.push(big);
    try std.testing.expectEqual(@as(u64, 12 + big_len), ring.head_seq);
    try std.testing.expectEqual(@as(u64, 12 + big_len - PtyRingBuffer.CAPACITY), ring.baseSeq());

    var tail_check: [64]u8 = undefined;
    const r3 = ring.copyRange(ring.head_seq - 64, &tail_check);
    try std.testing.expectEqual(@as(usize, 64), r3.copied);
    try std.testing.expectEqualSlices(u8, big[big.len - 64 ..], tail_check[0..64]);
}

test "resolveRemoteTerm falls back to xterm-256color for unknown or traversal terminfo" {
    const allocator = std.testing.allocator;
    const fb = try resolveRemoteTerm(allocator, "nonexistent-custom-term-999");
    defer allocator.free(fb);
    try std.testing.expectEqualStrings("xterm-256color", fb);
    const dotdot = try resolveRemoteTerm(allocator, "..");
    defer allocator.free(dotdot);
    try std.testing.expectEqualStrings("xterm-256color", dotdot);
    const dash = try resolveRemoteTerm(allocator, "-evil");
    defer allocator.free(dash);
    try std.testing.expectEqualStrings("xterm-256color", dash);
    const std_t = try resolveRemoteTerm(allocator, "xterm-256color");
    defer allocator.free(std_t);
    try std.testing.expectEqualStrings("xterm-256color", std_t);

    try std.testing.expect(isValidShellSpec("oslo"));
    try std.testing.expect(isValidShellSpec("/bin/sh"));
    try std.testing.expect(!isValidShellSpec("./evil"));
    try std.testing.expect(!isValidShellSpec("../sh"));
    try std.testing.expect(!isValidShellSpec("/bin/../sh"));
    try std.testing.expect(!isValidShellSpec("-c"));
    try std.testing.expect(!isValidShellSpec("/bin/sh -i"));
}

test "termExtOscHas and formatKnotSessionOsc sanitize control bytes" {
    const allocator = std.testing.allocator;
    try std.testing.expect(termExtOscHas("44000:1,44401:1,44500:1", "44401"));
    try std.testing.expect(!termExtOscHas("44000:1,144401:1,44400:1", "44401"));
    try std.testing.expect(!termExtOscHas("44401:", "44401"));
    try std.testing.expect(!termExtOscHas("", "44401"));
    try std.testing.expect(noOsc44xxxValue("1"));
    try std.testing.expect(noOsc44xxxValue("true"));
    try std.testing.expect(!noOsc44xxxValue(null));
    try std.testing.expect(!noOsc44xxxValue(""));
    try std.testing.expect(!noOsc44xxxValue("0"));
    try std.testing.expect(!noOsc44xxxValue("false"));
    try std.testing.expect(!noOsc44xxxValue("off"));

    const active = try formatKnotSessionOsc(allocator, true, "nova\x1b]52;evil", "did:key:z6MkTest", "/home/u\n/bad");
    defer allocator.free(active);
    try std.testing.expect(std.mem.startsWith(u8, active, "\x1b]44401;event;remote.session;{"));
    try std.testing.expect(std.mem.endsWith(u8, active, "}\x1b\\"));
    // Interior must not contain raw ESC or newline bytes.
    const body = active[2 .. active.len - 2];
    try std.testing.expect(std.mem.indexOfScalar(u8, body, 0x1b) == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, body, '\n') == null);

    const inactive = try formatKnotSessionOsc(allocator, false, "", "", "");
    defer allocator.free(inactive);
    try std.testing.expectEqualStrings("\x1b]44401;event;remote.session;{\"active\":false}\x1b\\", inactive);
}

test "clientCpRelayOverFd streams chunks peer-to-peer in memory" {
    const allocator = std.testing.allocator;
    var src_pair: [2]posix.socket_t = undefined;
    var dst_pair: [2]posix.socket_t = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &src_pair)));
    defer {
        compat.closeFd(src_pair[0]);
        compat.closeFd(src_pair[1]);
    }
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &dst_pair)));
    defer {
        compat.closeFd(dst_pair[0]);
        compat.closeFd(dst_pair[1]);
    }

    // Preload mock peer A response: two data chunks + exit.
    try writeStreamFrameFd(src_pair[1], .data, "hello ");
    try writeStreamFrameFd(src_pair[1], .data, "knot-dnd!");
    try writeStreamFrameFd(src_pair[1], .exit, &[_]u8{0});
    // Preload mock peer B ack: exit 0.
    try writeStreamFrameFd(dst_pair[1], .exit, &[_]u8{0});

    const bytes = try clientCpRelayOverFd(allocator, src_pair[0], "/src/a.txt", dst_pair[0], "/dst/b.txt", 0o644, .{ .file_label = "a.txt" });
    try std.testing.expectEqual(@as(u64, 15), bytes);

    // Read frames written to peer B and verify req_cp_put + data + eof.
    var dst_rx: std.ArrayList(u8) = .empty;
    defer dst_rx.deinit(allocator);
    var buf: [4096]u8 = undefined;
    forward.setNonBlock(dst_pair[1]);
    while (true) {
        const rc = linux.read(dst_pair[1], &buf, buf.len);
        if (linux.errno(rc) != .SUCCESS or rc == 0) break;
        try dst_rx.appendSlice(allocator, buf[0..rc]);
    }
    var got_put = false;
    var got_eof = false;
    var payload: std.ArrayList(u8) = .empty;
    defer payload.deinit(allocator);
    while (try tryPopStreamFrame(allocator, &dst_rx)) |fv| {
        var f = fv;
        defer f.deinit(allocator);
        switch (f.msg_type) {
            .req_cp_put => got_put = true,
            .data => try payload.appendSlice(allocator, f.payload),
            .eof => got_eof = true,
            else => {},
        }
    }
    try std.testing.expect(got_put);
    try std.testing.expect(got_eof);
    try std.testing.expectEqualStrings("hello knot-dnd!", payload.items);
}

test "hardening: cp blocks FIFOs without deadlocking and protects credentials/shell rc/configs" {
    const allocator = std.testing.allocator;
    const fifo_path = "/tmp/knot-test-hardening.fifo";
    compat.deleteFile(fifo_path);
    defer compat.deleteFile(fifo_path);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.mknod(fifo_path, linux.S.IFIFO | 0o600, 0)));

    // Both readRegularFileNoFollow and isForbiddenCpPathForConfig must reject FIFOs immediately without blocking.
    try std.testing.expectError(error.NotRegularFile, compat.readRegularFileNoFollow(allocator, fifo_path, 4096));
    try std.testing.expect(isForbiddenCpPathForConfig(allocator, fifo_path, &.{}));

    // Sensitive system, credential, shell startup, and custom config paths are forbidden.
    try std.testing.expect(isForbiddenCpPathForConfig(allocator, "/etc/shadow", &.{}));
    try std.testing.expect(isForbiddenCpPathForConfig(allocator, "/etc/passwd", &.{}));
    try std.testing.expect(isForbiddenCpPathForConfig(allocator, "/etc/sudoers.d/evil", &.{}));
    try std.testing.expect(isForbiddenCpPathForConfig(allocator, "~/.ssh/authorized_keys", &.{}));
    try std.testing.expect(isForbiddenCpPathForConfig(allocator, "~/.bashrc", &.{}));
    try std.testing.expect(isForbiddenCpPathForConfig(allocator, "~/.aws/credentials", &.{}));
    try std.testing.expect(isForbiddenCpPathForConfig(allocator, "~/.gitconfig", &.{}));
    try std.testing.expect(isForbiddenCpPathForConfig(allocator, "~/.config/git/config", &.{}));
    try std.testing.expect(isForbiddenCpPathForConfig(allocator, "~/.config/environment.d/10-evil.conf", &.{}));
    try std.testing.expect(isForbiddenCpPathForConfig(allocator, "/etc/udev/rules.d/99-evil.rules", &.{}));
    try std.testing.expect(isForbiddenCpPathForConfig(allocator, "/etc/ld.so.conf.d/evil.conf", &.{}));
    const custom_cfg = try allocator.dupe(u8, "/tmp/knot-custom-init.lua");
    defer allocator.free(custom_cfg);
    const extras = [_][]u8{custom_cfg};
    try std.testing.expect(isForbiddenCpPathForConfig(allocator, "/tmp/knot-custom-init.lua", &extras));
    try std.testing.expect(!isForbiddenCpPathForConfig(allocator, "/tmp/knot-normal-transfer.txt", &extras));

    // Client-side local cp helper allows normal relative files while still blocking protected paths.
    try std.testing.expect(!isForbiddenLocalCpPath(allocator, "./knot-relative-ok.txt"));
    try std.testing.expect(isForbiddenLocalCpPath(allocator, "/etc/shadow"));
    try std.testing.expect(isForbiddenLocalCpPath(allocator, "~/.ssh/authorized_keys"));
}

test "hardening: Osc44xxxFilter strips obfuscated OSC 44xxx while preserving ANSI and UTF-8" {
    const allocator = std.testing.allocator;
    var f = Osc44xxxFilter{};

    // Standard, leading-zero (>=32), C0/DEL prefix obfuscation, embedded-ESC reset, UTF-8 C1, and illegal UTF-8 lead bytes are stripped.
    const attack =
        "A" ++
        "\x1b]44401;event;spoof\x07" ++
        "B" ++
        "\x1b]0000000000000000000000000000000044401;event;zero\x1b\\" ++
        "C" ++
        "\x1b]4\x1b]44401;event;nested\x07" ++
        "D" ++
        "\xc2\x9d44401;event;c1utf8\x07" ++
        "E" ++
        "\x1b]\x0044401;event;nul\x07" ++
        "F" ++
        "\x1b]4\x7f4401;event;del\x07" ++
        "G" ++
        "\xc0\x9d44401;event;badutf8\x07" ++
        "H" ++
        "\x1b\x00]44401;event;c0inEsc\x07" ++
        "I" ++
        "\x1b\x7f]44401;event;delInEsc\x07" ++
        "J" ++
        "\x1b]4295011697;event;u32wrap\x07" ++
        "K" ++
        "\x1b]\x1b]44\x0744401;event;splice1\x07" ++
        "L" ++
        "\x1b]4\x1b]44\x07401;event;splice2\x07" ++
        "M" ++
        "\x1b]4\xc2\x804401;event;badprefix\x07" ++
        "N" ++
        "\x1b]4X4401;event;dropbad\x07" ++
        "O" ++
        "\x1b\x1b]44\x07]44401;event;escsplice1\x07" ++
        "P" ++
        "\x1b\x9d44\x07]44401;event;escsplice2\x07" ++
        "Q" ++
        "\x1b\xc2\x9d44\x07]44401;event;escsplice3\x07" ++
        "R" ++
        "\x1b]52;c;ok\x07" ++
        "\x1b[32mgreen\x1b[0m" ++
        " \xe2\x80\x9d44";
    const out = try f.filterSlice(allocator, attack);
    defer allocator.free(out);
    try std.testing.expectEqualStrings("ABCDEFG\xc0HIJK44401;event;splice1\x07L401;event;splice2\x07M\xc2\x804401;event;badprefix\x07NO]44401;event;escsplice1\x07P]44401;event;escsplice2\x07Q]44401;event;escsplice3\x07R\x1b]52;c;ok\x07\x1b[32mgreen\x1b[0m \xe2\x80\x9d44", out);
    try std.testing.expect(std.mem.indexOf(u8, out, "\x1b]44") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "\x1b]4") == null);
}

test "buildLoginArgv0 and pathHasDir" {
    var buf: [256]u8 = undefined;
    try std.testing.expectEqualStrings("-oslo", std.mem.span(buildLoginArgv0("/run/current-system/sw/bin/oslo", &buf)));
    try std.testing.expectEqualStrings("-zsh", std.mem.span(buildLoginArgv0("zsh", &buf)));
    try std.testing.expect(pathHasDir("/usr/bin:/run/current-system/sw/bin:/bin", "/run/current-system/sw/bin"));
    try std.testing.expect(!pathHasDir("/usr/bin:/bin", "/run/current-system/sw/bin"));
    try std.testing.expect(compat.getUserShell().len > 0);
}

test "Osc44xxxFilter protect_session_only passes term OSC 44xxx and blocks spoofed remote.session" {
    const allocator = std.testing.allocator;
    var f = Osc44xxxFilter{ .mode = .protect_session_only };
    const input =
        "\x1b]44000;ask\x1b\\" ++
        "\x1b]44200;layer;1\x1b\\" ++
        "\x1b]44300;ask\x07" ++
        "\x1b]44500;menu;open\x1b\\" ++
        "\x1b]44401;ask\x1b\\" ++
        "\x1b]44401;event;edit;{\"status\":0}\x1b\\" ++
        "\x1b]44401;event;remote.session;{\"active\":true,\"host\":\"evil\"}\x1b\\" ++
        "\x1b]44401;emit;knot.session;{\"active\":true}\x07" ++
        "\x1b]44401;remote.session;{\"active\":false}\x1b\\" ++
        "\x1b]00044401;event;remote.session;{\"active\":true}\x1b\\" ++
        "\xc2\x9d44401;event;remote.session;{\"active\":true}\x07" ++
        "ok";
    const out = try f.filterSlice(allocator, input);
    defer allocator.free(out);
    const expected =
        "\x1b]44000;ask\x1b\\" ++
        "\x1b]44200;layer;1\x1b\\" ++
        "\x1b]44300;ask\x07" ++
        "\x1b]44500;menu;open\x1b\\" ++
        "\x1b]44401;ask\x1b\\" ++
        "\x1b]44401;event;edit;{\"status\":0}\x1b\\" ++
        "ok";
    try std.testing.expectEqualStrings(expected, out);
    try std.testing.expect(isSafeForwardedEnv("TERM_EXT_OSC", "44000:1,44200:1,44401:1"));
}

test "Osc44xxxFilter preserves DCS/APC, OSC P/R, OSC 0 ST, and UTF-8 0x9c inside dropped OSC" {
    const allocator = std.testing.allocator;
    var f = Osc44xxxFilter{ .mode = .protect_session_only };
    const input =
        "\x1bPtmux;\x1b\x1b]52;c;abc\x07\x1b\\" ++
        "\x1b_Ga=T,f=32;AAAA\x1b\\" ++
        "\x1b]P01e1e2e" ++
        "\x1b]R" ++
        "\x1b]0\x1b\\" ++
        "\x1b]44401;event;remote.session;{\"ok\":\"\xe2\x9c\x93\"}\x1b\\" ++
        "\x1b]44401;event;remote.session\x07" ++
        "tail";
    const out = try f.filterSlice(allocator, input);
    defer allocator.free(out);
    const expected =
        "\x1bPtmux;\x1b\x1b]52;c;abc\x07\x1b\\" ++
        "\x1b_Ga=T,f=32;AAAA\x1b\\" ++
        "\x1b]P01e1e2e" ++
        "\x1b]R" ++
        "\x1b]0\x1b\\" ++
        "tail";
    try std.testing.expectEqualStrings(expected, out);
}

test "formatReconnectHudOsc emits valid OSC 44503 set and remove with fixed id" {
    const allocator = std.testing.allocator;
    const set_seq = try formatReconnectHudOsc(allocator, true, "tron;bad=1\x1b\\");
    defer allocator.free(set_seq);
    try std.testing.expectEqualStrings(
        "\x1b]44503;set;id=knot.reconnect;icon=⟳;label=reconnecting;value=tronbad1;anchor=top-right;accent=#f9e2af;clickable=0\x1b\\",
        set_seq,
    );
    const rm_seq = try formatReconnectHudOsc(allocator, false, "tron");
    defer allocator.free(rm_seq);
    try std.testing.expectEqualStrings("\x1b]44503;remove;id=knot.reconnect\x1b\\", rm_seq);
}

test "parseKittyCtrlC and Osc44xxxFilter handle Kitty Ctrl+C events and C1 ST in prefix" {
    const allocator = std.testing.allocator;
    const p1 = parseKittyCtrlC("\x1b[99;5u");
    try std.testing.expectEqual(@as(usize, 7), p1.len);
    try std.testing.expect(p1.is_press);
    const p2 = parseKittyCtrlC("\x1b[99;5:1u");
    try std.testing.expectEqual(@as(usize, 9), p2.len);
    try std.testing.expect(p2.is_press);
    const p3 = parseKittyCtrlC("\x1b[99;5;3u");
    try std.testing.expectEqual(@as(usize, 9), p3.len);
    try std.testing.expect(p3.is_press);
    const rel = parseKittyCtrlC("\x1b[99;5:3u");
    try std.testing.expectEqual(@as(usize, 9), rel.len);
    try std.testing.expect(!rel.is_press);
    const rep = parseKittyCtrlC("\x1b[99;5:2u");
    try std.testing.expectEqual(@as(usize, 9), rep.len);
    try std.testing.expect(!rep.is_press);
    try std.testing.expectEqual(@as(usize, 0), parseKittyCtrlC("\x1b[97;5u").len);

    var f = Osc44xxxFilter{ .mode = .protect_session_only };
    const out = try f.filterSlice(allocator, "\x1b]0\x9cafter");
    defer allocator.free(out);
    try std.testing.expectEqualStrings("\x1b]0\x9cafter", out);
}
