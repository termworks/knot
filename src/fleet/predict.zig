const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;
const compat = @import("../core/compat.zig");

pub const FLAG_ICANON: u8 = 0x01;
pub const FLAG_ECHO: u8 = 0x02;
pub const FLAG_ISIG: u8 = 0x04;

pub const PredictMode = enum {
    adaptive,
    always,
    never,

    pub fn parse(s: []const u8) PredictMode {
        if (std.ascii.eqlIgnoreCase(s, "always") or std.ascii.eqlIgnoreCase(s, "on")) return .always;
        if (std.ascii.eqlIgnoreCase(s, "never") or std.ascii.eqlIgnoreCase(s, "off")) return .never;
        return .adaptive;
    }
};

/// Query live PTY termios flags (ICANON, ECHO, ISIG) to gate speculative local echo safely.
pub fn pollTtyFlags(master_fd: posix.fd_t) u8 {
    if (master_fd < 0) return 0;
    var t: linux.termios = std.mem.zeroes(linux.termios);
    const rc = linux.ioctl(master_fd, linux.T.CGETS, @intFromPtr(&t));
    if (linux.errno(rc) != .SUCCESS) return 0;
    var flags: u8 = 0;
    if (t.lflag.ICANON) flags |= FLAG_ICANON;
    if (t.lflag.ECHO) flags |= FLAG_ECHO;
    if (t.lflag.ISIG) flags |= FLAG_ISIG;
    return flags;
}

/// Termios-gated speculative local echo engine supporting ./term OSC 44200 overlay and inline fallback.
pub const LocalEchoEngine = struct {
    pub const MAX_PENDING: usize = 64;
    pub const ADAPTIVE_RTT_MS: u32 = 50;

    const EscState = enum { normal, esc, csi, ss3, osc, osc_esc, dcs, dcs_esc };

    mode: PredictMode = .adaptive,
    use_osc44200: bool = false,
    tty_flags: u8 = 0,
    rtt_ms: u32 = 0,
    buf: [MAX_PENDING]u8 = undefined,
    len: usize = 0,
    overlay_dirty: bool = false,
    layer_allocated: bool = false,
    in_bracketed_paste: bool = false,
    csi_buf: [16]u8 = undefined,
    csi_len: usize = 0,
    esc_state: EscState = .normal,

    pub fn init(mode: PredictMode, use_osc44200: bool) LocalEchoEngine {
        return .{
            .mode = mode,
            .use_osc44200 = use_osc44200,
        };
    }

    pub fn isEnabled(self: *const LocalEchoEngine) bool {
        if (self.mode == .never) return false;
        if ((self.tty_flags & FLAG_ECHO) == 0) return false;
        if ((self.tty_flags & FLAG_ICANON) == 0) return false;
        if (self.mode == .always) return true;
        if (!self.use_osc44200) return false;
        return self.rtt_ms >= ADAPTIVE_RTT_MS;
    }

    pub fn resetInputState(self: *LocalEchoEngine) void {
        self.in_bracketed_paste = false;
        self.esc_state = .normal;
        self.csi_len = 0;
    }

    pub fn updateTtyFlags(self: *LocalEchoEngine, flags: u8, out: *std.ArrayList(u8), allocator: std.mem.Allocator) void {
        self.tty_flags = flags;
        if (!self.isEnabled()) {
            self.resetInputState();
            if (self.len > 0 or self.overlay_dirty) {
                self.clearRendered(out, allocator);
            }
        }
    }

    pub fn onUserInput(self: *LocalEchoEngine, input: []const u8, out: *std.ArrayList(u8), allocator: std.mem.Allocator) void {
        if (!self.isEnabled()) return;
        for (input) |ch| {
            switch (self.esc_state) {
                .normal => {},
                .esc => {
                    if (ch == '[') {
                        self.csi_len = 0;
                        self.esc_state = .csi;
                    } else if (ch == 'O') {
                        self.esc_state = .ss3;
                    } else if (ch == ']') {
                        self.esc_state = .osc;
                    } else if (ch == 'P' or ch == '_' or ch == '^' or ch == 'X') {
                        self.esc_state = .dcs;
                    } else if (ch == 0x1b) {
                        self.esc_state = .esc;
                    } else {
                        self.esc_state = .normal;
                    }
                    continue;
                },
                .csi => {
                    if (ch == 0x1b) {
                        self.csi_len = 0;
                        self.esc_state = .esc;
                    } else if (ch == 0x18 or ch == 0x1a) {
                        self.csi_len = 0;
                        self.esc_state = .normal;
                    } else if (ch >= 0x40 and ch <= 0x7e) {
                        if (ch == '~') {
                            const params = self.csi_buf[0..self.csi_len];
                            if (std.mem.eql(u8, params, "200")) {
                                self.in_bracketed_paste = true;
                                if (self.len > 0 or self.overlay_dirty) self.clearRendered(out, allocator);
                            } else if (std.mem.eql(u8, params, "201")) {
                                self.in_bracketed_paste = false;
                            }
                        }
                        self.csi_len = 0;
                        self.esc_state = .normal;
                    } else if (self.csi_len < self.csi_buf.len) {
                        self.csi_buf[self.csi_len] = ch;
                        self.csi_len += 1;
                    }
                    continue;
                },
                .ss3 => {
                    self.esc_state = if (ch == 0x1b) .esc else .normal;
                    continue;
                },
                .osc => {
                    if (ch == 0x07 or ch == 0x9c or ch == 0x18 or ch == 0x1a) {
                        self.esc_state = .normal;
                    } else if (ch == 0x1b) {
                        self.esc_state = .osc_esc;
                    }
                    continue;
                },
                .osc_esc => {
                    self.esc_state = if (ch == '\\' or ch == 0x07) .normal else if (ch == 0x1b) .osc_esc else .osc;
                    continue;
                },
                .dcs => {
                    if (ch == 0x9c or ch == 0x18 or ch == 0x1a) {
                        self.esc_state = .normal;
                    } else if (ch == 0x1b) {
                        self.esc_state = .dcs_esc;
                    }
                    continue;
                },
                .dcs_esc => {
                    self.esc_state = if (ch == '\\') .normal else if (ch == 0x1b) .dcs_esc else .dcs;
                    continue;
                },
            }
            if (ch == 0x1b) {
                self.esc_state = .esc;
                if (self.len > 0 or self.overlay_dirty) self.clearRendered(out, allocator);
                continue;
            }
            if (self.in_bracketed_paste) continue;
            if (ch >= 0x20 and ch <= 0x7e) {
                if (self.len < MAX_PENDING) {
                    self.buf[self.len] = ch;
                    self.len += 1;
                    self.renderCurrent(out, allocator, ch);
                }
            } else if (ch == 0x7f or ch == 0x08) {
                if (self.len > 0) {
                    self.len -= 1;
                    if (self.use_osc44200) {
                        self.emitOverlay(out, allocator);
                    } else {
                        out.appendSlice(allocator, "\x08 \x08") catch {};
                    }
                }
            } else {
                // Control key, Enter, Tab: clear speculative state and let server render authoritatively.
                if (self.len > 0 or self.overlay_dirty) {
                    self.clearRendered(out, allocator);
                }
                break;
            }
        }
    }

    pub fn onServerOutput(self: *LocalEchoEngine, out: *std.ArrayList(u8), allocator: std.mem.Allocator) void {
        if (self.len > 0 or self.overlay_dirty) {
            self.clearRendered(out, allocator);
        }
    }

    fn renderCurrent(self: *LocalEchoEngine, out: *std.ArrayList(u8), allocator: std.mem.Allocator, ch: u8) void {
        if (self.use_osc44200) {
            self.emitOverlay(out, allocator);
        } else {
            out.appendSlice(allocator, "\x1b[4m") catch {};
            out.append(allocator, ch) catch {};
            out.appendSlice(allocator, "\x1b[24m") catch {};
        }
    }

    fn emitOverlay(self: *LocalEchoEngine, out: *std.ArrayList(u8), allocator: std.mem.Allocator) void {
        if (self.len == 0) {
            if (self.layer_allocated) {
                out.appendSlice(allocator, "\x1b]44200;clear;layer=knot.pred\x1b\\") catch {};
            }
            self.overlay_dirty = false;
            return;
        }
        if (!self.layer_allocated) {
            out.appendSlice(allocator, "\x1b]44200;alloc;name=knot.pred;z=15;pin=1;quiet=1\x1b\\") catch {};
            self.layer_allocated = true;
        }
        out.appendSlice(allocator, "\x1b]44200;cfg;layer=knot.pred;rx=cur;ry=cur;local=1;vis=1\x1b\\\x1b]44200;clear;layer=knot.pred\x1b\\\x1b]44201;put;layer=knot.pred;x=0;y=0;fa=65;text=") catch {};
        for (self.buf[0..self.len]) |c| {
            if (c == ';' or c == '\\' or c == 0x1b or c == 0x07) continue;
            out.append(allocator, c) catch {};
        }
        out.appendSlice(allocator, "\x1b\\") catch {};
        self.overlay_dirty = true;
    }

    pub fn clearRendered(self: *LocalEchoEngine, out: *std.ArrayList(u8), allocator: std.mem.Allocator) void {
        if (self.use_osc44200) {
            if (self.layer_allocated and (self.overlay_dirty or self.len > 0)) {
                out.appendSlice(allocator, "\x1b]44200;clear;layer=knot.pred\x1b\\") catch {};
            }
        } else {
            for (0..self.len) |_| {
                out.appendSlice(allocator, "\x08 \x08") catch {};
            }
        }
        self.len = 0;
        self.overlay_dirty = false;
    }

    pub fn freeRendered(self: *LocalEchoEngine, out: *std.ArrayList(u8), allocator: std.mem.Allocator) void {
        self.clearRendered(out, allocator);
        if (self.use_osc44200 and self.layer_allocated) {
            out.appendSlice(allocator, "\x1b]44200;free;layer=knot.pred\x1b\\") catch {};
            self.layer_allocated = false;
        }
    }
};

test "LocalEchoEngine hard-disables on password (!ECHO) and uses OSC 44200/44201 overlay" {
    const allocator = std.testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);

    var eng = LocalEchoEngine.init(.adaptive, true);
    try std.testing.expect(!eng.isEnabled());
    eng.tty_flags = FLAG_ICANON | FLAG_ECHO | FLAG_ISIG;
    eng.rtt_ms = 120;
    eng.onUserInput("ls", &out, allocator);
    try std.testing.expectEqual(@as(usize, 2), eng.len);
    try std.testing.expect(std.mem.indexOf(u8, out.items, "44200;alloc;name=knot.pred;z=15;pin=1;quiet=1") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.items, "44201;put;layer=knot.pred;x=0;y=0;fa=65;text=ls") != null);

    out.clearRetainingCapacity();
    eng.updateTtyFlags(FLAG_ICANON, &out, allocator);
    try std.testing.expectEqual(@as(usize, 0), eng.len);
    try std.testing.expect(std.mem.indexOf(u8, out.items, "44200;clear;layer=knot.pred") != null);

    out.clearRetainingCapacity();
    eng.onUserInput("s3cr3t", &out, allocator);
    try std.testing.expectEqual(@as(usize, 0), eng.len);
    try std.testing.expectEqual(@as(usize, 0), out.items.len);

    out.clearRetainingCapacity();
    eng.freeRendered(&out, allocator);
    try std.testing.expect(std.mem.indexOf(u8, out.items, "44200;free;layer=knot.pred") != null);
}

test "LocalEchoEngine suppresses bracketed paste and preserves split escape replies across server output" {
    const allocator = std.testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);

    var eng = LocalEchoEngine.init(.always, false);
    eng.tty_flags = FLAG_ICANON | FLAG_ECHO | FLAG_ISIG;
    eng.onUserInput("\x1b[200~pasted text\x1b[201~", &out, allocator);
    try std.testing.expectEqual(@as(usize, 0), eng.len);
    try std.testing.expectEqual(@as(usize, 0), out.items.len);

    eng.onUserInput("\x1b]11;rgb:1e", &out, allocator);
    eng.onServerOutput(&out, allocator);
    eng.onUserInput("1e/1e1e\x1b\\", &out, allocator);
    try std.testing.expectEqual(@as(usize, 0), eng.len);

    var adapt_no_44200 = LocalEchoEngine.init(.adaptive, false);
    adapt_no_44200.tty_flags = FLAG_ICANON | FLAG_ECHO | FLAG_ISIG;
    adapt_no_44200.rtt_ms = 200;
    try std.testing.expect(!adapt_no_44200.isEnabled());
}

test "LocalEchoEngine inline fallback reconciles on server output and backspace" {
    const allocator = std.testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);

    var eng = LocalEchoEngine.init(.always, false);
    eng.tty_flags = FLAG_ICANON | FLAG_ECHO | FLAG_ISIG;
    eng.onUserInput("ab", &out, allocator);
    try std.testing.expectEqual(@as(usize, 2), eng.len);
    eng.onUserInput("\x7f", &out, allocator);
    try std.testing.expectEqual(@as(usize, 1), eng.len);
    out.clearRetainingCapacity();
    eng.onServerOutput(&out, allocator);
    try std.testing.expectEqualStrings("\x08 \x08", out.items);
    try std.testing.expectEqual(@as(usize, 0), eng.len);
}

test "LocalEchoEngine swallows OSC/DCS terminal replies and recovers after bare Esc" {
    const allocator = std.testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);

    var eng = LocalEchoEngine.init(.always, false);
    eng.tty_flags = FLAG_ICANON | FLAG_ECHO | FLAG_ISIG;
    eng.onUserInput("\x1b]11;rgb:1e1e/1e1e/2e2e\x1b\\", &out, allocator);
    try std.testing.expectEqual(@as(usize, 0), eng.len);
    eng.onUserInput("\x1bP>|term 1.0\x1b\\", &out, allocator);
    try std.testing.expectEqual(@as(usize, 0), eng.len);
    eng.onUserInput("hi", &out, allocator);
    try std.testing.expectEqual(@as(usize, 2), eng.len);

    // Bare Esc followed by Alt-x or command does not lock subsequent typing.
    out.clearRetainingCapacity();
    eng.onUserInput("\x1bx", &out, allocator);
    try std.testing.expectEqual(@as(usize, 0), eng.len);
    eng.onUserInput("ok", &out, allocator);
    try std.testing.expectEqual(@as(usize, 2), eng.len);
}
