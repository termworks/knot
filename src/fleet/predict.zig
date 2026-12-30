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

    mode: PredictMode = .adaptive,
    use_osc44200: bool = false,
    tty_flags: u8 = FLAG_ICANON | FLAG_ECHO | FLAG_ISIG,
    rtt_ms: u32 = 0,
    buf: [MAX_PENDING]u8 = undefined,
    len: usize = 0,
    overlay_dirty: bool = false,
    in_escape: bool = false,

    pub fn init(mode: PredictMode, use_osc44200: bool) LocalEchoEngine {
        return .{
            .mode = mode,
            .use_osc44200 = use_osc44200,
        };
    }

    pub fn isEnabled(self: *const LocalEchoEngine) bool {
        if (self.mode == .never) return false;
        // Hard safety invariant: passwords / sudo (!ECHO) always disable local echo immediately.
        if ((self.tty_flags & FLAG_ECHO) == 0) return false;
        if ((self.tty_flags & FLAG_ICANON) == 0) return false;
        if (self.mode == .always) return true;
        return self.rtt_ms >= ADAPTIVE_RTT_MS;
    }

    pub fn updateTtyFlags(self: *LocalEchoEngine, flags: u8, out: *std.ArrayList(u8), allocator: std.mem.Allocator) void {
        self.tty_flags = flags;
        if (!self.isEnabled() and (self.len > 0 or self.overlay_dirty)) {
            self.clearRendered(out, allocator);
        }
    }

    pub fn onUserInput(self: *LocalEchoEngine, input: []const u8, out: *std.ArrayList(u8), allocator: std.mem.Allocator) void {
        if (!self.isEnabled()) return;
        for (input) |ch| {
            if (self.in_escape) {
                if (ch == 0x07 or ch == '\\' or (ch >= 0x40 and ch <= 0x7e and ch != '[' and ch != ']' and ch != 'O' and ch != 'P' and ch != '_')) {
                    self.in_escape = false;
                }
                continue;
            }
            if (ch == 0x1b) {
                self.in_escape = true;
                if (self.len > 0 or self.overlay_dirty) self.clearRendered(out, allocator);
                continue;
            }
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
                // Control key, Enter, ESC, Tab: clear speculative state and let server render authoritatively.
                if (self.len > 0 or self.overlay_dirty) {
                    self.clearRendered(out, allocator);
                }
                break;
            }
        }
    }

    /// Reconcile local prediction cleanly when authoritative PTY output arrives from the remote host.
    pub fn onServerOutput(self: *LocalEchoEngine, out: *std.ArrayList(u8), allocator: std.mem.Allocator) void {
        self.in_escape = false;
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
            out.appendSlice(allocator, "\x1b]44200;clear;layer=knot.pred\x1b\\") catch {};
            self.overlay_dirty = false;
            return;
        }
        out.appendSlice(allocator, "\x1b]44200;set;layer=knot.pred;z=15;text=") catch {};
        for (self.buf[0..self.len]) |c| {
            if (c == ';' or c == '\\' or c == 0x1b or c == 0x07) continue;
            out.append(allocator, c) catch {};
        }
        out.appendSlice(allocator, "\x1b\\") catch {};
        self.overlay_dirty = true;
    }

    pub fn clearRendered(self: *LocalEchoEngine, out: *std.ArrayList(u8), allocator: std.mem.Allocator) void {
        if (self.use_osc44200) {
            if (self.overlay_dirty or self.len > 0) {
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
};

test "LocalEchoEngine hard-disables on password (!ECHO) and uses OSC 44200 overlay" {
    const allocator = std.testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);

    var eng = LocalEchoEngine.init(.adaptive, true);
    eng.rtt_ms = 120;
    eng.onUserInput("ls", &out, allocator);
    try std.testing.expectEqual(@as(usize, 2), eng.len);
    try std.testing.expect(std.mem.indexOf(u8, out.items, "44200;set;layer=knot.pred;z=15;text=ls") != null);

    // Password prompt clears ECHO -> prediction immediately cleared and suppressed.
    out.clearRetainingCapacity();
    eng.updateTtyFlags(FLAG_ICANON, &out, allocator);
    try std.testing.expectEqual(@as(usize, 0), eng.len);
    try std.testing.expect(std.mem.indexOf(u8, out.items, "44200;clear;layer=knot.pred") != null);

    out.clearRetainingCapacity();
    eng.onUserInput("s3cr3t", &out, allocator);
    try std.testing.expectEqual(@as(usize, 0), eng.len);
    try std.testing.expectEqual(@as(usize, 0), out.items.len);
}

test "LocalEchoEngine inline fallback reconciles on server output and backspace" {
    const allocator = std.testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);

    var eng = LocalEchoEngine.init(.always, false);
    eng.onUserInput("ab", &out, allocator);
    try std.testing.expectEqual(@as(usize, 2), eng.len);
    eng.onUserInput("\x7f", &out, allocator);
    try std.testing.expectEqual(@as(usize, 1), eng.len);
    out.clearRetainingCapacity();
    eng.onServerOutput(&out, allocator);
    try std.testing.expectEqualStrings("\x08 \x08", out.items);
    try std.testing.expectEqual(@as(usize, 0), eng.len);
}
