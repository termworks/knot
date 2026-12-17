const std = @import("std");
const compat = @import("compat.zig");

pub var g_force_no_color: bool = false;

pub const BadgeKind = enum {
    accent,
    ok,
    warn,
    bad,
    info,
    pink,
    blue,
    mute,
};

pub const Style = struct {
    enabled: bool,

    pub fn init() Style {
        return initForFd(std.posix.STDOUT_FILENO);
    }

    pub fn initStderr() Style {
        return initForFd(std.posix.STDERR_FILENO);
    }

    pub fn initForFd(fd: std.posix.fd_t) Style {
        if (g_force_no_color) return .{ .enabled = false };
        if (compat.getenv("FORCE_COLOR")) |v| {
            if (v.len > 0 and !std.mem.eql(u8, v, "0")) return .{ .enabled = true };
        }
        if (compat.getenv("NO_COLOR")) |v| {
            if (v.len > 0) return .{ .enabled = false };
        }
        if (compat.getenv("TERM")) |t| {
            if (std.mem.eql(u8, t, "dumb")) return .{ .enabled = false };
        }
        return .{ .enabled = std.c.isatty(fd) != 0 };
    }

    pub fn isStdoutTty() bool {
        return std.c.isatty(std.posix.STDOUT_FILENO) != 0;
    }

    pub fn code(self: Style, ansi: []const u8) []const u8 {
        return if (self.enabled) ansi else "";
    }

    pub fn reset(self: Style) []const u8 {
        return self.code("\x1b[0m");
    }

    pub fn bold(self: Style) []const u8 {
        return self.code("\x1b[1m");
    }

    pub fn dim(self: Style) []const u8 {
        return self.code("\x1b[2m");
    }

    pub fn italic(self: Style) []const u8 {
        return self.code("\x1b[3m");
    }

    pub fn underline(self: Style) []const u8 {
        return self.code("\x1b[4m");
    }

    pub fn accent(self: Style) []const u8 {
        return self.code("\x1b[38;5;141m");
    }

    pub fn ok(self: Style) []const u8 {
        return self.code("\x1b[38;5;114m");
    }

    pub fn warn(self: Style) []const u8 {
        return self.code("\x1b[38;5;179m");
    }

    pub fn bad(self: Style) []const u8 {
        return self.code("\x1b[38;5;203m");
    }

    pub fn info(self: Style) []const u8 {
        return self.code("\x1b[38;5;117m");
    }

    pub fn teal(self: Style) []const u8 {
        return self.code("\x1b[38;5;80m");
    }

    pub fn pink(self: Style) []const u8 {
        return self.code("\x1b[38;5;212m");
    }

    pub fn blue(self: Style) []const u8 {
        return self.code("\x1b[38;5;75m");
    }

    pub fn mute(self: Style) []const u8 {
        return self.code("\x1b[38;5;244m");
    }

    pub fn bright(self: Style) []const u8 {
        return self.code("\x1b[38;5;255m");
    }

    pub fn kindFg(self: Style, kind: BadgeKind) []const u8 {
        return switch (kind) {
            .accent => self.accent(),
            .ok => self.ok(),
            .warn => self.warn(),
            .bad => self.bad(),
            .info => self.info(),
            .pink => self.pink(),
            .blue => self.blue(),
            .mute => self.mute(),
        };
    }

    pub fn kindPill(self: Style, kind: BadgeKind) []const u8 {
        return switch (kind) {
            .accent => self.code("\x1b[38;5;141;7;1m"),
            .ok => self.code("\x1b[38;5;114;7;1m"),
            .warn => self.code("\x1b[38;5;179;7;1m"),
            .bad => self.code("\x1b[38;5;203;7;1m"),
            .info => self.code("\x1b[38;5;117;7;1m"),
            .pink => self.code("\x1b[38;5;212;7;1m"),
            .blue => self.code("\x1b[38;5;75;7;1m"),
            .mute => self.code("\x1b[38;5;244;7m"),
        };
    }

    pub fn roleKind(role: []const u8) BadgeKind {
        if (std.mem.eql(u8, role, "relay")) return .pink;
        if (std.mem.eql(u8, role, "admin")) return .warn;
        return .info;
    }

    pub fn pathKind(path: []const u8) BadgeKind {
        if (std.mem.eql(u8, path, "direct")) return .ok;
        if (std.mem.eql(u8, path, "relay")) return .warn;
        if (std.mem.eql(u8, path, "http3")) return .info;
        return .mute;
    }

    pub fn latencyFg(self: Style, ms: u64) []const u8 {
        if (ms < 30) return self.ok();
        if (ms < 120) return self.warn();
        return self.bad();
    }
};

pub fn visibleLen(s: []const u8) usize {
    var count: usize = 0;
    var i: usize = 0;
    while (i < s.len) {
        if (s[i] == 0x1b and i + 1 < s.len and s[i + 1] == '[') {
            i += 2;
            while (i < s.len and s[i] != 'm') : (i += 1) {}
            if (i < s.len) i += 1;
            continue;
        }
        const seq_len = std.unicode.utf8ByteSequenceLength(s[i]) catch 1;
        i += @min(seq_len, s.len - i);
        count += 1;
    }
    return count;
}

pub fn paint(allocator: std.mem.Allocator, st: Style, color: []const u8, text: []const u8) ![]u8 {
    if (!st.enabled or color.len == 0) return allocator.dupe(u8, text);
    return std.fmt.allocPrint(allocator, "{s}{s}{s}", .{ color, text, st.reset() });
}

pub fn badge(allocator: std.mem.Allocator, st: Style, text: []const u8, kind: BadgeKind) ![]u8 {
    if (!st.enabled) {
        return std.fmt.allocPrint(allocator, "[{s}]", .{text});
    }
    return std.fmt.allocPrint(allocator, "{s} {s} {s}", .{ st.kindPill(kind), text, st.reset() });
}

pub fn padRight(allocator: std.mem.Allocator, s: []const u8, width: usize) ![]u8 {
    const vlen = visibleLen(s);
    if (vlen >= width) return allocator.dupe(u8, s);
    const pad = width - vlen;
    var out = try allocator.alloc(u8, s.len + pad);
    @memcpy(out[0..s.len], s);
    @memset(out[s.len..], ' ');
    return out;
}

pub fn formatBytes(buf: []u8, bytes: u64) []const u8 {
    if (bytes < 1024) {
        return std.fmt.bufPrint(buf, "{d} B", .{bytes}) catch "0 B";
    }
    const f: f64 = @floatFromInt(bytes);
    if (bytes < 1024 * 1024) {
        return std.fmt.bufPrint(buf, "{d:.1} KB", .{f / 1024.0}) catch "0 KB";
    }
    if (bytes < 1024 * 1024 * 1024) {
        return std.fmt.bufPrint(buf, "{d:.2} MB", .{f / (1024.0 * 1024.0)}) catch "0 MB";
    }
    return std.fmt.bufPrint(buf, "{d:.2} GB", .{f / (1024.0 * 1024.0 * 1024.0)}) catch "0 GB";
}

pub fn formatDuration(buf: []u8, secs_in: i64) []const u8 {
    const secs: u64 = if (secs_in <= 0) 0 else @intCast(secs_in);
    if (secs >= 86400) {
        const d = secs / 86400;
        const h = (secs % 86400) / 3600;
        return if (h > 0)
            std.fmt.bufPrint(buf, "{d}d {d}h", .{ d, h }) catch "0s"
        else
            std.fmt.bufPrint(buf, "{d}d", .{d}) catch "0s";
    }
    if (secs >= 3600) {
        const h = secs / 3600;
        const m = (secs % 3600) / 60;
        return if (m > 0)
            std.fmt.bufPrint(buf, "{d}h {d}m", .{ h, m }) catch "0s"
        else
            std.fmt.bufPrint(buf, "{d}h", .{h}) catch "0s";
    }
    if (secs >= 60) {
        const m = secs / 60;
        const s = secs % 60;
        return if (s > 0 and m < 10)
            std.fmt.bufPrint(buf, "{d}m {d}s", .{ m, s }) catch "0s"
        else
            std.fmt.bufPrint(buf, "{d}m", .{m}) catch "0s";
    }
    return std.fmt.bufPrint(buf, "{d}s", .{secs}) catch "0s";
}

pub fn shortenDid(buf: []u8, did: []const u8) []const u8 {
    if (did.len <= 28) return did;
    return std.fmt.bufPrint(buf, "{s}…{s}", .{ did[0..18], did[did.len - 6 ..] }) catch did;
}

pub fn printBanner(allocator: std.mem.Allocator, name: []const u8, version: []const u8, tagline: []const u8) void {
    const st = Style.init();
    const ver_badge = badge(allocator, st, version, .accent) catch return;
    defer allocator.free(ver_badge);
    compat.printStdout(allocator, "\n{s}{s}◈ {s}{s} {s}  {s}{s}{s}\n", .{
        st.accent(), st.bold(), name, st.reset(), ver_badge, st.mute(), tagline, st.reset(),
    });
    printRule(allocator, 72);
}

pub fn printHeading(allocator: std.mem.Allocator, title: []const u8, subtitle: []const u8) void {
    const st = Style.init();
    if (subtitle.len > 0) {
        compat.printStdout(allocator, "{s}{s}◆ {s}{s}  {s}{s}{s}\n", .{
            st.accent(), st.bold(), title, st.reset(), st.mute(), subtitle, st.reset(),
        });
    } else {
        compat.printStdout(allocator, "{s}{s}◆ {s}{s}\n", .{
            st.accent(), st.bold(), title, st.reset(),
        });
    }
}

pub fn printHeadingBadge(
    allocator: std.mem.Allocator,
    title: []const u8,
    badge_text: []const u8,
    kind: BadgeKind,
    subtitle: []const u8,
) void {
    const st = Style.init();
    const b = badge(allocator, st, badge_text, kind) catch return;
    defer allocator.free(b);
    if (subtitle.len > 0) {
        compat.printStdout(allocator, "{s}{s}◆ {s}{s} {s}  {s}{s}{s}\n", .{
            st.accent(), st.bold(), title, st.reset(), b, st.mute(), subtitle, st.reset(),
        });
    } else {
        compat.printStdout(allocator, "{s}{s}◆ {s}{s} {s}\n", .{
            st.accent(), st.bold(), title, st.reset(), b,
        });
    }
}

pub fn printSection(allocator: std.mem.Allocator, icon: []const u8, title: []const u8, kind: BadgeKind) void {
    const st = Style.init();
    compat.printStdout(allocator, "\n{s}{s}{s} {s}{s}\n", .{
        st.kindFg(kind), st.bold(), icon, title, st.reset(),
    });
}

pub fn printRule(allocator: std.mem.Allocator, width: usize) void {
    const st = Style.init();
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(allocator);
    buf.appendSlice(allocator, st.mute()) catch return;
    const ch = if (st.enabled) "─" else "-";
    var i: usize = 0;
    while (i < width) : (i += 1) {
        buf.appendSlice(allocator, ch) catch return;
    }
    buf.appendSlice(allocator, st.reset()) catch return;
    buf.append(allocator, '\n') catch return;
    compat.writeStdout(buf.items);
}

pub fn printFact(allocator: std.mem.Allocator, key: []const u8, val: []const u8) void {
    const st = Style.init();
    compat.printStdout(allocator, "  {s}{s:<14}{s} {s}\n", .{
        st.mute(), key, st.reset(), val,
    });
}

pub fn printFactColored(allocator: std.mem.Allocator, key: []const u8, kind: BadgeKind, val: []const u8) void {
    const st = Style.init();
    compat.printStdout(allocator, "  {s}{s:<14}{s} {s}{s}{s}\n", .{
        st.mute(), key, st.reset(), st.kindFg(kind), val, st.reset(),
    });
}

pub fn printFactBadge(allocator: std.mem.Allocator, key: []const u8, text: []const u8, kind: BadgeKind, extra: []const u8) void {
    const st = Style.init();
    const b = badge(allocator, st, text, kind) catch return;
    defer allocator.free(b);
    if (extra.len > 0) {
        compat.printStdout(allocator, "  {s}{s:<14}{s} {s}  {s}{s}{s}\n", .{
            st.mute(), key, st.reset(), b, st.mute(), extra, st.reset(),
        });
    } else {
        compat.printStdout(allocator, "  {s}{s:<14}{s} {s}\n", .{
            st.mute(), key, st.reset(), b,
        });
    }
}

pub fn printOk(allocator: std.mem.Allocator, comptime fmt: []const u8, args: anytype) void {
    const st = Style.init();
    const msg = std.fmt.allocPrint(allocator, fmt, args) catch return;
    defer allocator.free(msg);
    compat.printStdout(allocator, "{s}{s}✓{s} {s}\n", .{ st.ok(), st.bold(), st.reset(), msg });
}

pub fn printWarn(allocator: std.mem.Allocator, comptime fmt: []const u8, args: anytype) void {
    const st = Style.initStderr();
    const msg = std.fmt.allocPrint(allocator, fmt, args) catch return;
    defer allocator.free(msg);
    compat.printStderr(allocator, "{s}{s}!{s} {s}\n", .{ st.warn(), st.bold(), st.reset(), msg });
}

pub fn printErr(allocator: std.mem.Allocator, comptime fmt: []const u8, args: anytype) void {
    const st = Style.initStderr();
    const msg = std.fmt.allocPrint(allocator, fmt, args) catch return;
    defer allocator.free(msg);
    compat.printStderr(allocator, "{s}{s}✗{s} {s}\n", .{ st.bad(), st.bold(), st.reset(), msg });
}

pub fn printHint(allocator: std.mem.Allocator, comptime fmt: []const u8, args: anytype) void {
    const st = Style.init();
    const msg = std.fmt.allocPrint(allocator, fmt, args) catch return;
    defer allocator.free(msg);
    compat.printStdout(allocator, "  {s}›{s} {s}{s}{s}\n", .{ st.info(), st.reset(), st.mute(), msg, st.reset() });
}

pub fn printHintStderr(allocator: std.mem.Allocator, comptime fmt: []const u8, args: anytype) void {
    const st = Style.initStderr();
    const msg = std.fmt.allocPrint(allocator, fmt, args) catch return;
    defer allocator.free(msg);
    compat.printStderr(allocator, "  {s}›{s} {s}{s}{s}\n", .{ st.info(), st.reset(), st.mute(), msg, st.reset() });
}

pub fn printInfo(allocator: std.mem.Allocator, comptime fmt: []const u8, args: anytype) void {
    const st = Style.init();
    const msg = std.fmt.allocPrint(allocator, fmt, args) catch return;
    defer allocator.free(msg);
    compat.printStdout(allocator, "{s}●{s} {s}\n", .{ st.info(), st.reset(), msg });
}

// Render an ANSI-aware aligned table with column headers and muted rules.
pub fn printTable(
    allocator: std.mem.Allocator,
    headers: []const []const u8,
    rows: []const []const []const u8,
) void {
    const st = Style.init();
    const widths = allocator.alloc(usize, headers.len) catch return;
    defer allocator.free(widths);

    for (headers, 0..) |h, i| widths[i] = visibleLen(h);
    for (rows) |row| {
        for (row, 0..) |cell, i| {
            if (i < widths.len) widths[i] = @max(widths[i], visibleLen(cell));
        }
    }

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);

    out.appendSlice(allocator, "  ") catch return;
    for (headers, 0..) |h, i| {
        if (i > 0) out.appendSlice(allocator, "  ") catch return;
        out.appendSlice(allocator, st.mute()) catch return;
        out.appendSlice(allocator, st.bold()) catch return;
        out.appendSlice(allocator, h) catch return;
        out.appendSlice(allocator, st.reset()) catch return;
        if (i + 1 < widths.len) {
            const pad = widths[i] -| visibleLen(h);
            var p: usize = 0;
            while (p < pad) : (p += 1) out.append(allocator, ' ') catch return;
        }
    }
    out.append(allocator, '\n') catch return;

    const dash = if (st.enabled) "─" else "-";
    out.appendSlice(allocator, "  ") catch return;
    out.appendSlice(allocator, st.mute()) catch return;
    for (widths, 0..) |w, i| {
        if (i > 0) out.appendSlice(allocator, "  ") catch return;
        var j: usize = 0;
        while (j < w) : (j += 1) out.appendSlice(allocator, dash) catch return;
    }
    out.appendSlice(allocator, st.reset()) catch return;
    out.append(allocator, '\n') catch return;

    for (rows) |row| {
        out.appendSlice(allocator, "  ") catch return;
        for (0..widths.len) |i| {
            if (i > 0) out.appendSlice(allocator, "  ") catch return;
            const cell = if (i < row.len) row[i] else "";
            out.appendSlice(allocator, cell) catch return;
            if (i + 1 < widths.len) {
                const pad = widths[i] -| visibleLen(cell);
                var p: usize = 0;
                while (p < pad) : (p += 1) out.append(allocator, ' ') catch return;
            }
        }
        out.append(allocator, '\n') catch return;
    }
    compat.writeStdout(out.items);
}

test "ui visibleLen ignores ANSI codes and counts UTF-8" {
    try std.testing.expectEqual(@as(usize, 5), visibleLen("\x1b[38;5;141mhello\x1b[0m"));
    try std.testing.expectEqual(@as(usize, 8), visibleLen("\x1b[1m● direct\x1b[0m"));
    try std.testing.expectEqual(@as(usize, 4), visibleLen("knot"));
}

test "ui formatBytes formats B, KB, MB" {
    var buf: [32]u8 = undefined;
    try std.testing.expectEqualStrings("512 B", formatBytes(&buf, 512));
    try std.testing.expectEqualStrings("1.5 KB", formatBytes(&buf, 1536));
    try std.testing.expectEqualStrings("2.00 MB", formatBytes(&buf, 2 * 1024 * 1024));
}
