const std = @import("std");
const compat = @import("compat.zig");

pub const Style = struct {
    enabled: bool,

    pub fn init() Style {
        if (compat.getenv("NO_COLOR")) |v| {
            if (v.len > 0) return .{ .enabled = false };
        }
        return .{ .enabled = std.c.isatty(std.posix.STDOUT_FILENO) != 0 };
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
};

pub fn printHeading(allocator: std.mem.Allocator, title: []const u8, subtitle: []const u8) void {
    const st = Style.init();
    if (subtitle.len > 0) {
        compat.printStdout(allocator, "{s}{s}◆ {s}{s}  {s}{s}{s}\n", .{
            st.accent(), st.bold(), title, st.reset(), st.dim(), subtitle, st.reset(),
        });
    } else {
        compat.printStdout(allocator, "{s}{s}◆ {s}{s}\n", .{
            st.accent(), st.bold(), title, st.reset(),
        });
    }
}

pub fn printFact(allocator: std.mem.Allocator, key: []const u8, val: []const u8) void {
    const st = Style.init();
    compat.printStdout(allocator, "  {s}{s:<14}{s} {s}\n", .{
        st.dim(), key, st.reset(), val,
    });
}

pub fn printOk(allocator: std.mem.Allocator, comptime fmt: []const u8, args: anytype) void {
    const st = Style.init();
    const msg = std.fmt.allocPrint(allocator, fmt, args) catch return;
    defer allocator.free(msg);
    compat.printStdout(allocator, "{s}✓{s} {s}\n", .{ st.ok(), st.reset(), msg });
}

pub fn printErr(allocator: std.mem.Allocator, comptime fmt: []const u8, args: anytype) void {
    const st = Style.init();
    const msg = std.fmt.allocPrint(allocator, fmt, args) catch return;
    defer allocator.free(msg);
    compat.printStderr(allocator, "{s}✗{s} {s}\n", .{ st.bad(), st.reset(), msg });
}
