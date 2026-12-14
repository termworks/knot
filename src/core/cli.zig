const std = @import("std");

pub const ParsedArgs = struct {
    allocator: std.mem.Allocator,
    positionals: std.ArrayList([]const u8) = .empty,
    passthrough: std.ArrayList([]const u8) = .empty,
    flags: std.StringHashMapUnmanaged(bool) = .{},
    values: std.StringHashMapUnmanaged([]const u8) = .{},
    multi: std.StringHashMapUnmanaged(std.ArrayList([]const u8)) = .{},

    pub fn deinit(self: *ParsedArgs) void {
        self.positionals.deinit(self.allocator);
        self.passthrough.deinit(self.allocator);
        self.flags.deinit(self.allocator);
        self.values.deinit(self.allocator);
        var it = self.multi.valueIterator();
        while (it.next()) |list| list.deinit(self.allocator);
        self.multi.deinit(self.allocator);
    }

    pub fn hasFlag(self: *const ParsedArgs, name: []const u8) bool {
        return self.flags.get(name) orelse false;
    }

    pub fn getValue(self: *const ParsedArgs, name: []const u8) ?[]const u8 {
        return self.values.get(name);
    }

    pub fn getMulti(self: *const ParsedArgs, name: []const u8) []const []const u8 {
        if (self.multi.get(name)) |list| return list.items;
        return &.{};
    }
};

pub fn parse(
    allocator: std.mem.Allocator,
    argv: []const []const u8,
    value_flags: []const []const u8,
) !ParsedArgs {
    var out = ParsedArgs{ .allocator = allocator };
    errdefer out.deinit();

    var i: usize = 0;
    var in_passthrough = false;
    while (i < argv.len) : (i += 1) {
        const arg = argv[i];
        if (in_passthrough) {
            try out.passthrough.append(allocator, arg);
            continue;
        }
        if (std.mem.eql(u8, arg, "--")) {
            in_passthrough = true;
            continue;
        }
        if (std.mem.startsWith(u8, arg, "--") and arg.len > 2) {
            const body = arg[2..];
            if (std.mem.indexOfScalar(u8, body, '=')) |eq| {
                const key = body[0..eq];
                const val = body[eq + 1 ..];
                try recordValue(&out, key, val);
            } else if (isValueFlag(body, value_flags)) {
                if (i + 1 >= argv.len) return error.MissingOptionValue;
                i += 1;
                try recordValue(&out, body, argv[i]);
            } else {
                try out.flags.put(allocator, body, true);
            }
            continue;
        }
        if (std.mem.startsWith(u8, arg, "-") and arg.len == 2) {
            const key = arg[1..];
            if (isValueFlag(key, value_flags)) {
                if (i + 1 >= argv.len) return error.MissingOptionValue;
                i += 1;
                try recordValue(&out, key, argv[i]);
            } else {
                try out.flags.put(allocator, key, true);
            }
            continue;
        }
        try out.positionals.append(allocator, arg);
    }
    return out;
}

fn isValueFlag(name: []const u8, value_flags: []const []const u8) bool {
    for (value_flags) |vf| {
        if (std.mem.eql(u8, vf, name)) return true;
    }
    return false;
}

fn recordValue(out: *ParsedArgs, key: []const u8, val: []const u8) !void {
    try out.values.put(out.allocator, key, val);
    const gop = try out.multi.getOrPut(out.allocator, key);
    if (!gop.found_existing) gop.value_ptr.* = .empty;
    try gop.value_ptr.append(out.allocator, val);
}

test "cli parse handles flags, options, positionals, and passthrough" {
    const allocator = std.testing.allocator;
    const argv = [_][]const u8{ "core", "--tag", "dev", "--tag=gpu", "--dry-run", "--", "uname", "-a" };
    var parsed = try parse(allocator, &argv, &.{"tag"});
    defer parsed.deinit();

    try std.testing.expectEqual(@as(usize, 1), parsed.positionals.items.len);
    try std.testing.expectEqualStrings("core", parsed.positionals.items[0]);
    try std.testing.expect(parsed.hasFlag("dry-run"));
    try std.testing.expectEqual(@as(usize, 2), parsed.getMulti("tag").len);
    try std.testing.expectEqual(@as(usize, 2), parsed.passthrough.items.len);
    try std.testing.expectEqualStrings("uname", parsed.passthrough.items[0]);
}
