const std = @import("std");
const compat = @import("compat.zig");

pub const Paths = struct {
    allocator: std.mem.Allocator,
    config_dir: []u8,
    state_dir: []u8,
    data_dir: []u8,
    runtime_dir: []u8,
    system_mode: bool,

    pub fn resolve(allocator: std.mem.Allocator, system_mode: bool) !Paths {
        const home = compat.getHome();

        const cfg_dir = if (compat.getenv("KNOT_CONFIG_DIR")) |v|
            try compat.expandTilde(allocator, v)
        else if (system_mode)
            try allocator.dupe(u8, "/etc/knot")
        else if (compat.getenv("XDG_CONFIG_HOME")) |xdg|
            try std.fmt.allocPrint(allocator, "{s}/knot", .{xdg})
        else
            try std.fmt.allocPrint(allocator, "{s}/.config/knot", .{home});
        errdefer allocator.free(cfg_dir);

        const st_dir = if (compat.getenv("KNOT_STATE_DIR")) |v|
            try compat.expandTilde(allocator, v)
        else if (system_mode)
            try allocator.dupe(u8, "/var/lib/knot")
        else if (compat.getenv("XDG_STATE_HOME")) |xdg|
            try std.fmt.allocPrint(allocator, "{s}/knot", .{xdg})
        else
            try std.fmt.allocPrint(allocator, "{s}/.local/state/knot", .{home});
        errdefer allocator.free(st_dir);

        const dt_dir = if (compat.getenv("KNOT_DATA_DIR")) |v|
            try compat.expandTilde(allocator, v)
        else if (system_mode)
            try allocator.dupe(u8, "/var/lib/knot/data")
        else if (compat.getenv("XDG_DATA_HOME")) |xdg|
            try std.fmt.allocPrint(allocator, "{s}/knot", .{xdg})
        else
            try std.fmt.allocPrint(allocator, "{s}/.local/share/knot", .{home});
        errdefer allocator.free(dt_dir);

        const rt_dir = if (compat.getenv("KNOT_RUNTIME_DIR")) |v|
            try compat.expandTilde(allocator, v)
        else if (system_mode)
            try allocator.dupe(u8, "/run/knot")
        else if (compat.getenv("XDG_RUNTIME_DIR")) |xdg|
            try std.fmt.allocPrint(allocator, "{s}/knot", .{xdg})
        else
            try std.fmt.allocPrint(allocator, "/tmp/knot-{d}", .{compat.getUid()});
        errdefer allocator.free(rt_dir);

        return .{
            .allocator = allocator,
            .config_dir = cfg_dir,
            .state_dir = st_dir,
            .data_dir = dt_dir,
            .runtime_dir = rt_dir,
            .system_mode = system_mode,
        };
    }

    pub fn deinit(self: *Paths) void {
        self.allocator.free(self.config_dir);
        self.allocator.free(self.state_dir);
        self.allocator.free(self.data_dir);
        self.allocator.free(self.runtime_dir);
    }

    pub fn userConfigFile(self: *const Paths) ![]u8 {
        if (compat.getenv("KNOT_CONFIG")) |ov| {
            return compat.expandTilde(self.allocator, ov);
        }
        return std.fmt.allocPrint(self.allocator, "{s}/init.lua", .{self.config_dir});
    }

    pub fn pluginDir(self: *const Paths) ![]u8 {
        return std.fmt.allocPrint(self.allocator, "{s}/plugin", .{self.config_dir});
    }

    pub fn luaDir(self: *const Paths) ![]u8 {
        return std.fmt.allocPrint(self.allocator, "{s}/lua", .{self.config_dir});
    }

    pub fn nodeKeyFile(self: *const Paths) ![]u8 {
        return std.fmt.allocPrint(self.allocator, "{s}/node.key", .{self.state_dir});
    }

    pub fn rosterLockFile(self: *const Paths) ![]u8 {
        return std.fmt.allocPrint(self.allocator, "{s}/roster.lock", .{self.state_dir});
    }

    pub fn trustStoreFile(self: *const Paths) ![]u8 {
        return std.fmt.allocPrint(self.allocator, "{s}/trust.store", .{self.state_dir});
    }

    pub fn ledgersDir(self: *const Paths) ![]u8 {
        return std.fmt.allocPrint(self.allocator, "{s}/ledgers", .{self.state_dir});
    }

    pub fn relayDir(self: *const Paths) ![]u8 {
        return std.fmt.allocPrint(self.allocator, "{s}/relay", .{self.state_dir});
    }

    pub fn socketFile(self: *const Paths) ![]u8 {
        if (compat.getenv("KNOT_SOCKET")) |ov| {
            return compat.expandTilde(self.allocator, ov);
        }
        return std.fmt.allocPrint(self.allocator, "{s}/knot.sock", .{self.runtime_dir});
    }

    pub fn ensureStateDirs(self: *const Paths) !void {
        try compat.mkdirp(self.state_dir);
        compat.chmod(self.state_dir, 0o700);
        try compat.mkdirp(self.runtime_dir);
        compat.chmod(self.runtime_dir, 0o700);
    }
};

pub fn validateSafeName(name: []const u8) bool {
    if (name.len == 0 or name.len > 128) return false;
    if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return false;
    for (name) |ch| {
        if (ch == '/' or ch == '\\' or ch == 0 or ch < 0x20 or ch == 0x7f) return false;
    }
    return true;
}

test "paths validateSafeName rejects traversal and control chars" {
    try std.testing.expect(validateSafeName("desk"));
    try std.testing.expect(validateSafeName("core-01.knot"));
    try std.testing.expect(!validateSafeName(""));
    try std.testing.expect(!validateSafeName(".."));
    try std.testing.expect(!validateSafeName("../etc"));
    try std.testing.expect(!validateSafeName("a/b"));
}
