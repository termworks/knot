const std = @import("std");
const compat = @import("compat.zig");

fn getenvNonEmpty(name: [:0]const u8) ?[]const u8 {
    const v = compat.getenv(name) orelse return null;
    return if (v.len > 0) v else null;
}

pub const Paths = struct {
    allocator: std.mem.Allocator,
    config_dir: []u8,
    state_dir: []u8,
    data_dir: []u8,
    runtime_dir: []u8,
    system_mode: bool,

    pub fn resolve(allocator: std.mem.Allocator, system_mode: bool) !Paths {
        const home = compat.getHome();

        const cfg_dir = if (getenvNonEmpty("KNOT_CONFIG_DIR")) |v|
            try compat.expandTilde(allocator, v)
        else if (system_mode)
            try allocator.dupe(u8, "/etc/knot")
        else if (getenvNonEmpty("XDG_CONFIG_HOME")) |xdg|
            try std.fmt.allocPrint(allocator, "{s}/knot", .{std.mem.trimEnd(u8, xdg, "/")})
        else
            try std.fmt.allocPrint(allocator, "{s}/.config/knot", .{home});
        errdefer allocator.free(cfg_dir);

        const st_dir = if (getenvNonEmpty("KNOT_STATE_DIR")) |v|
            try compat.expandTilde(allocator, v)
        else if (system_mode)
            try allocator.dupe(u8, "/var/lib/knot")
        else if (getenvNonEmpty("XDG_STATE_HOME")) |xdg|
            try std.fmt.allocPrint(allocator, "{s}/knot", .{std.mem.trimEnd(u8, xdg, "/")})
        else
            try std.fmt.allocPrint(allocator, "{s}/.local/state/knot", .{home});
        errdefer allocator.free(st_dir);

        const dt_dir = if (getenvNonEmpty("KNOT_DATA_DIR")) |v|
            try compat.expandTilde(allocator, v)
        else if (system_mode)
            try allocator.dupe(u8, "/var/lib/knot/data")
        else if (getenvNonEmpty("XDG_DATA_HOME")) |xdg|
            try std.fmt.allocPrint(allocator, "{s}/knot", .{std.mem.trimEnd(u8, xdg, "/")})
        else
            try std.fmt.allocPrint(allocator, "{s}/.local/share/knot", .{home});
        errdefer allocator.free(dt_dir);

        const rt_dir = if (getenvNonEmpty("KNOT_RUNTIME_DIR")) |v|
            try compat.expandTilde(allocator, v)
        else if (system_mode)
            try allocator.dupe(u8, "/run/knot")
        else if (getenvNonEmpty("XDG_RUNTIME_DIR")) |xdg|
            try std.fmt.allocPrint(allocator, "{s}/knot", .{std.mem.trimEnd(u8, xdg, "/")})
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
        if (getenvNonEmpty("KNOT_CONFIG")) |ov| {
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

    pub fn cloakKeyFile(self: *const Paths) ![]u8 {
        return std.fmt.allocPrint(self.allocator, "{s}/cloak.key", .{self.state_dir});
    }

    pub fn relaysFile(self: *const Paths) ![]u8 {
        return std.fmt.allocPrint(self.allocator, "{s}/relays.json", .{self.state_dir});
    }

    pub fn rosterLockFile(self: *const Paths) ![]u8 {
        return std.fmt.allocPrint(self.allocator, "{s}/roster.lock", .{self.state_dir});
    }

    pub fn meshesIndexFile(self: *const Paths) ![]u8 {
        return std.fmt.allocPrint(self.allocator, "{s}/meshes.json", .{self.state_dir});
    }

    pub fn meshesDir(self: *const Paths) ![]u8 {
        return std.fmt.allocPrint(self.allocator, "{s}/meshes", .{self.state_dir});
    }

    pub fn meshDir(self: *const Paths, mesh_id: []const u8) ![]u8 {
        if (!isStrictHex16(mesh_id)) return error.InvalidMeshId;
        return std.fmt.allocPrint(self.allocator, "{s}/meshes/{s}", .{ self.state_dir, mesh_id });
    }

    pub fn meshRosterFile(self: *const Paths, mesh_id: []const u8) ![]u8 {
        if (!isStrictHex16(mesh_id)) return error.InvalidMeshId;
        return std.fmt.allocPrint(self.allocator, "{s}/meshes/{s}/roster.lock", .{ self.state_dir, mesh_id });
    }

    pub fn meshInvitesFile(self: *const Paths, mesh_id: []const u8) ![]u8 {
        if (!isStrictHex16(mesh_id)) return error.InvalidMeshId;
        return std.fmt.allocPrint(self.allocator, "{s}/meshes/{s}/invites.json", .{ self.state_dir, mesh_id });
    }

    pub fn meshBridgesFile(self: *const Paths, mesh_id: []const u8) ![]u8 {
        if (!isStrictHex16(mesh_id)) return error.InvalidMeshId;
        return std.fmt.allocPrint(self.allocator, "{s}/meshes/{s}/bridges.json", .{ self.state_dir, mesh_id });
    }

    pub fn trustStoreFile(self: *const Paths) ![]u8 {
        return std.fmt.allocPrint(self.allocator, "{s}/trust.store", .{self.state_dir});
    }

    pub fn socketFile(self: *const Paths) ![]u8 {
        if (getenvNonEmpty("KNOT_SOCKET")) |ov| {
            return compat.expandTilde(self.allocator, ov);
        }
        return std.fmt.allocPrint(self.allocator, "{s}/knot.sock", .{self.runtime_dir});
    }

    pub fn verifyOwnedDir(path: []const u8) !void {
        const clean = std.mem.trimEnd(u8, path, "/");
        if (clean.len == 0) return error.InvalidDirectory;
        const st = compat.lstatPath(clean) orelse return error.InvalidDirectory;
        if (!st.isDir() or st.isLink()) return error.InvalidDirectory;
        if (st.uid != compat.getUid()) return error.InvalidDirectory;
    }

    pub fn ensureRuntimeDir(self: *const Paths) !void {
        const mode: u32 = if (self.system_mode) 0o750 else 0o700;
        const old_mask = compat.setUmask(if (self.system_mode) 0o027 else 0o077);
        compat.mkdirp(self.runtime_dir) catch |err| {
            _ = compat.setUmask(old_mask);
            return err;
        };
        _ = compat.setUmask(old_mask);
        try verifyOwnedDir(self.runtime_dir);
        try compat.chmodStrict(self.runtime_dir, mode);
    }

    pub fn ensureStateDirs(self: *const Paths) !void {
        const old_mask = compat.setUmask(0o077);
        compat.mkdirp(self.state_dir) catch |err| {
            _ = compat.setUmask(old_mask);
            return err;
        };
        _ = compat.setUmask(old_mask);
        try verifyOwnedDir(self.state_dir);
        try compat.chmodStrict(self.state_dir, 0o700);
        try self.ensureRuntimeDir();
    }
};

pub fn isStrictHex16(s: []const u8) bool {
    if (s.len != 16) return false;
    for (s) |ch| {
        if (!std.ascii.isHex(ch)) return false;
    }
    return true;
}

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

    const allocator = std.testing.allocator;
    var p = Paths{
        .allocator = allocator,
        .config_dir = try allocator.dupe(u8, "/tmp/knot-test-cfg"),
        .state_dir = try allocator.dupe(u8, "/tmp/knot-test-st"),
        .data_dir = try allocator.dupe(u8, "/tmp/knot-test-dt"),
        .runtime_dir = try allocator.dupe(u8, "/tmp/knot-test-rt"),
        .system_mode = false,
    };
    defer p.deinit();

    const ok_p = try p.meshRosterFile("0123456789abcdef");
    defer allocator.free(ok_p);
    try std.testing.expectEqualStrings("/tmp/knot-test-st/meshes/0123456789abcdef/roster.lock", ok_p);
    try std.testing.expectError(error.InvalidMeshId, p.meshRosterFile("../../etc/passwd"));
    try std.testing.expectError(error.InvalidMeshId, p.meshDir("self"));
    try std.testing.expectError(error.InvalidMeshId, p.meshInvitesFile("0123456789abcde/"));
    try std.testing.expectError(error.InvalidMeshId, p.meshBridgesFile("01234567"));

    const sym = "/tmp/knot-test-dir-sym";
    compat.deleteFile(sym);
    defer compat.deleteFile(sym);
    try std.testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(std.os.linux.symlink("/tmp", sym)));
    try std.testing.expectError(error.InvalidDirectory, Paths.verifyOwnedDir(sym));
}
