const std = @import("std");
const linux = std.os.linux;
const compat = @import("../core/compat.zig");

extern "c" fn setenv(name: [*:0]const u8, value: [*:0]const u8, overwrite: c_int) c_int;
extern "c" fn unsetenv(name: [*:0]const u8) c_int;

pub const DropIdentity = struct {
    uid: u32,
    gid: u32,
    username: []const u8,
};

pub fn resolveDropTarget() DropIdentity {
    const invalid_id = std.math.maxInt(u32);
    const target_uid: u32 = if (compat.getenv("KNOT_RUN_AS_UID")) |u|
        (std.fmt.parseInt(u32, u, 10) catch 65534)
    else
        65534;
    const target_gid: u32 = if (compat.getenv("KNOT_RUN_AS_GID")) |g|
        (std.fmt.parseInt(u32, g, 10) catch 65534)
    else
        65534;
    return .{
        .uid = if (target_uid == 0 or target_uid == invalid_id) 65534 else target_uid,
        .gid = if (target_gid == 0 or target_gid == invalid_id) 65534 else target_gid,
        .username = "nobody",
    };
}

/// Scoped kernel fsuid/fsgid switch for in-process filesystem ops when daemon runs as UID 0.
pub const FsUidGuard = struct {
    active: bool = false,
    prev_uid: usize = 0,
    prev_gid: usize = 0,

    pub fn enter() !FsUidGuard {
        if (compat.getUid() != 0 and linux.geteuid() != 0) return .{ .active = false };
        const t = resolveDropTarget();
        const empty_gids: [1]linux.gid_t = .{0};
        if (linux.errno(linux.setgroups(0, &empty_gids)) != .SUCCESS) return error.SetgroupsFailed;
        const query_id: usize = std.math.maxInt(u32);
        const prev_gid = linux.syscall1(.setfsgid, t.gid);
        const cur_gid = linux.syscall1(.setfsgid, query_id);
        if (cur_gid != t.gid) {
            _ = linux.syscall1(.setfsgid, prev_gid);
            return error.DropPrivilegesFailed;
        }
        const prev_uid = linux.syscall1(.setfsuid, t.uid);
        const cur_uid = linux.syscall1(.setfsuid, query_id);
        if (cur_uid != t.uid) {
            _ = linux.syscall1(.setfsuid, prev_uid);
            _ = linux.syscall1(.setfsgid, prev_gid);
            return error.DropPrivilegesFailed;
        }
        return .{ .active = true, .prev_uid = prev_uid, .prev_gid = prev_gid };
    }

    pub fn leave(self: FsUidGuard) void {
        if (!self.active) return;
        _ = linux.syscall1(.setfsuid, self.prev_uid);
        _ = linux.syscall1(.setfsgid, self.prev_gid);
    }
};

/// Drop root privileges in a forked child when running in privileged system daemon mode.
pub fn dropPrivilegesInChild(target: ?DropIdentity) !void {
    const t = target orelse return;
    if (compat.getUid() != 0 and linux.geteuid() != 0) return;
    if (t.uid == 0 or t.gid == 0) return error.DropPrivilegesFailed;
    // Clear bounding set while CAP_SETPCAP is still held before transitioning away from UID 0.
    compat.dropBoundingCaps();
    const empty_gids: [1]linux.gid_t = .{0};
    if (linux.errno(linux.setgroups(0, &empty_gids)) != .SUCCESS) return error.SetgroupsFailed;
    if (linux.errno(linux.setresgid(t.gid, t.gid, t.gid)) != .SUCCESS) return error.SetgidFailed;
    if (linux.errno(linux.setresuid(t.uid, t.uid, t.uid)) != .SUCCESS) return error.SetuidFailed;
    if (compat.getUid() == 0 or linux.geteuid() == 0) return error.DropPrivilegesFailed;
    _ = linux.prctl(@backingInt(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0);
    compat.dropAllCaps();
    // Never inherit root's HOME/USER/XDG environment into dropped child processes.
    _ = setenv("HOME", "/nonexistent", 1);
    _ = setenv("USER", "nobody", 1);
    _ = setenv("LOGNAME", "nobody", 1);
    _ = unsetenv("XDG_CONFIG_HOME");
    _ = unsetenv("XDG_DATA_HOME");
    _ = unsetenv("XDG_STATE_HOME");
    _ = unsetenv("XDG_CACHE_HOME");
    _ = unsetenv("XDG_RUNTIME_DIR");
}

/// Fail-closed root drop for forked remote exec/shell/pipe children when daemon runs as UID 0.
pub fn dropRootInChildOrExit() void {
    if (compat.getUid() != 0 and linux.geteuid() != 0) return;
    dropPrivilegesInChild(resolveDropTarget()) catch linux.exit_group(126);
}

/// Resolve the user-session socket path when bridging from system daemon mode.
pub fn userSessionSocketPath(allocator: std.mem.Allocator, uid: u32) ![]u8 {
    return std.fmt.allocPrint(allocator, "/run/user/{d}/knot/knot.sock", .{uid});
}

test "privilege userSessionSocketPath formats /run/user path" {
    const allocator = std.testing.allocator;
    const p = try userSessionSocketPath(allocator, 1000);
    defer allocator.free(p);
    try std.testing.expectEqualStrings("/run/user/1000/knot/knot.sock", p);
}
