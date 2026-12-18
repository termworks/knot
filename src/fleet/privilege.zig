const std = @import("std");
const linux = std.os.linux;
const compat = @import("../core/compat.zig");

pub const DropIdentity = struct {
    uid: u32,
    gid: u32,
    username: []const u8,
};

/// Drop root privileges in a forked child when running in privileged system daemon mode.
pub fn dropPrivilegesInChild(target: ?DropIdentity) !void {
    const t = target orelse return;
    if (compat.getUid() != 0) return;
    const empty_gids: [1]linux.gid_t = .{0};
    if (linux.errno(linux.setgroups(0, &empty_gids)) != .SUCCESS) return error.SetgroupsFailed;
    if (linux.errno(linux.setgid(t.gid)) != .SUCCESS) return error.SetgidFailed;
    if (linux.errno(linux.setuid(t.uid)) != .SUCCESS) return error.SetuidFailed;
    if (compat.getUid() == 0) return error.DropPrivilegesFailed;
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
