const std = @import("std");

pub const CLIENT_LUA = @embedFile("client_stub.lua");

test "embedded knot.lua client stub exports connect" {
    try std.testing.expect(std.mem.indexOf(u8, CLIENT_LUA, "function M.connect") != null);
    try std.testing.expect(std.mem.indexOf(u8, CLIENT_LUA, "verbs = function()") != null);
}
