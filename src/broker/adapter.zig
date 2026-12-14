const std = @import("std");
const linux = std.os.linux;
const compat = @import("../core/compat.zig");
const config_mod = @import("../core/lua/config.zig");
const wire = @import("../mesh/wire.zig");
const sandbox = @import("sandbox.zig");

pub const ManifestItem = struct {
    id: []u8,
    hash: []u8,

    pub fn deinit(self: *ManifestItem, allocator: std.mem.Allocator) void {
        allocator.free(self.id);
        allocator.free(self.hash);
    }
};

/// Execute a single NDJSON stdio request against a registered RBSR tool adapter (e.g. `desk _knot-adapter`).
pub fn callAdapter(
    allocator: std.mem.Allocator,
    tool: *const config_mod.ToolSpec,
    request_line: []const u8,
) ![]u8 {
    if (tool.adapter_cmd.items.len == 0) return error.NoAdapterConfigured;
    const env = [_]sandbox.EnvPair{
        .{ .key = "KNOT_PROTO", .val = "knot-rbsr/1" },
        .{ .key = "KNOT_TOOL", .val = tool.name },
    };
    var child = try sandbox.spawnPiped(allocator, tool.adapter_cmd.items, &env, &tool.sandbox);
    defer child.closeAll();

    try compat.writeAllFd(child.stdin_fd, request_line);
    try compat.writeAllFd(child.stdin_fd, "\n");
    compat.closeFd(child.stdin_fd);
    child.stdin_fd = -1;

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var tmp: [8192]u8 = undefined;
    const deadline = compat.nowMs() + 15_000;

    while (compat.nowMs() < deadline) {
        if (child.stdout_fd >= 0) {
            const rc = linux.read(child.stdout_fd, &tmp, tmp.len);
            const e = linux.errno(rc);
            if (e == .SUCCESS and rc > 0) {
                try out.appendSlice(allocator, tmp[0..rc]);
                continue;
            }
            if (e == .SUCCESS and rc == 0) {
                compat.closeFd(child.stdout_fd);
                child.stdout_fd = -1;
            }
        }
        if (child.pollExit() != null and child.stdout_fd < 0) break;
        compat.sleepMs(5);
    }
    return out.toOwnedSlice(allocator);
}

pub fn fetchManifest(allocator: std.mem.Allocator, tool: *const config_mod.ToolSpec, scope: []const u8) !std.ArrayList(ManifestItem) {
    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(allocator);
    try req.appendSlice(allocator, "{\"op\":\"manifest\",\"scope\":");
    try wire.jsonEscapeAppend(allocator, &req, scope);
    try req.append(allocator, '}');

    const raw = try callAdapter(allocator, tool, req.items);
    defer allocator.free(raw);

    var items: std.ArrayList(ManifestItem) = .empty;
    errdefer {
        for (items.items) |*it| it.deinit(allocator);
        items.deinit(allocator);
    }

    const line = std.mem.trim(u8, raw, " \t\r\n");
    if (line.len == 0) return items;
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, line, .{});
    defer parsed.deinit();
    if (parsed.value != .object) return items;
    const arr = parsed.value.object.get("items") orelse return items;
    if (arr != .array) return items;

    for (arr.array.items) |it| {
        if (it != .object) continue;
        const id_v = it.object.get("id") orelse continue;
        const hash_v = it.object.get("hash") orelse continue;
        if (id_v != .string or hash_v != .string) continue;
        try items.append(allocator, .{
            .id = try allocator.dupe(u8, id_v.string),
            .hash = try allocator.dupe(u8, hash_v.string),
        });
    }
    return items;
}

pub fn exportPayload(allocator: std.mem.Allocator, tool: *const config_mod.ToolSpec, scope: []const u8, id: []const u8) ![]u8 {
    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(allocator);
    try req.appendSlice(allocator, "{\"op\":\"export\",\"scope\":");
    try wire.jsonEscapeAppend(allocator, &req, scope);
    try req.appendSlice(allocator, ",\"id\":");
    try wire.jsonEscapeAppend(allocator, &req, id);
    try req.append(allocator, '}');

    const raw = try callAdapter(allocator, tool, req.items);
    defer allocator.free(raw);
    const line = std.mem.trim(u8, raw, " \t\r\n");
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, line, .{});
    defer parsed.deinit();
    if (parsed.value != .object) return error.InvalidAdapterReply;
    const b64_v = parsed.value.object.get("payload_b64") orelse return error.MissingPayload;
    if (b64_v != .string) return error.MissingPayload;

    const dec_len = try std.base64.standard.Decoder.calcSizeForSlice(b64_v.string);
    const out = try allocator.alloc(u8, dec_len);
    errdefer allocator.free(out);
    try std.base64.standard.Decoder.decode(out, b64_v.string);
    return out;
}

pub fn applyPayload(
    allocator: std.mem.Allocator,
    tool: *const config_mod.ToolSpec,
    scope: []const u8,
    id: []const u8,
    del: bool,
    payload: []const u8,
) !void {
    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(allocator);
    try req.appendSlice(allocator, "{\"op\":\"apply\",\"scope\":");
    try wire.jsonEscapeAppend(allocator, &req, scope);
    try req.appendSlice(allocator, ",\"id\":");
    try wire.jsonEscapeAppend(allocator, &req, id);
    try req.appendSlice(allocator, ",\"del\":");
    try req.appendSlice(allocator, if (del) "true" else "false");
    try req.appendSlice(allocator, ",\"payload_b64\":");
    const enc_len = std.base64.standard.Encoder.calcSize(payload.len);
    const enc = try allocator.alloc(u8, enc_len);
    defer allocator.free(enc);
    _ = std.base64.standard.Encoder.encode(enc, payload);
    try wire.jsonEscapeAppend(allocator, &req, enc);
    try req.append(allocator, '}');

    const raw = try callAdapter(allocator, tool, req.items);
    allocator.free(raw);
}
