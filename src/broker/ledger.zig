const std = @import("std");
const compat = @import("../core/compat.zig");
const wire = @import("../mesh/wire.zig");
const rbsr = @import("rbsr.zig");

pub const LedgerEntry = struct {
    id: []u8,
    hash: []u8,
    stamp: rbsr.Stamp,

    pub fn deinit(self: *LedgerEntry, allocator: std.mem.Allocator) void {
        allocator.free(self.id);
        allocator.free(self.hash);
    }
};

/// Knot-managed content-hash -> RBSR Stamp ledger per tool & scope.
pub const HashLedger = struct {
    allocator: std.mem.Allocator,
    path: []u8,
    node_tie: [16]u8,
    entries: std.ArrayList(LedgerEntry) = .empty,

    pub fn load(allocator: std.mem.Allocator, ledgers_dir: []const u8, tool: []const u8, scope: []const u8, node_id_bytes: [16]u8) !HashLedger {
        const p = try std.fmt.allocPrint(allocator, "{s}/{s}-{s}.json", .{ ledgers_dir, tool, scope });
        errdefer allocator.free(p);

        var led = HashLedger{
            .allocator = allocator,
            .path = p,
            .node_tie = node_id_bytes,
        };
        errdefer led.deinit();

        if (!compat.fileExists(p)) return led;
        const raw = try compat.readFileAlloc(allocator, p, 16 * 1024 * 1024);
        defer allocator.free(raw);
        const parsed = try std.json.parseFromSlice(std.json.Value, allocator, raw, .{});
        defer parsed.deinit();
        if (parsed.value != .object) return led;
        const arr = parsed.value.object.get("entries") orelse return led;
        if (arr != .array) return led;

        for (arr.array.items) |it| {
            if (it != .object) continue;
            const obj = it.object;
            const id_s = getStr(obj, "id") orelse continue;
            const hash_s = getStr(obj, "hash") orelse "";
            const rev_v = obj.get("rev") orelse continue;
            if (rev_v != .integer or rev_v.integer < 0) continue;
            const del = if (obj.get("del")) |d| (d == .bool and d.bool) else false;
            const tie_s = getStr(obj, "tie") orelse "";
            try led.entries.append(allocator, .{
                .id = try allocator.dupe(u8, id_s),
                .hash = try allocator.dupe(u8, hash_s),
                .stamp = .{
                    .rev = @intCast(rev_v.integer),
                    .del = del,
                    .tie = rbsr.Stamp.parseTieHex(tie_s),
                },
            });
        }
        return led;
    }

    pub fn deinit(self: *HashLedger) void {
        self.allocator.free(self.path);
        for (self.entries.items) |*e| e.deinit(self.allocator);
        self.entries.deinit(self.allocator);
    }

    /// Observe current `{id, hash}` snapshot from an adapter: bump rev on change, tombstone vanished IDs.
    pub fn observeManifest(self: *HashLedger, live_ids: []const []const u8, live_hashes: []const []const u8) !void {
        var seen = std.StringHashMap(void).init(self.allocator);
        defer seen.deinit();

        for (live_ids, live_hashes) |id, hash| {
            try seen.put(id, {});
            var found = false;
            for (self.entries.items) |*e| {
                if (std.mem.eql(u8, e.id, id)) {
                    found = true;
                    if (e.stamp.del or !std.mem.eql(u8, e.hash, hash)) {
                        self.allocator.free(e.hash);
                        e.hash = try self.allocator.dupe(u8, hash);
                        e.stamp.rev += 1;
                        e.stamp.del = false;
                        e.stamp.tie = self.node_tie;
                    }
                    break;
                }
            }
            if (!found) {
                try self.entries.append(self.allocator, .{
                    .id = try self.allocator.dupe(u8, id),
                    .hash = try self.allocator.dupe(u8, hash),
                    .stamp = .{ .rev = 1, .del = false, .tie = self.node_tie },
                });
            }
        }

        // Tombstone any previously live entry that vanished locally.
        for (self.entries.items) |*e| {
            if (!e.stamp.del and !seen.contains(e.id)) {
                e.stamp.rev += 1;
                e.stamp.del = true;
                e.stamp.tie = self.node_tie;
                self.allocator.free(e.hash);
                e.hash = try self.allocator.dupe(u8, "");
            }
        }
    }

    /// Record a remote winning item applied locally so its exact stamp is preserved.
    pub fn recordRemoteApply(self: *HashLedger, id: []const u8, hash: []const u8, stamp: rbsr.Stamp) !void {
        for (self.entries.items) |*e| {
            if (std.mem.eql(u8, e.id, id)) {
                self.allocator.free(e.hash);
                e.hash = try self.allocator.dupe(u8, hash);
                e.stamp = stamp;
                return;
            }
        }
        try self.entries.append(self.allocator, .{
            .id = try self.allocator.dupe(u8, id),
            .hash = try self.allocator.dupe(u8, hash),
            .stamp = stamp,
        });
    }

    pub fn toSortedMeta(self: *const HashLedger, allocator: std.mem.Allocator) ![]rbsr.ItemMeta {
        var list = try allocator.alloc(rbsr.ItemMeta, self.entries.items.len);
        for (self.entries.items, 0..) |e, i| {
            list[i] = .{ .id = try allocator.dupe(u8, e.id), .stamp = e.stamp };
        }
        rbsr.sortMeta(list);
        return list;
    }

    pub fn findStamp(self: *const HashLedger, id: []const u8) ?rbsr.Stamp {
        for (self.entries.items) |e| {
            if (std.mem.eql(u8, e.id, id)) return e.stamp;
        }
        return null;
    }

    pub fn save(self: *const HashLedger) !void {
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(self.allocator);
        try out.appendSlice(self.allocator, "{\"entries\":[");
        var nbuf: [32]u8 = undefined;
        for (self.entries.items, 0..) |e, i| {
            if (i > 0) try out.append(self.allocator, ',');
            try out.appendSlice(self.allocator, "{\"id\":");
            try wire.jsonEscapeAppend(self.allocator, &out, e.id);
            try out.appendSlice(self.allocator, ",\"hash\":");
            try wire.jsonEscapeAppend(self.allocator, &out, e.hash);
            try out.appendSlice(self.allocator, ",\"rev\":");
            try out.appendSlice(self.allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{e.stamp.rev}));
            try out.appendSlice(self.allocator, ",\"del\":");
            try out.appendSlice(self.allocator, if (e.stamp.del) "true" else "false");
            try out.appendSlice(self.allocator, ",\"tie\":");
            const th = e.stamp.tieHex();
            try wire.jsonEscapeAppend(self.allocator, &out, &th);
            try out.append(self.allocator, '}');
        }
        try out.appendSlice(self.allocator, "]}");
        try compat.writeFileAtomic(self.allocator, self.path, out.items, 0o600);
    }
};

fn getStr(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = obj.get(key) orelse return null;
    if (v != .string) return null;
    return v.string;
}

test "HashLedger tracks changes and tombstones automatically" {
    const allocator = std.testing.allocator;
    const dir = "/tmp/knot-ledger-test";
    defer compat.deleteTree(dir);

    var led = try HashLedger.load(allocator, dir, "desk", "templates", @splat(0xAA));
    defer led.deinit();

    try led.observeManifest(&.{ "zig", "rust" }, &.{ "h1", "h2" });
    try std.testing.expectEqual(@as(u64, 1), led.findStamp("zig").?.rev);
    try std.testing.expect(!led.findStamp("zig").?.del);

    // Edit zig, delete rust.
    try led.observeManifest(&.{"zig"}, &.{"h1-v2"});
    try std.testing.expectEqual(@as(u64, 2), led.findStamp("zig").?.rev);
    try std.testing.expectEqual(@as(u64, 2), led.findStamp("rust").?.rev);
    try std.testing.expect(led.findStamp("rust").?.del);

    try led.save();
    var reloaded = try HashLedger.load(allocator, dir, "desk", "templates", @splat(0xAA));
    defer reloaded.deinit();
    try std.testing.expect(reloaded.findStamp("rust").?.del);
}
