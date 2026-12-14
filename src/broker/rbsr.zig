const std = @import("std");
const compat = @import("../core/compat.zig");
const wire = @import("../mesh/wire.zig");

pub const LEAF_LIMIT: usize = 32;

pub const Stamp = struct {
    rev: u64 = 0,
    del: bool = false,
    tie: [16]u8 = @splat(0),

    pub fn eql(a: Stamp, b: Stamp) bool {
        return a.rev == b.rev and a.del == b.del and std.mem.eql(u8, &a.tie, &b.tie);
    }

    pub fn winsOver(a: Stamp, b: Stamp) bool {
        if (a.rev != b.rev) return a.rev > b.rev;
        if (a.del != b.del) return a.del and !b.del;
        return std.mem.order(u8, &a.tie, &b.tie) == .gt;
    }

    pub fn tieHex(self: Stamp) [32]u8 {
        const hex = "0123456789abcdef";
        var out: [32]u8 = undefined;
        for (self.tie, 0..) |b, i| {
            out[i * 2] = hex[b >> 4];
            out[i * 2 + 1] = hex[b & 0x0f];
        }
        return out;
    }

    pub fn parseTieHex(s: []const u8) [16]u8 {
        var out: [16]u8 = @splat(0);
        if (s.len < 32) return out;
        for (0..16) |i| {
            out[i] = std.fmt.parseInt(u8, s[i * 2 .. i * 2 + 2], 16) catch 0;
        }
        return out;
    }
};

pub const SettleOutcome = enum {
    equal,
    local_wins,
    remote_wins,
};

pub fn settle(local: ?Stamp, remote: ?Stamp) SettleOutcome {
    if (local == null and remote == null) return .equal;
    if (local == null) return .remote_wins;
    if (remote == null) return .local_wins;
    const l = local.?;
    const r = remote.?;
    if (Stamp.eql(l, r)) return .equal;
    return if (Stamp.winsOver(l, r)) .local_wins else .remote_wins;
}

pub const ItemMeta = struct {
    id: []u8,
    stamp: Stamp,

    pub fn deinit(self: *ItemMeta, allocator: std.mem.Allocator) void {
        allocator.free(self.id);
    }
};

pub const BlobRecord = struct {
    id: []u8,
    stamp: Stamp,
    payload: []u8,

    pub fn deinit(self: *BlobRecord, allocator: std.mem.Allocator) void {
        allocator.free(self.id);
        allocator.free(self.payload);
    }
};

/// Compute deterministic SHA-256 item fingerprint compatible with tw-sync/2 RBSR.
pub fn itemFp(id: []const u8, stamp: Stamp) [32]u8 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update("tw-sync/2-item\x00");
    h.update(id);
    h.update("\x00");
    var rev_be: [8]u8 = undefined;
    std.mem.writeInt(u64, &rev_be, stamp.rev, .big);
    h.update(&rev_be);
    h.update(&[_]u8{if (stamp.del) 1 else 0});
    h.update(&stamp.tie);
    var out: [32]u8 = undefined;
    h.final(&out);
    return out;
}

/// Order-independent XOR range fingerprint over sorted items in [lo, hi).
pub fn rangeFp(items: []const ItemMeta, lo: []const u8, hi: []const u8) [32]u8 {
    var acc: [32]u8 = @splat(0);
    for (items) |it| {
        if (!inRange(it.id, lo, hi)) continue;
        const fp = itemFp(it.id, it.stamp);
        for (0..32) |i| acc[i] ^= fp[i];
    }
    return acc;
}

pub fn inRange(id: []const u8, lo: []const u8, hi: []const u8) bool {
    if (lo.len > 0 and std.mem.order(u8, id, lo) == .lt) return false;
    if (hi.len > 0 and std.mem.order(u8, id, hi) != .lt) return false;
    return true;
}

pub fn sortMeta(items: []ItemMeta) void {
    std.mem.sort(ItemMeta, items, {}, struct {
        fn lt(_: void, a: ItemMeta, b: ItemMeta) bool {
            return std.mem.order(u8, a.id, b.id) == .lt;
        }
    }.lt);
}

pub fn fpToHex(fp: [32]u8) [64]u8 {
    const hex = "0123456789abcdef";
    var out: [64]u8 = undefined;
    for (fp, 0..) |b, i| {
        out[i * 2] = hex[b >> 4];
        out[i * 2 + 1] = hex[b & 0x0f];
    }
    return out;
}

pub fn parseFpHex(s: []const u8) ?[32]u8 {
    if (s.len != 64) return null;
    var out: [32]u8 = undefined;
    for (0..32) |i| {
        out[i] = std.fmt.parseInt(u8, s[i * 2 .. i * 2 + 2], 16) catch return null;
    }
    return out;
}

pub const RangeReply = union(enum) {
    match: void,
    leaf: std.ArrayList(ItemMeta),
    split: struct {
        mid: []u8,
        left_fp: [32]u8,
        right_fp: [32]u8,
    },

    pub fn deinit(self: *RangeReply, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .match => {},
            .leaf => |*l| {
                for (l.items) |*it| it.deinit(allocator);
                l.deinit(allocator);
            },
            .split => |s| allocator.free(s.mid),
        }
    }
};

/// Evaluate a range query [lo, hi) against sorted items: match, leaf (<= LEAF_LIMIT), or midpoint split.
pub fn answerRange(
    allocator: std.mem.Allocator,
    sorted_items: []const ItemMeta,
    lo: []const u8,
    hi: []const u8,
    want_fp: [32]u8,
) !RangeReply {
    const have_fp = rangeFp(sorted_items, lo, hi);
    if (std.mem.eql(u8, &have_fp, &want_fp)) return .match;

    var in_range: std.ArrayList(usize) = .empty;
    defer in_range.deinit(allocator);
    for (sorted_items, 0..) |it, idx| {
        if (inRange(it.id, lo, hi)) try in_range.append(allocator, idx);
    }

    if (in_range.items.len <= LEAF_LIMIT) {
        var leaf: std.ArrayList(ItemMeta) = .empty;
        errdefer {
            for (leaf.items) |*it| it.deinit(allocator);
            leaf.deinit(allocator);
        }
        for (in_range.items) |idx| {
            try leaf.append(allocator, .{
                .id = try allocator.dupe(u8, sorted_items[idx].id),
                .stamp = sorted_items[idx].stamp,
            });
        }
        return .{ .leaf = leaf };
    }

    const mid_idx = in_range.items[in_range.items.len / 2];
    const mid = try allocator.dupe(u8, sorted_items[mid_idx].id);
    errdefer allocator.free(mid);
    const left_fp = rangeFp(sorted_items, lo, mid);
    const right_fp = rangeFp(sorted_items, mid, hi);
    return .{ .split = .{ .mid = mid, .left_fp = left_fp, .right_fp = right_fp } };
}

pub const LeafDiff = struct {
    need_from_remote: std.ArrayList([]u8) = .empty,
    push_to_remote: std.ArrayList([]u8) = .empty,

    pub fn deinit(self: *LeafDiff, allocator: std.mem.Allocator) void {
        for (self.need_from_remote.items) |s| allocator.free(s);
        self.need_from_remote.deinit(allocator);
        for (self.push_to_remote.items) |s| allocator.free(s);
        self.push_to_remote.deinit(allocator);
    }
};

/// Compare local items in [lo, hi) against remote leaf items and return which IDs to pull vs push.
pub fn settleLeaf(
    allocator: std.mem.Allocator,
    local_sorted: []const ItemMeta,
    lo: []const u8,
    hi: []const u8,
    remote_leaf: []const ItemMeta,
) !LeafDiff {
    var diff = LeafDiff{};
    errdefer diff.deinit(allocator);

    var remote_map = std.StringHashMap(Stamp).init(allocator);
    defer remote_map.deinit();
    for (remote_leaf) |r| try remote_map.put(r.id, r.stamp);

    var local_map = std.StringHashMap(Stamp).init(allocator);
    defer local_map.deinit();
    for (local_sorted) |l| {
        if (!inRange(l.id, lo, hi)) continue;
        try local_map.put(l.id, l.stamp);
        const rem_stamp = remote_map.get(l.id);
        switch (settle(l.stamp, rem_stamp)) {
            .local_wins => try diff.push_to_remote.append(allocator, try allocator.dupe(u8, l.id)),
            .remote_wins => try diff.need_from_remote.append(allocator, try allocator.dupe(u8, l.id)),
            .equal => {},
        }
    }

    for (remote_leaf) |r| {
        if (!local_map.contains(r.id)) {
            try diff.need_from_remote.append(allocator, try allocator.dupe(u8, r.id));
        }
    }
    return diff;
}

/// Zero-install blind RBSR blob store for `--relay` nodes (`$KNOT_STATE_DIR/relay/<tool>/<scope>.json`).
pub const BlindRelayStore = struct {
    allocator: std.mem.Allocator,
    path: []u8,
    records: std.ArrayList(BlobRecord) = .empty,

    pub fn load(allocator: std.mem.Allocator, relay_dir: []const u8, tool: []const u8, scope: []const u8) !BlindRelayStore {
        const p = try std.fmt.allocPrint(allocator, "{s}/{s}/{s}.json", .{ relay_dir, tool, scope });
        errdefer allocator.free(p);
        var store = BlindRelayStore{ .allocator = allocator, .path = p };
        errdefer store.deinit();

        if (!compat.fileExists(p)) return store;
        const raw = try compat.readFileAlloc(allocator, p, 32 * 1024 * 1024);
        defer allocator.free(raw);
        if (std.mem.trim(u8, raw, " \t\r\n").len == 0) return store;

        const parsed = try std.json.parseFromSlice(std.json.Value, allocator, raw, .{});
        defer parsed.deinit();
        if (parsed.value != .object) return store;
        const arr = parsed.value.object.get("items") orelse return store;
        if (arr != .array) return store;

        for (arr.array.items) |it| {
            if (it != .object) continue;
            const obj = it.object;
            const id_s = getStr(obj, "id") orelse continue;
            const rev_v = obj.get("rev") orelse continue;
            if (rev_v != .integer or rev_v.integer < 0) continue;
            const del = if (obj.get("del")) |d| (d == .bool and d.bool) else false;
            const tie_s = getStr(obj, "tie") orelse "";
            const pay_b64 = getStr(obj, "payload_b64") orelse "";

            const dec_len = std.base64.standard.Decoder.calcSizeForSlice(pay_b64) catch continue;
            const pay = try allocator.alloc(u8, dec_len);
            errdefer allocator.free(pay);
            std.base64.standard.Decoder.decode(pay, pay_b64) catch {
                allocator.free(pay);
                continue;
            };
            try store.records.append(allocator, .{
                .id = try allocator.dupe(u8, id_s),
                .stamp = .{
                    .rev = @intCast(rev_v.integer),
                    .del = del,
                    .tie = Stamp.parseTieHex(tie_s),
                },
                .payload = pay,
            });
        }
        return store;
    }

    pub fn deinit(self: *BlindRelayStore) void {
        self.allocator.free(self.path);
        for (self.records.items) |*r| r.deinit(self.allocator);
        self.records.deinit(self.allocator);
    }

    pub fn save(self: *const BlindRelayStore) !void {
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(self.allocator);
        try out.appendSlice(self.allocator, "{\"items\":[");
        var nbuf: [32]u8 = undefined;
        for (self.records.items, 0..) |r, i| {
            if (i > 0) try out.append(self.allocator, ',');
            try out.appendSlice(self.allocator, "{\"id\":");
            try wire.jsonEscapeAppend(self.allocator, &out, r.id);
            try out.appendSlice(self.allocator, ",\"rev\":");
            try out.appendSlice(self.allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{r.stamp.rev}));
            try out.appendSlice(self.allocator, ",\"del\":");
            try out.appendSlice(self.allocator, if (r.stamp.del) "true" else "false");
            try out.appendSlice(self.allocator, ",\"tie\":");
            const th = r.stamp.tieHex();
            try wire.jsonEscapeAppend(self.allocator, &out, &th);
            try out.appendSlice(self.allocator, ",\"payload_b64\":");
            const enc_len = std.base64.standard.Encoder.calcSize(r.payload.len);
            const enc = try self.allocator.alloc(u8, enc_len);
            defer self.allocator.free(enc);
            _ = std.base64.standard.Encoder.encode(enc, r.payload);
            try wire.jsonEscapeAppend(self.allocator, &out, enc);
            try out.append(self.allocator, '}');
        }
        try out.appendSlice(self.allocator, "]}");
        try compat.writeFileAtomic(self.allocator, self.path, out.items, 0o600);
    }

    pub fn toSortedMeta(self: *const BlindRelayStore, allocator: std.mem.Allocator) ![]ItemMeta {
        var list = try allocator.alloc(ItemMeta, self.records.items.len);
        for (self.records.items, 0..) |r, i| {
            list[i] = .{ .id = try allocator.dupe(u8, r.id), .stamp = r.stamp };
        }
        sortMeta(list);
        return list;
    }

    pub fn get(self: *const BlindRelayStore, id: []const u8) ?*const BlobRecord {
        for (self.records.items) |*r| {
            if (std.mem.eql(u8, r.id, id)) return r;
        }
        return null;
    }

    /// Apply incoming record only if its stamp strictly wins over existing local stamp.
    pub fn apply(self: *BlindRelayStore, id: []const u8, stamp: Stamp, payload: []const u8) !bool {
        for (self.records.items) |*r| {
            if (std.mem.eql(u8, r.id, id)) {
                if (settle(r.stamp, stamp) != .remote_wins) return false;
                r.stamp = stamp;
                self.allocator.free(r.payload);
                r.payload = try self.allocator.dupe(u8, payload);
                return true;
            }
        }
        try self.records.append(self.allocator, .{
            .id = try self.allocator.dupe(u8, id),
            .stamp = stamp,
            .payload = try self.allocator.dupe(u8, payload),
        });
        return true;
    }
};

fn getStr(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = obj.get(key) orelse return null;
    if (v != .string) return null;
    return v.string;
}

test "RBSR stamps, fingerprints, range split, and leaf settle" {
    const allocator = std.testing.allocator;
    const s1 = Stamp{ .rev = 1, .del = false, .tie = @splat(0x01) };
    const s2 = Stamp{ .rev = 2, .del = false, .tie = @splat(0x01) };
    const s2_del = Stamp{ .rev = 2, .del = true, .tie = @splat(0x01) };
    try std.testing.expect(s2.winsOver(s1));
    try std.testing.expect(s2_del.winsOver(s2));
    try std.testing.expectEqual(SettleOutcome.remote_wins, settle(s1, s2));

    var a_items: [40]ItemMeta = undefined;
    var b_items: [40]ItemMeta = undefined;
    for (0..40) |i| {
        a_items[i] = .{ .id = try std.fmt.allocPrint(allocator, "item-{d:0>3}", .{i}), .stamp = s1 };
        b_items[i] = .{ .id = try std.fmt.allocPrint(allocator, "item-{d:0>3}", .{i}), .stamp = if (i == 25) s2 else s1 };
    }
    defer for (&a_items) |*it| it.deinit(allocator);
    defer for (&b_items) |*it| it.deinit(allocator);

    const fp_a = rangeFp(&a_items, "", "");
    var rep = try answerRange(allocator, &b_items, "", "", fp_a);
    defer rep.deinit(allocator);
    // 40 > LEAF_LIMIT (32) -> must split at midpoint!
    try std.testing.expect(rep == .split);
    // Left half matches exactly!
    try std.testing.expectEqualSlices(u8, &rangeFp(&a_items, "", rep.split.mid), &rep.split.left_fp);
    // Right half differs and settles to exactly item-025!
    var right_rep = try answerRange(allocator, &b_items, rep.split.mid, "", rangeFp(&a_items, rep.split.mid, ""));
    defer right_rep.deinit(allocator);
    try std.testing.expect(right_rep == .leaf);

    var diff = try settleLeaf(allocator, &a_items, rep.split.mid, "", right_rep.leaf.items);
    defer diff.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), diff.need_from_remote.items.len);
    try std.testing.expectEqualStrings("item-025", diff.need_from_remote.items[0]);
}
