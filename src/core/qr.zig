const std = @import("std");

const VersionSpec = struct {
    ec_per_block: u8,
    g1_blocks: u8,
    g1_data: u8,
    g2_blocks: u8,
    g2_data: u8,

    fn totalData(self: VersionSpec) usize {
        return @as(usize, self.g1_blocks) * self.g1_data + @as(usize, self.g2_blocks) * self.g2_data;
    }
};

// ISO/IEC 18004 Table 9 — Error Correction Level L, Versions 1..24.
const SPECS = [_]VersionSpec{
    .{ .ec_per_block = 7, .g1_blocks = 1, .g1_data = 19, .g2_blocks = 0, .g2_data = 0 }, // v1
    .{ .ec_per_block = 10, .g1_blocks = 1, .g1_data = 34, .g2_blocks = 0, .g2_data = 0 }, // v2
    .{ .ec_per_block = 15, .g1_blocks = 1, .g1_data = 55, .g2_blocks = 0, .g2_data = 0 }, // v3
    .{ .ec_per_block = 20, .g1_blocks = 1, .g1_data = 80, .g2_blocks = 0, .g2_data = 0 }, // v4
    .{ .ec_per_block = 26, .g1_blocks = 1, .g1_data = 108, .g2_blocks = 0, .g2_data = 0 }, // v5
    .{ .ec_per_block = 18, .g1_blocks = 2, .g1_data = 68, .g2_blocks = 0, .g2_data = 0 }, // v6
    .{ .ec_per_block = 20, .g1_blocks = 2, .g1_data = 78, .g2_blocks = 0, .g2_data = 0 }, // v7
    .{ .ec_per_block = 24, .g1_blocks = 2, .g1_data = 97, .g2_blocks = 0, .g2_data = 0 }, // v8
    .{ .ec_per_block = 30, .g1_blocks = 2, .g1_data = 116, .g2_blocks = 0, .g2_data = 0 }, // v9
    .{ .ec_per_block = 18, .g1_blocks = 2, .g1_data = 68, .g2_blocks = 2, .g2_data = 69 }, // v10
    .{ .ec_per_block = 20, .g1_blocks = 4, .g1_data = 81, .g2_blocks = 0, .g2_data = 0 }, // v11
    .{ .ec_per_block = 24, .g1_blocks = 2, .g1_data = 92, .g2_blocks = 2, .g2_data = 93 }, // v12
    .{ .ec_per_block = 26, .g1_blocks = 4, .g1_data = 107, .g2_blocks = 0, .g2_data = 0 }, // v13
    .{ .ec_per_block = 30, .g1_blocks = 3, .g1_data = 115, .g2_blocks = 1, .g2_data = 116 }, // v14
    .{ .ec_per_block = 22, .g1_blocks = 5, .g1_data = 87, .g2_blocks = 1, .g2_data = 88 }, // v15
    .{ .ec_per_block = 24, .g1_blocks = 5, .g1_data = 98, .g2_blocks = 1, .g2_data = 99 }, // v16
    .{ .ec_per_block = 28, .g1_blocks = 1, .g1_data = 107, .g2_blocks = 5, .g2_data = 108 }, // v17
    .{ .ec_per_block = 30, .g1_blocks = 5, .g1_data = 120, .g2_blocks = 1, .g2_data = 121 }, // v18
    .{ .ec_per_block = 28, .g1_blocks = 3, .g1_data = 113, .g2_blocks = 4, .g2_data = 114 }, // v19
    .{ .ec_per_block = 28, .g1_blocks = 3, .g1_data = 107, .g2_blocks = 5, .g2_data = 108 }, // v20
    .{ .ec_per_block = 28, .g1_blocks = 4, .g1_data = 116, .g2_blocks = 4, .g2_data = 117 }, // v21
    .{ .ec_per_block = 28, .g1_blocks = 2, .g1_data = 111, .g2_blocks = 7, .g2_data = 112 }, // v22
    .{ .ec_per_block = 30, .g1_blocks = 4, .g1_data = 121, .g2_blocks = 5, .g2_data = 122 }, // v23
    .{ .ec_per_block = 30, .g1_blocks = 6, .g1_data = 117, .g2_blocks = 4, .g2_data = 118 }, // v24
};

pub const QrMatrix = struct {
    allocator: std.mem.Allocator,
    version: u8,
    size: usize,
    modules: []u8,

    pub fn deinit(self: *QrMatrix) void {
        self.allocator.free(self.modules);
    }

    pub fn get(self: *const QrMatrix, x: usize, y: usize) bool {
        return self.modules[y * self.size + x] != 0;
    }

    pub fn renderHalfBlocks(self: *const QrMatrix, allocator: std.mem.Allocator, quiet: usize) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        const total = self.size + quiet * 2;
        var y: usize = 0;
        while (y < total) : (y += 2) {
            try out.appendSlice(allocator, "  ");
            for (0..total) |x| {
                const top = self.getWithQuiet(x, y, quiet);
                const bot = if (y + 1 < total) self.getWithQuiet(x, y + 1, quiet) else false;
                // Invert so dark QR modules render as dark ink on a bright background (scannable on dark terminals).
                const ch: []const u8 = switch ((@as(u2, @intFromBool(!top)) << 1) | @as(u2, @intFromBool(!bot))) {
                    0b11 => "█",
                    0b10 => "▀",
                    0b01 => "▄",
                    0b00 => " ",
                };
                try out.appendSlice(allocator, ch);
            }
            try out.append(allocator, '\n');
        }
        return out.toOwnedSlice(allocator);
    }

    fn getWithQuiet(self: *const QrMatrix, x: usize, y: usize, quiet: usize) bool {
        if (x < quiet or y < quiet) return false;
        const mx = x - quiet;
        const my = y - quiet;
        if (mx >= self.size or my >= self.size) return false;
        return self.get(mx, my);
    }
};

pub fn encode(allocator: std.mem.Allocator, data: []const u8) !QrMatrix {
    const version = pickVersion(data.len) orelse return error.QrDataTooLarge;
    const spec = SPECS[version - 1];
    const size: usize = @as(usize, version) * 4 + 17;

    const codewords = try buildCodewords(allocator, version, spec, data);
    defer allocator.free(codewords);

    const modules = try allocator.alloc(u8, size * size);
    errdefer allocator.free(modules);
    @memset(modules, 0);
    const is_func = try allocator.alloc(bool, size * size);
    defer allocator.free(is_func);
    @memset(is_func, false);

    drawFunctionPatterns(version, size, modules, is_func);
    placeDataBits(size, modules, is_func, codewords);

    // Pick mask pattern (0..7) with lowest penalty score.
    var best_mask: u3 = 0;
    var best_penalty: usize = std.math.maxInt(usize);
    for (0..8) |m_usize| {
        const m: u3 = @intCast(m_usize);
        applyMask(size, modules, is_func, m);
        drawFormatBits(size, modules, m);
        const pen = computePenalty(size, modules);
        if (pen < best_penalty) {
            best_penalty = pen;
            best_mask = m;
        }
        applyMask(size, modules, is_func, m);
    }
    applyMask(size, modules, is_func, best_mask);
    drawFormatBits(size, modules, best_mask);
    if (version >= 7) drawVersionBits(version, size, modules);

    return .{
        .allocator = allocator,
        .version = version,
        .size = size,
        .modules = modules,
    };
}

fn pickVersion(len: usize) ?u8 {
    for (SPECS, 0..) |spec, i| {
        const v: u8 = @intCast(i + 1);
        const count_bits: usize = if (v <= 9) 8 else 16;
        const needed_bits = 4 + count_bits + len * 8;
        if (needed_bits <= spec.totalData() * 8) return v;
    }
    return null;
}

fn gfMul(a_in: u8, b_in: u8) u8 {
    var a = a_in;
    var b = b_in;
    var res: u8 = 0;
    for (0..8) |_| {
        if ((b & 1) != 0) res ^= a;
        const hi = (a & 0x80) != 0;
        a <<= 1;
        if (hi) a ^= 0x1D;
        b >>= 1;
    }
    return res;
}

fn rsCompute(data: []const u8, ec_len: usize, out: []u8) void {
    var gen: [32]u8 = @splat(0);
    gen[ec_len - 1] = 1;
    var root: u8 = 1;
    for (0..ec_len) |_| {
        for (0..ec_len) |j| {
            gen[j] = gfMul(gen[j], root);
            if (j + 1 < ec_len) gen[j] ^= gen[j + 1];
        }
        root = gfMul(root, 0x02);
    }

    @memset(out[0..ec_len], 0);
    for (data) |b| {
        const factor = b ^ out[0];
        std.mem.copyForwards(u8, out[0 .. ec_len - 1], out[1..ec_len]);
        out[ec_len - 1] = 0;
        for (0..ec_len) |j| out[j] ^= gfMul(gen[j], factor);
    }
}

fn buildCodewords(allocator: std.mem.Allocator, version: u8, spec: VersionSpec, data: []const u8) ![]u8 {
    const total_data = spec.totalData();
    const raw = try allocator.alloc(u8, total_data);
    defer allocator.free(raw);
    @memset(raw, 0);

    var bit_pos: usize = 0;
    const appendBits = struct {
        fn call(dst: []u8, pos: *usize, val: u32, bits: usize) void {
            var i: usize = bits;
            while (i > 0) {
                i -= 1;
                if (((val >> @intCast(i)) & 1) != 0) {
                    dst[pos.* >> 3] |= @as(u8, 1) << @intCast(7 - (pos.* & 7));
                }
                pos.* += 1;
            }
        }
    }.call;

    appendBits(raw, &bit_pos, 0b0100, 4); // Byte mode
    appendBits(raw, &bit_pos, @intCast(data.len), if (version <= 9) 8 else 16);
    for (data) |b| appendBits(raw, &bit_pos, b, 8);

    const cap_bits = total_data * 8;
    const term = @min(@as(usize, 4), cap_bits - bit_pos);
    bit_pos += term;
    while ((bit_pos & 7) != 0) bit_pos += 1;

    var pad_idx: usize = 0;
    while (bit_pos < cap_bits) : (pad_idx += 1) {
        appendBits(raw, &bit_pos, if ((pad_idx & 1) == 0) 0xEC else 0x11, 8);
    }

    const num_blocks = @as(usize, spec.g1_blocks) + @as(usize, spec.g2_blocks);
    const ec_len: usize = spec.ec_per_block;
    const block_starts = try allocator.alloc(usize, num_blocks);
    defer allocator.free(block_starts);
    const block_lens = try allocator.alloc(usize, num_blocks);
    defer allocator.free(block_lens);
    const ec_buf = try allocator.alloc(u8, num_blocks * ec_len);
    defer allocator.free(ec_buf);

    var off: usize = 0;
    for (0..num_blocks) |bi| {
        const blen: usize = if (bi < spec.g1_blocks) spec.g1_data else spec.g2_data;
        block_starts[bi] = off;
        block_lens[bi] = blen;
        rsCompute(raw[off .. off + blen], ec_len, ec_buf[bi * ec_len .. (bi + 1) * ec_len]);
        off += blen;
    }

    const max_data = @max(@as(usize, spec.g1_data), @as(usize, spec.g2_data));
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (0..max_data) |i| {
        for (0..num_blocks) |bi| {
            if (i < block_lens[bi]) try out.append(allocator, raw[block_starts[bi] + i]);
        }
    }
    for (0..ec_len) |i| {
        for (0..num_blocks) |bi| {
            try out.append(allocator, ec_buf[bi * ec_len + i]);
        }
    }
    return out.toOwnedSlice(allocator);
}

fn setFunc(size: usize, modules: []u8, is_func: []bool, x: usize, y: usize, dark: bool) void {
    modules[y * size + x] = @intFromBool(dark);
    is_func[y * size + x] = true;
}

fn drawFinder(size: usize, modules: []u8, is_func: []bool, cx: isize, cy: isize) void {
    var dy: isize = -4;
    while (dy <= 4) : (dy += 1) {
        var dx: isize = -4;
        while (dx <= 4) : (dx += 1) {
            const xx = cx + dx;
            const yy = cy + dy;
            if (xx < 0 or yy < 0 or xx >= @as(isize, @intCast(size)) or yy >= @as(isize, @intCast(size))) continue;
            const dist = @max(@abs(dx), @abs(dy));
            const dark = dist != 2 and dist != 4;
            setFunc(size, modules, is_func, @intCast(xx), @intCast(yy), dark);
        }
    }
}

fn drawAlignment(size: usize, modules: []u8, is_func: []bool, cx: usize, cy: usize) void {
    var dy: isize = -2;
    while (dy <= 2) : (dy += 1) {
        var dx: isize = -2;
        while (dx <= 2) : (dx += 1) {
            const dist = @max(@abs(dx), @abs(dy));
            setFunc(size, modules, is_func, @intCast(@as(isize, @intCast(cx)) + dx), @intCast(@as(isize, @intCast(cy)) + dy), dist != 1);
        }
    }
}

fn alignmentPositions(version: u8, out: *[7]usize) usize {
    if (version == 1) return 0;
    const count: usize = @as(usize, version) / 7 + 2;
    const last: usize = @as(usize, version) * 4 + 10;
    const step: usize = if (version == 32) 26 else ((@as(usize, version) * 4 + count * 2 + 1) / (count * 2 - 2)) * 2;
    out[0] = 6;
    var i: usize = count - 1;
    var pos: usize = last;
    while (i >= 1) : (i -= 1) {
        out[i] = pos;
        pos -|= step;
    }
    return count;
}

fn drawFunctionPatterns(version: u8, size: usize, modules: []u8, is_func: []bool) void {
    for (0..size) |i| {
        setFunc(size, modules, is_func, 6, i, (i % 2) == 0);
        setFunc(size, modules, is_func, i, 6, (i % 2) == 0);
    }
    drawFinder(size, modules, is_func, 3, 3);
    drawFinder(size, modules, is_func, @intCast(size - 4), 3);
    drawFinder(size, modules, is_func, 3, @intCast(size - 4));

    var pos: [7]usize = undefined;
    const n = alignmentPositions(version, &pos);
    for (0..n) |i| {
        for (0..n) |j| {
            if ((i == 0 and j == 0) or (i == 0 and j == n - 1) or (i == n - 1 and j == 0)) continue;
            drawAlignment(size, modules, is_func, pos[i], pos[j]);
        }
    }

    // Reserve format & dark module areas.
    for (0..9) |i| {
        setFunc(size, modules, is_func, 8, i, false);
        setFunc(size, modules, is_func, i, 8, false);
    }
    for (0..8) |i| {
        setFunc(size, modules, is_func, size - 1 - i, 8, false);
        setFunc(size, modules, is_func, 8, size - 1 - i, false);
    }
    setFunc(size, modules, is_func, 8, size - 8, true);

    if (version >= 7) {
        for (0..6) |i| {
            for (0..3) |j| {
                setFunc(size, modules, is_func, size - 11 + j, i, false);
                setFunc(size, modules, is_func, i, size - 11 + j, false);
            }
        }
    }
}

fn drawFormatBits(size: usize, modules: []u8, mask: u3) void {
    // EC level L = 0b01.
    const data: u32 = (@as(u32, 0b01) << 3) | mask;
    var rem: u32 = data;
    for (0..10) |_| rem = (rem << 1) ^ ((rem >> 9) * 0x537);
    const bits: u32 = ((data << 10) | rem) ^ 0x5412;

    for (0..6) |i| modules[i * size + 8] = @intCast((bits >> @intCast(i)) & 1);
    modules[7 * size + 8] = @intCast((bits >> 6) & 1);
    modules[8 * size + 8] = @intCast((bits >> 7) & 1);
    modules[8 * size + 7] = @intCast((bits >> 8) & 1);
    for (9..15) |i| modules[8 * size + (14 - i)] = @intCast((bits >> @intCast(i)) & 1);

    for (0..8) |i| modules[8 * size + (size - 1 - i)] = @intCast((bits >> @intCast(i)) & 1);
    for (8..15) |i| modules[(size - 15 + i) * size + 8] = @intCast((bits >> @intCast(i)) & 1);
    modules[(size - 8) * size + 8] = 1;
}

fn drawVersionBits(version: u8, size: usize, modules: []u8) void {
    var rem: u32 = version;
    for (0..12) |_| rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
    const bits: u32 = (@as(u32, version) << 12) | rem;
    for (0..18) |i| {
        const bit: u8 = @intCast((bits >> @intCast(i)) & 1);
        const a = size - 11 + (i % 3);
        const b = i / 3;
        modules[b * size + a] = bit;
        modules[a * size + b] = bit;
    }
}

fn placeDataBits(size: usize, modules: []u8, is_func: []const bool, codewords: []const u8) void {
    var bit_idx: usize = 0;
    const total_bits = codewords.len * 8;
    var right: isize = @intCast(size - 1);
    while (right >= 1) : (right -= 2) {
        if (right == 6) right = 5;
        for (0..size) |vert| {
            for (0..2) |j| {
                const x: usize = @intCast(right - @as(isize, @intCast(j)));
                const upward = ((@as(usize, @intCast(right)) + 1) & 2) == 0;
                const y: usize = if (upward) size - 1 - vert else vert;
                if (!is_func[y * size + x] and bit_idx < total_bits) {
                    const bit = (codewords[bit_idx >> 3] >> @intCast(7 - (bit_idx & 7))) & 1;
                    modules[y * size + x] = bit;
                    bit_idx += 1;
                }
            }
        }
    }
}

fn applyMask(size: usize, modules: []u8, is_func: []const bool, mask: u3) void {
    for (0..size) |y| {
        for (0..size) |x| {
            if (is_func[y * size + x]) continue;
            const invert = switch (mask) {
                0 => (x + y) % 2 == 0,
                1 => y % 2 == 0,
                2 => x % 3 == 0,
                3 => (x + y) % 3 == 0,
                4 => (x / 3 + y / 2) % 2 == 0,
                5 => (x * y) % 2 + (x * y) % 3 == 0,
                6 => ((x * y) % 2 + (x * y) % 3) % 2 == 0,
                7 => ((x + y) % 2 + (x * y) % 3) % 2 == 0,
            };
            if (invert) modules[y * size + x] ^= 1;
        }
    }
}

fn computePenalty(size: usize, modules: []const u8) usize {
    var score: usize = 0;
    // Rule 1: adjacent modules in same color (rows & cols).
    for (0..size) |y| {
        var run: usize = 1;
        for (1..size) |x| {
            if (modules[y * size + x] == modules[y * size + x - 1]) {
                run += 1;
                if (run == 5) score += 3 else if (run > 5) score += 1;
            } else {
                run = 1;
            }
        }
    }
    for (0..size) |x| {
        var run: usize = 1;
        for (1..size) |y| {
            if (modules[y * size + x] == modules[(y - 1) * size + x]) {
                run += 1;
                if (run == 5) score += 3 else if (run > 5) score += 1;
            } else {
                run = 1;
            }
        }
    }
    // Rule 2: 2x2 same-color blocks.
    for (0..size - 1) |y| {
        for (0..size - 1) |x| {
            const c = modules[y * size + x];
            if (c == modules[y * size + x + 1] and c == modules[(y + 1) * size + x] and c == modules[(y + 1) * size + x + 1]) {
                score += 3;
            }
        }
    }
    return score;
}

test "qr encodes compact and 665-byte PQ invite URIs and renders half-blocks" {
    const allocator = std.testing.allocator;
    var small = try encode(allocator, "knot://179.67.215.154:7443/test");
    defer small.deinit();
    try std.testing.expectEqual(@as(u8, 2), small.version);
    try std.testing.expect(small.get(0, 0)); // top-left finder corner is dark

    var big_uri: [680]u8 = undefined;
    @memset(&big_uri, 'A');
    var big = try encode(allocator, &big_uri);
    defer big.deinit();
    try std.testing.expectEqual(@as(u8, 18), big.version);
    const rendered = try big.renderHalfBlocks(allocator, 2);
    defer allocator.free(rendered);
    try std.testing.expect(rendered.len > 1000);
}
