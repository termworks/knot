const std = @import("std");

pub const OOB_SIGNAL: u8 = 0x01;
pub const OOB_WINCH: u8 = 0x02;
pub const OOB_KEEPALIVE: u8 = 0x03;
pub const OOB_TTY_STATE: u8 = 0x04;
pub const OOB_SSP_DIFF: u8 = 0x05;

pub const MODE_ALT_SCREEN: u8 = 0x01;
pub const MODE_CURSOR_VISIBLE: u8 = 0x02;
pub const MODE_BRACKETED_PASTE: u8 = 0x04;

const ParseState = enum {
    normal,
    esc,
    csi,
    osc,
    osc_esc,
    apc,
    apc_esc,
};

/// Lean headless VT screen-state model & Split-Plane SSP diff engine.
/// Absorbs stdout floods into a bounded grid while routing OSC 44xxx, OSC 8, and Kitty APC sideband verbatim.
pub const ScreenModel = struct {
    pub const MAX_ROWS: u16 = 128;
    pub const MAX_COLS: u16 = 256;

    allocator: std.mem.Allocator,
    rows: u16,
    cols: u16,
    cells: []u8,
    row_hashes: []u64,
    last_sent_hashes: []u64,
    cur_row: u16 = 0,
    cur_col: u16 = 0,
    modes: u8 = MODE_CURSOR_VISIBLE,
    termios_flags: u8 = 0x07,
    state_num: u64 = 0,
    acked_input_seq: u64 = 0,

    pstate: ParseState = .normal,
    csi_buf: [64]u8 = undefined,
    csi_len: usize = 0,
    seq_buf: std.ArrayList(u8) = .empty,

    pub fn init(allocator: std.mem.Allocator, rows_in: u16, cols_in: u16) !ScreenModel {
        const rows = @max(@as(u16, 1), @min(rows_in, MAX_ROWS));
        const cols = @max(@as(u16, 1), @min(cols_in, MAX_COLS));
        const cells = try allocator.alloc(u8, @as(usize, rows) * @as(usize, cols));
        errdefer allocator.free(cells);
        @memset(cells, ' ');
        const row_hashes = try allocator.alloc(u64, rows);
        errdefer allocator.free(row_hashes);
        const last_sent_hashes = try allocator.alloc(u64, rows);
        errdefer allocator.free(last_sent_hashes);
        @memset(last_sent_hashes, 0);
        var m = ScreenModel{
            .allocator = allocator,
            .rows = rows,
            .cols = cols,
            .cells = cells,
            .row_hashes = row_hashes,
            .last_sent_hashes = last_sent_hashes,
        };
        m.rehashAll();
        return m;
    }

    pub fn deinit(self: *ScreenModel) void {
        self.allocator.free(self.cells);
        self.allocator.free(self.row_hashes);
        self.allocator.free(self.last_sent_hashes);
        self.seq_buf.deinit(self.allocator);
    }

    pub fn resize(self: *ScreenModel, rows_in: u16, cols_in: u16) !void {
        const rows = @max(@as(u16, 1), @min(rows_in, MAX_ROWS));
        const cols = @max(@as(u16, 1), @min(cols_in, MAX_COLS));
        if (rows == self.rows and cols == self.cols) return;
        const new_cells = try self.allocator.alloc(u8, @as(usize, rows) * @as(usize, cols));
        errdefer self.allocator.free(new_cells);
        @memset(new_cells, ' ');
        const copy_r = @min(rows, self.rows);
        const copy_c = @min(cols, self.cols);
        for (0..copy_r) |r| {
            const dst_off = r * cols;
            const src_off = r * self.cols;
            @memcpy(new_cells[dst_off .. dst_off + copy_c], self.cells[src_off .. src_off + copy_c]);
        }
        const new_hashes = try self.allocator.alloc(u64, rows);
        errdefer self.allocator.free(new_hashes);
        const new_sent = try self.allocator.alloc(u64, rows);
        errdefer self.allocator.free(new_sent);
        @memset(new_sent, 0);

        self.allocator.free(self.cells);
        self.allocator.free(self.row_hashes);
        self.allocator.free(self.last_sent_hashes);
        self.cells = new_cells;
        self.row_hashes = new_hashes;
        self.last_sent_hashes = new_sent;
        self.rows = rows;
        self.cols = cols;
        self.cur_row = @min(self.cur_row, rows - 1);
        self.cur_col = @min(self.cur_col, cols - 1);
        self.rehashAll();
        self.state_num += 1;
    }

    pub fn rowSlice(self: *const ScreenModel, r: u16) []const u8 {
        const off = @as(usize, r) * @as(usize, self.cols);
        return self.cells[off .. off + self.cols];
    }

    fn rowSliceMut(self: *ScreenModel, r: u16) []u8 {
        const off = @as(usize, r) * @as(usize, self.cols);
        return self.cells[off .. off + self.cols];
    }

    fn hashRow(slice: []const u8) u64 {
        var h: u64 = 0xcbf29ce484222325;
        for (slice) |b| {
            h ^= b;
            h *%= 0x100000001b3;
        }
        return if (h == 0) 1 else h;
    }

    fn rehashRow(self: *ScreenModel, r: u16) void {
        self.row_hashes[r] = hashRow(self.rowSlice(r));
    }

    fn rehashAll(self: *ScreenModel) void {
        for (0..self.rows) |r| self.rehashRow(@intCast(r));
    }

    fn scrollUp(self: *ScreenModel) void {
        if (self.rows <= 1) {
            @memset(self.cells, ' ');
            self.rehashAll();
            return;
        }
        const stride: usize = self.cols;
        const move_len = (@as(usize, self.rows) - 1) * stride;
        std.mem.copyForwards(u8, self.cells[0..move_len], self.cells[stride .. stride + move_len]);
        @memset(self.cells[move_len .. move_len + stride], ' ');
        self.rehashAll();
    }

    fn isRetainedSidebandOsc(seq: []const u8) bool {
        // Retain ./term OSC 44xxx extensions, OSC 8 hyperlinks, and OSC 52 clipboard verbatim.
        if (std.mem.startsWith(u8, seq, "\x1b]44")) return true;
        if (std.mem.startsWith(u8, seq, "\x1b]8;")) return true;
        if (std.mem.startsWith(u8, seq, "\x1b]52;")) return true;
        return false;
    }

    /// Feed raw PTY output into the screen grid; appends retained sideband sequences (OSC 44xxx, OSC 8, Kitty APC) to `sideband`.
    pub fn feedPtyBytes(self: *ScreenModel, bytes: []const u8, sideband: ?*std.ArrayList(u8)) void {
        if (bytes.len == 0) return;
        for (bytes) |b| {
            switch (self.pstate) {
                .normal => {
                    if (b == 0x1b) {
                        self.pstate = .esc;
                    } else if (b == '\r') {
                        self.cur_col = 0;
                    } else if (b == '\n') {
                        if (self.cur_row + 1 >= self.rows) {
                            self.scrollUp();
                        } else {
                            self.cur_row += 1;
                        }
                    } else if (b == 0x08) {
                        if (self.cur_col > 0) self.cur_col -= 1;
                    } else if (b == '\t') {
                        self.cur_col = @min(self.cols - 1, ((self.cur_col / 8) + 1) * 8);
                    } else if (b >= 0x20 and b < 0x7f) {
                        const row = self.rowSliceMut(self.cur_row);
                        row[self.cur_col] = b;
                        self.rehashRow(self.cur_row);
                        if (self.cur_col + 1 >= self.cols) {
                            self.cur_col = 0;
                            if (self.cur_row + 1 >= self.rows) {
                                self.scrollUp();
                            } else {
                                self.cur_row += 1;
                            }
                        } else {
                            self.cur_col += 1;
                        }
                    }
                },
                .esc => {
                    if (b == '[') {
                        self.csi_len = 0;
                        self.pstate = .csi;
                    } else if (b == ']') {
                        self.seq_buf.clearRetainingCapacity();
                        self.seq_buf.appendSlice(self.allocator, "\x1b]") catch {};
                        self.pstate = .osc;
                    } else if (b == '_') {
                        self.seq_buf.clearRetainingCapacity();
                        self.seq_buf.appendSlice(self.allocator, "\x1b_") catch {};
                        self.pstate = .apc;
                    } else {
                        self.pstate = .normal;
                    }
                },
                .csi => {
                    if (b >= 0x40 and b <= 0x7e) {
                        self.applyCsi(b);
                        self.pstate = .normal;
                    } else if (self.csi_len < self.csi_buf.len) {
                        self.csi_buf[self.csi_len] = b;
                        self.csi_len += 1;
                    }
                },
                .osc => {
                    if (b == 0x07) {
                        self.seq_buf.append(self.allocator, 0x07) catch {};
                        if (sideband) |sb| {
                            if (isRetainedSidebandOsc(self.seq_buf.items)) {
                                sb.appendSlice(self.allocator, self.seq_buf.items) catch {};
                            }
                        }
                        self.pstate = .normal;
                    } else if (b == 0x1b) {
                        self.pstate = .osc_esc;
                    } else if (self.seq_buf.items.len < 16384) {
                        self.seq_buf.append(self.allocator, b) catch {};
                    }
                },
                .osc_esc => {
                    if (b == '\\') {
                        self.seq_buf.appendSlice(self.allocator, "\x1b\\") catch {};
                        if (sideband) |sb| {
                            if (isRetainedSidebandOsc(self.seq_buf.items)) {
                                sb.appendSlice(self.allocator, self.seq_buf.items) catch {};
                            }
                        }
                        self.pstate = .normal;
                    } else {
                        self.pstate = .osc;
                    }
                },
                .apc => {
                    if (b == 0x1b) {
                        self.pstate = .apc_esc;
                    } else if (self.seq_buf.items.len < 65536) {
                        self.seq_buf.append(self.allocator, b) catch {};
                    }
                },
                .apc_esc => {
                    if (b == '\\') {
                        self.seq_buf.appendSlice(self.allocator, "\x1b\\") catch {};
                        // Retain Kitty graphics protocol APC (_G...) verbatim on reliable sideband.
                        if (sideband) |sb| {
                            if (std.mem.startsWith(u8, self.seq_buf.items, "\x1b_G")) {
                                sb.appendSlice(self.allocator, self.seq_buf.items) catch {};
                            }
                        }
                        self.pstate = .normal;
                    } else {
                        self.pstate = .apc;
                    }
                },
            }
        }
        self.state_num += 1;
    }

    fn applyCsi(self: *ScreenModel, final: u8) void {
        const params = self.csi_buf[0..self.csi_len];
        if (params.len > 0 and params[0] == '?') {
            const p = params[1..];
            if (std.mem.eql(u8, p, "1049") or std.mem.eql(u8, p, "47")) {
                if (final == 'h') {
                    self.modes |= MODE_ALT_SCREEN;
                    @memset(self.cells, ' ');
                    self.cur_row = 0;
                    self.cur_col = 0;
                    self.rehashAll();
                } else if (final == 'l') {
                    self.modes &= ~MODE_ALT_SCREEN;
                }
            } else if (std.mem.eql(u8, p, "25")) {
                if (final == 'h') self.modes |= MODE_CURSOR_VISIBLE else if (final == 'l') self.modes &= ~MODE_CURSOR_VISIBLE;
            } else if (std.mem.eql(u8, p, "2004")) {
                if (final == 'h') self.modes |= MODE_BRACKETED_PASTE else if (final == 'l') self.modes &= ~MODE_BRACKETED_PASTE;
            }
            return;
        }
        switch (final) {
            'H', 'f' => {
                var r: u16 = 1;
                var c: u16 = 1;
                if (std.mem.indexOfScalar(u8, params, ';')) |semi| {
                    r = std.fmt.parseInt(u16, params[0..semi], 10) catch 1;
                    c = std.fmt.parseInt(u16, params[semi + 1 ..], 10) catch 1;
                } else if (params.len > 0) {
                    r = std.fmt.parseInt(u16, params, 10) catch 1;
                }
                self.cur_row = @min(if (r > 0) r - 1 else 0, self.rows - 1);
                self.cur_col = @min(if (c > 0) c - 1 else 0, self.cols - 1);
            },
            'J' => {
                const n = std.fmt.parseInt(u16, params, 10) catch 0;
                if (n == 2 or n == 3) {
                    @memset(self.cells, ' ');
                    self.rehashAll();
                } else if (n == 0) {
                    const row = self.rowSliceMut(self.cur_row);
                    @memset(row[self.cur_col..], ' ');
                    self.rehashRow(self.cur_row);
                    var rr = self.cur_row + 1;
                    while (rr < self.rows) : (rr += 1) {
                        @memset(self.rowSliceMut(rr), ' ');
                        self.rehashRow(rr);
                    }
                }
            },
            'K' => {
                const n = std.fmt.parseInt(u16, params, 10) catch 0;
                const row = self.rowSliceMut(self.cur_row);
                if (n == 0) {
                    @memset(row[self.cur_col..], ' ');
                } else if (n == 1) {
                    @memset(row[0..@min(@as(usize, self.cur_col) + 1, row.len)], ' ');
                } else if (n == 2) {
                    @memset(row, ' ');
                }
                self.rehashRow(self.cur_row);
            },
            'A' => {
                const n = @max(@as(u16, 1), std.fmt.parseInt(u16, params, 10) catch 1);
                self.cur_row -|= n;
            },
            'B' => {
                const n = @max(@as(u16, 1), std.fmt.parseInt(u16, params, 10) catch 1);
                self.cur_row = @min(self.rows - 1, self.cur_row +| n);
            },
            'C' => {
                const n = @max(@as(u16, 1), std.fmt.parseInt(u16, params, 10) catch 1);
                self.cur_col = @min(self.cols - 1, self.cur_col +| n);
            },
            'D' => {
                const n = @max(@as(u16, 1), std.fmt.parseInt(u16, params, 10) catch 1);
                self.cur_col -|= n;
            },
            else => {},
        }
    }

    /// Encode dirty rows since the last sent snapshot into a single bounded SSP diff datagram payload.
    pub fn encodeDiffDatagram(self: *ScreenModel, out: *std.ArrayList(u8), max_bytes: usize) !bool {
        var dirty_count: u16 = 0;
        for (0..self.rows) |r| {
            if (self.row_hashes[r] != self.last_sent_hashes[r]) dirty_count += 1;
        }
        if (dirty_count == 0) return false;

        out.clearRetainingCapacity();
        var hdr: [28]u8 = undefined;
        hdr[0] = OOB_SSP_DIFF;
        std.mem.writeInt(u64, hdr[1..9], self.state_num, .big);
        std.mem.writeInt(u64, hdr[9..17], self.acked_input_seq, .big);
        hdr[17] = self.modes;
        hdr[18] = self.termios_flags;
        std.mem.writeInt(u16, hdr[19..21], self.rows, .big);
        std.mem.writeInt(u16, hdr[21..23], self.cols, .big);
        std.mem.writeInt(u16, hdr[23..25], self.cur_row, .big);
        std.mem.writeInt(u16, hdr[25..27], self.cur_col, .big);
        hdr[27] = 0;
        try out.appendSlice(self.allocator, &hdr);

        var packed_rows: u8 = 0;
        for (0..self.rows) |r_idx| {
            if (self.row_hashes[r_idx] == self.last_sent_hashes[r_idx]) continue;
            const r: u16 = @intCast(r_idx);
            const full_row = self.rowSlice(r);
            const trimmed = std.mem.trimEnd(u8, full_row, " ");
            if (out.items.len + 4 + trimmed.len > max_bytes) break;
            var rh: [4]u8 = undefined;
            std.mem.writeInt(u16, rh[0..2], r, .big);
            std.mem.writeInt(u16, rh[2..4], @intCast(trimmed.len), .big);
            try out.appendSlice(self.allocator, &rh);
            try out.appendSlice(self.allocator, trimmed);
            self.last_sent_hashes[r_idx] = self.row_hashes[r_idx];
            packed_rows += 1;
            if (packed_rows == 255) break;
        }
        out.items[27] = packed_rows;
        return packed_rows > 0;
    }
};

/// Client-side latest-wins SSP diff applier rendering clean ANSI updates.
pub const SspClientReceiver = struct {
    last_state_num: u64 = 0,
    last_modes: u8 = MODE_CURSOR_VISIBLE,
    termios_flags: u8 = 0x07,

    pub fn applyDiffDatagram(
        self: *SspClientReceiver,
        allocator: std.mem.Allocator,
        payload: []const u8,
        ansi_out: *std.ArrayList(u8),
    ) !bool {
        if (payload.len < 28 or payload[0] != OOB_SSP_DIFF) return false;
        const state_num = std.mem.readInt(u64, payload[1..9], .big);
        // Latest-wins semantics: drop stale or out-of-order datagrams immediately.
        if (state_num <= self.last_state_num) return false;
        self.last_state_num = state_num;

        const modes = payload[17];
        self.termios_flags = payload[18];
        const cur_row = std.mem.readInt(u16, payload[23..25], .big);
        const cur_col = std.mem.readInt(u16, payload[25..27], .big);
        const row_count: usize = payload[27];

        var nbuf: [32]u8 = undefined;
        if ((modes & MODE_ALT_SCREEN) != (self.last_modes & MODE_ALT_SCREEN)) {
            try ansi_out.appendSlice(allocator, if ((modes & MODE_ALT_SCREEN) != 0) "\x1b[?1049h" else "\x1b[?1049l");
        }
        if ((modes & MODE_BRACKETED_PASTE) != (self.last_modes & MODE_BRACKETED_PASTE)) {
            try ansi_out.appendSlice(allocator, if ((modes & MODE_BRACKETED_PASTE) != 0) "\x1b[?2004h" else "\x1b[?2004l");
        }
        self.last_modes = modes;

        var pos: usize = 28;
        for (0..row_count) |_| {
            if (pos + 4 > payload.len) break;
            const r = std.mem.readInt(u16, payload[pos..][0..2], .big);
            const rlen = std.mem.readInt(u16, payload[pos + 2 ..][0..2], .big);
            pos += 4;
            if (pos + rlen > payload.len) break;
            const row_txt = payload[pos .. pos + rlen];
            pos += rlen;
            const cup = try std.fmt.bufPrint(&nbuf, "\x1b[{d};1H", .{@as(u32, r) + 1});
            try ansi_out.appendSlice(allocator, cup);
            try ansi_out.appendSlice(allocator, row_txt);
            try ansi_out.appendSlice(allocator, "\x1b[K");
        }
        const final_cup = try std.fmt.bufPrint(&nbuf, "\x1b[{d};{d}H", .{ @as(u32, cur_row) + 1, @as(u32, cur_col) + 1 });
        try ansi_out.appendSlice(allocator, final_cup);
        try ansi_out.appendSlice(allocator, if ((modes & MODE_CURSOR_VISIBLE) != 0) "\x1b[?25h" else "\x1b[?25l");
        return true;
    }
};

test "Split-Plane SSP absorbs flood, preserves OSC 44xxx/OSC 8/Kitty sideband, and enforces latest-wins" {
    const allocator = std.testing.allocator;
    var screen = try ScreenModel.init(allocator, 24, 80);
    defer screen.deinit();

    var sideband: std.ArrayList(u8) = .empty;
    defer sideband.deinit(allocator);

    // Feed 5000 lines of flood + OSC 44xxx + OSC 8 hyperlink + Kitty graphics APC.
    for (0..500) |_| {
        screen.feedPtyBytes("flood-line-0123456789abcdefghijklmnopqrstuvwxyz\r\n", &sideband);
    }
    screen.feedPtyBytes("\x1b]44200;set;layer=hud;text=ok\x1b\\", &sideband);
    screen.feedPtyBytes("\x1b]8;;file:///tmp/a.txt\x1b\\a.txt\x1b]8;;\x1b\\", &sideband);
    screen.feedPtyBytes("\x1b_Ga=T,f=100;AAAA\x1b\\", &sideband);
    screen.feedPtyBytes("\x1b[2J\x1b[1;1Hprompt$ ", &sideband);

    // All ./term sideband protocols are preserved 100% intact.
    try std.testing.expect(std.mem.indexOf(u8, sideband.items, "\x1b]44200;set;layer=hud;text=ok\x1b\\") != null);
    try std.testing.expect(std.mem.indexOf(u8, sideband.items, "\x1b]8;;file:///tmp/a.txt\x1b\\") != null);
    try std.testing.expect(std.mem.indexOf(u8, sideband.items, "\x1b_Ga=T,f=100;AAAA\x1b\\") != null);

    // Diff datagram collapses the entire flood into a tiny single packet.
    var dgram: std.ArrayList(u8) = .empty;
    defer dgram.deinit(allocator);
    try std.testing.expect(try screen.encodeDiffDatagram(&dgram, 1200));
    try std.testing.expect(dgram.items.len < 256);

    var rx = SspClientReceiver{};
    var ansi: std.ArrayList(u8) = .empty;
    defer ansi.deinit(allocator);
    try std.testing.expect(try rx.applyDiffDatagram(allocator, dgram.items, &ansi));
    try std.testing.expect(std.mem.indexOf(u8, ansi.items, "prompt$") != null);
    try std.testing.expect(std.mem.indexOf(u8, ansi.items, "\x1b[1;9H") != null);

    // Replaying or receiving an older state_num is discarded cleanly (latest-wins).
    ansi.clearRetainingCapacity();
    try std.testing.expect(!(try rx.applyDiffDatagram(allocator, dgram.items, &ansi)));
    try std.testing.expectEqual(@as(usize, 0), ansi.items.len);
}
