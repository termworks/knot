const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;
const compat = @import("../core/compat.zig");
const paths_mod = @import("../core/paths.zig");
const cli = @import("../core/cli.zig");
const ui = @import("../core/ui.zig");
const wire = @import("../mesh/wire.zig");
const client = @import("client.zig");
const fleet_cmd = @import("fleet_cmd.zig");

var g_top_stop = std.atomic.Value(bool).init(false);

fn handleTopSig(_: linux.SIG) callconv(.c) void {
    g_top_stop.store(true, .release);
}

const PeerRow = struct {
    name: []u8,
    role: []u8,
    status: []u8,
    overlay_ipv4: []u8,
    endpoint: []u8,
    path: []u8,
    rtt_ms: u64,
    expires_at: i64,
    expired: bool,
    is_self: bool,
    connected_at_ms: i64,

    fn deinit(self: *PeerRow, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        allocator.free(self.role);
        allocator.free(self.status);
        allocator.free(self.overlay_ipv4);
        allocator.free(self.endpoint);
        allocator.free(self.path);
    }
};

const RttHist = struct {
    name: []u8,
    samples: [10]u64 = @splat(0),
    count: usize = 0,

    fn push(self: *RttHist, v: u64) void {
        if (self.count < self.samples.len) {
            self.samples[self.count] = v;
            self.count += 1;
        } else {
            std.mem.copyForwards(u64, self.samples[0..9], self.samples[1..10]);
            self.samples[9] = v;
        }
    }

    fn renderSparkline(self: *const RttHist, allocator: std.mem.Allocator, st: ui.Style) ![]u8 {
        if (self.count == 0) return ui.paint(allocator, st, st.mute(), "—");
        const bars = [_][]const u8{ "▁", "▂", "▃", "▄", "▅", "▆", "▇", "█" };
        var max_v: u64 = 1;
        for (self.samples[0..self.count]) |s| if (s > max_v) {
            max_v = s;
        };
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        for (self.samples[0..self.count]) |s| {
            const idx: usize = @min(7, (s * 7) / @max(max_v, 10));
            try out.appendSlice(allocator, st.latencyFg(s));
            try out.appendSlice(allocator, bars[idx]);
        }
        try out.appendSlice(allocator, st.reset());
        return out.toOwnedSlice(allocator);
    }
};

const TermGuard = struct {
    orig: ?posix.termios = null,
    active: bool = false,

    fn enter(self: *TermGuard) void {
        if (self.active) return;
        if (posix.tcgetattr(posix.STDIN_FILENO) catch null) |t| {
            self.orig = t;
            var raw = t;
            raw.lflag.ICANON = false;
            raw.lflag.ECHO = false;
            posix.tcsetattr(posix.STDIN_FILENO, .NOW, raw) catch {};
        }
        compat.writeStdout("\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H");
        self.active = true;
    }

    fn leave(self: *TermGuard) void {
        if (!self.active) return;
        compat.writeStdout("\x1b[?25h\x1b[?1049l");
        if (self.orig) |t| {
            posix.tcsetattr(posix.STDIN_FILENO, .NOW, t) catch {};
        }
        self.active = false;
    }
};

pub fn handleTop(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{"config"});
    defer parsed.deinit();

    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    const sock = try p.socketFile();
    defer allocator.free(sock);

    // Quick sanity check that daemon is running before grabbing alt-screen.
    const probe = client.callDaemon(allocator, sock, "{\"call\":\"status\"}") catch {
        ui.printErr(allocator, "knot daemon is not running", .{});
        ui.printHintStderr(allocator, "start it with `knot daemon --userspace` first", .{});
        std.process.exit(1);
    };
    allocator.free(probe);

    g_top_stop.store(false, .release);
    var sa: linux.Sigaction = .{
        .handler = .{ .handler = handleTopSig },
        .mask = linux.sigemptyset(),
        .flags = 0,
    };
    _ = linux.sigaction(linux.SIG.INT, &sa, null);
    _ = linux.sigaction(linux.SIG.TERM, &sa, null);

    var guard = TermGuard{};
    guard.enter();
    defer guard.leave();

    var hist: std.ArrayList(RttHist) = .empty;
    defer {
        for (hist.items) |h| allocator.free(h.name);
        hist.deinit(allocator);
    }

    var selected: usize = 0;
    var show_all = parsed.hasFlag("all");
    var last_msg: []u8 = try allocator.dupe(u8, "");
    defer allocator.free(last_msg);
    var last_poll_ms: i64 = 0;

    var rows: std.ArrayList(PeerRow) = .empty;
    defer {
        for (rows.items) |*r| r.deinit(allocator);
        rows.deinit(allocator);
    }

    var status_resp: ?[]u8 = null;
    defer if (status_resp) |sr| allocator.free(sr);

    while (!g_top_stop.load(.acquire)) {
        const now_ms = compat.nowMs();
        if (last_poll_ms == 0 or now_ms - last_poll_ms >= 1000) {
            last_poll_ms = now_ms;
            if (status_resp) |sr| allocator.free(sr);
            status_resp = client.callDaemon(allocator, sock, "{\"call\":\"status\"}") catch null;

            for (rows.items) |*r| r.deinit(allocator);
            rows.clearRetainingCapacity();
            if (client.callDaemon(allocator, sock, "{\"call\":\"peers\"}")) |pr| {
                defer allocator.free(pr);
                parsePeersInto(allocator, pr, show_all, &rows) catch {};
                for (rows.items) |r| {
                    if (!r.is_self and !std.mem.eql(u8, r.path, "offline")) {
                        recordHist(allocator, &hist, r.name, r.rtt_ms) catch {};
                    }
                }
            } else |_| {}

            if (rows.items.len == 0) {
                selected = 0;
            } else if (selected >= rows.items.len) {
                selected = rows.items.len - 1;
            }

            renderDashboard(allocator, status_resp, rows.items, hist.items, selected, show_all, last_msg) catch {};
        }

        // Poll keyboard with 50ms timeout.
        var pfd = [_]posix.pollfd{.{ .fd = posix.STDIN_FILENO, .events = posix.POLL.IN, .revents = 0 }};
        const prc = linux.poll(&pfd, 1, 50);
        if (linux.errno(prc) != .SUCCESS or prc == 0) continue;
        var kbuf: [8]u8 = undefined;
        const n = compat.readSomeFd(posix.STDIN_FILENO, &kbuf) catch break;
        if (n == 0) break;

        var redraw = false;
        if (kbuf[0] == 'q' or kbuf[0] == 3) {
            break;
        } else if (kbuf[0] == 'j' or (n >= 3 and kbuf[0] == 0x1b and kbuf[1] == '[' and kbuf[2] == 'B')) {
            if (rows.items.len > 0 and selected + 1 < rows.items.len) {
                selected += 1;
                redraw = true;
            }
        } else if (kbuf[0] == 'k' or (n >= 3 and kbuf[0] == 0x1b and kbuf[1] == '[' and kbuf[2] == 'A')) {
            if (selected > 0) {
                selected -= 1;
                redraw = true;
            }
        } else if (kbuf[0] == 'a') {
            show_all = !show_all;
            last_poll_ms = 0;
        } else if (kbuf[0] == 'r') {
            last_poll_ms = 0;
        } else if (kbuf[0] == 'p') {
            if (selected < rows.items.len and !rows.items[selected].is_self) {
                const target = rows.items[selected].name;
                var req: std.ArrayList(u8) = .empty;
                defer req.deinit(allocator);
                try req.appendSlice(allocator, "{\"call\":\"ping\",\"arg\":");
                try wire.jsonEscapeAppend(allocator, &req, target);
                try req.append(allocator, '}');
                allocator.free(last_msg);
                if (client.callDaemon(allocator, sock, req.items)) |resp| {
                    defer allocator.free(resp);
                    if (client.daemonReplyError(allocator, resp)) |e| {
                        defer allocator.free(e);
                        last_msg = try std.fmt.allocPrint(allocator, "ping {s}: {s}", .{ target, e });
                    } else {
                        last_msg = try std.fmt.allocPrint(allocator, "ping {s}: ok", .{target});
                    }
                } else |_| {
                    last_msg = try std.fmt.allocPrint(allocator, "ping {s}: daemon unreachable", .{target});
                }
                last_poll_ms = 0;
            }
        } else if (kbuf[0] == 's' or kbuf[0] == '\r' or kbuf[0] == '\n') {
            if (selected < rows.items.len and !rows.items[selected].is_self) {
                const target = try allocator.dupe(u8, rows.items[selected].name);
                defer allocator.free(target);
                guard.leave();
                const ssh_args = [_][]const u8{target};
                fleet_cmd.handleSsh(allocator, &ssh_args) catch {};
                guard.enter();
                last_poll_ms = 0;
            }
        }

        if (redraw) {
            renderDashboard(allocator, status_resp, rows.items, hist.items, selected, show_all, last_msg) catch {};
        }
    }
}

fn recordHist(allocator: std.mem.Allocator, hist: *std.ArrayList(RttHist), name: []const u8, rtt: u64) !void {
    for (hist.items) |*h| {
        if (std.mem.eql(u8, h.name, name)) {
            h.push(rtt);
            return;
        }
    }
    var item = RttHist{ .name = try allocator.dupe(u8, name) };
    item.push(rtt);
    try hist.append(allocator, item);
}

fn findHist(hist: []const RttHist, name: []const u8) ?*const RttHist {
    for (hist) |*h| {
        if (std.mem.eql(u8, h.name, name)) return h;
    }
    return null;
}

fn parsePeersInto(allocator: std.mem.Allocator, raw: []const u8, show_all: bool, out: *std.ArrayList(PeerRow)) !void {
    const j = try std.json.parseFromSlice(std.json.Value, allocator, raw, .{});
    defer j.deinit();
    if (j.value != .object) return;
    const res = j.value.object.get("result") orelse return;
    if (res != .array or res.array.items.len == 0 or res.array.items[0] != .array) return;
    for (res.array.items[0].array.items) |item| {
        if (item != .object) continue;
        const obj = item.object;
        const status = getStr(obj, "status") orelse "trusted";
        const expired = if (obj.get("expired")) |ev| (ev == .bool and ev.bool) else false;
        if (!show_all and (!std.mem.eql(u8, status, "trusted") or expired)) continue;
        try out.append(allocator, .{
            .name = try allocator.dupe(u8, getStr(obj, "name") orelse "?"),
            .role = try allocator.dupe(u8, getStr(obj, "role") orelse "peer"),
            .status = try allocator.dupe(u8, status),
            .overlay_ipv4 = try allocator.dupe(u8, getStr(obj, "overlay_ipv4") orelse "-"),
            .endpoint = try allocator.dupe(u8, getStr(obj, "endpoint") orelse ""),
            .path = try allocator.dupe(u8, getStr(obj, "path") orelse "offline"),
            .rtt_ms = if (obj.get("rtt_ms")) |rv| (if (rv == .integer and rv.integer >= 0) @intCast(rv.integer) else 0) else 0,
            .expires_at = if (obj.get("expires_at")) |xv| (if (xv == .integer) xv.integer else 0) else 0,
            .expired = expired,
            .is_self = if (obj.get("is_self")) |sv| (sv == .bool and sv.bool) else false,
            .connected_at_ms = if (obj.get("connected_at_ms")) |cv| (if (cv == .integer) cv.integer else 0) else 0,
        });
    }
}

fn renderDashboard(
    allocator: std.mem.Allocator,
    status_raw: ?[]const u8,
    rows: []const PeerRow,
    hist: []const RttHist,
    selected: usize,
    show_all: bool,
    last_msg: []const u8,
) !void {
    const st = ui.Style.init();
    compat.writeStdout("\x1b[H\x1b[J");

    var node_name: []const u8 = "knot";
    var role: []const u8 = "peer";
    var overlay: []const u8 = "-";
    var srflx: []const u8 = "";
    var nat_t: []const u8 = "";
    var vpn_active = false;
    var ephemeral = false;

    const st_json = if (status_raw) |sr| std.json.parseFromSlice(std.json.Value, allocator, sr, .{}) catch null else null;
    defer if (st_json) |sj| sj.deinit();
    if (st_json) |sj| {
        if (sj.value == .object) {
            if (sj.value.object.get("result")) |res| {
                if (res == .array and res.array.items.len > 0 and res.array.items[0] == .object) {
                    const obj = res.array.items[0].object;
                    node_name = getStr(obj, "name") orelse "knot";
                    role = getStr(obj, "role") orelse "peer";
                    overlay = getStr(obj, "overlay_ipv4") orelse "-";
                    srflx = getStr(obj, "srflx") orelse "";
                    nat_t = getStr(obj, "nat_type") orelse "";
                    vpn_active = if (obj.get("vpn_active")) |v| (v == .bool and v.bool) else false;
                    ephemeral = if (obj.get("ephemeral")) |v| (v == .bool and v.bool) else false;
                }
            }
        }
    }

    const mode_lbl = if (ephemeral) "ephemeral PQ" else "hybrid PQ";
    ui.printHeadingBadge(allocator, "knot top", mode_lbl, if (ephemeral) .warn else .ok, "X-Wing + ML-DSA-65 + AES-256-GCM");
    ui.printRule(allocator, 88);
    compat.printStdout(allocator, "  {s}{s}{s} {s}({s}){s}  ·  overlay {s}{s}{s}  ·  vpn {s}{s}{s}", .{
        st.bold(),                              node_name,                          st.reset(),
        st.mute(),                              role,                               st.reset(),
        st.info(),                              overlay,                            st.reset(),
        if (vpn_active) st.ok() else st.mute(), if (vpn_active) "knot0" else "off", st.reset(),
    });
    if (srflx.len > 0) {
        compat.printStdout(allocator, "  ·  nat {s}{s}{s} ({s})", .{ st.accent(), nat_t, st.reset(), srflx });
    }
    compat.writeStdout("\n\n");

    if (rows.len == 0) {
        ui.printHint(allocator, "no peers in roster — press `q` to quit", .{});
    } else {
        const now_sec = compat.nowSec();
        const now_ms = compat.nowMs();
        var owned: std.ArrayList([]u8) = .empty;
        defer {
            for (owned.items) |c| allocator.free(c);
            owned.deinit(allocator);
        }
        var row_buf = try allocator.alloc([8][]const u8, rows.len);
        defer allocator.free(row_buf);
        var row_slices: std.ArrayList([]const []const u8) = .empty;
        defer row_slices.deinit(allocator);

        for (rows, 0..) |r, idx| {
            const is_sel = idx == selected;
            const prefix = if (is_sel) "▸ " else "  ";
            const name_c = try std.fmt.allocPrint(allocator, "{s}{s}{s}{s}{s}", .{
                if (is_sel) st.accent() else st.bright(),
                st.bold(),
                prefix,
                r.name,
                st.reset(),
            });
            try owned.append(allocator, name_c);

            const role_c = try ui.badge(allocator, st, r.role, ui.Style.roleKind(r.role));
            try owned.append(allocator, role_c);

            const state_c = if (std.mem.eql(u8, r.status, "revoked"))
                try ui.paint(allocator, st, st.bad(), "✗ revoked")
            else if (r.expired or std.mem.eql(u8, r.status, "expired"))
                try ui.paint(allocator, st, st.bad(), "✗ expired")
            else if (r.expires_at > 0) blk: {
                var dbuf: [32]u8 = undefined;
                const lbl = try std.fmt.allocPrint(allocator, "◐ {s}", .{ui.formatDuration(&dbuf, r.expires_at - now_sec)});
                defer allocator.free(lbl);
                break :blk try ui.paint(allocator, st, st.warn(), lbl);
            } else try ui.paint(allocator, st, st.ok(), "● trusted");
            try owned.append(allocator, state_c);

            const ip_c = try ui.paint(allocator, st, st.info(), r.overlay_ipv4);
            try owned.append(allocator, ip_c);

            const dot = if (r.is_self or std.mem.eql(u8, r.path, "direct")) "●" else if (std.mem.eql(u8, r.path, "offline")) "○" else "◐";
            const pfg = if (r.is_self) st.info() else st.kindFg(ui.Style.pathKind(r.path));
            const path_c = try std.fmt.allocPrint(allocator, "{s}{s} {s}{s}", .{ pfg, dot, r.path, st.reset() });
            try owned.append(allocator, path_c);

            const rtt_c = if (r.is_self or std.mem.eql(u8, r.path, "offline"))
                try ui.paint(allocator, st, st.mute(), "—")
            else
                try std.fmt.allocPrint(allocator, "{s}{d}ms{s}", .{ st.latencyFg(r.rtt_ms), r.rtt_ms, st.reset() });
            try owned.append(allocator, rtt_c);

            const spark_c = if (r.is_self or std.mem.eql(u8, r.path, "offline"))
                try ui.paint(allocator, st, st.mute(), "—")
            else if (findHist(hist, r.name)) |h|
                try h.renderSparkline(allocator, st)
            else
                try ui.paint(allocator, st, st.mute(), "—");
            try owned.append(allocator, spark_c);

            const up_c = if (r.connected_at_ms > 0 and now_ms >= r.connected_at_ms) blk: {
                var ubuf: [32]u8 = undefined;
                const up_s = ui.formatDuration(&ubuf, @divTrunc(now_ms - r.connected_at_ms, 1000));
                break :blk try ui.paint(allocator, st, st.mute(), up_s);
            } else try ui.paint(allocator, st, st.mute(), "—");
            try owned.append(allocator, up_c);

            row_buf[idx] = .{ name_c, role_c, state_c, ip_c, path_c, rtt_c, spark_c, up_c };
            try row_slices.append(allocator, &row_buf[idx]);
        }
        ui.printTable(allocator, &.{ "NODE", "ROLE", "STATE", "OVERLAY", "PATH", "RTT", "TREND", "UPTIME" }, row_slices.items);
    }

    compat.writeStdout("\n");
    ui.printRule(allocator, 88);
    compat.printStdout(allocator, "  {s}j/k{s} select  ·  {s}Enter/s{s} ssh  ·  {s}p{s} ping/punch  ·  {s}a{s} {s}  ·  {s}r{s} refresh  ·  {s}q{s} quit\n", .{
        st.accent(), st.reset(), st.ok(),                                      st.reset(), st.info(),  st.reset(),
        st.warn(),   st.reset(), if (show_all) "hide expired" else "show all", st.pink(),  st.reset(), st.bad(),
        st.reset(),
    });
    if (last_msg.len > 0) {
        compat.printStdout(allocator, "  {s}› {s}{s}\n", .{ st.mute(), last_msg, st.reset() });
    }
}

pub fn handleEvents(allocator: std.mem.Allocator, args: []const []const u8) !void {
    var parsed = try cli.parse(allocator, args, &.{ "config", "n", "lines" });
    defer parsed.deinit();

    const follow = parsed.hasFlag("f") or parsed.hasFlag("follow");
    const limit: usize = blk: {
        if (parsed.getValue("n") orelse parsed.getValue("lines")) |v| {
            break :blk std.fmt.parseInt(usize, v, 10) catch 50;
        }
        break :blk 50;
    };

    var p = try paths_mod.Paths.resolve(allocator, parsed.hasFlag("system"));
    defer p.deinit();
    const sock = try p.socketFile();
    defer allocator.free(sock);

    g_top_stop.store(false, .release);
    var sa: linux.Sigaction = .{
        .handler = .{ .handler = handleTopSig },
        .mask = linux.sigemptyset(),
        .flags = 0,
    };
    _ = linux.sigaction(linux.SIG.INT, &sa, null);
    _ = linux.sigaction(linux.SIG.TERM, &sa, null);

    const st = ui.Style.init();
    if (!parsed.hasFlag("json")) {
        ui.printHeadingBadge(allocator, "knot events", if (follow) "follow" else "log", .info, "live daemon activity");
        ui.printRule(allocator, 68);
    }

    var last_id: u64 = 0;
    var first = true;
    while (!g_top_stop.load(.acquire)) {
        var rbuf: [64]u8 = undefined;
        const req = try std.fmt.bufPrint(&rbuf, "{{\"call\":\"events\",\"arg\":{d}}}", .{last_id});
        const resp = client.callDaemon(allocator, sock, req) catch {
            if (first) {
                ui.printErr(allocator, "knot daemon is not running", .{});
                ui.printHintStderr(allocator, "start it with `knot daemon --userspace` first", .{});
                std.process.exit(1);
            }
            break;
        };
        defer allocator.free(resp);

        if (parsed.hasFlag("json")) {
            compat.printStdout(allocator, "{s}\n", .{resp});
            if (!follow) return;
        } else {
            const j = std.json.parseFromSlice(std.json.Value, allocator, resp, .{}) catch break;
            defer j.deinit();
            if (j.value == .object) {
                if (j.value.object.get("result")) |res| {
                    if (res == .array and res.array.items.len > 0 and res.array.items[0] == .array) {
                        const items = res.array.items[0].array.items;
                        const start_idx = if (first and items.len > limit) items.len - limit else 0;
                        for (items[start_idx..]) |ev| {
                            if (ev != .object) continue;
                            const obj = ev.object;
                            const id: u64 = if (obj.get("id")) |iv| (if (iv == .integer and iv.integer >= 0) @intCast(iv.integer) else 0) else 0;
                            if (id > last_id) last_id = id;
                            const ts: i64 = if (obj.get("ts")) |tv| (if (tv == .integer) tv.integer else 0) else 0;
                            const kind = getStr(obj, "kind") orelse "info";
                            const peer = getStr(obj, "peer") orelse "-";
                            const msg = getStr(obj, "msg") orelse "";

                            const rem_day: u64 = @intCast(@mod(ts, 86400));
                            const hh = rem_day / 3600;
                            const mm = (rem_day % 3600) / 60;
                            const ss = rem_day % 60;

                            const kind_fg = if (std.mem.eql(u8, kind, "up") or std.mem.eql(u8, kind, "join"))
                                st.ok()
                            else if (std.mem.eql(u8, kind, "down") or std.mem.eql(u8, kind, "revoke"))
                                st.bad()
                            else
                                st.info();
                            const dot = if (std.mem.eql(u8, kind, "up") or std.mem.eql(u8, kind, "join"))
                                "●"
                            else if (std.mem.eql(u8, kind, "down") or std.mem.eql(u8, kind, "revoke"))
                                "✗"
                            else
                                "◈";
                            compat.printStdout(allocator, "  {s}{d:0>2}:{d:0>2}:{d:0>2}{s}  {s}{s} {s:<6}{s}  {s}{s:<12}{s}  {s}\n", .{
                                st.mute(), hh,         mm,   ss,         st.reset(),
                                kind_fg,   dot,        kind, st.reset(), st.bold(),
                                peer,      st.reset(), msg,
                            });
                        }
                        if (first and items.len == 0 and !follow) {
                            ui.printHint(allocator, "no events recorded yet", .{});
                        }
                    }
                }
            }
        }
        first = false;
        if (!follow) break;
        compat.sleepMs(250);
    }
}

fn getStr(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = obj.get(key) orelse return null;
    if (v != .string) return null;
    return v.string;
}
