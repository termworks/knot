const std = @import("std");
const compat = @import("../core/compat.zig");
const config_mod = @import("../core/lua/config.zig");
const identity_mod = @import("../mesh/identity.zig");
const roster_mod = @import("../mesh/roster.zig");
const invite_mod = @import("../mesh/invite.zig");
const wire = @import("../mesh/wire.zig");
const qs = @import("../mesh/quic_session.zig");
const peer_mgr = @import("../mesh/peer_mgr.zig");
const rbsr = @import("rbsr.zig");
const ledger_mod = @import("ledger.zig");
const adapter_mod = @import("adapter.zig");
const pipe_mod = @import("pipe.zig");

pub const SyncReport = struct {
    pulled: usize = 0,
    pushed: usize = 0,
    matched_scopes: usize = 0,
};

/// Server-side handler for QUIC stream 0x30 (RBSR sync & zero-install blind relay).
pub const ActiveRbsrStream = struct {
    allocator: std.mem.Allocator,
    session: *qs.PeerSession,
    stream_id: u64,
    rx_buf: std.ArrayList(u8) = .empty,
    relay_dir: []u8,
    ledgers_dir: []u8,
    tool_name: ?[]u8 = null,
    scope_name: ?[]u8 = null,
    blind_store: ?rbsr.BlindRelayStore = null,
    done: bool = false,

    pub fn init(
        allocator: std.mem.Allocator,
        session: *qs.PeerSession,
        stream_id: u64,
        relay_dir: []const u8,
        ledgers_dir: []const u8,
    ) !*ActiveRbsrStream {
        const s = try allocator.create(ActiveRbsrStream);
        s.* = .{
            .allocator = allocator,
            .session = session,
            .stream_id = stream_id,
            .relay_dir = try allocator.dupe(u8, relay_dir),
            .ledgers_dir = try allocator.dupe(u8, ledgers_dir),
        };
        return s;
    }

    pub fn deinit(self: *ActiveRbsrStream) void {
        if (self.blind_store) |*bs| {
            bs.save() catch {};
            bs.deinit();
        }
        if (self.tool_name) |t| self.allocator.free(t);
        if (self.scope_name) |sc| self.allocator.free(sc);
        self.allocator.free(self.relay_dir);
        self.allocator.free(self.ledgers_dir);
        self.rx_buf.deinit(self.allocator);
        self.allocator.destroy(self);
    }

    pub fn tick(self: *ActiveRbsrStream, mgr: *peer_mgr.PeerManager) bool {
        if (self.done) return false;
        var tmp: [16384]u8 = undefined;
        var eof = false;
        while (true) {
            const n = self.session.transport.receiveFromStream(self.stream_id, &tmp) catch |err| {
                if (err == error.StreamClosed) eof = true;
                break;
            };
            if (n == 0) break;
            self.rx_buf.appendSlice(self.allocator, tmp[0..n]) catch break;
        }

        while (wire.tryPopFrameFromBuffer(self.allocator, &self.rx_buf, 8 * 1024 * 1024) catch null) |frame| {
            defer self.allocator.free(frame);
            self.handleFrame(mgr, frame) catch |err| {
                const emsg = std.fmt.allocPrint(self.allocator, "{{\"ok\":false,\"error\":\"{s}\"}}", .{@errorName(err)}) catch "{\"ok\":false}";
                defer if (emsg.len > 12) self.allocator.free(emsg);
                wire.writeFrameQuic(&self.session.transport, self.stream_id, emsg) catch {};
                self.session.transport.closeStream(self.stream_id) catch {};
                self.done = true;
                return false;
            };
        }

        if (eof) {
            self.done = true;
        }
        return !self.done;
    }

    fn handleFrame(self: *ActiveRbsrStream, mgr: *peer_mgr.PeerManager, raw: []const u8) !void {
        const parsed = try std.json.parseFromSlice(std.json.Value, self.allocator, raw, .{});
        defer parsed.deinit();
        if (parsed.value != .object) return error.InvalidRbsrFrame;
        const obj = parsed.value.object;
        const op = getStr(obj, "op") orelse return error.MissingOp;

        if (std.mem.eql(u8, op, "open")) {
            const tool = getStr(obj, "tool") orelse return error.MissingTool;
            const scope = getStr(obj, "scope") orelse return error.MissingScope;

            var cap_buf: [160]u8 = undefined;
            const cap = try std.fmt.bufPrint(&cap_buf, "rbsr:{s}", .{tool});
            if (mgr.roster.findPeerByDid(self.session.peer_did)) |peer| {
                if (!peer.allowsCapability(mgr.config, cap)) return error.AccessDenied;
            }

            if (self.tool_name) |t| self.allocator.free(t);
            if (self.scope_name) |sc| self.allocator.free(sc);
            self.tool_name = try self.allocator.dupe(u8, tool);
            self.scope_name = try self.allocator.dupe(u8, scope);

            // Load blind relay store (works even when the tool binary is NOT installed on this node!).
            if (self.blind_store) |*bs| bs.deinit();
            self.blind_store = try rbsr.BlindRelayStore.load(self.allocator, self.relay_dir, tool, scope);
            try wire.writeFrameQuic(&self.session.transport, self.stream_id, "{\"ok\":true}");
            return;
        }

        const bs = &(self.blind_store orelse return error.NotOpen);

        if (std.mem.eql(u8, op, "range")) {
            const lo = getStr(obj, "lo") orelse "";
            const hi = getStr(obj, "hi") orelse "";
            const fp_hex = getStr(obj, "fp") orelse return error.MissingFp;
            const want_fp = rbsr.parseFpHex(fp_hex) orelse return error.InvalidFp;

            const sorted = try bs.toSortedMeta(self.allocator);
            defer {
                for (sorted) |*it| it.deinit(self.allocator);
                self.allocator.free(sorted);
            }

            var rep = try rbsr.answerRange(self.allocator, sorted, lo, hi, want_fp);
            defer rep.deinit(self.allocator);

            var out: std.ArrayList(u8) = .empty;
            defer out.deinit(self.allocator);
            switch (rep) {
                .match => try out.appendSlice(self.allocator, "{\"kind\":\"match\"}"),
                .leaf => |leaf| {
                    try out.appendSlice(self.allocator, "{\"kind\":\"leaf\",\"items\":[");
                    var nbuf: [32]u8 = undefined;
                    for (leaf.items, 0..) |it, i| {
                        if (i > 0) try out.append(self.allocator, ',');
                        try out.appendSlice(self.allocator, "{\"id\":");
                        try wire.jsonEscapeAppend(self.allocator, &out, it.id);
                        try out.appendSlice(self.allocator, ",\"rev\":");
                        try out.appendSlice(self.allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{it.stamp.rev}));
                        try out.appendSlice(self.allocator, ",\"del\":");
                        try out.appendSlice(self.allocator, if (it.stamp.del) "true" else "false");
                        try out.appendSlice(self.allocator, ",\"tie\":");
                        const th = it.stamp.tieHex();
                        try wire.jsonEscapeAppend(self.allocator, &out, &th);
                        try out.append(self.allocator, '}');
                    }
                    try out.appendSlice(self.allocator, "]}");
                },
                .split => |sp| {
                    try out.appendSlice(self.allocator, "{\"kind\":\"split\",\"mid\":");
                    try wire.jsonEscapeAppend(self.allocator, &out, sp.mid);
                    try out.appendSlice(self.allocator, ",\"left_fp\":");
                    const lh = rbsr.fpToHex(sp.left_fp);
                    try wire.jsonEscapeAppend(self.allocator, &out, &lh);
                    try out.appendSlice(self.allocator, ",\"right_fp\":");
                    const rh = rbsr.fpToHex(sp.right_fp);
                    try wire.jsonEscapeAppend(self.allocator, &out, &rh);
                    try out.append(self.allocator, '}');
                },
            }
            try wire.writeFrameQuic(&self.session.transport, self.stream_id, out.items);
            return;
        }

        if (std.mem.eql(u8, op, "get")) {
            const id = getStr(obj, "id") orelse return error.MissingId;
            const rec = bs.get(id) orelse {
                try wire.writeFrameQuic(&self.session.transport, self.stream_id, "{\"ok\":false,\"error\":\"not_found\"}");
                return;
            };
            var out: std.ArrayList(u8) = .empty;
            defer out.deinit(self.allocator);
            var nbuf: [32]u8 = undefined;
            try out.appendSlice(self.allocator, "{\"ok\":true,\"id\":");
            try wire.jsonEscapeAppend(self.allocator, &out, rec.id);
            try out.appendSlice(self.allocator, ",\"rev\":");
            try out.appendSlice(self.allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{rec.stamp.rev}));
            try out.appendSlice(self.allocator, ",\"del\":");
            try out.appendSlice(self.allocator, if (rec.stamp.del) "true" else "false");
            try out.appendSlice(self.allocator, ",\"tie\":");
            const th = rec.stamp.tieHex();
            try wire.jsonEscapeAppend(self.allocator, &out, &th);
            try out.appendSlice(self.allocator, ",\"payload_b64\":");
            const enc_len = std.base64.standard.Encoder.calcSize(rec.payload.len);
            const enc = try self.allocator.alloc(u8, enc_len);
            defer self.allocator.free(enc);
            _ = std.base64.standard.Encoder.encode(enc, rec.payload);
            try wire.jsonEscapeAppend(self.allocator, &out, enc);
            try out.append(self.allocator, '}');
            try wire.writeFrameQuic(&self.session.transport, self.stream_id, out.items);
            return;
        }

        if (std.mem.eql(u8, op, "put")) {
            const id = getStr(obj, "id") orelse return error.MissingId;
            const rev_v = obj.get("rev") orelse return error.MissingRev;
            if (rev_v != .integer or rev_v.integer < 0) return error.InvalidRev;
            const del = if (obj.get("del")) |d| (d == .bool and d.bool) else false;
            const tie_s = getStr(obj, "tie") orelse "";
            const pay_b64 = getStr(obj, "payload_b64") orelse "";

            const dec_len = try std.base64.standard.Decoder.calcSizeForSlice(pay_b64);
            const pay = try self.allocator.alloc(u8, dec_len);
            defer self.allocator.free(pay);
            try std.base64.standard.Decoder.decode(pay, pay_b64);

            const stamp = rbsr.Stamp{
                .rev = @intCast(rev_v.integer),
                .del = del,
                .tie = rbsr.Stamp.parseTieHex(tie_s),
            };
            const applied = try bs.apply(id, stamp, pay);
            if (applied) try bs.save();
            try wire.writeFrameQuic(&self.session.transport, self.stream_id, if (applied) "{\"ok\":true,\"applied\":true}" else "{\"ok\":true,\"applied\":false}");
            return;
        }

        if (std.mem.eql(u8, op, "close")) {
            try bs.save();
            try wire.writeFrameQuic(&self.session.transport, self.stream_id, "{\"ok\":true}");
            self.session.transport.closeStream(self.stream_id) catch {};
            self.done = true;
            return;
        }
    }
};

const RbsrConn = union(enum) {
    quic: struct {
        mgr: *peer_mgr.PeerManager,
        sess: *qs.PeerSession,
        sid: u64,
        rx_buf: *std.ArrayList(u8),
    },
    fd: std.posix.socket_t,
};

fn rbsrRpcConn(allocator: std.mem.Allocator, conn: RbsrConn, req: []const u8) ![]u8 {
    switch (conn) {
        .quic => |q| return rbsrRpc(allocator, q.mgr, q.sess, q.sid, q.rx_buf, req),
        .fd => |fd| {
            try wire.writeFrameFd(fd, req);
            return wire.readFrameFd(allocator, fd, 8 * 1024 * 1024);
        },
    }
}

/// Reconcile one `(tool, scope)` between a local `BlindRelayStore` and a remote peer over QUIC stream 0x30.
pub fn syncStoreOverQuic(
    allocator: std.mem.Allocator,
    mgr: *peer_mgr.PeerManager,
    sess: *qs.PeerSession,
    tool: []const u8,
    scope: []const u8,
    local_store: *rbsr.BlindRelayStore,
    allow_pull: bool,
    allow_push: bool,
    dry_run: bool,
) !SyncReport {
    const sid = try sess.transport.openStream();
    try sess.transport.sendOnStream(sid, &[_]u8{@backingInt(wire.StreamKind.rbsr)});
    var rx_buf: std.ArrayList(u8) = .empty;
    defer rx_buf.deinit(allocator);
    const report = try syncStoreOverConn(allocator, .{ .quic = .{
        .mgr = mgr,
        .sess = sess,
        .sid = sid,
        .rx_buf = &rx_buf,
    } }, tool, scope, local_store, allow_pull, allow_push, dry_run);
    sess.transport.closeStream(sid) catch {};
    return report;
}

pub fn syncStoreOverFd(
    allocator: std.mem.Allocator,
    stream_fd: std.posix.socket_t,
    tool: []const u8,
    scope: []const u8,
    local_store: *rbsr.BlindRelayStore,
    allow_pull: bool,
    allow_push: bool,
    dry_run: bool,
) !SyncReport {
    return syncStoreOverConn(allocator, .{ .fd = stream_fd }, tool, scope, local_store, allow_pull, allow_push, dry_run);
}

fn syncStoreOverConn(
    allocator: std.mem.Allocator,
    conn: RbsrConn,
    tool: []const u8,
    scope: []const u8,
    local_store: *rbsr.BlindRelayStore,
    allow_pull: bool,
    allow_push: bool,
    dry_run: bool,
) !SyncReport {
    // 1. Open scope on remote.
    {
        var open_req: std.ArrayList(u8) = .empty;
        defer open_req.deinit(allocator);
        try open_req.appendSlice(allocator, "{\"op\":\"open\",\"tool\":");
        try wire.jsonEscapeAppend(allocator, &open_req, tool);
        try open_req.appendSlice(allocator, ",\"scope\":");
        try wire.jsonEscapeAppend(allocator, &open_req, scope);
        try open_req.append(allocator, '}');
        const resp = try rbsrRpcConn(allocator, conn, open_req.items);
        defer allocator.free(resp);
        if (std.mem.indexOf(u8, resp, "\"ok\":true") == null) return error.RbsrRejected;
    }

    const sorted = try local_store.toSortedMeta(allocator);
    defer {
        for (sorted) |*it| it.deinit(allocator);
        allocator.free(sorted);
    }

    const RangeTask = struct { lo: []u8, hi: []u8 };
    var stack: std.ArrayList(RangeTask) = .empty;
    defer {
        for (stack.items) |t| {
            allocator.free(t.lo);
            allocator.free(t.hi);
        }
        stack.deinit(allocator);
    }
    try stack.append(allocator, .{ .lo = try allocator.dupe(u8, ""), .hi = try allocator.dupe(u8, "") });

    var to_pull: std.ArrayList([]u8) = .empty;
    defer {
        for (to_pull.items) |s| allocator.free(s);
        to_pull.deinit(allocator);
    }
    var to_push: std.ArrayList([]u8) = .empty;
    defer {
        for (to_push.items) |s| allocator.free(s);
        to_push.deinit(allocator);
    }

    var report = SyncReport{};

    while (stack.items.len > 0) {
        const task = stack.pop().?;
        defer {
            allocator.free(task.lo);
            allocator.free(task.hi);
        }

        const local_fp = rbsr.rangeFp(sorted, task.lo, task.hi);
        const fp_hex = rbsr.fpToHex(local_fp);

        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(allocator);
        try req.appendSlice(allocator, "{\"op\":\"range\",\"lo\":");
        try wire.jsonEscapeAppend(allocator, &req, task.lo);
        try req.appendSlice(allocator, ",\"hi\":");
        try wire.jsonEscapeAppend(allocator, &req, task.hi);
        try req.appendSlice(allocator, ",\"fp\":");
        try wire.jsonEscapeAppend(allocator, &req, &fp_hex);
        try req.append(allocator, '}');

        const resp = try rbsrRpcConn(allocator, conn, req.items);
        defer allocator.free(resp);
        const parsed = try std.json.parseFromSlice(std.json.Value, allocator, resp, .{});
        defer parsed.deinit();
        if (parsed.value != .object) return error.InvalidRbsrReply;
        const kind = getStr(parsed.value.object, "kind") orelse return error.InvalidRbsrReply;

        if (std.mem.eql(u8, kind, "match")) {
            report.matched_scopes += 1;
            continue;
        }
        if (std.mem.eql(u8, kind, "split")) {
            const mid = getStr(parsed.value.object, "mid") orelse return error.InvalidRbsrReply;
            const l_hex = getStr(parsed.value.object, "left_fp") orelse return error.InvalidRbsrReply;
            const r_hex = getStr(parsed.value.object, "right_fp") orelse return error.InvalidRbsrReply;
            const l_rem = rbsr.parseFpHex(l_hex) orelse return error.InvalidRbsrReply;
            const r_rem = rbsr.parseFpHex(r_hex) orelse return error.InvalidRbsrReply;

            const l_loc = rbsr.rangeFp(sorted, task.lo, mid);
            const r_loc = rbsr.rangeFp(sorted, mid, task.hi);
            if (!std.mem.eql(u8, &l_loc, &l_rem)) {
                try stack.append(allocator, .{ .lo = try allocator.dupe(u8, task.lo), .hi = try allocator.dupe(u8, mid) });
            }
            if (!std.mem.eql(u8, &r_loc, &r_rem)) {
                try stack.append(allocator, .{ .lo = try allocator.dupe(u8, mid), .hi = try allocator.dupe(u8, task.hi) });
            }
            continue;
        }
        if (std.mem.eql(u8, kind, "leaf")) {
            const arr = parsed.value.object.get("items") orelse continue;
            if (arr != .array) continue;
            var rem_leaf: std.ArrayList(rbsr.ItemMeta) = .empty;
            defer {
                for (rem_leaf.items) |*it| it.deinit(allocator);
                rem_leaf.deinit(allocator);
            }
            for (arr.array.items) |it| {
                if (it != .object) continue;
                const id_s = getStr(it.object, "id") orelse continue;
                const rev_v = it.object.get("rev") orelse continue;
                if (rev_v != .integer or rev_v.integer < 0) continue;
                const del = if (it.object.get("del")) |d| (d == .bool and d.bool) else false;
                const tie_s = getStr(it.object, "tie") orelse "";
                try rem_leaf.append(allocator, .{
                    .id = try allocator.dupe(u8, id_s),
                    .stamp = .{ .rev = @intCast(rev_v.integer), .del = del, .tie = rbsr.Stamp.parseTieHex(tie_s) },
                });
            }
            var diff = try rbsr.settleLeaf(allocator, sorted, task.lo, task.hi, rem_leaf.items);
            defer diff.deinit(allocator);
            for (diff.need_from_remote.items) |id| try to_pull.append(allocator, try allocator.dupe(u8, id));
            for (diff.push_to_remote.items) |id| try to_push.append(allocator, try allocator.dupe(u8, id));
        }
    }

    // 2. Pull remote winning items.
    if (allow_pull and !dry_run) {
        for (to_pull.items) |id| {
            var req: std.ArrayList(u8) = .empty;
            defer req.deinit(allocator);
            try req.appendSlice(allocator, "{\"op\":\"get\",\"id\":");
            try wire.jsonEscapeAppend(allocator, &req, id);
            try req.append(allocator, '}');
            const resp = try rbsrRpcConn(allocator, conn, req.items);
            defer allocator.free(resp);
            const parsed = try std.json.parseFromSlice(std.json.Value, allocator, resp, .{});
            defer parsed.deinit();
            if (parsed.value != .object) continue;
            const obj = parsed.value.object;
            const rev_v = obj.get("rev") orelse continue;
            if (rev_v != .integer or rev_v.integer < 0) continue;
            const del = if (obj.get("del")) |d| (d == .bool and d.bool) else false;
            const tie_s = getStr(obj, "tie") orelse "";
            const pay_b64 = getStr(obj, "payload_b64") orelse "";
            const dec_len = std.base64.standard.Decoder.calcSizeForSlice(pay_b64) catch continue;
            const pay = try allocator.alloc(u8, dec_len);
            defer allocator.free(pay);
            std.base64.standard.Decoder.decode(pay, pay_b64) catch continue;

            const stamp = rbsr.Stamp{ .rev = @intCast(rev_v.integer), .del = del, .tie = rbsr.Stamp.parseTieHex(tie_s) };
            if (try local_store.apply(id, stamp, pay)) report.pulled += 1;
        }
        if (report.pulled > 0) try local_store.save();
    } else if (allow_pull) {
        report.pulled = to_pull.items.len;
    }

    // 3. Push local winning items.
    if (allow_push and !dry_run) {
        var nbuf: [32]u8 = undefined;
        for (to_push.items) |id| {
            const rec = local_store.get(id) orelse continue;
            var req: std.ArrayList(u8) = .empty;
            defer req.deinit(allocator);
            try req.appendSlice(allocator, "{\"op\":\"put\",\"id\":");
            try wire.jsonEscapeAppend(allocator, &req, rec.id);
            try req.appendSlice(allocator, ",\"rev\":");
            try req.appendSlice(allocator, try std.fmt.bufPrint(&nbuf, "{d}", .{rec.stamp.rev}));
            try req.appendSlice(allocator, ",\"del\":");
            try req.appendSlice(allocator, if (rec.stamp.del) "true" else "false");
            try req.appendSlice(allocator, ",\"tie\":");
            const th = rec.stamp.tieHex();
            try wire.jsonEscapeAppend(allocator, &req, &th);
            try req.appendSlice(allocator, ",\"payload_b64\":");
            const enc_len = std.base64.standard.Encoder.calcSize(rec.payload.len);
            const enc = try allocator.alloc(u8, enc_len);
            defer allocator.free(enc);
            _ = std.base64.standard.Encoder.encode(enc, rec.payload);
            try wire.jsonEscapeAppend(allocator, &req, enc);
            try req.append(allocator, '}');

            const resp = try rbsrRpcConn(allocator, conn, req.items);
            defer allocator.free(resp);
            if (std.mem.indexOf(u8, resp, "\"applied\":true") != null) report.pushed += 1;
        }
    } else if (allow_push) {
        report.pushed = to_push.items.len;
    }

    const close_resp = rbsrRpcConn(allocator, conn, "{\"op\":\"close\"}") catch null;
    if (close_resp) |cr| allocator.free(cr);
    return report;
}

pub fn syncAdapterToolOverFd(
    allocator: std.mem.Allocator,
    stream_fd: std.posix.socket_t,
    node_id_hex: []const u8,
    tool: *const config_mod.ToolSpec,
    scope: []const u8,
    ledgers_dir: []const u8,
    relay_dir: []const u8,
    allow_pull: bool,
    allow_push: bool,
    dry_run: bool,
) !SyncReport {
    var node_tie: [16]u8 = undefined;
    @memcpy(&node_tie, node_id_hex[0..16]);

    var led = try ledger_mod.HashLedger.load(allocator, ledgers_dir, tool.name, scope, node_tie);
    defer led.deinit();

    var manifest = try adapter_mod.fetchManifest(allocator, tool, scope);
    defer {
        for (manifest.items) |*it| it.deinit(allocator);
        manifest.deinit(allocator);
    }
    var ids: std.ArrayList([]const u8) = .empty;
    defer ids.deinit(allocator);
    var hashes: std.ArrayList([]const u8) = .empty;
    defer hashes.deinit(allocator);
    for (manifest.items) |it| {
        try ids.append(allocator, it.id);
        try hashes.append(allocator, it.hash);
    }
    try led.observeManifest(ids.items, hashes.items);

    var local_mirror = try rbsr.BlindRelayStore.load(allocator, relay_dir, tool.name, scope);
    defer local_mirror.deinit();

    for (led.entries.items) |e| {
        if (e.stamp.del) {
            _ = try local_mirror.apply(e.id, e.stamp, "");
        } else {
            const needs_export = if (local_mirror.get(e.id)) |existing| !rbsr.Stamp.eql(existing.stamp, e.stamp) else true;
            if (needs_export) {
                const payload = adapter_mod.exportPayload(allocator, tool, scope, e.id) catch continue;
                defer allocator.free(payload);
                _ = try local_mirror.apply(e.id, e.stamp, payload);
            }
        }
    }

    const report = try syncStoreOverFd(allocator, stream_fd, tool.name, scope, &local_mirror, allow_pull, allow_push, dry_run);

    if (report.pulled > 0 and !dry_run) {
        for (local_mirror.records.items) |rec| {
            const cur = led.findStamp(rec.id);
            if (cur == null or !rbsr.Stamp.eql(cur.?, rec.stamp)) {
                try adapter_mod.applyPayload(allocator, tool, scope, rec.id, rec.stamp.del, rec.payload);
                var digest: [32]u8 = undefined;
                std.crypto.hash.sha2.Sha256.hash(rec.payload, &digest, .{});
                const hhex = rbsr.fpToHex(digest);
                try led.recordRemoteApply(rec.id, &hhex, rec.stamp);
            }
        }
    }
    try led.save();
    return report;
}

/// Sync an adapter-backed RBSR tool (e.g. `desk`) by bridging local adapter + hash ledger <-> blind relay/peer.
pub fn syncAdapterToolOverQuic(
    allocator: std.mem.Allocator,
    mgr: *peer_mgr.PeerManager,
    sess: *qs.PeerSession,
    tool: *const config_mod.ToolSpec,
    scope: []const u8,
    ledgers_dir: []const u8,
    relay_dir: []const u8,
    allow_pull: bool,
    allow_push: bool,
    dry_run: bool,
) !SyncReport {
    var node_tie: [16]u8 = undefined;
    @memcpy(&node_tie, mgr.identity.node_id_hex[0..16]);

    var led = try ledger_mod.HashLedger.load(allocator, ledgers_dir, tool.name, scope, node_tie);
    defer led.deinit();

    // 1. Observe current local manifest from the tool adapter.
    var manifest = try adapter_mod.fetchManifest(allocator, tool, scope);
    defer {
        for (manifest.items) |*it| it.deinit(allocator);
        manifest.deinit(allocator);
    }
    var ids: std.ArrayList([]const u8) = .empty;
    defer ids.deinit(allocator);
    var hashes: std.ArrayList([]const u8) = .empty;
    defer hashes.deinit(allocator);
    for (manifest.items) |it| {
        try ids.append(allocator, it.id);
        try hashes.append(allocator, it.hash);
    }
    try led.observeManifest(ids.items, hashes.items);

    // 2. Stage local records in local mirror store, sync over QUIC 0x30, and apply pulled records to adapter.
    var local_mirror = try rbsr.BlindRelayStore.load(allocator, relay_dir, tool.name, scope);
    defer local_mirror.deinit();

    for (led.entries.items) |e| {
        if (e.stamp.del) {
            _ = try local_mirror.apply(e.id, e.stamp, "");
        } else {
            const needs_export = if (local_mirror.get(e.id)) |existing| !rbsr.Stamp.eql(existing.stamp, e.stamp) else true;
            if (needs_export) {
                const payload = adapter_mod.exportPayload(allocator, tool, scope, e.id) catch continue;
                defer allocator.free(payload);
                _ = try local_mirror.apply(e.id, e.stamp, payload);
            }
        }
    }

    const report = try syncStoreOverQuic(allocator, mgr, sess, tool.name, scope, &local_mirror, allow_pull, allow_push, dry_run);

    if (report.pulled > 0 and !dry_run) {
        for (local_mirror.records.items) |rec| {
            const cur = led.findStamp(rec.id);
            if (cur == null or !rbsr.Stamp.eql(cur.?, rec.stamp)) {
                try adapter_mod.applyPayload(allocator, tool, scope, rec.id, rec.stamp.del, rec.payload);
                var digest: [32]u8 = undefined;
                std.crypto.hash.sha2.Sha256.hash(rec.payload, &digest, .{});
                const hhex = rbsr.fpToHex(digest);
                try led.recordRemoteApply(rec.id, &hhex, rec.stamp);
            }
        }
    }
    try led.save();
    return report;
}

fn rbsrRpc(
    allocator: std.mem.Allocator,
    mgr: *peer_mgr.PeerManager,
    sess: *qs.PeerSession,
    sid: u64,
    rx_buf: *std.ArrayList(u8),
    req: []const u8,
) ![]u8 {
    try wire.writeFrameQuic(&sess.transport, sid, req);
    const deadline = compat.nowMs() + 5000;
    var tmp: [16384]u8 = undefined;
    while (compat.nowMs() < deadline) {
        try mgr.tick(5);
        while (true) {
            const n = sess.transport.receiveFromStream(sid, &tmp) catch break;
            if (n == 0) break;
            try rx_buf.appendSlice(allocator, tmp[0..n]);
        }
        if (try wire.tryPopFrameFromBuffer(allocator, rx_buf, 8 * 1024 * 1024)) |frame| {
            return frame;
        }
    }
    return error.RbsrTimeout;
}

fn getStr(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = obj.get(key) orelse return null;
    if (v != .string) return null;
    return v.string;
}

test "Slice 5 gate: 3-node star-mesh RBSR (A <-> Blind Relay <-> B) over live UDP QUIC" {
    const allocator = std.testing.allocator;
    const tmp_root = "/tmp/knot-slice5-star";
    defer compat.deleteTree(tmp_root);

    var id_a = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0xC1));
    defer id_a.deinit();
    var id_r = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0xC2));
    defer id_r.deinit();
    var id_b = try identity_mod.NodeIdentity.fromSeed(allocator, @splat(0xC3));
    defer id_b.deinit();

    var cfg_a = try makeSyncTestCfg(allocator, "node-a", .admin);
    defer cfg_a.deinit();
    var cfg_r = try makeSyncTestCfg(allocator, "hive-relay", .relay);
    defer cfg_r.deinit();
    var cfg_b = try makeSyncTestCfg(allocator, "node-b", .admin);
    defer cfg_b.deinit();

    var roster_r = try roster_mod.Roster.init(allocator, id_r.did);
    defer roster_r.deinit();
    var ta = try roster_r.issue(&id_r, .{ .action = .trust, .subject_did = id_a.did, .subject_name = "node-a", .role = .admin });
    ta.deinit(allocator);
    var tb = try roster_r.issue(&id_r, .{ .action = .trust, .subject_did = id_b.did, .subject_name = "node-b", .role = .admin });
    tb.deinit(allocator);

    var roster_a = try roster_mod.Roster.init(allocator, id_a.did);
    defer roster_a.deinit();
    var roster_b = try roster_mod.Roster.init(allocator, id_b.did);
    defer roster_b.deinit();

    var inv_a = invite_mod.InviteStore.init(allocator);
    defer inv_a.deinit();
    var inv_r = invite_mod.InviteStore.init(allocator);
    defer inv_r.deinit();
    var inv_b = invite_mod.InviteStore.init(allocator);
    defer inv_b.deinit();

    var mgr_a = try peer_mgr.PeerManager.init(allocator, &id_a, &cfg_a, &roster_a, &inv_a, "127.0.0.1:0");
    defer mgr_a.deinit();
    var mgr_r = try peer_mgr.PeerManager.init(allocator, &id_r, &cfg_r, &roster_r, &inv_r, "127.0.0.1:0");
    defer mgr_r.deinit();
    var mgr_b = try peer_mgr.PeerManager.init(allocator, &id_b, &cfg_b, &roster_b, &inv_b, "127.0.0.1:0");
    defer mgr_b.deinit();

    // Relay runs ONLY blind RBSR handler — zero `desk` binary needed!
    const RelayCtx = struct {
        allocator: std.mem.Allocator,
        streams: std.ArrayList(*ActiveRbsrStream) = .empty,
        relay_dir: []const u8,
        fn onStream(ctx: ?*anyopaque, sess: *qs.PeerSession, sid: u64, kind: wire.StreamKind) void {
            if (kind != .rbsr) return;
            const self: *@This() = @ptrCast(@alignCast(ctx orelse return));
            const s = ActiveRbsrStream.init(self.allocator, sess, sid, self.relay_dir, self.relay_dir) catch return;
            self.streams.append(self.allocator, s) catch s.deinit();
        }
        fn tick(self: *@This(), m: *peer_mgr.PeerManager) void {
            var i: usize = 0;
            while (i < self.streams.items.len) {
                if (!self.streams.items[i].tick(m)) {
                    self.streams.items[i].deinit();
                    _ = self.streams.orderedRemove(i);
                } else {
                    i += 1;
                }
            }
        }
    };
    var rctx = RelayCtx{ .allocator = allocator, .relay_dir = tmp_root ++ "/relay" };
    defer {
        for (rctx.streams.items) |s| s.deinit();
        rctx.streams.deinit(allocator);
    }
    mgr_r.hook_ctx = &rctx;
    mgr_r.on_stream = RelayCtx.onStream;

    var stop_r = std.atomic.Value(bool).init(false);
    const RelayLoop = struct {
        mgr: *peer_mgr.PeerManager,
        rctx: *RelayCtx,
        stop: *std.atomic.Value(bool),
        fn run(ctx: *@This()) void {
            while (!ctx.stop.load(.acquire)) {
                ctx.mgr.tick(5) catch {};
                ctx.rctx.tick(ctx.mgr);
            }
        }
    };
    var rl = RelayLoop{ .mgr = &mgr_r, .rctx = &rctx, .stop = &stop_r };
    const th_r = try std.Thread.spawn(.{}, RelayLoop.run, .{&rl});
    defer {
        stop_r.store(true, .release);
        th_r.join();
    }

    const relay_addr = try std.fmt.allocPrint(allocator, "127.0.0.1:{d}", .{mgr_r.bound_port});
    defer allocator.free(relay_addr);

    // 1. Node A populates 3 desk items and pushes to blind Relay over QUIC 0x30.
    var store_a = try rbsr.BlindRelayStore.load(allocator, tmp_root ++ "/a", "desk", "templates");
    defer store_a.deinit();
    _ = try store_a.apply("zig", .{ .rev = 1, .del = false, .tie = @splat(0xA1) }, "zig-template-v1");
    _ = try store_a.apply("rust", .{ .rev = 1, .del = false, .tie = @splat(0xA1) }, "rust-template-v1");
    try store_a.save();

    const sess_a = try mgr_a.dial(relay_addr, null, 2000);
    const rep_a1 = try syncStoreOverQuic(allocator, &mgr_a, sess_a, "desk", "templates", &store_a, true, true, false);
    try std.testing.expectEqual(@as(usize, 2), rep_a1.pushed);
    try std.testing.expectEqual(@as(usize, 0), rep_a1.pulled);

    // 2. Node B (starts completely empty!) syncs with Relay and pulls both items!
    var store_b = try rbsr.BlindRelayStore.load(allocator, tmp_root ++ "/b", "desk", "templates");
    defer store_b.deinit();
    const sess_b = try mgr_b.dial(relay_addr, null, 2000);
    const rep_b1 = try syncStoreOverQuic(allocator, &mgr_b, sess_b, "desk", "templates", &store_b, true, true, false);
    try std.testing.expectEqual(@as(usize, 2), rep_b1.pulled);
    try std.testing.expectEqualStrings("zig-template-v1", store_b.get("zig").?.payload);
    try std.testing.expectEqualStrings("rust-template-v1", store_b.get("rust").?.payload);

    // 3. Node B updates `zig` to rev=2 and tombstones `rust` (rev=2, del=true), pushes to Relay.
    _ = try store_b.apply("zig", .{ .rev = 2, .del = false, .tie = @splat(0xB2) }, "zig-template-v2");
    _ = try store_b.apply("rust", .{ .rev = 2, .del = true, .tie = @splat(0xB2) }, "");
    const rep_b2 = try syncStoreOverQuic(allocator, &mgr_b, sess_b, "desk", "templates", &store_b, true, true, false);
    try std.testing.expectEqual(@as(usize, 2), rep_b2.pushed);

    // 4. Node A syncs again with Relay -> receives v2 and tombstone!
    const rep_a2 = try syncStoreOverQuic(allocator, &mgr_a, sess_a, "desk", "templates", &store_a, true, true, false);
    try std.testing.expectEqual(@as(usize, 2), rep_a2.pulled);
    try std.testing.expectEqualStrings("zig-template-v2", store_a.get("zig").?.payload);
    try std.testing.expect(store_a.get("rust").?.stamp.del);
}

fn makeSyncTestCfg(allocator: std.mem.Allocator, name: []const u8, role: config_mod.NodeRole) !config_mod.Config {
    return .{
        .allocator = allocator,
        .node_name = try allocator.dupe(u8, name),
        .node_role = role,
        .listen = try allocator.dupe(u8, "127.0.0.1:0"),
        .vpn = .{
            .interface = try allocator.dupe(u8, "knot0"),
            .dns_domain = try allocator.dupe(u8, "knot"),
        },
    };
}
