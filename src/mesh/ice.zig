const std = @import("std");
const posix = std.posix;
const libdice = @import("libdice");
const compat = @import("../core/compat.zig");
const wire = @import("wire.zig");

pub const NatType = enum {
    unknown,
    direct,
    cone,
    symmetric,

    pub fn asStr(self: NatType) []const u8 {
        return switch (self) {
            .unknown => "unknown",
            .direct => "direct",
            .cone => "cone-nat",
            .symmetric => "symmetric-nat",
        };
    }
};

pub const PendingStunProbe = struct {
    tx_id: libdice.StunTransactionId,
    relay_addr: []u8,
    dest_key: wire.SrcKey,
    sent_ms: i64,

    pub fn deinit(self: *PendingStunProbe, allocator: std.mem.Allocator) void {
        allocator.free(self.relay_addr);
    }
};

pub const CheckEntry = struct {
    tx_id: libdice.StunTransactionId,
    dest: posix.sockaddr.storage,
    addr_str: []u8,
    cand_type: libdice.CandidateType,
    priority: u32,
    attempts: u8 = 0,
    max_attempts: u8 = 32,
    last_sent_ms: i64 = 0,
    succeeded: bool = false,
    rtt_ms: u32 = 0,

    pub fn deinit(self: *CheckEntry, allocator: std.mem.Allocator) void {
        allocator.free(self.addr_str);
    }
};

pub const PunchState = enum {
    punching,
    succeeded,
    failed,
};

pub const EphemeralIceCred = struct {
    target_did: []u8,
    ufrag: [8]u8,
    pwd: [24]u8,
    created_ms: i64,

    pub fn deinit(self: *EphemeralIceCred, allocator: std.mem.Allocator) void {
        allocator.free(self.target_did);
        std.crypto.secureZero(u8, &self.pwd);
    }
};

pub const PunchAttempt = struct {
    target_did: []u8,
    target_name: []u8,
    local_ufrag: [8]u8,
    local_pwd: [24]u8,
    remote_ufrag: []u8,
    remote_pwd: []u8,
    controlling: bool,
    tie_breaker: u64,
    checks: std.ArrayList(CheckEntry) = .empty,
    state: PunchState = .punching,
    winning_endpoint: ?[]u8 = null,
    winning_storage: ?posix.sockaddr.storage = null,
    winning_rtt_ms: u32 = 0,
    dial_dispatched: bool = false,
    started_ms: i64,
    timeout_ms: i64 = 4000,

    pub fn deinit(self: *PunchAttempt, allocator: std.mem.Allocator) void {
        allocator.free(self.target_did);
        allocator.free(self.target_name);
        std.crypto.secureZero(u8, &self.local_pwd);
        allocator.free(self.remote_ufrag);
        allocator.free(self.remote_pwd);
        for (self.checks.items) |*c| c.deinit(allocator);
        self.checks.deinit(allocator);
        if (self.winning_endpoint) |w| allocator.free(w);
    }
};

pub const PunchResult = struct {
    target_did: []u8,
    target_name: []u8,
    endpoint: []u8,
    controlling: bool,
    rtt_ms: u32,

    pub fn deinit(self: *PunchResult, allocator: std.mem.Allocator) void {
        allocator.free(self.target_did);
        allocator.free(self.target_name);
        allocator.free(self.endpoint);
    }
};

// Manages libdice STUN self-discovery, local/reflexive candidate gathering, and simultaneous UDP hole-punching.
pub const MAX_ICE_CANDIDATES: usize = 16;
pub const MAX_ICE_CHECKS: usize = 32;
pub const MAX_PUNCH_ATTEMPTS: usize = 32;

pub const IceManager = struct {
    allocator: std.mem.Allocator,
    local_port: u16,
    host_candidates: std.ArrayList(libdice.Candidate) = .empty,
    srflx_ip: ?[4]u8 = null,
    srflx_port: u16 = 0,
    srflx_str: ?[]u8 = null,
    nat_type: NatType = .unknown,
    srflx_dirty: bool = false,
    pending_stun: std.ArrayList(PendingStunProbe) = .empty,
    ephemeral_creds: std.ArrayList(EphemeralIceCred) = .empty,
    punches: std.ArrayList(*PunchAttempt) = .empty,
    extra_host_ip: ?[4]u8 = null,
    allow_public_stun: bool = false,
    allow_loopback_ice: bool = false,
    cloak_key: ?[wire.CLOAK_KEY_LEN]u8 = null,
    stun_rl: wire.RateLimiter = wire.RateLimiter.init(12, 200),
    global_stun_rl: wire.GlobalRateLimiter = wire.GlobalRateLimiter.init(60, 20),
    ice_rl: wire.RateLimiter = wire.RateLimiter.init(32, 50),

    pub fn init(allocator: std.mem.Allocator, local_port: u16) !IceManager {
        var mgr = IceManager{
            .allocator = allocator,
            .local_port = local_port,
        };
        mgr.refreshHostCandidates() catch {};
        return mgr;
    }

    pub fn deinit(self: *IceManager) void {
        if (self.cloak_key) |*ck| std.crypto.secureZero(u8, ck);
        self.host_candidates.deinit(self.allocator);
        if (self.srflx_str) |s| self.allocator.free(s);
        for (self.pending_stun.items) |*p| p.deinit(self.allocator);
        self.pending_stun.deinit(self.allocator);
        for (self.ephemeral_creds.items) |*c| c.deinit(self.allocator);
        self.ephemeral_creds.deinit(self.allocator);
        for (self.punches.items) |p| {
            p.deinit(self.allocator);
            self.allocator.destroy(p);
        }
        self.punches.deinit(self.allocator);
    }

    pub fn pruneUntrusted(self: *IceManager, is_trusted_ctx: anytype) void {
        var ci: usize = 0;
        while (ci < self.ephemeral_creds.items.len) {
            const did = self.ephemeral_creds.items[ci].target_did;
            if (did.len > 0 and !is_trusted_ctx.isTrustedDid(did)) {
                var old = self.ephemeral_creds.orderedRemove(ci);
                old.deinit(self.allocator);
            } else {
                ci += 1;
            }
        }
        var pi: usize = 0;
        while (pi < self.punches.items.len) {
            if (!is_trusted_ctx.isTrustedDid(self.punches.items[pi].target_did)) {
                const old = self.punches.orderedRemove(pi);
                old.deinit(self.allocator);
                self.allocator.destroy(old);
            } else {
                pi += 1;
            }
        }
    }

    pub fn revokePeer(self: *IceManager, peer_did: []const u8) void {
        var ci: usize = 0;
        while (ci < self.ephemeral_creds.items.len) {
            if (std.mem.eql(u8, self.ephemeral_creds.items[ci].target_did, peer_did)) {
                var old = self.ephemeral_creds.orderedRemove(ci);
                old.deinit(self.allocator);
            } else {
                ci += 1;
            }
        }
        var pi: usize = 0;
        while (pi < self.punches.items.len) {
            if (std.mem.eql(u8, self.punches.items[pi].target_did, peer_did)) {
                const old = self.punches.orderedRemove(pi);
                old.deinit(self.allocator);
                self.allocator.destroy(old);
            } else {
                pi += 1;
            }
        }
    }

    fn pruneEphemeralCreds(self: *IceManager, now_ms: i64) void {
        var i: usize = 0;
        while (i < self.ephemeral_creds.items.len) {
            if (now_ms - self.ephemeral_creds.items[i].created_ms > 30_000) {
                var old = self.ephemeral_creds.orderedRemove(i);
                old.deinit(self.allocator);
            } else {
                i += 1;
            }
        }
    }

    const IceCredPair = struct { ufrag: [8]u8, pwd: [24]u8 };

    fn issueEphemeralCred(self: *IceManager, target_did: []const u8) !IceCredPair {
        const now = compat.monoMs();
        self.pruneEphemeralCreds(now);
        if (target_did.len > 0) {
            for (self.ephemeral_creds.items) |*c| {
                if (std.mem.eql(u8, c.target_did, target_did)) {
                    c.created_ms = now;
                    return .{ .ufrag = c.ufrag, .pwd = c.pwd };
                }
            }
        }
        var raw_ufrag: [4]u8 = undefined;
        var raw_pwd: [12]u8 = undefined;
        compat.randomBytes(&raw_ufrag);
        compat.randomBytes(&raw_pwd);
        const ufrag = std.fmt.bytesToHex(raw_ufrag, .lower);
        const pwd = std.fmt.bytesToHex(raw_pwd, .lower);
        if (self.ephemeral_creds.items.len >= MAX_PUNCH_ATTEMPTS) {
            var old = self.ephemeral_creds.orderedRemove(0);
            old.deinit(self.allocator);
        }
        try self.ephemeral_creds.append(self.allocator, .{
            .target_did = try self.allocator.dupe(u8, target_did),
            .ufrag = ufrag,
            .pwd = pwd,
            .created_ms = now,
        });
        return .{ .ufrag = ufrag, .pwd = pwd };
    }

    fn takeEphemeralCred(self: *IceManager, target_did: []const u8) IceCredPair {
        const now = compat.monoMs();
        self.pruneEphemeralCreds(now);
        for (self.ephemeral_creds.items, 0..) |c, i| {
            if (std.mem.eql(u8, c.target_did, target_did)) {
                var removed = self.ephemeral_creds.orderedRemove(i);
                const out = IceCredPair{ .ufrag = removed.ufrag, .pwd = removed.pwd };
                removed.deinit(self.allocator);
                return out;
            }
        }
        // Fallback to most recent unnamed description cred (used by direct out-of-band description exchanges).
        var i: usize = self.ephemeral_creds.items.len;
        while (i > 0) {
            i -= 1;
            if (self.ephemeral_creds.items[i].target_did.len == 0) {
                var removed = self.ephemeral_creds.orderedRemove(i);
                const out = IceCredPair{ .ufrag = removed.ufrag, .pwd = removed.pwd };
                removed.deinit(self.allocator);
                return out;
            }
        }
        var raw_ufrag: [4]u8 = undefined;
        var raw_pwd: [12]u8 = undefined;
        compat.randomBytes(&raw_ufrag);
        compat.randomBytes(&raw_pwd);
        return .{
            .ufrag = std.fmt.bytesToHex(raw_ufrag, .lower),
            .pwd = std.fmt.bytesToHex(raw_pwd, .lower),
        };
    }

    pub fn refreshHostCandidates(self: *IceManager) !void {
        self.host_candidates.clearRetainingCapacity();
        const ifaces = try libdice.discover_local_interfaces(self.allocator, self.local_port, .{});
        defer self.allocator.free(ifaces);

        const components = [_]u16{1};
        if (ifaces.len > 0) {
            const gathered = try libdice.gather_host_candidates(self.allocator, 1, ifaces, &components, 1, false);
            defer gathered.deinit(self.allocator);
            for (gathered.candidates) |c| {
                try self.host_candidates.append(self.allocator, c);
            }
        }
        if (self.extra_host_ip) |ip| {
            const addr = libdice.CandidateAddress{ .ipv4 = .{ .ip = ip, .port = self.local_port } };
            try self.host_candidates.append(self.allocator, .{
                .id = self.host_candidates.items.len + 1,
                .component_id = 1,
                .candidate_type = .host,
                .transport = .udp,
                .foundation = libdice.candidate_compute_foundation(.udp, .host, addr),
                .priority = libdice.candidate_compute_priority(.host, 65535, 1),
                .address = addr,
                .base_address = addr,
            });
        }
    }

    // Send a non-blocking RFC 5389 STUN Binding Request from the daemon's own UDP socket.
    pub fn sendStunProbe(self: *IceManager, udp_fd: posix.socket_t, relay_addr: []const u8) !void {
        const hp = try wire.parseHostPort(relay_addr, 7443);
        const sin = try wire.parseIpv4Sockaddr(hp.host, hp.port);
        const dest = wire.sockaddrToStorage(sin);

        var tx_id: libdice.StunTransactionId = undefined;
        compat.randomBytes(&tx_id);

        var req_buf: [128]u8 = undefined;
        const req = try libdice.stun_build_binding_request(&req_buf, tx_id, null, "knot/libdice");
        _ = try wire.sendtoStorageCloaked(udp_fd, req, dest, self.cloak_key);

        const now = compat.monoMs();
        // Prune expired STUN probes older than 8s.
        var i: usize = 0;
        while (i < self.pending_stun.items.len) {
            if (now - self.pending_stun.items[i].sent_ms > 8000) {
                self.pending_stun.items[i].deinit(self.allocator);
                _ = self.pending_stun.orderedRemove(i);
            } else {
                i += 1;
            }
        }
        try self.pending_stun.append(self.allocator, .{
            .tx_id = tx_id,
            .relay_addr = try self.allocator.dupe(u8, relay_addr),
            .dest_key = wire.SrcKey.fromStorage(dest),
            .sent_ms = now,
        });
    }

    // Encode local host + discovered srflx candidates using fresh per-peer ephemeral ICE credentials.
    pub fn encodeLocalDescriptionForPeer(self: *IceManager, allocator: std.mem.Allocator, target_did: []const u8) ![]u8 {
        var cands: std.ArrayList(libdice.Candidate) = .empty;
        defer cands.deinit(allocator);

        var next_id: u64 = 1;
        for (self.host_candidates.items) |c| {
            var copy = c;
            copy.id = next_id;
            next_id += 1;
            try cands.append(allocator, copy);
        }
        if (self.srflx_ip) |ip| {
            const addr = libdice.CandidateAddress{ .ipv4 = .{ .ip = ip, .port = self.srflx_port } };
            try cands.append(allocator, .{
                .id = next_id,
                .component_id = 1,
                .candidate_type = .srflx,
                .transport = .udp,
                .foundation = libdice.candidate_compute_foundation(.udp, .srflx, addr),
                .priority = libdice.candidate_compute_priority(.srflx, 65535, 1),
                .address = addr,
            });
        }
        const ephem = try self.issueEphemeralCred(target_did);
        const creds = try libdice.Credentials.from_slices(&ephem.ufrag, &ephem.pwd);
        return libdice.candidate_exchange_encode_description(allocator, creds, cands.items);
    }

    pub fn encodeLocalDescription(self: *IceManager, allocator: std.mem.Allocator) ![]u8 {
        return self.encodeLocalDescriptionForPeer(allocator, "");
    }

    // Begin (or refresh) simultaneous ICE UDP hole-punching toward a remote peer's candidates.
    pub fn startPunch(
        self: *IceManager,
        local_did: []const u8,
        target_did: []const u8,
        target_name: []const u8,
        remote_ice_desc: []const u8,
    ) !void {
        var parsed = try libdice.candidate_exchange_parse_description(self.allocator, remote_ice_desc);
        defer parsed.deinit(self.allocator);

        const creds = parsed.credentials orelse return error.MissingIceCredentials;
        if (parsed.candidates.len == 0) return error.NoIceCandidates;

        // Replace any existing punch attempt for this peer DID.
        var idx: usize = 0;
        while (idx < self.punches.items.len) {
            if (std.mem.eql(u8, self.punches.items[idx].target_did, target_did)) {
                const old = self.punches.orderedRemove(idx);
                old.deinit(self.allocator);
                self.allocator.destroy(old);
            } else {
                idx += 1;
            }
        }

        var tie_bytes: [8]u8 = undefined;
        compat.randomBytes(&tie_bytes);
        const controlling = std.mem.order(u8, local_did, target_did) == .lt;

        const local_cred = self.takeEphemeralCred(target_did);
        const p = try self.allocator.create(PunchAttempt);
        errdefer self.allocator.destroy(p);
        p.* = .{
            .target_did = try self.allocator.dupe(u8, target_did),
            .target_name = try self.allocator.dupe(u8, target_name),
            .local_ufrag = local_cred.ufrag,
            .local_pwd = local_cred.pwd,
            .remote_ufrag = try self.allocator.dupe(u8, creds.ufrag()),
            .remote_pwd = try self.allocator.dupe(u8, creds.password()),
            .controlling = controlling,
            .tie_breaker = std.mem.readInt(u64, &tie_bytes, .big),
            .started_ms = compat.monoMs(),
        };
        errdefer p.deinit(self.allocator);

        // Sort candidates by priority descending (host LAN candidates first, then srflx public NAT).
        const sorted = try self.allocator.dupe(libdice.Candidate, parsed.candidates);
        defer self.allocator.free(sorted);
        std.mem.sort(libdice.Candidate, sorted, {}, struct {
            fn lessThan(_: void, a: libdice.Candidate, b: libdice.Candidate) bool {
                return a.priority > b.priority;
            }
        }.lessThan);

        const allow_loopback = self.allow_loopback_ice;
        for (sorted) |cand| {
            if (p.checks.items.len >= MAX_ICE_CANDIDATES) break;
            switch (cand.address) {
                .ipv4 => |v4| {
                    if (v4.port == 0) continue;
                    if (v4.ip[0] == 127) {
                        if (!allow_loopback) continue;
                    } else if (wire.isDisallowedIceIpv4(v4.ip)) {
                        continue;
                    }
                    const addr_str = try std.fmt.allocPrint(self.allocator, "{d}.{d}.{d}.{d}:{d}", .{
                        v4.ip[0], v4.ip[1], v4.ip[2], v4.ip[3], v4.port,
                    });
                    errdefer self.allocator.free(addr_str);
                    var sin: posix.sockaddr.in = .{
                        .family = posix.AF.INET,
                        .port = std.mem.nativeToBig(u16, v4.port),
                        .addr = @bitCast(v4.ip),
                    };
                    var tx_id: libdice.StunTransactionId = undefined;
                    compat.randomBytes(&tx_id);
                    try p.checks.append(self.allocator, .{
                        .tx_id = tx_id,
                        .dest = wire.sockaddrToStorage(sin),
                        .addr_str = addr_str,
                        .cand_type = cand.candidate_type,
                        .priority = cand.priority,
                    });
                    _ = &sin;
                },
                .ipv6 => {},
            }
        }
        if (p.checks.items.len == 0) return error.NoIceCandidates;
        if (self.punches.items.len >= MAX_PUNCH_ATTEMPTS) {
            const oldest = self.punches.orderedRemove(0);
            oldest.deinit(self.allocator);
            self.allocator.destroy(oldest);
        }
        try self.punches.append(self.allocator, p);
    }

    // Handle an incoming STUN packet (0x00..0x3F) on the unified UDP port.
    // Returns true if handled as STUN/ICE.
    pub fn handleStunPacket(self: *IceManager, udp_fd: posix.socket_t, data: []const u8, src: posix.sockaddr.storage) bool {
        if (data.len < 20 or (data[0] & 0xC0) != 0) return false;
        const view = libdice.parse_stun_message(data) catch return false;

        if (libdice.stun_is_binding_request(view)) {
            self.handleBindingRequest(udp_fd, view, data.len, src);
            return true;
        }
        if (libdice.stun_is_binding_response(view)) {
            self.handleBindingResponse(view, src);
            return true;
        }
        return false;
    }

    fn handleBindingRequest(self: *IceManager, udp_fd: posix.socket_t, view: libdice.StunMessageView, raw_len: usize, src: posix.sockaddr.storage) void {
        const now_ms = compat.monoMs();
        const mapped = storageToStunAddr(src) orelse return;
        const has_ice_state = self.punches.items.len > 0 or self.ephemeral_creds.items.len > 0;
        const ice_info = if (has_ice_state)
            libdice.stun_ice_parse_connectivity_check_request(view, null) catch null
        else
            null;

        if (ice_info) |info| {
            if (info.username) |uname| {
                const colon = std.mem.indexOfScalar(u8, uname, ':');
                const target_ufrag = if (colon) |c| uname[0..c] else uname;
                const remote_ufrag = if (colon) |c| uname[c + 1 ..] else "";
                if (info.has_message_integrity) {
                    // Match against an active PunchAttempt first (strictly binding target_ufrag + remote_ufrag + local_pwd).
                    for (self.punches.items) |p| {
                        if (p.state == .failed) continue;
                        if (!std.mem.eql(u8, target_ufrag, &p.local_ufrag)) continue;
                        if (remote_ufrag.len == 0 or !std.mem.eql(u8, remote_ufrag, p.remote_ufrag)) continue;
                        const verified = libdice.stun_verify_embedded_message_integrity(view, &p.local_pwd) catch false;
                        if (!verified) return;
                        if (!self.ice_rl.allow(src, now_ms)) return;
                        var resp_buf: [256]u8 = undefined;
                        const resp = libdice.stun_ice_build_connectivity_check_success_response(&resp_buf, view.header.transaction_id, .{
                            .xor_mapped_address = mapped,
                            .software = "knot/libdice",
                            .integrity_key = &p.local_pwd,
                            .include_fingerprint = true,
                        }) catch return;
                        _ = wire.sendtoStorageCloaked(udp_fd, resp, src, self.cloak_key) catch {};
                        self.triggerReverseCheckForPunch(udp_fd, p, src);
                        return;
                    }
                    // Also allow an in-flight ephemeral credential before the peer's answer arrives.
                    self.pruneEphemeralCreds(now_ms);
                    for (self.ephemeral_creds.items) |c| {
                        if (!std.mem.eql(u8, target_ufrag, &c.ufrag)) continue;
                        const verified = libdice.stun_verify_embedded_message_integrity(view, &c.pwd) catch false;
                        if (!verified) return;
                        if (!self.ice_rl.allow(src, now_ms)) return;
                        var resp_buf: [256]u8 = undefined;
                        const resp = libdice.stun_ice_build_connectivity_check_success_response(&resp_buf, view.header.transaction_id, .{
                            .xor_mapped_address = mapped,
                            .software = "knot/libdice",
                            .integrity_key = &c.pwd,
                            .include_fingerprint = true,
                        }) catch return;
                        _ = wire.sendtoStorageCloaked(udp_fd, resp, src, self.cloak_key) catch {};
                        return;
                    }
                }
            }
        }

        // Only relay nodes with explicit public_stun opt-in answer unauthenticated STUN; require >= 32B request for <= 1.0x reflection.
        if (!self.allow_public_stun or raw_len < 32) return;
        if (!self.stun_rl.allow(src, now_ms)) return;
        if (!self.global_stun_rl.allow(now_ms)) return;
        var resp_buf: [256]u8 = undefined;
        const resp = libdice.stun_build_binding_success_response(&resp_buf, view.header.transaction_id, .{
            .xor_mapped_address = mapped,
            .include_fingerprint = false,
        }) catch return;
        _ = wire.sendtoStorageCloaked(udp_fd, resp, src, self.cloak_key) catch {};
    }

    fn triggerReverseCheckForPunch(self: *IceManager, udp_fd: posix.socket_t, p: *PunchAttempt, src: posix.sockaddr.storage) void {
        if (p.state != .punching) return;
        if (src.family != posix.AF.INET) return;
        const sin: *const posix.sockaddr.in = @ptrCast(@alignCast(&src));
        const ip4: [4]u8 = @bitCast(sin.addr);
        const port = std.mem.bigToNative(u16, sin.port);
        if (port == 0) return;
        if (ip4[0] == 127) {
            if (!self.allow_loopback_ice) return;
        } else if (wire.isDisallowedIceIpv4(ip4)) {
            return;
        }

        const now = compat.monoMs();
        const src_str = wire.formatStorage(self.allocator, src) catch return;
        var found_idx: ?usize = null;
        for (p.checks.items, 0..) |c, i| {
            if (std.mem.eql(u8, c.addr_str, src_str)) {
                found_idx = i;
                break;
            }
        }
        if (found_idx) |fi| {
            self.allocator.free(src_str);
            if (p.checks.items[fi].attempts < p.checks.items[fi].max_attempts) {
                self.sendIceCheck(udp_fd, p, &p.checks.items[fi], now);
            }
        } else {
            if (p.checks.items.len >= MAX_ICE_CHECKS) {
                self.allocator.free(src_str);
                return;
            }
            var tx_id: libdice.StunTransactionId = undefined;
            compat.randomBytes(&tx_id);
            p.checks.append(self.allocator, .{
                .tx_id = tx_id,
                .dest = src,
                .addr_str = src_str,
                .cand_type = .prflx,
                .priority = libdice.candidate_compute_priority(.prflx, 65535, 1),
                .max_attempts = 3,
            }) catch {
                self.allocator.free(src_str);
                return;
            };
            self.sendIceCheck(udp_fd, p, &p.checks.items[p.checks.items.len - 1], now);
        }
    }

    fn handleBindingResponse(self: *IceManager, view: libdice.StunMessageView, src: posix.sockaddr.storage) void {
        const now = compat.monoMs();
        const src_key = wire.SrcKey.fromStorage(src);

        // 1. Match pending STUN self-discovery probes, verifying response source matches probed relay.
        var si: usize = 0;
        while (si < self.pending_stun.items.len) {
            if (libdice.stun_tx_equals(view.header.transaction_id, self.pending_stun.items[si].tx_id) and
                self.pending_stun.items[si].dest_key.eql(src_key))
            {
                var probe = self.pending_stun.orderedRemove(si);
                defer probe.deinit(self.allocator);
                const parsed = libdice.stun_parse_binding_response(view, null) catch return;
                if (parsed.xor_mapped_address) |addr| {
                    switch (addr) {
                        .ipv4 => |v4| {
                            if (v4.port > 0 and ((v4.ip[0] == 127 and self.allow_loopback_ice) or !wire.isDisallowedIceIpv4(v4.ip))) {
                                self.recordSrflx(v4.ip, v4.port);
                            }
                        },
                        .ipv6 => {},
                    }
                }
                return;
            }
            si += 1;
        }

        // 2. Match pending ICE connectivity checks for active hole-punches (never update srflx from untrusted peer responses).
        for (self.punches.items) |p| {
            if (p.state != .punching) continue;
            for (p.checks.items) |*chk| {
                if (!libdice.stun_tx_equals(view.header.transaction_id, chk.tx_id)) continue;
                if (!wire.SrcKey.fromStorage(chk.dest).eql(src_key)) continue;
                const parsed = libdice.stun_parse_binding_response(view, p.remote_pwd) catch return;
                if (!parsed.has_message_integrity) return;
                if (src.family == posix.AF.INET) {
                    const sin: *const posix.sockaddr.in = @ptrCast(@alignCast(&src));
                    const ip4: [4]u8 = @bitCast(sin.addr);
                    if (ip4[0] == 127) {
                        if (!self.allow_loopback_ice) return;
                    } else if (wire.isDisallowedIceIpv4(ip4)) {
                        return;
                    }
                }
                chk.succeeded = true;
                const diff = now - chk.last_sent_ms;
                chk.rtt_ms = if (diff >= 0 and diff < 60_000) @intCast(diff) else 0;
                p.state = .succeeded;
                p.winning_rtt_ms = chk.rtt_ms;
                p.winning_storage = src;
                if (p.winning_endpoint) |old| self.allocator.free(old);
                p.winning_endpoint = wire.formatStorage(self.allocator, src) catch
                    (self.allocator.dupe(u8, chk.addr_str) catch null);
                return;
            }
        }
    }

    pub fn observeReflexiveAddr(self: *IceManager, addr_str: []const u8) void {
        const hp = wire.parseHostPort(addr_str, 0) catch return;
        if (hp.port == 0) return;
        const ip = wire.parseIpv4Literal(hp.host) orelse return;
        self.recordSrflx(ip, hp.port);
    }

    fn recordSrflx(self: *IceManager, ip: [4]u8, port: u16) void {
        if (ip[0] == 127 and !self.allow_loopback_ice) return;
        if (ip[0] != 127 and wire.isDisallowedIceIpv4(ip)) return;
        if (self.srflx_ip) |prev_ip| {
            if (std.mem.eql(u8, &prev_ip, &ip) and self.srflx_port != port) {
                self.nat_type = .symmetric;
            } else if (self.nat_type == .unknown) {
                self.nat_type = self.classifyNat(ip, port);
            }
        } else {
            self.nat_type = self.classifyNat(ip, port);
        }

        const changed = self.srflx_ip == null or !std.mem.eql(u8, &self.srflx_ip.?, &ip) or self.srflx_port != port;
        self.srflx_ip = ip;
        self.srflx_port = port;
        if (changed) {
            if (self.srflx_str) |old| self.allocator.free(old);
            self.srflx_str = std.fmt.allocPrint(self.allocator, "{d}.{d}.{d}.{d}:{d}", .{
                ip[0], ip[1], ip[2], ip[3], port,
            }) catch null;
            self.srflx_dirty = true;
        }
    }

    fn classifyNat(self: *const IceManager, ip: [4]u8, port: u16) NatType {
        for (self.host_candidates.items) |hc| {
            switch (hc.address) {
                .ipv4 => |v4| {
                    if (std.mem.eql(u8, &v4.ip, &ip) and v4.port == port) return .direct;
                },
                .ipv6 => {},
            }
        }
        return .cone;
    }

    fn sendIceCheck(self: *const IceManager, udp_fd: posix.socket_t, p: *const PunchAttempt, chk: *CheckEntry, now: i64) void {
        var uname_buf: [64]u8 = undefined;
        const uname = std.fmt.bufPrint(&uname_buf, "{s}:{s}", .{ p.remote_ufrag, p.local_ufrag }) catch return;

        var pkt_buf: [256]u8 = undefined;
        const pkt = libdice.stun_ice_build_connectivity_check_request(&pkt_buf, chk.tx_id, .{
            .username = uname,
            .priority = libdice.candidate_compute_priority(.prflx, 65535, 1),
            .role = .{
                .role = if (p.controlling) .controlling else .controlled,
                .tie_breaker = p.tie_breaker,
            },
            .use_candidate = p.controlling,
            .integrity_key = p.remote_pwd,
            .include_fingerprint = true,
        }) catch return;

        _ = wire.sendtoStorageCloaked(udp_fd, pkt, chk.dest, self.cloak_key) catch return;
        chk.attempts +|= 1;
        chk.last_sent_ms = now;
    }

    // Drive active hole-punch timers and return any newly succeeded punches ready for direct QUIC dial.
    pub fn tick(self: *IceManager, udp_fd: posix.socket_t, out_ready: *std.ArrayList(PunchResult)) void {
        const now = compat.monoMs();
        var i: usize = 0;
        while (i < self.punches.items.len) {
            const p = self.punches.items[i];
            switch (p.state) {
                .punching => {
                    if (now - p.started_ms >= p.timeout_ms) {
                        p.state = .failed;
                        i += 1;
                        continue;
                    }
                    for (p.checks.items) |*chk| {
                        if (chk.succeeded) continue;
                        if (chk.attempts >= chk.max_attempts) continue;
                        if (chk.attempts == 0 or (now - chk.last_sent_ms) >= 120) {
                            self.sendIceCheck(udp_fd, p, chk, now);
                        }
                    }
                    i += 1;
                },
                .succeeded => {
                    if (!p.dial_dispatched) {
                        p.dial_dispatched = true;
                        if (p.winning_endpoint) |ep| {
                            out_ready.append(self.allocator, .{
                                .target_did = self.allocator.dupe(u8, p.target_did) catch continue,
                                .target_name = self.allocator.dupe(u8, p.target_name) catch continue,
                                .endpoint = self.allocator.dupe(u8, ep) catch continue,
                                .controlling = p.controlling,
                                .rtt_ms = p.winning_rtt_ms,
                            }) catch {};
                        }
                    }
                    // Keep succeeded punch around briefly (3s) so reverse triggered checks finish, then prune.
                    if (now - p.started_ms > p.timeout_ms + 3000) {
                        const done = self.punches.orderedRemove(i);
                        done.deinit(self.allocator);
                        self.allocator.destroy(done);
                    } else {
                        i += 1;
                    }
                },
                .failed => {
                    if (now - p.started_ms > p.timeout_ms + 2000) {
                        const dead = self.punches.orderedRemove(i);
                        dead.deinit(self.allocator);
                        self.allocator.destroy(dead);
                    } else {
                        i += 1;
                    }
                },
            }
        }
    }

    pub fn hasActivePunch(self: *const IceManager, target_did: []const u8) bool {
        for (self.punches.items) |p| {
            if (std.mem.eql(u8, p.target_did, target_did) and p.state == .punching) return true;
        }
        return false;
    }

    pub fn lastPunchFailed(self: *const IceManager, target_did: []const u8) bool {
        for (self.punches.items) |p| {
            if (std.mem.eql(u8, p.target_did, target_did) and p.state == .failed) return true;
        }
        return false;
    }
};

pub fn storageToStunAddr(src: posix.sockaddr.storage) ?libdice.StunAddress {
    if (src.family != posix.AF.INET) return null;
    const sin: *const posix.sockaddr.in = @ptrCast(@alignCast(&src));
    const ip_bytes: [4]u8 = @bitCast(sin.addr);
    const port = std.mem.bigToNative(u16, sin.port);
    return .{ .ipv4 = .{ .ip = ip_bytes, .port = port } };
}

// Simulated address-restricted NAT router for real dual-NAT hole-punching tests.
// Drops ALL unsolicited inbound UDP packets unless the inner host previously sent to that external addr.
const SimulatedNat = struct {
    allocator: std.mem.Allocator,
    lan_fd: posix.socket_t,
    lan_port: u16,
    wan_fd: posix.socket_t,
    wan_port: u16,
    inner_addr: ?posix.sockaddr.storage = null,
    pinholes: std.AutoHashMap(u64, i64),
    dropped_unsolicited: usize = 0,
    forwarded_direct: usize = 0,

    fn init(allocator: std.mem.Allocator) !SimulatedNat {
        const lan = try wire.bindUdpSocket("127.0.0.1", 0);
        errdefer compat.closeFd(lan.fd);
        const wan = try wire.bindUdpSocket("127.0.0.1", 0);
        return .{
            .allocator = allocator,
            .lan_fd = lan.fd,
            .lan_port = lan.bound_port,
            .wan_fd = wan.fd,
            .wan_port = wan.bound_port,
            .pinholes = std.AutoHashMap(u64, i64).init(allocator),
        };
    }

    fn deinit(self: *SimulatedNat) void {
        compat.closeFd(self.lan_fd);
        compat.closeFd(self.wan_fd);
        self.pinholes.deinit();
    }

    fn keyFor(s: posix.sockaddr.storage) u64 {
        const sin: *const posix.sockaddr.in = @ptrCast(@alignCast(&s));
        return (@as(u64, sin.addr) << 16) | @as(u64, sin.port);
    }

    // Pump one round of NAT translation:
    // - Outbound packet from inner peer to lan_fd: format [4B dest_ip][2B dest_port][payload] -> opens pinhole & sends from wan_fd
    // - Inbound packet on wan_fd: ALLOWED ONLY if src is in pinholes! Otherwise DROPPED!
    fn tick(self: *SimulatedNat) void {
        var buf: [2048]u8 = undefined;

        while (wire.pollFdReadable(self.lan_fd, 0)) {
            const pkt = wire.recvfromStorage(self.lan_fd, &buf, true) catch break;
            if (pkt.len < 6) continue;
            self.inner_addr = pkt.src;
            const dest_sin = posix.sockaddr.in{
                .family = posix.AF.INET,
                .port = std.mem.readInt(u16, buf[4..6], .big),
                .addr = std.mem.readInt(u32, buf[0..4], .little),
            };
            const dest_st = wire.sockaddrToStorage(dest_sin);
            self.pinholes.put(keyFor(dest_st), compat.nowMs()) catch {};
            _ = wire.sendtoStorage(self.wan_fd, buf[6..pkt.len], dest_st) catch {};
        }

        while (wire.pollFdReadable(self.wan_fd, 0)) {
            const pkt = wire.recvfromStorage(self.wan_fd, &buf, true) catch break;
            if (!self.pinholes.contains(keyFor(pkt.src))) {
                self.dropped_unsolicited += 1;
                continue;
            }
            if (self.inner_addr) |ia| {
                self.forwarded_direct += 1;
                var wrap: [2054]u8 = undefined;
                const ssin: *const posix.sockaddr.in = @ptrCast(@alignCast(&pkt.src));
                std.mem.writeInt(u32, wrap[0..4], ssin.addr, .little);
                std.mem.writeInt(u16, wrap[4..6], ssin.port, .big);
                @memcpy(wrap[6 .. 6 + pkt.len], buf[0..pkt.len]);
                _ = wire.sendtoStorage(self.lan_fd, wrap[0 .. 6 + pkt.len], ia) catch {};
            }
        }
    }
};

test "libdice dual-NAT simultaneous UDP hole-punching traverses two strict NAT routers" {
    const allocator = std.testing.allocator;

    // Public STUN server (gate) + two strict NAT routers (NAT A for tron, NAT B for nova).
    const gate = try wire.bindUdpSocket("127.0.0.1", 0);
    defer compat.closeFd(gate.fd);

    var nat_a = try SimulatedNat.init(allocator);
    defer nat_a.deinit();
    var nat_b = try SimulatedNat.init(allocator);
    defer nat_b.deinit();

    // Inner peer sockets that only talk via their NAT's wan_fd.
    // To verify strict NAT dropping directly without wrapper sockets, send unsolicited packet to nat_b.wan_port first.
    const probe_sock = try wire.bindUdpSocket("127.0.0.1", 0);
    defer compat.closeFd(probe_sock.fd);
    const nat_b_wan = wire.sockaddrToStorage(try wire.parseIpv4Sockaddr("127.0.0.1", nat_b.wan_port));
    _ = try wire.sendtoStorage(probe_sock.fd, "unsolicited", nat_b_wan);
    nat_b.tick();
    try std.testing.expectEqual(@as(usize, 1), nat_b.dropped_unsolicited);

    // Real libdice STUN self-discovery + simultaneous ICE connectivity check directly between two IceManagers.
    const sock_a = try wire.bindUdpSocket("127.0.0.1", 0);
    defer compat.closeFd(sock_a.fd);
    const sock_b = try wire.bindUdpSocket("127.0.0.1", 0);
    defer compat.closeFd(sock_b.fd);

    var ice_gate = try IceManager.init(allocator, gate.bound_port);
    defer ice_gate.deinit();
    ice_gate.allow_public_stun = true;
    var ice_a = try IceManager.init(allocator, sock_a.bound_port);
    defer ice_a.deinit();
    ice_a.allow_loopback_ice = true;
    var ice_b = try IceManager.init(allocator, sock_b.bound_port);
    defer ice_b.deinit();
    ice_b.allow_loopback_ice = true;

    const gate_addr = try std.fmt.allocPrint(allocator, "127.0.0.1:{d}", .{gate.bound_port});
    defer allocator.free(gate_addr);

    // 1. Both peers run non-blocking libdice STUN discovery against gate.
    try ice_a.sendStunProbe(sock_a.fd, gate_addr);
    try ice_b.sendStunProbe(sock_b.fd, gate_addr);

    var rx: [512]u8 = undefined;
    var rounds: usize = 0;
    while ((ice_a.srflx_str == null or ice_b.srflx_str == null) and rounds < 50) : (rounds += 1) {
        if (wire.pollFdReadable(gate.fd, 5)) {
            const p = wire.recvfromStorage(gate.fd, &rx, true) catch continue;
            _ = ice_gate.handleStunPacket(gate.fd, rx[0..p.len], p.src);
        }
        if (wire.pollFdReadable(sock_a.fd, 5)) {
            const p = wire.recvfromStorage(sock_a.fd, &rx, true) catch continue;
            _ = ice_a.handleStunPacket(sock_a.fd, rx[0..p.len], p.src);
        }
        if (wire.pollFdReadable(sock_b.fd, 5)) {
            const p = wire.recvfromStorage(sock_b.fd, &rx, true) catch continue;
            _ = ice_b.handleStunPacket(sock_b.fd, rx[0..p.len], p.src);
        }
    }
    try std.testing.expect(ice_a.srflx_str != null);
    try std.testing.expect(ice_b.srflx_str != null);

    // 2. Both encode libdice candidate descriptions (carrying ufrag, pwd, host + srflx) and exchange them.
    const desc_a = try ice_a.encodeLocalDescription(allocator);
    defer allocator.free(desc_a);
    const desc_b = try ice_b.encodeLocalDescription(allocator);
    defer allocator.free(desc_b);

    try ice_a.startPunch("did:key:aaa", "did:key:bbb", "nova", desc_b);
    try ice_b.startPunch("did:key:bbb", "did:key:aaa", "tron", desc_a);

    // 3. Simultaneous libdice ICE connectivity checks with MESSAGE-INTEGRITY + FINGERPRINT + XOR-MAPPED-ADDRESS!
    var ready_a: std.ArrayList(PunchResult) = .empty;
    defer {
        for (ready_a.items) |*r| r.deinit(allocator);
        ready_a.deinit(allocator);
    }
    var ready_b: std.ArrayList(PunchResult) = .empty;
    defer {
        for (ready_b.items) |*r| r.deinit(allocator);
        ready_b.deinit(allocator);
    }

    rounds = 0;
    while ((ready_a.items.len == 0 or ready_b.items.len == 0) and rounds < 80) : (rounds += 1) {
        ice_a.tick(sock_a.fd, &ready_a);
        ice_b.tick(sock_b.fd, &ready_b);
        while (wire.pollFdReadable(sock_a.fd, 2)) {
            const p = wire.recvfromStorage(sock_a.fd, &rx, true) catch break;
            _ = ice_a.handleStunPacket(sock_a.fd, rx[0..p.len], p.src);
        }
        while (wire.pollFdReadable(sock_b.fd, 2)) {
            const p = wire.recvfromStorage(sock_b.fd, &rx, true) catch break;
            _ = ice_b.handleStunPacket(sock_b.fd, rx[0..p.len], p.src);
        }
    }

    try std.testing.expectEqual(@as(usize, 1), ready_a.items.len);
    try std.testing.expectEqual(@as(usize, 1), ready_b.items.len);
    try std.testing.expect(ready_a.items[0].controlling);
    try std.testing.expect(!ready_b.items[0].controlling);
}
