const std = @import("std");

pub const NodeRole = enum {
    peer,
    relay,
    admin,

    pub fn parse(s: []const u8) NodeRole {
        if (std.ascii.eqlIgnoreCase(s, "relay")) return .relay;
        if (std.ascii.eqlIgnoreCase(s, "admin")) return .admin;
        return .peer;
    }

    pub fn parseStrict(s: []const u8) !NodeRole {
        if (std.ascii.eqlIgnoreCase(s, "peer")) return .peer;
        if (std.ascii.eqlIgnoreCase(s, "relay")) return .relay;
        if (std.ascii.eqlIgnoreCase(s, "admin")) return .admin;
        return error.InvalidRole;
    }

    pub fn asStr(self: NodeRole) []const u8 {
        return switch (self) {
            .peer => "peer",
            .relay => "relay",
            .admin => "admin",
        };
    }
};

pub const SandboxSpec = struct {
    landlock: bool = true,
    read: std.ArrayList([]u8) = .empty,
    read_write: std.ArrayList([]u8) = .empty,

    pub fn deinit(self: *SandboxSpec, allocator: std.mem.Allocator) void {
        for (self.read.items) |s| allocator.free(s);
        self.read.deinit(allocator);
        for (self.read_write.items) |s| allocator.free(s);
        self.read_write.deinit(allocator);
    }
};

pub const PipeTransport = enum {
    stdio,
    fd,

    pub fn parse(s: []const u8) PipeTransport {
        if (std.ascii.eqlIgnoreCase(s, "fd")) return .fd;
        return .stdio;
    }

    pub fn asStr(self: PipeTransport) []const u8 {
        return switch (self) {
            .stdio => "stdio",
            .fd => "fd",
        };
    }
};

pub const ToolSpec = struct {
    name: []u8,
    transport: PipeTransport = .fd,
    enabled: bool = true,
    allow_args: bool = false,
    local_cmd: std.ArrayList([]u8) = .empty,
    remote_cmd: std.ArrayList([]u8) = .empty,
    sandbox: SandboxSpec = .{},

    pub fn deinit(self: *ToolSpec, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        for (self.local_cmd.items) |s| allocator.free(s);
        self.local_cmd.deinit(allocator);
        for (self.remote_cmd.items) |s| allocator.free(s);
        self.remote_cmd.deinit(allocator);
        self.sandbox.deinit(allocator);
    }
};

pub const AclRule = struct {
    name: []u8,
    match_tag: ?[]u8 = null,
    match_role: ?NodeRole = null,
    match_did: ?[]u8 = null,
    match_any: bool = false,
    allow: std.ArrayList([]u8) = .empty,

    pub fn deinit(self: *AclRule, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        if (self.match_tag) |v| allocator.free(v);
        if (self.match_did) |v| allocator.free(v);
        for (self.allow.items) |s| allocator.free(s);
        self.allow.deinit(allocator);
    }
};

pub const TunnelKind = enum {
    local,
    remote,
    dynamic,

    pub fn parse(s: []const u8) TunnelKind {
        if (std.ascii.eqlIgnoreCase(s, "remote")) return .remote;
        if (std.ascii.eqlIgnoreCase(s, "dynamic")) return .dynamic;
        return .local;
    }

    pub fn asStr(self: TunnelKind) []const u8 {
        return switch (self) {
            .local => "local",
            .remote => "remote",
            .dynamic => "dynamic",
        };
    }
};

pub const TunnelSpec = struct {
    name: []u8,
    peer: []u8,
    kind: TunnelKind = .local,
    spec: []u8,

    pub fn deinit(self: *TunnelSpec, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        allocator.free(self.peer);
        allocator.free(self.spec);
    }
};

pub const ExposeSpec = struct {
    name: []u8,
    local_port: u16 = 0,
    local_socket: ?[]u8 = null,
    allow_tags: std.ArrayList([]u8) = .empty,

    pub fn deinit(self: *ExposeSpec, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        if (self.local_socket) |s| allocator.free(s);
        for (self.allow_tags.items) |s| allocator.free(s);
        self.allow_tags.deinit(allocator);
    }
};

pub const HostEnvEntry = struct {
    key: []u8,
    val: []u8,

    pub fn deinit(self: *HostEnvEntry, allocator: std.mem.Allocator) void {
        allocator.free(self.key);
        allocator.free(self.val);
    }
};

pub const HostPreset = struct {
    name: []u8,
    cd: ?[]u8 = null,
    shell: ?[]u8 = null,
    env: std.ArrayList(HostEnvEntry) = .empty,
    resume_enabled: ?bool = null,
    forward: std.ArrayList([]u8) = .empty,
    expose: std.ArrayList([]u8) = .empty,

    pub fn deinit(self: *HostPreset, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        if (self.cd) |v| allocator.free(v);
        if (self.shell) |v| allocator.free(v);
        for (self.env.items) |*e| e.deinit(allocator);
        self.env.deinit(allocator);
        for (self.forward.items) |s| allocator.free(s);
        self.forward.deinit(allocator);
        for (self.expose.items) |s| allocator.free(s);
        self.expose.deinit(allocator);
    }
};

pub const QuicCcAlgo = enum {
    bbr,
    cubic,
    new_reno,

    pub fn parse(s: []const u8) QuicCcAlgo {
        if (std.ascii.eqlIgnoreCase(s, "cubic")) return .cubic;
        if (std.ascii.eqlIgnoreCase(s, "new_reno") or std.ascii.eqlIgnoreCase(s, "reno")) return .new_reno;
        return .bbr;
    }

    pub fn asStr(self: QuicCcAlgo) []const u8 {
        return switch (self) {
            .bbr => "bbr",
            .cubic => "cubic",
            .new_reno => "new_reno",
        };
    }
};

pub const QuicMultipathMode = enum {
    single,
    failover,
    min_rtt,
    redundant,
    bond,

    pub fn parse(s: []const u8) QuicMultipathMode {
        if (std.ascii.eqlIgnoreCase(s, "single")) return .single;
        if (std.ascii.eqlIgnoreCase(s, "min_rtt") or std.ascii.eqlIgnoreCase(s, "min-rtt")) return .min_rtt;
        if (std.ascii.eqlIgnoreCase(s, "redundant")) return .redundant;
        if (std.ascii.eqlIgnoreCase(s, "bond")) return .bond;
        return .failover;
    }

    pub fn asStr(self: QuicMultipathMode) []const u8 {
        return switch (self) {
            .single => "single",
            .failover => "failover",
            .min_rtt => "min_rtt",
            .redundant => "redundant",
            .bond => "bond",
        };
    }
};

pub const QuicConfig = struct {
    cc: QuicCcAlgo = .bbr,
    pmtud: bool = true,
    pacing: bool = true,
    header_protection: bool = false,
    padding: bool = false,
    multipath: QuicMultipathMode = .failover,
    zero_rtt: bool = true,
};

pub const VpnConfig = struct {
    enable: bool = false,
    interface: []u8,
    cidr: ?[]u8 = null,
    dns_enable: bool = false,
    dns_domain: []u8,
    dns_port: u16 = 5354,
    exit_node: bool = false,
    subnets: std.ArrayList([]u8) = .empty,

    pub fn cidrStr(self: *const VpnConfig) []const u8 {
        return self.cidr orelse "100.100.0.0/16";
    }

    pub fn deinit(self: *VpnConfig, allocator: std.mem.Allocator) void {
        allocator.free(self.interface);
        if (self.cidr) |c| allocator.free(c);
        allocator.free(self.dns_domain);
        for (self.subnets.items) |s| allocator.free(s);
        self.subnets.deinit(allocator);
    }
};

pub const Config = struct {
    allocator: std.mem.Allocator,
    loaded_files: std.ArrayList([]u8) = .empty,
    node_name: []u8,
    node_role: NodeRole = .peer,
    tags: std.ArrayList([]u8) = .empty,
    listen: []u8,
    relays: std.ArrayList([]u8) = .empty,
    fallback_http3: bool = true,
    auto_trust: bool = false,
    stealth: bool = false,
    public_stun: bool = false,
    cloak_key: ?[32]u8 = null,
    cloak_file: ?[]u8 = null,
    timeout_ms: u32 = 30_000,
    shell_detach_ttl_sec: u32 = 1800,
    quic: QuicConfig = .{},
    vpn: VpnConfig,
    acls: std.ArrayList(AclRule) = .empty,
    tools: std.ArrayList(ToolSpec) = .empty,
    tunnels: std.ArrayList(TunnelSpec) = .empty,
    exposes: std.ArrayList(ExposeSpec) = .empty,
    hosts: std.ArrayList(HostPreset) = .empty,

    pub fn effectiveStealth(self: *const Config) bool {
        return self.stealth or self.cloak_key != null or self.node_role == .relay;
    }

    pub fn deinit(self: *Config) void {
        const a = self.allocator;
        if (self.cloak_key) |*ck| std.crypto.secureZero(u8, ck);
        if (self.cloak_file) |cf| a.free(cf);
        for (self.loaded_files.items) |s| a.free(s);
        self.loaded_files.deinit(a);
        a.free(self.node_name);
        for (self.tags.items) |s| a.free(s);
        self.tags.deinit(a);
        a.free(self.listen);
        for (self.relays.items) |s| a.free(s);
        self.relays.deinit(a);
        self.vpn.deinit(a);
        for (self.acls.items) |*r| r.deinit(a);
        self.acls.deinit(a);
        for (self.tools.items) |*t| t.deinit(a);
        self.tools.deinit(a);
        for (self.tunnels.items) |*t| t.deinit(a);
        self.tunnels.deinit(a);
        for (self.exposes.items) |*e| e.deinit(a);
        self.exposes.deinit(a);
        for (self.hosts.items) |*h| h.deinit(a);
        self.hosts.deinit(a);
    }

    pub fn findHost(self: *const Config, name: []const u8) ?*const HostPreset {
        for (self.hosts.items) |*h| {
            if (std.mem.eql(u8, h.name, name)) return h;
        }
        return null;
    }

    pub fn findTool(self: *const Config, name: []const u8) ?*const ToolSpec {
        for (self.tools.items) |*t| {
            if (std.mem.eql(u8, t.name, name)) return t;
        }
        return null;
    }

    pub fn findTunnel(self: *const Config, name: []const u8) ?*const TunnelSpec {
        for (self.tunnels.items) |*t| {
            if (std.mem.eql(u8, t.name, name)) return t;
        }
        return null;
    }

    pub fn allowsCapability(
        self: *const Config,
        peer_did: []const u8,
        peer_role: NodeRole,
        peer_tags: []const []const u8,
        capability: []const u8,
    ) bool {
        if (self.acls.items.len == 0) {
            return true;
        }
        for (self.acls.items) |rule| {
            if (!ruleMatches(rule, peer_did, peer_role, peer_tags)) continue;
            for (rule.allow.items) |pattern| {
                if (capMatches(pattern, capability)) return true;
            }
        }
        return false;
    }
};

fn ruleMatches(rule: AclRule, peer_did: []const u8, peer_role: NodeRole, peer_tags: []const []const u8) bool {
    if (rule.match_did == null and rule.match_role == null and rule.match_tag == null and !rule.match_any) {
        return false;
    }
    if (rule.match_did) |did| {
        if (!std.mem.eql(u8, did, peer_did)) return false;
    }
    if (rule.match_role) |role| {
        if (role != peer_role) return false;
    }
    if (rule.match_tag) |tag| {
        var matched = false;
        for (peer_tags) |pt| {
            if (std.mem.eql(u8, pt, tag)) {
                matched = true;
                break;
            }
        }
        if (!matched) return false;
    }
    return true;
}

fn isValidCapSuffix(s: []const u8) bool {
    if (s.len == 0 or s.len > 64) return false;
    if (std.mem.eql(u8, s, "*")) return true;
    for (s) |c| {
        const ok = std.ascii.isAlphanumeric(c) or c == '.' or c == '_' or c == '-';
        if (!ok) return false;
    }
    return true;
}

pub fn isValidCapability(cap: []const u8) bool {
    if (cap.len == 0 or cap.len > 128) return false;
    if (std.mem.eql(u8, cap, "*") or
        std.mem.eql(u8, cap, "shell") or
        std.mem.eql(u8, cap, "exec") or
        std.mem.eql(u8, cap, "cp") or
        std.mem.eql(u8, cap, "vpn") or
        std.mem.eql(u8, cap, "proxy") or
        std.mem.eql(u8, cap, "pipe:*") or
        std.mem.eql(u8, cap, "expose:*"))
    {
        return true;
    }
    if (std.mem.startsWith(u8, cap, "pipe:")) return isValidCapSuffix(cap["pipe:".len..]);
    if (std.mem.startsWith(u8, cap, "expose:")) return isValidCapSuffix(cap["expose:".len..]);
    return false;
}

pub fn capMatches(pattern: []const u8, capability: []const u8) bool {
    if (std.mem.eql(u8, pattern, "*") or std.mem.eql(u8, pattern, capability)) return true;
    if (std.mem.endsWith(u8, pattern, ":*")) {
        const prefix = pattern[0 .. pattern.len - 1];
        return std.mem.startsWith(u8, capability, prefix);
    }
    return false;
}

test "capability validation and wildcard matching" {
    try std.testing.expect(isValidCapability("shell"));
    try std.testing.expect(isValidCapability("cp"));
    try std.testing.expect(isValidCapability("pipe:hexe"));
    try std.testing.expect(isValidCapability("expose:web"));
    try std.testing.expect(!isValidCapability("ssh"));
    try std.testing.expect(!isValidCapability("sftp"));
    try std.testing.expect(capMatches("*", "shell"));
    try std.testing.expect(capMatches("pipe:*", "pipe:hexe"));
    try std.testing.expect(capMatches("pipe:*", "pipe:besa"));
    try std.testing.expect(capMatches("pipe:*", "pipe:desk"));
    try std.testing.expect(!capMatches("pipe:oslo", "pipe:desk"));

    // Delimiter injection, control chars, slashes, and overlong suffixes are rejected.
    try std.testing.expect(isValidCapability("expose:*"));
    try std.testing.expect(!isValidCapability("pipe:"));
    try std.testing.expect(!isValidCapability("expose:"));
    try std.testing.expect(!isValidCapability("pipe:foo,*"));
    try std.testing.expect(!isValidCapability("pipe:foo\n*"));
    try std.testing.expect(!isValidCapability("expose:a/b"));
    try std.testing.expect(!isValidCapability("expose:a@b"));
    try std.testing.expect(!isValidCapability("pipe:foo bar"));
    var huge: [70]u8 = @splat('a');
    @memcpy(huge[0..5], "pipe:");
    try std.testing.expect(!isValidCapability(&huge));
}
