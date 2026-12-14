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

    pub fn asStr(self: NodeRole) []const u8 {
        return switch (self) {
            .peer => "peer",
            .relay => "relay",
            .admin => "admin",
        };
    }
};

pub const ToolMode = enum {
    pipe,
    rbsr,

    pub fn parse(s: []const u8) ToolMode {
        if (std.ascii.eqlIgnoreCase(s, "rbsr")) return .rbsr;
        return .pipe;
    }

    pub fn asStr(self: ToolMode) []const u8 {
        return switch (self) {
            .pipe => "pipe",
            .rbsr => "rbsr",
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
    mode: ToolMode = .pipe,
    transport: PipeTransport = .stdio,
    enabled: bool = true,
    relay: bool = false,
    ledger_managed: bool = true,
    local_cmd: std.ArrayList([]u8) = .empty,
    remote_cmd: std.ArrayList([]u8) = .empty,
    adapter_cmd: std.ArrayList([]u8) = .empty,
    scopes: std.ArrayList([]u8) = .empty,
    sandbox: SandboxSpec = .{},

    pub fn deinit(self: *ToolSpec, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        for (self.local_cmd.items) |s| allocator.free(s);
        self.local_cmd.deinit(allocator);
        for (self.remote_cmd.items) |s| allocator.free(s);
        self.remote_cmd.deinit(allocator);
        for (self.adapter_cmd.items) |s| allocator.free(s);
        self.adapter_cmd.deinit(allocator);
        for (self.scopes.items) |s| allocator.free(s);
        self.scopes.deinit(allocator);
        self.sandbox.deinit(allocator);
    }
};

pub const AclRule = struct {
    name: []u8,
    match_tag: ?[]u8 = null,
    match_role: ?NodeRole = null,
    match_did: ?[]u8 = null,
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
    local_port: u16,
    allow_tags: std.ArrayList([]u8) = .empty,

    pub fn deinit(self: *ExposeSpec, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        for (self.allow_tags.items) |s| allocator.free(s);
        self.allow_tags.deinit(allocator);
    }
};

pub const VpnConfig = struct {
    enable: bool = false,
    interface: []u8,
    dns_enable: bool = true,
    dns_domain: []u8,
    exit_node: bool = false,
    subnets: std.ArrayList([]u8) = .empty,

    pub fn deinit(self: *VpnConfig, allocator: std.mem.Allocator) void {
        allocator.free(self.interface);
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
    timeout_ms: u32 = 30_000,
    vpn: VpnConfig,
    acls: std.ArrayList(AclRule) = .empty,
    tools: std.ArrayList(ToolSpec) = .empty,
    tunnels: std.ArrayList(TunnelSpec) = .empty,
    exposes: std.ArrayList(ExposeSpec) = .empty,

    pub fn deinit(self: *Config) void {
        const a = self.allocator;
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
        if (peer_role == .admin) return true;
        if (self.acls.items.len == 0) {
            // Default trusted-mesh policy when no explicit ACL rules are configured.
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

pub fn capMatches(pattern: []const u8, capability: []const u8) bool {
    if (std.mem.eql(u8, pattern, "*") or std.mem.eql(u8, pattern, capability)) return true;
    if (std.mem.endsWith(u8, pattern, ":*")) {
        const prefix = pattern[0 .. pattern.len - 1];
        return std.mem.startsWith(u8, capability, prefix);
    }
    return false;
}

test "capability wildcard matching works" {
    try std.testing.expect(capMatches("*", "ssh"));
    try std.testing.expect(capMatches("pipe:*", "pipe:hexe"));
    try std.testing.expect(capMatches("pipe:*", "pipe:besa"));
    try std.testing.expect(!capMatches("pipe:*", "rbsr:desk"));
    try std.testing.expect(capMatches("rbsr:desk", "rbsr:desk"));
    try std.testing.expect(!capMatches("rbsr:desk", "rbsr:knot"));
}
