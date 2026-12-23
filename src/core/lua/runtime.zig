const std = @import("std");
const zlua = @import("zlua");
const Lua = zlua.Lua;
const compat = @import("../compat.zig");
const paths_mod = @import("../paths.zig");
const cfg = @import("config.zig");

pub const KnotPrelude: [:0]const u8 =
    \\local knot = {}
    \\
    \\knot.node = {
    \\  name = "",
    \\  role = "peer",
    \\  tags = {},
    \\}
    \\knot.listen = "0.0.0.0:7443"
    \\knot.relays = {}
    \\knot.auto_trust = false
    \\knot.timeout_ms = 30000
    \\knot.fallback = {
    \\  http3 = true,
    \\}
    \\knot.vpn = {
    \\  enable = false,
    \\  interface = "knot0",
    \\  cidr = "100.100.0.0/16",
    \\  dns = { enable = false, domain = "knot", port = 5354 },
    \\  exit_node = false,
    \\  subnets = {},
    \\}
    \\
    \\knot.acl = {}
    \\knot.tunnel = {}
    \\knot.expose = {}
    \\knot.tool = {}
    \\knot.host = {}
    \\knot.shell = {
    \\  detach_ttl = "30m",
    \\}
    \\
    \\knot.on = { _peer_join = {}, _peer_connect = {}, _peer_up = {}, _peer_down = {} }
    \\local function add_hook(bucket, fn, name)
    \\  if type(fn) ~= "function" then
    \\    error("knot.on." .. name .. " requires a function", 3)
    \\  end
    \\  bucket[#bucket + 1] = fn
    \\end
    \\function knot.on.peer_join(fn) add_hook(knot.on._peer_join, fn, "peer_join") end
    \\function knot.on.peer_connect(fn) add_hook(knot.on._peer_connect, fn, "peer_connect") end
    \\function knot.on.peer_up(fn) add_hook(knot.on._peer_up, fn, "peer_up") end
    \\function knot.on.peer_down(fn) add_hook(knot.on._peer_down, fn, "peer_down") end
    \\
    \\_G.knot = knot
    \\package.loaded["knot"] = knot
    \\return knot
;

pub const StarterInitLua =
    \\local knot = require("knot")
    \\
    \\-- Node identity & QUIC mesh settings
    \\-- knot.node.name = "tron"
    \\-- knot.node.role = "peer"          -- "peer" | "relay" | "admin"
    \\-- knot.node.tags = { "dev" }
    \\-- knot.listen = "0.0.0.0:7443"
    \\-- knot.relays = { "hive.bresilla.com:7443" }
    \\-- knot.fallback.http3 = true
    \\
    \\-- Overlay VPN (libvine — active in --system / --tun mode; DNS is opt-in only)
    \\-- knot.vpn.enable = true
    \\-- knot.vpn.interface = "knot0"
    \\-- knot.vpn.cidr = "100.100.0.0/16"
    \\-- knot.vpn.dns = { enable = false, domain = "knot", port = 5354 }
    \\-- knot.vpn.exit_node = false
    \\-- knot.vpn.subnets = {}
    \\
    \\-- Zero-trust ACLs (keyed by rule name; default-deny once any rule exists)
    \\-- knot.acl["dev-fleet"] = {
    \\--   match = { tag = "dev" },
    \\--   allow = { "vpn", "shell", "exec", "cp", "pipe:*", "proxy" },
    \\-- }
    \\
    \\-- Lifecycle hooks
    \\-- knot.on.peer_up(function(peer) end)
    \\-- knot.on.peer_down(function(peer) end)
    \\-- knot.on.peer_join(function(peer) end)
    \\
;

const LUA_SANDBOX_INIT: [:0]const u8 =
    \\debug = nil
    \\io = nil
    \\dofile = nil
    \\loadfile = nil
    \\coroutine = nil
    \\if os then
    \\  os = {
    \\    getenv = os.getenv,
    \\    time = os.time,
    \\    date = os.date,
    \\    clock = os.clock,
    \\    difftime = os.difftime,
    \\  }
    \\end
    \\if load then
    \\  local _raw_load = load
    \\  load = function(chunk, chunkname, _, env)
    \\    if env ~= nil then return _raw_load(chunk, chunkname, "t", env) end
    \\    return _raw_load(chunk, chunkname, "t")
    \\  end
    \\end
    \\if package then
    \\  package.loadlib = nil
    \\  package.path = ""
    \\  package.cpath = ""
    \\  if package.loaded then
    \\    package.loaded.debug = nil
    \\    package.loaded.io = nil
    \\    package.loaded.coroutine = nil
    \\    package.loaded.os = os
    \\  end
    \\  if package.preload then
    \\    package.preload.debug = nil
    \\    package.preload.io = nil
    \\    package.preload.coroutine = nil
    \\    package.preload.os = nil
    \\  end
    \\  if package.searchers then
    \\    package.searchers[3] = nil
    \\    package.searchers[4] = nil
    \\  end
    \\end
;

pub const LuaRuntime = struct {
    allocator: std.mem.Allocator,
    lua: *Lua,
    config: cfg.Config,

    pub fn init(allocator: std.mem.Allocator, paths: *const paths_mod.Paths, explicit_config: ?[]const u8) !LuaRuntime {
        var lua = try Lua.init(allocator);
        errdefer lua.deinit();
        lua.openLibs();

        try lua.doString(KnotPrelude);
        // Disable debug library (including package.loaded["debug"]) and native C loaders.
        try lua.doString(LUA_SANDBOX_INIT);

        var loaded_files: std.ArrayList([]u8) = .empty;
        errdefer {
            for (loaded_files.items) |f| allocator.free(f);
            loaded_files.deinit(allocator);
        }

        if (explicit_config) |path| {
            try execLuaFile(allocator, lua, path);
            try loaded_files.append(allocator, try allocator.dupe(u8, path));
        } else {
            const lua_dir = try paths.luaDir();
            defer allocator.free(lua_dir);
            if (compat.dirExists(lua_dir)) {
                try prependPackagePath(allocator, lua, lua_dir);
            }
            if (compat.fileExists("/etc/knot/init.lua")) {
                try execLuaFile(allocator, lua, "/etc/knot/init.lua");
                try loaded_files.append(allocator, try allocator.dupe(u8, "/etc/knot/init.lua"));
            }
            const user_cfg = try paths.userConfigFile();
            defer allocator.free(user_cfg);
            if (!std.mem.eql(u8, user_cfg, "/etc/knot/init.lua") and compat.fileExists(user_cfg)) {
                try execLuaFile(allocator, lua, user_cfg);
                try loaded_files.append(allocator, try allocator.dupe(u8, user_cfg));
            }
            const plugin_dir = try paths.pluginDir();
            defer allocator.free(plugin_dir);
            if (compat.dirExists(plugin_dir)) {
                try loadPluginDir(allocator, lua, plugin_dir, &loaded_files);
            }
        }

        var config = try extractConfig(allocator, lua);
        config.loaded_files = loaded_files;

        return .{
            .allocator = allocator,
            .lua = lua,
            .config = config,
        };
    }

    pub fn initFromSource(allocator: std.mem.Allocator, source: []const u8) !LuaRuntime {
        var lua = try Lua.init(allocator);
        errdefer lua.deinit();
        lua.openLibs();
        try lua.doString(KnotPrelude);
        try lua.doString(LUA_SANDBOX_INIT);

        const z = try allocator.dupeSentinel(u8, source, 0);
        defer allocator.free(z);
        try lua.doString(z);

        const config = try extractConfig(allocator, lua);
        return .{
            .allocator = allocator,
            .lua = lua,
            .config = config,
        };
    }

    pub fn deinit(self: *LuaRuntime) void {
        self.config.deinit();
        self.lua.deinit();
    }

    pub fn fireHook(self: *LuaRuntime, bucket_name: [:0]const u8, fields: []const struct { [:0]const u8, []const u8 }) void {
        const lua = self.lua;
        const base = lua.getTop();
        defer lua.setTop(base);

        _ = lua.getGlobal("knot");
        if (lua.typeOf(-1) != .table) return;
        _ = lua.getField(-1, "on");
        if (lua.typeOf(-1) != .table) return;
        _ = lua.getField(-1, bucket_name);
        if (lua.typeOf(-1) != .table) return;

        const hookLimit = struct {
            fn inner(l: *Lua, _: zlua.Event, _: *zlua.DebugInfo) void {
                l.raiseErrorStr("hook instruction limit exceeded", .{});
            }
        }.inner;

        const list_idx = lua.getTop();
        var idx: i64 = 1;
        while (true) : (idx += 1) {
            _ = lua.getIndexRaw(list_idx, idx);
            if (lua.typeOf(-1) == .nil) {
                lua.pop(1);
                break;
            }
            if (lua.typeOf(-1) == .function) {
                lua.createTable(0, @intCast(fields.len));
                for (fields) |kv| {
                    _ = lua.pushString(kv[1]);
                    lua.setField(-2, kv[0]);
                }
                lua.setHook(zlua.wrap(hookLimit), .{ .count = true }, 100_000);
                defer lua.setHook(zlua.wrap(hookLimit), .{}, 0);
                lua.protectedCall(.{ .args = 1, .results = 0 }) catch {
                    const msg = lua.toString(-1) catch "lua hook error";
                    compat.printStderr(self.allocator, "knot: hook {s}[{d}] failed: {s}\n", .{ bucket_name, idx, msg });
                    lua.pop(1);
                };
            } else {
                lua.pop(1);
            }
        }
    }
};

fn readVerifiedLuaFile(allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    const lst = compat.lstatPath(path) orelse return error.FileNotFound;
    const my_uid = compat.getUid();
    const target_path = if (lst.isLink()) blk: {
        const real = compat.realpathAlloc(allocator, path) orelse return error.InvalidConfigPath;
        if (!std.mem.startsWith(u8, real, "/nix/store/") and !std.mem.startsWith(u8, real, "/etc/static/")) {
            allocator.free(real);
            return error.UnsafeConfigPermissions;
        }
        break :blk real;
    } else try allocator.dupe(u8, path);
    defer allocator.free(target_path);

    var stack_buf: [std.fs.max_path_bytes]u8 = undefined;
    if (target_path.len == 0 or target_path.len >= stack_buf.len or std.mem.indexOfScalar(u8, target_path, 0) != null) {
        return error.InvalidConfigPath;
    }
    @memcpy(stack_buf[0..target_path.len], target_path);
    stack_buf[target_path.len] = 0;
    const rc = std.os.linux.open(stack_buf[0..target_path.len :0], .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true, .NONBLOCK = true }, 0);
    if (std.os.linux.errno(rc) != .SUCCESS) return error.UnsafeConfigPermissions;
    const fd: std.posix.fd_t = @intCast(rc);
    defer compat.closeFd(fd);

    // Verify ownership, permissions, and file type on the opened fd to eliminate TOCTOU races.
    const st = compat.fstatFd(fd) orelse return error.UnsafeConfigPermissions;
    if (!st.isReg() or (st.uid != my_uid and st.uid != 0) or (st.perm() & 0o022) != 0) {
        return error.UnsafeConfigPermissions;
    }
    if (st.size > 2 * 1024 * 1024) return error.FileTooLarge;
    return compat.readAllFd(allocator, fd, 2 * 1024 * 1024);
}

fn verifyLuaDirPerms(dir_path: []const u8) !void {
    const st = compat.lstatPath(dir_path) orelse return error.InvalidLuaPath;
    const my_uid = compat.getUid();
    if (!st.isDir() or st.isLink() or (st.uid != my_uid and st.uid != 0) or (st.perm() & 0o022) != 0) {
        return error.UnsafeConfigPermissions;
    }
}

fn execLuaFile(allocator: std.mem.Allocator, lua: *Lua, path: []const u8) !void {
    const raw = try readVerifiedLuaFile(allocator, path);
    defer allocator.free(raw);
    const z = try allocator.dupeSentinel(u8, raw, 0);
    defer allocator.free(z);
    lua.doString(z) catch {
        const msg = lua.toString(-1) catch "unknown lua error";
        compat.printStderr(allocator, "knot config ({s}): {s}\n", .{ path, msg });
        lua.pop(1);
        return error.LuaConfigError;
    };
}

fn prependPackagePath(allocator: std.mem.Allocator, lua: *Lua, lua_dir: []const u8) !void {
    try verifyLuaDirPerms(lua_dir);
    for (lua_dir) |ch| {
        if (ch == ';' or ch == '?' or ch == 0 or ch == '\n' or ch == '\r') return error.InvalidLuaPath;
    }
    const base = lua.getTop();
    defer lua.setTop(base);
    _ = lua.getGlobal("package");
    if (lua.typeOf(-1) != .table) return;
    const next_path = try std.fmt.allocPrint(allocator, "{s}/?.lua;{s}/?/init.lua", .{ lua_dir, lua_dir });
    defer allocator.free(next_path);
    _ = lua.pushString(next_path);
    lua.setField(-2, "path");
}

fn loadPluginDir(allocator: std.mem.Allocator, lua: *Lua, plugin_dir: []const u8, loaded: *std.ArrayList([]u8)) !void {
    try verifyLuaDirPerms(plugin_dir);
    var dir = std.Io.Dir.cwd().openDir(compat.io(), plugin_dir, .{ .iterate = true }) catch return;
    defer dir.close(compat.io());

    var names: std.ArrayList([]u8) = .empty;
    defer {
        for (names.items) |n| allocator.free(n);
        names.deinit(allocator);
    }

    var it = dir.iterate();
    while (try it.next(compat.io())) |entry| {
        if (entry.kind == .file and std.mem.endsWith(u8, entry.name, ".lua")) {
            try names.append(allocator, try allocator.dupe(u8, entry.name));
        }
    }
    std.mem.sort([]u8, names.items, {}, struct {
        fn less(_: void, a: []u8, b: []u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    }.less);

    for (names.items) |name| {
        const full = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ plugin_dir, name });
        defer allocator.free(full);
        try execLuaFile(allocator, lua, full);
        try loaded.append(allocator, try allocator.dupe(u8, full));
    }
}

fn getStrField(allocator: std.mem.Allocator, lua: *Lua, tbl_idx: i32, field: [:0]const u8, default: []const u8) ![]u8 {
    _ = lua.getField(tbl_idx, field);
    defer lua.pop(1);
    if (lua.typeOf(-1) == .string) {
        const s = lua.toString(-1) catch default;
        if (s.len > 0) return allocator.dupe(u8, s);
    }
    return allocator.dupe(u8, default);
}

fn getBoolField(lua: *Lua, tbl_idx: i32, field: [:0]const u8, default: bool) bool {
    _ = lua.getField(tbl_idx, field);
    defer lua.pop(1);
    if (lua.typeOf(-1) == .boolean) return lua.toBoolean(-1);
    return default;
}

fn getIntField(lua: *Lua, tbl_idx: i32, field: [:0]const u8, default: i64) i64 {
    _ = lua.getField(tbl_idx, field);
    defer lua.pop(1);
    if (lua.typeOf(-1) == .number) {
        return lua.toInteger(-1) catch default;
    }
    return default;
}

fn readStringList(allocator: std.mem.Allocator, lua: *Lua, tbl_idx: i32, out: *std.ArrayList([]u8)) !void {
    if (lua.typeOf(tbl_idx) != .table) return;
    var i: i64 = 1;
    while (i <= 256) : (i += 1) {
        _ = lua.getIndexRaw(tbl_idx, i);
        defer lua.pop(1);
        if (lua.typeOf(-1) == .nil) break;
        if (lua.typeOf(-1) == .string) {
            const s = lua.toString(-1) catch continue;
            try out.append(allocator, try allocator.dupe(u8, s));
        }
    }
}

fn readStringListField(allocator: std.mem.Allocator, lua: *Lua, tbl_idx: i32, field: [:0]const u8, out: *std.ArrayList([]u8)) !void {
    _ = lua.getField(tbl_idx, field);
    defer lua.pop(1);
    try readStringList(allocator, lua, lua.getTop(), out);
}

fn parseDurationSec(raw: []const u8) !u32 {
    const s = std.mem.trim(u8, raw, " \t\r\n");
    if (s.len == 0) return error.InvalidDuration;
    const last = s[s.len - 1];
    const mult: u64 = switch (last) {
        's', 'S' => 1,
        'm', 'M' => 60,
        'h', 'H' => 3600,
        'd', 'D' => 86400,
        '0'...'9' => 1,
        else => return error.InvalidDuration,
    };
    const num_s = if (last >= '0' and last <= '9') s else s[0 .. s.len - 1];
    if (num_s.len == 0) return error.InvalidDuration;
    const val = std.fmt.parseInt(u64, num_s, 10) catch return error.InvalidDuration;
    const total = std.math.mul(u64, val, mult) catch return error.InvalidDuration;
    if (total == 0 or total > 86400) return error.InvalidDuration;
    return @intCast(total);
}

fn extractConfig(allocator: std.mem.Allocator, lua: *Lua) !cfg.Config {
    const base = lua.getTop();
    defer lua.setTop(base);

    _ = lua.getGlobal("knot");
    if (lua.typeOf(-1) != .table) return error.InvalidConfig;
    const root_idx = lua.getTop();

    var host_buf: [256]u8 = undefined;
    const default_host = compat.getHostname(&host_buf);

    var node_name: []u8 = try allocator.dupe(u8, default_host);
    errdefer allocator.free(node_name);
    var node_role: cfg.NodeRole = .peer;
    var tags: std.ArrayList([]u8) = .empty;
    errdefer {
        for (tags.items) |s| allocator.free(s);
        tags.deinit(allocator);
    }

    _ = lua.getField(root_idx, "node");
    if (lua.typeOf(-1) == .table) {
        const nidx = lua.getTop();
        const custom_name = try getStrField(allocator, lua, nidx, "name", "");
        if (custom_name.len > 0) {
            allocator.free(node_name);
            node_name = custom_name;
        } else {
            allocator.free(custom_name);
        }
        const role_str = try getStrField(allocator, lua, nidx, "role", "peer");
        defer allocator.free(role_str);
        node_role = try cfg.NodeRole.parseStrict(role_str);
        try readStringListField(allocator, lua, nidx, "tags", &tags);
    }
    lua.pop(1);

    const listen = try getStrField(allocator, lua, root_idx, "listen", "0.0.0.0:7443");
    errdefer allocator.free(listen);
    var relays: std.ArrayList([]u8) = .empty;
    errdefer {
        for (relays.items) |s| allocator.free(s);
        relays.deinit(allocator);
    }
    try readStringListField(allocator, lua, root_idx, "relays", &relays);

    const auto_trust = getBoolField(lua, root_idx, "auto_trust", false);
    const timeout_raw = getIntField(lua, root_idx, "timeout_ms", 30_000);
    const timeout_ms: u32 = if (timeout_raw > 0 and timeout_raw <= 3_600_000) @intCast(timeout_raw) else 30_000;

    var fallback_http3 = true;
    _ = lua.getField(root_idx, "fallback");
    if (lua.typeOf(-1) == .table) {
        fallback_http3 = getBoolField(lua, lua.getTop(), "http3", true);
    }
    lua.pop(1);

    var shell_detach_ttl_sec: u32 = 1800;
    _ = lua.getField(root_idx, "shell");
    if (lua.typeOf(-1) == .table) {
        const sidx = lua.getTop();
        lua.pushNil();
        while (lua.next(sidx)) {
            defer lua.pop(1);
            if (lua.typeOf(-2) != .string) return error.InvalidConfigKey;
            const k = lua.toString(-2) catch return error.InvalidConfigKey;
            if (!std.mem.eql(u8, k, "detach_ttl")) return error.InvalidConfigKey;
        }
        _ = lua.getField(sidx, "detach_ttl");
        defer lua.pop(1);
        switch (lua.typeOf(-1)) {
            .nil => {},
            .string => {
                const ttl_s = lua.toString(-1) catch return error.InvalidDuration;
                shell_detach_ttl_sec = try parseDurationSec(ttl_s);
            },
            .number => {
                const n = lua.toInteger(-1) catch return error.InvalidDuration;
                if (n < 0 or n > 86400) return error.InvalidDuration;
                shell_detach_ttl_sec = @intCast(n);
            },
            else => return error.InvalidConfigType,
        }
    } else if (lua.typeOf(-1) != .nil) {
        lua.pop(1);
        return error.InvalidConfigType;
    }
    lua.pop(1);

    var vpn = cfg.VpnConfig{
        .enable = false,
        .interface = try allocator.dupe(u8, "knot0"),
        .cidr = try allocator.dupe(u8, "100.100.0.0/16"),
        .dns_enable = false,
        .dns_domain = try allocator.dupe(u8, "knot"),
        .dns_port = 5354,
        .exit_node = false,
    };
    errdefer vpn.deinit(allocator);
    _ = lua.getField(root_idx, "vpn");
    if (lua.typeOf(-1) == .table) {
        const vidx = lua.getTop();
        vpn.enable = getBoolField(lua, vidx, "enable", false);
        allocator.free(vpn.interface);
        vpn.interface = try getStrField(allocator, lua, vidx, "interface", "knot0");
        if (vpn.cidr) |old_c| allocator.free(old_c);
        vpn.cidr = try getStrField(allocator, lua, vidx, "cidr", "100.100.0.0/16");
        vpn.exit_node = getBoolField(lua, vidx, "exit_node", false);
        try readStringListField(allocator, lua, vidx, "subnets", &vpn.subnets);
        _ = lua.getField(vidx, "dns");
        if (lua.typeOf(-1) == .table) {
            const didx = lua.getTop();
            vpn.dns_enable = getBoolField(lua, didx, "enable", false);
            allocator.free(vpn.dns_domain);
            vpn.dns_domain = try getStrField(allocator, lua, didx, "domain", "knot");
            const dp = getIntField(lua, didx, "port", 5354);
            if (dp > 0 and dp <= 65535) vpn.dns_port = @intCast(dp);
        }
        lua.pop(1);
    }
    lua.pop(1);

    var acls: std.ArrayList(cfg.AclRule) = .empty;
    errdefer {
        for (acls.items) |*r| r.deinit(allocator);
        acls.deinit(allocator);
    }
    _ = lua.getField(root_idx, "acl");
    if (lua.typeOf(-1) == .table) {
        const aidx = lua.getTop();
        lua.pushNil();
        while (lua.next(aidx)) {
            defer lua.pop(1);
            if (lua.typeOf(-2) == .string and lua.typeOf(-1) == .table) {
                const rname = lua.toString(-2) catch continue;
                const ridx = lua.getTop();
                var rule = cfg.AclRule{ .name = try allocator.dupe(u8, rname) };
                errdefer rule.deinit(allocator);
                try readStringListField(allocator, lua, ridx, "allow", &rule.allow);
                for (rule.allow.items) |cap_item| {
                    if (!cfg.isValidCapability(cap_item)) return error.InvalidCapability;
                }
                _ = lua.getField(ridx, "match");
                if (lua.typeOf(-1) == .table) {
                    const midx = lua.getTop();
                    lua.pushNil();
                    while (lua.next(midx)) {
                        defer lua.pop(1);
                        if (lua.typeOf(-2) != .string) return error.InvalidAclMatchKey;
                        const k = lua.toString(-2) catch return error.InvalidAclMatchKey;
                        if (!std.mem.eql(u8, k, "tag") and !std.mem.eql(u8, k, "did") and !std.mem.eql(u8, k, "role") and !std.mem.eql(u8, k, "any")) {
                            return error.InvalidAclMatchKey;
                        }
                    }
                    const t = try getStrField(allocator, lua, midx, "tag", "");
                    if (t.len > 0) rule.match_tag = t else allocator.free(t);
                    const d = try getStrField(allocator, lua, midx, "did", "");
                    if (d.len > 0) rule.match_did = d else allocator.free(d);
                    const r = try getStrField(allocator, lua, midx, "role", "");
                    defer allocator.free(r);
                    if (r.len > 0) rule.match_role = try cfg.NodeRole.parseStrict(r);
                    rule.match_any = getBoolField(lua, midx, "any", false);
                }
                lua.pop(1);
                try acls.append(allocator, rule);
            }
        }
    }
    lua.pop(1);

    var tools: std.ArrayList(cfg.ToolSpec) = .empty;
    errdefer {
        for (tools.items) |*t| t.deinit(allocator);
        tools.deinit(allocator);
    }
    _ = lua.getField(root_idx, "tool");
    if (lua.typeOf(-1) == .table) {
        const tidx = lua.getTop();
        lua.pushNil();
        while (lua.next(tidx)) {
            defer lua.pop(1);
            if (lua.typeOf(-2) == .string and lua.typeOf(-1) == .table) {
                const tname = lua.toString(-2) catch continue;
                const spec_idx = lua.getTop();
                const transport_str = try getStrField(allocator, lua, spec_idx, "transport", "fd");
                defer allocator.free(transport_str);

                var tool = cfg.ToolSpec{
                    .name = try allocator.dupe(u8, tname),
                    .transport = cfg.PipeTransport.parse(transport_str),
                    .enabled = getBoolField(lua, spec_idx, "enabled", true),
                    .allow_args = getBoolField(lua, spec_idx, "allow_args", false),
                };
                errdefer tool.deinit(allocator);
                try readStringListField(allocator, lua, spec_idx, "local_cmd", &tool.local_cmd);
                try readStringListField(allocator, lua, spec_idx, "remote_cmd", &tool.remote_cmd);

                _ = lua.getField(spec_idx, "sandbox");
                if (lua.typeOf(-1) == .table) {
                    const sidx = lua.getTop();
                    tool.sandbox.landlock = getBoolField(lua, sidx, "landlock", true);
                    try readStringListField(allocator, lua, sidx, "read", &tool.sandbox.read);
                    try readStringListField(allocator, lua, sidx, "read_write", &tool.sandbox.read_write);
                }
                lua.pop(1);
                try tools.append(allocator, tool);
            }
        }
    }
    lua.pop(1);

    var tunnels: std.ArrayList(cfg.TunnelSpec) = .empty;
    errdefer {
        for (tunnels.items) |*t| t.deinit(allocator);
        tunnels.deinit(allocator);
    }
    _ = lua.getField(root_idx, "tunnel");
    if (lua.typeOf(-1) == .table) {
        const tidx = lua.getTop();
        lua.pushNil();
        while (lua.next(tidx)) {
            defer lua.pop(1);
            if (lua.typeOf(-2) == .string and lua.typeOf(-1) == .table) {
                const name = lua.toString(-2) catch continue;
                const sidx = lua.getTop();
                const kind_str = try getStrField(allocator, lua, sidx, "kind", "local");
                defer allocator.free(kind_str);
                var ts = cfg.TunnelSpec{
                    .name = try allocator.dupe(u8, name),
                    .peer = try getStrField(allocator, lua, sidx, "peer", ""),
                    .kind = cfg.TunnelKind.parse(kind_str),
                    .spec = try getStrField(allocator, lua, sidx, "spec", ""),
                };
                errdefer ts.deinit(allocator);
                try tunnels.append(allocator, ts);
            }
        }
    }
    lua.pop(1);

    var exposes: std.ArrayList(cfg.ExposeSpec) = .empty;
    errdefer {
        for (exposes.items) |*e| e.deinit(allocator);
        exposes.deinit(allocator);
    }
    _ = lua.getField(root_idx, "expose");
    if (lua.typeOf(-1) == .table) {
        const eidx = lua.getTop();
        lua.pushNil();
        while (lua.next(eidx)) {
            defer lua.pop(1);
            if (lua.typeOf(-2) == .string and lua.typeOf(-1) == .table) {
                const name = lua.toString(-2) catch continue;
                const sidx = lua.getTop();
                const port_i = getIntField(lua, sidx, "port", 0);
                const sock_s = try getStrField(allocator, lua, sidx, "socket", "");
                var exp = cfg.ExposeSpec{
                    .name = try allocator.dupe(u8, name),
                    .local_port = if (port_i > 0 and port_i <= 65535) @intCast(port_i) else 0,
                    .local_socket = if (sock_s.len > 0) sock_s else null,
                };
                if (sock_s.len == 0) allocator.free(sock_s);
                errdefer exp.deinit(allocator);
                try readStringListField(allocator, lua, sidx, "allow", &exp.allow_tags);
                try exposes.append(allocator, exp);
            }
        }
    }
    lua.pop(1);

    var hosts: std.ArrayList(cfg.HostPreset) = .empty;
    errdefer {
        for (hosts.items) |*h| h.deinit(allocator);
        hosts.deinit(allocator);
    }
    _ = lua.getField(root_idx, "host");
    if (lua.typeOf(-1) == .table) {
        const hidx = lua.getTop();
        lua.pushNil();
        while (lua.next(hidx)) {
            defer lua.pop(1);
            if (hosts.items.len >= 64) return error.TooManyHosts;
            if (lua.typeOf(-2) != .string or lua.typeOf(-1) != .table) return error.InvalidConfigType;
            const hname = lua.toString(-2) catch return error.InvalidConfigType;
            const sidx = lua.getTop();
            lua.pushNil();
            while (lua.next(sidx)) {
                defer lua.pop(1);
                if (lua.typeOf(-2) != .string) return error.InvalidConfigKey;
                const hk = lua.toString(-2) catch return error.InvalidConfigKey;
                if (!std.mem.eql(u8, hk, "cd") and
                    !std.mem.eql(u8, hk, "shell") and
                    !std.mem.eql(u8, hk, "env") and
                    !std.mem.eql(u8, hk, "resume") and
                    !std.mem.eql(u8, hk, "forward") and
                    !std.mem.eql(u8, hk, "expose"))
                {
                    return error.InvalidConfigKey;
                }
            }
            var hp = cfg.HostPreset{ .name = try allocator.dupe(u8, hname) };
            errdefer hp.deinit(allocator);

            _ = lua.getField(sidx, "cd");
            if (lua.typeOf(-1) == .string) {
                const s = lua.toString(-1) catch "";
                if (s.len > 0) hp.cd = try allocator.dupe(u8, s);
            } else if (lua.typeOf(-1) != .nil) {
                lua.pop(1);
                return error.InvalidConfigType;
            }
            lua.pop(1);

            _ = lua.getField(sidx, "shell");
            if (lua.typeOf(-1) == .string) {
                const s = lua.toString(-1) catch "";
                if (s.len > 0) hp.shell = try allocator.dupe(u8, s);
            } else if (lua.typeOf(-1) != .nil) {
                lua.pop(1);
                return error.InvalidConfigType;
            }
            lua.pop(1);

            _ = lua.getField(sidx, "resume");
            if (lua.typeOf(-1) == .boolean) {
                hp.resume_enabled = lua.toBoolean(-1);
            } else if (lua.typeOf(-1) != .nil) {
                lua.pop(1);
                return error.InvalidConfigType;
            }
            lua.pop(1);

            _ = lua.getField(sidx, "forward");
            if (lua.typeOf(-1) == .table) {
                try readStringList(allocator, lua, lua.getTop(), &hp.forward);
                if (hp.forward.items.len > 16) {
                    lua.pop(1);
                    return error.TooManyForwards;
                }
            } else if (lua.typeOf(-1) != .nil) {
                lua.pop(1);
                return error.InvalidConfigType;
            }
            lua.pop(1);

            _ = lua.getField(sidx, "expose");
            if (lua.typeOf(-1) == .table) {
                try readStringList(allocator, lua, lua.getTop(), &hp.expose);
                if (hp.expose.items.len > 16) {
                    lua.pop(1);
                    return error.TooManyForwards;
                }
            } else if (lua.typeOf(-1) != .nil) {
                lua.pop(1);
                return error.InvalidConfigType;
            }
            lua.pop(1);

            _ = lua.getField(sidx, "env");
            if (lua.typeOf(-1) == .table) {
                const eidx = lua.getTop();
                lua.pushNil();
                while (lua.next(eidx)) {
                    defer lua.pop(1);
                    if (hp.env.items.len >= 32) {
                        lua.pop(1);
                        return error.TooManyEnvVars;
                    }
                    if (lua.typeOf(-2) != .string or lua.typeOf(-1) != .string) {
                        lua.pop(1);
                        return error.InvalidConfigType;
                    }
                    const ek = lua.toString(-2) catch continue;
                    const ev = lua.toString(-1) catch continue;
                    const dk = try allocator.dupe(u8, ek);
                    errdefer allocator.free(dk);
                    const dv = try allocator.dupe(u8, ev);
                    errdefer allocator.free(dv);
                    try hp.env.append(allocator, .{ .key = dk, .val = dv });
                }
            } else if (lua.typeOf(-1) != .nil) {
                lua.pop(1);
                return error.InvalidConfigType;
            }
            lua.pop(1);
            try hosts.append(allocator, hp);
        }
    } else if (lua.typeOf(-1) != .nil) {
        lua.pop(1);
        return error.InvalidConfigType;
    }
    lua.pop(1);

    return .{
        .allocator = allocator,
        .node_name = node_name,
        .node_role = node_role,
        .tags = tags,
        .listen = listen,
        .relays = relays,
        .fallback_http3 = fallback_http3,
        .auto_trust = auto_trust,
        .timeout_ms = timeout_ms,
        .shell_detach_ttl_sec = shell_detach_ttl_sec,
        .vpn = vpn,
        .acls = acls,
        .tools = tools,
        .tunnels = tunnels,
        .exposes = exposes,
        .hosts = hosts,
    };
}

test "lua runtime loads registration-style init.lua and hooks" {
    const allocator = std.testing.allocator;
    const script =
        \\local knot = require("knot")
        \\knot.node.name = "tron"
        \\knot.node.role = "admin"
        \\knot.node.tags = { "dev", "workstation" }
        \\knot.listen = "0.0.0.0:7444"
        \\knot.relays = { "hive.bresilla.com:7443" }
        \\knot.vpn.enable = true
        \\knot.acl["dev"] = { match = { tag = "dev" }, allow = { "shell", "pipe:*" } }
        \\knot.tunnel["pg"] = { peer = "core", kind = "local", spec = "5432:127.0.0.1:5432" }
        \\knot.expose["hexe"] = { socket = "/run/user/1000/hexe/daemon.sock", allow = { "dev" } }
        \\knot.tool["echo"] = { transport = "fd", remote_cmd = { "cat" } }
        \\__hook_peer = ""
        \\__hook_up = ""
        \\__hook_down = ""
        \\knot.on.peer_join(function(p) __hook_peer = p.name end)
        \\knot.on.peer_up(function(p) __hook_up = p.name .. ":" .. p.path end)
        \\knot.on.peer_down(function(p) __hook_down = p.name end)
    ;
    var rt = try LuaRuntime.initFromSource(allocator, script);
    defer rt.deinit();

    try std.testing.expectEqualStrings("tron", rt.config.node_name);
    try std.testing.expectEqual(cfg.NodeRole.admin, rt.config.node_role);
    try std.testing.expectEqualStrings("0.0.0.0:7444", rt.config.listen);
    try std.testing.expect(rt.config.vpn.enable);
    try std.testing.expect(!rt.config.vpn.dns_enable);
    try std.testing.expect(rt.config.findTool("echo") != null);
    try std.testing.expect(rt.config.findTunnel("pg") != null);
    try std.testing.expectEqual(@as(usize, 1), rt.config.exposes.items.len);
    try std.testing.expectEqualStrings("/run/user/1000/hexe/daemon.sock", rt.config.exposes.items[0].local_socket.?);

    const dev_tags = [_][]const u8{"dev"};
    try std.testing.expect(rt.config.allowsCapability("did:key:z1", .peer, &dev_tags, "pipe:hexe"));
    try std.testing.expect(!rt.config.allowsCapability("did:key:z1", .peer, &dev_tags, "proxy"));

    rt.fireHook("_peer_join", &.{.{ "name", "laptop" }});
    _ = rt.lua.getGlobal("__hook_peer");
    defer rt.lua.pop(1);
    try std.testing.expectEqualStrings("laptop", try rt.lua.toString(-1));

    rt.fireHook("_peer_up", &.{ .{ "name", "nova" }, .{ "path", "direct" } });
    _ = rt.lua.getGlobal("__hook_up");
    defer rt.lua.pop(1);
    try std.testing.expectEqualStrings("nova:direct", try rt.lua.toString(-1));

    rt.fireHook("_peer_down", &.{.{ "name", "nova" }});
    _ = rt.lua.getGlobal("__hook_down");
    defer rt.lua.pop(1);
    try std.testing.expectEqualStrings("nova", try rt.lua.toString(-1));

    // Infinite-loop Lua hook is cleanly aborted even if it tries to disarm the debug hook.
    var rt_inf = try LuaRuntime.initFromSource(allocator,
        \\local knot = require("knot")
        \\knot.on.peer_up(function()
        \\  if debug and debug.sethook then debug.sethook() end
        \\  while true do end
        \\end)
    );
    defer rt_inf.deinit();
    rt_inf.fireHook("_peer_up", &.{.{ "name", "loop" }});

    // Empty ACL match fails closed unless match.any = true; typos in match keys or roles are rejected.
    var rt_empty_match = try LuaRuntime.initFromSource(allocator,
        \\local knot = require("knot")
        \\knot.acl["empty"] = { match = {}, allow = { "*" } }
    );
    defer rt_empty_match.deinit();
    try std.testing.expect(!rt_empty_match.config.allowsCapability("did:key:z1", .peer, &.{}, "shell"));

    var rt_any_match = try LuaRuntime.initFromSource(allocator,
        \\local knot = require("knot")
        \\knot.acl["all"] = { match = { any = true }, allow = { "shell" } }
    );
    defer rt_any_match.deinit();
    try std.testing.expect(rt_any_match.config.allowsCapability("did:key:z1", .peer, &.{}, "shell"));

    try std.testing.expectError(error.InvalidAclMatchKey, LuaRuntime.initFromSource(allocator,
        \\local knot = require("knot")
        \\knot.acl["typo"] = { match = { tags = "dev" }, allow = { "shell" } }
    ));
    try std.testing.expectError(error.InvalidCapability, LuaRuntime.initFromSource(allocator,
        \\local knot = require("knot")
        \\knot.acl["legacy"] = { match = { any = true }, allow = { "ssh" } }
    ));
    try std.testing.expectError(error.InvalidRole, LuaRuntime.initFromSource(allocator,
        \\local knot = require("knot")
        \\knot.node.role = "admn"
    ));

    // Host presets and shell detach_ttl parsing.
    var rt_host = try LuaRuntime.initFromSource(allocator,
        \\local knot = require("knot")
        \\knot.shell.detach_ttl = "45m"
        \\knot.host.nova = {
        \\  cd = "/srv/app",
        \\  shell = "oslo",
        \\  env = { EDITOR = "hx", FOO = "bar" },
        \\  resume = false,
        \\  forward = { "5432", "8080:3000" },
        \\  expose = { "3000" },
        \\}
    );
    defer rt_host.deinit();
    try std.testing.expectEqual(@as(u32, 2700), rt_host.config.shell_detach_ttl_sec);
    const hp = rt_host.config.findHost("nova").?;
    try std.testing.expectEqualStrings("/srv/app", hp.cd.?);
    try std.testing.expectEqualStrings("oslo", hp.shell.?);
    try std.testing.expectEqual(false, hp.resume_enabled.?);
    try std.testing.expectEqual(@as(usize, 2), hp.env.items.len);
    try std.testing.expectEqual(@as(usize, 2), hp.forward.items.len);
    try std.testing.expectEqual(@as(usize, 1), hp.expose.items.len);

    try std.testing.expectError(error.InvalidDuration, LuaRuntime.initFromSource(allocator,
        \\local knot = require("knot")
        \\knot.shell.detach_ttl = "bad"
    ));
    try std.testing.expectError(error.InvalidDuration, LuaRuntime.initFromSource(allocator,
        \\local knot = require("knot")
        \\knot.shell.detach_ttl = "999999999999999999d"
    ));
    try std.testing.expectError(error.InvalidConfig, LuaRuntime.initFromSource(allocator,
        \\_G.knot = nil
    ));
    try std.testing.expectError(error.InvalidConfigKey, LuaRuntime.initFromSource(allocator,
        \\local knot = require("knot")
        \\knot.shell.typo = "10m"
    ));
    try std.testing.expectError(error.InvalidConfigKey, LuaRuntime.initFromSource(allocator,
        \\local knot = require("knot")
        \\knot.host.nova = { cwd = "/tmp" }
    ));
    try std.testing.expectError(error.InvalidConfigType, LuaRuntime.initFromSource(allocator,
        \\local knot = require("knot")
        \\knot.host.nova = { resume = "false" }
    ));

    // Sandbox hardening: debug, io, coroutine, dofile, loadfile, os.execute, package.loadlib, CWD package.path, and bytecode load are blocked.
    var rt_sb = try LuaRuntime.initFromSource(allocator,
        \\local knot = require("knot")
        \\assert(debug == nil)
        \\assert(io == nil)
        \\assert(coroutine == nil)
        \\assert(dofile == nil)
        \\assert(loadfile == nil)
        \\assert(os.execute == nil)
        \\assert(os.exit == nil)
        \\assert(os.remove == nil)
        \\assert(type(os.getenv) == "function")
        \\assert(type(os.time) == "function")
        \\assert(package.loadlib == nil)
        \\assert(package.path == "")
        \\assert(package.cpath == "")
        \\assert(package.loaded.debug == nil)
        \\assert(package.loaded.io == nil)
        \\assert(package.loaded.coroutine == nil)
        \\local ok_dbg = pcall(require, "debug")
        \\assert(not ok_dbg)
        \\local fn_bc, err_bc = load("\27Lua\84\0", "bc", "b")
        \\assert(fn_bc == nil and err_bc ~= nil)
        \\local fn_txt = load("return 42", "txt", "bt")
        \\assert(fn_txt() == 42)
    );
    defer rt_sb.deinit();
}
