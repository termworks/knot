const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;
const zlua = @import("zlua");
const Lua = zlua.Lua;
const compat = @import("../compat.zig");
const paths_mod = @import("../paths.zig");
const wire = @import("../../mesh/wire.zig");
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
    \\knot.stealth = false
    \\knot.public_stun = false
    \\knot.cloak = ""
    \\knot.cloak_file = ""
    \\knot.timeout_ms = 30000
    \\knot.fallback = {
    \\  http3 = true,
    \\}
    \\knot.quic = {
    \\  cc = "bbr",
    \\  pmtud = true,
    \\  pacing = true,
    \\  header_protection = false,
    \\  padding = false,
    \\  multipath = "failover",
    \\  zero_rtt = true,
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
    \\-- knot.cloak_file = "~/.local/state/knot/cloak.key"  -- 32B hex key for silent-drop UDP stealth
    \\-- knot.stealth = false             -- silent-drop even revoked/error handshakes (auto-on with cloak/relay)
    \\-- knot.public_stun = false         -- answer unauthenticated RFC 5389 STUN (disabled by default)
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
    \\local _raw_type = type
    \\local _raw_find = string.find
    \\if os then
    \\  local _raw_getenv = os.getenv
    \\  os = {
    \\    getenv = function(k)
    \\      if _raw_type(k) ~= "string" or _raw_find(k, "\0", 1, true) ~= nil then
    \\        return nil
    \\      end
    \\      if k == "KNOT_CLOAK" or k == "KNOT_KEY_PASS" or k == "KNOT_KEY_NEW_PASS" or k == "KNOT_INVITE_URI" or k == "KNOT_SHARE_URI" then
    \\        return nil
    \\      end
    \\      return _raw_getenv(k)
    \\    end,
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
    \\local _raw_pcall = pcall
    \\local _raw_xpcall = xpcall
    \\local _raw_error = error
    \\local _raw_rawget = rawget
    \\local _raw_pack = table.pack
    \\local _raw_unpack = table.unpack
    \\if string then string.dump = nil end
    \\if setmetatable then
    \\  local _raw_setmetatable = setmetatable
    \\  setmetatable = function(t, mt)
    \\    if _raw_type(mt) == "table" then
    \\      if _raw_rawget(mt, "__gc") ~= nil or _raw_rawget(mt, "__close") ~= nil then
    \\        _raw_error("metatable __gc/__close not permitted", 2)
    \\      end
    \\    end
    \\    return _raw_setmetatable(t, mt)
    \\  end
    \\end
    \\local function _is_fatal_limit(err)
    \\  return _raw_type(err) == "string" and (
    \\    _raw_find(err, "hook instruction limit exceeded", 1, true) ~= nil or
    \\    _raw_find(err, "lua execution limit exceeded", 1, true) ~= nil
    \\  )
    \\end
    \\pcall = function(fn, ...)
    \\  local res = _raw_pack(_raw_pcall(fn, ...))
    \\  if not res[1] and _is_fatal_limit(res[2]) then _raw_error(res[2], 0) end
    \\  return _raw_unpack(res, 1, res.n)
    \\end
    \\xpcall = function(fn, msgh, ...)
    \\  local res = _raw_pack(_raw_xpcall(fn, function(e)
    \\    if _is_fatal_limit(e) then return e end
    \\    if _raw_type(msgh) == "function" then return msgh(e) end
    \\    return e
    \\  end, ...))
    \\  if not res[1] and _is_fatal_limit(res[2]) then _raw_error(res[2], 0) end
    \\  return _raw_unpack(res, 1, res.n)
    \\end
    \\if package then
    \\  package.loadlib = nil
    \\  package.searchpath = nil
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
    \\    package.searchers[2] = nil
    \\    package.searchers[3] = nil
    \\    package.searchers[4] = nil
    \\  end
    \\end
;

const LuaCapAllocator = struct {
    const MAX_BYTES: usize = 16 * 1024 * 1024;
    parent: std.mem.Allocator,
    used: usize = 0,

    fn allocator(self: *LuaCapAllocator) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = std.mem.Allocator.VTable{
        .alloc = allocFn,
        .resize = resizeFn,
        .remap = remapFn,
        .free = freeFn,
    };

    fn allocFn(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *LuaCapAllocator = @ptrCast(@alignCast(ctx));
        if (len > MAX_BYTES or self.used > MAX_BYTES - len) return null;
        const ptr = self.parent.rawAlloc(len, alignment, ret_addr) orelse return null;
        self.used += len;
        return ptr;
    }

    fn resizeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *LuaCapAllocator = @ptrCast(@alignCast(ctx));
        if (new_len > memory.len) {
            const delta = new_len - memory.len;
            if (delta > MAX_BYTES or self.used > MAX_BYTES - delta) return false;
            if (!self.parent.rawResize(memory, alignment, new_len, ret_addr)) return false;
            self.used += delta;
            return true;
        }
        if (!self.parent.rawResize(memory, alignment, new_len, ret_addr)) return false;
        self.used -|= (memory.len - new_len);
        return true;
    }

    fn remapFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *LuaCapAllocator = @ptrCast(@alignCast(ctx));
        if (new_len > memory.len) {
            const delta = new_len - memory.len;
            if (delta > MAX_BYTES or self.used > MAX_BYTES - delta) return null;
            const ptr = self.parent.rawRemap(memory, alignment, new_len, ret_addr) orelse return null;
            self.used += delta;
            return ptr;
        }
        const ptr = self.parent.rawRemap(memory, alignment, new_len, ret_addr) orelse return null;
        self.used -|= (memory.len - new_len);
        return ptr;
    }

    fn freeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *LuaCapAllocator = @ptrCast(@alignCast(ctx));
        self.parent.rawFree(memory, alignment, ret_addr);
        self.used -|= memory.len;
    }
};

const VerifiedLuaSearchCtx = struct {
    allocator: std.mem.Allocator,
    lua_dir: []u8,
};

fn isSafeLuaModuleName(name: []const u8) bool {
    if (name.len == 0 or name.len > 128) return false;
    if (name[0] == '.' or name[name.len - 1] == '.') return false;
    var prev_dot = false;
    for (name) |ch| {
        if (ch == '.') {
            if (prev_dot) return false;
            prev_dot = true;
            continue;
        }
        prev_dot = false;
        if (!(std.ascii.isAlphanumeric(ch) or ch == '_' or ch == '-')) return false;
    }
    return true;
}

fn verifiedLuaSearcher(lua: *Lua) i32 {
    const mod_name = lua.toString(1) catch {
        _ = lua.pushString("\n\tinvalid module name");
        return 1;
    };
    if (!isSafeLuaModuleName(mod_name)) {
        _ = lua.pushString("\n\tinvalid module name");
        return 1;
    }
    const ctx = lua.toUserdata(VerifiedLuaSearchCtx, zlua.Lua.upvalueIndex(1)) catch {
        _ = lua.pushString("\n\tno lua search dir configured");
        return 1;
    };

    var rel_buf: [160]u8 = undefined;
    for (mod_name, 0..) |ch, i| rel_buf[i] = if (ch == '.') '/' else ch;
    const rel = rel_buf[0..mod_name.len];

    const suffixes = [2][]const u8{ ".lua", "/init.lua" };
    var cand_buf: [std.fs.max_path_bytes]u8 = undefined;
    var chunk_buf: [std.fs.max_path_bytes]u8 = undefined;
    for (suffixes) |suf| {
        const cand = std.fmt.bufPrint(&cand_buf, "{s}/{s}{s}", .{ ctx.lua_dir, rel, suf }) catch continue;
        // Verify every intermediate directory inside lua_dir without following symlinks and open relative to pinned dirfd.
        var pinned = compat.pinParentDirNoFollow(ctx.allocator, cand) catch continue;
        defer pinned.deinit(ctx.allocator);
        const under_root = std.mem.eql(u8, pinned.canon_dir, ctx.lua_dir) or
            (pinned.canon_dir.len > ctx.lua_dir.len and
                std.mem.startsWith(u8, pinned.canon_dir, ctx.lua_dir) and
                pinned.canon_dir[ctx.lua_dir.len] == '/');
        const dir_ok = if (compat.fstatFd(pinned.dirfd)) |dst| blk: {
            const my_uid = compat.getUid();
            break :blk dst.isDir() and (dst.uid == my_uid or dst.uid == 0) and (dst.perm() & 0o022) == 0;
        } else false;
        if (!under_root or !dir_ok) continue;

        const raw = readVerifiedLuaFileAt(ctx.allocator, pinned.dirfd, pinned.base) catch continue;
        const chunk_name = std.fmt.bufPrint(chunk_buf[0 .. chunk_buf.len - 1], "@{s}", .{cand}) catch {
            ctx.allocator.free(raw);
            continue;
        };
        chunk_buf[chunk_name.len] = 0;
        // Load strictly in text mode ("t") and free host buffer BEFORE any Lua longjmp.
        const rc = zlua.c.luaL_loadbufferx(@ptrCast(lua), raw.ptr, raw.len, chunk_buf[0..chunk_name.len :0].ptr, "t");
        ctx.allocator.free(raw);
        if (rc != 0) lua.raiseError();
        _ = lua.pushString(cand);
        return 2;
    }
    _ = lua.pushString("\n\tmodule not found in verified lua dir");
    return 1;
}

fn installVerifiedLuaSearcher(allocator: std.mem.Allocator, lua: *Lua, lua_dir: []const u8) !*VerifiedLuaSearchCtx {
    try verifyLuaDirPerms(lua_dir);
    for (lua_dir) |ch| {
        if (ch == ';' or ch == '?' or ch == 0 or ch == '\n' or ch == '\r') return error.InvalidLuaPath;
    }
    const real_dir = compat.realpathAlloc(allocator, lua_dir) orelse return error.InvalidLuaPath;
    errdefer allocator.free(real_dir);
    try verifyLuaDirPerms(real_dir);

    const ctx = try allocator.create(VerifiedLuaSearchCtx);
    ctx.* = .{ .allocator = allocator, .lua_dir = real_dir };
    errdefer {
        allocator.free(ctx.lua_dir);
        allocator.destroy(ctx);
    }

    const base = lua.getTop();
    defer lua.setTop(base);
    _ = lua.getGlobal("package");
    if (lua.typeOf(-1) != .table) return ctx;
    _ = lua.getField(-1, "searchers");
    if (lua.typeOf(-1) != .table) return ctx;
    lua.pushLightUserdata(ctx);
    lua.pushClosure(zlua.wrap(verifiedLuaSearcher), 1);
    lua.setIndexRaw(-2, 2);
    return ctx;
}

pub const LuaRuntime = struct {
    allocator: std.mem.Allocator,
    cap_alloc: *LuaCapAllocator,
    search_ctx: ?*VerifiedLuaSearchCtx = null,
    lua: *Lua,
    config: cfg.Config,

    pub fn init(allocator: std.mem.Allocator, paths: *const paths_mod.Paths, explicit_config: ?[]const u8) !LuaRuntime {
        const cap_alloc = try allocator.create(LuaCapAllocator);
        cap_alloc.* = .{ .parent = allocator };
        errdefer allocator.destroy(cap_alloc);

        var lua = try Lua.init(cap_alloc.allocator());
        errdefer lua.deinit();
        lua.openLibs();

        try lua.doString(KnotPrelude);
        // Disable debug library, io/dofile/loadfile, C/bytecode loaders, and pcall-trapped timeouts.
        try lua.doString(LUA_SANDBOX_INIT);

        var search_ctx: ?*VerifiedLuaSearchCtx = null;
        errdefer if (search_ctx) |sc| {
            allocator.free(sc.lua_dir);
            allocator.destroy(sc);
        };

        var loaded_files: std.ArrayList([]u8) = .empty;
        errdefer {
            for (loaded_files.items) |f| allocator.free(f);
            loaded_files.deinit(allocator);
        }

        var pre_cloak_key: ?[wire.CLOAK_KEY_LEN]u8 = null;
        errdefer if (pre_cloak_key) |*ck| std.crypto.secureZero(u8, ck);

        if (explicit_config) |path| {
            try execLuaFile(allocator, lua, path);
            try loaded_files.append(allocator, try allocator.dupe(u8, path));
            if (try extractAndScrubCloakField(allocator, lua)) |ck| pre_cloak_key = ck;
        } else {
            const lua_dir = try paths.luaDir();
            defer allocator.free(lua_dir);
            if (compat.dirExists(lua_dir)) {
                search_ctx = try installVerifiedLuaSearcher(allocator, lua, lua_dir);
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
            // Extract and scrub knot.cloak BEFORE loading plugins so plugins cannot read it.
            if (try extractAndScrubCloakField(allocator, lua)) |ck| pre_cloak_key = ck;
            const plugin_dir = try paths.pluginDir();
            defer allocator.free(plugin_dir);
            if (compat.dirExists(plugin_dir)) {
                try loadPluginDir(allocator, lua, plugin_dir, &loaded_files);
            }
        }

        var config = try extractConfig(allocator, lua);
        errdefer config.deinit();
        if (config.cloak_key == null and pre_cloak_key != null) {
            config.cloak_key = pre_cloak_key;
        }
        if (pre_cloak_key) |*ck| std.crypto.secureZero(u8, ck);
        try resolveCloakKey(allocator, paths, &config, &loaded_files);
        const relays_path = try paths.relaysFile();
        defer allocator.free(relays_path);
        loadRelaysFile(allocator, relays_path, &config.relays) catch {};
        config.loaded_files = loaded_files;

        return .{
            .allocator = allocator,
            .cap_alloc = cap_alloc,
            .search_ctx = search_ctx,
            .lua = lua,
            .config = config,
        };
    }

    pub fn initFromSource(allocator: std.mem.Allocator, source: []const u8) !LuaRuntime {
        const cap_alloc = try allocator.create(LuaCapAllocator);
        cap_alloc.* = .{ .parent = allocator };
        errdefer allocator.destroy(cap_alloc);

        var lua = try Lua.init(cap_alloc.allocator());
        errdefer lua.deinit();
        lua.openLibs();
        try lua.doString(KnotPrelude);
        try lua.doString(LUA_SANDBOX_INIT);

        try execLuaChunkText(allocator, lua, source, "=@inline");

        const config = try extractConfig(allocator, lua);
        return .{
            .allocator = allocator,
            .cap_alloc = cap_alloc,
            .lua = lua,
            .config = config,
        };
    }

    pub fn deinit(self: *LuaRuntime) void {
        self.config.deinit();
        const closeLimit = struct {
            fn inner(l: *Lua, _: zlua.Event, _: *zlua.DebugInfo) void {
                l.setHook(zlua.wrap(inner), .{ .count = true }, 1);
                l.raiseErrorStr("lua execution limit exceeded", .{});
            }
        }.inner;
        self.lua.setHook(zlua.wrap(closeLimit), .{ .count = true }, 100_000);
        self.lua.deinit();
        if (self.search_ctx) |sc| {
            self.allocator.free(sc.lua_dir);
            self.allocator.destroy(sc);
        }
        self.allocator.destroy(self.cap_alloc);
    }

    pub fn fireHook(self: *LuaRuntime, bucket_name: [:0]const u8, fields: []const struct { [:0]const u8, []const u8 }) void {
        const lua = self.lua;
        const base = lua.getTop();
        defer lua.setTop(base);

        rawGetGlobal(lua, "knot");
        if (lua.typeOf(-1) != .table) return;
        rawGetField(lua, -1, "on");
        if (lua.typeOf(-1) != .table) return;
        rawGetField(lua, -1, bucket_name);
        if (lua.typeOf(-1) != .table) return;

        const hookLimit = struct {
            fn inner(l: *Lua, _: zlua.Event, _: *zlua.DebugInfo) void {
                // Re-arm at interval 1 so nested error handlers cannot continue burning CPU.
                l.setHook(zlua.wrap(inner), .{ .count = true }, 1);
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

fn readVerifiedLuaFileAt(allocator: std.mem.Allocator, dirfd: posix.fd_t, base_name: []const u8) ![]u8 {
    const fd = compat.openAtNoFollow(dirfd, base_name, .{ .ACCMODE = .RDONLY, .NONBLOCK = true }, 0) catch return error.UnsafeConfigPermissions;
    defer compat.closeFd(fd);
    const my_uid = compat.getUid();
    const st = compat.fstatFd(fd) orelse return error.UnsafeConfigPermissions;
    if (!st.isReg() or (st.uid != my_uid and st.uid != 0) or (st.perm() & 0o022) != 0) {
        return error.UnsafeConfigPermissions;
    }
    if (st.size > 2 * 1024 * 1024) return error.FileTooLarge;
    return compat.readAllFd(allocator, fd, 2 * 1024 * 1024);
}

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

fn execLuaChunkText(allocator: std.mem.Allocator, lua: *Lua, raw: []const u8, chunk_name: [:0]const u8) !void {
    const execLimit = struct {
        fn inner(l: *Lua, _: zlua.Event, _: *zlua.DebugInfo) void {
            l.setHook(zlua.wrap(inner), .{ .count = true }, 1);
            l.raiseErrorStr("lua execution limit exceeded", .{});
        }
    }.inner;
    const rc = zlua.c.luaL_loadbufferx(@ptrCast(lua), raw.ptr, raw.len, chunk_name.ptr, "t");
    if (rc != 0) {
        const msg = lua.toString(-1) catch "unknown lua syntax error";
        compat.printStderr(allocator, "knot config ({s}): {s}\n", .{ chunk_name, msg });
        lua.pop(1);
        return error.LuaConfigError;
    }
    lua.setHook(zlua.wrap(execLimit), .{ .count = true }, 2_000_000);
    defer lua.setHook(zlua.wrap(execLimit), .{}, 0);
    lua.protectedCall(.{ .args = 0, .results = 0 }) catch {
        const msg = lua.toString(-1) catch "unknown lua error";
        compat.printStderr(allocator, "knot config ({s}): {s}\n", .{ chunk_name, msg });
        lua.pop(1);
        return error.LuaConfigError;
    };
}

fn execLuaFile(allocator: std.mem.Allocator, lua: *Lua, path: []const u8) !void {
    const raw = try readVerifiedLuaFile(allocator, path);
    defer allocator.free(raw);
    const chunk_name = try std.fmt.allocPrintSentinel(allocator, "@{s}", .{path}, 0);
    defer allocator.free(chunk_name);
    try execLuaChunkText(allocator, lua, raw, chunk_name);
}

fn loadPluginDir(allocator: std.mem.Allocator, lua: *Lua, plugin_dir: []const u8, loaded: *std.ArrayList([]u8)) !void {
    try verifyLuaDirPerms(plugin_dir);
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    if (plugin_dir.len == 0 or plugin_dir.len >= pbuf.len or std.mem.indexOfScalar(u8, plugin_dir, 0) != null) {
        return error.InvalidLuaPath;
    }
    @memcpy(pbuf[0..plugin_dir.len], plugin_dir);
    pbuf[plugin_dir.len] = 0;
    const drc = linux.open(pbuf[0..plugin_dir.len :0], .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (linux.errno(drc) != .SUCCESS) return error.UnsafeConfigPermissions;
    const dirfd: posix.fd_t = @intCast(drc);
    defer compat.closeFd(dirfd);
    const dst = compat.fstatFd(dirfd) orelse return error.UnsafeConfigPermissions;
    const my_uid = compat.getUid();
    if (!dst.isDir() or (dst.uid != my_uid and dst.uid != 0) or (dst.perm() & 0o022) != 0) {
        return error.UnsafeConfigPermissions;
    }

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
            if (names.items.len >= 128) return error.TooManyEntries;
            try names.append(allocator, try allocator.dupe(u8, entry.name));
        }
    }
    std.mem.sort([]u8, names.items, {}, struct {
        fn less(_: void, a: []u8, b: []u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    }.less);

    for (names.items) |name| {
        const raw = try readVerifiedLuaFileAt(allocator, dirfd, name);
        defer allocator.free(raw);
        const full = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ plugin_dir, name });
        defer allocator.free(full);
        const chunk_name = try std.fmt.allocPrintSentinel(allocator, "@{s}", .{full}, 0);
        defer allocator.free(chunk_name);
        try execLuaChunkText(allocator, lua, raw, chunk_name);
        try loaded.append(allocator, try allocator.dupe(u8, full));
    }
}

fn rawGetField(lua: *Lua, tbl_idx: i32, field: [:0]const u8) void {
    const abs_idx = zlua.c.lua_absindex(@ptrCast(lua), tbl_idx);
    _ = lua.pushString(field);
    _ = zlua.c.lua_rawget(@ptrCast(lua), abs_idx);
}

fn rawGetGlobal(lua: *Lua, name: [:0]const u8) void {
    _ = zlua.c.lua_rawgeti(@ptrCast(lua), zlua.c.LUA_REGISTRYINDEX, zlua.c.LUA_RIDX_GLOBALS);
    _ = lua.pushString(name);
    _ = zlua.c.lua_rawget(@ptrCast(lua), -2);
    zlua.c.lua_rotate(@ptrCast(lua), -2, -1);
    lua.pop(1);
}

fn rawSetFieldEmpty(lua: *Lua, tbl_idx: i32, field: [:0]const u8) void {
    const abs_idx = if (tbl_idx < 0) lua.getTop() + 1 + tbl_idx else tbl_idx;
    _ = lua.pushString(field);
    _ = lua.pushString("");
    zlua.c.lua_rawset(@ptrCast(lua), abs_idx);
}

fn extractAndScrubCloakField(allocator: std.mem.Allocator, lua: *Lua) !?[wire.CLOAK_KEY_LEN]u8 {
    const base = lua.getTop();
    defer lua.setTop(base);
    rawGetGlobal(lua, "knot");
    if (lua.typeOf(-1) != .table) return null;
    const root_idx = lua.getTop();
    const cloak_raw = try getStrField(allocator, lua, root_idx, "cloak", "");
    defer {
        std.crypto.secureZero(u8, cloak_raw);
        allocator.free(cloak_raw);
    }
    if (cloak_raw.len == 0) return null;
    const parsed = try wire.parseCloakKeyHex(cloak_raw);
    rawSetFieldEmpty(lua, root_idx, "cloak");
    return parsed;
}

fn isSafeConfigKey(s: []const u8) bool {
    if (s.len == 0 or s.len > 128) return false;
    for (s) |c| {
        if (c < 0x20 or c == 0x7f) return false;
    }
    return true;
}

fn getStrField(allocator: std.mem.Allocator, lua: *Lua, tbl_idx: i32, field: [:0]const u8, default: []const u8) ![]u8 {
    rawGetField(lua, tbl_idx, field);
    defer lua.pop(1);
    if (lua.typeOf(-1) == .string) {
        const s = lua.toString(-1) catch default;
        if (s.len > 0) return allocator.dupe(u8, s);
    }
    return allocator.dupe(u8, default);
}

fn getBoolField(lua: *Lua, tbl_idx: i32, field: [:0]const u8, default: bool) bool {
    rawGetField(lua, tbl_idx, field);
    defer lua.pop(1);
    if (lua.typeOf(-1) == .boolean) return lua.toBoolean(-1);
    return default;
}

fn getIntField(lua: *Lua, tbl_idx: i32, field: [:0]const u8, default: i64) i64 {
    rawGetField(lua, tbl_idx, field);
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
    rawGetField(lua, tbl_idx, field);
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

fn readCloakKeyFile(allocator: std.mem.Allocator, path: []const u8) ![wire.CLOAK_KEY_LEN]u8 {
    const raw = try compat.readRegularFileOwnedStrict(allocator, path, 256, 0o077);
    defer {
        std.crypto.secureZero(u8, raw);
        allocator.free(raw);
    }
    return wire.parseCloakKeyHex(raw);
}

pub fn resolveCloakKey(
    allocator: std.mem.Allocator,
    paths: *const paths_mod.Paths,
    config: *cfg.Config,
    loaded_files: *std.ArrayList([]u8),
) !void {
    // Always protect configured cloak_file from remote `cp` even when KNOT_CLOAK env overrides it.
    if (config.cloak_file) |cf| {
        try loaded_files.append(allocator, try allocator.dupe(u8, cf));
    }
    if (compat.getenv("KNOT_CLOAK")) |ev| {
        const tr = std.mem.trim(u8, ev, " \t\r\n");
        if (tr.len > 0) {
            config.cloak_key = try wire.parseCloakKeyHex(tr);
            return;
        }
    }
    if (config.cloak_file) |cf| {
        if (config.cloak_key == null) {
            config.cloak_key = try readCloakKeyFile(allocator, cf);
        }
        return;
    }
    if (config.cloak_key != null) return;
    const default_cloak = try paths.cloakKeyFile();
    defer allocator.free(default_cloak);
    if (compat.lstatPath(default_cloak) != null) {
        config.cloak_key = try readCloakKeyFile(allocator, default_cloak);
    }
}

pub const MAX_SAVED_RELAYS: usize = 32;

pub fn validateRelayAddr(raw: []const u8) ![]const u8 {
    const tr = std.mem.trim(u8, raw, " \t\r\n");
    if (tr.len == 0 or tr.len > 128 or !wire.isSafeLabel(tr, 128)) return error.InvalidRelayAddr;
    if (std.mem.lastIndexOfScalar(u8, tr, ':') == null) return error.InvalidRelayAddr;
    const hp = wire.parseHostPort(tr, 0) catch return error.InvalidRelayAddr;
    if (hp.host.len == 0 or hp.port == 0) return error.InvalidRelayAddr;
    return tr;
}

pub fn appendUniqueRelay(allocator: std.mem.Allocator, list: *std.ArrayList([]u8), addr: []const u8) !bool {
    const tr = try validateRelayAddr(addr);
    for (list.items) |existing| {
        if (std.mem.eql(u8, existing, tr)) return false;
    }
    if (list.items.len >= MAX_SAVED_RELAYS) return error.TooManyRelays;
    try list.append(allocator, try allocator.dupe(u8, tr));
    return true;
}

pub fn loadRelaysFile(allocator: std.mem.Allocator, path: []const u8, out: *std.ArrayList([]u8)) !void {
    const raw = compat.readRegularFileOwnedStrict(allocator, path, 64 * 1024, 0o077) catch |err| switch (err) {
        error.FileNotFound => return,
        else => return err,
    };
    defer allocator.free(raw);
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, raw, .{}) catch return error.InvalidRelaysFile;
    defer parsed.deinit();
    if (parsed.value != .object) return error.InvalidRelaysFile;
    const arr = parsed.value.object.get("relays") orelse return;
    if (arr != .array) return error.InvalidRelaysFile;
    for (arr.array.items) |it| {
        if (it != .string) continue;
        _ = appendUniqueRelay(allocator, out, it.string) catch continue;
    }
}

fn saveRelaysFileUnlocked(allocator: std.mem.Allocator, path: []const u8, relays: []const []const u8) !void {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    try out.appendSlice(allocator, "{\"relays\":[");
    for (relays, 0..) |r, i| {
        if (i > 0) try out.append(allocator, ',');
        try wire.jsonEscapeAppend(allocator, &out, r);
    }
    try out.appendSlice(allocator, "]}\n");
    try compat.writeFileAtomic(allocator, path, out.items, 0o600);
}

pub fn addRelayToFile(allocator: std.mem.Allocator, path: []const u8, raw_addr: []const u8) !bool {
    const addr = try validateRelayAddr(raw_addr);
    const lock = try compat.FileLock.acquireStrict(allocator, path);
    defer lock.release();
    var list: std.ArrayList([]u8) = .empty;
    defer {
        for (list.items) |s| allocator.free(s);
        list.deinit(allocator);
    }
    try loadRelaysFile(allocator, path, &list);
    const added = try appendUniqueRelay(allocator, &list, addr);
    if (added) {
        try saveRelaysFileUnlocked(allocator, path, list.items);
    }
    return added;
}

pub fn removeRelayFromFile(allocator: std.mem.Allocator, path: []const u8, raw_addr: []const u8) !bool {
    const tr = std.mem.trim(u8, raw_addr, " \t\r\n");
    const lock = try compat.FileLock.acquireStrict(allocator, path);
    defer lock.release();
    var list: std.ArrayList([]u8) = .empty;
    defer {
        for (list.items) |s| allocator.free(s);
        list.deinit(allocator);
    }
    try loadRelaysFile(allocator, path, &list);
    var removed = false;
    var i: usize = 0;
    while (i < list.items.len) {
        if (std.mem.eql(u8, list.items[i], tr)) {
            allocator.free(list.items[i]);
            _ = list.orderedRemove(i);
            removed = true;
        } else {
            i += 1;
        }
    }
    if (removed) {
        try saveRelaysFileUnlocked(allocator, path, list.items);
    }
    return removed;
}

fn extractConfig(allocator: std.mem.Allocator, lua: *Lua) !cfg.Config {
    const base = lua.getTop();
    defer lua.setTop(base);

    rawGetGlobal(lua, "knot");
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

    rawGetField(lua, root_idx, "node");
    if (lua.typeOf(-1) == .table) {
        const nidx = lua.getTop();
        const custom_name = try getStrField(allocator, lua, nidx, "name", "");
        if (custom_name.len > 0) {
            if (!wire.isSafePeerName(custom_name, 64)) {
                allocator.free(custom_name);
                lua.pop(1);
                return error.InvalidConfigKey;
            }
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
    const stealth = getBoolField(lua, root_idx, "stealth", false);
    const public_stun = getBoolField(lua, root_idx, "public_stun", false);
    const cloak_raw = try getStrField(allocator, lua, root_idx, "cloak", "");
    defer {
        std.crypto.secureZero(u8, cloak_raw);
        allocator.free(cloak_raw);
    }
    var cloak_key: ?[wire.CLOAK_KEY_LEN]u8 = null;
    if (cloak_raw.len > 0) {
        cloak_key = try wire.parseCloakKeyHex(cloak_raw);
        // Clear secret key directly via rawset (bypasses any __newindex metamethod).
        rawSetFieldEmpty(lua, root_idx, "cloak");
    }
    const cloak_file_raw = try getStrField(allocator, lua, root_idx, "cloak_file", "");
    var cloak_file: ?[]u8 = null;
    errdefer if (cloak_file) |cf| allocator.free(cf);
    if (cloak_file_raw.len > 0) {
        defer allocator.free(cloak_file_raw);
        cloak_file = try compat.expandTilde(allocator, cloak_file_raw);
    } else {
        allocator.free(cloak_file_raw);
    }
    const timeout_raw = getIntField(lua, root_idx, "timeout_ms", 30_000);
    const timeout_ms: u32 = if (timeout_raw > 0 and timeout_raw <= 3_600_000) @intCast(timeout_raw) else 30_000;

    var fallback_http3 = true;
    rawGetField(lua, root_idx, "fallback");
    if (lua.typeOf(-1) == .table) {
        fallback_http3 = getBoolField(lua, lua.getTop(), "http3", true);
    }
    lua.pop(1);

    var quic_cfg = cfg.QuicConfig{};
    rawGetField(lua, root_idx, "quic");
    if (lua.typeOf(-1) == .table) {
        const qidx = lua.getTop();
        const cc_s = try getStrField(allocator, lua, qidx, "cc", "bbr");
        defer allocator.free(cc_s);
        quic_cfg.cc = cfg.QuicCcAlgo.parse(cc_s);
        quic_cfg.pmtud = getBoolField(lua, qidx, "pmtud", true);
        quic_cfg.pacing = getBoolField(lua, qidx, "pacing", true);
        quic_cfg.header_protection = getBoolField(lua, qidx, "header_protection", false);
        quic_cfg.padding = getBoolField(lua, qidx, "padding", false);
        const mp_s = try getStrField(allocator, lua, qidx, "multipath", "failover");
        defer allocator.free(mp_s);
        quic_cfg.multipath = cfg.QuicMultipathMode.parse(mp_s);
        quic_cfg.zero_rtt = getBoolField(lua, qidx, "zero_rtt", true);
    }
    lua.pop(1);

    var shell_detach_ttl_sec: u32 = 1800;
    rawGetField(lua, root_idx, "shell");
    if (lua.typeOf(-1) == .table) {
        const sidx = lua.getTop();
        lua.pushNil();
        while (lua.next(sidx)) {
            defer lua.pop(1);
            if (lua.typeOf(-2) != .string) return error.InvalidConfigKey;
            const k = lua.toString(-2) catch return error.InvalidConfigKey;
            if (!std.mem.eql(u8, k, "detach_ttl")) return error.InvalidConfigKey;
        }
        rawGetField(lua, sidx, "detach_ttl");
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
    rawGetField(lua, root_idx, "vpn");
    if (lua.typeOf(-1) == .table) {
        const vidx = lua.getTop();
        vpn.enable = getBoolField(lua, vidx, "enable", false);
        allocator.free(vpn.interface);
        vpn.interface = try getStrField(allocator, lua, vidx, "interface", "knot0");
        if (vpn.cidr) |old_c| allocator.free(old_c);
        vpn.cidr = try getStrField(allocator, lua, vidx, "cidr", "100.100.0.0/16");
        vpn.exit_node = getBoolField(lua, vidx, "exit_node", false);
        try readStringListField(allocator, lua, vidx, "subnets", &vpn.subnets);
        rawGetField(lua, vidx, "dns");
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
    rawGetField(lua, root_idx, "acl");
    if (lua.typeOf(-1) == .table) {
        const aidx = lua.getTop();
        lua.pushNil();
        while (lua.next(aidx)) {
            defer lua.pop(1);
            if (acls.items.len >= 128) return error.TooManyEntries;
            if (lua.typeOf(-2) == .string and lua.typeOf(-1) == .table) {
                const rname = lua.toString(-2) catch continue;
                if (!isSafeConfigKey(rname)) return error.InvalidConfigKey;
                const ridx = lua.getTop();
                var rule = cfg.AclRule{ .name = try allocator.dupe(u8, rname) };
                errdefer rule.deinit(allocator);
                try readStringListField(allocator, lua, ridx, "allow", &rule.allow);
                for (rule.allow.items) |cap_item| {
                    if (!cfg.isValidCapability(cap_item)) return error.InvalidCapability;
                }
                rawGetField(lua, ridx, "match");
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
    rawGetField(lua, root_idx, "tool");
    if (lua.typeOf(-1) == .table) {
        const tidx = lua.getTop();
        lua.pushNil();
        while (lua.next(tidx)) {
            defer lua.pop(1);
            if (tools.items.len >= 128) return error.TooManyEntries;
            if (lua.typeOf(-2) == .string and lua.typeOf(-1) == .table) {
                const tname = lua.toString(-2) catch continue;
                if (!isSafeConfigKey(tname)) return error.InvalidConfigKey;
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

                rawGetField(lua, spec_idx, "sandbox");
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
    rawGetField(lua, root_idx, "tunnel");
    if (lua.typeOf(-1) == .table) {
        const tidx = lua.getTop();
        lua.pushNil();
        while (lua.next(tidx)) {
            defer lua.pop(1);
            if (tunnels.items.len >= 128) return error.TooManyEntries;
            if (lua.typeOf(-2) == .string and lua.typeOf(-1) == .table) {
                const name = lua.toString(-2) catch continue;
                if (!isSafeConfigKey(name)) return error.InvalidConfigKey;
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
    rawGetField(lua, root_idx, "expose");
    if (lua.typeOf(-1) == .table) {
        const eidx = lua.getTop();
        lua.pushNil();
        while (lua.next(eidx)) {
            defer lua.pop(1);
            if (exposes.items.len >= 128) return error.TooManyEntries;
            if (lua.typeOf(-2) == .string and lua.typeOf(-1) == .table) {
                const name = lua.toString(-2) catch continue;
                if (!isSafeConfigKey(name)) return error.InvalidConfigKey;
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
    rawGetField(lua, root_idx, "host");
    if (lua.typeOf(-1) == .table) {
        const hidx = lua.getTop();
        lua.pushNil();
        while (lua.next(hidx)) {
            defer lua.pop(1);
            if (hosts.items.len >= 64) return error.TooManyHosts;
            if (lua.typeOf(-2) != .string or lua.typeOf(-1) != .table) return error.InvalidConfigType;
            const hname = lua.toString(-2) catch return error.InvalidConfigType;
            if (!isSafeConfigKey(hname)) return error.InvalidConfigKey;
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

            rawGetField(lua, sidx, "cd");
            if (lua.typeOf(-1) == .string) {
                const s = lua.toString(-1) catch "";
                if (s.len > 0) hp.cd = try allocator.dupe(u8, s);
            } else if (lua.typeOf(-1) != .nil) {
                lua.pop(1);
                return error.InvalidConfigType;
            }
            lua.pop(1);

            rawGetField(lua, sidx, "shell");
            if (lua.typeOf(-1) == .string) {
                const s = lua.toString(-1) catch "";
                if (s.len > 0) hp.shell = try allocator.dupe(u8, s);
            } else if (lua.typeOf(-1) != .nil) {
                lua.pop(1);
                return error.InvalidConfigType;
            }
            lua.pop(1);

            rawGetField(lua, sidx, "resume");
            if (lua.typeOf(-1) == .boolean) {
                hp.resume_enabled = lua.toBoolean(-1);
            } else if (lua.typeOf(-1) != .nil) {
                lua.pop(1);
                return error.InvalidConfigType;
            }
            lua.pop(1);

            rawGetField(lua, sidx, "forward");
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

            rawGetField(lua, sidx, "expose");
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

            rawGetField(lua, sidx, "env");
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
        .stealth = stealth,
        .public_stun = public_stun,
        .cloak_key = cloak_key,
        .cloak_file = cloak_file,
        .timeout_ms = timeout_ms,
        .shell_detach_ttl_sec = shell_detach_ttl_sec,
        .quic = quic_cfg,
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
        \\assert(package.searchpath == nil)
        \\assert(package.searchers[2] == nil)
        \\package.path = "/tmp/?.lua"
        \\local ok_req = pcall(require, "does_not_exist")
        \\assert(not ok_req)
        \\local ok_oom = pcall(function() return string.rep("A", 32 * 1024 * 1024) end)
        \\assert(not ok_oom)
    );
    defer rt_sb.deinit();

    // Hook instruction limit cannot be bypassed via pcall/xpcall even if string.find/type are mutated.
    var rt_hook = try LuaRuntime.initFromSource(allocator,
        \\local knot = require("knot")
        \\knot.on.peer_up(function()
        \\  string.find = function() return nil end
        \\  type = function() return "nil" end
        \\  while true do
        \\    xpcall(function() while true do end end, function() while true do end end)
        \\  end
        \\end)
    );
    defer rt_hook.deinit();
    rt_hook.fireHook("_peer_up", &.{.{ "name", "peer" }});

    // Metatable __index traps do not execute during config extraction/fireHook, string.dump is nil, and __gc/__close are blocked.
    var rt_meta = try LuaRuntime.initFromSource(allocator,
        \\local knot = require("knot")
        \\assert(string.dump == nil)
        \\local ok_gc = pcall(setmetatable, {}, { __gc = function() while true do end end })
        \\assert(not ok_gc)
        \\local ok_cl = pcall(setmetatable, {}, { __close = function() end })
        \\assert(not ok_cl)
        \\setmetatable(knot, { __index = function() error("should never fire") end })
        \\setmetatable(knot.node, { __index = function() error("should never fire") end })
        \\setmetatable(knot.on, { __index = function() error("should never fire") end })
    );
    defer rt_meta.deinit();
    rt_meta.fireHook("_peer_up", &.{.{ "name", "safe" }});

    try std.testing.expectError(error.InvalidConfigKey, LuaRuntime.initFromSource(allocator,
        \\local knot = require("knot")
        \\knot.node.name = "bad name\n"
    ));

    // Cloak, stealth, and public_stun config fields; secrets are scrubbed from Lua VM & os.getenv.
    var rt_cloak = try LuaRuntime.initFromSource(allocator,
        \\local knot = require("knot")
        \\knot.cloak = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        \\knot.stealth = false
        \\knot.public_stun = false
        \\assert(os.getenv("KNOT_CLOAK") == nil)
        \\assert(os.getenv("KNOT_CLOAK\0") == nil)
        \\assert(os.getenv("KNOT_KEY_PASS") == nil)
        \\assert(os.getenv("KNOT_KEY_PASS\0x") == nil)
        \\assert(os.getenv("KNOT_INVITE_URI") == nil)
        \\assert(os.getenv(123) == nil)
        \\knot.on.peer_up(function()
        \\  assert(knot.cloak == "")
        \\end)
    );
    defer rt_cloak.deinit();
    try std.testing.expect(rt_cloak.config.cloak_key != null);
    try std.testing.expect(rt_cloak.config.effectiveStealth());
    try std.testing.expect(!rt_cloak.config.public_stun);
    rt_cloak.fireHook("_peer_up", &.{.{ "name", "peer" }});

    // Relay role auto-enables effectiveStealth even without cloak.
    var rt_relay = try LuaRuntime.initFromSource(allocator,
        \\local knot = require("knot")
        \\knot.node.role = "relay"
    );
    defer rt_relay.deinit();
    try std.testing.expect(rt_relay.config.effectiveStealth());
    try std.testing.expect(!rt_relay.config.public_stun);

    // Invalid cloak hex and all-zero cloak key are rejected.
    try std.testing.expectError(error.InvalidCloakKey, LuaRuntime.initFromSource(allocator,
        \\local knot = require("knot")
        \\knot.cloak = "not-a-valid-key"
    ));
    try std.testing.expectError(error.InvalidCloakKey, LuaRuntime.initFromSource(allocator,
        \\local knot = require("knot")
        \\knot.cloak = "0000000000000000000000000000000000000000000000000000000000000000"
    ));

    // state_dir/relays.json store validation, dedup, 0600 persistence, and removal.
    try std.testing.expectError(error.InvalidRelayAddr, validateRelayAddr("198.51.100.10"));
    try std.testing.expectError(error.InvalidRelayAddr, validateRelayAddr("198.51.100.10:0"));
    try std.testing.expectError(error.InvalidRelayAddr, validateRelayAddr("bad;cmd:50345"));
    try std.testing.expectEqualStrings("198.51.100.10:50345", try validateRelayAddr(" 198.51.100.10:50345\n"));

    var rnd: [8]u8 = undefined;
    compat.randomBytes(&rnd);
    const tmp_rel = try std.fmt.allocPrint(allocator, "/tmp/knot-relays-test-{x}.json", .{rnd});
    defer allocator.free(tmp_rel);
    defer compat.deleteFile(tmp_rel);

    try std.testing.expect(try addRelayToFile(allocator, tmp_rel, "198.51.100.10:50345"));
    try std.testing.expect(!try addRelayToFile(allocator, tmp_rel, "198.51.100.10:50345"));
    try std.testing.expect(try addRelayToFile(allocator, tmp_rel, "203.0.113.5:50345"));

    var loaded_rel: std.ArrayList([]u8) = .empty;
    defer {
        for (loaded_rel.items) |s| allocator.free(s);
        loaded_rel.deinit(allocator);
    }
    try loadRelaysFile(allocator, tmp_rel, &loaded_rel);
    try std.testing.expectEqual(@as(usize, 2), loaded_rel.items.len);
    try std.testing.expectEqualStrings("198.51.100.10:50345", loaded_rel.items[0]);
    try std.testing.expectEqualStrings("203.0.113.5:50345", loaded_rel.items[1]);

    try std.testing.expect(try removeRelayFromFile(allocator, tmp_rel, "198.51.100.10:50345"));
    try std.testing.expect(!try removeRelayFromFile(allocator, tmp_rel, "198.51.100.10:50345"));

    for (loaded_rel.items) |s| allocator.free(s);
    loaded_rel.clearRetainingCapacity();
    try loadRelaysFile(allocator, tmp_rel, &loaded_rel);
    try std.testing.expectEqual(@as(usize, 1), loaded_rel.items.len);
    try std.testing.expectEqualStrings("203.0.113.5:50345", loaded_rel.items[0]);
}
