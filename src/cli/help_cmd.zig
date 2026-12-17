const std = @import("std");
const build_options = @import("build_options");
const compat = @import("../core/compat.zig");
const ui = @import("../core/ui.zig");

pub const OptionDoc = struct {
    flag: []const u8,
    desc: []const u8,
};

pub const ExampleDoc = struct {
    cmd: []const u8,
    note: []const u8,
};

pub const CommandDoc = struct {
    name: []const u8,
    aliases: []const []const u8,
    group: []const u8,
    kind: ui.BadgeKind,
    summary: []const u8,
    usage: []const u8,
    options: []const OptionDoc,
    examples: []const ExampleDoc,
};

pub const ALL_COMMANDS = [_]CommandDoc{
    .{
        .name = "status",
        .aliases = &.{"st"},
        .group = "Node",
        .kind = .info,
        .summary = "Show live daemon status, overlay IP, and connected peers",
        .usage = "knot status [--json] [--system] [--config FILE]",
        .options = &.{
            .{ .flag = "--json", .desc = "Emit machine-readable JSON" },
            .{ .flag = "--system", .desc = "Query system daemon instead of userspace" },
            .{ .flag = "--config FILE", .desc = "Override init.lua path" },
        },
        .examples = &.{
            .{ .cmd = "knot status", .note = "show current node and daemon state" },
            .{ .cmd = "knot st --json", .note = "JSON output for scripts" },
        },
    },
    .{
        .name = "daemon",
        .aliases = &.{ "d", "serve" },
        .group = "Node",
        .kind = .info,
        .summary = "Run the knot pure-QUIC mesh daemon",
        .usage = "knot daemon [--userspace|--system] [--ephemeral] [--join URI] [--tun] [--cidr CIDR] [--dns] [--relay] [--listen ADDR]",
        .options = &.{
            .{ .flag = "--userspace", .desc = "Run unprivileged without TUN (default)" },
            .{ .flag = "--system", .desc = "Run as system daemon with L3 TUN overlay" },
            .{ .flag = "--ephemeral", .desc = "Zero-trace in-memory key & roster (nothing written to disk)" },
            .{ .flag = "--join URI", .desc = "Join mesh on startup using a signed invite URI" },
            .{ .flag = "--tun", .desc = "Enable libvine L3 TUN overlay (requires CAP_NET_ADMIN)" },
            .{ .flag = "--cidr CIDR", .desc = "Overlay CIDR for knot0 (default 100.100.0.0/16)" },
            .{ .flag = "--dns", .desc = "Opt-in local *.knot MagicDNS stub (off by default)" },
            .{ .flag = "--dns-port PORT", .desc = "Local MagicDNS UDP port (default 5354)" },
            .{ .flag = "--relay", .desc = "Act as a blind QUIC relay node" },
            .{ .flag = "--listen ADDR", .desc = "UDP bind address (default 0.0.0.0:7443)" },
            .{ .flag = "--config FILE", .desc = "Override init.lua path" },
        },
        .examples = &.{
            .{ .cmd = "knot daemon --userspace", .note = "start local unprivileged daemon" },
            .{ .cmd = "knot daemon --ephemeral --join 'knot://...'", .note = "zero-trace guest daemon in RAM" },
            .{ .cmd = "knot daemon --system --cidr 100.100.0.0/16", .note = "start split-tunnel L3 TUN (no DNS changes)" },
            .{ .cmd = "knot daemon --system --dns", .note = "start L3 TUN + opt-in MagicDNS" },
            .{ .cmd = "knot daemon --relay --listen 0.0.0.0:7443", .note = "start relay node" },
        },
    },
    .{
        .name = "id",
        .aliases = &.{"whoami"},
        .group = "Node",
        .kind = .info,
        .summary = "Show local did:key identity, node ID, and overlay IPs",
        .usage = "knot id [--json] [--system]",
        .options = &.{
            .{ .flag = "--json", .desc = "Emit machine-readable JSON" },
            .{ .flag = "--system", .desc = "Use system identity store" },
        },
        .examples = &.{
            .{ .cmd = "knot id", .note = "show local identity card" },
        },
    },
    .{
        .name = "doctor",
        .aliases = &.{"diag"},
        .group = "Node",
        .kind = .info,
        .summary = "Diagnose identity, Lua config, daemon, TUN, and sandbox health",
        .usage = "knot doctor [--system] [--config FILE]",
        .options = &.{
            .{ .flag = "--system", .desc = "Inspect system paths and daemon" },
            .{ .flag = "--config FILE", .desc = "Validate a specific init.lua" },
        },
        .examples = &.{
            .{ .cmd = "knot doctor", .note = "run full local health check" },
        },
    },
    .{
        .name = "invite",
        .aliases = &.{"inv"},
        .group = "Mesh",
        .kind = .accent,
        .summary = "Mint a signed one-time invite URI (knot://...) for a new peer",
        .usage = "knot invite [--name N] [--for DUR] [--role R] [--tags CSV] [--allow CSV] [--ttl 15m] [--addr HOST:PORT]",
        .options = &.{
            .{ .flag = "--name NAME", .desc = "Suggested peer name for the invitee" },
            .{ .flag = "--for DUR", .desc = "Auto-expiring peer trust lease: 2h, 3d, 1w (default permanent)" },
            .{ .flag = "--role ROLE", .desc = "peer, relay, or admin (default peer)" },
            .{ .flag = "--tags CSV", .desc = "Comma-separated tags (e.g. dev,gpu)" },
            .{ .flag = "--allow CSV", .desc = "Capabilities granted (e.g. ssh,pipe:oslo)" },
            .{ .flag = "--ttl DUR", .desc = "Invite token validity: 15m, 2h, 1d (default 15m)" },
            .{ .flag = "--addr HOST:PORT", .desc = "Reachable UDP address of this node" },
            .{ .flag = "--raw", .desc = "Print only the raw URI (auto when piped)" },
            .{ .flag = "--json", .desc = "Emit JSON with id and uri" },
        },
        .examples = &.{
            .{ .cmd = "knot invite --name guest --for 3d", .note = "temporary peer auto-revoked after 3 days" },
            .{ .cmd = "knot invite --name laptop --tags dev --ttl 30m", .note = "mint an invite card" },
            .{ .cmd = "knot invite --raw | wl-copy", .note = "copy raw URI to clipboard" },
        },
    },
    .{
        .name = "join",
        .aliases = &.{"enroll"},
        .group = "Mesh",
        .kind = .accent,
        .summary = "Join a knot mesh using a signed invite URI",
        .usage = "knot join <knot://...> [--ephemeral] [--tun] [--cidr CIDR] [--timeout MS]",
        .options = &.{
            .{ .flag = "--ephemeral", .desc = "Zero-trace RAM-only guest session (writes no keys/roster to disk)" },
            .{ .flag = "--tun", .desc = "Enable knot0 TUN in --ephemeral mode" },
            .{ .flag = "--cidr CIDR", .desc = "Overlay CIDR for --ephemeral --tun (default 100.100.0.0/16)" },
            .{ .flag = "--timeout MS", .desc = "Handshake timeout in ms (default 5000)" },
            .{ .flag = "--system", .desc = "Join using the system daemon/roster" },
        },
        .examples = &.{
            .{ .cmd = "knot join 'knot://...' --ephemeral", .note = "join temporarily with zero files left behind" },
            .{ .cmd = "knot join 'knot://...'", .note = "enroll with a signed invite" },
        },
    },
    .{
        .name = "peers",
        .aliases = &.{ "ls", "peer" },
        .group = "Mesh",
        .kind = .accent,
        .summary = "List trusted peers, roles, overlay IPs, and live QUIC paths",
        .usage = "knot peers [--all] [--json]",
        .options = &.{
            .{ .flag = "--all", .desc = "Include revoked and expired peers" },
            .{ .flag = "--json", .desc = "Emit machine-readable JSON" },
            .{ .flag = "--system", .desc = "Query system daemon/roster" },
        },
        .examples = &.{
            .{ .cmd = "knot peers", .note = "show active trusted peers table" },
            .{ .cmd = "knot ls --all", .note = "include revoked and expired peers" },
        },
    },
    .{
        .name = "check",
        .aliases = &.{"ping"},
        .group = "Mesh",
        .kind = .accent,
        .summary = "Probe peer QUIC reachability and measure handshake latency",
        .usage = "knot check [peer] [--timeout MS]",
        .options = &.{
            .{ .flag = "--timeout MS", .desc = "Probe timeout per peer (default 2000)" },
        },
        .examples = &.{
            .{ .cmd = "knot check", .note = "probe all trusted peers" },
            .{ .cmd = "knot ping core --timeout 1000", .note = "probe one peer" },
        },
    },
    .{
        .name = "acl",
        .aliases = &.{"acls"},
        .group = "Mesh",
        .kind = .accent,
        .summary = "Inspect zero-trust capability rules or test peer authorization",
        .usage = "knot acl [list | check <peer> <capability>]",
        .options = &.{
            .{ .flag = "list", .desc = "Show all ACL rules loaded from init.lua" },
            .{ .flag = "check PEER CAP", .desc = "Evaluate ALLOW/DENY for a peer capability" },
        },
        .examples = &.{
            .{ .cmd = "knot acl list", .note = "list all ACL rules" },
            .{ .cmd = "knot acl check core ssh", .note = "verify if core can use ssh" },
        },
    },
    .{
        .name = "revoke",
        .aliases = &.{ "kick", "rm" },
        .group = "Mesh",
        .kind = .accent,
        .summary = "Revoke a peer immediately and gossip the signed revocation",
        .usage = "knot revoke <peer|did>",
        .options = &.{
            .{ .flag = "--system", .desc = "Revoke via system daemon/roster" },
        },
        .examples = &.{
            .{ .cmd = "knot revoke old-laptop", .note = "disconnect and revoke peer" },
        },
    },
    .{
        .name = "ssh",
        .aliases = &.{"sh"},
        .group = "Fleet",
        .kind = .ok,
        .summary = "Open an interactive PTY shell or run a command over QUIC",
        .usage = "knot ssh <peer> [--cd DIR] [--tty] [--timeout MS] [-- CMD...]",
        .options = &.{
            .{ .flag = "--cd DIR", .desc = "Start in remote working directory" },
            .{ .flag = "--tty", .desc = "Force PTY allocation even with a command" },
            .{ .flag = "--timeout MS", .desc = "Command timeout (default 30000)" },
        },
        .examples = &.{
            .{ .cmd = "knot ssh core", .note = "interactive shell over QUIC" },
            .{ .cmd = "knot sh core --cd /srv -- ls -la", .note = "run one command in /srv" },
        },
    },
    .{
        .name = "run",
        .aliases = &.{"exec"},
        .group = "Fleet",
        .kind = .ok,
        .summary = "Execute a command across one or many peers over QUIC",
        .usage = "knot run <peer|--all|--tag TAG> [--cd DIR] [--timeout MS] -- <cmd...>",
        .options = &.{
            .{ .flag = "--all", .desc = "Run across every trusted peer" },
            .{ .flag = "--tag TAG", .desc = "Filter peers by roster tag" },
            .{ .flag = "--cd DIR", .desc = "Remote working directory" },
            .{ .flag = "--timeout MS", .desc = "Per-peer timeout (default 15000)" },
        },
        .examples = &.{
            .{ .cmd = "knot run --all -- uptime", .note = "check uptime across the fleet" },
            .{ .cmd = "knot run --tag gpu -- nvidia-smi", .note = "run on GPU nodes" },
        },
    },
    .{
        .name = "cp",
        .aliases = &.{"copy"},
        .group = "Fleet",
        .kind = .ok,
        .summary = "Copy files or directories to/from a peer over QUIC streams",
        .usage = "knot cp [-r] <local> <peer:remote>  |  knot cp [-r] <peer:remote> <local>",
        .options = &.{
            .{ .flag = "-r, --recursive", .desc = "Recursively copy directories" },
            .{ .flag = "--timeout MS", .desc = "Transfer timeout (default 30000)" },
        },
        .examples = &.{
            .{ .cmd = "knot cp ./app.bin core:/tmp/app.bin", .note = "push local file to core" },
            .{ .cmd = "knot cp -r ./dist core:/srv/dist", .note = "push directory recursively" },
            .{ .cmd = "knot cp core:/var/log/app.log ./app.log", .note = "pull remote file" },
        },
    },
    .{
        .name = "facts",
        .aliases = &.{"info"},
        .group = "Fleet",
        .kind = .ok,
        .summary = "Gather OS, kernel, CPU, and memory facts from peers",
        .usage = "knot facts <peer|--all|--tag TAG>",
        .options = &.{
            .{ .flag = "--all", .desc = "Gather facts from all trusted peers" },
            .{ .flag = "--tag TAG", .desc = "Filter peers by tag" },
        },
        .examples = &.{
            .{ .cmd = "knot facts --all", .note = "inspect fleet hardware and OS" },
        },
    },
    .{
        .name = "up",
        .aliases = &.{},
        .group = "VPN",
        .kind = .warn,
        .summary = "Bring the libvine L3 TUN overlay and MagicDNS up",
        .usage = "knot up [--system]",
        .options = &.{
            .{ .flag = "--system", .desc = "Target system daemon (required for TUN)" },
        },
        .examples = &.{
            .{ .cmd = "knot up --system", .note = "enable L3 VPN interface" },
        },
    },
    .{
        .name = "down",
        .aliases = &.{},
        .group = "VPN",
        .kind = .warn,
        .summary = "Bring the libvine L3 TUN overlay down",
        .usage = "knot down [--system]",
        .options = &.{
            .{ .flag = "--system", .desc = "Target system daemon" },
        },
        .examples = &.{
            .{ .cmd = "knot down --system", .note = "disable L3 VPN interface" },
        },
    },
    .{
        .name = "exit",
        .aliases = &.{"exit-node"},
        .group = "VPN",
        .kind = .warn,
        .summary = "Route default internet traffic through a peer exit node",
        .usage = "knot exit <peer | off>",
        .options = &.{
            .{ .flag = "off", .desc = "Disable exit node routing" },
        },
        .examples = &.{
            .{ .cmd = "knot exit core", .note = "route default traffic via core" },
            .{ .cmd = "knot exit off", .note = "restore direct routing" },
        },
    },
    .{
        .name = "tunnel",
        .aliases = &.{"tun"},
        .group = "VPN",
        .kind = .warn,
        .summary = "List or open L4 TCP/UDP port forwards over QUIC",
        .usage = "knot tunnel [list | up <name> | up <peer> <local_port:host:port>]",
        .options = &.{
            .{ .flag = "list", .desc = "List tunnels configured in init.lua" },
            .{ .flag = "up NAME", .desc = "Start a named tunnel from init.lua" },
            .{ .flag = "up PEER SPEC", .desc = "Start an ad-hoc local_port:host:port forward" },
        },
        .examples = &.{
            .{ .cmd = "knot tunnel list", .note = "show configured tunnels" },
            .{ .cmd = "knot tun up core 5432:127.0.0.1:5432", .note = "forward Postgres over QUIC" },
        },
    },
    .{
        .name = "expose",
        .aliases = &.{"ex"},
        .group = "VPN",
        .kind = .warn,
        .summary = "Print init.lua snippet to expose a local port to peers",
        .usage = "knot expose <local_port> --as <name> [--allow TAG]",
        .options = &.{
            .{ .flag = "--as NAME", .desc = "Service name advertised on the mesh" },
            .{ .flag = "--allow TAG", .desc = "Allowed peer tag or * (default *)" },
        },
        .examples = &.{
            .{ .cmd = "knot expose 8080 --as api --allow dev", .note = "generate expose rule" },
        },
    },
    .{
        .name = "proxy",
        .aliases = &.{"socks"},
        .group = "VPN",
        .kind = .warn,
        .summary = "Start a local SOCKS5 proxy tunneled over QUIC via a peer",
        .usage = "knot proxy --via <peer> [--socks5 127.0.0.1:1080]",
        .options = &.{
            .{ .flag = "--via PEER", .desc = "Target peer to proxy traffic through (required)" },
            .{ .flag = "--socks5 ADDR", .desc = "Local bind address (default 127.0.0.1:1080)" },
        },
        .examples = &.{
            .{ .cmd = "knot proxy --via core --socks5 127.0.0.1:1080", .note = "open local SOCKS5 proxy" },
        },
    },
    .{
        .name = "pipe",
        .aliases = &.{},
        .group = "Pipes",
        .kind = .pink,
        .summary = "Open an authenticated, Landlock-sandboxed QUIC tool pipe",
        .usage = "knot pipe <peer> <tool> [--stdio] [--scopes CSV] [--direction DIR] [-- ARGS...]",
        .options = &.{
            .{ .flag = "--stdio", .desc = "Bridge current stdin/stdout directly to the QUIC pipe" },
            .{ .flag = "--scopes CSV", .desc = "Comma-separated scope filter" },
            .{ .flag = "--direction DIR", .desc = "both, pull, or push (default both)" },
            .{ .flag = "--dry-run", .desc = "Negotiate without mutating remote state" },
        },
        .examples = &.{
            .{ .cmd = "knot pipe core oslo", .note = "run oslo sync over an authenticated QUIC pipe" },
            .{ .cmd = "knot pipe core hexe --stdio", .note = "bridge raw stdio to remote hexe" },
        },
    },
    .{
        .name = "sync",
        .aliases = &.{},
        .group = "Pipes",
        .kind = .pink,
        .summary = "Run pipe-based sync tools across peers over QUIC",
        .usage = "knot sync [TOOL...] [PEER] [--only SCOPE] [--pull|--push] [--dry-run]",
        .options = &.{
            .{ .flag = "--only SCOPE", .desc = "Pass scope filter via KNOT_SCOPES" },
            .{ .flag = "--pull", .desc = "Pull changes only" },
            .{ .flag = "--push", .desc = "Push changes only" },
            .{ .flag = "--dry-run", .desc = "Preview diff without applying" },
        },
        .examples = &.{
            .{ .cmd = "knot sync", .note = "sync all enabled tools with all online peers" },
            .{ .cmd = "knot sync oslo core --dry-run", .note = "preview oslo sync with core" },
        },
    },
    .{
        .name = "tools",
        .aliases = &.{},
        .group = "Pipes",
        .kind = .pink,
        .summary = "List registered QUIC pipe tools from init.lua",
        .usage = "knot tools [--config FILE]",
        .options = &.{
            .{ .flag = "--config FILE", .desc = "Override init.lua path" },
        },
        .examples = &.{
            .{ .cmd = "knot tools", .note = "show pipe transports, sandboxing, and commands" },
        },
    },
    .{
        .name = "config",
        .aliases = &.{"cfg"},
        .group = "Pipes",
        .kind = .pink,
        .summary = "Show, validate, scaffold, or locate ~/.config/knot/init.lua",
        .usage = "knot config [show | check | init [--force] | path]",
        .options = &.{
            .{ .flag = "show", .desc = "Print effective node and plugin settings (default)" },
            .{ .flag = "check", .desc = "Validate Lua configuration syntax and rules" },
            .{ .flag = "init", .desc = "Write starter init.lua (use --force to overwrite)" },
            .{ .flag = "path", .desc = "Print config file path" },
        },
        .examples = &.{
            .{ .cmd = "knot config init", .note = "create starter ~/.config/knot/init.lua" },
            .{ .cmd = "knot cfg check", .note = "validate Lua config" },
        },
    },
    .{
        .name = "lua-api",
        .aliases = &.{},
        .group = "Pipes",
        .kind = .pink,
        .summary = "Print the knot.live Lua client stub for sibling tools",
        .usage = "knot lua-api",
        .options = &.{},
        .examples = &.{
            .{ .cmd = "knot lua-api > knot.lua", .note = "export client stub" },
        },
    },
    .{
        .name = "completions",
        .aliases = &.{"comp"},
        .group = "Pipes",
        .kind = .pink,
        .summary = "Generate shell tab-completion scripts (bash, zsh, fish)",
        .usage = "knot completions <bash | zsh | fish>",
        .options = &.{},
        .examples = &.{
            .{ .cmd = "knot completions fish > ~/.config/fish/completions/knot.fish", .note = "install fish completions" },
            .{ .cmd = "eval \"$(knot completions bash)\"", .note = "enable bash completions" },
        },
    },
};

pub fn resolveAlias(input: []const u8) []const u8 {
    for (ALL_COMMANDS) |c| {
        if (std.mem.eql(u8, c.name, input)) return c.name;
        for (c.aliases) |al| {
            if (std.mem.eql(u8, al, input)) return c.name;
        }
    }
    return input;
}

pub fn findDoc(input: []const u8) ?*const CommandDoc {
    const canon = resolveAlias(input);
    for (&ALL_COMMANDS) |*c| {
        if (std.mem.eql(u8, c.name, canon)) return c;
    }
    return null;
}

pub fn hasHelpFlag(args: []const []const u8) bool {
    for (args) |a| {
        if (std.mem.eql(u8, a, "--")) return false;
        if (std.mem.eql(u8, a, "-h") or std.mem.eql(u8, a, "--help")) return true;
    }
    return false;
}

pub fn suggestCommand(input: []const u8) ?[]const u8 {
    var best_name: ?[]const u8 = null;
    var best_dist: usize = 4;

    for (ALL_COMMANDS) |c| {
        if (input.len >= 2 and std.mem.startsWith(u8, c.name, input)) return c.name;
        const d = editDistance(input, c.name);
        if (d < best_dist) {
            best_dist = d;
            best_name = c.name;
        }
        for (c.aliases) |al| {
            const ad = editDistance(input, al);
            if (ad < best_dist) {
                best_dist = ad;
                best_name = c.name;
            }
        }
    }
    return best_name;
}

fn editDistance(a: []const u8, b: []const u8) usize {
    if (a.len == 0) return b.len;
    if (b.len == 0) return a.len;
    if (a.len > 32 or b.len > 32) return 99;
    var prev: [33]usize = undefined;
    var curr: [33]usize = undefined;
    for (0..b.len + 1) |j| prev[j] = j;
    for (a, 0..) |ca, i| {
        curr[0] = i + 1;
        for (b, 0..) |cb, j| {
            const cost: usize = if (ca == cb) 0 else 1;
            const del = prev[j + 1] + 1;
            const ins = curr[j] + 1;
            const sub = prev[j] + cost;
            curr[j + 1] = @min(@min(del, ins), sub);
        }
        prev = curr;
    }
    return prev[b.len];
}

fn printCmdRow(
    allocator: std.mem.Allocator,
    st: ui.Style,
    name: []const u8,
    alias: []const u8,
    kind: ui.BadgeKind,
    desc: []const u8,
) void {
    const label = if (alias.len > 0)
        std.fmt.allocPrint(allocator, "{s}{s}{s}{s} {s}({s}){s}", .{
            st.kindFg(kind), st.bold(), name, st.reset(), st.mute(), alias, st.reset(),
        }) catch return
    else
        std.fmt.allocPrint(allocator, "{s}{s}{s}{s}", .{
            st.kindFg(kind), st.bold(), name, st.reset(),
        }) catch return;
    defer allocator.free(label);

    const padded = ui.padRight(allocator, label, 20) catch return;
    defer allocator.free(padded);

    compat.printStdout(allocator, "  {s} {s}\n", .{ padded, desc });
}

pub fn printOverview(allocator: std.mem.Allocator) void {
    const st = ui.Style.init();
    ui.printBanner(allocator, "knot", build_options.version, "pure-QUIC zero-trust mesh, SSH & universal pipe broker");

    compat.printStdout(allocator, "  {s}usage{s}  {s}knot{s} {s}<command>{s} {s}[args] [options]{s}\n", .{
        st.mute(), st.reset(), st.bold(), st.reset(), st.accent(), st.reset(), st.mute(), st.reset(),
    });

    ui.printSection(allocator, "◉", "Node & Daemon", .info);
    printCmdRow(allocator, st, "status", "st", .info, "live node status, overlay IP & connected peers");
    printCmdRow(allocator, st, "daemon", "serve", .info, "run knot QUIC daemon (--userspace or --system)");
    printCmdRow(allocator, st, "id", "", .info, "show local did:key, node ID & overlay IPs");
    printCmdRow(allocator, st, "doctor", "", .info, "check identity, config, daemon, TUN & sandbox");

    ui.printSection(allocator, "◈", "Mesh & Zero-Trust", .accent);
    printCmdRow(allocator, st, "invite", "inv", .accent, "mint a signed invite URI (knot://...)");
    printCmdRow(allocator, st, "join", "", .accent, "join a mesh with an invite token");
    printCmdRow(allocator, st, "peers", "ls", .accent, "list trusted peers, roles & live QUIC paths");
    printCmdRow(allocator, st, "check", "ping", .accent, "probe peer QUIC reachability & latency");
    printCmdRow(allocator, st, "acl", "", .accent, "inspect or test zero-trust capability rules");
    printCmdRow(allocator, st, "revoke", "kick", .accent, "revoke a peer and gossip immediately");

    ui.printSection(allocator, "▸", "Fleet & Shell (SSH-over-QUIC)", .ok);
    printCmdRow(allocator, st, "ssh", "sh", .ok, "interactive PTY shell or exec over QUIC");
    printCmdRow(allocator, st, "run", "", .ok, "run a command across peers (--all / --tag)");
    printCmdRow(allocator, st, "cp", "", .ok, "fast file copy over multiplexed QUIC streams");
    printCmdRow(allocator, st, "facts", "", .ok, "gather remote OS, CPU & memory facts");

    ui.printSection(allocator, "⇄", "VPN & Tunnels", .warn);
    printCmdRow(allocator, st, "up / down", "", .warn, "toggle libvine L3 TUN overlay & MagicDNS");
    printCmdRow(allocator, st, "exit", "", .warn, "route default traffic through an exit node");
    printCmdRow(allocator, st, "tunnel", "tun", .warn, "L4 TCP/UDP port forwards over QUIC");
    printCmdRow(allocator, st, "expose", "ex", .warn, "expose a local service to authorized peers");
    printCmdRow(allocator, st, "proxy", "socks", .warn, "local SOCKS5 proxy tunneled over QUIC");

    ui.printSection(allocator, "⚡", "Pipes, Sync & Config", .pink);
    printCmdRow(allocator, st, "pipe", "", .pink, "open an authenticated Landlock QUIC tool pipe");
    printCmdRow(allocator, st, "sync", "", .pink, "run pipe sync tools across peers over QUIC");
    printCmdRow(allocator, st, "tools", "", .pink, "list registered QUIC pipe tools");
    printCmdRow(allocator, st, "config", "cfg", .pink, "show, check, init, or locate init.lua");
    printCmdRow(allocator, st, "lua-api", "", .pink, "print Lua client stub (knot.live)");
    printCmdRow(allocator, st, "completions", "", .pink, "generate bash, zsh, or fish completions");

    compat.writeStdout("\n");
    ui.printRule(allocator, 72);
    compat.printStdout(allocator, "  {s}{s}Quick start:{s}\n", .{ st.bold(), st.teal(), st.reset() });
    compat.printStdout(allocator, "    {s}knot daemon --userspace{s}      {s}# start local node{s}\n", .{ st.ok(), st.reset(), st.mute(), st.reset() });
    compat.printStdout(allocator, "    {s}knot invite --name laptop{s}    {s}# mint invite for another peer{s}\n", .{ st.accent(), st.reset(), st.mute(), st.reset() });
    compat.printStdout(allocator, "    {s}knot ssh core{s}                {s}# open QUIC shell to peer{s}\n\n", .{ st.info(), st.reset(), st.mute(), st.reset() });
    compat.printStdout(allocator, "  {s}knot <cmd> -h  or  knot help <cmd>  ·  --no-color  ·  -V, --version{s}\n\n", .{ st.mute(), st.reset() });
}

pub fn printCommandHelp(allocator: std.mem.Allocator, cmd_name: []const u8) bool {
    const doc = findDoc(cmd_name) orelse return false;
    const st = ui.Style.init();

    var title_buf: [64]u8 = undefined;
    const heading_title = std.fmt.bufPrint(&title_buf, "knot {s}", .{doc.name}) catch doc.name;
    compat.writeStdout("\n");
    ui.printHeadingBadge(allocator, heading_title, doc.group, doc.kind, doc.summary);
    ui.printRule(allocator, 72);

    compat.printStdout(allocator, "  {s}usage{s}    {s}{s}{s}\n", .{
        st.mute(), st.reset(), st.kindFg(doc.kind), doc.usage, st.reset(),
    });

    if (doc.aliases.len > 0) {
        const al_joined = std.mem.join(allocator, ", ", doc.aliases) catch "";
        defer if (al_joined.len > 0) allocator.free(al_joined);
        compat.printStdout(allocator, "  {s}aliases{s}  {s}{s}{s}\n", .{
            st.mute(), st.reset(), st.info(), al_joined, st.reset(),
        });
    }

    if (doc.options.len > 0) {
        compat.printStdout(allocator, "\n  {s}{s}Options:{s}\n", .{ st.bold(), st.bright(), st.reset() });
        for (doc.options) |opt| {
            const flag_colored = ui.paint(allocator, st, st.kindFg(doc.kind), opt.flag) catch continue;
            defer allocator.free(flag_colored);
            const padded = ui.padRight(allocator, flag_colored, 20) catch continue;
            defer allocator.free(padded);
            compat.printStdout(allocator, "    {s} {s}\n", .{ padded, opt.desc });
        }
    }

    if (doc.examples.len > 0) {
        compat.printStdout(allocator, "\n  {s}{s}Examples:{s}\n", .{ st.bold(), st.teal(), st.reset() });
        for (doc.examples) |ex| {
            const ex_colored = ui.paint(allocator, st, st.ok(), ex.cmd) catch continue;
            defer allocator.free(ex_colored);
            const padded = ui.padRight(allocator, ex_colored, 42) catch continue;
            defer allocator.free(padded);
            compat.printStdout(allocator, "    {s} {s}# {s}{s}\n", .{ padded, st.mute(), ex.note, st.reset() });
        }
    }
    compat.writeStdout("\n");
    return true;
}

pub fn handleHelp(allocator: std.mem.Allocator, args: []const []const u8) void {
    if (args.len == 0) {
        printOverview(allocator);
        return;
    }
    if (!printCommandHelp(allocator, args[0])) {
        ui.printErr(allocator, "unknown command: {s}", .{args[0]});
        if (suggestCommand(args[0])) |sug| {
            ui.printHintStderr(allocator, "did you mean `knot help {s}`?", .{sug});
        } else {
            ui.printHintStderr(allocator, "run `knot --help` to see all commands", .{});
        }
        std.process.exit(2);
    }
}

pub fn handleCompletions(allocator: std.mem.Allocator, args: []const []const u8) void {
    if (args.len == 0 or hasHelpFlag(args)) {
        _ = printCommandHelp(allocator, "completions");
        return;
    }
    const shell = args[0];
    if (std.mem.eql(u8, shell, "bash")) {
        compat.writeStdout(
            \\_knot_complete() {
            \\  local cur="${COMP_WORDS[COMP_CWORD]}"
            \\  local prev="${COMP_WORDS[1]}"
            \\  local cmds="status daemon id doctor invite join peers check acl revoke ssh run cp facts up down exit tunnel expose proxy pipe sync tools config lua-api completions help"
            \\  if [[ $COMP_CWORD -eq 1 ]]; then
            \\    COMPREPLY=( $(compgen -W "$cmds" -- "$cur") )
            \\    return
            \\  fi
            \\  case "$prev" in
            \\    config|cfg) COMPREPLY=( $(compgen -W "show check init path" -- "$cur") ) ;;
            \\    acl) COMPREPLY=( $(compgen -W "list check" -- "$cur") ) ;;
            \\    tunnel|tun) COMPREPLY=( $(compgen -W "list up" -- "$cur") ) ;;
            \\    completions|comp) COMPREPLY=( $(compgen -W "bash zsh fish" -- "$cur") ) ;;
            \\  esac
            \\}
            \\complete -F _knot_complete knot
            \\
        );
        return;
    }
    if (std.mem.eql(u8, shell, "zsh")) {
        compat.writeStdout(
            \\#compdef knot
            \\_knot() {
            \\  local -a cmds
            \\  cmds=(
            \\    'status:live node status and peers'
            \\    'daemon:run pure-QUIC mesh daemon'
            \\    'id:show local did:key and overlay IP'
            \\    'doctor:diagnose node health'
            \\    'invite:mint signed invite URI'
            \\    'join:join mesh with invite URI'
            \\    'peers:list mesh peers'
            \\    'check:probe peer QUIC latency'
            \\    'acl:inspect or test ACL rules'
            \\    'revoke:revoke a peer immediately'
            \\    'ssh:interactive PTY shell over QUIC'
            \\    'run:execute command across peers'
            \\    'cp:copy files over QUIC streams'
            \\    'facts:gather remote host facts'
            \\    'up:bring L3 TUN overlay up'
            \\    'down:bring L3 TUN overlay down'
            \\    'exit:configure exit node routing'
            \\    'tunnel:L4 port forwards over QUIC'
            \\    'expose:expose a local port to peers'
            \\    'proxy:local SOCKS5 proxy over QUIC'
            \\    'pipe:open authenticated Landlock pipe'
            \\    'sync:sync tools across peers'
            \\    'tools:list registered QUIC pipe tools'
            \\    'config:manage init.lua configuration'
            \\    'lua-api:print knot.live Lua client stub'
            \\    'completions:generate shell completions'
            \\  )
            \\  _describe 'command' cmds
            \\}
            \\compdef _knot knot
            \\
        );
        return;
    }
    if (std.mem.eql(u8, shell, "fish")) {
        compat.writeStdout(
            \\complete -c knot -f
            \\complete -c knot -n "__fish_use_subcommand" -a "status" -d "Live node status and peers"
            \\complete -c knot -n "__fish_use_subcommand" -a "daemon" -d "Run pure-QUIC mesh daemon"
            \\complete -c knot -n "__fish_use_subcommand" -a "id" -d "Show local did:key and overlay IP"
            \\complete -c knot -n "__fish_use_subcommand" -a "doctor" -d "Diagnose node health"
            \\complete -c knot -n "__fish_use_subcommand" -a "invite" -d "Mint signed invite URI"
            \\complete -c knot -n "__fish_use_subcommand" -a "join" -d "Join mesh with invite URI"
            \\complete -c knot -n "__fish_use_subcommand" -a "peers" -d "List mesh peers"
            \\complete -c knot -n "__fish_use_subcommand" -a "check" -d "Probe peer QUIC latency"
            \\complete -c knot -n "__fish_use_subcommand" -a "acl" -d "Inspect or test ACL rules"
            \\complete -c knot -n "__fish_use_subcommand" -a "revoke" -d "Revoke a peer immediately"
            \\complete -c knot -n "__fish_use_subcommand" -a "ssh" -d "Interactive PTY shell over QUIC"
            \\complete -c knot -n "__fish_use_subcommand" -a "run" -d "Execute command across peers"
            \\complete -c knot -n "__fish_use_subcommand" -a "cp" -d "Copy files over QUIC streams"
            \\complete -c knot -n "__fish_use_subcommand" -a "facts" -d "Gather remote host facts"
            \\complete -c knot -n "__fish_use_subcommand" -a "up" -d "Bring L3 TUN overlay up"
            \\complete -c knot -n "__fish_use_subcommand" -a "down" -d "Bring L3 TUN overlay down"
            \\complete -c knot -n "__fish_use_subcommand" -a "exit" -d "Configure exit node routing"
            \\complete -c knot -n "__fish_use_subcommand" -a "tunnel" -d "L4 port forwards over QUIC"
            \\complete -c knot -n "__fish_use_subcommand" -a "expose" -d "Expose local service to peers"
            \\complete -c knot -n "__fish_use_subcommand" -a "proxy" -d "Local SOCKS5 proxy over QUIC"
            \\complete -c knot -n "__fish_use_subcommand" -a "pipe" -d "Open authenticated Landlock pipe"
            \\complete -c knot -n "__fish_use_subcommand" -a "sync" -d "Sync tools across peers"
            \\complete -c knot -n "__fish_use_subcommand" -a "tools" -d "List registered tools"
            \\complete -c knot -n "__fish_use_subcommand" -a "config" -d "Manage init.lua"
            \\complete -c knot -n "__fish_use_subcommand" -a "lua-api" -d "Print knot.live Lua client stub"
            \\complete -c knot -n "__fish_use_subcommand" -a "completions" -d "Generate shell completions"
            \\
        );
        return;
    }
    ui.printErr(allocator, "unsupported shell: {s}", .{shell});
    ui.printHintStderr(allocator, "supported shells: bash, zsh, fish", .{});
    std.process.exit(2);
}

test "help_cmd resolves aliases and suggests typos" {
    try std.testing.expectEqualStrings("status", resolveAlias("st"));
    try std.testing.expectEqualStrings("peers", resolveAlias("ls"));
    try std.testing.expectEqualStrings("ssh", resolveAlias("sh"));
    try std.testing.expectEqualStrings("check", resolveAlias("ping"));
    try std.testing.expectEqualStrings("peers", suggestCommand("pears").?);
    try std.testing.expectEqualStrings("status", suggestCommand("stat").?);
    try std.testing.expectEqualStrings("doctor", suggestCommand("doctr").?);
}
