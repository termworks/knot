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
            .{ .flag = "--addr HOST:PORT", .desc = "Override reachable UDP address (auto-detected from daemon)" },
            .{ .flag = "-c, --copy", .desc = "Copy raw URI to system clipboard (wl-copy/xclip/pbcopy)" },
            .{ .flag = "--qr", .desc = "Render scannable Unicode QR code in terminal" },
            .{ .flag = "--raw", .desc = "Print only the raw URI (auto when piped)" },
            .{ .flag = "--json", .desc = "Emit JSON with id and uri" },
        },
        .examples = &.{
            .{ .cmd = "knot invite --name guest --for 3d --copy", .note = "3-day lease invite copied to clipboard" },
            .{ .cmd = "knot invite --name laptop --qr", .note = "display QR code for quick pairing" },
            .{ .cmd = "knot invite --raw | wl-copy", .note = "pipe raw URI directly" },
        },
    },
    .{
        .name = "join",
        .aliases = &.{"enroll"},
        .group = "Mesh",
        .kind = .accent,
        .summary = "Join a knot mesh using a signed PQ invite URI",
        .usage = "knot join [knot://...] [--ephemeral] [--tun] [--cidr CIDR] [--timeout MS]",
        .options = &.{
            .{ .flag = "--ephemeral", .desc = "Zero-trace RAM-only guest session (writes no keys/roster to disk)" },
            .{ .flag = "--tun", .desc = "Enable knot0 TUN in --ephemeral mode" },
            .{ .flag = "--cidr CIDR", .desc = "Overlay CIDR for --ephemeral --tun (default 100.100.0.0/16)" },
            .{ .flag = "--timeout MS", .desc = "Handshake timeout in ms (default 5000)" },
            .{ .flag = "--system", .desc = "Join using the system daemon/roster" },
        },
        .examples = &.{
            .{ .cmd = "knot join --ephemeral", .note = "read invite URI from clipboard or stdin, zero trace" },
            .{ .cmd = "knot join 'knot://...'", .note = "enroll permanently with a signed PQ invite" },
        },
    },
    .{
        .name = "peers",
        .aliases = &.{ "ls", "peer" },
        .group = "Mesh",
        .kind = .accent,
        .summary = "List mesh peers or inspect one peer's full detail card",
        .usage = "knot peers [peer] [--wide] [--watch] [--all] [--json]",
        .options = &.{
            .{ .flag = "-W, --wide", .desc = "Show endpoint, tags, uptime, and PQ pin columns" },
            .{ .flag = "-w, --watch", .desc = "Launch live interactive `knot top` dashboard" },
            .{ .flag = "--all", .desc = "Include revoked and expired peers" },
            .{ .flag = "--json", .desc = "Emit machine-readable JSON" },
            .{ .flag = "--system", .desc = "Query system daemon/roster" },
        },
        .examples = &.{
            .{ .cmd = "knot ls", .note = "show active trusted peers table" },
            .{ .cmd = "knot ls -W", .note = "wide table with endpoints, tags, uptime & PQ pin" },
            .{ .cmd = "knot peer nova", .note = "show detailed card for one peer" },
        },
    },
    .{
        .name = "top",
        .aliases = &.{"watch"},
        .group = "Node",
        .kind = .info,
        .summary = "Interactive live mesh TUI dashboard with RTT sparklines",
        .usage = "knot top [--all] [--system]",
        .options = &.{
            .{ .flag = "--all", .desc = "Include revoked and expired peers" },
            .{ .flag = "--system", .desc = "Attach to system daemon" },
        },
        .examples = &.{
            .{ .cmd = "knot top", .note = "open live TUI (j/k select, Enter ssh, p ping, q quit)" },
        },
    },
    .{
        .name = "events",
        .aliases = &.{"logs"},
        .group = "Node",
        .kind = .info,
        .summary = "Show or follow live daemon mesh events (connects, joins, expiries)",
        .usage = "knot events [-f] [-n N] [--json]",
        .options = &.{
            .{ .flag = "-f, --follow", .desc = "Stream new daemon events continuously" },
            .{ .flag = "-n, --lines N", .desc = "Number of recent events to show (default 50)" },
            .{ .flag = "--json", .desc = "Emit raw JSON" },
        },
        .examples = &.{
            .{ .cmd = "knot events", .note = "show recent mesh activity" },
            .{ .cmd = "knot logs -f", .note = "stream live daemon events" },
        },
    },
    .{
        .name = "ping",
        .aliases = &.{},
        .group = "Mesh",
        .kind = .accent,
        .summary = "Continuous PQ QUIC latency probe via live daemon (NAT-aware)",
        .usage = "knot ping <peer> [-c N]",
        .options = &.{
            .{ .flag = "-c, --count N", .desc = "Stop after N pings (default continuous until Ctrl+C)" },
        },
        .examples = &.{
            .{ .cmd = "knot ping nova", .note = "continuous PQ QUIC ping with min/avg/max summary" },
            .{ .cmd = "knot ping nova -c 5", .note = "send 5 probes and print statistics" },
        },
    },
    .{
        .name = "check",
        .aliases = &.{},
        .group = "Mesh",
        .kind = .accent,
        .summary = "Probe reachability and RTT across all active peers",
        .usage = "knot check [peer] [-c N] [--timeout MS]",
        .options = &.{
            .{ .flag = "-c, --count N", .desc = "Repeat probe N times" },
            .{ .flag = "--timeout MS", .desc = "Probe timeout per peer (default 2000)" },
        },
        .examples = &.{
            .{ .cmd = "knot check", .note = "probe all trusted peers via daemon" },
            .{ .cmd = "knot check nova", .note = "probe one peer" },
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
        .usage = "knot revoke <peer|did> [--yes]",
        .options = &.{
            .{ .flag = "-y, --yes", .desc = "Skip interactive confirmation prompt" },
            .{ .flag = "--system", .desc = "Revoke via system daemon/roster" },
        },
        .examples = &.{
            .{ .cmd = "knot revoke old-laptop", .note = "prompt then disconnect and revoke peer" },
            .{ .cmd = "knot revoke old-laptop --yes", .note = "non-interactive revocation" },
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
        .summary = "Execute a command concurrently across one or many peers over QUIC",
        .usage = "knot run <peer|--all|--tag TAG> [--compact] [--serial] [--cd DIR] [--timeout MS] -- <cmd...>",
        .options = &.{
            .{ .flag = "--all", .desc = "Run concurrently across every trusted peer" },
            .{ .flag = "--tag TAG", .desc = "Filter peers by roster tag" },
            .{ .flag = "-1, --compact", .desc = "Print compact 1-line-per-peer output" },
            .{ .flag = "--serial", .desc = "Run peers one by one instead of in parallel" },
            .{ .flag = "--cd DIR", .desc = "Remote working directory" },
            .{ .flag = "--timeout MS", .desc = "Per-peer timeout (default 15000)" },
        },
        .examples = &.{
            .{ .cmd = "knot run --all -1 -- uname -sm", .note = "fast parallel 1-line fleet check" },
            .{ .cmd = "knot run --tag gpu -- nvidia-smi", .note = "run on GPU nodes" },
        },
    },
    .{
        .name = "cp",
        .aliases = &.{"copy"},
        .group = "Fleet",
        .kind = .ok,
        .summary = "Copy files, directories, or stdin/stdout (-) over QUIC streams",
        .usage = "knot cp [-r] <local|-> <peer:remote>  |  knot cp [-r] <peer:remote> <local|->",
        .options = &.{
            .{ .flag = "-r, --recursive", .desc = "Recursively copy directories with file counter" },
            .{ .flag = "--timeout MS", .desc = "Transfer timeout (default 30000)" },
        },
        .examples = &.{
            .{ .cmd = "knot cp ./app.bin core:/tmp/app.bin", .note = "push file with live progress bar" },
            .{ .cmd = "knot cp -r ./dist core:/srv/dist", .note = "push directory recursively" },
            .{ .cmd = "cat dump.sql | knot cp - core:/tmp/dump.sql", .note = "stream stdin directly to remote file" },
            .{ .cmd = "knot cp core:/var/log/app.log - | tail", .note = "stream remote file to stdout" },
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
        .summary = "List or open L4 TCP and Unix domain socket forwards over QUIC",
        .usage = "knot tunnel [list | up <name> | up <peer> <spec>]",
        .options = &.{
            .{ .flag = "list", .desc = "List tunnels configured in init.lua" },
            .{ .flag = "up NAME", .desc = "Start a named tunnel from init.lua" },
            .{ .flag = "up PEER SPEC", .desc = "Forward TCP or unix:/path.sock (e.g. 5432, 8080:3000, unix:/a:unix:/b)" },
        },
        .examples = &.{
            .{ .cmd = "knot tun up nova 5432", .note = "forward 127.0.0.1:5432 -> nova:5432" },
            .{ .cmd = "knot tun up nova 2375:unix:/var/run/docker.sock", .note = "expose remote Unix socket on local TCP" },
            .{ .cmd = "knot tun up nova unix:/tmp/hexe.sock:unix:/run/user/1000/hexe/daemon.sock", .note = "Unix-to-Unix socket tunnel" },
        },
    },
    .{
        .name = "expose",
        .aliases = &.{"ex"},
        .group = "VPN",
        .kind = .warn,
        .summary = "Print init.lua snippet to expose a local port or Unix socket to peers",
        .usage = "knot expose <local_port|unix:/path.sock> --as <name> [--allow TAG]",
        .options = &.{
            .{ .flag = "--as NAME", .desc = "Service name advertised on the mesh" },
            .{ .flag = "--allow TAG", .desc = "Allowed peer tag or * (default *)" },
        },
        .examples = &.{
            .{ .cmd = "knot expose 8080 --as api --allow dev", .note = "expose local TCP port" },
            .{ .cmd = "knot expose unix:/run/app.sock --as app", .note = "expose local Unix socket" },
        },
    },
    .{
        .name = "proxy",
        .aliases = &.{"socks"},
        .group = "VPN",
        .kind = .warn,
        .summary = "Start a local SOCKS5 proxy tunneled over QUIC via a peer",
        .usage = "knot proxy <peer> [port|addr]  |  knot proxy --via <peer> [--socks5 127.0.0.1:1080]",
        .options = &.{
            .{ .flag = "--via PEER", .desc = "Target peer to proxy traffic through" },
            .{ .flag = "--socks5 ADDR", .desc = "Local bind address (default 127.0.0.1:1080)" },
        },
        .examples = &.{
            .{ .cmd = "knot proxy nova", .note = "open SOCKS5 on 127.0.0.1:1080 via nova" },
            .{ .cmd = "knot proxy nova 9050", .note = "open SOCKS5 on 127.0.0.1:9050 via nova" },
        },
    },
    .{
        .name = "nc",
        .aliases = &.{"netcat"},
        .group = "Pipes",
        .kind = .pink,
        .summary = "Raw stdin/stdout PQ QUIC pipe (mesh peer or rosterless 1-to-1)",
        .usage = "knot nc <peer> <port|host:port|unix:/path>  |  knot nc -l [--qr] [-c]  |  knot nc <knot-share://...>",
        .options = &.{
            .{ .flag = "-l", .desc = "Listen in rosterless 1-to-1 mode and print a one-shot URI to stderr" },
            .{ .flag = "--bind ADDR", .desc = "UDP bind address for -l mode (default 0.0.0.0:0)" },
            .{ .flag = "--addr HOST:PORT", .desc = "Override advertised reachable address for -l mode" },
            .{ .flag = "--for DUR", .desc = "Token validity for -l mode (default 15m)" },
            .{ .flag = "-c, --copy", .desc = "Copy share URI to clipboard in -l mode" },
            .{ .flag = "--qr", .desc = "Print QR code to stderr in -l mode" },
            .{ .flag = "--raw", .desc = "Emit only the raw URI to stderr in -l mode" },
            .{ .flag = "--timeout MS", .desc = "Dial timeout in ms (default 10000)" },
        },
        .examples = &.{
            .{ .cmd = "knot nc nova 5432", .note = "raw PQ byte pipe to nova:5432" },
            .{ .cmd = "knot nc nova unix:/run/user/1000/hexe/daemon.sock", .note = "pipe stdio to a remote Unix socket" },
            .{ .cmd = "tar czf - ./dir | knot nc -l --qr", .note = "rosterless 1-to-1 PQ stream sender" },
            .{ .cmd = "knot nc 'knot-share://...' | tar xzf -", .note = "receive rosterless stream without joining mesh" },
        },
    },
    .{
        .name = "share",
        .aliases = &.{"connect"},
        .group = "Pipes",
        .kind = .pink,
        .summary = "Zero-roster single-target PQ sharing for a port, Unix socket, or shell",
        .usage = "knot share <port|host:port|unix:/path|--sh> [--for 1h] [--once] [--qr] [-c]  |  knot share <knot-share://...> [local_bind]",
        .options = &.{
            .{ .flag = "--sh", .desc = "Share an interactive shell (never exposes roster or other services)" },
            .{ .flag = "--cd DIR", .desc = "Lock shared shell working directory (with --sh)" },
            .{ .flag = "--for DUR", .desc = "Share lifetime before auto-cutoff (default 1h)" },
            .{ .flag = "--once", .desc = "Consume token after the first guest connects" },
            .{ .flag = "--listen ADDR", .desc = "UDP bind address for host (default 0.0.0.0:0)" },
            .{ .flag = "--addr HOST:PORT", .desc = "Override advertised reachable UDP address" },
            .{ .flag = "--bind SPEC", .desc = "Guest local bind port or unix:/path.sock" },
            .{ .flag = "--stdio", .desc = "Guest raw stdin/stdout pipe instead of local listener" },
            .{ .flag = "-c, --copy", .desc = "Copy share URI to clipboard" },
            .{ .flag = "--qr", .desc = "Render QR code in terminal" },
            .{ .flag = "--raw", .desc = "Print only the raw URI" },
            .{ .flag = "--json", .desc = "Emit share metadata as JSON" },
        },
        .examples = &.{
            .{ .cmd = "knot share 3000 --for 2h --qr", .note = "share only local :3000 without roster access" },
            .{ .cmd = "knot share unix:/tmp/app.sock --for 30m", .note = "share a single local Unix socket" },
            .{ .cmd = "knot share --sh --once --for 15m", .note = "one-shot zero-roster shell session" },
            .{ .cmd = "knot share 'knot-share://...' 8080", .note = "guest binds shared service on 127.0.0.1:8080" },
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
        .summary = "Generate dynamic peer-aware tab-completion scripts (oslo, bash, zsh, fish)",
        .usage = "knot completions <oslo | bash | zsh | fish>",
        .options = &.{},
        .examples = &.{
            .{ .cmd = "knot completions oslo > ~/.config/oslo/completions/knot.lua", .note = "install oslo completions" },
            .{ .cmd = "knot completions fish > ~/.config/fish/completions/knot.fish", .note = "install fish completions" },
            .{ .cmd = "eval \"$(knot completions bash)\"", .note = "enable dynamic bash completions" },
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
    printCmdRow(allocator, st, "status", "st", .info, "live node status, PQ suite & connected peers");
    printCmdRow(allocator, st, "top", "watch", .info, "interactive live mesh TUI with RTT sparklines");
    printCmdRow(allocator, st, "events", "logs", .info, "show or follow (-f) live daemon events");
    printCmdRow(allocator, st, "daemon", "serve", .info, "run PQ QUIC daemon (--userspace/--system/--ephemeral)");
    printCmdRow(allocator, st, "id", "", .info, "show local did:key, PQ pin & overlay IPs");
    printCmdRow(allocator, st, "doctor", "", .info, "check identity, PQ crypto, config, daemon & TUN");

    ui.printSection(allocator, "◈", "Mesh & Zero-Trust", .accent);
    printCmdRow(allocator, st, "invite", "inv", .accent, "mint PQ invite URI (--for 3d, --copy, --qr)");
    printCmdRow(allocator, st, "join", "", .accent, "join mesh (URI, stdin, or clipboard; --ephemeral)");
    printCmdRow(allocator, st, "peers", "ls", .accent, "list peers (-W wide, -w top) or `knot peer <name>`");
    printCmdRow(allocator, st, "ping", "", .accent, "continuous NAT-aware PQ QUIC latency probe");
    printCmdRow(allocator, st, "check", "", .accent, "one-shot reachability probe across all peers");
    printCmdRow(allocator, st, "acl", "", .accent, "inspect or test zero-trust capability rules");
    printCmdRow(allocator, st, "revoke", "kick", .accent, "permanently revoke a peer and gossip immediately");

    ui.printSection(allocator, "▸", "Fleet & Shell (SSH-over-QUIC)", .ok);
    printCmdRow(allocator, st, "ssh", "sh", .ok, "interactive PTY shell or exec over QUIC");
    printCmdRow(allocator, st, "run", "", .ok, "run a command across peers (--all / --tag)");
    printCmdRow(allocator, st, "cp", "", .ok, "fast file copy over multiplexed QUIC streams");
    printCmdRow(allocator, st, "facts", "", .ok, "gather remote OS, CPU & memory facts");

    ui.printSection(allocator, "⇄", "VPN & Tunnels", .warn);
    printCmdRow(allocator, st, "up / down", "", .warn, "toggle libvine L3 TUN overlay & MagicDNS");
    printCmdRow(allocator, st, "exit", "", .warn, "route default traffic through an exit node");
    printCmdRow(allocator, st, "tunnel", "tun", .warn, "L4 TCP & Unix domain socket forwards over QUIC");
    printCmdRow(allocator, st, "expose", "ex", .warn, "expose a local port or Unix socket to peers");
    printCmdRow(allocator, st, "proxy", "socks", .warn, "local SOCKS5 proxy tunneled over QUIC");

    ui.printSection(allocator, "⚡", "Pipes, Sharing & Config", .pink);
    printCmdRow(allocator, st, "nc", "netcat", .pink, "raw PQ stdin/stdout pipe (peer or rosterless -l)");
    printCmdRow(allocator, st, "share", "connect", .pink, "zero-roster PQ single-target port/socket/shell share");
    printCmdRow(allocator, st, "pipe", "", .pink, "open an authenticated Landlock QUIC tool pipe");
    printCmdRow(allocator, st, "sync", "", .pink, "run pipe sync tools across peers over QUIC");
    printCmdRow(allocator, st, "tools", "", .pink, "list registered QUIC pipe tools");
    printCmdRow(allocator, st, "config", "cfg", .pink, "show, check, init, or locate init.lua");
    printCmdRow(allocator, st, "lua-api", "", .pink, "print Lua client stub (knot.live)");
    printCmdRow(allocator, st, "completions", "", .pink, "generate bash, zsh, or fish completions");

    compat.writeStdout("\n");
    ui.printRule(allocator, 72);
    compat.printStdout(allocator, "  {s}{s}Quick start:{s}\n", .{ st.bold(), st.teal(), st.reset() });
    compat.printStdout(allocator, "    {s}knot nova{s}                    {s}# shorthand for `knot ssh nova`{s}\n", .{ st.info(), st.reset(), st.mute(), st.reset() });
    compat.printStdout(allocator, "    {s}knot top{s}                     {s}# interactive live mesh dashboard{s}\n", .{ st.ok(), st.reset(), st.mute(), st.reset() });
    compat.printStdout(allocator, "    {s}knot invite --for 3d --copy{s}  {s}# 3-day guest lease copied to clipboard{s}\n\n", .{ st.accent(), st.reset(), st.mute(), st.reset() });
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
    if (std.mem.eql(u8, shell, "oslo")) {
        compat.writeStdout(
            \\-- Dynamic peer-aware completions for oslo shell
            \\local function lines(cmd)
            \\  local h = io.popen(cmd .. " 2>/dev/null")
            \\  if not h then return {} end
            \\  local out = {}
            \\  for line in h:lines() do
            \\    if #line > 0 then table.insert(out, line) end
            \\  end
            \\  h:close()
            \\  return out
            \\end
            \\
            \\return {
            \\  cmd = "knot",
            \\  complete = function(words, idx)
            \\    if idx <= 2 then
            \\      local res = lines("knot _complete commands")
            \\      for _, p in ipairs(lines("knot _complete peers")) do table.insert(res, p) end
            \\      return res
            \\    end
            \\    local sub = words[2]
            \\    if sub == "ssh" or sub == "sh" or sub == "ping" or sub == "check" or sub == "revoke" or sub == "peer" or sub == "peers" or sub == "ls" or sub == "proxy" or sub == "socks" or sub == "facts" or sub == "run" or sub == "exit" or sub == "nc" or sub == "netcat" then
            \\      return lines("knot _complete peers")
            \\    elseif sub == "cp" or sub == "copy" then
            \\      return lines("knot _complete peers-colon")
            \\    elseif sub == "pipe" then
            \\      if idx == 3 then return lines("knot _complete peers") end
            \\      return lines("knot _complete tools")
            \\    elseif sub == "sync" then
            \\      return lines("knot _complete tools")
            \\    elseif sub == "tunnel" or sub == "tun" then
            \\      if idx == 3 then return { "list", "up" } end
            \\      return lines("knot _complete tunnels")
            \\    elseif sub == "config" or sub == "cfg" then
            \\      return { "show", "check", "init", "path" }
            \\    elseif sub == "acl" then
            \\      return { "list", "check" }
            \\    elseif sub == "completions" or sub == "comp" then
            \\      return { "oslo", "bash", "zsh", "fish" }
            \\    end
            \\    return {}
            \\  end,
            \\}
            \\
        );
        return;
    }
    if (std.mem.eql(u8, shell, "bash")) {
        compat.writeStdout(
            \\_knot_complete() {
            \\  local cur="${COMP_WORDS[COMP_CWORD]}"
            \\  local sub="${COMP_WORDS[1]}"
            \\  if [[ $COMP_CWORD -eq 1 ]]; then
            \\    local cmds="$(knot _complete commands 2>/dev/null) $(knot _complete peers 2>/dev/null)"
            \\    COMPREPLY=( $(compgen -W "$cmds" -- "$cur") )
            \\    return
            \\  fi
            \\  case "$sub" in
            \\    ssh|sh|ping|check|revoke|kick|peer|peers|ls|proxy|socks|facts|run|exit|nc|netcat)
            \\      COMPREPLY=( $(compgen -W "$(knot _complete peers 2>/dev/null)" -- "$cur") ) ;;
            \\    cp|copy)
            \\      COMPREPLY=( $(compgen -W "$(knot _complete peers-colon 2>/dev/null)" -- "$cur") ) ;;
            \\    pipe)
            \\      if [[ $COMP_CWORD -eq 2 ]]; then
            \\        COMPREPLY=( $(compgen -W "$(knot _complete peers 2>/dev/null)" -- "$cur") )
            \\      else
            \\        COMPREPLY=( $(compgen -W "$(knot _complete tools 2>/dev/null)" -- "$cur") )
            \\      fi ;;
            \\    sync) COMPREPLY=( $(compgen -W "$(knot _complete tools 2>/dev/null)" -- "$cur") ) ;;
            \\    config|cfg) COMPREPLY=( $(compgen -W "show check init path" -- "$cur") ) ;;
            \\    acl) COMPREPLY=( $(compgen -W "list check" -- "$cur") ) ;;
            \\    tunnel|tun)
            \\      if [[ $COMP_CWORD -eq 2 ]]; then
            \\        COMPREPLY=( $(compgen -W "list up" -- "$cur") )
            \\      else
            \\        COMPREPLY=( $(compgen -W "$(knot _complete tunnels 2>/dev/null)" -- "$cur") )
            \\      fi ;;
            \\    completions|comp) COMPREPLY=( $(compgen -W "oslo bash zsh fish" -- "$cur") ) ;;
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
            \\  if (( CURRENT == 2 )); then
            \\    local -a cmds peers
            \\    cmds=(${(f)"$(knot _complete commands 2>/dev/null)"})
            \\    peers=(${(f)"$(knot _complete peers 2>/dev/null)"})
            \\    _describe 'command' cmds
            \\    _describe 'peer' peers
            \\    return
            \\  fi
            \\  case "${words[2]}" in
            \\    ssh|sh|ping|check|revoke|peer|peers|ls|proxy|facts|run|exit|nc|netcat)
            \\      local -a peers=(${(f)"$(knot _complete peers 2>/dev/null)"})
            \\      _describe 'peer' peers ;;
            \\    pipe)
            \\      if (( CURRENT == 3 )); then
            \\        local -a peers=(${(f)"$(knot _complete peers 2>/dev/null)"})
            \\        _describe 'peer' peers
            \\      else
            \\        local -a tools=(${(f)"$(knot _complete tools 2>/dev/null)"})
            \\        _describe 'tool' tools
            \\      fi ;;
            \\    tunnel|tun)
            \\      local -a tuns=(list up ${(f)"$(knot _complete tunnels 2>/dev/null)"})
            \\      _describe 'tunnel' tuns ;;
            \\    completions|comp) _values 'shell' oslo bash zsh fish ;;
            \\  esac
            \\}
            \\compdef _knot knot
            \\
        );
        return;
    }
    if (std.mem.eql(u8, shell, "fish")) {
        compat.writeStdout(
            \\complete -c knot -f
            \\complete -c knot -n "__fish_use_subcommand" -a "(knot _complete commands 2>/dev/null)"
            \\complete -c knot -n "__fish_use_subcommand" -a "(knot _complete peers 2>/dev/null)" -d "Direct PQ SSH peer"
            \\complete -c knot -n "__fish_seen_subcommand_from ssh sh ping check revoke peer peers ls proxy facts run exit nc netcat" -a "(knot _complete peers 2>/dev/null)"
            \\complete -c knot -n "__fish_seen_subcommand_from cp copy" -a "(knot _complete peers-colon 2>/dev/null)"
            \\complete -c knot -n "__fish_seen_subcommand_from pipe sync" -a "(knot _complete tools 2>/dev/null)"
            \\complete -c knot -n "__fish_seen_subcommand_from tunnel tun" -a "list up (knot _complete tunnels 2>/dev/null)"
            \\complete -c knot -n "__fish_seen_subcommand_from config cfg" -a "show check init path"
            \\complete -c knot -n "__fish_seen_subcommand_from acl" -a "list check"
            \\complete -c knot -n "__fish_seen_subcommand_from completions comp" -a "oslo bash zsh fish"
            \\
        );
        return;
    }
    ui.printErr(allocator, "unsupported shell: {s}", .{shell});
    ui.printHintStderr(allocator, "supported shells: oslo, bash, zsh, fish", .{});
    std.process.exit(2);
}

test "help_cmd resolves aliases and suggests typos" {
    try std.testing.expectEqualStrings("status", resolveAlias("st"));
    try std.testing.expectEqualStrings("peers", resolveAlias("ls"));
    try std.testing.expectEqualStrings("ssh", resolveAlias("sh"));
    try std.testing.expectEqualStrings("ping", resolveAlias("ping"));
    try std.testing.expectEqualStrings("events", resolveAlias("logs"));
    try std.testing.expectEqualStrings("top", resolveAlias("watch"));
    try std.testing.expectEqualStrings("nc", resolveAlias("netcat"));
    try std.testing.expectEqualStrings("share", resolveAlias("connect"));
    try std.testing.expectEqualStrings("peers", suggestCommand("pears").?);
    try std.testing.expectEqualStrings("status", suggestCommand("stat").?);
    try std.testing.expectEqualStrings("doctor", suggestCommand("doctr").?);
}
