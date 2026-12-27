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

pub const SubcommandDoc = struct {
    name: []const u8,
    summary: []const u8,
    usage: []const u8,
    options: []const OptionDoc,
    examples: []const ExampleDoc,
};

pub const GroupDoc = struct {
    key: []const u8,
    title: []const u8,
    icon: []const u8,
    kind: ui.BadgeKind,
    summary: []const u8,
    subcommands: []const SubcommandDoc,
};

pub const ALL_GROUPS = [_]GroupDoc{
    .{
        .key = "n",
        .title = "node",
        .icon = "◉",
        .kind = .info,
        .summary = "Local daemon, identity/status, diagnostics, logs & config",
        .subcommands = &.{
            .{
                .name = "run",
                .summary = "Run the PQ QUIC mesh daemon",
                .usage = "knot n run [--userspace|--system] [--ephemeral] [--join URI] [--tun] [--cidr CIDR] [--dns] [--relay] [--listen ADDR]",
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
                    .{ .flag = "--key-fd N", .desc = "Read encrypted node.key passphrase from file descriptor N" },
                    .{ .flag = "--config FILE", .desc = "Override init.lua path" },
                },
                .examples = &.{
                    .{ .cmd = "knot n run --userspace", .note = "start unprivileged local daemon" },
                    .{ .cmd = "knot n run --ephemeral --join 'knot://...'", .note = "zero-trace guest daemon in RAM" },
                    .{ .cmd = "knot n run --system --cidr 100.100.0.0/16", .note = "split-tunnel L3 TUN (no DNS changes)" },
                    .{ .cmd = "knot n run --relay --listen 0.0.0.0:7443", .note = "start blind relay node" },
                },
            },
            .{
                .name = "status",
                .summary = "Show local identity (did:key, PQ pin, overlay IP) & live daemon status",
                .usage = "knot n status [--json] [--system] [--config FILE]",
                .options = &.{
                    .{ .flag = "--json", .desc = "Emit machine-readable JSON" },
                    .{ .flag = "--system", .desc = "Query system daemon/identity" },
                    .{ .flag = "--config FILE", .desc = "Override init.lua path" },
                },
                .examples = &.{
                    .{ .cmd = "knot n status", .note = "show identity, PQ suite, NAT & live peers" },
                    .{ .cmd = "knot n status --json", .note = "JSON output (works online and offline)" },
                },
            },
            .{
                .name = "key",
                .summary = "Manage optional encryption at rest for node.key (Argon2id + AES-256-GCM)",
                .usage = "knot n key <status | encrypt | decrypt | passwd> [--key-fd N] [--json] [--system]",
                .options = &.{
                    .{ .flag = "status", .desc = "Show whether node.key is plaintext or knot-key/2 encrypted" },
                    .{ .flag = "encrypt", .desc = "Encrypt node.key in place with a passphrase (same DID)" },
                    .{ .flag = "decrypt", .desc = "Decrypt node.key back to 0600 plaintext" },
                    .{ .flag = "passwd", .desc = "Change passphrase on an encrypted node.key" },
                    .{ .flag = "--key-fd N", .desc = "Read passphrase from file descriptor N" },
                    .{ .flag = "--system", .desc = "Operate on system daemon key" },
                },
                .examples = &.{
                    .{ .cmd = "knot n key status", .note = "check whether node.key is encrypted" },
                    .{ .cmd = "knot n key encrypt", .note = "encrypt node.key with Argon2id + AES-256-GCM" },
                    .{ .cmd = "knot n run --key-fd 3 3<pass.txt", .note = "unlock encrypted key non-interactively" },
                },
            },
            .{
                .name = "cloak",
                .summary = "Generate or inspect pre-parser UDP cloak key (XChaCha20-Poly1305)",
                .usage = "knot n cloak [--init [--force]] [--show] [--raw] [--json] [--system]",
                .options = &.{
                    .{ .flag = "--init", .desc = "Generate and persist a 0600 cloak.key in state_dir" },
                    .{ .flag = "--force", .desc = "Overwrite an existing cloak.key when used with --init" },
                    .{ .flag = "--show", .desc = "Show active cloak key fingerprint (or raw key with --raw)" },
                    .{ .flag = "--raw", .desc = "Output raw 64-hex key without hints" },
                    .{ .flag = "--json", .desc = "Emit machine-readable JSON" },
                    .{ .flag = "--system", .desc = "Operate on system daemon cloak.key" },
                },
                .examples = &.{
                    .{ .cmd = "knot n cloak --init", .note = "create 0600 state_dir/cloak.key" },
                    .{ .cmd = "knot n cloak --show", .note = "verify active cloak fingerprint" },
                    .{ .cmd = "knot n cloak --show --raw", .note = "print raw 64-hex key for relay setup" },
                },
            },
            .{
                .name = "doctor",
                .summary = "Diagnose identity, PQ suite, roster, Lua config, daemon & /dev/net/tun",
                .usage = "knot n doctor [--system] [--config FILE]",
                .options = &.{
                    .{ .flag = "--system", .desc = "Inspect system paths and daemon" },
                    .{ .flag = "--config FILE", .desc = "Validate a specific init.lua" },
                },
                .examples = &.{
                    .{ .cmd = "knot n doctor", .note = "run full local health check" },
                },
            },
            .{
                .name = "logs",
                .summary = "View or follow live daemon mesh events (connects, joins, expiries)",
                .usage = "knot n logs [-f] [-n N] [--json] [--system]",
                .options = &.{
                    .{ .flag = "-f, --follow", .desc = "Stream new daemon events continuously" },
                    .{ .flag = "-n, --lines N", .desc = "Number of recent events to show (default 50)" },
                    .{ .flag = "--json", .desc = "Emit raw JSON" },
                },
                .examples = &.{
                    .{ .cmd = "knot n logs", .note = "show recent mesh events" },
                    .{ .cmd = "knot n logs -f", .note = "follow live daemon events" },
                },
            },
            .{
                .name = "config",
                .summary = "Manage init.lua, shell completions & cross-process Lua RPC stub",
                .usage = "knot n config <show | check | init [--force] | path | completions <shell> | lua-api>",
                .options = &.{
                    .{ .flag = "show", .desc = "Print effective node and plugin settings (default)" },
                    .{ .flag = "check", .desc = "Validate Lua configuration syntax and rules" },
                    .{ .flag = "init [--force]", .desc = "Write starter ~/.config/knot/init.lua" },
                    .{ .flag = "path", .desc = "Print resolved config file path" },
                    .{ .flag = "completions SHELL", .desc = "Generate dynamic completions (oslo, bash, zsh, fish)" },
                    .{ .flag = "lua-api", .desc = "Print embedded knot.lua cross-process RPC client stub" },
                },
                .examples = &.{
                    .{ .cmd = "knot n config init", .note = "scaffold starter init.lua" },
                    .{ .cmd = "knot n config check", .note = "validate Lua config" },
                    .{ .cmd = "knot n config completions oslo > ~/.config/oslo/completions/knot.lua", .note = "install oslo completions" },
                    .{ .cmd = "knot n config lua-api > knot.lua", .note = "export Lua RPC client stub" },
                },
            },
        },
    },
    .{
        .key = "m",
        .title = "mesh",
        .icon = "◈",
        .kind = .accent,
        .summary = "Peers, live TUI, invite/join/revoke, ping, facts & ACLs",
        .subcommands = &.{
            .{
                .name = "ls",
                .summary = "List mesh peers (and bridged peers) or inspect one peer's full detail card",
                .usage = "knot m ls [peer] [--net MESH] [-W] [--all] [--json] [--system]",
                .options = &.{
                    .{ .flag = "--net MESH", .desc = "Filter peers to a specific mesh alias or ID" },
                    .{ .flag = "-W, --wide", .desc = "Show endpoint, tags, uptime, and PQ pin columns" },
                    .{ .flag = "--all", .desc = "Include revoked and expired peers" },
                    .{ .flag = "--json", .desc = "Emit machine-readable JSON" },
                    .{ .flag = "--system", .desc = "Query system daemon/roster" },
                },
                .examples = &.{
                    .{ .cmd = "knot m ls", .note = "list active trusted and bridged peers across all meshes" },
                    .{ .cmd = "knot m ls --net core", .note = "list peers in mesh `core` only" },
                    .{ .cmd = "knot m ls nova", .note = "show full detail card for nova" },
                },
            },
            .{
                .name = "top",
                .summary = "Interactive live mesh TUI dashboard with RTT sparklines",
                .usage = "knot m top [--all] [--system]",
                .options = &.{
                    .{ .flag = "--all", .desc = "Include revoked and expired peers" },
                    .{ .flag = "--system", .desc = "Attach to system daemon" },
                },
                .examples = &.{
                    .{ .cmd = "knot m top", .note = "open live TUI (j/k select, Enter shell, p ping, q quit)" },
                },
            },
            .{
                .name = "invite",
                .summary = "Mint a signed one-time PQ invite URI (knot://...) for a new peer",
                .usage = "knot m invite [--name N] [--for DUR] [--role R] [--group CSV] [--allow CSV] [--relay HOST:PORT] [--ttl 15m] [--addr HOST:PORT]",
                .options = &.{
                    .{ .flag = "--name NAME", .desc = "Suggested peer name for the invitee" },
                    .{ .flag = "--for DUR", .desc = "Auto-expiring peer trust lease: 2h, 3d, 1w (default permanent)" },
                    .{ .flag = "--role ROLE", .desc = "peer, relay, or admin (default peer)" },
                    .{ .flag = "--group CSV", .desc = "Comma-separated groups/tags (e.g. servers,dev)" },
                    .{ .flag = "--allow CSV", .desc = "Capabilities granted (e.g. shell,cp,pipe:*)" },
                    .{ .flag = "--relay HOST:PORT", .desc = "Fallback relay address for NAT-to-NAT initial join" },
                    .{ .flag = "--ttl DUR", .desc = "Invite token validity: 15m, 2h, 1d (default 15m)" },
                    .{ .flag = "--addr HOST:PORT", .desc = "Override reachable UDP address (auto-detected)" },
                    .{ .flag = "-c, --copy", .desc = "Copy raw URI to clipboard" },
                    .{ .flag = "--qr", .desc = "Render scannable Unicode QR code in terminal" },
                    .{ .flag = "--raw", .desc = "Print only the raw URI (auto when piped)" },
                    .{ .flag = "--json", .desc = "Emit JSON with id and uri" },
                },
                .examples = &.{
                    .{ .cmd = "knot m invite --name srv1 --group servers --relay gate.example.com:7443", .note = "NAT-friendly server invite via relay" },
                    .{ .cmd = "knot m invite --name guest --for 3d --copy", .note = "3-day lease invite copied to clipboard" },
                },
            },
            .{
                .name = "join",
                .summary = "Join a mesh using a signed PQ invite URI (arg, stdin, or clipboard)",
                .usage = "knot m join [knot://...] [--ephemeral] [--tun] [--cidr CIDR] [--timeout MS]",
                .options = &.{
                    .{ .flag = "--ephemeral", .desc = "Zero-trace RAM-only guest session (writes nothing to disk)" },
                    .{ .flag = "--tun", .desc = "Enable knot0 TUN in --ephemeral mode" },
                    .{ .flag = "--cidr CIDR", .desc = "Overlay CIDR for --ephemeral --tun (default 100.100.0.0/16)" },
                    .{ .flag = "--timeout MS", .desc = "Handshake timeout in ms (default 5000)" },
                    .{ .flag = "--system", .desc = "Join using system daemon/roster" },
                },
                .examples = &.{
                    .{ .cmd = "knot m join --ephemeral", .note = "read invite from clipboard/stdin, zero disk trace" },
                    .{ .cmd = "knot m join 'knot://...'", .note = "enroll permanently with signed PQ invite" },
                },
            },
            .{
                .name = "relay",
                .summary = "Manage persistent blind relay endpoints in 0600 state_dir/relays.json",
                .usage = "knot m relay <ls | add <host:port> | rm <host:port>> [--json] [--system]",
                .options = &.{
                    .{ .flag = "ls", .desc = "List configured relays and live connection state (default)" },
                    .{ .flag = "add HOST:PORT", .desc = "Save relay to 0600 state_dir/relays.json and dial immediately" },
                    .{ .flag = "rm HOST:PORT", .desc = "Remove relay from state_dir/relays.json and daemon" },
                    .{ .flag = "--json", .desc = "Emit machine-readable JSON" },
                    .{ .flag = "--system", .desc = "Operate on system daemon relays" },
                },
                .examples = &.{
                    .{ .cmd = "knot m relay add 198.51.100.10:50345", .note = "persist relay outside ~/.config and dial now" },
                    .{ .cmd = "knot m relay ls", .note = "list relays and live connection state" },
                    .{ .cmd = "knot m relay rm 198.51.100.10:50345", .note = "remove a saved relay" },
                },
            },
            .{
                .name = "revoke",
                .summary = "Permanently revoke a peer and gossip the signed revocation mesh-wide",
                .usage = "knot m revoke <peer|did> [-y|--yes] [--system]",
                .options = &.{
                    .{ .flag = "-y, --yes", .desc = "Skip interactive confirmation prompt" },
                    .{ .flag = "--system", .desc = "Revoke via system daemon/roster" },
                },
                .examples = &.{
                    .{ .cmd = "knot m revoke old-laptop", .note = "confirm, disconnect & revoke peer" },
                    .{ .cmd = "knot m revoke old-laptop -y", .note = "non-interactive revocation" },
                },
            },
            .{
                .name = "allow",
                .summary = "Grant temporary or permanent directional access between peers/groups",
                .usage = "knot m allow <src> <dst> [--cap CSV] [--both] [--for DUR] [--system]",
                .options = &.{
                    .{ .flag = "--cap CSV", .desc = "Capabilities to allow (default shell,exec,cp)" },
                    .{ .flag = "--both", .desc = "Allow both directions (src <-> dst)" },
                    .{ .flag = "--for DUR", .desc = "Auto-expiring grant duration (e.g. 2h, 1d)" },
                },
                .examples = &.{
                    .{ .cmd = "knot m allow laptop my-pc --cap shell,cp --for 2h", .note = "allow laptop into my-pc for 2h" },
                    .{ .cmd = "knot m allow laptop my-pc --cap shell,cp", .note = "permanently allow laptop into my-pc" },
                },
            },
            .{
                .name = "deny",
                .summary = "Revoke a directional allow grant immediately across the mesh",
                .usage = "knot m deny <src> <dst> [--system]",
                .options = &.{
                    .{ .flag = "--system", .desc = "Update system daemon/roster" },
                },
                .examples = &.{
                    .{ .cmd = "knot m deny laptop my-pc", .note = "revoke allow:laptop->my-pc immediately" },
                },
            },
            .{
                .name = "policy",
                .summary = "Manage signed P2P directional policies (NetBird-style groups)",
                .usage = "knot m policy <ls | add <id> --from SEL --to SEL --allow CSV [--both] [--for DUR] | rm <id>>",
                .options = &.{
                    .{ .flag = "--from SEL", .desc = "Source selector (*, role:admin, group:<name>, peer:<did>, or peer name)" },
                    .{ .flag = "--to SEL", .desc = "Destination selector" },
                    .{ .flag = "--allow CSV", .desc = "Capabilities: shell, exec, cp, vpn, proxy, pipe:*, expose:<name>, *" },
                    .{ .flag = "--both", .desc = "Bidirectional policy (src <-> dst)" },
                    .{ .flag = "--for DUR", .desc = "Optional auto-expiration duration" },
                },
                .examples = &.{
                    .{ .cmd = "knot m policy add servers-net --from group:servers --to group:servers --both --allow vpn,proxy", .note = "allow servers to network with each other" },
                    .{ .cmd = "knot m policy ls", .note = "list active signed mesh policies" },
                },
            },
            .{
                .name = "group",
                .summary = "Inspect or update signed peer group memberships",
                .usage = "knot m group <ls | <peer> <set|add|rm> <groups>>",
                .options = &.{
                    .{ .flag = "ls", .desc = "List active peers and their groups" },
                    .{ .flag = "set|add|rm CSV", .desc = "Update signed groups for a peer (admin only)" },
                },
                .examples = &.{
                    .{ .cmd = "knot m group nova add servers,prod", .note = "add nova to servers and prod groups" },
                    .{ .cmd = "knot m group ls", .note = "list all peers and groups" },
                },
            },
            .{
                .name = "net",
                .summary = "Manage independent meshes owned or joined by this machine",
                .usage = "knot m net <ls | new <name> | rename <old> <new> | default <mesh> | leave <mesh> [--yes]>",
                .options = &.{
                    .{ .flag = "ls", .desc = "List all meshes, roles, peer counts, and local host_cap" },
                    .{ .flag = "new NAME", .desc = "Create a new owned mesh on this node" },
                    .{ .flag = "rename OLD NEW", .desc = "Rename a mesh's local alias" },
                    .{ .flag = "default MESH", .desc = "Set default mesh for invite/policy commands" },
                    .{ .flag = "leave MESH", .desc = "Leave a joined mesh and purge its local roster" },
                },
                .examples = &.{
                    .{ .cmd = "knot m net ls", .note = "show personal and joined meshes" },
                    .{ .cmd = "knot m net new lab", .note = "create a new owned mesh named `lab`" },
                    .{ .cmd = "knot m net leave work --yes", .note = "leave the `work` mesh" },
                },
            },
            .{
                .name = "cap",
                .summary = "Set local sovereign host_cap ceiling for a joined mesh",
                .usage = "knot m cap <mesh> <CSV | none | *> [--system]",
                .options = &.{
                    .{ .flag = "none", .desc = "Deny all inbound streams from this mesh (outbound-only)" },
                    .{ .flag = "*", .desc = "Allow any capability permitted by mesh policy & local ACL" },
                    .{ .flag = "CSV", .desc = "Cap inbound capabilities (e.g. cp,vpn,shell,exec,pipe:hexe)" },
                },
                .examples = &.{
                    .{ .cmd = "knot m cap core cp", .note = "restrict `core` mesh to file copy only" },
                    .{ .cmd = "knot m cap core none", .note = "make `core` mesh outbound-only" },
                },
            },
            .{
                .name = "bridge",
                .summary = "Opt-in invisible proxy chaining between two meshes this node belongs to",
                .usage = "knot m bridge <ls | add <id> --from MESH[:SEL] --to MESH[:SEL] --allow CSV [--mode hop|e2e] [--as ALIAS] [--for DUR] | rm <id>>",
                .options = &.{
                    .{ .flag = "--from MESH[:SEL]", .desc = "Upstream mesh and optional source selector (default *)" },
                    .{ .flag = "--to MESH[:SEL]", .desc = "Target mesh and optional target peer/group selector (default *)" },
                    .{ .flag = "--allow CSV", .desc = "Capabilities permitted across this bridge (e.g. shell,exec,cp)" },
                    .{ .flag = "--mode hop|e2e", .desc = "Bastion stream hop (default) or blind E2E tunnel (e2e)" },
                    .{ .flag = "--as ALIAS", .desc = "Override advertised alias for the bridged peer" },
                    .{ .flag = "--for DUR", .desc = "Optional auto-expiry duration (e.g. 2h, 1d)" },
                },
                .examples = &.{
                    .{ .cmd = "knot m bridge add b1 --from core:core --to self:bob --allow shell,exec,cp", .note = "expose bob to core via bastion hop" },
                    .{ .cmd = "knot m bridge add b2 --from core:core --to self:bob --allow shell,exec --mode e2e", .note = "expose bob via blind E2E tunnel" },
                    .{ .cmd = "knot m bridge rm b1", .note = "revoke bridge and cut off active streams immediately" },
                },
            },
            .{
                .name = "ping",
                .summary = "Probe all active peers (no arg) or continuous NAT-aware ping to <peer>",
                .usage = "knot m ping [peer] [-c N] [--timeout MS]",
                .options = &.{
                    .{ .flag = "-c, --count N", .desc = "Stop after N pings when targeting a single peer" },
                    .{ .flag = "--timeout MS", .desc = "Probe timeout per peer (default 2000)" },
                },
                .examples = &.{
                    .{ .cmd = "knot m ping", .note = "probe reachability & RTT across all peers" },
                    .{ .cmd = "knot m ping nova", .note = "continuous PQ QUIC ping to nova" },
                    .{ .cmd = "knot m ping nova -c 5", .note = "send 5 probes with min/avg/max summary" },
                },
            },
            .{
                .name = "facts",
                .summary = "Gather OS, kernel, CPU, RAM & uptime facts (no arg = all peers)",
                .usage = "knot m facts [peer...] [--tag TAG] [--timeout MS]",
                .options = &.{
                    .{ .flag = "--tag TAG", .desc = "Filter peers by roster tag" },
                    .{ .flag = "--timeout MS", .desc = "Per-peer timeout in ms (default 10000)" },
                },
                .examples = &.{
                    .{ .cmd = "knot m facts", .note = "parallel inventory table across all peers" },
                    .{ .cmd = "knot m facts nova", .note = "hardware/OS facts for nova" },
                },
            },
            .{
                .name = "acl",
                .summary = "List zero-trust ACL rules or evaluate peer capability authorization",
                .usage = "knot m acl [ls | check <peer> <capability>]",
                .options = &.{
                    .{ .flag = "ls", .desc = "Show all ACL rules loaded from init.lua (default)" },
                    .{ .flag = "check PEER CAP", .desc = "Evaluate ALLOW/DENY for a peer capability" },
                },
                .examples = &.{
                    .{ .cmd = "knot m acl ls", .note = "list loaded ACL rules" },
                    .{ .cmd = "knot m acl check nova shell", .note = "verify whether nova can open a shell" },
                },
            },
        },
    },
    .{
        .key = "w",
        .title = "wire",
        .icon = "⇄",
        .kind = .warn,
        .summary = "Persistent network plumbing: L3 VPN, L4 TCP/Unix tunnels & SOCKS5",
        .subcommands = &.{
            .{
                .name = "vpn",
                .summary = "Control split-tunnel knot0 L3 TUN overlay and exit-node routing",
                .usage = "knot w vpn <up | down | exit <peer | off>> [--system]",
                .options = &.{
                    .{ .flag = "up", .desc = "Bring knot0 L3 overlay up" },
                    .{ .flag = "down", .desc = "Bring knot0 L3 overlay down" },
                    .{ .flag = "exit PEER|off", .desc = "Route default traffic via PEER or restore split-tunnel" },
                },
                .examples = &.{
                    .{ .cmd = "knot w vpn up", .note = "enable knot0 L3 overlay" },
                    .{ .cmd = "knot w vpn exit nova", .note = "route default traffic through nova" },
                    .{ .cmd = "knot w vpn exit off", .note = "restore direct split-tunnel routing" },
                },
            },
            .{
                .name = "tun",
                .summary = "List, open (forward or --reverse), or generate Lua expose rules for L4 TCP & Unix forwards",
                .usage = "knot w tun <ls | up [--reverse] <name | peer spec> | expose <port|unix:path> --as NAME>",
                .options = &.{
                    .{ .flag = "ls", .desc = "List named tunnels configured in init.lua" },
                    .{ .flag = "up NAME", .desc = "Start a named tunnel from init.lua" },
                    .{ .flag = "up PEER SPEC", .desc = "Forward TCP or unix:/path.sock (5432, 8080:3000, unix:/a:unix:/b)" },
                    .{ .flag = "--reverse, -R", .desc = "Reverse-forward: bind on PEER and tunnel back to local target" },
                    .{ .flag = "expose TARGET", .desc = "Print init.lua knot.expose[...] snippet (--as NAME --allow TAG)" },
                },
                .examples = &.{
                    .{ .cmd = "knot w tun up nova 5432", .note = "forward 127.0.0.1:5432 -> nova:5432" },
                    .{ .cmd = "knot w tun up --reverse nova 8080:3000", .note = "bind nova:8080 -> local :3000" },
                    .{ .cmd = "knot w tun up nova unix:/tmp/hexe.sock:unix:/run/user/1000/hexe/daemon.sock", .note = "Unix-to-Unix socket tunnel" },
                    .{ .cmd = "knot w tun expose unix:/run/app.sock --as app", .note = "generate Lua expose snippet" },
                },
            },
            .{
                .name = "proxy",
                .summary = "Start a local SOCKS5 proxy tunneled over QUIC via a peer",
                .usage = "knot w proxy <peer> [port|addr]  |  knot w proxy --via <peer> [--socks5 127.0.0.1:1080]",
                .options = &.{
                    .{ .flag = "--via PEER", .desc = "Target peer to proxy traffic through" },
                    .{ .flag = "--socks5 ADDR", .desc = "Local bind address (default 127.0.0.1:1080)" },
                },
                .examples = &.{
                    .{ .cmd = "knot w proxy nova", .note = "open SOCKS5 on 127.0.0.1:1080 via nova" },
                    .{ .cmd = "knot w proxy nova 9050", .note = "open SOCKS5 on 127.0.0.1:9050 via nova" },
                },
            },
        },
    },
    .{
        .key = "p",
        .title = "pipe",
        .icon = "⚡",
        .kind = .pink,
        .summary = "Pure byte pipes, file copy, raw PQ netcat & zero-roster sharing",
        .subcommands = &.{
            .{
                .name = "open",
                .summary = "Open an authenticated, Landlock-sandboxed QUIC byte pipe to a registered tool",
                .usage = "knot p open <peer> <tool> [--stdio] [--timeout MS] [-- ARGS...]",
                .options = &.{
                    .{ .flag = "--stdio", .desc = "Bridge current stdin/stdout directly to the QUIC pipe" },
                    .{ .flag = "--timeout MS", .desc = "Handshake timeout in ms (default 30000)" },
                },
                .examples = &.{
                    .{ .cmd = "knot p open nova hexe --stdio", .note = "bridge raw stdio to remote registered tool" },
                },
            },
            .{
                .name = "ls",
                .summary = "List registered QUIC pipe tools and Landlock policies from init.lua",
                .usage = "knot p ls [--config FILE]",
                .options = &.{
                    .{ .flag = "--config FILE", .desc = "Override init.lua path" },
                },
                .examples = &.{
                    .{ .cmd = "knot p ls", .note = "show pipe transports, sandboxing, and commands" },
                },
            },
            .{
                .name = "cp",
                .summary = "Stream multi-GB files, recursive directories (-r), or stdin/stdout (-) over QUIC",
                .usage = "knot p cp [-r] [-u|--update] <local|-> <peer:remote>  |  knot p cp [-r] [-u] <peer:remote> <local|->",
                .options = &.{
                    .{ .flag = "-r, --recursive", .desc = "Recursively copy directories with file counter" },
                    .{ .flag = "-u, --update", .desc = "Skip unchanged files matching remote size and mtime" },
                    .{ .flag = "--timeout MS", .desc = "Transfer timeout in ms (default 30000)" },
                },
                .examples = &.{
                    .{ .cmd = "knot p cp ./app.bin nova:/tmp/app.bin", .note = "stream file with live progress bar + ETA" },
                    .{ .cmd = "knot p cp -r --update ./dist nova:/srv/dist", .note = "incremental directory push" },
                    .{ .cmd = "cat dump.sql | knot p cp - nova:/tmp/dump.sql", .note = "stream stdin to remote file" },
                },
            },
            .{
                .name = "nc",
                .summary = "Raw binary stdin/stdout PQ QUIC pipe (mesh peer or rosterless 1-to-1)",
                .usage = "knot p nc <peer> <port|host:port|unix:/path>  |  knot p nc -l [--qr] [-c]  |  knot p nc <knot-share://...>",
                .options = &.{
                    .{ .flag = "-l", .desc = "Listen in rosterless 1-to-1 mode and print URI to stderr" },
                    .{ .flag = "--bind ADDR", .desc = "UDP bind address for -l mode (default 0.0.0.0:0)" },
                    .{ .flag = "--addr HOST:PORT", .desc = "Override advertised reachable address for -l mode" },
                    .{ .flag = "--for DUR", .desc = "Token validity for -l mode (default 15m)" },
                    .{ .flag = "-c, --copy", .desc = "Copy share URI to clipboard in -l mode" },
                    .{ .flag = "--qr", .desc = "Print QR code to stderr in -l mode" },
                    .{ .flag = "--raw", .desc = "Emit only the raw URI to stderr in -l mode" },
                    .{ .flag = "--timeout MS", .desc = "Dial timeout in ms (default 10000)" },
                },
                .examples = &.{
                    .{ .cmd = "knot p nc nova 5432", .note = "raw PQ byte pipe to nova:5432" },
                    .{ .cmd = "knot p nc nova unix:/run/user/1000/hexe/daemon.sock", .note = "pipe stdio to remote Unix socket" },
                    .{ .cmd = "tar czf - ./dir | knot p nc -l --qr", .note = "rosterless 1-to-1 PQ stream sender" },
                    .{ .cmd = "knot p nc 'knot-share://...' | tar xzf -", .note = "receive rosterless stream without mesh" },
                },
            },
            .{
                .name = "share",
                .summary = "Zero-roster single-target PQ sharing for a port, Unix socket, or shell",
                .usage = "knot p share serve <port|unix:path|--sh> [--for 1h] [--once] [--qr] [-c]  |  knot p share connect [uri] [bind]",
                .options = &.{
                    .{ .flag = "serve TARGET", .desc = "Host zero-roster share for a port, unix:/path.sock, or --sh" },
                    .{ .flag = "connect [URI]", .desc = "Connect as guest (optional local bind port/unix socket or --stdio)" },
                    .{ .flag = "--sh", .desc = "Share an interactive shell (with `serve`)" },
                    .{ .flag = "--cd DIR", .desc = "Lock shared shell working directory (with `--sh`)" },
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
                    .{ .cmd = "knot p share serve 3000 --for 2h --qr", .note = "share only local :3000 without roster" },
                    .{ .cmd = "knot p share serve unix:/tmp/app.sock --for 30m", .note = "share a single local Unix socket" },
                    .{ .cmd = "knot p share serve --sh --once --for 15m", .note = "one-shot zero-roster shell session" },
                    .{ .cmd = "knot p share connect 'knot-share://...' 8080", .note = "guest binds shared service on :8080" },
                },
            },
        },
    },
};

pub fn findGroup(key: []const u8) ?*const GroupDoc {
    for (&ALL_GROUPS) |*g| {
        if (std.mem.eql(u8, g.key, key)) return g;
    }
    return null;
}

pub fn findSubcommand(group: *const GroupDoc, name: []const u8) ?*const SubcommandDoc {
    for (group.subcommands) |*sc| {
        if (std.mem.eql(u8, sc.name, name)) return sc;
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

pub fn suggestSubcommand(group: *const GroupDoc, input: []const u8) ?[]const u8 {
    var best_name: ?[]const u8 = null;
    var best_dist: usize = 4;
    for (group.subcommands) |sc| {
        if (input.len >= 2 and std.mem.startsWith(u8, sc.name, input)) return sc.name;
        const d = editDistance(input, sc.name);
        if (d < best_dist) {
            best_dist = d;
            best_name = sc.name;
        }
    }
    return best_name;
}

pub fn movedCommandHint(old_cmd: []const u8) ?[]const u8 {
    const map = [_]struct { old: []const u8, hint: []const u8 }{
        .{ .old = "daemon", .hint = "knot n run" },
        .{ .old = "serve", .hint = "knot n run" },
        .{ .old = "status", .hint = "knot n status" },
        .{ .old = "id", .hint = "knot n status" },
        .{ .old = "whoami", .hint = "knot n status" },
        .{ .old = "doctor", .hint = "knot n doctor" },
        .{ .old = "events", .hint = "knot n logs" },
        .{ .old = "logs", .hint = "knot n logs" },
        .{ .old = "config", .hint = "knot n config" },
        .{ .old = "completions", .hint = "knot n config completions" },
        .{ .old = "lua-api", .hint = "knot n config lua-api" },
        .{ .old = "peers", .hint = "knot m ls" },
        .{ .old = "ls", .hint = "knot m ls" },
        .{ .old = "peer", .hint = "knot m ls <peer>" },
        .{ .old = "top", .hint = "knot m top" },
        .{ .old = "invite", .hint = "knot m invite" },
        .{ .old = "join", .hint = "knot m join" },
        .{ .old = "revoke", .hint = "knot m revoke" },
        .{ .old = "ping", .hint = "knot m ping" },
        .{ .old = "check", .hint = "knot m ping" },
        .{ .old = "facts", .hint = "knot m facts" },
        .{ .old = "acl", .hint = "knot m acl" },
        .{ .old = "ssh", .hint = "knot <peer> [-- <cmd...>]" },
        .{ .old = "sh", .hint = "knot <peer> [-- <cmd...>]" },
        .{ .old = "run", .hint = "knot -- <cmd...>" },
        .{ .old = "up", .hint = "knot w vpn up" },
        .{ .old = "down", .hint = "knot w vpn down" },
        .{ .old = "exit", .hint = "knot w vpn exit <peer|off>" },
        .{ .old = "tunnel", .hint = "knot w tun" },
        .{ .old = "tun", .hint = "knot w tun" },
        .{ .old = "expose", .hint = "knot w tun expose" },
        .{ .old = "proxy", .hint = "knot w proxy" },
        .{ .old = "socks", .hint = "knot w proxy" },
        .{ .old = "pipe", .hint = "knot p open <peer> <tool>" },
        .{ .old = "tools", .hint = "knot p ls" },
        .{ .old = "cp", .hint = "knot p cp" },
        .{ .old = "nc", .hint = "knot p nc" },
        .{ .old = "share", .hint = "knot p share <serve|connect>" },
    };
    for (map) |entry| {
        if (std.mem.eql(u8, entry.old, old_cmd)) return entry.hint;
    }
    return null;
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

pub fn printOverview(allocator: std.mem.Allocator) void {
    const st = ui.Style.init();
    ui.printBanner(allocator, "knot", build_options.version, "pure-QUIC zero-trust mesh & byte-pipe broker");

    compat.printStdout(allocator, "  {s}usage{s}  {s}knot{s} {s}<peer>{s} {s}[-- <cmd...>]{s}   {s}# interactive shell or remote exec{s}\n", .{
        st.mute(), st.reset(), st.bold(), st.reset(), st.ok(), st.reset(), st.mute(), st.reset(), st.mute(), st.reset(),
    });
    compat.printStdout(allocator, "         {s}knot{s} {s}[--tag TAG] [-1] -- <cmd...>{s}   {s}# parallel exec across all peers{s}\n", .{
        st.bold(), st.reset(), st.ok(), st.reset(), st.mute(), st.reset(),
    });
    compat.printStdout(allocator, "         {s}knot{s} {s}<n|m|w|p>{s} {s}<subcmd> [args]{s}\n\n", .{
        st.bold(), st.reset(), st.accent(), st.reset(), st.mute(), st.reset(),
    });

    const sep = " · ";
    for (ALL_GROUPS) |g| {
        var subs_buf: [160]u8 = undefined;
        var pos: usize = 0;
        for (g.subcommands, 0..) |sc, i| {
            if (i > 0 and pos + sep.len <= subs_buf.len) {
                @memcpy(subs_buf[pos .. pos + sep.len], sep);
                pos += sep.len;
            }
            if (pos + sc.name.len <= subs_buf.len) {
                @memcpy(subs_buf[pos .. pos + sc.name.len], sc.name);
                pos += sc.name.len;
            }
        }
        const label = std.fmt.allocPrint(allocator, "{s}{s} {s}{s} {s}({s}){s}", .{
            st.kindFg(g.kind), g.icon, st.bold(), g.key, st.mute(), g.title, st.reset(),
        }) catch continue;
        defer allocator.free(label);
        const padded = ui.padRight(allocator, label, 16) catch continue;
        defer allocator.free(padded);

        compat.printStdout(allocator, "  {s} {s}\n", .{ padded, g.summary });
        compat.printStdout(allocator, "                   {s}{s}{s}\n", .{ st.mute(), subs_buf[0..pos], st.reset() });
    }

    compat.writeStdout("\n");
    ui.printRule(allocator, 72);
    compat.printStdout(allocator, "  {s}{s}Quick start:{s}\n", .{ st.bold(), st.teal(), st.reset() });
    compat.printStdout(allocator, "    {s}knot nova{s}                      {s}# roaming PQ shell (OSC & pixel passthrough){s}\n", .{ st.ok(), st.reset(), st.mute(), st.reset() });
    compat.printStdout(allocator, "    {s}knot nova --resume{s}             {s}# reattach detached PTY with lossless replay{s}\n", .{ st.ok(), st.reset(), st.mute(), st.reset() });
    compat.printStdout(allocator, "    {s}knot nova --forward 5432 --expose 3000{s} {s}# session-bound forwards{s}\n", .{ st.ok(), st.reset(), st.mute(), st.reset() });
    compat.printStdout(allocator, "    {s}knot nova -- uname -sm{s}         {s}# live-streaming exec + stdin + signals{s}\n", .{ st.ok(), st.reset(), st.mute(), st.reset() });
    compat.printStdout(allocator, "    {s}knot -1 -- uname -sm{s}           {s}# run in parallel across all peers{s}\n", .{ st.ok(), st.reset(), st.mute(), st.reset() });
    compat.printStdout(allocator, "    {s}knot m top{s}                     {s}# interactive live mesh TUI{s}\n", .{ st.accent(), st.reset(), st.mute(), st.reset() });
    compat.printStdout(allocator, "    {s}knot p share serve 3000 --qr{s}   {s}# zero-roster single-target PQ share{s}\n\n", .{ st.pink(), st.reset(), st.mute(), st.reset() });
    compat.printStdout(allocator, "  {s}knot <n|m|w|p> -h  ·  knot <n|m|w|p> <subcmd> -h  ·  --no-color  ·  -V{s}\n\n", .{ st.mute(), st.reset() });
}

pub fn printGroupHelp(allocator: std.mem.Allocator, group: *const GroupDoc) void {
    const st = ui.Style.init();
    var title_buf: [32]u8 = undefined;
    const heading = std.fmt.bufPrint(&title_buf, "knot {s}", .{group.key}) catch group.key;
    compat.writeStdout("\n");
    ui.printHeadingBadge(allocator, heading, group.title, group.kind, group.summary);
    ui.printRule(allocator, 72);
    compat.printStdout(allocator, "  {s}usage{s}  {s}knot {s} <subcommand> [args] [options]{s}\n\n", .{
        st.mute(), st.reset(), st.kindFg(group.kind), group.key, st.reset(),
    });
    for (group.subcommands) |sc| {
        const name_c = std.fmt.allocPrint(allocator, "{s}{s}{s}{s}", .{
            st.kindFg(group.kind), st.bold(), sc.name, st.reset(),
        }) catch continue;
        defer allocator.free(name_c);
        const padded = ui.padRight(allocator, name_c, 14) catch continue;
        defer allocator.free(padded);
        compat.printStdout(allocator, "  {s} {s}\n", .{ padded, sc.summary });
    }
    compat.printStdout(allocator, "\n  {s}run `knot {s} <subcommand> -h` for options and examples{s}\n\n", .{
        st.mute(), group.key, st.reset(),
    });
}

pub fn printSubcommandHelp(allocator: std.mem.Allocator, group: *const GroupDoc, doc: *const SubcommandDoc) void {
    const st = ui.Style.init();
    var title_buf: [64]u8 = undefined;
    const heading = std.fmt.bufPrint(&title_buf, "knot {s} {s}", .{ group.key, doc.name }) catch doc.name;
    compat.writeStdout("\n");
    ui.printHeadingBadge(allocator, heading, group.title, group.kind, doc.summary);
    ui.printRule(allocator, 72);

    compat.printStdout(allocator, "  {s}usage{s}    {s}{s}{s}\n", .{
        st.mute(), st.reset(), st.kindFg(group.kind), doc.usage, st.reset(),
    });

    if (doc.options.len > 0) {
        compat.printStdout(allocator, "\n  {s}{s}Options:{s}\n", .{ st.bold(), st.bright(), st.reset() });
        for (doc.options) |opt| {
            const flag_colored = ui.paint(allocator, st, st.kindFg(group.kind), opt.flag) catch continue;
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
            const padded = ui.padRight(allocator, ex_colored, 44) catch continue;
            defer allocator.free(padded);
            compat.printStdout(allocator, "    {s} {s}# {s}{s}\n", .{ padded, st.mute(), ex.note, st.reset() });
        }
    }
    compat.writeStdout("\n");
}

pub fn handleCompletions(allocator: std.mem.Allocator, args: []const []const u8) void {
    if (args.len == 0 or hasHelpFlag(args)) {
        if (findGroup("n")) |g| {
            if (findSubcommand(g, "config")) |sc| {
                printSubcommandHelp(allocator, g, sc);
                return;
            }
        }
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
            \\      local res = { "n", "m", "w", "p" }
            \\      for _, p in ipairs(lines("knot _complete peers")) do table.insert(res, p) end
            \\      return res
            \\    end
            \\    local g = words[2]
            \\    if idx == 3 then
            \\      if g == "n" or g == "m" or g == "w" or g == "p" then
            \\        return lines("knot _complete subcommands " .. g)
            \\      end
            \\      return {}
            \\    end
            \\    local sub = words[3]
            \\    if g == "n" and sub == "config" then
            \\      if idx == 4 then return { "show", "check", "init", "path", "completions", "lua-api" } end
            \\      if words[4] == "completions" then return { "oslo", "bash", "zsh", "fish" } end
            \\    elseif g == "m" then
            \\      if sub == "acl" and idx == 4 then return { "ls", "check" } end
            \\      if sub == "ls" or sub == "revoke" or sub == "ping" or sub == "facts" or sub == "acl" then
            \\        return lines("knot _complete peers")
            \\      end
            \\    elseif g == "w" then
            \\      if sub == "vpn" then
            \\        if idx == 4 then return { "up", "down", "exit" } end
            \\        if words[4] == "exit" then return lines("knot _complete peers") end
            \\      elseif sub == "tun" then
            \\        if idx == 4 then return { "ls", "up", "expose" } end
            \\        return lines("knot _complete tunnels")
            \\      elseif sub == "proxy" then
            \\        return lines("knot _complete peers")
            \\      end
            \\    elseif g == "p" then
            \\      if sub == "open" then
            \\        if idx == 4 then return lines("knot _complete peers") end
            \\        return lines("knot _complete tools")
            \\      elseif sub == "cp" then
            \\        return lines("knot _complete peers-colon")
            \\      elseif sub == "nc" then
            \\        return lines("knot _complete peers")
            \\      elseif sub == "share" and idx == 4 then
            \\        return { "serve", "connect" }
            \\      end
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
            \\  local g="${COMP_WORDS[1]}"
            \\  local sub="${COMP_WORDS[2]}"
            \\  if [[ $COMP_CWORD -eq 1 ]]; then
            \\    local top="n m w p $(knot _complete peers 2>/dev/null)"
            \\    COMPREPLY=( $(compgen -W "$top" -- "$cur") )
            \\    return
            \\  fi
            \\  if [[ $COMP_CWORD -eq 2 ]]; then
            \\    case "$g" in
            \\      n|m|w|p) COMPREPLY=( $(compgen -W "$(knot _complete subcommands "$g" 2>/dev/null)" -- "$cur") ) ;;
            \\    esac
            \\    return
            \\  fi
            \\  case "$g:$sub" in
            \\    n:config)
            \\      if [[ $COMP_CWORD -eq 3 ]]; then
            \\        COMPREPLY=( $(compgen -W "show check init path completions lua-api" -- "$cur") )
            \\      elif [[ "${COMP_WORDS[3]}" == "completions" ]]; then
            \\        COMPREPLY=( $(compgen -W "oslo bash zsh fish" -- "$cur") )
            \\      fi ;;
            \\    m:ls|m:revoke|m:ping|m:facts|w:proxy|p:nc)
            \\      COMPREPLY=( $(compgen -W "$(knot _complete peers 2>/dev/null)" -- "$cur") ) ;;
            \\    m:acl)
            \\      if [[ $COMP_CWORD -eq 3 ]]; then
            \\        COMPREPLY=( $(compgen -W "ls check" -- "$cur") )
            \\      else
            \\        COMPREPLY=( $(compgen -W "$(knot _complete peers 2>/dev/null)" -- "$cur") )
            \\      fi ;;
            \\    w:vpn)
            \\      if [[ $COMP_CWORD -eq 3 ]]; then
            \\        COMPREPLY=( $(compgen -W "up down exit" -- "$cur") )
            \\      else
            \\        COMPREPLY=( $(compgen -W "off $(knot _complete peers 2>/dev/null)" -- "$cur") )
            \\      fi ;;
            \\    w:tun)
            \\      if [[ $COMP_CWORD -eq 3 ]]; then
            \\        COMPREPLY=( $(compgen -W "ls up expose" -- "$cur") )
            \\      else
            \\        COMPREPLY=( $(compgen -W "$(knot _complete tunnels 2>/dev/null)" -- "$cur") )
            \\      fi ;;
            \\    p:open)
            \\      if [[ $COMP_CWORD -eq 3 ]]; then
            \\        COMPREPLY=( $(compgen -W "$(knot _complete peers 2>/dev/null)" -- "$cur") )
            \\      else
            \\        COMPREPLY=( $(compgen -W "$(knot _complete tools 2>/dev/null)" -- "$cur") )
            \\      fi ;;
            \\    p:cp)
            \\      COMPREPLY=( $(compgen -W "$(knot _complete peers-colon 2>/dev/null)" -- "$cur") ) ;;
            \\    p:share)
            \\      if [[ $COMP_CWORD -eq 3 ]]; then
            \\        COMPREPLY=( $(compgen -W "serve connect" -- "$cur") )
            \\      fi ;;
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
            \\    local -a groups peers
            \\    groups=('n:node daemon, status, logs, config' 'm:mesh peers, top, invite, join, ping, facts, acl' 'w:wire vpn, tun, proxy' 'p:pipe open, ls, cp, nc, share')
            \\    peers=(${(f)"$(knot _complete peers 2>/dev/null)"})
            \\    _describe 'group' groups
            \\    _describe 'peer' peers
            \\    return
            \\  fi
            \\  if (( CURRENT == 3 )); then
            \\    case "${words[2]}" in
            \\      n|m|w|p)
            \\        local -a subs=(${(f)"$(knot _complete subcommands "${words[2]}" 2>/dev/null)"})
            \\        _describe 'subcommand' subs ;;
            \\    esac
            \\    return
            \\  fi
            \\  case "${words[2]}:${words[3]}" in
            \\    n:config) _values 'config' show check init path completions lua-api ;;
            \\    m:ls|m:revoke|m:ping|m:facts|w:proxy|p:nc)
            \\      local -a peers=(${(f)"$(knot _complete peers 2>/dev/null)"})
            \\      _describe 'peer' peers ;;
            \\    m:acl) _values 'acl' ls check ;;
            \\    w:vpn) _values 'vpn' up down exit ;;
            \\    w:tun)
            \\      local -a tuns=(ls up expose ${(f)"$(knot _complete tunnels 2>/dev/null)"})
            \\      _describe 'tun' tuns ;;
            \\    p:open)
            \\      if (( CURRENT == 4 )); then
            \\        local -a peers=(${(f)"$(knot _complete peers 2>/dev/null)"})
            \\        _describe 'peer' peers
            \\      else
            \\        local -a tools=(${(f)"$(knot _complete tools 2>/dev/null)"})
            \\        _describe 'tool' tools
            \\      fi ;;
            \\    p:share) _values 'share' serve connect ;;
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
            \\complete -c knot -n "__fish_use_subcommand" -a "n" -d "Node daemon, status, doctor, logs, config"
            \\complete -c knot -n "__fish_use_subcommand" -a "m" -d "Mesh peers, top, invite, join, ping, facts, acl"
            \\complete -c knot -n "__fish_use_subcommand" -a "w" -d "Wire vpn, tun, proxy"
            \\complete -c knot -n "__fish_use_subcommand" -a "p" -d "Pipe open, ls, cp, nc, share"
            \\complete -c knot -n "__fish_use_subcommand" -a "(knot _complete peers 2>/dev/null)" -d "Direct PQ shell peer"
            \\complete -c knot -n "__fish_seen_subcommand_from n" -a "(knot _complete subcommands n 2>/dev/null)"
            \\complete -c knot -n "__fish_seen_subcommand_from m" -a "(knot _complete subcommands m 2>/dev/null)"
            \\complete -c knot -n "__fish_seen_subcommand_from w" -a "(knot _complete subcommands w 2>/dev/null)"
            \\complete -c knot -n "__fish_seen_subcommand_from p" -a "(knot _complete subcommands p 2>/dev/null)"
            \\
        );
        return;
    }
    ui.printErr(allocator, "unsupported shell: {s}", .{shell});
    ui.printHintStderr(allocator, "supported shells: oslo, bash, zsh, fish", .{});
    std.process.exit(2);
}

test "help_cmd resolves 4 single-letter pillars, subcommands, suggestions, and migration hints" {
    const g_n = findGroup("n").?;
    try std.testing.expectEqualStrings("node", g_n.title);
    try std.testing.expect(findGroup("node") == null);
    try std.testing.expect(findGroup("mesh") == null);
    try std.testing.expect(findSubcommand(g_n, "run") != null);
    try std.testing.expect(findSubcommand(g_n, "status") != null);

    const g_m = findGroup("m").?;
    try std.testing.expectEqualStrings("invite", suggestSubcommand(g_m, "invt").?);
    try std.testing.expect(findSubcommand(g_m, "facts") != null);

    const g_p = findGroup("p").?;
    try std.testing.expect(findSubcommand(g_p, "sync") == null);
    try std.testing.expect(findSubcommand(g_p, "cp") != null);
    try std.testing.expect(findSubcommand(g_p, "nc") != null);
    try std.testing.expect(findSubcommand(g_p, "share") != null);

    try std.testing.expectEqualStrings("knot m invite", movedCommandHint("invite").?);
    try std.testing.expectEqualStrings("knot w vpn up", movedCommandHint("up").?);
}
