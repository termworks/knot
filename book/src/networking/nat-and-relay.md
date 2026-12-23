# NAT Traversal, STUN/ICE & Blind Relays

`knot` establishes direct peer-to-peer UDP QUIC connections across separate NATs automatically, falling back seamlessly to blind E2E-encrypted relaying when symmetric NATs or strict firewalls block direct UDP.

## Self-Hosted Relay Node (`--relay`)

Any machine with a public IPv4 address and UDP port `7443` open can act as a mesh relay:

```sh
knot n run --userspace --relay --listen 0.0.0.0:7443
```

A relay performs four jobs on the single UDP port `7443`:

1. **STUN Responder (`libdice`, RFC 5389)**: tells peers behind NAT their public reflexive `IP:port` (`srflx`) and detects NAT behavior (`cone-nat` vs `symmetric-nat`). Only `.relay` nodes answer unauthenticated public STUN probes.
2. **ICE Candidate Signaling (Stream `0x50`)**: forwards peer candidate descriptions (`ice_offer` / `ice_answer`) so two NATed peers punch UDP holes simultaneously. Relay `lookup` responses strip ICE `pwd`, peers drop unsolicited `ice_answer` signals without a recent `ice_offer`, and every ICE connectivity check & response requires valid `MESSAGE-INTEGRITY` HMACs and source-address matching.
3. **Blind E2E Relay Bridge (Stream `0x50`)**: when direct UDP punching cannot traverse a symmetric/CGNAT router, the relay splices raw encrypted UDP frames between the two peers (binding injected 1-RTT DCIDs to the tunnel's authenticated `peer_did`). Because peers still perform a full **X-Wing + ML-DSA-65** handshake and **AES-256-GCM** QUIC encryption end-to-end inside the bridge, the relay sees only opaque ciphertext.
4. **Blind NAT-to-NAT Join Rendezvous (UDP `0xD2` + Stream `0x50`)**: when two NATed machines want to pair with zero open ports, the inviter registers only the `SHA3-256` hash of its active invite token on its relay (`invite_ready`) and embeds `--relay host:7443` in the `knot-invite/4` URI. If direct UDP fails, the joiner automatically wraps its PQ handshake in `0xD2` rendezvous packets to the relay, which blinds-forwards them non-blockingly to the inviter's live `0x50` stream (bounded at 16 concurrent bridges, 30s TTL, per-IP rate limited).

> **Stream `0x50` Role Guard:** Peers only accept non-`e2e_intro` `0x50` incoming bridges from verified `.relay` peers (capped at `4` tunnels per peer), and accept `e2e_intro` tunnels only from active `.admin` peers in a mesh with non-empty `host_cap`. All outbound tunnel writes use non-blocking `streamWritableBytes` checks so a stalled peer can never block the event loop.

## Direct Upgrade, Multi-Relay Failover & Roaming Recovery

`knot` continuously optimizes paths in the background:

- **Automatic `relay → direct` upgrade**: every 30 seconds, peers currently using a `◐ relay` path re-attempt simultaneous `libdice` ICE hole-punching. The moment a direct UDP path succeeds, the session transparently switches to `● direct` (visible live in `knot n logs` and `knot m top`).
- **Multi-relay failover**: nodes prefer the lowest-RTT connected `.relay` peer and automatically fail over across backup `.relay` peers in `roster.lock` and `knot.relays` whenever the active relay drops.
- **LAN + WAN candidates**: `IceManager` gathers both local RFC 1918 interface candidates (giving `0–1ms` LAN direct connections between peers on the same Wi-Fi/switch) and public STUN reflexive candidates.
- **Sleep/wake & Wi-Fi roaming**: the daemon detects clock stalls (>5 s) and refreshes local network interfaces every 30 s, re-probing STUN and reconnecting relays automatically without restarting the daemon.
- **Dead-session reaping**: 5-second Stream 0 keepalive pings and a 25-second idle timeout cleanly reap stale half-open sessions when a peer drops offline.

## HTTP/3 Fallback (`libflux`)

For hostile networks where outbound UDP `7443` is blocked entirely, `knot` bundles `libflux` HTTP/3 WebTransport capsule framing (`knot.fallback.http3 = true`).

## NAT-Aware Latency Probing (`knot m ping`)

`knot m ping` routes through the live daemon's `"ping"` RPC first (triggering ICE punch or relay bridge if needed, then measuring real Stream 0 RTT):

```sh
# Continuous PQ QUIC ping with Ctrl+C min/avg/max summary
knot m ping nova

# Send 5 probes and exit with stats
knot m ping nova -c 5

# One-shot reachability & RTT probe across all active peers
knot m ping
```

Example output:

```text
◆ knot m ping [nova]  PQ QUIC latency probe
----------------------------------------------------------------
  ● seq=1    direct      6ms  82.170.120.92:7443
  ● seq=2    direct      7ms  82.170.120.92:7443
  ● seq=3    direct      6ms  82.170.120.92:7443

✓ nova: 3/3 ok · min/avg/max = 6/6/7ms
```
