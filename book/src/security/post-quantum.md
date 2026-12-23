# Hybrid Post-Quantum Cryptography

Every cryptographic surface in `knot` uses **Hybrid Post-Quantum** algorithms from Zig 0.17.1's native `std.crypto` (zero external C/OpenSSL dependencies). Security holds even if either the classical elliptic-curve assumption or the post-quantum lattice assumption were ever broken.

## Cipher Suite Summary

```text
X-Wing (ML-KEM-768+X25519) + ML-DSA-65+Ed25519 + AES-256-GCM + SHA3-256
```

| Layer | Algorithm | Standard | Quantum Security |
|---|---|---|---|
| **Key Exchange (1-RTT)** | **X-Wing (`MlKem768X25519`)** | NIST FIPS 203 + IETF CFRG X-Wing | NIST Level 3 + classical X25519, ephemeral per session (PQ forward secrecy) |
| **Identity & Signatures** | **ML-DSA-65 + Ed25519** | NIST FIPS 204 (Category 3) + RFC 8032 | 192-bit PQ + classical Ed25519 dual verification |
| **QUIC Data Plane (AEAD)** | **AES-256-GCM** | NIST SP 800-38D | 256-bit keys (NIST Level 5 against Grover's algorithm) |
| **Transcript Hash & KDF** | **SHA3-256** + **HKDF-SHA3-256** | NIST FIPS 202 + RFC 5869 | 256-bit sponge hash & KDF |
| **Invite Authentication** | **HMAC-SHA3-256** + **SHA3-256 `pq_pin`** | FIPS 202 / RFC 2104 | 256-bit symmetric MAC + 256-bit PQ key commitment (`knot-invite/4`) |
| **Blind E2E Chaining** | **`IntroToken` v2 (Ed25519 + ML-DSA-65)** | FIPS 204 + RFC 8032 | Dual-signed 60s single-use introduction bound to `mesh_id`, `id`, and length-prefixed `allow` |

## 1-RTT Post-Quantum Mutual Handshake

```text
Client (Joiner / Dialer)                             Server (Responder)
────────────────────────                             ──────────────────
1. Generate ephemeral X-Wing KEM keypair
   (pk = 1216 B, sk = 32 B seed)
2. Build ClientHello:
   [0xC1][KNT][mode][cid][kem_pub:1216]
   [mldsa65_pub:1952][nonce:16][ts:8]
   [did][name][invite_id][hmac_sha3_proof:32]
   + Ed25519 sig (64 B) + ML-DSA-65 sig (3309 B)
3. Chunk into <=1150 B 0xC3 UDP frames ───────────► 4. Reassemble ClientHello (source-bound)
                                                    5. Check |now - ts| <= 60s (pre-crypto)
                                                       & drop unknown DID/invite silently (0 B)
                                                    6. Verify BOTH Ed25519 & ML-DSA-65 sigs
                                                    7. Verify pinned mldsa65_pub in roster
                                                       (or redeem PQ invite proof) + ReplayCache
                                                    8. Encapsulate X-Wing shared secret
                                                       -> (shared:32 B, kem_ct:1120 B)
                                                    9. Build ServerHello bound to
                                                       SHA3-256(ClientHello):
                                                       [0xC2][KNT][status][scid][ccid]
                                                       [kem_ct:1120][mldsa65_pub:1952]
                                                       [nonce][did][name]
                                                       + Ed25519 sig + ML-DSA-65 sig
10. Reassemble ServerHello             ◄─────────── 10. Chunk into <=1150 B 0xC3 UDP frames
11. Verify BOTH Ed25519 & ML-DSA-65 sigs
12. Verify server pq_pin (on join) or
    pinned mldsa65_pub in roster (on connect)
13. Decapsulate X-Wing shared secret (32 B)
14. Derive 256-bit client/server keys via
    HKDF-SHA3-256(SHA3-256(CH || SH), shared)
15. Switch immediately to 1-RTT AES-256-GCM QUIC ◄═► Encrypted QUIC streams & datagrams
```

## MTU-Safe UDP Handshake Chunking (`0xC3`)

Because `ML-DSA-65` public keys (1952 B), `ML-DSA-65` signatures (3309 B), and `X-Wing` KEM payloads (~1216 B) make `ClientHello` and `ServerHello` ~6.5 KB each, sending them as a single raw UDP datagram would trigger IP fragmentation—which many home NATs and corporate firewalls drop.

`knot` avoids IP fragmentation completely using a lightweight handshake framing layer (`0xC3`):

- Every handshake packet larger than **1150 bytes** is automatically split into `<= 1160 B` UDP datagrams with a 10-byte header: `[0xC3]['K']['N']['T'][msg_id:u32][frag_idx:u8][frag_total:u8]`.
- `HandshakeReassembler` binds slots to `(src_ip, src_port, msg_id)`, rejects undersized non-final chunks, caps per-IP (`2`) and global (`64`) slots, and evicts stale (6 s) or lowest-progress slots under load.
- Each fragment fits comfortably inside standard 1500 B Ethernet MTUs, PPPoE/WireGuard links, and `knot`'s own blind relay tunnel (2048 B frame limit).

## 1-RTT Session Protection

Every decrypted 1-RTT QUIC packet passes through `PeerSession.feedPacketSafe`:

- **64-bit sliding anti-replay window** drops replayed or far-behind packet numbers.
- **Pre-transport frame validation** fails closed on unknown QUIC frame types, rejects invalid `ACK` packet numbers (`> u32::MAX`), caps streams (`128`) and out-of-order chunks (`256`), and rejects duplicate chunk offsets or receive-window overflows.
- **Authenticated migration & PN exhaustion cutoff**: only strictly newer authenticated packet numbers on non-intro sessions may migrate `peer_address` (ephemeral `HandshakeMode.intro` sessions pin their loopback tunnel port), and sessions disconnect cleanly before 32-bit packet-number exhaustion (`2^30`).

## Blind E2E Introduction (`HandshakeMode.intro` & `IntroToken` v2)

When bridging across meshes with `--mode e2e`, the intermediate bastion mints a dual-signed **`IntroToken` v2** (60-second TTL) containing a random 16-byte single-use `id`, the shared `mesh_id`, `voucher_did`/`voucher_pq_pub`, `src_did`/`src_pq_pub`, `dst_did`, `expires_at`, and length-prefixed `allow` capabilities. The upstream peer uses this token in `HandshakeMode.intro` over a blind `0x50` splice to negotiate a fresh X-Wing + AES-256-GCM QUIC session directly with the destination—leaving the bastion unable to decrypt traffic and keeping both meshes' rosters completely isolated.

## Unified Port Dispatch

All protocols share a single UDP socket (default `7443`), dispatched cleanly by first byte:

| First-Byte Range | Protocol |
|---|---|
| `0x00..0x3F` | STUN / ICE connectivity checks (`libdice`, RFC 5389) |
| `0x40..0x7F` | QUIC 1-RTT Short Header packets (`libfast`, AES-256-GCM) |
| `0xC1 / 0xC2 / 0xC3` | `knot` PQ handshake (`ClientHello`, `ServerHello`, MTU fragments) |
| `0xD1` | `libmesh` signaling & discovery |
| `0xD2` | Blind NAT-to-NAT invite join rendezvous (`REQ`/`REP`) |
