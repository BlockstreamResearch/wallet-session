# wallet-session

Post-quantum E2E encrypted channel between a dApp and a wallet, and the rendezvous WebSocket relay that connects them.

```
src/lib.rs               Pairing, Role, BLAKE3 PoW, shared WebSocket limits
src/main.rs              Relay binary and standalone /health listener (native, `relay` feature)
src/channel/mod.rs       Client: relay join and ChaCha20-Poly1305 data phase
src/channel/handshake.rs 1.5-RTT X-Wing + PSK handshake and key derivation
src/channel/wasm.rs      Wasm client transport/timers (`web-sys` WebSocket + `gloo-timers`)
src/relay/mod.rs         Relay: Config, accept loop, WebSocket upgrade, PoW join
src/relay/state.rs       Source IP grouping, caps, PoW pricing, RAII guards
src/relay/bridge.rs      Waiting room, random eviction, bidirectional bridge
src/relay/meter.rs       Token bucket and wire-level read metering
tests/e2e.rs             Live end-to-end test against wss://relay.dev.blockstream.com (cargo test --test e2e)
tests/channel.rs         Handshake, pairing URI, TLS, tampering/replay/reflection
tests/pow.rs             PoW verification, adaptive pricing, invalid joins
tests/relay_admission.rs Eviction, reconnect, IPv6 /48+/56, direct & proxy caps
tests/relay_bridge.rs    Ping flood, deadlines/liveness, slow reader, metering
tests/wasm.rs            Wasm32 client tests (Pairing, PoW, URL checks, optional relay E2E)
```

## Relay

```sh
cargo run --release
```

The relay speaks plain `ws://`; terminate TLS in front for `wss://`. Env vars:

- `BIND_ADDR` (or `RELAY_PORT` on `0.0.0.0`): WebSocket listener (default `127.0.0.1:8080`).
- `HEALTH_ADDR` (or `HEALTH_PORT` on `0.0.0.0`): standalone HTTP `200 OK` JSON listener (`{"status":"ok"}`), exempt from relay limits (default `127.0.0.1:8081`; empty disables).
- `TRUSTED_PROXIES` (or `APPLICATION__TRUSTED_PROXIES`): comma-separated IPs/CIDRs (wildcards `/0` rejected). When set, only those peers may connect and every upgrade needs a single `X-Real-IP` header set by the proxy (missing/duplicate returns 400; over source caps returns 429). The proxy must overwrite `X-Real-IP` and enforce per-IP connection limits no looser than the relay's. Unset by default (including in the Docker image) so deployments start in direct mode; behind a proxy, clients share the proxy's source caps until `TRUSTED_PROXIES` is set.

Raise `ulimit -n` above `max_conns` (16,384). Worst-case user-space buffers are about 260 KiB per socket (~4 GiB at full capacity), plus kernel buffers.

## Client

```rust
use std::time::Duration;
use wallet_session::{Channel, Pairing, Role};

// dApp (Initiator): generate pairing, show QR, wait up to 60s (re-join in a loop to wait longer).
let pairing = Pairing::generate()?;
let qr = pairing.to_uri("wss://relay.example");
let mut dapp = Channel::connect(
    "wss://relay.example", &pairing, Role::Initiator, Duration::from_secs(60),
).await?;
dapp.send(b"sign this").await?;
let reply = dapp.recv().await?;

// Wallet (Responder): parse QR, allowlist relay host before connecting.
let (relay_url, pairing) = Pairing::from_uri(&qr).ok_or("bad pairing uri")?;
assert_allowed_relay(relay_url)?;
let mut wallet = Channel::connect(
    relay_url, &pairing, Role::Responder, Duration::from_secs(10),
).await?;
let req = wallet.recv().await?;
```

`recv` is cancel-safe; keep one pending (e.g. in a `select!`) so reading answers relay pings before `pong_timeout` (40s). Dropping an in-flight `send` closes the channel permanently so nonces and sequence numbers cannot desync.

On `wasm32-unknown-unknown`, the client library compiles automatically using the host `WebSocket` API (`web-sys`), Web Crypto (`getrandom/wasm_js`), and global `setTimeout`/`clearTimeout` (compatible with browsers, Web Workers, and Node.js 22+). Build with `--lib` or `--no-default-features` when targeting `wasm32-unknown-unknown` directly (the relay server binary and `relay` module are native-only).

## Protocol

Binary WebSocket frames only, max 64 KiB.

Pairing: dApp generates a 32-byte secret `K` and puts it in the URI fragment (`wss://relay#hex(K)`), which clients do not send over HTTP. Both sides derive `room_id = BLAKE3-derive_key("wallet-session v1 room", K)`. Roles are fixed per pairing: QR generator is Initiator, scanner is Responder.

Relay join:
```
relay  -> client : nonce[32] || difficulty[1]          (14..=20 bits; client rejects >22)
client -> relay  : room_id[32] || role[1] || pow[8,LE] (BLAKE3(nonce||room_id||role||pow) >= difficulty zero bits)
relay  -> both   : 0x01                                (READY; after this, binary & Close frames forward verbatim)
```

Handshake (1.5 RTT), with `mac_key` and `kdf_key` derived from `K` via `BLAKE3-derive_key`:
```
I -> R : ek[1216] || BLAKE3-keyed(mac_key, "init" || room_id || ek)[32]
R -> I : ct[1120] || confirm_r[32]                     ((ct, ss) = X-Wing.Encaps(ek))
I -> R : confirm_i[32]

transcript = BLAKE3-derive_key("wallet-session v1 transcript", room_id || ek || ct)
k_i2r || k_r2i || confirm_r || confirm_i = BLAKE3-keyed-XOF(kdf_key, ss || transcript)[0..128]
```

Data: `ChaCha20-Poly1305` with directional keys (`k_i2r` / `k_r2i`), nonce `0[4] || seq[8,BE]`, empty AAD, max 65,520 plaintext bytes. Any auth, framing, or transport failure closes the channel permanently.

## Limits and caveats

Relay defaults: 16,384 max connections (oldest pre-Join evicted when full), 8,192 max waiters (random waiter evicted when full, 60s wait timeout), 128 conns / 8 pre-Join per IPv4 or IPv6 `/56`, 256 conns per IPv6 `/48`, wire-level read metering below tungstenite (128 KiB/s per conn, 512 KiB/s per source), max 8 Ping/Pong frames per interval, 3s upgrade / 30s join / 5s per-frame write / 40s pong / 10m data-idle / 1h max lifetime deadlines, and zero buffering for absent peers.

What this does not solve:
- The relay sees room IDs, peer IPs, frame sizes, and timing, and can drop or truncate traffic. EOF is unauthenticated, so application protocols need request IDs and idempotent handling.
- About 128 distinct sources or 64 IPv6 `/48`s can fill `max_conns`, and large botnets can churn pre-Join slots; volumetric DDoS belongs at the edge/proxy. Users behind one CGNAT address share its caps.
- Anyone who sees the QR holds `K` and can impersonate either side, so keep pairings short-lived. `Pairing::from_uri` requires `wss://`, but wallets must still allowlist relay hosts against SSRF.
- Messages are not padded. Zeroization is best-effort (`to_uri` strings, returned plaintexts, and crate internals are not wiped).
- On `wasm32-unknown-unknown`: transport TLS (trust store and key exchange) is provided by the host browser/runtime rather than `rustls` (the E2E X-Wing channel remains post-quantum). Browser `WebSocket` buffers full incoming messages and negotiates `permessage-deflate` before `onmessage` enforces `MAX_MSG_BYTES`, so allowlisting trusted relays before calling `Channel::connect` is essential for availability as well as SSRF protection. Unread incoming frames are capped at 64 frames (~4 MiB); PoW is solved cooperatively in slices under a 30s deadline (running in a Web Worker is still recommended under heavy load).

## Checks

```sh
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --locked --target wasm32-unknown-unknown --lib -- -D warnings
cargo test --locked
```
