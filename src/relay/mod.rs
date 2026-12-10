//! Rendezvous relay.
//! Pairs two peers per room and forwards their opaque binary frames.
//!
//! A connection's life:
//!
//! 1. Admission (`state.rs`) Enforces per-source caps, and a global cap that evicts the oldest
//!    pre-Join connection.
//! 2. Upgrade and Join, under deadlines, with wire-level read metering (`meter.rs`) and adaptive
//!    PoW pricing.
//! 3. Waiting and bridging (`bridge.rs`). Includes bounded waiting table, keep-alives, data-idle,
//!    lifetime, control-frame, and write deadlines.

mod bridge;
mod meter;
mod state;

use crate::{JOIN_LEN, Role, verify_pow, ws_config};

use meter::MeteredStream;
use state::{Conn, Peer, Shared, admit};

use futures_util::{Sink, SinkExt, StreamExt};

use ipnet::IpNet;

use std::io::ErrorKind;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::{sleep, timeout};

use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::{Message, http::StatusCode};
use tokio_tungstenite::{WebSocketStream, accept_hdr_async_with_config};

/// Maximum Ping/Pong control frames tolerated per `ping_interval` (or during Join) before
/// disconnecting.
const MAX_CONTROL_FRAMES: u32 = 8;

type Ws = WebSocketStream<MeteredStream>;

#[derive(Clone, Debug)]
pub struct Config {
    /// Open connections (also caps active pairs at `max_conns / 2`). When full, the oldest
    /// pre-Join connection is evicted.
    pub max_conns: usize,

    /// Joined peers awaiting their counterpart. At the cap, a random waiter is evicted.
    pub max_waiting: usize,

    /// Connections per source (IPv4 address or IPv6 /56); generous for CGNAT.
    pub max_conns_per_source: u32,

    /// Connections per IPv6 /48 prefix, preventing one /48 allocation from capturing the relay.
    pub max_conns_per_v6_48: u32,

    /// Connections per source that have not sent a valid Join yet.
    pub max_pre_join_per_source: u32,

    pub conn_bytes_per_sec: u32,
    pub conn_burst_bytes: u32,
    pub source_bytes_per_sec: u32,
    pub source_burst_bytes: u32,

    /// Join PoW difficulty (leading zero bits) on an idle relay, and the cap with surcharges.
    pub base_pow: u8,
    pub max_pow: u8,

    pub upgrade_timeout: Duration,
    pub join_timeout: Duration,
    pub wait_timeout: Duration,
    pub ping_interval: Duration,

    /// Bridged socket silent (not even a Pong) this long -> drop the session.
    pub pong_timeout: Duration,

    /// A bridged peer that sends no data frame (pings do not count) for this long drops the
    /// session.
    pub data_idle_timeout: Duration,

    pub max_session_lifetime: Duration,
    pub write_timeout: Duration,

    /// If empty, changes to the direct mode (TCP peer is the source).
    /// Otherwise, only these peers may connect and each upgrade must carry one valid `X-Real-IP`
    /// header.
    pub trusted_proxies: Vec<IpNet>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_conns: 16_384,
            max_waiting: 8_192,
            max_conns_per_source: 128,
            max_conns_per_v6_48: 256,
            max_pre_join_per_source: 8,
            conn_bytes_per_sec: 128 << 10,
            conn_burst_bytes: 256 << 10,
            source_bytes_per_sec: 512 << 10,
            source_burst_bytes: 1 << 20,
            base_pow: 14,
            max_pow: 20,
            upgrade_timeout: Duration::from_secs(3),
            join_timeout: Duration::from_secs(30),
            wait_timeout: Duration::from_secs(60),
            ping_interval: Duration::from_secs(25),
            pong_timeout: Duration::from_secs(40),
            data_idle_timeout: Duration::from_secs(10 * 60),
            max_session_lifetime: Duration::from_secs(60 * 60),
            write_timeout: Duration::from_secs(5),
            trusted_proxies: Vec::new(),
        }
    }
}

/// Accepts and serves connections forever.
pub async fn serve(listener: TcpListener, config: Config) {
    let shared = Arc::new(Shared {
        cfg: config,
        state: Mutex::default(),
    });

    loop {
        match listener.accept().await {
            Ok((tcp, peer)) => {
                if let Some((conn, evicted)) = admit(&shared, peer.ip()) {
                    tokio::spawn(handle(shared.clone(), tcp, conn, evicted));
                }
            }
            // Per-connection resets happen normally on the Internet; do not throttle accept().
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::ConnectionReset
                        | ErrorKind::ConnectionAborted
                        | ErrorKind::BrokenPipe
                ) => {}
            // Resource errors (e.g. EMFILE): back off instead of spinning.
            Err(_) => sleep(Duration::from_millis(50)).await,
        }
    }
}

async fn handle(
    shared: Arc<Shared>,
    tcp: TcpStream,
    mut conn: Conn,
    evicted: oneshot::Receiver<()>,
) {
    let joined = tokio::select! {
        _ = evicted => None,
        joined = join(&shared, tcp, &mut conn) => joined,
    };

    if let Some((ws, room, role)) = joined
        && conn.joined()
    {
        bridge::rendezvous(&shared, Peer { ws, _conn: conn }, room, role).await;
    }
}

/// WebSocket upgrade, PoW challenge, and Join, each under its deadline.
async fn join(
    shared: &Arc<Shared>,
    tcp: TcpStream,
    conn: &mut Conn,
) -> Option<(Ws, [u8; 32], Role)> {
    let cfg = &shared.cfg;
    let _ = tcp.set_nodelay(true);
    let stream = MeteredStream::new(tcp, shared.clone(), conn.source_ip());

    let proxied = !cfg.trusted_proxies.is_empty();
    let callback = |request: &Request, response: Response| -> Result<Response, ErrorResponse> {
        if proxied {
            let ip = real_ip(request).ok_or_else(|| reject(StatusCode::BAD_REQUEST))?;
            let source = shared.lock().attach(cfg, ip);
            conn.set_source(source.ok_or_else(|| reject(StatusCode::TOO_MANY_REQUESTS))?);
        }
        Ok(response)
    };

    let upgrade = accept_hdr_async_with_config(stream, callback, Some(ws_config()));
    let mut ws = timeout(cfg.upgrade_timeout, upgrade).await.ok()?.ok()?;
    ws.get_mut().set_source(conn.source_ip());

    let mut nonce = [0; 32];
    getrandom::fill(&mut nonce).ok()?;
    let difficulty = shared.lock().pow_difficulty(cfg, conn.source());

    let challenge = Message::binary([&nonce[..], &[difficulty]].concat());
    if !send(&mut ws, challenge, cfg.write_timeout).await {
        return None;
    }

    // Join: room_id[32] || role[1] || pow[8, LE].
    // Allow bounded keep-alives under one fixed deadline.
    // Reject anything else.
    let frame = timeout(cfg.join_timeout, async {
        let mut control = 0u32;
        loop {
            match ws.next().await?.ok()? {
                Message::Binary(frame) => return Some(frame),
                Message::Ping(_) | Message::Pong(_) => {
                    control += 1;
                    if control > MAX_CONTROL_FRAMES {
                        return None;
                    }
                }
                Message::Text(_) | Message::Close(_) | Message::Frame(_) => return None,
            }
        }
    })
    .await
    .ok()??;

    let join = <[u8; JOIN_LEN]>::try_from(&*frame).ok()?;
    let (room, rest) = join.split_first_chunk::<32>()?;
    let (&role, pow) = rest.split_first()?;
    let role = Role::try_from(role).ok()?;
    let pow = u64::from_le_bytes(pow.try_into().ok()?);

    verify_pow(&nonce, room, role, pow, difficulty).then_some((ws, *room, role))
}

/// Sends under a deadline, so a peer that stops reading cannot stall the relay.
async fn send<S: Sink<Message> + Unpin>(sink: &mut S, msg: Message, limit: Duration) -> bool {
    matches!(timeout(limit, sink.send(msg)).await, Ok(Ok(())))
}

/// The proxy's single `X-Real-IP`. Missing, repeated, or invalid values are rejected.
fn real_ip(request: &Request) -> Option<IpAddr> {
    let mut values = request.headers().get_all("x-real-ip").iter();
    let ip = values.next()?.to_str().ok()?.parse().ok()?;
    values.next().is_none().then_some(ip)
}

fn reject(status: StatusCode) -> ErrorResponse {
    let mut response = ErrorResponse::new(None);
    *response.status_mut() = status;
    response
}
