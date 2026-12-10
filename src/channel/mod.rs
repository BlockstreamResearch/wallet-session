//! Client side.
//! Relay join, post-quantum handshake, and the encrypted data phase.

mod handshake;
#[cfg(target_arch = "wasm32")]
mod wasm;

use crate::{CHALLENGE_LEN, MAX_CLIENT_POW, MAX_MSG_BYTES, Pairing, READY_BYTE, Role};

use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce, aead::Aead};

use std::fmt;
use std::future::Future;
use std::ops::Deref;
use std::time::Duration;

#[cfg(not(target_arch = "wasm32"))]
use futures_util::{SinkExt, StreamExt};
#[cfg(not(target_arch = "wasm32"))]
use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(not(target_arch = "wasm32"))]
use tokio::net::TcpStream;
#[cfg(not(target_arch = "wasm32"))]
use tokio_tungstenite::tungstenite::{self, Bytes, Message};
#[cfg(not(target_arch = "wasm32"))]
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

/// Deadline for reaching the relay and receiving its challenge.
pub const CHALLENGE_TIMEOUT: Duration = Duration::from_secs(10);

/// Deadline for solving the relay's PoW challenge.
pub const POW_TIMEOUT: Duration = Duration::from_secs(30);

/// Deadline for the three handshake messages once the relay reports READY.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Largest plaintext whose ciphertext (plus 16-byte tag) fits one [`MAX_MSG_BYTES`] message.
pub const MAX_PLAINTEXT: usize = MAX_MSG_BYTES - 16;

#[derive(Debug)]
pub enum Error {
    /// TCP, TLS, or WebSocket failure.
    #[cfg(not(target_arch = "wasm32"))]
    Ws(Box<tungstenite::Error>),

    /// Browser WebSocket failure.
    #[cfg(target_arch = "wasm32")]
    Ws(String),

    /// The relay or peer broke the wire format.
    Protocol(&'static str),

    /// Wrong pairing secret, tampering, replay, or reflection.
    Auth,

    Timeout,

    /// Closed by the peer or relay, or poisoned by an earlier failure.
    Closed,

    /// Plaintext longer than [`MAX_PLAINTEXT`].
    TooLarge,
}

#[cfg(target_arch = "wasm32")]
#[doc(hidden)]
pub use wasm::WasmWs;

#[cfg(not(target_arch = "wasm32"))]
type DefaultStream = MaybeTlsStream<TcpStream>;
#[cfg(target_arch = "wasm32")]
type DefaultStream = WasmWs;

#[cfg(not(target_arch = "wasm32"))]
type Socket<S> = WebSocketStream<S>;
#[cfg(target_arch = "wasm32")]
type Socket<S> = S;

pub(super) trait Transport {
    type Frame: Deref<Target = [u8]>;

    async fn send_binary(&mut self, data: Vec<u8>) -> Result<(), Error>;
    async fn recv_binary(&mut self) -> Result<Self::Frame, Error>;
    async fn close(&mut self) -> Result<(), Error>;
    fn abort(&mut self) {}
}

/// An authenticated, encrypted, strictly ordered channel to the paired peer.
pub struct Channel<S = DefaultStream> {
    ws: Socket<S>,
    send_cipher: ChaCha20Poly1305,
    recv_cipher: ChaCha20Poly1305,
    send_seq: u64,
    recv_seq: u64,
    closed: bool,
}

impl Channel {
    /// Connects to `relay_url` (`ws://` or `wss://`), solves the relay's PoW challenge, waits up
    /// to `peer_wait` for READY, then runs the 1.5-RTT X-Wing + PSK handshake.
    ///
    /// Callers scanning untrusted QR codes must allowlist `relay_url` before calling `connect`.
    /// On `wasm32`, browser `WebSocket` buffers complete incoming messages (and negotiates
    /// `permessage-deflate`) before `onmessage` enforces [`MAX_MSG_BYTES`]; unread incoming frames
    /// are capped at 64 frames (~4 MiB).
    pub async fn connect(
        relay_url: &str,
        pairing: &Pairing,
        role: Role,
        peer_wait: Duration,
    ) -> Result<Self, Error> {
        #[cfg(not(target_arch = "wasm32"))]
        let ws = {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            let connect = tokio_tungstenite::connect_async_with_config(
                relay_url,
                Some(crate::ws_config()),
                true,
            );
            timeout(CHALLENGE_TIMEOUT, connect).await??.0
        };
        #[cfg(target_arch = "wasm32")]
        let ws = wasm::WasmWs::connect(relay_url)?;

        Self::join_ws(ws, pairing, role, peer_wait).await
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl<S: AsyncRead + AsyncWrite + Unpin> Channel<S> {
    /// Answers the relay's PoW challenge, joins `pairing`'s room as `role`,
    /// waits up to `peer_wait` for READY, then runs the handshake.
    pub async fn join(
        ws: WebSocketStream<S>,
        pairing: &Pairing,
        role: Role,
        peer_wait: Duration,
    ) -> Result<Self, Error> {
        Self::join_ws(ws, pairing, role, peer_wait).await
    }

    /// Runs the 1.5-RTT X-Wing + PSK handshake over a WebSocket already connected to the peer.
    /// Has no internal deadline when called directly ([`Channel::join`] wraps it in
    /// [`HANDSHAKE_TIMEOUT`]).
    pub async fn handshake(
        ws: WebSocketStream<S>,
        pairing: &Pairing,
        role: Role,
    ) -> Result<Self, Error> {
        Self::handshake_ws(ws, pairing, role).await
    }
}

#[allow(private_bounds)]
impl<S> Channel<S>
where
    Socket<S>: Transport,
{
    async fn join_ws(
        mut ws: Socket<S>,
        pairing: &Pairing,
        role: Role,
        peer_wait: Duration,
    ) -> Result<Self, Error> {
        let room_id = pairing.room_id();
        let malformed = |_| Error::Protocol("malformed challenge");

        let challenge = timeout(CHALLENGE_TIMEOUT, ws.recv_binary()).await??;
        let [nonce @ .., difficulty] =
            <[u8; CHALLENGE_LEN]>::try_from(&*challenge).map_err(malformed)?;
        if difficulty > MAX_CLIENT_POW {
            return Err(Error::Protocol("challenge too hard"));
        }

        let pow = timeout(
            POW_TIMEOUT,
            solve_pow_async(nonce, room_id, role, difficulty),
        )
        .await??;
        let join = [&room_id[..], &[role as u8], &pow.to_le_bytes()].concat();
        timeout(CHALLENGE_TIMEOUT, ws.send_binary(join)).await??;

        if *timeout(peer_wait, ws.recv_binary()).await?? != [READY_BYTE] {
            return Err(Error::Protocol("expected READY"));
        }
        timeout(HANDSHAKE_TIMEOUT, Self::handshake_ws(ws, pairing, role)).await?
    }

    async fn handshake_ws(mut ws: Socket<S>, pairing: &Pairing, role: Role) -> Result<Self, Error> {
        let (send_key, recv_key) = handshake::run(&mut ws, pairing, role).await?;
        Ok(Self {
            ws,
            send_cipher: ChaCha20Poly1305::new((&*send_key).into()),
            recv_cipher: ChaCha20Poly1305::new((&*recv_key).into()),
            send_seq: 0,
            recv_seq: 0,
            closed: false,
        })
    }

    /// Encrypts and sends one message.
    /// Any transport failure, or dropping this future mid-send,
    /// closes the channel permanently to prevent nonce reuse or desync.
    pub async fn send(&mut self, plaintext: &[u8]) -> Result<(), Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        if plaintext.len() > MAX_PLAINTEXT {
            return Err(Error::TooLarge);
        }

        let next = self.send_seq.checked_add(1).ok_or(Error::Closed)?;
        let nonce = nonce(self.send_seq);
        let frame = self
            .send_cipher
            .encrypt(&nonce, plaintext)
            .map_err(|_| Error::TooLarge)?;

        // Consume the nonce and poison before awaiting so neither
        // failure nor cancellation can reuse a nonce or desync counters.
        self.send_seq = next;
        self.closed = true;
        if let Err(err) = self.ws.send_binary(frame).await {
            self.ws.abort();
            return Err(err);
        }
        self.closed = false;

        Ok(())
    }

    /// Receives and decrypts the next message.
    /// Any failure (forged, replayed, reordered, or reflected frame)
    /// closes the channel permanently.
    pub async fn recv(&mut self) -> Result<Vec<u8>, Error> {
        if self.closed {
            return Err(Error::Closed);
        }

        let next = self.recv_seq.checked_add(1).ok_or(Error::Closed)?;
        let result = self.ws.recv_binary().await.and_then(|frame| {
            let nonce = nonce(self.recv_seq);
            self.recv_cipher
                .decrypt(&nonce, &*frame)
                .map_err(|_| Error::Auth)
        });

        match result {
            Ok(_) => self.recv_seq = next,
            Err(_) => {
                self.closed = true;
                self.ws.abort();
            }
        }

        result
    }

    /// Sends a WebSocket Close.
    /// The relay then tears down both sides.
    pub async fn close(mut self) -> Result<(), Error> {
        Transport::close(&mut self.ws).await
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl<S: AsyncRead + AsyncWrite + Unpin> Transport for WebSocketStream<S> {
    type Frame = Bytes;

    async fn send_binary(&mut self, data: Vec<u8>) -> Result<(), Error> {
        Ok(self.send(Message::binary(data)).await?)
    }

    async fn recv_binary(&mut self) -> Result<Bytes, Error> {
        loop {
            match self.next().await.ok_or(Error::Closed)?? {
                Message::Binary(frame) => return Ok(frame),
                Message::Ping(_) | Message::Pong(_) => {}
                Message::Close(_) => return Err(Error::Closed),
                Message::Text(_) | Message::Frame(_) => {
                    return Err(Error::Protocol("unexpected frame"));
                }
            }
        }
    }

    async fn close(&mut self) -> Result<(), Error> {
        Ok(self.close(None).await?)
    }
}

async fn timeout<F: Future>(duration: Duration, fut: F) -> Result<F::Output, Error> {
    #[cfg(not(target_arch = "wasm32"))]
    return tokio::time::timeout(duration, fut)
        .await
        .map_err(|_| Error::Timeout);
    #[cfg(target_arch = "wasm32")]
    return wasm::timeout(duration, fut).await;
}

async fn solve_pow_async(
    nonce: [u8; 32],
    room_id: [u8; 32],
    role: Role,
    difficulty: u8,
) -> Result<u64, Error> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let solve = move || crate::solve_pow(&nonce, &room_id, role, difficulty);
        tokio::task::spawn_blocking(solve)
            .await
            .map_err(|_| Error::Closed)
    }
    #[cfg(target_arch = "wasm32")]
    wasm::solve_pow_async(nonce, room_id, role, difficulty).await
}

/// 96-bit nonce `0[4] || seq[8, big-endian]`.
/// Each direction uses its own key, so nonces never repeat and frames only open in order.
fn nonce(seq: u64) -> Nonce {
    let mut nonce = Nonce::default();
    nonce[4..].copy_from_slice(&seq.to_be_bytes());
    nonce
}

#[cfg(not(target_arch = "wasm32"))]
impl From<tungstenite::Error> for Error {
    fn from(error: tungstenite::Error) -> Self {
        Self::Ws(Box::new(error))
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl From<tokio::time::error::Elapsed> for Error {
    fn from(_: tokio::time::error::Elapsed) -> Self {
        Self::Timeout
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ws(error) => write!(f, "transport: {error}"),
            Self::Protocol(what) => write!(f, "protocol violation: {what}"),
            Self::Auth => f.write_str("authentication failed"),
            Self::Timeout => f.write_str("timed out"),
            Self::Closed => f.write_str("channel closed"),
            Self::TooLarge => f.write_str("message too large"),
        }
    }
}

impl std::error::Error for Error {}
