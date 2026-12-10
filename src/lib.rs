//! Post-quantum end-to-end encrypted dApp <-> wallet channel
//! over a DDoS-resistant rendezvous WebSocket relay.
//! See `README.md` for the protocol and threat model.
#![forbid(unsafe_code)]

pub mod channel;
#[cfg(all(feature = "relay", not(target_arch = "wasm32")))]
pub mod relay;

pub use channel::{Channel, Error};

use std::fmt;

#[cfg(not(target_arch = "wasm32"))]
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

use zeroize::{Zeroize, ZeroizeOnDrop};

/// Largest WebSocket message or frame either side accepts.
pub const MAX_MSG_BYTES: usize = 64 * 1024;

/// Relay -> client: both peers are present; the end-to-end handshake may start.
pub const READY_BYTE: u8 = 0x01;

/// Relay -> client challenge: `nonce[32] || difficulty[1]`.
pub const CHALLENGE_LEN: usize = 33;

/// Client -> relay join: `room_id[32] || role[1] || pow[8, little-endian]`.
pub const JOIN_LEN: usize = 41;

/// Clients refuse challenges harder than this many leading zero bits.
pub const MAX_CLIENT_POW: u8 = 22;

/// Static per pairing.
/// Whoever shows the QR code is the Initiator, the scanner the Responder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Role {
    Initiator = 0,
    Responder = 1,
}

impl TryFrom<u8> for Role {
    type Error = u8;

    fn try_from(byte: u8) -> Result<Self, u8> {
        match byte {
            0 => Ok(Self::Initiator),
            1 => Ok(Self::Responder),
            other => Err(other),
        }
    }
}

/// The 32-byte pre-shared pairing secret carried in the QR code.
/// Zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Pairing([u8; 32]);

impl Pairing {
    pub fn generate() -> Result<Self, getrandom::Error> {
        let mut pairing = Self([0; 32]);
        getrandom::fill(&mut pairing.0)?;
        Ok(pairing)
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Public rendezvous identifier.
    /// Reveals nothing about the secret.
    pub fn room_id(&self) -> [u8; 32] {
        *derive_key("wallet-session v1 room", &self.0)
    }

    /// `{relay_url}#{hex secret}`.
    /// The secret lives in the fragment, which clients never send to servers,
    /// so it cannot leak into relay request paths or logs.
    pub fn to_uri(&self, relay_url: &str) -> String {
        let hex: String = self.0.iter().map(|byte| format!("{byte:02x}")).collect();
        format!("{relay_url}#{hex}")
    }

    /// Parses [`Pairing::to_uri`] output.
    /// A `wss://` relay URL and exactly 64 hex digits.
    /// Callers scanning untrusted QR codes must still validate the relay
    /// host against an allowlist (or reject private/loopback addresses) to prevent SSRF.
    pub fn from_uri(uri: &str) -> Option<(&str, Self)> {
        let (relay_url, hex) = uri.rsplit_once('#')?;
        let host = relay_url.strip_prefix("wss://")?;
        if host.is_empty()
            || relay_url
                .bytes()
                .any(|b| b <= b' ' || b == 0x7f || b == b'#' || b == b'@' || b == b'\\')
            || hex.len() != 64
        {
            return None;
        }

        let digit = |c: u8| char::from(c).to_digit(16);
        let mut pairing = Self([0; 32]);
        for (byte, &[hi, lo]) in pairing.0.iter_mut().zip(hex.as_bytes().as_chunks().0) {
            *byte = (digit(hi)? * 16 + digit(lo)?) as u8;
        }

        Some((relay_url, pairing))
    }
}

/// Domain-separated 32-byte key derivation with zeroized hasher state.
pub(crate) fn derive_key(context: &str, input: &[u8]) -> zeroize::Zeroizing<[u8; 32]> {
    let mut hasher = zeroize::Zeroizing::new(blake3::Hasher::new_derive_key(context));
    hasher.update(input);
    zeroize::Zeroizing::new(*hasher.finalize().as_bytes())
}

impl fmt::Debug for Pairing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Pairing([REDACTED])")
    }
}

/// True if `BLAKE3(nonce || room_id || role || pow_le)` has at least `difficulty` leading zero bits
/// Binding the room and role prevents replaying a solution across rooms or roles.
pub fn verify_pow(
    nonce: &[u8; 32],
    room_id: &[u8; 32],
    role: Role,
    pow: u64,
    difficulty: u8,
) -> bool {
    let hash = blake3::Hasher::new()
        .update(nonce)
        .update(room_id)
        .update(&[role as u8])
        .update(&pow.to_le_bytes())
        .finalize();

    let mut zeros = 0;
    for &byte in hash.as_bytes() {
        zeros += byte.leading_zeros();
        if byte != 0 {
            break;
        }
    }

    zeros >= u32::from(difficulty)
}

/// Brute-forces a PoW solution.
/// CPU-bound: call from a blocking thread, only up to [`MAX_CLIENT_POW`].
pub fn solve_pow(nonce: &[u8; 32], room_id: &[u8; 32], role: Role, difficulty: u8) -> u64 {
    let mut pow = 0u64;
    while !verify_pow(nonce, room_id, role, pow, difficulty) {
        pow = pow.wrapping_add(1);
    }
    pow
}

/// WebSocket limits shared by clients and the relay.
/// `write_buffer_size(0)` is required because tungstenite panics
/// unless `max_write_buffer_size` exceeds `write_buffer_size` (default 128 KiB).
#[cfg(not(target_arch = "wasm32"))]
pub fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(8 << 10)
        .write_buffer_size(0)
        .max_write_buffer_size(128 << 10)
        .max_message_size(Some(MAX_MSG_BYTES))
        .max_frame_size(Some(MAX_MSG_BYTES))
}
