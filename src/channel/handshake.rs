//! 1.5-RTT mutually authenticated X-Wing (ML-KEM-768 + X25519) handshake.
//!
//! 1. Initiator -> Responder: `ek || MAC(mac_key, "init" || room_id || ek)`
//! 2. Responder -> Initiator: `ct || confirm_r`, where `ct` encapsulates to `ek`
//! 3. Initiator -> Responder: `confirm_i`
//!
//! Both sides derive traffic and confirmation keys from the X-Wing shared secret, the pairing
//! secret, and the full transcript, so any missing secret or altered byte fails a constant-time
//! check.

use super::{Error, Transport};

use crate::{Pairing, Role, derive_key};

use std::convert::Infallible;

use x_wing::kem::common::rand_core::{TryCryptoRng, TryRng};
use x_wing::{CIPHERTEXT_SIZE, Ciphertext, DecapsulationKeyRejectNonContrib, Decapsulator};
use x_wing::{ENCAPSULATION_KEY_SIZE, ENCAPSULATION_RANDOMNESS_SIZE, Encapsulate};
use x_wing::{EncapsulationKey, Generate, KeyExport, TryDecapsulate, TryKeyInit};

use zeroize::Zeroizing;

pub(super) async fn run<T: Transport>(
    ws: &mut T,
    pairing: &Pairing,
    role: Role,
) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>), Error> {
    let room_id = pairing.room_id();
    let mac_key = derive_key("wallet-session v1 mac", pairing.as_bytes());
    let kdf_key = derive_key("wallet-session v1 kdf", pairing.as_bytes());

    let init_mac = |ek: &[u8]| {
        let mut mac = Zeroizing::new(blake3::Hasher::new_keyed(&mac_key));
        mac.update(b"init").update(&room_id).update(ek).finalize()
    };

    let keys = match role {
        Role::Initiator => {
            let dk = DecapsulationKeyRejectNonContrib::try_generate()
                .map_err(|_| Error::Protocol("rng failed"))?;
            let ek = dk.encapsulation_key().to_bytes();
            ws.send_binary([&ek[..], init_mac(&ek).as_bytes()].concat())
                .await?;

            let msg2 = ws.recv_binary().await?;
            let (ct, tag_r) = split_tagged::<CIPHERTEXT_SIZE>(&msg2)?;
            let ct = Ciphertext::from(*ct);

            let ss = Zeroizing::new(dk.try_decapsulate(&ct).map_err(|_| Error::Auth)?);
            drop(dk);

            let keys = derive_keys(&kdf_key, &ss, &room_id, &ek, &ct);
            let [_, _, confirm_r, confirm_i] = &*keys;
            if blake3::Hash::from(*tag_r) != blake3::Hash::from(*confirm_r) {
                return Err(Error::Auth);
            }

            ws.send_binary(confirm_i.to_vec()).await?;
            keys
        }
        Role::Responder => {
            let msg1 = ws.recv_binary().await?;
            let (ek, mac1) = split_tagged::<ENCAPSULATION_KEY_SIZE>(&msg1)?;
            if blake3::Hash::from(*mac1) != init_mac(ek) {
                return Err(Error::Auth);
            }

            let peer_ek = EncapsulationKey::new(ek.into())
                .map_err(|_| Error::Protocol("invalid X-Wing key"))?;
            let mut rng = OneShotRng::try_new().map_err(|_| Error::Protocol("rng failed"))?;
            let (ct, ss) = peer_ek.encapsulate_with_rng(&mut rng);
            drop(rng);
            let ss = Zeroizing::new(ss);

            let keys = derive_keys(&kdf_key, &ss, &room_id, ek, &ct);
            let [_, _, confirm_r, confirm_i] = &*keys;
            ws.send_binary([&ct[..], confirm_r].concat()).await?;

            let msg3 = ws.recv_binary().await?;
            let tag_i = <[u8; 32]>::try_from(&*msg3).map_err(|_| Error::Protocol("bad confirm"))?;
            if blake3::Hash::from(tag_i) != blake3::Hash::from(*confirm_i) {
                return Err(Error::Auth);
            }

            keys
        }
    };

    let [k_i2r, k_r2i, ..] = *keys;
    Ok(match role {
        Role::Initiator => (Zeroizing::new(k_i2r), Zeroizing::new(k_r2i)),
        Role::Responder => (Zeroizing::new(k_r2i), Zeroizing::new(k_i2r)),
    })
}

/// Session keys `[k_i2r, k_r2i, confirm_r, confirm_i]`, bound to the pairing secret,
/// the X-Wing shared secret, and `room_id || ek || ct`.
fn derive_keys(
    kdf_key: &[u8; 32],
    ss: &[u8],
    room_id: &[u8; 32],
    ek: &[u8],
    ct: &[u8],
) -> Zeroizing<[[u8; 32]; 4]> {
    let transcript = blake3::Hasher::new_derive_key("wallet-session v1 transcript")
        .update(room_id)
        .update(ek)
        .update(ct)
        .finalize();

    let mut kdf = Zeroizing::new(blake3::Hasher::new_keyed(kdf_key));
    kdf.update(ss).update(transcript.as_bytes());

    let mut output = Zeroizing::new(kdf.finalize_xof());
    let mut keys = Zeroizing::new([[0; 32]; 4]);
    for key in keys.iter_mut() {
        output.fill(key);
    }

    keys
}

/// Splits `body[N] || tag[32]`, rejecting any other length.
fn split_tagged<const N: usize>(msg: &[u8]) -> Result<(&[u8; N], &[u8; 32]), Error> {
    msg.split_last_chunk::<32>()
        .and_then(|(body, tag)| Some((body.try_into().ok()?, tag)))
        .ok_or(Error::Protocol("bad handshake message length"))
}

/// Pre-filled, zeroized randomness buffer for fallible `Encapsulate::encapsulate_with_rng` so an
/// RNG failure returns an error instead of panicking.
struct OneShotRng {
    bytes: Zeroizing<[u8; ENCAPSULATION_RANDOMNESS_SIZE]>,
    offset: usize,
}

impl OneShotRng {
    fn try_new() -> Result<Self, getrandom::Error> {
        let mut bytes = Zeroizing::new([0u8; ENCAPSULATION_RANDOMNESS_SIZE]);
        getrandom::fill(&mut *bytes)?;
        Ok(Self { bytes, offset: 0 })
    }
}

impl TryRng for OneShotRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut buf = [0u8; 4];
        self.try_fill_bytes(&mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut buf = [0u8; 8];
        self.try_fill_bytes(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        let end = self
            .offset
            .checked_add(dst.len())
            .expect("X-Wing encapsulation requested more randomness than expected");
        dst.copy_from_slice(&self.bytes[self.offset..end]);
        self.offset = end;
        Ok(())
    }
}

impl TryCryptoRng for OneShotRng {}
