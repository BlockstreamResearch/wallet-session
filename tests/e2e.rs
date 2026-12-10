//! End-to-end test: dApp <-> Wallet over the live staging relay with PQ encryption.
//!
//! Run on its own with: `cargo test --test e2e` (override target with `RELAY_URL=wss://...`).
#![cfg(not(target_arch = "wasm32"))]

use std::{env, time::Duration};
use wallet_session::{Channel, Error, Pairing, Role};

const DEFAULT_RELAY: &str = "wss://relay.dev.blockstream.com";

#[tokio::test]
async fn dapp_and_wallet_exchange_pq_encrypted_messages_via_relay() {
    let relay_url = env::var("RELAY_URL").unwrap_or_else(|_| DEFAULT_RELAY.to_owned());

    // 1. dApp creates a pairing secret and renders a QR URI (secret stays in `#fragment`).
    let dapp_pairing = Pairing::generate().unwrap();
    let qr_uri = dapp_pairing.to_uri(&relay_url);

    // 2. Wallet scans the QR URI and extracts the relay URL and pairing secret.
    let (scanned_url, wallet_pairing) = Pairing::from_uri(&qr_uri).unwrap();
    assert_eq!(scanned_url, relay_url);

    // 3. Both connect over wss://, solve the relay's PoW challenge, and complete the X-Wing
    //    (ML-KEM-768 + X25519) handshake.
    let wait = Duration::from_secs(30);
    let (dapp, wallet) = tokio::join!(
        Channel::connect(&relay_url, &dapp_pairing, Role::Initiator, wait),
        Channel::connect(scanned_url, &wallet_pairing, Role::Responder, wait),
    );
    let (mut dapp, mut wallet) = (dapp.unwrap(), wallet.unwrap());

    // 4. Exchange end-to-end ChaCha20-Poly1305 encrypted messages through the relay.
    dapp.send(b"sign_tx: pay 1000 sats").await.unwrap();
    assert_eq!(wallet.recv().await.unwrap(), b"sign_tx: pay 1000 sats");

    wallet.send(b"signed_tx: 0xdeadbeef").await.unwrap();
    assert_eq!(dapp.recv().await.unwrap(), b"signed_tx: 0xdeadbeef");

    // 5. Closing one side cleanly closes the peer through the relay.
    wallet.close().await.unwrap();
    assert!(matches!(dapp.recv().await, Err(Error::Closed)));
    assert!(matches!(
        dapp.send(b"after close").await,
        Err(Error::Closed)
    ));
}
