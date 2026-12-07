//! Showcase end-to-end test: dApp <-> Wallet over a live relay with PQ encryption.
//!
//! Run on its own with: `cargo test --test e2e`

use std::time::Duration;
use tokio::net::TcpListener;
use wallet_session::relay::{self, Config};
use wallet_session::{Channel, Error, Pairing, Role};

#[tokio::test]
async fn dapp_and_wallet_exchange_pq_encrypted_messages_via_relay() {
    // 1. Start the relay on an ephemeral loopback port (uses default 14-bit PoW).
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_url = format!("ws://{}", listener.local_addr().unwrap());
    tokio::spawn(relay::serve(listener, Config::default()));

    // 2. dApp creates a pairing secret and renders a QR URI (secret stays in `#fragment`).
    let dapp_pairing = Pairing::generate().unwrap();
    let qr_uri = dapp_pairing.to_uri("wss://relay.example");

    // 3. Wallet scans the QR URI and extracts the relay URL and pairing secret.
    let (scanned_url, wallet_pairing) = Pairing::from_uri(&qr_uri).unwrap();
    assert_eq!(scanned_url, "wss://relay.example");

    // 4. Both connect to the relay, solve its PoW challenge, and complete the X-Wing (ML-KEM-768 + X25519) handshake.
    let wait = Duration::from_secs(10);
    let (dapp, wallet) = tokio::join!(
        Channel::connect(&relay_url, &dapp_pairing, Role::Initiator, wait),
        Channel::connect(&relay_url, &wallet_pairing, Role::Responder, wait),
    );
    let (mut dapp, mut wallet) = (dapp.unwrap(), wallet.unwrap());

    // 5. Exchange end-to-end ChaCha20-Poly1305 encrypted messages through the relay.
    dapp.send(b"sign_tx: pay 1000 sats").await.unwrap();
    assert_eq!(wallet.recv().await.unwrap(), b"sign_tx: pay 1000 sats");

    wallet.send(b"signed_tx: 0xdeadbeef").await.unwrap();
    assert_eq!(dapp.recv().await.unwrap(), b"signed_tx: 0xdeadbeef");

    // 6. Closing one side cleanly closes the peer through the relay.
    wallet.close().await.unwrap();
    assert!(matches!(dapp.recv().await, Err(Error::Closed)));
    assert!(matches!(
        dapp.send(b"after close").await,
        Err(Error::Closed)
    ));
}
