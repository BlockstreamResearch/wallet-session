#![cfg(target_arch = "wasm32")]

use futures_util::future::join;
use std::time::Duration;

use wallet_session::channel::MAX_PLAINTEXT;
use wallet_session::{Channel, Error, Pairing, Role, solve_pow, verify_pow};
use wasm_bindgen_test::wasm_bindgen_test;

#[wasm_bindgen_test]
fn pairing_and_pow_work_in_wasm() {
    let a = Pairing::generate().unwrap();
    let b = Pairing::generate().unwrap();
    assert_ne!(a.room_id(), b.room_id());

    let uri = a.to_uri("wss://relay.example");
    let (relay_url, parsed) = Pairing::from_uri(&uri).unwrap();
    assert_eq!(relay_url, "wss://relay.example");
    assert_eq!(parsed.as_bytes(), a.as_bytes());
    assert_eq!(format!("{a:?}"), "Pairing([REDACTED])");

    let nonce = [0x42; 32];
    let room = a.room_id();
    let pow = solve_pow(&nonce, &room, Role::Initiator, 10);
    assert!(verify_pow(&nonce, &room, Role::Initiator, pow, 10));
    assert!(!verify_pow(&nonce, &room, Role::Responder, pow, 10));
}

#[wasm_bindgen_test]
async fn connect_rejects_invalid_urls_without_leaking_fragment() {
    let pairing = Pairing::generate().unwrap();
    let secret = "deadbeef".repeat(8);
    let uri_with_fragment = format!("wss://relay.example#{secret}");
    let bad_with_token = format!("wss://[bad/?token={secret}");

    for bad in [
        "https://relay.example",
        "http://relay.example",
        "wss://",
        "ws://",
        "wss://relay.example with space",
        "wss://user@relay.example",
        "wss://relay.example\\@evil.example/",
        uri_with_fragment.as_str(),
        bad_with_token.as_str(),
    ] {
        let Err(Error::Ws(msg)) =
            Channel::connect(bad, &pairing, Role::Initiator, Duration::from_secs(1)).await
        else {
            panic!("expected Error::Ws for {bad}");
        };
        assert!(
            !msg.contains(&secret),
            "error leaked sensitive URL contents: {msg}"
        );
    }
}

#[wasm_bindgen_test]
async fn connect_end_to_end_through_relay_when_configured() {
    let Some(relay_url) = option_env!("WASM_RELAY_URL") else {
        return;
    };

    let pairing = Pairing::generate().unwrap();
    let uri = pairing.to_uri("wss://relay.example");
    let (_, scanned) = Pairing::from_uri(&uri).unwrap();

    let wait = Duration::from_secs(15);
    let (dapp, wallet) = join(
        Channel::connect(relay_url, &pairing, Role::Initiator, wait),
        Channel::connect(relay_url, &scanned, Role::Responder, wait),
    )
    .await;
    let (mut dapp, mut wallet) = (dapp.unwrap(), wallet.unwrap());

    dapp.send(b"sign_tx: wasm hello").await.unwrap();
    assert_eq!(wallet.recv().await.unwrap(), b"sign_tx: wasm hello");

    wallet.send(b"signed_tx: ok").await.unwrap();
    assert_eq!(dapp.recv().await.unwrap(), b"signed_tx: ok");

    let largest = vec![0x5a; MAX_PLAINTEXT];
    wallet.send(&largest).await.unwrap();
    assert_eq!(dapp.recv().await.unwrap(), largest);

    assert!(matches!(
        wallet.send(&[0; MAX_PLAINTEXT + 1]).await,
        Err(Error::TooLarge)
    ));
    // Oversized send does not poison the channel.
    wallet.send(b"still alive").await.unwrap();
    assert_eq!(dapp.recv().await.unwrap(), b"still alive");

    wallet.close().await.unwrap();
    assert!(matches!(dapp.recv().await, Err(Error::Closed)));
    assert!(matches!(dapp.send(b"late").await, Err(Error::Closed)));

    // Verify peer_wait timeout triggers cleanly when no counterpart joins.
    let lonely = Pairing::generate().unwrap();
    let result = Channel::connect(
        relay_url,
        &lonely,
        Role::Initiator,
        Duration::from_millis(100),
    )
    .await;
    assert!(matches!(result, Err(Error::Timeout)));
}
