#![cfg(all(not(target_arch = "wasm32"), feature = "relay"))]

mod common;

use common::{WAIT, config, forward, honest_session, mitm, ping_pong, put, start, take};
use futures_util::StreamExt;
use std::{io::ErrorKind, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use wallet_session::channel::MAX_PLAINTEXT;
use wallet_session::*;

#[tokio::test]
async fn pq_channel_end_to_end_through_relay() {
    let url = start(config()).await;
    let pairing = Pairing::generate().unwrap();
    let uri = pairing.to_uri("wss://relay.example");
    let (relay_url, scanned) = Pairing::from_uri(&uri).unwrap();
    assert_eq!(relay_url, "wss://relay.example");
    let (dapp, wallet) = tokio::join!(
        Channel::connect(&url, &pairing, Role::Initiator, WAIT),
        Channel::connect(&url, &scanned, Role::Responder, WAIT),
    );
    let (mut dapp, mut wallet) = (dapp.unwrap(), wallet.unwrap());
    for _ in 0..3 {
        ping_pong(&mut dapp, &mut wallet).await;
    }
    let largest = vec![0x5a; MAX_PLAINTEXT];
    wallet.send(&largest).await.unwrap();
    assert_eq!(dapp.recv().await.unwrap(), largest);
    assert!(matches!(
        wallet.send(&[0; MAX_PLAINTEXT + 1]).await,
        Err(Error::TooLarge)
    ));
    ping_pong(&mut dapp, &mut wallet).await; // An oversized send poisons nothing.

    wallet.close().await.unwrap();
    assert!(
        matches!(dapp.recv().await, Err(Error::Closed)),
        "relay forwards clean close"
    );
    assert!(matches!(dapp.send(b"late").await, Err(Error::Closed)));
}

#[test]
fn pairing_uri_is_strict_and_secret_is_redacted() {
    let pairing = Pairing::from_bytes([0xab; 32]);
    let hex = "ab".repeat(32);
    assert_eq!(
        pairing.to_uri("wss://r.example"),
        format!("wss://r.example#{hex}")
    );
    assert_eq!(format!("{pairing:?}"), "Pairing([REDACTED])");
    let upper = Pairing::from_uri(&format!("wss://r#{}", hex.to_uppercase()))
        .unwrap()
        .1;
    assert_eq!(upper.as_bytes(), pairing.as_bytes());
    for bad in [
        format!("#{hex}"),
        format!("ws://r.example#{hex}"),
        format!("http://r.example#{hex}"),
        format!("wss://#{hex}"),
        format!("wss://r.example#extra#{hex}"),
        format!("wss://r.example space#{hex}"),
        format!("wss://user@r.example#{hex}"),
        format!("wss://r.example\\@evil.example#{hex}"),
        "wss://r".to_owned(),
        format!("wss://r#{}", &hex[1..]),
        format!("wss://r#{hex}0"),
        format!("wss://r#+{}", &hex[1..]),
        format!("wss://r#{}g", &hex[1..]),
        format!("wss://r#{}#", &hex[1..]),
    ] {
        assert!(Pairing::from_uri(&bad).is_none(), "accepted {bad}");
    }
    assert_ne!(pairing.room_id(), *pairing.as_bytes());
    assert_ne!(Pairing::generate().unwrap().room_id(), pairing.room_id());
}

#[tokio::test]
async fn wss_urls_negotiate_tls() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("wss://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let _hello = tcp.read(&mut [0; 1024]).await;
        tcp.write_all(b"HTTP/1.1 400 not TLS\r\n\r\n")
            .await
            .unwrap();
    });
    let result = Channel::connect(&url, &Pairing::generate().unwrap(), Role::Initiator, WAIT).await;
    // rustls ran the handshake and rejected the plaintext reply (rather than failing to initialize
    // TLS).
    let Err(Error::Ws(error)) = result else {
        panic!("expected a TLS failure")
    };
    assert!(
        matches!(&*error, WsError::Io(e) if e.kind() == ErrorKind::InvalidData),
        "{error}"
    );
}

#[tokio::test]
async fn wrong_pairing_secret_is_rejected() {
    let mut m = mitm([1; 32], [2; 32]).await;
    forward(&mut m.to_i, &mut m.to_r, |_| {}).await;
    assert!(matches!(m.responder.await.unwrap(), Err(Error::Auth)));
}

#[tokio::test]
async fn tampered_or_truncated_handshake_is_rejected() {
    type Edit = fn(&mut Vec<u8>);
    let cases: [(usize, &str, Edit); 7] = [
        (1, "ek", |f| f[0] ^= 1),
        (1, "mac1", |f| f[1247] ^= 1),
        (1, "truncated", |f| f.truncate(1247)),
        (2, "ML-KEM ciphertext", |f| f[0] ^= 1),
        (2, "non-contributory X25519 share", |f| {
            f[1088..1120].fill(0)
        }),
        (2, "confirm_r", |f| f[1151] ^= 1),
        (3, "confirm_i", |f| f[0] ^= 1),
    ];
    for (message, name, edit) in cases {
        let mut m = mitm([9; 32], [9; 32]).await;
        let edit_if = |n: usize| {
            move |f: &mut Vec<u8>| {
                if n == message {
                    edit(f)
                }
            }
        };
        forward(&mut m.to_i, &mut m.to_r, edit_if(1)).await;
        let victim = if message == 1 {
            m.responder
        } else {
            forward(&mut m.to_r, &mut m.to_i, edit_if(2)).await;
            if message == 2 {
                m.initiator
            } else {
                forward(&mut m.to_i, &mut m.to_r, edit_if(3)).await;
                m.responder
            }
        };
        match victim.await.unwrap() {
            Err(Error::Protocol(_)) if name == "truncated" => {}
            Err(Error::Auth) if name != "truncated" => {}
            other => panic!("{name}: {:?}", other.err()),
        }
    }
    // A rejected confirm_r is never answered with confirm_i.
    let mut m = mitm([9; 32], [9; 32]).await;
    forward(&mut m.to_i, &mut m.to_r, |_| {}).await;
    forward(&mut m.to_r, &mut m.to_i, |f| f[1151] ^= 1).await;
    assert!(m.initiator.await.unwrap().is_err());
    assert!(!matches!(m.to_i.next().await, Some(Ok(Message::Binary(_)))));
}

#[tokio::test]
async fn data_phase_rejects_tampering_replay_reordering_and_reflection() {
    type Attack = fn(Vec<u8>, Vec<u8>) -> Vec<u8>;
    let attacks: [(&str, Attack); 4] = [
        ("bit flip", |mut first, _| {
            first[3] ^= 0x80;
            first
        }),
        ("truncation", |first, _| first[..first.len() - 1].to_vec()),
        ("reordering", |_, second| second),
        ("garbage", |_, _| vec![0; 64]),
    ];
    for (name, attack) in attacks {
        let (mut m, mut dapp, mut wallet) = honest_session().await;
        dapp.send(b"first").await.unwrap();
        dapp.send(b"second").await.unwrap();
        let (first, second) = (take(&mut m.to_i).await, take(&mut m.to_i).await);
        assert_eq!(first.len(), b"first".len() + 16);
        put(&mut m.to_r, attack(first.clone(), second)).await;
        assert!(matches!(wallet.recv().await, Err(Error::Auth)), "{name}");
        put(&mut m.to_r, first).await; // Poisoned: even the genuine frame is refused.
        assert!(matches!(wallet.recv().await, Err(Error::Closed)), "{name}");
    }

    let (mut m, mut dapp, mut wallet) = honest_session().await;
    dapp.send(b"same").await.unwrap();
    dapp.send(b"same").await.unwrap();
    let (first, second) = (take(&mut m.to_i).await, take(&mut m.to_i).await);
    assert_ne!(first, second, "fresh nonce per message");
    put(&mut m.to_r, first.clone()).await;
    assert_eq!(wallet.recv().await.unwrap(), b"same");
    put(&mut m.to_r, first).await;
    assert!(matches!(wallet.recv().await, Err(Error::Auth)), "replay");

    let (mut m, mut dapp, mut wallet) = honest_session().await;
    dapp.send(b"echo").await.unwrap();
    wallet.send(b"echo").await.unwrap();
    let (from_dapp, from_wallet) = (take(&mut m.to_i).await, take(&mut m.to_r).await);
    put(&mut m.to_i, from_dapp).await;
    put(&mut m.to_r, from_wallet).await;
    assert!(
        matches!(dapp.recv().await, Err(Error::Auth)),
        "reflection to the initiator"
    );
    assert!(
        matches!(wallet.recv().await, Err(Error::Auth)),
        "reflection to the responder"
    );
}

#[tokio::test]
async fn cancelled_send_poisons_channel_and_recv_is_cancel_safe() {
    let (mut m, mut dapp, mut wallet) = honest_session().await;
    // Cancel recv before any message arrives; next recv still works cleanly.
    let _ = timeout(Duration::from_millis(10), wallet.recv()).await;
    dapp.send(b"hello").await.unwrap();
    forward(&mut m.to_i, &mut m.to_r, |_| {}).await;
    assert_eq!(wallet.recv().await.unwrap(), b"hello");

    // Fill the 1 MiB duplex buffer without reading so send() blocks mid-write, then drop it.
    let big = vec![0x42; MAX_PLAINTEXT];
    let mut cancelled = false;
    for _ in 0..32 {
        if timeout(Duration::from_millis(5), dapp.send(&big))
            .await
            .is_err()
        {
            cancelled = true;
            break;
        }
    }
    assert!(cancelled, "expected duplex buffer to apply backpressure");
    assert!(matches!(
        dapp.send(b"after cancel").await,
        Err(Error::Closed)
    ));
}
