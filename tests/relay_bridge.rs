#![cfg(all(not(target_arch = "wasm32"), feature = "relay"))]

mod common;

use common::{SHORT, WAIT, challenge, config, connect, join_frame, next, pair, ping_pong};
use common::{raw_join, raw_pair, ready, start};
use futures_util::SinkExt;
use std::time::Duration;
use tokio::time::{Instant, timeout};
use tokio_tungstenite::tungstenite::Message;
use wallet_session::relay::Config;
use wallet_session::*;

#[tokio::test]
async fn ping_before_join_allowed_and_ping_flood_disconnected() {
    let url = start(config()).await;
    let room = [6; 32];
    let mut ws = connect(&url).await;
    let (nonce, diff) = challenge(&mut ws).await;
    // A legitimate keep-alive Ping before Join must not disconnect the client.
    ws.send(Message::Ping(vec![1].into())).await.unwrap();
    ws.send(join_frame(
        room,
        Role::Initiator,
        solve_pow(&nonce, &room, Role::Initiator, diff),
    ))
    .await
    .unwrap();
    let mut peer = raw_join(&url, room, Role::Responder).await;
    assert_eq!(next(&mut ws).await, Some(ready()));
    assert_eq!(next(&mut peer).await, Some(ready()));

    // Flooding Pings in a waiting room or bridge disconnects promptly.
    let mut flooder = raw_join(&url, [7; 32], Role::Initiator).await;
    for _ in 0..16 {
        let _ = flooder.send(Message::Ping(vec![].into())).await;
    }
    assert_eq!(
        next(&mut flooder).await,
        None,
        "waiting ping flood disconnected"
    );

    let (mut a, mut b) = raw_pair(&url).await;
    for _ in 0..16 {
        let _ = a.send(Message::Ping(vec![].into())).await;
    }
    assert_eq!(next(&mut b).await, None, "bridged ping flood disconnected");
}

#[tokio::test]
async fn deadlines_and_liveness_keep_live_peers_and_drop_dead_ones() {
    // 1. Live pair survives multiple ping intervals.
    let url = start(Config {
        ping_interval: Duration::from_millis(40),
        pong_timeout: Duration::from_millis(120),
        data_idle_timeout: Duration::from_secs(5),
        ..config()
    })
    .await;
    let pairing = Pairing::generate().unwrap();
    let (mut dapp, mut wallet) = pair(&url, &pairing).await;
    let keepalive = tokio::spawn(async move {
        let _ = timeout(Duration::from_millis(200), wallet.recv()).await;
        wallet
    });
    let _ = timeout(Duration::from_millis(200), dapp.recv()).await;
    let mut wallet = keepalive.await.unwrap();
    ping_pong(&mut dapp, &mut wallet).await;

    // 2. wait_timeout drops an unpaired waiter.
    let url = start(Config {
        wait_timeout: Duration::from_millis(80),
        ..config()
    })
    .await;
    let mut lonely = raw_join(&url, [8; 32], Role::Initiator).await;
    assert_eq!(next(&mut lonely).await, None);

    // 3. data_idle_timeout drops a session even if Pongs keep flowing.
    let url = start(Config {
        ping_interval: Duration::from_millis(30),
        pong_timeout: Duration::from_secs(2),
        data_idle_timeout: Duration::from_millis(120),
        ..config()
    })
    .await;
    let (mut a, mut b) = raw_pair(&url).await;
    let (ra, rb) = tokio::join!(next(&mut a), next(&mut b));
    assert_eq!((ra, rb), (None, None));
}

#[tokio::test]
async fn frames_outside_the_protocol_are_disconnected() {
    let url = start(config()).await;
    for early in [Message::binary(vec![1]), Message::text("hi")] {
        let mut waiting = raw_join(
            &url,
            *Pairing::generate().unwrap().as_bytes(),
            Role::Responder,
        )
        .await;
        waiting.send(early).await.unwrap();
        assert_eq!(next(&mut waiting).await, None, "data before READY");
    }
    let (mut a, mut b) = raw_pair(&url).await;
    a.send(Message::binary(vec![1, 2, 3])).await.unwrap();
    assert_eq!(next(&mut b).await, Some(Message::binary(vec![1, 2, 3])));
    a.send(Message::text("hi")).await.unwrap();
    assert_eq!(next(&mut b).await, None, "text frame tears down both sides");
    assert_eq!(next(&mut a).await, None);
}

#[tokio::test]
async fn slow_reader_is_cut_off() {
    let fast = u32::MAX;
    let url = start(Config {
        write_timeout: SHORT,
        conn_bytes_per_sec: fast,
        conn_burst_bytes: fast,
        source_bytes_per_sec: fast,
        source_burst_bytes: fast,
        ..config()
    })
    .await;
    let (mut flooder, _never_reads) = raw_pair(&url).await;
    let flood = async {
        while flooder
            .send(Message::binary(vec![0; 60 << 10]))
            .await
            .is_ok()
        {}
    };
    timeout(WAIT, flood)
        .await
        .expect("relay kept buffering for a reader that never reads");
}

#[tokio::test]
async fn byte_metering_throttles_floods_without_breaking_traffic() {
    let url = start(Config {
        conn_bytes_per_sec: 256 << 10,
        conn_burst_bytes: 64 << 10,
        ..config()
    })
    .await;
    let (mut a, mut b) = raw_pair(&url).await;
    let started = Instant::now();
    let chunk = vec![9; 32 << 10];
    let send = async {
        for _ in 0..10 {
            a.send(Message::binary(chunk.clone())).await.unwrap();
        }
    };
    let receive = async {
        for _ in 0..10 {
            assert_eq!(next(&mut b).await, Some(Message::binary(chunk.clone())));
        }
    };
    tokio::join!(send, receive);
    // 320 KiB through a 64 KiB burst at 256 KiB/s takes about 1 s (loopback: milliseconds).
    let elapsed = started.elapsed();
    assert!(
        elapsed > Duration::from_millis(900) && elapsed < WAIT,
        "{elapsed:?}"
    );
}
