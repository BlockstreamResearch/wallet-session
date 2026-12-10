#![cfg(all(not(target_arch = "wasm32"), feature = "relay"))]

mod common;

use common::{SHORT, challenge, config, connect, is_open, next, pair, ping_pong, raw_join};
use common::{ready, start};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};
use tokio_tungstenite::connect_async_with_config;
use tokio_tungstenite::tungstenite::Error as WsError;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use wallet_session::relay::Config;
use wallet_session::*;

#[tokio::test]
async fn pre_join_flood_is_evicted_so_a_real_pair_still_connects() {
    let flood_proof = Config {
        max_conns: 8,
        max_pre_join_per_source: 64,
        upgrade_timeout: Duration::from_secs(30),
        ..config()
    };
    let url = start(flood_proof).await;
    let addr = url.trim_start_matches("ws://");
    let mut slowloris = Vec::new();
    for _ in 0..8 {
        slowloris.push(TcpStream::connect(addr).await.unwrap());
    }
    sleep(SHORT).await;
    let pairing = Pairing::generate().unwrap();
    let (mut dapp, mut wallet) = pair(&url, &pairing).await;
    ping_pong(&mut dapp, &mut wallet).await;
    // Still exactly full (evicted slots were handed over, not freed): one more newcomer evicts one
    // more idler.
    let _newcomer = TcpStream::connect(addr).await.unwrap();
    let mut closed = Vec::new();
    for tcp in &mut slowloris {
        let read = timeout(SHORT, tcp.read(&mut [0; 1])).await;
        closed.push(matches!(read, Ok(Ok(0) | Err(_))));
    }
    assert_eq!(
        closed,
        [true, true, true, false, false, false, false, false],
        "oldest first"
    );
}

#[tokio::test]
async fn full_waiting_table_evicts_one_random_waiter() {
    let url = start(Config {
        max_waiting: 4,
        ..config()
    })
    .await;
    let mut decoys = Vec::new();
    for room in 0..4 {
        decoys.push(raw_join(&url, [room; 32], Role::Initiator).await);
    }
    sleep(SHORT).await;
    let pairing = Pairing::generate().unwrap();
    let (mut dapp, mut wallet) = pair(&url, &pairing).await;
    ping_pong(&mut dapp, &mut wallet).await;
    let mut open = 0;
    for decoy in &mut decoys {
        open += usize::from(is_open(decoy).await);
    }
    assert_eq!(open, 3);
}

#[tokio::test]
async fn same_role_reconnect_replaces_the_stale_waiter() {
    let url = start(config()).await;
    let room = [4; 32];
    let mut stale = raw_join(&url, room, Role::Initiator).await;
    sleep(SHORT).await;
    let mut fresh = raw_join(&url, room, Role::Initiator).await;
    assert_eq!(next(&mut stale).await, None);
    let mut wallet = raw_join(&url, room, Role::Responder).await;
    assert_eq!(next(&mut fresh).await, Some(ready()));
    assert_eq!(next(&mut wallet).await, Some(ready()));
}

#[tokio::test]
async fn ipv6_slash48_and_slash56_caps_isolate_sources() {
    let proxies = vec!["127.0.0.1/32".parse().unwrap()];
    let url = start(Config {
        trusted_proxies: proxies,
        max_conns_per_source: 2,
        max_conns_per_v6_48: 3,
        max_pre_join_per_source: 2,
        ..config()
    })
    .await;
    let upgrade = |ip: &str| {
        let mut req = url.as_str().into_client_request().unwrap();
        req.headers_mut().append("x-real-ip", ip.parse().unwrap());
        connect_async_with_config(req, Some(ws_config()), true)
    };
    let status = |res: Result<_, WsError>| match res {
        Ok(_) => 101,
        Err(WsError::Http(resp)) => resp.status().as_u16(),
        Err(e) => panic!("{e}"),
    };
    // Same /56 hits per-source cap at 2.
    let mut held = Vec::new();
    for ip in ["2001:db8:aaaa:0001::1", "2001:db8:aaaa:0001::2"] {
        let (mut ws, _) = upgrade(ip).await.unwrap();
        challenge(&mut ws).await;
        held.push(ws);
    }
    assert_eq!(status(upgrade("2001:db8:aaaa:0001::3").await), 429);
    // Different /56 inside the same /48 gets 1 more, then hits max_conns_per_v6_48 (3).
    let (mut ws, _) = upgrade("2001:db8:aaaa:0100::1").await.unwrap();
    challenge(&mut ws).await;
    held.push(ws);
    assert_eq!(status(upgrade("2001:db8:aaaa:0200::1").await), 429);
    // A different /48 is completely unaffected.
    assert_eq!(status(upgrade("2001:db8:bbbb:0001::1").await), 101);
}

#[tokio::test]
async fn direct_source_cap_and_counter_recovery_after_churn() {
    let url = start(Config {
        base_pow: 1,
        max_pow: 6,
        max_conns: 16,
        max_conns_per_source: 2,
        max_pre_join_per_source: 2,
        ..config()
    })
    .await;
    let mut a = connect(&url).await;
    let mut b = connect(&url).await;
    assert_eq!(challenge(&mut a).await.1, 1);
    assert_eq!(challenge(&mut b).await.1, 1);
    // Third connection from loopback is refused before upgrade.
    assert!(
        connect_async_with_config(&url, Some(ws_config()), true)
            .await
            .is_err()
    );
    drop((a, b));
    sleep(SHORT).await;
    // After churn, counters return to zero and loopback is admitted at base_pow again.
    let mut c = connect(&url).await;
    assert_eq!(challenge(&mut c).await.1, 1);
}

#[tokio::test]
async fn proxy_mode_trusts_only_proxies_and_requires_one_real_ip() {
    let url = start(Config {
        trusted_proxies: vec!["10.0.0.0/8".parse().unwrap()],
        ..config()
    })
    .await;
    assert!(
        connect_async_with_config(&url, None, false).await.is_err(),
        "direct peer refused"
    );

    let proxies = vec!["127.0.0.1/32".parse().unwrap()];
    let url = start(Config {
        trusted_proxies: proxies,
        max_pre_join_per_source: 1,
        ..config()
    })
    .await;
    let upgrade = |real_ips: &[&str]| {
        let mut request = url.as_str().into_client_request().unwrap();
        for ip in real_ips {
            request
                .headers_mut()
                .append("x-real-ip", ip.parse().unwrap());
        }
        connect_async_with_config(request, Some(ws_config()), true)
    };
    let status = |result: Result<_, WsError>| match result {
        Ok(_) => 101,
        Err(WsError::Http(response)) => response.status().as_u16(),
        Err(error) => panic!("{error}"),
    };
    assert_eq!(status(upgrade(&[]).await), 400);
    assert_eq!(status(upgrade(&["203.0.113.7", "203.0.113.8"]).await), 400);
    assert_eq!(status(upgrade(&["not-an-ip"]).await), 400);
    let (mut held, _) = upgrade(&["203.0.113.7"]).await.unwrap();
    challenge(&mut held).await;
    // That source's only pre-Join slot is taken; other sources are unaffected.
    assert_eq!(status(upgrade(&["203.0.113.7"]).await), 429);
    assert_eq!(status(upgrade(&["198.51.100.1"]).await), 101);
}
