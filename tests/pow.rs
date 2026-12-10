#![cfg(all(not(target_arch = "wasm32"), feature = "relay"))]

mod common;

use common::{WAIT, challenge, config, connect, join_frame, next, start};
use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;
use wallet_session::relay::Config;
use wallet_session::*;

#[test]
fn pow_matches_spec_and_threshold_is_exact() {
    let (nonce, room) = ([1; 32], [2; 32]);
    let pow = solve_pow(&nonce, &room, Role::Responder, 12);
    let hash = blake3::Hasher::new()
        .update(&nonce)
        .update(&room)
        .update(&[Role::Responder as u8])
        .update(&pow.to_le_bytes())
        .finalize();
    let bits = u128::from_be_bytes(hash.as_bytes()[..16].try_into().unwrap()).leading_zeros();
    let zeros = u8::try_from(bits).unwrap();
    assert!(zeros >= 12);
    assert!(verify_pow(&nonce, &room, Role::Responder, pow, zeros));
    assert!(!verify_pow(&nonce, &room, Role::Responder, pow, zeros + 1));
    assert!(!verify_pow(&nonce, &room, Role::Responder, pow, u8::MAX));
    assert!(verify_pow(&nonce, &room, Role::Initiator, 0, 0));
    assert_eq!(Role::try_from(1), Ok(Role::Responder));
    assert_eq!(Role::try_from(2), Err(2));
}

#[tokio::test]
async fn pow_price_rises_with_load_and_source_pressure() {
    let url = start(Config {
        base_pow: 1,
        max_pow: 6,
        max_conns: 16,
        max_pre_join_per_source: 16,
        ..config()
    })
    .await;
    let mut held = Vec::new();
    for conns in 1..=16usize {
        let mut ws = connect(&url).await;
        let fill_bits = match conns * 100 / 16 {
            90.. => 4,
            75.. => 3,
            50.. => 2,
            25.. => 1,
            _ => 0,
        };
        let source_bits = match conns {
            0..=4 => 0,
            5..=8 => 1,
            _ => 2,
        };
        let expected = (1 + fill_bits + source_bits).min(6);
        assert_eq!(
            challenge(&mut ws).await.1,
            expected,
            "with {conns} connections"
        );
        held.push(ws);
    }
}

#[tokio::test]
async fn invalid_joins_are_disconnected() {
    const ROOM: [u8; 32] = [3; 32];
    let failing_pow = |nonce: &[u8; 32], difficulty| {
        let fails = |pow| !verify_pow(nonce, &ROOM, Role::Initiator, pow, difficulty);
        join_frame(
            ROOM,
            Role::Initiator,
            (0..).find(|&pow| fails(pow)).unwrap(),
        )
    };
    let other_roles_pow = |nonce: &[u8; 32], difficulty| {
        let valid = |role, pow| verify_pow(nonce, &ROOM, role, pow, difficulty);
        let pow = (0..).find(|&pow| valid(Role::Responder, pow) && !valid(Role::Initiator, pow));
        join_frame(ROOM, Role::Initiator, pow.unwrap())
    };
    type Make = fn(&[u8; 32], u8) -> Message;
    let cases: [(&str, Make); 5] = [
        ("failing PoW", failing_pow),
        ("PoW solved for the other role", other_roles_pow),
        ("unknown role", |_, _| {
            Message::binary([&ROOM[..], &[2], &[0; 8]].concat())
        }),
        ("short frame", |_, _| Message::binary(vec![0; JOIN_LEN - 1])),
        ("text frame", |_, _| Message::text("join")),
    ];
    let url = start(Config {
        base_pow: 8,
        ..config()
    })
    .await;
    for (name, make) in cases {
        let mut ws = connect(&url).await;
        let (nonce, difficulty) = challenge(&mut ws).await;
        ws.send(make(&nonce, difficulty)).await.unwrap();
        assert_eq!(next(&mut ws).await, None, "{name}");
    }
}

#[tokio::test]
async fn client_refuses_malformed_or_too_hard_challenges() {
    for challenge in [
        [&[0; 32][..], &[MAX_CLIENT_POW + 1]].concat(),
        vec![0; CHALLENGE_LEN - 1],
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            ws.send(Message::binary(challenge)).await.unwrap();
            let _ = ws.next().await;
        });
        let pairing = Pairing::generate().unwrap();
        let result = Channel::connect(&url, &pairing, Role::Initiator, WAIT).await;
        assert!(matches!(result, Err(Error::Protocol(_))));
    }
}
