#![allow(dead_code)]

use futures_util::{SinkExt, StreamExt};
use std::time::Duration;
use tokio::io::DuplexStream;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async_with_config};
use wallet_session::relay::{self, Config};
use wallet_session::*;

pub type Client = WebSocketStream<MaybeTlsStream<TcpStream>>;
pub type Mem = WebSocketStream<DuplexStream>;

pub const WAIT: Duration = Duration::from_secs(5);
pub const SHORT: Duration = Duration::from_millis(200);

/// Cheap PoW keeps tests fast; individual tests override what they exercise.
pub fn config() -> Config {
    Config {
        base_pow: 2,
        max_pow: 8,
        ..Config::default()
    }
}

pub async fn start(config: Config) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    tokio::spawn(relay::serve(listener, config));
    url
}

pub async fn pair(url: &str, pairing: &Pairing) -> (Channel, Channel) {
    let (dapp, wallet) = tokio::join!(
        Channel::connect(url, pairing, Role::Initiator, WAIT),
        Channel::connect(url, pairing, Role::Responder, WAIT),
    );
    (dapp.unwrap(), wallet.unwrap())
}

pub async fn ping_pong(dapp: &mut Channel, wallet: &mut Channel) {
    dapp.send(b"sign this").await.unwrap();
    assert_eq!(wallet.recv().await.unwrap(), b"sign this");
    wallet.send(b"signed").await.unwrap();
    assert_eq!(dapp.recv().await.unwrap(), b"signed");
}

pub async fn connect(url: &str) -> Client {
    connect_async_with_config(url, Some(ws_config()), true)
        .await
        .unwrap()
        .0
}

pub async fn challenge(ws: &mut Client) -> ([u8; 32], u8) {
    let Some(Message::Binary(frame)) = next(ws).await else {
        panic!("no challenge")
    };
    let [nonce @ .., difficulty] = <[u8; CHALLENGE_LEN]>::try_from(&*frame).unwrap();
    (nonce, difficulty)
}

pub fn join_frame(room: [u8; 32], role: Role, pow: u64) -> Message {
    let frame = [&room[..], &[role as u8], &pow.to_le_bytes()].concat();
    assert_eq!(frame.len(), JOIN_LEN);
    Message::binary(frame)
}

pub async fn raw_join(url: &str, room: [u8; 32], role: Role) -> Client {
    let mut ws = connect(url).await;
    let (nonce, difficulty) = challenge(&mut ws).await;
    ws.send(join_frame(
        room,
        role,
        solve_pow(&nonce, &room, role, difficulty),
    ))
    .await
    .unwrap();
    ws
}

pub async fn raw_pair(url: &str) -> (Client, Client) {
    let room = *Pairing::generate().unwrap().as_bytes();
    let mut a = raw_join(url, room, Role::Initiator).await;
    let mut b = raw_join(url, room, Role::Responder).await;
    assert_eq!(next(&mut a).await, Some(ready()));
    assert_eq!(next(&mut b).await, Some(ready()));
    (a, b)
}

pub fn ready() -> Message {
    Message::binary(vec![READY_BYTE])
}

/// Next non-keepalive message, or `None` once the relay has closed the socket.
pub async fn next(ws: &mut Client) -> Option<Message> {
    loop {
        match timeout(WAIT, ws.next()).await.expect("relay stalled") {
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
            Some(Ok(Message::Close(_)) | Err(_)) | None => return None,
            Some(Ok(msg)) => return Some(msg),
        }
    }
}

pub async fn is_open(ws: &mut Client) -> bool {
    timeout(SHORT, ws.next()).await.is_err()
}

pub struct Mitm {
    pub to_i: Mem,
    pub to_r: Mem,
    pub initiator: JoinHandle<Result<Channel<DuplexStream>, Error>>,
    pub responder: JoinHandle<Result<Channel<DuplexStream>, Error>>,
}

async fn mem_pair() -> (Mem, Mem) {
    let (a, b) = tokio::io::duplex(1 << 20);
    let config = Some(ws_config());
    let client = tokio_tungstenite::client_async_with_config("ws://mitm/", a, config);
    let (client, server) = tokio::join!(
        client,
        tokio_tungstenite::accept_async_with_config(b, config)
    );
    (client.unwrap().0, server.unwrap())
}

pub async fn mitm(initiator_secret: [u8; 32], responder_secret: [u8; 32]) -> Mitm {
    let ((i_ws, to_i), (r_ws, to_r)) = (mem_pair().await, mem_pair().await);
    let run = |ws, secret, role| {
        tokio::spawn(
            async move { Channel::handshake(ws, &Pairing::from_bytes(secret), role).await },
        )
    };
    let initiator = run(i_ws, initiator_secret, Role::Initiator);
    let responder = run(r_ws, responder_secret, Role::Responder);
    Mitm {
        to_i,
        to_r,
        initiator,
        responder,
    }
}

pub async fn take(from: &mut Mem) -> Vec<u8> {
    match timeout(WAIT, from.next()).await.unwrap() {
        Some(Ok(Message::Binary(frame))) => frame.to_vec(),
        other => panic!("expected a frame, got {other:?}"),
    }
}

pub async fn put(to: &mut Mem, frame: Vec<u8>) {
    to.send(Message::binary(frame)).await.unwrap();
}

/// Moves one frame across the middle, letting `edit` tamper with it; returns its length.
pub async fn forward(from: &mut Mem, to: &mut Mem, edit: impl FnOnce(&mut Vec<u8>)) -> usize {
    let mut frame = take(from).await;
    let len = frame.len();
    edit(&mut frame);
    put(to, frame).await;
    len
}

pub async fn honest_session() -> (Mitm, Channel<DuplexStream>, Channel<DuplexStream>) {
    let mut m = mitm([7; 32], [7; 32]).await;
    assert_eq!(forward(&mut m.to_i, &mut m.to_r, |_| {}).await, 1216 + 32);
    assert_eq!(forward(&mut m.to_r, &mut m.to_i, |_| {}).await, 1120 + 32);
    assert_eq!(forward(&mut m.to_i, &mut m.to_r, |_| {}).await, 32);
    let initiator = (&mut m.initiator).await.unwrap().unwrap();
    let responder = (&mut m.responder).await.unwrap().unwrap();
    (m, initiator, responder)
}
