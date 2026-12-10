//! Waiting-room rendezvous matching and bidirectional WebSocket bridging.

use super::state::{Peer, Shared, Waiter, WaiterGuard};
use super::{Config, MAX_CONTROL_FRAMES, Ws, send};

use crate::{READY_BYTE, Role};

use futures_util::StreamExt;
use futures_util::stream::{SplitSink, SplitStream};

use std::collections::hash_map::Entry;
use std::pin::pin;
use std::sync::Arc;

use tokio::sync::oneshot;
use tokio::time::sleep;
use tokio_tungstenite::tungstenite::{Bytes, Message};

enum Enter {
    Paired(oneshot::Sender<Peer>),
    Waiting(u64, oneshot::Receiver<Peer>),
}

pub(super) async fn rendezvous(shared: &Arc<Shared>, mut me: Peer, room: [u8; 32], role: Role) {
    loop {
        match enter(shared, room, role) {
            Enter::Paired(waiter) => match waiter.send(me) {
                Ok(()) => return,
                // The waiter exited after we claimed it: become the waiter instead.
                Err(returned) => me = returned,
            },
            Enter::Waiting(id, peer_rx) => return wait(shared, me, room, id, peer_rx).await,
        }
    }
}

/// Under the lock.
/// Pair with an opposite-role waiter, or become the room's waiter.
fn enter(shared: &Arc<Shared>, room: [u8; 32], role: Role) -> Enter {
    let cfg = &shared.cfg;
    let mut guard = shared.lock();
    let st = &mut *guard;

    if let Entry::Occupied(waiter) = st.waiting.entry(room)
        && waiter.get().role != role
    {
        return Enter::Paired(waiter.remove().peer_tx);
    }

    // A same-role waiter is a stale reconnect (insert replaces it and drops its sender).
    // A new room in a full table evicts a random waiter.
    if !st.waiting.contains_key(&room) && st.waiting.len() >= cfg.max_waiting {
        let pick = getrandom::u64().unwrap_or(0) as usize;
        let victim = pick
            .checked_rem(st.waiting.len())
            .and_then(|i| st.waiting.keys().nth(i));
        if let Some(victim) = victim.copied() {
            st.waiting.remove(&victim);
        }
    }

    let id = st.next_id();
    let (peer_tx, peer_rx) = oneshot::channel();
    st.waiting.insert(room, Waiter { id, role, peer_tx });

    Enter::Waiting(id, peer_rx)
}

/// Holds the room until the counterpart arrives, then sends READY to both and bridges.
async fn wait(
    shared: &Arc<Shared>,
    mut me: Peer,
    room: [u8; 32],
    id: u64,
    mut peer_rx: oneshot::Receiver<Peer>,
) {
    let cfg = &shared.cfg;
    let _waiter = WaiterGuard {
        shared: shared.clone(),
        room,
        id,
    };

    let mut deadline = pin!(sleep(cfg.wait_timeout));
    let mut ping = pin!(sleep(cfg.ping_interval));
    let mut control = 0u32;

    let mut peer = loop {
        tokio::select! {
            biased; // If pairing and a deadline race, pairing wins.

            // An error means a newer same-role waiter replaced us, or we were evicted.
            paired = &mut peer_rx => match paired {
                Ok(peer) => break peer,
                Err(_) => return,
            },

            // Nothing but bounded keep-alives may arrive before READY.
            msg = me.ws.next() => match msg {
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {
                    control += 1;
                    if control > MAX_CONTROL_FRAMES {
                        return;
                    }
                }
                _ => return,
            },

            () = &mut ping => {
                if !send(&mut me.ws, Message::Ping(Bytes::new()), cfg.write_timeout).await {
                    return;
                }
                control = 0;
                ping.set(sleep(cfg.ping_interval));
            }

            () = &mut deadline => return,
        }
    };

    let ready = || Message::binary(vec![READY_BYTE]);
    if send(&mut me.ws, ready(), cfg.write_timeout).await
        && send(&mut peer.ws, ready(), cfg.write_timeout).await
    {
        bridge(me.ws, peer.ws, cfg).await;
    }
}

/// Forwards frames both ways. Both connection guards stay alive in the caller until return.
async fn bridge(a: Ws, b: Ws, cfg: &Config) {
    let (a_tx, a_rx) = a.split();
    let (b_tx, b_rx) = b.split();

    tokio::select! {
        () = pump(a_rx, b_tx, cfg) => {}
        () = pump(b_rx, a_tx, cfg) => {}
        () = sleep(cfg.max_session_lifetime) => {}
    }
}

/// One direction.
/// Forwards binary frames from `rx` to `tx`, pings `tx`,
/// and tracks `rx` liveness and data-idle deadlines.
async fn pump(mut rx: SplitStream<Ws>, mut tx: SplitSink<Ws, Message>, cfg: &Config) {
    let mut alive = pin!(sleep(cfg.pong_timeout));
    let mut idle = pin!(sleep(cfg.data_idle_timeout));
    let mut ping = pin!(sleep(cfg.ping_interval));
    let mut control = 0u32;

    loop {
        tokio::select! {
            msg = rx.next() => {
                let Some(Ok(msg)) = msg else { return };
                alive.set(sleep(cfg.pong_timeout));

                match msg {
                    Message::Binary(data) => {
                        idle.set(sleep(cfg.data_idle_timeout));
                        if !send(&mut tx, Message::Binary(data), cfg.write_timeout).await {
                            return;
                        }
                    }
                    Message::Ping(_) | Message::Pong(_) => {
                        control += 1;
                        if control > MAX_CONTROL_FRAMES {
                            return;
                        }
                    }
                    Message::Close(frame) => {
                        let _ = send(&mut tx, Message::Close(frame), cfg.write_timeout).await;
                        return;
                    }
                    Message::Text(_) | Message::Frame(_) => return,
                }
            }

            () = &mut ping => {
                if !send(&mut tx, Message::Ping(Bytes::new()), cfg.write_timeout).await {
                    return;
                }
                control = 0;
                ping.set(sleep(cfg.ping_interval));
            }

            () = &mut alive => return,
            () = &mut idle => return,
        }
    }
}
