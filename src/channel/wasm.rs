//! Browser / Web Worker / Node.js Wasm transport and timer helpers backed by `web-sys`.

use super::{Error, Transport};
use crate::{MAX_MSG_BYTES, Role, verify_pow};

use futures_channel::mpsc::{self, Receiver};
use futures_util::StreamExt;
use futures_util::future::{Either, select};
use gloo_timers::future::TimeoutFuture;
use js_sys::{ArrayBuffer, Uint8Array};

use std::future::Future;
use std::pin::pin;
use std::time::Duration;

use wasm_bindgen::closure::Closure;
use wasm_bindgen::{JsCast, JsValue};
use web_sys::{BinaryType, MessageEvent, WebSocket};

/// Maximum unread frames buffered from `onmessage` (<= ~4 MiB at `MAX_MSG_BYTES`).
const MAX_RECV_QUEUE: usize = 64;

/// High-water mark on `WebSocket.bufferedAmount` (matches native 128 KiB).
const MAX_BUFFERED_AMOUNT: u32 = 128 << 10;

/// Hashes evaluated per slice before yielding back to the host event loop.
const POW_SLICE: u64 = 1 << 14;

/// Host `WebSocket` transport used by [`super::Channel`] on `wasm32`.
pub struct WasmWs {
    ws: WebSocket,
    rx: Receiver<Result<Vec<u8>, Error>>,
    _closures: [Closure<dyn FnMut(JsValue)>; 3],
}

impl WasmWs {
    pub(super) fn connect(relay_url: &str) -> Result<Self, Error> {
        validate_ws_url(relay_url)?;
        let ws =
            WebSocket::new(relay_url).map_err(|_| Error::Ws("failed to open WebSocket".into()))?;
        ws.set_binary_type(BinaryType::Arraybuffer);

        let (mut tx, rx) = mpsc::channel(MAX_RECV_QUEUE);
        let (mut err_tx, mut close_tx) = (tx.clone(), tx.clone());
        let (msg_ws, err_ws) = (ws.clone(), ws.clone());

        let onmessage = Closure::<dyn FnMut(JsValue)>::new(move |event: JsValue| {
            let item = event
                .dyn_into::<MessageEvent>()
                .ok()
                .and_then(|m| m.data().dyn_into::<ArrayBuffer>().ok())
                .map_or(Err(Error::Protocol("unexpected frame")), |buf| {
                    if buf.byte_length() as usize > MAX_MSG_BYTES {
                        Err(Error::Protocol("message too large"))
                    } else {
                        Ok(Uint8Array::new(&buf).to_vec())
                    }
                });
            let fatal = item.is_err();
            if tx.try_send(item).is_err() || fatal {
                tx.close_channel();
                let _ = msg_ws.close();
            }
        });
        let onerror = Closure::<dyn FnMut(JsValue)>::new(move |_| {
            let _ = err_tx.try_send(Err(Error::Ws("websocket error".into())));
            err_tx.close_channel();
            let _ = err_ws.close();
        });
        let onclose = Closure::<dyn FnMut(JsValue)>::new(move |_| close_tx.close_channel());

        ws.set_onmessage(Some(onmessage.as_ref().unchecked_ref()));
        ws.set_onerror(Some(onerror.as_ref().unchecked_ref()));
        ws.set_onclose(Some(onclose.as_ref().unchecked_ref()));

        Ok(Self {
            ws,
            rx,
            _closures: [onmessage, onerror, onclose],
        })
    }
}

impl Drop for WasmWs {
    fn drop(&mut self) {
        self.abort();
    }
}

impl Transport for WasmWs {
    type Frame = Vec<u8>;

    async fn send_binary(&mut self, data: Vec<u8>) -> Result<(), Error> {
        while self.ws.buffered_amount() > MAX_BUFFERED_AMOUNT {
            if self.ws.ready_state() != WebSocket::OPEN {
                return Err(Error::Closed);
            }
            TimeoutFuture::new(10).await;
        }
        if self.ws.ready_state() != WebSocket::OPEN {
            return Err(Error::Closed);
        }
        self.ws
            .send_with_u8_array(&data)
            .map_err(|_| Error::Ws("websocket send failed".into()))
    }

    async fn recv_binary(&mut self) -> Result<Vec<u8>, Error> {
        self.rx.next().await.unwrap_or(Err(Error::Closed))
    }

    async fn close(&mut self) -> Result<(), Error> {
        if matches!(
            self.ws.ready_state(),
            WebSocket::CONNECTING | WebSocket::OPEN
        ) {
            self.ws
                .close()
                .map_err(|_| Error::Ws("websocket close failed".into()))?;
        }
        // Wait for `onclose` so queued outgoing frames flush before returning.
        let _ = timeout(Duration::from_secs(5), async {
            while self.rx.next().await.is_some() {}
        })
        .await;
        Ok(())
    }

    fn abort(&mut self) {
        self.ws.set_onmessage(None);
        self.ws.set_onerror(None);
        self.ws.set_onclose(None);
        self.rx.close();
        while self.rx.try_recv().is_ok() {}
        if matches!(
            self.ws.ready_state(),
            WebSocket::CONNECTING | WebSocket::OPEN
        ) {
            let _ = self.ws.close();
        }
    }
}

pub(super) async fn timeout<F: Future>(duration: Duration, fut: F) -> Result<F::Output, Error> {
    let ms = duration.as_millis().min(i32::MAX as u128) as u32;
    match select(pin!(fut), pin!(TimeoutFuture::new(ms))).await {
        Either::Left((out, _)) => Ok(out),
        Either::Right(_) => Err(Error::Timeout),
    }
}

pub(super) async fn solve_pow_async(
    nonce: [u8; 32],
    room_id: [u8; 32],
    role: Role,
    difficulty: u8,
) -> Result<u64, Error> {
    let mut pow = 0u64;
    loop {
        for _ in 0..POW_SLICE {
            if verify_pow(&nonce, &room_id, role, pow, difficulty) {
                return Ok(pow);
            }
            pow = pow.wrapping_add(1);
        }
        TimeoutFuture::new(0).await;
    }
}

fn validate_ws_url(url: &str) -> Result<(), Error> {
    let rest = url
        .get(..6)
        .filter(|s| s.eq_ignore_ascii_case("wss://"))
        .map(|_| &url[6..])
        .or_else(|| {
            url.get(..5)
                .filter(|s| s.eq_ignore_ascii_case("ws://"))
                .map(|_| &url[5..])
        })
        .ok_or_else(|| Error::Ws("unsupported relay URL scheme".into()))?;
    if rest.is_empty()
        || url
            .bytes()
            .any(|b| b <= b' ' || b == 0x7f || matches!(b, b'#' | b'@' | b'\\'))
    {
        return Err(Error::Ws("invalid relay URL".into()));
    }
    Ok(())
}
