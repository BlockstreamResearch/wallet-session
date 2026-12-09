//! Token bucket and wire-level read metering below tungstenite.

use super::state::Shared;

use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{Instant, Sleep, sleep};

/// A token bucket over bytes.
pub(super) struct Bucket {
    tokens: f64,
    rate: f64,
    burst: f64,
    updated: Instant,
}

impl Bucket {
    pub(super) fn new(bytes_per_sec: u32, burst: u32) -> Self {
        let burst = f64::from(burst);
        Self {
            tokens: burst,
            rate: f64::from(bytes_per_sec),
            burst,
            updated: Instant::now(),
        }
    }

    /// Refills for the elapsed time.
    /// Returns the whole bytes available.
    fn refill(&mut self, now: Instant) -> usize {
        let elapsed = now.saturating_duration_since(self.updated).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.rate).min(self.burst);
        self.updated = self.updated.max(now);
        self.tokens.max(0.0) as usize
    }

    /// Time until a worthwhile read (up to 1 KiB) is available.
    fn wait(&self) -> Duration {
        let target = self.burst.min(1024.0);
        let deficit = (target - self.tokens).max(0.0);
        Duration::try_from_secs_f64(deficit / self.rate).unwrap_or(Duration::MAX)
    }

    fn charge(&mut self, bytes: usize) {
        self.tokens -= bytes as f64;
    }
}

/// Meters reads below tungstenite against the connection's bucket and (once known)
/// the source's shared bucket.
/// Writes pass straight through.
pub(super) struct MeteredStream {
    inner: TcpStream,
    shared: Arc<Shared>,
    source: Option<IpAddr>,
    bucket: Bucket,
    throttle: Option<Pin<Box<Sleep>>>,
}

impl MeteredStream {
    pub(super) fn new(inner: TcpStream, shared: Arc<Shared>, source: Option<IpAddr>) -> Self {
        let bucket = Bucket::new(shared.cfg.conn_bytes_per_sec, shared.cfg.conn_burst_bytes);
        Self {
            inner,
            shared,
            source,
            bucket,
            throttle: None,
        }
    }

    pub(super) fn set_source(&mut self, source: Option<IpAddr>) {
        self.source = source;
    }

    /// Bytes the next read may take, or how long to wait for tokens.
    fn budget(&mut self) -> Result<usize, Duration> {
        const READ_CHUNK: usize = 16 << 10;

        let now = Instant::now();
        let mut st = self.shared.lock();
        let source = self.source.and_then(|ip| st.sources.get_mut(&ip));
        let buckets = std::iter::once(&mut self.bucket).chain(source.map(|s| &mut s.bucket));

        let (mut budget, mut wait) = (READ_CHUNK, Duration::ZERO);
        for bucket in buckets {
            budget = budget.min(bucket.refill(now));
            wait = wait.max(bucket.wait());
        }

        match budget {
            0 => Err(wait.clamp(Duration::from_millis(1), Duration::from_secs(1))),
            budget => Ok(budget),
        }
    }

    /// Charges bytes actually read.
    /// Concurrent reads may briefly overdraw a source bucket.
    fn charge(&mut self, bytes: usize) {
        self.bucket.charge(bytes);
        let mut st = self.shared.lock();
        if let Some(source) = self.source.and_then(|ip| st.sources.get_mut(&ip)) {
            source.bucket.charge(bytes);
        }
    }
}

impl AsyncRead for MeteredStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();

        let budget = loop {
            if let Some(throttle) = &mut this.throttle {
                ready!(throttle.as_mut().poll(cx));
                this.throttle = None;
            }
            match this.budget() {
                Ok(budget) => break budget,
                Err(wait) => this.throttle = Some(Box::pin(sleep(wait))),
            }
        };

        let mut limited = ReadBuf::new(buf.initialize_unfilled_to(budget.min(buf.remaining())));
        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut limited))?;

        let read = limited.filled().len();
        buf.advance(read);
        this.charge(read);

        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for MeteredStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
