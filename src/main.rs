//! Relay binary. Environment:
//! - `BIND_ADDR` (or `RELAY_PORT` on `0.0.0.0`): relay listener (default `127.0.0.1:8080`).
//! - `HEALTH_ADDR` (or `HEALTH_PORT` on `0.0.0.0`): health responder (default `127.0.0.1:8081`;
//!   empty disables).
//! - `TRUSTED_PROXIES` (or `APPLICATION__TRUSTED_PROXIES`): comma-separated IPs/CIDRs; when set,
//!   only these may connect and each must send `X-Real-IP`.
#![forbid(unsafe_code)]

use ipnet::IpNet;

use std::{env, error::Error, net::IpAddr, sync::Arc, time::Duration};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};

use wallet_session::relay::{self, Config};

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let bind_addr = addr_from_env("BIND_ADDR", "RELAY_PORT", "127.0.0.1:8080");
    let health_addr = addr_from_env("HEALTH_ADDR", "HEALTH_PORT", "127.0.0.1:8081");
    let proxies_raw = env::var("APPLICATION__TRUSTED_PROXIES")
        .or_else(|_| env::var("TRUSTED_PROXIES"))
        .unwrap_or_default();

    let trusted_proxies: Vec<IpNet> = proxies_raw
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            let net = entry
                .parse::<IpNet>()
                .or_else(|_| entry.parse::<IpAddr>().map(IpNet::from))
                .map_err(|e| format!("invalid TRUSTED_PROXIES entry {entry:?}: {e}"))?;
            if net.prefix_len() == 0 {
                return Err(format!("TRUSTED_PROXIES must not include wildcard {net}"));
            }
            Ok(net)
        })
        .collect::<Result<_, _>>()?;
    let config = Config {
        trusted_proxies,
        ..Config::default()
    };

    let listener = TcpListener::bind(bind_addr).await?;
    if !health_addr.is_empty() {
        tokio::spawn(health(TcpListener::bind(health_addr).await?));
    }

    let addr = listener.local_addr()?;
    let mode = if config.trusted_proxies.is_empty() {
        "direct"
    } else {
        "proxy"
    };
    eprintln!("relay listening on {addr} ({mode} mode)");
    if addr.ip().is_loopback() && config.trusted_proxies.is_empty() {
        eprintln!("warning: loopback in direct mode; set TRUSTED_PROXIES if fronted by a proxy");
    }

    tokio::select! {
        () = relay::serve(listener, config) => {}
        result = tokio::signal::ctrl_c() => result?,
        result = terminated() => result?,
    }

    Ok(())
}

/// Resolves a listener address from `addr_var`, falling back to `0.0.0.0:{port_var}` or `default`.
fn addr_from_env(addr_var: &str, port_var: &str, default: &str) -> String {
    if let Ok(addr) = env::var(addr_var) {
        return addr;
    }
    match env::var(port_var) {
        Ok(port) if !port.is_empty() => format!("0.0.0.0:{port}"),
        _ => default.to_owned(),
    }
}

/// Answers up to 64 concurrent probes with `200 OK` JSON, separate from and exempt from the relay
/// listener's limits.
async fn health(listener: TcpListener) {
    const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"status\":\"ok\"}";

    let slots = Arc::new(Semaphore::new(64));

    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            sleep(Duration::from_millis(50)).await;
            continue;
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };

        tokio::spawn(async move {
            // Read the request first: closing with unread input would reset the connection.
            let reply = async {
                let _request = stream.read(&mut [0; 1024]).await?;
                stream.write_all(OK).await
            };
            let _ = timeout(Duration::from_secs(1), reply).await;
            drop(permit);
        });
    }
}

#[cfg(unix)]
async fn terminated() -> std::io::Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    signal(SignalKind::terminate())?.recv().await;
    Ok(())
}

#[cfg(not(unix))]
async fn terminated() -> std::io::Result<()> {
    std::future::pending().await
}
