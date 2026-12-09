//! Active-only connection accounting, source IP grouping, PoW pricing, and RAII guards.

use super::{Config, Ws, meter::Bucket};

use crate::Role;

use std::collections::{BTreeMap, HashMap, hash_map::Entry};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::oneshot;

pub(super) struct Shared {
    pub(super) cfg: Config,
    pub(super) state: Mutex<State>,
}

impl Shared {
    /// Never held across `.await`.
    /// Recovers from poison rather than cascading panics.
    pub(super) fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Active-only accounting.
/// Every entry belongs to a live connection and goes with it.
#[derive(Default)]
pub(super) struct State {
    pub(super) total_conns: usize,
    /// Not-yet-joined connections, oldest first. Dropping a sender evicts its connection.
    pub(super) pre_join: BTreeMap<u64, oneshot::Sender<()>>,
    pub(super) sources: HashMap<IpAddr, Source>,
    pub(super) v6_48: HashMap<u64, u32>,
    pub(super) waiting: HashMap<[u8; 32], Waiter>,
    next_id: u64,
}

pub(super) struct Source {
    pub(super) conns: u32,
    pub(super) pre_join: u32,
    pub(super) bucket: Bucket,
}

/// IPv4 (incl. IPv4-mapped IPv6) per address; IPv6 per /56, with its /48 for caps & PoW.
#[derive(Clone, Copy)]
pub(super) struct SourceKey {
    pub(super) ip: IpAddr,
    pub(super) v6_48: Option<u64>,
}

pub(super) struct Waiter {
    pub(super) id: u64,
    pub(super) role: Role,
    pub(super) peer_tx: oneshot::Sender<Peer>,
}

pub(super) struct Peer {
    pub(super) ws: Ws,
    /// Held for its `Drop`, which releases the accounting.
    pub(super) _conn: Conn,
}

impl SourceKey {
    fn new(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(v4) => Self {
                ip: v4.into(),
                v6_48: None,
            },
            IpAddr::V6(v6) => {
                let bits = u128::from(v6);
                let ip = Ipv6Addr::from(bits & !(u128::MAX >> 56)).into();
                Self {
                    ip,
                    v6_48: Some((bits >> 80) as u64),
                }
            }
        }
    }
}

impl State {
    pub(super) fn next_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    /// Charges a new, not-yet-joined connection to its source and IPv6 /48, if under caps.
    pub(super) fn attach(&mut self, cfg: &Config, ip: IpAddr) -> Option<SourceKey> {
        let key = SourceKey::new(ip);
        let (conns, pre_join) = self
            .sources
            .get(&key.ip)
            .map_or((0, 0), |s| (s.conns, s.pre_join));
        if conns >= cfg.max_conns_per_source || pre_join >= cfg.max_pre_join_per_source {
            return None;
        }
        if let Some(prefix) = key.v6_48
            && self.v6_48.get(&prefix).copied().unwrap_or(0) >= cfg.max_conns_per_v6_48
        {
            return None;
        }

        let source = self.sources.entry(key.ip).or_insert_with(|| Source {
            conns: 0,
            pre_join: 0,
            bucket: Bucket::new(cfg.source_bytes_per_sec, cfg.source_burst_bytes),
        });
        source.conns += 1;
        source.pre_join += 1;
        if let Some(prefix) = key.v6_48 {
            *self.v6_48.entry(prefix).or_default() += 1;
        }

        Some(key)
    }

    /// `base_pow`, plus up to 4 bits for relay fill and up to 4 bits for source (or IPv6 /48)
    /// pressure, capped at `max_pow`.
    pub(super) fn pow_difficulty(&self, cfg: &Config, source: Option<SourceKey>) -> u8 {
        let fill = [
            (self.total_conns, cfg.max_conns),
            (self.waiting.len(), cfg.max_waiting),
        ];
        let percent = fill
            .iter()
            .map(|&(used, cap)| used * 100 / cap.max(1))
            .max()
            .unwrap_or(0);
        let fill_bits = match percent {
            90.. => 4,
            75.. => 3,
            50.. => 2,
            25.. => 1,
            _ => 0,
        };

        let conns = source
            .and_then(|key| self.sources.get(&key.ip))
            .map_or(0, |s| s.conns);
        let prefix = source
            .and_then(|key| self.v6_48.get(&key.v6_48?))
            .copied()
            .unwrap_or(0);
        let source_bits = match conns.max(prefix) {
            0..=4 => 0,
            5..=8 => 1,
            9..=16 => 2,
            17..=32 => 3,
            _ => 4,
        };

        cfg.base_pow
            .saturating_add(fill_bits + source_bits)
            .min(cfg.max_pow)
    }
}

/// Admission, before reading a byte. Returns the accounting guard and a receiver that fires if
/// evicted pre-Join.
pub(super) fn admit(shared: &Arc<Shared>, peer: IpAddr) -> Option<(Conn, oneshot::Receiver<()>)> {
    let cfg = &shared.cfg;
    let peer = peer.to_canonical();
    let direct = cfg.trusted_proxies.is_empty();
    if !direct
        && !cfg
            .trusted_proxies
            .iter()
            .any(|proxy| proxy.contains(&peer))
    {
        return None;
    }

    let mut st = shared.lock();
    if st.total_conns >= cfg.max_conns && st.pre_join.is_empty() {
        return None;
    }

    let source = if direct {
        Some(st.attach(cfg, peer)?)
    } else {
        None
    };
    if st.total_conns < cfg.max_conns {
        st.total_conns += 1;
    } else {
        // Take over the oldest pre-Join slot so total_conns never exceeds the cap.
        // Dropping its sender wakes it to exit.
        st.pre_join.pop_first();
    }

    let id = st.next_id();
    let (evict_tx, evicted) = oneshot::channel();
    st.pre_join.insert(id, evict_tx);

    Some((
        Conn {
            shared: shared.clone(),
            id,
            source,
            pre_join: true,
        },
        evicted,
    ))
}

/// One connection's share of the accounting, released on drop.
pub(super) struct Conn {
    shared: Arc<Shared>,
    id: u64,
    source: Option<SourceKey>,
    pre_join: bool,
}

impl Conn {
    pub(super) fn source(&self) -> Option<SourceKey> {
        self.source
    }

    pub(super) fn source_ip(&self) -> Option<IpAddr> {
        self.source.map(|key| key.ip)
    }

    pub(super) fn set_source(&mut self, source: SourceKey) {
        self.source = Some(source);
    }

    /// Leaves the pre-Join queue after a valid Join.
    /// False if already evicted.
    pub(super) fn joined(&mut self) -> bool {
        let mut st = self.shared.lock();
        if st.pre_join.remove(&self.id).is_none() {
            return false;
        }

        self.pre_join = false;
        if let Some(source) = self.source.and_then(|key| st.sources.get_mut(&key.ip)) {
            source.pre_join = source.pre_join.saturating_sub(1);
        }

        true
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        let mut st = self.shared.lock();

        // An evicted connection's slot already belongs to the newcomer that evicted it.
        if !self.pre_join || st.pre_join.remove(&self.id).is_some() {
            st.total_conns = st.total_conns.saturating_sub(1);
        }

        let Some(key) = self.source else {
            return;
        };

        if let Entry::Occupied(mut entry) = st.sources.entry(key.ip) {
            let source = entry.get_mut();
            source.conns = source.conns.saturating_sub(1);
            source.pre_join = source.pre_join.saturating_sub(u32::from(self.pre_join));

            if source.conns == 0 {
                entry.remove();
            }
        }

        if let Some(prefix) = key.v6_48
            && let Entry::Occupied(mut entry) = st.v6_48.entry(prefix)
        {
            *entry.get_mut() = entry.get().saturating_sub(1);
            if *entry.get() == 0 {
                entry.remove();
            }
        }
    }
}

/// Removes this task's waiting entry on exit, unless a newer waiter replaced it.
pub(super) struct WaiterGuard {
    pub(super) shared: Arc<Shared>,
    pub(super) room: [u8; 32],
    pub(super) id: u64,
}

impl Drop for WaiterGuard {
    fn drop(&mut self) {
        let mut st = self.shared.lock();
        if st
            .waiting
            .get(&self.room)
            .is_some_and(|waiter| waiter.id == self.id)
        {
            st.waiting.remove(&self.room);
        }
    }
}
