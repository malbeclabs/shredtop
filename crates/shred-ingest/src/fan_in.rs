//! Multi-source fan-in with deduplication and lead-time measurement.
//!
//! [`FanInSource`] accepts any number of [`TxSource`] implementations, starts each on
//! its own thread(s), and merges their output into a single `Sender<DecodedTx>`.
//!
//! Deduplication is keyed on `signatures[0]` of each transaction. The first source to
//! deliver a given transaction wins and forwards it downstream; later arrivals of the
//! same transaction are counted as duplicates. When a shred source and an RPC source
//! both deliver the same transaction, their receive timestamps are compared to compute
//! the shred lead time (positive = shred arrived before RPC).

use crate::leader_cache::LeaderCache;
use crate::receiver::CaptureEvent;
use crossbeam_channel::Sender;
use dashmap::DashMap;
use solana_pubkey::Pubkey;
use std::collections::HashSet;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::thread::JoinHandle;

use crate::decoder::DecodedTx;
use crate::metrics;
use crate::shred_race::{RaceMode, ShredRaceTracker};
use crate::source_metrics::SourceMetrics;

// ---------------------------------------------------------------------------
// TxSource trait
// ---------------------------------------------------------------------------

/// A pluggable transaction source that can be wired into [`FanInSource`].
pub trait TxSource: Send + 'static {
    fn name(&self) -> &'static str;
    /// Returns true if this source is an RPC source (used for lead-time direction).
    fn is_rpc(&self) -> bool {
        false
    }
    /// Start all threads for this source. The source writes decoded transactions to
    /// `tx` and increments `metrics` counters as it operates.
    /// `race` is `Some` only for shred-tier sources; other sources should accept and
    /// ignore it (parameter named `_race`).
    fn start(
        self: Box<Self>,
        tx: Sender<DecodedTx>,
        metrics: Arc<SourceMetrics>,
        race: Option<Arc<ShredRaceTracker>>,
    ) -> Vec<JoinHandle<()>>;
}

// ---------------------------------------------------------------------------
// ShredTxSource
// ---------------------------------------------------------------------------

/// Wraps [`ShredReceiver`] + [`ShredDecoder`] into a single [`TxSource`].
pub struct ShredTxSource {
    /// Display name for this source (e.g. "edge-solana-shreds", "jito-shredstream")
    pub name: &'static str,
    pub multicast_addr: String,
    pub port: u16,
    pub interface: String,
    pub pin_recv_core: Option<usize>,
    pub pin_decode_core: Option<usize>,
    pub shred_version: Option<u16>,
    /// Optional capture channel; forwarded to ShredReceiver for the hot-path tap.
    pub capture_tx: Option<crossbeam_channel::Sender<CaptureEvent>>,
    /// DZ heartbeat port. Defaults to 5765 if None.
    pub heartbeat_port: Option<u16>,
}

impl TxSource for ShredTxSource {
    fn name(&self) -> &'static str {
        self.name
    }

    fn is_rpc(&self) -> bool {
        false
    }

    fn start(
        self: Box<Self>,
        tx: Sender<DecodedTx>,
        metrics: Arc<SourceMetrics>,
        race: Option<Arc<ShredRaceTracker>>,
    ) -> Vec<JoinHandle<()>> {
        let (shred_tx, shred_rx) = crossbeam_channel::bounded(4096);

        let multicast_addr = self.multicast_addr.clone();
        let port = self.port;
        let interface = self.interface.clone();
        let shred_version = self.shred_version;
        let recv_metrics = metrics.clone();
        let pin_recv = self.pin_recv_core;
        let name = self.name;
        let race_tx = race.as_ref().map(|r| r.sender());
        let capture_tx = self.capture_tx.clone();

        // Clone for heartbeat listener before recv thread moves them.
        let hb_mcast = self.multicast_addr.clone();
        let hb_iface = self.interface.clone();
        let hb_metrics = metrics.clone();

        let recv_handle = std::thread::Builder::new()
            .name(format!("{}-recv", name))
            .spawn(move || {
                if let Some(core) = pin_recv {
                    pin_to_core(core);
                }
                let mut receiver = crate::receiver::ShredReceiver::new(
                    &multicast_addr,
                    port,
                    &interface,
                    shred_tx,
                    recv_metrics,
                    shred_version,
                    race_tx,
                    capture_tx,
                )
                .expect("failed to create shred receiver");
                receiver.run().expect("shred receiver crashed");
            })
            .expect("failed to spawn recv thread");

        let pin_decode = self.pin_decode_core;
        let decode_handle = std::thread::Builder::new()
            .name(format!("{}-decode", name))
            .spawn(move || {
                if let Some(core) = pin_decode {
                    pin_to_core(core);
                }
                let decoder = crate::decoder::ShredDecoder::new(shred_rx, tx, metrics);
                decoder.run().expect("shred decoder crashed");
            })
            .expect("failed to spawn decode thread");

        // Spawn a separate heartbeat listener. It auto-detects the DZ heartbeat
        // port by sniffing the interface, or uses the configured override.
        let mut handles = vec![recv_handle, decode_handle];
        match crate::receiver::ShredReceiver::spawn_heartbeat_listener(
            hb_mcast,
            hb_iface,
            hb_metrics,
            name,
            self.heartbeat_port,
        ) {
            Ok(hb_handle) => handles.push(hb_handle),
            Err(e) => tracing::warn!("{name}: DZ heartbeat listener failed to start: {e}"),
        }
        handles
    }
}

// ---------------------------------------------------------------------------
// TurbineTxSource
// ---------------------------------------------------------------------------

/// Receives shreds from the Solana turbine retransmit tree via SO_REUSEPORT.
///
/// Binds `0.0.0.0:tvu_port` with `SO_REUSEPORT` so shredtop can coexist with
/// a running validator on the same port. Turbine shreds come from many retransmit
/// nodes, so the kernel distributes traffic across both sockets by per-flow hash.
///
/// Use this as a baseline to measure how many milliseconds faster a dedicated shred
/// feed (edge-solana-shreds, jito-shredstream) delivers each shred vs standard turbine propagation.
pub struct TurbineTxSource {
    /// Display name (e.g. "turbine")
    pub name: &'static str,
    /// TVU port the validator listens on (default 8002)
    pub port: u16,
    pub pin_recv_core: Option<usize>,
    pub pin_decode_core: Option<usize>,
    pub shred_version: Option<u16>,
    pub capture_tx: Option<crossbeam_channel::Sender<CaptureEvent>>,
}

impl TxSource for TurbineTxSource {
    fn name(&self) -> &'static str {
        self.name
    }

    fn is_rpc(&self) -> bool {
        false
    }

    fn start(
        self: Box<Self>,
        tx: Sender<DecodedTx>,
        metrics: Arc<SourceMetrics>,
        race: Option<Arc<ShredRaceTracker>>,
    ) -> Vec<JoinHandle<()>> {
        let (shred_tx, shred_rx) = crossbeam_channel::bounded(4096);

        let port = self.port;
        let shred_version = self.shred_version;
        let recv_metrics = metrics.clone();
        let pin_recv = self.pin_recv_core;
        let name = self.name;
        let race_tx = race.as_ref().map(|r| r.sender());
        let capture_tx = self.capture_tx.clone();

        let recv_handle = std::thread::Builder::new()
            .name(format!("{}-recv", name))
            .spawn(move || {
                if let Some(core) = pin_recv {
                    pin_to_core(core);
                }
                let mut receiver = crate::receiver::ShredReceiver::new_unicast(
                    port,
                    shred_tx,
                    recv_metrics,
                    shred_version,
                    race_tx,
                    capture_tx,
                )
                .expect("failed to create turbine receiver");
                receiver.run().expect("turbine receiver crashed");
            })
            .expect("failed to spawn turbine recv thread");

        let pin_decode = self.pin_decode_core;
        let decode_handle = std::thread::Builder::new()
            .name(format!("{}-decode", name))
            .spawn(move || {
                if let Some(core) = pin_decode {
                    pin_to_core(core);
                }
                let decoder = crate::decoder::ShredDecoder::new(shred_rx, tx, metrics);
                decoder.run().expect("turbine decoder crashed");
            })
            .expect("failed to spawn turbine decode thread");

        vec![recv_handle, decode_handle]
    }
}

// ---------------------------------------------------------------------------
// UnicastTxSource
// ---------------------------------------------------------------------------

/// Receives shreds from a unicast UDP forwarder (e.g. a shredder relay output).
///
/// Binds `addr:port` without SO_REUSEPORT. Suitable for receiving shreds forwarded
/// by a shredder relay or any unicast UDP sender. Use this when you cannot join
/// a multicast group directly but have a relay forwarding shreds to you.
pub struct UnicastTxSource {
    /// Display name (e.g. "my-relay")
    pub name: &'static str,
    /// Local bind address (e.g. "0.0.0.0" or a specific IP)
    pub addr: String,
    /// UDP port to listen on
    pub port: u16,
    pub pin_recv_core: Option<usize>,
    pub pin_decode_core: Option<usize>,
    pub shred_version: Option<u16>,
    pub capture_tx: Option<crossbeam_channel::Sender<CaptureEvent>>,
}

impl TxSource for UnicastTxSource {
    fn name(&self) -> &'static str {
        self.name
    }

    fn is_rpc(&self) -> bool {
        false
    }

    fn start(
        self: Box<Self>,
        tx: Sender<DecodedTx>,
        metrics: Arc<SourceMetrics>,
        race: Option<Arc<ShredRaceTracker>>,
    ) -> Vec<JoinHandle<()>> {
        let (shred_tx, shred_rx) = crossbeam_channel::bounded(4096);

        let addr = self.addr.clone();
        let port = self.port;
        let shred_version = self.shred_version;
        let recv_metrics = metrics.clone();
        let pin_recv = self.pin_recv_core;
        let name = self.name;
        let race_tx = race.as_ref().map(|r| r.sender());
        let capture_tx = self.capture_tx.clone();

        let recv_handle = std::thread::Builder::new()
            .name(format!("{}-recv", name))
            .spawn(move || {
                if let Some(core) = pin_recv {
                    pin_to_core(core);
                }
                let mut receiver = crate::receiver::ShredReceiver::new_generic_unicast(
                    &addr,
                    port,
                    shred_tx,
                    recv_metrics,
                    shred_version,
                    race_tx,
                    capture_tx,
                )
                .unwrap_or_else(|e| {
                    // Usually another program holds the port. shredtop does not
                    // share unicast ports on purpose; see README, "Running
                    // beside another listener on the same port".
                    panic!(
                        "unicast source {name}: cannot bind {addr}:{port}: {e} \
                         (is another program listening on this port?)"
                    )
                });
                receiver.run().expect("unicast receiver crashed");
            })
            .expect("failed to spawn unicast recv thread");

        let pin_decode = self.pin_decode_core;
        let decode_handle = std::thread::Builder::new()
            .name(format!("{}-decode", name))
            .spawn(move || {
                if let Some(core) = pin_decode {
                    pin_to_core(core);
                }
                let decoder = crate::decoder::ShredDecoder::new(shred_rx, tx, metrics);
                decoder.run().expect("unicast decoder crashed");
            })
            .expect("failed to spawn unicast decode thread");

        vec![recv_handle, decode_handle]
    }
}

// ---------------------------------------------------------------------------
// RpcTxSource
// ---------------------------------------------------------------------------

/// Wraps [`RpcSource`] into a single [`TxSource`].
pub struct RpcTxSource {
    pub url: String,
    pub pin_core: Option<usize>,
}

impl TxSource for RpcTxSource {
    fn name(&self) -> &'static str {
        "rpc"
    }

    fn is_rpc(&self) -> bool {
        true
    }

    fn start(
        self: Box<Self>,
        tx: Sender<DecodedTx>,
        metrics: Arc<SourceMetrics>,
        _race: Option<Arc<ShredRaceTracker>>,
    ) -> Vec<JoinHandle<()>> {
        let url = self.url.clone();
        let pin_core = self.pin_core;
        let handle = std::thread::Builder::new()
            .name("rpc-source".into())
            .spawn(move || {
                if let Some(core) = pin_core {
                    pin_to_core(core);
                }
                let mut source = crate::rpc_source::RpcSource::new(&url, tx, metrics)
                    .expect("failed to create RPC source");
                source.run().expect("RPC source crashed");
            })
            .expect("failed to spawn rpc-source");
        vec![handle]
    }
}

// ---------------------------------------------------------------------------
// FanInSource
// ---------------------------------------------------------------------------

/// Recorded when a cross-tier match occurs, so a later faster-shred update
/// can correct the lead time measurement.
struct CrossTierRecord {
    rpc_ns: u64,
    old_lead_us: i64,
    shred_name: &'static str,
}

/// Tracks the first arrival of a transaction signature in the dedup map.
struct FirstArrival {
    /// Receive timestamp from the winning source (nanoseconds)
    recv_ns: u64,
    /// Whether the winning source is an RPC source
    is_rpc: bool,
    /// Metrics handle for the winning source, used to record lead time
    metrics: Arc<SourceMetrics>,
    /// Set after a cross-tier lead time is recorded so that a subsequent
    /// faster shred source can correct the measurement.
    cross_tier: Option<CrossTierRecord>,
}

/// Multi-source fan-in with deduplication.
///
/// Add sources with [`add_source`], then call [`start`] to start all threads.
/// The returned `Vec<Arc<SourceMetrics>>` has one entry per source in insertion order.
pub struct FanInSource {
    sources: Vec<(Box<dyn TxSource>, Arc<SourceMetrics>)>,
    /// Optional program/account filter. When non-empty, only transactions whose static
    /// account keys include at least one of these pubkeys are counted for lead-time.
    /// Applies to shred-tier sources only; RPC-tier sources (is_rpc=true) are exempt.
    pub filter_programs: Vec<String>,
    /// Optional leader schedule cache. When set, publisher IP stats are restricted
    /// to shreds whose source IP is the scheduled slot leader.
    pub leader_cache: Option<Arc<LeaderCache>>,
    /// How the shred race matches arrivals across sources.
    pub race_mode: RaceMode,
}

impl FanInSource {
    pub fn new() -> Self {
        Self {
            sources: Vec::new(),
            filter_programs: Vec::new(),
            leader_cache: None,
            race_mode: RaceMode::default(),
        }
    }

    pub fn add_source(&mut self, source: Box<dyn TxSource>, metrics: Arc<SourceMetrics>) {
        self.sources.push((source, metrics));
    }

    /// Start all sources and return their metrics handles, the shred race tracker,
    /// and all thread handles.
    pub fn start(
        self,
        out_tx: Sender<DecodedTx>,
    ) -> (
        Vec<Arc<SourceMetrics>>,
        Arc<ShredRaceTracker>,
        Vec<JoinHandle<()>>,
    ) {
        let dedup: Arc<DashMap<[u8; 64], FirstArrival>> = Arc::new(DashMap::new());
        let mut all_handles: Vec<JoinHandle<()>> = Vec::new();
        let mut all_metrics: Vec<Arc<SourceMetrics>> = Vec::new();

        let shred_source_count = self.sources.iter().filter(|(s, _)| !s.is_rpc()).count();
        let race_tracker =
            ShredRaceTracker::new(shred_source_count, self.leader_cache, self.race_mode);

        // Parse filter programs once at start time; shared across relay threads.
        let filter_set: Arc<HashSet<Pubkey>> = Arc::new(
            self.filter_programs
                .iter()
                .filter_map(|s| s.parse::<Pubkey>().ok())
                .collect(),
        );

        for (source, source_metrics) in self.sources {
            let source_name = source.name();
            let source_is_rpc = source.is_rpc();
            let (inner_tx, inner_rx) = crossbeam_channel::bounded::<DecodedTx>(4096);

            // Pass the race tracker to shred-tier sources; None for RPC-tier.
            let race_arg = if !source_is_rpc {
                Some(race_tracker.clone())
            } else {
                None
            };
            let source_handles = source.start(inner_tx, source_metrics.clone(), race_arg);
            all_handles.extend(source_handles);
            all_metrics.push(source_metrics.clone());

            let dedup_clone = dedup.clone();
            let out_tx_clone = out_tx.clone();
            let filter_clone = filter_set.clone();
            let race_tracker_relay = race_tracker.clone();

            let relay_handle = std::thread::Builder::new()
                .name(format!("fan-in-{}", source_name))
                .spawn(move || {
                    for decoded in &inner_rx {
                        // Apply program/account filter for shred-tier sources.
                        // RPC-tier sources are exempt so they always provide timestamps.
                        if !filter_clone.is_empty() && !source_is_rpc {
                            let keys = decoded.transaction.message.static_account_keys();
                            if !keys.iter().any(|k| filter_clone.contains(k)) {
                                continue;
                            }
                        }

                        let sig_bytes: [u8; 64] = match decoded.transaction.signatures.first() {
                            Some(sig) => match sig.as_ref().try_into() {
                                Ok(b) => b,
                                Err(_) => continue,
                            },
                            None => continue,
                        };

                        use dashmap::mapref::entry::Entry;
                        match dedup_clone.entry(sig_bytes) {
                            Entry::Vacant(e) => {
                                // First arrival — forward downstream
                                source_metrics.txs_first.fetch_add(1, Relaxed);
                                e.insert(FirstArrival {
                                    recv_ns: decoded.shred_recv_ns,
                                    is_rpc: source_is_rpc,
                                    metrics: source_metrics.clone(),
                                    cross_tier: None,
                                });
                                let _ = out_tx_clone.try_send(decoded);
                            }
                            Entry::Occupied(mut e) => {
                                // Duplicate — record lead time
                                source_metrics.txs_duplicate.fetch_add(1, Relaxed);

                                // Same tier (shred-vs-shred or rpc-vs-rpc): no cross-tier lead.
                                // For shred-vs-shred: if this arrival is earlier, update the
                                // stored entry so the subsequent RPC comparison uses the fastest shred.
                                if source_is_rpc == e.get().is_rpc {
                                    if !source_is_rpc && decoded.shred_recv_ns < e.get().recv_ns {
                                        // A faster shred source arrived. If a cross-tier
                                        // lead time was already recorded with the slower
                                        // timestamp, correct the measurement.
                                        if let Some(ref ct) = e.get().cross_tier {
                                            let new_lead_us = (ct.rpc_ns as i64
                                                - decoded.shred_recv_ns as i64)
                                                / 1000;
                                            // Adjust sum: remove old contribution, add corrected
                                            e.get()
                                                .metrics
                                                .lead_time_sum_us
                                                .fetch_sub(ct.old_lead_us, Relaxed);
                                            source_metrics
                                                .lead_time_sum_us
                                                .fetch_add(new_lead_us, Relaxed);
                                            // Adjust win count if direction changed
                                            if ct.old_lead_us > 0 {
                                                e.get().metrics.lead_wins.fetch_sub(1, Relaxed);
                                            }
                                            if new_lead_us > 0 {
                                                source_metrics.lead_wins.fetch_add(1, Relaxed);
                                            }
                                            // Push corrected sample to reservoir; old ages out
                                            source_metrics
                                                .lead_time_reservoir
                                                .lock()
                                                .unwrap()
                                                .push(new_lead_us);
                                            race_tracker_relay
                                                .record_tx_race(ct.shred_name, new_lead_us);
                                        }
                                        let m = e.get_mut();
                                        m.recv_ns = decoded.shred_recv_ns;
                                        m.metrics = source_metrics.clone();
                                    }
                                    continue;
                                }

                                // Cross-tier lead time (one shred, one rpc).
                                let (shred_ns, rpc_ns) = if !e.get().is_rpc {
                                    (e.get().recv_ns, decoded.shred_recv_ns)
                                } else {
                                    (decoded.shred_recv_ns, e.get().recv_ns)
                                };
                                let lead_us = (rpc_ns as i64 - shred_ns as i64) / 1000;
                                // Identify the shred-tier source name for the race pair.
                                // When shred was first: e.get().metrics.name is the fastest shred.
                                // When rpc was first: source_name is this shred's name.
                                let shred_name = if !e.get().is_rpc {
                                    e.get().metrics.name
                                } else {
                                    source_name
                                };
                                if !e.get().is_rpc {
                                    e.get().metrics.record_lead_time_us(lead_us);
                                } else {
                                    source_metrics.record_lead_time_us(lead_us);
                                }
                                race_tracker_relay.record_tx_race(shred_name, lead_us);

                                // Store cross-tier record so a later faster-shred can correct.
                                // Only relevant when the stored entry is a shred (a faster
                                // shred could arrive later and improve the measurement).
                                if !e.get().is_rpc {
                                    let m = e.get_mut();
                                    m.cross_tier = Some(CrossTierRecord {
                                        rpc_ns,
                                        old_lead_us: lead_us,
                                        shred_name,
                                    });
                                }
                            }
                        }
                    }
                })
                .expect("failed to spawn relay thread");

            all_handles.push(relay_handle);
        }

        // Eviction thread: every 5s, drop dedup entries older than 30 seconds
        let dedup_evict = dedup;
        let evict_handle = std::thread::Builder::new()
            .name("fan-in-evict".into())
            .spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_secs(5));
                let cutoff_ns = metrics::now_realtime_ns().saturating_sub(30_000_000_000);
                dedup_evict.retain(|_, v| v.recv_ns > cutoff_ns);
            })
            .expect("failed to spawn evict thread");
        all_handles.push(evict_handle);

        (all_metrics, race_tracker, all_handles)
    }
}

impl Default for FanInSource {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn pin_to_core(core_id: usize) {
    #[cfg(target_os = "linux")]
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(core_id, &mut set);
        libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = core_id;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use dashmap::mapref::entry::Entry;
    use std::sync::atomic::Ordering::Relaxed;

    #[test]
    fn test_first_arrival_wins() {
        let dedup: DashMap<[u8; 64], FirstArrival> = DashMap::new();
        let metrics = SourceMetrics::new("test", false);
        let sig: [u8; 64] = [0xAB; 64];

        match dedup.entry(sig) {
            Entry::Vacant(e) => {
                metrics.txs_first.fetch_add(1, Relaxed);
                e.insert(FirstArrival {
                    recv_ns: 100_000,
                    is_rpc: false,
                    metrics: metrics.clone(),
                    cross_tier: None,
                });
            }
            Entry::Occupied(_) => {
                metrics.txs_duplicate.fetch_add(1, Relaxed);
            }
        }

        assert_eq!(metrics.txs_first.load(Relaxed), 1);
        assert_eq!(metrics.txs_duplicate.load(Relaxed), 0);

        match dedup.entry(sig) {
            Entry::Vacant(e) => {
                metrics.txs_first.fetch_add(1, Relaxed);
                e.insert(FirstArrival {
                    recv_ns: 200_000,
                    is_rpc: false,
                    metrics: metrics.clone(),
                    cross_tier: None,
                });
            }
            Entry::Occupied(_) => {
                metrics.txs_duplicate.fetch_add(1, Relaxed);
            }
        }

        assert_eq!(metrics.txs_first.load(Relaxed), 1);
        assert_eq!(metrics.txs_duplicate.load(Relaxed), 1);
    }

    #[test]
    fn test_lead_time_shred_first() {
        let shred_recv_ns: u64 = 100_000;
        let rpc_recv_ns: u64 = 200_000;

        let lead_us = (rpc_recv_ns as i64 - shred_recv_ns as i64) / 1000;
        assert!(lead_us > 0);
        assert_eq!(lead_us, 100);

        let shred_metrics = SourceMetrics::new("shred", false);
        shred_metrics.record_lead_time_us(lead_us);
        assert_eq!(shred_metrics.lead_time_count.load(Relaxed), 1);
        assert_eq!(shred_metrics.lead_time_sum_us.load(Relaxed), 100);
    }

    #[test]
    fn test_lead_time_rpc_first() {
        let rpc_recv_ns: u64 = 100_000;
        let shred_recv_ns: u64 = 200_000;

        let lead_us = (rpc_recv_ns as i64 - shred_recv_ns as i64) / 1000;
        assert!(lead_us < 0);
        assert_eq!(lead_us, -100);

        let shred_metrics = SourceMetrics::new("shred", false);
        shred_metrics.record_lead_time_us(lead_us);
        assert_eq!(shred_metrics.lead_time_count.load(Relaxed), 1);
        assert_eq!(shred_metrics.lead_time_sum_us.load(Relaxed), -100);
    }
}
