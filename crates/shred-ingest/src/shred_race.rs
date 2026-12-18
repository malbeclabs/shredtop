//! Shred-to-shred race tracker.
//!
//! Measures which shred feed delivers each `(slot, shred_index)` first and
//! by how much — purely at the shred level, before FEC reassembly.
//!
//! ## Which shreds count as a race
//! [`RaceMode::Pairwise`] (default): each pair of sources is compared over the
//! shreds *both* of them delivered. A source with partial coverage (for
//! example a feed that only carries some leaders) then does not shrink the
//! comparison between two full feeds.
//!
//! [`RaceMode::AllSources`]: a shred counts only once *every* configured shred
//! source delivered it, and then every pair is recorded. This was the only
//! behaviour before 2.2.0. With one partial source in the set, every pair is
//! cut down to that source's subset.
//!
//! Each [`ShredPairSnapshot`] carries how many shreds each side delivered, so
//! the share of a source's shreds that went into the comparison is visible.
//!
//! ## Architecture
//! `ShredReceiver` hot loops call `try_send(ShredArrival)` (~20 ns, non-blocking)
//! into a bounded channel. A background thread drains the channel, maintains a
//! `(slot, idx) → first_arrival` map, and records per-pair win counts/latencies.
//! A second thread evicts stale entries every 5 s. Drops on a full channel are
//! acceptable — this is a sampling metric, not a correctness path.

use crossbeam_channel::{bounded, Sender};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};

use crate::leader_cache::LeaderCache;
use crate::metrics;

// ---------------------------------------------------------------------------
// Wire type sent from ShredReceiver hot loop
// ---------------------------------------------------------------------------

/// Sent from a [`crate::receiver::ShredReceiver`] hot loop to the race tracker.
pub struct ShredArrival {
    pub source: &'static str,
    pub slot: u64,
    pub idx: u32,
    pub recv_ns: u64,
    /// Source IPv4 as `u32::from(Ipv4Addr)`. Zero if unavailable.
    pub src_ip: u32,
}

/// How shred arrivals are matched into races. See the module docs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RaceMode {
    /// Each pair over the shreds both sources delivered.
    #[default]
    Pairwise,
    /// Only shreds every configured shred source delivered.
    AllSources,
}

impl RaceMode {
    pub fn as_str(self) -> &'static str {
        match self {
            RaceMode::Pairwise => "pairwise",
            RaceMode::AllSources => "all-sources",
        }
    }
}

struct ShredFirstArrival {
    /// (source_name, recv_ns, src_ip) for each feed that has delivered this shred.
    arrivals: Vec<(&'static str, u64, u32)>,
    inserted_ns: u64,
    /// How many shred-tier sources must deliver before the race is recorded.
    expected: usize,
    /// The publisher IP win for this shred has been credited.
    win_recorded: bool,
}

impl ShredFirstArrival {
    /// Credit the fastest arrival's IP with a win, once per shred.
    fn record_win(&mut self, slot: u64, pub_tracker: &PublisherTracker) {
        if self.win_recorded {
            return;
        }
        if let Some(&(_, _, ip)) = self.arrivals.iter().min_by_key(|&&(_, ns, _)| ns) {
            pub_tracker.record_win(ip, slot);
            self.win_recorded = true;
        }
    }

    /// In pairwise mode a shred that at least two feeds delivered is a race
    /// even if some feed never sent it, so its publisher win still counts.
    /// Called when the entry is about to be dropped or read for a report.
    fn settle(&mut self, slot: u64, mode: RaceMode, pub_tracker: &PublisherTracker) {
        if mode == RaceMode::Pairwise && self.arrivals.len() >= 2 {
            self.record_win(slot, pub_tracker);
        }
    }
}

// ---------------------------------------------------------------------------
// Per-pair metrics
// ---------------------------------------------------------------------------

const RESERVOIR_CAP: usize = 4096;

struct RaceReservoir {
    buf: [i64; RESERVOIR_CAP],
    len: usize,
    pos: usize,
}

impl RaceReservoir {
    fn new() -> Self {
        Self {
            buf: [0; RESERVOIR_CAP],
            len: 0,
            pos: 0,
        }
    }

    fn push(&mut self, v: i64) {
        self.buf[self.pos] = v;
        self.pos = (self.pos + 1) % RESERVOIR_CAP;
        if self.len < RESERVOIR_CAP {
            self.len += 1;
        }
    }

    /// Returns `(p50, p95, p99)` in µs, or `None` if empty.
    fn percentiles(&self) -> Option<(i64, i64, i64)> {
        if self.len == 0 {
            return None;
        }
        let mut sorted = self.buf[..self.len].to_vec();
        sorted.sort_unstable();
        let n = sorted.len();
        Some((
            sorted[(n * 50 / 100).min(n - 1)],
            sorted[(n * 95 / 100).min(n - 1)],
            sorted[(n * 99 / 100).min(n - 1)],
        ))
    }
}

struct ShredPairMetrics {
    source_a: &'static str,
    source_b: &'static str,
    a_wins: AtomicU64,
    b_wins: AtomicU64,
    /// Sum of winner's lead time in µs (always ≥ 0).
    lead_sum_us: AtomicI64,
    lead_count: AtomicU64,
    reservoir: Mutex<RaceReservoir>,
}

impl ShredPairMetrics {
    fn new(source_a: &'static str, source_b: &'static str) -> Arc<Self> {
        Arc::new(Self {
            source_a,
            source_b,
            a_wins: AtomicU64::new(0),
            b_wins: AtomicU64::new(0),
            lead_sum_us: AtomicI64::new(0),
            lead_count: AtomicU64::new(0),
            reservoir: Mutex::new(RaceReservoir::new()),
        })
    }

    fn record(&self, winner: &'static str, lead_us: i64) {
        if winner == self.source_a {
            self.a_wins.fetch_add(1, Relaxed);
        } else {
            self.b_wins.fetch_add(1, Relaxed);
        }
        self.lead_sum_us.fetch_add(lead_us, Relaxed);
        self.lead_count.fetch_add(1, Relaxed);
        self.reservoir.lock().unwrap().push(lead_us);
    }

    fn snapshot(&self, seen: &DashMap<&'static str, AtomicU64>) -> ShredPairSnapshot {
        let a_wins = self.a_wins.load(Relaxed);
        let b_wins = self.b_wins.load(Relaxed);
        let total_matched = a_wins + b_wins;
        let lead_count = self.lead_count.load(Relaxed);
        let lead_sum = self.lead_sum_us.load(Relaxed);

        let a_win_pct = if total_matched > 0 {
            a_wins as f64 / total_matched as f64 * 100.0
        } else {
            0.0
        };
        let lead_mean_us = if lead_count > 0 {
            Some(lead_sum as f64 / lead_count as f64)
        } else {
            None
        };

        let (lead_p50_us, lead_p95_us, lead_p99_us) = {
            let res = self.reservoir.lock().unwrap();
            res.percentiles()
                .map_or((None, None, None), |(p50, p95, p99)| {
                    (Some(p50), Some(p95), Some(p99))
                })
        };

        let seen_of = |name: &str| seen.get(name).map_or(0, |c| c.load(Relaxed));
        let a_shreds_seen = seen_of(self.source_a);
        let b_shreds_seen = seen_of(self.source_b);
        // Only meaningful when both sides are shred sources; the tx-level
        // "rpc" contender has no shred count.
        let raced_pct = |seen_n: u64| {
            (a_shreds_seen > 0 && b_shreds_seen > 0)
                .then(|| (total_matched as f64 / seen_n as f64 * 100.0).min(100.0))
        };

        ShredPairSnapshot {
            source_a: self.source_a,
            source_b: self.source_b,
            a_wins,
            b_wins,
            total_matched,
            a_shreds_seen,
            b_shreds_seen,
            a_raced_pct: raced_pct(a_shreds_seen),
            b_raced_pct: raced_pct(b_shreds_seen),
            a_win_pct,
            lead_mean_us,
            lead_p50_us,
            lead_p95_us,
            lead_p99_us,
        }
    }
}

// ---------------------------------------------------------------------------
// Per-IP publisher tracking
// ---------------------------------------------------------------------------

struct IpStats {
    total: AtomicU64,
    wins: AtomicU64,
    last_seen_ns: AtomicU64,
}

impl IpStats {
    fn new(now_ns: u64) -> Arc<Self> {
        Arc::new(Self {
            total: AtomicU64::new(0),
            wins: AtomicU64::new(0),
            last_seen_ns: AtomicU64::new(now_ns),
        })
    }
}

/// Per-source-IP snapshot, serialized to JSONL.
#[derive(Serialize, Clone, Debug)]
pub struct IpSnapshot {
    /// Dotted-decimal IPv4 address (e.g. "1.2.3.4").
    pub src_ip: String,
    pub total_shreds: u64,
    pub wins: u64,
    pub win_pct: f64,
    pub last_seen_ns: u64,
}

pub struct PublisherTracker {
    ips: DashMap<u32, Arc<IpStats>>,
    /// When set, only count arrivals where src_ip is the scheduled slot leader.
    leader_cache: Option<Arc<LeaderCache>>,
}

impl PublisherTracker {
    fn new(leader_cache: Option<Arc<LeaderCache>>) -> Arc<Self> {
        Arc::new(Self {
            ips: DashMap::new(),
            leader_cache,
        })
    }

    fn record_arrival(&self, src_ip: u32, now_ns: u64) {
        if src_ip == 0 {
            return;
        }
        let stats = self
            .ips
            .entry(src_ip)
            .or_insert_with(|| IpStats::new(now_ns))
            .clone();
        stats.total.fetch_add(1, Relaxed);
        stats.last_seen_ns.store(now_ns, Relaxed);
    }

    /// Returns true if `src_ip` is the scheduled leader for `slot`.
    /// Always true when no leader cache is configured (no filtering).
    pub fn is_leader(&self, slot: u64, src_ip: u32) -> bool {
        match &self.leader_cache {
            None => true,
            Some(cache) => cache.is_leader(slot, src_ip),
        }
    }

    /// Returns true when race pair recording should proceed for this slot.
    /// If no leader cache is configured, always true. If configured, true only when
    /// the slot's leader is already in the cache — ensuring races are only counted
    /// for verified leader slots. For relay sources (DZ, Jito), this is the correct
    /// gate since src_ip is the relay node, not the validator.
    pub fn slot_known(&self, slot: u64) -> bool {
        match &self.leader_cache {
            None => true,
            Some(cache) => cache.slot_known(slot),
        }
    }

    fn record_win(&self, src_ip: u32, slot: u64) {
        if src_ip == 0 {
            return;
        }
        if let Some(ref cache) = self.leader_cache {
            if !cache.is_leader(slot, src_ip) {
                return;
            }
        }
        if let Some(stats) = self.ips.get(&src_ip) {
            stats.wins.fetch_add(1, Relaxed);
        }
    }

    pub fn snapshots(&self) -> Vec<IpSnapshot> {
        let mut snaps: Vec<IpSnapshot> = self
            .ips
            .iter()
            .map(|e| {
                let ip = Ipv4Addr::from(*e.key());
                let total = e.value().total.load(Relaxed);
                let wins = e.value().wins.load(Relaxed);
                IpSnapshot {
                    src_ip: ip.to_string(),
                    total_shreds: total,
                    wins,
                    win_pct: if total > 0 {
                        wins as f64 / total as f64 * 100.0
                    } else {
                        0.0
                    },
                    last_seen_ns: e.value().last_seen_ns.load(Relaxed),
                }
            })
            .collect();
        snaps.sort_by_key(|s| std::cmp::Reverse(s.wins));
        snaps
    }
}

// ---------------------------------------------------------------------------
// Public snapshot (serialized into JSONL)
// ---------------------------------------------------------------------------

#[derive(Serialize, Clone, Debug)]
pub struct ShredPairSnapshot {
    pub source_a: &'static str,
    pub source_b: &'static str,
    pub a_wins: u64,
    pub b_wins: u64,
    pub total_matched: u64,
    /// Distinct shreds source_a delivered to the race tracker (after the
    /// leader filter, when enabled). 0 for the tx-level "rpc" contender.
    pub a_shreds_seen: u64,
    /// Same as `a_shreds_seen`, for source_b.
    pub b_shreds_seen: u64,
    /// `total_matched` as a share of `a_shreds_seen` (0–100): how much of
    /// source_a's traffic this comparison covers. `None` for tx-level pairs.
    pub a_raced_pct: Option<f64>,
    /// Same as `a_raced_pct`, for source_b.
    pub b_raced_pct: Option<f64>,
    /// Win rate of source_a (0–100).
    pub a_win_pct: f64,
    /// Mean winner lead time in µs (always positive).
    pub lead_mean_us: Option<f64>,
    pub lead_p50_us: Option<i64>,
    pub lead_p95_us: Option<i64>,
    pub lead_p99_us: Option<i64>,
}

// ---------------------------------------------------------------------------
// ShredRaceTracker
// ---------------------------------------------------------------------------

pub struct ShredRaceTracker {
    tx: Sender<ShredArrival>,
    arrivals: Arc<DashMap<(u64, u32), ShredFirstArrival>>,
    pairs: Arc<DashMap<(&'static str, &'static str), Arc<ShredPairMetrics>>>,
    /// Distinct `(slot, idx)` arrivals per source that entered the race map.
    seen: Arc<DashMap<&'static str, AtomicU64>>,
    publisher_tracker: Arc<PublisherTracker>,
    mode: RaceMode,
}

impl ShredRaceTracker {
    /// `expected`: number of shred-tier sources. Publisher IP wins are recorded
    /// once all of them delivered a shred; in [`RaceMode::AllSources`] pair
    /// results are recorded at that point too. In [`RaceMode::Pairwise`] a pair
    /// result is recorded as soon as both sources of the pair delivered it.
    ///
    /// `leader_cache`: when `Some`, only shreds whose source IP matches the
    /// scheduled slot leader enter the race.
    pub fn new(
        expected: usize,
        leader_cache: Option<Arc<LeaderCache>>,
        mode: RaceMode,
    ) -> Arc<Self> {
        let (tx, rx) = bounded::<ShredArrival>(4096);
        let arrivals: Arc<DashMap<(u64, u32), ShredFirstArrival>> = Arc::new(DashMap::new());
        let pairs: Arc<DashMap<(&'static str, &'static str), Arc<ShredPairMetrics>>> =
            Arc::new(DashMap::new());
        let seen: Arc<DashMap<&'static str, AtomicU64>> = Arc::new(DashMap::new());
        let publisher_tracker = PublisherTracker::new(leader_cache);

        // Processing thread: drain channel, match arrivals, record wins.
        let arrivals_proc = arrivals.clone();
        let pairs_proc = pairs.clone();
        let seen_proc = seen.clone();
        let pub_proc = publisher_tracker.clone();
        std::thread::Builder::new()
            .name("shred-race-proc".into())
            .spawn(move || {
                let state = RaceState {
                    arrivals: &arrivals_proc,
                    pairs: &pairs_proc,
                    seen: &seen_proc,
                    pub_tracker: &pub_proc,
                    expected,
                    mode,
                };
                for arrival in &rx {
                    state.process(arrival, metrics::now_ns());
                }
            })
            .expect("failed to spawn shred-race-proc");

        // Eviction thread: every 5s remove arrivals older than 10s.
        let arrivals_evict = arrivals.clone();
        let pub_evict = publisher_tracker.clone();
        std::thread::Builder::new()
            .name("shred-race-evict".into())
            .spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_secs(5));
                let cutoff_ns = metrics::now_ns().saturating_sub(10_000_000_000);
                arrivals_evict.retain(|&(slot, _), v| {
                    if v.inserted_ns > cutoff_ns {
                        return true;
                    }
                    v.settle(slot, mode, &pub_evict);
                    false
                });
            })
            .expect("failed to spawn shred-race-evict");

        Arc::new(Self {
            tx,
            arrivals,
            pairs,
            seen,
            publisher_tracker,
            mode,
        })
    }

    /// Get a channel sender for use in a `ShredReceiver`.
    pub fn sender(&self) -> Sender<ShredArrival> {
        self.tx.clone()
    }

    /// How races are matched.
    pub fn mode(&self) -> RaceMode {
        self.mode
    }

    /// Snapshot all pair metrics; returns them sorted by source name for stable display.
    pub fn snapshots(&self) -> Vec<ShredPairSnapshot> {
        let mut snaps: Vec<ShredPairSnapshot> = self
            .pairs
            .iter()
            .map(|e| e.value().snapshot(&self.seen))
            .collect();
        snaps.sort_by(|a, b| a.source_a.cmp(b.source_a).then(a.source_b.cmp(b.source_b)));
        snaps
    }

    /// Snapshot per-source-IP publisher stats; sorted by wins descending.
    ///
    /// In pairwise mode, shreds that only some feeds delivered are credited
    /// when their entry expires (10–15 s later). Call [`Self::settle_pending`]
    /// first when the run is over so the last seconds are included.
    pub fn ip_snapshots(&self) -> Vec<IpSnapshot> {
        self.publisher_tracker.snapshots()
    }

    /// Credit publisher IP wins for shreds still waiting on slower feeds.
    /// For the end of a timed run, where those feeds will not deliver anymore.
    pub fn settle_pending(&self) {
        for mut e in self.arrivals.iter_mut() {
            let slot = e.key().0;
            e.value_mut()
                .settle(slot, self.mode, &self.publisher_tracker);
        }
    }

    /// Record a transaction-level (signature-matched) cross-tier race result.
    ///
    /// Called from the fan-in relay thread when a transaction arrives on both a
    /// shred feed and RPC, allowing RPC to appear as a contender in the race table.
    ///
    /// `shred_source` — `&'static str` name of the shred-tier source (e.g. `"edge-solana-shreds"`).
    /// `lead_us`      — signed µs: positive when shred wins, negative when RPC wins.
    pub fn record_tx_race(&self, shred_source: &'static str, lead_us: i64) {
        const RPC: &str = "rpc";
        let (key_a, key_b) = if shred_source <= RPC {
            (shred_source, RPC)
        } else {
            (RPC, shred_source)
        };
        let pair = self
            .pairs
            .entry((key_a, key_b))
            .or_insert_with(|| ShredPairMetrics::new(key_a, key_b))
            .clone();
        let winner = if lead_us >= 0 { shred_source } else { RPC };
        pair.record(winner, lead_us.abs());
    }
}

// ---------------------------------------------------------------------------
// Processing logic (off hot path)
// ---------------------------------------------------------------------------

/// Everything the processing thread needs, so tests can drive it directly.
struct RaceState<'a> {
    arrivals: &'a DashMap<(u64, u32), ShredFirstArrival>,
    pairs: &'a DashMap<(&'static str, &'static str), Arc<ShredPairMetrics>>,
    seen: &'a DashMap<&'static str, AtomicU64>,
    pub_tracker: &'a PublisherTracker,
    expected: usize,
    mode: RaceMode,
}

impl RaceState<'_> {
    fn record_pair(&self, a: (&'static str, u64), b: (&'static str, u64)) {
        // Earlier timestamp wins; on a tie the one that was recorded first.
        let ((winner_src, winner_ns), (loser_src, loser_ns)) =
            if b.1 < a.1 { (b, a) } else { (a, b) };
        let lead_us = (loser_ns as i64 - winner_ns as i64) / 1000;
        // Canonical key: alphabetically sorted so (a,b) == (b,a).
        let key = if winner_src <= loser_src {
            (winner_src, loser_src)
        } else {
            (loser_src, winner_src)
        };
        let pair = self
            .pairs
            .entry(key)
            .or_insert_with(|| ShredPairMetrics::new(key.0, key.1))
            .clone();
        pair.record(winner_src, lead_us);
    }

    fn count_seen(&self, source: &'static str) {
        self.seen
            .entry(source)
            .or_insert_with(|| AtomicU64::new(0))
            .fetch_add(1, Relaxed);
    }

    fn process(&self, arrival: ShredArrival, now: u64) {
        let ShredArrival {
            source,
            slot,
            idx,
            recv_ns,
            src_ip,
        } = arrival;

        // Record every arrival for per-IP totals (including retransmitters).
        self.pub_tracker.record_arrival(src_ip, recv_ns);

        // Only count leader-originated shreds for the race.
        if !self.pub_tracker.is_leader(slot, src_ip) {
            return;
        }

        use dashmap::mapref::entry::Entry;
        match self.arrivals.entry((slot, idx)) {
            Entry::Occupied(mut e) => {
                // All expected sources already delivered — retransmission guard.
                if e.get().arrivals.len() >= e.get().expected {
                    return;
                }
                // Duplicate from the same feed — ignore.
                if e.get().arrivals.iter().any(|&(s, _, _)| s == source) {
                    return;
                }
                // Stale entry not yet evicted — remove and discard.
                if now.saturating_sub(e.get().inserted_ns) >= 10_000_000_000 {
                    e.get_mut().settle(slot, self.mode, self.pub_tracker);
                    e.remove();
                    return;
                }

                self.count_seen(source);
                if self.mode == RaceMode::Pairwise {
                    // This source against every source that already delivered.
                    for &(other_src, other_ns, _) in &e.get().arrivals {
                        self.record_pair((other_src, other_ns), (source, recv_ns));
                    }
                }
                e.get_mut().arrivals.push((source, recv_ns, src_ip));

                if e.get().arrivals.len() >= e.get().expected {
                    // All sources delivered: the fastest arrival's IP wins.
                    e.get_mut().record_win(slot, self.pub_tracker);

                    if self.mode == RaceMode::AllSources {
                        let mut sorted = e.get().arrivals.clone();
                        sorted.sort_by_key(|&(_, ns, _)| ns);
                        for i in 0..sorted.len() {
                            for j in (i + 1)..sorted.len() {
                                let (a_src, a_ns, _) = sorted[i];
                                let (b_src, b_ns, _) = sorted[j];
                                self.record_pair((a_src, a_ns), (b_src, b_ns));
                            }
                        }
                    }
                }
            }
            Entry::Vacant(e) => {
                self.count_seen(source);
                e.insert(ShredFirstArrival {
                    arrivals: vec![(source, recv_ns, src_ip)],
                    inserted_ns: now,
                    expected: self.expected,
                    win_recorded: false,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Harness {
        arrivals: DashMap<(u64, u32), ShredFirstArrival>,
        pairs: DashMap<(&'static str, &'static str), Arc<ShredPairMetrics>>,
        seen: DashMap<&'static str, AtomicU64>,
        pub_tracker: Arc<PublisherTracker>,
        expected: usize,
        mode: RaceMode,
    }

    impl Harness {
        fn new(expected: usize, mode: RaceMode) -> Self {
            Self {
                arrivals: DashMap::new(),
                pairs: DashMap::new(),
                seen: DashMap::new(),
                pub_tracker: PublisherTracker::new(None),
                expected,
                mode,
            }
        }

        fn arrive(&self, source: &'static str, idx: u32, recv_ns: u64) {
            let state = RaceState {
                arrivals: &self.arrivals,
                pairs: &self.pairs,
                seen: &self.seen,
                pub_tracker: &self.pub_tracker,
                expected: self.expected,
                mode: self.mode,
            };
            let arrival = ShredArrival {
                source,
                slot: 1,
                idx,
                recv_ns,
                src_ip: ip_of(source),
            };
            state.process(arrival, 1_000);
        }

        /// What the eviction thread does to every entry once it expires.
        fn expire_all(&self) {
            self.arrivals.retain(|&(slot, _), v| {
                v.settle(slot, self.mode, &self.pub_tracker);
                false
            });
        }

        fn wins_of(&self, source: &'static str) -> u64 {
            let ip = Ipv4Addr::from(ip_of(source)).to_string();
            self.pub_tracker
                .snapshots()
                .into_iter()
                .find(|s| s.src_ip == ip)
                .map_or(0, |s| s.wins)
        }

        fn pair(&self, a: &'static str, b: &'static str) -> ShredPairSnapshot {
            self.pairs
                .get(&(a, b))
                .expect("pair recorded")
                .snapshot(&self.seen)
        }
    }

    const MS: u64 = 1_000_000;

    fn ip_of(source: &str) -> u32 {
        let last = match source {
            "full-a" => 1,
            "full-b" => 2,
            "partial" => 3,
            _ => 9,
        };
        u32::from(Ipv4Addr::new(10, 0, 0, last))
    }

    /// Two full feeds and one that carries a tenth of the shreds.
    fn feed(h: &Harness) {
        for idx in 0..100 {
            let t = 10 * MS * idx as u64;
            h.arrive("full-a", idx, t);
            h.arrive("full-b", idx, t + MS);
            if idx < 10 {
                h.arrive("partial", idx, t + 2 * MS);
            }
        }
    }

    #[test]
    fn pairwise_compares_each_pair_over_its_own_overlap() {
        let h = Harness::new(3, RaceMode::Pairwise);
        feed(&h);

        let ab = h.pair("full-a", "full-b");
        assert_eq!(ab.total_matched, 100);
        assert_eq!(ab.a_wins, 100);
        assert_eq!(ab.lead_p50_us, Some(1_000));
        assert_eq!(ab.a_raced_pct, Some(100.0));
        assert_eq!(ab.b_raced_pct, Some(100.0));

        let ap = h.pair("full-a", "partial");
        assert_eq!(ap.total_matched, 10);
        assert_eq!(ap.a_shreds_seen, 100);
        assert_eq!(ap.b_shreds_seen, 10);
        assert_eq!(ap.a_raced_pct, Some(10.0));
        assert_eq!(ap.b_raced_pct, Some(100.0));
    }

    #[test]
    fn all_sources_cuts_every_pair_to_the_common_subset() {
        let h = Harness::new(3, RaceMode::AllSources);
        feed(&h);

        let ab = h.pair("full-a", "full-b");
        assert_eq!(ab.total_matched, 10);
        assert_eq!(ab.a_wins, 10);
        assert_eq!(ab.a_raced_pct, Some(10.0));
        assert_eq!(h.pair("full-a", "partial").total_matched, 10);
    }

    #[test]
    fn pairwise_credits_publisher_wins_for_partly_delivered_shreds() {
        let h = Harness::new(3, RaceMode::Pairwise);
        feed(&h);
        // The 10 shreds all three feeds sent are credited at once.
        assert_eq!(h.wins_of("full-a"), 10);
        // The other 90 had two feeds; they are credited when they expire.
        h.expire_all();
        assert_eq!(h.wins_of("full-a"), 100);
        assert_eq!(h.wins_of("full-b"), 0);
    }

    #[test]
    fn all_sources_credits_publisher_wins_only_for_complete_shreds() {
        let h = Harness::new(3, RaceMode::AllSources);
        feed(&h);
        h.expire_all();
        assert_eq!(h.wins_of("full-a"), 10);
    }

    #[test]
    fn settle_pending_counts_each_shred_once() {
        let tracker = ShredRaceTracker::new(3, None, RaceMode::Pairwise);
        let mut e = ShredFirstArrival {
            arrivals: vec![
                ("full-a", 1, ip_of("full-a")),
                ("full-b", 2, ip_of("full-b")),
            ],
            inserted_ns: 0,
            expected: 3,
            win_recorded: false,
        };
        tracker.publisher_tracker.record_arrival(ip_of("full-a"), 1);
        e.settle(7, RaceMode::Pairwise, &tracker.publisher_tracker);
        tracker.arrivals.insert((7, 0), e);
        tracker.settle_pending();
        tracker.settle_pending();
        assert_eq!(tracker.ip_snapshots()[0].wins, 1);
    }

    #[test]
    fn earlier_timestamp_wins_even_when_processed_later() {
        let h = Harness::new(2, RaceMode::Pairwise);
        h.arrive("slow", 0, 5 * MS);
        h.arrive("fast", 0, 2 * MS);
        let p = h.pair("fast", "slow");
        assert_eq!(p.a_wins, 1);
        assert_eq!(p.b_wins, 0);
        assert_eq!(p.lead_p50_us, Some(3_000));
    }

    #[test]
    fn duplicates_from_the_same_feed_are_ignored() {
        let h = Harness::new(3, RaceMode::Pairwise);
        h.arrive("a", 0, MS);
        h.arrive("a", 0, 2 * MS);
        h.arrive("b", 0, 3 * MS);
        h.arrive("b", 0, 4 * MS);
        let p = h.pair("a", "b");
        assert_eq!(p.total_matched, 1);
        assert_eq!(p.a_shreds_seen, 1);
        assert_eq!(p.b_shreds_seen, 1);
    }

    #[test]
    fn modes_agree_when_every_source_delivers_everything() {
        let pw = Harness::new(3, RaceMode::Pairwise);
        let all = Harness::new(3, RaceMode::AllSources);
        for h in [&pw, &all] {
            for idx in 0..50u32 {
                let t = 10 * MS * idx as u64;
                // Vary the order so every source wins some shreds.
                let (x, y, z) = match idx % 3 {
                    0 => (t, t + MS, t + 2 * MS),
                    1 => (t + 2 * MS, t, t + MS),
                    _ => (t + MS, t + 2 * MS, t),
                };
                h.arrive("x", idx, x);
                h.arrive("y", idx, y);
                h.arrive("z", idx, z);
            }
        }
        for (a, b) in [("x", "y"), ("x", "z"), ("y", "z")] {
            let (p, q) = (pw.pair(a, b), all.pair(a, b));
            assert_eq!((p.a_wins, p.b_wins), (q.a_wins, q.b_wins), "{a}-{b}");
            assert_eq!(p.lead_p50_us, q.lead_p50_us, "{a}-{b}");
        }
    }

    #[test]
    fn tx_level_pairs_have_no_raced_share() {
        let tracker = ShredRaceTracker::new(1, None, RaceMode::Pairwise);
        tracker.record_tx_race("edge", 1_500);
        let snap = &tracker.snapshots()[0];
        assert_eq!(snap.total_matched, 1);
        assert_eq!(snap.a_raced_pct, None);
        assert_eq!(snap.b_raced_pct, None);
    }

    #[test]
    fn publisher_ip_prints_in_octet_order() {
        let t = PublisherTracker::new(None);
        t.record_arrival(u32::from(Ipv4Addr::new(67, 209, 53, 15)), 1);
        assert_eq!(t.snapshots()[0].src_ip, "67.209.53.15");
    }
}
