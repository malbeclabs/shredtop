//! `probe.toml` configuration for shredtop.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use shred_ingest::RaceMode;
use std::path::Path;

/// Top-level probe configuration.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ProbeConfig {
    #[serde(default)]
    pub sources: Vec<SourceEntry>,
    /// Optional list of program or account pubkeys (base58). When non-empty, only
    /// transactions whose static account keys include at least one of these pubkeys
    /// are included in lead-time statistics. Applies to shred-tier sources only;
    /// RPC-tier sources (rpc, geyser, jito-grpc) are always exempt.
    #[serde(default)]
    pub filter_programs: Vec<String>,
    /// How the shred race matches arrivals across sources.
    /// `"pairwise"` (default): each pair of sources over the shreds both delivered.
    /// `"all-sources"`: only shreds every shred source delivered (behaviour before 2.2.0).
    #[serde(default)]
    pub race_mode: RaceMode,
    /// Raw shred capture configuration. Omit to disable capture.
    #[serde(default)]
    pub capture: Option<CaptureConfig>,
    /// Prometheus metrics HTTP endpoint. Omit or set enabled=false to disable.
    #[serde(default)]
    pub metrics: MetricsConfig,
    /// Leader schedule filter for publisher IP stats. When enabled, only shreds
    /// whose source IP matches the scheduled slot leader are counted.
    /// Meaningful for turbine/unicast mode; relay IPs (DZ, Jito) will produce
    /// empty publisher_ips since relay IPs don't appear in the leader schedule.
    #[serde(default)]
    pub leader_filter: Option<LeaderFilterConfig>,
}

/// Configuration for leader-schedule-based publisher IP filtering.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct LeaderFilterConfig {
    /// Enable the filter. When false, the section is parsed but ignored.
    #[serde(default = "LeaderFilterConfig::default_enabled")]
    pub enabled: bool,
    /// Solana RPC URL used to fetch `getLeaderSchedule` and `getClusterNodes`.
    pub rpc_url: String,
    /// Optional RPC URL used exclusively for `getProgramAccounts` on the DZ
    /// serviceability program (resolves DZ overlay IPs → client/gossip IPs).
    /// Defaults to the public mainnet-beta RPC when absent.
    #[serde(default)]
    pub dz_rpc_url: Option<String>,
}

impl LeaderFilterConfig {
    fn default_enabled() -> bool {
        true
    }
}

/// Configuration for the optional Prometheus metrics HTTP endpoint.
/// When enabled, shredtop serves Prometheus text-format metrics at
/// `http://0.0.0.0:<port>/metrics`. Disabled by default.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct MetricsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "MetricsConfig::default_port")]
    pub port: u16,
}

impl MetricsConfig {
    fn default_port() -> u16 {
        9090
    }
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            port: Self::default_port(),
        }
    }
}

/// Configuration for the always-on ring-buffer capture subsystem.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CaptureConfig {
    /// Enable capture.
    #[serde(default = "CaptureConfig::default_enabled")]
    pub enabled: bool,
    /// Output formats: one or more of "pcap", "csv", "jsonl".
    /// Each format writes its own ring of files under `output_dir`.
    #[serde(default = "CaptureConfig::default_formats")]
    pub formats: Vec<String>,
    /// Maximum total disk space (MB) each format's ring may consume.
    /// Parallel to `formats`; index N applies to `formats[N]`.
    /// Missing entries fall back to 10 000 MB (10 GB).
    #[serde(default)]
    pub max_size_mb: Vec<u64>,
    /// Directory to write capture files into.
    #[serde(default = "CaptureConfig::default_output_dir")]
    pub output_dir: String,
    /// Rotate to a new file after this many megabytes.
    #[serde(default = "CaptureConfig::default_rotate_mb")]
    pub rotate_mb: u64,
}

impl CaptureConfig {
    fn default_enabled() -> bool {
        true
    }
    fn default_formats() -> Vec<String> {
        vec!["pcap".into()]
    }
    fn default_output_dir() -> String {
        "/var/log/shredtop-capture".into()
    }
    fn default_rotate_mb() -> u64 {
        500
    }

    /// Number of ring files to keep for format at `idx`.
    /// Derived from `max_size_mb[idx] / rotate_mb`, minimum 2.
    pub fn ring_files_for(&self, idx: usize) -> usize {
        let max = self.max_size_mb.get(idx).copied().unwrap_or(10_000);
        ((max / self.rotate_mb) as usize).max(2)
    }
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            enabled: Self::default_enabled(),
            formats: Self::default_formats(),
            max_size_mb: vec![10_000],
            output_dir: Self::default_output_dir(),
            rotate_mb: Self::default_rotate_mb(),
        }
    }
}

/// One data source (shred feed or RPC endpoint).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SourceEntry {
    /// Human-readable name shown in the dashboard (e.g. "edge-solana-shreds", "jito-shredstream", "rpc")
    pub name: String,
    /// Source type. Valid values:
    ///   Shred-tier feeds:  "shred", "turbine", "unicast", "jito-grpc"
    ///   Baseline (RPC-tier): "rpc", "geyser", "shreder", "arpc", "thor", "jetstream"
    #[serde(rename = "type")]
    pub source_type: String,
    /// Multicast group IP (shred only)
    pub multicast_addr: Option<String>,
    /// UDP port (shred only; edge-solana-shreds=7733, jito-shredstream=20001)
    pub port: Option<u16>,
    /// Network interface for multicast (shred only, e.g. "doublezero1")
    pub interface: Option<String>,
    /// RPC endpoint URL (rpc or geyser)
    pub url: Option<String>,
    /// Authentication token sent as `x-token` header (geyser only)
    pub x_token: Option<String>,
    /// CPU core to pin receiver thread to (optional)
    pub pin_recv_core: Option<usize>,
    /// CPU core to pin decoder thread to (optional)
    pub pin_decode_core: Option<usize>,
    /// Only accept shreds with this version (bytes 77-78). Silently drops mismatches.
    /// Useful during forks or network upgrades. Omit to accept all versions.
    #[serde(default)]
    pub shred_version: Option<u16>,
    /// UDP port for DoubleZero heartbeat packets (shred only). Defaults to 5765.
    /// DZ sends heartbeats on the same multicast group but a separate port from
    /// shred data. Set this if the heartbeat port differs from the default.
    #[serde(default)]
    pub heartbeat_port: Option<u16>,
}

impl ProbeConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config file: {}", path.display()))?;
        let cfg: Self = toml::from_str(&text)
            .with_context(|| format!("failed to parse config file: {}", path.display()))?;
        Ok(cfg)
    }

    /// Returns a default config that matches the standard DoubleZero + RPC setup.
    pub fn default_example() -> Self {
        Self {
            filter_programs: Vec::new(),
            race_mode: RaceMode::default(),
            capture: None,
            metrics: MetricsConfig::default(),
            leader_filter: None,
            sources: vec![
                SourceEntry {
                    name: "edge-solana-shreds".into(),
                    source_type: "shred".into(),
                    multicast_addr: Some("233.84.178.1".into()),
                    port: Some(7733),
                    interface: Some("doublezero1".into()),
                    url: None,
                    x_token: None,
                    pin_recv_core: None,
                    pin_decode_core: None,
                    shred_version: None,
                    heartbeat_port: None,
                },
                SourceEntry {
                    name: "jito-shredstream".into(),
                    source_type: "shred".into(),
                    multicast_addr: Some("233.84.178.2".into()),
                    port: Some(20001),
                    interface: Some("doublezero1".into()),
                    url: None,
                    x_token: None,
                    pin_recv_core: None,
                    pin_decode_core: None,
                    shred_version: None,
                    heartbeat_port: None,
                },
                SourceEntry {
                    name: "rpc".into(),
                    source_type: "rpc".into(),
                    multicast_addr: None,
                    port: None,
                    interface: None,
                    url: Some("http://127.0.0.1:8899".into()),
                    x_token: None,
                    pin_recv_core: None,
                    pin_decode_core: None,
                    shred_version: None,
                    heartbeat_port: None,
                },
            ],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn race_mode_defaults_to_pairwise() {
        let cfg: ProbeConfig = toml::from_str("").unwrap();
        assert_eq!(cfg.race_mode, RaceMode::Pairwise);
    }

    #[test]
    fn race_mode_all_sources_parses() {
        let cfg: ProbeConfig = toml::from_str(r#"race_mode = "all-sources""#).unwrap();
        assert_eq!(cfg.race_mode, RaceMode::AllSources);
        assert!(toml::from_str::<ProbeConfig>(r#"race_mode = "all""#).is_err());
    }

    #[test]
    fn race_mode_survives_a_written_config() {
        // `discover` and `init` write configs with toml::to_string_pretty. The
        // key must land at the top level, not inside the last [[sources]] table.
        let mut cfg = ProbeConfig::default_example();
        cfg.race_mode = RaceMode::AllSources;
        let text = toml::to_string_pretty(&cfg).unwrap();
        let back: ProbeConfig = toml::from_str(&text).unwrap();
        assert_eq!(back.race_mode, RaceMode::AllSources, "{text}");
        assert_eq!(back.sources.len(), 3);
    }
}
