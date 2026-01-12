use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

#[derive(Debug)]
pub struct TransportStats {
    start_time: Instant,
    packets_received: AtomicU64,
    bytes_received: AtomicU64,
    packets_sent: AtomicU64,
    bytes_sent: AtomicU64,
    packets_relayed: AtomicU64,
    bytes_relayed: AtomicU64,
    announces_received: AtomicU64,
    announces_relayed: AtomicU64,
    proofs_relayed: AtomicU64,
    link_packets_relayed: AtomicU64,
}

impl Default for TransportStats {
    fn default() -> Self {
        Self::new()
    }
}

impl TransportStats {
    pub fn new() -> Self {
        Self {
            start_time: Instant::now(),
            packets_received: AtomicU64::new(0),
            bytes_received: AtomicU64::new(0),
            packets_sent: AtomicU64::new(0),
            bytes_sent: AtomicU64::new(0),
            packets_relayed: AtomicU64::new(0),
            bytes_relayed: AtomicU64::new(0),
            announces_received: AtomicU64::new(0),
            announces_relayed: AtomicU64::new(0),
            proofs_relayed: AtomicU64::new(0),
            link_packets_relayed: AtomicU64::new(0),
        }
    }

    pub fn record_packet_received(&self, bytes: usize) {
        self.packets_received.fetch_add(1, Ordering::Relaxed);
        self.bytes_received
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn record_packet_sent(&self, bytes: usize) {
        self.packets_sent.fetch_add(1, Ordering::Relaxed);
        self.bytes_sent.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn record_packet_relayed(&self, bytes: usize) {
        self.packets_relayed.fetch_add(1, Ordering::Relaxed);
        self.bytes_relayed
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn record_announce_received(&self) {
        self.announces_received.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_announce_relayed(&self) {
        self.announces_relayed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_proof_relayed(&self) {
        self.proofs_relayed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_link_packet_relayed(&self) {
        self.link_packets_relayed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> TransportStatsSnapshot {
        TransportStatsSnapshot {
            uptime_secs: self.start_time.elapsed().as_secs(),
            packets_received: self.packets_received.load(Ordering::Relaxed),
            bytes_received: self.bytes_received.load(Ordering::Relaxed),
            packets_sent: self.packets_sent.load(Ordering::Relaxed),
            bytes_sent: self.bytes_sent.load(Ordering::Relaxed),
            packets_relayed: self.packets_relayed.load(Ordering::Relaxed),
            bytes_relayed: self.bytes_relayed.load(Ordering::Relaxed),
            announces_received: self.announces_received.load(Ordering::Relaxed),
            announces_relayed: self.announces_relayed.load(Ordering::Relaxed),
            proofs_relayed: self.proofs_relayed.load(Ordering::Relaxed),
            link_packets_relayed: self.link_packets_relayed.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct TransportStatsSnapshot {
    pub uptime_secs: u64,
    pub packets_received: u64,
    pub bytes_received: u64,
    pub packets_sent: u64,
    pub bytes_sent: u64,
    pub packets_relayed: u64,
    pub bytes_relayed: u64,
    pub announces_received: u64,
    pub announces_relayed: u64,
    pub proofs_relayed: u64,
    pub link_packets_relayed: u64,
}

impl TransportStatsSnapshot {
    pub fn format_bytes(bytes: u64) -> String {
        if bytes >= 1_000_000_000 {
            format!("{:.1}GB", bytes as f64 / 1_000_000_000.0)
        } else if bytes >= 1_000_000 {
            format!("{:.1}MB", bytes as f64 / 1_000_000.0)
        } else if bytes >= 1_000 {
            format!("{:.1}KB", bytes as f64 / 1_000.0)
        } else {
            format!("{}B", bytes)
        }
    }

    pub fn format_uptime(secs: u64) -> String {
        let days = secs / 86400;
        let hours = (secs % 86400) / 3600;
        let mins = (secs % 3600) / 60;
        if days > 0 {
            format!("{}d{}h", days, hours)
        } else if hours > 0 {
            format!("{}h{}m", hours, mins)
        } else {
            format!("{}m", mins)
        }
    }
}
