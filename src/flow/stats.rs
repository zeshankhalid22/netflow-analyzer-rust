use std::time::{Duration, SystemTime};

#[derive(Debug, Clone)]
pub struct FlowStats {
    pub packet_count: u64,
    pub total_bytes: u64,
    pub start_time: SystemTime,
    pub last_seen: SystemTime,
    pub is_closed: bool,
}

impl FlowStats {
    pub fn new(packet_len: usize, timestamp: SystemTime) -> Self {
        Self {
            packet_count: 1,
            total_bytes: packet_len as u64,
            start_time: timestamp,
            last_seen: timestamp,
            is_closed: false,
        }
    }

    pub fn update(&mut self, packet_len: usize, timestamp: SystemTime) {
        self.packet_count += 1;
        self.total_bytes += packet_len as u64;
        self.last_seen = timestamp;
    }

    pub fn duration(&self) -> Option<Duration> {
        self.last_seen.duration_since(self.start_time).ok()
    }

    pub fn bytes_per_sec(&self) -> Option<f64> {
        let dur = self.duration()?.as_secs_f64();
        if dur > 0.0 {
            Some(self.total_bytes as f64 / dur)
        } else {
            None
        }
    }
}
