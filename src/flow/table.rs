use std::collections::{HashMap, VecDeque};
use std::time::{Duration, SystemTime};

use crate::flow::FlowKey;
use crate::flow::stats::FlowStats;
use crate::parser::ParsedPacket;

const FLOW_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_EXPIRED: usize = 10_000;

pub struct FlowTable {
    pub active: HashMap<FlowKey, FlowStats>,
    pub expired: VecDeque<(FlowKey, FlowStats)>,
}

impl FlowTable {
    pub fn new() -> Self {
        Self {
            active: HashMap::new(),
            expired: VecDeque::new(),
        }
    }
}

impl FlowTable {
    pub fn update(&mut self, pkt: &ParsedPacket, timestamp: std::time::SystemTime) {
        let key = FlowKey::from_packet(pkt);

        match self.active.get_mut(&key) {
            Some(flow) => {
                flow.update(pkt.length, timestamp);

                if pkt.tcp_fin || pkt.tcp_rst {
                    flow.is_closed = true;
                }
            }
            None => {
                let mut stats = FlowStats::new(pkt.length, timestamp);

                // If first packet is already FIN/RST (rare but safe)
                if pkt.tcp_fin || pkt.tcp_rst {
                    stats.is_closed = true;
                }

                self.active.insert(key, stats);
            }
        }
    }
    pub fn iter(&self) -> impl Iterator<Item = (&FlowKey, &FlowStats)> {
        self.active.iter()
    }

    pub fn cleanup(&mut self, now: SystemTime) {
        let mut to_remove = Vec::new();

        for (key, flow) in self.active.iter() {
            let expired = flow.is_closed
                || now
                    .duration_since(flow.last_seen)
                    .map(|d| d > FLOW_TIMEOUT)
                    .unwrap_or(false);

            if expired {
                to_remove.push(key.clone());
            }
        }

        for key in to_remove {
            if let Some(flow) = self.active.remove(&key) {
                self.expired.push_back((key, flow));
            }
        }

        while self.expired.len() > MAX_EXPIRED {
            self.expired.pop_front();
        }
    }
    pub fn flush_all(&mut self) {
        for (k, v) in self.active.drain() {
            self.expired.push_back((k, v));
        }
    }
}
