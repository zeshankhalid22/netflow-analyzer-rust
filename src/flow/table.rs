use std::collections::HashMap;

use crate::flow::FlowKey;
use crate::flow::stats::FlowStats;
use crate::parser::ParsedPacket;

const FLOW_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

pub struct FlowTable {
    flows: HashMap<FlowKey, FlowStats>,
}

impl FlowTable {
    pub fn new() -> Self {
        Self {
            flows: HashMap::new(),
        }
    }
}

impl FlowTable {
    pub fn update(&mut self, pkt: &ParsedPacket, timestamp: std::time::SystemTime) {
        let key = FlowKey::from_packet(pkt);

        match self.flows.get_mut(&key) {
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

                self.flows.insert(key, stats);
            }
        }
    }
    pub fn iter(&self) -> impl Iterator<Item = (&FlowKey, &FlowStats)> {
        self.flows.iter()
    }

    pub fn cleanup(&mut self, now: std::time::SystemTime) {
        self.flows.retain(|_, flow| {
            if flow.is_closed {
                return false;
            }

            match now.duration_since(flow.last_seen) {
                Ok(elapsed) => elapsed < FLOW_TIMEOUT,
                Err(_) => true,
            }
        });
    }
}
