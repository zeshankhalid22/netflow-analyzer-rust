use crate::flow::{FlowKey, FlowStats, FlowTable};
use crate::types::Protocol;
use std::collections::HashMap;
use std::net::IpAddr;

pub fn top_communicators(table: &FlowTable) -> Vec<(IpAddr, u64)> {
    let mut map: HashMap<IpAddr, u64> = HashMap::new();
    for (key, stats) in table.iter() {
        *map.entry(key.src_ip).or_insert(0) += stats.total_bytes;
    }
    let mut result: Vec<_> = map.into_iter().collect();
    result.sort_by(|a, b| b.1.cmp(&a.1));

    result
}

pub fn top_flows(table: &FlowTable) -> Vec<(&FlowKey, &FlowStats)> {
    let mut flows: Vec<_> = table.iter().collect();

    flows.sort_by(|a, b| b.1.total_bytes.cmp(&a.1.total_bytes));

    flows
}

pub fn protocol_distribution(table: &FlowTable) -> HashMap<Protocol, u64> {
    let mut map: HashMap<Protocol, u64> = HashMap::new();

    for (key, stats) in table.iter() {
        *map.entry(key.protocol).or_insert(0) += stats.packet_count;
    }
    map
}
