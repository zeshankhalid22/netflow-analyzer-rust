use clap::Parser;

pub mod analysis;
pub mod capture;
pub mod cli;
pub mod enrich;
pub mod flow;
pub mod parser;
pub mod types;

use crate::analysis::stats;
use capture::live::LiveCapture;
use capture::source::PacketSource;
use std::collections::HashMap;
use std::time::{Duration, SystemTime};

use crate::cli::Args;
use crate::types::Protocol;

/// Flow-level filters (port / protocol)
fn flow_matches(key: &flow::FlowKey, args: &Args) -> bool {
    if let Some(port) = args.show_port {
        if key.src_port != port && key.dst_port != port {
            return false;
        }
    }
    if let Some(proto) = &args.show_proto {
        match proto.to_lowercase().as_str() {
            "tcp" => {
                if key.protocol != Protocol::TCP {
                    return false;
                }
            }
            "udp" => {
                if key.protocol != Protocol::UDP {
                    return false;
                }
            }
            "icmp" => {
                if key.protocol != Protocol::ICMP {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    // open capture (BPF via --filter)
    let mut source = match LiveCapture::new(args.filter.as_deref()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Failed to initialize capture: {:?}", e);
            return Err(Box::new(e));
        }
    };

    let mut flow_table = flow::FlowTable::new();
    let mut last_cleanup = SystemTime::now();

    // per-flow enrichment store
    let mut enrich_map: HashMap<flow::FlowKey, enrich::FlowEnrichment> = HashMap::new();

    let max_packets = args.count as usize;
    let mut seen = 0usize;

    // capture loop
    while seen < max_packets {
        match source.next() {
            Ok(Some(raw)) => {
                seen += 1;
                if let Some(parsed) = parser::parse(&raw) {
                    let key = flow::FlowKey::from_packet(&parsed);
                    flow_table.update(&parsed, raw.timestamp);

                    if let Some(enr) = enrich::enrich_packet(&parsed) {
                        enrich_map
                            .entry(key)
                            .and_modify(|existing| existing.merge(enr.clone()))
                            .or_insert(enr);
                    }
                }

                // periodic cleanup
                if let Ok(elapsed) = last_cleanup.elapsed() {
                    if elapsed.as_secs() >= 5 {
                        flow_table.cleanup(SystemTime::now());
                        last_cleanup = SystemTime::now();
                    }
                }
            }

            Ok(None) => {
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }

            Err(e) => {
                eprintln!("capture error: {e}");
                break;
            }
        }
    }

    // Build a filtered FlowTable
    let mut filtered_table = flow::FlowTable::new();
    for (k, v) in flow_table.iter() {
        if flow_matches(k, &args) {
            filtered_table.active.insert(k.clone(), v.clone());
        }
    }

    // Active flows list
    println!(
        "--- Active Flows ({} shown) ---",
        filtered_table.active.len()
    );
    for (key, stats) in filtered_table.iter() {
        println!(
            "{:<21} -> {:<21} {:<5} pkts={} bytes={}",
            format!("{}:{}", key.src_ip, key.src_port),
            format!("{}:{}", key.dst_ip, key.dst_port),
            format!("{:?}", key.protocol),
            stats.packet_count,
            stats.total_bytes
        );

        if let Some(enr) = enrich_map.get(key) {
            let mut parts: Vec<String> = Vec::new();
            if let Some(dns) = &enr.dns {
                if let Some(q) = &dns.query_name {
                    parts.push(format!("DNS:q={}", q));
                }
                if let Some(rc) = dns.rcode {
                    parts.push(format!("DNS:rcode={}", rc));
                }
            }
            if let Some(http) = &enr.http {
                if let Some(m) = &http.method {
                    if let Some(p) = &http.path {
                        parts.push(format!("HTTP:{} {}", m, p));
                    } else {
                        parts.push(format!("HTTP:method={}", m));
                    }
                } else if let Some(code) = http.status_code {
                    parts.push(format!("HTTP:status={}", code));
                }
            }
            if !parts.is_empty() {
                println!("    [enrich] {}", parts.join(" | "));
            }
        }
    }

    // Perform analysis on the filtered table
    println!("\n=== Top Talkers ===");
    for (ip, bytes) in stats::top_communicators(&filtered_table).iter().take(5) {
        println!("{:<15} {:>8} bytes", ip, bytes);
    }

    println!("\n=== Top Flows ===");
    for (key, s) in stats::top_flows(&filtered_table).iter().take(5) {
        println!(
            "{:<21} -> {:<21} {:<5} bytes={}",
            format!("{}:{}", key.src_ip, key.src_port),
            format!("{}:{}", key.dst_ip, key.dst_port),
            format!("{:?}", key.protocol),
            s.total_bytes
        );
    }

    println!("\n=== Protocol Distribution ===");
    for (proto, count) in stats::protocol_distribution(&filtered_table) {
        println!("{:<6} {:>6} packets", format!("{:?}", proto), count);
    }

    Ok(())
}
