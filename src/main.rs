use clap::Parser;

pub mod analysis;
pub mod capture;
pub mod cli;
pub mod flow;
pub mod parser;
pub mod types;

use capture::live::LiveCapture;
use capture::source::PacketSource;

use crate::analysis::stats;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = cli::Args::parse();

    let mut source = match LiveCapture::new(args.filter.as_deref()) {
        Ok(src) => src,
        Err(e) => {
            eprintln!("Failed to initialize capture: {:?}", e);
            return Err(Box::new(e));
        }
    };

    let mut flow_table = flow::FlowTable::new();
    let mut last_cleanup = std::time::SystemTime::now();

    let max_packets = args.count as usize;
    let mut seen = 0usize;

    while seen < max_packets {
        while seen < max_packets {
            match source.next() {
                Ok(Some(raw)) => {
                    seen += 1;

                    if let Some(parsed) = parser::parse(&raw) {
                        flow_table.update(&parsed, raw.timestamp);
                    }

                    if let Ok(elapsed) = last_cleanup.elapsed() {
                        if elapsed.as_secs() >= 5 {
                            flow_table.cleanup(std::time::SystemTime::now());
                            last_cleanup = std::time::SystemTime::now();
                        }
                    }
                }

                Ok(None) => continue,

                Err(e) => {
                    eprintln!("capture error: {e}");
                    break;
                }
            }
        }
    }

    for (key, stats) in flow_table.iter() {
        println!(
            "{}:{:?} -> {}:{:?} {:?} packets={} bytes={}",
            key.src_ip,
            key.src_port,
            key.dst_ip,
            key.dst_port,
            key.protocol,
            stats.packet_count,
            stats.total_bytes
        );
    }
    println!("\n=== Top Talkers ===");
    for (ip, bytes) in stats::top_communicators(&flow_table).iter().take(5) {
        println!("{ip} → {bytes} bytes");
    }

    println!("\n=== Top Flows ===");
    for (key, s) in stats::top_flows(&flow_table).iter().take(5) {
        println!(
            "{}:{:?} → {}:{:?} {:?} bytes={}",
            key.src_ip, key.src_port, key.dst_ip, key.dst_port, key.protocol, s.total_bytes
        );
    }

    println!("\n=== Protocol Distribution ===");
    for (proto, count) in stats::protocol_distribution(&flow_table) {
        println!("{:?}: {} packets", proto, count);
    }

    Ok(())
}
