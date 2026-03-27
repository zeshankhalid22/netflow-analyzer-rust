# Rust Network Traffic Analyzer

A lightweight network traffic analyzer built in Rust. It captures live packets, parses them, aggregates them into flows, and provides basic traffic insights.

The project follows a flow-based model similar to NetFlow-style systems, where packets are grouped using a 5-tuple (source/destination IP, ports, protocol) and tracked over time.

---

## Features

- Live packet capture using `pcap`
- Kernel-level filtering with BPF
- Packet parsing using `etherparse`
- Flow-based aggregation with state tracking
- Flow lifecycle handling (timeouts, TCP close detection)
- Basic insights:
  - Top talkers (by bandwidth)
  - Top flows
  - Protocol distribution

---

## Installation

### Install system dependency (Linux)
```bash
sudo apt install libpcap-dev

### Install Rust Libraries
cargo add pcap etherparse
cargo add clap --features derive

### Build and run 
cargo build 
cargo run
