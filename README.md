# Rust Network Traffic Analyzer

Lightweight flow-based network traffic analyzer in Rust. Captures live packets, parses into flows, performs basic enrichment (DNS/HTTP when detectable), and prints concise summaries and top lists.

## Features
- The tool captures live packets until it has processed `--count` packets (default 5) and then exits.
- Use a large `--count` if you want long-running captures. There is no built-in "infinite" mode in this version.
- Capture-level filtering is done with a BPF expression using `--filter` (applied at the pcap level).
- Flow-level filtering (post-aggregation) is available via `--show-port` and `--show-proto`.


## Examples
- Capture 1000 packets, BPF-filter for HTTP traffic:
  sudo ./target/release/netflow-analyzer-rust --filter 'port 80' --count 1000

- Show only UDP flows (post-aggregation):
  sudo ./target/release/netflow-analyzer-rust --count 1000 --show-proto udp

- Show flows involving port 53 (DNS):
  sudo ./target/release/netflow-analyzer-rust --count 1000 --show-port 53

Notes:
- Prefer combining a BPF `--filter` to reduce system load (filters at capture time).
- Flow-level `--show-*` options restrict which flows are printed after aggregation.


## Installation

```bash
sudo apt install libpcap-dev

# Install Rust Libraries
cargo add pcap etherparse
cargo add clap --features derive

# Build the binary
cargo build --release
# Permissions (Live capture requires raw socket access, run with sudo)
sudo ./target/release/netflow-analyzer-rust --count 1000
```
