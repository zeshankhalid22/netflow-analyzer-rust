use clap::Parser;

#[derive(Parser, Debug)]
#[command(version, about)]
pub struct Args {
    // Capture interface (used to open live pcap)
    #[arg(short, long, default_value_t = String::from("wlan0"))]
    pub interface: String,

    // Number of packets to capture before exiting
    #[arg(short, long, default_value_t = 5)]
    pub count: u32,

    // BPF filter applied to the capture device
    #[arg(short, long)]
    pub filter: Option<String>,

    // Show only flows that match this protocol (e.g. 'tcp' or 'udp').
    #[arg(long)]
    pub show_proto: Option<String>,

    // Show only flows that include this port
    #[arg(long)]
    pub show_port: Option<u16>,
}
