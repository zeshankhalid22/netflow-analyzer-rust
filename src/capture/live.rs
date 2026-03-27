use super::RawPacket;
use super::source::PacketSource;

use pcap::{Capture, Device};

pub struct LiveCapture {
    cap: Capture<pcap::Active>,
}

impl LiveCapture {
    pub fn new(filters: Option<&str>) -> Result<Self, pcap::Error> {
        let device = Device::lookup()?.ok_or(pcap::Error::PcapError("No device found".into()))?;

        println!("Using device: {}", device.name);

        let mut cap = Capture::from_device(device)?
            .promisc(true)
            .snaplen(65535)
            .timeout(100)
            .open()?;

        let default_filter =
            "(ip and not arp and not broadcast and not multicast) and (tcp or udp)";
        let final_filter = match filters {
            Some(user) => format!("({}) and ({})", default_filter, user),
            None => default_filter.to_string(),
        };

        if let Err(e) = cap.filter(&final_filter, true) {
            eprintln!("Failed to apply BPF filter '{}': {:?}", final_filter, e);
            return Err(e);
        }

        println!("Applied BPF filter: {}", final_filter);

        Ok(Self { cap })
    }
}

impl PacketSource for LiveCapture {
    fn next(&mut self) -> Result<Option<RawPacket>, pcap::Error> {
        match self.cap.next_packet() {
            Ok(packet) => {
                let ts = packet.header.ts;
                let timestamp = std::time::UNIX_EPOCH
                    + std::time::Duration::new(ts.tv_sec as u64, (ts.tv_usec as u32) * 1000);

                Ok(Some(RawPacket {
                    data: packet.data.to_vec(),
                    timestamp,
                }))
            }

            Err(pcap::Error::TimeoutExpired) => Ok(None),
            Err(pcap::Error::NoMorePackets) => Ok(None),
            Err(e) => Err(e),
        }
    }
}
