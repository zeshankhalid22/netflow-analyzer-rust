use crate::{parser::ParsedPacket, types::Protocol};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, Hash, Eq, PartialEq)]
pub struct FlowKey {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: Protocol,
}

impl FlowKey {
    pub fn from_packet(pkt: &ParsedPacket) -> Self {
        let forward = (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port);

        let reverse = (pkt.dst_ip, pkt.dst_port, pkt.src_ip, pkt.src_port);

        let (src_ip, src_port, dst_ip, dst_port) =
            if forward <= reverse { forward } else { reverse };

        Self {
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            protocol: pkt.protocol,
        }
    }
}
