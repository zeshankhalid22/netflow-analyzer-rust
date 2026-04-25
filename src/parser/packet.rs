use etherparse::{InternetSlice, SlicedPacket, TransportSlice};

use crate::{
    capture::RawPacket,
    parser::{ParsedPacket, types::AppProtocol},
    types::Protocol,
};
use std::net::{IpAddr, Ipv4Addr};

pub fn parse(raw: &RawPacket) -> Option<ParsedPacket> {
    let sliced = SlicedPacket::from_ethernet(&raw.data).ok()?;
    let (src_ip, dst_ip) = match sliced.net? {
        InternetSlice::Ipv4(ipv4_slice) => {
            let header = ipv4_slice.header();
            (
                IpAddr::V4(Ipv4Addr::from(header.source())),
                IpAddr::V4(Ipv4Addr::from(header.destination())),
            )
        }
        _ => return None,
    };

    let transport = sliced.transport?;
    let mut src_port = None;
    let mut dst_port = None;
    let protocol;
    let mut tcp_syn = false;
    let mut tcp_fin = false;
    let mut tcp_rst = false;

    let app_payload_slice: &[u8] = match transport {
        TransportSlice::Tcp(tcp) => {
            protocol = Protocol::TCP;

            src_port = Some(tcp.source_port());
            dst_port = Some(tcp.destination_port());

            tcp_syn = tcp.syn();
            tcp_fin = tcp.fin();
            tcp_rst = tcp.rst();
            tcp.payload()
        }
        TransportSlice::Udp(udp) => {
            protocol = Protocol::UDP;

            src_port = Some(udp.source_port());
            dst_port = Some(udp.destination_port());
            udp.payload()
        }

        TransportSlice::Icmpv4(_) => {
            protocol = Protocol::ICMP;
            &[]
        }
        _ => return None, // skip unsupported protocols
    };

    // slice of application payload for enrichment
    const MAX_APP_PAYLOAD: usize = 512;
    let payload: Vec<u8> = {
        let p = app_payload_slice;
        if p.len() > MAX_APP_PAYLOAD {
            p[..MAX_APP_PAYLOAD].to_vec()
        } else {
            p.to_vec()
        }
    };

    let app_protocol = match (protocol, src_port, dst_port) {
        (Protocol::UDP, Some(53), _) | (Protocol::UDP, _, Some(53)) => Some(AppProtocol::DNS),
        (Protocol::TCP, Some(80), _) | (Protocol::TCP, _, Some(80)) => Some(AppProtocol::HTTP),
        _ => None,
    };

    Some(ParsedPacket {
        src_ip,
        dst_ip,
        src_port: src_port.unwrap_or(0),
        dst_port: dst_port.unwrap_or(0),
        protocol,
        length: raw.data.len(),

        tcp_syn,
        tcp_fin,
        tcp_rst,

        app_protocol,
        payload,
    })
}
