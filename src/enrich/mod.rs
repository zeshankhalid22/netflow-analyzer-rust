use crate::parser::ParsedPacket;
use crate::parser::types::AppProtocol;

pub mod dns;
pub mod http;
mod types;

pub use dns::DnsEnrich;
pub use http::HttpEnrich;
pub use types::FlowEnrichment;

/// Dispatch packet payload to the appropriate protocol enricher.
pub fn enrich_packet(pkt: &ParsedPacket) -> Option<FlowEnrichment> {
    match pkt.app_protocol {
        Some(AppProtocol::DNS) => dns::parse_dns(&pkt.payload).map(|d| {
            let mut e = FlowEnrichment::new();
            e.dns = Some(d);
            e
        }),
        Some(AppProtocol::HTTP) => http::parse_http(&pkt.payload).map(|h| {
            let mut e = FlowEnrichment::new();
            e.http = Some(h);
            e
        }),
        _ => None,
    }
}
