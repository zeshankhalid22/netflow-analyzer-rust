use serde::Serialize;

use super::{dns::DnsEnrich, http::HttpEnrich};

/// Per-flow optional enrichment for supported protocols.
#[derive(Debug, Clone, Serialize, Default)]
pub struct FlowEnrichment {
    pub dns: Option<DnsEnrich>,
    pub http: Option<HttpEnrich>,
}

impl FlowEnrichment {
    /// Create an empty enrichment container.
    pub fn new() -> Self {
        Self::default()
    }

    /// True when no enrichment fields are populated.
    pub fn is_empty(&self) -> bool {
        self.dns.is_none() && self.http.is_none()
    }

    /// Merge missing fields from `other` into `self`.
    /// Existing fields on `self` are preserved.
    pub fn merge(&mut self, other: FlowEnrichment) {
        if self.dns.is_none() {
            self.dns = other.dns;
        }
        if self.http.is_none() {
            self.http = other.http;
        }
    }
}
