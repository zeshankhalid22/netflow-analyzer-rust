use serde::Serialize;
use std::collections::HashSet;

/// DNS attributes
#[derive(Debug, Clone, Serialize)]
pub struct DnsEnrich {
    pub query_name: Option<String>,
    pub rcode: Option<u8>,
}

/// Parse a DNS message (UDP payload or TCP payload w/ 2-byte length prefix).
pub fn parse_dns(payload: &[u8]) -> Option<DnsEnrich> {
    if payload.len() < 12 {
        return None;
    }

    let mut offset = 0usize;
    if payload.len() >= 14 {
        let declared = u16::from_be_bytes([payload[0], payload[1]]) as usize;
        if declared + 2 == payload.len() {
            offset = 2; // skip TCP length prefix
        }
    }

    if payload.len() < offset + 12 {
        return None;
    }

    // Read flags and question count from header
    let flags = u16::from_be_bytes([payload[offset + 2], payload[offset + 3]]);
    let qdcount = u16::from_be_bytes([payload[offset + 4], payload[offset + 5]]);

    // RCODE = lower 4 bits of flags
    let rcode = (flags & 0x000F) as u8;

    // If there is at least one question, try to decode first qname.
    let query_name = if qdcount >= 1 {
        let qstart = offset + 12;
        match decode_qname(payload, qstart) {
            Some((name, _consumed)) => Some(name),
            None => None,
        }
    } else {
        None
    };

    // Return enrichment if we have any useful information
    Some(DnsEnrich {
        query_name,
        rcode: Some(rcode),
    })
}

/// Decode a domain name at `offset`
fn decode_qname(payload: &[u8], offset: usize) -> Option<(String, usize)> {
    if offset >= payload.len() {
        return None;
    }

    let mut labels: Vec<String> = Vec::new();
    let mut pos = offset;
    let mut consumed = 0usize;
    let mut visited: HashSet<usize> = HashSet::new();
    let mut label_count = 0usize;

    loop {
        if pos >= payload.len() {
            return None;
        }
        // Avoid infinite loops or pointer cycles
        if !visited.insert(pos) {
            return None;
        }

        let len = payload[pos];
        // Pointer: two high bits set
        if len & 0xC0 == 0xC0 {
            // Need second byte for pointer value
            if pos + 1 >= payload.len() {
                return None;
            }
            let b1 = (len & 0x3F) as usize;
            let b2 = payload[pos + 1] as usize;
            let pointer = (b1 << 8) | b2;
            // pointer is 14-bit offset into the message
            if pointer >= payload.len() {
                return None;
            }
            // When pointer encountered, it consumes 2 bytes at the original position
            consumed = consumed.saturating_add(2);
            // Follow pointer to append labels but do not count their bytes toward consumed.
            match decode_qname_follow(payload, pointer, &mut visited, 0) {
                Some(mut parts) => {
                    labels.append(&mut parts);
                    break;
                }
                None => return None,
            }
        } else if len == 0 {
            // end of name
            consumed = consumed.saturating_add(1);
            break;
        } else {
            // normal label
            let l = len as usize;
            if l == 0 || pos + 1 + l > payload.len() {
                return None;
            }
            let label_bytes = &payload[pos + 1..pos + 1 + l];
            let label = match std::str::from_utf8(label_bytes) {
                Ok(s) => s.to_string(),
                Err(_) => String::from_utf8_lossy(label_bytes).into_owned(),
            };
            labels.push(label);
            pos += 1 + l;
            consumed = consumed.saturating_add(1 + l);
            label_count = label_count.saturating_add(1);
            if label_count > 128 {
                return None;
            }
            // continue to next label
        }
    }

    let name = labels.join(".");
    Some((name, consumed))
}

/// Follow pointers to collect labels
fn decode_qname_follow(
    payload: &[u8],
    mut pos: usize,
    visited: &mut HashSet<usize>,
    depth: usize,
) -> Option<Vec<String>> {
    if depth > 20 {
        return None;
    }
    let mut parts: Vec<String> = Vec::new();
    let mut local_visited = visited.clone(); // isolate for this path

    loop {
        if pos >= payload.len() {
            return None;
        }
        if !local_visited.insert(pos) {
            return None;
        }

        let len = payload[pos];
        if len & 0xC0 == 0xC0 {
            // pointer to elsewhere
            if pos + 1 >= payload.len() {
                return None;
            }
            let b1 = (len & 0x3F) as usize;
            let b2 = payload[pos + 1] as usize;
            let pointer = (b1 << 8) | b2;
            if pointer >= payload.len() {
                return None;
            }
            match decode_qname_follow(payload, pointer, &mut local_visited, depth + 1) {
                Some(mut p2) => {
                    parts.append(&mut p2);
                    break;
                }
                None => return None,
            }
        } else if len == 0 {
            break;
        } else {
            let l = len as usize;
            if pos + 1 + l > payload.len() {
                return None;
            }
            let label_bytes = &payload[pos + 1..pos + 1 + l];
            let label = match std::str::from_utf8(label_bytes) {
                Ok(s) => s.to_string(),
                Err(_) => String::from_utf8_lossy(label_bytes).into_owned(),
            };
            parts.push(label);
            pos += 1 + l;
        }
    }

    Some(parts)
}
