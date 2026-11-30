use rand::Rng;

use crate::error::{DNS_MIN_MSG_SIZE, DnsCryptError};

pub const DNS_TYPE_TXT: u16 = 16;
pub const DNS_TYPE_OPT: u16 = 41;
pub const DNS_CLASS_IN: u16 = 1;

/// Builds a standard DNS `TXT` (`IN`) query with an EDNS0 `OPT` record advertising `udp_size`.
pub fn build_txt_query(qname: &str, udp_size: u16) -> Result<Vec<u8>, DnsCryptError> {
    let txid: u16 = rand::thread_rng().r#gen();
    let mut out = Vec::with_capacity(64 + qname.len());
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD = 1
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    out.extend_from_slice(&1u16.to_be_bytes()); // ARCOUNT = 1 (EDNS0 OPT)

    encode_domain_name(&mut out, qname)?;
    out.extend_from_slice(&DNS_TYPE_TXT.to_be_bytes());
    out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());

    // EDNS0 OPT RR: Name = "." (0x00), Type = 41, Class = udp_size, TTL = 0, RDLENGTH = 0
    out.push(0x00);
    out.extend_from_slice(&DNS_TYPE_OPT.to_be_bytes());
    out.extend_from_slice(&udp_size.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    Ok(out)
}

/// Extracts all `TXT` answer record payloads (concatenating character-strings per RR) from a DNS response.
pub fn parse_txt_answers(msg: &[u8]) -> Result<Vec<Vec<u8>>, DnsCryptError> {
    if msg.len() < 12 {
        return Err(DnsCryptError::FailedToFetchCert(
            "DNS response shorter than 12 bytes".to_string(),
        ));
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    let rcode = flags & 0x000f;
    if rcode != 0 {
        return Err(DnsCryptError::FailedToFetchCert(format!(
            "DNS RCODE {rcode}"
        )));
    }
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let ancount = u16::from_be_bytes([msg[6], msg[7]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        skip_domain_name(msg, &mut pos)?;
        if pos + 4 > msg.len() {
            return Err(DnsCryptError::FailedToFetchCert(
                "truncated DNS question".to_string(),
            ));
        }
        pos += 4;
    }

    let mut txt_records = Vec::new();
    for _ in 0..ancount {
        skip_domain_name(msg, &mut pos)?;
        if pos + 10 > msg.len() {
            return Err(DnsCryptError::FailedToFetchCert(
                "truncated DNS answer header".to_string(),
            ));
        }
        let rr_type = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
        let rdlen = u16::from_be_bytes([msg[pos + 8], msg[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > msg.len() {
            return Err(DnsCryptError::FailedToFetchCert(
                "truncated DNS answer RDATA".to_string(),
            ));
        }
        if rr_type == DNS_TYPE_TXT {
            let rdata = &msg[pos..pos + rdlen];
            let mut joined = Vec::with_capacity(rdlen);
            let mut rpos = 0usize;
            while rpos < rdata.len() {
                let slen = usize::from(rdata[rpos]);
                rpos += 1;
                if rpos + slen > rdata.len() {
                    return Err(DnsCryptError::FailedToFetchCert(
                        "invalid TXT character-string length".to_string(),
                    ));
                }
                joined.extend_from_slice(&rdata[rpos..rpos + slen]);
                rpos += slen;
            }
            txt_records.push(joined);
        }
        pos += rdlen;
    }
    Ok(txt_records)
}

/// Parses a plain DNS handshake query (`QDCOUNT == 1`, `QR == 0`), returning `(txid, qname_raw_wire, qname_str, qtype)`
/// so a DNSCrypt server can answer certificate `TXT` requests directly.
pub fn parse_single_question(msg: &[u8]) -> Result<(u16, Vec<u8>, String, u16), DnsCryptError> {
    if msg.len() < 17 {
        return Err(DnsCryptError::InvalidQuery);
    }
    let txid = u16::from_be_bytes([msg[0], msg[1]]);
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    if (flags & 0x8000) != 0 {
        return Err(DnsCryptError::InvalidQuery);
    }
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]);
    if qdcount != 1 {
        return Err(DnsCryptError::InvalidQuery);
    }
    let mut pos = 12usize;
    let name_start = pos;
    let qname_str = decode_domain_name(msg, &mut pos)?;
    let qname_wire = msg[name_start..pos].to_vec();
    if pos + 4 > msg.len() {
        return Err(DnsCryptError::InvalidQuery);
    }
    let qtype = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
    Ok((txid, qname_wire, qname_str, qtype))
}

/// Builds a DNS `TXT` handshake reply carrying one binary certificate `cert_bytes` (124 bytes).
pub fn build_txt_cert_reply(
    query: &[u8],
    cert_bytes: &[u8],
) -> Result<Vec<u8>, DnsCryptError> {
    let (txid, qname_wire, _qname_str, qtype) = parse_single_question(query)?;
    let req_rd = u16::from_be_bytes([query[2], query[3]]) & 0x0100;
    // QR=1 (0x8000) | AA=1 (0x0400) | RD | RA=1 (0x0080)
    let resp_flags = 0x8480u16 | req_rd;

    let mut rdata = Vec::with_capacity(cert_bytes.len() + 2);
    for chunk in cert_bytes.chunks(255) {
        rdata.push(chunk.len() as u8);
        rdata.extend_from_slice(chunk);
    }

    let mut out = Vec::with_capacity(32 + qname_wire.len() + rdata.len());
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&resp_flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    out.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());

    // Question
    out.extend_from_slice(&qname_wire);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());

    // Answer (pointer 0xC00C to question QNAME)
    out.extend_from_slice(&0xC00Cu16.to_be_bytes());
    out.extend_from_slice(&DNS_TYPE_TXT.to_be_bytes());
    out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    out.extend_from_slice(&60u32.to_be_bytes()); // TTL = 60s
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(&rdata);
    Ok(out)
}

/// Builds a `SERVFAIL` (`RCODE = 2`) DNS reply for `query`.
pub fn build_servfail_reply(query: &[u8]) -> Option<Vec<u8>> {
    let (txid, qname_wire, _, qtype) = parse_single_question(query).ok()?;
    let req_rd = u16::from_be_bytes([query[2], query[3]]) & 0x0100;
    let flags = 0x8082u16 | req_rd; // QR=1, RA=1, RCODE=2 (SERVFAIL)
    let mut out = Vec::with_capacity(16 + qname_wire.len());
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&qname_wire);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    Some(out)
}

/// Extracts the EDNS0 UDP payload size from `query`, defaulting to `512` (`DNS_MIN_MSG_SIZE`).
pub fn extract_edns0_udp_size(query: &[u8]) -> usize {
    if query.len() < 12 {
        return DNS_MIN_MSG_SIZE;
    }
    let qd = u16::from_be_bytes([query[4], query[5]]) as usize;
    let an = u16::from_be_bytes([query[6], query[7]]) as usize;
    let ns = u16::from_be_bytes([query[8], query[9]]) as usize;
    let ar = u16::from_be_bytes([query[10], query[11]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qd {
        if skip_domain_name(query, &mut pos).is_err() || pos + 4 > query.len() {
            return DNS_MIN_MSG_SIZE;
        }
        pos += 4;
    }
    for _ in 0..(an + ns) {
        if skip_domain_name(query, &mut pos).is_err() || pos + 10 > query.len() {
            return DNS_MIN_MSG_SIZE;
        }
        let rdlen = u16::from_be_bytes([query[pos + 8], query[pos + 9]]) as usize;
        pos += 10 + rdlen;
        if pos > query.len() {
            return DNS_MIN_MSG_SIZE;
        }
    }
    for _ in 0..ar {
        if skip_domain_name(query, &mut pos).is_err() || pos + 10 > query.len() {
            return DNS_MIN_MSG_SIZE;
        }
        let rr_type = u16::from_be_bytes([query[pos], query[pos + 1]]);
        let rr_class = u16::from_be_bytes([query[pos + 2], query[pos + 3]]) as usize;
        let rdlen = u16::from_be_bytes([query[pos + 8], query[pos + 9]]) as usize;
        if rr_type == DNS_TYPE_OPT {
            return rr_class.max(DNS_MIN_MSG_SIZE);
        }
        pos += 10 + rdlen;
        if pos > query.len() {
            return DNS_MIN_MSG_SIZE;
        }
    }
    DNS_MIN_MSG_SIZE
}

/// Normalizes/truncates a UDP DNS response if its size exceeds `edns0_udp_size - 64`
/// (setting `TC = 1` and stripping Answer/Authority/Additional records).
pub fn normalize_udp_response(query: &[u8], response: &[u8]) -> Vec<u8> {
    let max_plain = extract_edns0_udp_size(query).saturating_sub(64);
    if response.len() <= max_plain || response.len() < 12 {
        return response.to_vec();
    }
    let qd = u16::from_be_bytes([response[4], response[5]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qd {
        if skip_domain_name(response, &mut pos).is_err() || pos + 4 > response.len() {
            return response.to_vec();
        }
        pos += 4;
    }
    let mut truncated = response[..pos].to_vec();
    truncated[2] |= 0x02; // Set TC (Truncated) flag
    truncated[6..12].copy_from_slice(&[0, 0, 0, 0, 0, 0]); // AN=0, NS=0, AR=0
    truncated
}

pub fn fqdn_lowercase(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with('.') {
        lower
    } else {
        format!("{lower}.")
    }
}

fn encode_domain_name(out: &mut Vec<u8>, name: &str) -> Result<(), DnsCryptError> {
    let trimmed = name.trim_end_matches('.');
    if !trimmed.is_empty() {
        for label in trimmed.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err(DnsCryptError::InvalidQuery);
            }
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
    }
    out.push(0x00);
    Ok(())
}

fn skip_domain_name(msg: &[u8], pos: &mut usize) -> Result<(), DnsCryptError> {
    let mut hops = 0usize;
    loop {
        if *pos >= msg.len() || hops > 128 {
            return Err(DnsCryptError::InvalidQuery);
        }
        let len = msg[*pos];
        if len == 0 {
            *pos += 1;
            return Ok(());
        }
        if (len & 0xC0) == 0xC0 {
            if *pos + 2 > msg.len() {
                return Err(DnsCryptError::InvalidQuery);
            }
            *pos += 2;
            return Ok(());
        }
        if (len & 0xC0) != 0 {
            return Err(DnsCryptError::InvalidQuery);
        }
        let step = 1 + usize::from(len);
        if *pos + step > msg.len() {
            return Err(DnsCryptError::InvalidQuery);
        }
        *pos += step;
        hops += 1;
    }
}

fn decode_domain_name(msg: &[u8], pos: &mut usize) -> Result<String, DnsCryptError> {
    let mut out = String::new();
    let mut cur = *pos;
    let mut jumped = false;
    let mut hops = 0usize;

    loop {
        if cur >= msg.len() || hops > 128 {
            return Err(DnsCryptError::InvalidQuery);
        }
        let len = msg[cur];
        if len == 0 {
            if !jumped {
                *pos = cur + 1;
            }
            if out.is_empty() {
                out.push('.');
            }
            return Ok(out);
        }
        if (len & 0xC0) == 0xC0 {
            if cur + 2 > msg.len() {
                return Err(DnsCryptError::InvalidQuery);
            }
            let ptr = usize::from(u16::from_be_bytes([len & 0x3F, msg[cur + 1]]));
            if !jumped {
                *pos = cur + 2;
                jumped = true;
            }
            cur = ptr;
            hops += 1;
            continue;
        }
        if (len & 0xC0) != 0 {
            return Err(DnsCryptError::InvalidQuery);
        }
        let l = usize::from(len);
        if cur + 1 + l > msg.len() {
            return Err(DnsCryptError::InvalidQuery);
        }
        let label = std::str::from_utf8(&msg[cur + 1..cur + 1 + l])
            .map_err(|_| DnsCryptError::InvalidQuery)?;
        out.push_str(label);
        out.push('.');
        cur += 1 + l;
        hops += 1;
    }
}
