use std::fmt;
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::error::DnsCryptError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum StampProtoType {
    Plain = 0x00,
    DnsCrypt = 0x01,
    DoH = 0x02,
    DoT = 0x03,
    DoQ = 0x04,
    ODoHTarget = 0x05,
    DnsCryptRelay = 0x81,
    ODoHRelay = 0x85,
}

impl StampProtoType {
    pub fn from_u8(v: u8) -> Result<Self, DnsCryptError> {
        match v {
            0x00 => Ok(Self::Plain),
            0x01 => Ok(Self::DnsCrypt),
            0x02 => Ok(Self::DoH),
            0x03 => Ok(Self::DoT),
            0x04 => Ok(Self::DoQ),
            0x05 => Ok(Self::ODoHTarget),
            0x81 => Ok(Self::DnsCryptRelay),
            0x85 => Ok(Self::ODoHRelay),
            other => Err(DnsCryptError::InvalidDnsStamp(format!(
                "unsupported stamp protocol 0x{other:02x}"
            ))),
        }
    }
}

impl fmt::Display for StampProtoType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plain => write!(f, "Plain"),
            Self::DnsCrypt => write!(f, "DNSCrypt"),
            Self::DoH => write!(f, "DoH"),
            Self::DoT => write!(f, "TLS"),
            Self::DoQ => write!(f, "DOQ"),
            Self::ODoHTarget => write!(f, "ODoH"),
            Self::DnsCryptRelay => write!(f, "Anonymized DNSCrypt"),
            Self::ODoHRelay => write!(f, "ODoH relay"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerStamp {
    pub server_addr_str: String,
    pub server_pk: Vec<u8>,
    pub hashes: Vec<Vec<u8>>,
    pub provider_name: String,
    pub path: String,
    pub props: u64,
    pub proto: StampProtoType,
}

impl ServerStamp {
    pub fn parse(stamp_str: &str) -> Result<Self, DnsCryptError> {
        let rest = stamp_str
            .strip_prefix("sdns://")
            .ok_or_else(|| DnsCryptError::InvalidDnsStamp("missing sdns:// scheme".to_string()))?;
        let trimmed = rest.trim_end_matches('=');
        let bin = URL_SAFE_NO_PAD
            .decode(trimmed)
            .map_err(|e| DnsCryptError::InvalidDnsStamp(e.to_string()))?;
        if bin.is_empty() {
            return Err(DnsCryptError::InvalidDnsStamp("empty stamp".to_string()));
        }

        let proto = StampProtoType::from_u8(bin[0])?;
        let mut pos = 1usize;

        if proto == StampProtoType::DnsCryptRelay {
            let server_addr_str = read_lp_string(&bin, &mut pos)?;
            if pos != bin.len() {
                return Err(DnsCryptError::InvalidDnsStamp(
                    "trailing garbage in relay stamp".to_string(),
                ));
            }
            return Ok(Self {
                server_addr_str,
                server_pk: Vec::new(),
                hashes: Vec::new(),
                provider_name: String::new(),
                path: String::new(),
                props: 0,
                proto,
            });
        }

        if bin.len() < pos + 8 {
            return Err(DnsCryptError::InvalidDnsStamp(
                "truncated stamp properties".to_string(),
            ));
        }
        let mut props_bytes = [0u8; 8];
        props_bytes.copy_from_slice(&bin[pos..pos + 8]);
        let props = u64::from_le_bytes(props_bytes);
        pos += 8;

        let server_addr_str = read_lp_string(&bin, &mut pos)?;

        match proto {
            StampProtoType::Plain => Ok(Self {
                server_addr_str,
                server_pk: Vec::new(),
                hashes: Vec::new(),
                provider_name: String::new(),
                path: String::new(),
                props,
                proto,
            }),
            StampProtoType::DnsCrypt => {
                let server_pk = read_lp_bytes(&bin, &mut pos)?;
                let provider_name = read_lp_string(&bin, &mut pos)?;
                if server_pk.len() != 32 || provider_name.is_empty() {
                    return Err(DnsCryptError::InvalidDnsStamp(
                        "invalid DNSCrypt stamp key or provider name".to_string(),
                    ));
                }
                Ok(Self {
                    server_addr_str,
                    server_pk,
                    hashes: Vec::new(),
                    provider_name,
                    path: String::new(),
                    props,
                    proto,
                })
            }
            StampProtoType::DoH | StampProtoType::ODoHTarget | StampProtoType::ODoHRelay => {
                let hashes = if proto == StampProtoType::ODoHTarget {
                    Vec::new()
                } else {
                    read_vlp_bytes(&bin, &mut pos)?
                };
                let provider_name = read_lp_string(&bin, &mut pos)?;
                let path = read_lp_string(&bin, &mut pos)?;
                Ok(Self {
                    server_addr_str,
                    server_pk: Vec::new(),
                    hashes,
                    provider_name,
                    path,
                    props,
                    proto,
                })
            }
            StampProtoType::DoT | StampProtoType::DoQ => {
                let hashes = read_vlp_bytes(&bin, &mut pos)?;
                let provider_name = read_lp_string(&bin, &mut pos)?;
                Ok(Self {
                    server_addr_str,
                    server_pk: Vec::new(),
                    hashes,
                    provider_name,
                    path: String::new(),
                    props,
                    proto,
                })
            }
            StampProtoType::DnsCryptRelay => unreachable!(),
        }
    }

    /// Returns the `host:port` dial target, defaulting to port `443` if omitted in the stamp.
    pub fn dial_address(&self) -> String {
        let s = self.server_addr_str.as_str();
        if s.starts_with('[') {
            if s.contains("]:") {
                s.to_string()
            } else {
                format!("{s}:443")
            }
        } else if s.matches(':').count() == 1 {
            s.to_string()
        } else if s.contains(':') {
            // Bare IPv6 address without brackets
            format!("[{s}]:443")
        } else {
            format!("{s}:443")
        }
    }
}

impl FromStr for ServerStamp {
    type Err = DnsCryptError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for ServerStamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut bin = Vec::with_capacity(128);
        bin.push(self.proto as u8);
        if self.proto == StampProtoType::DnsCryptRelay {
            write_lp_bytes(&mut bin, self.server_addr_str.as_bytes());
        } else {
            bin.extend_from_slice(&self.props.to_le_bytes());
            write_lp_bytes(&mut bin, self.server_addr_str.as_bytes());
            match self.proto {
                StampProtoType::Plain => {}
                StampProtoType::DnsCrypt => {
                    write_lp_bytes(&mut bin, &self.server_pk);
                    write_lp_bytes(&mut bin, self.provider_name.as_bytes());
                }
                StampProtoType::DoH | StampProtoType::ODoHRelay => {
                    write_vlp_bytes(&mut bin, &self.hashes);
                    write_lp_bytes(&mut bin, self.provider_name.as_bytes());
                    write_lp_bytes(&mut bin, self.path.as_bytes());
                }
                StampProtoType::ODoHTarget => {
                    write_lp_bytes(&mut bin, self.provider_name.as_bytes());
                    write_lp_bytes(&mut bin, self.path.as_bytes());
                }
                StampProtoType::DoT | StampProtoType::DoQ => {
                    write_vlp_bytes(&mut bin, &self.hashes);
                    write_lp_bytes(&mut bin, self.provider_name.as_bytes());
                }
                StampProtoType::DnsCryptRelay => unreachable!(),
            }
        }
        write!(f, "sdns://{}", URL_SAFE_NO_PAD.encode(&bin))
    }
}

fn read_lp_bytes(src: &[u8], pos: &mut usize) -> Result<Vec<u8>, DnsCryptError> {
    if *pos >= src.len() {
        return Err(DnsCryptError::InvalidDnsStamp(
            "unexpected EOF reading length".to_string(),
        ));
    }
    let len = usize::from(src[*pos]);
    *pos += 1;
    if *pos + len > src.len() {
        return Err(DnsCryptError::InvalidDnsStamp(
            "truncated LP field".to_string(),
        ));
    }
    let out = src[*pos..*pos + len].to_vec();
    *pos += len;
    Ok(out)
}

fn read_lp_string(src: &[u8], pos: &mut usize) -> Result<String, DnsCryptError> {
    let bytes = read_lp_bytes(src, pos)?;
    String::from_utf8(bytes).map_err(|e| DnsCryptError::InvalidDnsStamp(e.to_string()))
}

fn read_vlp_bytes(src: &[u8], pos: &mut usize) -> Result<Vec<Vec<u8>>, DnsCryptError> {
    let mut out = Vec::new();
    loop {
        if *pos >= src.len() {
            return Err(DnsCryptError::InvalidDnsStamp(
                "unexpected EOF in VLP".to_string(),
            ));
        }
        let vlen = src[*pos];
        *pos += 1;
        let more = (vlen & 0x80) != 0;
        let len = usize::from(vlen & 0x7f);
        if *pos + len > src.len() {
            return Err(DnsCryptError::InvalidDnsStamp(
                "truncated VLP item".to_string(),
            ));
        }
        if len > 0 {
            out.push(src[*pos..*pos + len].to_vec());
        }
        *pos += len;
        if !more {
            break;
        }
    }
    Ok(out)
}

fn write_lp_bytes(dst: &mut Vec<u8>, bytes: &[u8]) {
    dst.push(bytes.len() as u8);
    dst.extend_from_slice(bytes);
}

fn write_vlp_bytes(dst: &mut Vec<u8>, items: &[Vec<u8>]) {
    if items.is_empty() {
        dst.push(0);
        return;
    }
    for (idx, item) in items.iter().enumerate() {
        let mut len = item.len() as u8;
        if idx + 1 < items.len() {
            len |= 0x80;
        }
        dst.push(len);
        dst.extend_from_slice(item);
    }
}
