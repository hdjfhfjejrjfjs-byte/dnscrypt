use std::io;
use thiserror::Error;

pub const MIN_UDP_QUESTION_SIZE: usize = 256;
pub const MIN_DNS_PACKET_SIZE: usize = 12 + 5;
pub const DNS_MIN_MSG_SIZE: usize = 512;
pub const DNS_DEFAULT_UDP_SIZE: usize = 1252;
pub const DNS_MAX_MSG_SIZE: usize = 65535;

pub const KEY_SIZE: usize = 32;
pub const SHARED_KEY_SIZE: usize = 32;
pub const CLIENT_MAGIC_SIZE: usize = 8;
pub const NONCE_SIZE: usize = 24;
pub const HALF_NONCE_SIZE: usize = 12;
pub const TAG_SIZE: usize = 16;
pub const RESOLVER_MAGIC_SIZE: usize = 8;

pub const CERT_MAGIC: [u8; 4] = *b"DNSC";
pub const RESOLVER_MAGIC: [u8; 8] = *b"r6fnvWj8";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(u16)]
pub enum CryptoConstruction {
    #[default]
    Undefined = 0x0000,
    XSalsa20Poly1305 = 0x0001,
    XChacha20Poly1305 = 0x0002,
}

impl CryptoConstruction {
    pub fn from_u16(v: u16) -> Result<Self, DnsCryptError> {
        match v {
            0x0001 => Ok(Self::XSalsa20Poly1305),
            0x0002 => Ok(Self::XChacha20Poly1305),
            _ => Err(DnsCryptError::UnsupportedEsVersion),
        }
    }
}

impl std::fmt::Display for CryptoConstruction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::XSalsa20Poly1305 => write!(f, "X25519-XSalsa20Poly1305"),
            Self::XChacha20Poly1305 => write!(f, "X25519-XChacha20Poly1305"),
            Self::Undefined => write!(f, "Undefined"),
        }
    }
}

#[derive(Debug, Error)]
pub enum DnsCryptError {
    #[error("dnscrypt: message is too short")]
    TooShort,

    #[error("dnscrypt: DNSCrypt query is too large")]
    QueryTooLarge,

    #[error("dnscrypt: unsupported es-version")]
    UnsupportedEsVersion,

    #[error("dnscrypt: cert has invalid ts-start or ts-end")]
    InvalidDate,

    #[error("dnscrypt: cert has invalid signature")]
    InvalidCertSignature,

    #[error("dnscrypt: DNSCrypt query is invalid and cannot be decrypted")]
    InvalidQuery,

    #[error("dnscrypt: DNSCrypt query contains invalid client magic")]
    InvalidClientMagic,

    #[error("dnscrypt: DNSCrypt response contains invalid resolver magic")]
    InvalidResolverMagic,

    #[error("dnscrypt: DNSCrypt response is invalid and cannot be decrypted")]
    InvalidResponse,

    #[error("dnscrypt: invalid padding")]
    InvalidPadding,

    #[error("dnscrypt: invalid DNS stamp: {0}")]
    InvalidDnsStamp(String),

    #[error("dnscrypt: failed to fetch DNSCrypt certificate: {0}")]
    FailedToFetchCert(String),

    #[error("dnscrypt: cert is too short")]
    CertTooShort,

    #[error("dnscrypt: invalid cert magic")]
    InvalidCertMagic,

    #[error("dnscrypt: invalid server configuration: {0}")]
    ServerConfig(String),

    #[error("dnscrypt: server is not started")]
    ServerNotStarted,

    #[error("dnscrypt: weak public key")]
    WeakPublicKey,

    #[error("dnscrypt: io error: {0}")]
    Io(#[from] io::Error),
}
