use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;

use crate::crypto::generate_x25519_keypair;
use crate::error::{
    CERT_MAGIC, CLIENT_MAGIC_SIZE, CryptoConstruction, DnsCryptError, KEY_SIZE,
};
use crate::stamp::{ServerStamp, StampProtoType};

pub const CERT_SERIALIZED_LEN: usize = 124;
pub const DNSCRYPT_V2_PREFIX: &str = "2.dnscrypt-cert.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cert {
    pub serial: u32,
    pub es_version: CryptoConstruction,
    pub signature: [u8; 64],
    pub resolver_pk: [u8; KEY_SIZE],
    /// Server-only short-term X25519 secret key (never serialized onto the wire).
    pub resolver_sk: [u8; KEY_SIZE],
    pub client_magic: [u8; CLIENT_MAGIC_SIZE],
    pub not_before: u32,
    pub not_after: u32,
}

impl Default for Cert {
    fn default() -> Self {
        Self {
            serial: 0,
            es_version: CryptoConstruction::Undefined,
            signature: [0u8; 64],
            resolver_pk: [0u8; KEY_SIZE],
            resolver_sk: [0u8; KEY_SIZE],
            client_magic: [0u8; CLIENT_MAGIC_SIZE],
            not_before: 0,
            not_after: 0,
        }
    }
}

impl Cert {
    pub fn serialize(&self) -> Result<[u8; CERT_SERIALIZED_LEN], DnsCryptError> {
        if self.es_version == CryptoConstruction::Undefined {
            return Err(DnsCryptError::UnsupportedEsVersion);
        }
        if !self.verify_date() {
            return Err(DnsCryptError::InvalidDate);
        }

        let mut b = [0u8; CERT_SERIALIZED_LEN];
        b[0..4].copy_from_slice(&CERT_MAGIC);
        b[4..6].copy_from_slice(&(self.es_version as u16).to_be_bytes());
        b[6..8].copy_from_slice(&[0, 0]);
        b[8..72].copy_from_slice(&self.signature);
        self.write_signed(&mut b[72..124]);
        Ok(b)
    }

    pub fn deserialize(b: &[u8]) -> Result<Self, DnsCryptError> {
        if b.len() < CERT_SERIALIZED_LEN {
            return Err(DnsCryptError::CertTooShort);
        }
        if b[0..4] != CERT_MAGIC {
            return Err(DnsCryptError::InvalidCertMagic);
        }
        let es_version = CryptoConstruction::from_u16(u16::from_be_bytes([b[4], b[5]]))?;
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&b[8..72]);
        let mut resolver_pk = [0u8; KEY_SIZE];
        resolver_pk.copy_from_slice(&b[72..104]);
        let mut client_magic = [0u8; CLIENT_MAGIC_SIZE];
        client_magic.copy_from_slice(&b[104..112]);
        let serial = u32::from_be_bytes([b[112], b[113], b[114], b[115]]);
        let not_before = u32::from_be_bytes([b[116], b[117], b[118], b[119]]);
        let not_after = u32::from_be_bytes([b[120], b[121], b[122], b[123]]);

        Ok(Self {
            serial,
            es_version,
            signature,
            resolver_pk,
            resolver_sk: [0u8; KEY_SIZE],
            client_magic,
            not_before,
            not_after,
        })
    }

    pub fn verify_date(&self) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as u32;
        self.verify_date_at(now)
    }

    pub fn verify_date_at(&self, now_unix: u32) -> bool {
        self.not_before < self.not_after && now_unix >= self.not_before && now_unix <= self.not_after
    }

    pub fn verify_signature(&self, server_public_key: &[u8]) -> bool {
        let Ok(pk_bytes): Result<[u8; 32], _> = server_public_key.try_into() else {
            return false;
        };
        let Ok(vk) = VerifyingKey::from_bytes(&pk_bytes) else {
            return false;
        };
        let sig = Signature::from_bytes(&self.signature);
        let mut signed = [0u8; 52];
        self.write_signed(&mut signed);
        vk.verify(&signed, &sig).is_ok()
    }

    pub fn sign(&mut self, signing_key: &SigningKey) {
        let mut signed = [0u8; 52];
        self.write_signed(&mut signed);
        let sig = signing_key.sign(&signed);
        self.signature = sig.to_bytes();
    }

    fn write_signed(&self, dst: &mut [u8]) {
        dst[0..32].copy_from_slice(&self.resolver_pk);
        dst[32..40].copy_from_slice(&self.client_magic);
        dst[40..44].copy_from_slice(&self.serial.to_be_bytes());
        dst[44..48].copy_from_slice(&self.not_before.to_be_bytes());
        dst[48..52].copy_from_slice(&self.not_after.to_be_bytes());
    }
}

/// Encodes binary bytes into RFC 1035 `\DDD` presentation TXT string (compatible with `dig` / `miekg/dns`).
pub fn pack_txt_string(buf: &[u8]) -> String {
    let mut out = String::with_capacity(buf.len() * 2);
    for &b in buf {
        if b == b'"' || b == b'\\' {
            out.push('\\');
            out.push(b as char);
        } else if !(b' '..=b'~').contains(&b) {
            out.push_str(&format!("\\{b:03}"));
        } else {
            out.push(b as char);
        }
    }
    out
}

/// Decodes an RFC 1035 `\DDD` presentation TXT string into raw binary bytes.
pub fn unpack_txt_string(s: &str) -> Vec<u8> {
    let bs = s.as_bytes();
    let mut out = Vec::with_capacity(bs.len());
    let mut i = 0usize;
    while i < bs.len() {
        if bs[i] == b'\\' {
            i += 1;
            if i >= bs.len() {
                break;
            }
            if i + 2 < bs.len()
                && bs[i].is_ascii_digit()
                && bs[i + 1].is_ascii_digit()
                && bs[i + 2].is_ascii_digit()
            {
                let v = (bs[i] - b'0')
                    .wrapping_mul(100)
                    .wrapping_add((bs[i + 1] - b'0').wrapping_mul(10))
                    .wrapping_add(bs[i + 2] - b'0');
                out.push(v);
                i += 3;
            } else {
                match bs[i] {
                    b't' => out.push(b'\t'),
                    b'r' => out.push(b'\r'),
                    b'n' => out.push(b'\n'),
                    other => out.push(other),
                }
                i += 1;
            }
        } else {
            out.push(bs[i]);
            i += 1;
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct ResolverConfig {
    pub provider_name: String,
    pub public_key_hex: String,
    pub private_key_hex: String,
    pub resolver_sk_hex: String,
    pub resolver_pk_hex: String,
    pub es_version: CryptoConstruction,
    pub certificate_ttl: Duration,
}

impl ResolverConfig {
    pub fn generate(
        provider_name: &str,
        es_version: CryptoConstruction,
    ) -> Self {
        let full_provider = if provider_name.starts_with(DNSCRYPT_V2_PREFIX) {
            provider_name.to_string()
        } else {
            format!("{DNSCRYPT_V2_PREFIX}{provider_name}")
        };
        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();
        let (resolver_sk, resolver_pk) = generate_x25519_keypair();
        Self {
            provider_name: full_provider,
            public_key_hex: hex_encode_upper(verifying_key.as_bytes()),
            private_key_hex: hex_encode_upper(&signing_key.to_keypair_bytes()),
            resolver_sk_hex: hex_encode_upper(&resolver_sk),
            resolver_pk_hex: hex_encode_upper(&resolver_pk),
            es_version,
            certificate_ttl: Duration::from_secs(365 * 24 * 3600),
        }
    }

    pub fn create_cert(&self) -> Result<Cert, DnsCryptError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as u32;
        let ttl_secs = if self.certificate_ttl.is_zero() {
            365 * 24 * 3600
        } else {
            self.certificate_ttl.as_secs() as u32
        };

        let (resolver_sk, resolver_pk) = {
            let pk_raw = hex_decode_key(&self.resolver_pk_hex)?;
            let sk_raw = hex_decode_key(&self.resolver_sk_hex)?;
            if pk_raw.len() == KEY_SIZE && sk_raw.len() == KEY_SIZE {
                let mut sk = [0u8; KEY_SIZE];
                let mut pk = [0u8; KEY_SIZE];
                sk.copy_from_slice(&sk_raw);
                pk.copy_from_slice(&pk_raw);
                (sk, pk)
            } else {
                generate_x25519_keypair()
            }
        };

        let mut client_magic = [0u8; CLIENT_MAGIC_SIZE];
        client_magic.copy_from_slice(&resolver_pk[..CLIENT_MAGIC_SIZE]);

        let priv_raw = hex_decode_key(&self.private_key_hex)?;
        let signing_key = if priv_raw.len() == 64 {
            let mut arr = [0u8; 64];
            arr.copy_from_slice(&priv_raw);
            SigningKey::from_keypair_bytes(&arr)
                .map_err(|e| DnsCryptError::ServerConfig(e.to_string()))?
        } else if priv_raw.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&priv_raw);
            SigningKey::from_bytes(&arr)
        } else {
            return Err(DnsCryptError::ServerConfig(
                "invalid Ed25519 private key length".to_string(),
            ));
        };

        let mut cert = Cert {
            serial: now,
            es_version: self.es_version,
            signature: [0u8; 64],
            resolver_pk,
            resolver_sk,
            client_magic,
            not_before: now.saturating_sub(60),
            not_after: now.saturating_add(ttl_secs),
        };
        cert.sign(&signing_key);
        Ok(cert)
    }

    pub fn create_stamp(&self, addr: &str) -> Result<ServerStamp, DnsCryptError> {
        let server_pk = hex_decode_key(&self.public_key_hex)?;
        if server_pk.len() != 32 {
            return Err(DnsCryptError::ServerConfig(
                "invalid Ed25519 public key length".to_string(),
            ));
        }
        Ok(ServerStamp {
            server_addr_str: addr.to_string(),
            server_pk,
            hashes: Vec::new(),
            provider_name: self.provider_name.clone(),
            path: String::new(),
            props: 0,
            proto: StampProtoType::DnsCrypt,
        })
    }
}

pub fn hex_encode_upper(b: &[u8]) -> String {
    hex::encode_upper(b)
}

pub fn hex_decode_key(s: &str) -> Result<Vec<u8>, DnsCryptError> {
    let cleaned: String = s.chars().filter(|&c| c != ':').collect();
    hex::decode(cleaned).map_err(|e| DnsCryptError::ServerConfig(e.to_string()))
}
