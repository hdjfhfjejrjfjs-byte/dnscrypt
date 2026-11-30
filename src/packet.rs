use std::time::{SystemTime, UNIX_EPOCH};

use rand::RngCore;

use crate::crypto::{compute_shared_key, pad_packet, secretbox_open, secretbox_seal, unpad_packet};
use crate::error::{
    CLIENT_MAGIC_SIZE, CryptoConstruction, DnsCryptError, HALF_NONCE_SIZE, KEY_SIZE,
    MIN_DNS_PACKET_SIZE, NONCE_SIZE, RESOLVER_MAGIC, RESOLVER_MAGIC_SIZE, SHARED_KEY_SIZE,
    TAG_SIZE,
};

#[derive(Debug, Clone)]
pub struct EncryptedQuery {
    pub es_version: CryptoConstruction,
    pub client_magic: [u8; CLIENT_MAGIC_SIZE],
    pub client_pk: [u8; KEY_SIZE],
    pub nonce: [u8; NONCE_SIZE],
}

impl EncryptedQuery {
    pub fn new(
        es_version: CryptoConstruction,
        client_magic: [u8; CLIENT_MAGIC_SIZE],
        client_pk: [u8; KEY_SIZE],
    ) -> Self {
        Self {
            es_version,
            client_magic,
            client_pk,
            nonce: [0u8; NONCE_SIZE],
        }
    }

    pub fn encrypt(
        &mut self,
        dns_packet: &[u8],
        shared_key: &[u8; SHARED_KEY_SIZE],
    ) -> Result<Vec<u8>, DnsCryptError> {
        let now_nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;
        self.nonce = [0u8; NONCE_SIZE];
        self.nonce[0..8].copy_from_slice(&now_nanos.to_be_bytes());
        rand::thread_rng().fill_bytes(&mut self.nonce[8..HALF_NONCE_SIZE]);

        let padded = pad_packet(dns_packet);
        let boxed = secretbox_seal(self.es_version, &padded, &self.nonce, shared_key)?;

        let mut out =
            Vec::with_capacity(CLIENT_MAGIC_SIZE + KEY_SIZE + HALF_NONCE_SIZE + boxed.len());
        out.extend_from_slice(&self.client_magic);
        out.extend_from_slice(&self.client_pk);
        out.extend_from_slice(&self.nonce[..HALF_NONCE_SIZE]);
        out.extend_from_slice(&boxed);
        Ok(out)
    }

    pub fn decrypt(
        &mut self,
        wire_query: &[u8],
        server_secret_key: &[u8; KEY_SIZE],
    ) -> Result<Vec<u8>, DnsCryptError> {
        let header_len = CLIENT_MAGIC_SIZE + KEY_SIZE + HALF_NONCE_SIZE;
        if wire_query.len() < header_len + TAG_SIZE + MIN_DNS_PACKET_SIZE {
            return Err(DnsCryptError::InvalidQuery);
        }
        if wire_query[..CLIENT_MAGIC_SIZE] != self.client_magic {
            return Err(DnsCryptError::InvalidClientMagic);
        }
        self.client_pk
            .copy_from_slice(&wire_query[CLIENT_MAGIC_SIZE..CLIENT_MAGIC_SIZE + KEY_SIZE]);

        let shared_key =
            compute_shared_key(self.es_version, server_secret_key, &self.client_pk)?;

        self.nonce = [0u8; NONCE_SIZE];
        self.nonce[..HALF_NONCE_SIZE].copy_from_slice(
            &wire_query[CLIENT_MAGIC_SIZE + KEY_SIZE..header_len],
        );

        let boxed = &wire_query[header_len..];
        let padded = secretbox_open(self.es_version, boxed, &self.nonce, &shared_key)
            .map_err(|_| DnsCryptError::InvalidQuery)?;
        unpad_packet(&padded)
    }
}

#[derive(Debug, Clone)]
pub struct EncryptedResponse {
    pub es_version: CryptoConstruction,
    pub nonce: [u8; NONCE_SIZE],
}

impl EncryptedResponse {
    pub fn new(es_version: CryptoConstruction, client_nonce: [u8; NONCE_SIZE]) -> Self {
        Self {
            es_version,
            nonce: client_nonce,
        }
    }

    pub fn encrypt(
        &mut self,
        dns_packet: &[u8],
        shared_key: &[u8; SHARED_KEY_SIZE],
    ) -> Result<Vec<u8>, DnsCryptError> {
        let now_nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;
        rand::thread_rng().fill_bytes(&mut self.nonce[HALF_NONCE_SIZE..16]);
        self.nonce[16..NONCE_SIZE].copy_from_slice(&now_nanos.to_be_bytes());

        let padded = pad_packet(dns_packet);
        let boxed = secretbox_seal(self.es_version, &padded, &self.nonce, shared_key)?;

        let mut out = Vec::with_capacity(RESOLVER_MAGIC_SIZE + NONCE_SIZE + boxed.len());
        out.extend_from_slice(&RESOLVER_MAGIC);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&boxed);
        Ok(out)
    }

    pub fn decrypt(
        &mut self,
        wire_response: &[u8],
        shared_key: &[u8; SHARED_KEY_SIZE],
    ) -> Result<Vec<u8>, DnsCryptError> {
        let header_len = RESOLVER_MAGIC_SIZE + NONCE_SIZE;
        if wire_response.len() < header_len + TAG_SIZE + MIN_DNS_PACKET_SIZE {
            return Err(DnsCryptError::InvalidResponse);
        }
        if wire_response[..RESOLVER_MAGIC_SIZE] != RESOLVER_MAGIC {
            return Err(DnsCryptError::InvalidResolverMagic);
        }
        self.nonce
            .copy_from_slice(&wire_response[RESOLVER_MAGIC_SIZE..header_len]);
        let boxed = &wire_response[header_len..];
        let padded = secretbox_open(self.es_version, boxed, &self.nonce, shared_key)
            .map_err(|_| DnsCryptError::InvalidResponse)?;
        unpad_packet(&padded)
    }
}
