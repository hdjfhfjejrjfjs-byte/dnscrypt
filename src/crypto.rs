use poly1305::Poly1305;
use poly1305::universal_hash::KeyInit;
use rand::RngCore;
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

use crate::error::{
    CryptoConstruction, DnsCryptError, KEY_SIZE, MIN_DNS_PACKET_SIZE, MIN_UDP_QUESTION_SIZE,
    NONCE_SIZE, SHARED_KEY_SIZE, TAG_SIZE,
};

const SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// Generates a random X25519 `(secret_key, public_key)` pair.
pub fn generate_x25519_keypair() -> ([u8; KEY_SIZE], [u8; KEY_SIZE]) {
    let mut sk_bytes = [0u8; KEY_SIZE];
    rand::thread_rng().fill_bytes(&mut sk_bytes);
    let secret = StaticSecret::from(sk_bytes);
    let public = X25519PublicKey::from(&secret);
    (secret.to_bytes(), public.to_bytes())
}

/// Computes the DNSCrypt v2 shared key for either `XSalsa20Poly1305` (`HSalsa20(X25519, 0)`)
/// or `XChacha20Poly1305` (`HChaCha20(X25519, 0)`), rejecting low-order public keys.
pub fn compute_shared_key(
    construction: CryptoConstruction,
    secret_key: &[u8; KEY_SIZE],
    public_key: &[u8; KEY_SIZE],
) -> Result<[u8; SHARED_KEY_SIZE], DnsCryptError> {
    let sk = StaticSecret::from(*secret_key);
    let pk = X25519PublicKey::from(*public_key);
    let dh = sk.diffie_hellman(&pk);
    let raw = dh.as_bytes();
    let mut non_zero = 0u8;
    for &b in raw {
        non_zero |= b;
    }
    if non_zero == 0 {
        return Err(DnsCryptError::WeakPublicKey);
    }

    let zero_nonce = [0u8; 16];
    match construction {
        CryptoConstruction::XSalsa20Poly1305 => Ok(hsalsa20(raw, &zero_nonce)),
        CryptoConstruction::XChacha20Poly1305 => Ok(hchacha20(raw, &zero_nonce)),
        CryptoConstruction::Undefined => Err(DnsCryptError::UnsupportedEsVersion),
    }
}

/// Seals `plaintext` using NaCl `secretbox` (`XSalsa20Poly1305`) or `xsecretbox` (`XChacha20Poly1305`),
/// returning `[16-byte Poly1305 tag || ciphertext]`.
pub fn secretbox_seal(
    construction: CryptoConstruction,
    plaintext: &[u8],
    nonce: &[u8; NONCE_SIZE],
    key: &[u8; SHARED_KEY_SIZE],
) -> Result<Vec<u8>, DnsCryptError> {
    let mut first_block = [0u8; 64];
    let subkey = match construction {
        CryptoConstruction::XSalsa20Poly1305 => {
            let mut n16 = [0u8; 16];
            n16.copy_from_slice(&nonce[..16]);
            let sk = hsalsa20(key, &n16);
            let mut n8 = [0u8; 8];
            n8.copy_from_slice(&nonce[16..24]);
            salsa20_block(&sk, &n8, 0, &mut first_block);
            sk
        }
        CryptoConstruction::XChacha20Poly1305 => {
            let mut n16 = [0u8; 16];
            n16.copy_from_slice(&nonce[..16]);
            let sk = hchacha20(key, &n16);
            let mut n12 = [0u8; 12];
            n12[4..12].copy_from_slice(&nonce[16..24]);
            chacha20_block(&sk, 0, &n12, &mut first_block);
            sk
        }
        CryptoConstruction::Undefined => return Err(DnsCryptError::UnsupportedEsVersion),
    };

    let mut poly_key = [0u8; 32];
    poly_key.copy_from_slice(&first_block[..32]);

    let mut out = vec![0u8; TAG_SIZE + plaintext.len()];
    let ciphertext = &mut out[TAG_SIZE..];

    let head_len = plaintext.len().min(32);
    for i in 0..head_len {
        ciphertext[i] = plaintext[i] ^ first_block[32 + i];
    }

    if plaintext.len() > 32 {
        xor_tail_blocks(
            construction,
            &subkey,
            nonce,
            &plaintext[32..],
            &mut ciphertext[32..],
        );
    }

    let tag = Poly1305::new((&poly_key).into()).compute_unpadded(ciphertext);
    out[..TAG_SIZE].copy_from_slice(&tag);
    Ok(out)
}

/// Opens `boxed` (`[16-byte Poly1305 tag || ciphertext]`) using NaCl `secretbox` or `xsecretbox`.
pub fn secretbox_open(
    construction: CryptoConstruction,
    boxed: &[u8],
    nonce: &[u8; NONCE_SIZE],
    key: &[u8; SHARED_KEY_SIZE],
) -> Result<Vec<u8>, DnsCryptError> {
    if boxed.len() < TAG_SIZE {
        return Err(DnsCryptError::TooShort);
    }

    let mut first_block = [0u8; 64];
    let subkey = match construction {
        CryptoConstruction::XSalsa20Poly1305 => {
            let mut n16 = [0u8; 16];
            n16.copy_from_slice(&nonce[..16]);
            let sk = hsalsa20(key, &n16);
            let mut n8 = [0u8; 8];
            n8.copy_from_slice(&nonce[16..24]);
            salsa20_block(&sk, &n8, 0, &mut first_block);
            sk
        }
        CryptoConstruction::XChacha20Poly1305 => {
            let mut n16 = [0u8; 16];
            n16.copy_from_slice(&nonce[..16]);
            let sk = hchacha20(key, &n16);
            let mut n12 = [0u8; 12];
            n12[4..12].copy_from_slice(&nonce[16..24]);
            chacha20_block(&sk, 0, &n12, &mut first_block);
            sk
        }
        CryptoConstruction::Undefined => return Err(DnsCryptError::UnsupportedEsVersion),
    };

    let mut poly_key = [0u8; 32];
    poly_key.copy_from_slice(&first_block[..32]);

    let tag_received = &boxed[..TAG_SIZE];
    let ciphertext = &boxed[TAG_SIZE..];
    let tag_computed = Poly1305::new((&poly_key).into()).compute_unpadded(ciphertext);
    if !bool::from(tag_computed.as_slice().ct_eq(tag_received)) {
        return Err(DnsCryptError::InvalidQuery);
    }

    let mut plaintext = vec![0u8; ciphertext.len()];
    let head_len = ciphertext.len().min(32);
    for i in 0..head_len {
        plaintext[i] = ciphertext[i] ^ first_block[32 + i];
    }
    if ciphertext.len() > 32 {
        xor_tail_blocks(
            construction,
            &subkey,
            nonce,
            &ciphertext[32..],
            &mut plaintext[32..],
        );
    }
    Ok(plaintext)
}

fn xor_tail_blocks(
    construction: CryptoConstruction,
    subkey: &[u8; 32],
    nonce: &[u8; NONCE_SIZE],
    src: &[u8],
    dst: &mut [u8],
) {
    let mut block = [0u8; 64];
    match construction {
        CryptoConstruction::XSalsa20Poly1305 => {
            let mut n8 = [0u8; 8];
            n8.copy_from_slice(&nonce[16..24]);
            for (idx, (s_chunk, d_chunk)) in
                src.chunks(64).zip(dst.chunks_mut(64)).enumerate()
            {
                salsa20_block(subkey, &n8, (idx as u64) + 1, &mut block);
                for i in 0..s_chunk.len() {
                    d_chunk[i] = s_chunk[i] ^ block[i];
                }
            }
        }
        CryptoConstruction::XChacha20Poly1305 => {
            let mut n12 = [0u8; 12];
            n12[4..12].copy_from_slice(&nonce[16..24]);
            for (idx, (s_chunk, d_chunk)) in
                src.chunks(64).zip(dst.chunks_mut(64)).enumerate()
            {
                chacha20_block(subkey, (idx as u32) + 1, &n12, &mut block);
                for i in 0..s_chunk.len() {
                    d_chunk[i] = s_chunk[i] ^ block[i];
                }
            }
        }
        CryptoConstruction::Undefined => {}
    }
}

/// ISO/IEC 7816-4 padding (`0x80` followed by `0x00`s) to a multiple of 64 bytes and >= 256 bytes.
pub fn pad_packet(packet: &[u8]) -> Vec<u8> {
    let min_question_size =
        (packet.len() + 1 + (64 - (packet.len() + 1) % 64)).max(MIN_UDP_QUESTION_SIZE);
    let mut out = Vec::with_capacity(min_question_size);
    out.extend_from_slice(packet);
    out.push(0x80);
    out.resize(min_question_size, 0x00);
    out
}

/// Removes ISO/IEC 7816-4 padding and verifies minimum DNS packet size.
pub fn unpad_packet(packet: &[u8]) -> Result<Vec<u8>, DnsCryptError> {
    let mut i = packet.len();
    loop {
        if i == 0 {
            return Err(DnsCryptError::InvalidPadding);
        }
        i -= 1;
        match packet[i] {
            0x80 => {
                if i < MIN_DNS_PACKET_SIZE {
                    return Err(DnsCryptError::InvalidPadding);
                }
                return Ok(packet[..i].to_vec());
            }
            0x00 => continue,
            _ => return Err(DnsCryptError::InvalidPadding),
        }
    }
}

// ============================================================================
// Salsa20 / HSalsa20 & ChaCha20 / HChaCha20 Cores (#![forbid(unsafe_code)])
// ============================================================================

#[inline]
fn salsa_qr(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    x[b] ^= x[a].wrapping_add(x[d]).rotate_left(7);
    x[c] ^= x[b].wrapping_add(x[a]).rotate_left(9);
    x[d] ^= x[c].wrapping_add(x[b]).rotate_left(13);
    x[a] ^= x[d].wrapping_add(x[c]).rotate_left(18);
}

fn salsa20_rounds(x: &mut [u32; 16]) {
    for _ in 0..10 {
        // Column round
        salsa_qr(x, 0, 4, 8, 12);
        salsa_qr(x, 5, 9, 13, 1);
        salsa_qr(x, 10, 14, 2, 6);
        salsa_qr(x, 15, 3, 7, 11);
        // Row round
        salsa_qr(x, 0, 1, 2, 3);
        salsa_qr(x, 5, 6, 7, 4);
        salsa_qr(x, 10, 11, 8, 9);
        salsa_qr(x, 15, 12, 13, 14);
    }
}

pub fn hsalsa20(key: &[u8; 32], input: &[u8; 16]) -> [u8; 32] {
    let mut x = [
        SIGMA[0],
        u32::from_le_bytes([key[0], key[1], key[2], key[3]]),
        u32::from_le_bytes([key[4], key[5], key[6], key[7]]),
        u32::from_le_bytes([key[8], key[9], key[10], key[11]]),
        u32::from_le_bytes([key[12], key[13], key[14], key[15]]),
        SIGMA[1],
        u32::from_le_bytes([input[0], input[1], input[2], input[3]]),
        u32::from_le_bytes([input[4], input[5], input[6], input[7]]),
        u32::from_le_bytes([input[8], input[9], input[10], input[11]]),
        u32::from_le_bytes([input[12], input[13], input[14], input[15]]),
        SIGMA[2],
        u32::from_le_bytes([key[16], key[17], key[18], key[19]]),
        u32::from_le_bytes([key[20], key[21], key[22], key[23]]),
        u32::from_le_bytes([key[24], key[25], key[26], key[27]]),
        u32::from_le_bytes([key[28], key[29], key[30], key[31]]),
        SIGMA[3],
    ];
    salsa20_rounds(&mut x);
    let mut out = [0u8; 32];
    for (slot, &idx) in [0usize, 5, 10, 15, 6, 7, 8, 9].iter().enumerate() {
        out[slot * 4..slot * 4 + 4].copy_from_slice(&x[idx].to_le_bytes());
    }
    out
}

fn salsa20_block(key: &[u8; 32], nonce: &[u8; 8], counter: u64, out: &mut [u8; 64]) {
    let init = [
        SIGMA[0],
        u32::from_le_bytes([key[0], key[1], key[2], key[3]]),
        u32::from_le_bytes([key[4], key[5], key[6], key[7]]),
        u32::from_le_bytes([key[8], key[9], key[10], key[11]]),
        u32::from_le_bytes([key[12], key[13], key[14], key[15]]),
        SIGMA[1],
        u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]),
        u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]),
        counter as u32,
        (counter >> 32) as u32,
        SIGMA[2],
        u32::from_le_bytes([key[16], key[17], key[18], key[19]]),
        u32::from_le_bytes([key[20], key[21], key[22], key[23]]),
        u32::from_le_bytes([key[24], key[25], key[26], key[27]]),
        u32::from_le_bytes([key[28], key[29], key[30], key[31]]),
        SIGMA[3],
    ];
    let mut x = init;
    salsa20_rounds(&mut x);
    for i in 0..16 {
        let word = x[i].wrapping_add(init[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
}

#[inline]
fn chacha_qr(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    x[a] = x[a].wrapping_add(x[b]);
    x[d] = (x[d] ^ x[a]).rotate_left(16);
    x[c] = x[c].wrapping_add(x[d]);
    x[b] = (x[b] ^ x[c]).rotate_left(12);
    x[a] = x[a].wrapping_add(x[b]);
    x[d] = (x[d] ^ x[a]).rotate_left(8);
    x[c] = x[c].wrapping_add(x[d]);
    x[b] = (x[b] ^ x[c]).rotate_left(7);
}

fn chacha20_rounds(x: &mut [u32; 16]) {
    for _ in 0..10 {
        // Column round
        chacha_qr(x, 0, 4, 8, 12);
        chacha_qr(x, 1, 5, 9, 13);
        chacha_qr(x, 2, 6, 10, 14);
        chacha_qr(x, 3, 7, 11, 15);
        // Diagonal round
        chacha_qr(x, 0, 5, 10, 15);
        chacha_qr(x, 1, 6, 11, 12);
        chacha_qr(x, 2, 7, 8, 13);
        chacha_qr(x, 3, 4, 9, 14);
    }
}

pub fn hchacha20(key: &[u8; 32], nonce: &[u8; 16]) -> [u8; 32] {
    let mut x = [
        SIGMA[0],
        SIGMA[1],
        SIGMA[2],
        SIGMA[3],
        u32::from_le_bytes([key[0], key[1], key[2], key[3]]),
        u32::from_le_bytes([key[4], key[5], key[6], key[7]]),
        u32::from_le_bytes([key[8], key[9], key[10], key[11]]),
        u32::from_le_bytes([key[12], key[13], key[14], key[15]]),
        u32::from_le_bytes([key[16], key[17], key[18], key[19]]),
        u32::from_le_bytes([key[20], key[21], key[22], key[23]]),
        u32::from_le_bytes([key[24], key[25], key[26], key[27]]),
        u32::from_le_bytes([key[28], key[29], key[30], key[31]]),
        u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]),
        u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]),
        u32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]),
        u32::from_le_bytes([nonce[12], nonce[13], nonce[14], nonce[15]]),
    ];
    chacha20_rounds(&mut x);
    let mut out = [0u8; 32];
    for (slot, &idx) in [0usize, 1, 2, 3, 12, 13, 14, 15].iter().enumerate() {
        out[slot * 4..slot * 4 + 4].copy_from_slice(&x[idx].to_le_bytes());
    }
    out
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12], out: &mut [u8; 64]) {
    let init = [
        SIGMA[0],
        SIGMA[1],
        SIGMA[2],
        SIGMA[3],
        u32::from_le_bytes([key[0], key[1], key[2], key[3]]),
        u32::from_le_bytes([key[4], key[5], key[6], key[7]]),
        u32::from_le_bytes([key[8], key[9], key[10], key[11]]),
        u32::from_le_bytes([key[12], key[13], key[14], key[15]]),
        u32::from_le_bytes([key[16], key[17], key[18], key[19]]),
        u32::from_le_bytes([key[20], key[21], key[22], key[23]]),
        u32::from_le_bytes([key[24], key[25], key[26], key[27]]),
        u32::from_le_bytes([key[28], key[29], key[30], key[31]]),
        counter,
        u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]),
        u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]),
        u32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]),
    ];
    let mut x = init;
    chacha20_rounds(&mut x);
    for i in 0..16 {
        let word = x[i].wrapping_add(init[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
}
