//! Cryptographic primitives for password-protected Inno Setup installers.
//!
//! Inno Setup 6.4+ derives a 32-byte key with PBKDF2-HMAC-SHA256 (the password is
//! encoded as UTF-16LE, matching Delphi's `UnicodeString` byte layout) and encrypts
//! file chunks with XChaCha20. Pre-6.4 installers use RC4 with a per-chunk 8-byte
//! salt hashed together with the password (SHA-1 for 5.3.9+, MD5 before that).

use hmac::Hmac;
use md5::Digest as _;
use sha2::Sha256;

pub(crate) type XKey = [u8; 32];
pub(crate) type XNonce = [u8; 24];

/// Inno Setup encodes passwords as UTF-16LE without BOM or NUL terminator.
pub(crate) fn password_bytes_utf16le(password: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(password.len().saturating_mul(2));
    for unit in password.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

/// Windows-1252 bytes for 0x80..=0x9F, matching Microsoft's CP1252 table.
/// The five unassigned bytes (0x81, 0x8D, 0x8F, 0x90, 0x9D) map to their C1
/// control code points so those round-trip as single bytes too.
const CP1252_HIGH: [char; 32] = [
    '\u{20AC}', '\u{0081}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}', '\u{2021}',
    '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008D}', '\u{017D}', '\u{008F}',
    '\u{0090}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}', '\u{2022}', '\u{2013}', '\u{2014}',
    '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}', '\u{0153}', '\u{009D}', '\u{017E}', '\u{0178}',
];

/// Encodes `password` into Windows-1252, which is what ANSI (pre-6.4) Inno Setup
/// installers hash. Unmappable characters degrade to `?`, mirroring Win32
/// `WideCharToMultiByte(CP_ACP, ...)` default replacement.
fn password_bytes_windows_1252(password: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(password.len());
    for ch in password.chars() {
        let code = ch as u32;
        if code <= 0x7F || (0xA0..=0xFF).contains(&code) {
            out.push(code as u8);
        } else if let Some(pos) = CP1252_HIGH.iter().position(|c| *c == ch) {
            out.push(0x80 + pos as u8);
        } else {
            out.push(b'?');
        }
    }
    out
}

/// Legacy (ANSI build) password bytes. ANSI builds hash the Windows-1252
/// encoding of the password; Unicode builds hash UTF-16LE.
fn password_bytes_legacy(password: &str, unicode: bool) -> Vec<u8> {
    if unicode {
        password_bytes_utf16le(password)
    } else {
        password_bytes_windows_1252(password)
    }
}

// ------------------------------ ChaCha20 / XChaCha20 ------------------------------

const CHACHA_CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

#[inline]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

fn chacha_rounds(state: &mut [u32; 16]) {
    for _ in 0..10 {
        quarter_round(state, 0, 4, 8, 12);
        quarter_round(state, 1, 5, 9, 13);
        quarter_round(state, 2, 6, 10, 14);
        quarter_round(state, 3, 7, 11, 15);
        quarter_round(state, 0, 5, 10, 15);
        quarter_round(state, 1, 6, 11, 12);
        quarter_round(state, 2, 7, 8, 13);
        quarter_round(state, 3, 4, 9, 14);
    }
}

fn chacha20_block(key: &XKey, counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut initial = [0u32; 16];
    initial[..4].copy_from_slice(&CHACHA_CONSTANTS);
    for i in 0..8 {
        initial[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    initial[12] = counter;
    for i in 0..3 {
        initial[13 + i] = u32::from_le_bytes(nonce[i * 4..i * 4 + 4].try_into().unwrap());
    }
    let mut working = initial;
    chacha_rounds(&mut working);
    let mut out = [0u8; 64];
    for i in 0..16 {
        let v = working[i].wrapping_add(initial[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    out
}

/// HChaCha20 subkey derivation: uses the first 16 nonce bytes and returns
/// `state[0..4] || state[12..16]` without the feed-forward addition.
fn hchacha20(key: &XKey, nonce16: &[u8; 16]) -> XKey {
    let mut state = [0u32; 16];
    state[..4].copy_from_slice(&CHACHA_CONSTANTS);
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    for i in 0..4 {
        state[12 + i] = u32::from_le_bytes(nonce16[i * 4..i * 4 + 4].try_into().unwrap());
    }
    chacha_rounds(&mut state);
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 4..i * 4 + 4].copy_from_slice(&state[i].to_le_bytes());
        out[16 + i * 4..16 + i * 4 + 4].copy_from_slice(&state[12 + i].to_le_bytes());
    }
    out
}

/// Applies the XChaCha20 keystream to `buf` in place (encryption == decryption).
pub(crate) fn apply_xchacha20(key: &XKey, nonce: &XNonce, buf: &mut [u8]) {
    let mut sub_key = [0u8; 16];
    sub_key.copy_from_slice(&nonce[..16]);
    let sub_key = hchacha20(key, &sub_key);
    let mut nonce12 = [0u8; 12];
    nonce12[4..12].copy_from_slice(&nonce[16..24]);

    let mut counter = 0u32;
    for chunk in buf.chunks_mut(64) {
        let block = chacha20_block(&sub_key, counter, &nonce12);
        for (b, k) in chunk.iter_mut().zip(block.iter()) {
            *b ^= *k;
        }
        counter = counter.wrapping_add(1);
    }
}

// ------------------------------ Key derivation ------------------------------

/// Derives the 32-byte 6.4+ encryption key from a password, 16-byte salt and
/// iteration count using PBKDF2-HMAC-SHA256 with UTF-16LE password encoding.
pub(crate) fn derive_modern_key(password: &str, salt: &[u8; 16], iterations: u32) -> XKey {
    let pwd = password_bytes_utf16le(password);
    let mut out = [0u8; 32];
    let _ = pbkdf2::pbkdf2::<Hmac<Sha256>>(&pwd, salt, iterations.max(1), &mut out);
    out
}

/// Derives the XChaCha20 nonce for a chunk from the installer's base nonce,
/// chunk start offset and first slice index.
pub(crate) fn chunk_nonce(base: &XNonce, start_offset: u64, first_slice: u32) -> XNonce {
    let mut nonce = *base;
    let off = start_offset.to_le_bytes();
    for i in 0..8 {
        nonce[i] ^= off[i];
    }
    let sl = first_slice.to_le_bytes();
    for i in 0..4 {
        nonce[8 + i] ^= sl[i];
    }
    nonce
}

/// Computes the `PasswordTest` verifier: encrypt four zero bytes under the
/// special nonce (`first_slice = -1`) and read them as a little-endian `u32`.
pub(crate) fn password_test_verifier(key: &XKey, base_nonce: &XNonce) -> u32 {
    let nonce = chunk_nonce(base_nonce, 0, u32::MAX); // -1 as i32
    let mut buf = [0u8; 4];
    apply_xchacha20(key, &nonce, &mut buf);
    u32::from_le_bytes(buf)
}

/// Reconstructs the 24-byte base nonce from the parser's structured fields.
pub(crate) fn base_nonce_bytes(
    random_xor_start_offset: u64,
    random_xor_first_slice: u32,
    remaining_random: [u32; 3],
) -> XNonce {
    let mut out = [0u8; 24];
    out[0..8].copy_from_slice(&random_xor_start_offset.to_le_bytes());
    out[8..12].copy_from_slice(&random_xor_first_slice.to_le_bytes());
    for i in 0..3 {
        out[12 + i * 4..16 + i * 4].copy_from_slice(&remaining_random[i].to_le_bytes());
    }
    out
}

// ------------------------------ Legacy pre-6.4 ------------------------------

pub(crate) struct Rc4 {
    state: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    pub(crate) fn new(key: &[u8]) -> Self {
        let mut state = [0u8; 256];
        for (i, slot) in state.iter_mut().enumerate() {
            *slot = i as u8;
        }
        if !key.is_empty() {
            let mut j: u8 = 0;
            for i in 0..256usize {
                let key_byte = key[i % key.len()];
                j = j.wrapping_add(state[i]).wrapping_add(key_byte);
                state.swap(i, usize::from(j));
            }
        }
        Self { state, i: 0, j: 0 }
    }

    fn next_byte(&mut self) -> u8 {
        self.i = self.i.wrapping_add(1);
        let s_i = self.state[usize::from(self.i)];
        self.j = self.j.wrapping_add(s_i);
        let i = usize::from(self.i);
        let j = usize::from(self.j);
        self.state.swap(i, j);
        let k = self.state[i].wrapping_add(self.state[j]);
        self.state[usize::from(k)]
    }

    pub(crate) fn discard(&mut self, n: usize) {
        for _ in 0..n {
            let _ = self.next_byte();
        }
    }

    pub(crate) fn apply(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            *b ^= self.next_byte();
        }
    }
}

/// Derives the RC4 key for a pre-6.4 encrypted chunk:
/// `MD5/SHA1(chunk_salt || password_bytes)`.
pub(crate) fn legacy_arc4_chunk_key(
    password: &str,
    chunk_salt: &[u8; 8],
    use_sha1: bool,
    unicode: bool,
) -> Vec<u8> {
    let pwd = password_bytes_legacy(password, unicode);
    if use_sha1 {
        use sha1::Sha1;
        let mut h = Sha1::new();
        h.update(chunk_salt);
        h.update(&pwd);
        h.finalize().to_vec()
    } else {
        let mut h = md5::Md5::new();
        h.update(chunk_salt);
        h.update(&pwd);
        h.finalize().to_vec()
    }
}

/// Decrypts a legacy encrypted chunk body in place (`salt` is the per-chunk
/// 8-byte prefix and `buf` the encrypted/compressed stream that follows it).
pub(crate) fn decrypt_legacy_chunk(
    password: &str,
    chunk_salt: &[u8; 8],
    use_sha1: bool,
    unicode: bool,
    buf: &mut [u8],
) {
    let key = legacy_arc4_chunk_key(password, chunk_salt, use_sha1, unicode);
    let mut cipher = Rc4::new(&key);
    // ISCrypt.dll discards the first 1000 keystream bytes after KSA.
    cipher.discard(1000);
    cipher.apply(buf);
}

/// Legacy password hash verifier helper used when a stored hash is available
/// (`PasswordCheckHash` prefix + 8-byte salt + password, MD5/SHA1).
#[allow(dead_code)]
pub(crate) fn legacy_password_hash_matches(
    password: &str,
    stored_hash: &[u8],
    salt: &[u8; 8],
    use_sha1: bool,
    unicode: bool,
) -> bool {
    let pwd = password_bytes_legacy(password, unicode);
    if use_sha1 {
        use sha1::Sha1;
        let mut h = Sha1::new();
        h.update(b"PasswordCheckHash");
        h.update(salt);
        h.update(&pwd);
        h.finalize().as_slice() == stored_hash
    } else {
        let mut h = md5::Md5::new();
        h.update(b"PasswordCheckHash");
        h.update(salt);
        h.update(&pwd);
        h.finalize().as_slice() == stored_hash
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xchacha20_matches_draft_test_vector() {
        let key: XKey = [
            0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d,
            0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b,
            0x9c, 0x9d, 0x9e, 0x9f,
        ];
        let nonce: XNonce = [
            0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d,
            0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x58,
        ];
        let mut buf = [0u8; 96];
        apply_xchacha20(&key, &nonce, &mut buf);
        let expected: [u8; 32] = [
            0x29, 0x62, 0x4b, 0x4b, 0x1b, 0x14, 0x0a, 0xce, 0x53, 0x74, 0x0e, 0x40, 0x5b, 0x21,
            0x68, 0x54, 0x0f, 0xd7, 0xd6, 0x30, 0xc1, 0xf5, 0x36, 0xfe, 0xcd, 0x72, 0x2f, 0xc3,
            0xcd, 0xdb, 0xa7, 0xf4,
        ];
        assert_eq!(&buf[64..96], &expected);
    }

    #[test]
    fn xchacha20_round_trip_and_nonce_derivation() {
        let key = [0x42u8; 32];
        let base = [0x11u8; 24];
        let nonce = chunk_nonce(&base, 0x0102_0304_0506_0708, 3);
        assert_eq!(&nonce[8..12], &[0x11 ^ 3, 0x11, 0x11, 0x11]);
        assert_eq!(&nonce[12..], &base[12..]);
        let original = b"inno password payload";
        let mut buf = original.to_vec();
        apply_xchacha20(&key, &nonce, &mut buf);
        assert_ne!(buf.as_slice(), original);
        apply_xchacha20(&key, &nonce, &mut buf);
        assert_eq!(buf.as_slice(), original);
    }

    #[test]
    fn pbkdf2_utf16le_matches_reference() {
        // Python: pbkdf2_hmac('sha256', 'test123'.encode('utf-16-le'), bytes(16), 1, 32).hex()
        // = 135fa255b58ad2e838803fbe174319bde8b6cf1118427e5eb5b7e4a1271d65a0
        let salt = [0u8; 16];
        let key = derive_modern_key("test123", &salt, 1);
        let expected: [u8; 32] = [
            0x13, 0x5f, 0xa2, 0x55, 0xb5, 0x8a, 0xd2, 0xe8, 0x38, 0x80, 0x3f, 0xbe, 0x17, 0x43,
            0x19, 0xbd, 0xe8, 0xb6, 0xcf, 0x11, 0x18, 0x42, 0x7e, 0x5e, 0xb5, 0xb7, 0xe4, 0xa1,
            0x27, 0x1d, 0x65, 0xa0,
        ];
        assert_eq!(key, expected);
    }

    #[test]
    fn password_verifier_is_deterministic_and_password_sensitive() {
        let salt = [0u8; 16];
        let base = [0u8; 24];
        let key1 = derive_modern_key("test123", &salt, 2);
        let key2 = derive_modern_key("wrong", &salt, 2);
        assert_eq!(
            password_test_verifier(&key1, &base),
            password_test_verifier(&key1, &base)
        );
        assert_ne!(
            password_test_verifier(&key1, &base),
            password_test_verifier(&key2, &base)
        );
    }

    #[test]
    fn legacy_password_uses_windows_1252_for_ansi_builds() {
        use sha1::Digest as _;
        // Extended Latin and CP1252 punctuation map to single bytes, not UTF-8.
        assert_eq!(
            password_bytes_legacy("café", false),
            vec![0x63, 0x61, 0x66, 0xE9]
        );
        assert_eq!(password_bytes_legacy("€Œž", false), vec![0x80, 0x8C, 0x9E]);
        assert_eq!(password_bytes_legacy("“x”", false), vec![0x93, 0x78, 0x94]);
        // ASCII is identical in both encodings.
        assert_eq!(password_bytes_legacy("test123", false), b"test123");
        // Unmappable characters fall back to '?' like WideCharToMultiByte.
        assert_eq!(password_bytes_legacy("密", false), vec![b'?']);
        // Unicode builds still use UTF-16LE.
        assert_eq!(password_bytes_legacy("é", true), vec![0xE9, 0x00]);
        // The legacy key derivation must differ from the old UTF-8 behaviour.
        let salt = [0u8; 8];
        let cp1252 = legacy_arc4_chunk_key("café", &salt, true, false);
        let mut sha = sha1::Sha1::new();
        sha.update(salt);
        sha.update("café".as_bytes()); // UTF-8
        assert_ne!(cp1252, sha.finalize().to_vec());
        let mut sha = sha1::Sha1::new();
        sha.update(salt);
        sha.update([0x63, 0x61, 0x66, 0xE9]);
        assert_eq!(cp1252, sha.finalize().to_vec());
    }

    #[test]
    fn rc4_reference_vectors_and_discard() {
        let mut buf = b"Plaintext".to_vec();
        Rc4::new(b"Key").apply(&mut buf);
        assert_eq!(
            buf,
            vec![0xBB, 0xF3, 0x16, 0xE8, 0xD9, 0x40, 0xAF, 0x0A, 0xD3]
        );
        let mut buf = b"pedia".to_vec();
        Rc4::new(b"Wiki").apply(&mut buf);
        assert_eq!(buf, vec![0x10, 0x21, 0xBF, 0x04, 0x20]);

        let original = b"round-trip".to_vec();
        let mut buf = original.clone();
        let mut cipher = Rc4::new(b"secret");
        cipher.discard(1000);
        cipher.apply(&mut buf);
        let mut cipher = Rc4::new(b"secret");
        cipher.discard(1000);
        cipher.apply(&mut buf);
        assert_eq!(buf, original);
    }
}
