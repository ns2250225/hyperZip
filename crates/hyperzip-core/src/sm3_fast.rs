//! Zero-dependency SM3 (GB/T 32905-2016) hasher with runtime AVX2 dispatch
//! and unrolled register compression, falling back to `sm3 = "0.5"` on
//! non-x86 targets or CPUs without AVX2.

use sm3::Digest;

/// Standard SM3 initial vector (GB/T 32905-2016 Section 4.1).
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const SM3_IV: [u32; 8] = [
    0x7380_166f,
    0x4914_b2b9,
    0x1724_42d7,
    0xda8a_0600,
    0xa96f_30bc,
    0x1631_38aa,
    0xe38d_ee4d,
    0xb0fb_0e4e,
];

/// Pre-rotated round constants `T_j.rotate_left(j % 32)` for j in 0..64.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const T_ROT: [u32; 64] = {
    let mut out = [0u32; 64];
    let mut j = 0usize;
    while j < 64 {
        let t = if j < 16 {
            0x79cc_4519u32
        } else {
            0x7a87_9d8au32
        };
        out[j] = t.rotate_left((j % 32) as u32);
        j += 1;
    }
    out
};

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(always)]
fn p0(x: u32) -> u32 {
    x ^ x.rotate_left(9) ^ x.rotate_left(17)
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(always)]
fn p1(x: u32) -> u32 {
    x ^ x.rotate_left(15) ^ x.rotate_left(23)
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[derive(Clone)]
struct Avx2Sm3 {
    state: [u32; 8],
    bit_len: u64,
    buf: [u8; 64],
    buf_len: usize,
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
impl Avx2Sm3 {
    fn new() -> Self {
        Self {
            state: SM3_IV,
            bit_len: 0,
            buf: [0u8; 64],
            buf_len: 0,
        }
    }

    #[target_feature(enable = "avx2")]
    unsafe fn compress_block_avx2(state: &mut [u32; 8], block: &[u8; 64]) {
        #[cfg(target_arch = "x86")]
        use std::arch::x86::*;
        #[cfg(target_arch = "x86_64")]
        use std::arch::x86_64::*;

        // Byte-swap 16 big-endian u32 words in parallel with AVX2 PSHUFB.
        let bswap = _mm256_setr_epi8(
            3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12, //
            3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12,
        );
        let mut w = [0u32; 68];
        unsafe {
            let v0 = _mm256_loadu_si256(block.as_ptr() as *const __m256i);
            let v1 = _mm256_loadu_si256(block.as_ptr().add(32) as *const __m256i);
            let s0 = _mm256_shuffle_epi8(v0, bswap);
            let s1 = _mm256_shuffle_epi8(v1, bswap);
            _mm256_storeu_si256(w.as_mut_ptr() as *mut __m256i, s0);
            _mm256_storeu_si256(w.as_mut_ptr().add(8) as *mut __m256i, s1);
        }

        // Message expansion W[16..68] (unrolled by 4).
        let mut j = 16usize;
        while j < 68 {
            w[j] = p1(w[j - 16] ^ w[j - 9] ^ w[j - 3].rotate_left(15))
                ^ w[j - 13].rotate_left(7)
                ^ w[j - 6];
            w[j + 1] = p1(w[j - 15] ^ w[j - 8] ^ w[j - 2].rotate_left(15))
                ^ w[j - 12].rotate_left(7)
                ^ w[j - 5];
            w[j + 2] = p1(w[j - 14] ^ w[j - 7] ^ w[j - 1].rotate_left(15))
                ^ w[j - 11].rotate_left(7)
                ^ w[j - 4];
            w[j + 3] = p1(w[j - 13] ^ w[j - 6] ^ w[j].rotate_left(15))
                ^ w[j - 10].rotate_left(7)
                ^ w[j - 3];
            j += 4;
        }

        // Compute W'[j] = W[j] ^ W[j + 4] for j in 0..64 using 8 AVX2 XORs.
        let mut w1 = [0u32; 64];
        unsafe {
            let mut k = 0usize;
            while k < 64 {
                let a = _mm256_loadu_si256(w.as_ptr().add(k) as *const __m256i);
                let b = _mm256_loadu_si256(w.as_ptr().add(k + 4) as *const __m256i);
                _mm256_storeu_si256(
                    w1.as_mut_ptr().add(k) as *mut __m256i,
                    _mm256_xor_si256(a, b),
                );
                k += 8;
            }
        }

        let mut a = state[0];
        let mut b = state[1];
        let mut c = state[2];
        let mut d = state[3];
        let mut e = state[4];
        let mut f = state[5];
        let mut g = state[6];
        let mut h = state[7];

        // Rounds 0..16 (branchless: FF = x^y^z, GG = x^y^z).
        macro_rules! round_0_15 {
            ($j:expr) => {{
                let a12 = a.rotate_left(12);
                let ss1 = a12.wrapping_add(e).wrapping_add(T_ROT[$j]).rotate_left(7);
                let ss2 = ss1 ^ a12;
                let tt1 = (a ^ b ^ c)
                    .wrapping_add(d)
                    .wrapping_add(ss2)
                    .wrapping_add(w1[$j]);
                let tt2 = (e ^ f ^ g)
                    .wrapping_add(h)
                    .wrapping_add(ss1)
                    .wrapping_add(w[$j]);
                d = c;
                c = b.rotate_left(9);
                b = a;
                a = tt1;
                h = g;
                g = f.rotate_left(19);
                f = e;
                e = p0(tt2);
            }};
        }

        // Rounds 16..64 (branchless: FF = maj, GG = ch).
        macro_rules! round_16_63 {
            ($j:expr) => {{
                let a12 = a.rotate_left(12);
                let ss1 = a12.wrapping_add(e).wrapping_add(T_ROT[$j]).rotate_left(7);
                let ss2 = ss1 ^ a12;
                let tt1 = ((a & b) | (a & c) | (b & c))
                    .wrapping_add(d)
                    .wrapping_add(ss2)
                    .wrapping_add(w1[$j]);
                let tt2 = ((e & f) | (!e & g))
                    .wrapping_add(h)
                    .wrapping_add(ss1)
                    .wrapping_add(w[$j]);
                d = c;
                c = b.rotate_left(9);
                b = a;
                a = tt1;
                h = g;
                g = f.rotate_left(19);
                f = e;
                e = p0(tt2);
            }};
        }

        let mut r = 0usize;
        while r < 16 {
            round_0_15!(r);
            round_0_15!(r + 1);
            round_0_15!(r + 2);
            round_0_15!(r + 3);
            r += 4;
        }
        while r < 64 {
            round_16_63!(r);
            round_16_63!(r + 1);
            round_16_63!(r + 2);
            round_16_63!(r + 3);
            r += 4;
        }

        state[0] ^= a;
        state[1] ^= b;
        state[2] ^= c;
        state[3] ^= d;
        state[4] ^= e;
        state[5] ^= f;
        state[6] ^= g;
        state[7] ^= h;
    }

    #[target_feature(enable = "avx2")]
    unsafe fn update_avx2(&mut self, mut data: &[u8]) {
        self.bit_len = self
            .bit_len
            .wrapping_add((data.len() as u64).wrapping_mul(8));
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                unsafe { Self::compress_block_avx2(&mut self.state, &block) };
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: &[u8; 64] = data[..64].try_into().unwrap();
            unsafe { Self::compress_block_avx2(&mut self.state, block) };
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    #[target_feature(enable = "avx2")]
    unsafe fn finalize_avx2(mut self) -> [u8; 32] {
        let total_bits = self.bit_len;
        let mut pad = [0u8; 72];
        pad[0] = 0x80;
        let pad_len = if self.buf_len < 56 {
            56 - self.buf_len
        } else {
            120 - self.buf_len
        };
        let mut tail = Vec::with_capacity(pad_len + 8);
        tail.extend_from_slice(&pad[..pad_len]);
        tail.extend_from_slice(&total_bits.to_be_bytes());
        // Preserve bit_len across padding update.
        let saved_bits = self.bit_len;
        unsafe { self.update_avx2(&tail) };
        self.bit_len = saved_bits;

        let mut out = [0u8; 32];
        for (i, w) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }
}

enum Backend {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    Avx2(Avx2Sm3),
    Fallback(sm3::Sm3),
}

/// Runtime-dispatched SM3 hasher (AVX2 on supported x86 CPUs, `sm3 = "0.5"` otherwise).
pub(crate) struct FastSm3 {
    backend: Backend,
}

impl FastSm3 {
    pub(crate) fn new() -> Self {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            if is_x86_feature_detected!("avx2") {
                return Self {
                    backend: Backend::Avx2(Avx2Sm3::new()),
                };
            }
        }
        Self {
            backend: Backend::Fallback(sm3::Sm3::new()),
        }
    }

    #[inline]
    pub(crate) fn update(&mut self, data: &[u8]) {
        match &mut self.backend {
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Backend::Avx2(h) => unsafe { h.update_avx2(data) },
            Backend::Fallback(h) => h.update(data),
        }
    }

    pub(crate) fn finalize(self) -> [u8; 32] {
        match self.backend {
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Backend::Avx2(h) => unsafe { h.finalize_avx2() },
            Backend::Fallback(h) => h.finalize().into(),
        }
    }

    pub(crate) fn digest_hex(data: &[u8]) -> String {
        let mut h = Self::new();
        h.update(data);
        hex::encode(h.finalize())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ref_sm3_hex(data: &[u8]) -> String {
        let mut h = sm3::Sm3::new();
        h.update(data);
        hex::encode(h.finalize())
    }

    #[test]
    fn sm3_fast_matches_gb_t_32905_vectors() {
        // Vector 1: "abc"
        assert_eq!(
            FastSm3::digest_hex(b"abc"),
            "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
        );
        // Vector 2: 16 * "abcd" (64 bytes)
        let v2 = b"abcd".repeat(16);
        assert_eq!(
            FastSm3::digest_hex(&v2),
            "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732"
        );
    }

    #[test]
    fn sm3_fast_matches_reference_across_boundaries() {
        let sizes = [0usize, 1, 55, 56, 63, 64, 65, 119, 120, 128, 1024, 65537];
        for size in sizes {
            let data: Vec<u8> = (0..size).map(|i| ((i * 31 + 17) & 0xff) as u8).collect();
            assert_eq!(
                FastSm3::digest_hex(&data),
                ref_sm3_hex(&data),
                "size={size}"
            );
        }

        // Cross-chunk streaming updates.
        let data: Vec<u8> = (0..5000).map(|i| ((i * 73 + 5) & 0xff) as u8).collect();
        let mut h = FastSm3::new();
        for chunk in data.chunks(137) {
            h.update(chunk);
        }
        assert_eq!(hex::encode(h.finalize()), ref_sm3_hex(&data));
    }
}
