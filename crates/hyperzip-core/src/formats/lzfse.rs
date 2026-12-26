//! Pure-Rust Apple LZFSE stream decoder (LZFSE + LZVN blocks) for UDIF DMG chunks.
//!
//! Implements the decoder portions of Apple's LZFSE reference algorithm:
//! - `bvx-` uncompressed blocks
//! - `bvxn` LZVN compressed blocks
//! - `bvx1` / `bvx2` LZFSE compressed blocks (FSE literals + L/M/D triples)
//! - `bvx$` end-of-stream marker

use crate::error::{HyperError, HyperResult};

const NO_BLOCK_MAGIC: u32 = 0;
const ENDOFSTREAM_MAGIC: u32 = 0x2478_7662; // bvx$
const UNCOMPRESSED_MAGIC: u32 = 0x2d78_7662; // bvx-
const COMPRESSEDV1_MAGIC: u32 = 0x3178_7662; // bvx1
const COMPRESSEDV2_MAGIC: u32 = 0x3278_7662; // bvx2
const COMPRESSEDLZVN_MAGIC: u32 = 0x6e78_7662; // bvxn

const L_SYMBOLS: usize = 20;
const M_SYMBOLS: usize = 20;
const D_SYMBOLS: usize = 64;
const LITERAL_SYMBOLS: usize = 256;
const L_STATES: usize = 64;
const M_STATES: usize = 64;
const D_STATES: usize = 256;
const LITERAL_STATES: usize = 1024;
const MATCHES_PER_BLOCK: usize = 10000;
const LITERALS_PER_BLOCK: usize = 40000;

const L_EXTRA_BITS: [u8; L_SYMBOLS] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 5, 8];
const L_BASE_VALUE: [i32; L_SYMBOLS] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 20, 28, 60,
];
const M_EXTRA_BITS: [u8; M_SYMBOLS] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 5, 8, 11];
const M_BASE_VALUE: [i32; M_SYMBOLS] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 24, 56, 312,
];
const D_EXTRA_BITS: [u8; D_SYMBOLS] = [
    0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7, 7,
    8, 8, 8, 8, 9, 9, 9, 9, 10, 10, 10, 10, 11, 11, 11, 11, 12, 12, 12, 12, 13, 13, 13, 13, 14, 14,
    14, 14, 15, 15, 15, 15,
];
const D_BASE_VALUE: [i32; D_SYMBOLS] = [
    0, 1, 2, 3, 4, 6, 8, 10, 12, 16, 20, 24, 28, 36, 44, 52, 60, 76, 92, 108, 124, 156, 188, 220,
    252, 316, 380, 444, 508, 636, 764, 892, 1020, 1276, 1532, 1788, 2044, 2556, 3068, 3580, 4092,
    5116, 6140, 7164, 8188, 10236, 12284, 14332, 16380, 20476, 24572, 28668, 32764, 40956, 49148,
    57340, 65532, 81916, 98300, 114684, 131068, 163836, 196604, 229372,
];

fn corrupt(msg: &str) -> HyperError {
    HyperError::CorruptedArchive(format!("LZFSE: {msg}"))
}

fn load4(src: &[u8], pos: usize) -> u32 {
    let mut b = [0u8; 4];
    if pos < src.len() {
        let n = (src.len() - pos).min(4);
        b[..n].copy_from_slice(&src[pos..pos + n]);
    }
    u32::from_le_bytes(b)
}

fn load8_opt(src: &[u8], pos: usize) -> Option<u64> {
    if pos + 8 > src.len() {
        return None;
    }
    let mut b = [0u8; 8];
    b.copy_from_slice(&src[pos..pos + 8]);
    Some(u64::from_le_bytes(b))
}

fn mask_lsb64(x: u64, nbits: i32) -> u64 {
    if nbits <= 0 {
        0
    } else if nbits >= 64 {
        u64::MAX
    } else {
        x & ((1u64 << nbits) - 1)
    }
}

fn get_field(v: u64, offset: u32, nbits: u32) -> u32 {
    if nbits == 0 {
        return 0;
    }
    let mask = if nbits >= 32 {
        u32::MAX as u64
    } else {
        (1u64 << nbits) - 1
    };
    ((v >> offset) & mask) as u32
}

fn is_block_magic(v: u32) -> bool {
    matches!(
        v,
        ENDOFSTREAM_MAGIC
            | UNCOMPRESSED_MAGIC
            | COMPRESSEDV1_MAGIC
            | COMPRESSEDV2_MAGIC
            | COMPRESSEDLZVN_MAGIC
    )
}

// ---------------------------------------------------------------------------
// FSE input stream + decoder tables
// ---------------------------------------------------------------------------

struct FseIn {
    accum: u64,
    nbits: i32,
    /// Current backward read pointer (index into the full source buffer).
    pos: usize,
}

impl FseIn {
    fn new(data: &[u8], nbits_field: i32, end: usize, buf_start: usize) -> HyperResult<Self> {
        if end > data.len() || buf_start > end {
            return Err(corrupt("invalid FSE stream bounds"));
        }
        let mut pos = end;
        let (accum, nbits) = if nbits_field != 0 {
            if pos < buf_start + 8 {
                return Err(corrupt("FSE stream init underflow"));
            }
            pos -= 8;
            let v = load8_opt(&data[..end], pos).ok_or_else(|| corrupt("FSE load8"))?;
            let nb = nbits_field + 64;
            if !(56..64).contains(&nb) {
                return Err(corrupt("invalid FSE initial bit count"));
            }
            if (v >> nb) != 0 {
                return Err(corrupt("non-zero FSE padding bits"));
            }
            (v, nb)
        } else {
            if pos < buf_start + 7 {
                return Err(corrupt("FSE stream init underflow"));
            }
            pos -= 7;
            let mut v = 0u64;
            for i in 0..7 {
                v |= (data[pos + i] as u64) << (8 * i);
            }
            if (v >> 56) != 0 {
                return Err(corrupt("non-zero FSE padding bits"));
            }
            (v, 56)
        };
        Ok(Self { accum, nbits, pos })
    }

    fn flush(&mut self, data: &[u8], buf_start: usize) -> HyperResult<()> {
        let add_bits = (63 - self.nbits) & !7;
        if add_bits > 0 {
            let nbytes = (add_bits >> 3) as usize;
            if self.pos < buf_start + nbytes {
                return Err(corrupt("FSE stream flush underflow"));
            }
            self.pos -= nbytes;
            // The reference decoder loads 8 bytes from the new position and masks
            // them to the low `add_bits` bits.
            let mut incoming = 0u64;
            let avail = data.len().saturating_sub(self.pos).min(8);
            for i in 0..avail {
                incoming |= (data[self.pos + i] as u64) << (8 * i);
            }
            let mask = if add_bits >= 64 {
                u64::MAX
            } else {
                (1u64 << add_bits) - 1
            };
            self.accum = (self.accum << add_bits) | (incoming & mask);
            self.nbits += add_bits;
        }
        Ok(())
    }

    fn pull(&mut self, n: i32) -> HyperResult<u64> {
        if n < 0 || n > self.nbits {
            return Err(corrupt("FSE bitstream underflow"));
        }
        if n == 0 {
            return Ok(0);
        }
        self.nbits -= n;
        let result = self.accum >> self.nbits;
        self.accum = mask_lsb64(self.accum, self.nbits);
        Ok(result)
    }
}

#[derive(Clone, Copy)]
struct FseDecEntry {
    k: u8,
    symbol: u8,
    delta: i16,
}

#[derive(Clone, Copy)]
struct FseValEntry {
    total_bits: u8,
    value_bits: u8,
    delta: i16,
    vbase: i32,
}

fn init_decoder_table(nstates: usize, freq: &[u16]) -> HyperResult<Vec<FseDecEntry>> {
    if nstates == 0 || !nstates.is_power_of_two() {
        return Err(corrupt("invalid FSE state count"));
    }
    let sum: usize = freq.iter().map(|&f| f as usize).sum();
    if sum != nstates {
        return Err(corrupt("FSE frequency sum mismatch"));
    }
    let mut table = vec![
        FseDecEntry {
            k: 0,
            symbol: 0,
            delta: 0
        };
        nstates
    ];
    let n_clz = (nstates as u32).leading_zeros() as i32;
    let mut cursor = 0usize;
    for (sym, &freq_u16) in freq.iter().enumerate() {
        let f = freq_u16 as u32;
        if f == 0 {
            continue;
        }
        let k = (f.leading_zeros() as i32) - n_clz;
        let j0 = (((nstates as u64) << 1) >> k) as i64 - f as i64;
        if j0 < 0 || j0 > f as i64 {
            return Err(corrupt("invalid FSE table geometry"));
        }
        let j0 = j0 as u32;
        for j in 0..f {
            let entry = if j < j0 {
                let delta = (((f + j) as i64) << k) - nstates as i64;
                FseDecEntry {
                    k: k as u8,
                    symbol: sym as u8,
                    delta: delta as i16,
                }
            } else {
                let delta = ((j - j0) as i64) << (k - 1);
                FseDecEntry {
                    k: (k - 1) as u8,
                    symbol: sym as u8,
                    delta: delta as i16,
                }
            };
            if cursor >= nstates {
                return Err(corrupt("FSE table overflow"));
            }
            table[cursor] = entry;
            cursor += 1;
        }
    }
    if cursor != nstates {
        return Err(corrupt("FSE table size mismatch"));
    }
    Ok(table)
}

fn init_value_decoder_table(
    nstates: usize,
    freq: &[u16],
    vbits: &[u8],
    vbase: &[i32],
) -> HyperResult<Vec<FseValEntry>> {
    if nstates == 0 || !nstates.is_power_of_two() {
        return Err(corrupt("invalid FSE state count"));
    }
    if freq.len() > vbits.len() || freq.len() > vbase.len() {
        return Err(corrupt("FSE value table shape mismatch"));
    }
    let sum: usize = freq.iter().map(|&f| f as usize).sum();
    if sum != nstates {
        return Err(corrupt("FSE frequency sum mismatch"));
    }
    let mut table = vec![
        FseValEntry {
            total_bits: 0,
            value_bits: 0,
            delta: 0,
            vbase: 0,
        };
        nstates
    ];
    let n_clz = (nstates as u32).leading_zeros() as i32;
    let mut cursor = 0usize;
    for (sym, &freq_u16) in freq.iter().enumerate() {
        let f = freq_u16 as u32;
        if f == 0 {
            continue;
        }
        let k = (f.leading_zeros() as i32) - n_clz;
        let j0 = (((nstates as u64) << 1) >> k) as i64 - f as i64;
        if j0 < 0 || j0 > f as i64 {
            return Err(corrupt("invalid FSE table geometry"));
        }
        let j0 = j0 as u32;
        let vb = vbits[sym];
        let base = vbase[sym];
        for j in 0..f {
            let entry = if j < j0 {
                let delta = (((f + j) as i64) << k) - nstates as i64;
                FseValEntry {
                    total_bits: (k as u8).saturating_add(vb),
                    value_bits: vb,
                    delta: delta as i16,
                    vbase: base,
                }
            } else {
                let delta = ((j - j0) as i64) << (k - 1);
                FseValEntry {
                    total_bits: ((k - 1) as u8).saturating_add(vb),
                    value_bits: vb,
                    delta: delta as i16,
                    vbase: base,
                }
            };
            if cursor >= nstates {
                return Err(corrupt("FSE table overflow"));
            }
            table[cursor] = entry;
            cursor += 1;
        }
    }
    if cursor != nstates {
        return Err(corrupt("FSE table size mismatch"));
    }
    Ok(table)
}

fn fse_decode(state: &mut u16, table: &[FseDecEntry], stream: &mut FseIn) -> HyperResult<u8> {
    let entry = *table
        .get(*state as usize)
        .ok_or_else(|| corrupt("FSE literal state out of range"))?;
    let bits = stream.pull(entry.k as i32)?;
    let next = entry.delta as i32 + bits as i32;
    if next < 0 || next as usize >= table.len() {
        return Err(corrupt("FSE literal next state out of range"));
    }
    *state = next as u16;
    Ok(entry.symbol)
}

fn fse_value_decode(
    state: &mut u16,
    table: &[FseValEntry],
    stream: &mut FseIn,
) -> HyperResult<i32> {
    let entry = *table
        .get(*state as usize)
        .ok_or_else(|| corrupt("FSE value state out of range"))?;
    let bits = stream.pull(entry.total_bits as i32)?;
    let vb = entry.value_bits as i32;
    let state_part = bits >> vb;
    let mask = if vb <= 0 {
        0
    } else if vb >= 64 {
        u64::MAX
    } else {
        (1u64 << vb) - 1
    };
    let next = entry.delta as i32 + state_part as i32;
    if next < 0 || next as usize >= table.len() {
        return Err(corrupt("FSE value next state out of range"));
    }
    *state = next as u16;
    Ok(entry.vbase.wrapping_add((bits & mask) as i32))
}

// ---------------------------------------------------------------------------
// Compressed block header
// ---------------------------------------------------------------------------

struct LzfseHeader {
    n_raw: usize,
    n_literals: usize,
    n_matches: usize,
    n_lit_payload: usize,
    n_lmd_payload: usize,
    literal_bits: i32,
    literal_state: [u16; 4],
    lmd_bits: i32,
    l_state: u16,
    m_state: u16,
    d_state: u16,
    l_freq: [u16; L_SYMBOLS],
    m_freq: [u16; M_SYMBOLS],
    d_freq: [u16; D_SYMBOLS],
    literal_freq: [u16; LITERAL_SYMBOLS],
}

const FREQ_NBITS: [u8; 32] = [
    2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14, 2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2,
    14,
];
const FREQ_VALUE: [i8; 32] = [
    0, 2, 1, 4, 0, 3, 1, -1, 0, 2, 1, 5, 0, 3, 1, -1, 0, 2, 1, 6, 0, 3, 1, -1, 0, 2, 1, 7, 0, 3, 1,
    -1,
];

fn decode_freq_value(bits: u32) -> (u16, i32) {
    let b = (bits & 31) as usize;
    let n = FREQ_NBITS[b] as i32;
    if n == 8 {
        return ((8 + ((bits >> 4) & 0xf)) as u16, n);
    }
    if n == 14 {
        return ((24 + ((bits >> 4) & 0x3ff)) as u16, n);
    }
    (FREQ_VALUE[b].max(0) as u16, n)
}

fn decode_freq_table(bytes: &[u8]) -> HyperResult<Vec<u16>> {
    const TOTAL: usize = L_SYMBOLS + M_SYMBOLS + D_SYMBOLS + LITERAL_SYMBOLS;
    if bytes.is_empty() {
        return Err(corrupt("missing frequency tables"));
    }
    let mut out = Vec::with_capacity(TOTAL);
    let mut accum: u32 = 0;
    let mut accum_nbits: i32 = 0;
    let mut si = 0usize;
    for _ in 0..TOTAL {
        while si < bytes.len() && accum_nbits + 8 <= 32 {
            accum |= (bytes[si] as u32) << accum_nbits;
            accum_nbits += 8;
            si += 1;
        }
        let (val, nbits) = decode_freq_value(accum);
        if nbits > accum_nbits {
            return Err(corrupt("truncated frequency table"));
        }
        out.push(val);
        accum >>= nbits;
        accum_nbits -= nbits;
    }
    if accum_nbits >= 8 || si != bytes.len() {
        return Err(corrupt("trailing bits in frequency table"));
    }
    Ok(out)
}

fn validate_header(h: &LzfseHeader) -> HyperResult<()> {
    if h.n_literals > LITERALS_PER_BLOCK
        || h.n_matches > MATCHES_PER_BLOCK
        || !h.n_literals.is_multiple_of(4)
    {
        return Err(corrupt("block header limits exceeded"));
    }
    if h.literal_state
        .iter()
        .any(|&s| s as usize >= LITERAL_STATES)
        || h.l_state as usize >= L_STATES
        || h.m_state as usize >= M_STATES
        || h.d_state as usize >= D_STATES
    {
        return Err(corrupt("block header state out of range"));
    }
    let checks: [(&[u16], usize); 4] = [
        (&h.l_freq, L_STATES),
        (&h.m_freq, M_STATES),
        (&h.d_freq, D_STATES),
        (&h.literal_freq, LITERAL_STATES),
    ];
    for (freq, states) in checks {
        let sum: usize = freq.iter().map(|&f| f as usize).sum();
        if sum != states {
            return Err(corrupt("block header frequency sum mismatch"));
        }
    }
    if h.n_lit_payload.checked_add(h.n_lmd_payload).is_none() {
        return Err(corrupt("block payload size overflow"));
    }
    Ok(())
}

fn parse_v2_header(src: &[u8], pos: usize) -> HyperResult<(LzfseHeader, usize)> {
    if pos + 32 > src.len() {
        return Err(corrupt("truncated v2 block header"));
    }
    let n_raw = load4(src, pos + 4) as usize;
    let v0 = load8_opt(src, pos + 8).ok_or_else(|| corrupt("truncated v2 header"))?;
    let v1 = load8_opt(src, pos + 16).ok_or_else(|| corrupt("truncated v2 header"))?;
    let v2 = load8_opt(src, pos + 24).ok_or_else(|| corrupt("truncated v2 header"))?;
    let header_size = get_field(v2, 0, 32) as usize;
    if !(32..=4096).contains(&header_size) || pos + header_size > src.len() {
        return Err(corrupt("invalid v2 header size"));
    }
    let freq_raw = decode_freq_table(&src[pos + 32..pos + header_size])?;
    if freq_raw.len() != L_SYMBOLS + M_SYMBOLS + D_SYMBOLS + LITERAL_SYMBOLS {
        return Err(corrupt("bad frequency table length"));
    }
    let mut l_freq = [0u16; L_SYMBOLS];
    let mut m_freq = [0u16; M_SYMBOLS];
    let mut d_freq = [0u16; D_SYMBOLS];
    let mut literal_freq = [0u16; LITERAL_SYMBOLS];
    let mut off = 0usize;
    l_freq.copy_from_slice(&freq_raw[off..off + L_SYMBOLS]);
    off += L_SYMBOLS;
    m_freq.copy_from_slice(&freq_raw[off..off + M_SYMBOLS]);
    off += M_SYMBOLS;
    d_freq.copy_from_slice(&freq_raw[off..off + D_SYMBOLS]);
    off += D_SYMBOLS;
    literal_freq.copy_from_slice(&freq_raw[off..off + LITERAL_SYMBOLS]);

    let header = LzfseHeader {
        n_raw,
        n_literals: get_field(v0, 0, 20) as usize,
        n_lit_payload: get_field(v0, 20, 20) as usize,
        n_matches: get_field(v0, 40, 20) as usize,
        literal_bits: get_field(v0, 60, 3) as i32 - 7,
        literal_state: [
            get_field(v1, 0, 10) as u16,
            get_field(v1, 10, 10) as u16,
            get_field(v1, 20, 10) as u16,
            get_field(v1, 30, 10) as u16,
        ],
        n_lmd_payload: get_field(v1, 40, 20) as usize,
        lmd_bits: get_field(v1, 60, 3) as i32 - 7,
        l_state: get_field(v2, 32, 10) as u16,
        m_state: get_field(v2, 42, 10) as u16,
        d_state: get_field(v2, 52, 10) as u16,
        l_freq,
        m_freq,
        d_freq,
        literal_freq,
    };
    validate_header(&header)?;
    Ok((header, header_size))
}

fn parse_v1_header(src: &[u8], pos: usize) -> HyperResult<(LzfseHeader, usize)> {
    // Fixed header fields are 50 bytes, followed by 360 u16 frequency entries.
    if pos + 770 > src.len() {
        return Err(corrupt("truncated v1 block header"));
    }
    let n_raw = load4(src, pos + 4) as usize;
    let n_literals = load4(src, pos + 12) as usize;
    let n_matches = load4(src, pos + 16) as usize;
    let n_lit_payload = load4(src, pos + 20) as usize;
    let n_lmd_payload = load4(src, pos + 24) as usize;
    let literal_bits = load4(src, pos + 28) as i32;
    let lmd_bits = load4(src, pos + 40) as i32;
    let mut l_freq = [0u16; L_SYMBOLS];
    let mut m_freq = [0u16; M_SYMBOLS];
    let mut d_freq = [0u16; D_SYMBOLS];
    let mut literal_freq = [0u16; LITERAL_SYMBOLS];
    let mut off = pos + 50;
    for v in l_freq.iter_mut() {
        *v = u16::from_le_bytes([src[off], src[off + 1]]);
        off += 2;
    }
    for v in m_freq.iter_mut() {
        *v = u16::from_le_bytes([src[off], src[off + 1]]);
        off += 2;
    }
    for v in d_freq.iter_mut() {
        *v = u16::from_le_bytes([src[off], src[off + 1]]);
        off += 2;
    }
    for v in literal_freq.iter_mut() {
        *v = u16::from_le_bytes([src[off], src[off + 1]]);
        off += 2;
    }
    let header = LzfseHeader {
        n_raw,
        n_literals,
        n_matches,
        n_lit_payload,
        n_lmd_payload,
        literal_bits,
        literal_state: [
            u16::from_le_bytes([src[pos + 32], src[pos + 33]]),
            u16::from_le_bytes([src[pos + 34], src[pos + 35]]),
            u16::from_le_bytes([src[pos + 36], src[pos + 37]]),
            u16::from_le_bytes([src[pos + 38], src[pos + 39]]),
        ],
        lmd_bits,
        l_state: u16::from_le_bytes([src[pos + 44], src[pos + 45]]),
        m_state: u16::from_le_bytes([src[pos + 46], src[pos + 47]]),
        d_state: u16::from_le_bytes([src[pos + 48], src[pos + 49]]),
        l_freq,
        m_freq,
        d_freq,
        literal_freq,
    };
    validate_header(&header)?;
    let payload_total = n_lit_payload
        .checked_add(n_lmd_payload)
        .ok_or_else(|| corrupt("v1 payload size overflow"))?;
    // The reference struct is 770 bytes but has 4-byte alignment padding (772).
    // Pick whichever size leads to a valid next block marker / end of input.
    let mut chosen = None;
    for cand in [772usize, 770usize] {
        if pos + cand + payload_total <= src.len() {
            let next = pos + cand + payload_total;
            let next_ok = if next == src.len() {
                true
            } else if next + 4 <= src.len() {
                is_block_magic(load4(src, next))
            } else {
                false
            };
            if next_ok {
                chosen = Some(cand);
                break;
            }
        }
    }
    let header_size = match chosen {
        Some(v) => v,
        None => {
            if pos + 772 + payload_total <= src.len() {
                772
            } else if pos + 770 + payload_total <= src.len() {
                770
            } else {
                return Err(corrupt("truncated v1 block payload"));
            }
        }
    };
    Ok((header, header_size))
}

fn decode_lzfse_block(
    data: &[u8],
    header: &LzfseHeader,
    payload_start: usize,
) -> HyperResult<Vec<u8>> {
    let lit_end = payload_start
        .checked_add(header.n_lit_payload)
        .ok_or_else(|| corrupt("payload overflow"))?;
    let lmd_end = lit_end
        .checked_add(header.n_lmd_payload)
        .ok_or_else(|| corrupt("payload overflow"))?;
    if lmd_end > data.len() {
        return Err(corrupt("block payload exceeds input"));
    }

    // Decode literals (backward bitstream), four interleaved states.
    let literal_table = init_decoder_table(LITERAL_STATES, &header.literal_freq)?;
    let mut lit_stream = FseIn::new(data, header.literal_bits, lit_end, 0)?;
    let mut literals = vec![0u8; header.n_literals];
    let mut st = header.literal_state;
    let mut idx = 0usize;
    while idx < header.n_literals {
        lit_stream.flush(data, 0)?;
        let s0 = fse_decode(&mut st[0], &literal_table, &mut lit_stream)?;
        let s1 = fse_decode(&mut st[1], &literal_table, &mut lit_stream)?;
        let s2 = fse_decode(&mut st[2], &literal_table, &mut lit_stream)?;
        let s3 = fse_decode(&mut st[3], &literal_table, &mut lit_stream)?;
        if idx + 4 > literals.len() {
            return Err(corrupt("literal group overruns block"));
        }
        literals[idx] = s0;
        literals[idx + 1] = s1;
        literals[idx + 2] = s2;
        literals[idx + 3] = s3;
        idx += 4;
    }

    // Decode L/M/D triples.
    let l_table = init_value_decoder_table(L_STATES, &header.l_freq, &L_EXTRA_BITS, &L_BASE_VALUE)?;
    let m_table = init_value_decoder_table(M_STATES, &header.m_freq, &M_EXTRA_BITS, &M_BASE_VALUE)?;
    let d_table = init_value_decoder_table(D_STATES, &header.d_freq, &D_EXTRA_BITS, &D_BASE_VALUE)?;
    let mut lmd_stream = FseIn::new(data, header.lmd_bits, lmd_end, lit_end)?;
    let mut l_state = header.l_state;
    let mut m_state = header.m_state;
    let mut d_state = header.d_state;
    let mut d_value: i32 = -1;
    let mut lit_pos = 0usize;
    let mut out: Vec<u8> = Vec::with_capacity(header.n_raw);

    for _ in 0..header.n_matches {
        lmd_stream.flush(data, lit_end)?;
        let l = fse_value_decode(&mut l_state, &l_table, &mut lmd_stream)?;
        let m = fse_value_decode(&mut m_state, &m_table, &mut lmd_stream)?;
        let new_d = fse_value_decode(&mut d_state, &d_table, &mut lmd_stream)?;
        if new_d != 0 {
            d_value = new_d;
        }
        if l < 0 || m < 0 {
            return Err(corrupt("negative match length"));
        }
        let l = l as usize;
        let m = m as usize;
        let d = d_value;
        if d <= 0 {
            return Err(corrupt("invalid match distance"));
        }
        let d = d as usize;
        if d > out.len() + l {
            return Err(corrupt("match distance exceeds output"));
        }
        if lit_pos + l > literals.len() {
            return Err(corrupt("literal reference out of range"));
        }
        if out.len().saturating_add(l).saturating_add(m) > header.n_raw {
            return Err(corrupt("decoded size exceeds n_raw_bytes"));
        }
        out.extend_from_slice(&literals[lit_pos..lit_pos + l]);
        lit_pos += l;
        for _ in 0..m {
            let b = out[out.len() - d];
            out.push(b);
        }
    }
    if out.len() != header.n_raw {
        return Err(corrupt("decoded size does not match n_raw_bytes"));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// LZVN decoder (`bvxn` blocks)
// ---------------------------------------------------------------------------

fn lzvn_copy_match(dst: &mut Vec<u8>, d: usize, m: usize, raw_len: usize) -> HyperResult<()> {
    if d == 0 || d > dst.len() {
        return Err(corrupt("LZVN invalid match distance"));
    }
    if dst.len().saturating_add(m) > raw_len {
        return Err(corrupt("LZVN output overflow"));
    }
    for _ in 0..m {
        let b = dst[dst.len() - d];
        dst.push(b);
    }
    Ok(())
}

fn lzvn_copy_literal(dst: &mut Vec<u8>, src: &[u8], raw_len: usize) -> HyperResult<()> {
    if dst.len().saturating_add(src.len()) > raw_len {
        return Err(corrupt("LZVN literal overflow"));
    }
    dst.extend_from_slice(src);
    Ok(())
}

fn lzvn_decode(payload: &[u8], raw_len: usize) -> HyperResult<Vec<u8>> {
    let mut dst: Vec<u8> = Vec::with_capacity(raw_len.min(16 * 1024 * 1024));
    let mut pos = 0usize;
    let mut d_prev: usize = 0;

    loop {
        if pos >= payload.len() {
            return Err(corrupt("truncated LZVN opcode stream"));
        }
        let opc = payload[pos];
        let src_len = payload.len() - pos;

        // Classify according to the reference jump table.
        let kind = match opc {
            0x06 => 0u8,                        // eos
            0x0E | 0x16 => 1u8,                 // nop
            0xE0 => 2u8,                        // lrg_l
            0xE1..=0xEF => 3u8,                 // sml_l
            0xF0 => 4u8,                        // lrg_m
            0xF1..=0xFF => 5u8,                 // sml_m
            0xA0..=0xBF => 6u8,                 // med_d
            0x70..=0x7F | 0xD0..=0xDF => 255u8, // udef
            _ => match opc & 0x07 {
                0..=5 => 7u8, // sml_d
                7 => 8u8,     // lrg_d
                _ => {
                    if matches!(
                        opc,
                        0x3E | 0x46
                            | 0x4E
                            | 0x56
                            | 0x5E
                            | 0x66
                            | 0x6E
                            | 0x86
                            | 0x8E
                            | 0x96
                            | 0x9E
                            | 0xC6
                            | 0xCE
                    ) {
                        9u8 // pre_d
                    } else {
                        255u8
                    }
                }
            },
        };

        match kind {
            0 => {
                // eos: consumes 8 bytes total.
                if src_len < 8 {
                    return Err(corrupt("truncated LZVN eos"));
                }
                pos += 8;
                if pos != payload.len() || dst.len() != raw_len {
                    return Err(corrupt("LZVN block size mismatch"));
                }
                break;
            }
            1 => {
                if src_len <= 1 {
                    return Err(corrupt("truncated LZVN nop"));
                }
                pos += 1;
            }
            2 => {
                // lrg_l: E0 LL ... literal
                if src_len <= 2 {
                    return Err(corrupt("truncated LZVN lrg_l"));
                }
                let l = payload[pos + 1] as usize + 16;
                if src_len <= 2 + l || pos + 2 + l > payload.len() {
                    return Err(corrupt("truncated LZVN lrg_l literal"));
                }
                lzvn_copy_literal(&mut dst, &payload[pos + 2..pos + 2 + l], raw_len)?;
                pos += 2 + l;
            }
            3 => {
                // sml_l: E1..EF, literal length low nibble
                let l = (opc & 0x0F) as usize;
                if src_len <= 1 + l || pos + 1 + l > payload.len() {
                    return Err(corrupt("truncated LZVN sml_l"));
                }
                lzvn_copy_literal(&mut dst, &payload[pos + 1..pos + 1 + l], raw_len)?;
                pos += 1 + l;
            }
            4 => {
                // lrg_m
                if src_len <= 2 {
                    return Err(corrupt("truncated LZVN lrg_m"));
                }
                let m = payload[pos + 1] as usize + 16;
                pos += 2;
                lzvn_copy_match(&mut dst, d_prev, m, raw_len)?;
            }
            5 => {
                // sml_m
                if src_len <= 1 {
                    return Err(corrupt("truncated LZVN sml_m"));
                }
                let m = (opc & 0x0F) as usize;
                pos += 1;
                lzvn_copy_match(&mut dst, d_prev, m, raw_len)?;
            }
            6 => {
                // med_d: 101LLMMM DDDDDDMM DDDDDDDD LITERAL
                let opc_len = 3usize;
                let l = ((opc >> 3) & 3) as usize;
                if src_len <= opc_len + l {
                    return Err(corrupt("truncated LZVN med_d"));
                }
                let opc23 = u16::from_le_bytes([payload[pos + 1], payload[pos + 2]]);
                let m = ((((opc & 0x07) as u16) << 2) | (opc23 & 0x0003)) as usize + 3;
                let d = ((opc23 >> 2) & 0x3FFF) as usize;
                lzvn_copy_literal(
                    &mut dst,
                    &payload[pos + opc_len..pos + opc_len + l],
                    raw_len,
                )?;
                pos += opc_len + l;
                d_prev = d;
                lzvn_copy_match(&mut dst, d_prev, m, raw_len)?;
            }
            7 => {
                // sml_d: LLMMMDDD DDDDDDDD LITERAL
                let opc_len = 2usize;
                let l = ((opc >> 6) & 3) as usize;
                let m = (((opc >> 3) & 7) as usize) + 3;
                if src_len <= opc_len + l {
                    return Err(corrupt("truncated LZVN sml_d"));
                }
                let d = (((opc & 0x07) as usize) << 8) | payload[pos + 1] as usize;
                lzvn_copy_literal(
                    &mut dst,
                    &payload[pos + opc_len..pos + opc_len + l],
                    raw_len,
                )?;
                pos += opc_len + l;
                d_prev = d;
                lzvn_copy_match(&mut dst, d_prev, m, raw_len)?;
            }
            8 => {
                // lrg_d: LLMMM111 DDDDDDDD DDDDDDDD LITERAL
                let opc_len = 3usize;
                let l = ((opc >> 6) & 3) as usize;
                let m = (((opc >> 3) & 7) as usize) + 3;
                if src_len <= opc_len + l {
                    return Err(corrupt("truncated LZVN lrg_d"));
                }
                let d = u16::from_le_bytes([payload[pos + 1], payload[pos + 2]]) as usize;
                lzvn_copy_literal(
                    &mut dst,
                    &payload[pos + opc_len..pos + opc_len + l],
                    raw_len,
                )?;
                pos += opc_len + l;
                d_prev = d;
                lzvn_copy_match(&mut dst, d_prev, m, raw_len)?;
            }
            9 => {
                // pre_d: LLMMM110 LITERAL (reuse previous distance)
                let opc_len = 1usize;
                let l = ((opc >> 6) & 3) as usize;
                let m = (((opc >> 3) & 7) as usize) + 3;
                if src_len <= opc_len + l {
                    return Err(corrupt("truncated LZVN pre_d"));
                }
                lzvn_copy_literal(
                    &mut dst,
                    &payload[pos + opc_len..pos + opc_len + l],
                    raw_len,
                )?;
                pos += opc_len + l;
                lzvn_copy_match(&mut dst, d_prev, m, raw_len)?;
            }
            _ => return Err(corrupt("undefined LZVN opcode")),
        }
    }
    Ok(dst)
}

/// Decompress an LZFSE stream, failing if the output would exceed `max_out` bytes.
pub fn decompress(src: &[u8], max_out: usize) -> HyperResult<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    let mut pos = 0usize;
    let mut saw_end = false;

    while pos < src.len() {
        if pos + 4 > src.len() {
            return Err(corrupt("truncated block magic"));
        }
        let magic = load4(src, pos);
        if magic == NO_BLOCK_MAGIC {
            return Err(corrupt("invalid zero block magic"));
        }
        if magic == ENDOFSTREAM_MAGIC {
            pos += 4;
            saw_end = true;
            break;
        }
        match magic {
            UNCOMPRESSED_MAGIC => {
                if pos + 8 > src.len() {
                    return Err(corrupt("truncated uncompressed block header"));
                }
                let n_raw = load4(src, pos + 4) as usize;
                pos += 8;
                if pos + n_raw > src.len() {
                    return Err(corrupt("truncated uncompressed block"));
                }
                if out.len().saturating_add(n_raw) > max_out {
                    return Err(corrupt("output exceeds limit"));
                }
                out.extend_from_slice(&src[pos..pos + n_raw]);
                pos += n_raw;
            }
            COMPRESSEDLZVN_MAGIC => {
                if pos + 12 > src.len() {
                    return Err(corrupt("truncated LZVN block header"));
                }
                let n_raw = load4(src, pos + 4) as usize;
                let n_payload = load4(src, pos + 8) as usize;
                pos += 12;
                if pos + n_payload > src.len() {
                    return Err(corrupt("truncated LZVN block payload"));
                }
                if out.len().saturating_add(n_raw) > max_out {
                    return Err(corrupt("output exceeds limit"));
                }
                let block = lzvn_decode(&src[pos..pos + n_payload], n_raw)?;
                out.extend_from_slice(&block);
                pos += n_payload;
            }
            COMPRESSEDV1_MAGIC => {
                let (header, header_size) = parse_v1_header(src, pos)?;
                let payload_start = pos + header_size;
                if out.len().saturating_add(header.n_raw) > max_out {
                    return Err(corrupt("output exceeds limit"));
                }
                let block = decode_lzfse_block(src, &header, payload_start)?;
                out.extend_from_slice(&block);
                pos = payload_start + header.n_lit_payload + header.n_lmd_payload;
            }
            COMPRESSEDV2_MAGIC => {
                let (header, header_size) = parse_v2_header(src, pos)?;
                let payload_start = pos + header_size;
                if out.len().saturating_add(header.n_raw) > max_out {
                    return Err(corrupt("output exceeds limit"));
                }
                let block = decode_lzfse_block(src, &header, payload_start)?;
                out.extend_from_slice(&block);
                pos = payload_start + header.n_lit_payload + header.n_lmd_payload;
            }
            _ => return Err(corrupt("invalid block magic")),
        }
    }
    if !saw_end {
        // Some producers omit the trailing end marker after the final block.
        // Accept EOF when we are exactly at the end of input.
        if pos != src.len() {
            return Err(corrupt("unterminated LZFSE stream"));
        }
    }
    Ok(out)
}
