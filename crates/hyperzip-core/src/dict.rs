//! Zstd custom dictionary support for many similar small files (JSON / logs / code / assets).
//!
//! Workflow:
//! 1. **Auto sampling**: deterministically pick small compressible input files, read a bounded
//!    head of each file, and skip obviously incompressible media/archives.
//! 2. **Training**: call Zstd's `ZDICT_trainFromBuffer` via [`zstd::dict::from_continuous`].
//! 3. **Self-contained storage**: embed the trained dictionary inside a standard Zstd
//!    *skippable frame* (`0x184D2A5C`) at the very start of the `.zst` / `.tar.zst` stream.
//!    Skippable frames are part of the Zstd specification (RFC 8878), so they do not break
//!    framing; HyperZip's reader extracts the dictionary before invoking the Zstd decoder,
//!    so extraction requires no extra flags. Third-party decoders would need the embedded
//!    dictionary payload fed via their Zstd dictionary API.
//!
//! The embedded dictionary payload format:
//! `"HZIPDICT" (8 bytes) | version u8 (=1) | dict_len u32 LE | dict bytes`

use crate::error::{HyperError, HyperResult};
use crate::smart::{should_smart_store, InputFile};
use crate::types::CancelToken;
use std::fs::File;
use std::io::{self, BufRead, Read, Write};
use std::path::Path;

/// Maximum dictionary size accepted by Zstd (`ZDICT_DICTSIZE_MAX`).
pub const ZSTD_DICT_MAX_BYTES: usize = 112_640;
/// Default trained dictionary size (110 KiB, the Zstd maximum).
pub const DEFAULT_ZSTD_DICT_BYTES: usize = 110 * 1024;
/// Minimum dictionary size we attempt to train.
pub const ZSTD_DICT_MIN_BYTES: usize = 1024;

/// Skippable frame magic used to carry the embedded dictionary (range 0x184D2A50..=0x184D2A5F).
pub const DICT_SKIPPABLE_MAGIC: u32 = 0x184D_2A5C;
const SKIPPABLE_MAGIC_MASK: u32 = 0xFFFF_FFF0;
const SKIPPABLE_MAGIC_BASE: u32 = 0x184D_2A50;
const PAYLOAD_MAGIC: &[u8; 8] = b"HZIPDICT";
const PAYLOAD_VERSION: u8 = 1;
/// Payload header: 8-byte magic + 1-byte version + 4-byte LE dictionary length.
const PAYLOAD_HEADER_LEN: usize = 8 + 1 + 4;
/// Sanity cap for a skippable dictionary frame read from disk (16 MiB).
const MAX_READ_DICT_BYTES: usize = 16 * 1024 * 1024;

/// Per-file sample head cap (32 KiB) — enough to capture JSON/log/code patterns.
const SAMPLE_PER_FILE: usize = 32 * 1024;
/// Inputs larger than this are not used as dictionary samples (dictionary targets small files).
const SAMPLE_FILE_MAX_SIZE: u64 = 2 * 1024 * 1024;
/// Upper bound on sampled files per archive creation.
const MAX_SAMPLES: usize = 4096;
/// Upper bound on total sample corpus fed to the trainer.
const MAX_SAMPLE_BYTES: usize = 16 * 1024 * 1024;
/// Minimum sample data required relative to dictionary size (Zstd recommends ~100x).
const MIN_SAMPLE_MULTIPLIER: usize = 4;

/// Train a Zstd dictionary from auto-sampled input files.
///
/// Returns `Ok(None)` when there is not enough suitable sample data (for example a single
/// large binary file), in which case callers should simply write a normal Zstd stream.
pub fn train_dictionary(
    files: &[InputFile],
    max_dict_bytes: usize,
    cancel: &CancelToken,
) -> HyperResult<Option<Vec<u8>>> {
    let max_dict = max_dict_bytes.clamp(ZSTD_DICT_MIN_BYTES, ZSTD_DICT_MAX_BYTES);

    // 1. Candidate selection: small regular files that are not pre-compressed media/archives.
    let mut candidates: Vec<&InputFile> = files
        .iter()
        .filter(|f| {
            !f.is_dir
                && f.size > 0
                && f.size <= SAMPLE_FILE_MAX_SIZE
                && !should_smart_store(&f.disk_path, None)
        })
        .collect();
    if candidates.len() < 4 {
        return Ok(None);
    }
    // Deterministic ordering so archives are reproducible across runs/platforms.
    candidates.sort_by(|a, b| a.archive_path.cmp(&b.archive_path));

    // Evenly sub-sample when there are more candidates than the sample cap.
    let chosen: Vec<&InputFile> = if candidates.len() > MAX_SAMPLES {
        (0..MAX_SAMPLES)
            .map(|i| candidates[i * candidates.len() / MAX_SAMPLES])
            .collect()
    } else {
        candidates
    };

    let want_dict = max_dict;
    let mut joined: Vec<u8> = Vec::with_capacity(want_dict.saturating_mul(8).min(MAX_SAMPLE_BYTES));
    let mut sizes: Vec<usize> = Vec::with_capacity(chosen.len());

    for (idx, f) in chosen.iter().enumerate() {
        if idx % 16 == 0 {
            // Throttle cancellation polling while scanning large corpora.
            cancel.check()?;
        }
        if joined.len() >= MAX_SAMPLE_BYTES {
            break;
        }
        let read_cap = (f.size as usize).min(SAMPLE_PER_FILE);
        if read_cap < 32 {
            continue;
        }
        let mut head = vec![0u8; read_cap];
        let Ok(mut file) = File::open(&f.disk_path) else {
            continue;
        };
        let mut filled = 0usize;
        while filled < read_cap {
            match file.read(&mut head[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        head.truncate(filled);
        if head.len() < 32 {
            continue;
        }
        // Skip high-entropy / magic-compressed samples so the trainer focuses on structured data.
        if should_smart_store(&f.disk_path, Some(&head)) {
            continue;
        }
        let room = MAX_SAMPLE_BYTES.saturating_sub(joined.len());
        let take = head.len().min(room);
        if take < 32 {
            break;
        }
        joined.extend_from_slice(&head[..take]);
        sizes.push(take);
    }

    if sizes.len() < 4 || joined.len() < 1024 {
        return Ok(None);
    }

    // Adapt the dictionary size to the available sample corpus: Zstd needs roughly
    // 4x as much training data as the dictionary it produces; `max_size` is only an upper
    // bound, so shrinking it here keeps training reliable for small corpora.
    let effective_max = want_dict
        .min(joined.len() / MIN_SAMPLE_MULTIPLIER)
        .clamp(256, ZSTD_DICT_MAX_BYTES);

    // 2. Train via Zstd's ZDICT builder (single-threaded, bounded by MAX_SAMPLE_BYTES).
    let dict = match zstd::dict::from_continuous(&joined, &sizes, effective_max) {
        Ok(d) if d.len() >= 256 => d,
        Ok(_) => return Ok(None),
        Err(_) => return Ok(None),
    };
    Ok(Some(dict))
}

/// Serialize the embedded-dictionary skippable frame.
pub fn encode_dict_frame(dict: &[u8]) -> Vec<u8> {
    let payload_len = PAYLOAD_HEADER_LEN + dict.len();
    let mut out = Vec::with_capacity(8 + payload_len);
    out.extend_from_slice(&DICT_SKIPPABLE_MAGIC.to_le_bytes());
    out.extend_from_slice(&(payload_len as u32).to_le_bytes());
    out.extend_from_slice(PAYLOAD_MAGIC);
    out.push(PAYLOAD_VERSION);
    out.extend_from_slice(&(dict.len() as u32).to_le_bytes());
    out.extend_from_slice(dict);
    out
}

/// Write the embedded-dictionary skippable frame to `w`.
pub fn write_dict_frame<W: Write>(w: &mut W, dict: &[u8]) -> io::Result<()> {
    let frame = encode_dict_frame(dict);
    w.write_all(&frame)
}

/// Reader wrapper that replays a small already-consumed prefix before delegating to `inner`.
pub struct PrefixedReader<R> {
    prefix: Vec<u8>,
    pos: usize,
    inner: R,
}

impl<R> PrefixedReader<R> {
    fn new(prefix: Vec<u8>, inner: R) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<R: Read> Read for PrefixedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos < self.prefix.len() {
            let n = (self.prefix.len() - self.pos).min(buf.len());
            buf[..n].copy_from_slice(&self.prefix[self.pos..self.pos + n]);
            self.pos += n;
            return Ok(n);
        }
        self.inner.read(buf)
    }
}

impl<R: BufRead> BufRead for PrefixedReader<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.pos < self.prefix.len() {
            Ok(&self.prefix[self.pos..])
        } else {
            self.inner.fill_buf()
        }
    }

    fn consume(&mut self, amt: usize) {
        if self.pos < self.prefix.len() {
            self.pos = (self.pos + amt).min(self.prefix.len());
        } else {
            self.inner.consume(amt);
        }
    }
}

fn read_up_to<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match r.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

/// Peek the stream prefix, strip any leading skippable frames, and return
/// `(embedded_dictionary, reader positioned at the first Zstd frame)`.
///
/// Non-dictionary skippable frames are discarded transparently (standard Zstd behavior).
/// Any bytes that are not part of a skippable frame are replayed via [`PrefixedReader`].
pub fn read_embedded_dict<R: BufRead>(
    mut reader: R,
) -> HyperResult<(Option<Vec<u8>>, PrefixedReader<R>)> {
    let mut dict: Option<Vec<u8>> = None;

    loop {
        let mut header = [0u8; 8];
        let got = read_up_to(&mut reader, &mut header)?;
        if got < 8 {
            let prefix = header[..got].to_vec();
            return Ok((dict, PrefixedReader::new(prefix, reader)));
        }
        let magic = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
        let is_skippable = (magic & SKIPPABLE_MAGIC_MASK) == SKIPPABLE_MAGIC_BASE;
        if !is_skippable {
            return Ok((dict, PrefixedReader::new(header.to_vec(), reader)));
        }
        let payload_len = u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as usize;
        if payload_len > MAX_READ_DICT_BYTES {
            // Not something we wrote; replay and let the Zstd decoder decide.
            return Ok((dict, PrefixedReader::new(header.to_vec(), reader)));
        }
        let mut payload = vec![0u8; payload_len];
        let payload_got = read_up_to(&mut reader, &mut payload)?;
        if payload_got < payload_len {
            // Truncated skippable frame: replay what's left of the header only; malformed stream
            // will surface as a codec error downstream.
            return Ok((dict, PrefixedReader::new(header.to_vec(), reader)));
        }
        if magic == DICT_SKIPPABLE_MAGIC
            && payload.len() >= PAYLOAD_HEADER_LEN
            && &payload[..8] == PAYLOAD_MAGIC
            && payload[8] == PAYLOAD_VERSION
        {
            let dict_len =
                u32::from_le_bytes([payload[9], payload[10], payload[11], payload[12]]) as usize;
            if PAYLOAD_HEADER_LEN + dict_len == payload.len() && dict.is_none() {
                dict = Some(payload[PAYLOAD_HEADER_LEN..].to_vec());
            }
        }
        // Continue scanning for further skippable frames (the zstd frame follows).
    }
}

/// Read only the embedded dictionary from a `.zst` / `.tar.zst` file, if present.
pub fn embedded_dict_from_file(path: &Path) -> HyperResult<Option<Vec<u8>>> {
    let file = File::open(path)?;
    let buf = io::BufReader::new(file);
    let (dict, _reader) = read_embedded_dict(buf)?;
    Ok(dict)
}

/// Whether a `.zst` / `.tar.zst` archive carries an embedded HyperZip Zstd dictionary.
pub fn has_embedded_dict(path: &Path) -> bool {
    matches!(embedded_dict_from_file(path), Ok(Some(_)))
}

/// Parse an embedded dictionary out of a raw prefix (used by tests and diagnostics).
pub fn parse_dict_frame_prefix(data: &[u8]) -> Option<Vec<u8>> {
    let mut cursor = io::BufReader::new(data);
    match read_embedded_dict(&mut cursor) {
        Ok((dict, _)) => dict,
        Err(_) => None,
    }
}

/// Map a dictionary error into the codec error variant for callers.
pub fn dict_err(context: &str, e: impl std::fmt::Display) -> HyperError {
    HyperError::Codec(format!("{context}: {e}"))
}
