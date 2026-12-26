//! Background thumbnail decoding and a bounded texture cache for the grid view.
//!
//! Thumbnails are produced from the same in-memory archive reads used by the
//! instant preview (`HyperEngine::read_entry_bytes`), decoded/downscaled on a
//! small worker pool, and uploaded to egui textures on the UI thread. Only the
//! visible grid tiles request thumbnails; the cache keeps a bounded LRU set of
//! textures so browsing large image packs stays memory-safe.

use super::*;
use egui::{ColorImage, Context, TextureHandle, TextureOptions};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

/// Longest side of a cached grid thumbnail in pixels.
pub(crate) const THUMB_MAX_SIDE: u32 = 256;
/// Upper bound on source bytes read for a single thumbnail.
pub(crate) const MAX_THUMB_SOURCE_BYTES: usize = 64 * 1024 * 1024;
/// Refuse to decode images with more pixels than this (decompression-bomb guard).
const MAX_THUMB_SOURCE_PIXELS: u64 = 40_000_000;
/// Maximum number of thumbnails kept in the texture cache.
const MAX_CACHED_THUMBS: usize = 300;
/// Number of decode worker threads.
const THUMB_WORKERS: usize = 2;

/// Decoded RGBA thumbnail pixels waiting to be uploaded as a GPU texture.
#[derive(Debug)]
pub(crate) struct ThumbImage {
    pub(crate) size: [usize; 2],
    pub(crate) rgba: Vec<u8>,
}

/// Work item sent from the UI thread to a thumbnail worker.
pub(crate) struct ThumbRequest {
    pub(crate) generation: u64,
    pub(crate) tab_id: u64,
    pub(crate) entry_idx: usize,
    pub(crate) archive_path: PathBuf,
    pub(crate) entry: ArchiveEntry,
    pub(crate) encoding: EncodingChoice,
    pub(crate) password: Option<String>,
    pub(crate) use_vault: bool,
    pub(crate) ctx: Context,
}

/// True when `path` has an extension the built-in image decoders support.
pub(crate) fn is_grid_image_path(path: &str) -> bool {
    let ext = Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    matches!(
        ext.as_str(),
        "png" | "jpg" | "jpeg" | "jpe" | "jfif" | "webp" | "gif" | "bmp" | "ico" | "svg"
    )
}

/// Comic-book archives default to the thumbnail grid when opened in a new tab.
pub(crate) fn is_comic_archive_path(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .as_deref(),
        Some("cbz" | "cbr")
    )
}

/// Decode image bytes into a downscaled thumbnail with a longest side of at most `max_side`.
pub(crate) fn decode_thumbnail(
    raw: &[u8],
    path: &str,
    max_side: u32,
) -> Result<ThumbImage, String> {
    let max_side = max_side.max(16);
    let ext = Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    if ext == "svg" {
        let hinted = egui::SizeHint::Size(max_side, max_side);
        let color_img = egui_extras::image::load_svg_bytes_with_size(raw, Some(hinted))
            .map_err(|e| format!("SVG decode failed: {e}"))?;
        let [w, h] = color_img.size;
        if w == 0 || h == 0 {
            return Err("SVG rendered to an empty image".to_string());
        }
        let mut rgba = Vec::with_capacity(w.saturating_mul(h).saturating_mul(4));
        for p in &color_img.pixels {
            rgba.extend_from_slice(&p.to_srgba_unmultiplied());
        }
        return Ok(ThumbImage { size: [w, h], rgba });
    }

    // First pass: inspect dimensions without decoding pixels so huge / malicious
    // images are rejected before any large allocation.
    let probe = image::ImageReader::new(std::io::Cursor::new(raw))
        .with_guessed_format()
        .map_err(|e| format!("Image format detection failed: {e}"))?;
    let (w, h) = probe
        .into_dimensions()
        .map_err(|e| format!("Invalid image: {e}"))?;
    if w == 0 || h == 0 {
        return Err("Invalid image: zero dimensions".to_string());
    }
    if u64::from(w) * u64::from(h) > MAX_THUMB_SOURCE_PIXELS {
        return Err(format!("Image too large to preview ({w}×{h})"));
    }

    let img = image::ImageReader::new(std::io::Cursor::new(raw))
        .with_guessed_format()
        .map_err(|e| format!("Image format detection failed: {e}"))?
        .decode()
        .map_err(|e| format!("Image decode failed: {e}"))?;
    let img = if w > max_side || h > max_side {
        img.resize(max_side, max_side, image::imageops::FilterType::Triangle)
    } else {
        img
    };
    let rgba = img.to_rgba8();
    let (tw, th) = rgba.dimensions();
    Ok(ThumbImage {
        size: [tw as usize, th as usize],
        rgba: rgba.into_raw(),
    })
}

/// Spawn the bounded thumbnail worker pool. Workers ignore requests whose cache
/// generation is already stale (e.g. after switching archive / directory reset),
/// so fast scrolling never builds up a long tail of obsolete decodes.
pub(crate) fn spawn_thumbnail_workers(
    rx: Receiver<ThumbRequest>,
    result_tx: Sender<WorkerMsg>,
    generation: Arc<AtomicU64>,
) {
    for worker_idx in 0..THUMB_WORKERS {
        let rx = rx.clone();
        let result_tx = result_tx.clone();
        let generation = generation.clone();
        let spawn = std::thread::Builder::new()
            .name(format!("hyperzip-thumb-{worker_idx}"))
            .spawn(move || {
                while let Ok(req) = rx.recv() {
                    if generation.load(Ordering::Relaxed) != req.generation {
                        continue;
                    }
                    let result = (|| -> Result<ThumbImage, String> {
                        if req.entry.size > MAX_THUMB_SOURCE_BYTES as u64 {
                            return Err(format!(
                                "Image too large to preview ({} bytes)",
                                req.entry.size
                            ));
                        }
                        let raw = HyperEngine::read_entry_bytes(
                            &req.archive_path,
                            &req.entry,
                            req.encoding,
                            req.password.as_deref(),
                            req.use_vault,
                            MAX_THUMB_SOURCE_BYTES,
                        )
                        .map_err(|e| e.to_string())?;
                        if generation.load(Ordering::Relaxed) != req.generation {
                            return Err("stale".to_string());
                        }
                        decode_thumbnail(&raw, &req.entry.path, THUMB_MAX_SIDE)
                    })();
                    if generation.load(Ordering::Relaxed) != req.generation {
                        continue;
                    }
                    let _ = result_tx.send(WorkerMsg::ThumbLoaded {
                        gen: req.generation,
                        tab_id: req.tab_id,
                        entry_idx: req.entry_idx,
                        result,
                    });
                    req.ctx.request_repaint();
                }
            });
        if spawn.is_err() {
            // Thumbnail workers are best-effort: if a thread cannot be spawned the
            // grid simply keeps showing loading placeholders / file glyphs.
            break;
        }
    }
}

enum ThumbSlotState {
    Loading,
    Ready { texture: TextureHandle },
    Failed(String),
}

struct ThumbSlot {
    state: ThumbSlotState,
    last_used: u64,
}

/// What the grid tile should paint for one entry right now.
pub(crate) enum ThumbLookup {
    Loading,
    Ready(TextureHandle),
    Failed(String),
}

/// Bounded thumbnail texture cache shared across tabs.
pub(crate) struct ThumbnailCache {
    generation: Arc<AtomicU64>,
    slots: HashMap<(u64, usize), ThumbSlot>,
    tick: u64,
}

impl ThumbnailCache {
    pub(crate) fn new(generation: Arc<AtomicU64>) -> Self {
        Self {
            generation,
            slots: HashMap::new(),
            tick: 0,
        }
    }

    /// Advance the LRU clock; called once per rendered grid frame.
    pub(crate) fn begin_frame(&mut self) {
        self.tick = self.tick.wrapping_add(1);
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Relaxed)
    }

    /// Invalidate every cached thumbnail and cancel all in-flight worker requests.
    pub(crate) fn clear(&mut self) {
        self.generation.fetch_add(1, Ordering::Relaxed);
        self.slots.clear();
    }

    /// Look up a thumbnail slot without triggering work.
    pub(crate) fn lookup(&mut self, key: (u64, usize)) -> Option<ThumbLookup> {
        let tick = self.tick;
        let slot = self.slots.get_mut(&key)?;
        slot.last_used = tick;
        Some(match &slot.state {
            ThumbSlotState::Loading => ThumbLookup::Loading,
            ThumbSlotState::Ready { texture } => ThumbLookup::Ready(texture.clone()),
            ThumbSlotState::Failed(err) => ThumbLookup::Failed(err.clone()),
        })
    }

    /// Number of queued / in-flight decode requests (visible throttling).
    pub(crate) fn loading_count(&self) -> usize {
        self.slots
            .values()
            .filter(|slot| matches!(slot.state, ThumbSlotState::Loading))
            .count()
    }

    pub(crate) fn mark_loading(&mut self, key: (u64, usize)) {
        let tick = self.tick;
        self.slots.insert(
            key,
            ThumbSlot {
                state: ThumbSlotState::Loading,
                last_used: tick,
            },
        );
    }

    /// Apply a decode result coming from a worker. Results for an older cache
    /// generation are dropped.
    pub(crate) fn apply_result(
        &mut self,
        ctx: &Context,
        key: (u64, usize),
        generation: u64,
        result: Result<ThumbImage, String>,
    ) {
        if generation != self.generation() {
            return;
        }
        let tick = self.tick;
        let state = match result {
            Ok(img) if img.size[0] > 0 && img.size[1] > 0 => {
                let expected = img.size[0].saturating_mul(img.size[1]) * 4;
                if img.rgba.len() != expected {
                    ThumbSlotState::Failed("Thumbnail buffer size mismatch".to_string())
                } else {
                    let color_img =
                        ColorImage::from_rgba_unmultiplied([img.size[0], img.size[1]], &img.rgba);
                    let texture_name =
                        format!("hz_grid_thumb_{}_{}_{}_{}", generation, key.0, key.1, tick);
                    let texture = ctx.load_texture(texture_name, color_img, TextureOptions::LINEAR);
                    ThumbSlotState::Ready { texture }
                }
            }
            Ok(_) => ThumbSlotState::Failed("Empty thumbnail".to_string()),
            Err(err) => ThumbSlotState::Failed(err),
        };
        self.slots.insert(
            key,
            ThumbSlot {
                state,
                last_used: tick,
            },
        );
        self.evict();
    }

    fn evict(&mut self) {
        while self.slots.len() > MAX_CACHED_THUMBS {
            let victim = self
                .slots
                .iter()
                .filter(|(_, slot)| matches!(slot.state, ThumbSlotState::Ready { .. }))
                .min_by_key(|(_, slot)| slot.last_used)
                .map(|(key, _)| *key);
            match victim {
                Some(key) => {
                    self.slots.remove(&key);
                }
                None => break,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn png_bytes(w: u32, h: u32) -> Vec<u8> {
        let img = image::RgbaImage::from_fn(w, h, |x, y| {
            image::Rgba([(x % 256) as u8, (y % 256) as u8, 128, 255])
        });
        let mut out = std::io::Cursor::new(Vec::new());
        image::DynamicImage::ImageRgba8(img)
            .write_to(&mut out, image::ImageFormat::Png)
            .expect("encode png");
        out.into_inner()
    }

    #[test]
    fn detects_supported_image_extensions() {
        assert!(is_grid_image_path("pages/001.PNG"));
        assert!(is_grid_image_path("cover.jpeg"));
        assert!(is_grid_image_path("wallpaper.webp"));
        assert!(is_grid_image_path("icon.svg"));
        assert!(is_grid_image_path("scan.JFIF"));
        assert!(!is_grid_image_path("readme.txt"));
        assert!(!is_grid_image_path("no_extension"));
        assert!(!is_grid_image_path("archive.zip"));
    }

    #[test]
    fn comic_archives_default_to_grid() {
        assert!(is_comic_archive_path(Path::new("vol01.cbz")));
        assert!(is_comic_archive_path(Path::new("Vol 2.CBR")));
        assert!(!is_comic_archive_path(Path::new("photos.zip")));
    }

    #[test]
    fn decodes_and_downscales_thumbnail() {
        let raw = png_bytes(512, 256);
        let thumb = decode_thumbnail(&raw, "page.png", 256).expect("decode");
        assert_eq!(thumb.size, [256, 128]);
        assert_eq!(thumb.rgba.len(), 256 * 128 * 4);
    }

    #[test]
    fn keeps_small_images_at_original_size() {
        let raw = png_bytes(64, 48);
        let thumb = decode_thumbnail(&raw, "small.png", 256).expect("decode");
        assert_eq!(thumb.size, [64, 48]);
    }

    #[test]
    fn rejects_invalid_image_bytes() {
        assert!(decode_thumbnail(b"not an image", "fake.png", 256).is_err());
        assert!(decode_thumbnail(&[], "empty.jpg", 256).is_err());
    }
}
