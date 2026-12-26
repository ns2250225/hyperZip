use crate::types::{ProgressCallback, ProgressEvent};
use std::time::Instant;

#[cfg(all(windows, feature = "par2-gpu"))]
use super::gf::{fill_factor_table, GfTables, FACTOR_TABLE_U32S};

#[cfg(all(windows, feature = "par2-gpu", not(test)))]
pub(super) const GPU_MIN_WORK: u128 = 32_000_000;
#[cfg(all(windows, feature = "par2-gpu", test))]
pub(super) const GPU_MIN_WORK: u128 = 8_000_000;
#[cfg(all(windows, feature = "par2-gpu", not(test)))]
pub(super) const GPU_MIN_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
#[cfg(all(windows, feature = "par2-gpu", test))]
pub(super) const GPU_MIN_TOTAL_BYTES: u64 = 1;
#[cfg(all(windows, feature = "par2-gpu", not(test)))]
pub(super) const GPU_MIN_RECOVERY_BLOCKS: usize = 32;
#[cfg(all(windows, feature = "par2-gpu", test))]
pub(super) const GPU_MIN_RECOVERY_BLOCKS: usize = 1;

/// Shared progress reporter for PAR2 stages with consistent speed and percent calculation.
pub(super) struct Par2Progress<'a> {
    cb: Option<&'a ProgressCallback>,
    stage: &'static str,
    total_entries: usize,
    total_bytes: u64,
    phase_start: Instant,
}

impl<'a> Par2Progress<'a> {
    pub(super) fn new(
        cb: Option<&'a ProgressCallback>,
        stage: &'static str,
        total_entries: usize,
        total_bytes: u64,
    ) -> Self {
        Self {
            cb,
            stage,
            total_entries,
            total_bytes,
            phase_start: Instant::now(),
        }
    }

    pub(super) fn emit(
        &self,
        current_item: String,
        processed_entries: usize,
        processed_bytes: u64,
    ) {
        let Some(cb) = self.cb else { return };
        let elapsed = self.phase_start.elapsed().as_secs_f64();
        let speed = if elapsed > 0.05 {
            processed_bytes as f64 / elapsed
        } else {
            0.0
        };
        let percent = if self.total_entries > 0 {
            (processed_entries as f32 / self.total_entries as f32 * 100.0).min(100.0)
        } else {
            0.0
        };
        cb(ProgressEvent {
            stage: self.stage.to_string(),
            current_item,
            processed_entries,
            total_entries: self.total_entries,
            processed_bytes,
            total_bytes: self.total_bytes,
            speed_bytes_per_sec: speed,
            percent,
            current_volume: 0,
            total_volumes: 0,
        });
    }
}

/// Shared eligibility gate for D3D12 PAR2 compute acceleration.
#[cfg(all(windows, feature = "par2-gpu"))]
pub(super) fn gpu_eligible(
    total_bytes: u64,
    out_rows: usize,
    present_slices: usize,
    slice_size: u64,
    gpu_preference: &str,
) -> bool {
    if gpu_preference.trim().eq_ignore_ascii_case("cpu") {
        return false;
    }
    if out_rows == 0 || out_rows < GPU_MIN_RECOVERY_BLOCKS {
        return false;
    }
    if total_bytes < GPU_MIN_TOTAL_BYTES {
        return false;
    }
    let work = present_slices as u128 * out_rows as u128 * (slice_size / 2) as u128;
    work >= GPU_MIN_WORK
}

/// Format a GPU-annotated PAR2 progress label while preserving the `(GPU)` marker.
#[cfg(all(windows, feature = "par2-gpu"))]
pub(super) fn format_gpu_suffix(adapter_name: &str) -> String {
    if adapter_name.is_empty() {
        " (GPU)".to_string()
    } else {
        format!(" (GPU) {adapter_name}")
    }
}

/// Append one 4-bit split factor table for `factor` into `tables`.
#[cfg(all(windows, feature = "par2-gpu"))]
#[inline]
pub(super) fn append_factor_table(
    factor: u16,
    t: &GfTables,
    tmp: &mut [u32; FACTOR_TABLE_U32S],
    tables: &mut Vec<u32>,
) {
    fill_factor_table(factor, t, tmp);
    tables.extend_from_slice(tmp);
}
