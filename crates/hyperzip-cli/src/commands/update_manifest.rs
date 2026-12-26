//! `hzip update-manifest` — build a release `update.json`.
//!
//! Used by the GitHub Actions release pipeline to author the update manifest
//! consumed by HyperZip's auto-updater.

use anyhow::{bail, Context, Result};
use hyperzip_core::updater::{build_update_asset, UpdateAsset, UpdatePayload};
use std::path::{Path, PathBuf};

fn infer_kind(path: &Path) -> &'static str {
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if name.ends_with(".msi") {
        "msi"
    } else if name.ends_with(".exe") {
        "exe"
    } else if name.ends_with(".zip") {
        "portable-zip"
    } else {
        "zip"
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run(
    version: String,
    notes: Option<String>,
    notes_file: Option<PathBuf>,
    channel: String,
    published_at: Option<String>,
    base_url: String,
    assets: Vec<PathBuf>,
    asset_kinds: Vec<String>,
    output: Option<PathBuf>,
) -> Result<()> {
    if assets.is_empty() {
        bail!("At least one --asset is required.");
    }

    let notes_text = if let Some(f) = notes_file {
        std::fs::read_to_string(&f)
            .with_context(|| format!("Failed to read notes file {}", f.display()))?
    } else {
        notes.unwrap_or_default()
    };

    let published = published_at.unwrap_or_else(|| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let (y, mo, d, h, mi, s) = civil_from_unix(now);
        format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
    });

    let ver = version.trim().trim_start_matches('v').to_string();
    let base = base_url.trim().trim_end_matches('/').to_string();

    let mut update_assets: Vec<UpdateAsset> = Vec::with_capacity(assets.len());
    for (i, path) in assets.iter().enumerate() {
        let kind = asset_kinds
            .get(i)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| infer_kind(path).to_string());
        let name = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let url = format!("{base}/{name}");
        let asset = build_update_asset(path, &kind, &url)
            .with_context(|| format!("Failed to add asset {}", path.display()))?;
        update_assets.push(asset);
    }

    let payload = UpdatePayload {
        version: ver,
        channel,
        notes: notes_text,
        published_at: published,
        assets: update_assets,
    };

    let out = output.unwrap_or_else(|| PathBuf::from("update.json"));
    let json = serde_json::to_string_pretty(&payload)?;
    let n_assets = payload.assets.len();
    let ver = payload.version.clone();
    std::fs::write(&out, json).with_context(|| format!("Failed to write {}", out.display()))?;
    eprintln!(
        "Wrote update manifest: {} ({} asset(s), version {})",
        out.display(),
        n_assets,
        ver
    );
    println!(
        "{}",
        serde_json::json!({
            "output": out.display().to_string(),
            "version": ver,
            "assets": payload.assets.iter().map(|a| &a.name).collect::<Vec<_>>(),
        })
    );
    Ok(())
}

/// Convert unix seconds to (year, month, day, hour, min, sec) in UTC.
/// Small Howard Hinnant-style civil-from-days algorithm, no chrono dependency.
fn civil_from_unix(secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (secs / 86_400) as i64;
    let rem = (secs % 86_400) as u32;
    let h = rem / 3600;
    let mi = (rem % 3600) / 60;
    let s = rem % 60;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d, h, mi, s)
}
