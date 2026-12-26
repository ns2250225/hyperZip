//! Auto-update & update-check module.
//!
//! Flow:
//! 1. Fetch the update manifest JSON (`update.json`) over HTTPS (WinHTTP).
//! 2. Compare the manifest version with the running version and pick the best
//!    asset for the current installation kind (portable vs installed).
//! 3. Download the asset with progress reporting and verify its size / SHA-256
//!    when present in the manifest.
//! 4. Replace the running executable in place (portable & per-user installed copies),
//!    or launch `msiexec` for `.msi` assets.

use crate::config::{is_portable_mode, HyperConfig};
use crate::error::{HyperError, HyperResult};
use crate::hash::{compute_file_hash, HashAlgorithm};
use crate::types::CancelToken;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Default update manifest URL (published alongside every GitHub release).
pub const DEFAULT_UPDATE_MANIFEST_URL: &str =
    "https://github.com/ns2250225/hyperZip/releases/latest/download/update.json";

const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
const MAX_DOWNLOAD_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MANIFEST_TIMEOUT_SECS: u32 = 30;

/// Installation flavour, used to pick a compatible update asset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallKind {
    Portable,
    Installed,
}

impl InstallKind {
    pub fn detect() -> Self {
        if is_portable_mode() {
            InstallKind::Portable
        } else {
            InstallKind::Installed
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            InstallKind::Portable => "portable",
            InstallKind::Installed => "installed",
        }
    }
}

/// Resolve the effective manifest URL from config (empty = built-in GitHub release manifest).
pub fn manifest_url_for_config(cfg: &HyperConfig) -> String {
    let configured = cfg.update_manifest_url.trim();
    if configured.is_empty() {
        DEFAULT_UPDATE_MANIFEST_URL.to_string()
    } else {
        configured.to_string()
    }
}

/// Update manifest payload (`update.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdatePayload {
    pub version: String,
    #[serde(default)]
    pub channel: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub published_at: String,
    #[serde(default)]
    pub assets: Vec<UpdateAsset>,
}

/// One downloadable update artifact.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateAsset {
    pub name: String,
    /// `exe` | `portable-zip` | `zip` | `msi`
    #[serde(default)]
    pub kind: String,
    /// Target CPU architecture of the asset (`x64` | `arm64` | `x86`).
    /// Empty means "architecture agnostic"; assets with a matching architecture
    /// are preferred over generic ones.
    #[serde(default)]
    pub arch: String,
    pub url: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub sha256: String,
}

/// Result of checking the update manifest.
#[derive(Debug, Clone)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub available: bool,
    pub channel: String,
    pub notes: String,
    pub published_at: String,
    pub asset: Option<UpdateAsset>,
    pub install_kind: InstallKind,
    pub reason: Option<String>,
    pub manifest_url: String,
}

/// A downloaded (and size/SHA-256 checked) update artifact on disk.
#[derive(Debug, Clone)]
pub struct VerifiedDownload {
    pub path: PathBuf,
    pub asset: UpdateAsset,
}

/// Outcome of applying a verified download in place.
#[derive(Debug, Clone)]
pub struct ApplyOutcome {
    pub replaced_exe: Option<PathBuf>,
    pub installer_started: bool,
    pub message: String,
}

/// Lightweight semantic version comparison (numeric core + optional prerelease).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppVersion {
    core: Vec<u64>,
    pre: Option<String>,
}

impl AppVersion {
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw
            .trim()
            .trim_start_matches(['v', 'V'])
            .split(['+', '-'])
            .next()?
            .trim();
        if s.is_empty() {
            return None;
        }
        let mut core = Vec::new();
        for part in s.split('.') {
            core.push(part.trim().parse::<u64>().ok()?);
        }
        let pre = raw
            .trim()
            .trim_start_matches(['v', 'V'])
            .split_once('-')
            .map(|(_, rest)| rest.split('+').next().unwrap_or(rest).trim().to_string())
            .filter(|p| !p.is_empty());
        Some(Self { core, pre })
    }

    fn cmp_version(&self, other: &Self) -> std::cmp::Ordering {
        let len = self.core.len().max(other.core.len()).max(3);
        for i in 0..len {
            let a = self.core.get(i).copied().unwrap_or(0);
            let b = other.core.get(i).copied().unwrap_or(0);
            match a.cmp(&b) {
                std::cmp::Ordering::Equal => continue,
                ord => return ord,
            }
        }
        match (&self.pre, &other.pre) {
            (None, None) => std::cmp::Ordering::Equal,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (Some(_), None) => std::cmp::Ordering::Less,
            (Some(a), Some(b)) => cmp_prerelease(a, b),
        }
    }
}

fn cmp_prerelease(a: &str, b: &str) -> std::cmp::Ordering {
    let mut ai = a.split('.');
    let mut bi = b.split('.');
    loop {
        match (ai.next(), bi.next()) {
            (None, None) => return std::cmp::Ordering::Equal,
            (None, Some(_)) => return std::cmp::Ordering::Less,
            (Some(_), None) => return std::cmp::Ordering::Greater,
            (Some(x), Some(y)) => {
                let ord = match (x.parse::<u64>(), y.parse::<u64>()) {
                    (Ok(nx), Ok(ny)) => nx.cmp(&ny),
                    (Ok(_), Err(_)) => std::cmp::Ordering::Less,
                    (Err(_), Ok(_)) => std::cmp::Ordering::Greater,
                    (Err(_), Err(_)) => x.cmp(y),
                };
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

/// True when `candidate` is strictly newer than `current`.
pub fn is_newer_version(candidate: &str, current: &str) -> bool {
    match (AppVersion::parse(candidate), AppVersion::parse(current)) {
        (Some(c), Some(cur)) => c.cmp_version(&cur) == std::cmp::Ordering::Greater,
        _ => false,
    }
}

/// Fetch the manifest and compare versions.
pub fn check_for_update(
    manifest_url: &str,
    channel: &str,
    current_version: &str,
    cancel: Option<&CancelToken>,
) -> HyperResult<UpdateCheckResult> {
    let url = if manifest_url.trim().is_empty() {
        DEFAULT_UPDATE_MANIFEST_URL
    } else {
        manifest_url.trim()
    };
    let raw = fetch_text(url, MAX_MANIFEST_BYTES, cancel)?;
    let payload: UpdatePayload = serde_json::from_str(&raw)
        .map_err(|e| HyperError::InvalidArgument(format!("更新清单格式错误：{e}")))?;
    if payload.version.trim().is_empty() {
        return Err(HyperError::InvalidArgument(
            "更新清单缺少 version 字段".into(),
        ));
    }

    let want_channel = channel.trim();
    let manifest_channel = payload.channel.trim();
    let channel_ok = want_channel.is_empty()
        || manifest_channel.is_empty()
        || want_channel.eq_ignore_ascii_case(manifest_channel);

    let newer = is_newer_version(&payload.version, current_version);
    let install_kind = InstallKind::detect();
    let available = newer && channel_ok;
    let asset = if available {
        select_asset(&payload.assets, install_kind).cloned()
    } else {
        None
    };
    let reason = if !channel_ok {
        Some(format!(
            "清单渠道为 {}，当前渠道为 {}",
            manifest_channel, want_channel
        ))
    } else if !newer {
        None
    } else if asset.is_none() {
        Some("清单中没有适配当前安装方式的更新包".to_string())
    } else {
        None
    };

    Ok(UpdateCheckResult {
        current_version: current_version.to_string(),
        latest_version: payload.version,
        available,
        channel: if manifest_channel.is_empty() {
            want_channel.to_string()
        } else {
            manifest_channel.to_string()
        },
        notes: payload.notes,
        published_at: payload.published_at,
        asset,
        install_kind,
        reason,
        manifest_url: url.to_string(),
    })
}

/// Pick the best in-place-replaceable asset for the installation kind.
/// - `Portable`: portable `.zip` (updates all sibling binaries) > raw `.exe` > `.msi`.
/// - `Installed`: `.msi` > raw `.exe` > portable `.zip`.
pub fn select_asset(assets: &[UpdateAsset], kind: InstallKind) -> Option<&UpdateAsset> {
    // Prefer an asset built for the current CPU architecture (e.g. the ARM64
    // build on a Snapdragon X device) over a generic / x64 one.
    let current_arch = match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        "x86" => "x86",
        other => other,
    };
    fn arch_score(asset: &UpdateAsset, current_arch: &str) -> i16 {
        let a = asset.arch.trim().to_ascii_lowercase();
        if a.is_empty() {
            0
        } else if a == current_arch {
            100
        } else {
            -100
        }
    }
    fn score(asset: &UpdateAsset, install_kind: InstallKind) -> Option<u8> {
        let kind = asset.kind.trim().to_ascii_lowercase();
        let name = asset.name.to_ascii_lowercase();
        let zip = name.ends_with(".zip") || kind == "zip" || kind == "portable-zip";
        let msi = name.ends_with(".msi") || kind == "msi";
        let exe = name.ends_with(".exe") || kind == "exe" || kind == "portable-exe";
        let installer = kind == "installer"
            || kind == "setup"
            || name.contains("setup")
            || name.contains("installer");
        match install_kind {
            InstallKind::Portable => {
                if zip {
                    Some(100)
                } else if exe && !installer {
                    Some(90)
                } else if msi {
                    Some(60)
                } else {
                    None
                }
            }
            InstallKind::Installed => {
                if msi {
                    Some(100)
                } else if exe && !installer {
                    Some(80)
                } else if zip {
                    Some(60)
                } else {
                    None
                }
            }
        }
    }
    assets
        .iter()
        .filter_map(|a| score(a, kind).map(|s| (s, a)))
        .max_by_key(|(s, a)| (*s, arch_score(a, current_arch)))
        .map(|(_, a)| a)
}

/// Download an update asset, verify size / SHA-256 when specified, and leave
/// the file in `dest_dir`.
pub fn download_and_verify(
    asset: &UpdateAsset,
    dest_dir: &Path,
    progress: &mut dyn FnMut(u64, u64),
    cancel: Option<&CancelToken>,
) -> HyperResult<VerifiedDownload> {
    fs::create_dir_all(dest_dir)?;
    let file_name = Path::new(&asset.name)
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("hyperzip-update.bin")
        .to_string();
    let part_path = dest_dir.join(format!("{file_name}.part"));
    let final_path = dest_dir.join(&file_name);
    let _ = fs::remove_file(&part_path);
    let _ = fs::remove_file(&final_path);

    let mut file = File::create(&part_path)?;
    let mut written = 0u64;
    let mut last_emit = Instant::now();
    let dl_res: HyperResult<()> = {
        let mut on_chunk = |chunk: &[u8]| -> HyperResult<()> {
            if cancel.map(|c| c.is_cancelled()).unwrap_or(false) {
                return Err(HyperError::Cancelled);
            }
            written += chunk.len() as u64;
            if written > MAX_DOWNLOAD_BYTES {
                return Err(HyperError::InvalidArgument(
                    "更新包超过允许的最大体积".to_string(),
                ));
            }
            file.write_all(chunk)?;
            Ok(())
        };
        let mut on_progress = |done: u64, content_len: u64| {
            let total = if content_len > 0 {
                content_len.max(asset.size)
            } else {
                asset.size
            };
            if last_emit.elapsed() >= Duration::from_millis(80)
                || (total > 0 && done >= total)
                || done == 0
            {
                progress(done, total);
                last_emit = Instant::now();
            }
        };
        http_get(
            &asset.url,
            MAX_DOWNLOAD_BYTES,
            cancel,
            &mut on_chunk,
            &mut on_progress,
        )
    };
    drop(file);

    if let Err(e) = dl_res {
        let _ = fs::remove_file(&part_path);
        return Err(e);
    }
    if let Err(e) = finalize_download(&part_path, asset, cancel, written) {
        let _ = fs::remove_file(&part_path);
        return Err(e);
    }

    if let Some(c) = cancel {
        if c.is_cancelled() {
            let _ = fs::remove_file(&part_path);
            return Err(HyperError::Cancelled);
        }
    }
    fs::rename(&part_path, &final_path).map_err(|e| {
        let _ = fs::remove_file(&part_path);
        HyperError::Io(e)
    })?;

    Ok(VerifiedDownload {
        path: final_path,
        asset: asset.clone(),
    })
}

fn dump_file(file: &mut File) -> HyperResult<()> {
    file.flush()?;
    file.sync_all()?;
    Ok(())
}

fn finalize_download(
    part_path: &Path,
    asset: &UpdateAsset,
    cancel: Option<&CancelToken>,
    written: u64,
) -> HyperResult<()> {
    // Re-open the completed part file to flush and verify its contents.
    {
        let mut f = File::options().write(true).open(part_path)?;
        dump_file(&mut f)?;
    }
    if let Some(c) = cancel {
        if c.is_cancelled() {
            return Err(HyperError::Cancelled);
        }
    }
    if asset.size > 0 && written != asset.size {
        return Err(HyperError::InvalidArgument(format!(
            "更新包大小不匹配：期望 {} 字节，实际 {} 字节",
            asset.size, written
        )));
    }
    if !asset.sha256.trim().is_empty() {
        let actual = compute_file_hash(part_path, HashAlgorithm::Sha256, cancel)?;
        if !actual.eq_ignore_ascii_case(asset.sha256.trim()) {
            return Err(HyperError::InvalidArgument(format!(
                "更新包 SHA-256 不匹配：期望 {}，实际 {}",
                asset.sha256, actual
            )));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Update manifest authoring (used by the release pipeline)
// ---------------------------------------------------------------------------

/// Infer the CPU architecture of a release asset from its file name.
fn detect_asset_arch(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    for tag in ["arm64", "aarch64", "x64", "x86_64", "win32", "x86"] {
        if lower.contains(tag) {
            return match tag {
                "aarch64" => "arm64".to_string(),
                "x86_64" => "x64".to_string(),
                "win32" | "x86" => "x86".to_string(),
                other => other.to_string(),
            };
        }
    }
    String::new()
}

/// Compute size + SHA-256 metadata for one release asset.
pub fn build_update_asset(path: &Path, kind: &str, url: &str) -> HyperResult<UpdateAsset> {
    let meta = fs::metadata(path).map_err(|e| {
        HyperError::InvalidArgument(format!("Asset not found: {} ({e})", path.display()))
    })?;
    let sha256 = crate::hash::compute_file_hash(path, crate::hash::HashAlgorithm::Sha256, None)?;
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let arch = detect_asset_arch(&name);
    Ok(UpdateAsset {
        name,
        kind: kind.to_string(),
        arch,
        url: url.to_string(),
        size: meta.len(),
        sha256,
    })
}

/// Apply a verified download in place: replace the running executable, or launch
/// the MSI installer. In-place replacement works for portable copies AND per-user
/// installed copies (the executable is renamed aside while running, then replaced).
pub fn apply_update(download: &VerifiedDownload, exe_path: &Path) -> HyperResult<ApplyOutcome> {
    if !download.path.is_file() {
        return Err(HyperError::InvalidArgument(format!(
            "更新包不存在：{}",
            download.path.display()
        )));
    }
    let kind = download.asset.kind.trim().to_ascii_lowercase();
    let name = download.asset.name.to_ascii_lowercase();
    let is_msi = name.ends_with(".msi") || kind == "msi";
    if is_msi {
        let mut cmd = std::process::Command::new("msiexec.exe");
        cmd.arg("/i")
            .arg(&download.path)
            .arg("/passive")
            .arg("/norestart");
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        cmd.spawn()
            .map_err(|e| HyperError::InvalidArgument(format!("启动 MSI 安装程序失败：{e}")))?;
        return Ok(ApplyOutcome {
            replaced_exe: None,
            installer_started: true,
            message: "MSI 安装程序已启动，请按提示完成安装后重新打开 HyperZip。".to_string(),
        });
    }

    let is_zip = name.ends_with(".zip") || kind == "zip" || kind == "portable-zip";
    if is_zip {
        apply_portable_zip_update(&download.path, exe_path)?;
    } else {
        replace_running_executable(exe_path, &download.path)?;
    }
    Ok(ApplyOutcome {
        replaced_exe: Some(exe_path.to_path_buf()),
        installer_started: false,
        message: "新版本已原地替换，重启 HyperZip 后生效。".to_string(),
    })
}

/// Extract the main GUI executable and known sibling binaries (`hzip.exe`,
/// `hyperzip_shell.dll`, `hyperzip-sfx-stub.exe`) from a portable ZIP asset and
/// replace them atomically alongside `exe_path`.
fn apply_portable_zip_update(zip_path: &Path, exe_path: &Path) -> HyperResult<()> {
    let parent = exe_path
        .parent()
        .ok_or_else(|| HyperError::InvalidArgument("无法定位当前程序所在目录".to_string()))?;
    let file = File::open(zip_path)?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|e| HyperError::InvalidArgument(format!("更新包 ZIP 无效：{e}")))?;
    let target_name = exe_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("HyperZip.exe")
        .to_ascii_lowercase();

    let staging_dir = zip_path.with_extension("payload_dir");
    let _ = fs::remove_dir_all(&staging_dir);
    fs::create_dir_all(&staging_dir)?;

    let mut main_staged: Option<PathBuf> = None;
    let mut siblings: Vec<(PathBuf, PathBuf)> = Vec::new();
    let known_siblings = ["hzip.exe", "hyperzip_shell.dll", "hyperzip-sfx-stub.exe"];

    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| HyperError::InvalidArgument(format!("读取更新包条目失败：{e}")))?;
        if entry.is_dir() {
            continue;
        }
        let Some(enclosed) = entry.enclosed_name() else {
            continue;
        };
        let Some(base_os) = enclosed.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let base = base_os.to_ascii_lowercase();
        let is_main = base == target_name || base == "hyperzip.exe" || base == "hyperzip-gui.exe";
        let is_sibling = known_siblings.contains(&base.as_str());
        if !is_main && !is_sibling {
            continue;
        }
        let out_path = staging_dir.join(base_os);
        let mut out = File::create(&out_path)?;
        std::io::copy(&mut entry, &mut out)?;
        out.flush()?;
        out.sync_all()?;
        if is_main && main_staged.is_none() {
            main_staged = Some(out_path);
        } else if is_sibling {
            let dest = parent.join(base_os);
            siblings.push((dest, out_path));
        }
    }

    let Some(main_src) = main_staged else {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(HyperError::InvalidArgument(format!(
            "更新包中找不到主程序（{} / HyperZip.exe）",
            target_name
        )));
    };

    let main_res = replace_running_executable(exe_path, &main_src);
    if let Err(e) = main_res {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(e);
    }
    for (dest, src) in siblings {
        let _ = replace_running_executable(&dest, &src);
    }
    let _ = fs::remove_dir_all(&staging_dir);
    Ok(())
}

fn replace_running_executable(target: &Path, source: &Path) -> HyperResult<()> {
    if !source.is_file() {
        return Err(HyperError::InvalidArgument(format!(
            "待替换的程序文件不存在：{}",
            source.display()
        )));
    }
    let parent = target
        .parent()
        .ok_or_else(|| HyperError::InvalidArgument("无法定位当前程序所在目录".to_string()))?;
    let exe_name = target
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| HyperError::InvalidArgument("无法定位当前程序文件名".to_string()))?;
    let staging = parent.join(format!("{exe_name}.new"));
    let backup = parent.join(format!("{exe_name}.old"));
    let _ = fs::remove_file(&staging);
    let _ = fs::remove_file(&backup);

    fs::copy(source, &staging).map_err(|e| {
        HyperError::InvalidArgument(format!("无法写入新版本程序（{}）：{e}", staging.display()))
    })?;
    let src_len = fs::metadata(source)?.len();
    let staged_len = fs::metadata(&staging)?.len();
    if src_len != staged_len {
        let _ = fs::remove_file(&staging);
        return Err(HyperError::InvalidArgument(
            "新版本程序复制不完整".to_string(),
        ));
    }
    if let Ok(mut f) = File::options().write(true).open(&staging) {
        let _ = dump_file(&mut f);
    }

    let mut moved_old = false;
    if target.exists() {
        if let Err(e) = fs::rename(target, &backup) {
            let _ = fs::remove_file(&staging);
            return Err(HyperError::InvalidArgument(format!(
                "无法替换正在运行的程序（旧文件重命名失败）：{e}"
            )));
        }
        moved_old = true;
    }
    match fs::rename(&staging, target) {
        Ok(()) => Ok(()),
        Err(e) => {
            if moved_old {
                let _ = fs::rename(&backup, target);
            }
            let _ = fs::remove_file(&staging);
            Err(HyperError::InvalidArgument(format!(
                "无法写入新版本程序：{e}"
            )))
        }
    }
}

/// Delete stale `.old` / `.new` executables left behind by previous in-place updates.
pub fn cleanup_stale_executables() {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            if let Some(name) = exe.file_name().and_then(|s| s.to_str()) {
                let old_prefix = format!("{name}.old");
                let new_prefix = format!("{name}.new");
                if let Ok(rd) = fs::read_dir(parent) {
                    for ent in rd.flatten() {
                        let fname = ent.file_name().to_string_lossy().to_string();
                        if fname.starts_with(&old_prefix) || fname.starts_with(&new_prefix) {
                            let _ = fs::remove_file(ent.path());
                        }
                    }
                }
            }
        }
    }
}

fn fetch_text(url: &str, max_bytes: u64, cancel: Option<&CancelToken>) -> HyperResult<String> {
    let mut buf: Vec<u8> = Vec::new();
    let mut on_progress = |_: u64, _: u64| {};
    http_get(
        url,
        max_bytes,
        cancel,
        &mut |chunk| {
            buf.extend_from_slice(chunk);
            if buf.len() as u64 > max_bytes {
                return Err(HyperError::InvalidArgument(
                    "更新清单超过大小上限".to_string(),
                ));
            }
            Ok(())
        },
        &mut on_progress,
    )?;
    let text = String::from_utf8(buf)
        .map_err(|e| HyperError::InvalidArgument(format!("更新清单不是有效的 UTF-8：{e}")))?;
    Ok(text.trim_start_matches('\u{feff}').to_string())
}

struct ParsedUrl {
    secure: bool,
    host: String,
    port: u16,
    path: String,
}

fn parse_url(url: &str) -> HyperResult<ParsedUrl> {
    let url = url.trim();
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| HyperError::InvalidArgument(format!("无效的更新地址：{url}")))?;
    let secure = match scheme.to_ascii_lowercase().as_str() {
        "https" => true,
        "http" => false,
        _ => {
            return Err(HyperError::InvalidArgument(format!(
                "不支持的更新地址协议：{scheme}（仅支持 HTTPS / HTTP）"
            )))
        }
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(HyperError::InvalidArgument(
            "无效的更新地址主机名".to_string(),
        ));
    }
    let (host, port) = if let Some(rest_v6) = authority.strip_prefix('[') {
        let (h, after) = rest_v6
            .split_once(']')
            .ok_or_else(|| HyperError::InvalidArgument("无效的 IPv6 地址".to_string()))?;
        if after.is_empty() {
            (h.to_string(), if secure { 443 } else { 80 })
        } else if let Some(p) = after.strip_prefix(':') {
            let parsed = p
                .parse::<u16>()
                .map_err(|_| HyperError::InvalidArgument(format!("无效的端口：{p}")))?;
            (h.to_string(), parsed)
        } else {
            return Err(HyperError::InvalidArgument(
                "无效的更新地址主机名".to_string(),
            ));
        }
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let parsed = p
            .parse::<u16>()
            .map_err(|_| HyperError::InvalidArgument(format!("无效的端口：{p}")))?;
        (h.to_string(), parsed)
    } else {
        (authority.to_string(), if secure { 443 } else { 80 })
    };
    if host.is_empty() {
        return Err(HyperError::InvalidArgument(
            "更新地址缺少主机名".to_string(),
        ));
    }
    Ok(ParsedUrl {
        secure,
        host,
        port,
        path: path.to_string(),
    })
}

#[cfg(windows)]
fn http_get(
    url: &str,
    max_bytes: u64,
    cancel: Option<&CancelToken>,
    on_chunk: &mut dyn FnMut(&[u8]) -> HyperResult<()>,
    on_progress: &mut dyn FnMut(u64, u64),
) -> HyperResult<()> {
    use std::ffi::c_void;
    use std::ptr;

    type Hinternet = *mut c_void;
    const WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY: u32 = 4;
    const WINHTTP_FLAG_SECURE: u32 = 0x0080_0000;
    const WINHTTP_OPTION_REDIRECT_POLICY: u32 = 88;
    const WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP: u32 = 1;
    const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
    const WINHTTP_QUERY_CONTENT_LENGTH: u32 = 5;
    const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;

    #[link(name = "winhttp")]
    extern "system" {
        fn WinHttpOpen(
            agent: *const u16,
            access_type: u32,
            proxy: *const u16,
            proxy_bypass: *const u16,
            flags: u32,
        ) -> Hinternet;
        fn WinHttpConnect(
            session: Hinternet,
            server_name: *const u16,
            server_port: u16,
            reserved: u32,
        ) -> Hinternet;
        fn WinHttpOpenRequest(
            connect: Hinternet,
            verb: *const u16,
            object_name: *const u16,
            version: *const u16,
            referrer: *const u16,
            accept_types: *const *const u16,
            flags: u32,
        ) -> Hinternet;
        fn WinHttpSetOption(
            internet: Hinternet,
            option: u32,
            buffer: *const c_void,
            buffer_length: u32,
        ) -> i32;
        fn WinHttpSetTimeouts(
            internet: Hinternet,
            resolve_timeout: i32,
            connect_timeout: i32,
            send_timeout: i32,
            receive_timeout: i32,
        ) -> i32;
        fn WinHttpSendRequest(
            request: Hinternet,
            headers: *const u16,
            headers_length: u32,
            optional: *const c_void,
            optional_length: u32,
            total_length: u32,
            context: usize,
        ) -> i32;
        fn WinHttpReceiveResponse(request: Hinternet, reserved: *mut c_void) -> i32;
        fn WinHttpQueryHeaders(
            request: Hinternet,
            info_level: u32,
            name: *const u16,
            buffer: *mut c_void,
            buffer_length: *mut u32,
            index: *mut u32,
        ) -> i32;
        fn WinHttpReadData(
            request: Hinternet,
            buffer: *mut c_void,
            bytes_to_read: u32,
            bytes_read: *mut u32,
        ) -> i32;
        fn WinHttpCloseHandle(internet: Hinternet) -> i32;
    }

    struct Handle(Hinternet);
    impl Drop for Handle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    WinHttpCloseHandle(self.0);
                }
            }
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }
    fn last_err(ctx: &str) -> HyperError {
        HyperError::InvalidArgument(format!(
            "{ctx} 失败（Windows 错误 {}）",
            std::io::Error::last_os_error()
        ))
    }

    let parsed = parse_url(url)?;
    let agent = wide(&format!("HyperZip-Updater/{}", env!("CARGO_PKG_VERSION")));
    let session = unsafe {
        WinHttpOpen(
            agent.as_ptr(),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            ptr::null(),
            ptr::null(),
            0,
        )
    };
    if session.is_null() {
        return Err(last_err("WinHttpOpen"));
    }
    let session = Handle(session);
    let timeout_ms = (MANIFEST_TIMEOUT_SECS * 1000) as i32;
    unsafe {
        WinHttpSetTimeouts(session.0, timeout_ms, timeout_ms, timeout_ms, timeout_ms);
    }

    let host_w = wide(&parsed.host);
    let connect = unsafe { WinHttpConnect(session.0, host_w.as_ptr(), parsed.port, 0) };
    if connect.is_null() {
        return Err(last_err("WinHttpConnect"));
    }
    let connect = Handle(connect);

    let verb_w = wide("GET");
    let path_w = wide(&parsed.path);
    let flags = if parsed.secure {
        WINHTTP_FLAG_SECURE
    } else {
        0
    };
    let request = unsafe {
        WinHttpOpenRequest(
            connect.0,
            verb_w.as_ptr(),
            path_w.as_ptr(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            flags,
        )
    };
    if request.is_null() {
        return Err(last_err("WinHttpOpenRequest"));
    }
    let request = Handle(request);

    let policy: u32 = WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP;
    let ok = unsafe {
        WinHttpSetOption(
            request.0,
            WINHTTP_OPTION_REDIRECT_POLICY,
            &policy as *const u32 as *const c_void,
            std::mem::size_of::<u32>() as u32,
        )
    };
    if ok == 0 {
        return Err(last_err("WinHttpSetOption(REDIRECT_POLICY)"));
    }

    let ok = unsafe { WinHttpSendRequest(request.0, ptr::null(), 0, ptr::null_mut(), 0, 0, 0) };
    if ok == 0 {
        return Err(last_err("WinHttpSendRequest"));
    }
    let ok = unsafe { WinHttpReceiveResponse(request.0, ptr::null_mut()) };
    if ok == 0 {
        return Err(last_err("WinHttpReceiveResponse"));
    }

    let mut status: u32 = 0;
    let mut status_len: u32 = std::mem::size_of::<u32>() as u32;
    let ok = unsafe {
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            ptr::null(),
            &mut status as *mut u32 as *mut c_void,
            &mut status_len,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(last_err("WinHttpQueryHeaders(STATUS_CODE)"));
    }
    if !(200..300).contains(&status) {
        return Err(HyperError::InvalidArgument(format!(
            "更新服务器返回 HTTP {status}"
        )));
    }

    let mut content_len: u32 = 0;
    let mut content_len_size: u32 = std::mem::size_of::<u32>() as u32;
    let got_len = unsafe {
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER,
            ptr::null(),
            &mut content_len as *mut u32 as *mut c_void,
            &mut content_len_size,
            ptr::null_mut(),
        )
    };
    let total_hint = if got_len != 0 { content_len as u64 } else { 0 };
    if total_hint > max_bytes {
        return Err(HyperError::InvalidArgument(
            "更新文件超过大小上限".to_string(),
        ));
    }
    on_progress(0, total_hint);

    let mut buf = vec![0u8; 64 * 1024];
    let mut downloaded: u64 = 0;
    loop {
        if cancel.map(|c| c.is_cancelled()).unwrap_or(false) {
            return Err(HyperError::Cancelled);
        }
        let mut read: u32 = 0;
        let ok = unsafe {
            WinHttpReadData(
                request.0,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut read,
            )
        };
        if ok == 0 {
            return Err(last_err("WinHttpReadData"));
        }
        if read == 0 {
            break;
        }
        downloaded += read as u64;
        if downloaded > max_bytes {
            return Err(HyperError::InvalidArgument(
                "更新文件超过大小上限".to_string(),
            ));
        }
        on_chunk(&buf[..read as usize])?;
        on_progress(downloaded, total_hint);
    }
    Ok(())
}

#[cfg(not(windows))]
fn http_get(
    url: &str,
    max_bytes: u64,
    cancel: Option<&CancelToken>,
    on_chunk: &mut dyn FnMut(&[u8]) -> HyperResult<()>,
    on_progress: &mut dyn FnMut(u64, u64),
) -> HyperResult<()> {
    let _ = (url, max_bytes, cancel, on_chunk, on_progress);
    Err(HyperError::InvalidArgument(
        "自动更新下载仅支持 Windows (WinHTTP)".to_string(),
    ))
}
