//! Self-extracting archive (SFX) generation & manifest trailer.
//!
//! A generated SFX executable is laid out as:
//!
//! ```text
//! [stub PE executable][payload archive][manifest JSON][u32 LE manifest_len][8-byte magic]
//! ```
//!
//! The trailer at the very end lets the stub (and HyperZip itself) locate the exact
//! payload slice and read the package metadata (default extraction directory,
//! post-extraction command, encryption flag, title, …) without scanning for
//! archive signatures.
//!
//! Backwards compatible: SFX executables produced by 7-Zip / WinRAR / others
//! (no HyperZip trailer) are still detected by [`crate::formats::installer`] via
//! magic byte scanning.

use crate::composition::ArchiveComposition;
use crate::error::{HyperError, HyperResult};
use crate::sfx_sign::SfxSignOptions;
use crate::types::ArchiveFormat;
use serde::{Deserialize, Serialize};
use std::fs::File;
#[cfg(feature = "sfx-build")]
use std::io::Write;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
#[cfg(feature = "sfx-build")]
use std::time::Instant;

/// Magic signature placed at the very end of every HyperZip-generated SFX.
pub const SFX_TRAILER_MAGIC: [u8; 8] = *b"HZSFXT01";
/// Current manifest schema version.
pub const SFX_MANIFEST_VERSION: u32 = 1;
/// Upper bound for the serialized manifest JSON (guards against forged lengths).
pub const SFX_MAX_MANIFEST_BYTES: usize = 64 * 1024;

/// Fixed-size trailer tail: `u32 LE manifest_len` + 8-byte magic.
const TRAILER_TAIL_LEN: u64 = 12;

/// Default file names searched for the SFX stub executable.
pub const SFX_STUB_FILE_NAMES: &[&str] = &[
    "hyperzip-sfx-stub.exe",
    "hyperzip_sfx_stub.exe",
    "hzip-sfx-stub.exe",
    "sfx-stub.exe",
];

/// Environment variable overriding the SFX stub location.
pub const SFX_STUB_ENV_VAR: &str = "HYPERZIP_SFX_STUB";

/// Archive format of the embedded SFX payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum SfxPayloadFormat {
    #[default]
    #[serde(rename = "7z")]
    SevenZ,
    #[serde(rename = "zip")]
    Zip,
}

impl SfxPayloadFormat {
    pub fn archive_format(self) -> ArchiveFormat {
        match self {
            Self::SevenZ => ArchiveFormat::SevenZ,
            Self::Zip => ArchiveFormat::Zip,
        }
    }

    /// Payload file extension without the leading dot.
    pub fn extension(self) -> &'static str {
        match self {
            Self::SevenZ => "7z",
            Self::Zip => "zip",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::SevenZ => "7z",
            Self::Zip => "ZIP",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "7z" | "sevenz" | "seven-z" => Some(Self::SevenZ),
            "zip" => Some(Self::Zip),
            _ => None,
        }
    }
}

/// Metadata trailer embedded at the end of a HyperZip SFX executable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SfxManifest {
    /// Manifest schema version (currently [`SFX_MANIFEST_VERSION`]).
    #[serde(default = "default_manifest_version")]
    pub version: u32,
    /// Archive format of the embedded payload.
    #[serde(default)]
    pub payload_format: SfxPayloadFormat,
    /// Byte offset of the payload archive inside the SFX executable.
    pub payload_offset: u64,
    /// Byte length of the payload archive.
    pub payload_size: u64,
    /// Optional display title shown by the stub (defaults to the exe file name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Default extraction directory. Supports `%ENV_VAR%` and `{exe_dir}` placeholders;
    /// relative paths resolve against the SFX executable's directory. When absent the
    /// stub defaults to `<exe dir>\<exe stem>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_dir: Option<String>,
    /// Command line executed after a successful extraction. Working directory is the
    /// extraction directory; `{dir}` / `%OUTDIR%` expand to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_command: Option<String>,
    /// Whether the payload archive is encrypted and the stub must prompt for a password.
    #[serde(default)]
    pub encrypted: bool,
    /// Optional hint displayed next to the password box.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_hint: Option<String>,
    /// Optional UI language code (`zh-CN` / `en-US` / `ja-JP`); stub auto-detects when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    /// Snapshot of the payload file-type composition computed at creation time.
    /// Lets the stub show content tags / risk confirmation without opening the archive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub composition: Option<ArchiveComposition>,
}

fn default_manifest_version() -> u32 {
    SFX_MANIFEST_VERSION
}

impl SfxManifest {
    /// Serialize the manifest to compact JSON.
    pub fn encode(&self) -> HyperResult<Vec<u8>> {
        let bytes = serde_json::to_vec(self)?;
        if bytes.len() > SFX_MAX_MANIFEST_BYTES {
            return Err(HyperError::InvalidArgument(format!(
                "SFX manifest is too large ({} bytes, limit {})",
                bytes.len(),
                SFX_MAX_MANIFEST_BYTES
            )));
        }
        Ok(bytes)
    }

    /// Parse and validate manifest JSON bytes.
    pub fn decode(bytes: &[u8]) -> HyperResult<Self> {
        if bytes.is_empty() || bytes.len() > SFX_MAX_MANIFEST_BYTES {
            return Err(HyperError::CorruptedArchive(format!(
                "invalid SFX manifest length ({})",
                bytes.len()
            )));
        }
        let manifest: Self = serde_json::from_slice(bytes)
            .map_err(|e| HyperError::CorruptedArchive(format!("invalid SFX manifest: {e}")))?;
        if manifest.version != SFX_MANIFEST_VERSION {
            return Err(HyperError::UnsupportedFormat(format!(
                "unsupported SFX manifest version {}",
                manifest.version
            )));
        }
        if manifest.payload_size == 0 {
            return Err(HyperError::CorruptedArchive(
                "SFX manifest declares an empty payload".into(),
            ));
        }
        Ok(manifest)
    }

    /// Read the manifest trailer from a file.
    ///
    /// Returns `Ok(None)` when the file has no HyperZip SFX trailer (ordinary
    /// executables and third-party SFX archives). Returns `Err` when the trailer
    /// magic is present but the manifest is corrupted or inconsistent.
    pub fn read_from_file(path: &Path) -> HyperResult<Option<Self>> {
        let mut f = match File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let file_len = f.metadata()?.len();
        if file_len < TRAILER_TAIL_LEN {
            return Ok(None);
        }
        // Fast path: unsigned SFX (or any file with a plain HyperZip trailer).
        if let Some(manifest) = Self::read_trailer_at(&mut f, file_len)? {
            return Ok(Some(manifest));
        }

        // Authenticode-signed SFX: `signtool.exe` appends a WIN_CERTIFICATE
        // table (8-byte aligned) after the trailer and records its file offset
        // in the PE Security data directory. Look for the trailer just before
        // the certificate table, allowing for up to 7 bytes of alignment padding.
        #[cfg(feature = "sfx-build")]
        if let Some((cert_offset, _)) = crate::sfx_pe::pe_security_directory_from_file(&mut f) {
            for pad in 0..8u64 {
                let Some(end) = cert_offset.checked_sub(pad) else {
                    break;
                };
                if end < TRAILER_TAIL_LEN {
                    break;
                }
                if let Some(manifest) = Self::read_trailer_at(&mut f, end)? {
                    return Ok(Some(manifest));
                }
            }
        }
        Ok(None)
    }

    /// Try to read a manifest trailer ending exactly at `end` (exclusive).
    ///
    /// Returns `Ok(None)` when the magic is absent; returns `Err` when the magic
    /// is present but the trailer is malformed.
    fn read_trailer_at(f: &mut File, end: u64) -> HyperResult<Option<Self>> {
        if end < TRAILER_TAIL_LEN {
            return Ok(None);
        }
        f.seek(SeekFrom::Start(end - TRAILER_TAIL_LEN))?;
        let mut tail = [0u8; TRAILER_TAIL_LEN as usize];
        f.read_exact(&mut tail)?;
        if tail[4..12] != SFX_TRAILER_MAGIC {
            return Ok(None);
        }
        let manifest_len = u32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]]) as usize;
        if manifest_len == 0
            || manifest_len > SFX_MAX_MANIFEST_BYTES
            || manifest_len as u64 + TRAILER_TAIL_LEN > end
        {
            return Err(HyperError::CorruptedArchive(format!(
                "corrupted SFX trailer (manifest length {manifest_len})"
            )));
        }
        let manifest_start = end - TRAILER_TAIL_LEN - manifest_len as u64;
        f.seek(SeekFrom::Start(manifest_start))?;
        let mut buf = vec![0u8; manifest_len];
        f.read_exact(&mut buf)?;
        let manifest = Self::decode(&buf)?;
        let payload_end = manifest
            .payload_offset
            .checked_add(manifest.payload_size)
            .ok_or_else(|| HyperError::CorruptedArchive("SFX payload bounds overflow".into()))?;
        if payload_end != manifest_start {
            return Err(HyperError::CorruptedArchive(format!(
                "SFX payload bounds (0x{:x}+0x{:x}) do not match manifest offset 0x{:x}",
                manifest.payload_offset, manifest.payload_size, manifest_start
            )));
        }
        Ok(Some(manifest))
    }

    /// Convenience wrapper returning `None` for ordinary files and corrupted trailers.
    pub fn from_path(path: &Path) -> Option<Self> {
        Self::read_from_file(path).ok().flatten()
    }

    /// Resolve the default extraction directory template for a given SFX executable path.
    ///
    /// Expands `%ENV_VAR%` and `{exe_dir}` / `{exe_name}` placeholders and resolves
    /// relative paths against the SFX executable's directory. Falls back to
    /// `<exe dir>\<exe stem>` when no default directory is stored.
    pub fn resolve_default_dir(&self, exe_path: &Path) -> PathBuf {
        let exe_dir = exe_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let exe_name = exe_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        match self
            .default_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(template) => {
                let expanded = expand_sfx_placeholders(template, &exe_dir, &exe_name);
                let p = PathBuf::from(expanded);
                if p.is_absolute() {
                    p
                } else {
                    exe_dir.join(p)
                }
            }
            None => {
                let stem = exe_path
                    .file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "sfx_output".to_string());
                exe_dir.join(stem)
            }
        }
    }
}

/// Expand `%ENV_VAR%`, `{dir}` / `%OUTDIR%` (destination), `{exe_dir}`, `{exe_name}`
/// and `{exe}` placeholders used in SFX default-directory and run-command templates.
pub fn expand_sfx_placeholders(template: &str, exe_dir: &Path, exe_name: &str) -> String {
    expand_placeholders_with_dir(template, exe_dir, exe_name, None)
}

/// Like [`expand_sfx_placeholders`], additionally resolving destination placeholders
/// (`{dir}`, `%OUTDIR%`, `{dest}`) to `dest`.
pub fn expand_sfx_command(template: &str, exe_dir: &Path, exe_name: &str, dest: &Path) -> String {
    expand_placeholders_with_dir(template, exe_dir, exe_name, Some(dest))
}

fn expand_placeholders_with_dir(
    template: &str,
    exe_dir: &Path,
    exe_name: &str,
    dest: Option<&Path>,
) -> String {
    let exe_dir_s = exe_dir.to_string_lossy();
    let exe_path_s = exe_dir.join(exe_name).to_string_lossy().into_owned();
    let dest_s = dest.map(|d| d.to_string_lossy().into_owned());

    let mut out = String::with_capacity(template.len() + 32);
    let mut rest = template;
    while let Some(pos) = rest.find(['%', '{']) {
        out.push_str(&rest[..pos]);
        let after = &rest[pos..];
        let (open, close) = match after.as_bytes()[0] {
            b'%' => ('%', '%'),
            _ => ('{', '}'),
        };
        let Some(end) = after[1..].find(close) else {
            out.push_str(after);
            return out;
        };
        let token = &after[1..1 + end];
        let original = &after[..end + 2];
        let replacement: Option<String> = if token.is_empty() {
            None
        } else if open == '%' {
            if token.eq_ignore_ascii_case("OUTDIR") || token.eq_ignore_ascii_case("DIR") {
                dest_s.clone()
            } else {
                std::env::var(token).ok()
            }
        } else {
            match token.to_ascii_lowercase().as_str() {
                "dir" | "outdir" | "dest" | "output" => dest_s.clone(),
                "exe_dir" | "exedir" => Some(exe_dir_s.to_string()),
                "exe_name" | "exename" => Some(exe_name.to_string()),
                "exe" | "exe_path" => Some(exe_path_s.clone()),
                _ => None,
            }
        };
        match replacement {
            Some(value) => out.push_str(&value),
            None => out.push_str(original),
        }
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    out
}

/// Windows `VS_VERSIONINFO` fields embedded into the generated SFX executable.
///
/// Version resources (company, product, version numbers, description, ...) are
/// what Explorer and SmartScreen display in file properties; a well-populated
/// version resource substantially reduces "unknown publisher" style warnings
/// for otherwise unsigned self-extracting packages.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SfxVersionInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub company_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_description: Option<String>,
    /// Numeric file version, up to four dot-separated numbers (default 1.0.0.0).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_version: Option<String>,
    /// Numeric product version (defaults to [`Self::file_version`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub legal_copyright: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_filename: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub internal_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comments: Option<String>,
}

impl SfxVersionInfo {
    pub fn is_empty(&self) -> bool {
        fn blank(v: &Option<String>) -> bool {
            v.as_deref().map(str::trim).unwrap_or("").is_empty()
        }
        blank(&self.company_name)
            && blank(&self.product_name)
            && blank(&self.file_description)
            && blank(&self.file_version)
            && blank(&self.product_version)
            && blank(&self.legal_copyright)
            && blank(&self.original_filename)
            && blank(&self.internal_name)
            && blank(&self.comments)
    }
}

/// Options controlling the metadata stored in a generated SFX.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SfxSpec {
    /// Payload archive format (7z default, or zip for maximum compatibility).
    #[serde(default)]
    pub payload_format: SfxPayloadFormat,
    /// Optional display title (defaults to the output file stem).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Default extraction directory template (see [`SfxManifest::default_dir`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_dir: Option<String>,
    /// Command line to run after successful extraction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_command: Option<String>,
    /// Whether the payload archive is encrypted (set automatically from the password).
    #[serde(default)]
    pub encrypted: bool,
    /// Optional password hint shown by the stub.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_hint: Option<String>,
    /// Optional UI language code for the stub (`zh-CN` / `en-US` / `ja-JP`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    /// Content composition snapshot computed by [`crate::HyperEngine::create_sfx`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub composition: Option<ArchiveComposition>,
    /// Optional `.ico` file whose images replace the stub's icon resources.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon: Option<PathBuf>,
    /// Optional Windows version-information resource.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version_info: Option<SfxVersionInfo>,
    /// Optional Authenticode signing of the finished executable via `signtool.exe`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sign: Option<SfxSignOptions>,
}

impl Default for SfxSpec {
    fn default() -> Self {
        Self {
            payload_format: SfxPayloadFormat::SevenZ,
            title: None,
            default_dir: None,
            run_command: None,
            encrypted: false,
            password_hint: None,
            language: None,
            composition: None,
            icon: None,
            version_info: None,
            sign: None,
        }
    }
}

/// Summary returned after assembling an SFX executable.
#[cfg(feature = "sfx-build")]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SfxBuildReport {
    pub output_path: PathBuf,
    pub payload_format: SfxPayloadFormat,
    pub payload_bytes: u64,
    pub stub_bytes: u64,
    pub total_bytes: u64,
    pub encrypted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub composition: Option<ArchiveComposition>,
    /// Whether a custom icon was embedded into the stub's PE resources.
    #[serde(default)]
    pub icon_applied: bool,
    /// Whether a version-information resource was embedded.
    #[serde(default)]
    pub version_info_applied: bool,
    /// Whether `signtool.exe` successfully signed the finished executable.
    #[serde(default)]
    pub signed: bool,
    /// Path of the `signtool.exe` used (only when [`Self::signed`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_tool: Option<String>,
    pub elapsed_ms: u64,
}

/// Assemble a single-file SFX executable from stub bytes + an existing payload archive.
///
/// The output is written to a temporary file in the destination directory and moved into
/// place, so a failure never leaves a half-written executable behind.
#[cfg(feature = "sfx-build")]
pub fn write_sfx(
    stub: &[u8],
    payload_path: &Path,
    output_path: &Path,
    spec: &SfxSpec,
) -> HyperResult<SfxBuildReport> {
    let start = Instant::now();
    // Apply custom icon / version information to the stub PE before assembly.
    // Without these options `patched_stub` is byte-for-byte identical to `stub`.
    let patched_stub = crate::sfx_pe::patch_stub_resources(
        stub,
        spec.icon.as_deref(),
        spec.version_info.as_ref(),
    )?;
    let stub = patched_stub.as_slice();
    if stub.len() < 64 || &stub[0..2] != b"MZ" {
        return Err(HyperError::InvalidArgument(
            "SFX stub must be a Windows PE executable (MZ header)".into(),
        ));
    }
    let payload_size = std::fs::metadata(payload_path)?.len();
    if payload_size == 0 {
        return Err(HyperError::InvalidArgument(
            "SFX payload archive is empty".into(),
        ));
    }
    let out_parent = output_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(out_parent)?;

    let non_empty = |v: &Option<String>| {
        v.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let manifest = SfxManifest {
        version: SFX_MANIFEST_VERSION,
        payload_format: spec.payload_format,
        payload_offset: stub.len() as u64,
        payload_size,
        title: non_empty(&spec.title),
        default_dir: non_empty(&spec.default_dir),
        run_command: non_empty(&spec.run_command),
        encrypted: spec.encrypted,
        password_hint: non_empty(&spec.password_hint),
        language: non_empty(&spec.language),
        composition: spec.composition.clone(),
    };
    let manifest_bytes = manifest.encode()?;

    let mut tmp = tempfile::Builder::new()
        .prefix(".hyperzip-sfx-")
        .suffix(".tmp")
        .tempfile_in(out_parent)?;
    {
        let file = tmp.as_file_mut();
        file.write_all(stub)?;
        let mut payload = File::open(payload_path)?;
        let copied = std::io::copy(&mut payload, file)?;
        if copied != payload_size {
            return Err(HyperError::InvalidArgument(
                "SFX payload archive changed size while assembling".into(),
            ));
        }
        file.write_all(&manifest_bytes)?;
        file.write_all(&(manifest_bytes.len() as u32).to_le_bytes())?;
        file.write_all(&SFX_TRAILER_MAGIC)?;
        file.flush()?;
        file.sync_all()?;
    }

    let temp_path = tmp.into_temp_path();
    if output_path.exists() {
        // TempPath::persist replaces atomically where supported, but remove first for
        // older filesystems / read-only-target edge cases.
        std::fs::remove_file(output_path)?;
    }
    temp_path
        .persist(output_path)
        .map_err(|e| HyperError::Io(e.error))?;

    // Signing must happen last: Authenticode covers the whole executable, and
    // the WIN_CERTIFICATE table is appended after our manifest trailer.
    let mut signed = false;
    let mut sign_tool = None;
    if let Some(sign_opts) = &spec.sign {
        match crate::sfx_sign::sign_executable(output_path, sign_opts) {
            Ok(tool) => {
                signed = true;
                sign_tool = Some(tool.display().to_string());
            }
            Err(e) => {
                // Never leave a half-baked / unsigned executable behind when
                // the caller explicitly requested a signature.
                let _ = std::fs::remove_file(output_path);
                return Err(e);
            }
        }
    }

    let total_bytes = std::fs::metadata(output_path)?.len();
    Ok(SfxBuildReport {
        output_path: output_path.to_path_buf(),
        payload_format: manifest.payload_format,
        payload_bytes: manifest.payload_size,
        stub_bytes: stub.len() as u64,
        total_bytes,
        encrypted: manifest.encrypted,
        default_dir: manifest.default_dir,
        run_command: manifest.run_command,
        password_hint: manifest.password_hint,
        composition: manifest.composition,
        icon_applied: spec.icon.is_some(),
        version_info_applied: spec.version_info.as_ref().is_some_and(|v| !v.is_empty()),
        signed,
        sign_tool,
        elapsed_ms: start.elapsed().as_millis() as u64,
    })
}

/// Locate the SFX stub executable used when generating `.exe` packages.
///
/// Search order:
/// 1. explicit `--stub` path,
/// 2. `HYPERZIP_SFX_STUB` environment variable,
/// 3. sibling of the running executable (`hyperzip-sfx-stub.exe`, …).
pub fn locate_sfx_stub(explicit: Option<&Path>) -> HyperResult<PathBuf> {
    if let Some(path) = explicit {
        if path.is_file() {
            return Ok(path.to_path_buf());
        }
        return Err(HyperError::InvalidArgument(format!(
            "SFX stub executable not found at {}",
            path.display()
        )));
    }
    if let Some(env_path) = std::env::var_os(SFX_STUB_ENV_VAR) {
        if !env_path.is_empty() {
            let path = PathBuf::from(&env_path);
            if path.is_file() {
                return Ok(path);
            }
            return Err(HyperError::InvalidArgument(format!(
                "{SFX_STUB_ENV_VAR} points to a missing file: {}",
                path.display()
            )));
        }
    }
    let mut searched = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for name in SFX_STUB_FILE_NAMES {
                let cand = dir.join(name);
                if cand.is_file() {
                    return Ok(cand);
                }
                searched.push(cand);
            }
        }
    }
    let hint = if searched.is_empty() {
        String::new()
    } else {
        format!(
            " Searched: {}.",
            searched
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    Err(HyperError::InvalidArgument(format!(
        "SFX stub executable not found. Build it with `cargo build -p hyperzip-sfx-stub`, \
         place `hyperzip-sfx-stub.exe` next to hzip.exe, pass `--stub <path>`, \
         or set {SFX_STUB_ENV_VAR}.{hint}"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_stub() -> Vec<u8> {
        let mut v = b"MZ".to_vec();
        v.extend_from_slice(&[0u8; 126]);
        v
    }

    #[test]
    fn placeholders_expand_exe_dir_and_dest() {
        let exe_dir = Path::new("C:/Tools");
        let dest = Path::new("C:/Tools/App");
        let out = expand_sfx_placeholders("{exe_dir}/{exe_name}", exe_dir, "setup.exe");
        assert_eq!(out, "C:/Tools/setup.exe");
        let cmd = expand_sfx_command("start {dir}/readme.txt", exe_dir, "setup.exe", dest);
        assert_eq!(cmd, "start C:/Tools/App/readme.txt");
    }

    #[test]
    fn manifest_roundtrip_and_payload_bounds() {
        let dir = tempfile::tempdir().unwrap();
        let payload = dir.path().join("payload.7z");
        {
            let mut f = File::create(&payload).unwrap();
            f.write_all(b"PAYLOAD-BYTES-123").unwrap();
        }
        let output = dir.path().join("setup.exe");
        let spec = SfxSpec {
            payload_format: SfxPayloadFormat::SevenZ,
            title: Some("Demo".into()),
            default_dir: Some("Demo".into()),
            run_command: Some("start readme.txt".into()),
            encrypted: false,
            password_hint: Some("hint".into()),
            language: Some("zh-CN".into()),
            composition: None,
            icon: None,
            version_info: None,
            sign: None,
        };
        let report = write_sfx(&fake_stub(), &payload, &output, &spec).unwrap();
        assert_eq!(report.payload_bytes, 17);
        assert_eq!(
            report.total_bytes,
            std::fs::metadata(&output).unwrap().len()
        );

        let manifest = SfxManifest::read_from_file(&output).unwrap().unwrap();
        assert_eq!(manifest.payload_offset, fake_stub().len() as u64);
        assert_eq!(manifest.payload_size, 17);
        assert_eq!(manifest.title.as_deref(), Some("Demo"));
        assert_eq!(manifest.default_dir.as_deref(), Some("Demo"));
        assert_eq!(manifest.password_hint.as_deref(), Some("hint"));
        assert_eq!(manifest.language.as_deref(), Some("zh-CN"));

        // A relative default dir resolves against the executable's directory.
        let resolved = manifest.resolve_default_dir(Path::new("setup.exe"));
        assert_eq!(resolved.file_name().and_then(|n| n.to_str()), Some("Demo"));

        // Without a stored default dir the stub falls back to <exe dir>\<exe stem>.
        let mut fallback = manifest.clone();
        fallback.default_dir = None;
        let resolved = fallback.resolve_default_dir(Path::new("setup.exe"));
        assert_eq!(resolved.file_name().and_then(|n| n.to_str()), Some("setup"));
    }

    #[test]
    fn plain_executable_has_no_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("plain.exe");
        std::fs::write(&exe, fake_stub()).unwrap();
        assert!(SfxManifest::read_from_file(&exe).unwrap().is_none());
    }

    fn fake_pe_stub() -> Vec<u8> {
        // Minimal PE32+ header (no sections needed for the trailer reader).
        let mut pe = vec![0u8; 0x400];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        let lf = 0x80usize;
        pe[lf..lf + 4].copy_from_slice(b"PE\0\0");
        pe[lf + 6..lf + 8].copy_from_slice(&1u16.to_le_bytes());
        pe[lf + 20..lf + 22].copy_from_slice(&240u16.to_le_bytes());
        let opt = lf + 24;
        pe[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        pe[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
        pe[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes());
        pe[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        pe
    }

    #[test]
    fn report_flags_are_false_without_icon_version_or_signing() {
        let dir = tempfile::tempdir().unwrap();
        let payload = dir.path().join("payload.7z");
        std::fs::write(&payload, b"PAYLOAD").unwrap();
        let output = dir.path().join("setup.exe");
        let report = write_sfx(&fake_stub(), &payload, &output, &SfxSpec::default()).unwrap();
        assert!(!report.icon_applied);
        assert!(!report.version_info_applied);
        assert!(!report.signed);
        assert!(report.sign_tool.is_none());
    }

    #[test]
    fn manifest_is_read_before_an_appended_certificate_table() {
        let dir = tempfile::tempdir().unwrap();
        let payload = dir.path().join("payload.7z");
        std::fs::write(&payload, b"SIGNED-SFX-PAYLOAD").unwrap();
        let output = dir.path().join("signed.exe");
        let stub = fake_pe_stub();
        write_sfx(&stub, &payload, &output, &SfxSpec::default()).unwrap();

        // Simulate `signtool.exe`: 8-byte align, append WIN_CERTIFICATE blob,
        // record its file offset in the PE Security data directory.
        let mut bytes = std::fs::read(&output).unwrap();
        let pad = (8 - bytes.len() % 8) % 8;
        let cert_offset = bytes.len() + pad;
        let cert_size = 64usize;
        bytes.resize(cert_offset + cert_size, 0);
        let sec_dir = 0x80usize + 24 + 112 + 4 * 8;
        bytes[sec_dir..sec_dir + 4].copy_from_slice(&(cert_offset as u32).to_le_bytes());
        bytes[sec_dir + 4..sec_dir + 8].copy_from_slice(&(cert_size as u32).to_le_bytes());
        std::fs::write(&output, &bytes).unwrap();

        let manifest = SfxManifest::read_from_file(&output).unwrap().unwrap();
        assert_eq!(manifest.payload_offset, stub.len() as u64);
        assert_eq!(manifest.payload_size, 18);
        assert_eq!(manifest.version, SFX_MANIFEST_VERSION);
    }

    #[test]
    fn corrupt_trailer_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("broken.exe");
        let mut bytes = fake_stub();
        bytes.extend_from_slice(&[0u8; 4]);
        bytes.extend_from_slice(&SFX_TRAILER_MAGIC);
        std::fs::write(&exe, &bytes).unwrap();
        assert!(SfxManifest::read_from_file(&exe).is_err());
    }
}
