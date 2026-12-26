//! Archive content composition summary & risk hints.
//!
//! Used by SFX creation (packager warning + manifest snapshot), the SFX stub and
//! the desktop app when opening archives/SFX executables, so recipients can see
//! at a glance whether a package contains executables/scripts before extracting.

use crate::security::{inspect_entry_risk, FileRiskKind};
use crate::smart::InputFile;
use crate::types::ArchiveEntry;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

const DOCUMENT_EXTENSIONS: &[&str] = &[
    "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "pptm", "pdf", "txt", "rtf",
    "odt", "ods", "odp", "csv", "tsv", "md", "markdown", "json", "xml", "yaml", "yml", "toml",
    "ini", "cfg", "log", "epub", "mobi", "chm",
];

const IMAGE_EXTENSIONS: &[&str] = &[
    "jpg", "jpeg", "png", "gif", "bmp", "webp", "svg", "ico", "tif", "tiff", "psd", "heic", "heif",
    "avif", "raw", "cr2", "nef",
];

const MEDIA_EXTENSIONS: &[&str] = &[
    "mp3", "wav", "flac", "aac", "ogg", "wma", "m4a", "opus", "mp4", "mkv", "avi", "mov", "wmv",
    "flv", "webm", "m4v", "mpg", "mpeg", "3gp", "ts",
];

const ARCHIVE_EXTENSIONS: &[&str] = &[
    "zip", "7z", "rar", "tar", "gz", "tgz", "zst", "tzst", "xz", "txz", "bz2", "tbz2", "br", "lz4",
    "cab", "iso", "wim", "esd", "dmg", "vhd", "vhdx", "deb", "rpm", "cpio", "lzh", "ar",
];

/// Aggregated file-type composition and risky-format findings for a set of files.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveComposition {
    /// Total number of files (directories excluded).
    pub total_files: usize,
    /// Documents / text / spreadsheets / presentations / ebooks.
    pub documents: usize,
    /// Images / photos / graphics.
    pub images: usize,
    /// Audio / video files.
    pub media: usize,
    /// Nested archive / disk-image files.
    pub archives: usize,
    /// Executables, scripts, and shortcuts (union of the three counters below).
    pub executables_scripts: usize,
    /// Every other file type.
    pub other: usize,
    /// Distinct executable extensions found (lower-case, without dot; e.g. `exe`, `dll`).
    #[serde(default)]
    pub executable_extensions: Vec<String>,
    /// Distinct script extensions found (e.g. `ps1`, `bat`).
    #[serde(default)]
    pub script_extensions: Vec<String>,
    /// Distinct shortcut extensions found (e.g. `lnk`).
    #[serde(default)]
    pub shortcut_extensions: Vec<String>,
    /// Distinct risky extensions combined, sorted (e.g. `["exe", "ps1"]`).
    #[serde(default)]
    pub risky_extensions: Vec<String>,
    /// Entries flagged as executable binaries/installers.
    #[serde(default)]
    pub executables: usize,
    /// Entries flagged as scripts.
    #[serde(default)]
    pub scripts: usize,
    /// Entries flagged as Windows shortcuts / shell links.
    #[serde(default)]
    pub shortcuts: usize,
    /// Entries using a decoy extension followed by an executable/script (e.g. `invoice.pdf.exe`).
    #[serde(default)]
    pub double_extension_count: usize,
    /// Entries containing Unicode bidi / RTLO override characters.
    #[serde(default)]
    pub rtlo_count: usize,
}

impl ArchiveComposition {
    /// Build a composition summary from archive entries (directories are ignored).
    pub fn from_entries(entries: &[ArchiveEntry]) -> Self {
        let mut comp = Self::default();
        for entry in entries {
            if entry.is_dir {
                continue;
            }
            comp.add_path(&entry.path);
        }
        comp.finish()
    }

    /// Build a composition summary from plain relative paths.
    pub fn from_paths<I, S>(paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut comp = Self::default();
        for path in paths {
            comp.add_path(path.as_ref());
        }
        comp.finish()
    }

    /// Add a single file path to the counters (call [`Self::finish`] after the last path).
    pub fn add_path(&mut self, path: &str) {
        self.total_files += 1;
        let base = path
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(path)
            .trim_end_matches([' ', '.']);
        let ext = base
            .rsplit_once('.')
            .map(|(_, e)| e.to_ascii_lowercase())
            .unwrap_or_default();

        let risk = inspect_entry_risk(path);
        for reason in &risk.reasons {
            match reason {
                FileRiskKind::RtloSpoofing => self.rtlo_count += 1,
                FileRiskKind::DoubleExtension => self.double_extension_count += 1,
                _ => {}
            }
        }
        let is_exec = risk.reasons.contains(&FileRiskKind::Executable);
        let is_script = risk.reasons.contains(&FileRiskKind::Script);
        let is_shortcut = risk.reasons.contains(&FileRiskKind::Shortcut);
        if is_exec {
            self.executables += 1;
            self.executable_extensions.push(ext.clone());
        } else if is_script {
            self.scripts += 1;
            self.script_extensions.push(ext.clone());
        } else if is_shortcut {
            self.shortcuts += 1;
            self.shortcut_extensions.push(ext.clone());
        }
        if is_exec || is_script || is_shortcut {
            self.executables_scripts += 1;
            return;
        }

        if DOCUMENT_EXTENSIONS.contains(&ext.as_str()) {
            self.documents += 1;
        } else if IMAGE_EXTENSIONS.contains(&ext.as_str()) {
            self.images += 1;
        } else if MEDIA_EXTENSIONS.contains(&ext.as_str()) {
            self.media += 1;
        } else if ARCHIVE_EXTENSIONS.contains(&ext.as_str()) {
            self.archives += 1;
        } else {
            self.other += 1;
        }
    }

    /// Deduplicate extension lists after all paths were added.
    pub fn finish(mut self) -> Self {
        fn dedup_sorted(v: Vec<String>) -> Vec<String> {
            let set: BTreeSet<String> = v.into_iter().filter(|s| !s.is_empty()).collect();
            set.into_iter().collect()
        }
        let mut risky: BTreeSet<String> = BTreeSet::new();
        risky.extend(self.executable_extensions.iter().cloned());
        risky.extend(self.script_extensions.iter().cloned());
        risky.extend(self.shortcut_extensions.iter().cloned());
        self.executable_extensions = dedup_sorted(std::mem::take(&mut self.executable_extensions));
        self.script_extensions = dedup_sorted(std::mem::take(&mut self.script_extensions));
        self.shortcut_extensions = dedup_sorted(std::mem::take(&mut self.shortcut_extensions));
        self.risky_extensions = risky.into_iter().collect();
        self
    }

    /// True when the package contains executables, scripts, shortcuts, double-extension
    /// disguises, or RTLO/bidi spoofing names. These packages should be highlighted and
    /// require confirmation before extraction.
    pub fn has_high_risk(&self) -> bool {
        self.executables
            + self.scripts
            + self.shortcuts
            + self.double_extension_count
            + self.rtlo_count
            > 0
    }

    /// True when the package only contains documents/images/media/archives/other files
    /// without any executable/script/shortcut/spoofing findings.
    pub fn is_clean(&self) -> bool {
        !self.has_high_risk()
    }

    /// True when the package consists solely of documents and images.
    pub fn is_pure_docs_media(&self) -> bool {
        !self.has_high_risk()
            && self.documents + self.images >= self.total_files
            && self.media + self.archives + self.other == 0
            && self.documents + self.images > 0
    }

    /// Distinct risky extensions formatted as `".exe, .ps1"`.
    pub fn risky_extensions_text(&self) -> String {
        self.risky_extensions
            .iter()
            .map(|e| format!(".{e}"))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Compact Chinese summary: `共 24 个文件：文档 18 / 图片 4 / 可执行或脚本 2（.exe, .ps1）`.
    pub fn summary_zh(&self) -> String {
        if self.total_files == 0 {
            return "空包（0 个文件）".to_string();
        }
        let mut parts = Vec::new();
        if self.documents > 0 {
            parts.push(format!("文档 {}", self.documents));
        }
        if self.images > 0 {
            parts.push(format!("图片 {}", self.images));
        }
        if self.media > 0 {
            parts.push(format!("音视频 {}", self.media));
        }
        if self.archives > 0 {
            parts.push(format!("压缩包 {}", self.archives));
        }
        if self.executables_scripts > 0 {
            let exts = self.risky_extensions_text();
            if exts.is_empty() {
                parts.push(format!("可执行或脚本 {}", self.executables_scripts));
            } else {
                parts.push(format!(
                    "可执行或脚本 {}（{}）",
                    self.executables_scripts, exts
                ));
            }
        }
        if self.other > 0 {
            parts.push(format!("其他 {}", self.other));
        }
        let mut s = format!("共 {} 个文件：{}", self.total_files, parts.join(" / "));
        if self.double_extension_count > 0 {
            s.push_str(&format!(
                "；含双重扩展名伪装 {} 个",
                self.double_extension_count
            ));
        }
        if self.rtlo_count > 0 {
            s.push_str(&format!("；含 RTLO 伪装 {} 个", self.rtlo_count));
        }
        s
    }

    /// Compact English summary: `24 files: documents 18 / images 4 / executables or scripts 2 (.exe, .ps1)`.
    pub fn summary_en(&self) -> String {
        if self.total_files == 0 {
            return "Empty package (0 files)".to_string();
        }
        let mut parts = Vec::new();
        if self.documents > 0 {
            parts.push(format!("documents {}", self.documents));
        }
        if self.images > 0 {
            parts.push(format!("images {}", self.images));
        }
        if self.media > 0 {
            parts.push(format!("media {}", self.media));
        }
        if self.archives > 0 {
            parts.push(format!("archives {}", self.archives));
        }
        if self.executables_scripts > 0 {
            let exts = self.risky_extensions_text();
            if exts.is_empty() {
                parts.push(format!("executables/scripts {}", self.executables_scripts));
            } else {
                parts.push(format!(
                    "executables/scripts {} ({})",
                    self.executables_scripts, exts
                ));
            }
        }
        if self.other > 0 {
            parts.push(format!("other {}", self.other));
        }
        let mut s = format!("{} files: {}", self.total_files, parts.join(" / "));
        if self.double_extension_count > 0 {
            s.push_str(&format!(
                "; {} double-extension disguise(s)",
                self.double_extension_count
            ));
        }
        if self.rtlo_count > 0 {
            s.push_str(&format!("; {} RTLO spoofing name(s)", self.rtlo_count));
        }
        s
    }

    /// Compact Japanese summary.
    pub fn summary_ja(&self) -> String {
        if self.total_files == 0 {
            return "空のパッケージ（0 ファイル）".to_string();
        }
        let mut parts = Vec::new();
        if self.documents > 0 {
            parts.push(format!("ドキュメント {}", self.documents));
        }
        if self.images > 0 {
            parts.push(format!("画像 {}", self.images));
        }
        if self.media > 0 {
            parts.push(format!("音声・動画 {}", self.media));
        }
        if self.archives > 0 {
            parts.push(format!("圧縮ファイル {}", self.archives));
        }
        if self.executables_scripts > 0 {
            let exts = self.risky_extensions_text();
            if exts.is_empty() {
                parts.push(format!(
                    "実行ファイル・スクリプト {}",
                    self.executables_scripts
                ));
            } else {
                parts.push(format!(
                    "実行ファイル・スクリプト {}（{}）",
                    self.executables_scripts, exts
                ));
            }
        }
        if self.other > 0 {
            parts.push(format!("その他 {}", self.other));
        }
        let mut s = format!("全 {} ファイル：{}", self.total_files, parts.join(" / "));
        if self.double_extension_count > 0 {
            s.push_str(&format!(
                "；二重拡張子偽装 {} 件",
                self.double_extension_count
            ));
        }
        if self.rtlo_count > 0 {
            s.push_str(&format!("；RTLO 偽装 {} 件", self.rtlo_count));
        }
        s
    }

    /// Packager-facing warnings for risky contents (executables/scripts, double extensions, RTLO).
    /// The generic ".exe SFX may trigger SmartScreen/antivirus" warning is format-level and
    /// emitted by the CLI/GUI separately.
    pub fn warnings_for_lang(&self, lang: &str) -> Vec<String> {
        let lower = lang.to_ascii_lowercase();
        let mut out = Vec::new();
        let exts = self.risky_extensions_text();
        if lower.starts_with("zh") {
            if self.executables_scripts > 0 {
                if exts.is_empty() {
                    out.push(format!(
                        "包含 {} 个可执行文件/脚本，收件人解压前会看到高危确认提示。",
                        self.executables_scripts
                    ));
                } else {
                    out.push(format!(
                        "包含 {} 个可执行文件/脚本（{}），收件人解压前会看到高危确认提示。",
                        self.executables_scripts, exts
                    ));
                }
            }
            if self.double_extension_count > 0 {
                out.push(format!(
                    "包含 {} 个双重扩展名伪装文件名（如 invoice.pdf.exe）。",
                    self.double_extension_count
                ));
            }
            if self.rtlo_count > 0 {
                out.push(format!(
                    "包含 {} 个 RTLO 双向字符伪装文件名。",
                    self.rtlo_count
                ));
            }
        } else if lower.starts_with("ja") {
            if self.executables_scripts > 0 {
                if exts.is_empty() {
                    out.push(format!(
                        "実行ファイル・スクリプトが {} 個含まれています。展開前に高危確認が表示されます。",
                        self.executables_scripts
                    ));
                } else {
                    out.push(format!(
                        "実行ファイル・スクリプトが {} 個（{}）含まれています。展開前に高危確認が表示されます。",
                        self.executables_scripts, exts
                    ));
                }
            }
            if self.double_extension_count > 0 {
                out.push(format!(
                    "二重拡張子偽装ファイル名が {} 件含まれています（例: invoice.pdf.exe）。",
                    self.double_extension_count
                ));
            }
            if self.rtlo_count > 0 {
                out.push(format!(
                    "RTLO 双方向制御文字による偽装ファイル名が {} 件含まれています。",
                    self.rtlo_count
                ));
            }
        } else {
            if self.executables_scripts > 0 {
                if exts.is_empty() {
                    out.push(format!(
                        "Contains {} executable/script file(s); recipients will see a high-risk confirmation before extraction.",
                        self.executables_scripts
                    ));
                } else {
                    out.push(format!(
                        "Contains {} executable/script file(s) ({}); recipients will see a high-risk confirmation before extraction.",
                        self.executables_scripts, exts
                    ));
                }
            }
            if self.double_extension_count > 0 {
                out.push(format!(
                    "Contains {} double-extension disguised file name(s) (e.g. invoice.pdf.exe).",
                    self.double_extension_count
                ));
            }
            if self.rtlo_count > 0 {
                out.push(format!(
                    "Contains {} RTLO/bidi spoofed file name(s).",
                    self.rtlo_count
                ));
            }
        }
        out
    }

    /// Localized summary (zh / en / ja) by language code prefix; defaults to English.
    pub fn summary_for_lang(&self, lang: &str) -> String {
        let lower = lang.to_ascii_lowercase();
        if lower.starts_with("zh") {
            self.summary_zh()
        } else if lower.starts_with("ja") {
            self.summary_ja()
        } else {
            self.summary_en()
        }
    }
}

/// Default number of entries kept in the space-usage Top-N views.
pub const DEFAULT_TOP_N: usize = 5;

/// Small structured-text files larger than this are not considered dictionary candidates
/// (mirrors the Zstd dictionary sampler's per-file cap).
const SMALL_TEXT_MAX_BYTES: u64 = 2 * 1024 * 1024;
/// Minimum number of small text files before suggesting a Zstd custom dictionary.
const SMALL_TEXT_MIN_FILES: usize = 8;
/// Minimum total size of small text files before suggesting a Zstd custom dictionary.
const SMALL_TEXT_MIN_BYTES: u64 = 32 * 1024;
/// At least one category (JSON / logs / code) must have this many files for a "similar" hit.
const SMALL_TEXT_MIN_DOMINANT: usize = 4;

const JSON_TEXT_EXTENSIONS: &[&str] = &["json", "jsonl", "ndjson", "geojson"];
const LOG_TEXT_EXTENSIONS: &[&str] = &["log", "out", "err", "trace"];
const CODE_TEXT_EXTENSIONS: &[&str] = &[
    // Source code
    "rs",
    "c",
    "h",
    "cc",
    "cpp",
    "cxx",
    "hpp",
    "cs",
    "go",
    "java",
    "kt",
    "kts",
    "scala",
    "swift",
    "zig",
    "lua",
    "rb",
    "php",
    "pl",
    "r",
    "dart",
    "ex",
    "exs",
    "erl",
    "hs",
    "ml",
    "m",
    "v",
    "sv",
    "py",
    "pyi",
    "js",
    "mjs",
    "cjs",
    "jsx",
    "ts",
    "tsx",
    "vue",
    "svelte",
    "sh",
    "bash",
    "zsh",
    "ps1",
    "psm1",
    "bat",
    "cmd",
    "sql",
    "graphql",
    "proto",
    // Markup / config / plain text that share structural patterns
    "xml",
    "html",
    "htm",
    "xhtml",
    "css",
    "scss",
    "sass",
    "less",
    "yaml",
    "yml",
    "toml",
    "ini",
    "cfg",
    "conf",
    "properties",
    "env",
    "md",
    "markdown",
    "rst",
    "txt",
    "csv",
    "tsv",
    "tex",
];

/// One aggregated space-usage bucket (a directory or an extension).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageStat {
    /// Lower-case extension without dot, or archive-relative directory (`""` = input root).
    pub label: String,
    /// Number of files in this bucket.
    pub files: usize,
    /// Total uncompressed bytes in this bucket.
    pub bytes: u64,
}

impl UsageStat {
    /// Share of the analysed total in `0.0..=100.0`.
    pub fn percent_of(&self, total_bytes: u64) -> f64 {
        if total_bytes == 0 {
            0.0
        } else {
            (self.bytes as f64 / total_bytes as f64) * 100.0
        }
    }
}

/// A set of byte-identical files (by size + BLAKE3) found in the input set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateGroup {
    /// BLAKE3 digest in lower-case hex.
    pub hash: String,
    /// Size of each copy in bytes.
    pub size: u64,
    /// Archive-relative paths of every copy, sorted.
    pub paths: Vec<String>,
}

impl DuplicateGroup {
    /// Bytes reclaimable by keeping only one copy of this content.
    pub fn wasted_bytes(&self) -> u64 {
        self.size
            .saturating_mul(self.paths.len().saturating_sub(1) as u64)
    }
}

/// Pre-compression smart analysis: duplicate detection (BLAKE3), space-usage Top-N
/// directories/extensions, small structured-text hints (Zstd dictionary) and
/// suggested mixed-compression rules.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PreCompressAnalysis {
    pub total_files: usize,
    pub total_bytes: u64,
    /// Top directories by uncompressed bytes (immediate parent directory of each file).
    #[serde(default)]
    pub top_directories: Vec<UsageStat>,
    /// Top extensions by uncompressed bytes.
    #[serde(default)]
    pub top_extensions: Vec<UsageStat>,
    /// Duplicate content groups (largest reclaimable space first).
    #[serde(default)]
    pub duplicate_groups: Vec<DuplicateGroup>,
    /// Number of redundant copies (`total duplicate files - groups`).
    #[serde(default)]
    pub duplicate_file_count: usize,
    /// Bytes reclaimable by keeping one copy of every duplicate group.
    #[serde(default)]
    pub duplicate_bytes: u64,
    /// `duplicate_bytes / total_bytes` in `0.0..=1.0`.
    #[serde(default)]
    pub duplicate_ratio: f64,
    /// Small (<= 2 MiB) structured-text files that could benefit from a Zstd dictionary.
    #[serde(default)]
    pub small_text_files: usize,
    #[serde(default)]
    pub small_text_bytes: u64,
    #[serde(default)]
    pub small_text_json: usize,
    #[serde(default)]
    pub small_text_logs: usize,
    #[serde(default)]
    pub small_text_code: usize,
    /// Suggested mixed-compression rules (e.g. `*.png = store`, `*.log = zstd:ultra`).
    #[serde(default)]
    pub suggested_rules: Vec<String>,
}

impl PreCompressAnalysis {
    /// Analyse already-collected input files. Only same-size candidates are hashed
    /// (with BLAKE3, in parallel) so unique files cost no I/O.
    pub fn from_input_files(files: &[InputFile], top_n: usize) -> Self {
        let top_n = top_n.max(1);
        let mut out = Self::default();
        let mut ext_map: BTreeMap<String, (usize, u64)> = BTreeMap::new();
        let mut dir_map: BTreeMap<String, (usize, u64)> = BTreeMap::new();
        let mut size_groups: HashMap<u64, Vec<usize>> = HashMap::new();

        for (idx, file) in files.iter().enumerate() {
            if file.is_dir {
                continue;
            }
            out.total_files += 1;
            out.total_bytes = out.total_bytes.saturating_add(file.size);

            let clean = file.archive_path.replace('\\', "/");
            let clean = clean.trim_matches('/');
            let base = clean.rsplit('/').next().unwrap_or(clean);
            let ext = base
                .rsplit_once('.')
                .map(|(_, e)| e.to_ascii_lowercase())
                .unwrap_or_default();

            let ext_entry = ext_map.entry(ext.clone()).or_insert((0, 0));
            ext_entry.0 += 1;
            ext_entry.1 = ext_entry.1.saturating_add(file.size);

            let dir = clean
                .rsplit_once('/')
                .map(|(d, _)| d.to_string())
                .unwrap_or_default();
            let dir_entry = dir_map.entry(dir).or_insert((0, 0));
            dir_entry.0 += 1;
            dir_entry.1 = dir_entry.1.saturating_add(file.size);

            if file.size > 0 && file.size <= SMALL_TEXT_MAX_BYTES {
                match classify_text_extension(&ext) {
                    Some(TextKind::Json) => {
                        out.small_text_files += 1;
                        out.small_text_bytes = out.small_text_bytes.saturating_add(file.size);
                        out.small_text_json += 1;
                    }
                    Some(TextKind::Log) => {
                        out.small_text_files += 1;
                        out.small_text_bytes = out.small_text_bytes.saturating_add(file.size);
                        out.small_text_logs += 1;
                    }
                    Some(TextKind::Code) => {
                        out.small_text_files += 1;
                        out.small_text_bytes = out.small_text_bytes.saturating_add(file.size);
                        out.small_text_code += 1;
                    }
                    None => {}
                }
            }

            if file.size > 0 {
                size_groups.entry(file.size).or_default().push(idx);
            }
        }

        // --- Duplicate detection: hash only files sharing a size with another file ---
        let candidates: Vec<(usize, u64)> = size_groups
            .iter()
            .filter(|(_, inds)| inds.len() > 1)
            .flat_map(|(size, inds)| inds.iter().map(move |&i| (i, *size)))
            .collect();
        let hashed: Vec<Option<[u8; 32]>> = candidates
            .par_iter()
            .map(|(idx, _)| hash_file_blake3(&files[*idx].disk_path).ok())
            .collect();
        let mut grouped: BTreeMap<(u64, [u8; 32]), Vec<usize>> = BTreeMap::new();
        for ((idx, size), hash) in candidates.iter().zip(hashed) {
            if let Some(bytes) = hash {
                grouped.entry((*size, bytes)).or_default().push(*idx);
            }
        }
        for ((size, hash), mut idxs) in grouped {
            if idxs.len() < 2 {
                continue;
            }
            idxs.sort_by(|a, b| files[*a].archive_path.cmp(&files[*b].archive_path));
            let paths: Vec<String> = idxs
                .iter()
                .map(|&i| files[i].archive_path.clone())
                .collect();
            let group = DuplicateGroup {
                hash: hex::encode(hash),
                size,
                paths,
            };
            out.duplicate_file_count += group.paths.len() - 1;
            out.duplicate_bytes = out.duplicate_bytes.saturating_add(group.wasted_bytes());
            out.duplicate_groups.push(group);
        }
        out.duplicate_groups.sort_by(|a, b| {
            b.wasted_bytes()
                .cmp(&a.wasted_bytes())
                .then_with(|| a.hash.cmp(&b.hash))
        });
        out.duplicate_groups
            .truncate(top_n.saturating_mul(2).max(10));
        out.duplicate_ratio = if out.total_bytes > 0 {
            (out.duplicate_bytes as f64 / out.total_bytes as f64).clamp(0.0, 1.0)
        } else {
            0.0
        };

        // --- Top-N space usage ---
        out.top_extensions = top_usage(ext_map, top_n);
        out.top_directories = top_usage(dir_map, top_n);

        // --- Suggested mixed rules from the dominant extensions ---
        let mut rules = Vec::new();
        for usage in &out.top_extensions {
            let ext = usage.label.as_str();
            if ext.is_empty()
                || usage.bytes == 0
                || !ext
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
            {
                continue;
            }
            let rule = if crate::smart::is_incompressible_extension(ext) {
                Some(format!("*.{ext} = store"))
            } else if classify_text_extension(ext).is_some() {
                Some(format!("*.{ext} = zstd:ultra"))
            } else {
                None
            };
            if let Some(rule) = rule {
                if !rules.contains(&rule) {
                    rules.push(rule);
                }
            }
            if rules.len() >= 6 {
                break;
            }
        }
        out.suggested_rules = rules;

        out
    }

    /// Duplicate bytes as a percentage in `0.0..=100.0`.
    pub fn duplicate_percent(&self) -> f64 {
        self.duplicate_ratio * 100.0
    }

    /// True when the inputs look like many similar small structured-text files.
    pub fn suggests_zstd_dictionary(&self) -> bool {
        self.small_text_files >= SMALL_TEXT_MIN_FILES
            && self.small_text_bytes >= SMALL_TEXT_MIN_BYTES
            && self
                .small_text_json
                .max(self.small_text_logs)
                .max(self.small_text_code)
                >= SMALL_TEXT_MIN_DOMINANT
    }

    /// True when at least one duplicate group was found.
    pub fn has_duplicates(&self) -> bool {
        self.duplicate_file_count > 0
    }
}

/// Recommended archive format + estimated compression ratio, derived from the
/// composition sample and the optional pre-compress analysis.
///
/// Typical signals:
/// - many small similar text / log / JSON files → `.tar.zst` + Zstd dictionary;
/// - high-entropy media / images / nested archives dominate → Store;
/// - duplicate-heavy input → `.tar.zst` so hard-link dedup can apply.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompressionAdvice {
    /// Machine-readable format id: `"store"` | `"zip"` | `"7z"` | `"tar.zst"`.
    pub format_id: String,
    /// Estimated `compressed / original` size ratio in `0.0..=1.0`
    /// (0.38 means the output is expected to be ~38% of the input size).
    pub estimated_ratio: f64,
    /// High-entropy payloads dominate — Store avoids paying for useless CPU.
    pub prefer_store: bool,
    /// Many small similar text files — a Zstd dictionary is worth enabling.
    pub prefer_zstd_dict: bool,
    /// Prefer the `.tar.zst` container (dictionary + hard-link support).
    pub prefer_tar_zst: bool,
    /// Share of image / media / nested-archive bytes in `0.0..=1.0`.
    pub high_entropy_ratio: f64,
    /// Share of document / text-like bytes in `0.0..=1.0`.
    pub text_ratio: f64,
    /// Number of small structured-text files considered for a dictionary.
    pub small_text_files: usize,
    /// Total input bytes the estimate is based on.
    pub total_bytes: u64,
    /// Number of input files the estimate is based on.
    pub total_files: usize,
    /// `"low"` | `"medium"` | `"high"` — sample-size confidence of the estimate.
    pub confidence: String,
}

impl Default for CompressionAdvice {
    fn default() -> Self {
        Self {
            format_id: "zip".to_string(),
            estimated_ratio: 0.55,
            prefer_store: false,
            prefer_zstd_dict: false,
            prefer_tar_zst: false,
            high_entropy_ratio: 0.0,
            text_ratio: 0.0,
            small_text_files: 0,
            total_bytes: 0,
            total_files: 0,
            confidence: "low".to_string(),
        }
    }
}

impl CompressionAdvice {
    /// Derive the recommendation from a composition sample and (optionally) the
    /// hash-based pre-compress analysis produced in the background.
    pub fn from_parts(comp: &ArchiveComposition, analysis: Option<&PreCompressAnalysis>) -> Self {
        let total = comp.total_files.max(1) as f64;
        // Approximate byte-share using file counts when byte weights are absent;
        // when the analysis is available its byte totals refine the estimate.
        let high_entropy_files = comp.images + comp.media + comp.archives;
        let text_files = comp.documents;
        let _other_files = comp.other + comp.executables_scripts;
        let mut high_entropy_ratio = high_entropy_files as f64 / total;
        let mut text_ratio = text_files as f64 / total;
        let mut total_bytes = 0u64;
        let mut small_text_files = 0usize;
        if let Some(a) = analysis {
            if a.total_bytes > 0 {
                // Refine with Top-N extension byte shares when present.
                let mut he_bytes = 0u64;
                let mut text_bytes = 0u64;
                for usage in &a.top_extensions {
                    if crate::smart::is_incompressible_extension(&usage.label) {
                        he_bytes = he_bytes.saturating_add(usage.bytes);
                    } else if classify_text_extension(&usage.label).is_some() {
                        text_bytes = text_bytes.saturating_add(usage.bytes);
                    }
                }
                // Only trust the refined ratios when Top-N actually covers a
                // meaningful slice of the input (otherwise fall back to counts).
                if he_bytes + text_bytes > a.total_bytes / 4 {
                    high_entropy_ratio = (he_bytes as f64 / a.total_bytes as f64).clamp(0.0, 1.0);
                    text_ratio = (text_bytes as f64 / a.total_bytes as f64).clamp(0.0, 1.0);
                }
                total_bytes = a.total_bytes;
            }
            small_text_files = a.small_text_files;
        }

        // Weighted ratio heuristic: already-compressed payloads barely shrink,
        // documents/log text compress well, executables sit in between.
        let media_w = high_entropy_ratio * 0.97;
        let text_w = text_ratio * 0.36;
        let other_w = (1.0 - high_entropy_ratio - text_ratio).clamp(0.0, 1.0) * 0.58;
        let mut estimated_ratio = (media_w + text_w + other_w).clamp(0.05, 1.0);

        let mut prefer_zstd_dict = false;
        let mut prefer_tar_zst = false;
        let mut prefer_store = false;

        if let Some(a) = analysis {
            prefer_zstd_dict = a.suggests_zstd_dictionary();
            if prefer_zstd_dict {
                // Dictionary training typically buys 10-25% on similar small text.
                estimated_ratio = (estimated_ratio * 0.82).clamp(0.05, 1.0);
                prefer_tar_zst = true;
            }
            if a.has_duplicates() {
                // tar hard-link dedup reclaims the duplicated bytes entirely.
                estimated_ratio =
                    (estimated_ratio * (1.0 - a.duplicate_ratio * 0.55)).clamp(0.05, 1.0);
                prefer_tar_zst = true;
            }
        }

        // High-entropy media / images / nested archives dominate → Store.
        if high_entropy_ratio >= 0.70 {
            prefer_store = true;
            prefer_zstd_dict = false;
            estimated_ratio = 1.0;
        }

        let format_id = if prefer_store {
            "store"
        } else if prefer_tar_zst {
            "tar.zst"
        } else if text_ratio >= 0.45 {
            // Text / logs without a dictionary still favour zstd containers.
            "tar.zst"
        } else if high_entropy_ratio >= 0.45 {
            // Mixed but compressible-enough payload: ZIP is the safe default.
            "zip"
        } else {
            // Document-heavy or unknown: 7z typically wins on ratio.
            "7z"
        };

        let confidence = if comp.total_files >= 20 && total_bytes >= 1024 * 1024 {
            "high"
        } else if comp.total_files >= 5 {
            "medium"
        } else {
            "low"
        };

        Self {
            format_id: format_id.to_string(),
            estimated_ratio,
            prefer_store,
            prefer_zstd_dict,
            prefer_tar_zst,
            high_entropy_ratio,
            text_ratio,
            small_text_files,
            total_bytes,
            total_files: comp.total_files,
            confidence: confidence.to_string(),
        }
    }

    /// Short display label for the recommended format ("tar.zst + dict", "Store"…).
    pub fn format_label(&self) -> String {
        match self.format_id.as_str() {
            "store" => "Store".to_string(),
            "tar.zst" if self.prefer_zstd_dict => "tar.zst + dict".to_string(),
            "tar.zst" => "tar.zst".to_string(),
            "7z" => "7z".to_string(),
            "zip" => "zip".to_string(),
            other => other.to_string(),
        }
    }

    /// Estimated output size text: `"≈ 38%"` / `"≈ 100%（Store）"`.
    pub fn estimate_text(&self, lang: &str) -> String {
        let pct = (self.estimated_ratio * 100.0).round();
        let pct = if pct < 1.0 { 1.0 } else { pct };
        let lower = lang.to_ascii_lowercase();
        if self.prefer_store {
            if lower.starts_with("zh") || lower.starts_with("ja") {
                format!("≈ {pct:.0}%（Store）")
            } else {
                format!("≈ {pct:.0}% (Store)")
            }
        } else {
            format!("≈ {pct:.0}%")
        }
    }

    /// Localized human-readable reasons for the recommendation (zh / en / ja).
    pub fn reasons_for_lang(&self, lang: &str) -> Vec<String> {
        let lower = lang.to_ascii_lowercase();
        let mut out = Vec::new();
        if self.prefer_store {
            let pct = (self.high_entropy_ratio * 100.0).round();
            if lower.starts_with("zh") {
                out.push(format!(
                    "高熵媒体/图片/嵌套压缩包占比约 {pct:.0}%，再压缩收益极小，建议 Store 存储"
                ));
            } else if lower.starts_with("ja") {
                out.push(format!(
                    "高エントロピーのメディア/画像/ネストしたアーカイブが約 {pct:.0}% を占め、再圧縮の効果はほぼありません。Store を推奨します"
                ));
            } else {
                out.push(format!(
                    "High-entropy media/images/nested archives are ~{pct:.0}% of the input; Store avoids wasting CPU for almost no gain"
                ));
            }
            return out;
        }
        if self.prefer_zstd_dict {
            if lower.starts_with("zh") {
                out.push(format!(
                    "检测到 {} 个相似小文本/日志文件，启用 .tar.zst + Zstd 字典可显著提升压缩率",
                    self.small_text_files
                ));
            } else if lower.starts_with("ja") {
                out.push(format!(
                    "類似の小さなテキスト/ログファイルが {} 個検出されました。.tar.zst + Zstd 辞書で圧縮率が大きく改善します",
                    self.small_text_files
                ));
            } else {
                out.push(format!(
                    "{} similar small text/log files detected; .tar.zst + a Zstd dictionary compresses them much better",
                    self.small_text_files
                ));
            }
        }
        if self.prefer_tar_zst && !self.prefer_zstd_dict {
            if lower.starts_with("zh") {
                out.push("存在重复文件，使用 .tar.zst 可通过硬链接去重".to_string());
            } else if lower.starts_with("ja") {
                out.push(
                    "重複ファイルがあります。.tar.zst のハードリンク重複排除を利用できます"
                        .to_string(),
                );
            } else {
                out.push(
                    "Duplicate files found; .tar.zst can reclaim them via hard-link dedup"
                        .to_string(),
                );
            }
        }
        if self.text_ratio >= 0.45 && !self.prefer_zstd_dict {
            if lower.starts_with("zh") {
                out.push(format!(
                    "文本/文档类占比约 {:.0}%，zstd 系列容器通常压缩率最好",
                    self.text_ratio * 100.0
                ));
            } else if lower.starts_with("ja") {
                out.push(format!(
                    "テキスト/ドキュメントが約 {:.0}% を占め、zstd 系コンテナが最適です",
                    self.text_ratio * 100.0
                ));
            } else {
                out.push(format!(
                    "Text/documents are ~{:.0}% of the input; zstd-based containers usually win",
                    self.text_ratio * 100.0
                ));
            }
        }
        if out.is_empty() {
            if lower.starts_with("zh") {
                out.push(format!(
                    "按当前采样估算，压缩后大约为原始大小的 {:.0}%",
                    self.estimated_ratio * 100.0
                ));
            } else if lower.starts_with("ja") {
                out.push(format!(
                    "現在のサンプルでは、圧縮後は元の約 {:.0}% になる見込みです",
                    self.estimated_ratio * 100.0
                ));
            } else {
                out.push(format!(
                    "From the current sample the output should be about {:.0}% of the original size",
                    self.estimated_ratio * 100.0
                ));
            }
        }
        out
    }
}

enum TextKind {
    Json,
    Log,
    Code,
}

fn classify_text_extension(ext: &str) -> Option<TextKind> {
    if JSON_TEXT_EXTENSIONS.contains(&ext) {
        Some(TextKind::Json)
    } else if LOG_TEXT_EXTENSIONS.contains(&ext) {
        Some(TextKind::Log)
    } else if CODE_TEXT_EXTENSIONS.contains(&ext) {
        Some(TextKind::Code)
    } else {
        None
    }
}

fn top_usage(map: BTreeMap<String, (usize, u64)>, top_n: usize) -> Vec<UsageStat> {
    let mut list: Vec<UsageStat> = map
        .into_iter()
        .map(|(label, (files, bytes))| UsageStat {
            label,
            files,
            bytes,
        })
        .collect();
    list.sort_by(|a, b| {
        b.bytes
            .cmp(&a.bytes)
            .then_with(|| b.files.cmp(&a.files))
            .then_with(|| a.label.cmp(&b.label))
    });
    list.truncate(top_n);
    list
}

/// Streaming BLAKE3 hash of one file (256 KiB buffer, constant memory).
pub fn hash_file_blake3(path: &Path) -> std::io::Result<[u8; 32]> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(*hasher.finalize().as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_documents_and_images_summary() {
        let comp = ArchiveComposition::from_paths([
            "docs/readme.txt",
            "docs/report.pdf",
            "img/photo.png",
            "notes.md",
        ]);
        assert_eq!(comp.total_files, 4);
        assert_eq!(comp.documents, 3);
        assert_eq!(comp.images, 1);
        assert_eq!(comp.executables_scripts, 0);
        assert!(comp.is_clean());
        assert!(comp.is_pure_docs_media());
        assert!(comp.summary_zh().contains("共 4 个文件"));
        assert!(comp.summary_en().contains("4 files"));
        assert!(comp.summary_ja().contains("全 4 ファイル"));
        assert!(comp.warnings_for_lang("zh").is_empty());
        assert!(comp.warnings_for_lang("en").is_empty());
    }

    #[test]
    fn executables_scripts_and_disguises_are_flagged() {
        let comp =
            ArchiveComposition::from_paths(["setup.exe", "scripts/build.ps1", "invoice.pdf.exe"]);
        assert_eq!(comp.executables, 2);
        assert_eq!(comp.scripts, 1);
        assert_eq!(comp.executables_scripts, 3);
        assert!(comp.has_high_risk());
        assert!(!comp.is_clean());
        assert!(!comp.is_pure_docs_media());
        assert!(comp.risky_extensions.contains(&"exe".to_string()));
        assert!(comp.risky_extensions.contains(&"ps1".to_string()));
        assert_eq!(comp.double_extension_count, 1);
        let zh = comp.summary_zh();
        assert!(zh.contains("可执行或脚本 3"));
        assert!(zh.contains(".exe"));
        assert!(zh.contains("双重扩展名"));
        assert!(!comp.warnings_for_lang("zh").is_empty());
        assert!(!comp.warnings_for_lang("en").is_empty());
    }

    #[test]
    fn advice_prefers_store_for_high_entropy_media() {
        let comp = ArchiveComposition::from_paths([
            "a.mp4", "b.mkv", "c.mp3", "d.jpg", "e.png", "f.mp4", "g.wav", "h.mov",
        ]);
        let advice = CompressionAdvice::from_parts(&comp, None);
        assert!(
            advice.prefer_store,
            "media-heavy input should recommend Store"
        );
        assert_eq!(advice.format_id, "store");
        assert!(advice.estimated_ratio >= 0.9);
        assert!(!advice.reasons_for_lang("zh").is_empty());
        assert!(!advice.reasons_for_lang("en").is_empty());
    }

    #[test]
    fn advice_suggests_tar_zst_dict_for_small_text() {
        let comp = ArchiveComposition::from_paths([
            "logs/a.log",
            "logs/b.log",
            "logs/c.log",
            "logs/d.log",
            "logs/e.log",
            "logs/f.log",
            "logs/g.log",
            "logs/h.log",
            "logs/i.log",
            "logs/j.log",
        ]);
        let analysis = PreCompressAnalysis {
            total_files: 10,
            total_bytes: 64 * 1024,
            small_text_files: 10,
            small_text_bytes: 64 * 1024,
            small_text_logs: 10,
            ..Default::default()
        };
        let advice = CompressionAdvice::from_parts(&comp, Some(&analysis));
        assert!(
            advice.prefer_zstd_dict,
            "small log files should suggest a dictionary"
        );
        assert!(advice.prefer_tar_zst);
        assert_eq!(advice.format_id, "tar.zst");
        assert_eq!(advice.format_label(), "tar.zst + dict");
        assert!(advice.estimated_ratio < 0.8);
        assert!(advice.estimate_text("zh").contains('%'));
    }
}
