//! Extension / path based mixed compression strategy rules.
//!
//! Rules let users route individual files inside one archive to specific codecs and
//! levels, for example:
//!
//! ```text
//! *.log = zstd:ultra
//! *.png = store
//! *.db  = lzma2
//! ```
//!
//! Behaviour:
//! - Patterns are matched case-insensitively against the **archive-relative path**
//!   (`src/logs/app.log`). A pattern without `/` (such as `*.log`) is matched against
//!   the file name only, so it applies at any depth. `*` / `?` match within one path
//!   segment and `**` matches any number of segments (`**/cache/**=store`).
//! - Rules are evaluated top-to-bottom and the **last** matching rule wins, so a broad
//!   rule can be followed by a more specific exception (`*.log=zstd` then
//!   `logs/keep.log=lzma2`). A matching rule with codec `auto` hands the file back to
//!   the archive-wide strategy (including Smart Store).
//! - An explicit rule bypasses Smart Store: the user asked for that codec.
//! - Mixed per-file codecs are honoured by `.zip` (Store / Deflate / Zstd / BZip2) and
//!   `.7z` (all codecs). Single-stream formats (`.tar.gz`, `.tar.zst`, `.gz`, `.zst`, ...)
//!   have one encoder for the whole stream and therefore ignore rules.
//! - Inside `.zip`, codecs the container cannot store (`lzma2` / `lzma` / `ppmd`) are
//!   mapped to Zstd at the requested compression tier, the strongest method ZIP supports.

use crate::types::{CodecChoice, CompressOptions, CompressionPreset};
use serde::{Deserialize, Serialize};
use std::fmt;

/// One `pattern = codec[:level|:preset]` mixed-compression rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompressRule {
    /// Glob matched against the archive-relative path (or file name when it has no `/`).
    pub pattern: String,
    /// Codec to use for matched files.
    pub codec: CodecChoice,
    /// Explicit compression level override for this rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<i32>,
    /// Optional compression preset override for this rule (affects the default level).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<CompressionPreset>,
    /// Optional LZMA2/LZMA dictionary size override in MiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dict_size_mb: Option<u32>,
}

impl CompressRule {
    /// Create a rule with just a pattern + codec.
    pub fn new(pattern: impl Into<String>, codec: CodecChoice) -> Self {
        Self {
            pattern: pattern.into(),
            codec,
            level: None,
            preset: None,
            dict_size_mb: None,
        }
    }

    pub fn with_level(mut self, level: i32) -> Self {
        self.level = Some(level);
        self
    }

    pub fn with_preset(mut self, preset: CompressionPreset) -> Self {
        self.preset = Some(preset);
        self
    }

    /// Parse one rule, accepting both `pattern=SPEC` and `pattern -> SPEC` (and
    /// `pattern -> SPEC` with whitespace around `=`).
    ///
    /// `SPEC` is a codec name (`store`, `deflate`, `zstd`, `lzma2`, `lzma`, `bzip2`,
    /// `ppmd`, `auto`) optionally followed by `:` / whitespace separated options:
    /// a numeric level (`zstd:19`), a preset keyword (`zstd:ultra`), or
    /// `dict=<MiB>` (`lzma2:dict=64`).
    pub fn parse(line: &str) -> Result<Self, String> {
        let line = line.trim();
        if line.is_empty() {
            return Err("rule is empty".to_string());
        }
        let (pattern, spec) = split_rule(line)?;
        let pattern = pattern.trim();
        if pattern.is_empty() {
            return Err("rule pattern is empty".to_string());
        }
        let spec = spec.trim();
        if spec.is_empty() {
            return Err(format!("rule '{pattern}' is missing a codec"));
        }

        let mut parts = spec
            .split(|c: char| c == ':' || c == ',' || c.is_whitespace())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let codec_tok = parts.next().ok_or_else(|| "missing codec".to_string())?;
        let codec = parse_codec_name(codec_tok)
            .ok_or_else(|| format!("unknown codec '{codec_tok}' (expected store, deflate, zstd, lzma2, lzma, bzip2, ppmd or auto)"))?;

        let mut rule = CompressRule::new(pattern, codec);
        for tok in parts {
            if let Some((key, value)) = tok.split_once('=') {
                match key.to_ascii_lowercase().as_str() {
                    "dict" | "dict_mb" | "dict-mb" => {
                        let mb: u32 = value
                            .parse()
                            .map_err(|_| format!("invalid dictionary size '{value}'"))?;
                        if !(1..=256).contains(&mb) {
                            return Err(format!(
                                "dictionary size must be between 1 and 256 MiB (got {mb})"
                            ));
                        }
                        rule.dict_size_mb = Some(mb);
                    }
                    "level" => {
                        rule.level = Some(parse_level(value)?);
                    }
                    "preset" => {
                        rule.preset = Some(parse_preset(value)?);
                    }
                    _ => return Err(format!("unknown rule option '{tok}'")),
                }
                continue;
            }
            if let Ok(level) = tok.parse::<i32>() {
                if !(0..=22).contains(&level) {
                    return Err(format!(
                        "compression level must be between 0 and 22 (got {level})"
                    ));
                }
                rule.level = Some(level);
                continue;
            }
            if let Ok(preset) = parse_preset(tok) {
                rule.preset = Some(preset);
                continue;
            }
            return Err(format!(
                "unknown option '{tok}' (expected a level 0-22, a preset fast/balanced/ultra/custom, or dict=<MiB>)"
            ));
        }

        if rule.codec == CodecChoice::Store && (rule.level.is_some() || rule.preset.is_some()) {
            return Err(format!(
                "rule '{pattern}': store does not take a level or preset"
            ));
        }
        Ok(rule)
    }

    /// Whether this rule matches `archive_path` (normalised to `/` separators).
    pub fn matches(&self, archive_path: &str) -> bool {
        pattern_matches(&self.pattern, archive_path)
    }
}

impl fmt::Display for CompressRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} = {}", self.pattern, codec_name(self.codec))?;
        if let Some(level) = self.level {
            write!(f, ":{level}")?;
        }
        if let Some(preset) = self.preset {
            write!(f, ":{}", preset_name(preset))?;
        }
        if let Some(mb) = self.dict_size_mb {
            write!(f, ":dict={mb}")?;
        }
        Ok(())
    }
}

fn split_rule(line: &str) -> Result<(&str, &str), String> {
    let arrow = line.find("->");
    let eq = line.find('=');
    match (arrow, eq) {
        (Some(a), Some(e)) if e < a => Ok((&line[..e], &line[e + 1..])),
        (Some(a), _) => Ok((&line[..a], &line[a + 2..])),
        (None, Some(e)) => Ok((&line[..e], &line[e + 1..])),
        (None, None) => Err(format!(
            "expected 'pattern = codec' or 'pattern -> codec' (got '{line}')"
        )),
    }
}

fn parse_level(value: &str) -> Result<i32, String> {
    let level: i32 = value
        .parse()
        .map_err(|_| format!("invalid compression level '{value}'"))?;
    if !(0..=22).contains(&level) {
        return Err(format!(
            "compression level must be between 0 and 22 (got {level})"
        ));
    }
    Ok(level)
}

fn parse_preset(value: &str) -> Result<CompressionPreset, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "fast" | "speed" => Ok(CompressionPreset::Fast),
        "balanced" | "normal" | "medium" => Ok(CompressionPreset::Balanced),
        "ultra" | "max" | "maximum" | "best" => Ok(CompressionPreset::Ultra),
        "custom" => Ok(CompressionPreset::Custom),
        other => Err(format!(
            "unknown preset '{other}' (expected fast, balanced, ultra or custom)"
        )),
    }
}

/// Parse a multi-line rule list (blank lines and `#` comments are ignored).
pub fn parse_rules(text: &str) -> Result<Vec<CompressRule>, String> {
    let mut rules = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let rule = CompressRule::parse(line).map_err(|e| format!("line {}: {e}", idx + 1))?;
        rules.push(rule);
    }
    Ok(rules)
}

/// Canonical lowercase name of a codec (as accepted in rule specs and shown in UI).
pub fn codec_name(codec: CodecChoice) -> &'static str {
    match codec {
        CodecChoice::Auto => "auto",
        CodecChoice::Store => "store",
        CodecChoice::Deflate => "deflate",
        CodecChoice::Zstd => "zstd",
        CodecChoice::Lzma2 => "lzma2",
        CodecChoice::Lzma => "lzma",
        CodecChoice::BZip2 => "bzip2",
        CodecChoice::Ppmd => "ppmd",
    }
}

/// Parse a codec name (case-insensitive, with common aliases).
pub fn parse_codec_name(name: &str) -> Option<CodecChoice> {
    match name.trim().to_ascii_lowercase().as_str() {
        "auto" | "default" => Some(CodecChoice::Auto),
        "store" | "stored" | "copy" | "none" => Some(CodecChoice::Store),
        "deflate" | "zlib" => Some(CodecChoice::Deflate),
        "zstd" | "zst" => Some(CodecChoice::Zstd),
        "lzma2" | "xz" => Some(CodecChoice::Lzma2),
        "lzma" | "lzma1" => Some(CodecChoice::Lzma),
        "bzip2" | "bz2" => Some(CodecChoice::BZip2),
        "ppmd" | "ppm" => Some(CodecChoice::Ppmd),
        _ => None,
    }
}

/// Canonical lowercase name of a preset.
pub fn preset_name(preset: CompressionPreset) -> &'static str {
    match preset {
        CompressionPreset::Fast => "fast",
        CompressionPreset::Balanced => "balanced",
        CompressionPreset::Ultra => "ultra",
        CompressionPreset::Custom => "custom",
    }
}

/// Whether `pattern` matches an archive-relative path.
///
/// Patterns without `/` are matched against the file name at any depth.
/// Supports `*`, `?`, `**`, case-insensitive matching, and a trailing `/`
/// (directory prefix, equivalent to `pattern/**`).
pub fn pattern_matches(pattern: &str, archive_path: &str) -> bool {
    let mut pat = pattern.trim().replace('\\', "/");
    while let Some(stripped) = pat.strip_prefix("./") {
        pat = stripped.to_string();
    }
    let pat = pat.trim_start_matches('/');
    if pat.is_empty() {
        return false;
    }
    let mut pat = pat.to_string();
    if pat.ends_with('/') {
        pat.push_str("**");
    }
    let path = archive_path
        .replace('\\', "/")
        .trim_start_matches("./")
        .trim_start_matches('/')
        .to_string();
    if path.is_empty() {
        return false;
    }

    if !pat.contains('/') {
        let basename = path.rsplit('/').next().unwrap_or(&path);
        return match_segment(pat.as_bytes(), basename.as_bytes());
    }

    let pat_segs: Vec<&[u8]> = pat.split('/').map(str::as_bytes).collect();
    let path_segs: Vec<&[u8]> = path.split('/').map(str::as_bytes).collect();
    match_segments(&pat_segs, &path_segs)
}

fn match_segments(pat: &[&[u8]], path: &[&[u8]]) -> bool {
    if pat.is_empty() {
        return path.is_empty();
    }
    if pat[0] == b"**" {
        // `**` matches zero segments...
        if match_segments(&pat[1..], path) {
            return true;
        }
        // ...or consumes one segment and stays active.
        return !path.is_empty() && match_segments(pat, &path[1..]);
    }
    if path.is_empty() {
        return pat.iter().all(|seg| *seg == b"**");
    }
    match_segment(pat[0], path[0]) && match_segments(&pat[1..], &path[1..])
}

/// Single path-segment wildcard match (`*` = any run, `?` = one byte), ASCII case-insensitive.
fn match_segment(pat: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        if p < pat.len() && (pat[p] == b'?' || pat[p].eq_ignore_ascii_case(&text[t])) {
            p += 1;
            t += 1;
        } else if p < pat.len() && pat[p] == b'*' {
            star = Some((p, t));
            p += 1;
        } else if let Some((sp, st)) = star {
            p = sp + 1;
            t = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    while p < pat.len() && pat[p] == b'*' {
        p += 1;
    }
    p == pat.len()
}

/// Resolved per-file compression strategy produced by a matching rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileStrategy {
    /// Concrete codec for this file (never `Auto`).
    pub codec: CodecChoice,
    /// Effective preset (rule preset, else archive-wide preset).
    pub preset: CompressionPreset,
    /// Rule level override, or the archive level when the rule does not set a preset.
    pub level: Option<i32>,
    /// Rule dictionary override, else archive dictionary.
    pub dict_size_mb: Option<u32>,
}

/// Resolve the rule-based strategy for one file.
///
/// Returns `None` when no rule matches or when the last matching rule explicitly
/// asks for `auto` (fall back to the archive-wide codec + Smart Store).
pub fn resolve_file_strategy(opts: &CompressOptions, archive_path: &str) -> Option<FileStrategy> {
    if opts.rules.is_empty() {
        return None;
    }
    let rule = opts.rules.iter().rev().find(|r| r.matches(archive_path))?;
    if rule.codec == CodecChoice::Auto {
        return None;
    }
    Some(FileStrategy {
        codec: rule.codec,
        preset: rule.preset.unwrap_or(opts.preset),
        level: rule.level.or_else(|| {
            if rule.preset.is_some() {
                None
            } else {
                opts.level
            }
        }),
        dict_size_mb: rule.dict_size_mb.or(opts.dict_size_mb),
    })
}

/// Preset-derived default level used when a rule does not give an explicit level.
///
/// These mirror the CLI / GUI level defaults per codec so `zstd:ultra` means the
/// strongest Zstd level rather than the codec's bare default.
pub fn preset_default_level(codec: CodecChoice, preset: CompressionPreset) -> i32 {
    match codec {
        CodecChoice::Store | CodecChoice::Auto => 0,
        CodecChoice::Deflate => match preset {
            CompressionPreset::Fast => 1,
            CompressionPreset::Balanced => 6,
            CompressionPreset::Ultra => 9,
            CompressionPreset::Custom => 6,
        },
        CodecChoice::Zstd => match preset {
            CompressionPreset::Fast => 1,
            CompressionPreset::Balanced => 9,
            CompressionPreset::Ultra => 19,
            CompressionPreset::Custom => 9,
        },
        CodecChoice::Lzma2 | CodecChoice::Lzma => match preset {
            CompressionPreset::Fast => 1,
            CompressionPreset::Balanced => 5,
            CompressionPreset::Ultra => 9,
            CompressionPreset::Custom => 6,
        },
        CodecChoice::BZip2 | CodecChoice::Ppmd => match preset {
            CompressionPreset::Fast => 1,
            CompressionPreset::Balanced => 6,
            CompressionPreset::Ultra => 9,
            CompressionPreset::Custom => 6,
        },
    }
}

/// Effective level for a resolved strategy (explicit level wins over the preset).
pub fn effective_level(strategy: &FileStrategy) -> i32 {
    strategy
        .level
        .unwrap_or_else(|| preset_default_level(strategy.codec, strategy.preset))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts_with(rules: &[(&str, CodecChoice)]) -> CompressOptions {
        CompressOptions {
            rules: rules
                .iter()
                .map(|(p, c)| CompressRule::new(*p, *c))
                .collect(),
            ..Default::default()
        }
    }

    #[test]
    fn parse_equals_and_arrow_forms() {
        let r = CompressRule::parse("*.log=zstd:ultra").unwrap();
        assert_eq!(r.pattern, "*.log");
        assert_eq!(r.codec, CodecChoice::Zstd);
        assert_eq!(r.preset, Some(CompressionPreset::Ultra));
        assert_eq!(r.level, None);
        assert_eq!(r.to_string(), "*.log = zstd:ultra");

        let r = CompressRule::parse("*.log -> zstd ultra").unwrap();
        assert_eq!(r.codec, CodecChoice::Zstd);
        assert_eq!(r.preset, Some(CompressionPreset::Ultra));

        let r = CompressRule::parse("*.db=lzma2:9").unwrap();
        assert_eq!(r.codec, CodecChoice::Lzma2);
        assert_eq!(r.level, Some(9));

        let r = CompressRule::parse("*.db->lzma2:dict=64").unwrap();
        assert_eq!(r.dict_size_mb, Some(64));
        assert_eq!(r.to_string(), "*.db = lzma2:dict=64");

        let r = CompressRule::parse("*.png = store").unwrap();
        assert_eq!(r.codec, CodecChoice::Store);
        assert_eq!(r.to_string(), "*.png = store");

        let r = CompressRule::parse("**/cache/**=store").unwrap();
        assert_eq!(r.pattern, "**/cache/**");
    }

    #[test]
    fn parse_rejects_bad_specs() {
        assert!(CompressRule::parse("*.log").is_err());
        assert!(CompressRule::parse("=zstd").is_err());
        assert!(CompressRule::parse("*.log=unknown").is_err());
        assert!(CompressRule::parse("*.log=zstd:99").is_err());
        assert!(CompressRule::parse("*.log=zstd:slow").is_err());
        assert!(CompressRule::parse("*.log=store:9").is_err());
        assert!(CompressRule::parse("*.log=lzma2:dict=0").is_err());
        assert!(CompressRule::parse("*.log=lzma2:dict=999").is_err());
        assert!(CompressRule::parse("*.log=lzma2:dict=abc").is_err());
    }

    #[test]
    fn parse_multi_line_rules_skips_comments_and_blank_lines() {
        let rules = parse_rules("# comment\n\n*.log = zstd:ultra\n*.png = store\n").unwrap();
        assert_eq!(rules.len(), 2);
        assert!(parse_rules("*.log = nope\n").is_err());
    }

    #[test]
    fn glob_matching_rules() {
        // Extension patterns match at any depth (basename match).
        assert!(pattern_matches("*.log", "a.log"));
        assert!(pattern_matches("*.log", "deep/dir/a.LOG"));
        assert!(!pattern_matches("*.log", "deep/dir/a.log.bak"));

        // Patterns with `/` match the archive path.
        assert!(pattern_matches("logs/*.log", "logs/a.log"));
        assert!(!pattern_matches("logs/*.log", "other/logs/a.log"));

        // `**` spans zero or more segments.
        assert!(pattern_matches("**/cache/**", "cache/a.bin"));
        assert!(pattern_matches("**/cache/**", "src/cache/deep/a.bin"));
        assert!(pattern_matches("src/**/*.rs", "src/main.rs"));
        assert!(pattern_matches("src/**/*.rs", "src/a/b/main.rs"));
        assert!(!pattern_matches("src/**/*.rs", "tests/main.rs"));

        // Trailing slash means directory prefix.
        assert!(pattern_matches("node_modules/", "node_modules/foo.js"));
        assert!(!pattern_matches("node_modules/", "src/node_modules/foo.js"));

        // `?` matches exactly one character.
        assert!(pattern_matches("file?.txt", "file1.txt"));
        assert!(!pattern_matches("file?.txt", "file12.txt"));

        // Backslashes in archive paths are normalised.
        assert!(pattern_matches("logs/*.log", "logs\\a.log"));
    }

    #[test]
    fn resolution_last_match_wins_and_bypasses_smart_store() {
        let opts = opts_with(&[
            ("*.log", CodecChoice::Zstd),
            ("*.png", CodecChoice::Store),
            ("logs/keep.log", CodecChoice::Lzma2),
            ("*.tmp", CodecChoice::Auto),
        ]);
        let s = resolve_file_strategy(&opts, "src/debug.log").unwrap();
        assert_eq!(s.codec, CodecChoice::Zstd);

        let s = resolve_file_strategy(&opts, "logs/keep.log").unwrap();
        assert_eq!(s.codec, CodecChoice::Lzma2);

        let s = resolve_file_strategy(&opts, "img/photo.png").unwrap();
        assert_eq!(s.codec, CodecChoice::Store);

        // Explicit `auto` hands the file back to the default path.
        assert!(resolve_file_strategy(&opts, "cache/x.tmp").is_none());
        // Unmatched file uses the default path.
        assert!(resolve_file_strategy(&opts, "src/main.rs").is_none());
    }

    #[test]
    fn level_and_preset_resolution() {
        let mut opts = opts_with(&[("*.log", CodecChoice::Zstd), ("*.db", CodecChoice::Lzma2)]);
        opts.preset = CompressionPreset::Balanced;
        opts.level = Some(3);
        opts.dict_size_mb = Some(32);

        // Rule without level/preset inherits archive-wide level and dictionary.
        let s = resolve_file_strategy(&opts, "a.log").unwrap();
        assert_eq!(s.level, Some(3));
        assert_eq!(s.dict_size_mb, Some(32));
        assert_eq!(effective_level(&s), 3);

        // Rule with a preset overrides the global level and picks tier defaults.
        let mut rule = CompressRule::new("*.log", CodecChoice::Zstd);
        rule.preset = Some(CompressionPreset::Ultra);
        opts.rules = vec![rule];
        let s = resolve_file_strategy(&opts, "a.log").unwrap();
        assert_eq!(s.level, None);
        assert_eq!(effective_level(&s), 19);

        // Rule with an explicit level keeps it.
        let mut rule = CompressRule::new("*.db", CodecChoice::Lzma2);
        rule.level = Some(7);
        opts.rules = vec![rule];
        let s = resolve_file_strategy(&opts, "a.db").unwrap();
        assert_eq!(effective_level(&s), 7);
    }
}
