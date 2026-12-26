//! `hzip analyze` — pre-compression smart analysis.
//!
//! Mirrors the GUI compress dialog's "smart suggestions" panel: duplicate
//! detection via BLAKE3, space-usage Top-N directories / extensions, small
//! structured-text (Zstd dictionary) hints and suggested mixed-compression rules.

use anyhow::Result;
use hyperzip_core::composition::CompressionAdvice;
use hyperzip_core::types::CompressOptions;
use hyperzip_core::HyperEngine;
use std::path::PathBuf;

pub(crate) fn analyze(
    inputs: Vec<PathBuf>,
    exclude: Vec<String>,
    gitignore: bool,
    privacy: bool,
    _top: usize,
    rules_only: bool,
    json_mode: bool,
) -> Result<()> {
    if inputs.is_empty() {
        anyhow::bail!("at least one input file or folder is required");
    }
    let opts = CompressOptions {
        exclude_patterns: exclude,
        respect_gitignore: gitignore,
        privacy_mode: privacy,
        ..Default::default()
    };

    let composition = HyperEngine::summarize_inputs(&inputs, &opts)?;
    let analysis = HyperEngine::analyze_inputs(&inputs, &opts)?;

    if rules_only {
        if json_mode {
            println!(
                "{}",
                serde_json::json!({ "suggested_rules": analysis.suggested_rules })
            );
        } else if analysis.suggested_rules.is_empty() {
            println!("No mixed-compression rules suggested for this input set.");
        } else {
            for rule in &analysis.suggested_rules {
                println!("{rule}");
            }
        }
        return Ok(());
    }

    let advice = CompressionAdvice::from_parts(&composition, Some(&analysis));

    if json_mode {
        println!(
            "{}",
            serde_json::json!({
                "composition": composition,
                "analysis": analysis,
                "advice": advice,
            })
        );
        return Ok(());
    }

    println!(
        "Analyzed {} file(s), {} bytes",
        analysis.total_files, analysis.total_bytes
    );
    if composition.total_files > 0 {
        println!("Content: {}", composition.summary_en());
    }

    println!();
    println!("Top extensions:");
    for u in &analysis.top_extensions {
        println!(
            "  {:<12} {:>6} file(s)  {:>10}  ({:.1}%)",
            if u.label.is_empty() {
                "(none)"
            } else {
                &u.label
            },
            u.files,
            crate::util::format_bytes(u.bytes),
            u.percent_of(analysis.total_bytes)
        );
    }

    println!();
    println!("Top directories:");
    for u in &analysis.top_directories {
        println!(
            "  {:<40} {:>6} file(s)  {:>10}  ({:.1}%)",
            if u.label.is_empty() {
                "(root)"
            } else {
                &u.label
            },
            u.files,
            crate::util::format_bytes(u.bytes),
            u.percent_of(analysis.total_bytes)
        );
    }

    if analysis.has_duplicates() {
        println!();
        println!(
            "Duplicate content: {} redundant file(s), {} reclaimable ({:.1}% of input)",
            analysis.duplicate_file_count,
            crate::util::format_bytes(analysis.duplicate_bytes),
            analysis.duplicate_percent()
        );
        for g in analysis.duplicate_groups.iter().take(10) {
            println!(
                "  {} x{} ({} bytes each) e.g. {}",
                g.paths.len(),
                &g.hash[..g.hash.len().min(12)],
                g.size,
                g.paths[0]
            );
        }
    }

    if analysis.suggests_zstd_dictionary() {
        println!();
        println!(
            "Zstd dictionary recommended: {} small structured-text file(s) ({} bytes)",
            analysis.small_text_files, analysis.small_text_bytes
        );
    }

    if !analysis.suggested_rules.is_empty() {
        println!();
        println!("Suggested mixed-compression rules:");
        for rule in &analysis.suggested_rules {
            println!("  {rule}");
        }
    }

    println!();
    println!(
        "Recommendation: {} — estimated ratio {}",
        advice.format_label(),
        advice.estimate_text("en")
    );
    Ok(())
}
