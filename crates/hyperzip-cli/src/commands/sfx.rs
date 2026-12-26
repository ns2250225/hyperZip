use crate::cli::args::{CliCodec, CliPreset, CliSfxLang, CliSfxPayload};
use crate::util::{format_bytes, make_progress_callback};
use anyhow::{Context, Result};
use hyperzip_core::sfx::{locate_sfx_stub, SfxSpec, SfxVersionInfo};
use hyperzip_core::sfx_sign::SfxSignOptions;
use hyperzip_core::types::{CancelToken, CompressOptions};
use hyperzip_core::HyperEngine;
use hyperzip_win::cpu::CoreMode;
use std::path::PathBuf;

/// Presentation / signing options for a generated SFX executable.
pub(crate) struct SfxPackageMeta {
    pub icon: Option<PathBuf>,
    pub company: Option<String>,
    pub product: Option<String>,
    pub description: Option<String>,
    pub copyright: Option<String>,
    pub file_version: Option<String>,
    pub product_version: Option<String>,
    pub sign_cert: Option<PathBuf>,
    pub sign_password: Option<String>,
    pub sign_thumbprint: Option<String>,
    pub timestamp_url: Option<String>,
    pub signtool: Option<PathBuf>,
}

impl SfxPackageMeta {
    fn has_version_info(&self) -> bool {
        self.company.is_some()
            || self.product.is_some()
            || self.description.is_some()
            || self.copyright.is_some()
            || self.file_version.is_some()
            || self.product_version.is_some()
    }

    fn signing_requested(&self) -> bool {
        self.sign_cert.is_some()
            || self.sign_thumbprint.is_some()
            || self.sign_password.is_some()
            || self.timestamp_url.is_some()
            || self.signtool.is_some()
    }
}

/// Packager-facing SFX format warning (SmartScreen / AV false positives, compatibility).
fn sfx_format_warning(lang: &str) -> &'static str {
    let lower = lang.to_ascii_lowercase();
    if lower.starts_with("zh") {
        "生成 .exe 可能触发 Windows SmartScreen 或杀软拦截；仅在收件人没有解压软件时使用，否则优先选 .zip。"
    } else if lower.starts_with("ja") {
        ".exe を生成すると Windows SmartScreen やウイルス対策ソフトにブロックされる可能性があります。相手に解凍ソフトがない場合のみ使用し、通常は .zip を推奨します。"
    } else {
        "Generating an .exe may trigger Windows SmartScreen or antivirus blocks; use it only when recipients have no extraction software, otherwise prefer .zip."
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn create(
    output: PathBuf,
    inputs: Vec<PathBuf>,
    payload: CliSfxPayload,
    extract_dir: Option<String>,
    run: Option<String>,
    hint: Option<String>,
    title: Option<String>,
    lang: CliSfxLang,
    stub: Option<PathBuf>,
    password: Option<String>,
    encrypt_headers: bool,
    dry_run: bool,
    preset: CliPreset,
    codec: CliCodec,
    level: Option<i32>,
    dict_mb: Option<u32>,
    block_mb: Option<u32>,
    smart_store: bool,
    solid_cluster: bool,
    privacy: bool,
    delete_sources: bool,
    exclude: Vec<String>,
    gitignore: bool,
    no_zip_parallel: bool,
    meta: SfxPackageMeta,
    threads: Option<usize>,
    core_mode: CoreMode,
    json_mode: bool,
    cancel: &CancelToken,
) -> Result<()> {
    let payload_format = payload.into();
    let warning_lang = lang.warning_lang();
    let password = password.filter(|p| !p.is_empty());

    if encrypt_headers && !matches!(payload, CliSfxPayload::SevenZ) {
        eprintln!(
            "Note: --encrypt-headers only applies to the 7z payload format and is ignored for ZIP."
        );
    }

    let opts = CompressOptions {
        format: None,
        preset: preset.into(),
        codec: codec.into(),
        level,
        dict_size_mb: dict_mb,
        block_size_mb: block_mb,
        smart_store,
        solid_type_cluster: solid_cluster,
        password: password.clone(),
        encrypt_headers: encrypt_headers && matches!(payload, CliSfxPayload::SevenZ),
        comment: None,
        split_volume_size: None,
        recovery_percent: None,
        threads,
        core_mode,
        privacy_mode: privacy,
        delete_sources_after_compress: delete_sources,
        exclude_patterns: exclude,
        respect_gitignore: gitignore,
        zip_mt_zstd: !no_zip_parallel,
        zstd_dict: false,
        zstd_dict_max_size: None,
        tar_hardlink_dedup: false,
        rules: Vec::new(),
    };

    // Packager-facing pre-flight: file-type composition summary, risk warnings & format hint.
    let composition = HyperEngine::summarize_inputs(&inputs, &opts)?;
    let summary = composition.summary_for_lang(warning_lang);
    let mut warnings = Vec::new();
    warnings.push(sfx_format_warning(warning_lang).to_string());
    warnings.extend(composition.warnings_for_lang(warning_lang));

    if dry_run {
        if json_mode {
            println!(
                "{}",
                serde_json::json!({
                    "event": "sfx-summary",
                    "dry_run": true,
                    "output": output,
                    "payload_format": payload_format,
                    "composition": composition,
                    "summary": summary,
                    "warnings": warnings,
                    "icon": meta.icon,
                    "version_info": meta.has_version_info(),
                    "authenticode_signing": meta.signing_requested(),
                })
            );
        } else {
            println!("{summary}");
            for w in &warnings {
                println!("[Warning] {w}");
            }
        }
        return Ok(());
    }

    if json_mode {
        println!(
            "{}",
            serde_json::json!({
                "event": "sfx-summary",
                "composition": composition,
                "summary": summary,
                "warnings": warnings,
            })
        );
    } else {
        println!("Package contents: {summary}");
        for w in &warnings {
            eprintln!("[Warning] {w}");
        }
    }

    let package_description = meta.description.clone().or_else(|| title.clone());
    let version_info = if meta.has_version_info() {
        Some(SfxVersionInfo {
            company_name: meta.company.clone(),
            product_name: meta.product.clone(),
            file_description: package_description.clone(),
            file_version: Some(
                meta.file_version
                    .clone()
                    .unwrap_or_else(|| "1.0.0.0".into()),
            ),
            product_version: meta.product_version.clone(),
            legal_copyright: meta.copyright.clone(),
            original_filename: output.file_name().map(|s| s.to_string_lossy().into_owned()),
            internal_name: output.file_stem().map(|s| s.to_string_lossy().into_owned()),
            comments: None,
        })
    } else {
        None
    };
    let sign = if meta.signing_requested() {
        Some(SfxSignOptions {
            cert_file: meta.sign_cert,
            cert_password: meta.sign_password,
            cert_thumbprint: meta.sign_thumbprint,
            timestamp_url: meta.timestamp_url,
            description: package_description,
            signtool_path: meta.signtool,
            extra_args: Vec::new(),
        })
    } else {
        None
    };

    let stub_path = locate_sfx_stub(stub.as_deref())?;
    let stub_bytes = std::fs::read(&stub_path)
        .with_context(|| format!("failed to read SFX stub: {}", stub_path.display()))?;

    let spec = SfxSpec {
        payload_format,
        title,
        default_dir: extract_dir,
        run_command: run,
        encrypted: password.is_some(),
        password_hint: hint,
        language: lang.manifest_code(),
        composition: None,
        icon: meta.icon,
        version_info,
        sign,
    };

    let cb = make_progress_callback(json_mode);
    // Clone into the callback-friendly signature (create_sfx takes Option<&ProgressCallback>).
    let report = HyperEngine::create_sfx(
        &output,
        &inputs,
        &opts,
        &spec,
        &stub_bytes,
        cancel,
        Some(&cb),
    )?;

    if !json_mode {
        eprintln!();
        println!(
            "Created SFX {} ({} payload {} + stub {} = {}{}) in {} ms",
            report.output_path.display(),
            report.payload_format.label(),
            format_bytes(report.payload_bytes),
            format_bytes(report.stub_bytes),
            format_bytes(report.total_bytes),
            if report.encrypted {
                ", password protected"
            } else {
                ""
            },
            report.elapsed_ms
        );
        if let Some(ref dir) = report.default_dir {
            println!("Default extraction folder: {dir}");
        }
        if let Some(ref cmd) = report.run_command {
            println!("Run after extraction: {cmd}");
        }
        if report.icon_applied {
            println!("Custom icon embedded into PE resources");
        }
        if report.version_info_applied {
            println!("Version information embedded into PE resources");
        }
        if report.signed {
            println!(
                "Authenticode signed with signtool{}",
                report
                    .sign_tool
                    .as_deref()
                    .map(|p| format!(" ({p})"))
                    .unwrap_or_default()
            );
        }
    } else {
        println!(
            "{}",
            serde_json::json!({"event":"complete","result":report})
        );
    }
    Ok(())
}
