use super::*;

/// Compress-dialog format pills: the first four are shown as primary pills
/// (ZIP / 7Z / TAR.ZST / EXE SFX), the rest inside 高级选项.
const COMPRESS_FORMATS: &[(&str, &str)] = &[
    ("ZIP", ".zip"),
    ("7Z", ".7z"),
    ("TAR.ZST", ".tar.zst"),
    ("EXE (SFX)", ".exe"),
    ("TAR.GZ", ".tar.gz"),
    ("TAR.XZ", ".tar.xz"),
    ("TAR.BZ2", ".tar.bz2"),
    ("TAR.BR", ".tar.br"),
    ("TAR.LZ4", ".tar.lz4"),
    ("TAR", ".tar"),
];

/// Number of primary format pills (rest live under advanced options).
const COMPRESS_PRIMARY_FORMATS: usize = 4;

/// Index of the self-extracting `.exe` format pill inside [`COMPRESS_FORMATS`].
pub(crate) const COMPRESS_FORMAT_SFX_IDX: usize = 3;

/// Extension aliases (short forms included), longest first to avoid mismatches.
const COMPRESS_EXT_ALIASES: &[(&str, usize)] = &[
    (".tar.br", 7),
    (".tar.lz4", 8),
    (".tar.bz2", 6),
    (".tar.zst", 2),
    (".tar.gz", 4),
    (".tar.xz", 5),
    (".zip", 0),
    (".7z", 1),
    (".exe", 3),
    (".tar", 9),
    (".tbr", 7),
    (".tlz4", 8),
    (".tzst", 2),
    (".tgz", 4),
    (".txz", 5),
    (".tbz2", 6),
];

fn detect_compress_format(out: &str) -> Option<usize> {
    let lower = out.trim().to_lowercase();
    COMPRESS_EXT_ALIASES
        .iter()
        .find(|(ext, _)| lower.ends_with(ext))
        .map(|(_, idx)| *idx)
}

fn replace_output_ext(out: &str, new_ext: &str) -> String {
    let trimmed = out.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let lower = trimmed.to_lowercase();
    for (ext, _) in COMPRESS_EXT_ALIASES {
        if lower.ends_with(ext) {
            return format!("{}{}", &trimmed[..trimmed.len() - ext.len()], new_ext);
        }
    }
    format!("{trimmed}{new_ext}")
}

/// One encoder available for a given archive format, with its supported level range.
struct CodecSpec {
    codec: CodecChoice,
    label: &'static str,
    min: i32,
    max: i32,
    def: i32,
}

impl CodecSpec {
    /// `true` when this encoder has no level knob (Store): the slider is disabled.
    fn is_store(&self) -> bool {
        self.max == 0
    }
}

const ZIP_CODECS: &[CodecSpec] = &[
    CodecSpec {
        codec: CodecChoice::Deflate,
        label: "Deflate",
        min: 0,
        max: 9,
        def: 6,
    },
    CodecSpec {
        codec: CodecChoice::Zstd,
        label: "Zstd",
        min: 1,
        max: 19,
        def: 3,
    },
    CodecSpec {
        codec: CodecChoice::BZip2,
        label: "BZip2",
        min: 1,
        max: 9,
        def: 6,
    },
    CodecSpec {
        codec: CodecChoice::Store,
        label: "Store",
        min: 0,
        max: 0,
        def: 0,
    },
];

const SEVEN_Z_CODECS: &[CodecSpec] = &[
    CodecSpec {
        codec: CodecChoice::Lzma2,
        label: "LZMA2",
        min: 0,
        max: 9,
        def: 5,
    },
    CodecSpec {
        codec: CodecChoice::Lzma,
        label: "LZMA",
        min: 0,
        max: 9,
        def: 5,
    },
    CodecSpec {
        codec: CodecChoice::Zstd,
        label: "Zstd",
        min: 1,
        max: 19,
        def: 3,
    },
    CodecSpec {
        codec: CodecChoice::BZip2,
        label: "BZip2",
        min: 1,
        max: 9,
        def: 6,
    },
    CodecSpec {
        codec: CodecChoice::Ppmd,
        label: "PPMd",
        min: 0,
        max: 9,
        def: 5,
    },
    CodecSpec {
        codec: CodecChoice::Store,
        label: "Store",
        min: 0,
        max: 0,
        def: 0,
    },
];

const TAR_ZST_CODECS: &[CodecSpec] = &[CodecSpec {
    codec: CodecChoice::Zstd,
    label: "Zstd",
    min: 1,
    max: 22,
    def: 9,
}];
const TAR_GZ_CODECS: &[CodecSpec] = &[CodecSpec {
    codec: CodecChoice::Deflate,
    label: "Deflate / Gzip",
    min: 0,
    max: 9,
    def: 6,
}];
const TAR_XZ_CODECS: &[CodecSpec] = &[CodecSpec {
    codec: CodecChoice::Lzma2,
    label: "LZMA2 / XZ",
    min: 0,
    max: 9,
    def: 6,
}];
const TAR_BZ2_CODECS: &[CodecSpec] = &[CodecSpec {
    codec: CodecChoice::BZip2,
    label: "BZip2",
    min: 1,
    max: 9,
    def: 6,
}];
const TAR_BR_CODECS: &[CodecSpec] = &[CodecSpec {
    codec: CodecChoice::Store,
    label: "Brotli",
    min: 0,
    max: 11,
    def: 6,
}];
const TAR_CODECS: &[CodecSpec] = &[CodecSpec {
    codec: CodecChoice::Store,
    label: "Store",
    min: 0,
    max: 0,
    def: 0,
}];

/// Encoders available for one compress-dialog format pill, so unsupported
/// combinations can never be selected.
fn codec_specs_for_format(format_idx: usize) -> &'static [CodecSpec] {
    match format_idx {
        0 => ZIP_CODECS,
        1 => SEVEN_Z_CODECS,
        2 => TAR_ZST_CODECS,
        // SFX payload is a 7z archive by default.
        COMPRESS_FORMAT_SFX_IDX => SEVEN_Z_CODECS,
        4 => TAR_GZ_CODECS,
        5 => TAR_XZ_CODECS,
        6 => TAR_BZ2_CODECS,
        7 => TAR_BR_CODECS,
        _ => TAR_CODECS,
    }
}

/// One-line plain-language hint for the selected archive format
/// (compatibility / compression ratio / extra software / SmartScreen risk).
fn format_hint(lang: Language, format_idx: usize) -> &'static str {
    match format_idx {
        0 => tr(lang, Msg::FormatHintZip),
        1 => tr(lang, Msg::FormatHint7z),
        2 => tr(lang, Msg::FormatHintTarZst),
        COMPRESS_FORMAT_SFX_IDX => tr(lang, Msg::FormatHintSfx),
        _ => tr(lang, Msg::FormatHintGeneric),
    }
}

/// `true` for `.tar` / `.tar.*` output formats (TAR hard-link dedup supported).
fn format_supports_tar_hardlink(format_idx: usize) -> bool {
    format_idx != 0 && format_idx != 1 && format_idx != COMPRESS_FORMAT_SFX_IDX
}

/// `true` when Zstd custom dictionaries are honoured for this output (`.tar.zst` / `.zst`).
fn format_supports_zstd_dict(output: &str, format_idx: usize) -> bool {
    let lower = output.trim().to_lowercase();
    format_idx == 2 || (lower.ends_with(".zst") && !lower.ends_with(".tar.zst"))
}

impl HyperZipApp {
    /// Reset the custom-preset encoder + level to the defaults valid for `format_idx`
    /// (Standard `setActiveFormat → syncCustomControls`).
    pub(super) fn reset_codec_for_format(&mut self, format_idx: usize) {
        if let Some(first) = codec_specs_for_format(format_idx).first() {
            self.comp_codec = first.codec;
            self.comp_level = first.def;
        }
    }

    /// Apply the pre-compress recommendation (format + Zstd dict / Store) to the dialog.
    pub(super) fn apply_compression_advice(&mut self, advice: &hyperzip_core::CompressionAdvice) {
        let (idx, ext): (usize, &str) = match advice.format_id.as_str() {
            "store" => {
                self.comp_codec = CodecChoice::Store;
                (0, ".zip")
            }
            "7z" => (1, ".7z"),
            "tar.zst" => {
                self.reset_codec_for_format(2);
                self.comp_zstd_dict = advice.prefer_zstd_dict;
                self.comp_tar_hardlink = true;
                (2, ".tar.zst")
            }
            _ => {
                self.reset_codec_for_format(0);
                (0, ".zip")
            }
        };
        self.comp_format_idx = idx;
        if advice.format_id != "tar.zst" {
            self.reset_codec_for_format(idx);
            self.comp_zstd_dict = advice.prefer_zstd_dict && idx == 2;
        }
        let out = self.comp_output.trim().to_string();
        if !out.is_empty() {
            self.comp_output = replace_output_ext(&out, ext);
        }
    }

    pub(super) fn render_compress_dialog(&mut self, ctx: &Context) {
        let lang = self.config.language;
        let pal = theme::palette(&self.config, self.is_dark(), self.translucent_active);
        let mut header_close = false;
        let modal_w = theme::modal_width(ctx, 640.0);
        theme::modal_shell(ctx, "hz_dialog_compress", &pal, modal_w, |ui| {
            if theme::modal_header(
                ui,
                &pal,
                tr(lang, Msg::CompressTitle),
                tr(lang, Msg::BtnClose),
            ) {
                header_close = true;
            }
            ui.add_space(8.0);
            // 窗口过矮时内容区内部滚动，标题与底部按钮始终可见
            ui.style_mut().spacing.scroll = egui::style::ScrollStyle::thin();
            egui::ScrollArea::vertical()
                .auto_shrink([false, true])
                .max_height(theme::modal_body_max_height(ctx, 100.0))
                .show(ui, |ui| {
                    // 源文件 / 文件夹（复刻标准版：标签独立一行，行内仅 文件/文件夹 + 计数）
                    ui.label(
                        RichText::new(tr(lang, Msg::LabelSources))
                            .size(12.5)
                            .color(pal.text_muted),
                    );
                    ui.add_space(2.0);
                    ui.horizontal_wrapped(|ui| {
                        if theme::btn(ui, &pal, theme::Btn::new(tr(lang, Msg::BtnSelectFiles)))
                            .clicked()
                        {
                            if let Some(files) = rfd::FileDialog::new().pick_files() {
                                self.comp_inputs.extend(files);
                                if self.comp_output.is_empty() {
                                    if let Some(f) = self.comp_inputs.first() {
                                        self.comp_output = format!(
                                            "{}{}",
                                            f.display(),
                                            COMPRESS_FORMATS[self.comp_format_idx].1
                                        );
                                    }
                                }
                            }
                        }
                        if theme::btn(ui, &pal, theme::Btn::new(tr(lang, Msg::BtnSelectFolder)))
                            .clicked()
                        {
                            if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                                if self.comp_output.is_empty() {
                                    self.comp_output = format!(
                                        "{}{}",
                                        dir.display(),
                                        COMPRESS_FORMATS[self.comp_format_idx].1
                                    );
                                }
                                self.comp_inputs.push(dir);
                            }
                        }
                        ui.label(
                            RichText::new(
                                tr(lang, Msg::LabelSelectedCount)
                                    .replace("{count}", &self.comp_inputs.len().to_string()),
                            )
                            .size(12.0)
                            .color(pal.text_muted),
                        );
                    });

                    ui.add_space(6.0);
                    // 输出路径
                    ui.label(
                        RichText::new(tr(lang, Msg::LabelOutputPath))
                            .size(12.5)
                            .color(pal.text_muted),
                    );
                    ui.add_space(2.0);
                    ui.horizontal(|ui| {
                        ui.add(
                            theme::text_input(&mut self.comp_output)
                                .desired_width(ui.available_width() - 100.0)
                                .hint_text(tr(lang, Msg::OutputPathHint)),
                        );
                        if theme::btn(ui, &pal, theme::Btn::new(tr(lang, Msg::BtnBrowse))).clicked()
                        {
                            let mut dlg = rfd::FileDialog::new();
                            for (name, exts) in
                                hyperzip_core::types::ArchiveFormat::save_dialog_formats()
                            {
                                dlg = dlg.add_filter(*name, exts);
                            }
                            if let Some(p) = dlg.save_file() {
                                self.comp_output = p.to_string_lossy().into_owned();
                            }
                        }
                    });

                    ui.add_space(6.0);
                    // 压缩格式（复刻标准版：ZIP / 7Z / TAR.ZST 胶囊，更多格式在高级选项内）
                    ui.label(
                        RichText::new(tr(lang, Msg::LabelOutputFormat))
                            .size(12.5)
                            .color(pal.text_muted),
                    );
                    ui.add_space(2.0);
                    ui.horizontal_wrapped(|ui| {
                        let active = detect_compress_format(&self.comp_output)
                            .unwrap_or(self.comp_format_idx);
                        for (idx, (label, ext)) in COMPRESS_FORMATS
                            .iter()
                            .enumerate()
                            .take(COMPRESS_PRIMARY_FORMATS)
                        {
                            if theme::pill(ui, &pal, label, active == idx).clicked() {
                                self.comp_format_idx = idx;
                                self.reset_codec_for_format(idx);
                                if !self.comp_output.trim().is_empty() {
                                    self.comp_output = replace_output_ext(&self.comp_output, ext);
                                }
                            }
                        }
                    });
                    // 选中格式的一句话说明（兼容性 / 压缩率 / 额外软件 / SmartScreen 风险）
                    {
                        let active = detect_compress_format(&self.comp_output)
                            .unwrap_or(self.comp_format_idx);
                        let hint = format_hint(lang, active);
                        if active == COMPRESS_FORMAT_SFX_IDX {
                            ui.label(
                                RichText::new(format!("⚠ {hint}"))
                                    .size(11.5)
                                    .color(pal.warn),
                            );
                        } else {
                            ui.label(RichText::new(hint).size(11.5).color(pal.text_muted));
                        }
                    }
                    // 自解压包（SFX）选项：默认释放路径 / 解压后运行 / 标题 / 密码提示
                    if detect_compress_format(&self.comp_output).unwrap_or(self.comp_format_idx)
                        == COMPRESS_FORMAT_SFX_IDX
                    {
                        ui.add_space(4.0);
                        egui::Frame::new()
                            .fill(pal.faint)
                            .stroke(egui::Stroke::new(1.0_f32, pal.border))
                            .corner_radius(egui::CornerRadius::same(pal.radius_sm))
                            .inner_margin(egui::Margin::same(10))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new(tr(lang, Msg::LabelSfxOptions))
                                        .size(12.0)
                                        .strong()
                                        .color(pal.text),
                                );
                                ui.add_space(4.0);
                                ui.label(
                                    RichText::new(tr(lang, Msg::LabelSfxDefaultDir))
                                        .size(11.5)
                                        .color(pal.text_muted),
                                );
                                ui.add(
                                    theme::text_input(&mut self.comp_sfx_default_dir)
                                        .hint_text(tr(lang, Msg::SfxDefaultDirHint))
                                        .desired_width(ui.available_width()),
                                );
                                ui.label(
                                    RichText::new(tr(lang, Msg::LabelSfxRunCmd))
                                        .size(11.5)
                                        .color(pal.text_muted),
                                );
                                ui.add(
                                    theme::text_input(&mut self.comp_sfx_run_cmd)
                                        .hint_text(tr(lang, Msg::SfxRunCmdHint))
                                        .desired_width(ui.available_width()),
                                );
                                ui.label(
                                    RichText::new(tr(lang, Msg::LabelSfxTitle))
                                        .size(11.5)
                                        .color(pal.text_muted),
                                );
                                ui.add(
                                    theme::text_input(&mut self.comp_sfx_title)
                                        .hint_text(tr(lang, Msg::SfxTitleHint))
                                        .desired_width(ui.available_width()),
                                );
                                ui.label(
                                    RichText::new(tr(lang, Msg::LabelSfxPwdHint))
                                        .size(11.5)
                                        .color(pal.text_muted),
                                );
                                ui.add(
                                    theme::text_input(&mut self.comp_sfx_pwd_hint)
                                        .hint_text(tr(lang, Msg::SfxPwdHintPlaceholder))
                                        .desired_width(ui.available_width()),
                                );
                            });
                    }
                    // 包内文件类型汇总 + 预压缩智能分析（重复文件 / Top N 占用 / 小文本字典建议）
                    {
                        if self.comp_inputs.is_empty() {
                            if !self.comp_composition_key.is_empty() {
                                self.comp_composition = None;
                                self.comp_composition_key.clear();
                            }
                            self.comp_analysis = None;
                            self.comp_analysis_rx = None;
                        }
                        // Keyed on the input list only (not on every keystroke of the exclude
                        // box) so directory walks / BLAKE3 hashing are not repeated while typing.
                        let comp_key = format!("{:?}|{}", self.comp_inputs, self.comp_privacy_mode);
                        if !self.comp_inputs.is_empty() && self.comp_composition_key != comp_key {
                            let opts = self.build_compress_options();
                            self.comp_composition =
                                HyperEngine::summarize_inputs(&self.comp_inputs, &opts).ok();
                            self.comp_composition_key = comp_key;
                            // Hash-based duplicate analysis runs on a worker thread to keep the
                            // dialog responsive while BLAKE3 scans large input trees.
                            let inputs = self.comp_inputs.clone();
                            let analysis_opts = opts.clone();
                            let (analysis_tx, analysis_rx) = std::sync::mpsc::channel();
                            std::thread::spawn(move || {
                                let result =
                                    HyperEngine::analyze_inputs(&inputs, &analysis_opts).ok();
                                let _ = analysis_tx.send(result);
                            });
                            self.comp_analysis = None;
                            self.comp_analysis_rx = Some(analysis_rx);
                        }
                        if let Some(rx) = self.comp_analysis_rx.take() {
                            match rx.try_recv() {
                                Ok(result) => {
                                    self.comp_analysis = result;
                                }
                                Err(std::sync::mpsc::TryRecvError::Empty) => {
                                    self.comp_analysis_rx = Some(rx);
                                    ctx.request_repaint_after(std::time::Duration::from_millis(
                                        120,
                                    ));
                                }
                                Err(std::sync::mpsc::TryRecvError::Disconnected) => {}
                            }
                        }
                        if let Some(comp) = self.comp_composition.clone() {
                            if comp.total_files > 0 {
                                ui.add_space(4.0);
                                let high_risk = comp.has_high_risk();
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(
                                        RichText::new(tr(lang, Msg::LabelComposition))
                                            .size(11.5)
                                            .color(pal.text_muted),
                                    );
                                    ui.label(
                                        RichText::new(comp.summary_for_lang(lang.code()))
                                            .size(11.5)
                                            .strong()
                                            .color(if high_risk { pal.warn } else { pal.text }),
                                    );
                                });
                                if high_risk {
                                    for w in comp.warnings_for_lang(lang.code()) {
                                        ui.label(
                                            RichText::new(format!("⚠ {w}"))
                                                .size(11.5)
                                                .color(pal.warn),
                                        );
                                    }
                                }
                            }
                        }
                        if !self.comp_inputs.is_empty() {
                            let active_fmt = detect_compress_format(&self.comp_output)
                                .unwrap_or(self.comp_format_idx);
                            let analysis_pending = self.comp_analysis_rx.is_some();
                            let analysis = self.comp_analysis.clone();
                            ui.add_space(4.0);
                            egui::Frame::new()
                                .fill(pal.faint)
                                .stroke(egui::Stroke::new(1.0_f32, pal.border))
                                .corner_radius(egui::CornerRadius::same(pal.radius_sm))
                                .inner_margin(egui::Margin::same(10))
                                .show(ui, |ui| {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(
                                            RichText::new(tr(lang, Msg::LabelSmartSuggestions))
                                                .size(12.0)
                                                .strong()
                                                .color(pal.text),
                                        );
                                        if analysis_pending {
                                            ui.label(
                                                RichText::new(tr(lang, Msg::AnalysisPending))
                                                    .size(11.0)
                                                    .color(pal.text_muted),
                                            );
                                        }
                                    });
                                    // 推荐格式 + 预估压缩率（组合采样 + 预压缩分析）
                                    let advice = self.comp_composition.as_ref().map(|comp| {
                                        hyperzip_core::CompressionAdvice::from_parts(
                                            comp,
                                            analysis.as_ref(),
                                        )
                                    });
                                    let mut apply_advice = false;
                                    if let Some(adv) = advice.as_ref() {
                                        if adv.total_files > 0 {
                                            ui.add_space(2.0);
                                            ui.horizontal_wrapped(|ui| {
                                                ui.label(
                                                    RichText::new(tr(lang, Msg::AdviceTitle))
                                                        .size(11.5)
                                                        .color(pal.text_muted),
                                                );
                                                ui.label(
                                                    RichText::new(format!(
                                                        "{} · {} {}",
                                                        adv.format_label(),
                                                        tr(lang, Msg::AdviceRatio),
                                                        adv.estimate_text(lang.code())
                                                    ))
                                                    .size(11.5)
                                                    .strong()
                                                    .color(if adv.prefer_store {
                                                        pal.warn
                                                    } else {
                                                        pal.ok
                                                    }),
                                                );
                                                let applied = (adv.format_id == "store"
                                                    && self.comp_codec == CodecChoice::Store)
                                                    || (adv.format_id == "tar.zst"
                                                        && active_fmt == 2
                                                        && (!adv.prefer_zstd_dict
                                                            || self.comp_zstd_dict))
                                                    || (adv.format_id == "zip" && active_fmt == 0)
                                                    || (adv.format_id == "7z" && active_fmt == 1);
                                                if applied {
                                                    ui.label(
                                                        RichText::new(tr(lang, Msg::AdviceApplied))
                                                            .size(11.0)
                                                            .color(pal.text_muted),
                                                    );
                                                } else if theme::btn(
                                                    ui,
                                                    &pal,
                                                    theme::Btn::new(tr(lang, Msg::AdviceApply))
                                                        .small(),
                                                )
                                                .clicked()
                                                {
                                                    apply_advice = true;
                                                }
                                            });
                                            for reason in adv.reasons_for_lang(lang.code()) {
                                                ui.label(
                                                    RichText::new(format!("→ {reason}"))
                                                        .size(11.0)
                                                        .color(pal.text_muted),
                                                );
                                            }
                                            if adv.confidence == "low" {
                                                ui.label(
                                                    RichText::new(tr(
                                                        lang,
                                                        Msg::AdviceLowConfidence,
                                                    ))
                                                    .size(10.5)
                                                    .color(pal.text_muted),
                                                );
                                            }
                                        }
                                    }
                                    if apply_advice {
                                        if let Some(adv) = advice.as_ref() {
                                            self.apply_compression_advice(adv);
                                        }
                                    }
                                    let Some(a) = analysis.as_ref() else {
                                        return;
                                    };
                                    if a.suggests_zstd_dictionary() {
                                        let msg = tr(lang, Msg::SuggestionZstdDict)
                                            .replace("{files}", &a.small_text_files.to_string())
                                            .replace("{size}", &fmt_bytes(a.small_text_bytes));
                                        ui.label(
                                            RichText::new(format!("💡 {msg}"))
                                                .size(11.5)
                                                .color(pal.text),
                                        );
                                        if format_supports_zstd_dict(&self.comp_output, active_fmt)
                                        {
                                            if self.comp_zstd_dict {
                                                ui.label(
                                                    RichText::new(format!(
                                                        "✓ {}",
                                                        tr(lang, Msg::LabelZstdDict)
                                                    ))
                                                    .size(11.0)
                                                    .color(pal.ok),
                                                );
                                            } else if theme::btn(
                                                ui,
                                                &pal,
                                                theme::Btn::new(tr(lang, Msg::BtnEnableZstdDict))
                                                    .small(),
                                            )
                                            .clicked()
                                            {
                                                self.comp_zstd_dict = true;
                                            }
                                        } else if theme::btn(
                                            ui,
                                            &pal,
                                            theme::Btn::new(tr(lang, Msg::BtnSwitchToTarZstDict))
                                                .small(),
                                        )
                                        .clicked()
                                        {
                                            self.comp_format_idx = 2;
                                            self.reset_codec_for_format(2);
                                            let out = self.comp_output.trim().to_string();
                                            if !out.is_empty() {
                                                let lower = out.to_lowercase();
                                                self.comp_output = if lower.ends_with(".tar.zst") {
                                                    out
                                                } else if lower.ends_with(".zst") {
                                                    format!("{}.tar.zst", &out[..out.len() - 4])
                                                } else {
                                                    replace_output_ext(&out, ".tar.zst")
                                                };
                                            }
                                            self.comp_zstd_dict = true;
                                        }
                                    }
                                    if a.has_duplicates() {
                                        let msg = tr(lang, Msg::SuggestionDuplicates)
                                            .replace(
                                                "{groups}",
                                                &a.duplicate_groups.len().to_string(),
                                            )
                                            .replace("{files}", &a.duplicate_file_count.to_string())
                                            .replace("{size}", &fmt_bytes(a.duplicate_bytes))
                                            .replace(
                                                "{pct}",
                                                &format!("{:.1}", a.duplicate_percent()),
                                            );
                                        ui.label(
                                            RichText::new(format!("♻ {msg}"))
                                                .size(11.5)
                                                .color(pal.text),
                                        );
                                        if format_supports_tar_hardlink(active_fmt) {
                                            ui.checkbox(
                                                &mut self.comp_tar_hardlink,
                                                tr(lang, Msg::LabelTarHardlinkDedup),
                                            )
                                            .on_hover_text(tr(lang, Msg::TarHardlinkDedupTip));
                                        }
                                    }
                                    if !a.top_directories.is_empty() || !a.top_extensions.is_empty()
                                    {
                                        ui.add_space(2.0);
                                        let top_n =
                                            a.top_directories.len().max(a.top_extensions.len());
                                        let title = tr(lang, Msg::UsageTitle)
                                            .replace("{n}", &top_n.to_string());
                                        egui::CollapsingHeader::new(
                                            RichText::new(title).size(11.5).color(pal.text_muted),
                                        )
                                        .id_salt("comp_usage_topn")
                                        .default_open(true)
                                        .show(ui, |ui| {
                                            ui.columns(2, |cols| {
                                                cols[0].label(
                                                    RichText::new(tr(lang, Msg::UsageTopDirs))
                                                        .size(11.0)
                                                        .strong()
                                                        .color(pal.text_muted),
                                                );
                                                for u in &a.top_directories {
                                                    let label = if u.label.is_empty() {
                                                        tr(lang, Msg::UsageRootDir).to_string()
                                                    } else {
                                                        u.label.clone()
                                                    };
                                                    cols[0].horizontal_wrapped(|ui| {
                                                        ui.label(
                                                            RichText::new(label)
                                                                .size(11.0)
                                                                .color(pal.text),
                                                        );
                                                        ui.label(
                                                            RichText::new(format!(
                                                                "{} · {:.1}%",
                                                                fmt_bytes(u.bytes),
                                                                u.percent_of(a.total_bytes)
                                                            ))
                                                            .size(10.5)
                                                            .color(pal.text_muted),
                                                        );
                                                    });
                                                }
                                                cols[1].label(
                                                    RichText::new(tr(lang, Msg::UsageTopExts))
                                                        .size(11.0)
                                                        .strong()
                                                        .color(pal.text_muted),
                                                );
                                                for u in &a.top_extensions {
                                                    let label = if u.label.is_empty() {
                                                        tr(lang, Msg::UsageNoExtension).to_string()
                                                    } else {
                                                        format!(".{}", u.label)
                                                    };
                                                    cols[1].horizontal_wrapped(|ui| {
                                                        ui.label(
                                                            RichText::new(label)
                                                                .size(11.0)
                                                                .color(pal.text),
                                                        );
                                                        ui.label(
                                                            RichText::new(format!(
                                                                "{} · {:.1}%",
                                                                fmt_bytes(u.bytes),
                                                                u.percent_of(a.total_bytes)
                                                            ))
                                                            .size(10.5)
                                                            .color(pal.text_muted),
                                                        );
                                                    });
                                                }
                                            });
                                            if !a.suggested_rules.is_empty() {
                                                ui.add_space(2.0);
                                                ui.label(
                                                    RichText::new(tr(
                                                        lang,
                                                        Msg::SuggestedRulesTitle,
                                                    ))
                                                    .size(11.0)
                                                    .color(pal.text_muted),
                                                );
                                                for rule in &a.suggested_rules {
                                                    ui.horizontal_wrapped(|ui| {
                                                        ui.label(
                                                            RichText::new(rule)
                                                                .size(11.0)
                                                                .monospace()
                                                                .color(pal.text),
                                                        );
                                                        if theme::btn(
                                                            ui,
                                                            &pal,
                                                            theme::Btn::new(tr(
                                                                lang,
                                                                Msg::BtnAddRule,
                                                            ))
                                                            .small(),
                                                        )
                                                        .clicked()
                                                        {
                                                            let already = self
                                                                .comp_rules
                                                                .lines()
                                                                .any(|l| l.trim() == rule);
                                                            if !already {
                                                                if !self
                                                                    .comp_rules
                                                                    .trim()
                                                                    .is_empty()
                                                                    && !self
                                                                        .comp_rules
                                                                        .ends_with('\n')
                                                                {
                                                                    self.comp_rules.push('\n');
                                                                }
                                                                self.comp_rules.push_str(rule);
                                                            }
                                                        }
                                                    });
                                                }
                                            }
                                        });
                                    }
                                });
                        }
                    }
                    ui.add_space(6.0);
                    // 压缩预设（复刻标准版：极速 / 均衡 / 极限 / 自定义 胶囊 + 说明行）
                    ui.label(
                        RichText::new(tr(lang, Msg::LabelPreset))
                            .size(12.5)
                            .color(pal.text_muted),
                    );
                    ui.add_space(2.0);
                    ui.horizontal_wrapped(|ui| {
                        let preset = self.comp_preset;
                        if theme::pill(
                            ui,
                            &pal,
                            tr(lang, Msg::PresetFast),
                            preset == CompressionPreset::Fast,
                        )
                        .clicked()
                        {
                            self.comp_preset = CompressionPreset::Fast;
                        }
                        if theme::pill(
                            ui,
                            &pal,
                            tr(lang, Msg::PresetStandard),
                            preset == CompressionPreset::Balanced,
                        )
                        .clicked()
                        {
                            self.comp_preset = CompressionPreset::Balanced;
                        }
                        if theme::pill(
                            ui,
                            &pal,
                            tr(lang, Msg::PresetUltra),
                            preset == CompressionPreset::Ultra,
                        )
                        .clicked()
                        {
                            self.comp_preset = CompressionPreset::Ultra;
                        }
                        if theme::pill(
                            ui,
                            &pal,
                            tr(lang, Msg::PresetCustom),
                            preset == CompressionPreset::Custom,
                        )
                        .clicked()
                        {
                            self.comp_preset = CompressionPreset::Custom;
                        }
                    });
                    let preset_detail = match self.comp_preset {
                        CompressionPreset::Fast => tr(lang, Msg::PresetDetailFast),
                        CompressionPreset::Balanced => tr(lang, Msg::PresetDetailBalanced),
                        CompressionPreset::Ultra => tr(lang, Msg::PresetDetailUltra),
                        CompressionPreset::Custom => tr(lang, Msg::PresetDetailCustom),
                    };
                    ui.label(
                        RichText::new(preset_detail)
                            .size(11.5)
                            .color(pal.text_muted),
                    );

                    // 自定义预设面板（复刻标准版 hz-custom-panel：编码算法 / 压缩等级 / 字典大小）
                    if self.comp_preset == CompressionPreset::Custom {
                        ui.add_space(4.0);
                        let active_fmt = detect_compress_format(&self.comp_output)
                            .unwrap_or(self.comp_format_idx);
                        let specs = codec_specs_for_format(active_fmt);
                        // Keep the selected encoder valid for this format.
                        if !specs.iter().any(|s| s.codec == self.comp_codec) {
                            if let Some(first) = specs.first() {
                                self.comp_codec = first.codec;
                                self.comp_level = first.def;
                            }
                        }
                        let spec = specs
                            .iter()
                            .find(|s| s.codec == self.comp_codec)
                            .unwrap_or(&specs[0]);
                        self.comp_level = self.comp_level.clamp(spec.min, spec.max.max(spec.min));
                        egui::Frame::new()
                            .fill(pal.faint)
                            .stroke(egui::Stroke::new(1.0_f32, pal.border))
                            .corner_radius(egui::CornerRadius::same(pal.radius_sm))
                            .inner_margin(egui::Margin::same(10))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(tr(lang, Msg::LabelAlgorithm))
                                            .size(12.0)
                                            .color(pal.text_muted),
                                    );
                                    let codec_opts: Vec<(CodecChoice, &str)> =
                                        specs.iter().map(|s| (s.codec, s.label)).collect();
                                    if let Some(codec) = theme::check_dropdown(
                                        ui,
                                        &pal,
                                        "custom_codec",
                                        124.0,
                                        self.comp_codec,
                                        &codec_opts,
                                    ) {
                                        self.comp_codec = codec;
                                        if let Some(s) = specs.iter().find(|s| s.codec == codec) {
                                            self.comp_level = s.def;
                                        }
                                    }
                                });
                                if self.comp_codec == CodecChoice::Zstd {
                                    ui.label(
                                        RichText::new(tr(lang, Msg::ZipParallelCompatHint))
                                            .size(11.0)
                                            .color(pal.text_muted),
                                    );
                                }
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(tr(lang, Msg::LabelCompressLevel))
                                            .size(12.0)
                                            .color(pal.text_muted),
                                    );
                                    if spec.is_store() {
                                        // Store / Brotli 之外的“无等级”编码器：禁用滑块。
                                        let mut zero = 0.0_f32;
                                        ui.add_enabled(
                                            false,
                                            egui::Slider::new(&mut zero, 0.0..=0.0)
                                                .show_value(false),
                                        );
                                        ui.label(
                                            RichText::new(tr(lang, Msg::CompLevelStore))
                                                .size(11.5)
                                                .color(pal.text_muted),
                                        );
                                    } else {
                                        let mut lvl = self.comp_level as f32;
                                        theme::fluent_slider(
                                            ui,
                                            &pal,
                                            &mut lvl,
                                            spec.min as f32..=spec.max as f32,
                                            1.0,
                                            190.0,
                                            "",
                                            0,
                                        );
                                        self.comp_level =
                                            (lvl.round() as i32).clamp(spec.min, spec.max);
                                        ui.label(
                                            RichText::new(format!("Lv.{}", self.comp_level))
                                                .size(11.5)
                                                .monospace()
                                                .color(pal.text_muted),
                                        );
                                    }
                                });
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(tr(lang, Msg::LabelDictSize))
                                            .size(12.0)
                                            .color(pal.text_muted),
                                    );
                                    let mut dict = self.comp_dict_mb as f32;
                                    theme::fluent_slider(
                                        ui,
                                        &pal,
                                        &mut dict,
                                        1.0..=128.0,
                                        1.0,
                                        190.0,
                                        " MB",
                                        0,
                                    );
                                    self.comp_dict_mb = dict.round().clamp(1.0, 128.0) as u32;
                                });
                            });
                    }

                    ui.add_space(6.0);
                    // 高级选项（复刻标准版 details.hz-advanced）
                    ui.collapsing(tr(lang, Msg::AdvancedOptions), |ui| {
                        ui.add_space(2.0);
                        // 更多归档格式
                        ui.label(
                            RichText::new(tr(lang, Msg::LabelMoreFormats))
                                .size(12.5)
                                .color(pal.text_muted),
                        );
                        ui.horizontal_wrapped(|ui| {
                            let active = detect_compress_format(&self.comp_output)
                                .unwrap_or(self.comp_format_idx);
                            for (idx, (label, ext)) in COMPRESS_FORMATS
                                .iter()
                                .enumerate()
                                .skip(COMPRESS_PRIMARY_FORMATS)
                            {
                                if theme::pill(ui, &pal, label, active == idx).clicked() {
                                    self.comp_format_idx = idx;
                                    self.reset_codec_for_format(idx);
                                    if !self.comp_output.trim().is_empty() {
                                        self.comp_output =
                                            replace_output_ext(&self.comp_output, ext);
                                    }
                                }
                            }
                        });

                        ui.add_space(6.0);
                        // 性能调度（CPU 核心）
                        ui.label(
                            RichText::new(tr(lang, Msg::LabelCoreSched))
                                .size(12.5)
                                .color(pal.text_muted),
                        );
                        ui.horizontal_wrapped(|ui| {
                            let mode = self.config.default_core_mode;
                            if theme::pill(
                                ui,
                                &pal,
                                tr(lang, Msg::CoreModeAll),
                                mode == CoreMode::All,
                            )
                            .clicked()
                            {
                                self.config.default_core_mode = CoreMode::All;
                                let _ = self.config.save();
                                if self.busy {
                                    self.cancel_token.set_core_mode(CoreMode::All, &self.topo);
                                }
                            }
                            if theme::pill(
                                ui,
                                &pal,
                                tr(lang, Msg::CoreModePOnly),
                                mode == CoreMode::POnly,
                            )
                            .clicked()
                            {
                                self.config.default_core_mode = CoreMode::POnly;
                                let _ = self.config.save();
                                if self.busy {
                                    self.cancel_token.set_core_mode(CoreMode::POnly, &self.topo);
                                }
                            }
                            if theme::pill(
                                ui,
                                &pal,
                                tr(lang, Msg::CoreModeEOnly),
                                mode == CoreMode::EOnly,
                            )
                            .clicked()
                            {
                                self.config.default_core_mode = CoreMode::EOnly;
                                let _ = self.config.save();
                                if self.busy {
                                    self.cancel_token.set_core_mode(CoreMode::EOnly, &self.topo);
                                }
                            }
                        });

                        ui.add_space(4.0);
                        ui.checkbox(&mut self.comp_smart_store, tr(lang, Msg::LabelSmartStore));
                        ui.checkbox(
                            &mut self.comp_solid_cluster,
                            tr(lang, Msg::LabelSolidCluster),
                        );
                        ui.checkbox(
                            &mut self.comp_zip_mt_parallel,
                            tr(lang, Msg::LabelZipParallel),
                        )
                        .on_hover_text(tr(lang, Msg::ZipParallelTip));

                        // Zstd 自定义字典：仅对 .tar.zst / 普通 .zst 目标显示
                        let active_fmt = detect_compress_format(&self.comp_output)
                            .unwrap_or(self.comp_format_idx);
                        let out_lower = self.comp_output.trim().to_lowercase();
                        if active_fmt == 2
                            || (out_lower.ends_with(".zst") && !out_lower.ends_with(".tar.zst"))
                        {
                            ui.horizontal_wrapped(|ui| {
                                ui.checkbox(&mut self.comp_zstd_dict, tr(lang, Msg::LabelZstdDict))
                                    .on_hover_text(tr(lang, Msg::ZstdDictTip));
                                if self.comp_zstd_dict {
                                    ui.label(
                                        RichText::new(tr(lang, Msg::LabelZstdDictSize))
                                            .size(11.5)
                                            .color(pal.text_muted),
                                    );
                                    let mut kb = self.comp_zstd_dict_kb;
                                    ui.add(
                                        egui::DragValue::new(&mut kb).range(16..=110).suffix(" KB"),
                                    );
                                    self.comp_zstd_dict_kb = kb.clamp(16, 110);
                                }
                            });
                        }

                        if format_supports_tar_hardlink(active_fmt) {
                            ui.checkbox(
                                &mut self.comp_tar_hardlink,
                                tr(lang, Msg::LabelTarHardlinkDedup),
                            )
                            .on_hover_text(tr(lang, Msg::TarHardlinkDedupTip));
                        }

                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(tr(lang, Msg::LabelExcludeRulesFull))
                                .size(12.5)
                                .color(pal.text_muted),
                        );
                        ui.horizontal(|ui| {
                            ui.add(
                                theme::text_input(&mut self.comp_exclude)
                                    .hint_text(tr(lang, Msg::ExcludeRulesPlaceholder))
                                    .desired_width(ui.available_width() - 130.0),
                            );
                            // 常用排除 button
                            if theme::btn(
                                ui,
                                &pal,
                                theme::Btn::new(tr(lang, Msg::BtnCommonExclude)).small(),
                            )
                            .on_hover_text(tr(lang, Msg::ExcludePrefillTip))
                            .clicked()
                            {
                                self.comp_exclude =
                                    "target/, node_modules/, .git/, dist/, build/, *.tmp"
                                        .to_string();
                            }
                        });

                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(tr(lang, Msg::LabelStrategyRules))
                                .size(12.5)
                                .color(pal.text_muted),
                        );
                        ui.add(
                            egui::TextEdit::multiline(&mut self.comp_rules)
                                .desired_rows(2)
                                .desired_width(ui.available_width())
                                .hint_text(tr(lang, Msg::StrategyRulesPlaceholder)),
                        );

                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(tr(lang, Msg::LabelArchiveComment))
                                .size(12.5)
                                .color(pal.text_muted),
                        );
                        ui.add(
                            theme::text_input(&mut self.comp_comment)
                                .desired_width(ui.available_width()),
                        );

                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(tr(lang, Msg::LabelSplitSize))
                                    .size(12.5)
                                    .color(pal.text_muted),
                            );
                            ui.add(
                                egui::DragValue::new(&mut self.comp_split_mb)
                                    .range(0..=1_000_000)
                                    .suffix(" MB"),
                            );
                        });
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(tr(lang, Msg::LabelPar2Recovery))
                                    .size(12.5)
                                    .color(pal.text_muted),
                            );
                            let mut rec = self.comp_recovery_pct;
                            ui.add(egui::DragValue::new(&mut rec).range(0..=50).suffix(" %"));
                            self.comp_recovery_pct = rec;
                        });

                        ui.add_space(4.0);
                        ui.checkbox(
                            &mut self.comp_privacy_mode,
                            tr(lang, Msg::CheckboxPrivacyMode),
                        );
                        ui.checkbox(
                            &mut self.comp_encrypt_headers,
                            tr(lang, Msg::CheckboxEncryptHeaders),
                        );
                        ui.checkbox(
                            &mut self.comp_delete_sources,
                            tr(lang, Msg::CheckboxDeleteSources),
                        );
                    });

                    ui.add_space(6.0);
                    // 加密（AES-256，可选）——复刻标准版：标签独立一行，密码框内嵌显示切换
                    ui.label(
                        RichText::new(tr(lang, Msg::LabelEncryption))
                            .size(12.5)
                            .color(pal.text_muted),
                    );
                    // 创建时默认引导 AES-256（不提供传统 ZipCrypto）
                    ui.label(
                        RichText::new(tr(lang, Msg::EncryptAes256Default))
                            .size(11.0)
                            .color(pal.text_muted),
                    );
                    ui.add_space(2.0);
                    ui.horizontal_wrapped(|ui| {
                        let spacing = ui.spacing().item_spacing.x;
                        let gen_label = tr(lang, Msg::BtnGenerateRandomPassword);
                        let phrase_label = tr(lang, Msg::BtnGeneratePassphrase);
                        let gen_w = theme::btn_width(ui, &theme::Btn::new(gen_label).small());
                        let phrase_w = theme::btn_width(ui, &theme::Btn::new(phrase_label).small());
                        let avail = ui.available_width();
                        let fit_beside = avail >= gen_w + phrase_w + spacing * 2.0 + 140.0;
                        let inp_w = if fit_beside {
                            (avail - gen_w - phrase_w - spacing * 2.0).max(140.0)
                        } else {
                            avail
                        };
                        let pwd_resp = ui.add(
                            theme::text_input(&mut self.comp_password)
                                .password(!self.comp_show_password)
                                .hint_text(tr(lang, Msg::PasswordHintBlank))
                                .desired_width(inp_w),
                        );
                        // 输入框内右侧的显示/隐藏眼睛按钮（对齐标准版 hz-password-toggle）
                        let rect = pwd_resp.rect;
                        let eye_rect = egui::Rect::from_min_size(
                            egui::pos2(rect.right() - 28.0, rect.center().y - 11.0),
                            egui::vec2(22.0, 22.0),
                        );
                        let eye_resp = ui
                            .interact(eye_rect, ui.id().with("comp_pwd_eye"), egui::Sense::click())
                            .on_hover_cursor(egui::CursorIcon::PointingHand);
                        let eye_label = if self.comp_show_password {
                            "🙈"
                        } else {
                            "👁"
                        };
                        ui.painter().text(
                            eye_rect.center(),
                            egui::Align2::CENTER_CENTER,
                            eye_label,
                            egui::FontId::proportional(13.0),
                            if eye_resp.hovered() {
                                pal.accent
                            } else {
                                pal.text_muted
                            },
                        );
                        if eye_resp.clicked() {
                            self.comp_show_password = !self.comp_show_password;
                        }
                        if theme::btn(ui, &pal, theme::Btn::new(gen_label).small())
                            .on_hover_text(tr(lang, Msg::BtnGenerateRandomPasswordTip))
                            .clicked()
                        {
                            let pw = hyperzip_core::password::generate_strong_password(
                                &hyperzip_core::password::PasswordGenOptions::default(),
                            );
                            self.comp_password = pw.as_str().to_string();
                            self.comp_show_password = true;
                            ctx.copy_text(self.comp_password.clone());
                            self.status_message =
                                tr(lang, Msg::RandomPasswordGeneratedCopied).to_string();
                            self.status_is_error = false;
                        }
                        if theme::btn(ui, &pal, theme::Btn::new(phrase_label).small())
                            .on_hover_text(tr(lang, Msg::BtnGeneratePassphraseTip))
                            .clicked()
                        {
                            let pw = hyperzip_core::password::generate_strong_passphrase(
                                &hyperzip_core::password::PassphraseOptions {
                                    words: 6,
                                    separator: "-".to_string(),
                                    include_number: true,
                                    capitalize: false,
                                },
                            );
                            self.comp_password = pw.as_str().to_string();
                            self.comp_show_password = true;
                            ctx.copy_text(self.comp_password.clone());
                            self.status_message =
                                tr(lang, Msg::PassphraseGeneratedCopied).to_string();
                            self.status_is_error = false;
                        }
                    });

                    if !self.comp_password.is_empty() {
                        let strength =
                            hyperzip_core::evaluate_password_strength(&self.comp_password);
                        let (bar_color, bar_frac) = match strength.level {
                            hyperzip_core::PasswordStrength::VeryWeak => {
                                (pal.danger, strength.score as f32 / 100.0)
                            }
                            hyperzip_core::PasswordStrength::Weak => {
                                (pal.warn, strength.score as f32 / 100.0)
                            }
                            hyperzip_core::PasswordStrength::Fair => {
                                (pal.warn, strength.score as f32 / 100.0)
                            }
                            hyperzip_core::PasswordStrength::Strong => {
                                (pal.ok, strength.score as f32 / 100.0)
                            }
                            hyperzip_core::PasswordStrength::VeryStrong => {
                                (pal.ok, strength.score as f32 / 100.0)
                            }
                        };
                        // 与标准版一致：4px 细条 + 小字说明
                        ui.horizontal(|ui| {
                            let (track_rect, _) = ui
                                .allocate_exact_size(egui::vec2(120.0, 4.0), egui::Sense::hover());
                            let radius = egui::CornerRadius::same(pal.radius_xs);
                            ui.painter().rect_filled(track_rect, radius, pal.faint);
                            let fill_width = (track_rect.width() * bar_frac.max(0.05)).round();
                            let fill_rect = egui::Rect::from_min_size(
                                track_rect.min,
                                egui::vec2(fill_width, track_rect.height()),
                            );
                            ui.painter().rect_filled(fill_rect, radius, bar_color);
                            ui.label(
                                RichText::new(format!(
                                    "{} · {:.0} bits",
                                    strength.level.label(lang),
                                    strength.entropy_bits
                                ))
                                .size(11.0)
                                .color(pal.text_muted),
                            );
                            if strength.is_common_weak {
                                ui.colored_label(pal.danger, tr(lang, Msg::CommonWeakPassword));
                            }
                        });
                        if !strength.warnings.is_empty() {
                            ui.colored_label(pal.warn, strength.warnings.join("；"));
                        }
                    }
                    // 与标准版一致：密码本开关始终可见、可随时切换（空密码时不会写入）
                    ui.add_space(4.0);
                    ui.checkbox(
                        &mut self.comp_save_to_vault,
                        tr(lang, Msg::CheckboxSaveToVault),
                    );
                });

            // Align::Center makes a horizontal layout claim all remaining height,
            // stretching this window and leaving a blank band around the footer.
            // Standard modal has no divider line above the footer either.
            ui.with_layout(egui::Layout::right_to_left(egui::Align::TOP), |ui| {
                if theme::btn(
                    ui,
                    &pal,
                    theme::Btn::new(tr(lang, Msg::BtnStartCompress)).primary(),
                )
                .clicked()
                {
                    self.run_compress();
                }
                if theme::btn(ui, &pal, theme::Btn::new(tr(lang, Msg::BtnCancel))).clicked() {
                    self.dialog = ActiveDialog::None;
                }
            });
        });
        if header_close {
            self.dialog = ActiveDialog::None;
        }
    }
}
