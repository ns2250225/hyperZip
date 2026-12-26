use super::*;

fn parse_hash_targets(text: &str) -> Vec<PathBuf> {
    text.lines()
        .map(|line| line.trim().trim_matches('"'))
        .filter(|line| !line.is_empty())
        .map(PathBuf::from)
        .collect()
}

impl HyperZipApp {
    /// Minimal "pick an algorithm → compute one digest" dialog used from the
    /// health strip, so users never have to understand the full hash tool.
    pub(super) fn render_quick_hash_dialog(&mut self, ctx: &Context) {
        let pal = theme::palette(&self.config, self.is_dark(), self.translucent_active);
        let lang = self.config.language;
        let mut close_clicked = false;
        let modal_w = theme::modal_width(ctx, 540.0);
        let target = self
            .current_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        theme::modal_shell(ctx, "hz_dialog_quick_hash", &pal, modal_w, |ui| {
            ui.set_min_width((modal_w - 48.0).max(280.0));
            if theme::modal_header(
                ui,
                &pal,
                tr(lang, Msg::QuickHashTitle),
                tr(lang, Msg::BtnClose),
            ) {
                close_clicked = true;
            }
            ui.add_space(8.0);
            ui.label(
                RichText::new(tr(lang, Msg::QuickHashScope))
                    .small()
                    .color(pal.text_muted),
            );
            ui.add(
                egui::Label::new(
                    RichText::new(&target)
                        .size(11.5)
                        .monospace()
                        .color(pal.text),
                )
                .truncate(),
            );
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(tr(lang, Msg::QuickHashAlgo))
                        .size(12.0)
                        .color(pal.text_muted),
                );
                let algos = [
                    (HashAlgorithm::Blake3, "BLAKE3"),
                    (HashAlgorithm::Sha256, "SHA-256"),
                    (HashAlgorithm::Sm3, "SM3"),
                    (HashAlgorithm::Crc32, "CRC32"),
                ];
                for (algo, name) in algos {
                    ui.selectable_value(&mut self.qh_algo, algo, name);
                }
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new(tr(lang, Msg::QuickHashHint))
                    .small()
                    .color(pal.text_muted),
            );
            if self.qh_algo == HashAlgorithm::Crc32 {
                ui.label(
                    RichText::new(tr(lang, Msg::QuickHashCrcHint))
                        .small()
                        .color(pal.warn),
                );
            }

            if self.qh_running {
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(
                        RichText::new(tr(lang, Msg::QuickHashRunning))
                            .small()
                            .color(pal.text_muted),
                    );
                });
            }
            if let Some(err) = &self.qh_error {
                ui.add_space(8.0);
                ui.label(RichText::new(err).size(11.5).color(pal.danger));
            }
            if let Some(res) = &self.qh_result {
                ui.add_space(10.0);
                ui.label(
                    RichText::new(tr(lang, Msg::QuickHashResult))
                        .size(12.0)
                        .color(pal.text_muted),
                );
                egui::ScrollArea::horizontal().show(ui, |ui| {
                    ui.add(
                        egui::Label::new(RichText::new(res).size(12.0).monospace().color(pal.text))
                            .selectable(true),
                    );
                });
            }

            ui.add_space(12.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::TOP), |ui| {
                let start = theme::btn(
                    ui,
                    &pal,
                    theme::Btn::new(tr(lang, Msg::BtnQuickHashStart))
                        .primary()
                        .enabled(!self.qh_running && !target.is_empty()),
                );
                if start.clicked() {
                    self.run_quick_hash();
                }
                if let Some(res) = self.qh_result.clone() {
                    if theme::btn(ui, &pal, theme::Btn::new(tr(lang, Msg::BtnCopy))).clicked() {
                        ui.ctx().copy_text(res.clone());
                    }
                    let save_lbl = match lang {
                        Language::ZhCn => format!("保存 .{}", self.qh_algo.as_str()),
                        Language::JaJp => format!(".{} 保存", self.qh_algo.as_str()),
                        Language::EnUs => format!("Save .{}", self.qh_algo.as_str()),
                    };
                    if theme::btn(ui, &pal, theme::Btn::new(&save_lbl)).clicked() {
                        if let Some(ref p) = self.current_path {
                            match write_single_checksum_file(p, self.qh_algo, &res) {
                                Ok(out) => {
                                    self.qh_error = None;
                                    self.status_message = format!("Saved -> {}", out.display());
                                    self.status_is_error = false;
                                }
                                Err(e) => self.qh_error = Some(e),
                            }
                        }
                    }
                    let wf_lbl = match lang {
                        Language::ZhCn => "继续工作流 (哈希/签名)",
                        Language::JaJp => "ワークフロー続行 (Hash/署名)",
                        Language::EnUs => "Open in Hash / Sign",
                    };
                    if theme::btn(ui, &pal, theme::Btn::new(wf_lbl)).clicked() {
                        if let Some(p) = self.current_path.clone() {
                            self.open_hash_workflow(p, self.qh_algo);
                        }
                    }
                }
                if theme::btn(ui, &pal, theme::Btn::new(tr(lang, Msg::BtnClose))).clicked() {
                    close_clicked = true;
                }
            });
        });
        if close_clicked {
            self.dialog = ActiveDialog::None;
        }
    }

    pub(super) fn render_hash_dialog(&mut self, ctx: &Context) {
        let pal = theme::palette(&self.config, self.is_dark(), self.translucent_active);
        let mut close_clicked = false;
        let modal_w = theme::modal_width(ctx, 920.0);
        let lang = self.config.language;
        theme::modal_shell(ctx, "hz_dialog_hash", &pal, modal_w, |ui| {
            ui.set_min_width((modal_w - 48.0).max(280.0));
            if theme::modal_header(ui, &pal, tr(lang, Msg::HashTitle), tr(lang, Msg::BtnClose)) {
                close_clicked = true;
            }
            ui.add_space(8.0);
            ui.label(
                RichText::new(tr(lang, Msg::HashDesc))
                    .small()
                    .color(pal.text_muted),
            );
            ui.add(
                egui::TextEdit::multiline(&mut self.hash_target)
                    .desired_rows(2)
                    .desired_width(f32::INFINITY)
                    .hint_text(tr(lang, Msg::HashTargetsHint)),
            );
            ui.horizontal_wrapped(|ui| {
                if theme::btn(ui, &pal, theme::Btn::new(tr(lang, Msg::BtnSelectFiles))).clicked() {
                    let picked = rfd::FileDialog::new().pick_files();
                    if let Some(paths) = picked {
                        let existing = parse_hash_targets(&self.hash_target);
                        let mut merged = existing;
                        for p in paths {
                            if !merged.contains(&p) {
                                merged.push(p);
                            }
                        }
                        self.hash_target = merged
                            .iter()
                            .map(|p| p.to_string_lossy().into_owned())
                            .collect::<Vec<_>>()
                            .join("\n");
                        self.run_hash_files(merged);
                    }
                }
                if theme::btn(
                    ui,
                    &pal,
                    theme::Btn::new(tr(lang, Msg::BtnComputeHash)).primary(),
                )
                .clicked()
                {
                    let targets = parse_hash_targets(&self.hash_target);
                    if !targets.is_empty() {
                        self.run_hash_files(targets);
                    }
                }
                let has_archive = self.current_path.is_some();
                let add_current = theme::btn(
                    ui,
                    &pal,
                    theme::Btn::new(tr(lang, Msg::BtnAddCurrentArchive)).enabled(has_archive),
                );
                let add_current = if has_archive {
                    add_current
                } else {
                    add_current.on_hover_text(tr(lang, Msg::NeedArchiveFirst))
                };
                if add_current.clicked() {
                    if let Some(current) = self.current_path.clone() {
                        let mut merged = parse_hash_targets(&self.hash_target);
                        if !merged.contains(&current) {
                            merged.push(current);
                        }
                        self.hash_target = merged
                            .iter()
                            .map(|p| p.to_string_lossy().into_owned())
                            .collect::<Vec<_>>()
                            .join("\n");
                    }
                }
                if theme::btn(ui, &pal, theme::Btn::new(tr(lang, Msg::BtnClear))).clicked() {
                    self.hash_target.clear();
                    self.hash_results.clear();
                }
            });

            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(tr(lang, Msg::LabelManifestAlgo))
                        .size(12.5)
                        .color(pal.text_muted),
                );
                let algo_opts = [
                    (HashAlgorithm::Sha256, "SHA-256"),
                    (HashAlgorithm::Blake3, "BLAKE3"),
                    (HashAlgorithm::Sm3, "SM3"),
                    (HashAlgorithm::Crc32, "CRC32"),
                ];
                if let Some(algo) = theme::check_dropdown(
                    ui,
                    &pal,
                    "hash_export_algo",
                    120.0,
                    self.hash_export_algo,
                    &algo_opts,
                ) {
                    self.hash_export_algo = algo;
                }
                if theme::btn(ui, &pal, theme::Btn::new(tr(lang, Msg::BtnExportManifest))).clicked()
                    && !parse_hash_targets(&self.hash_target).is_empty()
                {
                    let algo = self.hash_export_algo;
                    if let Some(out) = rfd::FileDialog::new()
                        .set_file_name(format!("checksums.{}", algo.as_str()))
                        .save_file()
                    {
                        let targets = parse_hash_targets(&self.hash_target);
                        // 与标准版一致：清单导出放到后台线程，避免 UI 卡顿。
                        let tx = self.tx.clone();
                        self.busy = true;
                        self.taskbar.set_state(TaskbarState::Indeterminate);
                        std::thread::spawn(move || {
                            match hash::export_manifest(&targets, algo, &out, None) {
                                Ok(files) => {
                                    let _ = tx.send(WorkerMsg::HashManifestExported {
                                        path: out,
                                        count: files.len(),
                                    });
                                }
                                Err(e) => {
                                    let _ = tx.send(WorkerMsg::Error(e.to_string()));
                                }
                            }
                        });
                    }
                }
                if theme::btn(ui, &pal, theme::Btn::new(tr(lang, Msg::BtnVerifyManifest))).clicked()
                {
                    if let Some(m) = rfd::FileDialog::new().pick_file() {
                        let tx = self.tx.clone();
                        self.busy = true;
                        std::thread::spawn(move || match hash::verify_manifest(&m, None, None) {
                            Ok(rep) => {
                                let _ = tx.send(WorkerMsg::ManifestDone(rep));
                            }
                            Err(e) => {
                                let _ = tx.send(WorkerMsg::Error(e.to_string()));
                            }
                        });
                    }
                }
            });

            if !self.hash_results.is_empty() {
                ui.add_space(8.0);
                ui.strong(
                    tr(lang, Msg::HashResultsCount)
                        .replace("{count}", &self.hash_results.len().to_string()),
                );
                for h in &self.hash_results {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(
                            tr(lang, Msg::HashFileLine)
                                .replace("{path}", &h.path.display().to_string())
                                .replace("{size}", &fmt_bytes(h.size)),
                        )
                        .color(pal.text),
                    );
                    for (label, val) in [
                        ("BLAKE3", &h.blake3),
                        ("SHA-256", &h.sha256),
                        ("SM3", &h.sm3),
                        ("CRC32", &h.crc32),
                    ] {
                        ui.horizontal(|ui| {
                            ui.strong(format!("{label:<8}"));
                            ui.label(RichText::new(val).monospace().size(11.5));
                            if theme::btn(ui, &pal, theme::Btn::new(tr(lang, Msg::BtnCopy)).small())
                                .clicked()
                            {
                                ui.ctx().copy_text(val.clone());
                            }
                        });
                    }
                }
            }

            if let Some(ref rep) = self.manifest_report {
                ui.add_space(8.0);
                ui.strong(
                    tr(lang, Msg::ManifestResults)
                        .replace("{passed}", &rep.passed.to_string())
                        .replace("{failed}", &rep.failed.to_string()),
                );
                for e in &rep.entries {
                    ui.label(format!(
                        "[{}] {}",
                        if e.ok { "OK" } else { "FAIL" },
                        e.file.display()
                    ));
                }
            }
            ui.add_space(10.0);
            ui.separator();
            ui.add_space(6.0);
            let sign_title = match lang {
                Language::ZhCn => "数字签名 / 验签（Ed25519 / ECDSA P-256 / SM2）",
                Language::JaJp => "デジタル署名 / 検証（Ed25519 / ECDSA P-256 / SM2）",
                Language::EnUs => "Digital Signature / Verify (Ed25519 / ECDSA P-256 / SM2)",
            };
            egui::CollapsingHeader::new(RichText::new(sign_title).strong().color(pal.text))
                .default_open(false)
                .show(ui, |ui| {
                    let target_path = parse_hash_targets(&self.hash_target)
                        .into_iter()
                        .next()
                        .or_else(|| self.current_path.clone());

                    // Mode switcher: clearly separate "Sign" vs "Verify"
                    ui.horizontal(|ui| {
                        let sign_tab = match lang {
                            Language::ZhCn => "我要签名（发布者）",
                            Language::JaJp => "署名する（発行者）",
                            Language::EnUs => "Sign File (Sender)",
                        };
                        let verify_tab = match lang {
                            Language::ZhCn => "我要验签（接收者）",
                            Language::JaJp => "検証する（受信者）",
                            Language::EnUs => "Verify File (Receiver)",
                        };
                        ui.selectable_value(&mut self.sign_mode_verify, false, sign_tab);
                        ui.selectable_value(&mut self.sign_mode_verify, true, verify_tab);
                    });
                    ui.add_space(6.0);

                    if !self.sign_mode_verify {
                        // ---- SIGN MODE ----
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(match lang {
                                    Language::ZhCn => "算法:",
                                    Language::JaJp => "方式:",
                                    Language::EnUs => "Algorithm:",
                                })
                                .small()
                                .color(pal.text_muted),
                            );
                            for algo in hyperzip_core::SignAlgorithm::ALL {
                                let label = match (lang, algo) {
                                    (Language::ZhCn, _) => algo.label(),
                                    (_, hyperzip_core::SignAlgorithm::Ed25519) => {
                                        "Ed25519 (Default)"
                                    }
                                    (_, hyperzip_core::SignAlgorithm::EcdsaP256) => "ECDSA P-256",
                                    (_, hyperzip_core::SignAlgorithm::Sm2) => "SM2",
                                };
                                if ui
                                    .selectable_value(&mut self.sign_algo, algo, label)
                                    .changed()
                                {
                                    self.sm2_status = None;
                                }
                            }
                        });
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(match lang {
                                Language::ZhCn => "第 1 步：点击「生成新密钥对」（或载入已有私钥）。私钥自己保管，公钥发给别人。",
                                Language::JaJp => "手順 1：鍵ペアを生成するか既存の秘密鍵を読み込みます。",
                                Language::EnUs => "Step 1: Generate a keypair (or load an existing secret key). Keep the secret key private.",
                            })
                            .small()
                            .color(pal.text_muted),
                        );
                        ui.horizontal_wrapped(|ui| {
                            if theme::btn(
                                ui,
                                &pal,
                                theme::Btn::new(match lang {
                                    Language::ZhCn => "生成新密钥对",
                                    Language::JaJp => "新しい鍵ペア生成",
                                    Language::EnUs => "Generate Keypair",
                                }),
                            )
                            .clicked()
                            {
                                let dist = if self.sign_algo == hyperzip_core::SignAlgorithm::Sm2 {
                                    Some(self.sm2_dist_id.trim())
                                } else {
                                    None
                                };
                                match hyperzip_core::generate_sign_keypair(self.sign_algo, dist) {
                                    Ok(kp) => {
                                        self.sm2_secret_key = kp.secret_key_hex.to_string();
                                        self.sm2_public_key = kp.public_key_hex;
                                        self.sm2_status = Some((
                                            true,
                                            match lang {
                                                Language::ZhCn => format!(
                                                    "已生成 {} 密钥对，建议点右侧「保存私钥 / 保存公钥」备份。",
                                                    self.sign_algo.short_name()
                                                ),
                                                Language::JaJp => format!(
                                                    "{} 鍵ペアを生成しました。",
                                                    self.sign_algo.short_name()
                                                ),
                                                Language::EnUs => format!(
                                                    "Generated {} keypair. Save both keys for later use.",
                                                    self.sign_algo.short_name()
                                                ),
                                            },
                                        ));
                                    }
                                    Err(e) => self.sm2_status = Some((false, e.to_string())),
                                }
                            }
                            if theme::btn(
                                ui,
                                &pal,
                                theme::Btn::new(match lang {
                                    Language::ZhCn => "载入私钥",
                                    Language::JaJp => "秘密鍵読込",
                                    Language::EnUs => "Load Key",
                                })
                                .small(),
                            )
                            .clicked()
                            {
                                if let Some(p) = rfd::FileDialog::new().pick_file() {
                                    match std::fs::read_to_string(&p) {
                                        Ok(s) => self.sm2_secret_key = s.trim().to_string(),
                                        Err(e) => self.sm2_status = Some((false, e.to_string())),
                                    }
                                }
                            }
                            if !self.sm2_secret_key.trim().is_empty()
                                && theme::btn(
                                    ui,
                                    &pal,
                                    theme::Btn::new(match lang {
                                        Language::ZhCn => "保存私钥",
                                        Language::JaJp => "秘密鍵保存",
                                        Language::EnUs => "Save Secret",
                                    })
                                    .small(),
                                )
                                .clicked()
                            {
                                let default_name = format!(
                                    "{}_secret.key",
                                    self.sign_algo.short_name().to_ascii_lowercase()
                                );
                                if let Some(out) = rfd::FileDialog::new()
                                    .set_file_name(&default_name)
                                    .save_file()
                                {
                                    match std::fs::write(&out, self.sm2_secret_key.trim()) {
                                        Ok(()) => {
                                            self.sm2_status = Some((
                                                true,
                                                format!("已保存私钥 -> {}", out.display()),
                                            ));
                                        }
                                        Err(e) => self.sm2_status = Some((false, e.to_string())),
                                    }
                                }
                            }
                        });
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(match lang {
                                    Language::ZhCn => "私钥:",
                                    Language::JaJp => "秘密鍵:",
                                    Language::EnUs => "Secret:",
                                })
                                .small()
                                .color(pal.text_muted),
                            );
                            ui.add(
                                egui::TextEdit::singleline(&mut self.sm2_secret_key)
                                    .password(true)
                                    .desired_width(340.0)
                                    .hint_text(match lang {
                                        Language::ZhCn => "点上方生成或载入",
                                        Language::JaJp => "上で生成または読込",
                                        Language::EnUs => "Generate or load above",
                                    }),
                            );
                        });
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(match lang {
                                    Language::ZhCn => "公钥:",
                                    Language::JaJp => "公開鍵:",
                                    Language::EnUs => "Public:",
                                })
                                .small()
                                .color(pal.text_muted),
                            );
                            ui.add(
                                egui::TextEdit::singleline(&mut self.sm2_public_key)
                                    .desired_width(340.0)
                                    .hint_text(match lang {
                                        Language::ZhCn => "生成或签名后自动显示",
                                        Language::JaJp => "生成または署名後に表示",
                                        Language::EnUs => "Shown after keygen or sign",
                                    }),
                            );
                            if !self.sm2_public_key.is_empty() {
                                if theme::btn(
                                    ui,
                                    &pal,
                                    theme::Btn::new(tr(lang, Msg::BtnCopy)).small(),
                                )
                                .clicked()
                                {
                                    ui.ctx().copy_text(self.sm2_public_key.clone());
                                }
                                if theme::btn(
                                    ui,
                                    &pal,
                                    theme::Btn::new(match lang {
                                        Language::ZhCn => "保存公钥",
                                        Language::JaJp => "公開鍵保存",
                                        Language::EnUs => "Save Pub",
                                    })
                                    .small(),
                                )
                                .clicked()
                                {
                                    let default_name = format!(
                                        "{}_public.pub",
                                        self.sign_algo.short_name().to_ascii_lowercase()
                                    );
                                    if let Some(out) = rfd::FileDialog::new()
                                        .set_file_name(&default_name)
                                        .save_file()
                                    {
                                        match std::fs::write(&out, self.sm2_public_key.trim()) {
                                            Ok(()) => {
                                                self.sm2_status = Some((
                                                    true,
                                                    format!("已保存公钥 -> {}", out.display()),
                                                ));
                                            }
                                            Err(e) => {
                                                self.sm2_status = Some((false, e.to_string()))
                                            }
                                        }
                                    }
                                }
                            }
                        });
                        if self.sign_algo == hyperzip_core::SignAlgorithm::Sm2 {
                            egui::CollapsingHeader::new(
                                RichText::new(match lang {
                                    Language::ZhCn => "高级选项（国密区分标识）",
                                    Language::JaJp => "詳細設定 (distid)",
                                    Language::EnUs => "Advanced (SM2 distid)",
                                })
                                .small()
                                .color(pal.text_muted),
                            )
                            .default_open(false)
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new("distid:").small());
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.sm2_dist_id)
                                            .desired_width(180.0),
                                    );
                                });
                            });
                        }
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(match lang {
                                Language::ZhCn => "第 2 步：点击「开始签名」，自动在原文件旁边生成签名文件。",
                                Language::JaJp => "手順 2：「署名開始」を押して署名ファイルを生成します。",
                                Language::EnUs => "Step 2: Click Sign to write a signature file next to the target.",
                            })
                            .small()
                            .color(pal.text_muted),
                        );
                        ui.horizontal(|ui| {
                            let has_target = target_path.is_some();
                            let default_hint = target_path
                                .as_ref()
                                .map(|p| self.sign_algo.default_sig_path(p).display().to_string())
                                .unwrap_or_else(|| "<target>.sig".to_string());
                            ui.add(
                                egui::TextEdit::singleline(&mut self.sm2_sig_path)
                                    .desired_width(340.0)
                                    .hint_text(default_hint),
                            );
                            if theme::btn(
                                ui,
                                &pal,
                                theme::Btn::new(match lang {
                                    Language::ZhCn => "开始签名",
                                    Language::JaJp => "署名開始",
                                    Language::EnUs => "Sign Now",
                                })
                                .primary()
                                .enabled(has_target && !self.sm2_secret_key.trim().is_empty()),
                            )
                            .clicked()
                            {
                                if let Some(ref target) = target_path {
                                    let out_path = if self.sm2_sig_path.trim().is_empty() {
                                        self.sign_algo.default_sig_path(target)
                                    } else {
                                        PathBuf::from(self.sm2_sig_path.trim())
                                    };
                                    let dist = if self.sign_algo
                                        == hyperzip_core::SignAlgorithm::Sm2
                                    {
                                        Some(self.sm2_dist_id.trim())
                                    } else {
                                        None
                                    };
                                    match hyperzip_core::sign_file(
                                        self.sign_algo,
                                        target,
                                        self.sm2_secret_key.trim(),
                                        dist,
                                        &out_path,
                                        None,
                                    ) {
                                        Ok(env) => {
                                            self.sm2_sig_path = out_path.display().to_string();
                                            self.sm2_public_key = env.public_key_hex;
                                            self.sm2_status = Some((
                                                true,
                                                format!(
                                                    "签名成功 [{}] -> {}",
                                                    env.algorithm,
                                                    out_path.display()
                                                ),
                                            ));
                                        }
                                        Err(e) => self.sm2_status = Some((false, e.to_string())),
                                    }
                                }
                            }
                        });
                    } else {
                        // ---- VERIFY MODE ----
                        ui.label(
                            RichText::new(match lang {
                                Language::ZhCn => "只需选择签名文件（自动识别 Ed25519 / ECDSA P-256 / SM2），然后点击「开始验签」。",
                                Language::JaJp => "署名ファイルを選択すると方式を自動判定します。",
                                Language::EnUs => "Pick the signature file (algorithm is auto-detected), then click Verify.",
                            })
                            .small()
                            .color(pal.text_muted),
                        );
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(match lang {
                                    Language::ZhCn => "签名文件:",
                                    Language::JaJp => "署名ファイル:",
                                    Language::EnUs => "Signature:",
                                })
                                .small()
                                .color(pal.text_muted),
                            );
                            ui.add(
                                egui::TextEdit::singleline(&mut self.sm2_sig_path)
                                    .desired_width(340.0)
                                    .hint_text("*.sig / *.sm2"),
                            );
                            if theme::btn(
                                ui,
                                &pal,
                                theme::Btn::new(match lang {
                                    Language::ZhCn => "浏览...",
                                    Language::JaJp => "参照...",
                                    Language::EnUs => "Browse...",
                                })
                                .small(),
                            )
                            .clicked()
                            {
                                if let Some(p) = rfd::FileDialog::new()
                                    .add_filter("Signature File", &["sig", "sm2"])
                                    .pick_file()
                                {
                                    self.sm2_sig_path = p.display().to_string();
                                }
                            }
                        });
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(match lang {
                                    Language::ZhCn => "可信公钥:",
                                    Language::JaJp => "公開鍵:",
                                    Language::EnUs => "Trusted Pub:",
                                })
                                .small()
                                .color(pal.text_muted),
                            );
                            ui.add(
                                egui::TextEdit::singleline(&mut self.sm2_public_key)
                                    .desired_width(340.0)
                                    .hint_text(match lang {
                                        Language::ZhCn => "可选：留空则仅检查文件未被篡改",
                                        Language::JaJp => "任意：空欄の場合は改ざん検知のみ",
                                        Language::EnUs => "Optional: leave blank for integrity check",
                                    }),
                            );
                            if theme::btn(
                                ui,
                                &pal,
                                theme::Btn::new(match lang {
                                    Language::ZhCn => "载入公钥",
                                    Language::JaJp => "読込",
                                    Language::EnUs => "Load",
                                })
                                .small(),
                            )
                            .clicked()
                            {
                                if let Some(p) = rfd::FileDialog::new().pick_file() {
                                    match std::fs::read_to_string(&p) {
                                        Ok(s) => self.sm2_public_key = s.trim().to_string(),
                                        Err(e) => self.sm2_status = Some((false, e.to_string())),
                                    }
                                }
                            }
                        });
                        ui.add_space(4.0);
                        let has_target = target_path.is_some();
                        if theme::btn(
                            ui,
                            &pal,
                            theme::Btn::new(match lang {
                                Language::ZhCn => "开始验签",
                                Language::JaJp => "検証開始",
                                Language::EnUs => "Verify Now",
                            })
                            .primary()
                            .enabled(has_target),
                        )
                        .clicked()
                        {
                            if let Some(ref target) = target_path {
                                let sig_path = if self.sm2_sig_path.trim().is_empty() {
                                    self.sign_algo.default_sig_path(target)
                                } else {
                                    PathBuf::from(self.sm2_sig_path.trim())
                                };
                                let pk = if self.sm2_public_key.trim().is_empty() {
                                    None
                                } else {
                                    Some(self.sm2_public_key.trim())
                                };
                                match hyperzip_core::verify_file(target, &sig_path, pk, None) {
                                    Ok(rep) if rep.ok => {
                                        self.sm2_status = Some((
                                            true,
                                            format!(
                                                "验签通过 [{}]（{} 一致，文件未被篡改）",
                                                rep.algorithm, rep.digest_algo
                                            ),
                                        ));
                                    }
                                    Ok(rep) => {
                                        self.sm2_status = Some((
                                            false,
                                            format!(
                                                "验签失败 [{}]：{}",
                                                rep.algorithm,
                                                rep.error.unwrap_or_else(|| "Signature mismatch".into())
                                            ),
                                        ));
                                    }
                                    Err(e) => self.sm2_status = Some((false, e.to_string())),
                                }
                            }
                        }
                    }

                    if let Some((ok, ref msg)) = self.sm2_status {
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(msg)
                                .small()
                                .color(if ok { pal.ok } else { pal.danger }),
                        );
                    }
                });
            if !self.hash_history.is_empty() {
                ui.add_space(10.0);
                ui.separator();
                ui.add_space(6.0);
                let hist_title = match lang {
                    Language::ZhCn => format!("历史计算记录 ({})", self.hash_history.len()),
                    Language::JaJp => format!("計算履歴 ({})", self.hash_history.len()),
                    Language::EnUs => format!("Hash History ({})", self.hash_history.len()),
                };
                let mut clear_hist = false;
                let mut fill_target: Option<(PathBuf, String)> = None;
                let mut save_entry: Option<(PathBuf, String, String)> = None;
                egui::CollapsingHeader::new(RichText::new(hist_title).strong().color(pal.text))
                    .default_open(self.hash_results.is_empty())
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(match lang {
                                    Language::ZhCn => "结果已持久化保存，关闭软件不会丢失。",
                                    Language::JaJp => {
                                        "結果は自動保存され、再起動後も保持されます。"
                                    }
                                    Language::EnUs => "Saved automatically across restarts.",
                                })
                                .small()
                                .color(pal.text_muted),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if theme::btn(
                                        ui,
                                        &pal,
                                        theme::Btn::new(tr(lang, Msg::BtnClear)).small(),
                                    )
                                    .clicked()
                                    {
                                        clear_hist = true;
                                    }
                                },
                            );
                        });
                        ui.add_space(4.0);
                        egui::ScrollArea::vertical()
                            .id_salt("hz_hash_history_scroll")
                            .max_height(200.0)
                            .show(ui, |ui| {
                                for entry in &self.hash_history {
                                    let fname = entry
                                        .path
                                        .file_name()
                                        .map(|n| n.to_string_lossy().into_owned())
                                        .unwrap_or_else(|| entry.path.display().to_string());
                                    ui.horizontal_wrapped(|ui| {
                                        ui.spacing_mut().item_spacing.x = 6.0;
                                        ui.label(
                                            RichText::new(format!("[{}]", entry.algo))
                                                .strong()
                                                .size(11.0)
                                                .color(pal.accent),
                                        );
                                        ui.label(RichText::new(&fname).size(11.5).color(pal.text))
                                            .on_hover_text(entry.path.display().to_string());
                                        ui.label(
                                            RichText::new(&entry.computed_at)
                                                .size(10.5)
                                                .color(pal.text_muted),
                                        );
                                    });
                                    ui.horizontal_wrapped(|ui| {
                                        ui.spacing_mut().item_spacing.x = 6.0;
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(&entry.digest)
                                                    .monospace()
                                                    .size(11.0)
                                                    .color(pal.text_muted),
                                            )
                                            .selectable(true),
                                        );
                                        if theme::btn(
                                            ui,
                                            &pal,
                                            theme::Btn::new(tr(lang, Msg::BtnCopy)).small(),
                                        )
                                        .clicked()
                                        {
                                            ui.ctx().copy_text(entry.digest.clone());
                                        }
                                        let save_lbl = match lang {
                                            Language::ZhCn => format!("保存 .{}", entry.algo),
                                            Language::JaJp => format!(".{} 保存", entry.algo),
                                            Language::EnUs => format!("Save .{}", entry.algo),
                                        };
                                        if theme::btn(ui, &pal, theme::Btn::new(&save_lbl).small())
                                            .clicked()
                                        {
                                            save_entry = Some((
                                                entry.path.clone(),
                                                entry.algo.clone(),
                                                entry.digest.clone(),
                                            ));
                                        }
                                        let use_lbl = match lang {
                                            Language::ZhCn => "填入目标",
                                            Language::JaJp => "対象にセット",
                                            Language::EnUs => "Use Target",
                                        };
                                        if theme::btn(ui, &pal, theme::Btn::new(use_lbl).small())
                                            .clicked()
                                        {
                                            fill_target =
                                                Some((entry.path.clone(), entry.algo.clone()));
                                        }
                                    });
                                    ui.add_space(4.0);
                                }
                            });
                    });
                if clear_hist {
                    self.clear_hash_history();
                }
                if let Some((path, algo_str)) = fill_target {
                    self.hash_target = path.display().to_string();
                    if let Some(a) = parse_hash_algorithm(&algo_str) {
                        self.hash_export_algo = a;
                    }
                }
                if let Some((path, algo_str, digest)) = save_entry {
                    if let Some(a) = parse_hash_algorithm(&algo_str) {
                        match write_single_checksum_file(&path, a, &digest) {
                            Ok(out) => {
                                self.status_message = format!("Saved -> {}", out.display());
                                self.status_is_error = false;
                            }
                            Err(e) => {
                                self.status_message = e;
                                self.status_is_error = true;
                            }
                        }
                    }
                }
            }
            ui.add_space(6.0);
        });
        if close_clicked {
            self.dialog = ActiveDialog::None;
        }
    }
}
