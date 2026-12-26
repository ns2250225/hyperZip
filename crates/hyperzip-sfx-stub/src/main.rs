//! Minimal Win32 GUI stub for HyperZip self-extracting (`.exe`) archives.
//!
//! The stub itself contains no archive data; at runtime it reads the manifest trailer
//! appended to its own executable, shows a compact extraction dialog (destination,
//! optional password, content-composition tags, high-risk confirmation), delegates
//! extraction to `hyperzip-core`, and optionally launches a post-extraction command.
//!
//! Also supports a headless mode for automation and tests:
//! `setup.exe --silent [-o DIR] [-p PASSWORD] [--no-run]`.

#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

#[cfg(not(windows))]
fn main() {
    eprintln!("hyperzip-sfx-stub is a Windows-only SFX launcher");
    std::process::exit(1);
}

#[cfg(windows)]
fn main() {
    std::process::exit(sfx_stub::run());
}

#[cfg(windows)]
mod sfx_stub {
    use hyperzip_core::composition::ArchiveComposition;
    use hyperzip_core::sfx::{expand_sfx_command, expand_sfx_placeholders, SfxManifest};
    use hyperzip_core::types::CancelToken;
    use hyperzip_core::types::{ExtractOptions, ExtractReport, OverwritePolicy, ProgressEvent};
    use hyperzip_core::HyperEngine;
    use std::ffi::c_void;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use windows::core::{w, PCWSTR, PWSTR};
    use windows::Win32::Foundation::{CloseHandle, COLORREF, HWND, LPARAM, LRESULT, RECT, WPARAM};
    use windows::Win32::Globalization::GetUserDefaultUILanguage;
    use windows::Win32::Graphics::Gdi::{
        CreateFontIndirectW, CreateSolidBrush, GetStockObject, GetSysColorBrush, SetBkColor,
        SetBkMode, SetTextColor, UpdateWindow, COLOR_BTNFACE, DEFAULT_GUI_FONT, HBRUSH, HDC, HFONT,
        TRANSPARENT,
    };
    use windows::Win32::System::Com::{CoInitializeEx, CoTaskMemFree, COINIT_APARTMENTTHREADED};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::Threading::{
        CreateProcessW, PROCESS_CREATION_FLAGS, PROCESS_INFORMATION, STARTUPINFOW,
    };
    use windows::Win32::UI::Controls::{
        InitCommonControlsEx, ICC_PROGRESS_CLASS, INITCOMMONCONTROLSEX, PROGRESS_CLASSW,
    };
    use windows::Win32::UI::HiDpi::GetDpiForWindow;
    use windows::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
    use windows::Win32::UI::Shell::{
        SHBrowseForFolderW, SHGetPathFromIDListW, ShellExecuteW, BIF_NEWDIALOGSTYLE,
        BIF_RETURNONLYFSDIRS, BROWSEINFOW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        AdjustWindowRectEx, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
        GetMessageW, GetSystemMetrics, GetWindowTextLengthW, GetWindowTextW, LoadCursorW,
        LoadIconW, MessageBoxW, MoveWindow, PostMessageW, PostQuitMessage, RegisterClassExW,
        SendMessageW, SetWindowTextW, ShowWindow, SystemParametersInfoW, TranslateMessage,
        IDC_ARROW, IDI_APPLICATION, IDYES, MB_DEFBUTTON2, MB_ICONERROR, MB_ICONINFORMATION,
        MB_ICONWARNING, MB_OK, MB_YESNO, MSG, NONCLIENTMETRICSW, SM_CXSCREEN, SM_CYSCREEN,
        SPI_GETNONCLIENTMETRICS, SW_SHOW, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS, WINDOW_EX_STYLE,
        WINDOW_STYLE, WM_APP, WM_CLOSE, WM_COMMAND, WM_CTLCOLORSTATIC, WM_DESTROY, WM_SETFONT,
        WM_USER, WNDCLASSEXW, WS_BORDER, WS_CAPTION, WS_CHILD, WS_MINIMIZEBOX, WS_OVERLAPPED,
        WS_SYSMENU, WS_TABSTOP, WS_VISIBLE,
    };

    // Control IDs
    const ID_BROWSE: u16 = 101;
    const ID_EXTRACT: u16 = 102;
    const ID_OPEN: u16 = 103;
    const ID_CLOSE: u16 = 104;
    const ID_DEST_LABEL: u16 = 201;
    const ID_DEST_EDIT: u16 = 202;
    const ID_PW_LABEL: u16 = 203;
    const ID_PW_EDIT: u16 = 204;
    const ID_HINT: u16 = 205;
    const ID_HEADING: u16 = 206;
    const ID_COMPOSE: u16 = 207;
    const ID_RISK: u16 = 208;
    const ID_PROGRESS: u16 = 209;
    const ID_STATUS: u16 = 210;

    const WM_APP_PROGRESS: u32 = WM_APP + 1;
    const WM_APP_DONE: u32 = WM_APP + 2;

    // Progress bar messages (comctl32 / CommCtrl.h)
    const PBM_SETPOS: u32 = WM_USER + 2;
    const PBM_SETRANGE32: u32 = WM_USER + 6;

    // Edit control messages
    #[allow(dead_code)]
    const EM_SETSEL: u32 = 0x00B1;
    // Button styles (plain i32 constants in windows-rs)
    const BS_DEFPUSHBUTTON: u32 = 1;
    const ES_AUTOHSCROLL: u32 = 0x80;
    const ES_PASSWORD: u32 = 0x20;

    #[derive(Debug, Default)]
    struct StubArgs {
        silent: bool,
        output: Option<PathBuf>,
        password: Option<String>,
        no_run: bool,
    }

    fn parse_args() -> StubArgs {
        let mut parsed = StubArgs::default();
        let args: Vec<String> = std::env::args_os()
            .skip(1)
            .filter_map(|a| a.to_str().map(str::to_string))
            .collect();
        let mut i = 0;
        while i < args.len() {
            let arg = args[i].as_str();
            match arg {
                "--silent" | "-s" | "/S" | "/s" => parsed.silent = true,
                "--no-run" | "--norun" => parsed.no_run = true,
                "-o" | "--output" | "--extract-dir" | "--dir" => {
                    if i + 1 < args.len() {
                        i += 1;
                        parsed.output = Some(PathBuf::from(&args[i]));
                    }
                }
                "-p" | "--password" => {
                    if i + 1 < args.len() {
                        i += 1;
                        parsed.password = Some(args[i].clone());
                    }
                }
                _ if arg.starts_with("--output=") => {
                    parsed.output = Some(PathBuf::from(&arg["--output=".len()..]));
                }
                _ if arg.starts_with("--extract-dir=") => {
                    parsed.output = Some(PathBuf::from(&arg["--extract-dir=".len()..]));
                }
                _ if arg.starts_with("--password=") => {
                    parsed.password = Some(arg["--password=".len()..].to_string());
                }
                _ => {}
            }
            i += 1;
        }
        parsed
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Lang {
        Zh,
        En,
        Ja,
    }

    fn detect_lang(manifest: &SfxManifest) -> Lang {
        if let Some(code) = manifest.language.as_deref() {
            let lower = code.to_ascii_lowercase();
            if lower.starts_with("zh") {
                return Lang::Zh;
            }
            if lower.starts_with("ja") {
                return Lang::Ja;
            }
            if lower.starts_with("en") {
                return Lang::En;
            }
        }
        let lcid = unsafe { GetUserDefaultUILanguage() } as u32;
        match lcid & 0x3ff {
            0x04 => Lang::Zh,
            0x11 => Lang::Ja,
            _ => Lang::En,
        }
    }

    struct Texts {
        dest_label: &'static str,
        password_label: &'static str,
        hint_prefix: &'static str,
        browse: &'static str,
        extract: &'static str,
        open_folder: &'static str,
        cancel: &'static str,
        ready: &'static str,
        failed_status: &'static str,
        run_failed_short: &'static str,
        done_title: &'static str,
        done_body: &'static str, // {} files / {} size / {} dir
        error_title: &'static str,
        confirm_title: &'static str,
        confirm_risky: &'static str, // {} detail
        password_required: &'static str,
        dest_required: &'static str,
        comp_prefix: &'static str,
        comp_unknown: &'static str,
        comp_encrypted_tag: &'static str,
        risk_line: &'static str,
        risk_line_unknown: &'static str,
        exec_detail: &'static str,       // {} count, {} exts
        exec_detail_noext: &'static str, // {} count
        double_ext_detail: &'static str, // {} count
        rtlo_detail: &'static str,       // {} count
        detail_sep: &'static str,
        unknown_detail: &'static str,
        folder_prompt: &'static str,
        window_suffix: &'static str,
        extracting: &'static str,      // {} percent
        extracting_item: &'static str, // {} percent, {} item
    }

    const ZH: Texts = Texts {
        dest_label: "解压到:",
        password_label: "密码:",
        hint_prefix: "提示: ",
        browse: "浏览...",
        extract: "解压",
        open_folder: "打开文件夹",
        cancel: "取消",
        ready: "准备就绪",
        failed_status: "解压失败",
        run_failed_short: "解压完成，但启动命令失败",
        done_title: "解压完成",
        done_body: "已解压 {} 个文件（{}）到:\n{}",
        error_title: "解压失败",
        confirm_title: "安全确认",
        confirm_risky: "此包包含 {}。\n仅在信任来源时解压，是否继续？",
        password_required: "请输入解压密码。",
        dest_required: "请指定解压目录。",
        comp_prefix: "内容构成：",
        comp_unknown: "无法预览包内文件类型（可能已加密）",
        comp_encrypted_tag: "（已加密）",
        risk_line: "⚠ 包含可执行文件/脚本或可疑文件名，仅在信任来源时解压",
        risk_line_unknown: "⚠ 无法识别包内容，仅在信任来源时解压",
        exec_detail: "可执行文件/脚本 {} 个（{}）",
        exec_detail_noext: "可执行文件/脚本 {} 个",
        double_ext_detail: "双重扩展名伪装 {} 个",
        rtlo_detail: "RTLO 伪装文件名 {} 个",
        detail_sep: "、",
        unknown_detail: "无法识别类型的内容（可能已加密或为旧版 SFX）",
        folder_prompt: "选择解压目录",
        window_suffix: "自解压包",
        extracting: "正在解压… {}%",
        extracting_item: "正在解压… {}%  {}",
    };

    const EN: Texts = Texts {
        dest_label: "Extract to:",
        password_label: "Password:",
        hint_prefix: "Hint: ",
        browse: "Browse...",
        extract: "Extract",
        open_folder: "Open folder",
        cancel: "Cancel",
        ready: "Ready",
        failed_status: "Extraction failed",
        run_failed_short: "Extracted, but failed to launch command",
        done_title: "Extraction complete",
        done_body: "Extracted {} file(s) ({}) to:\n{}",
        error_title: "Extraction failed",
        confirm_title: "Security confirmation",
        confirm_risky: "This package contains {}.\nOnly extract it if you trust the source. Continue?",
        password_required: "Please enter the extraction password.",
        dest_required: "Please specify a destination folder.",
        comp_prefix: "Contents: ",
        comp_unknown: "Cannot preview file types (possibly encrypted)",
        comp_encrypted_tag: " (encrypted)",
        risk_line: "⚠ Contains executables/scripts or suspicious filenames — only extract from a trusted source",
        risk_line_unknown: "⚠ Package contents could not be inspected — only extract from a trusted source",
        exec_detail: "{} executable(s)/script(s) ({})",
        exec_detail_noext: "{} executable(s)/script(s)",
        double_ext_detail: "{} double-extension disguise(s)",
        rtlo_detail: "{} RTLO spoofed name(s)",
        detail_sep: ", ",
        unknown_detail: "content that could not be identified (encrypted or legacy SFX)",
        folder_prompt: "Select destination folder",
        window_suffix: "Self-Extracting Archive",
        extracting: "Extracting... {}%",
        extracting_item: "Extracting... {}%  {}",
    };

    const JA: Texts = Texts {
        dest_label: "展開先:",
        password_label: "パスワード:",
        hint_prefix: "ヒント: ",
        browse: "参照...",
        extract: "展開",
        open_folder: "フォルダーを開く",
        cancel: "キャンセル",
        ready: "準備完了",
        failed_status: "展開に失敗しました",
        run_failed_short: "展開完了、コマンドの起動に失敗しました",
        done_title: "展開完了",
        done_body: "{} 個のファイル（{}）を展開しました:\n{}",
        error_title: "展開エラー",
        confirm_title: "安全確認",
        confirm_risky: "このパッケージには {} が含まれています。\n信頼できる配布元の場合のみ展開してください。続行しますか？",
        password_required: "展開パスワードを入力してください。",
        dest_required: "展開先フォルダーを指定してください。",
        comp_prefix: "内容構成：",
        comp_unknown: "ファイル種別をプレビューできません（暗号化の可能性）",
        comp_encrypted_tag: "（暗号化）",
        risk_line: "⚠ 実行ファイル・スクリプトまたは不審なファイル名が含まれています。信頼できる配布元のみ展開してください",
        risk_line_unknown: "⚠ 内容を確認できません。信頼できる配布元のみ展開してください",
        exec_detail: "実行ファイル・スクリプト {} 個（{}）",
        exec_detail_noext: "実行ファイル・スクリプト {} 個",
        double_ext_detail: "二重拡張子偽装 {} 件",
        rtlo_detail: "RTLO 偽装ファイル名 {} 件",
        detail_sep: "、",
        unknown_detail: "判別できない内容（暗号化または旧式 SFX）",
        folder_prompt: "展開先フォルダーを選択",
        window_suffix: "自己解凍書庫",
        extracting: "展開中… {}%",
        extracting_item: "展開中… {}%  {}",
    };

    fn texts(lang: Lang) -> &'static Texts {
        match lang {
            Lang::Zh => &ZH,
            Lang::En => &EN,
            Lang::Ja => &JA,
        }
    }

    #[allow(dead_code)]
    #[derive(Clone, Copy, Default)]
    struct Controls {
        heading: isize,
        compose: isize,
        risk: isize,
        dest_label: isize,
        dest_edit: isize,
        browse: isize,
        pw_label: isize,
        pw_edit: isize,
        hint: isize,
        progress: isize,
        status: isize,
        extract: isize,
        open: isize,
        close: isize,
    }

    static CONTROLS: OnceLock<Controls> = OnceLock::new();

    struct Shared {
        exe_path: PathBuf,
        manifest: SfxManifest,
        composition: Option<ArchiveComposition>,
        lang: Lang,
        hwnd: AtomicIsize,
        percent: AtomicU32,
        last_posted_percent: AtomicU32,
        status: Mutex<String>,
        running: AtomicBool,
        result: Mutex<Option<Result<ExtractReport, String>>>,
        last_dest: Mutex<Option<PathBuf>>,
    }

    static SHARED: OnceLock<Arc<Shared>> = OnceLock::new();

    fn hwnd_from(v: isize) -> HWND {
        HWND(v as *mut c_void)
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe fn set_text(hwnd: HWND, text: &str) {
        let w = wide(text);
        let _ = SetWindowTextW(hwnd, PCWSTR(w.as_ptr()));
    }

    unsafe fn get_text(hwnd: HWND) -> String {
        let len = GetWindowTextLengthW(hwnd);
        if len <= 0 {
            return String::new();
        }
        let mut buf = vec![0u16; len as usize + 1];
        let n = GetWindowTextW(hwnd, &mut buf);
        if n <= 0 {
            String::new()
        } else {
            String::from_utf16_lossy(&buf[..n as usize])
        }
    }

    unsafe fn msg_box(
        hwnd: Option<HWND>,
        text: &str,
        caption: &str,
        flags: windows::Win32::UI::WindowsAndMessaging::MESSAGEBOX_STYLE,
    ) -> windows::Win32::UI::WindowsAndMessaging::MESSAGEBOX_RESULT {
        let text_w = wide(text);
        let caption_w = wide(caption);
        let owner = hwnd.unwrap_or(HWND(std::ptr::null_mut()));
        MessageBoxW(
            owner,
            PCWSTR(text_w.as_ptr()),
            PCWSTR(caption_w.as_ptr()),
            flags,
        )
    }

    /// Minimal `{}` placeholder substitution for localized template strings.
    fn fill_template(template: &str, values: &[String]) -> String {
        let mut out = String::with_capacity(template.len() + 16);
        let mut rest = template;
        for v in values {
            if let Some(pos) = rest.find("{}") {
                out.push_str(&rest[..pos]);
                out.push_str(v);
                rest = &rest[pos + 2..];
            }
        }
        out.push_str(rest);
        out
    }

    fn window_title(shared: &Shared) -> String {
        let base = shared
            .manifest
            .title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                shared
                    .exe_path
                    .file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
            })
            .unwrap_or_else(|| "HyperZip".to_string());
        format!("{} - {}", base, texts(shared.lang).window_suffix)
    }

    #[allow(dead_code)]
    fn title_caption(shared: &Shared) -> String {
        shared
            .manifest
            .title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| "HyperZip SFX".to_string())
    }

    fn format_bytes(bytes: u64) -> String {
        const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
        let mut val = bytes as f64;
        let mut idx = 0usize;
        while val >= 1024.0 && idx + 1 < UNITS.len() {
            val /= 1024.0;
            idx += 1;
        }
        if idx == 0 {
            format!("{} {}", bytes, UNITS[0])
        } else {
            format!("{:.1} {}", val, UNITS[idx])
        }
    }

    fn expand_env_text(text: &str) -> String {
        // Expand %VAR% tokens using the process environment.
        let bytes = text.as_bytes();
        let mut out = String::with_capacity(text.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                if let Some(rel_end) = text[i + 1..].find('%') {
                    let name = &text[i + 1..i + 1 + rel_end];
                    if !name.is_empty() {
                        if let Ok(val) = std::env::var(name) {
                            out.push_str(&val);
                            i += rel_end + 2;
                            continue;
                        }
                    }
                }
            }
            let ch = text[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    fn resolve_dest(input: &str, shared: &Shared) -> PathBuf {
        let exe_dir = shared
            .exe_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let exe_name = shared
            .exe_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return shared.manifest.resolve_default_dir(&shared.exe_path);
        }
        let expanded = expand_env_text(trimmed);
        let expanded = expand_sfx_placeholders(&expanded, &exe_dir, &exe_name);
        let path = PathBuf::from(expanded);
        if path.is_absolute() {
            path
        } else {
            exe_dir.join(path)
        }
    }

    fn risk_detail(comp: Option<&ArchiveComposition>, t: &Texts) -> String {
        let Some(c) = comp else {
            return t.unknown_detail.to_string();
        };
        let mut parts = Vec::new();
        if c.executables_scripts > 0 {
            let exts = c.risky_extensions_text();
            if exts.is_empty() {
                parts.push(fill_template(
                    t.exec_detail_noext,
                    &[c.executables_scripts.to_string()],
                ));
            } else {
                parts.push(fill_template(
                    t.exec_detail,
                    &[c.executables_scripts.to_string(), exts],
                ));
            }
        }
        if c.double_extension_count > 0 {
            parts.push(fill_template(
                t.double_ext_detail,
                &[c.double_extension_count.to_string()],
            ));
        }
        if c.rtlo_count > 0 {
            parts.push(fill_template(t.rtlo_detail, &[c.rtlo_count.to_string()]));
        }
        if parts.is_empty() {
            t.unknown_detail.to_string()
        } else {
            parts.join(t.detail_sep)
        }
    }

    fn composition_display(shared: &Shared) -> (String, Option<String>) {
        let t = texts(shared.lang);
        match &shared.composition {
            Some(comp) => {
                let summary = match shared.lang {
                    Lang::Zh => comp.summary_zh(),
                    Lang::Ja => comp.summary_ja(),
                    Lang::En => comp.summary_en(),
                };
                let mut line = format!("{}{}", t.comp_prefix, summary);
                if shared.manifest.encrypted {
                    line.push_str(t.comp_encrypted_tag);
                }
                let risk = if comp.has_high_risk() {
                    Some(t.risk_line.to_string())
                } else {
                    None
                };
                (line, risk)
            }
            None => {
                let mut line = format!("{}{}", t.comp_prefix, t.comp_unknown);
                if shared.manifest.encrypted {
                    line.push_str(t.comp_encrypted_tag);
                }
                (line, Some(t.risk_line_unknown.to_string()))
            }
        }
    }

    fn composition_for(manifest: &SfxManifest, exe_path: &Path) -> Option<ArchiveComposition> {
        if let Some(comp) = &manifest.composition {
            return Some(comp.clone());
        }
        // Legacy / third-party SFX (no manifest composition): best-effort listing without a
        // password. Encrypted-header archives will fall back to None and show the unknown tag.
        match HyperEngine::list(
            exe_path,
            hyperzip_core::encoding::EncodingChoice::Auto,
            None,
            false,
        ) {
            Ok((_, entries)) => Some(ArchiveComposition::from_entries(&entries)),
            Err(_) => None,
        }
    }

    fn first_command_token(cmd: &str) -> &str {
        let trimmed = cmd.trim_start();
        if let Some(rest) = trimmed.strip_prefix('"') {
            match rest.find('"') {
                Some(end) => &rest[..end],
                None => rest,
            }
        } else {
            trimmed.split_whitespace().next().unwrap_or(trimmed)
        }
    }

    fn launch_command(command: &str, workdir: &Path) -> Result<(), String> {
        let trimmed = command.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        let first = first_command_token(trimmed);
        let lower = first.to_ascii_lowercase();
        let mut expanded = trimmed.to_string();
        if lower.ends_with(".bat") || lower.ends_with(".cmd") {
            expanded = format!("cmd.exe /C {}", expanded);
        }
        unsafe {
            let mut cmdline = wide(&expanded);
            let cwd = wide(&workdir.to_string_lossy());
            let si = STARTUPINFOW {
                cb: std::mem::size_of::<STARTUPINFOW>() as u32,
                ..Default::default()
            };
            let mut pi = PROCESS_INFORMATION::default();
            let res = CreateProcessW(
                None,
                PWSTR(cmdline.as_mut_ptr()),
                None,
                None,
                false,
                PROCESS_CREATION_FLAGS(0),
                None,
                PCWSTR(cwd.as_ptr()),
                &si,
                &mut pi,
            );
            match res {
                Ok(()) => {
                    let _ = CloseHandle(pi.hThread);
                    let _ = CloseHandle(pi.hProcess);
                    Ok(())
                }
                Err(e) => Err(e.to_string()),
            }
        }
    }

    fn progress_status(lang: Lang, percent: u32, item: &str) -> String {
        let t = texts(lang);
        let item_trim = item.trim();
        if item_trim.is_empty() {
            fill_template(t.extracting, &[percent.to_string()])
        } else {
            fill_template(
                t.extracting_item,
                &[percent.to_string(), item_trim.to_string()],
            )
        }
    }

    fn risk_brush() -> HBRUSH {
        static BRUSH: OnceLock<isize> = OnceLock::new();
        let raw = *BRUSH.get_or_init(|| unsafe {
            // Light amber background (BGR)
            CreateSolidBrush(COLORREF(0x00D6ECFF)).0 as isize
        });
        HBRUSH(raw as *mut c_void)
    }

    fn set_control_font(ctrl: HWND, font: HFONT) {
        unsafe {
            SendMessageW(ctrl, WM_SETFONT, WPARAM(font.0 as usize), LPARAM(1));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn create_child(
        parent: HWND,
        hinstance: windows::Win32::Foundation::HINSTANCE,
        class: PCWSTR,
        text: &str,
        style: WINDOW_STYLE,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        id: u16,
        font: HFONT,
    ) -> HWND {
        let text_w = wide(text);
        let hwnd = unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                class,
                PCWSTR(text_w.as_ptr()),
                style,
                x,
                y,
                w,
                h,
                parent,
                windows::Win32::UI::WindowsAndMessaging::HMENU(id as isize as *mut c_void),
                hinstance,
                None,
            )
        }
        .unwrap_or(HWND(std::ptr::null_mut()));
        if !hwnd.0.is_null() {
            set_control_font(hwnd, font);
        }
        hwnd
    }

    unsafe fn on_extract_click(hwnd: HWND) {
        let Some(shared) = SHARED.get() else { return };
        let c = CONTROLS.get().copied().unwrap_or_default();
        let t = texts(shared.lang);

        let dest_text = get_text(hwnd_from(c.dest_edit));
        if dest_text.trim().is_empty() {
            msg_box(
                Some(hwnd),
                t.dest_required,
                &window_title(shared),
                MB_OK | MB_ICONWARNING,
            );
            return;
        }
        let mut password: Option<String> = None;
        if shared.manifest.encrypted {
            let pw = get_text(hwnd_from(c.pw_edit));
            if pw.is_empty() {
                msg_box(
                    Some(hwnd),
                    t.password_required,
                    &window_title(shared),
                    MB_OK | MB_ICONWARNING,
                );
                return;
            }
            password = Some(pw);
        }
        let dest = resolve_dest(&dest_text, shared);
        let dest_display = dest.to_string_lossy().into_owned();

        // High-risk confirmation for executable/script packages (pure media/doc packages skip it).
        let needs_confirm = match &shared.composition {
            Some(comp) => comp.has_high_risk(),
            None => true,
        };
        if needs_confirm {
            let detail = risk_detail(shared.composition.as_ref(), t);
            let msg = fill_template(t.confirm_risky, &[detail]);
            let answer = msg_box(
                Some(hwnd),
                &msg,
                t.confirm_title,
                MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
            );
            if answer != IDYES {
                return;
            }
        }

        start_extraction(shared, hwnd, dest, password, dest_display);
    }

    fn start_extraction(
        shared: &Arc<Shared>,
        hwnd: HWND,
        dest: PathBuf,
        password: Option<String>,
        _dest_display: String,
    ) {
        if shared.running.swap(true, Ordering::SeqCst) {
            return;
        }
        let c = CONTROLS.get().copied().unwrap_or_default();
        unsafe {
            let _ = EnableWindow(hwnd_from(c.extract), false);
            let _ = EnableWindow(hwnd_from(c.close), false);
            let _ = EnableWindow(hwnd_from(c.browse), false);
            let _ = EnableWindow(hwnd_from(c.open), false);
            if c.pw_edit != 0 {
                let _ = EnableWindow(hwnd_from(c.pw_edit), false);
            }
            SendMessageW(hwnd_from(c.progress), PBM_SETPOS, WPARAM(0), LPARAM(0));
            set_text(
                hwnd_from(c.status),
                &fill_template(texts(shared.lang).extracting, &["0".to_string()]),
            );
        }
        {
            let mut slot = shared.result.lock().unwrap();
            *slot = None;
        }
        shared.percent.store(0, Ordering::SeqCst);
        shared.last_posted_percent.store(0, Ordering::SeqCst);

        let shared_worker = Arc::clone(shared);
        let hwnd_raw = hwnd.0 as isize;
        std::thread::Builder::new()
            .name("hz-sfx-extract".into())
            .spawn(move || {
                let shared = shared_worker;
                let exe_path = shared.exe_path.clone();
                let opts = ExtractOptions {
                    overwrite: true,
                    overwrite_policy: OverwritePolicy::Overwrite,
                    password,
                    use_password_vault: false,
                    ..Default::default()
                };
                let cancel = CancelToken::new();
                let shared_cb = Arc::clone(&shared);
                let progress: hyperzip_core::types::ProgressCallback =
                    Arc::new(move |ev: ProgressEvent| {
                        let p = (ev.percent.clamp(0.0, 100.0) * 10.0) as u32;
                        shared_cb.percent.store(p, Ordering::SeqCst);
                        if let Ok(mut st) = shared_cb.status.lock() {
                            *st = progress_status(shared_cb.lang, p / 10, &ev.current_item);
                        }
                        let pct = p / 10;
                        let last = shared_cb.last_posted_percent.load(Ordering::Relaxed) / 10;
                        if pct != last {
                            shared_cb.last_posted_percent.store(p, Ordering::Relaxed);
                            let h = hwnd_from(shared_cb.hwnd.load(Ordering::Relaxed));
                            unsafe {
                                let _ = PostMessageW(h, WM_APP_PROGRESS, WPARAM(0), LPARAM(0));
                            }
                        }
                    });
                let result =
                    HyperEngine::extract(&exe_path, &dest, &opts, &cancel, Some(&progress))
                        .map_err(|e| e.to_string());
                if result.is_ok() {
                    shared.percent.store(1000, Ordering::SeqCst);
                }
                {
                    let mut slot = shared.result.lock().unwrap();
                    *slot = Some(result);
                }
                let h = hwnd_from(hwnd_raw);
                unsafe {
                    let _ = PostMessageW(h, WM_APP_DONE, WPARAM(0), LPARAM(0));
                }
            })
            .ok();
    }

    unsafe fn finish_ui_after_error(_hwnd: HWND, shared: &Shared) {
        let c = CONTROLS.get().copied().unwrap_or_default();
        let t = texts(shared.lang);
        shared.running.store(false, Ordering::SeqCst);
        if let Ok(mut st) = shared.status.lock() {
            st.clear();
        }
        set_text(hwnd_from(c.status), t.failed_status);
        let _ = EnableWindow(hwnd_from(c.extract), true);
        let _ = EnableWindow(hwnd_from(c.close), true);
        let _ = EnableWindow(hwnd_from(c.browse), true);
        if c.pw_edit != 0 {
            let _ = EnableWindow(hwnd_from(c.pw_edit), true);
        }
        let has_prev = shared
            .last_dest
            .lock()
            .map(|d| d.is_some())
            .unwrap_or(false);
        let _ = EnableWindow(hwnd_from(c.open), has_prev);
    }

    unsafe fn restore_ui_after_success(_hwnd: HWND, shared: &Shared) {
        let c = CONTROLS.get().copied().unwrap_or_default();
        shared.running.store(false, Ordering::SeqCst);
        let _ = EnableWindow(hwnd_from(c.extract), true);
        let _ = EnableWindow(hwnd_from(c.close), true);
        let _ = EnableWindow(hwnd_from(c.browse), true);
        if c.pw_edit != 0 {
            let _ = EnableWindow(hwnd_from(c.pw_edit), true);
        }
        let _ = EnableWindow(hwnd_from(c.open), true);
    }

    unsafe fn on_done(hwnd: HWND) {
        let Some(shared) = SHARED.get() else { return };
        let result = {
            let mut slot = shared.result.lock().unwrap();
            slot.take()
        };
        let Some(result) = result else { return };
        let c = CONTROLS.get().copied().unwrap_or_default();
        let t = texts(shared.lang);

        match result {
            Ok(report) => {
                let dest = report.output_dir.clone();
                if let Ok(mut last) = shared.last_dest.lock() {
                    *last = Some(dest.clone());
                }
                SendMessageW(hwnd_from(c.progress), PBM_SETPOS, WPARAM(1000), LPARAM(0));

                let mut launch_error: Option<String> = None;
                let has_run_cmd = shared
                    .manifest
                    .run_command
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|s| !s.is_empty());
                if has_run_cmd {
                    let cmd_tpl = shared.manifest.run_command.as_deref().unwrap_or("");
                    let exe_dir = shared
                        .exe_path
                        .parent()
                        .map(Path::to_path_buf)
                        .unwrap_or_else(|| PathBuf::from("."));
                    let exe_name = shared
                        .exe_path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let expanded = expand_env_text(cmd_tpl);
                    let expanded = expand_sfx_command(&expanded, &exe_dir, &exe_name, &dest);
                    if let Err(err) = launch_command(&expanded, &dest) {
                        launch_error = Some(err);
                    }
                }

                if let Some(err) = launch_error {
                    set_text(hwnd_from(c.status), t.run_failed_short);
                    restore_ui_after_success(hwnd, shared);
                    let msg = format!("{}\n{}", t.run_failed_short, err);
                    msg_box(Some(hwnd), &msg, t.error_title, MB_OK | MB_ICONERROR);
                } else if has_run_cmd {
                    // Command launched: close the dialog immediately.
                    let _ = DestroyWindow(hwnd);
                } else {
                    let body = fill_template(
                        t.done_body,
                        &[
                            report.extracted_files.to_string(),
                            format_bytes(report.total_bytes),
                            dest.display().to_string(),
                        ],
                    );
                    msg_box(Some(hwnd), &body, t.done_title, MB_OK | MB_ICONINFORMATION);
                    let _ = DestroyWindow(hwnd);
                }
            }
            Err(err) => {
                finish_ui_after_error(hwnd, shared);
                msg_box(Some(hwnd), &err, t.error_title, MB_OK | MB_ICONERROR);
            }
        }
    }

    unsafe fn pick_folder(hwnd: HWND, lang: Lang) -> Option<PathBuf> {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let title_w = wide(texts(lang).folder_prompt);
        let mut display = vec![0u16; 260];
        let bi = BROWSEINFOW {
            hwndOwner: hwnd,
            pszDisplayName: PWSTR(display.as_mut_ptr()),
            lpszTitle: PCWSTR(title_w.as_ptr()),
            ulFlags: BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE,
            ..Default::default()
        };
        let pidl = SHBrowseForFolderW(&bi);
        if pidl.is_null() {
            return None;
        }
        let mut path_buf = [0u16; 260];
        let ok = SHGetPathFromIDListW(pidl, &mut path_buf);
        CoTaskMemFree(Some(pidl as *const c_void));
        if ok.as_bool() {
            let len = path_buf
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(path_buf.len());
            Some(PathBuf::from(String::from_utf16_lossy(&path_buf[..len])))
        } else {
            None
        }
    }

    unsafe fn on_command(hwnd: HWND, id: u16) {
        let Some(shared) = SHARED.get() else { return };
        let c = CONTROLS.get().copied().unwrap_or_default();
        match id {
            ID_EXTRACT => on_extract_click(hwnd),
            ID_BROWSE => {
                let current = get_text(hwnd_from(c.dest_edit));
                if let Some(dir) = pick_folder(hwnd, shared.lang) {
                    let _ = current;
                    set_text(hwnd_from(c.dest_edit), &dir.to_string_lossy());
                }
            }
            ID_OPEN => {
                let dest = shared
                    .last_dest
                    .lock()
                    .ok()
                    .and_then(|d| d.clone())
                    .or_else(|| Some(resolve_dest(&get_text(hwnd_from(c.dest_edit)), shared)));
                if let Some(dir) = dest {
                    let op = wide("open");
                    let path = wide(&dir.to_string_lossy());
                    ShellExecuteW(
                        hwnd,
                        PCWSTR(op.as_ptr()),
                        PCWSTR(path.as_ptr()),
                        None,
                        None,
                        SW_SHOW,
                    );
                }
            }
            ID_CLOSE | 2 => {
                let _ = DestroyWindow(hwnd);
            }
            _ => {}
        }
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_COMMAND => {
                let id = (wparam.0 & 0xFFFF) as u16;
                let code = ((wparam.0 >> 16) & 0xFFFF) as u32;
                if code == 0 {
                    on_command(hwnd, id);
                }
                LRESULT(0)
            }
            WM_APP_PROGRESS => {
                if let Some(shared) = SHARED.get() {
                    let c = CONTROLS.get().copied().unwrap_or_default();
                    let p = shared.percent.load(Ordering::SeqCst);
                    SendMessageW(
                        hwnd_from(c.progress),
                        PBM_SETPOS,
                        WPARAM(p as usize),
                        LPARAM(0),
                    );
                    let status = shared.status.lock().map(|s| s.clone()).unwrap_or_default();
                    if !status.is_empty() {
                        set_text(hwnd_from(c.status), &status);
                    }
                }
                LRESULT(0)
            }
            WM_APP_DONE => {
                on_done(hwnd);
                LRESULT(0)
            }
            WM_CTLCOLORSTATIC => {
                let hdc = HDC(wparam.0 as *mut c_void);
                let child = HWND(lparam.0 as *mut c_void);
                if let Some(c) = CONTROLS.get() {
                    if c.risk != 0 && child.0 == hwnd_from(c.risk).0 {
                        SetTextColor(hdc, COLORREF(0x000060C0)); // dark red-orange (BGR)
                        SetBkColor(hdc, COLORREF(0x00D6ECFF)); // light amber
                        SetBkMode(hdc, TRANSPARENT);
                        return LRESULT(risk_brush().0 as isize);
                    }
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            WM_CLOSE => {
                let _ = DestroyWindow(hwnd);
                LRESULT(0)
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    fn run_gui(shared: &Arc<Shared>, args: &StubArgs) -> i32 {
        let t = texts(shared.lang);
        let (compose_line, risk_line) = composition_display(shared);
        let (dest_initial, dest_from_cli) = match args.output.as_ref() {
            Some(p) => (
                resolve_dest(&p.to_string_lossy(), shared)
                    .to_string_lossy()
                    .into_owned(),
                true,
            ),
            None => (
                shared
                    .manifest
                    .resolve_default_dir(&shared.exe_path)
                    .to_string_lossy()
                    .into_owned(),
                false,
            ),
        };
        let _ = dest_from_cli;

        unsafe {
            let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            let icc = INITCOMMONCONTROLSEX {
                dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
                dwICC: ICC_PROGRESS_CLASS,
            };
            let _ = InitCommonControlsEx(&icc);

            let hmodule = GetModuleHandleW(None).unwrap_or_default();
            let hinstance = windows::Win32::Foundation::HINSTANCE(hmodule.0);
            let class_name = w!("HyperZipSfxStubWindow");
            let hicon = LoadIconW(hinstance, PCWSTR(std::ptr::dangling::<u16>()))
                .or_else(|_| LoadIconW(hinstance, IDI_APPLICATION))
                .unwrap_or_default();
            let hcursor = LoadCursorW(hinstance, IDC_ARROW).unwrap_or_default();
            let wc = WNDCLASSEXW {
                cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
                style: windows::Win32::UI::WindowsAndMessaging::CS_HREDRAW
                    | windows::Win32::UI::WindowsAndMessaging::CS_VREDRAW,
                lpfnWndProc: Some(wnd_proc),
                hInstance: hinstance,
                hIcon: hicon,
                hCursor: hcursor,
                hbrBackground: GetSysColorBrush(COLOR_BTNFACE),
                lpszClassName: class_name,
                ..Default::default()
            };
            if RegisterClassExW(&wc) == 0 {
                let _ = msg_box(
                    None,
                    "Failed to register SFX window class.",
                    "HyperZip SFX",
                    MB_OK | MB_ICONERROR,
                );
                return 1;
            }

            // Scale layout for the target DPI using the primary monitor's DPI.
            let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
            let ex_style = WINDOW_EX_STYLE(0);

            let screen_w = GetSystemMetrics(SM_CXSCREEN);
            let screen_h = GetSystemMetrics(SM_CYSCREEN);
            // Use a temporary hidden window? GetDpiForSystem is not enabled; assume 96 DPI
            // then correct after creation using WM_DPICHANGED-free GetDpiForWindow.
            let mut probe_rect = RECT {
                left: 0,
                top: 0,
                right: 540,
                bottom: 360,
            };
            let _ = AdjustWindowRectEx(&mut probe_rect, style, false, ex_style);
            let tmp_title = wide(&window_title(shared));
            let hwnd = CreateWindowExW(
                ex_style,
                class_name,
                PCWSTR(tmp_title.as_ptr()),
                style,
                (screen_w - (probe_rect.right - probe_rect.left)).max(0) / 2,
                (screen_h - (probe_rect.bottom - probe_rect.top)).max(0) / 2,
                probe_rect.right - probe_rect.left,
                probe_rect.bottom - probe_rect.top,
                HWND(std::ptr::null_mut()),
                windows::Win32::UI::WindowsAndMessaging::HMENU(std::ptr::null_mut()),
                hinstance,
                None,
            )
            .unwrap_or(HWND(std::ptr::null_mut()));
            if hwnd.0.is_null() {
                let _ = msg_box(
                    None,
                    "Failed to create SFX window.",
                    "HyperZip SFX",
                    MB_OK | MB_ICONERROR,
                );
                return 1;
            }
            shared.hwnd.store(hwnd.0 as isize, Ordering::SeqCst);

            let dpi = GetDpiForWindow(hwnd);
            let scale = if dpi == 0 { 1.0f32 } else { dpi as f32 / 96.0 };
            let px = |v: f32| -> i32 { (v * scale).round() as i32 };

            // Message font
            let mut ncm = NONCLIENTMETRICSW {
                cbSize: std::mem::size_of::<NONCLIENTMETRICSW>() as u32,
                ..Default::default()
            };
            let has_font = SystemParametersInfoW(
                SPI_GETNONCLIENTMETRICS,
                ncm.cbSize,
                Some(&mut ncm as *mut _ as *mut c_void),
                SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
            )
            .is_ok();
            let font = if has_font {
                CreateFontIndirectW(&ncm.lfMessageFont)
            } else {
                HFONT(GetStockObject(DEFAULT_GUI_FONT).0)
            };

            let client_w = px(560.0);
            let margin = px(18.0);
            let gap = px(8.0);
            let content_w = client_w - margin * 2;
            let mut y = px(14.0);

            let heading_h = px(26.0);
            let heading = create_child(
                hwnd,
                hinstance,
                w!("STATIC"),
                &window_title(shared),
                WS_CHILD | WS_VISIBLE,
                margin,
                y,
                content_w,
                heading_h,
                ID_HEADING,
                font,
            );
            y += heading_h + px(4.0);

            let compose_h = px(22.0);
            let compose = create_child(
                hwnd,
                hinstance,
                w!("STATIC"),
                &compose_line,
                WS_CHILD | WS_VISIBLE,
                margin,
                y,
                content_w,
                compose_h,
                ID_COMPOSE,
                font,
            );
            y += compose_h + px(2.0);

            let risk = if let Some(risk_text) = risk_line {
                let risk_h = px(36.0);
                let ctrl = create_child(
                    hwnd,
                    hinstance,
                    w!("STATIC"),
                    &risk_text,
                    WS_CHILD | WS_VISIBLE,
                    margin,
                    y,
                    content_w,
                    risk_h,
                    ID_RISK,
                    font,
                );
                y += risk_h + px(4.0);
                ctrl
            } else {
                HWND(std::ptr::null_mut())
            };

            y += px(6.0);
            let label_h = px(18.0);
            let dest_label = create_child(
                hwnd,
                hinstance,
                w!("STATIC"),
                t.dest_label,
                WS_CHILD | WS_VISIBLE,
                margin,
                y,
                content_w,
                label_h,
                ID_DEST_LABEL,
                font,
            );
            y += label_h + px(4.0);

            let edit_h = px(26.0);
            let browse_w = px(92.0);
            let dest_w = content_w - browse_w - gap;
            let dest_edit = create_child(
                hwnd,
                hinstance,
                w!("EDIT"),
                &dest_initial,
                WINDOW_STYLE(
                    WS_CHILD.0 | WS_VISIBLE.0 | WS_BORDER.0 | WS_TABSTOP.0 | ES_AUTOHSCROLL,
                ),
                margin,
                y,
                dest_w,
                edit_h,
                ID_DEST_EDIT,
                font,
            );
            let browse = create_child(
                hwnd,
                hinstance,
                w!("BUTTON"),
                t.browse,
                WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0),
                margin + dest_w + gap,
                y,
                browse_w,
                edit_h,
                ID_BROWSE,
                font,
            );
            y += edit_h + px(14.0);

            let mut pw_label_handler = HWND(std::ptr::null_mut());
            let mut pw_edit_handler = HWND(std::ptr::null_mut());
            let mut hint_handler = HWND(std::ptr::null_mut());
            if shared.manifest.encrypted {
                pw_label_handler = create_child(
                    hwnd,
                    hinstance,
                    w!("STATIC"),
                    t.password_label,
                    WS_CHILD | WS_VISIBLE,
                    margin,
                    y,
                    px(100.0),
                    label_h,
                    ID_PW_LABEL,
                    font,
                );
                y += label_h + px(4.0);
                pw_edit_handler = create_child(
                    hwnd,
                    hinstance,
                    w!("EDIT"),
                    args.password.as_deref().unwrap_or(""),
                    WINDOW_STYLE(
                        WS_CHILD.0
                            | WS_VISIBLE.0
                            | WS_BORDER.0
                            | WS_TABSTOP.0
                            | ES_AUTOHSCROLL
                            | ES_PASSWORD,
                    ),
                    margin,
                    y,
                    px(280.0),
                    edit_h,
                    ID_PW_EDIT,
                    font,
                );
                if let Some(hint) = shared
                    .manifest
                    .password_hint
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let hint_text = format!("{}{}", t.hint_prefix, hint);
                    hint_handler = create_child(
                        hwnd,
                        hinstance,
                        w!("STATIC"),
                        &hint_text,
                        WS_CHILD | WS_VISIBLE,
                        margin + px(292.0),
                        y + px(5.0),
                        content_w - px(292.0),
                        label_h,
                        ID_HINT,
                        font,
                    );
                }
                y += edit_h + px(14.0);
            }

            let progress_h = px(16.0);
            let progress = create_child(
                hwnd,
                hinstance,
                PROGRESS_CLASSW,
                "",
                WS_CHILD | WS_VISIBLE,
                margin,
                y,
                content_w,
                progress_h,
                ID_PROGRESS,
                font,
            );
            SendMessageW(progress, PBM_SETRANGE32, WPARAM(0), LPARAM(1000));
            SendMessageW(progress, PBM_SETPOS, WPARAM(0), LPARAM(0));
            y += progress_h + px(8.0);

            let status_h = px(20.0);
            let status = create_child(
                hwnd,
                hinstance,
                w!("STATIC"),
                t.ready,
                WS_CHILD | WS_VISIBLE,
                margin,
                y,
                content_w,
                status_h,
                ID_STATUS,
                font,
            );
            y += status_h + px(14.0);

            let btn_h = px(30.0);
            let btn_w = px(108.0);
            let btn_gap = px(10.0);
            let buttons_total = btn_w * 3 + btn_gap * 2;
            let btn_x = client_w - margin - buttons_total;
            let open_btn = create_child(
                hwnd,
                hinstance,
                w!("BUTTON"),
                t.open_folder,
                WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0),
                btn_x,
                y,
                btn_w,
                btn_h,
                ID_OPEN,
                font,
            );
            let extract_btn = create_child(
                hwnd,
                hinstance,
                w!("BUTTON"),
                t.extract,
                WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | (BS_DEFPUSHBUTTON << 16)),
                btn_x + btn_w + btn_gap,
                y,
                btn_w,
                btn_h,
                ID_EXTRACT,
                font,
            );
            let close_btn = create_child(
                hwnd,
                hinstance,
                w!("BUTTON"),
                t.cancel,
                WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0),
                btn_x + (btn_w + btn_gap) * 2,
                y,
                btn_w,
                btn_h,
                ID_CLOSE,
                font,
            );
            let _ = EnableWindow(open_btn, false);
            y += btn_h + px(16.0);

            CONTROLS
                .set(Controls {
                    heading: heading.0 as isize,
                    compose: compose.0 as isize,
                    risk: risk.0 as isize,
                    dest_label: dest_label.0 as isize,
                    dest_edit: dest_edit.0 as isize,
                    browse: browse.0 as isize,
                    pw_label: pw_label_handler.0 as isize,
                    pw_edit: pw_edit_handler.0 as isize,
                    hint: hint_handler.0 as isize,
                    progress: progress.0 as isize,
                    status: status.0 as isize,
                    extract: extract_btn.0 as isize,
                    open: open_btn.0 as isize,
                    close: close_btn.0 as isize,
                })
                .ok();

            // Resize/reposition window now that the final client height is known.
            let client_h = y;
            let mut rc = RECT {
                left: 0,
                top: 0,
                right: client_w,
                bottom: client_h,
            };
            let _ = AdjustWindowRectEx(&mut rc, style, false, ex_style);
            let outer_w = rc.right - rc.left;
            let outer_h = rc.bottom - rc.top;
            let x = ((screen_w - outer_w) / 2).max(0);
            let top = ((screen_h - outer_h) / 2).max(0);
            let _ = MoveWindow(hwnd, x, top, outer_w, outer_h, true);

            let _ = ShowWindow(hwnd, SW_SHOW);
            let _ = UpdateWindow(hwnd);

            let mut msg = MSG::default();
            while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        0
    }

    fn run_silent(shared: &Arc<Shared>, args: &StubArgs) -> i32 {
        let exe_dir = shared
            .exe_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let exe_name = shared
            .exe_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let dest = match args.output.as_ref() {
            Some(p) => {
                let text = p.to_string_lossy();
                let expanded = expand_env_text(&text);
                let expanded = expand_sfx_placeholders(&expanded, &exe_dir, &exe_name);
                let path = PathBuf::from(expanded);
                if path.is_absolute() {
                    path
                } else {
                    exe_dir.join(path)
                }
            }
            None => shared.manifest.resolve_default_dir(&shared.exe_path),
        };
        let password = args.password.clone();
        if shared.manifest.encrypted && password.as_deref().map(str::is_empty).unwrap_or(true) {
            eprintln!("hyperzip-sfx: password required (use -p <password>)");
            return 2;
        }
        let opts = ExtractOptions {
            overwrite: true,
            overwrite_policy: OverwritePolicy::Overwrite,
            password,
            use_password_vault: false,
            ..Default::default()
        };
        let cancel = CancelToken::new();
        match HyperEngine::extract(&shared.exe_path, &dest, &opts, &cancel, None) {
            Ok(report) => {
                if !args.no_run {
                    if let Some(cmd) = shared
                        .manifest
                        .run_command
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        let expanded = expand_env_text(cmd);
                        let expanded =
                            expand_sfx_command(&expanded, &exe_dir, &exe_name, &report.output_dir);
                        if let Err(err) = launch_command(&expanded, &report.output_dir) {
                            eprintln!("hyperzip-sfx: failed to run command: {err}");
                            return 4;
                        }
                    }
                }
                0
            }
            Err(err) => {
                eprintln!("hyperzip-sfx: extraction failed: {err}");
                3
            }
        }
    }

    pub fn run() -> i32 {
        let args = parse_args();
        let exe_path = match std::env::current_exe() {
            Ok(p) => p,
            Err(e) => {
                if args.silent {
                    eprintln!("hyperzip-sfx: cannot locate executable: {e}");
                } else {
                    unsafe {
                        let _ = msg_box(
                            None,
                            &format!("Cannot locate SFX executable: {e}"),
                            "HyperZip SFX",
                            MB_OK | MB_ICONERROR,
                        );
                    }
                }
                return 1;
            }
        };
        let manifest = match SfxManifest::read_from_file(&exe_path) {
            Ok(Some(m)) => m,
            Ok(None) => {
                let msg =
                    "This executable is not a HyperZip SFX archive (missing manifest trailer).";
                if args.silent {
                    eprintln!("hyperzip-sfx: {msg}");
                } else {
                    unsafe {
                        let _ = msg_box(None, msg, "HyperZip SFX", MB_OK | MB_ICONERROR);
                    }
                }
                return 1;
            }
            Err(e) => {
                let msg = format!("Invalid SFX manifest: {e}");
                if args.silent {
                    eprintln!("hyperzip-sfx: {msg}");
                } else {
                    unsafe {
                        let _ = msg_box(None, &msg, "HyperZip SFX", MB_OK | MB_ICONERROR);
                    }
                }
                return 1;
            }
        };
        let composition = if args.silent {
            manifest.composition.clone()
        } else {
            composition_for(&manifest, &exe_path)
        };
        let lang = detect_lang(&manifest);
        let shared = Arc::new(Shared {
            exe_path,
            manifest,
            composition,
            lang,
            hwnd: AtomicIsize::new(0),
            percent: AtomicU32::new(0),
            last_posted_percent: AtomicU32::new(0),
            status: Mutex::new(String::new()),
            running: AtomicBool::new(false),
            result: Mutex::new(None),
            last_dest: Mutex::new(None),
        });
        let _ = SHARED.set(Arc::clone(&shared));
        if args.silent {
            run_silent(&shared, &args)
        } else {
            run_gui(&shared, &args)
        }
    }
}
