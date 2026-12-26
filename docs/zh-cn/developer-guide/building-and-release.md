# 构建与发布指南

本文档说明如何在本地编译 HyperZip、如何组装便携包，以及 GitHub Actions 自动发布流水线的工作方式。

---

## 1. 工具链要求

- Windows 10 (21H2+) 或 Windows 11（`x86_64`）
- Rust：`rustup` + `stable-x86_64-pc-windows-msvc`
- Visual Studio C++ 生成工具与 Windows SDK（提供 `rc.exe`，用于嵌入图标与清单资源）
- 仓库已内置 [`.cargo/config.toml`](../../../.cargo/config.toml)：配置了 crates 镜像源，并对 MSVC 目标开启 `+crt-static`。除有意取消静态 CRT 外，请勿覆盖 `RUSTFLAGS`。

---

## 2. 本地构建

```powershell
# 编译检查
cargo check --workspace

# 单元测试 + 集成测试 + 安全测试
cargo test --workspace

# 开发模式启动桌面端原生 GUI
cargo run -p hyperzip-gui --bin hyperzip

# 命令行冒烟测试
cargo run -p hyperzip-cli -- info

# 编译全部 Release 产物
cargo build --release --workspace
```

Release 产物位于 `target\release\`：

| 产物 | Crate | 说明 |
| :--- | :--- | :--- |
| `hyperzip.exe` | `hyperzip-gui` | `WINDOWS_GUI` 子系统，不会弹出控制台黑框 |
| `hzip.exe` | `hyperzip-cli` | 命令行工具，支持 NDJSON 结构化进度 |
| `hyperzip_shell.dll` | `hyperzip-shell` | Win11 `IExplorerCommand` COM DLL |
| `hyperzip-sfx-stub.exe` | `hyperzip-sfx-stub` | 自解压启动器 stub，供 `hzip sfx` / GUI 生成 `.exe` 自解压包时嵌入 |

编译配置定义在根 [Cargo.toml](../../../Cargo.toml)：`lto = "fat"`、`codegen-units = 1`、`strip = "symbols"`、`panic = "abort"`。桌面端（`hyperzip-gui`）与命令行（`hyperzip-cli`）均以 `mimalloc` 作为全局内存分配器。

---

## 3. 本地打包便携版

### 一键打包脚本（推荐）

仓库提供了与 `.github/workflows/release.yml` 步骤一致的本地打包脚本 [`scripts/package-local.ps1`](../../../scripts/package-local.ps1)：

```powershell
# 一键构建并打包 win-x64 便携版
.\scripts\package-local.ps1

# 与 CI 一样先运行 fmt / clippy / test，再打包
.\scripts\package-local.ps1 -Verify

# 额外打包 win-arm64（需提前安装 aarch64-pc-windows-msvc target）
.\scripts\package-local.ps1 -Arm64
```

脚本会生成 `dist\portable\` 与 `dist\HyperZip-win-x64.zip`（如加 `-Arm64` 则额外生成 `dist\portable-arm64\` 与 `dist\HyperZip-win-arm64.zip`）。

> **注意**：启动主程序请双击 `dist\portable\HyperZip.exe`。不要直接双击 `hyperzip-sfx-stub.exe` —— 它只是自解压归档（SFX）的空模板，直接运行会提示 `This executable is not a HyperZip SFX archive (missing manifest trailer).`。

### 手动打包步骤

如需手动分步执行，先构建 GUI、CLI 与 Shell DLL，再**单独**构建 `hyperzip-sfx-stub`（避免与 GUI/CLI 一起编译时触发 Cargo feature 合并而导致 stub 体积膨胀）：

```powershell
cargo build --release -p hyperzip-gui -p hyperzip-cli -p hyperzip-shell
cargo build --release -p hyperzip-sfx-stub
```

然后组装并打包便携目录：

```powershell
New-Item -ItemType Directory -Force dist\portable | Out-Null
Copy-Item target\release\hyperzip.exe dist\portable\HyperZip.exe
Copy-Item target\release\hzip.exe dist\portable\hzip.exe
Copy-Item target\release\hyperzip_shell.dll dist\portable\hyperzip_shell.dll
Copy-Item target\release\hyperzip-sfx-stub.exe dist\portable\hyperzip-sfx-stub.exe
Copy-Item LICENSE dist\portable\LICENSE
Copy-Item THIRD_PARTY_NOTICES.md dist\portable\THIRD_PARTY_NOTICES.md
New-Item -ItemType File -Force dist\portable\portable.flag | Out-Null
Compress-Archive -Path dist\portable\* -DestinationPath dist\HyperZip-win-x64.zip -Force
```

空的 `portable.flag` 会让压缩包进入绿色便携模式：配置与 DPAPI 密码本写在可执行文件同目录，而不是 `%APPDATA%`。

`hzip sfx` 与 GUI 生成自解压包时按以下顺序查找 stub：`--stub <path>` 显式路径 → `HYPERZIP_SFX_STUB` 环境变量 → 运行中可执行文件的同目录（`hyperzip-sfx-stub.exe`）。找不到时会报错并提示先 `cargo build -p hyperzip-sfx-stub`。

如果只需要单个自包含的 GUI 可执行文件：

```powershell
cargo build --release -p hyperzip-gui --bin hyperzip
New-Item -ItemType Directory -Force -Path dist | Out-Null
Copy-Item -Force target\release\hyperzip.exe dist\HyperZip.exe
```

### MSI 与 Winget

[`packaging/`](../../../packaging/) 中是**未纳入自动化**的模板：

- `hyperzip.wxs` — WiX MSI 定义
- `hyperzip.winget.yaml` — Winget singleton 清单

每次发版需要人工更新其中的 `PackageVersion`、安装包 URL 与 `InstallerSha256`；目前没有任何流水线负责构建或发布它们。

---

## 4. GitHub Actions 流水线（CI、Release 与 Fuzz）

仓库包含三个工作流：

- **CI**（`.github/workflows/ci.yml`）：推送到 `main` 或发起 Pull Request 时，在 `windows-latest` 上运行 `cargo fmt --all -- --check`、`cargo check --workspace --tests`、`cargo clippy --workspace --all-targets -- -D warnings` 与 `cargo test --workspace`。
- **Release**（`.github/workflows/release.yml`）：推送 `v*` 标签或手动触发时，先执行同样的格式、Clippy 与测试门禁（`verify` 任务），通过后才构建便携包并按需发布 GitHub Release。
- **Fuzz**（`.github/workflows/fuzz.yml`）：每周一 03:00 UTC 定时或手动触发，使用 nightly Rust 与 `cargo-fuzz` 运行 `fuzz_parsers`（经 `formats/fuzz_api.rs` 同时探测 DMG/LZFSE、VHD/VHDX 虚拟盘、diskfs 与 Inno 加密/分片等新增解析器）。

### Release 触发方式

| 触发条件 | 行为 |
| :--- | :--- |
| 推送匹配 `v*` 的标签 | 测试门禁通过并构建完成后，用该标签发布 GitHub Release |
| 手动运行且 `tag` 输入为空 | 测试门禁通过并构建后，只上传制品，不发布 Release |
| 手动运行且填写 `tag` | 测试门禁通过并构建完成后，用该标签发布 Release |

### Release 任务依赖

```text
verify (windows-latest) ──needs──▶ build (windows-latest) ──needs──▶ release (ubuntu-latest)
   Clippy + 单元/集成测试           产物 hyperzip                     把 dist/* 作为 Release 附件发布
```

### `verify` 任务 —— Verify (Clippy & Tests)

1. `actions/checkout@v6` 检出代码，`dtolnay/rust-toolchain@stable`（含 `clippy` 组件）安装工具链。
2. `Swatinem/rust-cache@v2`（缓存键 `verify`）复用 `target/` 缓存。
3. 执行 `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings` 与 `cargo test --workspace`；任一命令返回非零退出码即阻断后续构建与发布。MSVC 静态 CRT 参数由仓库内置 `.cargo/config.toml` 提供。

### `build` 任务 —— HyperZip (Portable win-x64)

仅在 `verify` 成功后执行：

1. `actions/checkout@v6` —— 检出打标签（或手动触发）对应的提交。
2. `dtolnay/rust-toolchain@stable` —— 安装 stable MSVC 工具链。
3. `Swatinem/rust-cache@v2`（缓存键 `portable`）—— 复用 `target/` 缓存加速构建。
4. 构建四个 Release 目标（静态 CRT 参数来自 `.cargo/config.toml`），并通过环境变量注入可选的更新公钥（为空表示不内置固定公钥）：
   ```powershell
   cargo build --release -p hyperzip-gui -p hyperzip-cli -p hyperzip-shell -p hyperzip-sfx-stub
   ```
   - `HYPERZIP_UPDATE_ED25519_PUBKEY` ← `secrets.HYPERZIP_UPDATE_ED25519_PUBKEY`
   - `HYPERZIP_UPDATE_SM2_PUBKEY` ← `secrets.HYPERZIP_UPDATE_SM2_PUBKEY`
5. 组装 `dist\portable\`（`HyperZip.exe`、`hzip.exe`、`hyperzip_shell.dll`、`hyperzip-sfx-stub.exe`、`LICENSE`、`THIRD_PARTY_NOTICES.md` 与空文件 `portable.flag`），压缩为 `dist\HyperZip-win-x64.zip`。
6. **Sign assets & generate update.json**：调用构建出的 `hzip.exe update-manifest` 生成并签名 `dist\update.json`：
   - `--version` 取标签去掉前缀 `v`；`--notes` 取 `CHANGELOG.md` 中匹配的 `## [<版本>]` 章节（找不到则回退为 `HyperZip <TAG>`）；`--channel stable`
   - `--base-url https://github.com/<repo>/releases/download/<TAG>`
   - `--asset dist/HyperZip-win-x64.zip --asset-kind portable-zip`
   - `--output dist\update.json`
   - 环境变量：`HYPERZIP_UPDATE_ED25519_SK`、`HYPERZIP_UPDATE_SM2_SK`（至少提供一个签名私钥，否则命令失败）、`HYPERZIP_UPDATE_SM2_DIST_ID`（可选）
   - 命令返回非零退出码时该步骤直接失败。
7. `actions/upload-artifact@v4` —— 以制品名 **`hyperzip`** 上传 `dist/HyperZip-win-x64.zip` 与 `dist/update.json`；`if-no-files-found: error` 保证构建异常时直接失败。

### 需要配置的 Secrets

| Secret | 用于 | 是否必需 |
| :--- | :--- | :--- |
| `HYPERZIP_UPDATE_ED25519_PUBKEY` | 编译期内置 Ed25519 更新公钥（hex，32 字节） | 可选（不设则客户端不内置 Ed25519 固定公钥） |
| `HYPERZIP_UPDATE_SM2_PUBKEY` | 编译期内置 SM2 更新公钥（SEC1 hex） | 可选 |
| `HYPERZIP_UPDATE_ED25519_SK` | `hzip update-manifest` 清单/资产 Ed25519 签名私钥 | 与 SM2 私钥至少提供一个 |
| `HYPERZIP_UPDATE_SM2_SK` | `hzip update-manifest` 清单/资产 SM2 签名私钥 | 与 Ed25519 私钥至少提供一个 |
| `HYPERZIP_UPDATE_SM2_DIST_ID` | 可选 SM2 dist_id（默认 `1234567812345678`） | 可选 |

> 生成的 `update.json` 会被发布为 Release 附件，客户端的默认清单地址 `https://github.com/ns2250225/hyperZip/releases/latest/download/update.json` 会直接读取它；公钥与私钥必须成对匹配，否则客户端会拒绝更新。未配置任何签名私钥时，该步骤会按设计失败（与自动更新的“拒绝未签名清单”策略一致）。

### `release` 任务 —— Publish GitHub Release

仅在「推送 `v*` 标签」或「`tag` 输入非空」时执行；该任务单独申请 `contents: write` 权限（工作流级权限为只读）。

1. 检出仓库，再用 `actions/download-artifact@v4`（`pattern: hyperzip`、`merge-multiple: true`）把制品下载到 `dist/`。
2. 优先从 `CHANGELOG.md` 提取匹配版本章节写入 `RELEASE_NOTES.md`；若未匹配则回退到最后一条提交信息（`git log -1 --pretty=%B`）。
3. `softprops/action-gh-release@v2`：
   - `tag_name` / `name`：优先取 `tag` 输入，否则取触发的标签（`github.ref_name`）
   - `body_path: RELEASE_NOTES.md` 并开启 `generate_release_notes: true`（自动追加提交列表）
   - `fail_on_unmatched_files: true` —— `dist/*` 为空时直接失败
   - 把 `dist/` 下所有文件作为 Release 附件上传

认证使用 GitHub 临时令牌 `secrets.GITHUB_TOKEN`，无需额外配置任何 Secret（更新清单签名密钥仅在 `build` 任务使用，见上表）。

### 流水线刻意不做的事

- **不构建 / 不发布 MSI 与 Winget 包。** 相关模板需人工维护。
- **不做多架构或商店打包。** 产物仅为 `win-x64`。
- **不对发布二进制本身做 Authenticode 代码签名。** `HyperZip-win-x64.zip` 与 `hzip.exe` 等保持未签名；完整性由 `update.json` 的 Ed25519/SM2 签名与资产 SHA-256/分离签名保证。Authenticode 仅在生成 SFX 时按需可选（`hzip sfx --sign-cert` / `--sign-thumbprint`）。

---

## 5. 发版步骤

1. 修改根 [Cargo.toml](../../../Cargo.toml) 中的 `[workspace.package].version`，并用 `cargo check --workspace` 刷新 `Cargo.lock`。
2. 更新 [CHANGELOG.md](../../../CHANGELOG.md)（同时作为 Release 正文与 `update.json` 的 `notes` 来源）。
3. 确认仓库 Secrets 中已配置更新签名密钥（`HYPERZIP_UPDATE_ED25519_SK` / `HYPERZIP_UPDATE_SM2_SK` 至少一个，以及对应的公钥 Secret；否则构建后的签名步骤会失败）。
4. 提交改动（`chore: release vX.Y.Z`）。
5. 打标签并推送：
   ```powershell
   git tag vX.Y.Z
   git push origin vX.Y.Z
   ```
6. 观察 **Release** 工作流。Release 正文由「标签提交信息 + GitHub 自动生成的提交列表」组成，建议把标签提交信息写成可读的变更摘要。
7. 确认 Release 附件中的 `HyperZip-win-x64.zip` 与 `update.json`；如需对已有标签补发，可手动运行工作流并填写 `tag` 输入。
