<#
.SYNOPSIS
    Local one-click packaging script mirroring .github/workflows/release.yml.

.DESCRIPTION
    Builds HyperZip (GUI, CLI, Shell DLL) and the minimal SFX stub separately
    (to avoid Cargo feature unification bloating the stub), then packages them
    into dist\portable\ and dist\HyperZip-win-x64.zip.

    Optionally runs the CI verification checks (-Verify) and/or builds the
    win-arm64 portable package (-Arm64).

.EXAMPLE
    .\scripts\package-local.ps1
.EXAMPLE
    .\scripts\package-local.ps1 -Verify
.EXAMPLE
    .\scripts\package-local.ps1 -Arm64
#>
[CmdletBinding()]
param(
    [switch]$Verify,
    [switch]$Arm64
)

$ErrorActionPreference = 'Stop'

$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot
try {
    function Invoke-Checked {
        param(
            [Parameter(Mandatory = $true)][string]$Label,
            [Parameter(Mandatory = $true)][scriptblock]$Command
        )
        Write-Host "`n==> $Label" -ForegroundColor Cyan
        & $Command
        if ($LASTEXITCODE -ne 0) {
            throw "$Label failed with exit code $LASTEXITCODE"
        }
    }

    function Build-And-Package {
        param(
            [Parameter(Mandatory = $true)][string]$TargetDirName,
            [Parameter(Mandatory = $true)][string]$ZipName,
            [string]$RustTarget = ''
        )

        $targetArgs = @()
        $binDir = Join-Path $RepoRoot 'target\release'
        if ($RustTarget) {
            $targetArgs = @('--target', $RustTarget)
            $binDir = Join-Path $RepoRoot "target\$RustTarget\release"
        }

        $archLabel = if ($RustTarget) { $RustTarget } else { 'win-x64 (host)' }

        Invoke-Checked "Build GUI, CLI & Shell DLL ($archLabel)" {
            cargo build --release @targetArgs -p hyperzip-gui -p hyperzip-cli -p hyperzip-shell
        }

        # Built separately so hyperzip-core keeps its minimal feature set
        # (matching .github/workflows/release.yml).
        Invoke-Checked "Build SFX stub - minimal engine ($archLabel)" {
            cargo build --release @targetArgs -p hyperzip-sfx-stub
        }

        Write-Host "`n==> Package $ZipName" -ForegroundColor Cyan
        $outDir = Join-Path $RepoRoot "dist\$TargetDirName"
        if (Test-Path $outDir) {
            Remove-Item -Recurse -Force $outDir
        }
        New-Item -ItemType Directory -Force -Path $outDir | Out-Null

        Copy-Item (Join-Path $binDir 'hyperzip.exe') (Join-Path $outDir 'HyperZip.exe')
        Copy-Item (Join-Path $binDir 'hzip.exe') (Join-Path $outDir 'hzip.exe')
        Copy-Item (Join-Path $binDir 'hyperzip_shell.dll') (Join-Path $outDir 'hyperzip_shell.dll')
        Copy-Item (Join-Path $binDir 'hyperzip-sfx-stub.exe') (Join-Path $outDir 'hyperzip-sfx-stub.exe')
        Copy-Item (Join-Path $RepoRoot 'LICENSE') (Join-Path $outDir 'LICENSE')
        Copy-Item (Join-Path $RepoRoot 'THIRD_PARTY_NOTICES.md') (Join-Path $outDir 'THIRD_PARTY_NOTICES.md')
        New-Item -ItemType File -Force -Path (Join-Path $outDir 'portable.flag') | Out-Null

        $zipPath = Join-Path $RepoRoot "dist\$ZipName"
        Compress-Archive -Path (Join-Path $outDir '*') -DestinationPath $zipPath -Force
        Write-Host "    Created: $zipPath" -ForegroundColor Green
    }

    if ($Verify) {
        Invoke-Checked 'Check formatting (cargo fmt)' {
            cargo fmt --all -- --check
        }
        Invoke-Checked 'Run Clippy' {
            cargo clippy --workspace --all-targets -- -D warnings
        }
        Invoke-Checked 'Run tests' {
            cargo test --workspace
        }
    }

    Build-And-Package -TargetDirName 'portable' -ZipName 'HyperZip-win-x64.zip'

    if ($Arm64) {
        Build-And-Package -TargetDirName 'portable-arm64' -ZipName 'HyperZip-win-arm64.zip' -RustTarget 'aarch64-pc-windows-msvc'
    }

    Write-Host "`n==> Done!" -ForegroundColor Green
    Get-ChildItem (Join-Path $RepoRoot 'dist') -File | Format-Table Name, Length, LastWriteTime
    Write-Host 'Run HyperZip from: dist\portable\HyperZip.exe' -ForegroundColor Yellow
    Write-Host '(Do not double-click hyperzip-sfx-stub.exe directly; it is only the SFX archive template.)' -ForegroundColor DarkGray
}
finally {
    Pop-Location
}
