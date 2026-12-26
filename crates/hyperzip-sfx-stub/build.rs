//! Embeds the HyperZip icon, PerMonitorV2 DPI awareness and common-controls v6 manifest
//! into `hyperzip-sfx-stub.exe` (generated SFX archives inherit the stub's icon/manifest).
//!
//! Invokes the Windows SDK `rc.exe` directly (avoiding registry lookups) so the resource
//! step also works in restricted build environments.

use std::path::{Path, PathBuf};
use std::process::Command;

fn find_rc_exe() -> Option<PathBuf> {
    let mut roots = Vec::new();
    for var in ["WindowsSdkDir", "ProgramFiles(x86)", "ProgramFiles"] {
        if let Ok(v) = std::env::var(var) {
            roots.push(PathBuf::from(v));
        }
    }
    let mut bin_dirs = Vec::new();
    for root in &roots {
        let kits = root.join("Windows Kits").join("10").join("bin");
        if kits.is_dir() {
            bin_dirs.push(kits);
        }
        let kits2 = root.join("bin");
        if root.to_string_lossy().contains("Windows Kits") && kits2.is_dir() {
            bin_dirs.push(kits2);
        }
    }
    for bin in bin_dirs {
        let Ok(entries) = std::fs::read_dir(&bin) else {
            continue;
        };
        let mut versions: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        versions.sort();
        versions.reverse();
        for base in versions {
            for arch in ["x64", "x86", "arm64"] {
                let cand = base.join(arch).join("rc.exe");
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
    }
    None
}

fn rc_escape(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "\\\\")
}

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let icon = manifest_dir
        .join("..")
        .join("..")
        .join("assets")
        .join("hyperzip.ico");
    println!("cargo:rerun-if-changed={}", icon.display());

    #[cfg(windows)]
    {
        use std::fmt::Write as _;

        let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
        let manifest_path = out_dir.join("hyperzip_sfx_stub.manifest");
        let manifest = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0" xmlns:asmv3="urn:schemas-microsoft-com:asm.v3">
  <assemblyIdentity version="2.1.0.0" processorArchitecture="*" name="HyperZip.SfxStub" type="win32"/>
  <description>HyperZip Self-Extracting Archive</description>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <asmv3:application>
    <asmv3:windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
    </asmv3:windowsSettings>
  </asmv3:application>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    </application>
  </compatibility>
</assembly>
"#;
        std::fs::write(&manifest_path, manifest).expect("write SFX stub manifest");

        let mut rc = String::new();
        let _ = writeln!(rc, "1 ICON \"{}\"", rc_escape(&icon));
        let _ = writeln!(rc, "1 24 \"{}\"", rc_escape(&manifest_path));
        let rc_path = out_dir.join("hyperzip_sfx_stub.rc");
        std::fs::write(&rc_path, rc).expect("write SFX stub .rc");

        let res_path = out_dir.join("hyperzip_sfx_stub.res");
        let rc_exe = find_rc_exe().unwrap_or_else(|| PathBuf::from("rc.exe"));
        let status = Command::new(&rc_exe)
            .arg("/nologo")
            .arg("/fo")
            .arg(&res_path)
            .arg(&rc_path)
            .status()
            .unwrap_or_else(|e| panic!("failed to launch rc.exe ({}): {e}", rc_exe.display()));
        if !status.success() {
            panic!("rc.exe failed with status {status}");
        }
        println!("cargo:rustc-link-arg-bins={}", res_path.display());
    }

    #[cfg(not(windows))]
    {
        let _ = icon;
    }
}
