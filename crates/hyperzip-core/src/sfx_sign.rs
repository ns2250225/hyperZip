//! Optional Authenticode signing of generated SFX executables via the local
//! Windows SDK `signtool.exe`.
//!
//! Signing is deliberately performed *after* the SFX is fully assembled: the
//! signature covers the stub, payload and manifest trailer, and signtool appends
//! the WIN_CERTIFICATE table afterwards. [`crate::sfx::SfxManifest`] knows how
//! to find the trailer in front of that certificate table.

use crate::error::{HyperError, HyperResult};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Environment variable overriding the signtool location.
pub const SIGNTOOL_ENV_VAR: &str = "HYPERZIP_SIGNTOOL";

/// Options for the optional `signtool.exe sign` step.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SfxSignOptions {
    /// PFX/PKCS#12 certificate file used with `/f`.
    pub cert_file: Option<PathBuf>,
    /// Password for [`Self::cert_file`] (never serialized into config files).
    #[serde(skip_serializing)]
    pub cert_password: Option<String>,
    /// SHA-1 thumbprint of a certificate in the local store (used with `/sha1`).
    pub cert_thumbprint: Option<String>,
    /// Optional RFC 3161 timestamp URL (adds `/tr <url> /td sha256`).
    pub timestamp_url: Option<String>,
    /// Optional `/d` description (usually the package title/description).
    pub description: Option<String>,
    /// Explicit `signtool.exe` path; auto-detected when absent.
    pub signtool_path: Option<PathBuf>,
    /// Extra raw arguments appended before the target file path.
    pub extra_args: Vec<String>,
}

impl SfxSignOptions {
    pub fn has_credential(&self) -> bool {
        self.cert_file.is_some()
            || self
                .cert_thumbprint
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty())
    }
}

fn kits_signtool() -> Option<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    for var in ["WindowsSdkDir", "ProgramFiles(x86)", "ProgramFiles"] {
        if let Ok(v) = std::env::var(var) {
            roots.push(PathBuf::from(v));
        }
    }
    for root in roots {
        let kits = root.join("Windows Kits").join("10").join("bin");
        if !kits.is_dir() {
            continue;
        }
        let mut versions: Vec<PathBuf> = std::fs::read_dir(&kits)
            .ok()?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        versions.sort();
        versions.reverse();
        for base in versions {
            for arch in ["x64", "x86", "arm64"] {
                let cand = base.join(arch).join("signtool.exe");
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
    }
    None
}

/// Locate `signtool.exe` (explicit path, env var, PATH, then Windows Kits).
pub fn locate_signtool(explicit: Option<&Path>) -> HyperResult<PathBuf> {
    if let Some(path) = explicit {
        if path.is_file() {
            return Ok(path.to_path_buf());
        }
        return Err(HyperError::InvalidArgument(format!(
            "signtool.exe not found at {}",
            path.display()
        )));
    }
    if let Some(env_path) = std::env::var_os(SIGNTOOL_ENV_VAR) {
        if !env_path.is_empty() {
            let path = PathBuf::from(&env_path);
            if path.is_file() {
                return Ok(path);
            }
            return Err(HyperError::InvalidArgument(format!(
                "{SIGNTOOL_ENV_VAR} points to a missing file: {}",
                path.display()
            )));
        }
    }
    if let Some(dirs) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&dirs) {
            let cand = dir.join("signtool.exe");
            if cand.is_file() {
                return Ok(cand);
            }
        }
    }
    if let Some(cand) = kits_signtool() {
        return Ok(cand);
    }
    Err(HyperError::InvalidArgument(format!(
        "signtool.exe not found. Install the Windows SDK, add it to PATH, pass --signtool <path>, \
         or set {SIGNTOOL_ENV_VAR}."
    )))
}

fn trimmed(v: &Option<String>) -> Option<&str> {
    v.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

/// Sign `target` with an Authenticode signature using the local signtool.
///
/// Returns the path of the signtool executable that was used. Fails before
/// launching anything when no certificate source is configured.
pub fn sign_executable(target: &Path, opts: &SfxSignOptions) -> HyperResult<PathBuf> {
    if !target.is_file() {
        return Err(HyperError::InvalidArgument(format!(
            "Cannot sign missing SFX output: {}",
            target.display()
        )));
    }
    if !opts.has_credential() {
        return Err(HyperError::InvalidArgument(
            "Authenticode signing requires a PFX (--sign-cert) or a certificate \
             thumbprint (--sign-thumbprint)"
                .into(),
        ));
    }
    if let Some(cert) = &opts.cert_file {
        if !cert.is_file() {
            return Err(HyperError::InvalidArgument(format!(
                "Certificate file not found: {}",
                cert.display()
            )));
        }
    }
    let tool = locate_signtool(opts.signtool_path.as_deref())?;

    let mut args: Vec<std::ffi::OsString> =
        vec!["sign".into(), "/fd".into(), "sha256".into(), "/v".into()];
    if let Some(cert) = &opts.cert_file {
        args.push("/f".into());
        args.push(cert.as_os_str().to_os_string());
        if let Some(password) = trimmed(&opts.cert_password) {
            args.push("/p".into());
            args.push(password.into());
        }
    } else if let Some(thumb) = trimmed(&opts.cert_thumbprint) {
        let clean = thumb.replace(' ', "");
        if clean.len() != 40 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(HyperError::InvalidArgument(
                "Certificate thumbprint must be a 40-character SHA-1 hex string".into(),
            ));
        }
        args.push("/sha1".into());
        args.push(clean.into());
    }
    if let Some(url) = trimmed(&opts.timestamp_url) {
        args.push("/tr".into());
        args.push(url.into());
        args.push("/td".into());
        args.push("sha256".into());
    }
    if let Some(desc) = trimmed(&opts.description) {
        args.push("/d".into());
        args.push(desc.into());
    }
    for extra in &opts.extra_args {
        args.push(extra.into());
    }
    args.push(target.as_os_str().to_os_string());

    let output = Command::new(&tool).args(&args).output().map_err(|e| {
        HyperError::Io(std::io::Error::other(format!(
            "Failed to launch signtool.exe ({}): {e}",
            tool.display()
        )))
    })?;
    if !output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(HyperError::Io(std::io::Error::other(format!(
            "signtool.exe exited with {} while signing {}:\n{}{}",
            output.status,
            target.display(),
            stdout,
            stderr
        ))));
    }
    Ok(tool)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signing_requires_a_credential() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("setup.exe");
        std::fs::write(&target, b"MZ").unwrap();
        let err = sign_executable(&target, &SfxSignOptions::default()).unwrap_err();
        assert!(err.to_string().contains("requires a PFX"));
    }

    #[test]
    fn missing_certificate_is_reported_before_launch() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("setup.exe");
        std::fs::write(&target, b"MZ").unwrap();
        let opts = SfxSignOptions {
            cert_file: Some(dir.path().join("absent.pfx")),
            ..Default::default()
        };
        let err = sign_executable(&target, &opts).unwrap_err();
        assert!(err.to_string().contains("Certificate file not found"));
    }

    #[test]
    fn invalid_thumbprint_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("setup.exe");
        std::fs::write(&target, b"MZ").unwrap();
        let opts = SfxSignOptions {
            cert_thumbprint: Some("nope".into()),
            ..Default::default()
        };
        let err = sign_executable(&target, &opts).unwrap_err();
        assert!(err.to_string().contains("thumbprint"));
    }
}
