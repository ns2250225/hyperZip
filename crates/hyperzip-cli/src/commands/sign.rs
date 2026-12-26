//! `hzip sign` — unified multi-algorithm file signing & verification.
//!
//! Mirrors the GUI's unified signature panel: one entry point for Ed25519,
//! ECDSA P-256 and SM2 (GM/T 0003-2012) with a single JSON envelope format.

use crate::cli::args::SignCmd;
use anyhow::{Context, Result};
use hyperzip_core::sign::{self, SignAlgorithm};
use hyperzip_core::types::CancelToken;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Read the secret key hex from a file / stdin / flag, in that order of preference.
fn read_secret_key(
    key_file: Option<&PathBuf>,
    from_stdin: bool,
    inline: Option<&String>,
    env_name: &str,
) -> Result<Zeroizing<String>> {
    if let Some(kf) = key_file {
        let raw = std::fs::read_to_string(kf)
            .with_context(|| format!("Failed to read secret key file {}", kf.display()))?;
        return Ok(Zeroizing::new(raw.trim().to_string()));
    }
    if from_stdin {
        let mut buf = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf)
            .context("Failed to read secret key from stdin")?;
        return Ok(Zeroizing::new(buf.trim().to_string()));
    }
    if let Some(sk) = inline {
        return Ok(Zeroizing::new(sk.trim().to_string()));
    }
    anyhow::bail!(
        "Missing secret key. Provide --key-file <path>, --secret-key-stdin, or set {env_name} (or --secret-key)."
    )
}

/// Resolve the default signature path for a target file and algorithm.
fn default_sig_path(file: &Path, algo: SignAlgorithm) -> PathBuf {
    algo.default_sig_path(file)
}

pub(crate) fn run(action: SignCmd, json_mode: bool, cancel: &CancelToken) -> Result<()> {
    match action {
        SignCmd::Keygen {
            algo,
            dist_id,
            output,
        } => {
            let algo: SignAlgorithm = algo.into();
            let kp = sign::generate_keypair(algo, dist_id.as_deref())?;
            if let Some(out) = &output {
                let mut secret = kp.secret_key_hex.as_str().to_string();
                secret.push('\n');
                std::fs::write(out, secret.as_bytes())
                    .with_context(|| format!("Failed to write secret key to {}", out.display()))?;
            }
            if json_mode {
                let mut payload = serde_json::json!({
                    "algorithm": algo.envelope_id(),
                    "public_key_hex": kp.public_key_hex,
                    "dist_id": kp.dist_id,
                    "secret_key_file": output.as_ref().map(|p| p.display().to_string()),
                });
                if output.is_none() {
                    payload["secret_key_hex"] = serde_json::json!(kp.secret_key_hex.as_str());
                }
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                println!("{} keypair generated:", algo.label());
                println!("  Public key (hex): {}", kp.public_key_hex);
                if let Some(d) = &kp.dist_id {
                    println!("  SM2 dist_id:      {d}");
                }
                match &output {
                    Some(p) => println!("  Secret key written to {}", p.display()),
                    None => println!("  Secret key (keep safe): {}", kp.secret_key_hex.as_str()),
                }
            }
            Ok(())
        }

        SignCmd::Sign {
            file,
            algo,
            key_file,
            secret_key_stdin,
            secret_key,
            dist_id,
            output,
        } => {
            let algo: SignAlgorithm = algo.into();
            let key = read_secret_key(
                key_file.as_ref(),
                secret_key_stdin,
                secret_key.as_ref(),
                "HYPERZIP_SIGN_SECRET_KEY",
            )?;
            if key.is_empty() {
                anyhow::bail!("Secret key is empty");
            }
            let out_path = output.unwrap_or_else(|| default_sig_path(&file, algo));
            let env = sign::sign_file(
                algo,
                &file,
                key.as_str(),
                dist_id.as_deref(),
                &out_path,
                Some(cancel),
            )?;
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&env)?);
            } else {
                println!("Signed {} -> {}", file.display(), out_path.display());
                println!("  Algorithm:   {}", env.algorithm);
                println!(
                    "  {} digest: {}",
                    env.digest_algo.to_uppercase(),
                    env.digest
                );
                println!("  Public key:  {}", env.public_key_hex);
            }
            Ok(())
        }

        SignCmd::Verify {
            file,
            sig,
            public_key,
        } => {
            let sig_path = match sig {
                Some(p) => p,
                None => {
                    // Auto-discover the envelope next to the target: try every
                    // algorithm's default suffix, then the `.sm2` legacy name.
                    let mut found = None;
                    for algo in SignAlgorithm::ALL {
                        let candidate = default_sig_path(&file, algo);
                        if candidate.is_file() {
                            found = Some(candidate);
                            break;
                        }
                    }
                    found.unwrap_or_else(|| {
                        let mut s = file.as_os_str().to_os_string();
                        s.push(".sm2");
                        PathBuf::from(s)
                    })
                }
            };
            let report = sign::verify_file(&file, &sig_path, public_key.as_deref(), Some(cancel))?;
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else if report.ok {
                println!("Signature OK: {}", file.display());
                println!("  Algorithm:  {}", report.algorithm);
                println!("  Public key: {}", report.public_key_hex);
            } else {
                println!(
                    "Signature INVALID: {} ({})",
                    file.display(),
                    report.error.as_deref().unwrap_or("unknown error")
                );
            }
            if !report.ok {
                std::process::exit(1);
            }
            Ok(())
        }
    }
}
