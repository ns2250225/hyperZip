//! Unified multi-algorithm digital signature & verification module.
//!
//! Supports:
//! - **Ed25519** (paired with streaming SHA-256 digest) — fast, compact, recommended default
//! - **ECDSA P-256** (paired with streaming SHA-256 digest) — enterprise / OpenSSL friendly
//! - **SM2** (GM/T 0003-2012, paired with streaming SM3 digest) — delegates to [`crate::sm2_sign`]
//!   so existing `.sm2` signature files remain 100% backward compatible.

use crate::error::{HyperError, HyperResult};
use crate::hash::{compute_file_hash, HashAlgorithm};
use crate::sm2_sign::{self, DEFAULT_DIST_ID};
use crate::types::CancelToken;
use ed25519_dalek::{
    Signature as Ed25519Signature, Signer as _, SigningKey as Ed25519SigningKey, Verifier as _,
    VerifyingKey as Ed25519VerifyingKey,
};
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Supported digital signature algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SignAlgorithm {
    /// Ed25519 + SHA-256 (recommended default, simplest & fastest).
    #[default]
    Ed25519,
    /// ECDSA P-256 + SHA-256.
    EcdsaP256,
    /// Chinese national standard SM2 + SM3 (GM/T 0003-2012).
    Sm2,
}

impl SignAlgorithm {
    pub const ALL: [SignAlgorithm; 3] = [
        SignAlgorithm::Ed25519,
        SignAlgorithm::EcdsaP256,
        SignAlgorithm::Sm2,
    ];

    pub fn label(self) -> &'static str {
        match self {
            SignAlgorithm::Ed25519 => "Ed25519 (推荐)",
            SignAlgorithm::EcdsaP256 => "ECDSA P-256",
            SignAlgorithm::Sm2 => "SM2 (国密)",
        }
    }

    pub fn short_name(self) -> &'static str {
        match self {
            SignAlgorithm::Ed25519 => "Ed25519",
            SignAlgorithm::EcdsaP256 => "ECDSA-P256",
            SignAlgorithm::Sm2 => "SM2",
        }
    }

    pub fn envelope_id(self) -> &'static str {
        match self {
            SignAlgorithm::Ed25519 => "Ed25519-SHA256",
            SignAlgorithm::EcdsaP256 => "ECDSA-P256-SHA256",
            SignAlgorithm::Sm2 => "SM2-SM3",
        }
    }

    pub fn hash_algo(self) -> HashAlgorithm {
        match self {
            SignAlgorithm::Ed25519 | SignAlgorithm::EcdsaP256 => HashAlgorithm::Sha256,
            SignAlgorithm::Sm2 => HashAlgorithm::Sm3,
        }
    }

    pub fn default_sig_path(self, target: &Path) -> PathBuf {
        let mut s = target.as_os_str().to_os_string();
        match self {
            SignAlgorithm::Ed25519 => s.push(".ed25519.sig"),
            SignAlgorithm::EcdsaP256 => s.push(".p256.sig"),
            SignAlgorithm::Sm2 => s.push(".sm2"),
        }
        PathBuf::from(s)
    }

    pub fn from_envelope_id(s: &str) -> Option<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "ED25519-SHA256" | "ED25519" => Some(SignAlgorithm::Ed25519),
            "ECDSA-P256-SHA256" | "ECDSA-P256" | "P256" => Some(SignAlgorithm::EcdsaP256),
            "SM2-SM3" | "SM2" => Some(SignAlgorithm::Sm2),
            _ => None,
        }
    }
}

/// Generated keypair for any supported signature algorithm.
#[derive(Debug, Clone)]
pub struct UnifiedKeyPair {
    pub algorithm: SignAlgorithm,
    pub secret_key_hex: Zeroizing<String>,
    pub public_key_hex: String,
    pub dist_id: Option<String>,
}

/// JSON signature envelope for Ed25519 / ECDSA P-256 files.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnifiedSignatureFile {
    pub version: u32,
    pub algorithm: String,
    pub file_name: String,
    pub digest_algo: String,
    pub digest: String,
    pub public_key_hex: String,
    pub signature_hex: String,
}

/// Unified verification report across all supported algorithms.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnifiedVerifyReport {
    pub ok: bool,
    pub algorithm: String,
    pub public_key_hex: String,
    pub digest_algo: String,
    pub expected_digest: String,
    pub actual_digest: String,
    pub error: Option<String>,
}

/// Generate a fresh keypair for the chosen signature algorithm.
pub fn generate_keypair(algo: SignAlgorithm, dist_id: Option<&str>) -> HyperResult<UnifiedKeyPair> {
    match algo {
        SignAlgorithm::Ed25519 => {
            let mut csprng = rand::rngs::OsRng;
            let sk = Ed25519SigningKey::generate(&mut csprng);
            let pk = sk.verifying_key();
            let sk_bytes = Zeroizing::new(sk.to_bytes());
            Ok(UnifiedKeyPair {
                algorithm: algo,
                secret_key_hex: Zeroizing::new(hex::encode(*sk_bytes)),
                public_key_hex: hex::encode(pk.to_bytes()),
                dist_id: None,
            })
        }
        SignAlgorithm::EcdsaP256 => {
            let mut csprng = rand::rngs::OsRng;
            let sk = P256SigningKey::random(&mut csprng);
            let pk = sk.verifying_key();
            let sk_bytes = Zeroizing::new(sk.to_bytes());
            let pk_bytes = pk.to_encoded_point(false);
            Ok(UnifiedKeyPair {
                algorithm: algo,
                secret_key_hex: Zeroizing::new(hex::encode(*sk_bytes)),
                public_key_hex: hex::encode(pk_bytes.as_bytes()),
                dist_id: None,
            })
        }
        SignAlgorithm::Sm2 => {
            let kp = sm2_sign::generate_sm2_keypair(dist_id)?;
            Ok(UnifiedKeyPair {
                algorithm: algo,
                secret_key_hex: kp.secret_key_hex,
                public_key_hex: kp.public_key_hex,
                dist_id: Some(kp.dist_id),
            })
        }
    }
}

/// Sign a file using the chosen algorithm and write the JSON signature envelope.
pub fn sign_file(
    algo: SignAlgorithm,
    target_path: &Path,
    secret_key_hex: &str,
    dist_id: Option<&str>,
    out_sig_path: &Path,
    cancel: Option<&CancelToken>,
) -> HyperResult<UnifiedSignatureFile> {
    if algo == SignAlgorithm::Sm2 {
        let did = dist_id.filter(|s| !s.is_empty()).unwrap_or(DEFAULT_DIST_ID);
        let env = sm2_sign::sign_file_sm2(
            target_path,
            secret_key_hex,
            Some(did),
            Some(out_sig_path),
            cancel,
        )?;
        return Ok(UnifiedSignatureFile {
            version: env.version,
            algorithm: env.algorithm,
            file_name: env.file_name,
            digest_algo: "sm3".to_string(),
            digest: env.sm3_digest,
            public_key_hex: env.public_key_hex,
            signature_hex: env.signature_hex,
        });
    }

    let hash_algo = algo.hash_algo();
    let digest = compute_file_hash(target_path, hash_algo, cancel)?;
    let sk_bytes = Zeroizing::new(
        hex::decode(secret_key_hex.trim())
            .map_err(|e| HyperError::InvalidArgument(format!("Invalid secret key hex: {e}")))?,
    );

    let (public_key_hex, signature_hex) = match algo {
        SignAlgorithm::Ed25519 => {
            let arr: [u8; 32] = sk_bytes.as_slice().try_into().map_err(|_| {
                HyperError::InvalidArgument(
                    "Invalid Ed25519 secret key: expected 32 bytes (64 hex chars)".into(),
                )
            })?;
            let sk = Ed25519SigningKey::from_bytes(&arr);
            let sig: Ed25519Signature = sk.sign(digest.as_bytes());
            (
                hex::encode(sk.verifying_key().to_bytes()),
                hex::encode(sig.to_bytes()),
            )
        }
        SignAlgorithm::EcdsaP256 => {
            let sk = P256SigningKey::from_slice(&sk_bytes).map_err(|e| {
                HyperError::InvalidArgument(format!("Invalid ECDSA P-256 secret key: {e}"))
            })?;
            let sig: P256Signature = sk.sign(digest.as_bytes());
            (
                hex::encode(sk.verifying_key().to_encoded_point(false).as_bytes()),
                hex::encode(sig.to_bytes()),
            )
        }
        SignAlgorithm::Sm2 => unreachable!(),
    };

    let file_name = target_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();

    let env = UnifiedSignatureFile {
        version: 1,
        algorithm: algo.envelope_id().to_string(),
        file_name,
        digest_algo: hash_algo.as_str().to_string(),
        digest,
        public_key_hex,
        signature_hex,
    };

    let json = serde_json::to_string_pretty(&env)
        .map_err(|e| HyperError::InvalidArgument(format!("Serialize signature failed: {e}")))?;
    std::fs::write(out_sig_path, json)?;
    Ok(env)
}

/// Auto-detect algorithm from the JSON signature file and verify `target_path`.
pub fn verify_file(
    target_path: &Path,
    sig_path: &Path,
    expected_public_key_hex: Option<&str>,
    cancel: Option<&CancelToken>,
) -> HyperResult<UnifiedVerifyReport> {
    let raw = std::fs::read_to_string(sig_path)?;
    let val: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| HyperError::InvalidArgument(format!("Invalid signature file JSON: {e}")))?;
    let algo_str = val
        .get("algorithm")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            HyperError::InvalidArgument("Signature file missing 'algorithm' field".into())
        })?;
    let algo = SignAlgorithm::from_envelope_id(algo_str).ok_or_else(|| {
        HyperError::InvalidArgument(format!("Unsupported signature algorithm: {algo_str}"))
    })?;

    if algo == SignAlgorithm::Sm2 {
        let rep =
            sm2_sign::verify_file_sm2(target_path, sig_path, expected_public_key_hex, cancel)?;
        return Ok(UnifiedVerifyReport {
            ok: rep.ok,
            algorithm: algo.envelope_id().to_string(),
            public_key_hex: rep.public_key_hex,
            digest_algo: "sm3".to_string(),
            expected_digest: rep.expected_sm3,
            actual_digest: rep.actual_sm3,
            error: rep.error,
        });
    }

    let env: UnifiedSignatureFile = serde_json::from_value(val)
        .map_err(|e| HyperError::InvalidArgument(format!("Invalid signature envelope: {e}")))?;
    let hash_algo = algo.hash_algo();
    let actual_digest = compute_file_hash(target_path, hash_algo, cancel)?;

    if let Some(expected_pk) = expected_public_key_hex
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !env.public_key_hex.eq_ignore_ascii_case(expected_pk) {
            return Ok(UnifiedVerifyReport {
                ok: false,
                algorithm: env.algorithm,
                public_key_hex: env.public_key_hex,
                digest_algo: env.digest_algo,
                expected_digest: env.digest,
                actual_digest,
                error: Some("Public key does not match expected trusted key".to_string()),
            });
        }
    }

    if !actual_digest.eq_ignore_ascii_case(&env.digest) {
        return Ok(UnifiedVerifyReport {
            ok: false,
            algorithm: env.algorithm,
            public_key_hex: env.public_key_hex,
            digest_algo: env.digest_algo,
            expected_digest: env.digest,
            actual_digest,
            error: Some("File digest mismatch (file modified or corrupted)".to_string()),
        });
    }

    let pk_bytes = hex::decode(env.public_key_hex.trim())
        .map_err(|e| HyperError::InvalidArgument(format!("Invalid public key hex: {e}")))?;
    let sig_bytes = hex::decode(env.signature_hex.trim())
        .map_err(|e| HyperError::InvalidArgument(format!("Invalid signature hex: {e}")))?;

    let sig_ok = match algo {
        SignAlgorithm::Ed25519 => {
            let pk_arr: [u8; 32] = pk_bytes.as_slice().try_into().map_err(|_| {
                HyperError::InvalidArgument("Invalid Ed25519 public key length".into())
            })?;
            let sig_arr: [u8; 64] = sig_bytes.as_slice().try_into().map_err(|_| {
                HyperError::InvalidArgument("Invalid Ed25519 signature length".into())
            })?;
            let vk = Ed25519VerifyingKey::from_bytes(&pk_arr).map_err(|e| {
                HyperError::InvalidArgument(format!("Invalid Ed25519 public key: {e}"))
            })?;
            let sig = Ed25519Signature::from_bytes(&sig_arr);
            vk.verify(env.digest.as_bytes(), &sig).is_ok()
        }
        SignAlgorithm::EcdsaP256 => {
            let vk = P256VerifyingKey::from_sec1_bytes(&pk_bytes).map_err(|e| {
                HyperError::InvalidArgument(format!("Invalid ECDSA P-256 public key: {e}"))
            })?;
            let sig = P256Signature::from_slice(&sig_bytes).map_err(|e| {
                HyperError::InvalidArgument(format!("Invalid ECDSA P-256 signature: {e}"))
            })?;
            vk.verify(env.digest.as_bytes(), &sig).is_ok()
        }
        SignAlgorithm::Sm2 => unreachable!(),
    };

    Ok(UnifiedVerifyReport {
        ok: sig_ok,
        algorithm: env.algorithm,
        public_key_hex: env.public_key_hex,
        digest_algo: env.digest_algo,
        expected_digest: env.digest,
        actual_digest,
        error: if sig_ok {
            None
        } else {
            Some("Cryptographic signature verification failed".to_string())
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn roundtrip_all_algorithms() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("sample.bin");
        std::fs::write(&file, b"hello hyperzip multi-sign").unwrap();

        for algo in SignAlgorithm::ALL {
            let kp = generate_keypair(algo, None).unwrap();
            let sig_path = algo.default_sig_path(&file);
            sign_file(
                algo,
                &file,
                kp.secret_key_hex.as_str(),
                kp.dist_id.as_deref(),
                &sig_path,
                None,
            )
            .unwrap();

            // Auto-detect verify with trusted public key
            let rep = verify_file(&file, &sig_path, Some(&kp.public_key_hex), None).unwrap();
            assert!(rep.ok, "{algo:?} verify failed: {:?}", rep.error);

            // Auto-detect verify without pinning public key
            let rep2 = verify_file(&file, &sig_path, None, None).unwrap();
            assert!(rep2.ok, "{algo:?} verify (no pin) failed: {:?}", rep2.error);

            // Tamper detection
            let tampered = dir.path().join("tampered.bin");
            std::fs::write(&tampered, b"tampered!").unwrap();
            let rep3 = verify_file(&tampered, &sig_path, Some(&kp.public_key_hex), None).unwrap();
            assert!(!rep3.ok, "{algo:?} should reject tampered file");
        }
    }
}
