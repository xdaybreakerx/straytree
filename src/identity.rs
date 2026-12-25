use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::time::Duration;

use serde::Serialize;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::config::UserConfig;

pub const IDENTITY_ALGORITHM: &str = "hmac-sha256-128";
pub const MIN_KEY_BYTES: usize = 16;
const MAX_KEY_BYTES: usize = 1024 * 1024;
const HMAC_BLOCK_SIZE: usize = 64;

#[derive(Debug, Error)]
pub enum IdentityKeyError {
    #[error("identity key file {path} could not be read ({source})")]
    Read {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("identity key file {path} is empty (minimum {MIN_KEY_BYTES} bytes)")]
    Empty { path: String },
    #[error("identity key file {path} is too short ({len} bytes; minimum {MIN_KEY_BYTES} bytes)")]
    TooShort { path: String, len: usize },
    #[error("identity key file {path} is too large (more than {max_bytes} bytes; maximum 1 MiB)")]
    TooLarge { path: String, max_bytes: usize },
}

impl IdentityKeyError {
    /// Same reason as `Display`, without the path, for `--redact` stderr.
    /// Never includes key bytes; byte counts and I/O error kinds are not sensitive.
    pub fn redacted_message(&self) -> String {
        match self {
            Self::Read { source, .. } => {
                format!("identity key file could not be read ({})", source.kind())
            }
            Self::Empty { .. } => {
                format!("identity key file is empty (minimum {MIN_KEY_BYTES} bytes)")
            }
            Self::TooShort { len, .. } => format!(
                "identity key file is too short ({len} bytes; minimum {MIN_KEY_BYTES} bytes)"
            ),
            Self::TooLarge { max_bytes, .. } => format!(
                "identity key file is too large (more than {max_bytes} bytes; maximum 1 MiB)"
            ),
        }
    }
}

/// Result of loading an identity key file from disk.
#[derive(Clone)]
pub struct LoadedIdentityKey {
    pub key: IdentityKey,
    /// True on Unix when the key file is group- or world-readable (`mode & 0o044 != 0`).
    pub permissive_permissions: bool,
}

/// Caller-supplied local identity key for domain-separated HMAC-SHA256-128 entity keys.
///
/// Key bytes are never printed or serialized (custom `Debug` redacts them).
#[derive(Clone)]
pub struct IdentityKey {
    bytes: Vec<u8>,
}

impl fmt::Debug for IdentityKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IdentityKey([REDACTED])")
    }
}

impl IdentityKey {
    /// Constructs an `IdentityKey` from raw bytes, enforcing the 16-byte minimum.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, &'static str> {
        if bytes.is_empty() {
            return Err("identity key is empty (minimum 16 bytes)");
        }
        if bytes.len() < MIN_KEY_BYTES {
            return Err("identity key is shorter than 16 bytes");
        }
        if bytes.len() > MAX_KEY_BYTES {
            return Err("identity key is larger than 1 MiB");
        }
        Ok(Self { bytes })
    }

    /// Reads an identity key from `path` (path-only; never reads env vars or inline strings).
    /// Fails if unreadable, empty, shorter than 16 bytes, or larger than 1 MiB.
    pub fn load_from_path(path: &Path) -> Result<LoadedIdentityKey, IdentityKeyError> {
        let display = path.display().to_string();
        let file = File::open(path).map_err(|source| IdentityKeyError::Read {
            path: display.clone(),
            source,
        })?;
        let meta = file.metadata().map_err(|source| IdentityKeyError::Read {
            path: display.clone(),
            source,
        })?;

        let mut buf = Vec::new();
        file.take((MAX_KEY_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|source| IdentityKeyError::Read {
                path: display.clone(),
                source,
            })?;

        if buf.is_empty() {
            return Err(IdentityKeyError::Empty { path: display });
        }
        if buf.len() < MIN_KEY_BYTES {
            return Err(IdentityKeyError::TooShort {
                path: display,
                len: buf.len(),
            });
        }
        if buf.len() > MAX_KEY_BYTES {
            return Err(IdentityKeyError::TooLarge {
                path: display,
                max_bytes: MAX_KEY_BYTES,
            });
        }

        #[cfg(unix)]
        let permissive_permissions = {
            use std::os::unix::fs::PermissionsExt;
            (meta.permissions().mode() & 0o044) != 0
        };
        #[cfg(not(unix))]
        let permissive_permissions = {
            let _ = meta;
            false
        };

        Ok(LoadedIdentityKey {
            key: Self { bytes: buf },
            permissive_permissions,
        })
    }

    /// `identity.key_check`: HMAC-SHA256-128 over `"keycheck\0v1"`.
    pub fn key_check(&self) -> String {
        hmac_sha256_128_hex(&self.bytes, &[b"keycheck\0v1"])
    }

    /// `scan_scope.root_keys[]`: HMAC-SHA256-128 over `"root\0" || canon_root`.
    pub fn root_key(&self, canon_root: &Path) -> String {
        let root_bytes = path_bytes(canon_root);
        hmac_sha256_128_hex(&self.bytes, &[b"root\0", root_bytes.as_ref()])
    }

    /// `scan_scope.config_digest` (when keyed): HMAC-SHA256-128 over `"config\0" || normalized_config`.
    pub fn config_digest(&self, normalized_config_bytes: &[u8]) -> String {
        hmac_sha256_128_hex(&self.bytes, &[b"config\0", normalized_config_bytes])
    }

    /// `base.ref_key`: HMAC-SHA256-128 over `"base\0" || raw_base_ref`.
    pub fn base_ref_key(&self, raw_base_ref: &str) -> String {
        hmac_sha256_128_hex(&self.bytes, &[b"base\0", raw_base_ref.as_bytes()])
    }

    /// `stores[].store_key`: HMAC-SHA256-128 over `"store\0" || canon_common_dir`.
    pub fn store_key(&self, canon_common_dir: &Path) -> String {
        let common_bytes = path_bytes(canon_common_dir);
        hmac_sha256_128_hex(&self.bytes, &[b"store\0", common_bytes.as_ref()])
    }

    /// `worktrees[].worktree_key`:
    /// HMAC-SHA256-128 over `"wt\0" || canon_common_dir || "\0" || canon_or_ancestor_wt_path`.
    pub fn worktree_key(
        &self,
        canon_common_dir: &Path,
        canon_or_ancestor_wt_path: &Path,
    ) -> String {
        let common_bytes = path_bytes(canon_common_dir);
        let wt_bytes = path_bytes(canon_or_ancestor_wt_path);
        hmac_sha256_128_hex(
            &self.bytes,
            &[b"wt\0", common_bytes.as_ref(), b"\0", wt_bytes.as_ref()],
        )
    }

    /// `worktrees[].worktree_key` of an entry with `replaced_by`, which shares its path with
    /// the checkout now there:
    /// HMAC-SHA256-128 over `"wt-replaced\0" || canon_common_dir || "\0" || canon_wt_path`.
    pub fn replaced_worktree_key(&self, canon_common_dir: &Path, canon_wt_path: &Path) -> String {
        let common_bytes = path_bytes(canon_common_dir);
        let wt_bytes = path_bytes(canon_wt_path);
        hmac_sha256_128_hex(
            &self.bytes,
            &[
                b"wt-replaced\0",
                common_bytes.as_ref(),
                b"\0",
                wt_bytes.as_ref(),
            ],
        )
    }

    /// `worktrees[].worktree_key` when several registrations share both path and role (for
    /// example relative registrations resolving to one folder), distinguished by registration ID:
    /// HMAC-SHA256-128 over `"wt-reg\0" || canon_common_dir || "\0" || role || "\0" || canon_wt_path || "\0" || reg_id`.
    pub fn registration_worktree_key(
        &self,
        canon_common_dir: &Path,
        canon_wt_path: &Path,
        replaced: bool,
        reg_id: &OsStr,
    ) -> String {
        let common_bytes = path_bytes(canon_common_dir);
        let wt_bytes = path_bytes(canon_wt_path);
        let role: &[u8] = if replaced { b"replaced" } else { b"listed" };
        let id_bytes = os_str_bytes(reg_id);
        hmac_sha256_128_hex(
            &self.bytes,
            &[
                b"wt-reg\0",
                common_bytes.as_ref(),
                b"\0",
                role,
                b"\0",
                wt_bytes.as_ref(),
                b"\0",
                id_bytes.as_ref(),
            ],
        )
    }

    /// Deterministic fallback `worktrees[].worktree_key` when colliding entries cannot be
    /// matched to distinct on-disk registration IDs:
    /// HMAC-SHA256-128 over `"wt-dup\0" || canon_common_dir || "\0" || role || "\0" || canon_wt_path || "\0" || discriminator`.
    pub fn disambiguated_worktree_key(
        &self,
        canon_common_dir: &Path,
        canon_wt_path: &Path,
        replaced: bool,
        discriminator: &[u8],
    ) -> String {
        let common_bytes = path_bytes(canon_common_dir);
        let wt_bytes = path_bytes(canon_wt_path);
        let role: &[u8] = if replaced { b"replaced" } else { b"listed" };
        hmac_sha256_128_hex(
            &self.bytes,
            &[
                b"wt-dup\0",
                common_bytes.as_ref(),
                b"\0",
                role,
                b"\0",
                wt_bytes.as_ref(),
                b"\0",
                discriminator,
            ],
        )
    }

    /// `branches[].branch_key` and `findings[].branch.branch_key`:
    /// HMAC-SHA256-128 over `"branch\0" || canon_common_dir || "\0" || raw_refname`.
    pub fn branch_key(&self, canon_common_dir: &Path, raw_refname: &str) -> String {
        let common_bytes = path_bytes(canon_common_dir);
        hmac_sha256_128_hex(
            &self.bytes,
            &[
                b"branch\0",
                common_bytes.as_ref(),
                b"\0",
                raw_refname.as_bytes(),
            ],
        )
    }
}

fn path_bytes(p: &Path) -> std::borrow::Cow<'_, [u8]> {
    os_str_bytes(p.as_os_str())
}

fn os_str_bytes(s: &OsStr) -> std::borrow::Cow<'_, [u8]> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        std::borrow::Cow::Borrowed(s.as_bytes())
    }
    #[cfg(not(unix))]
    {
        match s.to_string_lossy() {
            std::borrow::Cow::Borrowed(text) => std::borrow::Cow::Borrowed(text.as_bytes()),
            std::borrow::Cow::Owned(text) => std::borrow::Cow::Owned(text.into_bytes()),
        }
    }
}

/// Computes RFC 2104 HMAC-SHA256 over the concatenation of `parts`.
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut k0 = [0u8; HMAC_BLOCK_SIZE];
    if key.len() > HMAC_BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        k0[..32].copy_from_slice(&hashed);
    } else {
        k0[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0u8; HMAC_BLOCK_SIZE];
    let mut opad = [0u8; HMAC_BLOCK_SIZE];
    for i in 0..HMAC_BLOCK_SIZE {
        ipad[i] = k0[i] ^ 0x36;
        opad[i] = k0[i] ^ 0x5c;
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    for part in parts {
        inner.update(part);
    }
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let out = outer.finalize();

    let mut result = [0u8; 32];
    result.copy_from_slice(&out);
    result
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Computes HMAC-SHA256 truncated to 128 bits (first 16 bytes) as 32 lowercase hex characters.
pub fn hmac_sha256_128_hex(key: &[u8], parts: &[&[u8]]) -> String {
    let full = hmac_sha256(key, parts);
    encode_lower_hex(&full[..16])
}

/// Computes plain SHA-256 over the concatenation of `parts` as 64 lowercase hex characters.
pub fn sha256_hex(parts: &[&[u8]]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    let digest = hasher.finalize();
    encode_lower_hex(&digest)
}

/// Computes keyless unredacted `scan_scope.config_digest` (plain SHA-256, 64 lowercase hex chars).
pub fn keyless_config_digest(normalized_config_bytes: &[u8]) -> String {
    sha256_hex(&[b"config\0", normalized_config_bytes])
}

/// Normalized effective config for `scan_scope.config_digest`.
///
/// Covers every setting that can change scan discovery, inspection, or findings:
/// - `exclude_dirs`: deduplicated, sorted non-empty directory names skipped during walk
/// - `extra_rebuildable_dirs`: deduplicated, sorted non-empty rebuildable cache directory names
/// - `extra_local_config_patterns`: deduplicated, sorted non-empty ignored-file local-config patterns
/// - `timeout_ms`: effective per-git-command timeout in milliseconds (CLI `--timeout`,
///   else config `default_timeout_secs` if > 0, else default 10_000 ms)
/// - `weight`: whether `--weight` was requested
/// - `processes`: whether `--processes` was requested
/// - `base_ref`: `Some(raw_ref)` when `--base <REF>` was requested, else `None`
///
/// Deliberately excluded:
/// - scan roots (recorded separately in `scan_scope.roots` / `scan_scope.root_keys`)
/// - `jobs` and `default_jobs` (parallelism does not change scan results)
/// - `color`, `verbose`, `redact`, `json`, and config file path (presentation/invocation only)
///
/// A config file containing only `{"default_jobs": 2}` therefore produces the exact same
/// normalized effective config and `config_digest` as running with no config file.
#[derive(Serialize)]
struct NormalizedEffectiveConfig<'a> {
    v: u8,
    exclude_dirs: BTreeSet<&'a str>,
    extra_rebuildable_dirs: BTreeSet<&'a str>,
    extra_local_config_patterns: BTreeSet<&'a str>,
    timeout_ms: u128,
    weight: bool,
    processes: bool,
    base_ref: Option<&'a str>,
}

/// Serializes the normalized effective config to canonical, deterministic JSON bytes.
pub fn serialize_normalized_config(
    config: &UserConfig,
    effective_timeout: Duration,
    weight: bool,
    processes: bool,
    base_ref: Option<&str>,
) -> Vec<u8> {
    let exclude_dirs: BTreeSet<&str> = config
        .exclude_dirs
        .iter()
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .collect();
    let extra_rebuildable_dirs: BTreeSet<&str> = config
        .extra_rebuildable_dirs
        .iter()
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .collect();
    let extra_local_config_patterns: BTreeSet<&str> = config
        .extra_local_config_patterns
        .iter()
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .collect();

    let payload = NormalizedEffectiveConfig {
        v: 1,
        exclude_dirs,
        extra_rebuildable_dirs,
        extra_local_config_patterns,
        timeout_ms: effective_timeout.as_millis(),
        weight,
        processes,
        base_ref,
    };
    serde_json::to_vec(&payload).expect("normalized config serialization cannot fail")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_to_bytes(s: &str) -> Vec<u8> {
        assert_eq!(s.len() % 2, 0);
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc_4231_hmac_sha256_test_vectors() {
        // Test Case 1
        let k1 = vec![0x0bu8; 20];
        let d1 = b"Hi There";
        assert_eq!(
            encode_lower_hex(&hmac_sha256(&k1, &[d1])),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hmac_sha256_128_hex(&k1, &[d1]),
            "b0344c61d8db38535ca8afceaf0bf12b"
        );

        // Test Case 2
        let k2 = b"Jefe";
        let d2 = b"what do ya want for nothing?";
        assert_eq!(
            encode_lower_hex(&hmac_sha256(k2, &[d2])),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // Test Case 3
        let k3 = vec![0xaau8; 20];
        let d3 = vec![0xddu8; 50];
        assert_eq!(
            encode_lower_hex(&hmac_sha256(&k3, &[&d3])),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
        );

        // Test Case 4
        let k4 = hex_to_bytes("0102030405060708090a0b0c0d0e0f10111213141516171819");
        let d4 = vec![0xcdu8; 50];
        assert_eq!(
            encode_lower_hex(&hmac_sha256(&k4, &[&d4])),
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"
        );

        // Test Case 5 (128-bit truncation in RFC 4231)
        let k5 = vec![0x0cu8; 20];
        let d5 = b"Test With Truncation";
        assert_eq!(
            hmac_sha256_128_hex(&k5, &[d5]),
            "a3b6167473100ee06e0c796c2955552b"
        );

        // Test Case 6 (key > block size: 131 bytes)
        let k6 = vec![0xaau8; 131];
        let d6 = b"Test Using Larger Than Block-Size Key - Hash Key First";
        assert_eq!(
            encode_lower_hex(&hmac_sha256(&k6, &[d6])),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );

        // Test Case 7 (key > block size + data > block size)
        let k7 = vec![0xaau8; 131];
        let d7 = b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.";
        assert_eq!(
            encode_lower_hex(&hmac_sha256(&k7, &[d7])),
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"
        );

        // Multi-part concatenation equals single slice.
        assert_eq!(
            hmac_sha256(&k6, &[&d6[..10], &d6[10..30], &d6[30..]]),
            hmac_sha256(&k6, &[d6])
        );
    }

    #[test]
    fn identity_key_debug_never_leaks_bytes_and_domains_are_separated() {
        let secret = b"SUPER_SECRET_KEY_MATERIAL_123456";
        let key = IdentityKey::from_bytes(secret.to_vec()).unwrap();
        let dbg_str = format!("{key:?}");
        assert_eq!(dbg_str, "IdentityKey([REDACTED])");
        assert!(!dbg_str.contains("SUPER_SECRET"));

        let same_path = Path::new("/tmp/same");
        let root_k = key.root_key(same_path);
        let store_k = key.store_key(same_path);
        let base_k = key.base_ref_key("/tmp/same");
        let wt_k = key.worktree_key(same_path, same_path);
        let repl_k = key.replaced_worktree_key(same_path, same_path);
        let reg_k_a = key.registration_worktree_key(same_path, same_path, true, OsStr::new("a"));
        let reg_k_b = key.registration_worktree_key(same_path, same_path, true, OsStr::new("b"));
        let dup_k = key.disambiguated_worktree_key(same_path, same_path, true, b"a");
        assert_ne!(root_k, store_k);
        assert_ne!(root_k, base_k);
        assert_ne!(store_k, base_k);
        assert_ne!(wt_k, repl_k);
        assert_ne!(repl_k, reg_k_a);
        assert_ne!(reg_k_a, reg_k_b);
        assert_ne!(reg_k_a, dup_k);
        assert_eq!(root_k.len(), 32);
    }

    #[test]
    fn normalized_config_ignores_jobs_and_ordering_but_tracks_result_affecting_fields() {
        let empty_cfg = UserConfig::default();
        let jobs_only = UserConfig {
            default_jobs: Some(2),
            ..UserConfig::default()
        };
        let b_empty =
            serialize_normalized_config(&empty_cfg, Duration::from_secs(10), false, false, None);
        let b_jobs =
            serialize_normalized_config(&jobs_only, Duration::from_secs(10), false, false, None);
        assert_eq!(b_empty, b_jobs);

        let reordered_a = UserConfig {
            exclude_dirs: vec!["vendor".to_owned(), "tmp".to_owned(), "".to_owned()],
            extra_rebuildable_dirs: vec!["b".to_owned(), "a".to_owned(), "b".to_owned()],
            extra_local_config_patterns: vec!["*.secret".to_owned(), "local.*".to_owned()],
            ..UserConfig::default()
        };
        let reordered_b = UserConfig {
            exclude_dirs: vec!["tmp".to_owned(), "vendor".to_owned()],
            extra_rebuildable_dirs: vec!["a".to_owned(), "b".to_owned()],
            extra_local_config_patterns: vec!["local.*".to_owned(), "*.secret".to_owned()],
            default_jobs: Some(8),
            ..UserConfig::default()
        };
        assert_eq!(
            serialize_normalized_config(
                &reordered_a,
                Duration::from_secs(10),
                true,
                false,
                Some("main")
            ),
            serialize_normalized_config(
                &reordered_b,
                Duration::from_secs(10),
                true,
                false,
                Some("main")
            )
        );
        assert_ne!(
            serialize_normalized_config(&empty_cfg, Duration::from_secs(10), false, false, None),
            serialize_normalized_config(&empty_cfg, Duration::from_secs(20), false, false, None)
        );
        assert_ne!(
            serialize_normalized_config(&empty_cfg, Duration::from_secs(10), false, false, None),
            serialize_normalized_config(&empty_cfg, Duration::from_secs(10), true, false, None)
        );
        assert_ne!(
            serialize_normalized_config(&empty_cfg, Duration::from_secs(10), false, false, None),
            serialize_normalized_config(&empty_cfg, Duration::from_secs(10), false, true, None)
        );
        assert_ne!(
            serialize_normalized_config(
                &empty_cfg,
                Duration::from_secs(10),
                false,
                false,
                Some("main")
            ),
            serialize_normalized_config(
                &empty_cfg,
                Duration::from_secs(10),
                false,
                false,
                Some("origin/main")
            )
        );
    }
}
