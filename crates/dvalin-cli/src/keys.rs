//! `Ed25519` keypair management, capability token signing, and `.dvalin/config.json` persistence.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use dvalin_core::{ActorId, CanonicalPath, ChangesetId, RefName, RepoId, TreeId, WorkspaceId};
use dvalin_proto::PROTOCOL_VERSION;
use dvalin_proto::v1::{
    CapabilityTokenPayload, Ed25519PublicKey, Ed25519Signature, SignedCapabilityToken,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::TryRng as _;
use rand::rngs::SysRng;
use serde::{Deserialize, Serialize};

use crate::error::{CliError, Result};

/// Relative metadata directory name inside a Dvalin project root.
pub const DVALIN_DIR_NAME: &str = ".dvalin";

/// Config file name inside `.dvalin/`.
pub const CONFIG_FILE_NAME: &str = "config.json";

const KEYPAIR_FILE_VERSION: u32 = 1;
static ATOMIC_WRITE_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct KeypairFile {
    version: u32,
    algorithm: String,
    secret_key_hex: String,
    public_key_hex: String,
}

/// Local workspace configuration persisted at `.dvalin/config.json`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceConfig {
    /// Base URL of the remote `dvalind` control-plane server.
    #[serde(default)]
    pub server_url: Option<String>,
    /// Default repository identifier.
    #[serde(default)]
    pub repo: Option<RepoId>,
    /// Default authoring human or agent identity.
    #[serde(default)]
    pub actor: Option<ActorId>,
    /// Default reference or branch name (e.g., `refs/heads/main`).
    #[serde(default)]
    pub branch: Option<RefName>,
    /// Active materialized workspace identifier.
    #[serde(default)]
    pub workspace_id: Option<WorkspaceId>,
    /// Base changeset digest currently checked out in the active workspace.
    #[serde(default)]
    pub base_changeset: Option<ChangesetId>,
    /// Canonical root tree digest corresponding to `base_changeset`.
    #[serde(default)]
    pub root_tree: Option<TreeId>,
    /// Active sparse path prefixes (`empty` materializes the full tree).
    #[serde(default)]
    pub sparse_prefixes: Vec<CanonicalPath>,
    /// Saved bearer capability token string.
    #[serde(default)]
    pub token: Option<String>,
    /// Optional custom TLS CA `PEM` certificate path.
    #[serde(default)]
    pub ca_cert_path: Option<PathBuf>,
    /// Local `NVMe` CAS storage root directory.
    pub cas_dir: PathBuf,
    /// Local projection cache root directory.
    pub cache_dir: PathBuf,
}

impl fmt::Debug for WorkspaceConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkspaceConfig")
            .field("server_url", &self.server_url)
            .field("repo", &self.repo)
            .field("actor", &self.actor)
            .field("branch", &self.branch)
            .field("workspace_id", &self.workspace_id)
            .field("base_changeset", &self.base_changeset)
            .field("root_tree", &self.root_tree)
            .field("sparse_prefixes", &self.sparse_prefixes)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("ca_cert_path", &self.ca_cert_path)
            .field("cas_dir", &self.cas_dir)
            .field("cache_dir", &self.cache_dir)
            .finish()
    }
}

impl WorkspaceConfig {
    /// Creates a new [`WorkspaceConfig`] with local CAS and projection cache directories.
    #[must_use]
    pub const fn new(cas_dir: PathBuf, cache_dir: PathBuf) -> Self {
        Self {
            server_url: None,
            repo: None,
            actor: None,
            branch: None,
            workspace_id: None,
            base_changeset: None,
            root_tree: None,
            sparse_prefixes: Vec::new(),
            token: None,
            ca_cert_path: None,
            cas_dir,
            cache_dir,
        }
    }

    /// Loads and validates a [`WorkspaceConfig`] from `path`.
    ///
    /// # Errors
    ///
    /// Returns [`CliError::NotFound`] if `path` does not exist, [`CliError::IoPath`] on read
    /// failure, or [`CliError::Json`] on invalid `JSON`.
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(CliError::NotFound(format!(
                    "workspace config not found at `{}` (run `dvalin init` first)",
                    path.display()
                )));
            }
            Err(err) => return Err(CliError::io_path(path, err)),
        };
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// Atomically persists this [`WorkspaceConfig`] as pretty `JSON` to `path` with restricted
    /// (`0o600` on Unix) permissions.
    ///
    /// # Errors
    ///
    /// Returns [`CliError::Json`] if serialization fails or [`CliError::IoPath`] on filesystem
    /// write/rename failure.
    pub fn save(&self, path: &Path) -> Result<()> {
        let mut encoded = serde_json::to_vec_pretty(self)?;
        encoded.push(b'\n');
        write_atomic_file(path, &encoded, true)
    }
}

/// Returns `<root>/.dvalin`.
#[must_use]
pub fn dvalin_dir(root: &Path) -> PathBuf {
    root.join(DVALIN_DIR_NAME)
}

/// Returns `<root>/.dvalin/config.json`.
#[must_use]
pub fn config_file_path(root: &Path) -> PathBuf {
    dvalin_dir(root).join(CONFIG_FILE_NAME)
}

/// Returns `<root>/.dvalin/workspaces`.
#[must_use]
pub fn workspaces_dir(root: &Path) -> PathBuf {
    dvalin_dir(root).join("workspaces")
}

/// Walks `start_dir` and its ancestors to find the nearest directory containing
/// `.dvalin/config.json`.
#[must_use]
pub fn find_workspace_root(start_dir: &Path) -> Option<PathBuf> {
    start_dir
        .ancestors()
        .find(|dir| config_file_path(dir).is_file())
        .map(Path::to_path_buf)
}

/// Generates a fresh `Ed25519` keypair using OS CSPRNG entropy and saves it atomically to `path`
/// with restricted (`0o600` on Unix) permissions.
///
/// # Examples
///
/// ```
/// use dvalin_cli::{generate_keypair_file, load_signing_key, public_key_from_signing_key};
///
/// let dir = tempfile::tempdir()?;
/// let key_path = dir.path().join("agent.key");
/// let pub_key = generate_keypair_file(&key_path)?;
/// let loaded = load_signing_key(&key_path)?;
/// assert_eq!(public_key_from_signing_key(&loaded), pub_key);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// # Errors
///
/// Returns [`CliError::Crypto`] if OS randomness fails or [`CliError::IoPath`] / [`CliError::Json`]
/// if writing the keypair file fails.
pub fn generate_keypair_file(path: &Path) -> Result<Ed25519PublicKey> {
    let mut secret = [0u8; 32];
    SysRng
        .try_fill_bytes(&mut secret)
        .map_err(|err| CliError::Crypto(format!("failed to read OS CSPRNG entropy: {err}")))?;

    let signing_key = SigningKey::from_bytes(&secret);
    let pub_key = public_key_from_signing_key(&signing_key);

    let keypair = KeypairFile {
        version: KEYPAIR_FILE_VERSION,
        algorithm: "ed25519".to_owned(),
        secret_key_hex: hex::encode(signing_key.to_bytes()),
        public_key_hex: pub_key.to_hex(),
    };
    let mut encoded = serde_json::to_vec_pretty(&keypair)?;
    encoded.push(b'\n');
    write_atomic_file(path, &encoded, true)?;
    Ok(pub_key)
}

/// Loads an `Ed25519` [`SigningKey`] from a keypair `JSON` file or raw 32/64-byte hex key file.
///
/// # Errors
///
/// Returns [`CliError::NotFound`] if `path` does not exist, [`CliError::Crypto`] if the key
/// encoding or public key consistency check fails, or [`CliError::IoPath`] on I/O errors.
pub fn load_signing_key(path: &Path) -> Result<SigningKey> {
    let raw = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err(CliError::NotFound(format!(
                "signing key file not found at `{}`",
                path.display()
            )));
        }
        Err(err) => return Err(CliError::io_path(path, err)),
    };

    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        let parsed: KeypairFile = serde_json::from_str(trimmed).map_err(|err| {
            CliError::Crypto(format!(
                "invalid keypair JSON in `{}`: {err}",
                path.display()
            ))
        })?;
        if parsed.version != KEYPAIR_FILE_VERSION || parsed.algorithm != "ed25519" {
            return Err(CliError::Crypto(format!(
                "unsupported keypair metadata in `{}` (version={}, algorithm={})",
                path.display(),
                parsed.version,
                parsed.algorithm
            )));
        }
        let signing_key = parse_signing_key_hex(&parsed.secret_key_hex)?;
        let expected_pub = Ed25519PublicKey::from_hex(&parsed.public_key_hex)?;
        let actual_pub = public_key_from_signing_key(&signing_key);
        if expected_pub != actual_pub {
            return Err(CliError::Crypto(format!(
                "public key mismatch in `{}`",
                path.display()
            )));
        }
        Ok(signing_key)
    } else {
        parse_signing_key_hex(trimmed)
    }
}

/// Extracts the [`Ed25519PublicKey`] corresponding to `signing_key`.
#[must_use]
pub fn public_key_from_signing_key(signing_key: &SigningKey) -> Ed25519PublicKey {
    Ed25519PublicKey::from_bytes(signing_key.verifying_key().to_bytes())
}

/// Formats the verifying public key of `signing_key` as lowercase 64-char hex.
#[must_use]
pub fn public_key_hex(signing_key: &SigningKey) -> String {
    public_key_from_signing_key(signing_key).to_hex()
}

/// Loads `path` as a signing key and returns its 64-character lowercase hex public key.
///
/// # Errors
///
/// Propagates all errors from [`load_signing_key`].
pub fn load_public_key_hex(path: &Path) -> Result<String> {
    let key = load_signing_key(path)?;
    Ok(public_key_hex(&key))
}

/// Signs a [`CapabilityTokenPayload`] using `signing_key`, returning a [`SignedCapabilityToken`].
///
/// # Errors
///
/// Returns [`CliError::Json`] if canonical serialization of `payload` fails.
pub fn sign_capability_token(
    signing_key: &SigningKey,
    payload: &CapabilityTokenPayload,
) -> Result<SignedCapabilityToken> {
    let canonical = serde_json::to_vec(payload)?;
    let sig: Signature = signing_key.sign(&canonical);
    Ok(SignedCapabilityToken {
        version: PROTOCOL_VERSION,
        payload: payload.clone(),
        signature: Ed25519Signature::from_bytes(sig.to_bytes()),
    })
}

/// Verifies a [`SignedCapabilityToken`] signature against `verifying_key`.
///
/// # Errors
///
/// Returns [`CliError::Crypto`] if the version is unsupported or signature verification fails, or
/// [`CliError::Json`] if `token.payload` fails to serialize.
pub fn verify_capability_token(
    token: &SignedCapabilityToken,
    verifying_key: &VerifyingKey,
) -> Result<()> {
    if token.version != PROTOCOL_VERSION {
        return Err(CliError::Crypto(format!(
            "unsupported capability token version {}",
            token.version
        )));
    }
    let canonical = serde_json::to_vec(&token.payload)?;
    let sig = Signature::from_bytes(token.signature.as_bytes());
    verifying_key
        .verify_strict(&canonical, &sig)
        .map_err(|err| CliError::Crypto(format!("capability token signature invalid: {err}")))
}

/// Encodes a [`SignedCapabilityToken`] as lowercase hex-encoded `JSON` for `Authorization: Bearer`.
///
/// # Errors
///
/// Returns [`CliError::Json`] if serialization fails.
pub fn encode_bearer_token(token: &SignedCapabilityToken) -> Result<String> {
    let json = serde_json::to_vec(token)?;
    Ok(hex::encode(json))
}

/// Decodes a [`SignedCapabilityToken`] from either hex-encoded `JSON` or raw `JSON`.
///
/// # Errors
///
/// Returns [`CliError::InvalidInput`] on invalid hex or [`CliError::Json`] on invalid token `JSON`.
pub fn decode_bearer_token(raw: &str) -> Result<SignedCapabilityToken> {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        return Ok(serde_json::from_str(trimmed)?);
    }
    let decoded = hex::decode(trimmed)
        .map_err(|err| CliError::InvalidInput(format!("invalid hex bearer token: {err}")))?;
    Ok(serde_json::from_slice(&decoded)?)
}

/// Generates a random opaque capability token identifier (`tok_<16 hex>`).
///
/// # Errors
///
/// Returns [`CliError::Crypto`] if OS randomness is unavailable.
pub fn random_token_id() -> Result<String> {
    let mut bytes = [0u8; 8];
    SysRng
        .try_fill_bytes(&mut bytes)
        .map_err(|err| CliError::Crypto(format!("failed to generate token id: {err}")))?;
    Ok(format!("tok_{}", hex::encode(bytes)))
}

fn parse_signing_key_hex(hex_str: &str) -> Result<SigningKey> {
    let bytes = hex::decode(hex_str.trim())
        .map_err(|err| CliError::Crypto(format!("invalid Ed25519 key hex: {err}")))?;
    match bytes.len() {
        32 => {
            let secret: [u8; 32] = bytes
                .try_into()
                .map_err(|_| CliError::Crypto("invalid 32-byte secret key".to_owned()))?;
            Ok(SigningKey::from_bytes(&secret))
        }
        64 => {
            let keypair: [u8; 64] = bytes
                .try_into()
                .map_err(|_| CliError::Crypto("invalid 64-byte keypair".to_owned()))?;
            SigningKey::from_keypair_bytes(&keypair)
                .map_err(|err| CliError::Crypto(format!("invalid Ed25519 keypair bytes: {err}")))
        }
        other => Err(CliError::Crypto(format!(
            "expected 32-byte seed (64 hex chars) or 64-byte keypair (128 hex chars), got {other} bytes"
        ))),
    }
}

fn write_atomic_file(path: &Path, data: &[u8], secret_permissions: bool) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| CliError::io_path(parent, err))?;
    }

    let seq = ATOMIC_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("dvalin");
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    let write_res = (|| -> Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);

        #[cfg(unix)]
        if secret_permissions {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let mut file = opts
            .open(&tmp_path)
            .map_err(|err| CliError::io_path(&tmp_path, err))?;
        file.write_all(data)
            .map_err(|err| CliError::io_path(&tmp_path, err))?;
        file.sync_all()
            .map_err(|err| CliError::io_path(&tmp_path, err))?;

        #[cfg(unix)]
        if secret_permissions {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|err| CliError::io_path(&tmp_path, err))?;
        }

        #[cfg(not(unix))]
        let _ = secret_permissions;

        fs::rename(&tmp_path, path).map_err(|err| CliError::io_path(path, err))?;
        sync_parent_dir_best_effort(path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

fn sync_parent_dir_best_effort(path: &Path) -> Result<()> {
    #[cfg(unix)]
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        match fs::File::open(parent) {
            Ok(dir) => match dir.sync_all() {
                Ok(()) => {}
                Err(err)
                    if matches!(err.kind(), ErrorKind::InvalidInput | ErrorKind::Unsupported) => {}
                Err(err) => return Err(CliError::io_path(parent, err)),
            },
            Err(err) if matches!(err.kind(), ErrorKind::InvalidInput | ErrorKind::Unsupported) => {}
            Err(err) => return Err(CliError::io_path(parent, err)),
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use dvalin_core::Permission;

    use super::*;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn keypair_generate_load_and_token_sign_verify_roundtrip() -> TestResult {
        let dir = tempfile::tempdir()?;
        let key_path = dir.path().join("nested/agent.key");

        let pub_key = generate_keypair_file(&key_path)?;
        let signing_key = load_signing_key(&key_path)?;
        assert_eq!(public_key_from_signing_key(&signing_key), pub_key);
        assert_eq!(load_public_key_hex(&key_path)?, pub_key.to_hex());

        let payload = CapabilityTokenPayload {
            token_id: random_token_id()?,
            issuer: ActorId::parse("authority:local")?,
            subject: ActorId::parse("agent:cli-test")?,
            subject_public_key: pub_key,
            scope: dvalin_core::CapabilityScope::new(
                RepoId::parse("dvalin")?,
                vec![CanonicalPath::parse("crates/dvalin-cli")?],
                BTreeSet::from([Permission::Read, Permission::Write]),
            ),
            issued_at_ms: 1_700_000_000_000,
            not_before_ms: None,
            expires_at_ms: 1_700_003_600_000,
        };

        let signed = sign_capability_token(&signing_key, &payload)?;
        verify_capability_token(&signed, &signing_key.verifying_key())?;

        let bearer = encode_bearer_token(&signed)?;
        let decoded = decode_bearer_token(&bearer)?;
        assert_eq!(decoded, signed);

        let mut tampered = signed;
        tampered.payload.expires_at_ms += 1;
        assert!(verify_capability_token(&tampered, &signing_key.verifying_key()).is_err());

        Ok(())
    }

    #[test]
    fn workspace_config_roundtrip() -> TestResult {
        let dir = tempfile::tempdir()?;
        let cfg_path = config_file_path(dir.path());
        let mut cfg = WorkspaceConfig::new(
            dir.path().join(".dvalin/cas"),
            dir.path().join(".dvalin/cache"),
        );
        cfg.server_url = Some("https://127.0.0.1:8443".to_owned());
        cfg.repo = Some(RepoId::parse("dvalin")?);
        cfg.actor = Some(ActorId::parse("agent:lane-b")?);
        cfg.branch = Some(RefName::parse("refs/heads/main")?);
        cfg.workspace_id = Some(WorkspaceId::parse("ws-1")?);
        cfg.sparse_prefixes = vec![CanonicalPath::parse("crates/dvalin-cli")?];
        cfg.token = Some("super-secret-bearer".to_owned());
        cfg.save(&cfg_path)?;

        let loaded = WorkspaceConfig::load(&cfg_path)?;
        assert_eq!(loaded, cfg);
        assert!(!format!("{loaded:?}").contains("super-secret-bearer"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&cfg_path)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert_eq!(
            find_workspace_root(dir.path()),
            Some(dir.path().to_path_buf())
        );
        Ok(())
    }
}
