//! `Ed25519` keypair generation, capability token minting, and authorization verification.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use dvalin_core::{ActorId, CanonicalPath, CapabilityScope, Permission, RepoId};
use dvalin_proto::PROTOCOL_VERSION;
use dvalin_proto::v1::{
    CapabilityTokenPayload, Ed25519PublicKey, Ed25519Signature, MAX_POP_CLOCK_SKEW_MS,
    SignedCapabilityToken, canonical_pop_signing_bytes,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::RngExt;

use crate::error::ServerError;

/// `Ed25519` signing and verifying keypair with redacted debug formatting.
#[derive(Clone)]
pub struct Ed25519Keypair {
    signing_key: SigningKey,
    public_key: Ed25519PublicKey,
}

impl fmt::Debug for Ed25519Keypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519Keypair")
            .field("public_key", &self.public_key)
            .field("secret_key", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl PartialEq for Ed25519Keypair {
    fn eq(&self, other: &Self) -> bool {
        self.public_key == other.public_key
    }
}

impl Eq for Ed25519Keypair {}

impl Ed25519Keypair {
    /// Generates a fresh random `Ed25519` keypair using the thread-local CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        let mut secret = [0u8; 32];
        rand::rng().fill(&mut secret);
        Self::from_secret_bytes(&secret)
    }

    /// Reconstructs an [`Ed25519Keypair`] from raw 32-byte secret key material.
    #[must_use]
    pub fn from_secret_bytes(secret: &[u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(secret);
        let public_key = Ed25519PublicKey::from_bytes(signing_key.verifying_key().to_bytes());
        Self {
            signing_key,
            public_key,
        }
    }

    /// Parses a 64-character hex secret key into an [`Ed25519Keypair`].
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::InvalidRequest`] if the input is not 64 hex characters.
    pub fn from_secret_hex(hex_secret: &str) -> Result<Self, ServerError> {
        let raw = hex::decode(hex_secret.trim())
            .map_err(|err| ServerError::InvalidRequest(format!("invalid secret key hex: {err}")))?;
        let secret: [u8; 32] = raw.try_into().map_err(|bytes: Vec<u8>| {
            ServerError::InvalidRequest(format!(
                "expected 32-byte Ed25519 secret key, got {} bytes",
                bytes.len()
            ))
        })?;
        Ok(Self::from_secret_bytes(&secret))
    }

    /// Returns the underlying [`SigningKey`].
    #[must_use]
    pub const fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    /// Returns the wire-serializable [`Ed25519PublicKey`].
    #[must_use]
    pub const fn public_key(&self) -> Ed25519PublicKey {
        self.public_key
    }

    /// Returns the raw 32-byte secret key seed.
    #[must_use]
    pub fn secret_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    /// Encodes the 32-byte secret key as lowercase hex.
    #[must_use]
    pub fn secret_hex(&self) -> String {
        hex::encode(self.signing_key.as_bytes())
    }

    /// Signs `message` using `Ed25519`.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> Ed25519Signature {
        let sig = self.signing_key.sign(message);
        Ed25519Signature::from_bytes(sig.to_bytes())
    }
}

/// Generates a fresh random [`Ed25519Keypair`].
#[must_use]
pub fn generate_keypair() -> Ed25519Keypair {
    Ed25519Keypair::generate()
}

/// Default clock skew tolerance in milliseconds for token `issued_at_ms` and `not_before_ms`.
pub const DEFAULT_TOKEN_CLOCK_SKEW_MS: i64 = 5_000;

/// Returns the current wall-clock time in milliseconds since Unix epoch.
///
/// Prefer [`checked_epoch_ms`] on security-critical and state-mutating code paths so a system
/// clock set before `UNIX_EPOCH` fails closed instead of silently returning `0`.
#[must_use]
pub fn current_epoch_ms() -> i64 {
    checked_epoch_ms().unwrap_or(0)
}

/// Returns the current wall-clock time in milliseconds since Unix epoch, failing closed if the
/// system clock precedes `UNIX_EPOCH` or overflows `i64`.
///
/// # Errors
///
/// Returns [`ServerError::Internal`] if the system clock precedes `UNIX_EPOCH` or overflows `i64`.
pub fn checked_epoch_ms() -> Result<i64, ServerError> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| ServerError::Internal(format!("system clock precedes Unix epoch: {err}")))?;
    i64::try_from(duration.as_millis())
        .map_err(|_| ServerError::Internal("system clock exceeds i64 milliseconds".to_owned()))
}

/// Signs a [`CapabilityTokenPayload`] using `issuer_key`, returning a [`SignedCapabilityToken`].
///
/// The signature covers `serde_json::to_vec(&payload)` so clients and `dvalin-cli` share an
/// identical canonical signing byte sequence.
///
/// # Errors
///
/// Returns [`ServerError::InvalidRequest`] if `token_id` is empty or `expires_at_ms < issued_at_ms`,
/// or [`ServerError::Internal`] if JSON serialization fails.
pub fn mint_capability_token(
    issuer_key: &Ed25519Keypair,
    payload: CapabilityTokenPayload,
) -> Result<SignedCapabilityToken, ServerError> {
    if payload.token_id.trim().is_empty() {
        return Err(ServerError::InvalidRequest(
            "capability token_id must not be empty".to_owned(),
        ));
    }
    if payload.expires_at_ms < payload.issued_at_ms {
        return Err(ServerError::InvalidRequest(
            "capability token expires_at_ms must be >= issued_at_ms".to_owned(),
        ));
    }

    let msg = serde_json::to_vec(&payload).map_err(|err| {
        ServerError::Internal(format!("failed to serialize token payload: {err}"))
    })?;
    let signature = issuer_key.sign(&msg);
    Ok(SignedCapabilityToken {
        version: PROTOCOL_VERSION,
        payload,
        signature,
    })
}

/// Convenience helper that builds a [`CapabilityTokenPayload`] with a random `token_id` and signs
/// it with `issuer_key`.
///
/// # Errors
///
/// Propagates validation or serialization errors from [`mint_capability_token`].
pub fn mint_scoped_token(
    issuer_key: &Ed25519Keypair,
    issuer: ActorId,
    subject: ActorId,
    subject_public_key: Ed25519PublicKey,
    scope: CapabilityScope,
    issued_at_ms: i64,
    expires_at_ms: i64,
) -> Result<SignedCapabilityToken, ServerError> {
    let mut id_bytes = [0u8; 16];
    rand::rng().fill(&mut id_bytes);
    let payload = CapabilityTokenPayload {
        token_id: format!("tok_{}", hex::encode(id_bytes)),
        issuer,
        subject,
        subject_public_key,
        scope,
        issued_at_ms,
        not_before_ms: None,
        expires_at_ms,
    };
    mint_capability_token(issuer_key, payload)
}

/// Encodes a [`SignedCapabilityToken`] as lowercase hex-encoded JSON for HTTP `Authorization: Bearer`.
///
/// # Errors
///
/// Returns [`ServerError::Internal`] if JSON serialization fails.
pub fn encode_bearer_token(token: &SignedCapabilityToken) -> Result<String, ServerError> {
    let raw = serde_json::to_vec(token)
        .map_err(|err| ServerError::Internal(format!("failed to encode bearer token: {err}")))?;
    Ok(hex::encode(raw))
}

/// Decodes a hex-encoded [`SignedCapabilityToken`] JSON string (optionally prefixed with `Bearer `).
///
/// # Errors
///
/// Returns [`ServerError::Unauthenticated`] if hex decoding or JSON parsing fails.
pub fn decode_bearer_token(raw: &str) -> Result<SignedCapabilityToken, ServerError> {
    let trimmed = raw.trim();
    let token_hex = if let Some((scheme, rest)) = trimmed.split_once(' ') {
        if scheme.eq_ignore_ascii_case("bearer") {
            rest.trim()
        } else {
            return Err(ServerError::Unauthenticated(
                "Authorization header must use Bearer scheme".to_owned(),
            ));
        }
    } else {
        trimmed
    };

    if token_hex.is_empty() {
        return Err(ServerError::Unauthenticated(
            "empty bearer capability token".to_owned(),
        ));
    }

    let json_bytes = hex::decode(token_hex)
        .map_err(|err| ServerError::Unauthenticated(format!("invalid bearer token hex: {err}")))?;
    serde_json::from_slice::<SignedCapabilityToken>(&json_bytes).map_err(|err| {
        ServerError::Unauthenticated(format!("malformed capability token JSON: {err}"))
    })
}

/// Extracts and decodes the bearer token from an HTTP `Authorization` header value.
///
/// # Errors
///
/// Returns [`ServerError::Unauthenticated`] if the header does not use `Bearer <hex>` or is
/// malformed.
pub(crate) fn extract_bearer_from_header(
    header_value: &str,
) -> Result<SignedCapabilityToken, ServerError> {
    let trimmed = header_value.trim();
    let Some((scheme, rest)) = trimmed.split_once(' ') else {
        return Err(ServerError::Unauthenticated(
            "Authorization header must use `Bearer <token>` format".to_owned(),
        ));
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(ServerError::Unauthenticated(
            "Authorization header must use Bearer scheme".to_owned(),
        ));
    }
    decode_bearer_token(rest)
}

/// Verifies `Ed25519` capability token signatures, validity windows, proof-of-possession, and
/// repository/path scopes.
#[derive(Clone, Debug)]
pub struct AuthVerifier {
    trusted_issuers: BTreeSet<Ed25519PublicKey>,
    bound_issuers: BTreeMap<ActorId, BTreeSet<Ed25519PublicKey>>,
    clock_skew_ms: i64,
    require_pop: bool,
}

impl Default for AuthVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl AuthVerifier {
    /// Creates an empty [`AuthVerifier`] with no trusted issuers, default clock skew tolerance,
    /// and optional proof-of-possession verification (`require_pop = false`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            trusted_issuers: BTreeSet::new(),
            bound_issuers: BTreeMap::new(),
            clock_skew_ms: DEFAULT_TOKEN_CLOCK_SKEW_MS,
            require_pop: false,
        }
    }

    /// Configures whether HTTP requests must carry valid `Ed25519` proof-of-possession headers
    /// signed by a non-zero `subject_public_key`.
    #[must_use]
    pub const fn with_require_pop(mut self, require_pop: bool) -> Self {
        self.require_pop = require_pop;
        self
    }

    /// Returns `true` if proof-of-possession headers are mandatory for authenticated requests.
    #[must_use]
    pub const fn require_pop(&self) -> bool {
        self.require_pop
    }

    /// Overrides the clock skew tolerance in milliseconds used for `issued_at_ms` and
    /// `not_before_ms` validation.
    #[must_use]
    pub const fn with_clock_skew_ms(mut self, skew_ms: i64) -> Self {
        self.clock_skew_ms = if skew_ms < 0 { 0 } else { skew_ms };
        self
    }

    /// Registers a trusted issuer [`Ed25519PublicKey`] accepted for any issuer identity.
    pub fn add_issuer(&mut self, public_key: Ed25519PublicKey) {
        self.trusted_issuers.insert(public_key);
    }

    /// Registers a trusted issuer [`Ed25519PublicKey`] bound specifically to `issuer`.
    pub fn add_issuer_for(&mut self, issuer: ActorId, public_key: Ed25519PublicKey) {
        self.bound_issuers
            .entry(issuer)
            .or_default()
            .insert(public_key);
    }

    /// Builder-style helper around [`AuthVerifier::add_issuer`].
    #[must_use]
    pub fn with_issuer(mut self, public_key: Ed25519PublicKey) -> Self {
        self.add_issuer(public_key);
        self
    }

    /// Returns the number of registered trusted issuer keys (unbound + bound).
    #[must_use]
    pub fn issuer_count(&self) -> usize {
        self.trusted_issuers.len()
            + self
                .bound_issuers
                .values()
                .map(BTreeSet::len)
                .sum::<usize>()
    }

    /// Verifies token version, validity window (`issued_at_ms`, `not_before_ms`, `expires_at_ms`),
    /// and `Ed25519` signature.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Unauthenticated`] if the token version is unsupported, the token is
    /// expired, not yet valid, issued in the future, malformed, missing a non-zero
    /// `subject_public_key` when `require_pop` is enabled, has no matching trusted issuer key, or
    /// fails strict `Ed25519` verification.
    pub fn verify_token_at(
        &self,
        token: &SignedCapabilityToken,
        now_ms: i64,
    ) -> Result<(), ServerError> {
        if token.version != PROTOCOL_VERSION {
            return Err(ServerError::Unauthenticated(format!(
                "unsupported capability token version {}",
                token.version
            )));
        }
        if token.payload.token_id.trim().is_empty() {
            return Err(ServerError::Unauthenticated(
                "capability token_id must not be empty".to_owned(),
            ));
        }
        if token.payload.expires_at_ms < token.payload.issued_at_ms {
            return Err(ServerError::Unauthenticated(
                "capability token has invalid validity window".to_owned(),
            ));
        }
        if token.payload.issued_at_ms > now_ms.saturating_add(self.clock_skew_ms) {
            return Err(ServerError::Unauthenticated(
                "capability token issued_at_ms is in the future".to_owned(),
            ));
        }
        if let Some(nbf) = token.payload.not_before_ms {
            if nbf > token.payload.expires_at_ms {
                return Err(ServerError::Unauthenticated(
                    "capability token has invalid nbf/expires validity window".to_owned(),
                ));
            }
            if now_ms.saturating_add(self.clock_skew_ms) < nbf {
                return Err(ServerError::Unauthenticated(
                    "capability token is not yet valid (nbf)".to_owned(),
                ));
            }
        }
        if now_ms > token.payload.expires_at_ms {
            return Err(ServerError::Unauthenticated(
                "capability token expired".to_owned(),
            ));
        }
        if self.require_pop && token.payload.subject_public_key.as_bytes() == &[0u8; 32] {
            return Err(ServerError::Unauthenticated(
                "capability token uses placeholder zero subject_public_key while PoP is required"
                    .to_owned(),
            ));
        }

        let payload_bytes = serde_json::to_vec(&token.payload).map_err(|err| {
            ServerError::Internal(format!("failed to serialize token payload: {err}"))
        })?;
        let signature = Signature::from_bytes(token.signature.as_bytes());

        let candidate_keys: Box<dyn Iterator<Item = &Ed25519PublicKey> + '_> =
            if let Some(bound_keys) = self.bound_issuers.get(&token.payload.issuer) {
                Box::new(bound_keys.iter())
            } else {
                Box::new(self.trusted_issuers.iter())
            };

        let mut checked_any = false;
        for key in candidate_keys {
            checked_any = true;
            if let Ok(verifying_key) = VerifyingKey::from_bytes(key.as_bytes())
                && verifying_key
                    .verify_strict(&payload_bytes, &signature)
                    .is_ok()
            {
                return Ok(());
            }
        }

        if !checked_any {
            return Err(ServerError::Unauthenticated(
                "no trusted issuer public keys configured for token issuer".to_owned(),
            ));
        }

        Err(ServerError::Unauthenticated(
            "capability token signature verification failed".to_owned(),
        ))
    }

    /// Verifies `Ed25519` proof-of-possession headers for `token` at `now_ms`.
    ///
    /// Always verifies proof-of-possession whenever either `x-dvalin-pop-timestamp` or
    /// `x-dvalin-pop-signature` is present (rejecting partial, malformed, stale, or invalid
    /// proofs). When both headers are absent, accepts only if `require_pop` is `false`.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Unauthenticated`] on missing (when required), partial, malformed,
    /// out-of-skew, or cryptographically invalid proof-of-possession headers.
    pub fn verify_pop_at(
        &self,
        token: &SignedCapabilityToken,
        method: &str,
        path: &str,
        timestamp_header: Option<&str>,
        signature_header: Option<&str>,
        now_ms: i64,
    ) -> Result<(), ServerError> {
        let (ts_raw, sig_raw) = match (timestamp_header, signature_header) {
            (None, None) => {
                if self.require_pop {
                    return Err(ServerError::Unauthenticated(
                        "missing required proof-of-possession headers".to_owned(),
                    ));
                }
                return Ok(());
            }
            (Some(_), None) | (None, Some(_)) => {
                return Err(ServerError::Unauthenticated(
                    "incomplete proof-of-possession headers: both timestamp and signature are required"
                        .to_owned(),
                ));
            }
            (Some(ts), Some(sig)) => (ts, sig),
        };

        if token.payload.subject_public_key.as_bytes() == &[0u8; 32] {
            return Err(ServerError::Unauthenticated(
                "capability token uses placeholder zero subject_public_key".to_owned(),
            ));
        }

        let ts: i64 = ts_raw.trim().parse().map_err(|_| {
            ServerError::Unauthenticated("invalid proof-of-possession timestamp header".to_owned())
        })?;
        let max_skew = u64::try_from(MAX_POP_CLOCK_SKEW_MS).unwrap_or(60_000);
        if now_ms.abs_diff(ts) > max_skew {
            return Err(ServerError::Unauthenticated(
                "proof-of-possession timestamp outside allowed clock skew".to_owned(),
            ));
        }

        let pop_sig = Ed25519Signature::from_hex(sig_raw.trim()).map_err(|err| {
            ServerError::Unauthenticated(format!(
                "invalid proof-of-possession signature header: {err}"
            ))
        })?;
        let verifying_key = VerifyingKey::from_bytes(token.payload.subject_public_key.as_bytes())
            .map_err(|err| {
            ServerError::Unauthenticated(format!("invalid subject_public_key in token: {err}"))
        })?;

        let signing_bytes = canonical_pop_signing_bytes(method, path, &token.payload.token_id, ts);
        let signature = Signature::from_bytes(pop_sig.as_bytes());
        verifying_key
            .verify_strict(&signing_bytes, &signature)
            .map_err(|_| {
                ServerError::Unauthenticated(
                    "proof-of-possession signature verification failed".to_owned(),
                )
            })?;

        Ok(())
    }

    /// Verifies `Ed25519` proof-of-possession headers for `token` using [`checked_epoch_ms`].
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Unauthenticated`] on invalid proof-of-possession or
    /// [`ServerError::Internal`] if the system clock precedes `UNIX_EPOCH`.
    pub fn verify_pop(
        &self,
        token: &SignedCapabilityToken,
        method: &str,
        path: &str,
        timestamp_header: Option<&str>,
        signature_header: Option<&str>,
    ) -> Result<(), ServerError> {
        self.verify_pop_at(
            token,
            method,
            path,
            timestamp_header,
            signature_header,
            checked_epoch_ms()?,
        )
    }

    /// Verifies `token` against the current system clock ([`checked_epoch_ms`]).
    ///
    /// # Errors
    ///
    /// Propagates [`ServerError::Unauthenticated`] from [`AuthVerifier::verify_token_at`] or
    /// [`ServerError::Internal`] if the system clock precedes `UNIX_EPOCH`.
    pub fn verify_token(&self, token: &SignedCapabilityToken) -> Result<(), ServerError> {
        self.verify_token_at(token, checked_epoch_ms()?)
    }

    /// Verifies token authenticity at `now_ms` and enforces [`CapabilityScope::allows`].
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Unauthenticated`] for invalid/expired signatures and
    /// [`ServerError::PermissionDenied`] when the token's scope excludes `repo`, `permission`, or
    /// `path`.
    pub fn authorize_at(
        &self,
        token: &SignedCapabilityToken,
        repo: &RepoId,
        permission: Permission,
        path: Option<&CanonicalPath>,
        now_ms: i64,
    ) -> Result<(), ServerError> {
        self.verify_token_at(token, now_ms)?;
        if !token.payload.scope.allows(repo, permission, path) {
            let path_desc = path.map_or_else(|| "<repo>".to_owned(), ToString::to_string);
            return Err(ServerError::PermissionDenied(format!(
                "actor `{}` lacks `{permission:?}` capability on `{repo}:{path_desc}`",
                token.payload.subject
            )));
        }
        Ok(())
    }

    /// Verifies token authenticity against [`checked_epoch_ms`] and enforces
    /// [`CapabilityScope::allows`].
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Unauthenticated`], [`ServerError::PermissionDenied`], or
    /// [`ServerError::Internal`] on clock error.
    pub fn authorize(
        &self,
        token: &SignedCapabilityToken,
        repo: &RepoId,
        permission: Permission,
        path: Option<&CanonicalPath>,
    ) -> Result<(), ServerError> {
        self.authorize_at(token, repo, permission, path, checked_epoch_ms()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type BoxError = Box<dyn std::error::Error>;

    #[test]
    fn mint_encode_decode_and_verify_round_trip() -> Result<(), BoxError> {
        let issuer_kp = generate_keypair();
        let subject_kp = generate_keypair();
        let repo = RepoId::parse("dvalin")?;
        let allowed_prefix = CanonicalPath::parse("crates/dvalin-server")?;
        let allowed_file = CanonicalPath::parse("crates/dvalin-server/src/lib.rs")?;
        let denied_file = CanonicalPath::parse("crates/dvalin-core/src/lib.rs")?;

        let token = mint_scoped_token(
            &issuer_kp,
            ActorId::parse("authority:local")?,
            ActorId::parse("agent:lane-a")?,
            subject_kp.public_key(),
            CapabilityScope::new(
                repo.clone(),
                vec![allowed_prefix],
                BTreeSet::from([Permission::Read, Permission::Write]),
            ),
            1_000,
            2_000,
        )?;

        let bearer = encode_bearer_token(&token)?;
        assert_eq!(decode_bearer_token(&bearer)?, token);
        assert_eq!(decode_bearer_token(&format!("Bearer {bearer}"))?, token);

        let verifier = AuthVerifier::new().with_issuer(issuer_kp.public_key());
        verifier.authorize_at(&token, &repo, Permission::Write, Some(&allowed_file), 1_500)?;
        verifier.authorize_at(&token, &repo, Permission::Write, Some(&allowed_file), 2_000)?;

        // Expired token -> Unauthenticated (401)
        assert!(matches!(
            verifier.authorize_at(&token, &repo, Permission::Read, Some(&allowed_file), 2_001),
            Err(ServerError::Unauthenticated(_))
        ));

        // Wrong path -> PermissionDenied (403)
        assert!(matches!(
            verifier.authorize_at(&token, &repo, Permission::Read, Some(&denied_file), 1_500),
            Err(ServerError::PermissionDenied(_))
        ));

        // Wrong permission -> PermissionDenied (403)
        assert!(matches!(
            verifier.authorize_at(&token, &repo, Permission::Land, Some(&allowed_file), 1_500),
            Err(ServerError::PermissionDenied(_))
        ));

        // Wrong repo -> PermissionDenied (403)
        let other_repo = RepoId::parse("other-repo")?;
        assert!(matches!(
            verifier.authorize_at(
                &token,
                &other_repo,
                Permission::Read,
                Some(&allowed_file),
                1_500
            ),
            Err(ServerError::PermissionDenied(_))
        ));

        // Tampered signature -> Unauthenticated (401)
        let mut forged = token;
        let mut sig_bytes = *forged.signature.as_bytes();
        sig_bytes[0] ^= 0xff;
        forged.signature = Ed25519Signature::from_bytes(sig_bytes);
        assert!(matches!(
            verifier.authorize_at(&forged, &repo, Permission::Read, Some(&allowed_file), 1_500),
            Err(ServerError::Unauthenticated(_))
        ));

        Ok(())
    }

    #[test]
    fn future_issued_and_not_before_windows_are_enforced() -> Result<(), BoxError> {
        let issuer_kp = generate_keypair();
        let subject_kp = generate_keypair();
        let repo = RepoId::parse("dvalin")?;
        let verifier = AuthVerifier::new()
            .with_issuer(issuer_kp.public_key())
            .with_clock_skew_ms(1_000);

        let future_tok = mint_scoped_token(
            &issuer_kp,
            ActorId::parse("authority:local")?,
            ActorId::parse("agent:future")?,
            subject_kp.public_key(),
            CapabilityScope::new(repo.clone(), Vec::new(), BTreeSet::from([Permission::Read])),
            10_000,
            20_000,
        )?;
        assert!(matches!(
            verifier.verify_token_at(&future_tok, 5_000),
            Err(ServerError::Unauthenticated(_))
        ));
        verifier.verify_token_at(&future_tok, 9_500)?;

        let nbf_payload = CapabilityTokenPayload {
            token_id: "tok_nbf_1".to_owned(),
            issuer: ActorId::parse("authority:local")?,
            subject: ActorId::parse("agent:nbf")?,
            subject_public_key: subject_kp.public_key(),
            scope: CapabilityScope::new(repo, Vec::new(), BTreeSet::from([Permission::Read])),
            issued_at_ms: 1_000,
            not_before_ms: Some(10_000),
            expires_at_ms: 20_000,
        };
        let nbf_tok = mint_capability_token(&issuer_kp, nbf_payload)?;
        assert!(matches!(
            verifier.verify_token_at(&nbf_tok, 5_000),
            Err(ServerError::Unauthenticated(_))
        ));
        verifier.verify_token_at(&nbf_tok, 9_500)?;
        verifier.verify_token_at(&nbf_tok, 10_000)?;
        Ok(())
    }

    #[test]
    fn pop_verification_enforces_signatures_skew_and_partial_headers() -> Result<(), BoxError> {
        let issuer_kp = generate_keypair();
        let subject_kp = generate_keypair();
        let wrong_kp = generate_keypair();
        let repo = RepoId::parse("dvalin")?;

        let tok = mint_scoped_token(
            &issuer_kp,
            ActorId::parse("authority:local")?,
            ActorId::parse("agent:pop")?,
            subject_kp.public_key(),
            CapabilityScope::new(repo, Vec::new(), BTreeSet::from([Permission::Read])),
            1_000,
            200_000,
        )?;

        let optional_verifier = AuthVerifier::new().with_issuer(issuer_kp.public_key());
        optional_verifier.verify_pop_at(&tok, "GET", "/v1/refs/dvalin", None, None, 100_000)?;

        assert!(matches!(
            optional_verifier.verify_pop_at(
                &tok,
                "GET",
                "/v1/refs/dvalin",
                Some("100000"),
                None,
                100_000
            ),
            Err(ServerError::Unauthenticated(_))
        ));
        assert!(matches!(
            optional_verifier.verify_pop_at(
                &tok,
                "GET",
                "/v1/refs/dvalin",
                None,
                Some("00"),
                100_000
            ),
            Err(ServerError::Unauthenticated(_))
        ));

        let ts = 100_000_i64;
        let msg = canonical_pop_signing_bytes("POST", "/v1/vcs/commit", &tok.payload.token_id, ts);
        let sig_hex = subject_kp.sign(&msg).to_hex();
        let wrong_sig_hex = wrong_kp.sign(&msg).to_hex();

        optional_verifier.verify_pop_at(
            &tok,
            "POST",
            "/v1/vcs/commit",
            Some("100000"),
            Some(&sig_hex),
            100_500,
        )?;
        assert!(matches!(
            optional_verifier.verify_pop_at(
                &tok,
                "GET",
                "/v1/vcs/commit",
                Some("100000"),
                Some(&sig_hex),
                100_500
            ),
            Err(ServerError::Unauthenticated(_))
        ));
        assert!(matches!(
            optional_verifier.verify_pop_at(
                &tok,
                "POST",
                "/v1/vcs/commit",
                Some("100000"),
                Some(&wrong_sig_hex),
                100_500
            ),
            Err(ServerError::Unauthenticated(_))
        ));
        assert!(matches!(
            optional_verifier.verify_pop_at(
                &tok,
                "POST",
                "/v1/vcs/commit",
                Some("100000"),
                Some(&sig_hex),
                100_000 + MAX_POP_CLOCK_SKEW_MS + 1
            ),
            Err(ServerError::Unauthenticated(_))
        ));
        Ok(())
    }

    #[test]
    fn pop_verification_enforces_require_pop_and_zero_subject_key() -> Result<(), BoxError> {
        let issuer_kp = generate_keypair();
        let subject_kp = generate_keypair();
        let repo = RepoId::parse("dvalin")?;

        let tok = mint_scoped_token(
            &issuer_kp,
            ActorId::parse("authority:local")?,
            ActorId::parse("agent:pop")?,
            subject_kp.public_key(),
            CapabilityScope::new(repo.clone(), Vec::new(), BTreeSet::from([Permission::Read])),
            1_000,
            200_000,
        )?;
        let ts = 100_000_i64;
        let msg = canonical_pop_signing_bytes("POST", "/v1/vcs/commit", &tok.payload.token_id, ts);
        let sig_hex = subject_kp.sign(&msg).to_hex();

        let strict_verifier = AuthVerifier::new()
            .with_issuer(issuer_kp.public_key())
            .with_require_pop(true);
        assert!(matches!(
            strict_verifier.verify_pop_at(&tok, "POST", "/v1/vcs/commit", None, None, 100_000),
            Err(ServerError::Unauthenticated(_))
        ));
        strict_verifier.verify_pop_at(
            &tok,
            "POST",
            "/v1/vcs/commit",
            Some("100000"),
            Some(&sig_hex),
            100_000,
        )?;

        let zero_pk_tok = mint_scoped_token(
            &issuer_kp,
            ActorId::parse("authority:local")?,
            ActorId::parse("agent:placeholder")?,
            Ed25519PublicKey::from_bytes([0u8; 32]),
            CapabilityScope::new(repo, Vec::new(), BTreeSet::from([Permission::Read])),
            1_000,
            200_000,
        )?;
        assert!(matches!(
            strict_verifier.verify_token_at(&zero_pk_tok, 10_000),
            Err(ServerError::Unauthenticated(_))
        ));
        Ok(())
    }
}
