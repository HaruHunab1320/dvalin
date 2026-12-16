//! Authoritative control plane library for the `dvalind` daemon.
//!
//! # Examples
//!
//! ```
//! use std::collections::BTreeSet;
//! use dvalin_core::{ActorId, CanonicalPath, CapabilityScope, Permission, RepoId};
//! use dvalin_server::{
//!     AuthVerifier, current_epoch_ms, decode_bearer_token, encode_bearer_token,
//!     generate_keypair, mint_scoped_token,
//! };
//!
//! let issuer = generate_keypair();
//! let subject = generate_keypair();
//! let repo = RepoId::parse("dvalin")?;
//! let now = current_epoch_ms();
//! let token = mint_scoped_token(
//!     &issuer,
//!     ActorId::parse("authority:local")?,
//!     ActorId::parse("agent:lane-a")?,
//!     subject.public_key(),
//!     CapabilityScope::new(
//!         repo.clone(),
//!         vec![CanonicalPath::parse("crates/dvalin-server")?],
//!         BTreeSet::from([Permission::Read, Permission::Write]),
//!     ),
//!     now,
//!     now + 60_000,
//! )?;
//! let bearer = encode_bearer_token(&token)?;
//! let decoded = decode_bearer_token(&bearer)?;
//!
//! let verifier = AuthVerifier::new().with_issuer(issuer.public_key());
//! verifier.authorize(
//!     &decoded,
//!     &repo,
//!     Permission::Write,
//!     Some(&CanonicalPath::parse("crates/dvalin-server/src/lib.rs")?),
//! )?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

pub mod audit;
pub mod auth;
pub mod error;
pub mod tls;
pub mod transport;

pub use audit::record_audit_event;
pub use auth::{
    AuthVerifier, Ed25519Keypair, current_epoch_ms, decode_bearer_token, encode_bearer_token,
    generate_keypair, mint_capability_token, mint_scoped_token,
};
pub use error::ServerError;
pub use tls::{
    TlsPemBundle, ensure_rustls_provider, generate_self_signed_tls, load_rustls_server_config,
};
pub use transport::{ServerHandle, ServerState, build_router, serve_listener};

/// Returns the canonical daemon component identifier.
#[must_use]
pub const fn daemon_name() -> &'static str {
    "dvalind"
}
