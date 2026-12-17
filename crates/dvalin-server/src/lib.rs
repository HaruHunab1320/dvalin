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

pub mod api;
pub mod audit;
pub mod auth;
pub mod error;
pub mod ops;
pub mod tls;
pub mod transport;
pub mod vcs;

pub use api::{
    MAX_BLAME_LIMIT, MAX_LOG_LIMIT, MAX_READ_FILE_BYTES, affected_paths, blame_path,
    diff_changesets, get_changeset, list_refs, list_tree, log_history, read_file,
};
pub use audit::record_audit_event;
pub use auth::{
    AuthVerifier, DEFAULT_TOKEN_CLOCK_SKEW_MS, Ed25519Keypair, checked_epoch_ms, current_epoch_ms,
    decode_bearer_token, encode_bearer_token, generate_keypair, mint_capability_token,
    mint_scoped_token,
};
pub use error::ServerError;
pub use ops::{
    GcPolicyConfig, ServerMetrics, collect_reachable_roots, collect_reachable_roots_for_repos,
    run_online_gc,
};
pub use tls::{
    TlsPemBundle, ensure_rustls_provider, generate_self_signed_tls, load_rustls_server_config,
    load_rustls_server_config_with_client_ca,
};
pub use transport::{
    ForgeJobCoordinator, ForgeQueueSnapshot, InMemoryForgeQueue, MAX_GET_BATCH_IDS,
    MAX_HAS_MANY_IDS, MAX_PUT_BATCH_OBJECTS, RevokeTokenRequest, RevokeTokenResponse, ServerHandle,
    ServerState, SqliteForgeCoordinator, build_router, serve_listener,
};
pub use vcs::{
    MAX_LCA_DEPTH, MAX_REBASE_COMMITS, build_and_persist_snapshot, commit, commit_changeset,
    find_lca, land, land_changeset, load_snapshot_from_cas, merge, merge_changesets,
    persist_snapshot_to_cas, rebase, rebase_changeset,
};

/// Returns the canonical daemon component identifier.
#[must_use]
pub const fn daemon_name() -> &'static str {
    "dvalind"
}
