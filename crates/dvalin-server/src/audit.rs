//! Append-only security and mutation audit logging backed by [`MetadataStore`].

use dvalin_core::{ActorId, MetadataStore, NewAuditEvent, RepoId};

use crate::auth::checked_epoch_ms;
use crate::error::ServerError;

/// Appends a structured audit event into `store` without panicking on storage failure.
///
/// # Errors
///
/// Returns [`ServerError::Internal`] if JSON serialization fails or the system clock is invalid,
/// or propagates storage failures from [`MetadataStore::append_audit_event`] as [`ServerError`].
pub async fn record_audit_event(
    store: &dyn MetadataStore,
    repo: Option<&RepoId>,
    actor: &ActorId,
    action: &str,
    detail: serde_json::Value,
) -> Result<(), ServerError> {
    let detail_json = serde_json::to_string(&detail).map_err(|err| {
        ServerError::Internal(format!("failed to serialize audit detail JSON: {err}"))
    })?;

    let event = NewAuditEvent {
        repo: repo.cloned(),
        actor: actor.clone(),
        action: action.to_owned(),
        detail_json,
        timestamp_ms: checked_epoch_ms()?,
    };

    let _ = store.append_audit_event(&event).await?;
    Ok(())
}

/// Best-effort audit recorder used on rejection paths (`401`/`403`) so audit persistence issues
/// never mask the security rejection status code or panic.
pub(crate) async fn record_audit_best_effort(
    store: &dyn MetadataStore,
    repo: Option<&RepoId>,
    actor: &ActorId,
    action: &str,
    detail: serde_json::Value,
) {
    if let Err(err) = record_audit_event(store, repo, actor, action, detail).await {
        tracing::warn!(%actor, action, "failed to persist audit log event: {err}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dvalin_store::{SqliteMetadataStore, SqliteStoreConfig};
    use serde_json::json;

    type BoxError = Box<dyn std::error::Error>;

    #[tokio::test]
    async fn record_audit_event_persists_into_sqlite_audit_log() -> Result<(), BoxError> {
        let dir = tempfile::tempdir()?;
        let store =
            SqliteMetadataStore::open(SqliteStoreConfig::new(dir.path().join("meta.db"))).await?;
        let repo = RepoId::parse("dvalin")?;
        let actor = ActorId::parse("agent:auditor")?;

        record_audit_event(
            &store,
            Some(&repo),
            &actor,
            "auth.denied",
            json!({ "path": "crates/dvalin-core/src/lib.rs" }),
        )
        .await?;

        let events = store.list_audit_events(Some(&repo), None, 10).await?;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].actor, actor);
        assert_eq!(events[0].action, "auth.denied");
        let parsed: serde_json::Value = serde_json::from_str(&events[0].detail_json)?;
        assert_eq!(parsed["path"], "crates/dvalin-core/src/lib.rs");
        Ok(())
    }
}
