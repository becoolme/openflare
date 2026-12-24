//! Client-safe mapping for persistence errors raised while opening or
//! dropping a database. Internal store keys and ids stay in the server log.

use crate::engine::EngineError;
use crate::paths::ResourceKind;
use crate::persist::PersistError;
use of_objstore::StoreError;

pub(crate) fn claim_error(
    database_id: &str,
    kind: ResourceKind,
    error: PersistError,
) -> EngineError {
    match error {
        PersistError::Tombstoned => EngineError::Dropped,
        PersistError::HeldByOther => {
            EngineError::Unavailable("database lease held by another writer")
        }
        PersistError::Store(StoreError::Unavailable { .. }) => {
            EngineError::Unavailable("persistence unavailable")
        }
        other => {
            tracing::warn!(
                db = %database_id,
                kind = ?kind,
                error = %other,
                "database claim failed"
            );
            EngineError::Message("database claim failed".into())
        }
    }
}

pub(crate) fn tombstone_error(
    database_id: &str,
    kind: ResourceKind,
    error: PersistError,
) -> EngineError {
    match error {
        PersistError::Store(StoreError::Unavailable { .. }) => {
            EngineError::Unavailable("manifest tombstone failed")
        }
        other => {
            tracing::warn!(
                db = %database_id,
                kind = ?kind,
                error = %other,
                "database tombstone failed"
            );
            EngineError::Message("manifest tombstone failed".into())
        }
    }
}
