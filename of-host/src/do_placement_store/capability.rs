//! Shared-placement capability reporting and holder-cell identity helpers.

/// Build the host-reported placement-store capability. Only a shared S3
/// backend can fail a class over to another cell: `fs` placement is a local
/// volume even though it implements the object-store API, and `none`/local
/// placement has no shared manifest at all. Snapshots are intrinsic to
/// ManifestDoPlacement (the migration/failover restore format), while WAL
/// replication is the operator's `[doWal]` opt-in.
pub fn capability_from_config(
    placement: Option<&of_sql::service::PersistenceConfig>,
    wal_enabled: bool,
) -> Option<snapshot_protocol::cell_capabilities::DoPlacementStoreCapability> {
    let placement = placement?;
    if placement.backend != "s3" {
        return None;
    }
    let s3 = placement.s3.as_ref()?;
    let fingerprint =
        of_objstore::store_fingerprint::s3_store_fingerprint(&s3.endpoint, &s3.bucket, &s3.prefix)?;
    Some(
        snapshot_protocol::cell_capabilities::DoPlacementStoreCapability {
            fingerprint,
            snapshots_enabled: true,
            wal_enabled,
        },
    )
}

/// Derive this host's capability directly from its loaded configuration.
pub fn capability_for_host(
    config: &crate::config::HostConfig,
) -> Option<snapshot_protocol::cell_capabilities::DoPlacementStoreCapability> {
    capability_from_config(
        config.placement.as_ref(),
        config.do_wal.as_ref().is_some_and(|wal| wal.enabled),
    )
}

/// Placement holder ids are `{cellId}:{hostname}:{pid}:{startNanos}`.
/// The cell id itself cannot contain `:` in the control-plane schema, so the
/// first colon-delimited segment is unambiguous. Legacy test/local holders
/// without a separator count as their own whole id.
pub fn holder_cell(holder: &str) -> &str {
    holder
        .split_once(':')
        .map(|(cell, _)| cell)
        .unwrap_or(holder)
}

/// Whether a placement holder belongs to a cell. Exact equality covers the
/// legacy test/local form; production holders are `<cellId>:<process>`.
pub fn holder_in_cell(holder: &str, cell_id: &str) -> bool {
    holder == cell_id
        || holder
            .strip_prefix(cell_id)
            .is_some_and(|rest| rest.starts_with(':'))
}

#[cfg(test)]
mod capability_tests {
    use super::capability_from_config;
    use of_sql::service::PersistenceConfig;

    fn placement(backend: &str, endpoint: &str, access_key_file: &str) -> PersistenceConfig {
        toml::from_str(&format!(
            r#"backend = "{backend}"
[s3]
endpoint = "{endpoint}"
region = "of"
bucket = "of-prod"
accessKeyFile = "{access_key_file}"
secretKeyFile = "/keys/secret"
prefix = "/cell-a/"
"#
        ))
        .unwrap()
    }

    #[test]
    fn s3_capability_is_credential_independent_and_reports_wal() {
        let a = placement("s3", "https://S3.internal:443/", "/keys/access-a");
        let b = placement("s3", "https://user:secret@s3.internal", "/keys/access-b");
        let ca = capability_from_config(Some(&a), true).unwrap();
        let cb = capability_from_config(Some(&b), true).unwrap();
        assert_eq!(
            ca, cb,
            "same endpoint/bucket/prefix with different credentials"
        );
        assert!(ca.snapshots_enabled);
        assert!(ca.wal_enabled);
        assert!(ca.valid());
        assert!(!capability_from_config(Some(&a), false).unwrap().wal_enabled);
    }

    #[test]
    fn local_or_fs_placement_has_no_shared_store_capability() {
        let fs = placement("fs", "https://s3.internal", "/keys/access-a");
        assert_eq!(capability_from_config(Some(&fs), true), None);
        assert_eq!(capability_from_config(None, true), None);
        let invalid_endpoint = placement("s3", "not a url", "/keys/access-a");
        assert_eq!(capability_from_config(Some(&invalid_endpoint), true), None);
    }
}
