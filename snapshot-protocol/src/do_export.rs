//! Wire constants for the loopback host-to-cell Durable Object export
//! artifact response. The artifact itself is streamed as a ZIP body; these
//! headers carry its digest and reconstruction provenance.

/// Transfer-artifact store kind shared by database export/import operations.
/// The name predates the generic DO export user of the same plane artifact store.
pub const PLANE_TRANSFER_ARTIFACT_KIND: &str = "plane-d1-transfer-artifact";

pub const EXPORT_SHA256_HEADER: &str = "x-openflare-do-export-sha256";
pub const EXPORT_BYTES_HEADER: &str = "x-openflare-do-export-bytes";
pub const EXPORT_INCOMPLETE_HEADER: &str = "x-openflare-do-export-incomplete";
pub const EXPORT_STOP_HEADER: &str = "x-openflare-do-export-stop";
pub const EXPORT_SNAPSHOT_EPOCH_HEADER: &str = "x-openflare-do-export-snapshot-epoch";
pub const EXPORT_SNAPSHOT_SEQ_HEADER: &str = "x-openflare-do-export-snapshot-seq";
pub const EXPORT_REPLAYED_LSN_HEADER: &str = "x-openflare-do-export-replayed-lsn";
