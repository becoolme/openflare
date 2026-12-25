//! Shared constants for the migration volume probe helper policy.

/// Read-only directory search is the only privilege the probe needs. In
/// particular it does not receive the restore copy capabilities (`CHOWN`,
/// `DAC_OVERRIDE`, `FOWNER`): the target mount and root filesystem are both
/// read-only and the helper never writes migration data.
pub(crate) const MIGRATION_PROBE_HELPER_CAP_ADD: [&str; 1] = ["DAC_READ_SEARCH"];
pub(crate) const MIGRATION_PROBE_HELPER_ROLE: &str = "volume-migration-probe";

use serde_json::Value;

use super::standalone::RestoreHelperCreateExpectation;
use super::PolicyError;

/// Migration probes use the restore helper's networkless fixed-image shape
/// but need only read/search permission: their single operation is a bounded
/// directory emptiness test on a read-only mount.
pub(crate) fn assert_probe_create(
    body: &Value,
    expected: &RestoreHelperCreateExpectation,
) -> Result<(), PolicyError> {
    super::standalone::assert_volume_helper_create(
        body,
        expected,
        MIGRATION_PROBE_HELPER_ROLE,
        &MIGRATION_PROBE_HELPER_CAP_ADD,
    )
}
