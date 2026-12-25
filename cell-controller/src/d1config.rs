//! Shared `[d1sql]` config validation for execution and capability probing.

use crate::d1ops::{validate_data_plane_endpoint, D1SqlConfig};

/// Validate the `[d1sql]` data-plane sections shared by every op executor.
/// The normalized endpoints are returned so callers do not validate and then
/// accidentally use different text. Keeping this as one helper matters for
/// capability reporting: a config that would make the shared op executor fail
/// must never be probed as takeover-capable.
pub(crate) fn validate_d1sql_config(
    config: &D1SqlConfig,
) -> Result<(String, Option<String>), String> {
    let endpoint = validate_data_plane_endpoint(&config.endpoint)
        .map_err(|e| format!("d1sql.endpoint {e}"))?;
    let promote_endpoint = match &config.promote_endpoint {
        Some(ep) => Some(
            validate_data_plane_endpoint(ep).map_err(|e| format!("d1sql.promote_endpoint {e}"))?,
        ),
        None => None,
    };
    for auto in &config.auto_failover {
        auto.validate().map_err(|e| format!("d1sql.{e}"))?;
    }
    Ok((endpoint, promote_endpoint))
}
