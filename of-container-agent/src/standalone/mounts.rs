//! Shared parsing for Docker's two mount-table shapes.

use std::collections::BTreeMap;

use serde_json::Value;

/// `Type: volume` entries in a Docker mounts array as name -> destination
/// (`Name`/`Destination` in inspect output, `Source`/`Target` in a create body).
pub(crate) fn volume_mount_targets(
    mounts: Option<&Value>,
    name_key: &str,
    target_key: &str,
) -> BTreeMap<String, String> {
    mounts
        .and_then(Value::as_array)
        .map(|mounts| {
            mounts
                .iter()
                .filter(|mount| mount.get("Type").and_then(Value::as_str) == Some("volume"))
                .filter_map(|mount| {
                    Some((
                        mount.get(name_key).and_then(Value::as_str)?.to_string(),
                        mount.get(target_key).and_then(Value::as_str)?.to_string(),
                    ))
                })
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::volume_mount_targets;

    #[test]
    fn volume_mount_targets_use_the_inspected_named_volume_map() {
        let inspect = serde_json::json!({
            "Mounts": [
                {"Type": "volume", "Name": "ofxh-abc", "Destination": "/ofx-0123456789abcdef0123456789abcdef"},
                {"Type": "volume", "Name": "tenant-data", "Destination": "/data"},
                {"Type": "bind", "Source": "/host/ofx-not-a-volume", "Destination": "/ofx-fedcba9876543210fedcba9876543210"}
            ]
        });
        let targets = volume_mount_targets(inspect.get("Mounts"), "Name", "Destination");
        assert_eq!(
            targets.get("ofxh-abc").map(String::as_str),
            Some("/ofx-0123456789abcdef0123456789abcdef")
        );
        assert_eq!(
            targets.get("tenant-data").map(String::as_str),
            Some("/data")
        );
        assert_eq!(targets.len(), 2);
    }
}
