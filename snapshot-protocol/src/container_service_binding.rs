//! `{"type":"containerService"}` binding schema.
//!
//! Split out of `compute_desired.rs` to keep that file inside its
//! file-size budget; target/network validation stays in
//! [`crate::compute_desired::ComputeDesired::validate`], which needs the
//! tenant scope.

use serde::{Deserialize, Serialize};

/// `{"type":"containerService"}` — see
/// [`crate::compute_desired::BindingDesired::ContainerService`].
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContainerServiceBinding {
    /// Binding name (`env.<name>`), JS identifier.
    pub name: String,
    /// Target standalone container; same tenant AND same `networkId`.
    pub container_id: String,
    /// Target port name; absent = the container's first http port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_name: Option<String>,
}
