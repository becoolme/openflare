//! `[[mtls_certificates]]` normalization and projection.
//!
//! Split out of `project_cfg.rs` to keep that file inside its file-size
//! budget. Key material never appears here: the wrangler entry carries the
//! binding name and the server-minted certificate id only.

use crate::project_cfg::{req_str, table_list, unsupported, ProjectConfigError};
use crate::LocalError;
use serde_json::{Map, Value};
use snapshot_protocol::compute_desired::{
    BindingDesired, BindingPermissions, MtlsCertificateBinding,
};
use std::collections::BTreeMap;

/// `[[mtls_certificates]] binding = "MTLS", certificate_id = "<26 alnum>"`
/// into the normalized binding list. Key material never in toml
/// (`secrets/mtls-certificates.json` in standalone; the render-inputs
/// channel in the platform).
pub(crate) fn normalize(
    value: &Value,
    bindings: &mut Vec<Value>,
) -> Result<(), ProjectConfigError> {
    for (i, e) in table_list(value, "mtls_certificates")?.iter().enumerate() {
        for k in e.keys() {
            match k.as_str() {
                "binding" | "certificate_id" => {}
                _ => {
                    return Err(unsupported(&format!("mtls_certificates[{i}].{k}"), None));
                }
            }
        }
        let mut b = Map::new();
        b.insert("type".into(), Value::from("mtlsCertificate"));
        b.insert(
            "name".into(),
            Value::from(req_str(
                e.get("binding").unwrap_or(&Value::Null),
                &format!("mtls_certificates[{i}].binding"),
            )?),
        );
        b.insert(
            "certificateId".into(),
            Value::from(req_str(
                e.get("certificate_id").unwrap_or(&Value::Null),
                &format!("mtls_certificates[{i}].certificate_id"),
            )?),
        );
        bindings.push(Value::Object(b));
    }
    Ok(())
}

/// Normalized `{type: "mtlsCertificate", name, certificateId}` into the
/// `[bindings] mtlsCertificates` wire table. `certificateId` is the
/// server-minted (platform) or operator-minted (standalone) certificate
/// reference — material lives in mtls-certificates.json, never in the
/// bundle.
pub(crate) fn project(name: &str, b: &Value, out: &mut Map<String, Value>) {
    let id = b
        .get("certificateId")
        .and_then(|i| i.as_str())
        .unwrap_or_default();
    out.insert(name.into(), Value::from(id));
}

/// Standalone has no control-plane revision source: the fence is the
/// constant 1, and hand-written credential files omit `revision`
/// (unfenced hot reload — see docs/bindings/mtls-certificates.md).
/// Platform deploys override the revision plane-side.
pub(crate) fn pack_bindings(
    declared: &BTreeMap<String, String>,
    read_write: &BindingPermissions,
) -> Result<Vec<BindingDesired>, LocalError> {
    let mut out = Vec::with_capacity(declared.len());
    for (binding, certificate_id) in declared {
        if certificate_id.len() != 26
            || !certificate_id
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        {
            return Err(LocalError::Worker(
                "mtls certificate_id must be 26 lowercase alphanumeric characters",
            ));
        }
        out.push(BindingDesired::MtlsCertificate(MtlsCertificateBinding {
            name: binding.clone(),
            certificate_id: certificate_id.clone(),
            certificate_revision: 1,
            permissions: read_write.clone(),
        }));
    }
    Ok(out)
}
