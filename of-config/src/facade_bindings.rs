//! Facade service-binding emission: the canonical props envelope every
//! tenant-facing facade binding shares (`bindingId`, resource id,
//! permissions, generation, version pin). Split out of `capnp.rs` to keep
//! the render file inside its file-size budget.

use crate::canonical::canonical_bytes;
use crate::capnp::{ServiceEndpoint, TenantRenderInput};
use crate::escape::capnp_text;
use crate::ConfigError;
use serde_json::json;
use snapshot_protocol::compute_desired::WorkerDesired;

/// Emit `(name = <b>, service = (name = <facade>, entrypoint = <ep>,
/// props = (json = "<canonical json>"))` — the facade ctx.props contract per
/// `third_party/open-compute` `bindings/protocol.d.ts`
/// (`ResourceBindingProps`), with of mappings documented in
/// `doc/platform/workers-runtime-config.md`.
pub(crate) fn emit_facade_binding(
    out: &mut String,
    binding_name: &str,
    facade: &ServiceEndpoint,
    resource_id: &str,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
    permissions: &snapshot_protocol::compute_desired::BindingPermissions,
    props_binding_name: &str,
) -> Result<(), ConfigError> {
    emit_facade_binding_as(
        out,
        "service",
        binding_name,
        facade,
        resource_id,
        worker,
        input,
        permissions,
        props_binding_name,
    )
}

/// Native workerd `r2Bucket` binding to the R2 facade. `Worker.Binding.r2Bucket`
/// is a `ServiceDesignator`, so the facade/props contract is identical to
/// [`emit_facade_binding`]; the difference is the tenant-facing surface.
/// workerd supplies the real `R2Bucket` class (R2ObjectBody results,
/// httpMetadata/customMetadata option parsing, `delete(key | keys[])`) and
/// speaks its native R2 wire to the facade's `fetch()`, which the vendored
/// native adapter serves. A plain `service` binding would instead expose the
/// raw `R2Transport` RPC methods to the tenant: string bodies are rejected
/// (stream-only), `get` returns `{meta, body}` without `text()`, and
/// `delete("k")` posts `{keys: "k"}` which the provider rejects.
pub(crate) fn emit_r2_bucket_binding(
    out: &mut String,
    binding_name: &str,
    facade: &ServiceEndpoint,
    resource_id: &str,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
    permissions: &snapshot_protocol::compute_desired::BindingPermissions,
    props_binding_name: &str,
) -> Result<(), ConfigError> {
    emit_facade_binding_as(
        out,
        "r2Bucket",
        binding_name,
        facade,
        resource_id,
        worker,
        input,
        permissions,
        props_binding_name,
    )
}

fn emit_facade_binding_as(
    out: &mut String,
    binding_field: &str,
    binding_name: &str,
    facade: &ServiceEndpoint,
    resource_id: &str,
    worker: &WorkerDesired,
    input: &TenantRenderInput<'_>,
    permissions: &snapshot_protocol::compute_desired::BindingPermissions,
    props_binding_name: &str,
) -> Result<(), ConfigError> {
    let props = String::from_utf8(canonical_bytes(&json!({
        // Wire format `<workerId>~<bindingName>` — matches
        // of-provider::identity::parse_binding_id (single path segment).
        // Authorization always names the *declared* binding, even when
        // the env key is a fixed router constant (T31f/F1).
        "bindingId": format!("{}~{}", worker.worker_id, props_binding_name),
        "descriptorSha256": worker.active_version.artifact_digest,
        "instanceId": input.tenant.tenant_id,
        "namespaceResourceId": resource_id,
        "permissions": {"read": permissions.read, "write": permissions.write},
        "resourceSpecGeneration": input.revision,
        "versionId": worker.active_version.version_id,
        "workerId": worker.worker_id,
    })))
    .expect("canonical props are utf8");
    out.push_str(&format!(
        "        (name = {}, {} = (name = {}, entrypoint = {}, props = (json = {}))),\n",
        capnp_text(binding_name),
        binding_field,
        capnp_text(&facade.service),
        capnp_text(&facade.entrypoint),
        capnp_text(&props),
    ));
    Ok(())
}
