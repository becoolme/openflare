//! Durable Object classes a generation launches without.
//!
//! When of-host cannot place one DO class (its lease is held
//! elsewhere, its local data failed the check, its restore ran out of
//! time), the rest of the tenant can still launch. The class is left
//! out of its worker's `durableObjectNamespaces`, so workerd never
//! opens its storage dir, and every binding that targets it renders as
//! a `wrapped` binding over [`MODULE_NAME`]: the namespace API still
//! hands out ids and stubs, and every call on a stub rejects with a
//! retryable `do_class_unavailable` error.
//!
//! Only user DO classes qualify. A workflow Engine namespace is
//! wired into its engine service and wfops facade, so any key that is
//! not a declared user class fails the render closed.

use std::collections::BTreeSet;

use snapshot_protocol::compute_desired::TenantDesired;

use crate::error::ConfigError;
use crate::escape::capnp_text;

/// `Extension.Module.name` of the stand-in namespace module. It must
/// be extension-internal: workerd resolves `wrapped` bindings only to
/// internal modules, so tenant code can neither import nor shadow it.
pub const MODULE_NAME: &str = "openflare:do-unavailable";

/// Source of the stand-in namespace module.
pub const MODULE_JS: &str = include_str!("../system-workers/do-unavailable/binding.js");

/// Every key must name a user DO class declared in `tenant`. Anything
/// else is refused: a workflow Engine key would still be opened through
/// its engine service, and an unknown key means the caller computed the
/// set from a different desired state.
pub(crate) fn validate(
    tenant: &TenantDesired,
    unavailable: &BTreeSet<String>,
) -> Result<(), ConfigError> {
    for key in unavailable {
        let user_class = tenant.workers.iter().any(|w| {
            w.durable_object_classes
                .iter()
                .any(|c| &c.unique_key == key)
        });
        if !user_class {
            return Err(ConfigError::ServiceReference("unavailableDoClasses"));
        }
    }
    Ok(())
}

/// The unique key of `class_name` declared by `declaring_worker` when
/// that class is left out of this render.
pub(crate) fn unavailable_key<'a>(
    tenant: &'a TenantDesired,
    unavailable: &BTreeSet<String>,
    declaring_worker: &str,
    class_name: &str,
) -> Option<&'a str> {
    if unavailable.is_empty() {
        return None;
    }
    tenant
        .workers
        .iter()
        .filter(|w| w.worker_id == declaring_worker)
        .flat_map(|w| w.durable_object_classes.iter())
        .find(|c| c.class_name == class_name && unavailable.contains(&c.unique_key))
        .map(|c| c.unique_key.as_str())
}

/// The `bindings` entry that stands in for a DO namespace binding.
/// `unique_key` is the class's namespace key: the stand-in derives the
/// same deterministic ids the real namespace would.
pub fn binding_entry(name: &str, class_name: &str, unique_key: &str) -> String {
    format!(
        "        (name = {}, wrapped = (moduleName = {}, innerBindings = [\n            (name = \"className\", text = {}),\n            (name = \"uniqueKey\", text = {}),\n        ])),\n",
        capnp_text(name),
        capnp_text(MODULE_NAME),
        capnp_text(class_name),
        capnp_text(unique_key),
    )
}

/// The `extensions` module entry for the stand-in namespace module.
pub fn extension_module() -> String {
    format!(
        "    (name = {}, internal = true, esModule = {}),\n",
        capnp_text(MODULE_NAME),
        capnp_text(MODULE_JS),
    )
}
