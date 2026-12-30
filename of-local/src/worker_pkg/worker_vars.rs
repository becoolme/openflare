//! `[vars]` handling shared by deploy, dry-run and artifact builds.
//!
//! `vars` keeps every value as text (a non-string value as its JSON
//! encoding); `json_vars` holds the typed value of each non-string one.

use super::{LocalError, WorkerToml};
use sha2::Digest;
use snapshot_protocol::compute_desired::{
    BindingDesired, JsonBinding, VarBinding, MAX_JSON_BINDING_BYTES,
};
use std::collections::BTreeMap;

/// Bindings for one deploy plus its `varRef -> value` table.
type VarBindings = (Vec<BindingDesired>, BTreeMap<String, String>);

impl WorkerToml {
    /// Apply `--var` / `.dev.vars` values. They are always strings, so an
    /// override also drops the typed value it replaces.
    pub(crate) fn apply_var_overrides(&mut self, overrides: &BTreeMap<String, String>) {
        for (key, value) in overrides {
            self.json_vars.remove(key);
            self.vars.insert(key.clone(), value.clone());
        }
    }

    /// Strings become `var` bindings (values live in `vars.json`);
    /// non-strings become inline `json` bindings, so the Worker sees the
    /// typed value, as on Cloudflare.
    pub(super) fn var_bindings(&self, worker: &str) -> Result<VarBindings, LocalError> {
        // An upload supplies both maps; a typed value without its text form
        // would otherwise be dropped silently.
        if self
            .json_vars
            .keys()
            .any(|key| !self.vars.contains_key(key))
        {
            return Err(LocalError::Worker("jsonVars"));
        }
        let text: BTreeMap<&String, &String> = self
            .vars
            .iter()
            .filter(|(key, _)| !self.json_vars.contains_key(*key))
            .collect();
        // F2: var values are version-scoped — the ref embeds a content hash
        // of this deploy's text vars so vars.json can hold every version's
        // entries as a disjoint union (rollback resolves the old version's
        // refs; a var-only edit still yields a new ref set).
        let canonical = serde_json::to_vec(&text).unwrap_or_default();
        let hash = hex::encode(sha2::Sha256::digest(&canonical));
        let mut bindings = Vec::with_capacity(self.vars.len());
        let mut values = BTreeMap::new();
        for (name, value) in &self.vars {
            if let Some(typed) = self.json_vars.get(name) {
                let value = typed.to_string();
                if value.len() > MAX_JSON_BINDING_BYTES {
                    return Err(LocalError::WorkerOwned(format!(
                        "vars.{name} is larger than {MAX_JSON_BINDING_BYTES} bytes as JSON; \
                         pass it as a string and parse it in the Worker"
                    )));
                }
                bindings.push(BindingDesired::Json(JsonBinding {
                    name: name.clone(),
                    value,
                }));
                continue;
            }
            let var_ref = format!("var:{worker}:{}:{name}", &hash[..8]);
            values.insert(var_ref.clone(), value.clone());
            bindings.push(BindingDesired::Var(VarBinding {
                name: name.clone(),
                var_ref,
            }));
        }
        Ok((bindings, values))
    }
}
