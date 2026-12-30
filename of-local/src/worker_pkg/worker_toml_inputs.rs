//! Client-side accessors on [`WorkerToml`] for control-plane deploy
//! inputs that stay out of the signed wire `meta`.

use super::{LocalError, WorkerToml};

impl WorkerToml {
    /// Reject keys that only wrangler normalization may fill, so a native
    /// `of.toml` cannot author them.
    pub(crate) fn check_native_source(&self) -> Result<(), LocalError> {
        if !self.route_hostnames.is_empty() || !self.custom_domains.is_empty() {
            return Err(LocalError::WorkerOwned(
                "[OF_CONFIG_UNSUPPORTED_FIELD] of.toml does not support routeHostnames/customDomains; use hostnames for control-plane-claimable hostnames or a wrangler config for route provenance".into(),
            ));
        }
        if !self.json_vars.is_empty() {
            return Err(LocalError::WorkerOwned(
                "[OF_CONFIG_UNSUPPORTED_FIELD] of.toml does not support jsonVars; use a wrangler config for vars that are not strings".into(),
            ));
        }
        Ok(())
    }

    /// Whether the project config set wrangler `keep_vars = true`.
    pub fn keep_vars_enabled(&self) -> bool {
        self.keep_vars
    }

    /// Control-plane-only hostname provenance. Wrangler normalization keeps
    /// `hostnames` merged for standalone/remote-wire compatibility, so a
    /// route-derived name is conservatively treated as preclaimed unless a
    /// custom domain also claims it.
    pub fn control_plane_hostname_inputs(&self) -> (Vec<String>, Vec<String>, Vec<String>) {
        let routes: std::collections::BTreeSet<&str> =
            self.route_hostnames.iter().map(String::as_str).collect();
        let native = self
            .hostnames
            .iter()
            .filter(|hostname| !routes.contains(hostname.as_str()))
            .cloned()
            .collect();
        (
            native,
            self.route_hostnames.clone(),
            self.custom_domains.clone(),
        )
    }
}
