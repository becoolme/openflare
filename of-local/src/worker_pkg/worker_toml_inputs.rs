//! Client-side accessors on [`WorkerToml`] for control-plane deploy
//! inputs that stay out of the signed wire `meta`.

use super::WorkerToml;

impl WorkerToml {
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
