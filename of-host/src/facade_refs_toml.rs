//! Serde mirror of `of_config::FacadeRefs` for the host config file.
//! Split out of `config.rs` to keep the config file inside its file-size
//! budget.

use crate::config::ServiceEndpointToml;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct FacadeRefsToml {
    kv: ServiceEndpointToml,
    r2: ServiceEndpointToml,
    assets: ServiceEndpointToml,
    pg: ServiceEndpointToml,
    d1: ServiceEndpointToml,
    queue: ServiceEndpointToml,
    k2: ServiceEndpointToml,
    ratelimit: ServiceEndpointToml,
    email: ServiceEndpointToml,
    images: ServiceEndpointToml,
    vectorize: ServiceEndpointToml,
    browser: ServiceEndpointToml,
    ai: ServiceEndpointToml,
    mtls: ServiceEndpointToml,
}

impl From<FacadeRefsToml> for of_config::FacadeRefs {
    fn from(v: FacadeRefsToml) -> Self {
        Self {
            kv: v.kv.into(),
            r2: v.r2.into(),
            assets: v.assets.into(),
            pg: v.pg.into(),
            d1: v.d1.into(),
            queue: v.queue.into(),
            k2: v.k2.into(),
            ratelimit: v.ratelimit.into(),
            email: v.email.into(),
            images: v.images.into(),
            vectorize: v.vectorize.into(),
            browser: v.browser.into(),
            ai: v.ai.into(),
            mtls: v.mtls.into(),
        }
    }
}
