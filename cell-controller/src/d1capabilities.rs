//! Signed discovery of the local of-sql D1 takeover capability.
//!
//! The desired-state ACK must not claim `TAKEOVER` merely because `[d1sql]`
//! exists: during a rollout the endpoint can still be a pre-takeover of-sql.
//! This client probes the generation's signed internal route and relays only
//! the opaque persistence-store fingerprint that of-sql computes for itself.

use crate::controller::CellController;
use crate::d1config::validate_d1sql_config;
use crate::d1ops::{read_body_capped, CappedBody, D1SqlConfig};
use serde::Deserialize;
use std::time::Duration;

const CAPABILITIES_PATH: &str = "/internal/d1/capabilities";
const MAX_RESPONSE_BYTES: usize = 4 * 1024;
const PROBE_TIMEOUT_CAP: Duration = Duration::from_secs(1);

/// Capabilities reported by the signed of-sql internal API.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct D1EndpointCapabilities {
    /// The endpoint generation serves writer takeover and has a D1 persister.
    pub takeover: bool,
    /// sha256 hex fingerprint of the shared S3 persistence location.
    pub store: Option<String>,
}

/// Bounded signed probe for `/internal/d1/capabilities`.
pub struct D1CapabilityProbe {
    http: reqwest::Client,
    endpoint: String,
    signer: std::sync::Arc<of_provider::d1::SqlAuthSigner>,
    timeout: Duration,
}

impl D1CapabilityProbe {
    pub fn new(config: &D1SqlConfig) -> Result<Self, String> {
        // The op executor is one shared construction for every D1 op kind.
        // If any `[d1sql]` data-plane section would make that executor fail,
        // this cell cannot run TAKEOVER even though the probe itself uses only
        // the local writer endpoint.
        let (endpoint, _) = validate_d1sql_config(config)?;
        let secret = of_securefs::load_service_secret(
            std::path::Path::new(&config.auth_secret_file),
            of_securefs::SecretPurpose::ServiceHmac,
        )
        .map_err(|e| format!("d1sql.auth_secret_file unusable: {e}"))?
        .into_bytes();
        // The probe runs before reconcile, so the data-plane request timeout
        // (an op execution tuning) must be capped tightly for this cheap read.
        let timeout = Duration::from_secs(config.timeout_secs.max(1)).min(PROBE_TIMEOUT_CAP);
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout.min(Duration::from_secs(2)))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("d1sql http client: {e}"))?;
        Ok(Self {
            http,
            endpoint,
            signer: std::sync::Arc::new(of_provider::d1::SqlAuthSigner::new(secret)),
            timeout,
        })
    }

    /// Probe the endpoint once. Every failure is fail-closed for the caller;
    /// the error text deliberately does not include response body content.
    pub async fn probe(&self) -> Result<D1EndpointCapabilities, String> {
        let auth = self.signer.sign("GET", CAPABILITIES_PATH, b"", 0, 0);
        let resp = tokio::time::timeout(
            self.timeout,
            self.http
                .get(format!("{}{CAPABILITIES_PATH}", self.endpoint))
                .header(of_provider::d1::SQL_AUTH_HEADER, auth)
                .header(of_provider::d1::SQL_EPOCH_HEADER, "0")
                .header(of_provider::d1::SQL_SEQ_HEADER, "0")
                .send(),
        )
        .await
        .map_err(|_| "request timeout".to_string())?
        .map_err(|e| format!("transport: {e}"))?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err("capability route missing (pre-takeover of-sql generation)".into());
        }
        if !status.is_success() {
            return Err(format!("of-sql capability status {status}"));
        }
        // `send()` completes at response headers; bound the body read as well
        // so a stalled peer cannot freeze the reconcile loop indefinitely.
        let body = tokio::time::timeout(self.timeout, read_body_capped(resp, MAX_RESPONSE_BYTES))
            .await
            .map_err(|_| "response body timeout".to_string())?;
        let bytes = match body? {
            CappedBody::Complete(bytes) => bytes,
            CappedBody::Oversized { .. } => {
                return Err("of-sql capability response too large".into())
            }
        };
        parse_capabilities(&bytes)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireCapabilities {
    d1_takeover: bool,
    #[serde(default)]
    d1_store: Option<String>,
}

fn valid_store_fingerprint(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn parse_capabilities(bytes: &[u8]) -> Result<D1EndpointCapabilities, String> {
    let wire: WireCapabilities = serde_json::from_slice(bytes)
        .map_err(|_| "of-sql capability non-JSON or wrong shape".to_string())?;
    if let Some(store) = &wire.d1_store {
        if !valid_store_fingerprint(store) {
            return Err("of-sql capability invalid d1Store fingerprint".into());
        }
    }
    Ok(D1EndpointCapabilities {
        takeover: wire.d1_takeover,
        store: wire.d1_store,
    })
}

/// Periodic refresh driver owned by the production reconcile loop. Probe
/// failures retract both fields (fail closed) and are logged once per failure
/// streak rather than once per reconcile tick.
pub struct D1CapabilityRefresher {
    probe: Option<D1CapabilityProbe>,
    failure_reported: bool,
}

impl D1CapabilityRefresher {
    pub fn new(config: Option<&D1SqlConfig>) -> Self {
        let probe = config.and_then(|cfg| match D1CapabilityProbe::new(cfg) {
            Ok(probe) => Some(probe),
            Err(e) => {
                tracing::error!(%e, "d1 capability probe init failed - takeover capability off");
                None
            }
        });
        Self {
            probe,
            failure_reported: false,
        }
    }

    pub async fn refresh(&mut self, controller: &mut CellController) {
        let Some(probe) = &self.probe else {
            return;
        };
        match probe.probe().await {
            Ok(capabilities) => {
                if self.failure_reported {
                    tracing::info!("d1 capability probe recovered");
                    self.failure_reported = false;
                }
                controller.set_d1_capabilities(capabilities.takeover, capabilities.store);
            }
            Err(e) => {
                controller.set_d1_capabilities(false, None);
                if !self.failure_reported {
                    tracing::warn!(%e, "d1 capability probe failed - takeover capability off");
                    self.failure_reported = true;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_capabilities, valid_store_fingerprint};

    #[test]
    fn capability_body_validation_is_fail_closed() {
        let store = "ab".repeat(32);
        let parsed = parse_capabilities(
            format!(r#"{{"d1Takeover":true,"d1Store":"{store}","future":1}}"#).as_bytes(),
        )
        .unwrap();
        assert!(parsed.takeover);
        assert_eq!(parsed.store.as_deref(), Some(store.as_str()));

        for bad in [
            r#"{"d1Takeover":true,"d1Store":"abc"}"#,
            r#"{"d1Takeover":true,"d1Store":"AB0123"}"#,
            r#"{"d1Takeover":"true"}"#,
            r#"{"d1Store":"ab"}"#,
        ] {
            assert!(parse_capabilities(bad.as_bytes()).is_err(), "{bad}");
        }
        assert!(valid_store_fingerprint(&store));
    }
}
