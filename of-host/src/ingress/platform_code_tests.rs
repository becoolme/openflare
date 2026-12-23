use super::*;
use crate::logs::PlatformCode as C;

#[test]
fn platform_log_code_is_the_documented_error_code_not_the_metric_reason() {
    // Metric label stays `timeout`; the log code is `upstream_timeout`.
    assert_eq!(
        IngressError::UpstreamTimeout.metric_reason(),
        Some("timeout")
    );
    let e = IngressError::UpstreamTimeout;
    assert_eq!(e.platform_code(), Some(C::UpstreamTimeout));
    assert_eq!(e.platform_code().unwrap().as_str(), e.to_string());
    assert_eq!(e.status_and_detail().0, StatusCode::GATEWAY_TIMEOUT);
}

#[test]
fn worker_attributable_errors_have_codes_matching_the_wire_code() {
    for e in [
        IngressError::UpstreamConnect,
        IngressError::UpstreamError,
        IngressError::WorkerUnavailable,
        IngressError::CircuitOpen,
        IngressError::Internal,
    ] {
        let c = e.platform_code().expect("has code");
        assert_eq!(c.as_str(), e.to_string());
        assert!(C::ALL.contains(&c));
    }
    assert_eq!(
        IngressError::TenantUnavailable("x").platform_code(),
        Some(C::TenantUnavailable)
    );
    for e in [
        IngressError::BadHost,
        IngressError::UnknownHost,
        IngressError::PayloadTooLarge,
    ] {
        assert_eq!(e.platform_code(), None);
    }
}
