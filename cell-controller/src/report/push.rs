//! Report delivery to the control plane, with the fallback for planes that
//! predate `host.cpuCount`.

use super::{
    drain_response_body, CellReport, HttpReportIo, MAX_PUSH_DRAIN_BYTES, MAX_REPORT_BYTES,
};

impl HttpReportIo {
    pub(super) async fn push_report(&self, report: &CellReport) -> Result<(), String> {
        let mut status = self.post_report(report).await?;
        // A control plane older than `host.cpuCount` rejects the whole report
        // for the unknown key. Losing the optional CPU count is better than
        // replaying a report it can never accept, so drop it and retry once.
        if status == reqwest::StatusCode::BAD_REQUEST {
            if let Some(legacy) = without_cpu_count(report) {
                status = self.post_report(&legacy).await?;
            }
        }
        if !status.is_success() {
            return Err(format!("report push status {status}"));
        }
        Ok(())
    }

    /// One POST of the report; the response status, whatever it is.
    async fn post_report(&self, report: &CellReport) -> Result<reqwest::StatusCode, String> {
        let url = format!(
            "{}/api/internal/clusters/{}/of/metrics",
            self.control_plane_url, self.cell_id
        );
        let bytes = serde_json::to_vec(report).map_err(|e| format!("encode: {e}"))?;
        if bytes.len() > MAX_REPORT_BYTES {
            return Err("report too large".into());
        }
        let resp = tokio::time::timeout(
            self.timeout,
            self.http
                .post(&url)
                .header("authorization", format!("Bearer {}", self.token.token()))
                .header("content-type", "application/json")
                .body(bytes)
                .send(),
        )
        .await
        .map_err(|_| "report push timeout".to_string())?
        .map_err(|e| format!("report push transport: {e}"))?;
        let status = resp.status();
        // Drain a bounded slice of the body so the connection can be
        // reused; the body is diagnostic only, so a huge chunked error
        // body must not be buffered whole before the cap stops the drain.
        drain_response_body(resp, MAX_PUSH_DRAIN_BYTES).await;
        Ok(status)
    }
}

/// The same report without `host.cpuCount`; `None` when it carries none.
fn without_cpu_count(report: &CellReport) -> Option<CellReport> {
    report.host.as_ref()?.cpu_count?;
    let mut legacy = report.clone();
    legacy.host.as_mut()?.cpu_count = None;
    Some(legacy)
}

#[cfg(test)]
mod tests {
    use super::super::ReportIo;
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    /// Pushes a report to a plane answering `reply(has_cpu_count)`; returns the
    /// push result and whether each received report carried `host.cpuCount`.
    async fn push_with_cpu_count(
        cpu_count: Option<u32>,
        reply: fn(bool) -> axum::http::StatusCode,
    ) -> (Result<(), String>, Vec<bool>) {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        let app = axum::Router::new().route(
            "/api/internal/clusters/cell-001/of/metrics",
            axum::routing::post(move |axum::Json(v): axum::Json<serde_json::Value>| {
                let has = v["host"].get("cpuCount").is_some();
                assert_eq!(v["host"]["memTotalBytes"], 1024);
                log.lock().unwrap().push(has);
                async move { reply(has) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let io =
            HttpReportIo::new(&[], &base, "cell-001", "t", None, Duration::from_secs(5)).unwrap();
        let mut report: CellReport =
            serde_json::from_str(include_str!("../../../fixtures/of-wire/cell-report.json"))
                .unwrap();
        report.host = Some(crate::host_metrics::HostReport {
            node: "n".into(),
            sampled_at_ms: 1,
            cpu_usage_ratio: None,
            cpu_count,
            mem_total_bytes: Some(1024),
            mem_available_bytes: None,
            load1: None,
            disks: vec![],
        });
        let result = io.push(&report).await;
        let seen = seen.lock().unwrap().clone();
        (result, seen)
    }

    #[tokio::test]
    async fn push_drops_cpu_count_only_for_a_plane_that_rejects_it() {
        use axum::http::StatusCode;
        let older = |has| {
            if has {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::OK
            }
        };
        let (result, seen) = push_with_cpu_count(Some(4), older).await;
        assert_eq!((result, seen), (Ok(()), vec![true, false]));

        let (result, seen) = push_with_cpu_count(Some(4), |_| StatusCode::OK).await;
        assert_eq!((result, seen), (Ok(()), vec![true]));

        // Still refused without it: one retry, then the error surfaces.
        let (result, seen) = push_with_cpu_count(Some(4), |_| StatusCode::BAD_REQUEST).await;
        assert!(result.is_err());
        assert_eq!(seen, vec![true, false]);

        // Nothing to drop, or not a validation failure: no retry.
        let (result, seen) = push_with_cpu_count(None, |_| StatusCode::BAD_REQUEST).await;
        assert!(result.is_err());
        assert_eq!(seen, vec![false]);
        let (result, seen) =
            push_with_cpu_count(Some(4), |_| StatusCode::SERVICE_UNAVAILABLE).await;
        assert!(result.is_err());
        assert_eq!(seen, vec![true]);
    }
}
