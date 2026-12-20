//! Human-facing HTML for ingress-generated errors.
//!
//! Only errors the platform itself produces (`IngressError`) are rendered
//! here; anything a worker returns is proxied untouched. The page carries
//! the stable error code, a plain-language cause and one next step —
//! never stack traces, worker names or internal addresses.

use axum::http::{header, HeaderMap};
use std::sync::atomic::{AtomicU64, Ordering};

/// True when the client prefers an HTML document over JSON: the `Accept`
/// header lists `text/html` and does not rank `application/json` first.
/// A missing header or `*/*` keeps the JSON body (API clients, curl).
pub fn wants_html(headers: &HeaderMap) -> bool {
    let Some(accept) = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    for part in accept.split(',') {
        let mime = part
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if mime == "text/html" || mime == "application/xhtml+xml" {
            return true;
        }
        if mime == "application/json" {
            return false;
        }
    }
    false
}

/// Opaque per-response identifier shown to visitors so an owner can find
/// the matching log line. Not a secret; unique enough within one host.
pub fn new_request_id() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let mixed = nanos ^ n.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    format!("of_{:012x}", mixed & 0xFFFF_FFFF_FFFF)
}

struct Copy {
    title: &'static str,
    cause: &'static str,
    next: &'static str,
}

fn copy_for(code: &str) -> Copy {
    match code {
        "unknown_host" => Copy {
            title: "Nothing is hosted at this address.",
            cause: "This domain reaches OpenFlare, but no site is attached to it yet. If you typed the address by hand, check the spelling.",
            next: "Owner? Attach this domain to a worker in the console, then verify it.",
        },
        "bad_host" => Copy {
            title: "This address is not valid.",
            cause: "The request carried a malformed host name.",
            next: "Check the address and try again.",
        },
        "dev_browser_forbidden" => Copy {
            title: "This browser request was blocked.",
            cause: "The local development server could not verify that the request started locally.",
            next: "Open the development address directly, or use a loopback origin for local requests.",
        },
        "host_starting" | "worker_unavailable" | "tenant_unavailable"
        | "tenant_wake_timeout" | "tenant_wake_failed" | "wake_capacity"
        | "tenant_circuit_open" => Copy {
            title: "The site is starting up.",
            cause: "No instance was ready to answer this request. This usually clears within seconds.",
            next: "Reload in a moment.",
        },
        "ws_capacity" => Copy {
            title: "The site is at capacity.",
            cause: "Too many live connections are open right now.",
            next: "Try again shortly.",
        },
        "preview_forbidden" => Copy {
            title: "This preview link is not valid.",
            cause: "The preview token is missing, expired or incorrect.",
            next: "Ask the sender for a fresh preview link.",
        },
        "payload_too_large" => Copy {
            title: "The request is too large.",
            cause: "The body exceeds the size this site accepts.",
            next: "Send a smaller request.",
        },
        "upstream_timeout" => Copy {
            title: "The site took too long to answer.",
            cause: "The worker did not respond in time.",
            next: "Try again. Owners can check the worker's logs with the request ID.",
        },
        "upstream_connect" | "upstream_error" => Copy {
            title: "OpenFlare could not reach the site.",
            cause: "The runtime behind this address did not answer correctly.",
            next: "Try again. Operators can check service health.",
        },
        _ => Copy {
            title: "Something went wrong on our side.",
            cause: "OpenFlare hit an internal error while handling this request.",
            next: "Try again. Operators can find the details with the request ID.",
        },
    }
}

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Render the error document. `host` is untrusted client input and is
/// escaped; it is shown only when present.
pub fn render(
    status: u16,
    code: &str,
    host: Option<&str>,
    request_id: &str,
    now_utc: &str,
) -> String {
    let c = copy_for(code);
    let host_row = match host {
        Some(h) if !h.is_empty() => format!(
            "<div><span>Host</span><b>{}</b></div>",
            esc(&h.chars().take(255).collect::<String>())
        ),
        _ => String::new(),
    };
    format!(
        r##"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex">
<title>{status} · {title}</title>
<style>
:root{{--bg:#FAFAF8;--ink:#0E0E10;--muted:#5A5A60;--line:#E3E3DE;--panel:#fff;--accent:#F6501E;--accent-text:#C2380B}}
@media(prefers-color-scheme:dark){{:root{{--bg:#0E0E10;--ink:#FAFAF8;--muted:#A3A3A8;--line:#2A2A2E;--panel:#151518;--accent:#FF7A45;--accent-text:#FF7A45}}}}
*{{box-sizing:border-box}}
body{{margin:0;min-height:100vh;display:flex;flex-direction:column;background:var(--bg);color:var(--ink);font:16px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}}
header{{display:flex;align-items:center;gap:10px;padding:24px clamp(20px,5vw,56px);font-weight:600;font-size:20px;letter-spacing:-.04em}}
main{{flex:1;display:flex;flex-direction:column;justify-content:center;gap:24px;padding:16px clamp(20px,5vw,56px) 48px;max-width:760px}}
.tag{{display:flex;align-items:center;gap:12px;font:500 14px ui-monospace,SFMono-Regular,Menlo,monospace}}
.tag i{{font-style:normal;padding:4px 10px;border:1.5px solid var(--ink);border-radius:7px}}
.tag em{{font-style:normal;color:var(--accent-text)}}
h1{{margin:0;font-size:clamp(34px,6vw,60px);line-height:1.04;letter-spacing:-.04em;font-weight:600}}
p{{margin:0;color:var(--muted);font-size:clamp(16px,2vw,19px);max-width:34em}}
.next{{padding:18px 22px;background:var(--panel);border:1px solid var(--line);border-radius:14px;font-size:15px}}
a.btn{{display:inline-flex;align-items:center;justify-content:center;min-height:46px;padding:0 22px;border-radius:10px;background:var(--ink);color:var(--bg);font-weight:500;text-decoration:none;width:fit-content}}
footer{{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:16px 28px;padding:20px clamp(20px,5vw,56px) 28px;border-top:1px solid var(--line)}}
footer span{{display:block;font-size:12px;letter-spacing:.08em;text-transform:uppercase;color:var(--muted)}}
footer b{{font:500 13px ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-all}}
</style></head><body>
<header><svg width="30" height="30" viewBox="0 0 64 64" aria-hidden="true"><path d="M44.62 17.98A22 22 0 1 1 19.38 17.98" fill="none" stroke="currentColor" stroke-width="7" stroke-linecap="round"/><path d="M34 4C35.5 15 43 22 43 36A11 11 0 0 1 21 36C21 27.5 25.5 22 28 16C29 20.5 30.6 22.6 32 23.6C32.4 17 33 10.5 34 4Z" fill="var(--accent)"/></svg>OpenFlare</header>
<main>
<div class="tag"><i>{status}</i><em>{code}</em></div>
<h1>{title}</h1>
<p>{cause}</p>
<a class="btn" href="">Reload page</a>
<div class="next">{next}</div>
</main>
<footer>{host_row}<div><span>Request ID</span><b>{rid}</b></div><div><span>Time (UTC)</span><b>{now}</b></div><div><span>Code</span><b>{code}</b></div></footer>
</body></html>
"##,
        status = status,
        code = esc(code),
        title = esc(c.title),
        cause = esc(c.cause),
        next = esc(c.next),
        host_row = host_row,
        rid = esc(request_id),
        now = esc(now_utc),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn h(accept: &str) -> HeaderMap {
        let mut m = HeaderMap::new();
        m.insert(header::ACCEPT, HeaderValue::from_str(accept).unwrap());
        m
    }

    #[test]
    fn negotiation_prefers_json_for_api_clients() {
        assert!(!wants_html(&HeaderMap::new()));
        assert!(!wants_html(&h("*/*")));
        assert!(!wants_html(&h("application/json")));
        assert!(!wants_html(&h("application/json, text/html")));
        assert!(wants_html(&h("text/html,application/xhtml+xml,*/*;q=0.8")));
        assert!(wants_html(&h("text/html")));
    }

    #[test]
    fn host_is_escaped_and_internals_absent() {
        let out = render(
            404,
            "unknown_host",
            Some("<script>x</script>"),
            "of_1",
            "now",
        );
        assert!(!out.contains("<script>x"));
        assert!(out.contains("&lt;script&gt;"));
        assert!(out.contains("unknown_host"));
        assert!(out.contains("of_1"));
    }

    #[test]
    fn every_known_code_has_distinct_or_fallback_copy() {
        for code in [
            "unknown_host",
            "bad_host",
            "dev_browser_forbidden",
            "host_starting",
            "worker_unavailable",
            "tenant_unavailable",
            "tenant_wake_timeout",
            "tenant_circuit_open",
            "ws_capacity",
            "preview_forbidden",
            "payload_too_large",
            "upstream_timeout",
            "upstream_connect",
            "internal",
        ] {
            let out = render(503, code, None, "of_x", "t");
            assert!(out.contains("<h1>"), "{code}");
        }
    }

    #[test]
    fn request_ids_differ() {
        assert_ne!(new_request_id(), new_request_id());
    }
}
