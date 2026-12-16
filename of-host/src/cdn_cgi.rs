//! `/cdn-cgi/image/<options>/<src>` request-path transforms (IMG1).
//!
//! Cloudflare reserves the `/cdn-cgi/` prefix on every proxied zone for
//! internal features; `image` runs the same transform vocabulary the
//! `env.IMAGES` binding exposes, fetched + resized at the edge. Here the
//! ingress intercepts the path BEFORE the tenant worker, mirrors CF's
//! flow: fetch the source through the tenant's own socket (same-origin
//! only — absolute URLs must name the request Host, so the endpoint can
//! never be turned into an SSRF oracle), then POST a multipart body to
//! the per-worker `facade-images` socket (`<workerId>-images.sock`,
//! emitted by capnp when the worker declares an `images` binding).
//!
//! Gating: a tenant without an `images` binding keeps `/cdn-cgi/` as an
//! ordinary worker path (conservative — CF intercepts always, but a
//! silent 4xx on tenants that never opted in would be a behavior fork).
//! Errors are rendered in CF's own shape: `ERROR <code>` text bodies.

use crate::endpoint::{UpstreamIo, WorkerEndpoint};
use crate::ingress::IngressError;
use crate::route::WorkerRoute;
use crate::supervisor::TenantRuntime;
use axum::body::Body;
use axum::body::Bytes;
use axum::http::{header, HeaderMap, Request, Response, StatusCode};
use futures_util::stream;
use http_body::Frame;
use http_body_util::{BodyExt, Full, Limited, StreamBody};
use std::sync::Arc;
use tokio::sync::Semaphore;

const PREFIX: &str = "/cdn-cgi/image/";
/// Per-input bound - mirrors the binding's 64MiB body cap.
const MAX_SRC_BYTES: usize = 64 * 1024 * 1024;
/// Aggregate byte budget for the source plus every overlay/font input.
/// Twice the per-input cap mirrors the facade's aggregate resident-frame
/// budget: one maximum-size source can still carry one maximum-size
/// overlay, while a source plus sixteen maximum-size draw inputs can
/// no longer be buffered by one transform.
const MAX_TRANSFORM_INPUT_BYTES: usize = MAX_SRC_BYTES * 2;
/// Host-wide bound on transforms holding buffered image inputs. Two
/// concurrent worst-case requests can therefore buffer at most twice
/// the aggregate input budget in this process. A request must hold its
/// tenant permit and this host permit before opening any socket, so the
/// buffered-input bound still applies.
const MAX_CONCURRENT_TRANSFORMS: usize = 2;
/// Per-tenant share of [`MAX_CONCURRENT_TRANSFORMS`] (#1127): one tenant
/// can never hold both host permits while its own source is stalled.
pub(crate) const MAX_CONCURRENT_TRANSFORMS_PER_TENANT: usize = 1;
static TRANSFORM_PERMITS: std::sync::LazyLock<Semaphore> =
    std::sync::LazyLock::new(|| Semaphore::new(MAX_CONCURRENT_TRANSFORMS));
const UPSTREAM_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
/// Combined budget for waiting on the per-tenant and host-wide transform
/// permits. Queueing past this is rejected with a fast 503 instead of
/// waiting out the full upstream timeout.
const TRANSFORM_PERMIT_WAIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);
/// Reserved `94xx` error code for `/cdn-cgi/image/` capacity rejections.
const ERROR_TRANSFORM_BUSY: u16 = 9491;

fn error_body(code: u32, status: StatusCode) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain")
        .body(Body::from(format!("ERROR {code}\n")))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

/// `Some(resp)` when the request is a `/cdn-cgi/image/` transform the
/// host owns; `None` falls through to the tenant worker untouched.
pub async fn maybe_handle(
    method: &axum::http::Method,
    path: &str,
    headers: &HeaderMap,
    host: &str,
    target: &WorkerRoute,
    runtime: &Arc<TenantRuntime>,
) -> Option<Result<Response<Body>, IngressError>> {
    if !target.images {
        return None;
    }
    let rest = match path.strip_prefix(PREFIX) {
        Some(r) => r,
        None => return None,
    };
    if *method != axum::http::Method::GET && *method != axum::http::Method::HEAD {
        return Some(Ok(error_body(9406, StatusCode::METHOD_NOT_ALLOWED)));
    }
    let (opts_raw, src) = match rest.split_once('/') {
        Some((o, s)) if !o.is_empty() => (o, s),
        _ => return Some(Ok(error_body(9423, StatusCode::BAD_REQUEST))),
    };
    // Same-origin only: `/path` is relative to the tenant ingress;
    // `http(s)://<request-host>/...` is rewritten to its path. Any other
    // absolute host is refused — there is no remote-fetch allowlist yet.
    let src_path = if src.starts_with('/') || !src.contains("://") {
        format!("/{src}")
    } else {
        let bad_src = || Some(Ok(error_body(9423, StatusCode::BAD_REQUEST)));
        let Some((scheme, tail)) = src.split_once("://") else {
            return bad_src();
        };
        if scheme != "http" && scheme != "https" {
            return bad_src();
        }
        let Some((url_host, url_path)) = tail.split_once('/') else {
            return bad_src();
        };
        let url_host = url_host.split(':').next().unwrap_or_default();
        if !url_host.eq_ignore_ascii_case(host) {
            return Some(Ok(error_body(9401, StatusCode::FORBIDDEN)));
        }
        format!("/{url_path}")
    };
    // The source path is attacker-controlled and, with
    // `onerror=redirect`, becomes the `Location` header verbatim. A
    // leading `//` (or `/\`, which browsers resolve the same way) is
    // scheme-relative, so reject it here — before the source fetch and
    // before any transform could turn the request into a cross-origin
    // redirect.
    if !is_same_origin_path(&src_path) {
        return Some(Ok(error_body(9423, StatusCode::BAD_REQUEST)));
    }
    let parsed = match parse_options(opts_raw, headers, host) {
        Ok(p) => p,
        Err(code) => return Some(Ok(error_body(code, StatusCode::BAD_REQUEST))),
    };
    Some(run_transform(headers, &src_path, parsed, target, runtime, host).await)
}

struct Parsed {
    transforms: String,
    output_format: Option<String>,
    output_quality: Option<u32>,
    anim: bool,
    /// `metadata=exif` routes to `/info` (platform extension — the
    /// upstream URL vocabulary has no source-info verb of its own).
    info: bool,
    /// `metadata=none|copyright|keep` — sent on the transform wire.
    wire_metadata: Option<String>,
    onerror_redirect: bool,
    /// `draw=((...),(...))` overlay entries — each fetched same-origin
    /// and posted as `draw_image` or `draw_text`+`draw_font` fields
    /// (`frames[1..]` on the wire).
    draws: Vec<DrawEntry>,
}

struct DrawEntry {
    /// Resolved same-origin fetch path — the overlay image, or the
    /// font file for text entries.
    path: String,
    /// Text entries carry the `draw_text` spec JSON; their fetched
    /// bytes land as `draw_font` instead of `draw_image`.
    text_spec: Option<String>,
    /// Position/blend keys → `{drawImageIndex, targetImageIndex, ...}`
    /// op; indices are stamped at emit time.
    draw_op: serde_json::Map<String, serde_json::Value>,
    /// Overlay optimization params → `{imageIndex, percentBasis, ...}`
    /// op (skipped when empty).
    transform: serde_json::Map<String, serde_json::Value>,
}

/// `quality` value: fixed 1-100 or a perceptual tier. Upstream
/// publishes no integer mapping; the anchors match what other
/// CF-compat implementations picked.
fn quality_level(s: &str) -> Result<u32, u32> {
    match s {
        "high" => Ok(90),
        "medium-high" => Ok(80),
        "medium-low" => Ok(60),
        "low" => Ok(40),
        _ => Ok(parse_num(s, 1.0, 100.0)? as u32),
    }
}

/// `%XX` escapes decode once per option value — upstream URLs carry
/// percent-encoded `#`/`(` characters in e.g. color args. Malformed
/// sequences pass through so the option's own validation types them.
fn pct_decode(s: &str) -> String {
    fn hex(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }
    if !s.contains('%') {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let dec = if bytes[i] == b'%' && i + 2 < bytes.len() {
            match (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                (Some(h), Some(l)) => Some(h * 16 + l),
                _ => None,
            }
        } else {
            None
        };
        if let Some(d) = dec {
            out.push(d);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_num(s: &str, min: f64, max: f64) -> Result<f64, u32> {
    let v: f64 = s.parse().map_err(|_| 9423u32)?;
    if !v.is_finite() || v < min || v > max {
        return Err(9423);
    }
    Ok(v)
}

/// Top-level option split: commas inside `(...)` groups do not split —
/// the structured form nests `k=v` pairs (and `(a,b)` lists) under one
/// parameter, e.g. `sharpen=(mode=gaussian,amount=1,sigma=1.5)`.
fn split_opts(raw: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    for (i, c) in raw.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' if depth == 0 => {
                out.push(&raw[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&raw[start..]);
    out
}

/// `(k=v,...)` group → its inner comma-list, else `None`.
fn group_inner(v: &str) -> Option<&str> {
    let v = v.trim();
    v.strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .map(str::trim)
}

fn group_pairs(inner: &str) -> Result<Vec<(&str, &str)>, u32> {
    split_opts(inner)
        .into_iter()
        .filter(|s| !s.trim().is_empty())
        .map(|pair| pair.split_once('=').ok_or(9423u32))
        .collect()
}

/// Comma split that also treats `'...'`/`"..."` quoting as opaque —
/// `draw` entries carry quoted URLs/text where commas and parens are
/// literal content, unlike the top-level option grammar.
fn split_draw(raw: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut start = 0usize;
    for (i, c) in raw.char_indices() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                }
            }
            None => match c {
                '\'' | '"' => quote = Some(c),
                '(' => depth += 1,
                ')' => depth -= 1,
                ',' if depth == 0 => {
                    out.push(&raw[start..i]);
                    start = i + 1;
                }
                _ => {}
            },
        }
    }
    out.push(&raw[start..]);
    out
}

/// One layer of matching `'...'`/`"..."` quotes off a value.
fn unquote(s: &str) -> &str {
    let s = s.trim();
    if s.len() >= 2 {
        let (f, l) = (s.as_bytes()[0], s.as_bytes()[s.len() - 1]);
        if (f == b'\'' || f == b'"') && l == f {
            return &s[1..s.len() - 1];
        }
    }
    s
}

/// Scalar leaf → JSON: unquoted, then number/bool/string by shape.
fn leaf_json(v: &str) -> serde_json::Value {
    let v = unquote(v);
    if let Ok(n) = v.parse::<f64>() {
        if n.is_finite() {
            return n.into();
        }
    }
    match v {
        "true" => true.into(),
        "false" => false.into(),
        _ => v.into(),
    }
}

/// `(k=v,...)` group → a JSON object — the generic form for draw-entry
/// structured values (`sharpen=(..)`, `border=(..)`); leaf values type
/// by shape and nested groups recurse.
fn group_to_json(inner: &str) -> Result<serde_json::Value, u32> {
    let mut m = serde_json::Map::new();
    for pair in split_draw(inner) {
        let pair = pair.trim();
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').ok_or(9423u32)?;
        let v = v.trim();
        let val = match group_inner(v) {
            Some(nested) => group_to_json(nested)?,
            None => leaf_json(v),
        };
        m.insert(k.trim().to_string(), val);
    }
    Ok(serde_json::Value::Object(m))
}

/// Chromium client hints for `quality.slow-connection` (upstream
/// applies it when rtt>150ms, save-data=on, ect is 2g-class, or
/// downlink<5Mbps).
fn slow_connection(headers: &HeaderMap) -> bool {
    let h = |k: &str| headers.get(k).and_then(|v| v.to_str().ok());
    if h("rtt")
        .and_then(|v| v.parse::<f64>().ok())
        .is_some_and(|r| r > 150.0)
    {
        return true;
    }
    if h("save-data").is_some_and(|v| v.eq_ignore_ascii_case("on")) {
        return true;
    }
    if h("ect").is_some_and(|v| matches!(v, "slow-2g" | "2g" | "3g")) {
        return true;
    }
    if h("downlink")
        .and_then(|v| v.parse::<f64>().ok())
        .is_some_and(|d| d < 5.0)
    {
        return true;
    }
    false
}

/// `width=auto`: Viewport-Width/Sec-CH-Viewport-Width picks the
/// smallest breakpoint >= the viewport (largest when beyond all);
/// otherwise a UA heuristic picks mobile/desktop fallbacks — the same
/// two upstream fallback sources, with upstream's defaults.
fn auto_width(headers: &HeaderMap, breakpoints: &[f64], mobile: f64, desktop: f64) -> f64 {
    let h = |k: &str| headers.get(k).and_then(|v| v.to_str().ok());
    let vw = h("viewport-width")
        .or_else(|| h("sec-ch-viewport-width"))
        .and_then(|v| v.parse::<f64>().ok());
    if let Some(vw) = vw {
        if vw > 0.0 {
            let mut bps: Vec<f64> = breakpoints.to_vec();
            bps.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            return bps
                .iter()
                .copied()
                .find(|&b| b >= vw)
                .unwrap_or_else(|| *bps.last().unwrap_or(&desktop));
        }
    }
    let ua = h("user-agent").unwrap_or_default();
    if ua.contains("Mobile")
        || ua.contains("Android")
        || ua.contains("iPhone")
        || ua.contains("iPad")
    {
        mobile
    } else {
        desktop
    }
}

/// A trim/border length on the URL: `"Np"` percent strings pass
/// through for the facade to resolve against the axis length;
/// anything else is a nonnegative finite number.
fn trim_len(s: &str) -> Result<serde_json::Value, u32> {
    if let Some(p) = s.strip_suffix('p') {
        parse_num(p, 0.0, 100.0)?;
        return Ok(s.into());
    }
    Ok(parse_num(s, 0.0, 16384.0)?.into())
}

/// Multiply whole-pixel values (>=1) of the named keys by dpr —
/// fractions (0..1) and `"Np"` percent strings pass through for the
/// facade to resolve against the real axis length.
fn scale_px(v: &mut serde_json::Value, dpr: f64) {
    for key in ["top", "right", "bottom", "left", "width", "height", "keep"] {
        if let Some(n) = v.get(key).and_then(|x| x.as_f64()) {
            if n >= 1.0 {
                v[key] = (n * dpr).round().into();
            }
        }
    }
}

/// A same-origin path is an absolute path on the tenant origin: one
/// leading `/`, no control characters, and never a scheme-relative
/// `//host` or `/\host` form. Browsers resolve the latter two as a new
/// authority, so echoing one in `Location` (or sending it on the tenant
/// socket) would escape the site.
fn is_same_origin_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && !path.starts_with("/\\")
        && !path.bytes().any(|b| b.is_ascii_control())
}

/// Overlay `url=` → its same-origin path, mirroring the source-URL
/// resolution in `maybe_handle`: `/path` and bare relative segments
/// ride the tenant origin; `http(s)://<request-host>/...` rewrites to
/// its path. Any other absolute host is refused — draw entries have
/// no remote-fetch allowlist either.
fn draw_url_path(url: &str, host: &str) -> Result<String, u32> {
    let path = if url.starts_with('/') {
        url.to_string()
    } else if !url.contains("://") {
        format!("/{url}")
    } else {
        let Some((scheme, tail)) = url.split_once("://") else {
            return Err(9423);
        };
        if scheme != "http" && scheme != "https" {
            return Err(9423);
        }
        let Some((url_host, url_path)) = tail.split_once('/') else {
            return Err(9423);
        };
        let url_host = url_host.split(':').next().unwrap_or_default();
        if !url_host.eq_ignore_ascii_case(host) {
            return Err(9401);
        }
        format!("/{url_path}")
    };
    if !is_same_origin_path(&path) {
        return Err(9423);
    }
    Ok(path)
}

/// One `(k=v,...)` draw entry → its fetch path + the wire ops it
/// emits. Image entries take `url` plus positioning
/// (`top/left/bottom/right`), blending (`opacity`, `repeat`,
/// `composite`) and overlay optimization params. Text entries take
/// `text` + `font=(url=...)` + `size`/`color` plus the positioning
/// and blending keys — transform params are image-overlay-only and
/// fail closed.
fn draw_entry(inner: &str, host: &str) -> Result<DrawEntry, u32> {
    let mut url: Option<String> = None;
    let mut font: Option<String> = None;
    let mut spec = serde_json::Map::new();
    let mut draw_op = serde_json::Map::new();
    let mut transform = serde_json::Map::new();
    for pair in split_draw(inner) {
        let pair = pair.trim();
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').ok_or(9423u32)?;
        let (k, v) = (k.trim(), v.trim());
        match k {
            "url" => url = Some(unquote(v).to_string()),
            "text" => {
                let t = unquote(v);
                if t.is_empty() || t.chars().count() > 1000 {
                    return Err(9423);
                }
                spec.insert("text".into(), t.into());
            }
            // `font=(url='...')` — the only documented group shape.
            "font" => {
                let Some(gi) = group_inner(v) else {
                    return Err(9423);
                };
                let mut f: Option<String> = None;
                for (sk, sv) in group_pairs(gi)? {
                    match sk {
                        "url" => f = Some(unquote(sv).to_string()),
                        _ => return Err(9423),
                    }
                }
                font = Some(f.ok_or(9423u32)?);
            }
            // Spec leaves pass through — the facade's parseTextSpec
            // applies the strict color/size validation (9423).
            "color" => {
                spec.insert("color".into(), unquote(v).into());
            }
            "size" => {
                let n = parse_num(unquote(v), 0.0, f64::MAX)?;
                if n <= 0.0 {
                    return Err(9423);
                }
                spec.insert("size".into(), n.into());
            }
            "top" | "left" | "bottom" | "right" => {
                let n = parse_num(unquote(v), -16384.0, 16384.0)?;
                draw_op.insert(k.into(), n.into());
            }
            "opacity" => {
                draw_op.insert("opacity".into(), parse_num(unquote(v), 0.0, 1.0)?.into());
            }
            "repeat" => match unquote(v) {
                "true" => {
                    draw_op.insert("repeat".into(), true.into());
                }
                s @ ("x" | "y") => {
                    draw_op.insert("repeat".into(), s.into());
                }
                _ => return Err(9423),
            },
            "composite" => match unquote(v) {
                s @ ("over" | "in" | "atop" | "out" | "xor" | "lighter") => {
                    draw_op.insert("composite".into(), s.into());
                }
                _ => return Err(9423),
            },
            // Overlay dims: integer px or a `"Np"` percent of the base
            // canvas — the op's `percentBasis` marks it for the facade.
            "width" | "height" => {
                let u = unquote(v);
                if let Some(p) = u.strip_suffix('p') {
                    let n = parse_num(p, 0.0, f64::MAX)?;
                    if n <= 0.0 {
                        return Err(9423);
                    }
                    transform.insert(k.into(), u.into());
                } else {
                    transform.insert(k.into(), parse_num(u, 1.0, 16384.0)?.into());
                }
            }
            // `XxY` fractions and `(x=,y=)` groups map onto the
            // binding's coordinate-gravity object like the top-level
            // arm does (facade requires `mode:"remainder"`).
            "gravity" | "g" => {
                if let Some(gi) = group_inner(v) {
                    let (mut x, mut y) = (None, None);
                    for (sk, sv) in group_pairs(gi)? {
                        match sk {
                            "x" => x = Some(parse_num(unquote(sv), 0.0, 1.0)?),
                            "y" => y = Some(parse_num(unquote(sv), 0.0, 1.0)?),
                            _ => return Err(9423),
                        }
                    }
                    let (Some(x), Some(y)) = (x, y) else {
                        return Err(9423);
                    };
                    transform.insert(
                        "gravity".into(),
                        serde_json::json!({"x": x, "y": y, "mode": "remainder"}),
                    );
                } else {
                    let u = unquote(v);
                    match u {
                        "auto" | "entropy" | "face" | "center" | "top" | "bottom" | "left"
                        | "right" => {
                            transform.insert("gravity".into(), u.into());
                        }
                        _ => {
                            let (x, y) = u.split_once('x').ok_or(9423u32)?;
                            let (x, y) = (parse_num(x, 0.0, 1.0)?, parse_num(y, 0.0, 1.0)?);
                            transform.insert(
                                "gravity".into(),
                                serde_json::json!({"x": x, "y": y, "mode": "remainder"}),
                            );
                        }
                    }
                }
            }
            // Inset scalars the top-level `trim`/`border` arms accept —
            // `T;R;B;L` / `TxRxBxL` and `<width>x<hex>` — normalized to
            // the object forms the wire carries.
            "trim" => {
                if let Some(gi) = group_inner(v) {
                    transform.insert("trim".into(), group_to_json(gi)?);
                } else {
                    let u = unquote(v);
                    match u {
                        "border" | "color" => {
                            transform.insert("trim".into(), u.into());
                        }
                        _ => {
                            let sep = if u.contains(';') {
                                ';'
                            } else if u.contains('x') {
                                'x'
                            } else {
                                ','
                            };
                            let nums: Vec<&str> = u.split(sep).collect();
                            if nums.len() != 4 {
                                return Err(9423);
                            }
                            let mut m = serde_json::Map::new();
                            m.insert("mode".into(), "area".into());
                            for (k, s) in ["top", "right", "bottom", "left"].iter().zip(nums) {
                                m.insert((*k).into(), trim_len(s.trim())?);
                            }
                            transform.insert("trim".into(), m.into());
                        }
                    }
                }
            }
            "border" => {
                if let Some(gi) = group_inner(v) {
                    transform.insert("border".into(), group_to_json(gi)?);
                } else {
                    let u = unquote(v);
                    let (w, c) = u.split_once('x').ok_or(9423u32)?;
                    let w = parse_num(w, 0.0, 4096.0)?;
                    if c.len() > 32 {
                        return Err(9423);
                    }
                    transform.insert(
                        "border".into(),
                        serde_json::json!({"width": w, "color": format!("#{c}")}),
                    );
                }
            }
            // Remaining optimization params pass through generically:
            // leaves type by shape, `(k=v,...)` groups become objects —
            // the facade applies its strict per-op validation.
            "fit" | "rotate" | "blur" | "background" | "brightness" | "contrast" | "gamma"
            | "saturation" | "flip" | "sharpen" | "zoom" | "segment" => {
                let val = match group_inner(v) {
                    Some(gi) => group_to_json(gi)?,
                    None => leaf_json(v),
                };
                transform.insert(k.into(), val);
            }
            _ => return Err(9423),
        }
    }
    // Upstream errors when an axis carries both edge offsets.
    if draw_op.contains_key("left") && draw_op.contains_key("right") {
        return Err(9423);
    }
    if draw_op.contains_key("top") && draw_op.contains_key("bottom") {
        return Err(9423);
    }
    if spec.contains_key("text") {
        // Text overlay: the font fetches like an overlay image; the
        // spec rides `draw_text`. Transform params and a second
        // `url` source are image-entry-only.
        if url.is_some() || !transform.is_empty() {
            return Err(9423);
        }
        let Some(f) = font else {
            return Err(9423);
        };
        return Ok(DrawEntry {
            path: draw_url_path(&f, host)?,
            text_spec: Some(serde_json::Value::Object(spec).to_string()),
            draw_op,
            transform,
        });
    }
    // font/color/size without `text` — or no source at all.
    if font.is_some() || !spec.is_empty() {
        return Err(9423);
    }
    let Some(u) = url else {
        return Err(9423);
    };
    let path = draw_url_path(&u, host)?;
    Ok(DrawEntry {
        path,
        text_spec: None,
        draw_op,
        transform,
    })
}

/// Translate `k=v,k=v` URL options into the facade `transforms` op JSON.
/// Structured groups `(k=v,...)` mirror the cf.image object form;
/// the older compact forms keep working. Keys with no vendored-engine
/// support pass through so the facade fails closed with the typed
/// code (`segment`, `zoom`, `anim`→9401).
fn parse_options(raw: &str, headers: &HeaderMap, host: &str) -> Result<Parsed, u32> {
    let mut op = serde_json::Map::new();
    let mut p = Parsed {
        transforms: String::new(),
        output_format: None,
        output_quality: None,
        anim: false,
        info: false,
        wire_metadata: None,
        onerror_redirect: false,
        draws: Vec::new(),
    };
    let mut dpr = 1.0f64;
    let mut width: Option<f64> = None;
    let mut height: Option<f64> = None;
    let mut trim_val: Option<serde_json::Value> = None;
    let mut border_map = serde_json::Map::new();
    let mut padding_seen = false;
    let mut compression_fast = false;
    for pair in split_opts(raw) {
        let (key, value) = pair.split_once('=').ok_or(9423u32)?;
        let decoded = pct_decode(value);
        let v = decoded.trim();
        match key {
            "width" | "w" => {
                if v == "auto" {
                    width = Some(auto_width(
                        headers,
                        &[320.0, 768.0, 960.0, 1200.0],
                        768.0,
                        1200.0,
                    ));
                } else if let Some(inner) = group_inner(v) {
                    let mut mobile = 768.0;
                    let mut desktop = 1200.0;
                    let mut bps = vec![320.0, 768.0, 960.0, 1200.0];
                    for (sk, sv) in group_pairs(inner)? {
                        match sk {
                            "mode" | "m" => {
                                if sv != "auto" {
                                    return Err(9423);
                                }
                            }
                            "mobile" | "mb" => mobile = parse_num(sv, 1.0, 16384.0)?,
                            "desktop" | "dt" => desktop = parse_num(sv, 1.0, 16384.0)?,
                            "breakpoints" | "bp" | "b" => {
                                let Some(list) = group_inner(sv) else {
                                    return Err(9423);
                                };
                                let parsed: Result<Vec<f64>, u32> = split_opts(list)
                                    .into_iter()
                                    .filter(|s| !s.trim().is_empty())
                                    .map(|s| parse_num(s.trim(), 1.0, 16384.0))
                                    .collect();
                                let parsed = parsed?;
                                if parsed.is_empty() {
                                    return Err(9423);
                                }
                                bps = parsed;
                            }
                            _ => return Err(9423),
                        }
                    }
                    width = Some(auto_width(headers, &bps, mobile, desktop));
                } else {
                    width = Some(parse_num(v, 1.0, 16384.0)?);
                }
            }
            "height" | "h" => height = Some(parse_num(v, 1.0, 16384.0)?),
            "dpr" => dpr = parse_num(v, 0.1, 2.0)?,
            "fit" => {
                if let Some(inner) = group_inner(v) {
                    let mut m = serde_json::Map::new();
                    for (sk, sv) in group_pairs(inner)? {
                        match sk {
                            "mode" => {
                                m.insert("mode".into(), sv.into());
                            }
                            "upscale" => {
                                m.insert("upscale".into(), sv.into());
                            }
                            _ => return Err(9423),
                        }
                    }
                    if m.get("mode").is_none() {
                        return Err(9423);
                    }
                    op.insert("fit".into(), m.into());
                } else {
                    match v {
                        "scale-down" | "contain" | "cover" | "crop" | "aspect-crop"
                        | "scale-up" | "pad" | "squeeze" => {
                            op.insert("fit".into(), v.into());
                        }
                        _ => return Err(9423),
                    }
                }
            }
            "flip" => match v {
                "h" | "v" | "hv" => {
                    op.insert("flip".into(), v.into());
                }
                _ => return Err(9423),
            },
            "gravity" | "g" => {
                // Named anchors pass through (`face` reaches the facade,
                // which fails closed — no detection is vendored); `XxY`
                // fractions and the `(x=,y=)` group map onto the
                // binding's coordinate-gravity object.
                if let Some(inner) = group_inner(v) {
                    let (mut x, mut y) = (None, None);
                    for (sk, sv) in group_pairs(inner)? {
                        match sk {
                            "x" => x = Some(parse_num(sv, 0.0, 1.0)?),
                            "y" => y = Some(parse_num(sv, 0.0, 1.0)?),
                            _ => return Err(9423),
                        }
                    }
                    let (Some(x), Some(y)) = (x, y) else {
                        return Err(9423);
                    };
                    op.insert(
                        "gravity".into(),
                        serde_json::json!({"x": x, "y": y, "mode": "remainder"}),
                    );
                } else {
                    match v {
                        "auto" | "entropy" | "face" | "center" | "top" | "bottom" | "left"
                        | "right" => {
                            op.insert("gravity".into(), v.into());
                        }
                        _ => {
                            let (x, y) = v.split_once('x').ok_or(9423u32)?;
                            let (x, y) = (parse_num(x, 0.0, 1.0)?, parse_num(y, 0.0, 1.0)?);
                            op.insert(
                                "gravity".into(),
                                serde_json::json!({"x": x, "y": y, "mode": "remainder"}),
                            );
                        }
                    }
                }
            }
            "rotate" => {
                let d = parse_num(v, 0.0, 360.0)?;
                op.insert("rotate".into(), (d as u32).into());
            }
            "blur" => {
                op.insert("blur".into(), parse_num(v, 1.0, 250.0)?.into());
            }
            "sharpen" => {
                if let Some(inner) = group_inner(v) {
                    let mut m = serde_json::Map::new();
                    let mut mode = "box";
                    for (sk, sv) in group_pairs(inner)? {
                        match sk {
                            "mode" => match sv {
                                "box" | "gaussian" => mode = sv,
                                _ => return Err(9423),
                            },
                            "amount" => {
                                m.insert("amount".into(), parse_num(sv, 0.0, 10.0)?.into());
                            }
                            "sigma" => {
                                let s = parse_num(sv, f64::EPSILON, 5.0)?;
                                m.insert("sigma".into(), s.into());
                            }
                            "threshold" => {
                                let t = parse_num(sv, 0.0, 255.0)?;
                                if t.fract() != 0.0 {
                                    return Err(9423);
                                }
                                m.insert("threshold".into(), (t as u32).into());
                            }
                            _ => return Err(9423),
                        }
                    }
                    if m.get("amount").is_none() {
                        return Err(9423);
                    }
                    if mode == "gaussian" {
                        if m.get("sigma").is_none() {
                            return Err(9423);
                        }
                    } else if m.get("sigma").is_some() || m.get("threshold").is_some() {
                        return Err(9423);
                    }
                    m.insert("mode".into(), mode.into());
                    op.insert("sharpen".into(), m.into());
                } else {
                    op.insert("sharpen".into(), parse_num(v, 0.0, 10.0)?.into());
                }
            }
            "brightness" => {
                op.insert("brightness".into(), parse_num(v, 0.0, 3.0)?.into());
            }
            "contrast" => {
                op.insert("contrast".into(), parse_num(v, 0.0, 3.0)?.into());
            }
            "gamma" => {
                op.insert("gamma".into(), parse_num(v, 0.01, 10.0)?.into());
            }
            "saturation" => {
                op.insert("saturation".into(), parse_num(v, 0.0, 3.0)?.into());
            }
            "background" => {
                if v.len() > 64 {
                    return Err(9423);
                }
                op.insert("background".into(), v.into());
            }
            "trim"
            | "trim.mode"
            | "trim.top"
            | "trim.right"
            | "trim.bottom"
            | "trim.left"
            | "trim.width"
            | "trim.height"
            | "trim.border.color"
            | "trim.border.tolerance"
            | "trim.border.keep" => {
                // All trim spellings accumulate into one object emitted
                // after the loop so dpr can scale the pixel counts:
                // `trim=color|border`, `trim=T;R;B;L` / `TxRxBxL` insets,
                // `trim=(mode=..., ...)` groups, and the legacy dotted
                // `trim.X=` / `trim.border.X=` keys.
                let map = trim_val
                    .get_or_insert_with(|| serde_json::json!({}))
                    .as_object_mut()
                    .ok_or(9423u32)?;
                let set_mode = |m: &mut serde_json::Map<String, serde_json::Value>,
                                mode: &str|
                 -> Result<(), u32> {
                    if let Some(prev) = m.get("mode").and_then(|x| x.as_str()) {
                        if prev != mode {
                            return Err(9423);
                        }
                    }
                    m.insert("mode".into(), mode.into());
                    Ok(())
                };
                if key == "trim" {
                    if v == "border" || v == "color" {
                        set_mode(map, "color")?;
                    } else if let Some(inner) = group_inner(v) {
                        let (mut color_keys, mut area_keys) = (false, false);
                        for (sk, sv) in group_pairs(inner)? {
                            match sk {
                                "mode" => match sv {
                                    "color" | "area" => set_mode(map, sv)?,
                                    _ => return Err(9423),
                                },
                                "color" => {
                                    if sv.len() > 64 {
                                        return Err(9423);
                                    }
                                    color_keys = true;
                                    map.insert("color".into(), sv.into());
                                }
                                "tolerance" => {
                                    let t = parse_num(sv, 0.0, 255.0)?;
                                    if t.fract() != 0.0 {
                                        return Err(9423);
                                    }
                                    color_keys = true;
                                    map.insert("tolerance".into(), (t as u32).into());
                                }
                                "keep" => {
                                    color_keys = true;
                                    map.insert("keep".into(), parse_num(sv, 0.0, 16384.0)?.into());
                                }
                                "top" | "right" | "bottom" | "left" | "width" | "height" => {
                                    area_keys = true;
                                    map.insert(sk.into(), trim_len(sv)?);
                                }
                                _ => return Err(9423),
                            }
                        }
                        // color and area settings never mix in one mode.
                        match map.get("mode").and_then(|m| m.as_str()) {
                            Some("color") if area_keys => return Err(9423),
                            Some("area") if color_keys => return Err(9423),
                            None if color_keys && area_keys => return Err(9423),
                            _ => {}
                        }
                    } else {
                        let sep = if v.contains(';') {
                            ';'
                        } else if v.contains('x') {
                            'x'
                        } else {
                            ','
                        };
                        let nums: Vec<&str> = v.split(sep).collect();
                        if nums.len() != 4 {
                            return Err(9423);
                        }
                        set_mode(map, "area")?;
                        for (k, s) in ["top", "right", "bottom", "left"].iter().zip(nums) {
                            map.insert((*k).into(), trim_len(s.trim())?);
                        }
                    }
                } else if let Some(sub) = key.strip_prefix("trim.border.") {
                    set_mode(map, "color")?;
                    match sub {
                        "color" => {
                            if v.len() > 64 {
                                return Err(9423);
                            }
                            map.insert("color".into(), v.into());
                        }
                        "tolerance" => {
                            let t = parse_num(v, 0.0, 255.0)?;
                            if t.fract() != 0.0 {
                                return Err(9423);
                            }
                            map.insert("tolerance".into(), (t as u32).into());
                        }
                        "keep" => {
                            map.insert("keep".into(), parse_num(v, 0.0, 16384.0)?.into());
                        }
                        _ => return Err(9423),
                    }
                } else if key == "trim.mode" {
                    match v {
                        "color" | "area" => set_mode(map, v)?,
                        _ => return Err(9423),
                    }
                } else {
                    // trim.top/right/bottom/left/width/height
                    set_mode(map, "area")?;
                    let sub = key.strip_prefix("trim.").ok_or(9423u32)?;
                    map.insert(sub.into(), trim_len(v)?);
                }
            }
            "border" => {
                // `<width>x<color>` (uniform) or the
                // `(color=,width=|top,right,bottom,left)` group — width
                // keys accept px ints and `"Np"` percents.
                if let Some(inner) = group_inner(v) {
                    for (sk, sv) in group_pairs(inner)? {
                        match sk {
                            "color" => {
                                if sv.len() > 64 {
                                    return Err(9423);
                                }
                                border_map.insert("color".into(), sv.into());
                            }
                            "width" | "top" | "right" | "bottom" | "left" => {
                                border_map.insert(sk.into(), trim_len(sv)?);
                            }
                            _ => return Err(9423),
                        }
                    }
                } else {
                    let (w, c) = v.split_once('x').ok_or(9423u32)?;
                    let w = parse_num(w, 0.0, 4096.0)?;
                    if c.len() > 32 {
                        return Err(9423);
                    }
                    border_map.insert("width".into(), w.into());
                    border_map.insert("color".into(), format!("#{c}").into());
                }
            }
            "padding" => {
                // Uniform or `topxrightxbottomxleft`; painted with the
                // `background` color (or transparent) at emit time.
                let nums: Vec<&str> = v.split('x').collect();
                let (t, r, b, l) = match nums.len() {
                    1 => {
                        let n = parse_num(nums[0], 0.0, 4096.0)?;
                        (n, n, n, n)
                    }
                    4 => (
                        parse_num(nums[0], 0.0, 4096.0)?,
                        parse_num(nums[1], 0.0, 4096.0)?,
                        parse_num(nums[2], 0.0, 4096.0)?,
                        parse_num(nums[3], 0.0, 4096.0)?,
                    ),
                    _ => return Err(9423),
                };
                border_map.insert("top".into(), t.into());
                border_map.insert("right".into(), r.into());
                border_map.insert("bottom".into(), b.into());
                border_map.insert("left".into(), l.into());
                padding_seen = true;
            }
            "compression" => {
                if v != "fast" {
                    return Err(9423);
                }
                compression_fast = true;
            }
            "format" | "f" => match v {
                "auto" => {
                    // Content negotiation on the inbound Accept header —
                    // CF prefers avif, then webp, else the source format
                    // (jpeg is our neutral fallback).
                    let accept = headers
                        .get(header::ACCEPT)
                        .and_then(|a| a.to_str().ok())
                        .unwrap_or_default();
                    p.output_format = Some(
                        if accept.contains("image/avif") {
                            "image/avif"
                        } else if accept.contains("image/webp") {
                            "image/webp"
                        } else {
                            "image/jpeg"
                        }
                        .to_string(),
                    );
                }
                "jpeg" | "jpg" => p.output_format = Some("image/jpeg".into()),
                "png" => p.output_format = Some("image/png".into()),
                "webp" => p.output_format = Some("image/webp".into()),
                "avif" => p.output_format = Some("image/avif".into()),
                // gif/rgb/rgba pass through so the facade returns the
                // typed 9401 rather than a hard parser error.
                "gif" | "rgb" | "rgba" => {
                    p.output_format = Some(format!("image/{v}"));
                }
                _ => return Err(9423),
            },
            "quality" | "q" => {
                if let Some(inner) = group_inner(v) {
                    let mut slow: Option<u32> = None;
                    for (sk, sv) in group_pairs(inner)? {
                        match sk {
                            "level" | "v" => p.output_quality = Some(quality_level(sv)?),
                            "slow-connection" | "sc" => slow = Some(quality_level(sv)?),
                            _ => return Err(9423),
                        }
                    }
                    if let Some(s) = slow.filter(|_| slow_connection(headers)) {
                        p.output_quality = Some(s);
                    }
                } else {
                    p.output_quality = Some(quality_level(v)?);
                }
            }
            "slow-connection-quality" | "scq" => {
                if slow_connection(headers) {
                    p.output_quality = Some(quality_level(v)?);
                }
            }
            "anim" => {
                p.anim = match v {
                    "true" => true,
                    "false" => false,
                    _ => return Err(9423),
                };
            }
            "metadata" => match v {
                // The preservation enum rides the transform wire;
                // `exif` keeps our `/info` introspection extension.
                "none" | "copyright" | "keep" => p.wire_metadata = Some(v.into()),
                "exif" => p.info = true,
                _ => return Err(9423),
            },
            "onerror" => {
                p.onerror_redirect = v == "redirect";
                if !p.onerror_redirect {
                    return Err(9423);
                }
            }
            // Binding-op keys with no URL meaning here; let the facade's
            // own fail-closed path type the error.
            "zoom" => {
                op.insert("zoom".into(), parse_num(v, 0.1, 8.0)?.into());
            }
            "segment" => {
                op.insert("segment".into(), v.into());
            }
            "draw" => {
                // `draw=((k=v,...),(k=v,...))` — parenthesized overlay
                // entries sharing the option grammar; a bare
                // `draw=(k=v,...)` reads as a single entry.
                let Some(inner) = group_inner(v) else {
                    return Err(9423);
                };
                let elems: Vec<&str> = split_draw(inner)
                    .into_iter()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                let all_groups =
                    !elems.is_empty() && elems.iter().all(|e| group_inner(e).is_some());
                let entry_inners: Vec<&str> = if all_groups {
                    elems.iter().filter_map(|e| group_inner(e)).collect()
                } else {
                    vec![inner]
                };
                if entry_inners.len() > 16 {
                    return Err(9423);
                }
                for ei in entry_inners {
                    p.draws.push(draw_entry(ei, host)?);
                }
            }
            _ => return Err(9423),
        }
    }
    if let Some(w) = width {
        op.insert("width".into(), ((w * dpr).round().max(1.0) as u64).into());
    }
    if let Some(h) = height {
        op.insert("height".into(), ((h * dpr).round().max(1.0) as u64).into());
    }
    if let Some(mut tv) = trim_val {
        scale_px(&mut tv, dpr);
        op.insert("trim".into(), tv);
    }
    if !border_map.is_empty() {
        let mut bv = serde_json::Value::Object(border_map);
        scale_px(&mut bv, dpr);
        if padding_seen && bv.get("color").is_none() {
            bv["color"] = op
                .get("background")
                .cloned()
                .unwrap_or_else(|| "rgba(0,0,0,0)".into());
        }
        op.insert("border".into(), bv);
    }
    if compression_fast {
        // `compression=fast` picks the quickest format upstream —
        // JPEG — overriding an explicit `format`.
        p.output_format = Some("image/jpeg".into());
    }
    // `[mainOp, overOp1?, drawOp1, overOp2?, drawOp2, ...]` — the ops
    // apply in order so the last draw entry composites topmost. Pixel
    // offsets and px dims scale with dpr like the main op's values.
    let scaled = |m: &serde_json::Map<String, serde_json::Value>| {
        let mut v = serde_json::Value::Object(m.clone());
        scale_px(&mut v, dpr);
        match v {
            serde_json::Value::Object(o) => o,
            _ => serde_json::Map::new(),
        }
    };
    let mut ops = vec![serde_json::Value::Object(op)];
    for (i, e) in p.draws.iter().enumerate() {
        let mut ov = scaled(&e.transform);
        if !ov.is_empty() {
            ov.insert("imageIndex".into(), (i + 1).into());
            ov.insert("percentBasis".into(), 0.into());
            ops.push(serde_json::Value::Object(ov));
        }
        let mut d = scaled(&e.draw_op);
        d.insert("drawImageIndex".into(), (i + 1).into());
        d.insert("targetImageIndex".into(), 0.into());
        ops.push(serde_json::Value::Object(d));
    }
    p.transforms = serde_json::json!(ops).to_string();
    Ok(p)
}

async fn http1(
    io: UpstreamIo,
    req: Request<http_body_util::combinators::UnsyncBoxBody<Bytes, axum::Error>>,
) -> Result<Response<axum::body::Body>, ()> {
    let (mut sender, conn) = hyper::client::conn::http1::handshake::<
        _,
        http_body_util::combinators::UnsyncBoxBody<Bytes, axum::Error>,
    >(hyper_util::rt::TokioIo::new(io))
    .await
    .map_err(|_| ())?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender.ready().await.map_err(|_| ())?;
    let resp = sender.send_request(req).await.map_err(|_| ())?;
    let (parts, body) = resp.into_parts();
    Ok(Response::from_parts(parts, Body::new(body)))
}

async fn collect_capped(body: Body, max_bytes: usize) -> Result<Bytes, u16> {
    match Limited::new(body, max_bytes.saturating_add(1))
        .collect()
        .await
    {
        Ok(collected) => {
            let bytes = collected.to_bytes();
            if bytes.len() > max_bytes {
                Err(9424)
            } else {
                Ok(bytes)
            }
        }
        Err(e)
            if e.downcast_ref::<http_body_util::LengthLimitError>()
                .is_some() =>
        {
            Err(9424)
        }
        Err(_) => Err(9411),
    }
}

/// Collect a response under `max_bytes`, using a declared length as an
/// early rejection only. The streaming cap remains authoritative because
/// a missing or incorrect `Content-Length` must not weaken enforcement.
async fn collect_response_capped(resp: Response<Body>, max_bytes: usize) -> Result<Bytes, u16> {
    if let Some(len) = resp
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
    {
        if len > max_bytes as u64 {
            return Err(9424u16);
        }
    }
    collect_capped(resp.into_body(), max_bytes).await
}

/// Append one multipart field as framing chunks plus a zero-copy value
/// chunk. This is byte-for-byte the layout the previous contiguous
/// assembly produced, but large image values are shared rather than
/// copied into a second allocation.
fn push_multipart_field(
    chunks: &mut Vec<Bytes>,
    boundary: &str,
    name: &str,
    filename: Option<&str>,
    value: Bytes,
) {
    let mut head = format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"");
    if let Some(f) = filename {
        head.push_str(&format!(
            "; filename=\"{f}\"\r\nContent-Type: application/octet-stream"
        ));
    }
    head.push_str("\r\n\r\n");
    chunks.push(Bytes::from(head));
    chunks.push(value);
    chunks.push(Bytes::from_static(b"\r\n"));
}

fn multipart_stream_body(
    chunks: Vec<Bytes>,
) -> (
    http_body_util::combinators::UnsyncBoxBody<Bytes, axum::Error>,
    usize,
) {
    let len = chunks.iter().map(Bytes::len).sum();
    let frames = stream::iter(
        chunks
            .into_iter()
            .map(|chunk| Ok::<Frame<Bytes>, axum::Error>(Frame::data(chunk))),
    );
    (StreamBody::new(frames).boxed_unsync(), len)
}

struct TransformLimits<'a> {
    permits: &'a Semaphore,
    tenant_permits: &'a Semaphore,
    permit_wait: std::time::Duration,
    per_input_bytes: usize,
    total_input_bytes: usize,
}

fn record_permit_wait(tenant: &str, waited: std::time::Duration) {
    crate::metrics::registry().observe(
        "of_host_image_transform_permit_wait_seconds",
        &[("tenant", tenant)],
        waited.as_secs_f64(),
    );
}

fn record_transform_rejection(tenant: &str, reason: &'static str) {
    crate::metrics::registry().inc(
        "of_host_image_transform_rejected_total",
        &[("tenant", tenant), ("reason", reason)],
        1.0,
    );
}

/// Sibling of the tenant-ingress socket: `<workerId>.sock` →
/// `<workerId>-images.sock` in the same generation socket dir.
fn images_endpoint(worker_ep: &WorkerEndpoint) -> Option<WorkerEndpoint> {
    // Refutable only under `dev-stub` (the Tcp variant) — production
    // builds see a single-variant enum.
    #[allow(irrefutable_let_patterns)]
    let WorkerEndpoint::Unix(path) = worker_ep
    else {
        return None;
    };
    let name = path.file_name()?.to_str()?.strip_suffix(".sock")?;
    Some(WorkerEndpoint::Unix(
        path.with_file_name(format!("{name}-images.sock")),
    ))
}

async fn run_transform(
    headers: &HeaderMap,
    src_path: &str,
    parsed: Parsed,
    target: &WorkerRoute,
    runtime: &Arc<TenantRuntime>,
    host: &str,
) -> Result<Response<Body>, IngressError> {
    run_transform_with_limits(
        headers,
        src_path,
        parsed,
        target,
        runtime,
        host,
        TransformLimits {
            permits: &TRANSFORM_PERMITS,
            tenant_permits: runtime.image_transform_permits(),
            permit_wait: TRANSFORM_PERMIT_WAIT_TIMEOUT,
            per_input_bytes: MAX_SRC_BYTES,
            total_input_bytes: MAX_TRANSFORM_INPUT_BYTES,
        },
    )
    .await
}

#[cfg(test)]
async fn run_transform_with_cap(
    headers: &HeaderMap,
    src_path: &str,
    parsed: Parsed,
    target: &WorkerRoute,
    runtime: &Arc<TenantRuntime>,
    host: &str,
    max_src_bytes: usize,
) -> Result<Response<Body>, IngressError> {
    run_transform_with_limits(
        headers,
        src_path,
        parsed,
        target,
        runtime,
        host,
        TransformLimits {
            permits: &TRANSFORM_PERMITS,
            tenant_permits: runtime.image_transform_permits(),
            permit_wait: TRANSFORM_PERMIT_WAIT_TIMEOUT,
            per_input_bytes: max_src_bytes,
            total_input_bytes: max_src_bytes.saturating_mul(2),
        },
    )
    .await
}

async fn run_transform_with_limits(
    headers: &HeaderMap,
    src_path: &str,
    parsed: Parsed,
    target: &WorkerRoute,
    runtime: &Arc<TenantRuntime>,
    host: &str,
    limits: TransformLimits<'_>,
) -> Result<Response<Body>, IngressError> {
    let slot = runtime
        .endpoint_slot(&target.worker_id)
        .ok_or(IngressError::TenantUnavailable("tenant not ready"))?;
    let worker_ep = slot.endpoint().clone();
    let accept = headers
        .get(header::ACCEPT)
        .cloned()
        .unwrap_or_else(|| header::HeaderValue::from_static("*/*"));

    // Errors surface as u16 codes: 4xx/5xx upstream statuses pass
    // through, transport/build failures collapse to 9411, and a permit
    // wait timeout carries the reserved capacity code 9491.
    let upstream: Result<Response<Body>, u16> = tokio::time::timeout(UPSTREAM_TIMEOUT, async {
        // Gate before opening either upstream socket. The per-tenant
        // permit is acquired first so a single tenant can never occupy
        // the whole host-wide pool; both waits share one short deadline
        // instead of the full upstream timeout. Waiting consumes no
        // tenant connection or image buffer.
        let tenant = runtime.tenant_id();
        let permit_wait = std::time::Instant::now();
        let permit_deadline = tokio::time::Instant::now() + limits.permit_wait;
        let _tenant_permit =
            match tokio::time::timeout_at(permit_deadline, limits.tenant_permits.acquire()).await {
                Ok(Ok(permit)) => permit,
                Ok(Err(_)) => {
                    record_permit_wait(tenant, permit_wait.elapsed());
                    return Err(9411u16);
                }
                Err(_) => {
                    record_permit_wait(tenant, permit_wait.elapsed());
                    record_transform_rejection(tenant, "tenant_busy");
                    return Err(ERROR_TRANSFORM_BUSY);
                }
            };
        let _permit = match tokio::time::timeout_at(permit_deadline, limits.permits.acquire()).await
        {
            Ok(Ok(permit)) => permit,
            Ok(Err(_)) => {
                record_permit_wait(tenant, permit_wait.elapsed());
                return Err(9411u16);
            }
            Err(_) => {
                record_permit_wait(tenant, permit_wait.elapsed());
                record_transform_rejection(tenant, "host_busy");
                return Err(ERROR_TRANSFORM_BUSY);
            }
        };
        record_permit_wait(tenant, permit_wait.elapsed());

        // 1. Fetch the source through the tenant's own worker socket —
        //    this is the same-origin semantic (worker, assets, or the
        //    platform asset route all resolve naturally).
        let get = Request::builder()
            .method("GET")
            .uri(src_path)
            .header(header::HOST, host)
            .header(header::ACCEPT, "*/*")
            .body(
                Full::new(Bytes::new())
                    .map_err(axum::Error::new)
                    .boxed_unsync(),
            )
            .map_err(|_| 9411u16)?;
        let io = worker_ep.connect().await.map_err(|_| 9411u16)?;
        let src_resp = http1(io, get).await.map_err(|_| 9411u16)?;
        if !src_resp.status().is_success() {
            return Err(src_resp.status().as_u16());
        }
        let mut remaining_input_bytes = limits.total_input_bytes;
        let src_cap = remaining_input_bytes.min(limits.per_input_bytes);
        let src = collect_response_capped(src_resp, src_cap).await?;
        remaining_input_bytes = remaining_input_bytes
            .checked_sub(src.len())
            .ok_or(9424u16)?;

        // Upstream never rasterizes SVG: the image-resizing service
        // sanitizes the source (svg-hush) and ignores every transform
        // option. Malformed markup gets the corrupt-image error.
        if looks_like_svg(&src) {
            return sanitize_svg(&src)
                .map(|out| {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "image/svg+xml")
                        .body(Body::from(out))
                        .unwrap_or_else(|_| Response::new(Body::empty()))
                })
                .or_else(|_| Ok(error_body(9420, StatusCode::UNSUPPORTED_MEDIA_TYPE)));
        }

        // Draw payloads fetch through the same tenant socket — overlay
        // images and text-entry fonts alike; their same-origin paths
        // resolve exactly like the source did, and the same
        // status/size rules apply.
        let mut overlays: Vec<Bytes> = Vec::with_capacity(parsed.draws.len());
        for e in &parsed.draws {
            let get = Request::builder()
                .method("GET")
                .uri(&e.path)
                .header(header::HOST, host)
                .header(header::ACCEPT, "*/*")
                .body(
                    Full::new(Bytes::new())
                        .map_err(axum::Error::new)
                        .boxed_unsync(),
                )
                .map_err(|_| 9411u16)?;
            let io = worker_ep.connect().await.map_err(|_| 9411u16)?;
            let over_resp = http1(io, get).await.map_err(|_| 9411u16)?;
            if !over_resp.status().is_success() {
                return Err(over_resp.status().as_u16());
            }
            let over_cap = remaining_input_bytes.min(limits.per_input_bytes);
            let over = collect_response_capped(over_resp, over_cap).await?;
            remaining_input_bytes = remaining_input_bytes
                .checked_sub(over.len())
                .ok_or(9424u16)?;
            overlays.push(over);
        }

        // 3. Multipart POST to the facade-images socket. The source and
        //    overlays already sit in memory because the transform wire
        //    needs them complete; keep them zero-copy here instead of
        //    duplicating the whole input budget in a contiguous Vec.
        let boundary = "ofcdnimage0a1b2c3d4e5f60718293a4b5c6d7e8f9";
        let mut chunks = Vec::new();
        push_multipart_field(&mut chunks, boundary, "image", Some("source"), src);
        push_multipart_field(
            &mut chunks,
            boundary,
            "transforms",
            None,
            Bytes::copy_from_slice(parsed.transforms.as_bytes()),
        );
        if let Some(f) = &parsed.output_format {
            push_multipart_field(
                &mut chunks,
                boundary,
                "output_format",
                None,
                Bytes::copy_from_slice(f.as_bytes()),
            );
        }
        if let Some(q) = parsed.output_quality {
            push_multipart_field(
                &mut chunks,
                boundary,
                "output_quality",
                None,
                Bytes::from(q.to_string()),
            );
        }
        if parsed.anim {
            push_multipart_field(
                &mut chunks,
                boundary,
                "anim",
                None,
                Bytes::from_static(b"true"),
            );
        }
        if let Some(md) = &parsed.wire_metadata {
            push_multipart_field(
                &mut chunks,
                boundary,
                "metadata",
                None,
                Bytes::copy_from_slice(md.as_bytes()),
            );
        }
        for (e, over) in parsed.draws.iter().zip(overlays) {
            if let Some(spec) = &e.text_spec {
                // draw_text must precede its draw_font file — the
                // facade rasterizes on the font field.
                push_multipart_field(
                    &mut chunks,
                    boundary,
                    "draw_text",
                    None,
                    Bytes::copy_from_slice(spec.as_bytes()),
                );
                push_multipart_field(&mut chunks, boundary, "draw_font", Some("font"), over);
            } else {
                push_multipart_field(&mut chunks, boundary, "draw_image", Some("overlay"), over);
            }
        }
        chunks.push(Bytes::from(format!("--{boundary}--\r\n")));
        let (body, body_len) = multipart_stream_body(chunks);

        let ep = images_endpoint(&worker_ep).ok_or(9411u16)?;
        let post = Request::builder()
            .method("POST")
            .uri(if parsed.info { "/info" } else { "/transform" })
            .header(header::HOST, "of-images.internal")
            .header(
                header::CONTENT_TYPE,
                format!("multipart/form-data; boundary={boundary}"),
            )
            .header(header::CONTENT_LENGTH, body_len.to_string())
            .header(header::ACCEPT, accept)
            .body(body)
            .map_err(|_| 9411u16)?;
        let io = ep.connect().await.map_err(|_| 9411u16)?;
        http1(io, post).await.map_err(|_| 9411u16)
    })
    .await
    .unwrap_or(Err(9411));

    let redirect = || {
        Response::builder()
            .status(StatusCode::FOUND)
            .header(header::LOCATION, src_path)
            .body(Body::empty())
            .unwrap_or_else(|_| Response::new(Body::empty()))
    };
    match upstream {
        Ok(resp) => {
            // Typed facade errors keep their status; the body becomes
            // CF's `ERROR <code>` text shape.
            if let Some(err) = resp.headers().get("cf-images-binding") {
                let code = err
                    .to_str()
                    .ok()
                    .and_then(|v| v.strip_prefix("err="))
                    .and_then(|v| v.parse::<u32>().ok())
                    .unwrap_or(9523);
                if parsed.onerror_redirect {
                    return Ok(redirect());
                }
                return Ok(error_body(code, resp.status()));
            }
            Ok(resp)
        }
        Err(status) => {
            if parsed.onerror_redirect {
                return Ok(redirect());
            }
            if status == ERROR_TRANSFORM_BUSY {
                return Ok(error_body(
                    u32::from(ERROR_TRANSFORM_BUSY),
                    StatusCode::SERVICE_UNAVAILABLE,
                ));
            }
            Ok(error_body(
                if status == 9424 { 9424 } else { 9411 },
                StatusCode::from_u16(status.clamp(400, 599)).unwrap_or(StatusCode::BAD_GATEWAY),
            ))
        }
    }
}

/// SVG has no binary magic — sniff the leading markup the same way
/// `facade/images-wire.ts` does: `<svg` or `<?xml` after whitespace.
/// UTF-16 BOMs decode like the sanitizer (xml-rs) does; UTF-8 damage
/// stays a no-match, same as the lossy TextDecoder.
fn looks_like_svg(src: &[u8]) -> bool {
    let head = if src.starts_with(&[0xFF, 0xFE]) {
        utf16_head(&src[..src.len().min(8192)], u16::from_le_bytes)
    } else if src.starts_with(&[0xFE, 0xFF]) {
        utf16_head(&src[..src.len().min(8192)], u16::from_be_bytes)
    } else {
        String::from_utf8_lossy(&src[..src.len().min(4096)]).into_owned()
    };
    let t = head.trim_start_matches('\u{FEFF}').trim_start();
    t.starts_with("<svg") || t.starts_with("<?xml")
}

fn utf16_head(src: &[u8], f: fn([u8; 2]) -> u16) -> String {
    let units: Vec<u16> = src.chunks_exact(2).map(|c| f([c[0], c[1]])).collect();
    String::from_utf16_lossy(&units)
}

/// svg-hush pass: the vendored crate is the upstream sanitizer
/// verbatim — allowlisted elements/attributes, URLs relativized to
/// same-origin, `data:` limited to image/{jpeg,png,gif}, scripts and
/// foreign namespaces gone. Err on anything not well-formed SVG XML.
fn sanitize_svg(src: &[u8]) -> Result<Vec<u8>, svg_hush::FError> {
    let mut filter = svg_hush::Filter::new();
    filter.set_data_url_filter(svg_hush::data_url_filter::allow_standard_images);
    let mut out = Vec::new();
    filter.filter(src, &mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::Request as AxumRequest;
    use axum::routing::any;
    use axum::Router;
    use futures_util::StreamExt;
    use std::collections::BTreeMap;
    use std::convert::Infallible;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    fn opts(raw: &str) -> Parsed {
        parse_options(raw, &HeaderMap::new(), "example.com").expect(raw)
    }

    fn images_route() -> WorkerRoute {
        WorkerRoute {
            tenant_id: "t-sec".into(),
            worker_id: "w1".into(),
            assets_first: false,
            images: true,
            preview: None,
            version_id: "v1".into(),
            cache: None,
            traffic_collect_paths: false,
        }
    }

    fn oversize_body() -> Body {
        let chunk = Bytes::from(vec![b'x'; 256]);
        let chunks =
            futures_util::stream::iter((0..8).map(move |_| Ok::<Bytes, Infallible>(chunk.clone())));
        let pending = futures_util::stream::pending::<Result<Bytes, Infallible>>();
        Body::from_stream(chunks.chain(pending))
    }

    fn spawn_tenant_server(
        socket: PathBuf,
        oversized_path: Option<&'static str>,
        bodies: Vec<(&'static str, Vec<u8>)>,
    ) -> Arc<AtomicUsize> {
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let bodies = Arc::new(bodies);
        let hits = Arc::new(AtomicUsize::new(0));
        let server_hits = hits.clone();
        let app = Router::new().fallback(any(move |req: AxumRequest| {
            let bodies = bodies.clone();
            let hits = server_hits.clone();
            async move {
                hits.fetch_add(1, Ordering::Relaxed);
                let path = req.uri().path();
                if Some(path) == oversized_path {
                    (StatusCode::OK, oversize_body())
                } else if let Some((_, body)) =
                    bodies.iter().find(|(candidate, _)| *candidate == path)
                {
                    (StatusCode::OK, Body::from(body.clone()))
                } else {
                    (StatusCode::NOT_FOUND, Body::from("missing"))
                }
            }
        }));
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        hits
    }

    type CapturedPost = Arc<std::sync::Mutex<Option<(String, Option<String>, Vec<u8>)>>>;

    fn spawn_images_server(socket: PathBuf, hits: Arc<AtomicUsize>) -> CapturedPost {
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let captured: CapturedPost = Arc::new(std::sync::Mutex::new(None));
        let server_captured = captured.clone();
        let app = Router::new().fallback(any(move |req: AxumRequest| {
            let hits = hits.clone();
            let captured = server_captured.clone();
            async move {
                let path = req.uri().path().to_string();
                let content_length = req
                    .headers()
                    .get(header::CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                let body = req.into_body().collect().await.unwrap().to_bytes().to_vec();
                *captured.lock().unwrap() = Some((path, content_length, body));
                hits.fetch_add(1, Ordering::Relaxed);
                "transformed"
            }
        }));
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        captured
    }

    fn install_test_runtime_named(
        socket_dir: &std::path::Path,
        tenant_id: &str,
    ) -> Arc<TenantRuntime> {
        let runtime = TenantRuntime::new(tenant_id);
        runtime.test_install(BTreeMap::from([(
            "w1".to_string(),
            WorkerEndpoint::Unix(socket_dir.join("w1.sock")),
        )]));
        runtime
    }

    fn install_test_runtime(socket_dir: &std::path::Path) -> Arc<TenantRuntime> {
        install_test_runtime_named(socket_dir, "t-sec")
    }

    struct StalledServer {
        hits: Arc<AtomicUsize>,
        started: tokio::sync::watch::Receiver<bool>,
        release: tokio::sync::watch::Sender<bool>,
    }

    fn spawn_stalled_tenant_server(socket: PathBuf, body: &'static [u8]) -> StalledServer {
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let (started_tx, started_rx) = tokio::sync::watch::channel(false);
        let (release_tx, release_rx) = tokio::sync::watch::channel(false);
        let server_hits = hits.clone();
        let app = Router::new().fallback(any(move |_req: AxumRequest| {
            let hits = server_hits.clone();
            let started_tx = started_tx.clone();
            let mut release_rx = release_rx.clone();
            async move {
                hits.fetch_add(1, Ordering::Relaxed);
                let _ = started_tx.send(true);
                while !*release_rx.borrow() {
                    if release_rx.changed().await.is_err() {
                        break;
                    }
                }
                (StatusCode::OK, Body::from(body))
            }
        }));
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        StalledServer {
            hits,
            started: started_rx,
            release: release_tx,
        }
    }

    async fn wait_stalled_started(server: &mut StalledServer) {
        tokio::time::timeout(Duration::from_secs(2), async {
            while !*server.started.borrow() {
                if server.started.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
        .expect("stalled tenant source was not fetched");
    }

    fn spawn_transform(
        runtime: Arc<TenantRuntime>,
        src_path: &'static str,
        host_permits: Arc<Semaphore>,
        permit_wait: Duration,
    ) -> tokio::task::JoinHandle<Result<Response<Body>, IngressError>> {
        tokio::spawn(async move {
            let headers = HeaderMap::new();
            let parsed = parse_options("width=100", &headers, "example.com").unwrap();
            let route = images_route();
            run_transform_with_limits(
                &headers,
                src_path,
                parsed,
                &route,
                &runtime,
                "example.com",
                TransformLimits {
                    permits: &host_permits,
                    tenant_permits: runtime.image_transform_permits(),
                    permit_wait,
                    per_input_bytes: 1024,
                    total_input_bytes: 1024,
                },
            )
            .await
        })
    }

    async fn run_capped(
        runtime: &Arc<TenantRuntime>,
        src_path: &str,
        raw_options: &str,
        max_src_bytes: usize,
    ) -> Response<Body> {
        let headers = HeaderMap::new();
        let parsed = parse_options(raw_options, &headers, "example.com").unwrap();
        let route = images_route();
        tokio::time::timeout(
            Duration::from_secs(5),
            run_transform_with_cap(
                &headers,
                src_path,
                parsed,
                &route,
                runtime,
                "example.com",
                max_src_bytes,
            ),
        )
        .await
        .expect("capped source fetch did not complete")
        .expect("transform failed at the ingress layer")
    }

    #[test]
    fn same_origin_path_rejects_scheme_relative_forms() {
        // The construction always prepends a slash, so a source already
        // starting with `/` produces `//...` and must be refused.
        for path in ["//evil.example/x", "///evil.example/x", "/\\evil.example/x"] {
            assert!(!is_same_origin_path(path), "{path}");
        }
        assert!(!is_same_origin_path("relative"));
        assert!(!is_same_origin_path("/ok\r\nLocation: //evil.example"));
        assert!(is_same_origin_path("/uploads/cat.png"));
        assert!(is_same_origin_path("/"));
    }

    #[tokio::test]
    async fn onerror_redirect_refuses_scheme_relative_source() {
        // Dummy tenant: no endpoints are installed, so any request that
        // reaches `run_transform` fails the lookup. A 400 here proves the
        // source was rejected before the fetch/transform/redirect path.
        let runtime = TenantRuntime::new("t-sec");
        let route = images_route();
        let headers = HeaderMap::new();
        for path in [
            // `src` starts with `/`: the old `/` + src construction
            // produced `//evil.example`, a scheme-relative Location.
            "/cdn-cgi/image/width=100,onerror=redirect//evil.example/phish",
            // The absolute-URL branch has the same double-slash shape.
            "/cdn-cgi/image/width=100,onerror=redirect/https://example.com//evil.example/phish",
            // Browsers also read a leading `/\` as scheme-relative.
            "/cdn-cgi/image/width=100,onerror=redirect/\\evil.example/phish",
        ] {
            let result = maybe_handle(
                &axum::http::Method::GET,
                path,
                &headers,
                "example.com",
                &route,
                &runtime,
            )
            .await
            .expect("cdn-cgi path is owned by the host");
            let resp = result.expect("a malformed source is not an ingress error");
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{path}");
            let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap();
            assert_eq!(&body[..], b"ERROR 9423\n", "{path}");
        }

        // A plain relative source still reaches the transform path (the
        // missing endpoint then reports tenant-unavailable).
        let result = maybe_handle(
            &axum::http::Method::GET,
            "/cdn-cgi/image/width=100,onerror=redirect/uploads/cat.png",
            &headers,
            "example.com",
            &route,
            &runtime,
        )
        .await
        .expect("cdn-cgi path is owned by the host");
        assert!(result.is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn source_body_over_cap_is_rejected_before_completion() {
        let dir = tempfile::tempdir().unwrap();
        spawn_tenant_server(dir.path().join("w1.sock"), Some("/big.png"), vec![]);
        let hits = Arc::new(AtomicUsize::new(0));
        spawn_images_server(dir.path().join("w1-images.sock"), hits.clone());
        let runtime = install_test_runtime(dir.path());

        let resp = run_capped(&runtime, "/big.png", "width=100", 1024).await;
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&body[..], b"ERROR 9424\n");
        assert_eq!(hits.load(Ordering::Relaxed), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn complete_source_body_over_cap_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        spawn_tenant_server(
            dir.path().join("w1.sock"),
            None,
            vec![("/big.png", vec![b'x'; 1025])],
        );
        let hits = Arc::new(AtomicUsize::new(0));
        spawn_images_server(dir.path().join("w1-images.sock"), hits.clone());
        let runtime = install_test_runtime(dir.path());

        let resp = run_capped(&runtime, "/big.png", "width=100", 1024).await;
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&body[..], b"ERROR 9424\n");
        assert_eq!(hits.load(Ordering::Relaxed), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn overlay_body_over_cap_is_rejected_before_completion() {
        let dir = tempfile::tempdir().unwrap();
        spawn_tenant_server(
            dir.path().join("w1.sock"),
            Some("/overlay.png"),
            vec![("/base.png", b"base".to_vec())],
        );
        let hits = Arc::new(AtomicUsize::new(0));
        spawn_images_server(dir.path().join("w1-images.sock"), hits.clone());
        let runtime = install_test_runtime(dir.path());

        let resp = run_capped(
            &runtime,
            "/base.png",
            "width=100,draw=((url='/overlay.png'))",
            1024,
        )
        .await;
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&body[..], b"ERROR 9424\n");
        assert_eq!(hits.load(Ordering::Relaxed), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn source_and_overlay_bodies_at_cap_are_accepted() {
        let dir = tempfile::tempdir().unwrap();
        spawn_tenant_server(
            dir.path().join("w1.sock"),
            None,
            vec![
                ("/base.png", vec![b'a'; 1024]),
                ("/overlay.png", vec![b'b'; 1024]),
            ],
        );
        let hits = Arc::new(AtomicUsize::new(0));
        spawn_images_server(dir.path().join("w1-images.sock"), hits.clone());
        let runtime = install_test_runtime(dir.path());

        let resp = run_capped(
            &runtime,
            "/base.png",
            "width=100,draw=((url='/overlay.png'))",
            1024,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&body[..], b"transformed");
        assert_eq!(hits.load(Ordering::Relaxed), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn transform_input_budget_spans_source_and_overlay_bytes() {
        // No input exceeds the 1024-byte per-input cap on its own,
        // but together they exceed the 2048-byte aggregate budget.
        // The transform must stop before posting the buffered inputs.
        let dir = tempfile::tempdir().unwrap();
        spawn_tenant_server(
            dir.path().join("w1.sock"),
            None,
            vec![
                ("/base.png", vec![b'a'; 700]),
                ("/overlay-one.png", vec![b'b'; 700]),
                ("/overlay-two.png", vec![b'c'; 700]),
            ],
        );
        let hits = Arc::new(AtomicUsize::new(0));
        spawn_images_server(dir.path().join("w1-images.sock"), hits.clone());
        let runtime = install_test_runtime(dir.path());

        let resp = run_capped(
            &runtime,
            "/base.png",
            "width=100,draw=((url='/overlay-one.png'),(url='/overlay-two.png'))",
            1024,
        )
        .await;
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&body[..], b"ERROR 9424\n");
        assert_eq!(hits.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn multipart_chunks_share_input_allocations() {
        let boundary = "test-boundary";
        let src = Bytes::from(vec![b'a'; 128]);
        let mut chunks = Vec::new();
        push_multipart_field(&mut chunks, boundary, "image", Some("source"), src.clone());

        assert_eq!(chunks[1].as_ptr(), src.as_ptr());
        assert_eq!(chunks[1].len(), src.len());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn transform_posts_the_streaming_multipart_body_in_draw_order() {
        let dir = tempfile::tempdir().unwrap();
        spawn_tenant_server(
            dir.path().join("w1.sock"),
            None,
            vec![
                ("/base.png", b"base".to_vec()),
                ("/overlay.png", b"overlay".to_vec()),
                ("/font.otf", b"font".to_vec()),
            ],
        );
        let hits = Arc::new(AtomicUsize::new(0));
        let captured = spawn_images_server(dir.path().join("w1-images.sock"), hits.clone());
        let runtime = install_test_runtime(dir.path());
        let raw_options =
            "width=100,draw=((url='/overlay.png',top=0),(text='T',font=(url='/font.otf'),left=4))";

        let resp = run_capped(&runtime, "/base.png", raw_options, 1024).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(hits.load(Ordering::Relaxed), 1);

        let (path, content_length, body) = captured.lock().unwrap().clone().unwrap();
        assert_eq!(path, "/transform");
        let boundary = "ofcdnimage0a1b2c3d4e5f60718293a4b5c6d7e8f9";
        let transforms = parse_options(raw_options, &HeaderMap::new(), "example.com")
            .unwrap()
            .transforms;
        let expected = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"image\"; filename=\"source\"\r\nContent-Type: application/octet-stream\r\n\r\nbase\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"transforms\"\r\n\r\n{transforms}\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"draw_image\"; filename=\"overlay\"\r\nContent-Type: application/octet-stream\r\n\r\noverlay\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"draw_text\"\r\n\r\n{{\"text\":\"T\"}}\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"draw_font\"; filename=\"font\"\r\nContent-Type: application/octet-stream\r\n\r\nfont\r\n--{boundary}--\r\n"
        );
        assert_eq!(content_length, Some(expected.len().to_string()));
        assert_eq!(body, expected.into_bytes());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn transform_permit_is_acquired_before_the_source_fetch() {
        let dir = tempfile::tempdir().unwrap();
        let tenant_hits = spawn_tenant_server(
            dir.path().join("w1.sock"),
            None,
            vec![("/base.png", b"base".to_vec())],
        );
        let hits = Arc::new(AtomicUsize::new(0));
        spawn_images_server(dir.path().join("w1-images.sock"), hits);
        let runtime = install_test_runtime(dir.path());

        let permits = Arc::new(Semaphore::new(1));
        let held = permits.clone().acquire_owned().await.unwrap();
        let transform_permits = permits.clone();
        let tenant_permits = Arc::new(Semaphore::new(1));
        let transform_tenant_permits = tenant_permits.clone();
        let transform_runtime = runtime.clone();
        let task = tokio::spawn(async move {
            let headers = HeaderMap::new();
            let parsed = parse_options("width=100", &headers, "example.com").unwrap();
            let route = images_route();
            run_transform_with_limits(
                &headers,
                "/base.png",
                parsed,
                &route,
                &transform_runtime,
                "example.com",
                TransformLimits {
                    permits: &transform_permits,
                    tenant_permits: &transform_tenant_permits,
                    permit_wait: Duration::from_secs(5),
                    per_input_bytes: 1024,
                    total_input_bytes: 1024,
                },
            )
            .await
        });

        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!task.is_finished());
        assert_eq!(tenant_hits.load(Ordering::Relaxed), 0);

        drop(held);
        let resp = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("queued transform did not finish")
            .expect("transform task panicked")
            .expect("transform failed at the ingress layer");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(tenant_hits.load(Ordering::Relaxed), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stalled_tenant_does_not_starve_another_tenant() {
        let dir_a = tempfile::tempdir().unwrap();
        let mut stalled_a = spawn_stalled_tenant_server(dir_a.path().join("w1.sock"), b"base");
        let hits_a = stalled_a.hits.clone();
        spawn_images_server(
            dir_a.path().join("w1-images.sock"),
            Arc::new(AtomicUsize::new(0)),
        );
        let runtime_a = install_test_runtime_named(dir_a.path(), "t-stalled-a");

        let dir_b = tempfile::tempdir().unwrap();
        let hits_b = spawn_tenant_server(
            dir_b.path().join("w1.sock"),
            None,
            vec![("/base.png", b"base".to_vec())],
        );
        let image_hits_b = Arc::new(AtomicUsize::new(0));
        spawn_images_server(dir_b.path().join("w1-images.sock"), image_hits_b.clone());
        let runtime_b = install_test_runtime_named(dir_b.path(), "t-stalled-b");

        let host_permits = Arc::new(Semaphore::new(MAX_CONCURRENT_TRANSFORMS));
        let a1 = spawn_transform(
            runtime_a.clone(),
            "/base.png",
            host_permits.clone(),
            Duration::from_secs(5),
        );
        wait_stalled_started(&mut stalled_a).await;
        let a2 = spawn_transform(
            runtime_a.clone(),
            "/base.png",
            host_permits.clone(),
            Duration::from_secs(5),
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(
            hits_a.load(Ordering::Relaxed),
            1,
            "tenant A's second transform must wait for its own permit"
        );
        assert!(!a2.is_finished());

        let b = spawn_transform(
            runtime_b.clone(),
            "/base.png",
            host_permits.clone(),
            Duration::from_secs(5),
        );
        let resp_b = tokio::time::timeout(Duration::from_millis(500), b)
            .await
            .expect("tenant B transform was starved by tenant A")
            .expect("tenant B task panicked")
            .expect("tenant B transform failed at the ingress layer");
        assert_eq!(resp_b.status(), StatusCode::OK);
        assert_eq!(hits_b.load(Ordering::Relaxed), 1);
        assert_eq!(image_hits_b.load(Ordering::Relaxed), 1);
        assert_eq!(
            host_permits.available_permits(),
            MAX_CONCURRENT_TRANSFORMS - 1
        );

        stalled_a.release.send(true).unwrap();
        let resp_a1 = tokio::time::timeout(Duration::from_secs(2), a1)
            .await
            .expect("tenant A's first transform did not finish")
            .expect("tenant A task panicked")
            .expect("tenant A transform failed at the ingress layer");
        assert_eq!(resp_a1.status(), StatusCode::OK);
        let resp_a2 = tokio::time::timeout(Duration::from_secs(2), a2)
            .await
            .expect("tenant A's second transform did not finish")
            .expect("tenant A task panicked")
            .expect("tenant A transform failed at the ingress layer");
        assert_eq!(resp_a2.status(), StatusCode::OK);
        assert_eq!(host_permits.available_permits(), MAX_CONCURRENT_TRANSFORMS);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn exhausted_transform_permit_returns_fast_503_and_records_metrics() {
        let dir = tempfile::tempdir().unwrap();
        let tenant_hits = spawn_tenant_server(
            dir.path().join("w1.sock"),
            None,
            vec![("/base.png", b"base".to_vec())],
        );
        let image_hits = Arc::new(AtomicUsize::new(0));
        spawn_images_server(dir.path().join("w1-images.sock"), image_hits.clone());
        let runtime = install_test_runtime_named(dir.path(), "t-1127-busy");
        let held = runtime.image_transform_permits().acquire().await.unwrap();

        let headers = HeaderMap::new();
        let route = images_route();
        let started = std::time::Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            maybe_handle(
                &axum::http::Method::GET,
                "/cdn-cgi/image/width=100/base.png",
                &headers,
                "example.com",
                &route,
                &runtime,
            ),
        )
        .await
        .expect("rejected transform must not hang")
        .expect("cdn-cgi path is owned by the host")
        .expect("a capacity rejection is not an ingress error");
        let elapsed = started.elapsed();
        assert_eq!(result.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(result.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&body[..], b"ERROR 9491\n");
        assert!(
            elapsed < Duration::from_secs(5),
            "permit rejection waited for the upstream timeout: {elapsed:?}"
        );
        assert_eq!(tenant_hits.load(Ordering::Relaxed), 0);
        assert_eq!(image_hits.load(Ordering::Relaxed), 0);
        drop(held);

        let metrics = crate::metrics::registry().render();
        assert!(
            metrics.contains(
                "of_host_image_transform_permit_wait_seconds_count{tenant=\"t-1127-busy\"}"
            ),
            "permit wait histogram not labelled by tenant: {metrics}"
        );
        assert!(
            metrics.contains(
                "of_host_image_transform_rejected_total{reason=\"tenant_busy\",tenant=\"t-1127-busy\"} 1"
            ),
            "tenant permit rejection not counted: {metrics}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn host_permit_timeout_rejects_with_host_busy_reason() {
        let dir = tempfile::tempdir().unwrap();
        let tenant_hits = spawn_tenant_server(
            dir.path().join("w1.sock"),
            None,
            vec![("/base.png", b"base".to_vec())],
        );
        let image_hits = Arc::new(AtomicUsize::new(0));
        spawn_images_server(dir.path().join("w1-images.sock"), image_hits.clone());
        let runtime = install_test_runtime_named(dir.path(), "t-1127-host-busy");

        let host_permits = Arc::new(Semaphore::new(1));
        let held = host_permits.clone().acquire_owned().await.unwrap();
        let task = spawn_transform(
            runtime.clone(),
            "/base.png",
            host_permits.clone(),
            Duration::from_millis(100),
        );
        let result = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("host permit timeout hung")
            .expect("transform task panicked")
            .expect("transform failed at the ingress layer");
        assert_eq!(result.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(result.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&body[..], b"ERROR 9491\n");
        assert_eq!(tenant_hits.load(Ordering::Relaxed), 0);
        assert_eq!(image_hits.load(Ordering::Relaxed), 0);
        assert_eq!(runtime.image_transform_permits().available_permits(), 1);
        drop(held);
        assert_eq!(host_permits.available_permits(), 1);

        let metrics = crate::metrics::registry().render();
        assert!(
            metrics.contains(
                "of_host_image_transform_rejected_total{reason=\"host_busy\",tenant=\"t-1127-host-busy\"} 1"
            ),
            "host permit rejection not counted: {metrics}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn busy_rejection_honors_onerror_redirect() {
        let dir = tempfile::tempdir().unwrap();
        let tenant_hits = spawn_tenant_server(
            dir.path().join("w1.sock"),
            None,
            vec![("/base.png", b"base".to_vec())],
        );
        let runtime = install_test_runtime_named(dir.path(), "t-1127-redirect");
        let host_permits = Arc::new(Semaphore::new(1));
        let held = host_permits.clone().acquire_owned().await.unwrap();
        let headers = HeaderMap::new();
        let parsed = parse_options("width=100,onerror=redirect", &headers, "example.com").unwrap();
        let route = images_route();
        let resp = tokio::time::timeout(
            Duration::from_secs(2),
            run_transform_with_limits(
                &headers,
                "/base.png",
                parsed,
                &route,
                &runtime,
                "example.com",
                TransformLimits {
                    permits: &host_permits,
                    tenant_permits: runtime.image_transform_permits(),
                    permit_wait: Duration::from_millis(50),
                    per_input_bytes: 1024,
                    total_input_bytes: 1024,
                },
            ),
        )
        .await
        .expect("busy redirect hung")
        .expect("transform failed at the ingress layer");
        assert_eq!(resp.status(), StatusCode::FOUND);
        assert_eq!(resp.headers().get(header::LOCATION).unwrap(), "/base.png");
        assert_eq!(tenant_hits.load(Ordering::Relaxed), 0);
        drop(held);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn host_cap_limits_concurrent_buffered_transforms() {
        let dir_1 = tempfile::tempdir().unwrap();
        let mut stalled_1 = spawn_stalled_tenant_server(dir_1.path().join("w1.sock"), b"base");
        spawn_images_server(
            dir_1.path().join("w1-images.sock"),
            Arc::new(AtomicUsize::new(0)),
        );
        let runtime_1 = install_test_runtime_named(dir_1.path(), "t-1127-cap-1");

        let dir_2 = tempfile::tempdir().unwrap();
        let mut stalled_2 = spawn_stalled_tenant_server(dir_2.path().join("w1.sock"), b"base");
        spawn_images_server(
            dir_2.path().join("w1-images.sock"),
            Arc::new(AtomicUsize::new(0)),
        );
        let runtime_2 = install_test_runtime_named(dir_2.path(), "t-1127-cap-2");

        let dir_3 = tempfile::tempdir().unwrap();
        let stalled_3 = spawn_stalled_tenant_server(dir_3.path().join("w1.sock"), b"base");
        let hits_3 = stalled_3.hits.clone();
        spawn_images_server(
            dir_3.path().join("w1-images.sock"),
            Arc::new(AtomicUsize::new(0)),
        );
        let runtime_3 = install_test_runtime_named(dir_3.path(), "t-1127-cap-3");

        let host_permits = Arc::new(Semaphore::new(MAX_CONCURRENT_TRANSFORMS));
        let t1 = spawn_transform(
            runtime_1.clone(),
            "/base.png",
            host_permits.clone(),
            Duration::from_secs(5),
        );
        wait_stalled_started(&mut stalled_1).await;
        let t2 = spawn_transform(
            runtime_2.clone(),
            "/base.png",
            host_permits.clone(),
            Duration::from_secs(5),
        );
        wait_stalled_started(&mut stalled_2).await;
        assert_eq!(host_permits.available_permits(), 0);

        let t3 = spawn_transform(
            runtime_3.clone(),
            "/base.png",
            host_permits.clone(),
            Duration::from_millis(100),
        );
        let result_3 = tokio::time::timeout(Duration::from_secs(2), t3)
            .await
            .expect("overflow transform hung")
            .expect("transform task panicked")
            .expect("transform failed at the ingress layer");
        assert_eq!(result_3.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(result_3.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&body[..], b"ERROR 9491\n");
        assert_eq!(
            hits_3.load(Ordering::Relaxed),
            0,
            "a transform beyond the host cap must not fetch its source"
        );

        stalled_1.release.send(true).unwrap();
        stalled_2.release.send(true).unwrap();
        for task in [t1, t2] {
            let resp = tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .expect("buffered transform did not finish")
                .expect("transform task panicked")
                .expect("transform failed at the ingress layer");
            assert_eq!(resp.status(), StatusCode::OK);
        }
        assert_eq!(host_permits.available_permits(), MAX_CONCURRENT_TRANSFORMS);
    }

    #[test]
    fn option_table_maps_to_transform_json() {
        let p = opts("width=200,height=100,fit=cover,gravity=auto,quality=80,format=webp");
        let ops: serde_json::Value = serde_json::from_str(&p.transforms).unwrap();
        let op = &ops[0];
        assert_eq!(op["width"], 200);
        assert_eq!(op["height"], 100);
        assert_eq!(op["fit"], "cover");
        assert_eq!(op["gravity"], "auto");
        assert_eq!(p.output_format.as_deref(), Some("image/webp"));
        assert_eq!(p.output_quality, Some(80));
    }

    #[test]
    fn dpr_scales_dimensions() {
        let p = opts("width=200,dpr=2");
        let ops: serde_json::Value = serde_json::from_str(&p.transforms).unwrap();
        assert_eq!(ops[0]["width"], 400);
    }

    #[test]
    fn coordinate_gravity_maps_to_xy_object() {
        let p = opts("gravity=0.2x0.8");
        let ops: serde_json::Value = serde_json::from_str(&p.transforms).unwrap();
        assert_eq!(ops[0]["gravity"]["x"], 0.2);
        assert_eq!(ops[0]["gravity"]["mode"], "remainder");
    }

    #[test]
    fn bad_and_unknown_options_fail_closed() {
        for raw in [
            "width=0",
            "width=",
            "bogus=1",
            "fit=stretch",
            "quality=101",
            "rotate=abc",
        ] {
            assert!(
                parse_options(raw, &HeaderMap::new(), "example.com").is_err(),
                "{raw}"
            );
        }
    }

    #[test]
    fn format_auto_negotiates_on_accept() {
        let mut h = HeaderMap::new();
        h.insert(header::ACCEPT, "image/avif,image/webp".parse().unwrap());
        let p = parse_options("format=auto", &h, "example.com").unwrap();
        assert_eq!(p.output_format.as_deref(), Some("image/avif"));
        let p = parse_options("format=auto", &HeaderMap::new(), "example.com").unwrap();
        assert_eq!(p.output_format.as_deref(), Some("image/jpeg"));
    }

    fn op_of(p: &Parsed) -> serde_json::Value {
        serde_json::from_str::<serde_json::Value>(&p.transforms).unwrap()[0].clone()
    }

    #[test]
    fn sharpen_group_and_scalar() {
        let g = op_of(&opts(
            "sharpen=(mode=gaussian,amount=1,sigma=1.5,threshold=0)",
        ));
        assert_eq!(
            g["sharpen"],
            serde_json::json!({"mode": "gaussian", "amount": 1.0, "sigma": 1.5, "threshold": 0})
        );
        let b = op_of(&opts("sharpen=(mode=box,amount=5)"));
        assert_eq!(
            b["sharpen"],
            serde_json::json!({"mode": "box", "amount": 5.0})
        );
        assert_eq!(op_of(&opts("sharpen=5"))["sharpen"], 5.0);
        for raw in [
            "sharpen=(mode=gaussian,amount=1)", // sigma required
            "sharpen=(amount=1,sigma=1)",       // sigma without gaussian
            "sharpen=(mode=mild,amount=1)",
            "sharpen=(sigma=1)", // amount required
            "sharpen=(mode=box,amount=1,threshold=3)",
        ] {
            assert!(
                parse_options(raw, &HeaderMap::new(), "example.com").is_err(),
                "{raw}"
            );
        }
    }

    #[test]
    fn trim_all_spellings() {
        // Structured color mode + the renamed string.
        let c = op_of(&opts(
            "trim=(mode=color,color=%23ffffff,tolerance=10,keep=5)",
        ));
        assert_eq!(
            c["trim"],
            serde_json::json!({"mode": "color", "color": "#ffffff", "tolerance": 10, "keep": 5.0})
        );
        for s in ["color", "border"] {
            assert_eq!(op_of(&opts(&format!("trim={s}")))["trim"]["mode"], "color");
        }
        // Side insets: group, %-lengths, fractions, and both legacy
        // separators.
        let a = op_of(&opts(
            "trim=(mode=area,top=10p,right=20p,bottom=10p,left=20p)",
        ));
        assert_eq!(a["trim"]["top"], "10p");
        assert_eq!(a["trim"]["right"], "20p");
        let f = op_of(&opts("trim=(mode=area,top=0.1,left=0.2)"));
        assert_eq!(f["trim"]["top"], 0.1);
        assert_eq!(f["trim"]["left"], 0.2);
        for sep in [";", "x"] {
            let s = op_of(&opts(&format!("trim=10{sep}20{sep}10{sep}20")));
            assert_eq!(s["trim"]["top"], 10.0, "{sep}");
            assert_eq!(s["trim"]["left"], 20.0, "{sep}");
        }
        // Bare side key infers area; rect form keeps its keys.
        assert_eq!(op_of(&opts("trim=(left=800)"))["trim"]["left"], 800.0);
        let r = op_of(&opts(
            "trim=(mode=area,left=10,top=10,width=500,height=300)",
        ));
        assert_eq!(r["trim"]["width"], 500.0);
        // Legacy dotted keys fold into the same object.
        let d = op_of(&opts("trim.top=5,trim.left=10"));
        assert_eq!(d["trim"]["top"], 5.0);
        assert_eq!(d["trim"]["left"], 10.0);
        let db = op_of(&opts(
            "trim=color,trim.border.tolerance=30,trim.border.keep=2",
        ));
        assert_eq!(
            db["trim"],
            serde_json::json!({"mode": "color", "tolerance": 30, "keep": 2.0})
        );
        for raw in [
            "trim=(mode=color,top=5)",
            "trim=(mode=bogus)",
            "trim=1;2;3",
            "trim=(left=abc)",
            "trim=(mode=area,color=%23fff)",
        ] {
            assert!(
                parse_options(raw, &HeaderMap::new(), "example.com").is_err(),
                "{raw}"
            );
        }
    }

    #[test]
    fn fit_new_modes_and_group() {
        for m in ["aspect-crop", "scale-up"] {
            assert_eq!(op_of(&opts(&format!("fit={m}")))["fit"], m);
        }
        let g = op_of(&opts("fit=(mode=contain,upscale=generate)"));
        assert_eq!(
            g["fit"],
            serde_json::json!({"mode": "contain", "upscale": "generate"})
        );
        assert!(parse_options("fit=(upscale=generate)", &HeaderMap::new(), "example.com").is_err());
    }

    #[test]
    fn gravity_group_and_alias() {
        let g = op_of(&opts("gravity=(x=0.5,y=0.3)"));
        assert_eq!(g["gravity"]["x"], 0.5);
        assert_eq!(g["gravity"]["y"], 0.3);
        assert_eq!(op_of(&opts("g=auto"))["gravity"], "auto");
        assert!(parse_options("gravity=(x=0.5)", &HeaderMap::new(), "example.com").is_err());
        assert!(parse_options("gravity=(x=1.5,y=0.3)", &HeaderMap::new(), "example.com").is_err());
    }

    #[test]
    fn border_group_percent_and_padding() {
        let b = op_of(&opts("border=(color=%23ffffff,width=10)"));
        assert_eq!(
            b["border"],
            serde_json::json!({"color": "#ffffff", "width": 10.0})
        );
        let p = op_of(&opts("border=(width=10p)"));
        assert_eq!(p["border"]["width"], "10p");
        // rgba() commas stay inside the group.
        let rgba = op_of(&opts(
            "border=(color=rgba(0,0,0,0),top=5,left=10),width=200",
        ));
        assert_eq!(rgba["border"]["color"], "rgba(0,0,0,0)");
        assert_eq!(rgba["border"]["top"], 5.0);
        assert_eq!(rgba["width"], 200);
        // Legacy WxCOLOR still works.
        let legacy = op_of(&opts("border=5xFF0000"));
        assert_eq!(
            legacy["border"],
            serde_json::json!({"width": 5.0, "color": "#FF0000"})
        );
        // padding defaults its color to transparent.
        let pad = op_of(&opts("padding=10"));
        assert_eq!(
            pad["border"],
            serde_json::json!({"top": 10.0, "right": 10.0, "bottom": 10.0, "left": 10.0, "color": "rgba(0,0,0,0)"})
        );
        let pad_bg = op_of(&opts("padding=10,background=%23ff0000"));
        assert_eq!(pad_bg["border"]["color"], "#ff0000");
    }

    #[test]
    fn quality_tiers_groups_and_slow_connection() {
        assert_eq!(opts("quality=low").output_quality, Some(40));
        assert_eq!(opts("quality=medium-high").output_quality, Some(80));
        assert_eq!(opts("q=50").output_quality, Some(50));
        // slow-connection applies only with slow client hints.
        let mut slow_h = HeaderMap::new();
        slow_h.insert("ect", "2g".parse().unwrap());
        let p = parse_options(
            "quality=(level=80,slow-connection=40)",
            &slow_h,
            "example.com",
        )
        .unwrap();
        assert_eq!(p.output_quality, Some(40));
        let fast = parse_options(
            "quality=(level=80,slow-connection=40)",
            &HeaderMap::new(),
            "example.com",
        )
        .unwrap();
        assert_eq!(fast.output_quality, Some(80));
        let short = parse_options("q=(v=80,sc=40)", &slow_h, "example.com").unwrap();
        assert_eq!(short.output_quality, Some(40));
        // Top-level scq key + the other hint channels.
        let mut rtt = HeaderMap::new();
        rtt.insert("rtt", "400".parse().unwrap());
        assert_eq!(
            parse_options("slow-connection-quality=30", &rtt, "example.com")
                .unwrap()
                .output_quality,
            Some(30)
        );
        let mut sd = HeaderMap::new();
        sd.insert("save-data", "on".parse().unwrap());
        assert_eq!(
            parse_options("scq=low", &sd, "example.com")
                .unwrap()
                .output_quality,
            Some(40)
        );
        let mut dl = HeaderMap::new();
        dl.insert("downlink", "1".parse().unwrap());
        assert_eq!(
            parse_options("scq=30", &dl, "example.com")
                .unwrap()
                .output_quality,
            Some(30)
        );
        // scq ignored on fast connections.
        assert_eq!(
            parse_options("scq=30", &HeaderMap::new(), "example.com")
                .unwrap()
                .output_quality,
            None
        );
    }

    #[test]
    fn width_auto_client_hints_and_ua() {
        // Viewport-Width picks the smallest breakpoint >= it.
        let mut h = HeaderMap::new();
        h.insert("viewport-width", "700".parse().unwrap());
        let p = parse_options("width=auto", &h, "example.com").unwrap();
        assert_eq!(op_of(&p)["width"], 768);
        // Beyond all breakpoints → the largest.
        h.insert("viewport-width", "4000".parse().unwrap());
        let p =
            parse_options("width=(mode=auto,breakpoints=(400,800))", &h, "example.com").unwrap();
        assert_eq!(op_of(&p)["width"], 800);
        // UA fallback: mobile → 768, desktop → 1200 (overridable).
        let mut mob = HeaderMap::new();
        mob.insert(
            header::USER_AGENT,
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0)".parse().unwrap(),
        );
        assert_eq!(
            op_of(&parse_options("width=auto", &mob, "example.com").unwrap())["width"],
            768
        );
        assert_eq!(
            op_of(&parse_options("width=(m=auto,mb=600,dt=1400)", &mob, "example.com").unwrap())
                ["width"],
            600
        );
        assert_eq!(op_of(&opts("width=auto"))["width"], 1200);
        assert!(parse_options("width=(mode=fixed)", &HeaderMap::new(), "example.com").is_err());
    }

    #[test]
    fn metadata_wire_and_compression_and_flip() {
        for m in ["none", "copyright", "keep"] {
            let p = opts(&format!("metadata={m}"));
            assert_eq!(p.wire_metadata.as_deref(), Some(m));
            assert!(!p.info);
        }
        let p = opts("metadata=exif");
        assert!(p.info);
        assert!(p.wire_metadata.is_none());
        for raw in ["metadata=true", "metadata=false"] {
            assert!(
                parse_options(raw, &HeaderMap::new(), "example.com").is_err(),
                "{raw}"
            );
        }
        assert_eq!(
            opts("compression=fast").output_format.as_deref(),
            Some("image/jpeg")
        );
        assert_eq!(
            opts("format=webp,compression=fast")
                .output_format
                .as_deref(),
            Some("image/jpeg")
        );
        for f in ["h", "v", "hv"] {
            assert_eq!(op_of(&opts(&format!("flip={f}")))["flip"], f);
        }
        assert!(parse_options("flip=d", &HeaderMap::new(), "example.com").is_err());
    }

    #[test]
    fn dpr_scales_pixel_lengths() {
        let p = opts("dpr=2,trim=10;10;10;10,border=(width=5),padding=6");
        let op = op_of(&p);
        assert_eq!(op["trim"]["top"], 20.0);
        assert_eq!(op["border"]["width"], 10.0);
        // padding sides merge with the border width; the padding color
        // fills in transparent when none is set.
        assert_eq!(op["border"]["top"], 12.0);
        assert_eq!(op["border"]["color"], "rgba(0,0,0,0)");
        // Percents and fractions do not scale — the facade resolves
        // them against the axis.
        let p = opts("dpr=2,trim=(mode=area,top=10p,left=0.1)");
        let op = op_of(&p);
        assert_eq!(op["trim"]["top"], "10p");
        assert_eq!(op["trim"]["left"], 0.1);
        // dpr is capped at 2 upstream.
        assert!(parse_options("dpr=3", &HeaderMap::new(), "example.com").is_err());
        assert!(parse_options("dpr=2", &HeaderMap::new(), "example.com").is_ok());
    }

    #[test]
    fn looks_like_svg_sniffs_markup_not_magic() {
        assert!(looks_like_svg(b"<svg xmlns=\"x\"/>"));
        assert!(looks_like_svg(b"  \n<svg"));
        assert!(looks_like_svg(b"<?xml version=\"1.0\"?><svg/>"));
        // UTF-16 BOMs — xml-rs decodes them, so the gate must too.
        assert!(looks_like_svg(b"\xFF\xFE<\x00s\x00v\x00g\x00"));
        assert!(looks_like_svg(b"\xFE\xFF\x00<\x00?\x00x\x00m\x00l"));
        assert!(!looks_like_svg(b"\x89PNG\r\n\x1a\n"));
        assert!(!looks_like_svg(b"<html><svg/></html>")); // no leading <
        assert!(!looks_like_svg(b"random text"));
    }

    #[test]
    fn sanitize_svg_strips_scripts_and_event_handlers() {
        let out = sanitize_svg(
            br#"<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script><rect width="4" onload="x()"/></svg>"#,
        )
        .unwrap();
        let s = String::from_utf8(out).unwrap();
        assert!(!s.contains("script"), "{s}");
        assert!(!s.contains("onload"), "{s}");
        assert!(s.contains("<rect"), "{s}");
    }

    #[test]
    fn sanitize_svg_relativizes_urls_and_filters_data() {
        let out = sanitize_svg(
            br##"<svg xmlns="http://www.w3.org/2000/svg"><feImage href="https://e.com/x.png"/><feImage href="data:text/html,xx"/><feImage href="data:image/png;base64,AAAA"/></svg>"##,
        )
        .unwrap();
        let s = String::from_utf8(out).unwrap();
        assert!(s.contains("href=\"/x.png\""), "{s}");
        assert!(s.contains("href=\"data:image/png;base64,AAAA\""), "{s}");
        assert!(!s.contains("data:text/html"), "{s}");
    }

    #[test]
    fn sanitize_svg_rejects_malformed_and_non_svg() {
        assert!(sanitize_svg(b"<svg xmlns=\"x\"><rect").is_err());
        assert!(sanitize_svg(b"<html><body>x</body></html>").is_err());
        // The sniff gate can pass a non-SVG XML doc — sanitize must
        // still fail closed (no acceptable root element).
        assert!(sanitize_svg(b"<?xml version=\"1.0\"?><html/>").is_err());
    }

    fn ops_of(p: &Parsed) -> serde_json::Value {
        serde_json::from_str(&p.transforms).unwrap()
    }

    #[test]
    fn draw_entry_maps_to_paired_ops() {
        let p = opts("width=800,draw=((url='/logo.png',bottom=5,right=5,fit=contain,width=100,opacity=0.8),(url='/wm.png',repeat=x))");
        assert_eq!(p.draws.len(), 2);
        assert_eq!(p.draws[0].path, "/logo.png");
        assert_eq!(p.draws[1].path, "/wm.png");
        let ops = ops_of(&p);
        assert_eq!(ops.as_array().unwrap().len(), 4);
        assert_eq!(ops[0], serde_json::json!({"width": 800}));
        // Overlay transform op carries imageIndex + percentBasis.
        assert_eq!(
            ops[1],
            serde_json::json!({"imageIndex": 1, "percentBasis": 0, "fit": "contain", "width": 100.0})
        );
        assert_eq!(
            ops[2],
            serde_json::json!({"drawImageIndex": 1, "targetImageIndex": 0, "bottom": 5.0, "right": 5.0, "opacity": 0.8})
        );
        // No transform keys → draw op only.
        assert_eq!(
            ops[3],
            serde_json::json!({"drawImageIndex": 2, "targetImageIndex": 0, "repeat": "x"})
        );
    }

    #[test]
    fn draw_percent_dims_and_dpr_scaling() {
        let p = opts("dpr=2,draw=((url='/l.png',width='25p',height='50p',right=5))");
        let ops = ops_of(&p);
        // "Np" passes through for the facade to resolve against the
        // base canvas; px values and offsets scale with dpr.
        assert_eq!(ops[1]["width"], "25p");
        assert_eq!(ops[1]["height"], "50p");
        assert_eq!(ops[1]["percentBasis"], 0);
        assert_eq!(ops[2]["right"], 10.0);
        // px dims scale too.
        let p2 = opts("dpr=2,draw=((url='/l.png',width=40))");
        assert_eq!(ops_of(&p2)[1]["width"], 80.0);
    }

    #[test]
    fn draw_unwrapped_single_entry_and_url_forms() {
        // Bare `draw=(k=v,...)` reads as one entry.
        let p = opts("draw=(url='/l.png',top=0)");
        assert_eq!(p.draws.len(), 1);
        // Same-origin absolute URL rewrites to its path.
        let p2 = opts("draw=((url='https://example.com/a/b.png'))");
        assert_eq!(p2.draws[0].path, "/a/b.png");
        // Bare relative segment.
        let p3 = opts("draw=((url='l.png'))");
        assert_eq!(p3.draws[0].path, "/l.png");
    }

    #[test]
    fn draw_bad_entries_fail_closed() {
        for (raw, code) in [
            ("draw=((text='HI'))", 9423),           // font required
            ("draw=((font=(url='/f.otf')))", 9423), // text-only key, no url
            ("draw=((text='HI',url='/l.png',font=(url='/f.otf')))", 9423), // url is image-only
            ("draw=((text='HI',font=(url='/f.otf'),width=50))", 9423), // transform on text
            ("draw=((text='HI',font='/f.otf'))", 9423), // font must be a group
            ("draw=((text='HI',font=(href='/f.otf')))", 9423), // font group url only
            ("draw=((size=20))", 9423),             // text key without text
            ("draw=((bottom=5))", 9423),            // url required
            ("draw=((url='/l.png',left=1,right=2))", 9423), // axis conflict
            ("draw=((url='/l.png',top=0,bottom=0))", 9423),
            ("draw=((url='/l.png',bogus=1))", 9423),
            ("draw=((url='/l.png',opacity=1.5))", 9423),
            ("draw=((url='/l.png',composite=screen))", 9423),
            ("draw=((url='/l.png',width=0p))", 9423),
            ("draw=((url='//evil.com/l.png'))", 9423), // scheme-relative
            ("draw=foo", 9423),                        // not a group
            ("draw=((url='https://evil.com/l.png'))", 9401), // foreign host
            (
                "draw=((text='HI',font=(url='https://evil.com/f.otf')))",
                9401,
            ), // foreign font
        ] {
            assert_eq!(
                parse_options(raw, &HeaderMap::new(), "example.com")
                    .err()
                    .unwrap(),
                code,
                "{raw}"
            );
        }
    }

    #[test]
    fn draw_text_entry_maps_to_spec_and_font_path() {
        // A text entry fetches its font same-origin like an overlay;
        // the spec rides `draw_text` and emits only the draw op
        // (transform params are image-entry-only).
        let p = opts("draw=((text='HI',font=(url='/f.otf'),color=rgb(0,0,0),size=96,top=40))");
        assert_eq!(p.draws.len(), 1);
        assert_eq!(p.draws[0].path, "/f.otf");
        assert_eq!(
            p.draws[0].text_spec.as_deref(),
            Some(r#"{"color":"rgb(0,0,0)","size":96.0,"text":"HI"}"#)
        );
        let ops = ops_of(&p);
        assert_eq!(ops.as_array().unwrap().len(), 2);
        assert_eq!(
            ops[1],
            serde_json::json!({"drawImageIndex": 1, "targetImageIndex": 0, "top": 40.0})
        );
        // Mixed image+text entries keep one index space in order.
        let p2 = opts("draw=((url='/o.png',top=0),(text='T',font=(url='/f.otf'),left=4))");
        assert_eq!(p2.draws.len(), 2);
        assert!(p2.draws[0].text_spec.is_none());
        assert_eq!(p2.draws[1].text_spec.as_deref(), Some(r#"{"text":"T"}"#));
        let ops2 = ops_of(&p2);
        assert_eq!(ops2[1]["drawImageIndex"], 1);
        assert_eq!(ops2[2]["drawImageIndex"], 2);
        // dpr scales pixel offsets on text ops too.
        let p3 = opts("dpr=2,draw=((text='HI',font=(url='/f.otf'),top=10))");
        assert_eq!(ops_of(&p3)[1]["top"], 20.0);
    }

    #[test]
    fn draw_entry_groups_and_gravity_forms() {
        // Structured groups inside entries type like the top-level
        // options — gravity injects mode:"remainder" for the facade.
        let p = opts("draw=((url='/l.png',gravity=(x=0.25,y=0.75),sharpen=(mode=gaussian,amount=2,sigma=1),fit=(mode=crop)))");
        let ops = ops_of(&p);
        assert_eq!(
            ops[1]["gravity"],
            serde_json::json!({"x": 0.25, "y": 0.75, "mode": "remainder"})
        );
        assert_eq!(
            ops[1]["sharpen"],
            serde_json::json!({"mode": "gaussian", "amount": 2.0, "sigma": 1.0})
        );
        assert_eq!(ops[1]["fit"], serde_json::json!({"mode": "crop"}));
        // Bare gravity fractions map the same way.
        let p2 = opts("draw=((url='/l.png',gravity=0.25x0.75))");
        assert_eq!(
            ops_of(&p2)[1]["gravity"],
            serde_json::json!({"x": 0.25, "y": 0.75, "mode": "remainder"})
        );
    }
}
