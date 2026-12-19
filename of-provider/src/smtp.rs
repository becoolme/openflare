//! Minimal SMTP relay for the email `smtp` adapter: EHLO → optional
//! STARTTLS/implicit TLS → `AUTH LOGIN` → MAIL/RCPT/DATA → QUIT.
//!
//! Deliberately small: no PIPELINING, no 8BITMIME negotiation —
//! bodies are base64-encoded 7-bit-safe text, so any RFC5321 relay
//! accepts them. Multi-line replies are consumed until the
//! `NNN `-terminated line and every line is kept (EHLO capabilities
//! live on the continuation lines). All socket I/O is bounded by the
//! adapter timeout and replies are capped (4KiB/line, 64 lines, 64KiB
//! total) — each line read stops at the cap, so a hostile or hung
//! server cannot stall or flood us.

use crate::email::{EmailError, NormalizedAttachment, NormalizedEmail, SmtpTls};
use base64::Engine;
use std::borrow::Cow;
use std::io;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

const MAX_REPLY_LINE: usize = 4096;
const MAX_REPLY_LINES: usize = 64;
const MAX_REPLY_BYTES: usize = 64 * 1024;
/// Longest unfolded header line we emit before switching to RFC 2047
/// encoded words (RFC 5322 hard limit is 998).
const MAX_PLAIN_HEADER_VALUE: usize = 900;

enum Stream {
    Plain(BufReader<tokio::net::TcpStream>),
    Tls(BufReader<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>),
}

impl Stream {
    async fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.get_mut().write_all(bytes).await,
            Self::Tls(s) => s.get_mut().write_all(bytes).await,
        }
    }
    async fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.get_mut().flush().await,
            Self::Tls(s) => s.get_mut().flush().await,
        }
    }
}

fn io_err(e: io::Error) -> EmailError {
    EmailError::unavailable(format!("smtp io: {e}"))
}

fn smtp_reject(code: u16, line: &str) -> EmailError {
    let retryable = (400..500).contains(&code);
    EmailError {
        code: Cow::Borrowed("E_DELIVERY_FAILED"),
        message: format!("smtp rejected ({code}): {}", line.trim()),
        retryable,
    }
}

/// One complete server reply: the final code plus every line
/// (`NNN-…` continuations and the `NNN …` terminator), CRLF-trimmed.
#[derive(Debug)]
struct Reply {
    code: u16,
    lines: Vec<String>,
}

impl Reply {
    fn last(&self) -> &str {
        self.lines.last().map_or("", String::as_str)
    }

    /// EHLO extension keywords (RFC 5321 §4.1.1.1): the first line is
    /// the server greeting; each later line's first word is a keyword.
    fn has_extension(&self, keyword: &str) -> bool {
        self.lines.iter().skip(1).any(|l| {
            l.get(4..)
                .and_then(|t| t.split_whitespace().next())
                .is_some_and(|k| k.eq_ignore_ascii_case(keyword))
        })
    }
}

/// Read one line, never buffering more than `MAX_REPLY_LINE` bytes.
async fn read_line_capped<R: AsyncBufRead + Unpin>(r: &mut R) -> Result<String, EmailError> {
    let mut buf = Vec::new();
    (&mut *r)
        .take(MAX_REPLY_LINE as u64 + 1)
        .read_until(b'\n', &mut buf)
        .await
        .map_err(io_err)?;
    if buf.is_empty() || buf.len() > MAX_REPLY_LINE || buf.last() != Some(&b'\n') {
        return Err(EmailError::unavailable("smtp reply line lost/oversized"));
    }
    String::from_utf8(buf).map_err(|_| EmailError::unavailable("smtp malformed reply"))
}

/// Read one (possibly multi-line) reply.
async fn read_reply<R: AsyncBufRead + Unpin>(r: &mut R) -> Result<Reply, EmailError> {
    let mut lines = Vec::new();
    let mut total = 0usize;
    for _ in 0..MAX_REPLY_LINES {
        let raw = read_line_capped(r).await?;
        total += raw.len();
        if total > MAX_REPLY_BYTES {
            return Err(EmailError::unavailable("smtp reply oversized"));
        }
        let line = raw.trim_end().to_string();
        if line.len() < 4
            || !line.as_bytes()[..3].iter().all(u8::is_ascii_digit)
            || !matches!(line.as_bytes()[3], b' ' | b'-')
        {
            return Err(EmailError::unavailable("smtp malformed reply"));
        }
        // "250-text" continues; "250 text" terminates.
        let done = line.as_bytes()[3] == b' ';
        let code: u16 = line[..3].parse().unwrap_or(500);
        lines.push(line);
        if done {
            return Ok(Reply { code, lines });
        }
    }
    Err(EmailError::unavailable("smtp reply never terminated"))
}

async fn reply(s: &mut Stream) -> Result<Reply, EmailError> {
    match s {
        Stream::Plain(r) => read_reply(r).await,
        Stream::Tls(r) => read_reply(r).await,
    }
}

async fn expect(s: &mut Stream, sent: &str, want: &[u16]) -> Result<Reply, EmailError> {
    s.write_all(sent.as_bytes()).await.map_err(io_err)?;
    s.flush().await.map_err(io_err)?;
    let r = reply(s).await?;
    if !want.contains(&r.code) {
        return Err(smtp_reject(r.code, r.last()));
    }
    Ok(r)
}

fn dot_stuff(body: &str) -> String {
    let mut out = String::with_capacity(body.len() + 64);
    for line in body.split_inclusive('\n') {
        if line.starts_with('.') {
            out.push('.');
        }
        out.push_str(line);
    }
    if !out.ends_with("\r\n") {
        if out.ends_with('\n') {
            out.push('\r');
        } else {
            out.push_str("\r\n");
        }
    }
    out
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// RFC 2047 `B` encoded words, each ≤ 75 chars (≤ 45 raw bytes, split
/// on char boundaries), folded onto continuation lines.
fn encoded_words(v: &str) -> String {
    let mut words = Vec::new();
    let mut chunk = String::new();
    for c in v.chars() {
        if chunk.len() + c.len_utf8() > 45 {
            words.push(format!("=?UTF-8?B?{}?=", b64(chunk.as_bytes())));
            chunk.clear();
        }
        chunk.push(c);
    }
    if !chunk.is_empty() || words.is_empty() {
        words.push(format!("=?UTF-8?B?{}?=", b64(chunk.as_bytes())));
    }
    words.join("\r\n ")
}

/// Unstructured header value (Subject, custom headers). Inputs are
/// validated control-free upstream; CR/LF are still neutralised here so
/// the writer never emits a raw line break from a value.
fn encode_header_value(v: &str) -> String {
    let v: Cow<'_, str> = if v.contains(['\r', '\n']) {
        Cow::Owned(v.replace(['\r', '\n'], " "))
    } else {
        Cow::Borrowed(v)
    };
    if v.is_ascii() && v.len() <= MAX_PLAIN_HEADER_VALUE {
        return v.into_owned();
    }
    encoded_words(&v)
}

/// RFC 5322 display name: atoms pass through, ASCII with specials
/// becomes a quoted-string, non-ASCII becomes encoded words.
fn encode_display_name(n: &str) -> String {
    let atext = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~ ".contains(&b);
    if n.is_ascii() && n.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        if n.bytes().all(atext) && !n.starts_with(' ') && !n.ends_with(' ') {
            return n.to_string();
        }
        if n.len() <= MAX_PLAIN_HEADER_VALUE {
            return quoted_string(n);
        }
    }
    encoded_words(n)
}

/// RFC 5322/2045 quoted-string; the caller guarantees no CTLs.
fn quoted_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        if matches!(c, '"' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

fn mime_addr(a: &crate::email::Addr) -> String {
    match &a.name {
        Some(n) => format!("{} <{}>", encode_display_name(n), a.email),
        None => a.email.clone(),
    }
}

/// `name`/`filename` MIME parameter: quoted-string for printable ASCII,
/// RFC 2231 `param*=UTF-8''…` percent-encoding otherwise.
fn mime_param(name: &str, value: &str) -> String {
    if value.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        return format!("{name}={}", quoted_string(value));
    }
    let mut enc = String::with_capacity(value.len() * 3);
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || b"!#$&+-.^_`|~".contains(&b) {
            enc.push(b as char);
        } else {
            enc.push_str(&format!("%{b:02X}"));
        }
    }
    format!("{name}*=UTF-8''{enc}")
}

/// Multipart boundary from the OS CSPRNG (UUIDv4). The `=_` prefix
/// cannot occur in base64 output, and every part body here is base64,
/// so no delimiter line can appear inside encoded content; the role tag
/// keeps nested boundaries distinct and non-prefixing.
fn boundary(role: &str) -> String {
    format!("=_of_{role}_{}", uuid::Uuid::new_v4().simple())
}

fn attachment_part(out: &mut String, b: &str, att: &NormalizedAttachment) {
    // Defensive: the validator already rejects bad values; never emit
    // one that slipped past it.
    let mt = crate::email::normalize_mime_type(&att.mime_type)
        .unwrap_or_else(|| "application/octet-stream".to_string());
    let disp = if att.disposition == "inline" {
        "inline"
    } else {
        "attachment"
    };
    let filename = att.filename.replace(|c: char| c.is_ascii_control(), "_");
    out.push_str(&format!(
        "--{b}\r\nContent-Type: {mt};\r\n {}\r\nContent-Disposition: {disp};\r\n {}\r\n",
        mime_param("name", &filename),
        mime_param("filename", &filename),
    ));
    if let Some(id) = att
        .content_id
        .as_deref()
        .filter(|id| crate::email::valid_content_id(id))
    {
        out.push_str(&format!("Content-ID: <{id}>\r\n"));
    }
    out.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
    out.push_str(&wrap_b64(&b64(&att.content)));
    out.push_str("\r\n");
}

fn text_part(out: &mut String, b: &str, ct: &str, body: &str) {
    out.push_str(&format!(
        "--{b}\r\nContent-Type: {ct}\r\nContent-Transfer-Encoding: base64\r\n\r\n"
    ));
    out.push_str(&wrap_b64(&b64(body.as_bytes())));
    out.push_str("\r\n");
}

fn build_mime(msg: &NormalizedEmail) -> String {
    let mut out = String::with_capacity(4096);
    let mut h = |k: &str, v: &str| {
        out.push_str(k);
        out.push_str(": ");
        out.push_str(v);
        out.push_str("\r\n");
    };
    h("From", &mime_addr(&msg.from));
    h(
        "To",
        &msg.to
            .iter()
            .map(mime_addr)
            .collect::<Vec<_>>()
            .join(",\r\n "),
    );
    if !msg.cc.is_empty() {
        h(
            "Cc",
            &msg.cc
                .iter()
                .map(mime_addr)
                .collect::<Vec<_>>()
                .join(",\r\n "),
        );
    }
    if let Some(rt) = &msg.reply_to {
        h("Reply-To", &mime_addr(rt));
    }
    h("Subject", &encode_header_value(&msg.subject));
    h("MIME-Version", "1.0");
    h(
        "Message-ID",
        &format!("<{}.of@of-provider.local>", uuid::Uuid::new_v4().simple()),
    );
    for (k, v) in &msg.headers {
        h(k, &encode_header_value(v));
    }

    const TEXT: &str = "text/plain; charset=utf-8";
    const HTML: &str = "text/html; charset=utf-8";
    let b_mixed = boundary("mixed");
    let b_alt = boundary("alt");
    let has_atts = !msg.attachments.is_empty();
    let both = msg.text.is_some() && msg.html.is_some();
    if has_atts {
        h(
            "Content-Type",
            &format!("multipart/mixed; boundary=\"{b_mixed}\""),
        );
    } else if both {
        h(
            "Content-Type",
            &format!("multipart/alternative; boundary=\"{b_alt}\""),
        );
    } else {
        let (ct, body) = match (&msg.text, &msg.html) {
            (Some(t), _) => (TEXT, t.as_str()),
            (_, Some(h)) => (HTML, h.as_str()),
            _ => unreachable!("validated: one of text/html"),
        };
        h("Content-Type", ct);
        h("Content-Transfer-Encoding", "base64");
        out.push_str("\r\n");
        out.push_str(&wrap_b64(&b64(body.as_bytes())));
        return out;
    }
    out.push_str("\r\n");

    if both {
        // multipart/alternative — either the whole body or the first
        // part of the outer multipart/mixed. Always closed here, before
        // any attachment is written.
        if has_atts {
            out.push_str(&format!(
                "--{b_mixed}\r\nContent-Type: multipart/alternative; boundary=\"{b_alt}\"\r\n\r\n"
            ));
        }
        text_part(&mut out, &b_alt, TEXT, msg.text.as_deref().unwrap_or(""));
        text_part(&mut out, &b_alt, HTML, msg.html.as_deref().unwrap_or(""));
        out.push_str(&format!("--{b_alt}--\r\n"));
        if !has_atts {
            return out;
        }
    } else if let Some(t) = &msg.text {
        text_part(&mut out, &b_mixed, TEXT, t);
    } else if let Some(h) = &msg.html {
        text_part(&mut out, &b_mixed, HTML, h);
    }

    for att in &msg.attachments {
        attachment_part(&mut out, &b_mixed, att);
    }
    out.push_str(&format!("--{b_mixed}--\r\n"));
    out
}

fn wrap_b64(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + s.len() / 38);
    for chunk in s.as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push_str("\r\n");
    }
    out
}

/// One relay round-trip. The `mail_from`/`rcpt` lists come from the
/// validated builder (restrictions already applied upstream).
#[allow(clippy::too_many_arguments)]
pub async fn relay(
    host: &str,
    port: u16,
    tls: SmtpTls,
    username: Option<&str>,
    password: Option<&str>,
    helo: &str,
    timeout: std::time::Duration,
    msg: &NormalizedEmail,
) -> Result<String, EmailError> {
    tokio::time::timeout(
        timeout,
        relay_inner(host, port, tls, username, password, helo, msg),
    )
    .await
    .map_err(|_| EmailError::unavailable("smtp relay timed out"))?
}

async fn relay_inner(
    host: &str,
    port: u16,
    tls: SmtpTls,
    username: Option<&str>,
    password: Option<&str>,
    helo: &str,
    msg: &NormalizedEmail,
) -> Result<String, EmailError> {
    let tcp = tokio::net::TcpStream::connect((host, port))
        .await
        .map_err(io_err)?;
    tcp.set_nodelay(true).ok();
    let mut s = match tls {
        SmtpTls::Implicit => Stream::Tls(BufReader::new(tls_wrap(tcp, host).await?)),
        _ => Stream::Plain(BufReader::new(tcp)),
    };
    let greeting = reply(&mut s).await?;
    if greeting.code != 220 {
        return Err(smtp_reject(greeting.code, greeting.last()));
    }
    let caps = expect(&mut s, &format!("EHLO {helo}\r\n"), &[250]).await?;
    if matches!(tls, SmtpTls::StartTls) {
        if !caps.has_extension("STARTTLS") {
            return Err(EmailError::unavailable("smtp server lacks STARTTLS"));
        }
        expect(&mut s, "STARTTLS\r\n", &[220]).await?;
        let Stream::Plain(reader) = s else {
            return Err(EmailError::unavailable("smtp tls state"));
        };
        let tls_stream = tls_wrap(reader.into_inner(), host).await?;
        s = Stream::Tls(BufReader::new(tls_stream));
        expect(&mut s, &format!("EHLO {helo}\r\n"), &[250]).await?;
    }
    if let (Some(u), Some(p)) = (username, password) {
        let b = &base64::engine::general_purpose::STANDARD;
        expect(&mut s, "AUTH LOGIN\r\n", &[334]).await?;
        expect(&mut s, &format!("{}\r\n", b.encode(u)), &[334]).await?;
        expect(&mut s, &format!("{}\r\n", b.encode(p)), &[235]).await?;
    }
    expect(
        &mut s,
        &format!("MAIL FROM:<{}>\r\n", msg.from.email),
        &[250],
    )
    .await?;
    for a in msg.to.iter().chain(msg.cc.iter()).chain(msg.bcc.iter()) {
        expect(&mut s, &format!("RCPT TO:<{}>\r\n", a.email), &[250, 251]).await?;
    }
    expect(&mut s, "DATA\r\n", &[354]).await?;
    let body = dot_stuff(&build_mime(msg));
    s.write_all(body.as_bytes()).await.map_err(io_err)?;
    s.write_all(b".\r\n").await.map_err(io_err)?;
    s.flush().await.map_err(io_err)?;
    let done = reply(&mut s).await?;
    let _ = expect(&mut s, "QUIT\r\n", &[221, 250]).await;
    if done.code != 250 {
        return Err(smtp_reject(done.code, done.last()));
    }
    let line = done.last();
    // Queue id out of the 250 reply text when present.
    let id = line
        .split_whitespace()
        .nth(1)
        .filter(|t| t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        .map(str::to_string)
        .unwrap_or_else(|| {
            format!(
                "smtp-{:x}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos() as u64)
            )
        });
    Ok(id)
}

async fn tls_wrap(
    tcp: tokio::net::TcpStream,
    host: &str,
) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>, EmailError> {
    use rustls::pki_types::ServerName;
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    // The crypto provider must be named explicitly: the workspace
    // unifies rustls with BOTH ring and aws-lc-rs (reqwest pulls ring,
    // the bare `rustls` dep pulls aws-lc-rs), so the feature-default
    // `ClientConfig::builder()` cannot resolve a provider and panics.
    let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| EmailError::unavailable(format!("smtp tls versions: {e}")))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let name = ServerName::try_from(host.to_string())
        .map_err(|_| EmailError::unavailable("smtp host not a valid TLS name"))?;
    tokio_rustls::TlsConnector::from(std::sync::Arc::new(config))
        .connect(name, tcp)
        .await
        .map_err(|e| EmailError::unavailable(format!("smtp tls: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::email::Addr;
    use tokio::io::AsyncWriteExt;

    fn addr(e: &str) -> Addr {
        Addr {
            email: e.to_string(),
            name: None,
        }
    }

    fn att(name: &str, mt: &str, cid: Option<&str>, content: &[u8]) -> NormalizedAttachment {
        NormalizedAttachment {
            filename: name.to_string(),
            mime_type: mt.to_string(),
            disposition: if cid.is_some() {
                "inline"
            } else {
                "attachment"
            }
            .to_string(),
            content_id: cid.map(str::to_string),
            content: content.to_vec(),
        }
    }

    fn msg(
        text: Option<&str>,
        html: Option<&str>,
        attachments: Vec<NormalizedAttachment>,
    ) -> NormalizedEmail {
        NormalizedEmail {
            from: addr("from@example.com"),
            to: vec![addr("to@example.com")],
            cc: vec![],
            bcc: vec![],
            subject: "hi".into(),
            html: html.map(str::to_string),
            text: text.map(str::to_string),
            reply_to: None,
            attachments,
            headers: vec![],
        }
    }

    /// Minimal RFC 2046 multipart reader: splits `body` on delimiter
    /// lines of `boundary`. Returns the parts (each `(headers, body)`)
    /// and the epilogue; panics unless the close delimiter is present.
    fn split_multipart<'a>(body: &'a str, boundary: &str) -> (Vec<(&'a str, &'a str)>, &'a str) {
        let open = format!("--{boundary}\r\n");
        let close = format!("--{boundary}--\r\n");
        let close_at = body
            .match_indices(&close)
            .map(|(i, _)| i)
            .find(|&i| i == 0 || body[..i].ends_with("\r\n"))
            .unwrap_or_else(|| panic!("boundary {boundary} never closed"));
        let inner = &body[..close_at];
        let epilogue = &body[close_at + close.len()..];
        let mut parts = Vec::new();
        let mut starts: Vec<usize> = inner
            .match_indices(&open)
            .map(|(i, _)| i)
            .filter(|&i| i == 0 || inner[..i].ends_with("\r\n"))
            .collect();
        assert!(!starts.is_empty(), "no parts for {boundary}");
        starts.push(inner.len());
        for w in starts.windows(2) {
            let part = &inner[w[0] + open.len()..w[1]];
            let (headers, body) = part.split_once("\r\n\r\n").expect("part header/body split");
            parts.push((headers, body));
        }
        (parts, epilogue)
    }

    fn boundary_param(headers: &str) -> String {
        let i = headers.find("boundary=\"").expect("boundary param") + 10;
        headers[i..].split('"').next().unwrap().to_string()
    }

    fn decode_b64_body(body: &str) -> Vec<u8> {
        let joined: String = body.split_whitespace().collect();
        base64::engine::general_purpose::STANDARD
            .decode(joined)
            .expect("base64 part body")
    }

    #[test]
    fn mime_text_html_attachments_nests_and_closes_correctly() {
        let m = msg(
            Some("plain body"),
            Some("<p>html body</p>"),
            vec![
                att("report.pdf", "application/pdf", None, b"%PDF-1.4 data"),
                att("logo.png", "image/png", Some("logo@x"), b"\x89PNG bytes"),
            ],
        );
        let raw = build_mime(&m);
        let (top, body) = raw.split_once("\r\n\r\n").unwrap();
        assert!(top.contains("Content-Type: multipart/mixed;"));
        let b_mixed = boundary_param(top);

        let (parts, epilogue) = split_multipart(body, &b_mixed);
        assert_eq!(epilogue, "", "nothing may follow the outer close");
        assert_eq!(parts.len(), 3, "alternative + two attachments");
        assert!(
            raw.ends_with(&format!("--{b_mixed}--\r\n")),
            "mixed closes last"
        );
        assert_eq!(raw.matches(&format!("--{b_mixed}--")).count(), 1);

        // Part 1: the alternative, fully closed inside the mixed part.
        let (alt_h, alt_body) = parts[0];
        assert!(alt_h.contains("multipart/alternative"));
        let b_alt = boundary_param(alt_h);
        assert_ne!(b_alt, b_mixed);
        assert!(!b_alt.starts_with(&b_mixed) && !b_mixed.starts_with(&b_alt));
        let (alts, alt_epilogue) = split_multipart(alt_body, &b_alt);
        assert_eq!(alt_epilogue, "");
        assert_eq!(alts.len(), 2);
        assert!(alts[0].0.contains("text/plain"));
        assert_eq!(decode_b64_body(alts[0].1), b"plain body");
        assert!(alts[1].0.contains("text/html"));
        assert_eq!(decode_b64_body(alts[1].1), b"<p>html body</p>");
        let alt_close = raw.find(&format!("--{b_alt}--")).unwrap();
        let first_att = raw.find("report.pdf").unwrap();
        assert!(
            alt_close < first_att,
            "alternative closes before attachments"
        );

        // Parts 2-3: attachments are real, decodable parts.
        let (h1, b1) = parts[1];
        assert!(h1.contains("Content-Type: application/pdf;\r\n name=\"report.pdf\""));
        assert!(h1.contains("Content-Disposition: attachment;\r\n filename=\"report.pdf\""));
        assert_eq!(decode_b64_body(b1), b"%PDF-1.4 data");
        let (h2, b2) = parts[2];
        assert!(h2.contains("Content-Disposition: inline;"));
        assert!(h2.contains("\r\nContent-ID: <logo@x>"));
        assert_eq!(decode_b64_body(b2), b"\x89PNG bytes");
    }

    #[test]
    fn mime_alternative_only_closes_alt() {
        let raw = build_mime(&msg(Some("t"), Some("<b>h</b>"), vec![]));
        let (top, body) = raw.split_once("\r\n\r\n").unwrap();
        assert!(top.contains("multipart/alternative"));
        let b_alt = boundary_param(top);
        let (parts, epi) = split_multipart(body, &b_alt);
        assert_eq!((parts.len(), epi), (2, ""));
        assert!(!raw.contains("=_of_mixed_"));
    }

    #[test]
    fn mime_single_body_with_attachment() {
        let raw = build_mime(&msg(
            None,
            Some("<i>x</i>"),
            vec![att("a.txt", "text/plain", None, b"abc")],
        ));
        let (top, body) = raw.split_once("\r\n\r\n").unwrap();
        let b_mixed = boundary_param(top);
        let (parts, epi) = split_multipart(body, &b_mixed);
        assert_eq!((parts.len(), epi), (2, ""));
        assert!(parts[0].0.contains("text/html"));
        assert_eq!(decode_b64_body(parts[1].1), b"abc");
    }

    #[test]
    fn mime_filename_is_escaped_or_rfc2231_encoded() {
        let raw = build_mime(&msg(
            Some("t"),
            None,
            vec![
                att(r#"q"uo\te.txt"#, "text/plain", None, b"1"),
                att("résumé 1.pdf", "application/pdf", None, b"2"),
            ],
        ));
        assert!(raw.contains(r#"filename="q\"uo\\te.txt""#));
        assert!(raw.contains("filename*=UTF-8''r%C3%A9sum%C3%A9%201.pdf"));
        assert!(raw.contains("name*=UTF-8''r%C3%A9sum%C3%A9%201.pdf"));
    }

    #[test]
    fn mime_type_parameters_reach_content_type() {
        let raw = build_mime(&msg(
            Some("t"),
            None,
            vec![att(
                "invite.ics",
                "text/calendar; method=REQUEST; charset=\"utf-8\"",
                None,
                b"BEGIN:VCALENDAR",
            )],
        ));
        assert!(raw.contains(
            "Content-Type: text/calendar; method=REQUEST; charset=\"utf-8\";\r\n name=\"invite.ics\""
        ));
    }

    #[test]
    fn mime_defensive_against_unvalidated_attachment_fields() {
        // Bypassing validate_send must still not yield extra header lines.
        let raw = build_mime(&msg(
            Some("t"),
            None,
            vec![att(
                "a\r\nX-Evil: 1.txt",
                "text/plain\r\nX-Evil: 1",
                Some("id>\r\nX-Evil: 1"),
                b"1",
            )],
        ));
        assert!(!raw.contains("\r\nX-Evil"));
        assert!(raw.contains("Content-Type: application/octet-stream;"));
        assert!(!raw.contains("Content-ID"));
    }

    #[test]
    fn headers_neutralise_line_breaks_and_encode_long_or_non_ascii() {
        assert_eq!(encode_header_value("a\r\nB: c"), "a  B: c");
        let enc = encode_header_value(&"é".repeat(200));
        assert!(enc.lines().all(|l| l.trim_start().len() <= 75));
        assert!(enc.starts_with("=?UTF-8?B?"));
        assert_eq!(encode_display_name("Jane Doe"), "Jane Doe");
        assert_eq!(
            encode_display_name(r#"Doe, "J" <x@y>"#),
            r#""Doe, \"J\" <x@y>""#
        );
        assert!(encode_display_name("Zoë").starts_with("=?UTF-8?B?"));
    }

    #[test]
    fn boundaries_are_distinct_and_base64_safe() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..1000 {
            let b = boundary("mixed");
            assert!(b.len() <= 70);
            assert!(b.starts_with("=_"));
            assert!(seen.insert(b));
        }
        assert_ne!(boundary("mixed"), boundary("alt"));
    }

    #[tokio::test]
    async fn reply_keeps_every_ehlo_line() {
        let wire = b"250-mail.example.com Hello\r\n250-PIPELINING\r\n250-SIZE 35882577\r\n250-STARTTLS\r\n250-ENHANCEDSTATUSCODES\r\n250 SMTPUTF8\r\n";
        let mut r = BufReader::new(&wire[..]);
        let rep = read_reply(&mut r).await.unwrap();
        assert_eq!(rep.code, 250);
        assert_eq!(rep.lines.len(), 6);
        assert!(rep.has_extension("STARTTLS"));
        assert!(!rep.has_extension("AUTH"));
        // The greeting line's domain is not a capability.
        let wire = b"250-STARTTLS.example.com\r\n250 SIZE\r\n";
        let rep = read_reply(&mut BufReader::new(&wire[..])).await.unwrap();
        assert!(!rep.has_extension("STARTTLS"));
        // A keyword is the first token after the "250-"/"250 " prefix,
        // compared case-insensitively: substring matches do not count.
        let wire =
            b"250-host\r\n250-XSTARTTLSX\r\n250-STARTTLSX\r\n250-starttls\r\n250 CHUNKING\r\n";
        let rep = read_reply(&mut BufReader::new(&wire[..])).await.unwrap();
        assert!(rep.has_extension("STARTTLS"));
        let wire = b"250-host\r\n250-XSTARTTLSX\r\n250-STARTTLSX\r\n250 CHUNKING\r\n";
        let rep = read_reply(&mut BufReader::new(&wire[..])).await.unwrap();
        assert!(!rep.has_extension("STARTTLS"));
    }

    #[tokio::test]
    async fn reply_line_and_total_size_are_capped() {
        // A line with no newline is cut off at the cap, not buffered.
        let wire = vec![b'2'; MAX_REPLY_LINE * 4];
        let err = read_reply(&mut BufReader::new(&wire[..]))
            .await
            .unwrap_err();
        assert!(err.message.contains("oversized"), "{}", err.message);

        let mut wire = Vec::new();
        for _ in 0..(MAX_REPLY_LINES - 1) {
            wire.extend_from_slice(b"250-");
            wire.extend_from_slice(&[b'a'; 2000]);
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"250 ok\r\n");
        let err = read_reply(&mut BufReader::new(&wire[..]))
            .await
            .unwrap_err();
        assert!(err.message.contains("oversized"), "{}", err.message);

        let err = read_reply(&mut BufReader::new(&b"25\r\n"[..]))
            .await
            .unwrap_err();
        assert!(err.message.contains("malformed"));
    }

    /// Scripted SMTP peer: replies to each command line in order and
    /// records what it received.
    async fn mock_server(
        script: Vec<(&'static str, &'static str)>,
    ) -> (u16, tokio::task::JoinHandle<Vec<String>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let (rd, mut wr) = sock.into_split();
            let mut rd = BufReader::new(rd);
            let mut seen = Vec::new();
            wr.write_all(b"220 mock ESMTP\r\n").await.unwrap();
            for (expect_prefix, response) in script {
                let mut line = String::new();
                if rd.read_line(&mut line).await.unwrap_or(0) == 0 {
                    break;
                }
                if line.starts_with("DATA") {
                    seen.push(line.clone());
                    wr.write_all(b"354 go\r\n").await.unwrap();
                    let mut data = String::new();
                    loop {
                        let mut l = String::new();
                        rd.read_line(&mut l).await.unwrap();
                        if l == ".\r\n" {
                            break;
                        }
                        data.push_str(l.strip_prefix('.').unwrap_or(&l));
                    }
                    seen.push(data);
                    wr.write_all(response.as_bytes()).await.unwrap();
                    continue;
                }
                assert!(line.starts_with(expect_prefix), "got {line:?}");
                seen.push(line);
                wr.write_all(response.as_bytes()).await.unwrap();
            }
            seen
        });
        (port, task)
    }

    #[tokio::test]
    async fn starttls_found_on_multiline_ehlo() {
        let (port, server) = mock_server(vec![
            (
                "EHLO",
                "250-host\r\n250-PIPELINING\r\n250-STARTTLS\r\n250 CHUNKING\r\n",
            ),
            ("STARTTLS", "220 ready\r\n"),
        ])
        .await;
        let err = relay(
            "127.0.0.1",
            port,
            SmtpTls::StartTls,
            None,
            None,
            "client.test",
            std::time::Duration::from_secs(5),
            &msg(Some("t"), None, vec![]),
        )
        .await
        .unwrap_err();
        // The upgrade was attempted (the mock cannot complete TLS).
        assert!(!err.message.contains("lacks STARTTLS"), "{}", err.message);
        let seen = server.await.unwrap();
        assert_eq!(seen.last().map(String::as_str), Some("STARTTLS\r\n"));
    }

    #[tokio::test]
    async fn starttls_missing_from_all_lines_fails_closed() {
        let (port, server) = mock_server(vec![(
            "EHLO",
            "250-host\r\n250-PIPELINING\r\n250 CHUNKING\r\n",
        )])
        .await;
        let err = relay(
            "127.0.0.1",
            port,
            SmtpTls::StartTls,
            None,
            None,
            "client.test",
            std::time::Duration::from_secs(5),
            &msg(Some("t"), None, vec![]),
        )
        .await
        .unwrap_err();
        assert!(
            err.message.contains("smtp server lacks STARTTLS"),
            "{}",
            err.message
        );
        let seen = server.await.unwrap();
        assert!(
            !seen.iter().any(|l| l.starts_with("STARTTLS")),
            "no upgrade without an advertised capability: {seen:?}"
        );
    }

    #[tokio::test]
    async fn starttls_substring_is_not_an_advertised_keyword() {
        let (port, server) = mock_server(vec![(
            "EHLO",
            "250-host\r\n250-XSTARTTLSX\r\n250-STARTTLSX\r\n250 CHUNKING\r\n",
        )])
        .await;
        let err = relay(
            "127.0.0.1",
            port,
            SmtpTls::StartTls,
            None,
            None,
            "client.test",
            std::time::Duration::from_secs(5),
            &msg(Some("t"), None, vec![]),
        )
        .await
        .unwrap_err();
        assert!(
            err.message.contains("smtp server lacks STARTTLS"),
            "{}",
            err.message
        );
        let seen = server.await.unwrap();
        assert!(
            !seen.iter().any(|l| l.starts_with("STARTTLS")),
            "substring match must not trigger STARTTLS: {seen:?}"
        );
    }

    #[tokio::test]
    async fn plain_relay_delivers_parseable_mime() {
        let (port, server) = mock_server(vec![
            ("EHLO", "250-mock\r\n250 8BITMIME\r\n"),
            ("MAIL FROM:<from@example.com>", "250 ok\r\n"),
            ("RCPT TO:<to@example.com>", "250 ok\r\n"),
            ("DATA", "250 Q123 queued\r\n"),
            ("QUIT", "221 bye\r\n"),
        ])
        .await;
        let m = msg(
            Some(".leading dot"),
            Some("<p>h</p>"),
            vec![att("a.bin", "application/octet-stream", None, b"xyz")],
        );
        let id = relay(
            "127.0.0.1",
            port,
            SmtpTls::Plain,
            None,
            None,
            "client.test",
            std::time::Duration::from_secs(5),
            &m,
        )
        .await
        .unwrap();
        assert_eq!(id, "Q123");
        let seen = server.await.unwrap();
        let data = seen.iter().find(|s| s.contains("MIME-Version")).unwrap();
        let (top, body) = data.split_once("\r\n\r\n").unwrap();
        let (parts, epi) = split_multipart(body, &boundary_param(top));
        assert_eq!((parts.len(), epi), (2, ""));
        assert_eq!(decode_b64_body(parts[1].1), b"xyz");
    }
}
