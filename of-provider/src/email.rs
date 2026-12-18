//! Email send data plane: facade-email -> provider -> upstream adapter.
//!
//! Unlike kv/r2/d1/k2, there is no OF storage behind this binding —
//! the provider relays `env.<name>.send(msg)` to a configured upstream
//! (`[email] backend = resend|smtp|cf|log`). The CF send-bindings
//! restrictions (`destination_address`, `allowed_destination_addresses`,
//! `allowed_sender_addresses`) are enforced HERE from the signed
//! desired state — the worker only learns the outcome as a thrown
//! Error with `.code` (CF contract: TypeError for local misuse,
//! E_* codes for service rejections).
//!
//! Inbound wire (from the shim, JSON):
//!   {from:{email,name?}, to:[addr], cc:[addr], bcc:[addr],
//!    subject, html?, text?, replyTo?: addr,
//!    attachments:[{filename,type,disposition,contentId?,content(b64)}],
//!    headers?}
//! `addr` = {email, name?} — the shim canonicalizes string|object.
//!
//! Outbound wire (to the shim): `{success:true, messageId}` or
//! `{success:false, error:{code, message, retryable}}` — the shim
//! throws `Error(message)` carrying `.code` on failure.

use crate::context::BindingResource;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;

// ---- CF public limits (email-service/platform/limits) ----
/// Combined to+cc+bcc recipients per send.
pub const EMAIL_MAX_RECIPIENTS: usize = 50;
/// Attachments per send.
pub const EMAIL_MAX_ATTACHMENTS: usize = 32;
/// Total message size (CF 25MiB); enforced on decoded bytes.
pub const EMAIL_MAX_MESSAGE_BYTES: usize = 25 * 1024 * 1024;
/// Provider ingress body cap: base64 inflates ~4/3 (25MiB -> ~34MiB).
pub const EMAIL_MAX_BODY_BYTES: usize = 36 * 1024 * 1024;
/// Custom header bounds.
pub const EMAIL_MAX_HEADERS: usize = 20;
pub const EMAIL_HEADER_NAME_MAX: usize = 100;
pub const EMAIL_HEADER_VALUE_MAX: usize = 2048;
pub const EMAIL_HEADERS_MAX_BYTES: usize = 16 * 1024;
/// Reply envelope is `{messageId}`-sized.
pub const EMAIL_MAX_RESPONSE_BYTES: usize = 64 * 1024;
/// Attachment header-parameter bounds.
pub const EMAIL_ATTACHMENT_FILENAME_MAX: usize = 256;
/// Whole attachment `type` value (including parameters); RFC 6838
/// additionally caps type and subtype at 127 chars each.
pub const EMAIL_MIME_TYPE_MAX: usize = 255;
/// `; attribute=value` parameters allowed on an attachment `type`.
pub const EMAIL_MIME_TYPE_MAX_PARAMS: usize = 8;
pub const EMAIL_CONTENT_ID_MAX: usize = 255;
/// Error codes the Cloudflare Email Service API may return. The
/// worker-visible `.code` is a fixed contract, so the CF adapter only
/// passes through codes on this list; anything else collapses to
/// `E_DELIVERY_FAILED`.
const EMAIL_UPSTREAM_CODES: &[&str] = &[
    "E_ACCOUNT_SUSPENDED",
    "E_CONTENT_TOO_LARGE",
    "E_DAILY_LIMIT_EXCEEDED",
    "E_DELIVERY_FAILED",
    "E_EMAIL_SENDING_NOT_READY",
    "E_FIELD_MISSING",
    "E_HEADER_NAME_INVALID",
    "E_HEADER_NOT_ALLOWED",
    "E_HEADER_USE_API_FIELD",
    "E_HEADER_VALUE_INVALID",
    "E_HEADER_VALUE_TOO_LONG",
    "E_HEADERS_TOO_LARGE",
    "E_HEADERS_TOO_MANY",
    "E_INTERNAL_SERVER_ERROR",
    "E_RATE_LIMIT_EXCEEDED",
    "E_RECIPIENT_NOT_ALLOWED",
    "E_RECIPIENT_PLAN_RESTRICTED",
    "E_RECIPIENT_SUPPRESSED",
    "E_SENDER_DOMAIN_NOT_AVAILABLE",
    "E_SENDER_DOMAIN_NOT_CONFIGURED",
    "E_SENDER_NOT_VERIFIED",
    "E_TOO_MANY_ATTACHMENTS",
    "E_TOO_MANY_RECIPIENTS",
    "E_VALIDATION_ERROR",
];

// ---- inbound wire types ----

/// Canonical address (`{email, name?}`) — the shim already folded
/// `string | EmailAddress` into this shape.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Addr {
    pub email: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Attachment {
    filename: String,
    #[serde(rename = "type")]
    mime_type: String,
    disposition: String,
    #[serde(default)]
    content_id: Option<String>,
    /// Base64 content (the shim encodes binary; strings pass as-is).
    content: String,
}

/// The normalized builder shape (EmailMessageBuilder post-shim).
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SendReq {
    from: Addr,
    #[serde(default)]
    to: Vec<Addr>,
    #[serde(default)]
    cc: Vec<Addr>,
    #[serde(default)]
    bcc: Vec<Addr>,
    subject: String,
    #[serde(default)]
    html: Option<String>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    reply_to: Option<Addr>,
    #[serde(default)]
    attachments: Vec<Attachment>,
    #[serde(default)]
    headers: Option<serde_json::Map<String, serde_json::Value>>,
}

/// What the adapters consume — fully validated, restrictions applied.
#[derive(Clone, Debug)]
pub struct NormalizedEmail {
    pub from: Addr,
    pub to: Vec<Addr>,
    pub cc: Vec<Addr>,
    pub bcc: Vec<Addr>,
    pub subject: String,
    pub html: Option<String>,
    pub text: Option<String>,
    pub reply_to: Option<Addr>,
    pub attachments: Vec<NormalizedAttachment>,
    /// Allowlisted custom headers (reserved names already stripped).
    pub headers: Vec<(String, String)>,
}

#[derive(Clone, Debug)]
pub struct NormalizedAttachment {
    pub filename: String,
    pub mime_type: String,
    pub disposition: String,
    pub content_id: Option<String>,
    pub content: Vec<u8>,
}

// ---- typed error (CF E_* codes) ----

/// Backend/validation failure carrying a CF error code; the dispatch
/// maps it to the `{success:false,error:{code,...}}` envelope.
#[derive(Clone, Debug)]
pub struct EmailError {
    /// Static for every locally-raised error; owned only when an
    /// upstream adapter passes its own code through.
    pub code: Cow<'static, str>,
    pub message: String,
    pub retryable: bool,
}

impl EmailError {
    fn code(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code: Cow::Borrowed(code),
            message: message.into(),
            retryable: false,
        }
    }
    pub(crate) fn unavailable(message: impl Into<String>) -> Self {
        Self {
            code: Cow::Borrowed("E_INTERNAL_SERVER_ERROR"),
            message: message.into(),
            retryable: true,
        }
    }
}

// ---- validation ----

/// ASCII control byte (C0 range or DEL) — never allowed in a value
/// that ends up inside a MIME header line.
fn has_ctl(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// RFC 2045 `token` byte: visible ASCII minus `tspecials`.
fn is_mime_token_byte(b: u8) -> bool {
    b.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?=".contains(&b)
}

fn is_mime_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(is_mime_token_byte)
}

/// Parse an RFC 2045 §5.1 content type —
/// `type/subtype *(";" attribute "=" (token / quoted-string))` — and
/// return it normalized: lowercase type/subtype/attribute, single
/// `"; "` separators, token values verbatim, quoted-string values
/// re-escaped. `None` for anything else (control characters, non-ASCII,
/// bare `;`, missing `=`, unterminated quotes, too long / too many
/// parameters).
pub(crate) fn normalize_mime_type(mt: &str) -> Option<String> {
    if mt.len() > EMAIL_MIME_TYPE_MAX || !mt.is_ascii() || has_ctl(mt) {
        return None;
    }
    let (media, mut rest) = match mt.find(';') {
        Some(i) => (&mt[..i], &mt[i..]),
        None => (mt, ""),
    };
    let (ty, sub) = media.trim_end_matches(' ').split_once('/')?;
    if ty.len() > 127 || sub.len() > 127 || !is_mime_token(ty) || !is_mime_token(sub) {
        return None;
    }
    let mut out = format!("{}/{}", ty.to_ascii_lowercase(), sub.to_ascii_lowercase());
    let mut params = 0usize;
    while !rest.is_empty() {
        // rest = ";" *SP attribute "=" value *SP [";" ...]
        rest = rest.strip_prefix(';')?.trim_start_matches(' ');
        params += 1;
        if params > EMAIL_MIME_TYPE_MAX_PARAMS {
            return None;
        }
        let eq = rest.find('=')?;
        let attr = &rest[..eq];
        if !is_mime_token(attr) {
            return None;
        }
        rest = &rest[eq + 1..];
        let value = if let Some(q) = rest.strip_prefix('"') {
            let mut val = String::new();
            let mut chars = q.char_indices();
            let mut end = None;
            while let Some((i, c)) = chars.next() {
                match c {
                    '"' => {
                        end = Some(i + 1);
                        break;
                    }
                    '\\' => val.push(chars.next()?.1),
                    c => val.push(c),
                }
            }
            rest = &q[end?..];
            let mut quoted = String::with_capacity(val.len() + 2);
            quoted.push('"');
            for c in val.chars() {
                if matches!(c, '"' | '\\') {
                    quoted.push('\\');
                }
                quoted.push(c);
            }
            quoted.push('"');
            quoted
        } else {
            let end = rest.find([';', ' ']).unwrap_or(rest.len());
            let tok = &rest[..end];
            if !is_mime_token(tok) {
                return None;
            }
            rest = &rest[end..];
            tok.to_string()
        };
        rest = rest.trim_start_matches(' ');
        if !rest.is_empty() && !rest.starts_with(';') {
            return None;
        }
        out.push_str("; ");
        out.push_str(&attr.to_ascii_lowercase());
        out.push('=');
        out.push_str(&value);
    }
    Some(out)
}

/// Content-ID body (emitted as `<id>`): visible ASCII without angle
/// brackets, quotes, backslash or whitespace.
pub(crate) fn valid_content_id(id: &str) -> bool {
    (1..=EMAIL_CONTENT_ID_MAX).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'<' | b'>' | b'"' | b'\\'))
}

/// Attachment filename: bounded, no control characters. Quotes and
/// non-ASCII are allowed — the MIME writer escapes/encodes them.
pub(crate) fn valid_filename(name: &str) -> bool {
    !name.is_empty() && name.len() <= EMAIL_ATTACHMENT_FILENAME_MAX && !has_ctl(name)
}

fn valid_addr(addr: &Addr) -> bool {
    let (local, domain) = match addr.email.split_once('@') {
        Some(t) => t,
        None => return false,
    };
    !local.is_empty()
        && local.len() <= 64
        && addr.email.len() <= 254
        && domain.contains('.')
        && addr.email.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'@' | b'.' | b'-' | b'_' | b'+' | b'%')
        })
        // Header-injection: no control bytes anywhere in the display name.
        // Address-special characters (`<`, `>`, `,`, `"`, `@`) are legal in a
        // name — [`format_addr`] quotes them so they cannot add mailboxes.
        && addr
            .name
            .as_ref()
            .is_none_or(|n| n.len() <= 998 && !has_ctl(n))
}

/// Headers the platform controls — CF rejects them in the custom
/// `headers` map (E_HEADER_USE_API_FIELD / E_HEADER_NOT_ALLOWED).
const RESERVED_HEADERS: &[&str] = &[
    "from",
    "to",
    "cc",
    "bcc",
    "subject",
    "reply-to",
    "message-id",
    "date",
    "mime-version",
    "content-type",
    "content-transfer-encoding",
    "dkim-signature",
    "return-path",
    "received",
];

fn decode_base64(s: &str) -> Result<Vec<u8>, ()> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .map_err(|_| ())
}

/// Validate the inbound body into a `NormalizedEmail`. Returns the
/// typed rejection envelope payload `(code, message)` on failure —
/// every bad-input path maps to a CF E_* code, never a bare 400.
pub fn validate_send(body: &[u8]) -> Result<NormalizedEmail, EmailError> {
    let req: SendReq = serde_json::from_slice(body)
        .map_err(|_| EmailError::code("E_VALIDATION_ERROR", "malformed send body"))?;
    if req.subject.len() > 998 {
        return Err(EmailError::code(
            "E_VALIDATION_ERROR",
            "subject exceeds 998 bytes",
        ));
    }
    if has_ctl(&req.subject) {
        return Err(EmailError::code(
            "E_VALIDATION_ERROR",
            "subject contains control characters",
        ));
    }
    if req.html.is_none() && req.text.is_none() {
        return Err(EmailError::code(
            "E_VALIDATION_ERROR",
            "one of text or html content is required",
        ));
    }
    let mut total_bytes = req.subject.len()
        + req.html.as_deref().map_or(0, str::len)
        + req.text.as_deref().map_or(0, str::len);
    // Enforce the cap on the body alone too: with no attachments the
    // per-attachment check below never runs, and an oversized
    // text/html-only send would otherwise bypass the 25MiB bound.
    if total_bytes > EMAIL_MAX_MESSAGE_BYTES {
        return Err(EmailError::code(
            "E_CONTENT_TOO_LARGE",
            "message exceeds 25MiB",
        ));
    }
    if req.to.len() + req.cc.len() + req.bcc.len() == 0 {
        return Err(EmailError::code(
            "E_VALIDATION_ERROR",
            "at least one of to, cc, or bcc is required",
        ));
    }
    if req.to.len() + req.cc.len() + req.bcc.len() > EMAIL_MAX_RECIPIENTS {
        return Err(EmailError::code(
            "E_TOO_MANY_RECIPIENTS",
            "combined recipients exceed 50",
        ));
    }
    if req.attachments.len() > EMAIL_MAX_ATTACHMENTS {
        return Err(EmailError::code(
            "E_TOO_MANY_ATTACHMENTS",
            "attachments array exceeds 32 entries",
        ));
    }
    if !valid_addr(&req.from) {
        return Err(EmailError::code(
            "E_VALIDATION_ERROR",
            "invalid from address",
        ));
    }
    for addr in req
        .to
        .iter()
        .chain(req.cc.iter())
        .chain(req.bcc.iter())
        .chain(req.reply_to.iter())
    {
        if !valid_addr(addr) {
            return Err(EmailError::code(
                "E_VALIDATION_ERROR",
                "invalid recipient/reply-to address",
            ));
        }
    }
    let mut attachments = Vec::with_capacity(req.attachments.len());
    for att in &req.attachments {
        if !valid_filename(&att.filename)
            || !matches!(att.disposition.as_str(), "attachment" | "inline")
        {
            return Err(EmailError::code(
                "E_VALIDATION_ERROR",
                "attachment filename/disposition invalid",
            ));
        }
        let Some(mime_type) = normalize_mime_type(&att.mime_type) else {
            return Err(EmailError::code(
                "E_VALIDATION_ERROR",
                "attachment type must be type/subtype with optional ; attribute=value parameters",
            ));
        };
        // Accept `<id>` as well as the bare id; store the bare form.
        let content_id = match att.content_id.as_deref() {
            None => None,
            Some(raw) => {
                let id = raw
                    .strip_prefix('<')
                    .and_then(|r| r.strip_suffix('>'))
                    .unwrap_or(raw);
                if !valid_content_id(id) {
                    return Err(EmailError::code(
                        "E_VALIDATION_ERROR",
                        "attachment contentId invalid",
                    ));
                }
                Some(id.to_string())
            }
        };
        let content = decode_base64(&att.content)
            .map_err(|_| EmailError::code("E_VALIDATION_ERROR", "attachment not base64"))?;
        total_bytes += content.len();
        if total_bytes > EMAIL_MAX_MESSAGE_BYTES {
            return Err(EmailError::code(
                "E_CONTENT_TOO_LARGE",
                "message exceeds 25MiB",
            ));
        }
        attachments.push(NormalizedAttachment {
            filename: att.filename.clone(),
            mime_type,
            disposition: att.disposition.clone(),
            content_id,
            content,
        });
    }
    let mut headers = Vec::new();
    let mut headers_bytes = 0usize;
    if let Some(h) = req.headers {
        for (name, value) in &h {
            let Some(value) = value.as_str() else {
                return Err(EmailError::code(
                    "E_HEADER_VALUE_INVALID",
                    "header values must be strings",
                ));
            };
            let lname = name.to_ascii_lowercase();
            if name.is_empty()
                || name.len() > EMAIL_HEADER_NAME_MAX
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            {
                return Err(EmailError::code(
                    "E_HEADER_NAME_INVALID",
                    "header name invalid",
                ));
            }
            if RESERVED_HEADERS.contains(&lname.as_str()) {
                return Err(EmailError::code(
                    "E_HEADER_USE_API_FIELD",
                    "reserved header must use its API field",
                ));
            }
            if value.is_empty() || value.len() > EMAIL_HEADER_VALUE_MAX || has_ctl(value) {
                return Err(EmailError::code(
                    "E_HEADER_VALUE_INVALID",
                    "header value invalid",
                ));
            }
            headers_bytes += name.len() + value.len() + 4;
            headers.push((name.clone(), value.to_string()));
        }
        if headers
            .iter()
            .filter(|(n, _)| !n.to_ascii_lowercase().starts_with("x-"))
            .count()
            > EMAIL_MAX_HEADERS
        {
            return Err(EmailError::code(
                "E_HEADERS_TOO_MANY",
                "more than 20 non-X custom headers",
            ));
        }
        if headers_bytes > EMAIL_HEADERS_MAX_BYTES {
            return Err(EmailError::code(
                "E_HEADERS_TOO_LARGE",
                "custom headers exceed 16KiB",
            ));
        }
    }
    Ok(NormalizedEmail {
        from: req.from,
        to: req.to,
        cc: req.cc,
        bcc: req.bcc,
        subject: req.subject,
        html: req.html,
        text: req.text,
        reply_to: req.reply_to,
        attachments,
        headers,
    })
}

/// CF send-bindings restrictions, enforced from the signed binding —
/// `destination_address` pins every send; `allowed_*` are allowlists.
/// Exact address match (CF semantics), case-insensitive on domain.
///
/// Display names are deliberately not matched: [`format_addr`] quotes
/// them on the way upstream, so a name cannot carry an extra mailbox or
/// a second `from` address past these checks.
pub fn enforce_restrictions(
    resource: &BindingResource,
    msg: &NormalizedEmail,
) -> Result<(), EmailError> {
    let BindingResource::SendEmail {
        destination_address,
        allowed_destination_addresses,
        allowed_sender_addresses,
        ..
    } = resource
    else {
        return Err(EmailError::unavailable("binding is not sendEmail"));
    };
    let same = |a: &str, b: &str| a.eq_ignore_ascii_case(b);
    if !allowed_sender_addresses.is_empty()
        && !allowed_sender_addresses
            .iter()
            .any(|a| same(a, &msg.from.email))
    {
        return Err(EmailError::code(
            "E_SENDER_NOT_VERIFIED",
            "sender address not in allowed_sender_addresses",
        ));
    }
    let all_recipients = || {
        msg.to
            .iter()
            .chain(msg.cc.iter())
            .chain(msg.bcc.iter())
            .map(|a| a.email.as_str())
    };
    if let Some(pin) = destination_address {
        if !all_recipients().all(|e| same(e, pin)) {
            return Err(EmailError::code(
                "E_RECIPIENT_NOT_ALLOWED",
                "binding destination_address pins every recipient",
            ));
        }
    } else if !allowed_destination_addresses.is_empty()
        && !all_recipients().all(|e| allowed_destination_addresses.iter().any(|a| same(a, e)))
    {
        return Err(EmailError::code(
            "E_RECIPIENT_NOT_ALLOWED",
            "recipient not in allowed_destination_addresses",
        ));
    }
    Ok(())
}

// ---- backend adapters ----

/// One upstream implementation. Configured per provider instance via
/// `[email]` — per-binding routing can layer on later without
/// changing this trait.
#[async_trait::async_trait]
pub trait EmailBackend: Send + Sync {
    /// Deliver the message; return the upstream message id.
    async fn send(&self, msg: &NormalizedEmail) -> Result<String, EmailError>;
}

/// Dev adapter: logs + returns a local id — never delivers.
pub struct LogBackend;
#[async_trait::async_trait]
impl EmailBackend for LogBackend {
    async fn send(&self, msg: &NormalizedEmail) -> Result<String, EmailError> {
        tracing::info!(
            to = ?msg.to.iter().map(|a| &a.email).collect::<Vec<_>>(),
            subject = %msg.subject,
            "email backend=log: captured send (not delivered)"
        );
        Ok(format!(
            "log-{:x}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos() as u64)
        ))
    }
}

/// Resend HTTPS adapter — `POST {endpoint}/emails` with
/// `Authorization: Bearer <apiKeyEnv>`.
pub struct ResendBackend {
    client: reqwest::Client,
    endpoint: String,
    api_key: String,
}

impl ResendBackend {
    pub fn new(endpoint: String, api_key: String, timeout: Duration) -> Result<Self, EmailError> {
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| EmailError::unavailable(format!("resend client: {e}")))?;
        Ok(Self {
            client,
            endpoint: endpoint.trim_end_matches('/').to_string(),
            api_key,
        })
    }
}

/// RFC 5322 mailbox (`Name <addr>`) as the JSON adapters pass it to the
/// upstream API.
///
/// A display name is tenant-controlled, so it is never interpolated
/// verbatim: a name that is not a bare run of atoms is emitted as an
/// RFC 5322 quoted-string with `"` and `\` escaped. That keeps `<`, `>`,
/// `,` and `@` inside the one mailbox, so a name such as
/// `"x" <evil@example.net>, y` cannot add a recipient (bypassing
/// `allowed_destination_addresses`) or replace the sender (bypassing
/// `allowed_sender_addresses`). Non-ASCII names stay UTF-8 inside the
/// quotes: the body is JSON, so no RFC 2047 encoded-words are needed and
/// no line folding is introduced.
fn format_addr(a: &Addr) -> String {
    match a.name.as_deref() {
        None | Some("") => a.email.clone(),
        Some(n) => format!("{} <{}>", quote_display_name(n), a.email),
    }
}

/// Bare `phrase` (RFC 5322 atext + space, no edge spaces) or a
/// quoted-string. Control bytes are rejected by [`valid_addr`]; they are
/// blanked here as well so a hand-built [`NormalizedEmail`] cannot turn
/// into a second header line.
fn quote_display_name(n: &str) -> String {
    let atext = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b);
    if !n.is_empty()
        && n.bytes().all(|b| atext(b) || b == b' ')
        && !n.starts_with(' ')
        && !n.ends_with(' ')
    {
        return n.to_string();
    }
    let mut out = String::with_capacity(n.len() + 2);
    out.push('"');
    for c in n.chars() {
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[async_trait::async_trait]
impl EmailBackend for ResendBackend {
    async fn send(&self, msg: &NormalizedEmail) -> Result<String, EmailError> {
        use base64::Engine;
        let body = serde_json::json!({
            "from": format_addr(&msg.from),
            "to": msg.to.iter().map(format_addr).collect::<Vec<_>>(),
            "cc": msg.cc.iter().map(format_addr).collect::<Vec<_>>(),
            "bcc": msg.bcc.iter().map(format_addr).collect::<Vec<_>>(),
            "subject": msg.subject,
            "html": msg.html,
            "text": msg.text,
            "reply_to": msg.reply_to.as_ref().map(format_addr),
            "attachments": msg.attachments.iter().map(|a| serde_json::json!({
                "filename": a.filename,
                "content": base64::engine::general_purpose::STANDARD.encode(&a.content),
                "content_type": a.mime_type,
                "content_id": a.content_id,
            })).collect::<Vec<_>>(),
            "headers": msg.headers.iter().cloned().map(|(k,v)| (k, serde_json::Value::String(v))).collect::<serde_json::Map<String, serde_json::Value>>(),
        });
        let resp = self
            .client
            .post(format!("{}/emails", self.endpoint))
            .bearer_auth(&self.api_key)
            .json(&body)
            .send()
            .await
            .map_err(|e| EmailError::unavailable(format!("resend unreachable: {e}")))?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(EmailError::code(
                "E_DELIVERY_FAILED",
                "resend upstream returned a redirect",
            ));
        }
        let bytes = read_response_capped(resp, EMAIL_MAX_RESPONSE_BYTES).await;
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
        if status.is_success() {
            let id = v
                .get("id")
                .and_then(|x| x.as_str())
                .unwrap_or("resend-accepted")
                .to_string();
            return Ok(id);
        }
        // Upstream rejections map onto the CF code surface.
        let msg_up = v
            .get("message")
            .and_then(|m| m.as_str())
            .unwrap_or("resend rejected the send")
            .to_string();
        Err(match status.as_u16() {
            401 | 403 => EmailError::unavailable("resend credential rejected"),
            422 => EmailError::code("E_VALIDATION_ERROR", msg_up),
            429 => EmailError {
                code: Cow::Borrowed("E_RATE_LIMIT_EXCEEDED"),
                message: msg_up,
                retryable: true,
            },
            _ => EmailError::code("E_DELIVERY_FAILED", msg_up),
        })
    }
}

/// Cloudflare Email Service REST adapter —
/// `POST {endpoint}/accounts/{accountId}/email/send` (API token auth).
pub struct CfEmailBackend {
    client: reqwest::Client,
    endpoint: String,
    api_token: String,
}

impl CfEmailBackend {
    pub fn new(endpoint: String, api_token: String, timeout: Duration) -> Result<Self, EmailError> {
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| EmailError::unavailable(format!("cf client: {e}")))?;
        Ok(Self {
            client,
            endpoint: endpoint.trim_end_matches('/').to_string(),
            api_token,
        })
    }
}

/// Read a response body with a hard cap (chunked, so a lying
/// content-length cannot grow the buffer). An over-cap or failed read
/// yields an empty body: the status still decides success, and error
/// parsing falls back to the generic code/message.
async fn read_response_capped(mut resp: reqwest::Response, cap: usize) -> bytes::Bytes {
    if resp.content_length().is_some_and(|n| n as usize > cap) {
        return bytes::Bytes::new();
    }
    let mut out = bytes::BytesMut::new();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if out.len() + chunk.len() > cap {
                    return bytes::Bytes::new();
                }
                out.extend_from_slice(&chunk);
            }
            Ok(None) => return out.freeze(),
            Err(_) => return bytes::Bytes::new(),
        }
    }
}

/// Pick the upstream code from the CF error envelope, keeping only
/// codes on the fixed allowlist. Unknown, malformed or over-long
/// values fall back to `E_DELIVERY_FAILED`.
fn upstream_code(v: &serde_json::Value) -> &'static str {
    v.pointer("/errors/0/code_name")
        .and_then(|c| c.as_str())
        .or_else(|| v.pointer("/errors/0/code").and_then(|c| c.as_str()))
        .and_then(|c| EMAIL_UPSTREAM_CODES.iter().copied().find(|k| *k == c))
        .unwrap_or("E_DELIVERY_FAILED")
}

#[async_trait::async_trait]
impl EmailBackend for CfEmailBackend {
    async fn send(&self, msg: &NormalizedEmail) -> Result<String, EmailError> {
        use base64::Engine;
        let body = serde_json::json!({
            "from": format_addr(&msg.from),
            "to": msg.to.iter().map(format_addr).collect::<Vec<_>>(),
            "cc": msg.cc.iter().map(format_addr).collect::<Vec<_>>(),
            "bcc": msg.bcc.iter().map(format_addr).collect::<Vec<_>>(),
            "subject": msg.subject,
            "html": msg.html,
            "text": msg.text,
            "replyTo": msg.reply_to.as_ref().map(format_addr),
            "attachments": msg.attachments.iter().map(|a| serde_json::json!({
                "filename": a.filename,
                "content": base64::engine::general_purpose::STANDARD.encode(&a.content),
                "type": a.mime_type,
                "disposition": a.disposition,
                "contentId": a.content_id,
            })).collect::<Vec<_>>(),
            "headers": msg.headers.iter().cloned().map(|(k,v)| (k, serde_json::Value::String(v))).collect::<serde_json::Map<String, serde_json::Value>>(),
        });
        let resp = self
            .client
            .post(&self.endpoint)
            .bearer_auth(&self.api_token)
            .json(&body)
            .send()
            .await
            .map_err(|e| EmailError::unavailable(format!("cf email unreachable: {e}")))?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(EmailError::code(
                "E_DELIVERY_FAILED",
                "cloudflare email upstream returned a redirect",
            ));
        }
        let bytes = read_response_capped(resp, EMAIL_MAX_RESPONSE_BYTES).await;
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
        if status.is_success() {
            let id = v
                .get("result")
                .and_then(|r| r.get("messageId"))
                .and_then(|m| m.as_str())
                .or_else(|| v.get("messageId").and_then(|m| m.as_str()))
                .unwrap_or("cf-accepted")
                .to_string();
            return Ok(id);
        }
        // Upstream codes are attacker-influenced response data: only
        // the documented CF E_* allowlist reaches the worker, never the
        // raw string (and never as a leaked allocation).
        let code = upstream_code(&v);
        let message = v
            .pointer("/errors/0/message")
            .and_then(|m| m.as_str())
            .unwrap_or("cloudflare email rejected the send")
            .to_string();
        Err(EmailError {
            code: Cow::Borrowed(code),
            message,
            retryable: status.is_server_error() || status.as_u16() == 429,
        })
    }
}

/// Standard SMTP relay adapter — minimal client over
/// TcpStream/{plain,starttls,implicit}. `AUTH LOGIN` when credentials
/// are configured; no PIPELINING/8BITMIME beyond what the greeting
/// advertises (ASCII-quoted bodies stay 7-bit-safe via base64/qp).
pub struct SmtpBackend {
    host: String,
    port: u16,
    tls: SmtpTls,
    username: Option<String>,
    password: Option<String>,
    helo: String,
    timeout: Duration,
}

#[derive(Clone, Copy, Debug)]
pub enum SmtpTls {
    Plain,
    StartTls,
    Implicit,
}

impl SmtpBackend {
    pub fn new(
        host: String,
        port: u16,
        tls: SmtpTls,
        username: Option<String>,
        password: Option<String>,
        helo: String,
        timeout: Duration,
    ) -> Self {
        Self {
            host,
            port,
            tls,
            username,
            password,
            helo,
            timeout,
        }
    }
}

#[async_trait::async_trait]
impl EmailBackend for SmtpBackend {
    async fn send(&self, msg: &NormalizedEmail) -> Result<String, EmailError> {
        crate::smtp::relay(
            &self.host,
            self.port,
            self.tls,
            self.username.as_deref(),
            self.password.as_deref(),
            &self.helo,
            self.timeout,
            msg,
        )
        .await
    }
}

/// Resolved `[email]` backend selection (built once at startup).
pub enum EmailAdapter {
    Log(LogBackend),
    Resend(ResendBackend),
    Cf(CfEmailBackend),
    Smtp(SmtpBackend),
}

#[async_trait::async_trait]
impl EmailBackend for EmailAdapter {
    async fn send(&self, msg: &NormalizedEmail) -> Result<String, EmailError> {
        match self {
            Self::Log(b) => b.send(msg).await,
            Self::Resend(b) => b.send(msg).await,
            Self::Cf(b) => b.send(msg).await,
            Self::Smtp(b) => b.send(msg).await,
        }
    }
}

/// Build the adapter from config; secrets resolve from the named env
/// vars (never inline values in the config file).
pub fn adapter_from_config(
    cfg: &crate::config::EmailConfig,
) -> Result<Arc<dyn EmailBackend>, String> {
    if cfg.timeout_ms == 0 || cfg.timeout_ms > 600_000 {
        return Err("email timeoutMs must be within 1..=600000".into());
    }
    let timeout = Duration::from_millis(cfg.timeout_ms);
    let env_secret = |name: &str, what: &str| -> Result<String, String> {
        std::env::var(name)
            .map_err(|_| format!("email {what}: env {name} unset"))
            .and_then(|v| {
                if v.is_empty() {
                    Err(format!("email {what}: env {name} empty"))
                } else {
                    Ok(v)
                }
            })
    };
    let backend: Arc<dyn EmailBackend> = match cfg.backend.as_str() {
        "log" => Arc::new(LogBackend),
        "resend" => {
            let key = env_secret(&cfg.api_key_env, "resend apiKey")?;
            Arc::new(
                ResendBackend::new(
                    cfg.endpoint
                        .clone()
                        .unwrap_or_else(|| "https://api.resend.com".into()),
                    key,
                    timeout,
                )
                .map_err(|e| e.message)?,
            )
        }
        "cf" => {
            let token = env_secret(&cfg.api_key_env, "cf apiToken")?;
            let endpoint = cfg.endpoint.clone().ok_or_else(|| {
                "email backend=cf requires `endpoint` (the account send URL)".to_string()
            })?;
            Arc::new(CfEmailBackend::new(endpoint, token, timeout).map_err(|e| e.message)?)
        }
        "smtp" => {
            let host = cfg
                .host
                .clone()
                .ok_or_else(|| "email backend=smtp requires `host`".to_string())?;
            let tls = match cfg.tls.as_str() {
                "plain" => SmtpTls::Plain,
                "starttls" => SmtpTls::StartTls,
                "implicit" => SmtpTls::Implicit,
                other => {
                    return Err(format!(
                        "email tls `{other}` invalid (plain|starttls|implicit)"
                    ))
                }
            };
            let (user, pass) = match (&cfg.username_env, &cfg.password_env) {
                (Some(u), Some(p)) => (
                    Some(env_secret(u, "smtp username")?),
                    Some(env_secret(p, "smtp password")?),
                ),
                (None, None) => (None, None),
                _ => {
                    return Err(
                        "email smtp: usernameEnv and passwordEnv must be set together".into(),
                    )
                }
            };
            Arc::new(SmtpBackend::new(
                host,
                cfg.port.unwrap_or(match tls {
                    SmtpTls::Implicit => 465,
                    _ => 587,
                }),
                tls,
                user,
                pass,
                cfg.helo
                    .clone()
                    .unwrap_or_else(|| "of-provider.local".into()),
                timeout,
            ))
        }
        other => {
            return Err(format!(
                "email backend `{other}` invalid (log|resend|cf|smtp)"
            ))
        }
    };
    Ok(backend)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> serde_json::Value {
        serde_json::json!({
            "from": {"email": "from@example.com", "name": "Sender"},
            "to": [{"email": "to@example.com", "name": "Rcpt"}],
            "subject": "hello",
            "text": "body",
            "attachments": [{
                "filename": "a.pdf",
                "type": "application/pdf",
                "disposition": "inline",
                "contentId": "logo@x",
                "content": "YWJj",
            }],
            "headers": {"X-Tag": "v"},
        })
    }

    fn validate(v: &serde_json::Value) -> Result<NormalizedEmail, EmailError> {
        validate_send(v.to_string().as_bytes())
    }

    #[test]
    fn baseline_is_valid() {
        let m = validate(&base()).unwrap();
        assert_eq!(m.attachments[0].content_id.as_deref(), Some("logo@x"));
        assert_eq!(m.attachments[0].content, b"abc");
    }

    /// Regression (#951): the 25MiB cap must apply to subject+text+html
    /// even when there are no attachments — previously the only check
    /// sat inside the attachment loop, so a ~35MB text-only send was
    /// accepted and amplified downstream.
    #[test]
    fn oversized_text_only_message_is_rejected_without_attachments() {
        let mut v = base();
        v["attachments"] = serde_json::json!([]);
        v["text"] = serde_json::Value::String("a".repeat(EMAIL_MAX_MESSAGE_BYTES));
        // subject ("hello") pushes the total one past the cap.
        let err = validate(&v).expect_err("oversized text-only message accepted");
        assert_eq!(err.code, "E_CONTENT_TOO_LARGE");

        // Exactly at the cap still passes ("hello" subject + sized text).
        let mut v = base();
        v["attachments"] = serde_json::json!([]);
        v["text"] = serde_json::Value::String("a".repeat(EMAIL_MAX_MESSAGE_BYTES - "hello".len()));
        assert!(validate(&v).is_ok(), "at-cap message rejected");
    }

    #[test]
    fn adapter_rejects_an_unbounded_or_instant_timeout() {
        let cfg = |timeout_ms| crate::config::EmailConfig {
            backend: "log".to_string(),
            endpoint: None,
            api_key_env: "OF_EMAIL_API_KEY".to_string(),
            host: None,
            port: None,
            tls: "starttls".to_string(),
            username_env: None,
            password_env: None,
            helo: None,
            timeout_ms,
        };
        assert!(adapter_from_config(&cfg(0)).is_err());
        assert!(adapter_from_config(&cfg(600_001)).is_err());
        assert!(adapter_from_config(&cfg(1)).is_ok());
        assert!(adapter_from_config(&cfg(600_000)).is_ok());
    }

    type HitCounter = std::sync::Arc<std::sync::atomic::AtomicUsize>;

    async fn spawn_http_upstream(redirect_location: Option<String>) -> (String, HitCounter) {
        use axum::http::{header::LOCATION, StatusCode};
        use axum::response::IntoResponse;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let hits: HitCounter = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        let app = axum::Router::new().fallback(move || {
            let counter = counter.clone();
            let redirect_location = redirect_location.clone();
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                if let Some(location) = redirect_location {
                    (StatusCode::FOUND, [(LOCATION, location)], "").into_response()
                } else {
                    (StatusCode::OK, "{}").into_response()
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.ok();
        });
        (format!("http://{addr}"), hits)
    }

    async fn redirecting_upstream() -> (String, HitCounter, HitCounter) {
        let (target, target_hits) = spawn_http_upstream(None).await;
        let (redirector, redirector_hits) = spawn_http_upstream(Some(target)).await;
        (redirector, redirector_hits, target_hits)
    }

    async fn assert_redirect_rejected(build_backend: impl FnOnce(String) -> Box<dyn EmailBackend>) {
        use std::sync::atomic::Ordering;

        let (endpoint, redirector_hits, target_hits) = redirecting_upstream().await;
        let backend = build_backend(endpoint);
        let err = backend
            .send(&valid_message())
            .await
            .expect_err("a redirecting upstream must not be treated as delivered");
        assert_eq!(err.code, "E_DELIVERY_FAILED");
        assert!(!err.retryable);
        assert_eq!(redirector_hits.load(Ordering::SeqCst), 1);
        assert_eq!(target_hits.load(Ordering::SeqCst), 0);
    }

    fn valid_message() -> NormalizedEmail {
        validate(&base()).unwrap()
    }

    #[tokio::test]
    async fn resend_rejects_an_upstream_redirect_without_following_it() {
        assert_redirect_rejected(|endpoint| {
            Box::new(
                ResendBackend::new(endpoint, "test-key".into(), Duration::from_secs(5)).unwrap(),
            )
        })
        .await;
    }

    #[tokio::test]
    async fn cf_email_rejects_an_upstream_redirect_without_following_it() {
        assert_redirect_rejected(|endpoint| {
            Box::new(
                CfEmailBackend::new(endpoint, "test-token".into(), Duration::from_secs(5)).unwrap(),
            )
        })
        .await;
    }

    #[test]
    fn rejects_line_breaks_in_every_header_bound_field() {
        let cases: &[&str] = &[
            "/subject",
            "/from/name",
            "/to/0/name",
            "/attachments/0/filename",
            "/attachments/0/type",
            "/attachments/0/contentId",
            "/headers/X-Tag",
        ];
        for ptr in cases {
            for bad in ["\r\nX-Injected: 1", "\nX: 1", "a\rb", "a\u{0}b", "a\u{7f}b"] {
                let mut v = base();
                let field = v.pointer_mut(ptr).unwrap();
                let orig = field.as_str().unwrap().to_string();
                *field = serde_json::Value::String(format!("{orig}{bad}"));
                let err = validate(&v).expect_err(&format!("{ptr} accepted {bad:?}"));
                assert!(err.code.starts_with("E_"), "{ptr}: {}", err.code);
            }
        }
    }

    #[test]
    fn mime_type_must_be_type_slash_subtype() {
        for bad in [
            "",
            "pdf",
            "application/",
            "/pdf",
            "application/pd\"f",
            "a b/c",
        ] {
            let mut v = base();
            v["attachments"][0]["type"] = bad.into();
            assert!(validate(&v).is_err(), "accepted type {bad:?}");
        }
        let mut v = base();
        v["attachments"][0]["type"] = format!("a/{}", "b".repeat(128)).into();
        assert!(validate(&v).is_err(), "accepted oversized subtype");
        for ok in ["image/svg+xml", "application/vnd.ms-excel", "text/x-c"] {
            let mut v = base();
            v["attachments"][0]["type"] = ok.into();
            assert!(validate(&v).is_ok(), "rejected type {ok:?}");
        }
    }

    fn att_type(t: &str) -> Result<String, EmailError> {
        let mut v = base();
        v["attachments"][0]["type"] = t.into();
        validate(&v).map(|m| m.attachments[0].mime_type.clone())
    }

    #[test]
    fn mime_type_parameters_are_accepted_and_normalized() {
        assert_eq!(
            att_type("text/plain; charset=utf-8").unwrap(),
            "text/plain; charset=utf-8"
        );
        assert_eq!(
            att_type("Text/Calendar;METHOD=REQUEST ;  charset=UTF-8").unwrap(),
            "text/calendar; method=REQUEST; charset=UTF-8"
        );
        assert_eq!(
            att_type(r#"application/x-thing; name="a; b=\"c\"\\d""#).unwrap(),
            r#"application/x-thing; name="a; b=\"c\"\\d""#
        );
        assert_eq!(
            att_type(r#"text/plain; x="\q""#).unwrap(),
            r#"text/plain; x="q""#
        );
        assert_eq!(
            att_type(r#"text/plain; x="""#).unwrap(),
            r#"text/plain; x="""#
        );
    }

    #[test]
    fn mime_type_bad_parameters_rejected() {
        let eight: String = (0..8).map(|i| format!("; p{i}=v")).collect();
        assert!(att_type(&format!("text/plain{eight}")).is_ok());
        for bad in [
            "text/plain; charset=\"utf\r\nX-Injected: 1\"",
            "text/plain; charset=utf-8\r\nX-Injected: 1",
            "text/plain;",
            "text/plain; ",
            "text/plain;;charset=utf-8",
            "text/plain; charset=utf-8;",
            "text/plain; charset",
            "text/plain; charset=",
            "text/plain; =utf-8",
            "text/plain; charset=\"utf-8",
            "text/plain; charset=\"utf-8\"x",
            "text/plain; charset=utf 8",
            "text/plain; char set=utf-8",
            "text/plain; charset=a/b",
            "text/plain; name=\"é\"",
            "text/plain charset=utf-8",
        ] {
            assert!(att_type(bad).is_err(), "accepted type {bad:?}");
        }
        let nine: String = (0..9).map(|i| format!("; p{i}=v")).collect();
        assert!(att_type(&format!("text/plain{nine}")).is_err());
        let long = format!("text/plain; x=\"{}\"", "a".repeat(250));
        assert!(att_type(&long).is_err(), "over 255 bytes");
    }

    #[test]
    fn content_id_and_filename_bounds() {
        let mut v = base();
        v["attachments"][0]["contentId"] = "<logo@x>".into();
        let m = validate(&v).unwrap();
        assert_eq!(m.attachments[0].content_id.as_deref(), Some("logo@x"));
        for bad in ["", "a>b", "a b", "a\"b", "<<x>>", &"x".repeat(256)] {
            let mut v = base();
            v["attachments"][0]["contentId"] = bad.into();
            assert!(validate(&v).is_err(), "accepted contentId {bad:?}");
        }
        let mut v = base();
        v["attachments"][0]["filename"] = "x".repeat(257).into();
        assert!(validate(&v).is_err());
        // Quotes and non-ASCII are legal filenames; the writer encodes them.
        let mut v = base();
        v["attachments"][0]["filename"] = "\"résumé\".pdf".into();
        assert!(validate(&v).is_ok());
    }

    /// The composed address holds exactly one mailbox: the only unquoted
    /// `<`, `>` and `@` are the ones in `email`.
    #[track_caller]
    fn assert_one_mailbox(composed: &str, email: &str) {
        assert!(
            composed.ends_with(&format!(" <{email}>")),
            "address suffix lost: {composed}"
        );
        let mut quoted = false;
        let mut escaped = false;
        let mut unquoted = String::new();
        for c in composed.chars() {
            if escaped {
                escaped = false;
                continue;
            }
            match c {
                '\\' if quoted => escaped = true,
                '"' => quoted = !quoted,
                _ if !quoted && "<>,@".contains(c) => unquoted.push(c),
                _ => {}
            }
        }
        assert_eq!(unquoted, "<@>", "extra unquoted specials in {composed}");
    }

    #[test]
    fn display_names_are_quoted_for_the_json_adapters() {
        let with_name = |name: &str| {
            format_addr(&Addr {
                email: "allowed@example.com".to_string(),
                name: Some(name.to_string()),
            })
        };
        // Atom-safe names keep the compact form, and a missing or empty
        // name is just the address.
        assert_eq!(with_name("Jane Doe"), "Jane Doe <allowed@example.com>");
        assert_eq!(with_name("O'Neil"), "O'Neil <allowed@example.com>");
        assert_eq!(with_name(""), "allowed@example.com");
        assert_eq!(
            format_addr(&Addr {
                email: "allowed@example.com".to_string(),
                name: None,
            }),
            "allowed@example.com"
        );
        // Anything else is a quoted-string with `"` and `\` escaped.
        assert_eq!(
            with_name("Doe, John"),
            r#""Doe, John" <allowed@example.com>"#
        );
        assert_eq!(
            with_name(r#"x" <evil@example.net>, y"#),
            r#""x\" <evil@example.net>, y" <allowed@example.com>"#
        );
        assert_eq!(with_name("a\\b"), r#""a\\b" <allowed@example.com>"#);
        assert_eq!(with_name(" leading"), r#"" leading" <allowed@example.com>"#);
        // Non-ASCII stays UTF-8 inside the quotes (no encoded words).
        assert_eq!(with_name("Zoë"), "\"Zoë\" <allowed@example.com>");
    }

    #[test]
    fn hostile_display_names_cannot_bypass_send_restrictions() {
        let resource = BindingResource::SendEmail {
            name: "EMAIL".to_string(),
            destination_address: None,
            allowed_destination_addresses: vec!["allowed-recipient@example.com".to_string()],
            allowed_sender_addresses: vec!["allowed-sender@example.com".to_string()],
        };
        let msg = validate(&serde_json::json!({
            "from": {
                "email": "allowed-sender@example.com",
                // Tries to close the mailbox and present another sender.
                "name": "x> <victim@evil.test>, y",
            },
            "to": [{
                "email": "allowed-recipient@example.com",
                // Tries to add a second recipient inside the display name.
                "name": "z, other@evil.test",
            }],
            "cc": [{
                "email": "allowed-recipient@example.com",
                "name": "\"quoted\", <evil@evil.test>",
            }],
            "subject": "hi",
            "text": "body",
        }))
        .expect("special characters in a display name are not a validation error");
        enforce_restrictions(&resource, &msg).expect("the real addresses are allowlisted");

        assert_one_mailbox(&format_addr(&msg.from), "allowed-sender@example.com");
        for a in msg.to.iter().chain(msg.cc.iter()) {
            assert_one_mailbox(&format_addr(a), "allowed-recipient@example.com");
        }
        assert_eq!(
            format_addr(&msg.cc[0]),
            r#""\"quoted\", <evil@evil.test>" <allowed-recipient@example.com>"#
        );
    }

    #[test]
    fn unvalidated_display_names_still_cannot_break_the_line() {
        // NormalizedEmail fields are public; a hand-built value must not
        // smuggle a header line through the adapter either.
        let a = Addr {
            email: "allowed@example.com".to_string(),
            name: Some("a\r\nBcc: victim@evil.test".to_string()),
        };
        let composed = format_addr(&a);
        assert!(!composed.contains(['\r', '\n']), "{composed}");
        assert_one_mailbox(&composed, "allowed@example.com");
    }
}
