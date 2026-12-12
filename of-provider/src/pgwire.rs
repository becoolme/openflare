//! MIG-15: pg-wire protocol primitives shared by the Hyperdrive proxy
//! listener ([`crate::pgproxy`]) and its connection pool
//! ([`crate::pgpool`]).
//!
//! Upstream auth supports AuthenticationOk, cleartext and
//! SCRAM-SHA-256; md5/GSS fail closed. Every read is length-bounded
//! ([`PG_MESSAGE_MAX`]) and no credential material is ever logged.
//! [`RelayState`] tracks just enough frame structure on both directions
//! of a relayed session to decide whether the upstream socket sits on a
//! clean `ReadyForQuery` boundary when the client goes away — that is
//! the precondition for returning a connection to the pool.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpStream;

use crate::pg::{PgTcpCredential, SslMode};

/// Protocol 3.0 startup version word.
pub const PROTO_V3: u32 = 196_608;
/// PostgreSQL SSLRequest negotiation code.
const SSL_REQUEST: u32 = 808_771_03;
/// Per-message body cap — a hostile upstream cannot grow memory past it.
pub const PG_MESSAGE_MAX: u32 = 16 * 1024 * 1024;
/// Simple-query text cap for the pool's own statements
/// (`SELECT 1`, `ROLLBACK`, `DISCARD ALL`).
const QUERY_MAX: usize = 64 * 1024;

/// Typed upstream failures — mapped to session denials by the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    /// TCP connect failed, timed out, or the socket died mid-frame.
    Connect,
    /// Authentication was rejected or used an unsupported mechanism.
    Auth,
    /// The peer sent a frame that cannot belong to this protocol state.
    Protocol,
    /// TLS negotiation/handshake/verification failed, or the server
    /// refused SSL under a mode that mandates it. Never falls back to
    /// plaintext — a downgrade here is exactly what the modes exist
    /// to prevent.
    Tls,
}

/// Upstream byte channel: plaintext, or TLS-encrypted per the
/// credential's `sslmode`. One enum so the relay and the pool hold a
/// single concrete type regardless of the negotiated transport.
pub enum UpstreamStream {
    /// Plaintext TCP — `sslmode=disable`, or `prefer`/`allow` fallback.
    Plain(TcpStream),
    /// TLS over TCP — verification level per `sslmode`/`sslrootcert`.
    Tls(tokio_rustls::client::TlsStream<TcpStream>),
}

impl AsyncRead for UpstreamStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// An authenticated upstream connection with a clean
/// `ReadyForQuery` on both sides (the caller owns framing from here).
pub struct PgConn {
    pub rd: ReadHalf<UpstreamStream>,
    pub wr: WriteHalf<UpstreamStream>,
}

/// One backend message: tag byte plus body (length word stripped).
#[derive(Debug)]
pub struct Message {
    pub tag: u8,
    pub body: Vec<u8>,
}

/// `ReadyForQuery` reply: transaction status (`I`/`T`/`E`) and whether
/// any `ErrorResponse` was seen before it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ready {
    pub status: u8,
    pub errored: bool,
}

fn allow_private_pg_origin() -> bool {
    std::env::var("OF_ALLOW_PRIVATE_PG_ORIGIN")
        .ok()
        .as_deref()
        == Some("1")
}

async fn dial_tcp(host: &str, port: u16, enforce_public: bool) -> Result<TcpStream, WireError> {
    if enforce_public && !allow_private_pg_origin() {
        let addrs = crate::egress_guard::resolve_public_tcp(host, port)
            .await
            .map_err(|_| WireError::Connect)?;
        let mut last_err = None;
        for addr in addrs {
            match TcpStream::connect(addr).await {
                Ok(sock) => return Ok(sock),
                Err(e) => last_err = Some(e),
            }
        }
        let _ = last_err;
        return Err(WireError::Connect);
    }
    TcpStream::connect((host, port))
        .await
        .map_err(|_| WireError::Connect)
}

/// Connect + authenticate, bounded by `timeout` for the whole
/// connect→`ReadyForQuery` phase. The deadline is what keeps a stalled or
/// silent upstream from pinning a session slot forever.
pub async fn connect(tcp: &PgTcpCredential, timeout: Duration) -> Result<PgConn, WireError> {
    connect_with_policy(tcp, timeout, true).await
}

#[cfg(test)]
pub(crate) async fn connect_unrestricted_for_test(
    tcp: &PgTcpCredential,
    timeout: Duration,
) -> Result<PgConn, WireError> {
    connect_with_policy(tcp, timeout, false).await
}

async fn connect_with_policy(
    tcp: &PgTcpCredential,
    timeout: Duration,
    enforce_public: bool,
) -> Result<PgConn, WireError> {
    match tokio::time::timeout(timeout, connect_inner(tcp, enforce_public)).await {
        Ok(result) => result,
        Err(_) => Err(WireError::Connect),
    }
}

async fn connect_inner(tcp: &PgTcpCredential, enforce_public: bool) -> Result<PgConn, WireError> {
    match tcp.sslmode.unwrap_or(SslMode::Prefer) {
        SslMode::Disable => connect_plain(tcp, enforce_public).await,
        SslMode::Allow => match connect_plain(tcp, enforce_public).await {
            Ok(conn) => Ok(conn),
            // libpq `allow`: a failed plaintext attempt falls back to
            // SSL. The retry is encryption-only — libpq's rootcert
            // upgrade applies to `require` alone.
            Err(_) => connect_ssl(tcp, Verify::EncryptionOnly, true, enforce_public)
                .await
                .map_err(|f| f.error),
        },
        SslMode::Prefer => match connect_ssl(tcp, Verify::EncryptionOnly, false, enforce_public).await {
            Ok(conn) => Ok(conn),
            Err(f) if f.retry_plaintext => connect_plain(tcp, enforce_public).await,
            Err(f) => Err(f.error),
        },
        SslMode::Require => {
            // libpq backwards-compatibility rule: with a root CA file
            // present, `require` verifies the chain like `verify-ca`.
            // The upgrade only ever strictens verification — never a
            // silent downgrade — and the pin is always an explicit
            // input here, never an ambient file.
            let verify = if tcp.sslrootcert.is_some() {
                Verify::CaChain
            } else {
                Verify::EncryptionOnly
            };
            connect_ssl(tcp, verify, true, enforce_public)
                .await
                .map_err(|f| f.error)
        }
        SslMode::VerifyCa => connect_ssl(tcp, Verify::CaChain, true, enforce_public)
            .await
            .map_err(|f| f.error),
        SslMode::VerifyFull => connect_ssl(tcp, Verify::CaChainHostname, true, enforce_public)
            .await
            .map_err(|f| f.error),
    }
}

/// Plaintext startup — no SSLRequest is ever sent (`sslmode=disable`,
/// or the documented fallbacks of `prefer`/`allow`).
async fn connect_plain(tcp: &PgTcpCredential, enforce_public: bool) -> Result<PgConn, WireError> {
    let sock = dial_tcp(tcp.host.as_str(), tcp.port, enforce_public).await?;
    let _ = sock.set_nodelay(true);
    finish_handshake(UpstreamStream::Plain(sock), tcp).await
}

/// Split the negotiated stream and run the startup + auth handshake.
async fn finish_handshake(
    stream: UpstreamStream,
    tcp: &PgTcpCredential,
) -> Result<PgConn, WireError> {
    let (mut rd, mut wr) = tokio::io::split(stream);
    upstream_handshake(&mut rd, &mut wr, tcp).await?;
    Ok(PgConn { rd, wr })
}

/// How much verification the TLS handshake must perform.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verify {
    /// Encryption only — libpq `require`/`prefer`/`allow` without a
    /// root CA pin. MITM-safe authentication is NOT claimed; the mode
    /// documents exactly this.
    EncryptionOnly,
    /// Chain verification against the trusted roots — the certificate
    /// name is NOT checked (libpq `verify-ca`).
    CaChain,
    /// Chain plus hostname verification against the origin host
    /// (libpq `verify-full`).
    CaChainHostname,
}

/// Failure of one SSL-negotiating dial. `retry_plaintext` is true only
/// when the failure happened before the server gave an authoritative
/// answer to the SSLRequest — the single case libpq `prefer` retries
/// in plaintext. Once `S` is on the wire every failure is terminal:
/// retrying plaintext there would be a silent downgrade under an
/// active attacker, and even `prefer` does not permit it.
struct NegFail {
    error: WireError,
    retry_plaintext: bool,
}

impl NegFail {
    fn terminal(error: WireError) -> Self {
        Self {
            error,
            retry_plaintext: false,
        }
    }
}

/// One SSL-negotiating dial: TCP connect, SSLRequest, then either a
/// TLS handshake (`S`) or — when the mode allows it — plaintext on the
/// same socket (`N`). `tls_required` decides what `N` means: the
/// fallback of `prefer`, or a terminal failure for `require`/
/// `verify-ca`/`verify-full` (and the SSL retry of `allow`).
async fn connect_ssl(
    tcp: &PgTcpCredential,
    verify: Verify,
    tls_required: bool,
    enforce_public: bool,
) -> Result<PgConn, NegFail> {
    // A TCP dial failure is terminal for both postures — the plaintext
    // retry of `prefer` cannot out-dial it either.
    let mut sock = dial_tcp(tcp.host.as_str(), tcp.port, enforce_public)
        .await
        .map_err(NegFail::terminal)?;
    let _ = sock.set_nodelay(true);
    let mut frame = Vec::with_capacity(8);
    frame.extend_from_slice(&8u32.to_be_bytes());
    frame.extend_from_slice(&SSL_REQUEST.to_be_bytes());
    if sock.write_all(&frame).await.is_err() {
        return Err(NegFail {
            error: WireError::Connect,
            retry_plaintext: true,
        });
    }
    let mut answer = [0u8; 1];
    if sock.read_exact(&mut answer).await.is_err() {
        // No authoritative answer — the server may simply not know the
        // SSLRequest packet (ancient) or a middlebox reset it. `prefer`
        // retries plaintext; the required modes fail here.
        return Err(NegFail {
            error: WireError::Connect,
            retry_plaintext: true,
        });
    }
    match answer[0] {
        b'S' => {
            let tls = tls_wrap(sock, tcp, verify)
                .await
                .map_err(NegFail::terminal)?;
            finish_handshake(UpstreamStream::Tls(tls), tcp)
                .await
                .map_err(NegFail::terminal)
        }
        b'N' => {
            if tls_required {
                // The server explicitly refuses SSL; the mode mandates
                // it. Never fall back.
                return Err(NegFail::terminal(WireError::Tls));
            }
            finish_handshake(UpstreamStream::Plain(sock), tcp)
                .await
                .map_err(NegFail::terminal)
        }
        _ => Err(NegFail::terminal(WireError::Protocol)),
    }
}

/// TLS-wrap the socket after the server's `S` answer. Verification
/// failures, an unparseable root pin and TLS handshake errors are all
/// [`WireError::Tls`] — the typed signal that the origin's TLS posture
/// does not match the configured `sslmode`.
async fn tls_wrap(
    sock: TcpStream,
    tcp: &PgTcpCredential,
    verify: Verify,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, WireError> {
    let connector = tls_connector(tcp, verify)?;
    let name = server_name(&tcp.host)?;
    connector
        .connect(name, sock)
        .await
        .map_err(|_| WireError::Tls)
}

/// The TLS server name for SNI and `verify-full`: the origin host
/// verbatim — an IP literal becomes an IP subject name, anything else
/// must be a valid DNS name (fail closed otherwise).
fn server_name(host: &str) -> Result<rustls::pki_types::ServerName<'static>, WireError> {
    use rustls::pki_types::ServerName;
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(host.to_string()).map_err(|_| WireError::Tls)
}

/// Trusted roots for chain-verifying modes: exactly the pinned CA
/// certificate(s) when `sslrootcert` is present — never additive with
/// platform roots, or pinning would be meaningless — else the Mozilla
/// root set (same source as the provider's other TLS egress).
fn root_store(tcp: &PgTcpCredential) -> Result<rustls::RootCertStore, WireError> {
    use rustls::pki_types::pem::PemObject;
    match &tcp.sslrootcert {
        Some(pem) => {
            let certs: Vec<rustls::pki_types::CertificateDer<'_>> =
                rustls::pki_types::CertificateDer::pem_slice_iter(pem.as_bytes())
                    .collect::<Result<_, _>>()
                    .map_err(|_| WireError::Tls)?;
            if certs.is_empty() {
                return Err(WireError::Tls);
            }
            let mut store = rustls::RootCertStore::empty();
            for cert in certs {
                store.add(cert).map_err(|_| WireError::Tls)?;
            }
            Ok(store)
        }
        None => Ok(rustls::RootCertStore::from_iter(
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
        )),
    }
}

/// Build the client TLS configuration for one upstream dial. The
/// provider is pinned to aws-lc-rs explicitly so the certificate
/// verifiers below always agree with the handshake's cryptography,
/// regardless of what the rest of the dependency tree enables.
fn tls_connector(
    tcp: &PgTcpCredential,
    verify: Verify,
) -> Result<tokio_rustls::TlsConnector, WireError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|_| WireError::Tls)?;
    let config = match verify {
        Verify::EncryptionOnly => {
            let mut cfg = builder
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth();
            cfg.dangerous()
                .set_certificate_verifier(Arc::new(NoCertVerify { provider }));
            cfg
        }
        Verify::CaChain => {
            let roots = Arc::new(root_store(tcp)?);
            let mut cfg = builder
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth();
            cfg.dangerous()
                .set_certificate_verifier(Arc::new(ChainOnlyVerifier { roots, provider }));
            cfg
        }
        Verify::CaChainHostname => builder
            .with_root_certificates(root_store(tcp)?)
            .with_no_client_auth(),
    };
    Ok(tokio_rustls::TlsConnector::from(Arc::new(config)))
}

/// Certificate acceptance for encryption-only modes. The certificate
/// itself is not scrutinized — that is exactly what libpq
/// `require`/`prefer`/`allow` mean — but the handshake signatures are
/// still verified against it, so the peer must hold the private key of
/// whatever certificate it presented (TLS handshake integrity is not
/// part of what the mode waives).
#[derive(Debug)]
struct NoCertVerify {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::client::danger::ServerCertVerifier for NoCertVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// `verify-ca`: the chain must anchor at the trusted roots and be
/// within its validity window — but the certificate name is deliberately
/// NOT compared to the dialed host. That is the documented libpq
/// difference from `verify-full` and what providers with
/// hostname-unstable certificates (pooler CNAMEs) rely on.
#[derive(Debug)]
struct ChainOnlyVerifier {
    roots: Arc<rustls::RootCertStore>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::client::danger::ServerCertVerifier for ChainOnlyVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let cert = rustls::server::ParsedCertificate::try_from(end_entity)?;
        rustls::client::verify_server_cert_signed_by_trust_anchor(
            &cert,
            &self.roots,
            intermediates,
            now,
            self.provider.signature_verification_algorithms.all,
        )?;
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Read one backend message. EOF/IO before a whole frame is
/// [`WireError::Connect`]; an impossible length word is
/// [`WireError::Protocol`].
pub async fn read_message<R: AsyncRead + Unpin>(rd: &mut R) -> Result<Message, WireError> {
    let tag = rd.read_u8().await.map_err(|_| WireError::Connect)?;
    let len = rd.read_u32().await.map_err(|_| WireError::Connect)?;
    if !(4..=PG_MESSAGE_MAX).contains(&len) {
        return Err(WireError::Protocol);
    }
    let mut body = vec![0u8; (len - 4) as usize];
    rd.read_exact(&mut body)
        .await
        .map_err(|_| WireError::Connect)?;
    Ok(Message { tag, body })
}

/// Send one simple-protocol `Query` frame.
pub async fn send_query<W: AsyncWrite + Unpin>(wr: &mut W, sql: &str) -> Result<(), WireError> {
    if sql.len() > QUERY_MAX || sql.contains('\0') {
        return Err(WireError::Protocol);
    }
    let mut frame = Vec::with_capacity(6 + sql.len());
    frame.push(b'Q');
    frame.extend_from_slice(&((sql.len() + 5) as u32).to_be_bytes());
    frame.extend_from_slice(sql.as_bytes());
    frame.push(0);
    wr.write_all(&frame).await.map_err(|_| WireError::Connect)
}

/// Read up to and including the next `ReadyForQuery`. Notices,
/// parameter status and notifications are skipped; an `ErrorResponse`
/// is recorded but the loop still runs to the ready frame (the
/// protocol always ends there).
pub async fn read_until_ready<R: AsyncRead + Unpin>(rd: &mut R) -> Result<Ready, WireError> {
    let mut errored = false;
    loop {
        let msg = read_message(rd).await?;
        match msg.tag {
            b'Z' => {
                let status = *msg.body.first().ok_or(WireError::Protocol)?;
                return Ok(Ready { status, errored });
            }
            b'E' => errored = true,
            _ => {}
        }
    }
}

/// Simple query + read to `ReadyForQuery`.
pub async fn query<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    rd: &mut R,
    wr: &mut W,
    sql: &str,
) -> Result<Ready, WireError> {
    send_query(wr, sql).await?;
    read_until_ready(rd).await
}

type HmacSha = Hmac<Sha256>;
fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut m = <HmacSha as Mac>::new_from_slice(key).expect("hmac key");
    m.update(data);
    m.finalize().into_bytes().into()
}
fn pbkdf2(password: &[u8], salt: &[u8], iters: u32) -> [u8; 32] {
    // PBKDF2-HMAC-SHA256, dkLen == 32 → single block.
    let mut block = hmac_sha256(password, &[salt, &1u32.to_be_bytes()].concat());
    let mut out = block;
    for _ in 1..iters {
        block = hmac_sha256(password, &block);
        for (o, b) in out.iter_mut().zip(block.iter()) {
            *o ^= b;
        }
    }
    out
}

/// Upstream startup + auth. Fails closed on any unsupported mode.
async fn upstream_handshake<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    urd: &mut R,
    uwr: &mut W,
    tcp: &PgTcpCredential,
) -> Result<(), WireError> {
    let mut start = Vec::with_capacity(128);
    let mut params = Vec::new();
    for (k, v) in [
        ("user", tcp.user.as_str()),
        ("database", tcp.database.as_str()),
        ("application_name", "of-hyperdrive-proxy"),
    ] {
        params.extend_from_slice(k.as_bytes());
        params.push(0);
        params.extend_from_slice(v.as_bytes());
        params.push(0);
    }
    params.push(0);
    start.extend_from_slice(&((params.len() + 8) as u32).to_be_bytes());
    start.extend_from_slice(&PROTO_V3.to_be_bytes());
    start.extend_from_slice(&params);
    uwr.write_all(&start)
        .await
        .map_err(|_| WireError::Connect)?;

    let mut scram: Option<ScramClient> = None;
    loop {
        let tag = urd.read_u8().await.map_err(|_| WireError::Connect)?;
        let len = urd.read_u32().await.map_err(|_| WireError::Connect)?;
        if !(4..=PG_MESSAGE_MAX).contains(&len) {
            return Err(WireError::Auth);
        }
        let mut body = vec![0u8; (len - 4) as usize];
        urd.read_exact(&mut body)
            .await
            .map_err(|_| WireError::Connect)?;
        match tag {
            b'Z' => return Ok(()),
            b'S' | b'K' | b'N' => continue,
            b'E' => return Err(WireError::Auth),
            b'R' => {
                if body.len() < 4 {
                    return Err(WireError::Auth);
                }
                match u32::from_be_bytes(body[..4].try_into().unwrap()) {
                    0 => continue,
                    3 => send_password(uwr, &tcp.password).await?,
                    10 => {
                        let mechs: Vec<&[u8]> = body[4..]
                            .split(|b| *b == 0)
                            .filter(|s| !s.is_empty())
                            .collect();
                        if !mechs.iter().any(|m| *m == b"SCRAM-SHA-256") {
                            return Err(WireError::Auth);
                        }
                        let c = ScramClient::new(&tcp.user, &tcp.password);
                        uwr.write_all(&c.initial_response())
                            .await
                            .map_err(|_| WireError::Connect)?;
                        scram = Some(c);
                    }
                    11 => {
                        let Some(c) = scram.as_mut() else {
                            return Err(WireError::Auth);
                        };
                        let resp = c.server_first(&body[4..]).ok_or(WireError::Auth)?;
                        uwr.write_all(&resp).await.map_err(|_| WireError::Connect)?;
                    }
                    12 => {
                        let Some(c) = scram.as_mut() else {
                            return Err(WireError::Auth);
                        };
                        if !c.verify_server_final(&body[4..]) {
                            return Err(WireError::Auth);
                        }
                    }
                    _ => return Err(WireError::Auth),
                }
            }
            _ => return Err(WireError::Auth),
        }
    }
}

async fn send_password<W: AsyncWrite + Unpin>(
    uwr: &mut W,
    password: &str,
) -> Result<(), WireError> {
    let mut m = Vec::with_capacity(9 + password.len());
    m.push(b'p');
    m.extend_from_slice(&((password.len() + 5) as u32).to_be_bytes());
    m.extend_from_slice(password.as_bytes());
    m.push(0);
    uwr.write_all(&m).await.map_err(|_| WireError::Connect)
}

/// SCRAM-SHA-256 client (RFC 5802/7677), channel binding off (`n,,`).
/// Channel binding (`p=tls-server-end-point`) is not implemented: the
/// transport's protection comes from the `sslmode` TLS posture itself,
/// and `verify-ca`/`verify-full` already bind the session to the
/// authenticated upstream — the documented limitation for connection
/// strings that carry `channel_binding=require`.
struct ScramClient {
    password: String,
    cnonce: String,
    client_first_bare: String,
    server_signature: Option<[u8; 32]>,
}

impl ScramClient {
    fn new(user: &str, password: &str) -> Self {
        let nonce_src = format!(
            "{}:{}:{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
            "of",
        );
        let cnonce = hex::encode(Sha256::digest(nonce_src.as_bytes()))[..24].to_string();
        let client_first_bare = format!("n={},r={}", user, cnonce);
        Self {
            password: password.to_string(),
            cnonce,
            client_first_bare,
            server_signature: None,
        }
    }

    fn initial_response(&self) -> Vec<u8> {
        let first = format!("n,,{}", self.client_first_bare);
        let data = first.as_bytes();
        let mut body = Vec::with_capacity(24 + data.len());
        body.extend_from_slice(b"SCRAM-SHA-256\0");
        body.extend_from_slice(&(data.len() as i32).to_be_bytes());
        body.extend_from_slice(data);
        let mut m = Vec::with_capacity(5 + body.len());
        m.push(b'p');
        m.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
        m.extend_from_slice(&body);
        m
    }

    fn server_first(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        let s = String::from_utf8_lossy(data);
        let mut nonce = "";
        let mut salt64 = "";
        let mut iters = "";
        for part in s.split(',') {
            match &part[..2.min(part.len())] {
                "r=" => nonce = &part[2..],
                "s=" => salt64 = &part[2..],
                "i=" => iters = &part[2..],
                _ => {}
            }
        }
        if nonce.is_empty() || !nonce.starts_with(&self.cnonce) {
            return None;
        }
        let salt = base64::engine::general_purpose::STANDARD
            .decode(salt64)
            .ok()?;
        let iters: u32 = iters.parse().ok()?;
        // MIG-15 r2: upstream-controlled iteration count — cap it so a
        // hostile/buggy upstream can't pin the CPU (fail closed →
        // WireError::Auth).
        if iters == 0 || iters > 100_000 {
            return None;
        }
        let cf_no_proof = format!("c=biws,r={}", nonce);
        let auth = format!("{},{},{}", self.client_first_bare, s, cf_no_proof);
        let salted = pbkdf2(self.password.as_bytes(), &salt, iters);
        let client_key = hmac_sha256(&salted, b"Client Key");
        let stored = Sha256::digest(client_key);
        let sig = hmac_sha256(&stored, auth.as_bytes());
        let proof: Vec<u8> = client_key
            .iter()
            .zip(sig.iter())
            .map(|(a, b)| a ^ b)
            .collect();
        let server_key = hmac_sha256(&salted, b"Server Key");
        self.server_signature = Some(hmac_sha256(&server_key, auth.as_bytes()));
        let final_msg = format!(
            "{},p={}",
            cf_no_proof,
            base64::engine::general_purpose::STANDARD.encode(&proof)
        );
        let data = final_msg.as_bytes();
        let mut m = Vec::with_capacity(5 + data.len());
        m.push(b'p');
        m.extend_from_slice(&((data.len() + 4) as u32).to_be_bytes());
        m.extend_from_slice(data);
        Some(m)
    }

    fn verify_server_final(&self, data: &[u8]) -> bool {
        let Some(expected) = self.server_signature else {
            return false;
        };
        let s = String::from_utf8_lossy(data);
        let Some(v) = s.split(',').find_map(|p| p.strip_prefix("v=")) else {
            return false;
        };
        base64::engine::general_purpose::STANDARD
            .decode(v)
            .ok()
            .map(|b| b == expected.to_vec())
            .unwrap_or(false)
    }
}

// ------------------------------------------------- relay state tracking

/// Incremental frame scanner for ONE direction of a relayed session.
/// Bytes are consumed as they are forwarded; only the tag and (for
/// `Z`) the first body byte are retained, so a 16 MiB row never gets
/// buffered here. The one exception is a read-only client scan (see
/// [`RelayState::new_read_only`]): `Q`/`P`/`F` bodies are captured —
/// bounded by [`PG_MESSAGE_MAX`] like every frame — so the proxy can
/// reject read-only escape attempts before they reach the backend.
#[derive(Debug, Default)]
struct FrameScan {
    header: [u8; 5],
    header_len: usize,
    body_left: u32,
    tag: u8,
    first: Option<u8>,
    /// Offset of the in-progress tag byte within the chunk being fed —
    /// `None` when the frame started in an earlier chunk.
    frame_start: Option<usize>,
    in_body: bool,
    poisoned: bool,
    /// Body of the in-progress frame when capture is on for its tag.
    capture: Option<Vec<u8>>,
    capture_enabled: bool,
}

impl FrameScan {
    /// True when every byte so far ended exactly on a message boundary.
    fn at_boundary(&self) -> bool {
        !self.poisoned && !self.in_body && self.header_len == 0
    }

    /// Feed one chunk. `on_frame(tag, first_body_byte, start_offset,
    /// captured_body)` runs per completed frame and returns `true`
    /// to stop at that frame: scanning ends there and the offset at
    /// which that frame starts inside `bytes` is returned (`0` when
    /// the frame began in an earlier chunk, i.e. nothing of this
    /// chunk may be forwarded).
    fn feed(
        &mut self,
        bytes: &[u8],
        mut on_frame: impl FnMut(u8, Option<u8>, Option<usize>, Option<&[u8]>) -> bool,
    ) -> Option<usize> {
        let total = bytes.len();
        if self.header_len > 0 || self.in_body {
            // A frame carried over from the previous chunk: its start is
            // not addressable inside this one.
            self.frame_start = None;
        }
        let mut consumed = 0usize;
        while consumed < total && !self.poisoned {
            if !self.in_body {
                if self.header_len == 0 {
                    self.frame_start = Some(consumed);
                }
                let n = (5 - self.header_len).min(total - consumed);
                self.header[self.header_len..self.header_len + n]
                    .copy_from_slice(&bytes[consumed..consumed + n]);
                self.header_len += n;
                consumed += n;
                if self.header_len < 5 {
                    break;
                }
                self.tag = self.header[0];
                let len = u32::from_be_bytes(self.header[1..5].try_into().unwrap());
                self.header_len = 0;
                self.first = None;
                self.capture = None;
                if !(4..=PG_MESSAGE_MAX).contains(&len) {
                    // Desynchronised stream: never reusable.
                    self.poisoned = true;
                    break;
                }
                self.body_left = len - 4;
                self.in_body = true;
                if self.capture_enabled && matches!(self.tag, b'Q' | b'P' | b'F') {
                    // Only the initial slice is preallocated; the
                    // capture grows with bytes actually received.
                    let prealloc = (self.body_left as usize).min(8192);
                    self.capture = Some(Vec::with_capacity(prealloc));
                }
                if self.body_left == 0 {
                    self.in_body = false;
                    let start = self.frame_start;
                    self.frame_start = None;
                    if on_frame(self.tag, None, start, None) {
                        return Some(start.unwrap_or(0));
                    }
                }
            } else {
                let n = (self.body_left as usize).min(total - consumed);
                if self.first.is_none() && n > 0 {
                    self.first = Some(bytes[consumed]);
                }
                if let Some(cap) = self.capture.as_mut() {
                    cap.extend_from_slice(&bytes[consumed..consumed + n]);
                }
                self.body_left -= n as u32;
                consumed += n;
                if self.body_left == 0 {
                    self.in_body = false;
                    let start = self.frame_start;
                    self.frame_start = None;
                    let body = self.capture.take();
                    if on_frame(self.tag, self.first, start, body.as_deref()) {
                        return Some(start.unwrap_or(0));
                    }
                }
            }
        }
        None
    }
}

/// What the relay learned about protocol boundaries.
#[derive(Debug)]
pub struct RelayState {
    up: FrameScan,
    client: FrameScan,
    upstream_at_ready: bool,
    /// Frontend exchanges whose `ReadyForQuery` has not been seen yet.
    /// Each simple-query (`Q`) or function-call (`F`) message is one
    /// exchange, and each extended-protocol group (`P`/`B`/`D`/`E`/`C`
    /// up to its closing `S`) is one exchange. Pipelined exchanges
    /// each count, so a single `ReadyForQuery` can never mask a
    /// still-outstanding pipelined query (#688).
    pending_ready: u32,
    /// True while an extended-protocol group has been opened by a
    /// `P`/`B`/`D`/`E`/`C` frame and its closing `S` has not been seen.
    /// The group was already counted in `pending_ready` when it opened.
    extended_open: bool,
    ready_status: Option<u8>,
    /// A read-only session's client sent an escape attempt (see
    /// [`read_only_escape_attempt`]) or a `FunctionCall`. Sticky:
    /// once set, the relay ends the session and the backend
    /// connection is discarded, never pooled.
    read_only_violation: bool,
}

impl Default for RelayState {
    fn default() -> Self {
        Self::new()
    }
}

impl RelayState {
    /// A freshly checked-out upstream connection is authenticated and
    /// idle, so both sides start on a boundary.
    pub fn new() -> Self {
        Self {
            up: FrameScan::default(),
            client: FrameScan::default(),
            upstream_at_ready: true,
            pending_ready: 0,
            extended_open: false,
            ready_status: Some(b'I'),
            read_only_violation: false,
        }
    }

    /// Read-only variant: client `Q`/`P` bodies are captured and
    /// scanned for escape attempts, and client `F` (FunctionCall)
    /// frames — which carry no SQL text to scan and can invoke
    /// `set_config` by OID — are violations. The caller pairs this
    /// with a backend session whose `default_transaction_read_only`
    /// is on, so plain writes fail in PostgreSQL while every route
    /// back to a writable transaction is stopped here.
    pub fn new_read_only() -> Self {
        let mut state = Self::new();
        state.client.capture_enabled = true;
        state
    }

    /// True when the client attempted to escape read-only mode.
    pub fn read_only_violation(&self) -> bool {
        self.read_only_violation
    }

    /// Bytes flowing upstream→client.
    pub fn feed_upstream(&mut self, bytes: &[u8]) {
        let mut at_ready = self.upstream_at_ready;
        let mut status = self.ready_status;
        let mut pending = self.pending_ready;
        self.up.feed(bytes, |tag, first, _, _| {
            match tag {
                // ReadyForQuery answers exactly one outstanding frontend
                // exchange and closes that cycle. Saturating keeps an
                // unsolicited ReadyForQuery (no exchange pending) from
                // underflowing; the boundary checks in `reusable` still
                // gate reuse on their own.
                b'Z' => {
                    at_ready = true;
                    pending = pending.saturating_sub(1);
                    status = first;
                }
                // Asynchronous frames may arrive at any time and do not
                // move the session off its boundary.
                b'N' | b'S' | b'A' => {}
                _ => at_ready = false,
            }
            false
        });
        self.upstream_at_ready = at_ready;
        self.pending_ready = pending;
        self.ready_status = status;
    }

    /// Bytes flowing client→upstream. When the chunk holds a
    /// `Terminate` frame the number of bytes to forward *before* it is
    /// returned; the frame itself is never forwarded, because
    /// swallowing it is what keeps the backend socket alive for the
    /// next session of the same key. In a read-only session the same
    /// stop applies to an escape frame (`Q`/`P` text or `F`): the
    /// caller must end the session instead of forwarding it.
    pub fn feed_client(&mut self, bytes: &[u8]) -> Option<usize> {
        let mut pending = self.pending_ready;
        let mut extended_open = self.extended_open;
        let mut violation = self.read_only_violation;
        let read_only = self.client.capture_enabled;
        let stopped = self.client.feed(bytes, |tag, _, _, body| {
            // Count the exchanges this frame opens. A connection may
            // only be pooled once every counted exchange has been
            // answered by its own ReadyForQuery, so pipelined queries
            // must each raise the count — one ReadyForQuery closing
            // the first must never mask the rest (#688).
            match tag {
                // Terminate expects no reply (and is never forwarded).
                b'X' => return true,
                // Each simple-query / function-call cycle ends in its
                // own ReadyForQuery.
                b'Q' | b'F' => {
                    pending = pending.saturating_add(1);
                    extended_open = false;
                }
                // The first frame of an extended-protocol group opens
                // the one exchange that the group's Sync will close
                // with a ReadyForQuery; later frames in the group are
                // continuations of that same exchange.
                b'P' | b'B' | b'D' | b'E' | b'C' => {
                    if !extended_open {
                        extended_open = true;
                        pending = pending.saturating_add(1);
                    }
                }
                // Sync closes an open extended group (already counted
                // when the group opened); a Sync with no group open is
                // an exchange of its own, answered by one ReadyForQuery.
                b'S' => {
                    if extended_open {
                        extended_open = false;
                    } else {
                        pending = pending.saturating_add(1);
                    }
                }
                // Flush only pushes out bytes already owed by an
                // exchange counted above; it owns no ReadyForQuery.
                b'H' => {}
                // CopyData/CopyDone/CopyFail belong to the exchange
                // that opened the copy (already counted); a stray one
                // with nothing outstanding opens a cycle of its own
                // that must not be pooled past.
                b'd' | b'c' | b'f' => {
                    if pending == 0 && !extended_open {
                        pending = pending.saturating_add(1);
                    }
                }
                // Anything else is treated as opening an exchange:
                // over-counting only costs a discarded connection,
                // under-counting would pool a desynchronised socket.
                _ => {
                    pending = pending.saturating_add(1);
                }
            }
            if read_only {
                if tag == b'F' {
                    violation = true;
                    return true;
                }
                if let Some(body) = body {
                    if read_only_escape_attempt(body) {
                        violation = true;
                        return true;
                    }
                }
            }
            false
        });
        self.pending_ready = pending;
        self.extended_open = extended_open;
        self.read_only_violation = violation;
        stopped
    }

    /// True when the upstream sits exactly on a `ReadyForQuery`
    /// boundary with no client request outstanding — the only state in
    /// which a connection may be reset and pooled.
    pub fn reusable(&self) -> bool {
        self.upstream_at_ready
            && self.pending_ready == 0
            && self.up.at_boundary()
            && self.client.at_boundary()
    }

    /// Transaction status of the last `ReadyForQuery` (`None` before
    /// the first one).
    pub fn ready_status(&self) -> Option<u8> {
        self.ready_status
    }
}

/// True when client SQL text (a Simple Query `Q` body or an extended
/// Parse `P` body) attempts to escape a read-only backend session
/// (one whose `default_transaction_read_only` the proxy turned on):
/// re-enabling writes through the transaction-mode GUCs
/// (`SET`/`SET LOCAL`/`RESET` on `transaction_read_only` or
/// `default_transaction_read_only`, `set_config` on either name),
/// `BEGIN`/`START TRANSACTION`/`SET [SESSION] TRANSACTION ...
/// READ WRITE`, `SESSION CHARACTERISTICS ... READ WRITE`,
/// `RESET ALL` / `DISCARD` (both restore the boot-value defaults),
/// `SET SESSION AUTHORIZATION`, or anonymous plpgsql (`DO`) /
/// procedure calls (`CALL`) as a statement — the one client-side
/// vehicle for dynamically constructed SQL.
///
/// Plain writes (`INSERT`, DDL, data-modifying CTEs, prepared
/// inserts) are deliberately NOT matched: the backend's read-only
/// transaction rejects them, which is the enforcement point that
/// also covers every form the proxy cannot parse. Matching is
/// over-broad on purpose — the normalized text (lowercase, comments
/// removed string-aware, whitespace collapsed) is searched anywhere,
/// string literals included. In a read-only session a false
/// positive costs one query; a missed escape costs the grant.
pub(crate) fn read_only_escape_attempt(sql: &[u8]) -> bool {
    let text = normalize_sql(sql);
    const ESCAPES: &[&[u8]] = &[
        b"transaction_read_only",
        b"session characteristics",
        b"session authorization",
        b"read write",
        b"set_config",
        b"discard",
        b"reset all",
    ];
    if ESCAPES.iter().any(|needle| contains(&text, needle)) {
        return true;
    }
    // Statement-initial DO/CALL, wherever the statement sits in a
    // multi-statement text.
    text.split(|b| *b == b';').any(|segment| {
        let segment = trim_spaces(segment);
        starts_word(segment, b"do") || starts_word(segment, b"call")
    })
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn trim_spaces(mut bytes: &[u8]) -> &[u8] {
    while bytes.first() == Some(&b' ') {
        bytes = &bytes[1..];
    }
    while bytes.last() == Some(&b' ') {
        bytes = &bytes[..bytes.len() - 1];
    }
    bytes
}

fn starts_word(segment: &[u8], word: &[u8]) -> bool {
    segment.len() >= word.len()
        && &segment[..word.len()] == word
        && segment
            .get(word.len())
            .is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'_')
}

/// Lowercase SQL with comments removed and whitespace collapsed to
/// single spaces, string-aware: `--`/`/*` inside `'...'` literals,
/// `"..."` identifiers, `E'...'` escape strings and `$tag$...$tag$`
/// dollar-quoted strings do not start comments, and block comments
/// nest the way PostgreSQL parses them. String contents are kept
/// (so tokens there still match — over-broad by design, see
/// [`read_only_escape_attempt`]); comment contents are dropped, so
/// `READ/*x*/WRITE` normalizes to `read write` while a token that
/// only appears in a comment does not match.
fn normalize_sql(sql: &[u8]) -> Vec<u8> {
    #[derive(PartialEq)]
    enum Mode {
        Normal,
        Str(bool), // escape-string (E'...') when true
        QuotedIdent,
        LineComment,
        BlockComment(u32),
        // Full delimiter bytes, e.g. b"$$" or b"$tag$".
        Dollar(Vec<u8>),
    }

    fn push_byte(out: &mut Vec<u8>, last_space: &mut bool, byte: u8) {
        let byte = byte.to_ascii_lowercase();
        if byte.is_ascii_whitespace() {
            if !*last_space {
                out.push(b' ');
                *last_space = true;
            }
        } else {
            out.push(byte);
            *last_space = false;
        }
    }

    fn push_space(out: &mut Vec<u8>, last_space: &mut bool) {
        if !*last_space {
            out.push(b' ');
            *last_space = true;
        }
    }

    let mut out: Vec<u8> = Vec::with_capacity(sql.len());
    let mut last_space = true;
    let mut mode = Mode::Normal;
    let mut i = 0usize;
    while i < sql.len() {
        // Take the mode out so arms may assign the next one freely;
        // arms that do nothing reset to Normal by default.
        let current = std::mem::replace(&mut mode, Mode::Normal);
        match current {
            Mode::Normal => {
                let b = sql[i];
                if b == b'\'' {
                    // E'...' escape strings: `e` directly before the
                    // quote, not as the tail of an identifier.
                    let escape = i > 0
                        && sql[i - 1].eq_ignore_ascii_case(&b'e')
                        && (i < 2 || !(sql[i - 2].is_ascii_alphanumeric() || sql[i - 2] == b'_'));
                    mode = Mode::Str(escape);
                    push_byte(&mut out, &mut last_space, b);
                    i += 1;
                } else if b == b'"' {
                    mode = Mode::QuotedIdent;
                    push_byte(&mut out, &mut last_space, b);
                    i += 1;
                } else if b == b'-' && sql.get(i + 1) == Some(&b'-') {
                    mode = Mode::LineComment;
                    push_space(&mut out, &mut last_space);
                    i += 2;
                } else if b == b'/' && sql.get(i + 1) == Some(&b'*') {
                    mode = Mode::BlockComment(1);
                    push_space(&mut out, &mut last_space);
                    i += 2;
                } else if b == b'$' {
                    // Dollar-quote opener: `$`, an identifier-like
                    // tag not starting with a digit, then `$`.
                    let mut j = i + 1;
                    while j < sql.len()
                        && (sql[j].is_ascii_alphanumeric() || sql[j] == b'_' || sql[j] >= 0x80)
                    {
                        j += 1;
                    }
                    let tag_starts_with_digit = j > i + 1 && sql[i + 1].is_ascii_digit();
                    if j < sql.len() && sql[j] == b'$' && !tag_starts_with_digit {
                        let delimiter = sql[i..=j].to_vec();
                        for &d in &delimiter {
                            push_byte(&mut out, &mut last_space, d);
                        }
                        mode = Mode::Dollar(delimiter);
                        i = j + 1;
                    } else {
                        push_byte(&mut out, &mut last_space, b);
                        i += 1;
                    }
                } else {
                    push_byte(&mut out, &mut last_space, b);
                    i += 1;
                }
            }
            Mode::Str(escape) => {
                let b = sql[i];
                if escape && b == b'\\' {
                    push_byte(&mut out, &mut last_space, b);
                    if i + 1 < sql.len() {
                        push_byte(&mut out, &mut last_space, sql[i + 1]);
                        i += 2;
                    } else {
                        i += 1;
                    }
                    mode = Mode::Str(escape);
                } else if b == b'\'' && sql.get(i + 1) == Some(&b'\'') {
                    push_byte(&mut out, &mut last_space, b);
                    push_byte(&mut out, &mut last_space, b);
                    i += 2;
                    mode = Mode::Str(escape);
                } else if b == b'\'' {
                    push_byte(&mut out, &mut last_space, b);
                    i += 1;
                } else {
                    push_byte(&mut out, &mut last_space, b);
                    i += 1;
                    mode = Mode::Str(escape);
                }
            }
            Mode::QuotedIdent => {
                let b = sql[i];
                if b == b'"' && sql.get(i + 1) == Some(&b'"') {
                    push_byte(&mut out, &mut last_space, b);
                    push_byte(&mut out, &mut last_space, b);
                    i += 2;
                    mode = Mode::QuotedIdent;
                } else if b == b'"' {
                    push_byte(&mut out, &mut last_space, b);
                    i += 1;
                } else {
                    push_byte(&mut out, &mut last_space, b);
                    i += 1;
                    mode = Mode::QuotedIdent;
                }
            }
            Mode::LineComment => {
                if sql[i] == b'\n' {
                    push_byte(&mut out, &mut last_space, b'\n');
                } else {
                    mode = Mode::LineComment;
                }
                i += 1;
            }
            Mode::BlockComment(depth) => {
                let mut depth = depth;
                if sql[i] == b'/' && sql.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    i += 2;
                } else if sql[i] == b'*' && sql.get(i + 1) == Some(&b'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
                if depth > 0 {
                    mode = Mode::BlockComment(depth);
                }
            }
            Mode::Dollar(delimiter) => {
                if sql[i..].starts_with(delimiter.as_slice()) {
                    for &d in delimiter.iter() {
                        push_byte(&mut out, &mut last_space, d);
                    }
                    i += delimiter.len();
                } else {
                    push_byte(&mut out, &mut last_space, sql[i]);
                    i += 1;
                    mode = Mode::Dollar(delimiter);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scram_proof_vector() {
        // RFC 7677 example: user "user", pass "pencil".
        let mut c = ScramClient::new("user", "pencil");
        c.cnonce = "rOprNGfwEbeRWgbNEkqO".into();
        c.client_first_bare = "n=user,r=rOprNGfwEbeRWgbNEkqO".into();
        let sf = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
        let resp = c.server_first(sf.as_bytes()).expect("resp");
        let body = String::from_utf8_lossy(&resp[5..]);
        assert!(body.contains("p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="));
        assert!(c.verify_server_final(b"v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="));
    }

    #[test]
    fn scram_rejects_bad_nonce_and_signature() {
        let mut c = ScramClient::new("u", "p");
        assert!(c.server_first(b"s=eQ==,i=4096").is_none()); // no r=
        assert!(!c.verify_server_final(b"v=AAAA"));
    }

    #[test]
    fn scram_iters_cap() {
        // Upstream-controlled iteration count: >100_000 → fail closed.
        for bad in ["i=0", "i=100001", "i=99999999"] {
            let sf = format!("r=abcdefX,s=AAAA,{}", bad);
            let mut cc = ScramClient::new("u", "p");
            cc.cnonce = "abcdef".into();
            cc.client_first_bare = "n=u,r=abcdef".into();
            assert!(cc.server_first(sf.as_bytes()).is_none(), "{}", bad);
        }
        let mut c = ScramClient::new("u", "p");
        c.cnonce = "abcdef".into();
        c.client_first_bare = "n=u,r=abcdef".into();
        assert!(c.server_first(b"r=abcdefX,s=AAAA,i=4096").is_some());
    }

    #[test]
    fn pbkdf2_known() {
        // PBKDF2-HMAC-SHA256("password","salt",1) = 120fb6cf...
        let k = pbkdf2(b"password", b"salt", 1);
        assert_eq!(
            hex::encode(k),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
    }

    /// Backend frame: tag + length word + body.
    fn frame(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        out.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn relay_state_pools_only_on_a_clean_boundary() {
        let mut s = RelayState::new();
        assert!(s.reusable(), "a fresh connection is on a boundary");

        // Client query, upstream in-flight: not reusable.
        s.feed_client(&frame(b'Q', b"select 1\0"));
        assert!(!s.reusable());
        // Partial upstream frame must not flip the state.
        let rows = frame(b'D', b"x");
        s.feed_upstream(&rows[..2]);
        assert!(!s.reusable());
        s.feed_upstream(&rows[2..]);
        assert!(!s.reusable(), "row description is not a boundary");
        s.feed_upstream(&frame(b'Z', b"I"));
        assert!(s.reusable(), "ReadyForQuery closes the exchange");
        assert_eq!(s.ready_status(), Some(b'I'));

        // In a transaction block the boundary is not safe to reuse as
        // is; the status byte carries that.
        s.feed_upstream(&frame(b'Z', b"T"));
        assert!(s.reusable());
        assert_eq!(s.ready_status(), Some(b'T'));
    }

    #[test]
    fn relay_state_extends_through_sync_and_ignores_async_frames() {
        let mut s = RelayState::new();
        for tag in [b'P', b'B', b'D', b'E'] {
            s.feed_client(&frame(tag, b""));
            assert!(!s.reusable(), "{} expects a reply", tag as char);
            // Async frames never move the upstream off its boundary.
            s.feed_upstream(&frame(b'N', b"Sx\0Mnotice\0\0"));
            s.feed_upstream(&frame(b'S', b"k\0v\0"));
        }
        s.feed_client(&frame(b'S', b""));
        s.feed_upstream(&frame(b'Z', b"I"));
        assert!(s.reusable());

        // Terminate expects no reply.
        s.feed_client(&frame(b'X', b""));
        assert!(s.reusable());
    }

    /// #688 regression: Q1 and Q2 pipelined back-to-back, then the
    /// client goes away without answering anything more. The
    /// `ReadyForQuery` answering Q1 must not mark the connection
    /// reusable while Q2 is still outstanding, or the pool checkin
    /// after the client EOF parks a desynchronised socket and the
    /// next session on it receives Q2's completion out of order.
    #[test]
    fn relay_state_pipelined_simple_queries_each_need_their_ready() {
        let mut s = RelayState::new();
        let mut chunk = frame(b'Q', b"select 1\0");
        chunk.extend_from_slice(&frame(b'Q', b"select 2\0"));
        s.feed_client(&chunk);
        assert!(!s.reusable());

        // Upstream answers only the first query before the client
        // goes away: still desynchronised, must not be pooled.
        s.feed_upstream(&frame(b'C', b"SELECT 1\0"));
        s.feed_upstream(&frame(b'Z', b"I"));
        assert!(
            !s.reusable(),
            "the first ReadyForQuery must not mask the pipelined second query"
        );

        // Once the second query is answered too, the boundary is real.
        s.feed_upstream(&frame(b'C', b"SELECT 2\0"));
        s.feed_upstream(&frame(b'Z', b"I"));
        assert!(s.reusable());
    }

    #[test]
    fn relay_state_pipelined_extended_cycles_each_need_their_ready() {
        // Two pipelined extended cycles (P B E S, P B E S) in one
        // chunk: each Sync earns its own ReadyForQuery.
        let mut s = RelayState::new();
        let mut chunk = Vec::new();
        for tag in [b'P', b'B', b'E', b'S', b'P', b'B', b'E', b'S'] {
            chunk.extend_from_slice(&frame(tag, b""));
        }
        s.feed_client(&chunk);
        assert!(!s.reusable());
        s.feed_upstream(&frame(b'Z', b"I"));
        assert!(!s.reusable(), "second Sync still owes a ReadyForQuery");
        s.feed_upstream(&frame(b'Z', b"I"));
        assert!(s.reusable());

        // An extended group with no Sync yet is outstanding even
        // after a Flush: the Flush carries no ReadyForQuery.
        let mut s = RelayState::new();
        for tag in [b'P', b'B', b'E', b'H'] {
            s.feed_client(&frame(tag, b""));
        }
        assert!(!s.reusable(), "un-synced extended group is outstanding");
        s.feed_client(&frame(b'S', b""));
        s.feed_upstream(&frame(b'Z', b"I"));
        assert!(s.reusable());
    }

    #[test]
    fn relay_state_poisons_on_a_corrupt_length() {
        let mut s = RelayState::new();
        s.feed_upstream(&[b'D', 0xff, 0xff, 0xff, 0xff]);
        assert!(!s.reusable());
    }

    #[test]
    fn relay_state_survives_split_frames() {
        let mut s = RelayState::new();
        let frames = [frame(b'C', b"SELECT 1\0"), frame(b'Z', b"I")];
        for f in &frames {
            for chunk in f.chunks(1) {
                s.feed_upstream(chunk);
            }
        }
        assert!(s.reusable());
    }

    #[test]
    fn read_only_escape_attempts_are_detected() {
        // Every route back to a writable transaction in PostgreSQL:
        // session defaults, transaction-local modes, named-parameter
        // syntax, set_config, whole-session resets, and anonymous
        // code blocks a dynamically constructed escape can hide in.
        for sql in [
            "SET default_transaction_read_only = off",
            "SET default_transaction_read_only=off",
            "set transaction_read_only = 'off'",
            "SET LOCAL transaction_read_only = off",
            "SET SESSION transaction_read_only TO DEFAULT",
            "SET \"transaction_read_only\" = off",
            "BEGIN READ WRITE",
            "BEGIN TRANSACTION READ WRITE",
            "START TRANSACTION READ WRITE",
            "SET TRANSACTION READ WRITE",
            "SET SESSION CHARACTERISTICS AS TRANSACTION READ WRITE",
            "SELECT set_config('transaction_read_only', 'off', false)",
            "SELECT set_config('default_transaction_' || 'read_only', 'off', false)",
            "SELECT pg_catalog.set_config('transaction_read_only','off',false)",
            "RESET ALL",
            "RESET default_transaction_read_only",
            "DISCARD ALL",
            "DISCARD TEMP",
            "SET SESSION AUTHORIZATION other",
            "DO $$ BEGIN EXECUTE 'INSERT INTO t VALUES (1)'; END $$",
            "SELECT 1; DO $$ BEGIN END $$",
            "CALL some_proc()",
            // Case, whitespace and comment splits must not matter.
            "BeGiN\n\tREAD /* mid */ WRITE",
            "SET/**/default_transaction_read_only=off",
            "-- lead\nBEGIN READ/**/WRITE",
            // A string literal must not smuggle the escape past the
            // comment rules: the `--` here is string content in
            // PostgreSQL, so the SET after it is real SQL.
            "SELECT '--'; SET default_transaction_read_only = off",
            "SELECT '/*'; BEGIN READ/*x*/WRITE",
            // Doubled quotes stay inside the string; the escape
            // after the closing quote is still SQL.
            "SELECT 'it''s -- fine'; SET transaction_read_only=off",
            // Dollar-quoted content ends at its delimiter; the
            // statement after it is real SQL again.
            "SELECT $$--$$; SET transaction_read_only = off",
            // Escape-string quote handling: \' does not close E'...'.
            r"SELECT E'\''; SET transaction_read_only = off",
            // Mode persistence: a `--` inside a string, quoted
            // identifier or dollar-quote must not swallow the SQL
            // (and its escape token) that follows it.
            "SELECT '--', transaction_read_only FROM t",
            "SELECT \"a--b\", set_config FROM t",
            "SELECT $$--$$, transaction_read_only FROM t",
        ] {
            assert!(
                read_only_escape_attempt(sql.as_bytes()),
                "escape not detected: {sql:?}"
            );
        }
    }

    #[test]
    fn read_only_non_escapes_pass() {
        for sql in [
            "SELECT 1",
            "SELECT * FROM t WHERE note = 'read only'",
            "BEGIN",
            "BEGIN READ ONLY",
            "START TRANSACTION READ ONLY",
            "SET application_name = 'worker'",
            "SET LOCAL application_name = 'worker'",
            // Writes are the backend's to reject, not escapes.
            "INSERT INTO t VALUES (1)",
            "CREATE TABLE t (x int)",
            "WITH moved AS (DELETE FROM t RETURNING x) SELECT count(*) FROM moved",
            // Tokens inside comments are not SQL.
            "SELECT /* transaction_read_only */ 1",
            // Block comments nest in PostgreSQL: the token is still
            // inside the outer comment here.
            "SELECT /* outer /* inner */ transaction_read_only */ 1",
            "SELECT 1 -- SET transaction_read_only = off\n",
            // Identifiers merely containing the trigger words as a
            // longer word are not the DO/CALL statements.
            "SELECT * FROM t WHERE doer = 1",
            "SELECT called_at FROM t",
        ] {
            assert!(
                !read_only_escape_attempt(sql.as_bytes()),
                "false positive: {sql:?}"
            );
        }
    }

    #[test]
    fn relay_state_read_only_stops_escape_frames() {
        // Simple-query escape: stop offset is the frame start, the
        // violation is sticky, and a split frame is still caught
        // (its earlier chunks were forwarded, but the caller ends
        // the session and discards the backend connection).
        let mut s = RelayState::new_read_only();
        let good = frame(b'Q', b"SELECT 1\0");
        assert_eq!(s.feed_client(&good), None);
        assert!(!s.read_only_violation());
        let evil = frame(b'Q', b"SET default_transaction_read_only = off\0");
        let mut chunk = good.clone();
        chunk.extend_from_slice(&evil);
        chunk.extend_from_slice(&frame(b'Q', b"INSERT INTO t VALUES (1)\0"));
        let stop = s.feed_client(&chunk).expect("escape frame stops");
        assert_eq!(stop, good.len(), "forward only the frames before it");
        assert!(s.read_only_violation());

        // Split across chunks: nothing of the completing chunk may
        // be forwarded (offset 0), violation still detected.
        let mut s = RelayState::new_read_only();
        let evil = frame(b'Q', b"BEGIN READ WRITE\0");
        let (head, tail) = evil.split_at(evil.len() / 2);
        assert_eq!(s.feed_client(head), None);
        assert_eq!(s.feed_client(tail), Some(0));
        assert!(s.read_only_violation());

        // Extended-protocol Parse bodies are scanned too.
        let mut s = RelayState::new_read_only();
        let parse = frame(
            b'P',
            b"\0SELECT set_config('transaction_read_only','off',false)\0\0\0",
        );
        assert_eq!(s.feed_client(&parse), Some(0));
        assert!(s.read_only_violation());

        // FunctionCall carries no SQL to scan: violation by tag.
        let mut s = RelayState::new_read_only();
        let func = frame(b'F', &[0u8; 10]);
        assert_eq!(s.feed_client(&func), Some(0));
        assert!(s.read_only_violation());

        // A read-write session scans nothing.
        let mut s = RelayState::new();
        assert_eq!(
            s.feed_client(&frame(b'Q', b"SET default_transaction_read_only = off\0")),
            None
        );
        assert!(!s.read_only_violation());
    }

    #[tokio::test]
    async fn query_round_trip_reads_errors_before_ready() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            s.into_split()
        });
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut crd, mut cwr) = client.into_split();
        let (mut srd, mut swr) = server.await.unwrap();
        let srv = tokio::spawn(async move {
            let msg = read_message(&mut srd).await.unwrap();
            assert_eq!(msg.tag, b'Q');
            assert_eq!(msg.body, b"SELECT 1\0");
            swr.write_all(&frame(b'C', b"SELECT 1\0")).await.unwrap();
            swr.write_all(&frame(b'E', b"SERROR\0C42P01\0Mboom\0\0"))
                .await
                .unwrap();
            swr.write_all(&frame(b'Z', b"I")).await.unwrap();
        });
        let ready = query(&mut crd, &mut cwr, "SELECT 1").await.unwrap();
        assert_eq!(
            ready,
            Ready {
                status: b'I',
                errored: true
            }
        );
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn read_message_rejects_impossible_length() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = s.write_all(&[b'R', 0x00, 0x00, 0x00, 0x02]).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
        });
        let c = TcpStream::connect(addr).await.unwrap();
        let (mut rd, _wr) = c.into_split();
        assert_eq!(
            read_message(&mut rd).await.unwrap_err(),
            WireError::Protocol
        );
    }

    // ------------------------------------------------ sslmode / TLS matrix
    //
    // A mock upstream that speaks the SSL negotiation for real: `N`,
    // `S` plus a rustls server handshake with rcgen-minted certificates,
    // or a plaintext-only startup. Every mode asserts through the public
    // `connect` entry the same way the proxy drives it.

    use crate::pg::SslMode;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    const SSL_REQUEST_CODE: u32 = 808_771_03;

    /// CA + leaf issuer pairs for pinning tests.
    struct TestCa {
        issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
        pem: String,
    }

    fn mint_ca() -> TestCa {
        let mut params = rcgen::CertificateParams::new(Vec::default()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .key_usages
            .push(rcgen::KeyUsagePurpose::DigitalSignature);
        params.key_usages.push(rcgen::KeyUsagePurpose::KeyCertSign);
        params.key_usages.push(rcgen::KeyUsagePurpose::CrlSign);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let pem = cert.pem();
        TestCa {
            issuer: rcgen::Issuer::new(params, key),
            pem,
        }
    }

    /// A server TLS identity: leaf signed by `ca`, SANs as given.
    fn leaf_cert(
        ca: &TestCa,
        sans: Vec<rcgen::SanType>,
    ) -> (Vec<u8>, rustls::pki_types::PrivateKeyDer<'static>) {
        let mut params = rcgen::CertificateParams::new(Vec::default()).unwrap();
        params.subject_alt_names = sans;
        params
            .extended_key_usages
            .push(rcgen::ExtendedKeyUsagePurpose::ServerAuth);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &ca.issuer).unwrap();
        let der = cert.der().to_vec();
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
        (der, key_der)
    }

    /// Self-signed leaf (no CA) — the classic provider-free-tier shape.
    fn self_signed_cert(
        sans: Vec<rcgen::SanType>,
    ) -> (Vec<u8>, rustls::pki_types::PrivateKeyDer<'static>) {
        let mut params = rcgen::CertificateParams::new(Vec::default()).unwrap();
        params.subject_alt_names = sans;
        params
            .extended_key_usages
            .push(rcgen::ExtendedKeyUsagePurpose::ServerAuth);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let der = cert.der().to_vec();
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
        (der, key_der)
    }

    fn ip_san() -> Vec<rcgen::SanType> {
        vec![rcgen::SanType::IpAddress(std::net::IpAddr::V4(
            std::net::Ipv4Addr::new(127, 0, 0, 1),
        ))]
    }

    fn dns_san(name: &str) -> Vec<rcgen::SanType> {
        vec![rcgen::SanType::DnsName(name.try_into().unwrap())]
    }

    fn tls_acceptor(
        cert_der: Vec<u8>,
        key: rustls::pki_types::PrivateKeyDer<'static>,
    ) -> tokio_rustls::TlsAcceptor {
        // The provider is explicit for the same reason as the client
        // path: the workspace unifies rustls with both ring and
        // aws-lc-rs, so the feature-default builder cannot resolve.
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.into()], key)
            .unwrap();
        tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
    }

    /// What the mock does with an SSLRequest.
    enum SslAnswer {
        /// plaintext-only server: `N`, startup continues in plaintext.
        Refuse,
        /// `S` + a real TLS handshake.
        Accept(tokio_rustls::TlsAcceptor),
        /// `S` then the socket dies — a broken/stripped TLS handshake.
        DropAfterS,
    }

    struct MockUpstream {
        port: u16,
        ssl_requests: Arc<AtomicU64>,
        tls_sessions: Arc<AtomicU64>,
        plain_sessions: Arc<AtomicU64>,
        accepts: Arc<AtomicU64>,
    }

    /// Spawn the mock. `reject_plaintext_startup` emulates a server
    /// that mandates SSL (pg_hba FATAL on the plaintext startup).
    async fn spawn_upstream(answer: SslAnswer, reject_plaintext_startup: bool) -> MockUpstream {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let ssl_requests = Arc::new(AtomicU64::new(0));
        let tls_sessions = Arc::new(AtomicU64::new(0));
        let plain_sessions = Arc::new(AtomicU64::new(0));
        let accepts = Arc::new(AtomicU64::new(0));
        let mock = MockUpstream {
            port,
            ssl_requests: Arc::clone(&ssl_requests),
            tls_sessions: Arc::clone(&tls_sessions),
            plain_sessions: Arc::clone(&plain_sessions),
            accepts: Arc::clone(&accepts),
        };
        tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    return;
                };
                accepts.fetch_add(1, Ordering::SeqCst);
                let ssl_requests = Arc::clone(&ssl_requests);
                let tls_sessions = Arc::clone(&tls_sessions);
                let plain_sessions = Arc::clone(&plain_sessions);
                let answer = match &answer {
                    SslAnswer::Refuse => SslAnswer::Refuse,
                    SslAnswer::Accept(a) => SslAnswer::Accept(a.clone()),
                    SslAnswer::DropAfterS => SslAnswer::DropAfterS,
                };
                tokio::spawn(async move {
                    serve_upstream(
                        sock,
                        answer,
                        reject_plaintext_startup,
                        ssl_requests,
                        tls_sessions,
                        plain_sessions,
                    )
                    .await;
                });
            }
        });
        mock
    }

    /// Read one startup-phase frame (len word + body); the body starts
    /// with the protocol/request code.
    async fn read_startup_frame(rd: &mut (impl AsyncRead + Unpin)) -> Option<(u32, Vec<u8>)> {
        let len = rd.read_u32().await.ok()?;
        if !(8..=16 * 1024).contains(&len) {
            return None;
        }
        let mut body = vec![0u8; (len - 4) as usize];
        rd.read_exact(&mut body).await.ok()?;
        let code = u32::from_be_bytes(body.get(..4)?.try_into().ok()?);
        Some((code, body))
    }

    async fn serve_queries(mut rd: impl AsyncRead + Unpin, mut wr: impl AsyncWrite + Unpin) {
        loop {
            let Ok(msg) = read_message(&mut rd).await else {
                return;
            };
            match msg.tag {
                b'Q' => {
                    if wr.write_all(&frame(b'C', b"SELECT 1\0")).await.is_err() {
                        return;
                    }
                    if wr.write_all(&frame(b'Z', b"I")).await.is_err() {
                        return;
                    }
                }
                _ => return,
            }
        }
    }

    /// AuthenticationOk + ReadyForQuery — the mock grants every login.
    async fn admit(mut wr: impl AsyncWrite + Unpin) -> bool {
        if wr
            .write_all(&frame(b'R', &0u32.to_be_bytes()))
            .await
            .is_err()
        {
            return false;
        }
        wr.write_all(&frame(b'Z', b"I")).await.is_ok()
    }

    async fn refuse_fatal(mut wr: impl AsyncWrite + Unpin) {
        let _ = wr
            .write_all(&frame(
                b'E',
                b"SFATAL\0VFATAL\0C28000\0Mno pg_hba.conf entry for host, SSL off\0\0",
            ))
            .await;
    }

    /// One plaintext session after the startup frame: either the
    /// pg_hba-style SSL-mandatory FATAL, or admit + serve queries.
    async fn plaintext_session(sock: TcpStream, reject: bool, plain_sessions: Arc<AtomicU64>) {
        let mut sock = sock;
        if reject {
            refuse_fatal(&mut sock).await;
            return;
        }
        plain_sessions.fetch_add(1, Ordering::SeqCst);
        if !admit(&mut sock).await {
            return;
        }
        let (mut rd, mut wr) = sock.into_split();
        serve_queries(&mut rd, &mut wr).await;
    }

    /// Startup + queries inside the established TLS stream.
    async fn tls_session(
        tls: tokio_rustls::server::TlsStream<TcpStream>,
        tls_sessions: Arc<AtomicU64>,
    ) {
        let (mut rd, mut wr) = tokio::io::split(tls);
        if read_startup_frame(&mut rd).await.is_none() {
            return;
        }
        tls_sessions.fetch_add(1, Ordering::SeqCst);
        if !admit(&mut wr).await {
            return;
        }
        serve_queries(&mut rd, &mut wr).await;
    }

    async fn serve_upstream(
        sock: TcpStream,
        answer: SslAnswer,
        reject_plaintext_startup: bool,
        ssl_requests: Arc<AtomicU64>,
        tls_sessions: Arc<AtomicU64>,
        plain_sessions: Arc<AtomicU64>,
    ) {
        let mut sock = sock;
        let Some((code, _body)) = read_startup_frame(&mut sock).await else {
            return;
        };
        if code != SSL_REQUEST_CODE {
            plaintext_session(sock, reject_plaintext_startup, plain_sessions).await;
            return;
        }
        ssl_requests.fetch_add(1, Ordering::SeqCst);
        match &answer {
            SslAnswer::Refuse => {
                if sock.write_all(b"N").await.is_err() {
                    return;
                }
                let Some((code, _body)) = read_startup_frame(&mut sock).await else {
                    return;
                };
                if code == SSL_REQUEST_CODE {
                    return; // the mock negotiates at most once
                }
                plaintext_session(sock, reject_plaintext_startup, plain_sessions).await;
            }
            SslAnswer::DropAfterS => {
                // `S` and nothing else — the TLS handshake the client
                // must now perform can never complete.
                let _ = sock.write_all(b"S").await;
            }
            SslAnswer::Accept(acceptor) => {
                if sock.write_all(b"S").await.is_err() {
                    return;
                }
                if let Ok(tls) = acceptor.accept(sock).await {
                    tls_session(tls, tls_sessions).await;
                }
            }
        }
    }

    fn cred(port: u16, sslmode: Option<SslMode>, pin: Option<String>) -> PgTcpCredential {
        PgTcpCredential {
            host: "127.0.0.1".into(),
            port,
            user: "u".into(),
            password: "p".into(),
            database: "d".into(),
            sslmode,
            sslrootcert: pin,
        }
    }

    async fn try_connect(tcp: &PgTcpCredential) -> Result<PgConn, WireError> {
        connect_with_policy(tcp, Duration::from_secs(5), false).await
    }

    /// `unwrap_err` without a `Debug` bound on the connection.
    async fn connect_err(tcp: &PgTcpCredential) -> WireError {
        match try_connect(tcp).await {
            Err(e) => e,
            Ok(_) => panic!("connect must fail here"),
        }
    }

    #[tokio::test]
    async fn disable_never_sends_an_sslrequest() {
        let mock = spawn_upstream(SslAnswer::Refuse, false).await;
        let conn = try_connect(&cred(mock.port, Some(SslMode::Disable), None)).await;
        assert!(conn.is_ok(), "plaintext startup must succeed");
        assert_eq!(mock.ssl_requests.load(Ordering::SeqCst), 0);
        assert_eq!(mock.plain_sessions.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn prefer_falls_back_to_plaintext_after_n() {
        let mock = spawn_upstream(SslAnswer::Refuse, false).await;
        let conn = try_connect(&cred(mock.port, Some(SslMode::Prefer), None)).await;
        assert!(conn.is_ok(), "prefer continues plaintext on an explicit N");
        assert_eq!(mock.ssl_requests.load(Ordering::SeqCst), 1);
        assert_eq!(mock.plain_sessions.load(Ordering::SeqCst), 1);
        assert_eq!(mock.tls_sessions.load(Ordering::SeqCst), 0);
        // The fallback happens on the SAME socket — no second dial.
        assert_eq!(mock.accepts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn absent_sslmode_defaults_to_prefer() {
        // Backwards compatibility proof: today's plaintext backends keep
        // working when the credential carries no sslmode at all.
        let mock = spawn_upstream(SslAnswer::Refuse, false).await;
        let conn = try_connect(&cred(mock.port, None, None)).await;
        assert!(conn.is_ok());
        assert_eq!(mock.ssl_requests.load(Ordering::SeqCst), 1);
        assert_eq!(mock.plain_sessions.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn prefer_uses_tls_when_offered() {
        let ca = mint_ca();
        let (cert, key) = leaf_cert(&ca, ip_san());
        let mock = spawn_upstream(SslAnswer::Accept(tls_acceptor(cert, key)), false).await;
        let conn = try_connect(&cred(mock.port, Some(SslMode::Prefer), None)).await;
        assert!(conn.is_ok(), "encryption-only TLS needs no trusted chain");
        assert_eq!(mock.tls_sessions.load(Ordering::SeqCst), 1);
        assert_eq!(mock.plain_sessions.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn prefer_does_not_fall_back_to_plaintext_after_s() {
        // SSL-stripping guard: once the server answers `S`, a broken TLS
        // handshake is terminal — retrying plaintext would hand an active
        // attacker the downgrade they were triggering the reset for.
        let mock = spawn_upstream(SslAnswer::DropAfterS, false).await;
        let conn = try_connect(&cred(mock.port, Some(SslMode::Prefer), None)).await;
        assert!(conn.is_err(), "no silent plaintext retry after S");
        assert_eq!(
            mock.accepts.load(Ordering::SeqCst),
            1,
            "exactly one dial — the plaintext retry never happens"
        );
    }

    #[tokio::test]
    async fn require_fails_when_the_server_refuses_ssl() {
        let mock = spawn_upstream(SslAnswer::Refuse, false).await;
        let err = connect_err(&cred(mock.port, Some(SslMode::Require), None)).await;
        assert_eq!(err, WireError::Tls);
        assert_eq!(mock.plain_sessions.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn verify_modes_fail_when_the_server_refuses_ssl() {
        for mode in [SslMode::VerifyCa, SslMode::VerifyFull] {
            let mock = spawn_upstream(SslAnswer::Refuse, false).await;
            let err = connect_err(&cred(mock.port, Some(mode), None)).await;
            assert_eq!(err, WireError::Tls, "{mode:?} must fail on N");
        }
    }

    #[tokio::test]
    async fn require_accepts_a_self_signed_upstream() {
        // Encryption-only: an untrusted certificate is fine — that is the
        // documented libpq meaning of sslmode=require.
        let (cert, key) = self_signed_cert(ip_san());
        let mock = spawn_upstream(SslAnswer::Accept(tls_acceptor(cert, key)), false).await;
        let conn = try_connect(&cred(mock.port, Some(SslMode::Require), None)).await;
        assert!(conn.is_ok());
        assert_eq!(mock.tls_sessions.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn verify_full_fails_without_a_pin_on_a_private_ca() {
        // The Mozilla root store does not know the test CA — pinning is
        // the only way private-CA providers can verify.
        let ca = mint_ca();
        let (cert, key) = leaf_cert(&ca, ip_san());
        let mock = spawn_upstream(SslAnswer::Accept(tls_acceptor(cert, key)), false).await;
        let err = connect_err(&cred(mock.port, Some(SslMode::VerifyFull), None)).await;
        assert_eq!(err, WireError::Tls);
        assert_eq!(mock.tls_sessions.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn verify_full_succeeds_with_a_ca_pin_and_matching_ip_san() {
        let ca = mint_ca();
        let (cert, key) = leaf_cert(&ca, ip_san());
        let mock = spawn_upstream(SslAnswer::Accept(tls_acceptor(cert, key)), false).await;
        let conn = try_connect(&cred(
            mock.port,
            Some(SslMode::VerifyFull),
            Some(ca.pem.clone()),
        ))
        .await;
        assert!(conn.is_ok(), "pinned CA + IP SAN 127.0.0.1 must verify");
        assert_eq!(mock.tls_sessions.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn verify_full_rejects_a_hostname_mismatch_but_verify_ca_accepts() {
        // Cert names only `db.other.example` — the dial is 127.0.0.1.
        // verify-full must fail; verify-ca must succeed. This pair is the
        // exact documented difference between the two modes.
        let ca = mint_ca();
        let (cert, key) = leaf_cert(&ca, dns_san("db.other.example"));
        let mock = spawn_upstream(SslAnswer::Accept(tls_acceptor(cert, key)), false).await;

        let err = connect_err(&cred(
            mock.port,
            Some(SslMode::VerifyFull),
            Some(ca.pem.clone()),
        ))
        .await;
        assert_eq!(err, WireError::Tls, "name mismatch must fail verify-full");

        let conn = try_connect(&cred(
            mock.port,
            Some(SslMode::VerifyCa),
            Some(ca.pem.clone()),
        ))
        .await;
        assert!(conn.is_ok(), "verify-ca does not compare names");
        assert_eq!(mock.tls_sessions.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn verify_ca_rejects_a_cert_signed_by_the_wrong_ca() {
        let ca = mint_ca();
        let other = mint_ca();
        let (cert, key) = leaf_cert(&ca, ip_san());
        let mock = spawn_upstream(SslAnswer::Accept(tls_acceptor(cert, key)), false).await;
        let err = connect_err(&cred(
            mock.port,
            Some(SslMode::VerifyCa),
            Some(other.pem.clone()),
        ))
        .await;
        assert_eq!(err, WireError::Tls, "the pin is the whole trust root");
    }

    #[tokio::test]
    async fn require_with_a_rootcert_upgrades_to_verify_ca() {
        // libpq's legacy rule: require + root CA pin verifies the chain.
        // Proven both ways — right CA passes, wrong CA fails, while the
        // same wrong CA is fine for pin-less require.
        let ca = mint_ca();
        let other = mint_ca();
        let (cert, key) = leaf_cert(&ca, ip_san());
        let mock = spawn_upstream(SslAnswer::Accept(tls_acceptor(cert, key)), false).await;

        let conn = try_connect(&cred(
            mock.port,
            Some(SslMode::Require),
            Some(ca.pem.clone()),
        ))
        .await;
        assert!(conn.is_ok(), "require+pin verifies the right chain");

        let err = connect_err(&cred(
            mock.port,
            Some(SslMode::Require),
            Some(other.pem.clone()),
        ))
        .await;
        assert_eq!(err, WireError::Tls, "require+pin rejects the wrong chain");

        let conn = try_connect(&cred(mock.port, Some(SslMode::Require), None)).await;
        assert!(conn.is_ok(), "pin-less require is encryption-only");
    }

    #[tokio::test]
    async fn an_unparseable_sslrootcert_fails_closed() {
        let ca = mint_ca();
        let (cert, key) = leaf_cert(&ca, ip_san());
        let mock = spawn_upstream(SslAnswer::Accept(tls_acceptor(cert, key)), false).await;
        for bad in [
            Some("not a pem".to_string()),
            Some("".to_string()),
            Some("-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n".to_string()),
        ] {
            let err = connect_err(&cred(mock.port, Some(SslMode::VerifyCa), bad)).await;
            assert_eq!(err, WireError::Tls, "garbage pin must never be ignored");
        }
        assert_eq!(mock.tls_sessions.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn allow_uses_plaintext_first_without_an_sslrequest() {
        let mock = spawn_upstream(SslAnswer::Refuse, false).await;
        let conn = try_connect(&cred(mock.port, Some(SslMode::Allow), None)).await;
        assert!(conn.is_ok());
        assert_eq!(mock.ssl_requests.load(Ordering::SeqCst), 0);
        assert_eq!(mock.plain_sessions.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn allow_retries_with_tls_when_plaintext_is_refused() {
        // The SSL-mandatory provider shape: plaintext startup draws a
        // pg_hba FATAL, the retry negotiates TLS and gets in.
        let ca = mint_ca();
        let (cert, key) = leaf_cert(&ca, ip_san());
        let mock = spawn_upstream(SslAnswer::Accept(tls_acceptor(cert, key)), true).await;
        let conn = try_connect(&cred(mock.port, Some(SslMode::Allow), None)).await;
        assert!(conn.is_ok(), "allow falls forward to TLS");
        assert_eq!(mock.tls_sessions.load(Ordering::SeqCst), 1);
        assert_eq!(
            mock.accepts.load(Ordering::SeqCst),
            2,
            "one refused plaintext dial + one TLS dial"
        );
    }

    #[tokio::test]
    async fn disable_fails_against_an_ssl_mandatory_server() {
        let ca = mint_ca();
        let (cert, key) = leaf_cert(&ca, ip_san());
        let mock = spawn_upstream(SslAnswer::Accept(tls_acceptor(cert, key)), true).await;
        let err = connect_err(&cred(mock.port, Some(SslMode::Disable), None)).await;
        assert_eq!(err, WireError::Auth, "the server's FATAL surfaces");
        // …and disable never retried with TLS.
        assert_eq!(mock.tls_sessions.load(Ordering::SeqCst), 0);
        assert_eq!(mock.accepts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn queries_flow_over_the_tls_transport() {
        let ca = mint_ca();
        let (cert, key) = leaf_cert(&ca, ip_san());
        let mock = spawn_upstream(SslAnswer::Accept(tls_acceptor(cert, key)), false).await;
        let mut conn = try_connect(&cred(
            mock.port,
            Some(SslMode::VerifyFull),
            Some(ca.pem.clone()),
        ))
        .await
        .expect("verified TLS connect");
        let ready = query(&mut conn.rd, &mut conn.wr, "SELECT 1")
            .await
            .expect("query over TLS");
        assert_eq!(ready.status, b'I');
        assert!(!ready.errored);
    }

    #[tokio::test]
    async fn connect_rejects_loopback_imds_and_private_hosts_before_dial() {
        let canary = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = canary.local_addr().unwrap().port();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let bg = tokio::spawn(async move {
            while let Ok((_sock, _)) = canary.accept().await {
                hits_bg.fetch_add(1, Ordering::SeqCst);
            }
        });

        for host in ["127.0.0.1", "localhost", "::1", "169.254.169.254", "10.0.0.1"] {
            let mut c = cred(port, Some(SslMode::Disable), None);
            c.host = host.to_string();
            let err = connect(&c, Duration::from_millis(500)).await.err();
            assert_eq!(
                err,
                Some(WireError::Connect),
                "expected egress denial for {host}"
            );
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        bg.abort();
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "loopback canary must receive zero TCP connections"
        );
    }
}
