//! Operator-supplied extra TLS trust anchors for outbound HTTPS clients.
//!
//! A remote worker node talks HTTPS to its management plane. The runtime's
//! reqwest clients use rustls with the bundled webpki (Mozilla) roots, so a
//! plane whose certificate chains to a private CA was unreachable from a
//! node. `OF_TLS_EXTRA_CA_FILE` names a PEM bundle of CA certificates that
//! every outbound client of the process trusts **in addition to** the
//! bundled roots.
//!
//! The extra anchors never replace the bundled roots and never weaken
//! verification: chain building, hostname checks and validity periods all
//! stay on. There is deliberately no knob here that disables verification.
//!
//! Configuration rules:
//! - Unset, empty or blank means "no extra anchors". The node compose file
//!   passes the variable through as `${OF_TLS_EXTRA_CA_FILE:-}`, so the empty
//!   string is the normal unconfigured value.
//! - A configured file that is missing, unreadable, too large, holds no
//!   certificate or holds a malformed one is an error. The binaries call
//!   [`init_from_env`] at startup, before building any client, and exit
//!   non-zero, instead of running on without the anchor the operator asked
//!   for.
//! - The file must hold the CA certificate(s) that issued the plane's
//!   certificate, not the plane's leaf certificate.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Environment variable naming the PEM bundle of extra trust anchors.
pub const EXTRA_CA_FILE_ENV: &str = "OF_TLS_EXTRA_CA_FILE";

/// Upper bound on the bundle size. A CA bundle is a few KiB; anything this
/// large is a wrong path (a log, a tarball), not a trust store.
pub const MAX_BUNDLE_BYTES: u64 = 1024 * 1024;

static ANCHORS: OnceLock<Vec<reqwest::Certificate>> = OnceLock::new();

/// Why the configured extra trust anchors could not be loaded.
#[derive(Debug)]
pub enum TrustError {
    /// The environment variable is set but is not valid UTF-8.
    EnvNotUnicode,
    /// The bundle could not be read.
    Read {
        path: PathBuf,
        error: std::io::Error,
    },
    /// The bundle is larger than [`MAX_BUNDLE_BYTES`].
    TooLarge { path: PathBuf, bytes: u64 },
    /// The bundle is not valid PEM.
    Parse { path: PathBuf, error: String },
    /// The bundle holds no `CERTIFICATE` block.
    Empty { path: PathBuf },
    /// A certificate in the bundle is not a usable trust anchor.
    Invalid { path: PathBuf, error: String },
    /// [`init_from_env`] ran twice in one process.
    AlreadyInitialized,
}

impl fmt::Display for TrustError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EnvNotUnicode => write!(f, "{EXTRA_CA_FILE_ENV} is not valid UTF-8"),
            Self::Read { path, error } => {
                write!(f, "{EXTRA_CA_FILE_ENV} {}: {error}", path.display())
            }
            Self::TooLarge { path, bytes } => write!(
                f,
                "{EXTRA_CA_FILE_ENV} {}: {bytes} bytes exceeds the {MAX_BUNDLE_BYTES}-byte limit",
                path.display()
            ),
            Self::Parse { path, error } => {
                write!(
                    f,
                    "{EXTRA_CA_FILE_ENV} {}: invalid PEM: {error}",
                    path.display()
                )
            }
            Self::Empty { path } => write!(
                f,
                "{EXTRA_CA_FILE_ENV} {}: no PEM CERTIFICATE block found",
                path.display()
            ),
            Self::Invalid { path, error } => write!(
                f,
                "{EXTRA_CA_FILE_ENV} {}: not a usable trust anchor: {error}",
                path.display()
            ),
            Self::AlreadyInitialized => write!(f, "extra TLS trust anchors already initialized"),
        }
    }
}

impl std::error::Error for TrustError {}

/// The configured bundle path, or `None` when the variable is unset, empty
/// or blank.
pub fn configured_path(value: Option<&str>) -> Option<PathBuf> {
    match value {
        Some(v) if !v.trim().is_empty() => Some(PathBuf::from(v.trim())),
        _ => None,
    }
}

/// Load and validate a PEM bundle of trust anchors.
pub fn load_bundle(path: &Path) -> Result<Vec<reqwest::Certificate>, TrustError> {
    let read_err = |error| TrustError::Read {
        path: path.to_path_buf(),
        error,
    };
    let bytes = std::fs::metadata(path).map_err(read_err)?.len();
    if bytes > MAX_BUNDLE_BYTES {
        return Err(TrustError::TooLarge {
            path: path.to_path_buf(),
            bytes,
        });
    }
    let pem = std::fs::read(path).map_err(read_err)?;
    let certs = reqwest::Certificate::from_pem_bundle(&pem).map_err(|e| TrustError::Parse {
        path: path.to_path_buf(),
        error: e.to_string(),
    })?;
    if certs.is_empty() {
        return Err(TrustError::Empty {
            path: path.to_path_buf(),
        });
    }
    // rustls only parses an anchor when a client is built. Build one now so
    // a malformed certificate fails at startup, not on the first request.
    with_anchors(reqwest::Client::builder(), &certs)
        .build()
        .map_err(|e| TrustError::Invalid {
            path: path.to_path_buf(),
            error: e.to_string(),
        })?;
    Ok(certs)
}

/// Read [`EXTRA_CA_FILE_ENV`], load the bundle it names and install it as the
/// process-wide extra anchors. Returns how many anchors were installed (zero
/// when unconfigured). Call once at startup, before building any client.
pub fn init_from_env() -> Result<usize, TrustError> {
    let value = match std::env::var(EXTRA_CA_FILE_ENV) {
        Ok(v) => Some(v),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => return Err(TrustError::EnvNotUnicode),
    };
    let certs = match configured_path(value.as_deref()) {
        Some(path) => load_bundle(&path)?,
        None => Vec::new(),
    };
    let count = certs.len();
    ANCHORS
        .set(certs)
        .map_err(|_| TrustError::AlreadyInitialized)?;
    Ok(count)
}

/// The process-wide extra anchors. Empty until [`init_from_env`] installs
/// some, so a client built without initialization trusts only the bundled
/// roots (fails closed against a private-CA plane, never open).
pub fn anchors() -> &'static [reqwest::Certificate] {
    ANCHORS.get().map(Vec::as_slice).unwrap_or(&[])
}

/// Add `anchors` to `builder` as extra trust anchors. The bundled roots stay
/// enabled.
pub fn with_anchors(
    mut builder: reqwest::ClientBuilder,
    anchors: &[reqwest::Certificate],
) -> reqwest::ClientBuilder {
    for cert in anchors {
        builder = builder.add_root_certificate(cert.clone());
    }
    builder
}

/// `reqwest::Client::builder()` with the process-wide extra anchors added.
/// Every outbound client of of-host and cell-controller starts here.
pub fn client_builder() -> reqwest::ClientBuilder {
    with_anchors(reqwest::Client::builder(), anchors())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unset_empty_and_blank_mean_unconfigured() {
        assert_eq!(configured_path(None), None);
        assert_eq!(configured_path(Some("")), None);
        assert_eq!(configured_path(Some("  \t")), None);
        assert_eq!(
            configured_path(Some(" /etc/of/plane-ca.pem ")),
            Some(PathBuf::from("/etc/of/plane-ca.pem"))
        );
    }

    #[test]
    fn uninitialized_process_has_no_extra_anchors() {
        assert!(anchors().is_empty());
        client_builder().build().expect("plain client builds");
    }
}
