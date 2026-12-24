//! `{"type":"mtlsCertificate"}` binding schema.
//!
//! Split out of `compute_desired.rs` to keep that file inside its
//! file-size budget. The signed document carries only the certificate
//! reference plus the rotation fence: the chain and private key travel the
//! render-inputs credential channel and never enter signed desired state.

use serde::{Deserialize, Serialize};

use crate::compute_desired::{BindingPermissions, DesiredError};

/// `{"type":"mtlsCertificate"}` — see
/// [`crate::compute_desired::BindingDesired::MtlsCertificate`].
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MtlsCertificateBinding {
    /// Binding name (`env.<name>`), JS identifier.
    pub name: String,
    /// Server-minted certificate id (26 lowercase alnum) — reference
    /// only; the certificate chain and private key never enter the
    /// snapshot.
    pub certificate_id: String,
    /// Rotation fence matching the render-inputs credential payload's
    /// `revision`. The provider fails closed on mismatch or absence, so
    /// a rotated certificate propagates as one generation and a deleted
    /// certificate can never keep serving.
    pub certificate_revision: u64,
    /// Access grant for this binding (`read` = present the certificate).
    pub permissions: BindingPermissions,
}

/// Validate one binding: the certificate id uses the server-minted
/// `^[0-9a-z]{26}$` alphabet (same as D1/queue/vectorize ids), and the
/// rotation fence is positive — a zero could never match a render-inputs
/// payload (revisions start at 1), silently bricking the binding.
pub(crate) fn validate(b: &MtlsCertificateBinding) -> Result<(), DesiredError> {
    if b.certificate_id.len() != 26
        || !b
            .certificate_id
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    {
        return Err(DesiredError::Identifier("bindings.certificateId"));
    }
    if b.certificate_revision == 0 {
        return Err(DesiredError::Identifier("bindings.certificateRevision"));
    }
    Ok(())
}
