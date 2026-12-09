//! Coalesces overlapping platform-root reads without retaining completed trust snapshots.
//! Later callers always reload. File/directory overrides bypass coalescing so their contents
//! are reread independently; custom Codex CA bundles are handled by the caller.

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::OnceLock;
use std::sync::Weak;

use crate::BuildCustomCaTransportError;
use rustls::RootCertStore;
use rustls_pki_types::CertificateDer;

struct NativeRootsLoader<T> {
    in_flight: Mutex<Weak<OnceLock<Arc<T>>>>,
}

impl<T> Default for NativeRootsLoader<T> {
    fn default() -> Self {
        Self {
            in_flight: Mutex::new(Weak::new()),
        }
    }
}

impl<T> NativeRootsLoader<T> {
    fn load(&self, load: impl FnOnce() -> T) -> Arc<T> {
        let pending = {
            let mut in_flight = self
                .in_flight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match in_flight
                .upgrade()
                .filter(|pending| pending.get().is_none())
            {
                Some(pending) => pending,
                None => {
                    let pending = Arc::new(OnceLock::new());
                    *in_flight = Arc::downgrade(&pending);
                    pending
                }
            }
        };
        Arc::clone(pending.get_or_init(|| Arc::new(load())))
    }
}

pub(crate) fn load() -> Arc<RootCertStore> {
    // rustls-native-certs treats these as overrides of the platform store.
    // Preserve fresh file reads even when several callers construct clients together.
    if store_overridden_by_environment() {
        return Arc::new(load_roots());
    }
    static LOADER: NativeRootsLoader<RootCertStore> = NativeRootsLoader {
        in_flight: Mutex::new(Weak::new()),
    };
    LOADER.load(load_roots)
}

/// Whole platform root certificates for a client that must trust nothing else.
///
/// `SSL_CERT_FILE` and `SSL_CERT_DIR` still replace the platform store, exactly as they do for any
/// other rustls client. Unlike reqwest's own root loading, a load that yields nothing is reported
/// instead of producing a client that cannot trust any certificate authority.
pub(crate) fn platform_root_certificates()
-> Result<Vec<reqwest::Certificate>, BuildCustomCaTransportError> {
    reqwest_root_certificates(&platform_certificates())
}

fn platform_certificates() -> Arc<Vec<CertificateDer<'static>>> {
    if store_overridden_by_environment() {
        return Arc::new(load_platform_certificates());
    }
    static LOADER: NativeRootsLoader<Vec<CertificateDer<'static>>> = NativeRootsLoader {
        in_flight: Mutex::new(Weak::new()),
    };
    LOADER.load(load_platform_certificates)
}

fn store_overridden_by_environment() -> bool {
    std::env::var_os("SSL_CERT_FILE").is_some() || std::env::var_os("SSL_CERT_DIR").is_some()
}

fn load_platform_certificates() -> Vec<CertificateDer<'static>> {
    let rustls_native_certs::CertificateResult { certs, errors, .. } =
        rustls_native_certs::load_native_certs();
    if !errors.is_empty() {
        tracing::warn!(
            native_root_error_count = errors.len(),
            "encountered errors while loading native root certificates"
        );
    }
    certs
}

fn reqwest_root_certificates(
    certificates: &[CertificateDer<'static>],
) -> Result<Vec<reqwest::Certificate>, BuildCustomCaTransportError> {
    if certificates.is_empty() {
        return Err(BuildCustomCaTransportError::LoadSystemRoots {
            detail: "the platform trust store returned no certificates".to_string(),
        });
    }
    certificates
        .iter()
        .map(|certificate| {
            reqwest::Certificate::from_der(certificate.as_ref()).map_err(|source| {
                BuildCustomCaTransportError::LoadSystemRoots {
                    detail: source.to_string(),
                }
            })
        })
        .collect()
}

fn load_roots() -> RootCertStore {
    let rustls_native_certs::CertificateResult { certs, errors, .. } =
        rustls_native_certs::load_native_certs();
    if !errors.is_empty() {
        tracing::warn!(
            native_root_error_count = errors.len(),
            "encountered errors while loading native root certificates"
        );
    }
    let mut roots = RootCertStore::empty();
    let _ = roots.add_parsable_certificates(certs);
    roots
}

#[cfg(test)]
#[path = "native_roots_tests.rs"]
mod tests;
