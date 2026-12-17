//! Self-signed certificate generation (`rcgen`) and `rustls` HTTP/2 server configuration.

use std::fmt;
use std::sync::{Arc, Once};

use rcgen::generate_simple_self_signed;
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use crate::error::ServerError;

static RUSTLS_PROVIDER_INIT: Once = Once::new();

/// Installs the pure-Rust `ring` `CryptoProvider` as the process default once if unset.
pub fn ensure_rustls_provider() {
    RUSTLS_PROVIDER_INIT.call_once(|| {
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            // Workspace `Cargo.toml` enables `rustls` with the `ring` feature; `ring::default_provider`
            // is marked deprecated in `rustls` 0.23.48+ due to post-quantum key exchange guidance.
            #[allow(deprecated)]
            let _ = rustls::crypto::ring::default_provider().install_default();
        }
    });
}

/// Self-signed `X.509` certificate chain and `PKCS#8` private key in `PEM` format.
#[derive(Clone, PartialEq, Eq)]
pub struct TlsPemBundle {
    /// `PEM`-encoded `X.509` certificate.
    pub cert_pem: String,
    /// `PEM`-encoded private key.
    pub key_pem: String,
}

impl fmt::Debug for TlsPemBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsPemBundle")
            .field("cert_pem_len", &self.cert_pem.len())
            .field("key_pem", &"[REDACTED]")
            .finish()
    }
}

/// Generates a self-signed `TLS` certificate and private key valid for `hosts`.
///
/// If `hosts` is empty, defaults to `["localhost", "127.0.0.1"]`.
///
/// # Errors
///
/// Returns [`ServerError::Tls`] if `rcgen` fails to parse Subject Alternative Names or sign the
/// certificate.
pub fn generate_self_signed_tls(hosts: &[String]) -> Result<TlsPemBundle, ServerError> {
    let subject_alt_names = if hosts.is_empty() {
        vec!["localhost".to_owned(), "127.0.0.1".to_owned()]
    } else {
        hosts.to_vec()
    };

    let certified = generate_simple_self_signed(subject_alt_names)
        .map_err(|err| ServerError::Tls(format!("failed to generate self-signed cert: {err}")))?;

    Ok(TlsPemBundle {
        cert_pem: certified.cert.pem(),
        key_pem: certified.signing_key.serialize_pem(),
    })
}

/// Loads `PEM`-encoded certificate chain and private key into a `rustls::ServerConfig` with
/// `ring` cryptography and `ALPN` `["h2", "http/1.1"]`.
///
/// # Errors
///
/// Returns [`ServerError::Tls`] if `cert_pem` contains no certificates, `key_pem` cannot be parsed
/// by [`PemObject`], or `rustls` rejects the certificate/key pair.
pub fn load_rustls_server_config(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<Arc<ServerConfig>, ServerError> {
    load_rustls_server_config_with_client_ca(cert_pem, key_pem, None)
}

/// Loads `PEM`-encoded certificate chain, private key, and optional `mTLS` client CA trust bundle
/// into a `rustls::ServerConfig` with `ring` cryptography and `ALPN` `["h2", "http/1.1"]`.
///
/// When `client_ca_pem` is `Some`, clients must present a certificate signed by one of the trusted
/// CA certificates in `client_ca_pem`.
///
/// # Errors
///
/// Returns [`ServerError::Tls`] if `cert_pem` or `client_ca_pem` contains zero valid certificates,
/// `key_pem` cannot be parsed by [`PemObject`], or `rustls` rejects the configuration.
pub fn load_rustls_server_config_with_client_ca(
    cert_pem: &[u8],
    key_pem: &[u8],
    client_ca_pem: Option<&[u8]>,
) -> Result<Arc<ServerConfig>, ServerError> {
    ensure_rustls_provider();

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| ServerError::Tls(format!("invalid certificate PEM: {err}")))?;

    if certs.is_empty() {
        return Err(ServerError::Tls(
            "certificate PEM contains zero X.509 certificates".to_owned(),
        ));
    }

    let key = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|err| ServerError::Tls(format!("invalid private key PEM: {err}")))?;

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|err| ServerError::Tls(format!("invalid TLS protocol versions: {err}")))?;

    let builder_with_auth = if let Some(ca_pem) = client_ca_pem {
        let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(ca_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| ServerError::Tls(format!("invalid client CA certificate PEM: {err}")))?;
        if ca_certs.is_empty() {
            return Err(ServerError::Tls(
                "client CA PEM contains zero X.509 certificates".to_owned(),
            ));
        }
        let mut root_store = RootCertStore::empty();
        for ca_cert in ca_certs {
            root_store.add(ca_cert).map_err(|err| {
                ServerError::Tls(format!("failed to add client CA certificate: {err}"))
            })?;
        }
        let client_verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(root_store), provider)
                .build()
                .map_err(|err| {
                    ServerError::Tls(format!("failed to configure mTLS client verifier: {err}"))
                })?;
        builder.with_client_cert_verifier(client_verifier)
    } else {
        builder.with_no_client_auth()
    };

    let mut config = builder_with_auth
        .with_single_cert(certs, key)
        .map_err(|err| ServerError::Tls(format!("failed to configure TLS certificate: {err}")))?;

    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    type BoxError = Box<dyn std::error::Error>;

    #[test]
    fn self_signed_tls_loads_into_rustls_with_h2_alpn() -> Result<(), BoxError> {
        let bundle = generate_self_signed_tls(&["localhost".to_owned(), "127.0.0.1".to_owned()])?;
        assert!(bundle.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(bundle.key_pem.contains("PRIVATE KEY"));

        let cfg = load_rustls_server_config(bundle.cert_pem.as_bytes(), bundle.key_pem.as_bytes())?;
        assert_eq!(
            cfg.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );

        let mtls_cfg = load_rustls_server_config_with_client_ca(
            bundle.cert_pem.as_bytes(),
            bundle.key_pem.as_bytes(),
            Some(bundle.cert_pem.as_bytes()),
        )?;
        assert_eq!(
            mtls_cfg.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        Ok(())
    }

    #[test]
    fn load_rustls_rejects_empty_cert_or_invalid_key_or_empty_client_ca() -> Result<(), BoxError> {
        assert!(matches!(
            load_rustls_server_config(b"", b""),
            Err(ServerError::Tls(_))
        ));
        let bundle = generate_self_signed_tls(&["localhost".to_owned()])?;
        assert!(matches!(
            load_rustls_server_config_with_client_ca(
                bundle.cert_pem.as_bytes(),
                bundle.key_pem.as_bytes(),
                Some(b"")
            ),
            Err(ServerError::Tls(_))
        ));
        Ok(())
    }
}
