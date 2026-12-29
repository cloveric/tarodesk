#![allow(deprecated)]
//! Self-signed TLS 1.3 certificates with SHA-256 fingerprint pinning for
//! zero-CA P2P / LAN / Tailscale QUIC connections.

use anyhow::Result;
use ring::digest::{SHA256, digest};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::ring::default_provider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use std::sync::Arc;

#[derive(Clone)]
pub struct TlsIdentity {
    pub cert_der: Vec<u8>,
    pub key_der: Vec<u8>,
    pub sha256_fingerprint: String,
}

impl TlsIdentity {
    pub fn generate(common_name: &str) -> Result<Self> {
        let mut params = rcgen::CertificateParams::new(vec![
            common_name.to_string(),
            "tarodesk.local".to_string(),
            "localhost".to_string(),
        ])?;
        params.distinguished_name.push(
            rcgen::DnType::CommonName,
            rcgen::DnValue::Utf8String(common_name.to_string()),
        );
        let key_pair = rcgen::KeyPair::generate()?;
        let cert = params.self_signed(&key_pair)?;
        let cert_der = cert.der().to_vec();
        let key_der = key_pair.serialize_der();
        let sha256_fingerprint = cert_sha256_fingerprint(&cert_der);
        Ok(Self {
            cert_der,
            key_der,
            sha256_fingerprint,
        })
    }

    pub fn rustls_cert_chain(&self) -> Vec<CertificateDer<'static>> {
        vec![CertificateDer::from(self.cert_der.clone())]
    }

    pub fn rustls_private_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.clone()))
    }
}

pub fn cert_sha256_fingerprint(der: &[u8]) -> String {
    let sum = digest(&SHA256, der);
    sum.as_ref()
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<_>>()
        .join(":")
}

/// TLS 1.3 verifier supporting optional SHA-256 certificate pinning.
/// Full peer authentication is also cryptographically enforced via Ed25519
/// identity proofs inside the `Hello` / `Welcome` handshake.
#[derive(Debug)]
pub struct PinnedOrTofuVerifier {
    expected_fingerprint: Option<String>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl PinnedOrTofuVerifier {
    pub fn new(expected_fingerprint: Option<String>) -> Arc<Self> {
        Arc::new(Self {
            expected_fingerprint: expected_fingerprint.map(|s| s.to_ascii_uppercase()),
            provider: Arc::new(default_provider()),
        })
    }
}

impl ServerCertVerifier for PinnedOrTofuVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        if let Some(expected) = &self.expected_fingerprint {
            let actual = cert_sha256_fingerprint(end_entity.as_ref());
            if actual != *expected {
                return Err(TlsError::General(format!(
                    "certificate fingerprint mismatch: expected {expected}, got {actual}"
                )));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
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
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
