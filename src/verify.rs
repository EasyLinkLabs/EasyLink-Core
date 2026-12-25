//! QR confirmation. Only contact an explicit private IPv4 endpoint, pin the
//! advertised certificate before sending HTTP, and cap the JSON response.
//! LocalSend's in-crate info() client currently has no response size limit.
use anyhow::{ensure, Context, Result};
use localsend::{crypto::cert, http::dto_v2::InfoResponseDtoV2, reqwest};
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{self, WebPkiSupportedAlgorithms},
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName, UnixTime},
    ClientConfig, DigitallySignedStruct, Error, SignatureScheme,
};
use serde_json::{json, Value};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

const LIMIT: usize = 8192;
const TIMEOUT: Duration = Duration::from_secs(5);

/// LocalSend uses a self-signed device identity, not a DNS hostname. Verify
/// its entire DER certificate against the QR pin and use rustls/webpki for
/// proof of possession of the corresponding private key.
#[derive(Debug)]
struct DeviceCertificate {
    expected: String,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for DeviceCertificate {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if cert::fingerprint_from_cert_der(leaf) != self.expected
            || cert::verify_cert_from_der(leaf, None).is_err()
        {
            return Err(Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        leaf: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        crypto::verify_tls12_signature(message, leaf, signature, &self.algorithms)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        leaf: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        crypto::verify_tls13_signature(message, leaf, signature, &self.algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn validate(endpoint: SocketAddr, fingerprint: &str) -> Result<()> {
    ensure!(
        matches!(endpoint.ip(),IpAddr::V4(ip) if ip.is_private()) && endpoint.port() >= 1024,
        "二维码中的地址不是受支持的局域网地址"
    );
    ensure!(
        fingerprint.len() == 64 && fingerprint.bytes().all(|b| b.is_ascii_hexdigit()),
        "二维码中的设备指纹无效"
    );
    Ok(())
}

pub(crate) async fn verify(endpoint: SocketAddr, fingerprint: String) -> Result<Value> {
    validate(endpoint, &fingerprint)?;
    let identity = tokio::task::spawn_blocking(cert::generate_self_signed)
        .await
        .context("无法生成临时身份")?
        .context("无法生成临时身份")?;
    let info = request(endpoint, &fingerprint, &identity)
        .await
        .context("无法核对设备身份，请检查网络并重新扫码")?;
    checked_peer(endpoint, &fingerprint, info)
}

fn checked_peer(endpoint: SocketAddr, fingerprint: &str, info: InfoResponseDtoV2) -> Result<Value> {
    ensure!(
        info.fingerprint.eq_ignore_ascii_case(fingerprint)
            && info.version.starts_with("2.")
            && !info.alias.trim().is_empty()
            && info.alias.len() <= 256
            && !info.alias.chars().any(char::is_control),
        "设备信息与二维码不一致，请重新扫码"
    );
    let icon =
        crate::device::Icon::from_peer(info.device_type.as_ref(), info.device_model.as_deref());
    let target = crate::device::motion_target(info.device_model.as_deref());
    Ok(json!({"type":"peer","alias":info.alias,"endpoint":endpoint,
        "motionTarget":target,
        "fingerprint":fingerprint.to_ascii_uppercase(),"mobile":icon.mobile(),"icon":icon,"streaming":info.device_model.as_deref().is_some_and(|m|m.ends_with(" EL3"))}))
}

async fn request(
    endpoint: SocketAddr,
    fingerprint: &str,
    identity: &cert::SelfSignedCert,
) -> Result<InfoResponseDtoV2> {
    // Match the ring provider already selected by LocalSend. rustls 0.23.48
    // deprecates this provider, but LocalSend still requires ring on mobile.
    #[allow(deprecated)]
    let provider = Arc::new(crypto::ring::default_provider());
    let builder =
        ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions()?;
    let verifier = DeviceCertificate {
        expected: fingerprint.to_ascii_uppercase(),
        algorithms: builder.crypto_provider().signature_verification_algorithms,
    };
    let tls = builder
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_client_auth_cert(
            vec![CertificateDer::from_pem_slice(
                identity.certificate_pem.as_bytes(),
            )?],
            PrivateKeyDer::from_pem_slice(identity.private_key_pem.as_bytes())?,
        )?;
    let client = reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(TIMEOUT)
        .build()?;
    let mut response = client
        .get(format!("https://{endpoint}/api/localsend/v2/info"))
        .send()
        .await?;
    ensure!(
        response.status() == reqwest::StatusCode::OK,
        "设备未返回有效信息"
    );
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(chunk.len() <= LIMIT - body.len(), "设备信息过长");
        body.extend_from_slice(&chunk);
    }
    Ok(serde_json::from_slice(&body)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn qr_rejects_unexpected_hosts_ports_and_pins() {
        let pin = "00".repeat(32);
        for addr in [
            "127.0.0.1:53317",
            "192.168.0.1:80",
            "169.254.169.254:53317",
            "1.1.1.1:53317",
            "[::1]:53317",
        ] {
            assert!(validate(addr.parse().unwrap(), &pin).is_err());
        }
        let addr = "192.168.0.1:53317".parse().unwrap();
        assert!(validate(addr, "bad").is_err());
        assert!(validate(addr, &pin).is_ok());
    }
    #[tokio::test]
    async fn local_peer_must_present_the_pinned_tls_identity() -> Result<()> {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let (commands, input) = tokio::sync::mpsc::unbounded_channel();
        let device = crate::device::DeviceOptions {
            icon: crate::device::Icon::Laptop,
            identity: None,
            motion_target: Some("apple".into()),
        };
        let listener = tokio::spawn(crate::receiver::listen_with_options(
            "测试设备".into(),
            device,
            tx,
            input,
        ));
        let identity = tokio::task::spawn_blocking(cert::generate_self_signed).await??;
        let ready = tokio::time::timeout(Duration::from_secs(30), rx.recv())
            .await?
            .unwrap();
        let ip = SocketAddr::from(([127, 0, 0, 1], ready["port"].as_u64().unwrap() as u16));
        let pin = ready["fingerprint"].as_str().unwrap();
        let info = request(ip, pin, &identity).await?;
        let peer = checked_peer(ip, pin, info)?;
        assert_eq!(peer["alias"], "测试设备");
        assert_eq!(peer["icon"], "laptop");
        assert_eq!(peer["motionTarget"], "apple");
        assert_eq!(peer["streaming"], true);
        assert_eq!(peer["mobile"], false);
        assert!(request(ip, &"00".repeat(32), &identity).await.is_err());
        drop(commands);
        listener.await??;
        Ok(())
    }
}
