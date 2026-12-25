//! LocalSend-compatible device presentation and local file TLS credentials.
use anyhow::{ensure, Context, Result};
use localsend::{crypto::cert, model::discovery::DeviceType};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivatePkcs8KeyDer},
    sign::CertifiedKey,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Default, Deserialize)]
pub(crate) struct DeviceOptions {
    #[serde(default)]
    pub icon: Icon,
    pub identity: Option<FileIdentity>,
    #[serde(rename = "motionTarget")]
    pub motion_target: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Icon {
    Phone,
    Desktop,
    Tablet,
    Laptop,
}

impl Default for Icon {
    fn default() -> Self {
        if cfg!(any(target_os = "android", target_os = "ios")) {
            Self::Phone
        } else {
            Self::Desktop
        }
    }
}

// Wire profile identifiers are independent of the platform's model name.
// Only the HTTPS info response includes a preference, never multicast.
fn supported_target(value: &str) -> bool {
    matches!(
        value,
        "google"
            | "xiaomi"
            | "samsung"
            | "vivo"
            | "apple"
            | "oppo"
            | "oneplus"
            | "huawei"
            | "honor"
    )
}

pub(crate) fn motion_target(model: Option<&str>) -> Option<&str> {
    let (prefix, target) = model?.strip_suffix(" EL3")?.split_once(" MP1/")?;
    if !matches!(
        prefix,
        "EasyLink Desktop" | "EasyLink Phone" | "EasyLink Laptop" | "EasyLink Tablet"
    ) {
        return None;
    }
    supported_target(target).then_some(target)
}

impl Icon {
    pub(crate) fn https_model(self, preference: Option<&str>) -> String {
        let model = self.model();
        match preference.filter(|name| supported_target(name)) {
            Some(target) => format!("{model} MP1/{target} EL3"),
            None => format!("{model} EL3"),
        }
    }

    pub fn mobile(self) -> bool {
        matches!(self, Self::Phone | Self::Tablet)
    }

    pub fn kind(self) -> DeviceType {
        if self.mobile() {
            DeviceType::Mobile
        } else {
            DeviceType::Desktop
        }
    }

    // deviceType stays within the LocalSend v2 enum. The optional deviceModel
    // is a display hint, never an authorization signal or a hardware identifier.
    pub fn model(self) -> String {
        match self {
            Self::Phone => "EasyLink Phone",
            Self::Desktop => "EasyLink Desktop",
            Self::Tablet => "EasyLink Tablet",
            Self::Laptop => "EasyLink Laptop",
        }
        .into()
    }

    pub fn from_peer(kind: Option<&DeviceType>, model: Option<&str>) -> Self {
        match (
            kind,
            model.map(|m| {
                if motion_target(Some(m)).is_some() {
                    return m.split_once(" MP1/").map_or(m, |(base, _)| base);
                }
                m.trim_end_matches(" EL3").trim_end_matches(" EL2")
            }),
        ) {
            (Some(DeviceType::Mobile), Some("EasyLink Tablet")) => Self::Tablet,
            (Some(DeviceType::Mobile), _) => Self::Phone,
            (Some(DeviceType::Desktop), Some("EasyLink Laptop")) => Self::Laptop,
            _ => Self::Desktop,
        }
    }
}

// Deliberately neither Debug nor Serialize. Accept the complete fileIdentity
// event directly, or just the three fields from local secure storage.
#[derive(Default, Deserialize)]
#[serde(default)]
pub(crate) struct FileIdentity {
    #[serde(rename = "type")]
    purpose: Option<String>,
    pub certificate: String,
    pub key: Zeroizing<String>,
    pub fingerprint: String,
}

impl FileIdentity {
    pub async fn generate() -> Result<Self> {
        let generated = tokio::task::spawn_blocking(cert::generate_self_signed)
            .await
            .ok()
            .and_then(Result::ok)
            .context("无法创建设备证书")?;
        Ok(Self {
            purpose: None,
            certificate: generated.certificate_pem,
            key: Zeroizing::new(generated.private_key_pem),
            fingerprint: generated.fingerprint,
        })
    }

    pub async fn resolve(stored: Option<Self>) -> Result<Self> {
        let Some(mut identity) = stored else {
            return Self::generate().await;
        };
        // A corrupt stored credential must not silently rotate the user's
        // fingerprint. Never forward a provider or parser error to Flutter.
        ensure!(
            identity.validate().is_ok(),
            "保存的文件传输身份无效，请检查安全存储或重新创建设备身份"
        );
        identity.fingerprint.make_ascii_uppercase();
        Ok(identity)
    }

    fn validate(&self) -> Result<()> {
        ensure!(self.purpose.as_deref().is_none_or(|p| p == "fileIdentity"));
        ensure!(single_pem(&self.certificate, "CERTIFICATE"));
        ensure!(single_pem(&self.key, "PRIVATE KEY"));
        let leaf = CertificateDer::from_pem_slice(self.certificate.as_bytes())?;
        ensure!(self
            .fingerprint
            .eq_ignore_ascii_case(&cert::fingerprint_from_cert_der(&leaf)));
        cert::verify_cert_from_der(&leaf, None)?;
        let key = PrivatePkcs8KeyDer::from_pem_slice(self.key.as_bytes())?;
        // Match the provider used by the pinned LocalSend mobile build.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let certified = CertifiedKey::from_der(vec![leaf], key.into(), &provider)?;
        // from_der also accepts a provider unable to check consistency.
        // Reject such a key: the match must have been positively established.
        certified.keys_match()?;
        Ok(())
    }
}

// The underlying PEM readers can search for a matching block. Reject bundles,
// extra key material or text that different consumers could interpret differently.
fn single_pem(text: &str, label: &str) -> bool {
    if text.len() > 16 * 1024 {
        return false;
    }
    let mut lines = text.trim().lines();
    lines.next() == Some(format!("-----BEGIN {label}-----").as_str())
        && lines.next_back() == Some(format!("-----END {label}-----").as_str())
        && lines.all(|line| {
            line.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn motion_preferences_are_allowlisted_and_backwards_compatible() {
        for icon in [Icon::Phone, Icon::Desktop, Icon::Tablet, Icon::Laptop] {
            for name in [
                "google", "xiaomi", "samsung", "vivo", "oppo", "oneplus", "apple", "huawei",
                "honor",
            ] {
                let model = icon.https_model(Some(name));
                assert_eq!(motion_target(Some(&model)), Some(name));
                assert_eq!(Icon::from_peer(Some(&icon.kind()), Some(&model)), icon);
                assert!(model.ends_with(" EL3"));
            }
            assert_eq!(
                icon.https_model(Some("../bad")),
                format!("{} EL3", icon.model())
            );
        }
        for model in [
            "EasyLink Tablet EL3",
            "Unknown MP1/apple EL3",
            "EasyLink Phone MP1/apple MP1/honor EL3",
            "EasyLink Phone MP1/../../bad EL3",
            "EasyLink Phone MP1/apple EL2",
        ] {
            assert_eq!(motion_target(Some(model)), None);
        }
    }

    #[test]
    fn icons_round_trip_without_extending_localsend_types() {
        for icon in [Icon::Phone, Icon::Desktop, Icon::Tablet, Icon::Laptop] {
            assert_eq!(
                Icon::from_peer(Some(&icon.kind()), Some(&icon.model())),
                icon
            );
        }
        assert_eq!(
            Icon::from_peer(None, Some("EasyLink Tablet")),
            Icon::Desktop
        );
        assert_eq!(
            Icon::from_peer(Some(&DeviceType::Mobile), Some("iPad")),
            Icon::Phone
        );
        assert_eq!(
            Icon::from_peer(Some(&DeviceType::Desktop), Some("EasyLink Tablet")),
            Icon::Desktop
        );
    }
}
