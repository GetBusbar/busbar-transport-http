// SPDX-License-Identifier: Apache-2.0
//! Mints ephemeral ML-DSA-65 credentials using `rcgen` over `aws-lc-rs`.

use std::net::{IpAddr, Ipv4Addr};

use rcgen::string::{Ia5String, PrintableString};
use rcgen::{
    date_time_ymd, CertificateParams, CrlDistributionPoint, DistinguishedName, DnType, DnValue,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType, PKCS_ML_DSA_65,
    PKCS_RSA_SHA256,
};

use crate::der;

/// Minted PEM certificate and PKCS#8 private key.
#[derive(Clone, Debug)]
pub struct Minted {
    pub cert_pem: String,
    pub key_pem: String,
}

/// UTC midnight validity bounds `(year, month, day)`.
#[derive(Clone, Copy, Debug)]
pub struct Validity {
    pub not_before: (i32, u8, u8),
    pub not_after: (i32, u8, u8),
}

/// Parse a `YYYY-MM-DD` calendar date.
pub fn date(text: &str) -> Result<(i32, u8, u8), String> {
    let bad = || format!("{text} is not a YYYY-MM-DD date");
    let mut parts = text.split('-');
    let (Some(y), Some(m), Some(d), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(bad());
    };
    let y: i32 = y.parse().map_err(|_| bad())?;
    let m: u8 = m.parse().map_err(|_| bad())?;
    let d: u8 = d.parse().map_err(|_| bad())?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || !(1970..=9999).contains(&y) {
        return Err(bad());
    }
    // Validate calendar day here because rcgen's date_time_ymd panics on out-of-range days.
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days = match m {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if d > days {
        return Err(bad());
    }
    Ok((y, m, d))
}

fn params(common_name: &str, validity: &Validity) -> CertificateParams {
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    params.distinguished_name = dn;
    let (y, m, d) = validity.not_before;
    params.not_before = date_time_ymd(y, m, d);
    let (y, m, d) = validity.not_after;
    params.not_after = date_time_ymd(y, m, d);
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params
}

// Copy CA subject attributes with original DER string tags so issuer matches byte-for-byte.
fn subject_of(ca_cert_pem: &str) -> Result<DistinguishedName, String> {
    let der = der::pem(ca_cert_pem, "CERTIFICATE")?;
    let mut dn = DistinguishedName::new();
    for (oid, tag, value) in der::name(der::subject(&der)?)? {
        let text = std::str::from_utf8(value)
            .map_err(|_| "the CA subject has a non-UTF-8 attribute".to_string())?;
        let value = match tag {
            0x0c => DnValue::Utf8String(text.to_string()),
            0x13 => DnValue::PrintableString(
                PrintableString::try_from(text).map_err(|e| format!("CA subject: {e}"))?,
            ),
            0x16 => DnValue::Ia5String(
                Ia5String::try_from(text).map_err(|e| format!("CA subject: {e}"))?,
            ),
            other => return Err(format!("the CA subject uses string tag {other:#04x}")),
        };
        dn.push(DnType::from_oid(&der::arcs(oid)?), value);
    }
    Ok(dn)
}

fn minted(cert: &rcgen::Certificate, key: &KeyPair) -> Minted {
    Minted {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
    }
}

/// Mint an ML-DSA-65 clientAuth leaf signed by the given RSA lab CA.
pub fn ml_dsa_65_client_leaf(
    ca_cert_pem: &str,
    ca_key_pem: &str,
    common_name: &str,
    validity: &Validity,
) -> Result<Minted, String> {
    let mut issuer_params = CertificateParams::default();
    issuer_params.distinguished_name = subject_of(ca_cert_pem)?;
    let ca_key = KeyPair::from_pkcs8_pem_and_sign_algo(ca_key_pem, &PKCS_RSA_SHA256)
        .map_err(|e| format!("the lab client CA key: {e}"))?;
    let issuer = Issuer::new(issuer_params, ca_key);
    let key = KeyPair::generate_for(&PKCS_ML_DSA_65)
        .map_err(|e| format!("ML-DSA-65 key generation: {e}"))?;
    let mut params = params(common_name, validity);
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cert = params
        .signed_by(&key, &issuer)
        .map_err(|e| format!("the ML-DSA-65 client leaf: {e}"))?;
    Ok(minted(&cert, &key))
}

/// Mint a self-signed ML-DSA-65 serverAuth certificate for `name`, `localhost`, and `127.0.0.1`.
pub fn ml_dsa_65_server_cert(name: &str, validity: &Validity) -> Result<Minted, String> {
    let key = KeyPair::generate_for(&PKCS_ML_DSA_65)
        .map_err(|e| format!("ML-DSA-65 key generation: {e}"))?;
    let mut params = params(name, validity);
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let dns = |n: &str| {
        Ia5String::try_from(n)
            .map(SanType::DnsName)
            .map_err(|e| format!("{n}: {e}"))
    };
    params.subject_alt_names = vec![
        dns(name)?,
        dns("localhost")?,
        SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    ];
    params.crl_distribution_points = vec![CrlDistributionPoint {
        uris: vec![format!("http://{name}/lab.crl")],
    }];
    let cert = params
        .self_signed(&key)
        .map_err(|e| format!("the ML-DSA-65 server certificate: {e}"))?;
    Ok(minted(&cert, &key))
}
