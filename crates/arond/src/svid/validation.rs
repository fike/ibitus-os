// SPDX-License-Identifier: Apache-2.0
//! Strict X.509-SVID leaf, SAN, EKU, and CA chain constraint validation.

use super::*;
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::{BasicConstraints, GeneralName};
use x509_parser::parse_x509_certificate;

/// Parses the leaf X.509 certificate in `cert_pem` and returns `(not_before_unix_secs, not_after_unix_secs)`.
pub fn inspect_leaf_validity(cert_pem: &[u8]) -> Result<(u64, u64), SvidError> {
    let leaf = CertificateDer::pem_slice_iter(cert_pem)
        .next()
        .ok_or_else(|| SvidError::Validation("PEM contains no certificate".to_owned()))?
        .map_err(|e| SvidError::Validation(format!("parse leaf PEM: {e}")))?;
    let (rem, cert) = parse_x509_certificate(leaf.as_ref())
        .map_err(|e| SvidError::Validation(format!("parse leaf X.509 DER: {e}")))?;
    if !rem.is_empty() {
        return Err(SvidError::Validation(
            "leaf X.509 DER contains trailing bytes".to_owned(),
        ));
    }
    let not_before = u64::try_from(cert.validity().not_before.timestamp())
        .map_err(|_| SvidError::Validation("leaf notBefore before Unix epoch".to_owned()))?;
    let not_after = u64::try_from(cert.validity().not_after.timestamp())
        .map_err(|_| SvidError::Validation("leaf notAfter before Unix epoch".to_owned()))?;
    Ok((not_before, not_after))
}

/// Validates a renewed SVID bundle against the generated public key SPKI, expected SPIFFE ID,
/// RFC 5280 BasicConstraints/KU/EKU, cryptographic leaf->intermediate->CA chain, and validity window.
pub fn validate_renewed_bundle(
    bundle: &RenewedSvidBundle,
    expected_spki_der: &[u8],
    expected_spiffe: &SpiffeId,
    now_secs: u64,
) -> Result<u64, SvidError> {
    validate_renewed_bundle_with_policy(
        bundle,
        expected_spki_der,
        expected_spiffe,
        &[],
        None,
        now_secs,
    )
}

/// Validates a renewed SVID bundle with full DNS SAN allowlist and CA cross-sign pinning against
/// `existing_ca_pem` (if already present on disk), requiring `serverAuth` EKU.
pub fn validate_renewed_bundle_with_policy(
    bundle: &RenewedSvidBundle,
    expected_spki_der: &[u8],
    expected_spiffe: &SpiffeId,
    expected_dns_names: &[String],
    existing_ca_pem: Option<&[u8]>,
    now_secs: u64,
) -> Result<u64, SvidError> {
    validate_renewed_bundle_strict(
        bundle,
        expected_spki_der,
        expected_spiffe,
        expected_dns_names,
        &[],
        true,
        existing_ca_pem,
        now_secs,
    )
}

/// Validates a renewed SVID bundle with DNS/IP SAN allowlist + presence checks, explicit
/// `serverAuth` EKU enforcement, and CA cross-sign pinning against `existing_ca_pem`.
#[allow(clippy::too_many_arguments)]
pub fn validate_renewed_bundle_strict(
    bundle: &RenewedSvidBundle,
    expected_spki_der: &[u8],
    expected_spiffe: &SpiffeId,
    expected_dns_names: &[String],
    expected_ip_sans: &[IpAddr],
    require_server_auth: bool,
    existing_ca_pem: Option<&[u8]>,
    now_secs: u64,
) -> Result<u64, SvidError> {
    const MAX_CHAIN_INTERMEDIATES: usize = 6;

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&bundle.cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| SvidError::Validation(format!("parse renewed cert PEM: {e}")))?;
    let leaf = certs.first().ok_or_else(|| {
        SvidError::Validation("renewed cert_pem contains no certificates".to_owned())
    })?;
    if certs.len().saturating_sub(1) > MAX_CHAIN_INTERMEDIATES {
        return Err(SvidError::Validation(format!(
            "renewed certificate chain exceeds {MAX_CHAIN_INTERMEDIATES} intermediates"
        )));
    }

    let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&bundle.ca_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| SvidError::Validation(format!("parse renewed CA PEM: {e}")))?;
    if ca_certs.is_empty() {
        return Err(SvidError::Validation(
            "renewed ca_pem contains no CA certificates".to_owned(),
        ));
    }

    let mut parsed_cas: Vec<X509Certificate<'_>> = Vec::with_capacity(ca_certs.len());
    for ca in &ca_certs {
        let (rem, parsed_ca) = parse_x509_certificate(ca.as_ref())
            .map_err(|e| SvidError::Validation(format!("invalid CA X.509 DER: {e}")))?;
        if !rem.is_empty() {
            return Err(SvidError::Validation(
                "CA X.509 DER contains trailing bytes".to_owned(),
            ));
        }
        validate_ca_cert_constraints(&parsed_ca, now_secs)?;
        parsed_cas.push(parsed_ca);
    }

    let mut parsed_chain: Vec<X509Certificate<'_>> = Vec::with_capacity(certs.len());
    for der in &certs {
        let (rem, parsed) = parse_x509_certificate(der.as_ref())
            .map_err(|e| SvidError::Validation(format!("parse renewed chain X.509 DER: {e}")))?;
        if !rem.is_empty() {
            return Err(SvidError::Validation(
                "renewed chain X.509 DER contains trailing bytes".to_owned(),
            ));
        }
        parsed_chain.push(parsed);
    }
    let parsed_leaf = parsed_chain
        .first()
        .ok_or_else(|| SvidError::Validation("missing leaf cert".to_owned()))?;

    if parsed_leaf.public_key().raw != expected_spki_der {
        return Err(SvidError::Validation(
            "renewed leaf public key does not match generated ephemeral keypair".to_owned(),
        ));
    }
    if parsed_leaf.is_ca() {
        return Err(SvidError::Validation(
            "renewed leaf certificate must not have BasicConstraints CA=TRUE".to_owned(),
        ));
    }

    let ku = parsed_leaf
        .key_usage()
        .map_err(|e| SvidError::Validation(format!("parse leaf KeyUsage: {e}")))?
        .ok_or_else(|| {
            SvidError::Validation("renewed leaf missing KeyUsage extension".to_owned())
        })?;
    if !ku.value.digital_signature() || ku.value.key_cert_sign() || ku.value.crl_sign() {
        return Err(SvidError::Validation(
            "renewed leaf KeyUsage must include digitalSignature and exclude keyCertSign/cRLSign"
                .to_owned(),
        ));
    }

    let eku = parsed_leaf
        .extended_key_usage()
        .map_err(|e| SvidError::Validation(format!("parse leaf ExtendedKeyUsage: {e}")))?
        .ok_or_else(|| {
            SvidError::Validation("renewed leaf missing ExtendedKeyUsage extension".to_owned())
        })?;
    if eku.value.any {
        return Err(SvidError::Validation(
            "renewed leaf ExtendedKeyUsage must not include anyExtendedKeyUsage".to_owned(),
        ));
    }
    if require_server_auth {
        if !eku.value.server_auth {
            return Err(SvidError::Validation(
                "renewed server SVID leaf ExtendedKeyUsage must include serverAuth".to_owned(),
            ));
        }
    } else if !eku.value.server_auth && !eku.value.client_auth {
        return Err(SvidError::Validation(
            "renewed leaf ExtendedKeyUsage must include serverAuth or clientAuth".to_owned(),
        ));
    }

    let san = parsed_leaf
        .subject_alternative_name()
        .map_err(|e| SvidError::Validation(format!("parse leaf SAN: {e}")))?
        .ok_or_else(|| {
            SvidError::Validation("renewed leaf missing SubjectAlternativeName".to_owned())
        })?;
    let mut matched_uri: Option<&str> = None;
    let mut seen_dns: Vec<String> = Vec::new();
    let mut seen_ips: Vec<IpAddr> = Vec::new();
    for gn in &san.value.general_names {
        match gn {
            GeneralName::URI(uri) => {
                if matched_uri.is_some() {
                    return Err(SvidError::Validation(
                        "renewed leaf contains multiple URI SAN entries".to_owned(),
                    ));
                }
                matched_uri = Some(*uri);
            }
            GeneralName::DNSName(dns) => {
                let allowed = expected_dns_names
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(dns));
                if !allowed {
                    return Err(SvidError::Validation(format!(
                        "renewed leaf contains unexpected DNS SAN '{dns}'"
                    )));
                }
                seen_dns.push(dns.to_ascii_lowercase());
            }
            GeneralName::IPAddress(raw) => {
                let ip = match raw.len() {
                    4 => {
                        let arr: [u8; 4] = (*raw).try_into().map_err(|_| {
                            SvidError::Validation("invalid IPv4 SAN byte length".to_owned())
                        })?;
                        IpAddr::from(arr)
                    }
                    16 => {
                        let arr: [u8; 16] = (*raw).try_into().map_err(|_| {
                            SvidError::Validation("invalid IPv6 SAN byte length".to_owned())
                        })?;
                        IpAddr::from(arr)
                    }
                    len => {
                        return Err(SvidError::Validation(format!(
                            "renewed leaf contains invalid IP SAN byte length {len}"
                        )));
                    }
                };
                if !expected_ip_sans.contains(&ip) {
                    return Err(SvidError::Validation(format!(
                        "renewed leaf contains unexpected IP SAN '{ip}'"
                    )));
                }
                seen_ips.push(ip);
            }
            other => {
                return Err(SvidError::Validation(format!(
                    "renewed leaf contains disallowed SAN entry type: {other:?}"
                )));
            }
        }
    }
    for req_dns in expected_dns_names {
        let lower = req_dns.to_ascii_lowercase();
        if !seen_dns.iter().any(|d| d == &lower) {
            return Err(SvidError::Validation(format!(
                "renewed leaf missing requested DNS SAN '{req_dns}'"
            )));
        }
    }
    for req_ip in expected_ip_sans {
        if !seen_ips.contains(req_ip) {
            return Err(SvidError::Validation(format!(
                "renewed leaf missing requested IP SAN '{req_ip}'"
            )));
        }
    }
    let first_uri = matched_uri
        .ok_or_else(|| SvidError::Validation("renewed leaf missing SPIFFE URI SAN".to_owned()))?;
    let parsed_spiffe = SpiffeId::parse(first_uri)
        .map_err(|e| SvidError::Validation(format!("invalid leaf SPIFFE SAN: {e}")))?;
    if &parsed_spiffe != expected_spiffe {
        return Err(SvidError::Validation(format!(
            "renewed leaf SPIFFE SAN '{parsed_spiffe}' != expected '{expected_spiffe}'"
        )));
    }

    let not_before = u64::try_from(parsed_leaf.validity().not_before.timestamp())
        .map_err(|_| SvidError::Validation("leaf notBefore before Unix epoch".to_owned()))?;
    let not_after = u64::try_from(parsed_leaf.validity().not_after.timestamp())
        .map_err(|_| SvidError::Validation("leaf notAfter before Unix epoch".to_owned()))?;
    if not_after <= not_before {
        return Err(SvidError::Validation(
            "renewed leaf notAfter <= notBefore".to_owned(),
        ));
    }
    if not_after <= now_secs {
        return Err(SvidError::Validation(
            "renewed leaf certificate is already expired".to_owned(),
        ));
    }
    if not_before > now_secs.saturating_add(LEAF_NOT_BEFORE_SKEW_TOLERANCE_SECS) {
        return Err(SvidError::Validation(
            "renewed leaf certificate is not yet valid".to_owned(),
        ));
    }

    // Verify intermediates' CA constraints, pathLen, and leaf -> intermediate -> root CA signatures.
    for (idx, inter) in parsed_chain.iter().enumerate().skip(1) {
        validate_ca_cert_constraints(inter, now_secs)?;
        let subordinate_cas = idx.saturating_sub(1);
        if let Some(bc) = inter.basic_constraints().map_err(|e| {
            SvidError::Validation(format!("parse intermediate BasicConstraints: {e}"))
        })? && let Some(max_len) = bc.value.path_len_constraint
            && subordinate_cas > usize::try_from(max_len).unwrap_or(usize::MAX)
        {
            return Err(SvidError::Validation(
                "intermediate BasicConstraints pathLenConstraint exceeded".to_owned(),
            ));
        }
    }
    for pair in parsed_chain.windows(2) {
        let child = &pair[0];
        let parent = &pair[1];
        if child.issuer() != parent.subject() {
            return Err(SvidError::Validation(
                "certificate chain issuer DN does not match parent subject DN".to_owned(),
            ));
        }
        child
            .verify_signature(Some(parent.public_key()))
            .map_err(|e| {
                SvidError::Validation(format!("certificate chain signature invalid: {e}"))
            })?;
    }
    let top = parsed_chain
        .last()
        .ok_or_else(|| SvidError::Validation("missing chain top certificate".to_owned()))?;
    let subordinate_cas_below_root = parsed_chain.len().saturating_sub(1);
    let anchored = parsed_cas.iter().any(|ca| {
        if top.issuer() != ca.subject() {
            return false;
        }
        if let Ok(Some(bc)) = ca.basic_constraints()
            && let Some(max_len) = bc.value.path_len_constraint
            && subordinate_cas_below_root > usize::try_from(max_len).unwrap_or(usize::MAX)
        {
            return false;
        }
        top.verify_signature(Some(ca.public_key())).is_ok()
    });
    if !anchored {
        return Err(SvidError::Validation(
            "renewed leaf chain is not signed by any CA in renewed ca_pem".to_owned(),
        ));
    }

    // Refuse blind replacement of an existing CA trust bundle unless every new CA either matches
    // an existing CA byte-for-byte or is cross-signed by an existing CA.
    if let Some(old_pem) = existing_ca_pem {
        let old_der: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(old_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| SvidError::Validation(format!("parse existing CA PEM: {e}")))?;
        if old_der.is_empty() {
            return Err(SvidError::Validation(
                "existing ca_path contains zero certificates".to_owned(),
            ));
        }
        let mut old_parsed = Vec::with_capacity(old_der.len());
        for d in &old_der {
            let (rem, c) = parse_x509_certificate(d.as_ref())
                .map_err(|e| SvidError::Validation(format!("parse existing CA DER: {e}")))?;
            if !rem.is_empty() {
                return Err(SvidError::Validation(
                    "existing CA X.509 DER contains trailing bytes".to_owned(),
                ));
            }
            old_parsed.push(c);
        }
        for (new_der, new_ca) in ca_certs.iter().zip(parsed_cas.iter()) {
            let pinned_exact = old_der.iter().any(|old| old.as_ref() == new_der.as_ref());
            let cross_signed = old_parsed.iter().any(|old_ca| {
                new_ca.issuer() == old_ca.subject()
                    && new_ca.verify_signature(Some(old_ca.public_key())).is_ok()
            });
            if !pinned_exact && !cross_signed {
                return Err(SvidError::Validation(
                    "renewed ca_pem introduces unanchored CA not matching or cross-signed by existing ca_path"
                        .to_owned(),
                ));
            }
        }
    }

    let _ = leaf;
    Ok(not_after)
}

pub(super) fn validate_ca_cert_constraints(
    cert: &X509Certificate<'_>,
    now_secs: u64,
) -> Result<(), SvidError> {
    let bc = cert
        .basic_constraints()
        .map_err(|e| SvidError::Validation(format!("parse CA BasicConstraints: {e}")))?;
    if !matches!(
        bc.map(|ext| ext.value),
        Some(BasicConstraints { ca: true, .. })
    ) {
        return Err(SvidError::Validation(
            "CA certificate missing BasicConstraints CA=TRUE".to_owned(),
        ));
    }
    let ku = cert
        .key_usage()
        .map_err(|e| SvidError::Validation(format!("parse CA KeyUsage: {e}")))?
        .ok_or_else(|| SvidError::Validation("CA certificate missing KeyUsage".to_owned()))?;
    if !ku.value.key_cert_sign() {
        return Err(SvidError::Validation(
            "CA certificate KeyUsage missing keyCertSign".to_owned(),
        ));
    }
    let nb = u64::try_from(cert.validity().not_before.timestamp())
        .map_err(|_| SvidError::Validation("CA notBefore before Unix epoch".to_owned()))?;
    let na = u64::try_from(cert.validity().not_after.timestamp())
        .map_err(|_| SvidError::Validation("CA notAfter before Unix epoch".to_owned()))?;
    if na <= nb
        || now_secs >= na
        || nb > now_secs.saturating_add(LEAF_NOT_BEFORE_SKEW_TOLERANCE_SECS)
    {
        return Err(SvidError::Validation(
            "CA certificate is expired or not yet valid".to_owned(),
        ));
    }
    Ok(())
}
