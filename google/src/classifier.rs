//! The prerequisite classifier, slimmed from the moderation backend's
//! to what a push registration needs: five conditions that together
//! say "the genuine, Play-installed, licensed app on a genuine device
//! minted this token for exactly this request, just now". Failure of
//! any one refuses the registration.
//!
//! Deliberately absent: `deviceRecall` only — this service reads no
//! device marks and writes none. `MEETS_DEVICE_INTEGRITY` IS required:
//! device integrity is the genuineness signal registration
//! abuse-resistance rests on; without it an emulator farm passes every
//! app-level check.

use crate::play_integrity::DecodedVerdict;

/// Which prerequisite failed. The wire answer is uniformly
/// `signature_invalid`; the distinction exists for logs and tests, not
/// for callers to branch on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClassifierFailure {
    /// `requestDetails.timestampMillis` absent or outside the freshness
    /// window.
    RequestStale,
    /// `requestDetails.requestPackageName` is not the expected package.
    PackageMismatch,
    /// `requestDetails.requestHash` does not match the hash recomputed
    /// from the transmitted fields — the token was not minted for this
    /// request.
    RequestHashMismatch,
    /// `appRecognitionVerdict` is not `PLAY_RECOGNIZED`, or the app's
    /// package name disagrees.
    AppNotPlayRecognized,
    /// None of the signing-certificate digests is an expected one.
    CertDigestMismatch,
    /// `appLicensingVerdict` is not `LICENSED`.
    NotLicensed,
    /// `deviceRecognitionVerdict` does not contain
    /// `MEETS_DEVICE_INTEGRITY`.
    DeviceIntegrityNotMet,
}

impl ClassifierFailure {
    pub fn describe(self) -> &'static str {
        match self {
            ClassifierFailure::RequestStale => "request timestamp stale or absent",
            ClassifierFailure::PackageMismatch => "request package mismatch",
            ClassifierFailure::RequestHashMismatch => "requestHash mismatch",
            ClassifierFailure::AppNotPlayRecognized => "app not PLAY_RECOGNIZED",
            ClassifierFailure::CertDigestMismatch => "signing certificate digest mismatch",
            ClassifierFailure::NotLicensed => "account not LICENSED",
            ClassifierFailure::DeviceIntegrityNotMet => "device integrity not met",
        }
    }
}

/// What the deployment expects a trustworthy token to carry.
pub struct Expected<'a> {
    pub package_name: &'a str,
    /// Accepted signing-certificate SHA-256 digests, exactly as Google
    /// spells them in `certificateSha256Digest`.
    pub cert_sha256_digests: &'a [String],
    /// The `requestHash` this session's payload derives to.
    pub request_hash: &'a str,
    /// Now, in milliseconds since epoch.
    pub now_millis: i64,
    /// How old `timestampMillis` may be.
    pub max_age_millis: i64,
}

/// Run the five prerequisites in order.
pub fn classify(decoded: &DecodedVerdict, expected: &Expected) -> Result<(), ClassifierFailure> {
    // 1. Fresh, matching requestDetails — package, hash, timestamp.
    let details = &decoded.request_details;
    match details.timestamp_millis {
        Some(t)
            if t <= expected.now_millis + 60_000
                && expected.now_millis - t <= expected.max_age_millis => {}
        _ => return Err(ClassifierFailure::RequestStale),
    }
    if details.request_package_name.as_deref() != Some(expected.package_name) {
        return Err(ClassifierFailure::PackageMismatch);
    }
    if details.request_hash.as_deref() != Some(expected.request_hash) {
        return Err(ClassifierFailure::RequestHashMismatch);
    }

    // 2. PLAY_RECOGNIZED, with the expected package name.
    let app = &decoded.app_integrity;
    if app.app_recognition_verdict.as_deref() != Some("PLAY_RECOGNIZED")
        || app.package_name.as_deref() != Some(expected.package_name)
    {
        return Err(ClassifierFailure::AppNotPlayRecognized);
    }

    // 3. A known signing certificate.
    if !app
        .certificate_sha256_digest
        .iter()
        .any(|digest| expected.cert_sha256_digests.contains(digest))
    {
        return Err(ClassifierFailure::CertDigestMismatch);
    }

    // 4. LICENSED.
    if decoded.account_details.app_licensing_verdict.as_deref() != Some("LICENSED") {
        return Err(ClassifierFailure::NotLicensed);
    }

    // 5. A genuine device. Without this, every app-level check above
    // can be satisfied by an emulator farm.
    if !decoded
        .device_integrity
        .device_recognition_verdict
        .iter()
        .any(|verdict| verdict == "MEETS_DEVICE_INTEGRITY")
    {
        return Err(ClassifierFailure::DeviceIntegrityNotMet);
    }

    Ok(())
}
