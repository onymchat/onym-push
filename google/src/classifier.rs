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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::play_integrity::DecodedVerdict;

    const NOW: i64 = 1_755_864_000_000;
    const MAX_AGE: i64 = 600_000;

    fn digests() -> Vec<String> {
        vec!["expected-digest".to_string()]
    }

    fn conforming_token() -> serde_json::Value {
        serde_json::json!({
            "requestDetails": {
                "requestPackageName": "app.onym.android",
                "requestHash": "expected-hash",
                "timestampMillis": (NOW - 5_000).to_string(),
            },
            "appIntegrity": {
                "appRecognitionVerdict": "PLAY_RECOGNIZED",
                "packageName": "app.onym.android",
                "certificateSha256Digest": ["expected-digest"],
            },
            "deviceIntegrity": {
                "deviceRecognitionVerdict": ["MEETS_DEVICE_INTEGRITY"],
            },
            "accountDetails": {"appLicensingVerdict": "LICENSED"},
        })
    }

    fn classify_value(value: serde_json::Value) -> Result<(), ClassifierFailure> {
        let decoded: DecodedVerdict = serde_json::from_value(value).unwrap();
        let digests = digests();
        classify(
            &decoded,
            &Expected {
                package_name: "app.onym.android",
                cert_sha256_digests: &digests,
                request_hash: "expected-hash",
                now_millis: NOW,
                max_age_millis: MAX_AGE,
            },
        )
    }

    #[test]
    fn a_conforming_token_passes() {
        assert_eq!(classify_value(conforming_token()), Ok(()));
    }

    /// Google's int64-in-JSON string spelling and the numeric spelling
    /// both deserialize.
    #[test]
    fn timestamp_millis_reads_both_spellings() {
        let mut token = conforming_token();
        token["requestDetails"]["timestampMillis"] = serde_json::json!(NOW - 5_000);
        assert_eq!(classify_value(token), Ok(()));
    }

    // ─── Each prerequisite failed individually ───────────────────────

    #[test]
    fn a_stale_timestamp_fails() {
        let mut token = conforming_token();
        token["requestDetails"]["timestampMillis"] = (NOW - MAX_AGE - 1).to_string().into();
        assert_eq!(classify_value(token), Err(ClassifierFailure::RequestStale));
    }

    #[test]
    fn a_future_timestamp_beyond_skew_fails() {
        let mut token = conforming_token();
        token["requestDetails"]["timestampMillis"] = (NOW + 120_000).to_string().into();
        assert_eq!(classify_value(token), Err(ClassifierFailure::RequestStale));
    }

    #[test]
    fn a_missing_timestamp_fails() {
        let mut token = conforming_token();
        token["requestDetails"]
            .as_object_mut()
            .unwrap()
            .remove("timestampMillis");
        assert_eq!(classify_value(token), Err(ClassifierFailure::RequestStale));
    }

    #[test]
    fn a_wrong_request_package_fails() {
        let mut token = conforming_token();
        token["requestDetails"]["requestPackageName"] = "com.other.app".into();
        assert_eq!(classify_value(token), Err(ClassifierFailure::PackageMismatch));
    }

    /// The freshness/binding core: a token minted for some other
    /// request must not authorize this one, whatever it carries.
    #[test]
    fn a_wrong_request_hash_fails() {
        let mut token = conforming_token();
        token["requestDetails"]["requestHash"] = "someone-elses-hash".into();
        assert_eq!(classify_value(token), Err(ClassifierFailure::RequestHashMismatch));
    }

    #[test]
    fn an_unrecognized_app_fails() {
        let mut token = conforming_token();
        token["appIntegrity"]["appRecognitionVerdict"] = "UNRECOGNIZED_VERSION".into();
        assert_eq!(classify_value(token), Err(ClassifierFailure::AppNotPlayRecognized));
    }

    #[test]
    fn a_mismatched_app_package_fails() {
        let mut token = conforming_token();
        token["appIntegrity"]["packageName"] = "com.other.app".into();
        assert_eq!(classify_value(token), Err(ClassifierFailure::AppNotPlayRecognized));
    }

    #[test]
    fn a_wrong_signing_certificate_fails() {
        let mut token = conforming_token();
        token["appIntegrity"]["certificateSha256Digest"] = serde_json::json!(["rogue-digest"]);
        assert_eq!(classify_value(token), Err(ClassifierFailure::CertDigestMismatch));
    }

    #[test]
    fn an_unlicensed_account_fails() {
        let mut token = conforming_token();
        token["accountDetails"]["appLicensingVerdict"] = "UNLICENSED".into();
        assert_eq!(classify_value(token), Err(ClassifierFailure::NotLicensed));
    }

    #[test]
    fn a_device_without_integrity_fails() {
        let mut token = conforming_token();
        token["deviceIntegrity"]["deviceRecognitionVerdict"] = serde_json::json!([]);
        assert_eq!(classify_value(token), Err(ClassifierFailure::DeviceIntegrityNotMet));
        // An absent deviceIntegrity block fails the same way — serde
        // defaults must not turn a missing verdict into a pass.
        let mut token = conforming_token();
        token.as_object_mut().unwrap().remove("deviceIntegrity");
        assert_eq!(classify_value(token), Err(ClassifierFailure::DeviceIntegrityNotMet));
    }

    /// Stronger labels accompany MEETS_DEVICE_INTEGRITY; their presence
    /// alongside it still passes.
    #[test]
    fn stronger_device_labels_still_pass() {
        let mut token = conforming_token();
        token["deviceIntegrity"]["deviceRecognitionVerdict"] =
            serde_json::json!(["MEETS_STRONG_INTEGRITY", "MEETS_DEVICE_INTEGRITY"]);
        assert_eq!(classify_value(token), Ok(()));
    }

    /// An empty token (Google returned a payload with nothing in it)
    /// fails on the first prerequisite, never passes by default.
    #[test]
    fn an_empty_verdict_fails_closed() {
        assert_eq!(
            classify_value(serde_json::json!({})),
            Err(ClassifierFailure::RequestStale)
        );
    }
}
