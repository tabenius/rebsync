//! The shared case-share vectors from ragbaz-common, vendored with a lock.
use rebsync_core::case_share::{self, Content, Permission};
use serde_json::Value;
use sha2::{Digest, Sha256};

const VECTORS: &str = include_str!("../../../contracts/vendor/case-share.v1.vectors.json");
const LOCK: &str = include_str!("../../../contracts/vendor/case-share.v1.lock.json");

fn vectors() -> Value {
    serde_json::from_str(VECTORS).unwrap()
}

#[test]
fn vendored_vectors_match_their_lock() {
    let lock: Value = serde_json::from_str(LOCK).unwrap();
    assert_eq!(lock["repository"], "tabenius/ragbaz-common");
    assert_eq!(lock["path"], "schemas/case-share.v1.vectors.json");
    assert_eq!(
        lock["sha256"].as_str().unwrap(),
        format!("{:x}", Sha256::digest(VECTORS.as_bytes()))
    );
}

#[test]
fn every_share_vector_verifies_to_its_expected_outcome() {
    for case in vectors()["cases"].as_array().unwrap() {
        let outcome = case_share::verify(
            &case["gift"],
            case["now"].as_i64().unwrap(),
            case.get("recipient"),
        );
        let got = outcome.map_or_else(|refusal| refusal.code(), |_| "ok");
        assert_eq!(got, case["expect"].as_str().unwrap(), "{}", case["name"]);
    }
}

#[test]
fn a_share_names_exactly_the_signed_ciphertext() {
    let vectors = vectors();
    let case = &vectors["cases"][0];
    let share = case_share::verify(&case["gift"], case["now"].as_i64().unwrap(), None).unwrap();
    assert_eq!(share.behorighet, Permission::Foresla);
    assert_eq!(share.innehall, Content::Arendepaket);
    let mut stored = vectors["package"]["stored_text"]
        .as_str()
        .unwrap()
        .as_bytes()
        .to_vec();
    assert!(share.paket.matches(&stored));
    stored[80] ^= 1;
    assert!(!share.paket.matches(&stored));
    stored.pop();
    assert!(!share.paket.matches(&stored));
}

#[test]
fn a_missing_answer_reference_is_refused_even_though_null_is_allowed() {
    let vectors = vectors();
    let text = vectors["cases"][0]["gift"]["artifact"]["text"]
        .as_str()
        .unwrap();
    assert!(case_share::parse(text).is_some());
    let without = text.replace(",\"svar_pa\":null", "");
    assert_ne!(text, without);
    assert!(case_share::parse(&without).is_none());
}
