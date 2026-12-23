//! The shared sealed-template vectors, also checked against Pieces' validator
//! by `scripts/generate_sealed_template_vectors.mjs`.
use ed25519_dalek::SigningKey;
use rebsync_core::receipt::SignedReceipt;
use rebsync_core::sealed_template::{self as sealed, SealedRefusal};
use rebsync_core::{ObjectKey, rbq_contract};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../../contracts/sealed-template.v1.vectors.json"
    ))
    .unwrap()
}

fn sealed_text() -> String {
    vectors()["cases"][0]["text"].as_str().unwrap().into()
}

#[test]
fn every_vector_has_its_expected_outcome() {
    let vectors = vectors();
    for case in vectors["cases"].as_array().unwrap() {
        let outcome = sealed::observe(case["text"].as_str().unwrap().as_bytes());
        let got = outcome.map_or_else(|refusal| refusal.code(), |_| "ok");
        assert_eq!(got, case["expect"].as_str().unwrap(), "{}", case["name"]);
    }
    assert_eq!(vectors["max_envelope_bytes"], sealed::MAX_ENVELOPE_BYTES);
}

#[test]
fn an_object_is_named_by_its_own_digest_and_fits_the_repository() {
    let text = sealed_text();
    let seen = sealed::observe(text.as_bytes()).unwrap();
    assert_eq!(seen.key, format!("mallar/v1/pieces/{}.json", seen.sha256));
    assert!(ObjectKey::parse(&seen.key).is_ok());
    const { assert!(sealed::MAX_ENVELOPE_BYTES <= rbq_contract::MAX_OBJECT_BYTES) };
    assert_eq!(
        sealed::observe_object(&seen.key, text.as_bytes()).unwrap(),
        seen
    );
    // Still a valid envelope, but not the bytes the name promises.
    let other = vectors()["cases"][1]["text"].as_str().unwrap().to_owned();
    assert_eq!(
        sealed::observe_object(&seen.key, other.as_bytes()),
        Err(SealedRefusal::KeyMismatch)
    );
}

#[test]
fn oversized_input_is_refused_before_it_is_parsed() {
    let mut text = sealed_text();
    text.push_str(&" ".repeat(sealed::MAX_ENVELOPE_BYTES));
    assert_eq!(
        sealed::observe(text.as_bytes()),
        Err(SealedRefusal::TooLarge)
    );
}

#[test]
fn a_receipt_binds_the_digest_and_carries_nothing_else_from_the_envelope() {
    let text = sealed_text();
    let seen = sealed::observe(text.as_bytes()).unwrap();
    let key = SigningKey::from_bytes(&[7; 32]);
    let body = seen.receipt_body(&"ab".repeat(16), 0, None, 1);
    let receipt = SignedReceipt::sign(body, &key).unwrap();
    receipt.verify(&key.verifying_key()).unwrap();
    assert_eq!(receipt.body.subject, seen.sha256);
    let evidence: Value = serde_json::from_slice(&seen.evidence()).unwrap();
    let mut fields: Vec<_> = evidence.as_object().unwrap().keys().collect();
    fields.sort();
    assert_eq!(fields, ["key", "schema", "sha256", "size"]);
}
