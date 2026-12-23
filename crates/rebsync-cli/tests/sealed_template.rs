//! `rbq sealed verify` against the shared vectors.
use serde_json::Value;
use std::process::Command;

fn verify(args: &[&str]) -> (i32, Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_rbq"))
        .args(["sealed", "verify"])
        .args(args)
        .output()
        .unwrap();
    (
        output.status.code().unwrap(),
        serde_json::from_slice(&output.stdout).unwrap(),
    )
}

#[test]
fn a_stored_template_is_checked_without_opening_it() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../contracts/sealed-template.v1.vectors.json"
    ))
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mall.json");
    let file = path.to_str().unwrap();
    std::fs::write(&path, vectors["cases"][0]["text"].as_str().unwrap()).unwrap();

    let (code, value) = verify(&[file]);
    assert_eq!((code, &value["valid"]), (0, &true.into()));
    assert_eq!(value["schema"], "rbq.sealed-template.verify.v1");
    assert_eq!(value["key_checked"], false);
    let key = value["key"].as_str().unwrap();
    assert_eq!(verify(&[file, "--key", key]).1["key_checked"], true);

    let (code, value) = verify(&[file, "--key", "mallar/v1/pieces/other.json"]);
    assert_eq!((code, &value["reason"]), (2, &"key_mismatch".into()));
    std::fs::write(&path, r#"{"schema":"ragbaz.mallinstans/v1"}"#).unwrap();
    let (code, value) = verify(&[file]);
    assert_eq!(
        (code, &value["reason"]),
        (2, &"malformed_sealed_template".into())
    );
    std::fs::write(&path, " ".repeat(245_761)).unwrap();
    assert_eq!(verify(&[file]).1["reason"], "too_large");
}
