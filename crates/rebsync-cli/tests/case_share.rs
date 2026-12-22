//! `rbq gift verify-case` against the shared vectors.
use serde_json::Value;
use std::process::Command;

fn verify(args: &[&std::ffi::OsStr]) -> (i32, Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_rbq"))
        .args(["gift", "verify-case"])
        .args(args)
        .output()
        .unwrap();
    (
        output.status.code().unwrap(),
        serde_json::from_slice(&output.stdout).unwrap(),
    )
}

// The vectors are valid at a fixed time, so this checks the refusals a real
// clock gives; the core tests cover acceptance at the vectors' own time.
#[test]
fn refusals_are_json_with_a_stable_reason_and_exit_code_2() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../contracts/vendor/case-share.v1.vectors.json"
    ))
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("share.json");
    let mut gift = vectors["cases"][0]["gift"].clone();
    gift["subject"] = "changed".into();
    std::fs::write(&path, gift.to_string()).unwrap();
    let (code, value) = verify(&[path.as_os_str()]);
    assert_eq!(code, 2);
    assert_eq!(value["schema"], "rbq.case-share.verify.v1");
    assert_eq!(value["valid"], false);
    assert!(
        ["not_yet_valid", "expired", "bad_signature"].contains(&value["reason"].as_str().unwrap())
    );
    std::fs::write(&path, "{}").unwrap();
    assert_eq!(verify(&[path.as_os_str()]).1["reason"], "malformed");
}
