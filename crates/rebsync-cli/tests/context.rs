#![cfg(unix)]
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output},
};

fn git(path: &Path, args: &[&str]) {
    let output = Command::new("git")
        .current_dir(path)
        .args([
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
fn fixture(root: &Path, name: &str) -> PathBuf {
    let path = root.join(name);
    fs::create_dir_all(path.join(".github/workflows")).unwrap();
    git(&path, &["init", "--initial-branch=main"]);
    fs::write(
        path.join(".github/workflows/ci.yml"),
        "on: workflow_dispatch\njobs: {}\n",
    )
    .unwrap();
    git(&path, &["add", "."]);
    git(&path, &["commit", "-m", "fixture"]);
    git(
        &path,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/example/fixture.git",
        ],
    );
    path
}
fn forge(root: &Path, state: &str) -> PathBuf {
    let binary = root.join("forge-fixture");
    let response = json!({
        "schema":"ragbaz.forge.context/1", "source":"owner endpoints",
        "default_target":"local",
        "placement": if state == "observed" { json!({"state":"observed","document":{"target":"github"}}) }
            else { json!({"state":state}) },
        "endpoints":[{"id":"fleet-forge","api_url":"http://127.0.0.1:3300/api/v1"},
            {"id":"github","api_url":"https://api.github.com"}]
    });
    fs::write(
        &binary,
        format!("#!/bin/sh\nprintf '%s\\n' '{}'\n", response),
    )
    .unwrap();
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
    binary
}
fn run(root: &Path, repo: &Path, args: &[&str]) -> Output {
    let forge = root.join("forge-fixture");
    let source = format!("dir:{}", root.display());
    Command::new(env!("CARGO_BIN_EXE_rbq"))
        .current_dir(repo)
        .env_remove("RBQ_REPO")
        .env_remove("RBQ_CONTEXT_FILE")
        .env("HOME", root)
        .env("XDG_CONFIG_HOME", root.join("config"))
        .args([
            "context",
            "--json",
            "--non-interactive",
            "--source",
            &source,
            "--forge-binary",
            forge.to_str().unwrap(),
            "--workflow",
            "ci.yml",
        ])
        .args(args)
        .output()
        .unwrap()
}
fn report(output: &Output, code: i32) -> Value {
    assert_eq!(
        output.status.code(),
        Some(code),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn component_authority_and_explicit_repository_context() {
    let root = tempfile::tempdir().unwrap();
    let a = fixture(root.path(), "a");
    let b = fixture(root.path(), "b");
    forge(root.path(), "not_queried");
    let output = run(
        root.path(),
        &a,
        &["--repo", b.to_str().unwrap(), "--dry-run", "-vv"],
    );
    let value = report(&output, 0);
    assert_eq!(value["schema"], "rbq.context.v2");
    assert_eq!(value["dry_run"], true);
    assert_eq!(
        value["fields"]["repository"]["value"],
        b.canonicalize().unwrap().to_str().unwrap()
    );
    assert!(value["fields"]["repository_key"]["value"].is_string());
    assert_eq!(value["fields"]["ci"]["value"], "local");
    assert_eq!(
        value["fields"]["endpoint.fleet-forge"]["value"],
        "http://127.0.0.1:3300/api/v1"
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("selected"));
    assert!(!a.join(".rbq").exists());
}

#[test]
fn online_placement_is_authoritative_and_unavailable_never_falls_back() {
    let root = tempfile::tempdir().unwrap();
    let repo = fixture(root.path(), "repo");
    forge(root.path(), "observed");
    let value = report(&run(root.path(), &repo, &["--online"]), 0);
    assert_eq!(value["fields"]["ci"]["value"], "github");
    forge(root.path(), "unavailable");
    let value = report(&run(root.path(), &repo, &["--online"]), 2);
    assert!(value["unresolved"]["placement"].is_string());
    assert!(value["fields"].get("ci").is_none());
}

#[test]
fn no_parallel_context_config_or_invented_endpoints() {
    let root = tempfile::tempdir().unwrap();
    let repo = fixture(root.path(), "repo");
    fs::create_dir_all(repo.join(".rbq")).unwrap();
    fs::write(
        repo.join(".rbq/context.json"),
        r#"{"ci":"WRONG","version":1}"#,
    )
    .unwrap();
    forge(root.path(), "not_queried");
    let value = report(&run(root.path(), &repo, &[]), 0);
    assert_eq!(value["fields"]["ci"]["value"], "local");
    fs::write(root.path().join("forge-fixture"), "#!/bin/sh\nexit 1\n").unwrap();
    let value = report(&run(root.path(), &repo, &[]), 2);
    assert!(value["unresolved"]["ci_authority"].is_string());
    assert!(value["fields"].get("endpoint.fleet-forge").is_none());
}

#[test]
fn missing_kind_and_invalid_checkout_refuse_without_fallback() {
    let root = tempfile::tempdir().unwrap();
    let repo = fixture(root.path(), "repo");
    forge(root.path(), "not_queried");
    let value = report(&run(root.path(), &repo, &["--require-kind"]), 2);
    assert!(value["unresolved"]["kind"].is_string());
    let value = report(
        &run(root.path(), &repo, &["--repo", "/no-rbq-checkout-here"]),
        2,
    );
    assert!(value["unresolved"]["repository"].is_string());
    assert!(value["fields"].get("commit").is_none());
}

#[test]
fn frog_cli_uses_existing_registry_protocol() {
    let root = tempfile::tempdir().unwrap();
    let repo = fixture(root.path(), "repo");
    forge(root.path(), "not_queried");
    let binary = root.path().join("frog-fixture");
    // Same repo list + whereis boundary used by rbq repo.
    fs::write(
        &binary,
        format!(
            r#"#!/usr/bin/env python3
import json,sys
args=sys.argv[1:]
if 'whereis' in args:
    print(json.dumps({{"ok":True,"local_path":{path:?}}}))
else:
    print(json.dumps({{"ok":True,"repos":[{{"repo_key":"frog:canonical","name":"fixture"}}]}}))
"#,
            path = repo.to_str().unwrap()
        ),
    )
    .unwrap();
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_rbq"))
        .current_dir(&repo)
        .env_remove("RBQ_CONTEXT_FILE")
        .env_remove("RBQ_REPO")
        .env("HOME", root.path())
        .env("XDG_CONFIG_HOME", root.path().join("config"))
        .args([
            "context",
            "--json",
            "--non-interactive",
            "--frog-binary",
            binary.to_str().unwrap(),
            "--forge-binary",
            root.path().join("forge-fixture").to_str().unwrap(),
            "--workflow",
            "ci.yml",
        ])
        .output()
        .unwrap();
    let value = report(&output, 0);
    assert_eq!(value["fields"]["repository_key"]["value"], "frog:canonical");
    assert_eq!(value["fields"]["repository_key"]["source"], "frog");
}
