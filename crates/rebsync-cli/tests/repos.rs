//! Frog model identity -> local projection -> real Git fast-forward behavior.
#![cfg(unix)]
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

fn git(path: &Path, args: &[&str]) -> String {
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
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().into()
}

fn fixture(root: &Path) -> PathBuf {
    let remote = root.join("remote.git");
    git(
        root,
        &[
            "init",
            "--bare",
            "--initial-branch=main",
            remote.to_str().unwrap(),
        ],
    );
    git(root, &["clone", remote.to_str().unwrap(), "seed"]);
    let seed = root.join("seed");
    fs::write(seed.join("one"), "original\n").unwrap();
    git(&seed, &["add", "one"]);
    git(&seed, &["commit", "-m", "initial"]);
    git(&seed, &["push", "-u", "origin", "main"]);
    for name in [
        "a-diverged",
        "b-dirty",
        "c-detached",
        "d-no-upstream",
        "e-good",
    ] {
        git(root, &["clone", remote.to_str().unwrap(), name]);
    }
    let divergent = root.join("a-diverged");
    fs::write(divergent.join("local"), "local history").unwrap();
    git(&divergent, &["add", "local"]);
    git(&divergent, &["commit", "-m", "local"]);
    fs::write(root.join("b-dirty/one"), "keep local work").unwrap();
    git(&root.join("c-detached"), &["checkout", "--detach"]);
    git(&root.join("d-no-upstream"), &["branch", "--unset-upstream"]);
    fs::write(seed.join("two"), "upstream\n").unwrap();
    git(&seed, &["add", "two"]);
    git(&seed, &["commit", "-m", "upstream"]);
    git(&seed, &["push"]);
    remote
}

fn frog(root: &Path, entries: &[(&str, Option<PathBuf>)]) -> PathBuf {
    let rows: Vec<_> = entries.iter().enumerate().map(|(i, (name, path))|
        json!({"name": name, "repo_key": format!("git:{i:016x}"), "repo_path": format!("git:{i:016x}"), "local": path})
    ).collect();
    fs::write(
        root.join("registry.json"),
        serde_json::to_vec(&rows).unwrap(),
    )
    .unwrap();
    let binary = root.join("frog");
    fs::write(
        &binary,
        r#"#!/usr/bin/env python3
import json, pathlib, sys
root = pathlib.Path(__file__).parent
args = sys.argv[1:]
assert args[:3] == ["--json", "--no-color", "--no-pager"]
assert "--legacy-storage" not in args and "--db" not in args
with (root / "calls").open("a") as out: out.write(json.dumps(args) + "\n")
rows = json.loads((root / "registry.json").read_text())
if args[-2:] == ["repo", "list"]:
    print(json.dumps({"ok": True, "repos": rows}))
elif args[-2] == "whereis":
    row = next(row for row in rows if row["repo_key"] == args[-1])
    if row["local"] is None:
        print(json.dumps({"ok": False, "error": "no checkout on this box"})); sys.exit(1)
    print(json.dumps({"ok": True, "local_path": row["local"]}))
else:
    sys.exit(99)
"#,
    )
    .unwrap();
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
    binary
}

fn rbq(root: &Path, args: &[&str]) -> (i32, Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_rbq"))
        .env("RBQ_FROG_BINARY", root.join("frog"))
        .env("HOME", root)
        .env("XDG_CONFIG_HOME", root.join("config"))
        .args(["--json", "repo"])
        .args(args)
        .output()
        .unwrap();
    let value = serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
        panic!(
            "stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    });
    (output.status.code().unwrap(), value)
}

#[test]
fn pulls_every_eligible_checkout_and_continues_after_divergence() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fixture(root);
    frog(
        root,
        &[
            ("a-diverged", Some(root.join("a-diverged"))),
            ("b-dirty", Some(root.join("b-dirty"))),
            ("c-detached", Some(root.join("c-detached"))),
            ("d-no-upstream", Some(root.join("d-no-upstream"))),
            ("e-good", Some(root.join("e-good"))),
            ("f-alias", Some(root.join("e-good/."))),
            ("g-remote-only", None),
            ("h-stale", Some(root.join("missing"))),
        ],
    );
    let old = git(&root.join("e-good"), &["rev-parse", "HEAD"]);
    let divergent = git(&root.join("a-diverged"), &["rev-parse", "HEAD"]);
    let (code, plan) = rbq(root, &["pull", "--all", "--dry-run"]);
    assert_eq!(code, 2);
    assert_eq!(plan["repos"][4]["status"], "planned");
    assert_eq!(git(&root.join("e-good"), &["rev-parse", "HEAD"]), old);
    assert!(!root.join("e-good/.git/FETCH_HEAD").exists());
    let (code, report) = rbq(root, &["pull-all"]);
    assert_eq!(code, 2);
    let statuses: Vec<_> = report["repos"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["status"].as_str().unwrap())
        .collect();
    assert_eq!(
        statuses,
        [
            "failed",
            "skipped",
            "skipped",
            "skipped",
            "updated",
            "duplicate",
            "skipped",
            "skipped"
        ]
    );
    assert_eq!(
        git(&root.join("a-diverged"), &["rev-parse", "HEAD"]),
        divergent
    );
    assert_eq!(
        fs::read_to_string(root.join("b-dirty/one")).unwrap(),
        "keep local work"
    );
    assert_eq!(
        fs::read_to_string(root.join("e-good/two")).unwrap(),
        "upstream\n"
    );
    assert!(!root.join(".rebeqah").exists());
    let (code, report) = rbq(root, &["pull", "e-good"]);
    assert_eq!(code, 0);
    assert_eq!(report["repos"][0]["status"], "up-to-date");
}

#[test]
fn discovers_local_projection_and_rejects_bad_selection_before_pulling() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fixture(root);
    frog(
        root,
        &[("good", Some(root.join("e-good"))), ("remote", None)],
    );
    let (code, report) = rbq(root, &["discover", "--frog-workspace", "test"]);
    assert_eq!(code, 0);
    assert_eq!(
        report["repos"][0]["path"],
        root.join("e-good").to_str().unwrap()
    );
    assert!(report["repos"][1]["path"].is_null());
    assert!(
        fs::read_to_string(root.join("calls"))
            .unwrap()
            .contains("--model-workspace")
    );
    let (code, _) = rbq(root, &["pull", "good", "unknown"]);
    assert_eq!(code, 1);
    assert!(!root.join("e-good/.git/FETCH_HEAD").exists());
    let output = Command::new(env!("CARGO_BIN_EXE_rebsync"))
        .env("RBQ_FROG_BINARY", root.join("frog"))
        .args(["--json", "--dry-run", "repo", "pull", "good"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let plan: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(plan["repos"][0]["status"], "planned");
    assert!(!root.join("e-good/.git/FETCH_HEAD").exists());
    let (code, _) = rbq(root, &["pull"]);
    assert_eq!(code, 2);
    let (code, _) = rbq(root, &["pull", "--all", "good"]);
    assert_eq!(code, 2);
    // Select by Frog identity, not only a human label.
    let (code, report) = rbq(root, &["pull", "git:0000000000000000"]);
    assert_eq!(code, 0);
    assert_eq!(report["repos"][0]["status"], "updated");
}

#[test]
fn refuses_nested_paths_and_invalid_frog_output() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fixture(root);
    fs::create_dir(root.join("e-good/subdir")).unwrap();
    frog(root, &[("nested", Some(root.join("e-good/subdir")))]);
    let (code, report) = rbq(root, &["pull-all"]);
    assert_eq!(code, 2);
    assert_eq!(report["repos"][0]["status"], "failed");
    assert!(!root.join("e-good/.git/FETCH_HEAD").exists());
    fs::write(root.join("frog"), "#!/bin/sh\nprintf 'not-json'\n").unwrap();
    let (code, _) = rbq(root, &["list"]);
    assert_eq!(code, 1);
}

fn rbq_raw(root: &Path, args: &[&str]) -> (i32, Value) {
    // No Frog on PATH or in the environment: dir: sources must not need it.
    let output = Command::new(env!("CARGO_BIN_EXE_rbq"))
        .env("RBQ_FROG_BINARY", root.join("no-frog-here"))
        .env("HOME", root)
        .env("XDG_CONFIG_HOME", root.join("config"))
        .args(["--json", "repo"])
        .args(args)
        .output()
        .unwrap();
    let value = serde_json::from_slice(&output.stdout).unwrap_or(Value::Null);
    (output.status.code().unwrap(), value)
}

fn names(report: &Value) -> Vec<String> {
    report["repos"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn directory_source_finds_checkouts_and_worktrees_without_frog() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fixture(root);
    git(
        &root.join("e-good"),
        &["worktree", "add", "-b", "side", "../wt"],
    );
    fs::create_dir_all(root.join("deep/one/two")).unwrap();
    git(
        root,
        &[
            "clone",
            root.join("remote.git").to_str().unwrap(),
            "deep/one/two/far",
        ],
    );
    // A repository nested inside a checkout is not walked into.
    git(&root.join("e-good"), &["init", "inner"]);
    let source = format!("dir:{}", root.display());
    let (code, report) = rbq_raw(
        root,
        &[
            "list",
            "--source",
            &source,
            "--exclude",
            "b-dirty",
            "--exclude",
            "c-detached",
            "--max-depth",
            "2",
        ],
    );
    assert_eq!(code, 0, "{report}");
    assert_eq!(
        names(&report),
        ["a-diverged", "d-no-upstream", "e-good", "seed", "wt"]
    );
    assert_eq!(report["repos"][0]["sources"], json!([source]));
    assert_eq!(report["repos"][0]["copy"], "checkout");
    assert!(!root.join("calls").exists());
    let (_, deep) = rbq_raw(
        root,
        &["list", "--source", &source, "--exclude", "deep/one"],
    );
    assert!(!names(&deep).contains(&"far".to_owned()));
    let (_, deep) = rbq_raw(root, &["list", "--source", &source]);
    assert!(names(&deep).contains(&"far".to_owned()));
    let (code, plan) = rbq_raw(root, &["pull", "--all", "--dry-run", "--source", &source]);
    assert_eq!(code, 2);
    assert!(
        plan["repos"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["name"] == "far" && r["status"] == "planned")
    );
    assert!(!root.join("deep/one/two/far/.git/FETCH_HEAD").exists());
}

#[test]
fn combined_sources_merge_identities_and_report_partial_failure() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fixture(root);
    frog(
        root,
        &[("good", Some(root.join("e-good"))), ("remote", None)],
    );
    let scan = root.join("scan");
    fs::create_dir(&scan).unwrap();
    git(
        &scan,
        &[
            "clone",
            root.join("remote.git").to_str().unwrap(),
            "local-only",
        ],
    );
    let both = format!("dir:{}", root.display());
    let (code, report) = rbq(
        root,
        &[
            "list",
            "--source",
            "frog",
            "--source",
            &both,
            "--max-depth",
            "3",
        ],
    );
    assert_eq!(code, 0, "{report}");
    let good: Vec<_> = report["repos"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["path"] == root.join("e-good").to_str().unwrap())
        .collect();
    assert_eq!(good.len(), 1, "one entry per identity");
    assert_eq!(good[0]["repo_key"], "git:0000000000000000");
    assert_eq!(good[0]["sources"], json!(["frog", both]));
    assert!(names(&report).contains(&"local-only".to_owned()));
    // Frog breaks; the directory source still answers, with a nonzero exit.
    fs::write(root.join("frog"), "#!/bin/sh\nexit 3\n").unwrap();
    let scan_source = format!("dir:{}", scan.display());
    let (code, report) = rbq(
        root,
        &[
            "pull",
            "--all",
            "--source",
            "frog",
            "--source",
            &scan_source,
        ],
    );
    assert_eq!(code, 2);
    assert!(report["sources"][0]["error"].is_string());
    assert_eq!(report["sources"][1]["found"], 1);
    assert_eq!(report["repos"][0]["status"], "up-to-date");
    // Every source failing is a discovery error.
    let (code, _) = rbq(
        root,
        &[
            "list",
            "--source",
            "frog",
            "--source",
            "dir:/nonexistent/rbq",
        ],
    );
    assert_eq!(code, 1);
    let (code, _) = rbq(root, &["list", "--source", "s3://bucket/prefix"]);
    assert_ne!(code, 0);
}
