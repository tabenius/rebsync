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

const TOKEN: &str = "fixture-token-0123456789abcdef0123456789";

/// One HTTP/1.0 exchange: record the request head, answer the registry only
/// to the right bearer token.
fn answer(
    stream: impl std::io::Read + std::io::Write,
    body: &str,
    log: &std::sync::Mutex<Vec<String>>,
) {
    use std::io::BufRead;
    let mut reader = std::io::BufReader::new(stream);
    let mut head = String::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
            break;
        }
        head.push_str(&line);
    }
    let (status, body) = if head.contains(&format!("Authorization: Bearer {TOKEN}\r\n")) {
        ("200 OK", body.to_owned())
    } else {
        (
            "401 Unauthorized",
            r#"{"error":{"code":"unauthorized","message":"bad token"}}"#.into(),
        )
    };
    log.lock().unwrap().push(head);
    let stream = reader.get_mut();
    write!(
        stream,
        "HTTP/1.0 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
}

type Log = std::sync::Arc<std::sync::Mutex<Vec<String>>>;

fn serve_tcp(body: String) -> (String, Log) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let log = Log::default();
    let seen = log.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            answer(stream.unwrap(), &body, &seen);
        }
    });
    (url, log)
}

fn serve_unix(socket: &Path, body: String) -> Log {
    let listener = std::os::unix::net::UnixListener::bind(socket).unwrap();
    let log = Log::default();
    let seen = log.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            answer(stream.unwrap(), &body, &seen);
        }
    });
    log
}

/// Frog's Python key computation, as an independent oracle.
fn python_key(origin: &str) -> String {
    let output = Command::new("python3")
        .args(["-c", "import hashlib,sys;print('git:'+hashlib.sha256(sys.argv[1].encode()).hexdigest()[:16])", origin])
        .output()
        .unwrap();
    String::from_utf8(output.stdout).unwrap().trim().into()
}

fn rbq_api(root: &Path, env: &[(&str, &str)], args: &[&str]) -> (i32, Value, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rbq"));
    command
        .env("RBQ_FROG_BINARY", root.join("no-frog-here"))
        .env("HOME", root)
        .env_remove("RAGBAZ_SRC_ROOT");
    for key in [
        "FROG_MODEL_URL",
        "FROG_MODEL_WORKSPACE",
        "FROG_MODEL_TOKEN",
        "FROG_MODEL_TOKEN_FILE",
    ] {
        command.env_remove(key);
    }
    let output = command
        .envs(env.iter().copied())
        .args(["--json", "repo"])
        .args(args)
        .output()
        .unwrap();
    let value = serde_json::from_slice(&output.stdout).unwrap_or(Value::Null);
    (
        output.status.code().unwrap(),
        value,
        String::from_utf8_lossy(&output.stdout).into_owned(),
    )
}

#[test]
fn model_api_sources_resolve_checkouts_without_a_frog_process() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let remote = fixture(&root);
    let key = python_key(remote.to_str().unwrap());
    let body = json!({"schema": "frog.model-result.v1", "items": [
        {"id": key, "title": "e-good"},
        {"id": "git:ffffffffffffffff", "title": "elsewhere"},
    ]})
    .to_string();
    fs::create_dir_all(root.join(".frog/model-server")).unwrap();
    fs::write(root.join("token"), format!("{TOKEN}\n")).unwrap();
    fs::write(
        root.join(".frog/model-server/config.json"),
        json!({"token_file": root.join("token"), "workspace": "ws one"}).to_string(),
    )
    .unwrap();
    let (url, log) = serve_tcp(body.clone());
    let source = format!("frog:{url}");
    let frog_root = root.to_str().unwrap();
    let (code, report, raw) = rbq_api(
        &root,
        &[],
        &[
            "list",
            "--source",
            &source,
            "--frog-root",
            frog_root,
            "--max-depth",
            "1",
        ],
    );
    assert_eq!(code, 0, "{raw}");
    // Every clone shares the origin; Frog's projection prefers the same name.
    assert_eq!(report["repos"][0]["repo_key"], key.as_str());
    assert_eq!(
        report["repos"][0]["path"],
        root.join("e-good").to_str().unwrap()
    );
    assert!(report["repos"][1]["path"].is_null());
    let head = log.lock().unwrap()[0].clone();
    assert!(
        head.starts_with("GET /v1/workspaces/ws%20one/repositories?limit=200 "),
        "{head}"
    );
    assert!(!root.join("calls").exists());
    // A dir: source supplies paths by identity when no --frog-root is given.
    let dir = format!("dir:{}", root.join("e-good").display());
    let (code, report, raw) = rbq_api(
        &root,
        &[],
        &[
            "pull",
            "e-good",
            "--source",
            &source,
            "--source",
            &dir,
            "--max-depth",
            "0",
        ],
    );
    assert_eq!(code, 0, "{raw}");
    assert_eq!(report["repos"][0]["status"], "updated");
    assert_eq!(report["repos"][0]["sources"], json!([source, dir]));
    // frog:api follows FROG_MODEL_URL; a wrong token is a failed source.
    let (code, _, raw) = rbq_api(
        &root,
        &[
            ("FROG_MODEL_URL", &url),
            ("FROG_MODEL_TOKEN", &"x".repeat(40)),
        ],
        &["list", "--source", "frog:api"],
    );
    assert_eq!(code, 1, "{raw}");
    // localhost may resolve to ::1 first; the server listens on 127.0.0.1.
    let localhost = url.replace("127.0.0.1", "localhost");
    let (code, _, raw) = rbq_api(
        &root,
        &[("FROG_MODEL_URL", &localhost)],
        &[
            "list",
            "--source",
            "frog:api",
            "--frog-root",
            frog_root,
            "--max-depth",
            "1",
        ],
    );
    assert_eq!(code, 0, "{raw}");
    // Plain HTTP leaves loopback only as an error, before any request.
    let (code, _, _) = rbq_api(
        &root,
        &[],
        &["list", "--source", "frog:http://frog.example.invalid"],
    );
    assert_eq!(code, 1);
    // IPC: the same API over a Unix socket.
    let socket = root.join("frog.sock");
    let log = serve_unix(&socket, body);
    let source = format!("frog:unix:{}", socket.display());
    let (code, report, raw) = rbq_api(
        &root,
        &[],
        &[
            "list",
            "--source",
            &source,
            "--frog-root",
            frog_root,
            "--max-depth",
            "1",
        ],
    );
    assert_eq!(code, 0, "{raw}");
    assert_eq!(
        report["repos"][0]["path"],
        root.join("e-good").to_str().unwrap()
    );
    assert_eq!(log.lock().unwrap().len(), 1);
}

#[test]
fn summarizes_github_branches_against_the_local_checkout() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // A bare repository stands in for github.com/fleet/demo via --github-url.
    let upstream = root.join("hub/fleet/demo.git");
    fs::create_dir_all(&upstream).unwrap();
    git(&upstream, &["init", "-q", "--bare", "-b", "main"]);
    let work = root.join("src/demo");
    fs::create_dir_all(&work).unwrap();
    git(&work, &["init", "-q", "-b", "main"]);
    fs::write(work.join("a"), "a").unwrap();
    git(&work, &["add", "a"]);
    git(&work, &["commit", "-q", "-m", "first"]);
    git(
        &work,
        &[
            "push",
            "-q",
            upstream.to_str().unwrap(),
            "main",
            "main:only-upstream",
        ],
    );
    git(
        &work,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/fleet/demo.git",
        ],
    );
    fs::write(work.join("b"), "b").unwrap();
    git(&work, &["add", "b"]);
    git(&work, &["commit", "-q", "-m", "second, not pushed"]);
    git(&work, &["branch", "local-work"]);

    let hub = format!("file://{}", root.join("hub").display());
    let src = format!("dir:{}", root.join("src").display());
    let (code, report) = rbq_raw(
        root,
        &[
            "--source",
            &src,
            "upstream",
            "--no-forge",
            "--github-url",
            &hub,
            "--github-credential-helper",
            "",
            "--commits",
            "2",
        ],
    );
    assert_eq!(
        code, 2,
        "local commits ahead of GitHub need attention: {report}"
    );
    assert_eq!(report["schema"], "rbq.repos-upstream.v1");
    let repo = &report["repos"][0];
    assert_eq!(repo["status"], "ok");
    assert_eq!(repo["default_branch"], "main");
    let branch = |name: &str| {
        repo["branches"]
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["name"] == name)
            .unwrap()
            .clone()
    };
    assert_eq!(branch("main")["local_ahead"], 1);
    assert_eq!(branch("main")["local_behind"], 0);
    assert_eq!(branch("local-work")["state"], "local-only");
    assert!(branch("only-upstream")["local"].is_null());
    assert_eq!(repo["recent"][0]["subject"], "first");
    assert!(
        repo["forge"].is_null(),
        "--no-forge must not contact a forge"
    );
}
