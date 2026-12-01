#![cfg(feature = "storage-object-store")]

use rebsync_core::{Config, FsObjectStorage, status};

#[test]
fn status_read_does_not_create_private_state() -> anyhow::Result<()> {
    let home = tempfile::tempdir()?;
    let mut config = Config::defaults(home.path().to_path_buf());
    config.storage.root = home.path().join("objects");
    let storage = FsObjectStorage::open(&config.storage.root)?;

    let value = status::collect(&config, &storage, 2)?;

    assert_eq!(value["schema"], "rbq.status.v1");
    assert_eq!(value["overall"]["state"], "disabled");
    assert!(!home.path().join(".rebeqah").exists());
    assert!(
        value["layers"]
            .as_array()
            .is_some_and(|layers| !layers.is_empty())
    );
    Ok(())
}

#[test]
fn a_clone_in_step_with_its_upstream_reports_ahead_and_behind() -> anyhow::Result<()> {
    use std::process::Command;
    let home = tempfile::tempdir()?;
    let git = |dir: &std::path::Path, args: &[&str]| {
        let status = Command::new("git")
            .current_dir(dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
            .args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HOME", home.path())
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?}");
    };
    let origin = home.path().join("origin.git");
    let work = home.path().join("src/work");
    std::fs::create_dir_all(&work)?;
    git(
        home.path(),
        &[
            "init",
            "-q",
            "--bare",
            "-b",
            "main",
            origin.to_str().unwrap(),
        ],
    );
    git(&work, &["init", "-q", "-b", "main"]);
    git(&work, &["commit", "-q", "--allow-empty", "-m", "one"]);
    git(
        &work,
        &["remote", "add", "origin", origin.to_str().unwrap()],
    );
    git(&work, &["push", "-q", "-u", "origin", "main"]);

    let mut config = Config::defaults(home.path().to_path_buf());
    config.scan.roots = vec![home.path().join("src")];
    config.storage.root = home.path().join("objects");
    let storage = FsObjectStorage::open(&config.storage.root)?;
    let value = status::collect(&config, &storage, 0)?;
    let repo = &value["repositories"][0];
    // Before: the range was built as `HEAD...@origin/main`, which git rejects,
    // so every repository read "unknown".
    assert_eq!(repo["state"], "synced", "{repo}");
    assert_eq!(
        (repo["ahead"].as_u64(), repo["behind"].as_u64()),
        (Some(0), Some(0))
    );
    Ok(())
}

#[test]
fn preservation_export_has_only_layer_accounting_and_does_not_create_state() -> anyhow::Result<()> {
    let home = tempfile::tempdir()?;
    let mut config = Config::defaults(home.path().to_path_buf());
    config.storage.root = home.path().join("objects");
    config.scan.roots = vec![home.path().join("private-repository")];
    config.mneme.enabled = true;
    std::fs::create_dir(&config.storage.root)?;
    let storage = FsObjectStorage::open_read_only(&config.storage.root)?;
    let value = status::collect_preservation(&config, &storage)?;
    assert_eq!(value["schema"], "rbq.preservation-observation.v1");
    assert_eq!(value.as_object().unwrap().len(), 3);
    let layers = value["layers"].as_array().unwrap();
    assert_eq!(layers.len(), rebsync_core::layer::LAYERS.len());
    for row in layers {
        assert_eq!(row.as_object().unwrap().len(), 4);
        assert!(row["mirror_configured"].is_boolean());
    }
    let mneme = layers.iter().find(|row| row["layer"] == "mneme").unwrap();
    assert_eq!(mneme["state"], "empty");
    assert_eq!(mneme["stats"]["snapshots"], 0);
    assert!(!value.to_string().contains("private-repository"));
    assert!(!value.to_string().contains(home.path().to_str().unwrap()));
    assert!(!home.path().join(".rebeqah").exists());
    assert_eq!(std::fs::read_dir(&config.storage.root)?.count(), 0);
    Ok(())
}

#[cfg(unix)]
#[test]
fn preservation_publication_is_private_and_refuses_unsafe_targets() -> anyhow::Result<()> {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let home = tempfile::tempdir()?;
    let mut config = Config::defaults(home.path().to_path_buf());
    config.storage.root = home.path().join("objects");
    std::fs::create_dir(&config.storage.root)?;
    let storage = FsObjectStorage::open_read_only(&config.storage.root)?;
    let directory = home.path().join("rbq-preservation");
    assert!(status::publish_preservation(&config, &storage, &directory).is_err());
    assert!(!directory.exists());
    std::fs::create_dir(&directory)?;
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755))?;
    assert!(status::publish_preservation(&config, &storage, &directory).is_err());
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))?;
    let target = directory.join("preservation.json");
    let outside = home.path().join("outside");
    std::fs::write(&outside, b"private")?;
    symlink(&outside, &target)?;
    assert!(status::publish_preservation(&config, &storage, &directory).is_err());
    assert_eq!(std::fs::read(&outside)?, b"private");
    std::fs::remove_file(&target)?;
    std::fs::write(&target, b"old report")?;
    let report = status::publish_preservation(&config, &storage, &directory)?;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&std::fs::read(&target)?)?,
        report
    );
    assert_eq!(std::fs::metadata(&target)?.permissions().mode() & 0o077, 0);
    assert_eq!(std::fs::read_dir(&directory)?.count(), 1);
    let lock = std::fs::File::open(&directory)?;
    lock.try_lock()?;
    assert!(status::publish_preservation(&config, &storage, &directory).is_err());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&std::fs::read(&target)?)?,
        report
    );
    Ok(())
}

#[test]
fn operator_view_is_distinct_from_private_status() -> anyhow::Result<()> {
    let home = tempfile::tempdir()?;
    let mut config = Config::defaults(home.path().to_path_buf());
    config.storage.root = home.path().join("objects");
    let storage = FsObjectStorage::open(&config.storage.root)?;
    let value = status::collect_operator_view(&config, &storage)?;
    assert_eq!(value["schema"], "rbq.preservation-status.v1");
    assert_eq!(value["coverage"]["total_layers"], 6);
    assert_eq!(value["restore_verification"], "not-assessed");
    assert!(value.get("repositories").is_none());
    assert!(value.get("rbq_home").is_none());
    assert!(value.get("storage_root").is_none());
    assert!(!value.to_string().contains(home.path().to_str().unwrap()));
    assert!(!home.path().join(".rebeqah").exists());
    Ok(())
}
