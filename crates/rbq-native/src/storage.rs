//! Native object storage. The portable types, the trait and the in-memory
//! store live in `rebsync_core::storage`; this adds the filesystem store.
pub use rebsync_core::storage::*;
#[cfg(feature = "storage-object-store")]
use std::ops::Range;

#[cfg(feature = "storage-object-store")]
mod object_store_fs {
    use super::*;

    fn meta_for_input(key: &ObjectKey, size: usize, etag: Option<String>) -> ObjectMeta {
        ObjectMeta {
            key: key.as_str().to_owned(),
            size: size as u64,
            last_modified: None,
            etag,
        }
    }
    use futures::TryStreamExt;
    use object_store::{
        ObjectStore, ObjectStoreExt, PutMode, PutOptions, local::LocalFileSystem,
        path::Path as StorePath,
    };
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    /// Filesystem adapter using `object_store::local::LocalFileSystem`.
    pub struct FsObjectStorage {
        root: PathBuf,
        store: Arc<dyn ObjectStore>,
        runtime: tokio::runtime::Runtime,
        hard_links: bool,
        owner_only: bool,
    }

    /// Hard links back object_store's create-if-absent. Probe once per open
    /// instead of failing every write on filesystems that lack them.
    fn probe_hard_links(root: &Path) -> bool {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let source = root.join(format!(".rbq-link-probe-{}-{nonce}", std::process::id()));
        let link = root.join(format!(
            ".rbq-link-probe-{}-{nonce}.link",
            std::process::id()
        ));
        let supported =
            std::fs::write(&source, b"probe").is_ok() && std::fs::hard_link(&source, &link).is_ok();
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&source);
        supported
    }

    impl FsObjectStorage {
        /// Open or create a dedicated object root. The root is created with
        /// owner-only permissions when this adapter creates it.
        pub fn open(root: impl AsRef<Path>) -> Result<Self, StorageError> {
            let requested = root.as_ref();
            if requested.as_os_str().is_empty() {
                return Err(StorageError::InvalidKey("storage root is empty".into()));
            }
            let created = !requested.exists();
            std::fs::create_dir_all(requested).map_err(|error| {
                StorageError::Unavailable(format!(
                    "create storage root {}: {error}",
                    requested.display()
                ))
            })?;
            #[cfg(unix)]
            let owner_only = {
                use std::os::unix::fs::PermissionsExt;
                if created {
                    // FAT/exFAT and Android shared storage refuse or ignore
                    // chmod; record that instead of refusing removable media.
                    let _ =
                        std::fs::set_permissions(requested, std::fs::Permissions::from_mode(0o700));
                }
                std::fs::metadata(requested)
                    .map(|meta| crate::wire::is_owner_only(&meta))
                    .unwrap_or(false)
            };
            #[cfg(not(unix))]
            let owner_only = false;
            let canonical = std::fs::canonicalize(requested).map_err(|error| {
                StorageError::Unavailable(format!(
                    "resolve storage root {}: {error}",
                    requested.display()
                ))
            })?;
            let store = LocalFileSystem::new_with_prefix(&canonical)
                .map_err(map_object_store_error)?
                .with_fsync(true);
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .map_err(|error| {
                    StorageError::Unavailable(format!("create storage runtime: {error}"))
                })?;
            let hard_links = probe_hard_links(&canonical);
            Ok(Self {
                root: canonical,
                store: Arc::new(store),
                runtime,
                hard_links,
                owner_only,
            })
        }

        /// Open an existing root for reading only: never creates or chmods the
        /// root and skips the hard-link write probe, so inspecting a store
        /// (for example a drive during a dry run) changes nothing on disk.
        /// Writes through this handle are not create-if-absent atomic.
        pub fn open_read_only(root: impl AsRef<Path>) -> Result<Self, StorageError> {
            let requested = root.as_ref();
            let canonical = std::fs::canonicalize(requested).map_err(|error| {
                StorageError::Unavailable(format!(
                    "resolve storage root {}: {error}",
                    requested.display()
                ))
            })?;
            if !canonical.is_dir() {
                return Err(StorageError::Unavailable(format!(
                    "storage root {} is not a directory",
                    requested.display()
                )));
            }
            let owner_only = std::fs::metadata(&canonical)
                .map(|meta| crate::wire::is_owner_only(&meta))
                .unwrap_or(false);
            let store =
                LocalFileSystem::new_with_prefix(&canonical).map_err(map_object_store_error)?;
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .map_err(|error| {
                    StorageError::Unavailable(format!("create storage runtime: {error}"))
                })?;
            Ok(Self {
                root: canonical,
                store: Arc::new(store),
                runtime,
                hard_links: false,
                owner_only,
            })
        }

        /// Test hook: behave as on a filesystem without hard links.
        #[doc(hidden)]
        pub fn without_hard_links(mut self) -> Self {
            self.hard_links = false;
            self
        }

        pub fn root(&self) -> &Path {
            &self.root
        }

        fn path(key: &ObjectKey) -> Result<StorePath, StorageError> {
            StorePath::parse(key.as_str())
                .map_err(|error| StorageError::InvalidKey(format!("{}: {error}", key.as_str())))
        }

        fn guard(&self, key: &str) -> Result<(), StorageError> {
            ensure_no_symlink_components(&self.root, key)
        }

        fn block_on<F, T>(&self, future: F) -> Result<T, StorageError>
        where
            F: std::future::Future<Output = Result<T, object_store::Error>>,
        {
            self.runtime
                .block_on(future)
                .map_err(map_object_store_error)
        }
    }

    impl ObjectStorage for FsObjectStorage {
        fn capabilities(&self) -> StorageCapabilities {
            StorageCapabilities {
                atomic_create_if_absent: self.hard_links,
                owner_only_permissions: self.owner_only,
                durable_publication: true,
                range_reads: true,
                raw_prefix_listing: true,
                max_key_bytes: MAX_KEY_BYTES,
            }
        }

        fn put(&self, key: &ObjectKey, data: &[u8]) -> Result<ObjectMeta, StorageError> {
            self.guard(key.as_str())?;
            let path = Self::path(key)?;
            let result = self.block_on(self.store.put(&path, data.to_vec().into()))?;
            Ok(meta_for_input(key, data.len(), result.e_tag))
        }

        /// What object_store does for `PutMode::Create`, from a file: copy
        /// into a `#`-named temporary next to the object (object_store skips
        /// such names when listing), fsync, then hard-link into place, which
        /// fails if the object exists. Without hard links: check, then rename
        /// (single writer, as for `put_if_absent`). Memory stays flat however
        /// large the object.
        fn put_if_absent_file(
            &self,
            key: &ObjectKey,
            file: &Path,
        ) -> Result<PutOutcome, StorageError> {
            let io = |what: &str, error: std::io::Error| {
                StorageError::Backend(format!("{what} {}: {error}", key.as_str()))
            };
            self.guard(key.as_str())?;
            Self::path(key)?;
            let target = self.root.join(key.as_str());
            let parent = target
                .parent()
                .ok_or_else(|| StorageError::InvalidKey(key.as_str().into()))?;
            std::fs::create_dir_all(parent).map_err(|e| io("create directory for", e))?;
            self.guard(key.as_str())?;
            let name = target
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(|| StorageError::InvalidKey(key.as_str().into()))?;
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default();
            let temporary =
                parent.join(format!("{name}#rbq-upload-{}-{nonce}", std::process::id()));
            let result = (|| {
                let size = std::fs::copy(file, &temporary).map_err(|e| io("stage", e))?;
                std::fs::File::open(&temporary)
                    .and_then(|staged| staged.sync_all())
                    .map_err(|e| io("sync", e))?;
                let created = meta_for_input(key, size as usize, None);
                let outcome = if self.hard_links {
                    match std::fs::hard_link(&temporary, &target) {
                        Ok(()) => PutOutcome::Created(created),
                        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                            PutOutcome::AlreadyExists(self.head(key)?)
                        }
                        Err(error) => return Err(io("publish", error)),
                    }
                } else {
                    match self.head(key) {
                        Ok(meta) => PutOutcome::AlreadyExists(meta),
                        Err(StorageError::NotFound(_)) => {
                            std::fs::rename(&temporary, &target).map_err(|e| io("publish", e))?;
                            PutOutcome::Created(created)
                        }
                        Err(error) => return Err(error),
                    }
                };
                #[cfg(unix)]
                if let Ok(directory) = std::fs::File::open(parent) {
                    let _ = directory.sync_all();
                }
                Ok(outcome)
            })();
            let _ = std::fs::remove_file(&temporary);
            result
        }

        fn put_if_absent(&self, key: &ObjectKey, data: &[u8]) -> Result<PutOutcome, StorageError> {
            self.guard(key.as_str())?;
            let path = Self::path(key)?;
            if !self.hard_links {
                // Check-then-rename: atomic publication (staged rename) but
                // not atomic against a concurrent creator. Single writer only.
                return match self.head(key) {
                    Ok(meta) => Ok(PutOutcome::AlreadyExists(meta)),
                    Err(StorageError::NotFound(_)) => Ok(PutOutcome::Created(self.put(key, data)?)),
                    Err(error) => Err(error),
                };
            }
            let options = PutOptions {
                mode: PutMode::Create,
                ..Default::default()
            };
            match self.block_on(self.store.put_opts(&path, data.to_vec().into(), options)) {
                Ok(result) => Ok(PutOutcome::Created(meta_for_input(
                    key,
                    data.len(),
                    result.e_tag,
                ))),
                Err(StorageError::AlreadyExists(_)) => {
                    Ok(PutOutcome::AlreadyExists(self.head(key)?))
                }
                Err(error) => Err(error),
            }
        }

        fn get(&self, key: &ObjectKey) -> Result<Vec<u8>, StorageError> {
            self.guard(key.as_str())?;
            let path = Self::path(key)?;
            let bytes = self.block_on(async {
                let result = self.store.get(&path).await?;
                result.bytes().await
            })?;
            Ok(bytes.to_vec())
        }

        fn get_range(&self, key: &ObjectKey, range: Range<u64>) -> Result<Vec<u8>, StorageError> {
            self.guard(key.as_str())?;
            if range.start >= range.end {
                return Err(StorageError::InvalidKey(format!(
                    "empty or inverted range {}..{}",
                    range.start, range.end
                )));
            }
            let path = Self::path(key)?;
            let bytes = self
                .runtime
                .block_on(self.store.get_range(&path, range))
                .map_err(map_object_store_error)?;
            Ok(bytes.to_vec())
        }

        fn head(&self, key: &ObjectKey) -> Result<ObjectMeta, StorageError> {
            self.guard(key.as_str())?;
            let path = Self::path(key)?;
            let meta = self.block_on(self.store.head(&path))?;
            Ok(ObjectMeta {
                key: key.as_str().to_owned(),
                size: meta.size,
                last_modified: Some(meta.last_modified),
                etag: meta.e_tag,
            })
        }

        fn list_prefix(&self, prefix: &str, limit: usize) -> Result<Vec<ObjectMeta>, StorageError> {
            validate_prefix(prefix)?;
            self.guard(prefix.trim_end_matches('/'))?;
            let ancestor = prefix
                .trim_end_matches('/')
                .rsplit_once('/')
                .map(|(parent, _)| parent.to_owned())
                .unwrap_or_default();
            let base =
                if ancestor.is_empty() {
                    None
                } else {
                    Some(StorePath::parse(&ancestor).map_err(|error| {
                        StorageError::InvalidKey(format!("{ancestor}: {error}"))
                    })?)
                };
            let mut found = self.runtime.block_on(async {
                let mut stream = self.store.list(base.as_ref());
                let mut found = Vec::new();
                while let Some(meta) = stream.try_next().await.map_err(map_object_store_error)? {
                    if meta.location.as_ref().starts_with(prefix) {
                        found.push(ObjectMeta {
                            key: meta.location.to_string(),
                            size: meta.size,
                            last_modified: Some(meta.last_modified),
                            etag: meta.e_tag,
                        });
                    }
                }
                Ok::<_, StorageError>(found)
            })?;
            found.sort_by(|left, right| left.key.cmp(&right.key));
            if limit > 0 {
                found.truncate(limit);
            }
            Ok(found)
        }

        fn object_totals(&self) -> Result<(u64, u64), StorageError> {
            self.guard("")?;
            self.runtime.block_on(async {
                let mut stream = self.store.list(None);
                let mut count = 0;
                let mut bytes = 0;
                while let Some(meta) = stream.try_next().await.map_err(map_object_store_error)? {
                    count += 1;
                    bytes += meta.size;
                }
                Ok((count, bytes))
            })
        }

        fn delete(&self, key: &ObjectKey) -> Result<(), StorageError> {
            self.guard(key.as_str())?;
            let path = Self::path(key)?;
            self.block_on(self.store.delete(&path))
        }
    }

    fn map_object_store_error(error: object_store::Error) -> StorageError {
        match error {
            object_store::Error::NotFound { path, .. } => StorageError::NotFound(path),
            object_store::Error::AlreadyExists { path, .. } => StorageError::AlreadyExists(path),
            object_store::Error::Precondition { path, .. } => StorageError::AlreadyExists(path),
            object_store::Error::NotSupported { source } => {
                StorageError::Unsupported(source.to_string())
            }
            object_store::Error::NotImplemented { operation, .. } => {
                StorageError::Unsupported(format!("{operation} is not implemented"))
            }
            other => StorageError::Backend(other.to_string()),
        }
    }

    /// Reject a symlink at any key component, including the leaf, so a hostile
    /// or accidental link cannot redirect storage outside the dedicated root.
    /// The leaf matters: `get`, `put` and `head` all follow it, and a link
    /// would otherwise read or write outside the root.
    fn ensure_no_symlink_components(root: &Path, key: &str) -> Result<(), StorageError> {
        let segments: Vec<&str> = key
            .split('/')
            .filter(|segment| !segment.is_empty())
            .collect();
        let mut current = root.to_path_buf();
        for segment in segments {
            current.push(segment);
            match std::fs::symlink_metadata(&current) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(StorageError::PermissionDenied(format!(
                        "refusing symlinked path component {}",
                        current.display()
                    )));
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
                Err(error) => {
                    return Err(StorageError::Unavailable(format!(
                        "inspect {}: {error}",
                        current.display()
                    )));
                }
            }
        }
        Ok(())
    }
}

#[cfg(feature = "storage-object-store")]
pub use object_store_fs::FsObjectStorage;

#[cfg(all(test, feature = "storage-object-store"))]
mod tests {
    use super::*;

    fn adapter() -> (tempfile::TempDir, FsObjectStorage) {
        let directory = tempfile::tempdir().unwrap();
        let storage = FsObjectStorage::open(directory.path().join("objects")).unwrap();
        (directory, storage)
    }

    #[test]
    fn rejects_unsafe_keys_and_prefixes() {
        for key in [
            "",
            "/absolute",
            "trailing/",
            "empty//segment",
            ".",
            "..",
            "a/../b",
            "a/./b",
            "back\\slash",
            "spaces here",
            "control\u{7}",
        ] {
            assert!(ObjectKey::parse(key).is_err(), "accepted key {key:?}");
        }
        for key in ["a", "a/b", ".hidden", "a-b_c.d/e"] {
            assert!(ObjectKey::parse(key).is_ok(), "rejected key {key:?}");
        }
        for prefix in ["..", "/absolute", "a//b", "a/../b"] {
            assert!(
                validate_prefix(prefix).is_err(),
                "accepted prefix {prefix:?}"
            );
        }
        for prefix in ["", "data/it", "data/"] {
            assert!(
                validate_prefix(prefix).is_ok(),
                "rejected prefix {prefix:?}"
            );
        }
    }

    #[test]
    fn round_trip_range_and_delete() {
        let (_directory, storage) = adapter();
        let key = ObjectKey::parse("data/item").unwrap();
        assert_eq!(storage.put(&key, b"abcdefghij").unwrap().size, 10);
        assert_eq!(storage.get(&key).unwrap(), b"abcdefghij");
        assert_eq!(storage.get_range(&key, 2..5).unwrap(), b"cde");
        assert_eq!(storage.head(&key).unwrap().size, 10);
        storage.delete(&key).unwrap();
        assert!(matches!(storage.get(&key), Err(StorageError::NotFound(_))));
        assert!(matches!(storage.head(&key), Err(StorageError::NotFound(_))));
        assert!(matches!(
            storage.get_range(&key, 2..2),
            Err(StorageError::InvalidKey(_))
        ));
    }

    #[test]
    fn listing_uses_raw_string_prefixes() {
        let (_directory, storage) = adapter();
        for key in ["data/item", "data/item-extra", "data/other", "data2/item"] {
            storage.put(&ObjectKey::parse(key).unwrap(), b"x").unwrap();
        }
        let keys = |prefix: &str, limit: usize| {
            storage
                .list_prefix(prefix, limit)
                .unwrap()
                .into_iter()
                .map(|meta| meta.key)
                .collect::<Vec<_>>()
        };
        assert_eq!(keys("data/item", 0), vec!["data/item", "data/item-extra"]);
        assert_eq!(
            keys("data/", 0),
            vec!["data/item", "data/item-extra", "data/other"]
        );
        assert_eq!(keys("", 0).len(), 4);
        assert_eq!(keys("data/", 1).len(), 1);
    }

    #[test]
    fn create_if_absent_does_not_replace_existing_data() {
        let (_directory, storage) = adapter();
        let key = ObjectKey::parse("claims/lease").unwrap();
        assert!(matches!(
            storage.put_if_absent(&key, b"first"),
            Ok(PutOutcome::Created(_))
        ));
        assert!(matches!(
            storage.put_if_absent(&key, b"second"),
            Ok(PutOutcome::AlreadyExists(meta)) if meta.size == 5
        ));
        assert_eq!(storage.get(&key).unwrap(), b"first");
    }

    #[test]
    fn create_if_absent_without_hard_links_still_never_replaces() {
        let directory = tempfile::tempdir().unwrap();
        let storage = FsObjectStorage::open(directory.path().join("objects"))
            .unwrap()
            .without_hard_links();
        assert!(!storage.capabilities().atomic_create_if_absent);
        let key = ObjectKey::parse("claims/lease").unwrap();
        assert!(matches!(
            storage.put_if_absent(&key, b"first"),
            Ok(PutOutcome::Created(_))
        ));
        assert!(matches!(
            storage.put_if_absent(&key, b"second"),
            Ok(PutOutcome::AlreadyExists(meta)) if meta.size == 5
        ));
        assert_eq!(storage.get(&key).unwrap(), b"first");
        // No probe files are left in the root.
        assert!(storage.list_prefix("", 0).unwrap().len() == 1);
    }

    #[test]
    fn object_totals_include_nested_and_empty_objects() {
        let (_directory, storage) = adapter();
        assert_eq!(storage.object_totals().unwrap(), (0, 0));
        for (key, bytes) in [("root", &b"abc"[..]), ("nested/empty", &b""[..])] {
            storage.put(&ObjectKey::parse(key).unwrap(), bytes).unwrap();
        }
        assert_eq!(storage.object_totals().unwrap(), (2, 3));
    }

    #[test]
    fn normal_filesystems_report_atomic_create_and_owner_only() {
        let (_directory, storage) = adapter();
        let capabilities = storage.capabilities();
        assert!(capabilities.atomic_create_if_absent);
        #[cfg(unix)]
        assert!(capabilities.owner_only_permissions);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinked_ancestors() {
        let directory = tempfile::tempdir().unwrap();
        let outside = directory.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        let storage = FsObjectStorage::open(directory.path().join("objects")).unwrap();
        std::os::unix::fs::symlink(&outside, directory.path().join("objects/escape")).unwrap();
        let key = ObjectKey::parse("escape/secret").unwrap();
        assert!(matches!(
            storage.put(&key, b"x"),
            Err(StorageError::PermissionDenied(_))
        ));
        assert!(!outside.join("secret").exists());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinked_leaf() {
        let directory = tempfile::tempdir().unwrap();
        let outside = directory.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        let secret = outside.join("secret");
        std::fs::write(&secret, b"outside").unwrap();
        let storage = FsObjectStorage::open(directory.path().join("objects")).unwrap();
        std::os::unix::fs::symlink(&secret, storage.root().join("leaf")).unwrap();
        let key = ObjectKey::parse("leaf").unwrap();
        for result in [
            storage.put(&key, b"x").map(|_| ()),
            storage.put_if_absent(&key, b"x").map(|_| ()),
            storage.get(&key).map(|_| ()),
            storage.head(&key).map(|_| ()),
            storage.delete(&key),
        ] {
            assert!(
                matches!(result, Err(StorageError::PermissionDenied(_))),
                "followed symlinked leaf: {result:?}"
            );
        }
        assert_eq!(std::fs::read(&secret).unwrap(), b"outside");
    }
}
