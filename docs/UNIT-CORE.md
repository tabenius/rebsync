# Optional unit-core dependency

`rebsync-core/unit-core` reexports the portable control-plane types; it builds
for wasm. `rbq-native/unit-core` adds the native SQLite inbox and OS machine
identity (`Inbox`, `InboxError`, `InboxChange`, `OsMachineId`). It does not enable discovery, enrollment, command execution or storage
migration. The feature remains disabled by default.

The canonical source is `https://github.com/tabenius/ragbaz-unit-core.git`,
revision `84857388b4a25d5455a43e156c5e689f3bdcfa58`, version 0.1.0,
licensed MIT OR Apache-2.0. Core depends on it with `default-features = false`
(portable); `rbq-native` enables its `native` and `inbox` features. Cargo fetches this immutable revision; a sibling
development checkout is not required. Initial resolution needs access to the
repository (or a populated Cargo cache). Offline builds require dependencies
to have been fetched beforehand.

The dependency is platform-independent, matching its public module's feature
gate. Its bundled SQLite inbox does not require a system SQLite installation.
Linux CI tests the default workspace and enabled feature separately; Windows CI
checks the enabled portable core without CLI default features.

For a pin update, inspect the upstream API and license, change the full `rev`,
and let Cargo update the root and affected nested lockfiles. Verify:

```sh
cargo metadata --locked --format-version 1 > /dev/null
cargo fmt --all --check
cargo test --workspace --locked
cargo test -p rebsync-core --features unit-core --locked
cargo test -p rbq-native --features unit-core --locked
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
```

Dash's real rbq integration and Rebekah's Nix packaging are separate downstream
acceptance gates. Nix consumers of Git Cargo dependencies may need to update
their fixed-output dependency hashes when adopting this revision.
