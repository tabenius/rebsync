# Vendored xterm.js

Served by `rbq term serve` from the binary itself; no CDN at runtime.

| File | Package | npm tarball SHA-256 |
| --- | --- | --- |
| `xterm.js`, `xterm.css` | `@xterm/xterm@5.5.0` (MIT, `LICENSE.xterm`) | `bd954fa721872170188cc5d7e83e88db3c83c9a18a4e8d24c2783d26491f59d2` |
| `addon-fit.js` | `@xterm/addon-fit@0.10.0` (MIT, `LICENSE.addon-fit`) | `917ac44972453d5eed52edc1e50260c76398ce48cf2290c2e60671102bba0b33` |

Update by `npm pack` of the exact versions, checking the tarball digests,
and copying `lib/xterm.js`, `css/xterm.css` and `lib/addon-fit.js` unchanged.

`languages.js` (GPL-3.0-or-later) is the list of languages shared by all RAGBAZ
interfaces, from tabenius/ragbaz-common `src/languages.js` at the commit in
`apps/rebsync-app/dist/languages/PIN.json`. It is the same file as the app's;
`apps/rebsync-app/languages.test.mjs` checks both. Never edit it by hand.
