# Rebeqah Android debugging

## Without ADB (including Chromebook)

Open the Dash pairing section, then Android support diagnostics. Run the offline storage check. It uses synthetic bytes in app-private storage and exercises the same publication/read helper used for pending pairings and credentials; it does not read or alter an existing credential. It also reports whether the credential store opened, architecture, build version and reported hardware-backed Keystore status (null = unknown). This is not a full Keystore encryption test.

Reproduce the pairing failure. Copy the local diagnostic report and review before sharing. The last 32 categorized events are kept only in memory until the app closes or you clear them. The report contains UTC timestamps but no free-text errors, pairing IDs, nonces, account IDs, device labels, filesystem paths or content. The support report button transmits only a single categorized event, version and architecture to the fixed Dash endpoint, after confirmation with an operator-issued support code. It does not transmit the local report. No automatic retries.

## Native developer diagnostics

On Android with an authorized ADB connection, use the commands below from a host with Android platform tools. ChromeOS availability depends on the device and policy; use the in-app check when ADB is unavailable. Do not enable ChromeOS Developer Mode merely for diagnostics.

```sh
adb devices
adb shell pm path com.tabenius.rebeqah
adb shell pidof com.tabenius.rebeqah
# substitute the actual process ID:
adb logcat --pid=PID -v threadtime
```

Reproduce the failure and stop logcat with Ctrl+C. Inspect locally; raw logs can contain sensitive system or application details, so do not upload them wholesale. A debug-suffix build uses com.tabenius.rebeqah.debug and does not replace the signed production app. Never weaken the Android sandbox, disable SELinux, erase app data or replace the release signing key to fix pairing. Do not enable production WebView remote debugging. A developer build with native log capture and WebView inspection is a separate follow-up.

## Acceptance

Test the signed candidate upgrade on x86_64 ChromeOS/ARC and ARM Android, keeping existing data. Verify the synthetic roundtrip, create pending pairing, restart app, resume, approve with passkey, collect once, check repository, revoke. Also exercise network interruption, storage failure, and diagnostic endpoint refusal. No production telemetry activation without the Dash ingress limits and WAF qualification.
