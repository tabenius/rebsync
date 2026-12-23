//! RAGBAZ Rebeqah: the rbq companion for Android.
//!
//! Holds a rbq object store on the phone (internal storage, SD card or USB
//! drive), shares it with peers on trusted local networks, and shows what is
//! connected and how much space remains.

#[cfg(target_os = "android")]
mod android_keystore;
mod dash_link;
mod datastore;
mod peer;
mod quic_share;
mod volumes;

use datastore::{MoveStatus, Settings};
use peer::{Clients, Peer, SharedStorage};
use rbq_native::{FsObjectStorage, ObjectStorage};
use serde::Serialize;
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
    },
};
use tauri::{Manager, State};

struct App {
    internal: PathBuf,
    settings_path: PathBuf,
    settings: Arc<Mutex<Settings>>,
    storage: SharedStorage,
    peer: Mutex<Option<Peer>>,
    /// The encrypted QUIC share, running whenever sharing is on and it could
    /// start; `quic_error` says why not otherwise.
    quic: Mutex<Option<quic_share::QuicShare>>,
    quic_error: Mutex<Option<String>>,
    clients: Arc<Clients>,
    writes_paused: Arc<AtomicBool>,
    moving: Arc<Mutex<MoveStatus>>,
    /// This phone's link to Dash (passkey-approved credential), or why the
    /// app's private credential store is unusable.
    dash: Result<Arc<dash_link::DashLink>, String>,
}

fn open_storage(settings: &Settings) -> Result<Arc<dyn ObjectStorage>, String> {
    let root = settings.objects();
    // Pre-create so removable filesystems that refuse chmod are still usable.
    std::fs::create_dir_all(&root).map_err(|e| format!("create {}: {e}", root.display()))?;
    Ok(Arc::new(
        FsObjectStorage::open(&root).map_err(|e| e.to_string())?,
    ))
}

#[derive(Serialize)]
struct Connection {
    interface: String,
    kind: String,
    address: String,
    url: String,
    /// `rbq-peer/0` over HTTPS, pinned to the phone's key.
    pairing: String,
    /// Encrypted `rbq-peer/1` over QUIC, pinned to this phone's key. The QR
    /// code carries this one when it exists.
    quic_pairing: Option<String>,
    /// A curl command that checks the phone's key (`--pinnedpubkey`).
    curl: String,
    qr_svg: String,
}

/// What kind of network an interface address is on. Overlays come first,
/// classified by rbq's detector (interface names, and Tailscale's own IPv6
/// range; Android's VPN apps all appear as `tun0`).
fn interface_kind(name: &str, ip: std::net::IpAddr) -> &'static str {
    use rbq_native::overlay::{self, InterfaceAddress, OverlayKind};
    let classified = overlay::classify(&[InterfaceAddress {
        interface: name.to_owned(),
        address: ip,
    }]);
    match classified.first().map(|found| found.kind) {
        Some(OverlayKind::Tailscale) => return "Tailscale",
        Some(OverlayKind::Netbird) => return "NetBird",
        Some(OverlayKind::Unclassified) if name.starts_with("tun") || name.starts_with("wg") => {
            return "Overlay VPN";
        }
        _ => {}
    }
    match name {
        n if n.starts_with("wlan") => "Wi-Fi",
        n if n.starts_with("swlan") || n.starts_with("ap") || n.starts_with("softap") => "Hotspot",
        n if n.starts_with("rndis") || n.starts_with("usb") || n.starts_with("ncm") => {
            "USB tethering"
        }
        n if n.starts_with("eth") || n.starts_with("en") => "Ethernet",
        n if n.starts_with("bt-pan") || n.starts_with("bnep") => "Bluetooth tethering",
        n if n.starts_with("rmnet") || n.starts_with("ccmni") || n.starts_with("wwan") => {
            "Mobile data"
        }
        n if n.starts_with("tun") || n.starts_with("wg") => "VPN",
        _ => "Network",
    }
}

fn qr(text: &str) -> String {
    qrcode::QrCode::new(text.as_bytes())
        .map(|code| {
            code.render::<qrcode::render::svg::Color>()
                .min_dimensions(180, 180)
                .quiet_zone(true)
                .dark_color(qrcode::render::svg::Color("#0e1621"))
                .light_color(qrcode::render::svg::Color("#ffffff"))
                .build()
        })
        .unwrap_or_default()
}

/// Reachable addresses of this phone: (interface, kind, host as written in
/// a URL), best first: local networks and overlays before mobile data, IPv4
/// before IPv6.
fn hosts() -> Vec<(String, &'static str, String)> {
    let mut list: Vec<(String, &'static str, String)> = if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter(|i| !i.is_loopback())
        .filter_map(|i| {
            let ip = i.ip();
            let host = match ip {
                std::net::IpAddr::V4(v4) if !v4.is_link_local() => v4.to_string(),
                std::net::IpAddr::V6(v6)
                    if (v6.segments()[0] & 0xffc0) != 0xfe80 && !v6.is_unspecified() =>
                {
                    format!("[{v6}]")
                }
                _ => return None,
            };
            Some((i.name.clone(), interface_kind(&i.name, ip), host))
        })
        .collect();
    list.sort_by_key(|(_, kind, host)| {
        (
            match *kind {
                "Wi-Fi" => 0,
                // Overlays reach the phone from any network.
                "Tailscale" | "NetBird" | "Overlay VPN" => 1,
                "Hotspot" => 1,
                "USB tethering" => 2,
                "Ethernet" => 3,
                "Mobile data" => 9,
                _ => 5,
            },
            host.starts_with('['),
        )
    });
    list
}

fn connections(port: u16, token: &str, pin: &str, quic: Option<(u16, &str)>) -> Vec<Connection> {
    hosts()
        .into_iter()
        .map(|(interface, kind, host)| {
            let url = format!("https://{host}:{port}");
            let pairing = format!("rbq+{url}/v1?peer={pin}&token={token}");
            let quic_pairing = quic
                .map(|(quic_port, peer_id)| quic_share::pairing(&host, quic_port, peer_id, token));
            Connection {
                kind: kind.into(),
                interface,
                address: host,
                qr_svg: qr(quic_pairing.as_deref().unwrap_or(&pairing)),
                curl: format!(
                    "curl -k --pinnedpubkey '{}' -H 'Authorization: Bearer TOKEN' {url}/v1/status",
                    quic_share::curl_pin(pin)
                ),
                url,
                pairing,
                quic_pairing,
            }
        })
        .collect()
}

/// A one-time pairing invitation, one string and QR code per address.
#[derive(Serialize)]
struct Invitation {
    valid_minutes: u64,
    access: &'static str,
    connections: Vec<InvitationConnection>,
}

#[derive(Serialize)]
struct InvitationConnection {
    interface: String,
    kind: String,
    address: String,
    invitation: String,
    qr_svg: String,
}

const INVITATION_MINUTES: u64 = 10;

/// Create a one-time pairing secret (encrypted sharing must be running).
#[tauri::command]
fn pair_invite(app: State<'_, App>, read_only: bool) -> Result<Invitation, String> {
    let quic = app.quic.lock().map_err(|_| "share lock")?;
    let share = quic
        .as_ref()
        .ok_or("Turn sharing on first: pairing uses encrypted (QUIC) sharing")?;
    let hosts = hosts();
    // Tell the joining device every overlay path back to this phone, so it
    // still reaches it off the shared Wi-Fi (Tailscale/NetBird keep working
    // on mobile data). Wi-Fi and hotspot addresses change; they are not sent.
    let paths: Vec<String> = hosts
        .iter()
        .filter(|(_, kind, _)| matches!(*kind, "Tailscale" | "NetBird"))
        .map(|(_, _, host)| format!("quic://{host}:{}", share.port))
        .take(15)
        .collect();
    let secret = share
        .trust
        .invite_reachable(
            rbq_native::transport::Scopes {
                read: true,
                write: !read_only,
            },
            INVITATION_MINUTES * 60,
            Some("rebeqah".into()),
            paths,
        )
        .map_err(|e| format!("{e:#}"))?;
    Ok(Invitation {
        valid_minutes: INVITATION_MINUTES,
        access: if read_only { "read-only" } else { "read/write" },
        connections: hosts
            .into_iter()
            .map(|(interface, kind, host)| {
                let invitation = quic_share::invitation(&host, share.port, &share.peer_id, &secret);
                InvitationConnection {
                    interface,
                    kind: kind.into(),
                    address: host,
                    qr_svg: qr(&invitation),
                    invitation,
                }
            })
            .collect(),
    })
}

/// Devices this phone has paired with (signed records it holds).
#[tauri::command]
fn paired_devices(
    app: State<'_, App>,
) -> Result<Vec<rbq_native::transport::pairing::Paired>, String> {
    let quic = app.quic.lock().map_err(|_| "share lock")?;
    Ok(quic
        .as_ref()
        .map(|share| share.trust.list())
        .unwrap_or_default())
}

/// Revoke a pairing; the device needs a new invitation or the token.
#[tauri::command]
fn unpair(app: State<'_, App>, peer: String) -> Result<usize, String> {
    let quic = app.quic.lock().map_err(|_| "share lock")?;
    let share = quic.as_ref().ok_or("Turn sharing on first")?;
    share.trust.remove(&peer).map_err(|e| format!("{e:#}"))
}

/// Run blocking Dash work off the main thread.
async fn with_dash<T: Send + 'static>(
    app: State<'_, App>,
    work: impl FnOnce(&dash_link::DashLink) -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    let link = app.dash.clone()?;
    tauri::async_runtime::spawn_blocking(move || work(&link))
        .await
        .map_err(|e| format!("Dash task failed: {e}"))?
}

#[derive(Serialize)]
struct DashStatus {
    pending: Vec<rbq_native::dash_pairing::PendingSummary>,
    credentials: Vec<rbq_native::credentials::Descriptor>,
    /// How stored credentials are protected at rest, for the screen.
    protection: String,
}

fn protection(link: &dash_link::DashLink) -> String {
    match link.sealer_id() {
        #[cfg(target_os = "android")]
        Some(_) => match android_keystore::KeystoreSealer::hardware_backed() {
            Some(true) => "Encrypted with a key in this phone's secure hardware (Android Keystore).".into(),
            Some(false) => "Encrypted with a key in the Android Keystore (software; this phone reports no secure hardware).".into(),
            None => "Encrypted with a key in the Android Keystore.".into(),
        },
        #[cfg(not(target_os = "android"))]
        Some(id) => format!("Encrypted at rest ({id})."),
        None => "Kept in this app's private storage, not encrypted at rest by the app.".into(),
    }
}

/// Pairings in progress and stored Dash credentials (metadata only).
#[tauri::command]
async fn dash_status(app: State<'_, App>) -> Result<DashStatus, String> {
    with_dash(app, |link| {
        Ok(DashStatus {
            pending: link.pending(),
            credentials: link.credentials()?,
            protection: protection(link),
        })
    })
    .await
}

/// Exercise private file publication with synthetic bytes, not real secrets.
#[tauri::command]
async fn local_diagnostic_check(app: State<'_, App>) -> Result<serde_json::Value, String> {
    let dir = app.internal.join("diagnostic-probe");
    let store_available = app.dash.is_ok();
    tauri::async_runtime::spawn_blocking(move || {
        use rbq_native::credentials::files::{FileStore, create_private, read_private};
        let result = (|| {
            let store = FileStore::open(&dir)?;
            let mut random = [0_u8; 16];
            getrandom::fill(&mut random).map_err(|_| rbq_native::credentials::StoreError::Unavailable)?;
            let name: String = random.iter().map(|b| format!("{b:02x}")).collect();
            let path = store.dir().join(name);
            create_private(&path, b"synthetic-diagnostic")?;
            let result = read_private(&path);
            let cleanup = std::fs::remove_file(&path);
            if cleanup.is_err() {
                return Err(rbq_native::credentials::StoreError::Unavailable);
            }
            if result? != b"synthetic-diagnostic" {
                return Err(rbq_native::credentials::StoreError::Invalid);
            }
            Ok(())
        })();
        #[cfg(target_os = "android")]
        let hardware_backed = android_keystore::KeystoreSealer::hardware_backed();
        #[cfg(not(target_os = "android"))]
        let hardware_backed: Option<bool> = None;
        Ok(serde_json::json!({
            "schema": "rebeqah.local-diagnostics/v1",
            "version": env!("CARGO_PKG_VERSION"),
            "arch": std::env::consts::ARCH,
            "platform": std::env::consts::OS,
            "credential_store_open": store_available,
            "private_file_roundtrip": match result {
                Ok(()) => "ok".to_owned(),
                Err(error) => format!("{error:?}")
            },
            "keystore_hardware_backed": hardware_backed
        }))
    }).await.map_err(|_| "Local diagnostic task failed".to_owned())?
}

/// Send one explicitly approved diagnostic report. No automatic retries,
/// credentials, identifiers, arbitrary endpoint or free-text diagnostic data.
#[tauri::command]
async fn send_android_diagnostic(event: String, support_code: String) -> Result<(), String> {
    #[cfg(not(target_os = "android"))]
    {
        let _ = (event, support_code);
        Err("Android diagnostics are available only in the Android app.".into())
    }
    #[cfg(target_os = "android")]
    {
        use std::time::{Duration, Instant};
        static LAST: Mutex<Option<Instant>> = Mutex::new(None);
        if !matches!(
            event.as_str(),
            "pair_begin_failed" | "pair_pending_store_failed" | "pair_poll_failed"
                | "pair_credential_store_failed" | "pair_succeeded"
        ) {
            return Err("Unknown diagnostic event.".into());
        }
        if support_code.len() != 64
            || !support_code.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err("Enter the operator-provided support code.".into());
        }
        {
            let mut last = LAST.lock().map_err(|_| "Diagnostic rate limit unavailable")?;
            if last.is_some_and(|t| t.elapsed() < Duration::from_secs(60)) {
                return Err("At most one diagnostic attempt per minute.".into());
            }
            *last = Some(Instant::now());
        }
        tauri::async_runtime::spawn_blocking(move || {
            let agent = rbq_native::wire::http::agent(
                Duration::from_secs(5), Duration::from_secs(10)
            );
            let response = agent.post("https://dash.ragbaz.cc/api/telemetry/android/v1")
                .set("Authorization", &format!("Bearer {support_code}"))
                .set("Content-Type", "application/json")
                .send_json(serde_json::json!({
                    "schema": "rebeqah.diagnostics/v1",
                    "event": event,
                    "version": env!("CARGO_PKG_VERSION"),
                    "arch": std::env::consts::ARCH
                }))
                .map_err(|_| "Support report refused or unavailable. No automatic retry.")?;
            if response.status() == 204 {
                Ok(())
            } else {
                Err("Unexpected support response.".into())
            }
        }).await.map_err(|_| "Diagnostic task failed".to_owned())?
    }
}

/// Ask Dash to pair this phone. Returns the matching code and approval URL.
#[tauri::command]
async fn dash_pair_begin(
    app: State<'_, App>,
    dash: String,
    label: String,
    read_only: bool,
    days: u64,
) -> Result<serde_json::Value, String> {
    let summary = with_dash(app, move |link| link.begin(&dash, &label, read_only, days)).await?;
    let mut value = serde_json::to_value(&summary).map_err(|e| e.to_string())?;
    value["qr_svg"] = qr(&summary.approval_url).into();
    Ok(value)
}

/// Check a pairing once; collects and stores the credential once approved.
#[tauri::command]
async fn dash_pair_poll(
    app: State<'_, App>,
    pairing_id: String,
) -> Result<dash_link::Progress, String> {
    with_dash(app, move |link| link.poll(&pairing_id)).await
}

#[tauri::command]
async fn dash_pair_cancel(
    app: State<'_, App>,
    pairing_id: String,
) -> Result<rbq_native::dash_pairing::State, String> {
    with_dash(app, move |link| link.cancel(&pairing_id)).await
}

/// Describe the repository a stored credential reaches.
#[tauri::command]
async fn dash_check(app: State<'_, App>, key_id: String) -> Result<serde_json::Value, String> {
    with_dash(app, move |link| link.check(&key_id)).await
}

/// Send this phone's snapshots to the owner's Dash repository.
#[tauri::command]
async fn dash_send(
    app: State<'_, App>,
    key_id: String,
    name: String,
) -> Result<rbq_native::repository_sync::Report, String> {
    // Read through the current data root (it can move between volumes).
    let storage = quic_share::FollowStorage(app.storage.clone());
    with_dash(app, move |link| link.send(&key_id, &storage, &name)).await
}

/// Stop using a credential on this phone (revoke it in Dash too).
#[tauri::command]
async fn dash_forget(app: State<'_, App>, key_id: String) -> Result<(), String> {
    with_dash(app, move |link| link.forget(&key_id)).await
}

#[derive(Serialize)]
struct Overview {
    app_version: &'static str,
    data_root: PathBuf,
    sharing: bool,
    port: u16,
    quic_port: Option<u16>,
    /// The phone's key fingerprint that QUIC clients pin.
    quic_peer_id: Option<String>,
    token_hint: String,
    connections: Vec<Connection>,
    clients: Vec<peer::Client>,
    capabilities: serde_json::Value,
    objects: u64,
    object_bytes: u64,
    objects_truncated: bool,
    mneme: Option<serde_json::Value>,
    layers: Vec<serde_json::Value>,
    moving: MoveStatus,
    warnings: Vec<String>,
}

#[tauri::command]
fn overview(app: State<'_, App>) -> Result<Overview, String> {
    let settings = app.settings.lock().map_err(|_| "settings lock")?.clone();
    let storage = app.storage.read().map_err(|_| "storage lock")?.clone();
    let caps = storage.capabilities();
    let listing = storage.list_prefix("", 50_000).unwrap_or_default();
    let peer_port = app
        .peer
        .lock()
        .ok()
        .and_then(|p| p.as_ref().map(|p| p.port));
    let quic = app
        .quic
        .lock()
        .ok()
        .and_then(|q| q.as_ref().map(|q| (q.port, q.peer_id.clone())));
    let mut warnings = Vec::new();
    if peer_port.is_some()
        && quic.is_none()
        && let Some(error) = app.quic_error.lock().ok().and_then(|e| e.clone())
    {
        warnings.push(format!(
            "Encrypted sharing over QUIC could not start, so only HTTPS is offered: {error}"
        ));
    }
    if !caps.atomic_create_if_absent {
        warnings.push("This volume has no hard links (typical for SD cards and USB drives): writes are safe with one writer at a time, which Rebeqah ensures.".into());
    }
    if !caps.owner_only_permissions {
        warnings.push("This volume does not enforce file permissions. Anyone with physical access to the card or stick can read the data; Mneme snapshots contain private transcripts.".into());
    }
    let mneme = rbq_native::mneme::stats(storage.as_ref())
        .ok()
        .filter(|s| s.snapshots > 0)
        .and_then(|s| serde_json::to_value(s).ok());
    let layers: Vec<serde_json::Value> = ["frog", "agenda", "git"]
        .iter()
        .filter_map(|layer| rbq_native::layer::stats(storage.as_ref(), layer).ok())
        .filter(|s| s.snapshots > 0)
        .filter_map(|s| serde_json::to_value(s).ok())
        .collect();
    Ok(Overview {
        app_version: env!("CARGO_PKG_VERSION"),
        data_root: settings.objects(),
        sharing: peer_port.is_some(),
        port: peer_port.unwrap_or(settings.port),
        quic_port: quic.as_ref().map(|(port, _)| *port),
        quic_peer_id: quic.as_ref().map(|(_, id)| id.clone()),
        token_hint: format!("{}…", &settings.token[..6]),
        connections: peer_port
            .map(|port| {
                connections(
                    port,
                    &settings.token,
                    &rbq_native::transport::quic::Identity::load_or_create(
                        &app.internal.join("quic-identity"),
                    )
                    .map(|identity| identity.peer_id().to_owned())
                    .unwrap_or_default(),
                    quic.as_ref().map(|(port, id)| (*port, id.as_str())),
                )
            })
            .unwrap_or_default(),
        clients: app.clients.snapshot(),
        capabilities: serde_json::json!({
            "atomic_create_if_absent": caps.atomic_create_if_absent,
            "owner_only_permissions": caps.owner_only_permissions,
            "durable_publication": caps.durable_publication,
        "transactions": caps.transactions,
        "maximum_object_bytes": caps.maximum_object_bytes,
        "encrypted_at_rest": caps.encrypted_at_rest,
        "independent_recovery": caps.independent_recovery,
        "resumable": caps.resumable,
        "range_reads": caps.range_reads,
        }),
        objects: listing.len() as u64,
        object_bytes: listing.iter().map(|m| m.size).sum(),
        objects_truncated: listing.len() == 50_000,
        mneme,
        layers,
        moving: app.moving.lock().map(|m| m.clone()).unwrap_or_default(),
        warnings,
    })
}

#[tauri::command]
fn volumes(app: State<'_, App>) -> Result<Vec<volumes::Volume>, String> {
    let root = app.settings.lock().map_err(|_| "settings lock")?.objects();
    Ok(volumes::list(&app.internal, &root))
}

fn start_peer(app: &App, settings: &Settings) -> Result<u16, String> {
    let mut slot = app.peer.lock().map_err(|_| "peer lock")?;
    if let Some(peer) = slot.as_ref() {
        return Ok(peer.port);
    }
    // One key for both servers: HTTPS and QUIC clients pin the same id.
    let identity = rbq_native::transport::quic::Identity::load_or_create(
        &app.internal.join("quic-identity"),
    )
    .map_err(|e| format!("{e:#}"))?;
    let peer = Peer::start(
        settings.port,
        settings.token.clone(),
        app.storage.clone(),
        app.clients.clone(),
        app.writes_paused.clone(),
        &identity,
    )?;
    let port = peer.port;
    *slot = Some(peer);
    // Encrypted sharing next to HTTP, on the same port number over UDP. A
    // failure leaves HTTP running and is shown as a warning.
    let quic = quic_share::QuicShare::start(
        settings.port,
        settings.token.clone(),
        app.storage.clone(),
        app.writes_paused.clone(),
        &app.internal.join("quic-identity"),
        &app.internal.join("paired"),
        app.clients.clone(),
    );
    if let (Ok(mut quic_slot), Ok(mut error)) = (app.quic.lock(), app.quic_error.lock()) {
        match quic {
            Ok(share) => {
                *quic_slot = Some(share);
                *error = None;
            }
            Err(message) => *error = Some(message),
        }
    }
    Ok(port)
}

fn stop_peer(app: &App) {
    if let Some(peer) = app.peer.lock().ok().and_then(|mut slot| slot.take()) {
        peer.stop();
    }
    if let Some(share) = app.quic.lock().ok().and_then(|mut slot| slot.take()) {
        share.stop();
    }
}

#[tauri::command]
fn set_sharing(app: State<'_, App>, enabled: bool) -> Result<bool, String> {
    let mut settings = app.settings.lock().map_err(|_| "settings lock")?.clone();
    if enabled {
        start_peer(&app, &settings)?;
    } else {
        stop_peer(&app);
    }
    settings.sharing = enabled;
    datastore::save(&app.settings_path, &settings)?;
    *app.settings.lock().map_err(|_| "settings lock")? = settings;
    Ok(enabled)
}

#[tauri::command]
fn reveal_token(app: State<'_, App>) -> Result<String, String> {
    Ok(app
        .settings
        .lock()
        .map_err(|_| "settings lock")?
        .token
        .clone())
}

/// New token; restarts sharing so the old one stops working immediately.
#[tauri::command]
fn rotate_token(app: State<'_, App>) -> Result<(), String> {
    let mut settings = app.settings.lock().map_err(|_| "settings lock")?.clone();
    settings.token = datastore::new_token();
    datastore::save(&app.settings_path, &settings)?;
    *app.settings.lock().map_err(|_| "settings lock")? = settings.clone();
    let was_sharing = app.peer.lock().map(|p| p.is_some()).unwrap_or(false);
    stop_peer(&app);
    if was_sharing {
        start_peer(&app, &settings)?;
    }
    Ok(())
}

#[tauri::command]
fn move_data(app: State<'_, App>, volume: PathBuf, remove_source: bool) -> Result<(), String> {
    let settings = app.settings.lock().map_err(|_| "settings lock")?.clone();
    let candidates = volumes::list(&app.internal, &settings.objects());
    let target = candidates
        .iter()
        .find(|v| v.path == volume)
        .ok_or("unknown volume")?;
    if !target.writable {
        return Err("Rebeqah cannot write to that volume".into());
    }
    if target.current {
        return Err("data already lives on that volume".into());
    }
    {
        let status = app.moving.lock().map_err(|_| "move lock")?;
        if matches!(
            status.phase.as_str(),
            "scanning" | "copying" | "verifying" | "switching" | "cleaning"
        ) {
            return Err("a move is already running".into());
        }
    }
    let from = settings.objects();
    let needed: u64 = datastore::inventory(&from)
        .map_err(|e| e.to_string())?
        .iter()
        .map(|(_, n)| n)
        .sum();
    let available = target.available_bytes.unwrap_or(0);
    if available < needed + needed / 20 + 16 * 1024 * 1024 {
        return Err(format!(
            "not enough space: need about {} MB, {} MB available",
            needed / 1_000_000 + 16,
            available / 1_000_000
        ));
    }
    let mut next = settings.clone();
    next.volume = target.path.clone();
    let to = next.objects();
    *app.moving.lock().map_err(|_| "move lock")? = MoveStatus {
        phase: "scanning".into(),
        from: Some(from.clone()),
        to: Some(to.clone()),
        ..Default::default()
    };
    // Clone what the worker needs; the State borrow cannot cross threads.
    let (moving, paused, storage, settings_path, shared_settings) = (
        app.moving.clone(),
        app.writes_paused.clone(),
        app.storage.clone(),
        app.settings_path.clone(),
        app.settings.clone(),
    );
    paused.store(true, Ordering::SeqCst);
    std::thread::spawn(move || {
        let result = (|| -> Result<bool, String> {
            // Drain already-started peer writes before copying; hold through
            // the root switch so no acknowledged object is stranded behind.
            let mut active_storage = storage.write().map_err(|_| "storage lock")?;
            let copied = datastore::copy_verified(&from, &to, &moving)?;
            if let Ok(mut s) = moving.lock() {
                s.phase = "switching".into();
            }
            let reopened = open_storage(&next)?;
            datastore::save(&settings_path, &next)?;
            *active_storage = reopened;
            if let Ok(mut s) = shared_settings.lock() {
                *s = next.clone();
            }
            if remove_source {
                if let Ok(mut s) = moving.lock() {
                    s.phase = "cleaning".into();
                }
                datastore::remove_source(&from, &copied);
            }
            Ok(remove_source)
        })();
        paused.store(false, Ordering::SeqCst);
        if let Ok(mut s) = moving.lock() {
            match result {
                Ok(removed) => {
                    s.phase = "done".into();
                    s.removed_source = removed;
                }
                Err(error) => {
                    s.phase = "failed".into();
                    s.error = Some(error);
                }
            }
        }
    });
    Ok(())
}

fn internal_dir(app: &tauri::AppHandle) -> PathBuf {
    std::env::var_os("RBQ_FILES_DIR")
        .map(PathBuf::from)
        .or_else(|| app.path().app_data_dir().ok())
        .unwrap_or_else(|| Path::new(".").to_path_buf())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            if cfg!(debug_assertions) {
                app.handle().plugin(
                    tauri_plugin_log::Builder::default()
                        .level(log::LevelFilter::Info)
                        .build(),
                )?;
            }
            let internal = internal_dir(app.handle());
            std::fs::create_dir_all(&internal)?;
            let settings_path = internal.join("rbq-settings.json");
            let mut settings = datastore::load(&settings_path, &internal);
            // If the chosen volume vanished (card removed), fall back to internal
            // without forgetting the choice on disk.
            let storage = match open_storage(&settings) {
                Ok(storage) => storage,
                Err(_) => {
                    settings.volume = internal.clone();
                    open_storage(&settings).map_err(std::io::Error::other)?
                }
            };
            if !settings_path.exists() {
                datastore::save(&settings_path, &settings).map_err(std::io::Error::other)?;
            }
            #[cfg(target_os = "android")]
            let sealer: Option<Arc<dyn rbq_native::credentials::files::Sealer>> =
                Some(Arc::new(android_keystore::KeystoreSealer));
            #[cfg(not(target_os = "android"))]
            let sealer = None;
            let dash = dash_link::DashLink::open(&internal, sealer).map(Arc::new);
            let state = App {
                internal,
                settings_path,
                settings: Arc::new(Mutex::new(settings.clone())),
                storage: Arc::new(RwLock::new(storage)),
                peer: Mutex::new(None),
                quic: Mutex::new(None),
                quic_error: Mutex::new(None),
                clients: Arc::new(Clients::default()),
                writes_paused: Arc::new(AtomicBool::new(false)),
                moving: Arc::new(Mutex::new(MoveStatus {
                    phase: "idle".into(),
                    ..Default::default()
                })),
                dash,
            };
            if settings.sharing {
                let _ = start_peer(&state, &settings);
            }
            app.manage(state);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            overview,
            volumes,
            set_sharing,
            reveal_token,
            rotate_token,
            move_data,
            pair_invite,
            paired_devices,
            unpair,
            dash_status,
            local_diagnostic_check,
            send_android_diagnostic,
            dash_pair_begin,
            dash_pair_poll,
            dash_pair_cancel,
            dash_check,
            dash_send,
            dash_forget
        ])
        .run(tauri::generate_context!())
        .expect("error while building tauri application");
}
