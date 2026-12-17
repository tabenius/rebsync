//! Detect mesh VPN overlays (Tailscale, NetBird) this host is part of.
//!
//! An overlay gives peers a stable, WireGuard-encrypted path between devices
//! on different networks, which is often the simplest way to reach a phone or
//! a headless box. `rbq peer networks` reports what is present, and
//! `rbq peer serve` offers connection strings for overlay addresses.
//!
//! Detection is evidence, not authority:
//!
//! * **Interfaces** are the primary signal. `tailscale*` is Tailscale; `wt*`
//!   and `netbird*` are NetBird (its default Linux interface is `wt0`).
//! * **Address ranges** support it. Tailscale's IPv6 ULA `fd7a:115c:a1e0::/48`
//!   is specific to Tailscale. IPv4 `100.64.0.0/10` is shared by Tailscale,
//!   NetBird and carrier-grade NAT, so an address there on an unrecognised
//!   interface is reported as an unclassified overlay candidate, never
//!   guessed.
//! * **The overlay's own CLI** (`tailscale status --json`,
//!   `netbird status --json`), when installed, adds whether it is connected,
//!   this device's overlay name and how many peers it sees. It runs without a
//!   shell, with a short timeout, and its absence or failure is not an error.
//!
//! Being on an overlay does not make a peer trusted: rbq still pins keys and
//! checks tokens or pairings. The overlay only carries the packets.

use serde::Serialize;
use std::net::IpAddr;

/// An interface address as the operating system reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceAddress {
    pub interface: String,
    pub address: IpAddr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OverlayKind {
    Tailscale,
    Netbird,
    /// An address in 100.64.0.0/10 on an interface we do not recognise:
    /// possibly an overlay, possibly carrier-grade NAT.
    Unclassified,
}

impl OverlayKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Tailscale => "Tailscale",
            Self::Netbird => "NetBird",
            Self::Unclassified => "100.64.0.0/10 (overlay or carrier NAT)",
        }
    }
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct OverlayAddress {
    pub kind: OverlayKind,
    pub interface: String,
    pub address: IpAddr,
    /// Why this address was classified so.
    pub evidence: String,
}

/// What an overlay's own CLI says about this device, when available.
#[derive(Clone, Debug, Default, Serialize, PartialEq)]
pub struct OverlayStatus {
    pub connected: Option<bool>,
    /// This device's name on the overlay (MagicDNS / NetBird FQDN).
    pub name: Option<String>,
    pub addresses: Vec<IpAddr>,
    pub peers: Option<usize>,
    pub peers_connected: Option<usize>,
}

#[derive(Clone, Debug, Serialize)]
pub struct OverlayReport {
    pub addresses: Vec<OverlayAddress>,
    pub tailscale: Option<OverlayStatus>,
    pub netbird: Option<OverlayStatus>,
    pub note: &'static str,
}

impl OverlayReport {
    pub fn any(&self) -> bool {
        !self.addresses.is_empty() || self.tailscale.is_some() || self.netbird.is_some()
    }
}

fn in_cgnat(ip: &IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
}

fn in_tailscale_ula(ip: &IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if v6.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0])
}

fn interface_kind(name: &str) -> Option<OverlayKind> {
    let name = name.to_ascii_lowercase();
    if name.starts_with("tailscale") {
        Some(OverlayKind::Tailscale)
    } else if name.starts_with("netbird")
        || (name.starts_with("wt") && name[2..].bytes().all(|b| b.is_ascii_digit()))
    {
        Some(OverlayKind::Netbird)
    } else {
        None
    }
}

/// Classify interface addresses. Pure, so the rules are testable.
pub fn classify(interfaces: &[InterfaceAddress]) -> Vec<OverlayAddress> {
    let mut found = Vec::new();
    for entry in interfaces {
        let ip = entry.address;
        // Link-local addresses are not reachable across an overlay.
        let link_local = match ip {
            IpAddr::V4(v4) => v4.is_link_local(),
            IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
        };
        if link_local || ip.is_loopback() {
            continue;
        }
        let (kind, evidence) = match (interface_kind(&entry.interface), ip) {
            (Some(kind), _) => (kind, format!("interface {}", entry.interface)),
            (None, ip) if in_tailscale_ula(&ip) => (
                OverlayKind::Tailscale,
                "address in Tailscale's fd7a:115c:a1e0::/48".to_owned(),
            ),
            (None, ip) if in_cgnat(&ip) => (
                OverlayKind::Unclassified,
                format!("address in 100.64.0.0/10 on {}", entry.interface),
            ),
            _ => continue,
        };
        found.push(OverlayAddress {
            kind,
            interface: entry.interface.clone(),
            address: ip,
            evidence,
        });
    }
    found
}

/// Parse `tailscale status --json`. Tolerant of fields being absent.
pub fn parse_tailscale_status(json: &[u8]) -> Option<OverlayStatus> {
    let value: serde_json::Value = serde_json::from_slice(json).ok()?;
    let me = value.get("Self");
    let addresses = me
        .and_then(|me| me.get("TailscaleIPs"))
        .and_then(|ips| ips.as_array())
        .map(|ips| {
            ips.iter()
                .filter_map(|ip| ip.as_str()?.parse().ok())
                .collect()
        })
        .unwrap_or_default();
    let peers = value.get("Peer").and_then(|peers| peers.as_object());
    Some(OverlayStatus {
        connected: value
            .get("BackendState")
            .and_then(|state| state.as_str())
            .map(|state| state == "Running"),
        name: me
            .and_then(|me| me.get("DNSName").or_else(|| me.get("HostName")))
            .and_then(|name| name.as_str())
            .map(|name| name.trim_end_matches('.').to_owned())
            .filter(|name| !name.is_empty()),
        addresses,
        peers: peers.map(|peers| peers.len()),
        peers_connected: peers.map(|peers| {
            peers
                .values()
                .filter(|peer| peer.get("Online").and_then(|o| o.as_bool()) == Some(true))
                .count()
        }),
    })
}

/// Parse `netbird status --json`. Tolerant of fields being absent.
pub fn parse_netbird_status(json: &[u8]) -> Option<OverlayStatus> {
    let value: serde_json::Value = serde_json::from_slice(json).ok()?;
    let address = value
        .get("netbirdIp")
        .and_then(|ip| ip.as_str())
        .and_then(|ip| ip.split('/').next()?.parse().ok());
    let peers = value.get("peers");
    Some(OverlayStatus {
        connected: value
            .get("management")
            .and_then(|m| m.get("connected"))
            .and_then(|c| c.as_bool()),
        name: value
            .get("fqdn")
            .and_then(|name| name.as_str())
            .map(|name| name.trim_end_matches('.').to_owned())
            .filter(|name| !name.is_empty()),
        addresses: address.into_iter().collect(),
        peers: peers
            .and_then(|p| p.get("total"))
            .and_then(|n| n.as_u64())
            .map(|n| n as usize),
        peers_connected: peers
            .and_then(|p| p.get("connected"))
            .and_then(|n| n.as_u64())
            .map(|n| n as usize),
    })
}

/// Addresses of this host's interfaces.
pub fn interfaces() -> Vec<InterfaceAddress> {
    if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .map(|interface| InterfaceAddress {
            address: interface.ip(),
            interface: interface.name,
        })
        .collect()
}

/// Run an overlay CLI's status command if it is installed. Bounded, no shell.
fn probe(program: &str, args: &[&str]) -> Option<Vec<u8>> {
    let mut command = crate::process::command(program);
    command.args(args);
    crate::process::checked(&mut command, 5).ok()
}

/// Inspect this host. `probe_clis` also asks `tailscale` and `netbird`
/// (when installed) for their status.
pub fn detect(probe_clis: bool) -> OverlayReport {
    let mut addresses = classify(&interfaces());
    let (mut tailscale, mut netbird) = (None, None);
    if probe_clis {
        tailscale = probe("tailscale", &["status", "--json"])
            .and_then(|json| parse_tailscale_status(&json));
        netbird =
            probe("netbird", &["status", "--json"]).and_then(|json| parse_netbird_status(&json));
        // A CLI naming an unclassified address settles which overlay it is.
        for entry in &mut addresses {
            if entry.kind != OverlayKind::Unclassified {
                continue;
            }
            let claimed = |status: &Option<OverlayStatus>| {
                status
                    .as_ref()
                    .is_some_and(|status| status.addresses.contains(&entry.address))
            };
            if claimed(&tailscale) {
                entry.kind = OverlayKind::Tailscale;
                entry.evidence = "tailscale status lists this address".into();
            } else if claimed(&netbird) {
                entry.kind = OverlayKind::Netbird;
                entry.evidence = "netbird status lists this address".into();
            }
        }
    }
    OverlayReport {
        addresses,
        tailscale,
        netbird,
        note: "An overlay carries packets between your devices; rbq still pins keys and checks tokens or pairings.",
    }
}

/// Which overlay addresses a server should start or stop listening on.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ListenPlan {
    pub bind: Vec<OverlayAddress>,
    pub drop: Vec<IpAddr>,
}

/// Plan listeners for the Tailscale and NetBird addresses in `detected`,
/// given the overlay addresses already `bound` and whether a wildcard
/// listener on the same port already reaches IPv4 / IPv6 addresses.
/// Unclassified 100.64.0.0/10 addresses are never shared automatically: on a
/// phone or a mobile router that range is carrier NAT.
pub fn plan_listeners(
    detected: &[OverlayAddress],
    bound: &[IpAddr],
    wildcard_v4: bool,
    wildcard_v6: bool,
) -> ListenPlan {
    let wanted: Vec<&OverlayAddress> = detected
        .iter()
        .filter(|a| matches!(a.kind, OverlayKind::Tailscale | OverlayKind::Netbird))
        .filter(|a| match a.address {
            IpAddr::V4(_) => !wildcard_v4,
            IpAddr::V6(_) => !wildcard_v6,
        })
        .collect();
    let mut plan = ListenPlan::default();
    for address in &wanted {
        if !bound.contains(&address.address)
            && !plan.bind.iter().any(|b| b.address == address.address)
        {
            plan.bind.push((*address).clone());
        }
    }
    for address in bound {
        if !wanted.iter().any(|a| a.address == *address) {
            plan.drop.push(*address);
        }
    }
    plan
}

/// What kind of network path an address takes, judged from the address
/// alone (no packets are sent). Used to order and label a paired device's
/// addresses; it never decides trust.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PathKind {
    /// This machine.
    Loopback,
    /// A private LAN address (RFC 1918, IPv6 ULA outside Tailscale's
    /// range, link-local) or a `.local`/`.lan`/`.home.arpa` name.
    Lan,
    /// Tailscale: its IPv6 range or a `*.ts.net` MagicDNS name.
    Tailscale,
    /// NetBird: a `*.netbird.cloud` / `*.netbird.selfhosted` name.
    Netbird,
    /// 100.64.0.0/10: an overlay (Tailscale or NetBird) or carrier NAT.
    Overlay,
    /// A public address.
    Internet,
    /// Any other DNS name.
    Name,
}

impl PathKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Loopback => "this machine",
            Self::Lan => "local network",
            Self::Tailscale => "Tailscale",
            Self::Netbird => "NetBird",
            Self::Overlay => "overlay (100.64.0.0/10)",
            Self::Internet => "internet",
            Self::Name => "DNS name",
        }
    }
}

/// The host of `quic://HOST:PORT`, `[v6]:port`, `host:port` or a bare host.
fn host_of(address: &str) -> &str {
    let rest = address.split_once("://").map_or(address, |(_, rest)| rest);
    let rest = rest.split(['/', '?']).next().unwrap_or(rest);
    if let Some(v6) = rest.strip_prefix('[') {
        return v6.split(']').next().unwrap_or(v6);
    }
    match rest.rsplit_once(':') {
        // A bare IPv6 address has several colons and no port.
        Some((host, _)) if !host.contains(':') => host,
        _ => rest,
    }
}

/// Classify the path `address` would take.
pub fn path_kind(address: &str) -> PathKind {
    let host = host_of(address).trim_end_matches('.');
    match host.parse::<IpAddr>() {
        Ok(ip) if ip.is_loopback() => PathKind::Loopback,
        Ok(ip) if in_tailscale_ula(&ip) => PathKind::Tailscale,
        Ok(ip) if in_cgnat(&ip) => PathKind::Overlay,
        Ok(IpAddr::V4(v4)) if v4.is_private() || v4.is_link_local() => PathKind::Lan,
        Ok(IpAddr::V6(v6))
            if (v6.segments()[0] & 0xfe00) == 0xfc00 || (v6.segments()[0] & 0xffc0) == 0xfe80 =>
        {
            PathKind::Lan
        }
        Ok(_) => PathKind::Internet,
        Err(_) => {
            let name = host.to_ascii_lowercase();
            if name.ends_with(".ts.net") {
                PathKind::Tailscale
            } else if name.ends_with(".netbird.cloud") || name.ends_with(".netbird.selfhosted") {
                PathKind::Netbird
            } else if name == "localhost" {
                PathKind::Loopback
            } else if name.ends_with(".local")
                || name.ends_with(".lan")
                || name.ends_with(".home.arpa")
            {
                PathKind::Lan
            } else {
                PathKind::Name
            }
        }
    }
}

/// Order a paired device's addresses for connecting: the one that worked
/// last time first, then the local network, then overlays this host is on,
/// then the internet and DNS names, and overlays this host is not on last.
/// Nothing is dropped: detection can miss an overlay, and connection
/// attempts are raced anyway, so the order only decides who starts first.
pub fn rank_paths(
    addresses: &[String],
    local: &[OverlayAddress],
    last_good: Option<&str>,
) -> Vec<String> {
    let on = |kind: OverlayKind| local.iter().any(|a| a.kind == kind);
    let (tailscale, netbird, any) = (
        on(OverlayKind::Tailscale),
        on(OverlayKind::Netbird),
        !local.is_empty(),
    );
    let score = |address: &String| -> u8 {
        if last_good.is_some_and(|good| good.eq_ignore_ascii_case(address)) {
            return 0;
        }
        match path_kind(address) {
            PathKind::Loopback | PathKind::Lan => 1,
            PathKind::Tailscale if tailscale => 2,
            PathKind::Netbird if netbird => 2,
            PathKind::Overlay if any => 3,
            PathKind::Internet | PathKind::Name => 4,
            PathKind::Overlay => 5,
            PathKind::Tailscale | PathKind::Netbird => 6,
        }
    };
    let mut ranked: Vec<String> = Vec::new();
    for address in addresses {
        if !ranked.iter().any(|seen| seen.eq_ignore_ascii_case(address)) {
            ranked.push(address.clone());
        }
    }
    ranked.sort_by_key(score);
    ranked
}

/// Addresses this host can be reached at on `port` over the overlays it is
/// on: each Tailscale/NetBird address, and the overlay's DNS name when its
/// CLI reports one. Unclassified 100.64.0.0/10 addresses are left out (they
/// may be carrier NAT). For a pairing card, so a joining device learns every
/// way back here, not only the address it happened to use.
pub fn reachable_addresses(report: &OverlayReport, port: u16) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |address: String| {
        if !out.contains(&address) {
            out.push(address);
        }
    };
    for status in [&report.tailscale, &report.netbird].into_iter().flatten() {
        if status.connected != Some(false)
            && let Some(name) = &status.name
        {
            push(format!("quic://{name}:{port}"));
        }
    }
    for address in &report.addresses {
        if !matches!(address.kind, OverlayKind::Tailscale | OverlayKind::Netbird) {
            continue;
        }
        push(match address.address {
            IpAddr::V6(v6) => format!("quic://[{v6}]:{port}"),
            ip => format!("quic://{ip}:{port}"),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(interface: &str, address: &str) -> InterfaceAddress {
        InterfaceAddress {
            interface: interface.into(),
            address: address.parse().unwrap(),
        }
    }

    #[test]
    fn interfaces_and_ranges_are_classified_conservatively() {
        let found = classify(&[
            at("lo", "127.0.0.1"),
            at("eth0", "192.168.1.4"),
            at("tailscale0", "100.101.102.103"),
            at("tailscale0", "fd7a:115c:a1e0::1234"),
            at("tailscale0", "fe80::1"),
            at("wt0", "100.88.0.7"),
            at("utun4", "fd7a:115c:a1e0:ab12::1"),
            at("rmnet0", "100.70.1.2"),
            at("wtf", "100.71.1.2"),
        ]);
        let kinds: Vec<(&str, OverlayKind)> = found
            .iter()
            .map(|f| (f.interface.as_str(), f.kind))
            .collect();
        assert_eq!(
            kinds,
            vec![
                ("tailscale0", OverlayKind::Tailscale),
                ("tailscale0", OverlayKind::Tailscale),
                ("wt0", OverlayKind::Netbird),
                ("utun4", OverlayKind::Tailscale),
                // Carrier NAT on mobile data looks the same: not guessed.
                ("rmnet0", OverlayKind::Unclassified),
                ("wtf", OverlayKind::Unclassified),
            ]
        );
    }

    #[test]
    fn overlay_cli_status_is_parsed_tolerantly() {
        let tailscale = parse_tailscale_status(
            br#"{"BackendState":"Running","Self":{"HostName":"box","DNSName":"box.tail1234.ts.net.","TailscaleIPs":["100.101.102.103","fd7a:115c:a1e0::1234"]},"Peer":{"a":{"Online":true},"b":{"Online":false}}}"#,
        )
        .unwrap();
        assert_eq!(tailscale.connected, Some(true));
        assert_eq!(tailscale.name.as_deref(), Some("box.tail1234.ts.net"));
        assert_eq!(tailscale.addresses.len(), 2);
        assert_eq!(
            (tailscale.peers, tailscale.peers_connected),
            (Some(2), Some(1))
        );

        let netbird = parse_netbird_status(
            br#"{"peers":{"total":3,"connected":2},"management":{"connected":true},"netbirdIp":"100.88.0.7/16","fqdn":"box.netbird.cloud"}"#,
        )
        .unwrap();
        assert_eq!(
            netbird.addresses,
            vec!["100.88.0.7".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(netbird.name.as_deref(), Some("box.netbird.cloud"));
        assert_eq!((netbird.peers, netbird.peers_connected), (Some(3), Some(2)));

        assert_eq!(
            parse_tailscale_status(b"{}").unwrap(),
            OverlayStatus::default()
        );
        assert!(parse_netbird_status(b"not json").is_none());
    }

    #[test]
    fn listeners_follow_overlays_and_skip_what_is_covered_or_unclassified() {
        let found = classify(&[
            at("tailscale0", "100.101.102.103"),
            at("tailscale0", "fd7a:115c:a1e0::1234"),
            at("wt0", "100.88.0.7"),
            at("rmnet0", "100.70.1.2"),
        ]);
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let addresses = |plan: &ListenPlan| plan.bind.iter().map(|a| a.address).collect::<Vec<_>>();
        // Nothing bound yet: both overlays, both families; never carrier NAT.
        let plan = plan_listeners(&found, &[], false, false);
        assert_eq!(
            addresses(&plan),
            vec![
                ip("100.101.102.103"),
                ip("fd7a:115c:a1e0::1234"),
                ip("100.88.0.7")
            ]
        );
        assert!(plan.drop.is_empty());
        // A 0.0.0.0 listener on the same port already reaches IPv4 overlays.
        let plan = plan_listeners(&found, &[], true, false);
        assert_eq!(addresses(&plan), vec![ip("fd7a:115c:a1e0::1234")]);
        // Already bound: nothing to do. An overlay that went away is dropped.
        let bound = [ip("100.101.102.103"), ip("100.88.0.7"), ip("100.99.0.1")];
        let plan = plan_listeners(&found, &bound, false, true);
        assert!(plan.bind.is_empty());
        assert_eq!(plan.drop, vec![ip("100.99.0.1")]);
    }

    #[test]
    fn paths_are_classified_from_the_address_alone() {
        for (address, kind) in [
            ("quic://127.0.0.1:8788", PathKind::Loopback),
            ("quic://localhost:8788", PathKind::Loopback),
            ("quic://192.168.1.4:8788", PathKind::Lan),
            ("quic://[fe80::1]:8788", PathKind::Lan),
            ("quic://[fd12:3456::1]:8788", PathKind::Lan),
            ("quic://nas.local:8788", PathKind::Lan),
            ("quic://[fd7a:115c:a1e0::1234]:8788", PathKind::Tailscale),
            ("quic://box.tail1234.ts.net:8788", PathKind::Tailscale),
            ("quic://box.netbird.cloud:8788", PathKind::Netbird),
            ("quic://100.88.0.7:8788", PathKind::Overlay),
            ("quic://203.0.113.9:8788", PathKind::Internet),
            ("quic://sync.example.org:8788", PathKind::Name),
            ("100.101.102.103", PathKind::Overlay),
            ("fd7a:115c:a1e0::1", PathKind::Tailscale),
        ] {
            assert_eq!(path_kind(address), kind, "{address}");
        }
    }

    #[test]
    fn paths_rank_last_good_then_lan_then_overlays_we_are_on() {
        let addresses: Vec<String> = [
            "quic://box.netbird.cloud:8788",
            "quic://203.0.113.9:8788",
            "quic://box.tail1234.ts.net:8788",
            "quic://192.168.1.4:8788",
            "quic://100.88.0.7:8788",
            "quic://192.168.1.4:8788",
        ]
        .map(String::from)
        .to_vec();
        let local = classify(&[at("tailscale0", "100.101.102.103")]);
        assert_eq!(
            rank_paths(&addresses, &local, None),
            vec![
                "quic://192.168.1.4:8788",
                "quic://box.tail1234.ts.net:8788",
                "quic://100.88.0.7:8788",
                "quic://203.0.113.9:8788",
                "quic://box.netbird.cloud:8788",
            ]
        );
        // What worked last time goes first; off every overlay, overlays last.
        assert_eq!(
            rank_paths(&addresses, &[], Some("quic://203.0.113.9:8788")),
            vec![
                "quic://203.0.113.9:8788",
                "quic://192.168.1.4:8788",
                "quic://100.88.0.7:8788",
                "quic://box.netbird.cloud:8788",
                "quic://box.tail1234.ts.net:8788",
            ]
        );
    }

    #[test]
    fn reachable_addresses_offer_overlay_names_and_addresses_not_carrier_nat() {
        let report = OverlayReport {
            addresses: classify(&[
                at("tailscale0", "100.101.102.103"),
                at("tailscale0", "fd7a:115c:a1e0::1234"),
                at("rmnet0", "100.70.1.2"),
            ]),
            tailscale: Some(OverlayStatus {
                connected: Some(true),
                name: Some("box.tail1234.ts.net".into()),
                ..OverlayStatus::default()
            }),
            netbird: Some(OverlayStatus {
                connected: Some(false),
                name: Some("box.netbird.cloud".into()),
                ..OverlayStatus::default()
            }),
            note: "",
        };
        assert_eq!(
            reachable_addresses(&report, 8788),
            vec![
                "quic://box.tail1234.ts.net:8788",
                "quic://100.101.102.103:8788",
                "quic://[fd7a:115c:a1e0::1234]:8788",
            ]
        );
    }

    #[test]
    fn detection_runs_on_any_host_without_overlays() {
        // This host may or may not be on an overlay; detection must not fail
        // or hang when neither CLI is installed.
        let report = detect(true);
        assert!(report.addresses.iter().all(|a| !a.address.is_loopback()));
    }
}
