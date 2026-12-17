//! A last-resort transport that carries QUIC inside DNS queries.
//!
//! Where a network blocks everything but name resolution — a captive portal,
//! a censoring ISP, a state firewall that still answers DNS — a device can
//! often still send a DNS query and read its answer. This module turns that
//! narrow channel into a datagram pipe and runs the ordinary rbq QUIC
//! transport over it, so **nothing about the security model changes**: the
//! client still pins the server's key, a paired client still authenticates
//! with its own key, and every byte on the wire is already TLS 1.3
//! ciphertext before this layer ever sees it. DNS carries opaque packets; it
//! is never trusted, and it learns only what any tunnel's length-and-timing
//! side channel shows.
//!
//! This is censorship circumvention, not stealth: the queries are plainly a
//! tunnel to anyone who looks, and rbq does not pretend otherwise. It is slow
//! (a QUIC packet is many queries) and meant for small, important transfers
//! when no better path exists.
//!
//! ## Shape
//!
//! It is a **relay**, so the proven QUIC client and server code is untouched:
//!
//! * the client runs its normal QUIC endpoint pointed at a loopback UDP
//!   socket this module owns; that socket's datagrams are fragmented into DNS
//!   queries to the server and the answers are reassembled back into
//!   datagrams (see [`client`]);
//! * the server runs its normal QUIC endpoint on loopback and a DNS listener
//!   ([`server`]) bridges each client's queries to it and queues its replies
//!   to hand back in answers.
//!
//! Direct mode only: the client sends straight to the server's resolver
//! (UDP/53 on a host it names). Tunnelling through a recursive resolver, with
//! the caching and 0x20 games that needs, is deliberately left out.
//!
//! This file's lower half is a pure, dependency-light codec — base32 labels,
//! a minimal DNS message we both ends control, and the tunnel's own framing —
//! kept pure so the wire format is exhaustively unit-tested without a socket.

use anyhow::{Context, Result, bail, ensure};

/// Query type/class we use. In direct mode we are the authoritative server
/// for the zone, so the record format is ours to define; TXT carries the
/// downstream bytes as base64.
const TYPE_TXT: u16 = 16;
const CLASS_IN: u16 = 1;

/// A DNS name is at most 255 bytes on the wire and each label at most 63.
const MAX_LABEL: usize = 63;
const MAX_NAME: usize = 255;

/// Keep a whole DNS/UDP response inside the classic 512-byte limit, so the
/// tunnel works without EDNS and through middleboxes that drop larger UDP
/// answers. The header, the echoed question and one TXT RR's overhead come
/// out of that; the rest is downstream payload.
pub const MAX_RESPONSE: usize = 512;

/// The tunnel framing that rides inside a query name (upstream) or a TXT
/// answer (downstream). Pure data; the networking halves move these around.
///
/// A session groups the queries of one QUIC association so the server can
/// map them to the right loopback socket. Datagrams larger than one query
/// are split into `count` fragments sharing a `packet` id; the far side
/// reassembles them and hands QUIC the whole datagram. Loss and reordering
/// are left to QUIC above: a lost fragment just loses its packet, which QUIC
/// retransmits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    /// One fragment of a client→server datagram.
    Up {
        session: u32,
        packet: u16,
        index: u8,
        count: u8,
        data: Vec<u8>,
    },
    /// No upstream data; just collect any queued downstream datagram. Sent
    /// when the client has nothing to say but QUIC may be waiting on the
    /// server (handshake, a `get` body). `nonce` keeps otherwise identical
    /// polls distinct so nothing can collapse them.
    Poll { session: u32, nonce: u32 },
}

/// Longest a single fragment's payload may be, so the base32 name with the
/// header and the zone stays within [`MAX_NAME`]. Computed from the zone the
/// server answers for.
pub fn max_upstream_payload(zone: &[Label]) -> usize {
    // Wire length of the zone labels plus the root and the terminating zero.
    let zone_wire: usize = zone.iter().map(|l| 1 + l.0.len()).sum::<usize>() + 1;
    // Our data labels also cost one length octet per 63 bytes of base32.
    let budget = MAX_NAME.saturating_sub(zone_wire);
    // base32 chars available after per-label length octets (one per 63).
    let b32_chars = budget.saturating_sub(budget.div_ceil(MAX_LABEL + 1));
    // Each 8 base32 chars decode to 5 bytes; keep whole groups.
    let raw = (b32_chars / 8) * 5;
    raw.saturating_sub(FRAME_HEADER_UP)
}

const FRAME_HEADER_UP: usize = 4 + 1 + 2 + 1 + 1; // session,kind,packet,index,count
const KIND_UP: u8 = 0;
const KIND_POLL: u8 = 1;

impl Frame {
    /// The frame's bytes, before base32 (upstream) or base64 (downstream).
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Frame::Up {
                session,
                packet,
                index,
                count,
                data,
            } => {
                let mut out = Vec::with_capacity(FRAME_HEADER_UP + data.len());
                out.extend_from_slice(&session.to_be_bytes());
                out.push(KIND_UP);
                out.extend_from_slice(&packet.to_be_bytes());
                out.push(*index);
                out.push(*count);
                out.extend_from_slice(data);
                out
            }
            Frame::Poll { session, nonce } => {
                let mut out = Vec::with_capacity(9);
                out.extend_from_slice(&session.to_be_bytes());
                out.push(KIND_POLL);
                out.extend_from_slice(&nonce.to_be_bytes());
                out
            }
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Frame> {
        ensure!(bytes.len() >= 5, "frame too short");
        let session = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
        match bytes[4] {
            KIND_UP => {
                ensure!(bytes.len() >= FRAME_HEADER_UP, "upstream frame too short");
                let packet = u16::from_be_bytes(bytes[5..7].try_into().unwrap());
                let index = bytes[7];
                let count = bytes[8];
                ensure!(count > 0 && index < count, "bad fragment numbering");
                Ok(Frame::Up {
                    session,
                    packet,
                    index,
                    count,
                    data: bytes[FRAME_HEADER_UP..].to_vec(),
                })
            }
            KIND_POLL => {
                ensure!(bytes.len() >= 9, "poll frame too short");
                Ok(Frame::Poll {
                    session,
                    nonce: u32::from_be_bytes(bytes[5..9].try_into().unwrap()),
                })
            }
            other => bail!("unknown frame kind {other}"),
        }
    }
}

/// Split a datagram into upstream frames, each fitting one query to `zone`.
/// `packet` wraps around freely; only equality within the reassembly window
/// matters. Returns an error only if the datagram needs more than 255
/// fragments, which a QUIC packet never does.
pub fn fragment(session: u32, packet: u16, datagram: &[u8], zone: &[Label]) -> Result<Vec<Frame>> {
    let chunk = max_upstream_payload(zone);
    ensure!(chunk > 0, "zone name leaves no room for tunnel data");
    let count = datagram.len().div_ceil(chunk).max(1);
    ensure!(
        count <= u8::MAX as usize,
        "datagram needs too many fragments"
    );
    Ok((0..count)
        .map(|i| {
            let start = i * chunk;
            let end = (start + chunk).min(datagram.len());
            Frame::Up {
                session,
                packet,
                index: i as u8,
                count: count as u8,
                data: datagram[start..end].to_vec(),
            }
        })
        .collect())
}

// ---------------------------------------------------------------------------
// Minimal DNS message. We control both ends, so this handles exactly the one
// question and the TXT answers the tunnel uses, and rejects everything else
// rather than growing into a general DNS library.
// ---------------------------------------------------------------------------

/// One DNS label: 1..=63 bytes, no NUL, no dot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Label(pub Vec<u8>);

impl Label {
    pub fn new(bytes: &[u8]) -> Result<Label> {
        ensure!(
            (1..=MAX_LABEL).contains(&bytes.len()),
            "a DNS label is 1..=63 bytes"
        );
        ensure!(
            !bytes.contains(&0) && !bytes.contains(&b'.'),
            "a label has no NUL or dot"
        );
        Ok(Label(bytes.to_vec()))
    }
}

/// Parse a dotted zone (`sync.example.net`) into labels.
pub fn parse_zone(zone: &str) -> Result<Vec<Label>> {
    let zone = zone.trim().trim_matches('.');
    ensure!(!zone.is_empty(), "empty DNS zone");
    zone.split('.').map(|l| Label::new(l.as_bytes())).collect()
}

fn encode_name(labels: &[Label]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for label in labels {
        out.push(label.0.len() as u8);
        out.extend_from_slice(&label.0);
    }
    out.push(0);
    ensure!(out.len() <= MAX_NAME, "DNS name exceeds 255 bytes");
    Ok(out)
}

/// Read a name with no compression (queries we build never compress; a
/// pointer in a response we would have written ourselves is refused).
fn read_name(packet: &[u8], mut pos: usize) -> Result<(Vec<Label>, usize)> {
    let mut labels = Vec::new();
    let mut total = 1;
    loop {
        let len = *packet.get(pos).ok_or_else(short)?;
        ensure!(len & 0xc0 == 0, "compressed names are not supported");
        pos += 1;
        if len == 0 {
            break;
        }
        total += 1 + len as usize;
        ensure!(total <= MAX_NAME, "DNS name exceeds 255 bytes");
        let end = pos + len as usize;
        ensure!(end <= packet.len(), "label runs past the packet");
        labels.push(Label(packet[pos..end].to_vec()));
        pos = end;
    }
    Ok((labels, pos))
}

fn short() -> anyhow::Error {
    anyhow::anyhow!("DNS packet truncated")
}

/// Build a query packet for `name` (data labels already prepended to the
/// zone). `id` is echoed in the answer and matches replies to queries.
pub fn encode_query(id: u16, name: &[Label]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(32);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00]); // flags: standard query, recursion desired
    out.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // an/ns/ar count
    out.extend_from_slice(&encode_name(name)?);
    out.extend_from_slice(&TYPE_TXT.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    Ok(out)
}

/// The query id and the data labels that precede `zone` in the name. Returns
/// an error if the name does not end in `zone` or carries no data labels.
pub fn decode_query(packet: &[u8], zone: &[Label]) -> Result<(u16, Vec<Label>)> {
    ensure!(packet.len() >= 12, "short DNS header");
    ensure!(packet[2] & 0x80 == 0, "not a query");
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    ensure!(
        u16::from_be_bytes([packet[4], packet[5]]) == 1,
        "expected one question"
    );
    let (labels, _) = read_name(packet, 12)?;
    ensure!(
        labels.len() > zone.len() && labels[labels.len() - zone.len()..] == zone[..],
        "query is not for this tunnel's zone"
    );
    Ok((id, labels[..labels.len() - zone.len()].to_vec()))
}

/// Build an answer echoing the question and carrying `chunks` as TXT records.
/// Caller keeps the total within [`MAX_RESPONSE`] via [`max_downstream_chunk`].
pub fn encode_response(id: u16, question: &[Label], chunks: &[Vec<u8>]) -> Result<Vec<u8>> {
    let name = encode_name(question)?;
    let mut out = Vec::with_capacity(MAX_RESPONSE);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x85, 0x00]); // QR=1, AA=1, RD=1
    out.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    out.extend_from_slice(&(chunks.len() as u16).to_be_bytes()); // ancount
    out.extend_from_slice(&[0, 0, 0, 0]); // ns/ar count
    out.extend_from_slice(&name);
    out.extend_from_slice(&TYPE_TXT.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    for chunk in chunks {
        // A TXT RR for the same name: pointer to the question's name (0xC00C),
        // type, class, TTL 0, then rdata = one or more character-strings.
        out.extend_from_slice(&[0xc0, 0x0c]);
        out.extend_from_slice(&TYPE_TXT.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes()); // TTL 0: never cache
        let rdata = txt_rdata(chunk)?;
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(&rdata);
    }
    Ok(out)
}

/// A TXT rdata: the bytes split into ≤255-byte character-strings.
fn txt_rdata(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(bytes.len() + bytes.len() / 255 + 1);
    for part in bytes.chunks(255) {
        out.push(part.len() as u8);
        out.extend_from_slice(part);
    }
    if bytes.is_empty() {
        out.push(0);
    }
    Ok(out)
}

/// The TXT chunks from a response with the given id. Other records are
/// ignored; a mismatched id is an error.
pub fn decode_response(packet: &[u8], id: u16) -> Result<Vec<Vec<u8>>> {
    ensure!(packet.len() >= 12, "short DNS header");
    ensure!(
        u16::from_be_bytes([packet[0], packet[1]]) == id,
        "response id does not match the query"
    );
    ensure!(packet[2] & 0x80 != 0, "not a response");
    let qd = u16::from_be_bytes([packet[4], packet[5]]);
    let an = u16::from_be_bytes([packet[6], packet[7]]);
    let mut pos = 12;
    for _ in 0..qd {
        let (_, next) = read_name(packet, pos)?;
        pos = next + 4; // type + class
    }
    let mut chunks = Vec::new();
    for _ in 0..an {
        // Name: a compression pointer (2 bytes) or an inline name.
        if packet.get(pos).copied().ok_or_else(short)? & 0xc0 == 0xc0 {
            pos += 2;
        } else {
            let (_, next) = read_name(packet, pos)?;
            pos = next;
        }
        ensure!(pos + 10 <= packet.len(), "truncated record header");
        let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let rdlen = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
        pos += 10;
        ensure!(pos + rdlen <= packet.len(), "rdata runs past the packet");
        let rdata = &packet[pos..pos + rdlen];
        pos += rdlen;
        if rtype == TYPE_TXT {
            chunks.push(read_txt_rdata(rdata)?);
        }
    }
    Ok(chunks)
}

fn read_txt_rdata(rdata: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(rdata.len());
    let mut pos = 0;
    while pos < rdata.len() {
        let len = rdata[pos] as usize;
        pos += 1;
        ensure!(pos + len <= rdata.len(), "TXT string runs past the rdata");
        out.extend_from_slice(&rdata[pos..pos + len]);
        pos += len;
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// base32 (RFC 4648, lowercase, no padding) for query labels: case-insensitive
// and within the letter/digit label charset, so a resolver that lowercases or
// re-cases a name cannot corrupt the data.
// ---------------------------------------------------------------------------

const B32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

pub fn b32_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(5) * 8);
    for group in input.chunks(5) {
        let mut buffer = [0u8; 5];
        buffer[..group.len()].copy_from_slice(group);
        let bits = u64::from_be_bytes([
            0, 0, 0, buffer[0], buffer[1], buffer[2], buffer[3], buffer[4],
        ]);
        let chars = (group.len() * 8).div_ceil(5);
        for i in 0..chars {
            let shift = 35 - 5 * i;
            out.push(B32[((bits >> shift) & 0x1f) as usize] as char);
        }
    }
    out
}

pub fn b32_decode(input: &str) -> Option<Vec<u8>> {
    let mut bits = 0u64;
    let mut nbits = 0;
    let mut out = Vec::with_capacity(input.len() * 5 / 8);
    for c in input.bytes() {
        let value = match c {
            b'a'..=b'z' => c - b'a',
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        } as u64;
        bits = (bits << 5) | value;
        nbits += 5;
        if nbits >= 8 {
            nbits -= 8;
            out.push((bits >> nbits) as u8);
        }
    }
    // Any leftover bits must be zero padding, not data.
    if bits & ((1 << nbits) - 1) != 0 {
        return None;
    }
    Some(out)
}

/// Pack data bytes into base32 labels (each ≤63 chars) ready to prepend to
/// the zone. The split is on fixed 63-char boundaries so decoding is the
/// reverse: strip the zone, join the labels, base32-decode.
pub fn data_labels(data: &[u8]) -> Result<Vec<Label>> {
    let encoded = b32_encode(data);
    encoded
        .as_bytes()
        .chunks(MAX_LABEL)
        .map(Label::new)
        .collect()
}

/// Recover the bytes packed by [`data_labels`] from the data labels of a
/// decoded query (the zone already stripped).
pub fn labels_data(labels: &[Label]) -> Option<Vec<u8>> {
    let mut joined = String::new();
    for label in labels {
        joined.push_str(std::str::from_utf8(&label.0).ok()?);
    }
    b32_decode(&joined)
}

// ---------------------------------------------------------------------------
// The two networking halves. Both are plain blocking threads over std UDP: no
// async, because the relay only shuttles opaque datagrams and all the QUIC
// machinery (its runtime, its crypto) lives in the endpoints on either side.
// Downstream (server→client) bytes move only when a query arrives, so the
// client polls; QUIC above recovers any loss.
// ---------------------------------------------------------------------------

use std::collections::{HashMap, VecDeque};
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// A fresh random u32 for session and query ids.
fn random_u32() -> u32 {
    let mut bytes = [0u8; 4];
    let _ = getrandom::getrandom(&mut bytes);
    u32::from_be_bytes(bytes)
}

/// Downstream fragment payload: small enough that one frame's answer fits
/// [`MAX_RESPONSE`] even when the query echoed a near-maximal name.
const DOWN_CHUNK: usize = 200;
/// Bound per-session memory against a peer that opens packets and never
/// finishes them, or a server that outruns a stalled client.
const MAX_PARTIAL_PACKETS: usize = 32;
const MAX_DOWN_QUEUE: usize = 2048;

/// Reassembles the fragments of one datagram.
struct Partial {
    count: u8,
    frags: Vec<Option<Vec<u8>>>,
    have: usize,
    at: Instant,
}

impl Partial {
    fn new(count: u8) -> Self {
        Self {
            count,
            frags: vec![None; count as usize],
            have: 0,
            at: Instant::now(),
        }
    }
    /// Add a fragment; returns the whole datagram once every fragment is in.
    fn add(&mut self, index: u8, data: Vec<u8>) -> Option<Vec<u8>> {
        let slot = self.frags.get_mut(index as usize)?;
        if slot.is_none() {
            *slot = Some(data);
            self.have += 1;
        }
        (self.have == self.count as usize)
            .then(|| self.frags.iter().flatten().flatten().copied().collect())
    }
}

/// Fragment-reassembly keyed by packet id, bounded in count and age.
#[derive(Default)]
struct Reassembler {
    partials: HashMap<u16, Partial>,
}

impl Reassembler {
    fn accept(&mut self, packet: u16, index: u8, count: u8, data: Vec<u8>) -> Option<Vec<u8>> {
        if count == 1 {
            return Some(data); // the common case: no bookkeeping
        }
        if self.partials.len() >= MAX_PARTIAL_PACKETS && !self.partials.contains_key(&packet) {
            // Evict the oldest unfinished packet.
            if let Some(&oldest) = self
                .partials
                .iter()
                .min_by_key(|(_, p)| p.at)
                .map(|(k, _)| k)
            {
                self.partials.remove(&oldest);
            }
        }
        let done = self
            .partials
            .entry(packet)
            .or_insert_with(|| Partial::new(count))
            .add(index, data);
        if done.is_some() {
            self.partials.remove(&packet);
        }
        done
    }
}

/// Server-side: bridge DNS queries to a running QUIC endpoint on loopback.
pub mod server {
    use super::*;

    const MAX_SESSIONS: usize = 256;
    const SESSION_IDLE: Duration = Duration::from_secs(180);

    struct Session {
        /// Connected to the QUIC server's loopback address.
        sock: UdpSocket,
        up: Reassembler,
        /// Downstream frames waiting for a query to carry them out.
        down: VecDeque<Frame>,
        down_packet: u16,
        last_seen: Instant,
    }

    impl Session {
        fn open(session: u32, quic: SocketAddr) -> std::io::Result<Self> {
            let local: SocketAddr = if quic.is_ipv6() {
                "[::1]:0".parse().unwrap()
            } else {
                "127.0.0.1:0".parse().unwrap()
            };
            let sock = UdpSocket::bind(local)?;
            sock.connect(quic)?;
            sock.set_nonblocking(true)?;
            let _ = session;
            Ok(Self {
                sock,
                up: Reassembler::default(),
                down: VecDeque::new(),
                down_packet: 0,
                last_seen: Instant::now(),
            })
        }

        /// Move everything the QUIC endpoint has emitted into the downstream
        /// queue as fragments, newest left for last. Non-blocking.
        fn drain_quic(&mut self, session: u32) {
            let mut buf = [0u8; 2048];
            while let Ok(n) = self.sock.recv(&mut buf) {
                if n == 0 {
                    break;
                }
                if self.down.len() >= MAX_DOWN_QUEUE {
                    self.down.pop_front(); // a stalled client; QUIC will resend
                }
                let packet = self.down_packet;
                self.down_packet = self.down_packet.wrapping_add(1);
                let datagram = &buf[..n];
                let count = datagram.len().div_ceil(DOWN_CHUNK).max(1);
                for i in 0..count {
                    let start = i * DOWN_CHUNK;
                    let end = (start + DOWN_CHUNK).min(datagram.len());
                    self.down.push_back(Frame::Up {
                        session,
                        packet,
                        index: i as u8,
                        count: count as u8,
                        data: datagram[start..end].to_vec(),
                    });
                }
            }
        }

        /// Pop as many queued downstream frames as fit one response to
        /// `question`, returning their encoded bytes as TXT chunks.
        fn response_chunks(&mut self, id: u16, question: &[Label]) -> Vec<Vec<u8>> {
            let mut chunks: Vec<Vec<u8>> = Vec::new();
            while let Some(frame) = self.down.front() {
                let mut candidate = chunks.clone();
                candidate.push(frame.encode());
                match encode_response(id, question, &candidate) {
                    Ok(packet) if packet.len() <= MAX_RESPONSE => {
                        chunks = candidate;
                        self.down.pop_front();
                    }
                    _ => break,
                }
            }
            chunks
        }
    }

    /// Run until `stop` is set. `dns_bind` is where clients send (e.g.
    /// `0.0.0.0:53`); `quic` is the loopback address of the QUIC server this
    /// bridges to; `zone` is the suffix every query must carry.
    pub fn bridge(
        dns_bind: SocketAddr,
        quic: SocketAddr,
        zone: Vec<Label>,
        stop: Arc<AtomicBool>,
    ) -> Result<(SocketAddr, JoinHandle<()>)> {
        let socket = UdpSocket::bind(dns_bind)
            .with_context(|| format!("bind DNS listener on {dns_bind}"))?;
        socket.set_read_timeout(Some(Duration::from_millis(200)))?;
        let bound = socket.local_addr()?;
        let join = std::thread::Builder::new()
            .name("rbq-dns-bridge".into())
            .spawn(move || serve(socket, quic, zone, stop))?;
        Ok((bound, join))
    }

    fn serve(socket: UdpSocket, quic: SocketAddr, zone: Vec<Label>, stop: Arc<AtomicBool>) {
        let mut sessions: HashMap<u32, Session> = HashMap::new();
        let mut buf = [0u8; 1500];
        while !stop.load(Ordering::Relaxed) {
            let (n, from) = match socket.recv_from(&mut buf) {
                Ok(pair) => pair,
                Err(_) => {
                    sweep(&mut sessions);
                    continue;
                }
            };
            let Ok((id, labels)) = decode_query(&buf[..n], &zone) else {
                continue; // not ours, or malformed: stay quiet, like a real NS
            };
            let Some(frame) = labels_data(&labels).and_then(|b| Frame::decode(&b).ok()) else {
                continue;
            };
            let (session_id, question) = (frame_session(&frame), labels);
            if !sessions.contains_key(&session_id) {
                // A new session id. `session_id` is chosen by the far side, so
                // a hostile network can flood distinct ids; keep the table —
                // and the UDP socket each session holds — bounded regardless.
                make_room(&mut sessions);
                match Session::open(session_id, quic) {
                    Ok(session) => {
                        sessions.insert(session_id, session);
                    }
                    Err(_) => continue,
                }
            }
            let session = sessions.get_mut(&session_id).expect("just inserted");
            session.last_seen = Instant::now();
            if let Frame::Up {
                packet,
                index,
                count,
                data,
                ..
            } = frame
                && let Some(datagram) = session.up.accept(packet, index, count, data)
            {
                let _ = session.sock.send(&datagram);
            }
            session.drain_quic(session_id);
            // Give QUIC a beat to answer the datagram we just forwarded, so
            // its reply can ride back on this same response instead of only
            // the next poll.
            if session.down.is_empty() {
                std::thread::sleep(Duration::from_millis(1));
                session.drain_quic(session_id);
            }
            let chunks = session.response_chunks(id, &question);
            if let Ok(response) = encode_response(id, &question, &chunks) {
                let _ = socket.send_to(&response, from);
            }
        }
    }

    fn sweep(sessions: &mut HashMap<u32, Session>) {
        let now = Instant::now();
        sessions.retain(|_, s| now.duration_since(s.last_seen) < SESSION_IDLE);
    }

    /// Make space for one more session without letting the table exceed
    /// [`MAX_SESSIONS`]. Idle sessions go first; if none are idle (a flood of
    /// fresh ids) the least recently seen is evicted, so the fd count a
    /// hostile peer can drive is capped. A dropped session just loses its
    /// QUIC association, which that client re-establishes.
    fn make_room(sessions: &mut HashMap<u32, Session>) {
        if sessions.len() < MAX_SESSIONS {
            return;
        }
        sweep(sessions);
        while sessions.len() >= MAX_SESSIONS {
            let Some(oldest) = sessions
                .iter()
                .min_by_key(|(_, s)| s.last_seen)
                .map(|(k, _)| *k)
            else {
                break;
            };
            sessions.remove(&oldest);
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn the_session_table_stays_bounded_under_a_flood_of_ids() {
            // A discard address; a UDP socket connects to it without any
            // listener, which is all `Session::open` needs.
            let quic: SocketAddr = "127.0.0.1:9".parse().unwrap();
            let mut sessions: HashMap<u32, Session> = HashMap::new();
            // Far more distinct ids than the cap, as a flood would send.
            for id in 0..(MAX_SESSIONS as u32 * 4) {
                make_room(&mut sessions);
                if let Ok(session) = Session::open(id, quic) {
                    sessions.insert(id, session);
                }
                assert!(
                    sessions.len() <= MAX_SESSIONS,
                    "a flood of {} ids grew the table to {}",
                    id + 1,
                    sessions.len()
                );
            }
        }
    }
}

/// Client-side: a relay the local QUIC client talks to over loopback, which
/// carries its datagrams to the DNS server and back.
pub mod client {
    use super::*;

    /// A running relay. The QUIC client connects to `local` (a loopback UDP
    /// address); dropping the handle or setting the stop flag ends it.
    pub struct Relay {
        pub local: SocketAddr,
        stop: Arc<AtomicBool>,
        join: Option<JoinHandle<()>>,
    }

    impl Relay {
        pub fn stop(mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
        }
    }

    impl Drop for Relay {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
        }
    }

    /// Start a relay to `server` (the DNS server's UDP address) for `zone`.
    pub fn relay(server: SocketAddr, zone: Vec<Label>) -> Result<Relay> {
        ensure!(max_upstream_payload(&zone) > 0, "zone name is too long");
        // Faces the local QUIC client.
        let facing = UdpSocket::bind("127.0.0.1:0").context("bind the loopback relay socket")?;
        facing.set_read_timeout(Some(Duration::from_millis(5)))?;
        let local = facing.local_addr()?;
        // Faces the DNS server.
        let net_local: SocketAddr = if server.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let net = UdpSocket::bind(net_local).context("open the DNS client socket")?;
        net.connect(server)
            .with_context(|| format!("reach the DNS server {server}"))?;
        net.set_read_timeout(Some(Duration::from_secs(2)))?;
        let stop = Arc::new(AtomicBool::new(false));
        let join = {
            let stop = stop.clone();
            std::thread::Builder::new()
                .name("rbq-dns-relay".into())
                .spawn(move || drive(facing, net, zone, stop))?
        };
        Ok(Relay {
            local,
            stop,
            join: Some(join),
        })
    }

    fn drive(facing: UdpSocket, net: UdpSocket, zone: Vec<Label>, stop: Arc<AtomicBool>) {
        let session = random_u32();
        let mut peer: Option<SocketAddr> = None;
        let mut down = Reassembler::default();
        let mut id: u16 = 0;
        let mut buf = [0u8; 2048];
        while !stop.load(Ordering::Relaxed) {
            // Carry one upstream datagram if the QUIC client sent one, else
            // poll to pull anything the server has for us.
            let frames = match facing.recv_from(&mut buf) {
                Ok((n, from)) => {
                    peer = Some(from);
                    fragment(session, id, &buf[..n], &zone).unwrap_or_default()
                }
                Err(_) => vec![Frame::Poll {
                    session,
                    nonce: random_u32(),
                }],
            };
            let mut got_downstream = false;
            for frame in frames {
                id = id.wrapping_add(1);
                let mut name = match data_labels(&frame.encode()) {
                    Ok(labels) => labels,
                    Err(_) => continue,
                };
                name.extend(zone.iter().cloned());
                let Ok(query) = encode_query(id, &name) else {
                    continue;
                };
                if net.send(&query).is_err() {
                    continue;
                }
                let Ok(n) = net.recv(&mut buf) else {
                    continue; // timeout: QUIC's own timers will retry
                };
                let Ok(chunks) = decode_response(&buf[..n], id) else {
                    continue;
                };
                for chunk in chunks {
                    if let Ok(Frame::Up {
                        packet,
                        index,
                        count,
                        data,
                        ..
                    }) = Frame::decode(&chunk)
                        && let Some(datagram) = down.accept(packet, index, count, data)
                        && let Some(peer) = peer
                    {
                        got_downstream = true;
                        let _ = facing.send_to(&datagram, peer);
                    }
                }
            }
            // Nothing moving: ease off the poll so an idle link does not spin.
            if !got_downstream {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }
}

fn frame_session(frame: &Frame) -> u32 {
    match frame {
        Frame::Up { session, .. } | Frame::Poll { session, .. } => *session,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zone() -> Vec<Label> {
        parse_zone("s.example.net").unwrap()
    }

    #[test]
    fn base32_round_trips_and_rejects_bad_padding() {
        for case in [
            &b""[..],
            b"f",
            b"fo",
            b"foo",
            b"foob",
            b"fooba",
            b"foobar",
            &[0u8, 255, 1, 254, 128, 7, 42],
        ] {
            assert_eq!(b32_decode(&b32_encode(case)).unwrap(), case, "{case:?}");
        }
        // Case folding never corrupts data.
        assert_eq!(
            b32_decode(&b32_encode(b"hello").to_uppercase()).unwrap(),
            b"hello"
        );
        assert!(b32_decode("!").is_none());
        // 'h' = 7 = 00111: two bits of data, three leftover non-zero bits.
        assert!(
            b32_decode("ah").is_none(),
            "non-zero leftover bits are rejected"
        );
    }

    #[test]
    fn data_labels_split_at_63_and_round_trip() {
        let data: Vec<u8> = (0..200).map(|i| (i * 7) as u8).collect();
        let labels = data_labels(&data).unwrap();
        assert!(labels.iter().all(|l| (1..=MAX_LABEL).contains(&l.0.len())));
        assert_eq!(labels_data(&labels).unwrap(), data);
    }

    #[test]
    fn query_round_trips_and_strips_the_zone() {
        let data = b"a tunnel frame's bytes";
        let mut name = data_labels(data).unwrap();
        name.extend(zone());
        let packet = encode_query(0x1234, &name).unwrap();
        let (id, labels) = decode_query(&packet, &zone()).unwrap();
        assert_eq!(id, 0x1234);
        assert_eq!(labels_data(&labels).unwrap(), data);
        // A query for another zone is refused.
        assert!(decode_query(&packet, &parse_zone("other.net").unwrap()).is_err());
    }

    #[test]
    fn response_round_trips_txt_chunks() {
        let question = {
            let mut n = data_labels(b"poll").unwrap();
            n.extend(zone());
            n
        };
        let chunks = vec![
            vec![0u8, 1, 2, 3],
            b"second answer, longer than a few bytes".to_vec(),
        ];
        let packet = encode_response(0x9abc, &question, &chunks).unwrap();
        assert!(packet.len() <= MAX_RESPONSE, "{} bytes", packet.len());
        assert_eq!(decode_response(&packet, 0x9abc).unwrap(), chunks);
        // A wrong id (a stale or spoofed answer) is refused.
        assert!(decode_response(&packet, 0x0000).is_err());
    }

    #[test]
    fn long_txt_rdata_splits_into_255_byte_strings() {
        let chunk = vec![7u8; 300];
        let packet = encode_response(1, &zone(), std::slice::from_ref(&chunk)).unwrap();
        assert_eq!(decode_response(&packet, 1).unwrap(), vec![chunk]);
    }

    #[test]
    fn fragmentation_covers_the_datagram_and_reassembles() {
        let chunk = max_upstream_payload(&zone());
        assert!(chunk > 0 && chunk < 255, "a conservative per-query budget");
        let datagram: Vec<u8> = (0..chunk * 3 + 11).map(|i| (i % 251) as u8).collect();
        let frames = fragment(0xdead_beef, 42, &datagram, &zone()).unwrap();
        assert_eq!(frames.len(), 4);
        // Each frame fits a real query to the zone.
        let mut reassembled = vec![Vec::new(); frames.len()];
        for frame in &frames {
            let mut name = data_labels(&frame.encode()).unwrap();
            name.extend(zone());
            let packet = encode_query(1, &name).unwrap();
            let (_, labels) = decode_query(&packet, &zone()).unwrap();
            let decoded = Frame::decode(&labels_data(&labels).unwrap()).unwrap();
            let Frame::Up {
                session,
                packet: p,
                index,
                count,
                data,
            } = decoded
            else {
                panic!("expected an upstream frame");
            };
            assert_eq!((session, p, count), (0xdead_beef, 42, frames.len() as u8));
            reassembled[index as usize] = data;
        }
        assert_eq!(reassembled.concat(), datagram);
    }

    #[test]
    fn quic_runs_over_the_dns_tunnel_end_to_end() {
        use crate::transport::quic::{Identity, QuicLink};
        use crate::transport::{Link, Server, Service, Target};
        use std::sync::atomic::AtomicBool;

        let dir = tempfile::tempdir().unwrap();
        let storage = crate::FsObjectStorage::open(dir.path().join("store")).unwrap();
        let identity = Identity::generate().unwrap();
        let token = "a".repeat(32);
        let service = Service::new(
            Arc::new(storage),
            token.clone(),
            Arc::new(AtomicBool::new(false)),
        );
        let server = Server::bind_quic("127.0.0.1", 0, service, &identity).unwrap();
        let Target::Quic { port: qport, .. } = &server.target else {
            unreachable!("bind_quic yields a QUIC target")
        };
        let quic_loopback: SocketAddr = format!("127.0.0.1:{qport}").parse().unwrap();

        // The DNS bridge in front of the real QUIC server, and a client relay
        // in front of the real QUIC client. Neither endpoint knows DNS is
        // between them.
        let zone = parse_zone("s.rbq.invalid").unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let (dns_addr, bridge) = server::bridge(
            "127.0.0.1:0".parse().unwrap(),
            quic_loopback,
            zone.clone(),
            stop.clone(),
        )
        .unwrap();
        let relay = client::relay(dns_addr, zone).unwrap();

        // The client still pins the real server's key, over loopback to the
        // relay. A full QUIC handshake, then a put and a get, all over DNS.
        let mut link =
            QuicLink::connect("127.0.0.1", relay.local.port(), identity.peer_id(), token).unwrap();
        assert!(link.status().is_ok(), "status over the DNS tunnel");
        let digest = crate::wire::sha256_hex(b"hello over dns");
        let key = format!("mneme/v1/chunks/sha256/{}/{digest}", &digest[..2]);
        assert!(link.put(&key, b"hello over dns").unwrap());
        assert_eq!(link.get(&key).unwrap(), b"hello over dns");

        drop(link);
        relay.stop();
        stop.store(true, Ordering::Relaxed);
        let _ = bridge.join();
        assert!(server.shutdown(), "the QUIC server thread must not panic");
    }

    #[test]
    fn frames_encode_and_reject_malformed() {
        let up = Frame::Up {
            session: 1,
            packet: 2,
            index: 1,
            count: 3,
            data: vec![9, 9],
        };
        assert_eq!(Frame::decode(&up.encode()).unwrap(), up);
        let poll = Frame::Poll {
            session: 7,
            nonce: 0xaabbccdd,
        };
        assert_eq!(Frame::decode(&poll.encode()).unwrap(), poll);
        assert!(Frame::decode(&[0, 0, 0, 0]).is_err());
        assert!(Frame::decode(&[0, 0, 0, 0, 9]).is_err(), "unknown kind");
        // index >= count is rejected so reassembly indices stay in bounds.
        let mut bad = up.encode();
        bad[7] = 5; // index 5, count 3
        assert!(Frame::decode(&bad).is_err());
    }
}
