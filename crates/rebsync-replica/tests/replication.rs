//! All data and credentials in this module are explicitly synthetic fixtures.
use anyhow::Result;
use rebsync_core::wire::sha256_hex;
use rebsync_replica::codec::*;
use rebsync_replica::*;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

const ID: &str = "00000000-0000-0000-0000-000000000001";
fn token() -> String {
    format!("rbs_{}", "a".repeat(64))
}
fn policy() -> RetryPolicy {
    RetryPolicy {
        attempts: 2,
        initial_delay: Duration::ZERO,
    }
}
fn local(dir: &tempfile::TempDir, name: &str) -> LocalReplica {
    LocalReplica::open(dir.path().join(name)).unwrap()
}
fn entries(replica: &dyn Replica) -> Vec<ObjectInfo> {
    let mut result = Vec::new();
    let mut after = None;
    loop {
        let page = replica.list(after.as_deref(), 100).unwrap();
        result.extend(page.objects);
        if page.next_after.is_none() {
            break;
        }
        after = page.next_after;
    }
    result
}

#[test]
fn divergent_local_replicas_converge_commutatively_and_resume() -> Result<()> {
    for reverse in [false, true] {
        let dir = tempfile::tempdir()?;
        let a = local(&dir, "a");
        let b = local(&dir, "b");
        let checkpoints = Checkpoints::open(dir.path().join("checkpoints"))?;
        for n in 0..105 {
            a.append(
                &format!("a/{n:04}"),
                format!("synthetic left {n}").as_bytes(),
            )?;
        }
        b.append("b/first", b"synthetic right")?;
        let (left, right): (&dyn Replica, &dyn Replica) = if reverse { (&b, &a) } else { (&a, &b) };
        let mut peer = Peer::new("synthetic enrollment", left, right, &checkpoints, policy())?;
        assert_eq!(peer.status()?, PeerState::Diverged);
        let report = peer.sync()?;
        assert_eq!(report.pulled + report.pushed, 106);
        assert_eq!(report.after, PeerState::InSync);
        let report = peer.sync()?;
        assert_eq!(report.pulled + report.pushed, 0);
        drop(peer);
        // Insert before the saved listing cursor: resume must not skip it.
        a.append("0/earlier", b"synthetic newly inserted earlier key")?;
        let mut peer = Peer::new("synthetic enrollment", left, right, &checkpoints, policy())?;
        assert!(peer.checkpoint().last_good_at.is_some());
        peer.sync()?;
        assert_eq!(
            entries(&a)
                .iter()
                .map(|o| (&o.key, &o.sha256))
                .collect::<Vec<_>>(),
            entries(&b)
                .iter()
                .map(|o| (&o.key, &o.sha256))
                .collect::<Vec<_>>()
        );
        assert_eq!(entries(&a).len(), 107);
    }
    Ok(())
}
#[test]
fn conflict_preflight_and_observe_only_never_overwrite() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let a = local(&dir, "a");
    let b = local(&dir, "b");
    let checkpoints = Checkpoints::open(dir.path().join("checkpoints"))?;
    a.append("same", b"left")?;
    b.append("same", b"right")?;
    a.append("missing", b"synthetic")?;
    let mut peer = Peer::new("conflict", &a, &b, &checkpoints, policy())?;
    assert_eq!(
        peer.sync().unwrap_err().downcast_ref::<Failure>(),
        Some(&Failure::Conflict)
    );
    assert!(b.read("missing").is_err());
    assert_eq!(a.read("same")?, b"left");
    let c = local(&dir, "c");
    let observer = LocalReplica::observe(dir.path().join("b"))?;
    let mut peer = Peer::new("observe", &c, &observer, &checkpoints, policy())?;
    peer.sync()?; // Pulling from an observe-only source is allowed.
    c.append("new", b"synthetic")?;
    assert_eq!(
        peer.sync().unwrap_err().downcast_ref::<Failure>(),
        Some(&Failure::ReadOnly)
    );
    assert!(observer.append("new", b"synthetic").is_err());
    Ok(())
}

#[derive(Default)]
struct ServerState {
    objects: BTreeMap<String, Vec<u8>>,
    packs: bool,
    encoding: String,
    force_status: Option<u16>,
    tamper: bool,
    requests: usize,
    pack_reads: usize,
    pack_writes: usize,
    compressed_writes: usize,
    refuse_compression: bool,
}
struct Server {
    endpoint: String,
    state: Arc<Mutex<ServerState>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl Server {
    fn new(packs: bool, encoding: &str) -> Self {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}/api/rbq/{ID}", server.server_addr());
        let state = Arc::new(Mutex::new(ServerState {
            packs,
            encoding: encoding.into(),
            ..Default::default()
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let s = state.clone();
        let stopping = stop.clone();
        let ep = endpoint.clone();
        let thread = std::thread::spawn(move || {
            while !stopping.load(Ordering::Relaxed) {
                let Some(mut req) = server.recv_timeout(Duration::from_millis(25)).unwrap() else {
                    continue;
                };
                let mut s = s.lock().unwrap();
                s.requests += 1;
                let header = |name: &'static str| {
                    req.headers()
                        .iter()
                        .find(|h| h.field.equiv(name))
                        .map(|h| h.value.as_str().to_owned())
                };
                // Compare without including a credential in assertion diagnostics.
                assert!(header("Authorization").as_deref() == Some(&format!("Bearer {}", token())));
                let content_encoding = header("Content-Encoding").unwrap_or("identity".into());
                let expected = header("x-content-sha256");
                let accepts = header("Accept-Encoding").unwrap_or_default();
                let content_type = header("Content-Type").unwrap_or_default();
                let url = url::Url::parse(&format!("http://localhost{}", req.url())).unwrap();
                let path = url
                    .path()
                    .strip_prefix(&format!("/api/rbq/{ID}"))
                    .unwrap()
                    .to_owned();
                let method = req.method().as_str().to_owned();
                let mut raw = Vec::new();
                req.as_reader().read_to_end(&mut raw).unwrap();
                let mut status = 200;
                let mut media = "application/json";
                let mut digest_header = None;
                let logical;
                if let Some(code) = s.force_status {
                    status = code;
                    logical = token().into_bytes();
                } else if s.refuse_compression && content_encoding != "identity" {
                    status = 415;
                    logical = Vec::new();
                } else {
                    let input = decompress(&raw, &content_encoding, MAX_PACK_BYTES).unwrap();
                    if method == "PUT" || method == "POST" {
                        assert_eq!(expected, Some(sha256_hex(&input)));
                    }
                    if content_encoding != "identity" {
                        s.compressed_writes += 1;
                    }
                    logical = match (method.as_str(),path.as_str()) {
                        ("GET", "") => serde_json::to_vec(&json!({"schema":"ragbaz.rbq-repository.v1","private":true,"repository_id":ID,"endpoint":ep,"capabilities":{PACK_CAPABILITY:s.packs,"content_encodings":[s.encoding,"identity"]},"limits":{"object_bytes":262144}})).unwrap(),
                        ("GET","/objects") => {
                            let query: BTreeMap<_,_> = url.query_pairs().into_owned().collect();
                            assert_eq!(query.get("prefix").map(String::as_str),Some(""));
                            let after = query.get("after");
                            let limit: usize = query["limit"].parse().unwrap();
                            let all: Vec<_> = s.objects.iter().filter(|(k,_)| after.is_none_or(|a| *k > a)).collect();
                            let objects: Vec<_> = all.iter().take(limit).map(|(k,b)| json!({"key":k,"sha256":sha256_hex(b),"size_bytes":b.len(),"created_at":"2026-12-26T00:00:00.000Z"})).collect();
                            let next = if all.len() > limit { Some(all[limit-1].0.clone()) } else { None };
                            serde_json::to_vec(&json!({"objects":objects,"next_after":next})).unwrap()
                        }
                        ("POST","/replica-packs/read") => {
                            s.pack_reads += 1;
                            let v: Value = serde_json::from_slice(&input).unwrap();
                            let objects: Vec<_> = v["keys"].as_array().unwrap().iter().map(|k| Object { key:k.as_str().unwrap().into(),bytes:s.objects[k.as_str().unwrap()].clone() }).collect();
                            media = "application/cbor";
                            let bytes = cbor_encode(&pack_value(&objects).unwrap()).unwrap();
                            digest_header = Some(sha256_hex(&bytes)); bytes
                        }
                        ("PUT","/replica-packs") => {
                            s.pack_writes += 1; assert_eq!(content_type,"application/cbor");
                            let objects = unpack(cbor_decode(&input).unwrap()).unwrap();
                            let mut acks = Vec::new();
                            for o in objects {
                                if s.objects.get(&o.key).is_some_and(|b| b != &o.bytes) { status = 409; break; }
                                let created = !s.objects.contains_key(&o.key);
                                acks.push(json!({"key":o.key,"sha256":sha256_hex(&o.bytes),"size_bytes":o.bytes.len(),"created":created}));
                                s.objects.insert(o.key,o.bytes);
                            }
                            serde_json::to_vec(&json!({"objects":acks})).unwrap()
                        }
                        ("GET",p) if p.starts_with("/objects/") => {
                            media = "application/octet-stream";
                            if let Some(bytes) = s.objects.get(&p[9..]) { digest_header = Some(sha256_hex(bytes)); bytes.clone() }
                            else { status = 404; Vec::new() }
                        }
                        ("PUT",p) if p.starts_with("/objects/") => {
                            assert_eq!(content_type,"application/octet-stream");
                            assert!(input.len() <= 262144);
                            let k = &p[9..];
                            let created = !s.objects.contains_key(k);
                            if s.objects.get(k).is_some_and(|b| b != &input) { status = 409; Vec::new() }
                            else {
                                status = if created {201} else {200};
                                let v = json!({"key":k,"sha256":sha256_hex(&input),"size_bytes":input.len(),"created":created});
                                s.objects.insert(k.into(),input); serde_json::to_vec(&v).unwrap()
                            }
                        }
                        _ => { status = 404; Vec::new() }
                    };
                }
                let mut body = logical;
                if s.tamper && digest_header.is_some() {
                    body.push(0);
                }
                let encoding =
                    if body.len() >= 256 && accepts.contains(&s.encoding) && !s.encoding.is_empty()
                    {
                        s.encoding.as_str()
                    } else {
                        "identity"
                    };
                let wire = compress(&body, encoding).unwrap();
                let h = |k: &str, v: &str| tiny_http::Header::from_bytes(k, v).unwrap();
                let mut response = tiny_http::Response::from_data(wire)
                    .with_status_code(status)
                    .with_header(h("Content-Type", media))
                    .with_header(h("Content-Encoding", encoding));
                if let Some(digest) = digest_header {
                    response.add_header(h("x-content-sha256", &digest));
                }
                if (300..400).contains(&status) {
                    response.add_header(h("Location", "http://127.0.0.1:1/leak"));
                }
                req.respond(response).unwrap();
            }
        });
        Self {
            endpoint,
            state,
            stop,
            thread: Some(thread),
        }
    }
    fn client(&self, policy: CompressionPolicy) -> HttpReplica {
        HttpReplica::connect(
            &self.endpoint,
            Token::from_keystore(token()).unwrap(),
            true,
            policy,
        )
        .unwrap()
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.take().unwrap().join().unwrap();
    }
}

#[test]
fn http_converges_with_packs_or_legacy_and_reports_measured_sizes() -> Result<()> {
    for (packs, encoding) in [(false, "identity"), (false, "gzip"), (true, "zstd")] {
        let dir = tempfile::tempdir()?;
        let a = local(&dir, "a");
        let checkpoints = Checkpoints::open(dir.path().join("checkpoints"))?;
        let server = Server::new(packs, encoding);
        for n in 0..32 {
            let data = serde_json::to_vec(
                &json!({"schema":"synthetic.measurement.v1","seq":n,"body":{"text":"synthetic non-secret reconciliation measurement ".repeat(8)}}),
            )?;
            a.append(&format!("synthetic/local/{n:04}"), &data)?;
            server
                .state
                .lock()
                .unwrap()
                .objects
                .insert(format!("synthetic/remote/{n:04}"), data);
        }
        let remote = server.client(CompressionPolicy::PublicData);
        let mut peer = Peer::new("http", &a, &remote, &checkpoints, policy())?;
        let report = peer.sync()?;
        assert_eq!((report.pulled, report.pushed), (32, 32));
        assert_eq!(report.after, PeerState::InSync);
        let wire = remote.wire_bytes();
        println!(
            "MEASURE reconcile N=64 packs={packs} encoding={encoding}: HTTP entity sent={} received={} total={} requests={}",
            wire.sent,
            wire.received,
            wire.sent + wire.received,
            server.state.lock().unwrap().requests
        );
        let s = server.state.lock().unwrap();
        assert_eq!(s.objects.len(), 64);
        if packs {
            assert_eq!((s.pack_reads, s.pack_writes), (4, 4));
        }
        if encoding != "identity" {
            assert!(s.compressed_writes > 0);
        }
        drop(s);
        let second = peer.sync()?;
        assert_eq!((second.pulled, second.pushed), (0, 0));
    }
    Ok(())
}

#[test]
fn transport_failure_preserves_local_data_last_good_and_bounded_retries() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let a = local(&dir, "a");
    let checkpoints = Checkpoints::open(dir.path().join("checkpoints"))?;
    let server = Server::new(false, "identity");
    let remote = server.client(CompressionPolicy::Disabled);
    let mut peer = Peer::new("offline", &a, &remote, &checkpoints, policy())?;
    peer.sync()?;
    let last = peer.checkpoint().last_good_at.clone();
    let prior = server.state.lock().unwrap().requests;
    server.state.lock().unwrap().force_status = Some(503);
    assert!(peer.sync().is_err());
    assert_eq!(server.state.lock().unwrap().requests - prior, 2);
    assert_eq!(
        peer.state(),
        &PeerState::Unreachable {
            last_good_at: last.clone()
        }
    );
    drop(server);
    assert!(peer.sync().is_err());
    a.append("offline", b"synthetic offline write")?;
    assert_eq!(a.read("offline")?, b"synthetic offline write");
    assert_eq!(peer.state(), &PeerState::Unreachable { last_good_at: last });
    Ok(())
}
#[test]
fn rejects_tampering_redirects_and_never_exposes_tokens() -> Result<()> {
    let server = Server::new(false, "zstd");
    let remote = server.client(CompressionPolicy::PublicData);
    let secret = Token::from_keystore(token())?;
    assert!(!format!("{secret:?} {secret} {remote:?}").contains(&token()));
    server
        .state
        .lock()
        .unwrap()
        .objects
        .insert("a".into(), b"synthetic".to_vec());
    server.state.lock().unwrap().tamper = true;
    assert_eq!(
        remote.read("a").unwrap_err().downcast_ref::<Failure>(),
        Some(&Failure::Integrity)
    );
    for status in [302, 401, 403, 404, 409, 413, 500] {
        server.state.lock().unwrap().force_status = Some(status);
        let before = server.state.lock().unwrap().requests;
        let error = remote.describe().unwrap_err();
        assert!(!format!("{error:?} {error:#}").contains(&token()));
        assert_eq!(server.state.lock().unwrap().requests, before + 1);
    }
    for endpoint in [
        format!("http://example.org/api/rbq/{ID}"),
        format!("https://{}@example.org/api/rbq/{ID}", token()),
        format!("https://example.org/api/rbq/{ID}?{}", token()),
    ] {
        let error = HttpReplica::connect(
            &endpoint,
            Token::from_keystore(token())?,
            true,
            CompressionPolicy::Disabled,
        )
        .unwrap_err();
        assert!(!format!("{error:?}").contains(&token()));
    }
    Ok(())
}
#[test]
fn encoding_rejection_retries_identity_and_observer_sends_no_write() -> Result<()> {
    let server = Server::new(false, "zstd");
    server.state.lock().unwrap().refuse_compression = true;
    let remote = server.client(CompressionPolicy::PublicData);
    remote.describe()?;
    remote.append("a", &vec![42; 2048])?;
    assert_eq!(remote.read("a")?, vec![42; 2048]);
    let readonly = HttpReplica::connect(
        &server.endpoint,
        Token::from_keystore(token())?,
        false,
        CompressionPolicy::Disabled,
    )?;
    let prior = server.state.lock().unwrap().requests;
    assert!(readonly.append("b", b"x").is_err());
    assert_eq!(server.state.lock().unwrap().requests, prior);
    Ok(())
}
#[test]
fn restricted_cbor_and_bounded_decompression() -> Result<()> {
    let value = json!({"a":null,"longer":[true,false,i64::MIN,u64::MAX,"å雪"]});
    let bytes = cbor_encode(&value)?;
    assert_eq!(cbor_decode(&bytes)?, value);
    for bad in [
        &[0x18, 0x01][..],
        &[0x9f, 0xff],
        &[0xa2, 0x61, b'a', 0, 0x61, b'a', 1],
        &[0xc0, 0],
        &[0x41, 0],
        &[0xfa, 0, 0, 0, 0],
        &[0x80, 0],
    ] {
        assert!(cbor_decode(bad).is_err());
    }
    assert!(cbor_encode(&json!(1.5)).is_err());
    for encoding in ["zstd", "gzip", "identity"] {
        let bytes = compress(&vec![0; 10000], encoding)?;
        assert!(decompress(&bytes, encoding, 100).is_err());
        assert_eq!(decompress(&bytes, encoding, 10000)?.len(), 10000);
    }
    Ok(())
}

#[test]
fn pieces_resume_after_partial_commit_and_lost_ack() -> Result<()> {
    use rbq_piece_store::{LocalRepository, PieceStore};
    use std::cell::Cell;
    struct Cut<'a>(&'a LocalRepository, Cell<usize>);
    impl Replica for Cut<'_> {
        fn writable(&self) -> bool {
            true
        }
        fn describe(&self) -> Result<Capabilities> {
            self.0.describe()
        }
        fn list(&self, after: Option<&str>, limit: usize) -> Result<Page> {
            self.0.list(after, limit)
        }
        fn read(&self, key: &str) -> Result<Vec<u8>> {
            self.0.read(key)
        }
        fn append(&self, key: &str, bytes: &[u8]) -> Result<()> {
            let left = self.1.get();
            if left == 0 {
                return Err(Failure::Unreachable.into());
            }
            self.0.append(key, bytes)?;
            self.1.set(left - 1);
            if left == 1 {
                return Err(Failure::Unreachable.into());
            }
            Ok(())
        }
    }
    let dir = tempfile::tempdir()?;
    let domain = "0123456789abcdef0123456789abcdef";
    let a = LocalRepository::open(dir.path().join("a"), ID, false)?;
    let b = LocalRepository::open(dir.path().join("b"), ID, false)?;
    let store = PieceStore::new(&a, domain)?;
    let data: Vec<u8> = (0..1_200_000u32)
        .map(|i| (i.wrapping_mul(1234567) >> 16) as u8)
        .collect();
    let pin = store.put_draft("piece:123", &data, None)?;
    let total = entries(&a).len();
    assert!(total > 3);
    {
        let checkpoints = Checkpoints::open(dir.path().join("state"))?;
        let cut = Cut(&b, Cell::new(3));
        let mut peer = Peer::new("recover", &a, &cut, &checkpoints, policy())?;
        assert!(peer.sync().is_err());
        assert_eq!(entries(&b).len(), 3);
        assert!(matches!(peer.state(), PeerState::Unreachable { .. }));
    }
    let checkpoints = Checkpoints::open(dir.path().join("state"))?;
    let reopened = LocalRepository::open(dir.path().join("b"), ID, false)?;
    let mut peer = Peer::new("recover", &a, &reopened, &checkpoints, policy())?;
    assert_eq!(peer.sync()?.pushed, total - 3);
    assert_eq!(
        PieceStore::new(&reopened, domain)?.get("piece:123", &pin)?,
        data
    );
    assert_eq!(peer.sync()?.pushed, 0);
    Ok(())
}
