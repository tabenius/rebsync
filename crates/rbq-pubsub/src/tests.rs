//! All authors, bodies, topics and timestamps in this module are synthetic fixtures.
use super::*;
const TOPIC: &str = "piece:abcdef/comments";
fn bus(id: char) -> Arc<PubSub> {
    Arc::new(
        PubSub::new(
            Arc::new(MemoryRepository::default()),
            &format!("replica:{}", id.to_string().repeat(16)),
            false,
        )
        .unwrap(),
    )
}
fn take(bus: &Arc<PubSub>) -> Vec<Entry> {
    let mut sub = bus.subscribe(TOPIC, None).unwrap();
    let mut out = Vec::new();
    while let Some(e) = sub.next_timeout(Duration::ZERO).unwrap() {
        out.push(e)
    }
    out
}
fn send(dst: &PubSub, entries: &[Entry]) {
    dst.ingest(&Segment::encode(entries).unwrap()).unwrap();
}
#[test]
fn offline_merge_cursor_and_idempotence() {
    let a = bus('a');
    let b = bus('b');
    a.publish(TOPIC, "comment.add", json!({"text":"synthetic first"}))
        .unwrap();
    let mut sub = a.subscribe(TOPIC, None).unwrap();
    let first = sub.next_timeout(Duration::ZERO).unwrap().unwrap();
    send(&b, &take(&a));
    b.publish(TOPIC, "comment.add", json!({"text":"synthetic second"}))
        .unwrap();
    let entries = take(&b);
    send(&a, &entries);
    send(&a, &entries);
    let second = sub.next_timeout(Duration::ZERO).unwrap().unwrap();
    assert_eq!(second.parents, vec![first.digest]);
    assert!(sub.next_timeout(Duration::ZERO).unwrap().is_none());
    let cursor: Cursor =
        serde_json::from_slice(&serde_json::to_vec(&sub.cursor()).unwrap()).unwrap();
    let mut resumed = a.subscribe(TOPIC, Some(cursor)).unwrap();
    assert!(resumed.next_timeout(Duration::ZERO).unwrap().is_none());
    a.publish(TOPIC, "comment.add", json!({})).unwrap();
    assert_eq!(
        resumed
            .next_timeout(Duration::ZERO)
            .unwrap()
            .unwrap()
            .lamport,
        3
    );
}
#[test]
fn missing_parent_held_then_released() {
    let a = bus('a');
    let b = bus('b');
    for _ in 0..3 {
        a.publish(TOPIC, "comment.add", json!({})).unwrap();
    }
    let entries = take(&a);
    send(&b, &entries[1..]);
    assert_eq!(
        b.missing_parents(TOPIC).unwrap(),
        BTreeSet::from([entries[0].digest.clone()])
    );
    assert!(take(&b).is_empty());
    assert!(b.publish(TOPIC, "comment.add", json!({})).is_err());
    send(&b, &entries[..1]);
    assert_eq!(take(&b), entries);
}
#[test]
fn concurrent_order_and_union_commutativity() {
    for n in 1..6 {
        let a = bus('a');
        let b = bus('b');
        let x = bus('c');
        let y = bus('d');
        for _ in 0..n {
            a.publish(TOPIC, "comment.add", json!({"source":"a"}))
                .unwrap();
            b.publish(TOPIC, "comment.add", json!({"source":"b"}))
                .unwrap();
        }
        let aa = take(&a);
        let bb = take(&b);
        send(&x, &aa);
        send(&x, &bb);
        send(&y, &bb);
        send(&y, &aa);
        send(&y, &bb);
        let merged = take(&x);
        assert_eq!(merged, take(&y));
        assert!(
            merged
                .windows(2)
                .all(|p| (p[0].lamport, &p[0].digest) < (p[1].lamport, &p[1].digest))
        );
        assert_eq!(x.heads(TOPIC).unwrap().len(), 2);
    }
}
#[test]
fn wake_on_local_and_replication() {
    for replication in [false, true] {
        let a = bus('a');
        let b = bus('b');
        let mut sub = a.subscribe(TOPIC, None).unwrap();
        let worker =
            std::thread::spawn(move || sub.next_timeout(Duration::from_secs(3)).unwrap().unwrap());
        if replication {
            b.publish(TOPIC, "comment.add", json!({})).unwrap();
            send(&a, &take(&b));
        } else {
            a.publish(TOPIC, "comment.add", json!({})).unwrap();
        }
        assert_eq!(worker.join().unwrap().seq, 1);
    }
}
#[test]
fn concurrent_local_handles_allocate_unique_sequences() {
    let repo = Arc::new(MemoryRepository::default());
    let mut workers = Vec::new();
    for _ in 0..4 {
        let a = Arc::new(PubSub::new(repo.clone(), "replica:aaaaaaaaaaaaaaaa", false).unwrap());
        workers.push(std::thread::spawn(move || {
            for _ in 0..8 {
                a.publish(TOPIC, "comment.add", json!({})).unwrap();
            }
        }));
    }
    for worker in workers {
        worker.join().unwrap();
    }
    let a = Arc::new(PubSub::new(repo, "replica:aaaaaaaaaaaaaaaa", false).unwrap());
    assert_eq!(
        take(&a).iter().map(|e| e.seq).collect::<Vec<_>>(),
        (1..=32).collect::<Vec<_>>()
    );
}
#[test]
fn canonical_unicode_and_binary_rejection() {
    assert_eq!(
        String::from_utf8(canonical(&json!({"é":"😀\u{7f}"})).unwrap()).unwrap(),
        "{\"\\u00e9\":\"\\ud83d\\ude00\\u007f\"}"
    );
    assert!(canonical(&json!({"float":1.5})).is_err());
    assert!(codec::decode(&[0x18, 0x01]).is_err()); // nonminimal integer
    assert!(codec::decode(&[0xa2, 0x61, b'a', 1, 0x61, b'a', 2]).is_err()); // duplicate key
    assert!(codec::decode(&[0x01, 0x01]).is_err()); // trailing value
    let v = json!({"z":u64::MAX,"aa":i64::MIN});
    assert_eq!(codec::decode(&cbor(&v).unwrap()).unwrap(), v);
}
#[test]
fn redaction_observe_only_and_corruption() {
    let a = bus('a');
    for prefix in ["rbm_", "rbs_"] {
        let secret = format!("{prefix}{}", "a".repeat(64));
        let err = a
            .publish(TOPIC, "comment.add", json!({"token":secret}))
            .unwrap_err();
        assert!(!format!("{err:?}").contains(&secret));
        assert!(take(&a).is_empty());
    }
    a.publish(TOPIC, "comment.add", json!({})).unwrap();
    let mut e = take(&a).remove(0);
    e.body = json!({"token":"rbm_synthetic"});
    assert!(!format!("{e:?}").contains("rbm_"));
    assert!(e.verify().is_err());
    let ro = PubSub::new(a.repo.clone(), "replica:aaaaaaaaaaaaaaaa", true).unwrap();
    assert!(ro.publish(TOPIC, "comment.add", json!({})).is_err());
    let mut segment = Segment::encode(&take(&a)).unwrap();
    segment.size = 1;
    assert!(segment.decode().is_err());
    segment.size = LIMIT as u64 + 1;
    assert!(segment.decode().is_err());
}
#[test]
fn invalid_clock_sequence_topic_and_cursor() {
    let a = bus('a');
    a.publish(TOPIC, "comment.add", json!({})).unwrap();
    for (seq, lamport) in [(2, 1), (1, 2)] {
        let mut e = take(&a).remove(0);
        e.seq = seq;
        e.lamport = lamport;
        e.digest = e.compute_digest().unwrap();
        assert!(bus('b').ingest(&Segment::encode(&[e]).unwrap()).is_err());
    }
    assert!(
        a.publish("piece:../comments", "comment.add", json!({}))
            .is_err()
    );
    assert!(
        a.subscribe(
            "room:abc/comments",
            Some(Cursor {
                topic: TOPIC.into(),
                delivered: BTreeSet::new()
            })
        )
        .is_err()
    );
}
#[test]
fn payload_measurements() {
    let a = bus('a');
    a.publish_batch(TOPIC,(0..32).map(|i|("comment.add".into(),json!({"text":"Synthetic review comment: please clarify this paragraph before the next revision.","thread":"synthetic-review","index":i}))).collect()).unwrap();
    let mut entries = take(&a);
    // Fixed timestamp makes the measured synthetic fixture reproducible.
    let mut parent = None;
    for e in &mut entries {
        e.at = "2026-12-26T12:00:00.000Z".into();
        e.parents = parent.iter().cloned().collect();
        e.digest = e.compute_digest().unwrap();
        parent = Some(e.digest.clone());
    }
    println!("single {}", sizes(&entries[..1]).unwrap());
    println!("segment {}", sizes(&entries).unwrap());
    assert_eq!(
        Segment::encode(&entries).unwrap().decode().unwrap(),
        entries
    );
}

#[test]
fn repository_failure_is_not_empty_and_errors_redact() {
    struct Fails;
    impl Repository for Fails {
        fn list(&self) -> Result<(u64, Vec<String>)> {
            bail!("rbs_synthetic_private_error")
        }
        fn read(&self, _: &str) -> Result<Vec<u8>> {
            unreachable!()
        }
        fn append(&self, _: u64, _: &[(String, Vec<u8>)]) -> Result<bool> {
            unreachable!()
        }
        fn wait(&self, _: u64, _: Duration) -> Result<()> {
            unreachable!()
        }
    }
    let a = PubSub::new(Arc::new(Fails), "replica:aaaaaaaaaaaaaaaa", false).unwrap();
    let err = a.heads(TOPIC).unwrap_err().to_string();
    assert!(err.contains("unreachable") && err.contains("last-good=never"));
    assert!(!err.contains("rbs_"));
    assert_eq!(a.last_good_at(), None);
}
#[test]
fn gzip_json_and_noncanonical_envelope() {
    use std::io::Write;
    let a = bus('a');
    let b = bus('b');
    a.publish(TOPIC, "comment.add", json!({"synthetic":true}))
        .unwrap();
    let entries = take(&a);
    b.ingest_json(&serde_json::to_vec(&entries[0]).unwrap())
        .unwrap();
    let mut s = Segment::encode(&entries).unwrap();
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(&cbor(&serde_json::to_value(&entries).unwrap()).unwrap())
        .unwrap();
    s.data = gzip.finish().unwrap();
    s.encoding = "gzip".into();
    b.ingest(&s).unwrap();
    assert_eq!(take(&b), entries);
    let mut bytes = s.bytes().unwrap();
    bytes.push(0);
    assert!(Segment::from_bytes(&bytes).is_err());
}
#[test]
fn python_stdlib_vector() {
    let vector: Value = serde_json::from_str(include_str!(
        "../../../contracts/proposed/rbq-pubsub-segment.v1.vectors.json"
    ))
    .unwrap();
    let entry: Entry = serde_json::from_value(vector["entry"].clone()).unwrap();
    entry.verify().unwrap();
    assert_eq!(
        Segment::encode(std::slice::from_ref(&entry))
            .unwrap()
            .digest,
        vector["segment_digest"].as_str().unwrap()
    );
    assert_eq!(
        String::from_utf8(canonical(&vector["unsigned"]).unwrap()).unwrap(),
        vector["canonical"].as_str().unwrap()
    );
    let encoded = cbor(&json!([entry])).unwrap();
    assert_eq!(
        encoded
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        vector["payload_cbor_hex"].as_str().unwrap()
    );
    assert_eq!(
        codec::hash(&encoded),
        vector["payload_sha256"].as_str().unwrap()
    );
}

#[test]
fn cursor_resume_delivers_late_concurrent_history() {
    let a = bus('a');
    let b = bus('b');
    for _ in 0..3 {
        a.publish(TOPIC, "comment.add", json!({})).unwrap();
    }
    let mut sub = a.subscribe(TOPIC, None).unwrap();
    for _ in 0..3 {
        sub.next_timeout(Duration::ZERO).unwrap().unwrap();
    }
    let cursor = sub.cursor();
    b.publish(TOPIC, "comment.add", json!({"synthetic": "late branch"}))
        .unwrap();
    let late = take(&b);
    send(&a, &late);
    let mut resumed = a.subscribe(TOPIC, Some(cursor)).unwrap();
    assert_eq!(
        resumed.next_timeout(Duration::ZERO).unwrap(),
        Some(late[0].clone())
    );
    assert!(resumed.next_timeout(Duration::ZERO).unwrap().is_none());
}

#[test]
fn external_repository_append_wakes_subscriber() {
    let source = bus('a');
    source.publish(TOPIC, "comment.add", json!({})).unwrap();
    let expected = take(&source).remove(0);
    let segment = Segment::encode(std::slice::from_ref(&expected)).unwrap();
    let repo = Arc::new(MemoryRepository::default());
    let target = Arc::new(PubSub::new(repo.clone(), "replica:bbbbbbbbbbbbbbbb", true).unwrap());
    let mut sub = target.subscribe(TOPIC, None).unwrap();
    let waiter = std::thread::spawn(move || sub.next_timeout(Duration::from_secs(3)).unwrap());
    // Synthetic WS2 adapter: append directly, without calling PubSub::ingest.
    let key = format!("{}{}", topic_prefix(TOPIC).unwrap(), segment.digest);
    assert!(repo.append(0, &[(key, segment.bytes().unwrap())]).unwrap());
    assert_eq!(waiter.join().unwrap(), Some(expected));
    assert!(target.last_good_at().is_some());
}

#[test]
fn journal_restart_and_concurrent_publishers() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("journal.sqlite");
    assert!(Journal::open(&path, true).is_err());
    assert!(!path.exists());
    let writer = Arc::new(Journal::open(&path, false)?);
    let mut tasks = vec![];
    for _ in 0..2 {
        let handle = Arc::new(Journal::open(&path, false)?);
        tasks.push(std::thread::spawn(move || {
            let bus = PubSub::new(handle, "replica:aaaaaaaaaaaaaaaa", false).unwrap();
            for _ in 0..4 {
                bus.publish(TOPIC, "comment.add", json!({"text":"Göteborg"}))
                    .unwrap();
            }
        }));
    }
    for task in tasks {
        task.join().unwrap();
    }
    let reader = Arc::new(PubSub::new(
        writer.clone(),
        "replica:aaaaaaaaaaaaaaaa",
        true,
    )?);
    let mut sub = reader.subscribe(TOPIC, None)?;
    let first = sub.next_timeout(Duration::ZERO)?.unwrap();
    assert_eq!(first.seq, 1);
    writer.acknowledge("render", &sub.cursor())?;
    let failed = sub.next_timeout(Duration::ZERO)?.unwrap();
    drop(sub);
    drop(reader);
    drop(writer);
    let reopened = Arc::new(Journal::open(&path, true)?);
    let reader = Arc::new(PubSub::new(
        reopened.clone(),
        "replica:aaaaaaaaaaaaaaaa",
        true,
    )?);
    let mut sub = reader.subscribe(TOPIC, reopened.resume("render", TOPIC)?)?;
    assert_eq!(sub.next_timeout(Duration::ZERO)?, Some(failed));
    assert!(reopened.acknowledge("render", &sub.cursor()).is_err());
    assert_eq!(take(&reader).len(), 8);
    Ok(())
}
