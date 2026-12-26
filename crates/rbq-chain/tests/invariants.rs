//! All entries and credentials in this file are synthetic test fixtures.
use rbq_chain::{
    Dag, Encoding, Entry, Error, Field, FieldState, Lww, MAX_BYTES, Pack, SCHEMA, canonical_json,
};
use serde_json::{Value, json};

fn entry(author: u8, seq: u64, parents: &[&Entry], kind: &str, body: Value) -> Entry {
    Entry {
        schema: SCHEMA.into(),
        topic: "piece:9f3a2c71/comments".into(),
        author: format!("replica:{author:016x}"),
        seq,
        lamport: parents.iter().map(|e| e.lamport).max().unwrap_or(0) + 1,
        parents: parents.iter().map(|e| e.digest.clone()).collect(),
        kind: kind.into(),
        at: "2026-12-26T12:00:00.000Z".into(),
        body,
        digest: String::new(),
    }
    .seal()
    .unwrap()
}
fn now() -> chrono::DateTime<chrono::Utc> {
    "2026-12-26T12:00:01Z".parse().unwrap()
}
fn permissions(revoked: bool) -> Value {
    json!({"field":"permissions","value":{"read":!revoked},"revoked":revoked})
}
fn permutations<T: Clone>(values: &mut [T], start: usize, f: &mut impl FnMut(&[T])) {
    if start == values.len() {
        f(values);
        return;
    }
    for i in start..values.len() {
        values.swap(start, i);
        permutations(values, start + 1, f);
        values.swap(start, i);
    }
}
#[test]
fn python_vectors_and_binary_identity() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../contracts/proposed/rbq-chain-entry.v1.vectors.json"
    ))
    .unwrap();
    for v in vectors["vectors"].as_array().unwrap() {
        let e = Entry::from_json(v["json"].as_str().unwrap().as_bytes()).unwrap();
        assert_eq!(
            e.canonical_unsigned().unwrap(),
            v["canonical_unsigned"].as_str().unwrap().as_bytes()
        );
        let cbor = e.to_cbor().unwrap();
        let hex: String = cbor.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, v["cbor_hex"]);
        assert_eq!(Entry::from_cbor(&cbor).unwrap(), e);
        assert_eq!(Entry::cbor_to_json(&cbor).unwrap(), e.to_json().unwrap());
    }
}
#[test]
fn every_delivery_permutation_duplicates_and_union_agree() {
    let a = entry(1, 1, &[], "comment.add", json!({"text":"synthetic root"}));
    let revoke = entry(1, 2, &[&a], "field.set", permissions(true));
    let b = entry(
        2,
        1,
        &[&a],
        "comment.add",
        json!({"text":"synthetic branch"}),
    );
    let grant = entry(2, 2, &[&b], "field.set", permissions(false)); // Higher clock, concurrent revoke wins.
    let review = entry(
        3,
        1,
        &[&grant, &revoke],
        "field.set",
        json!({"field":"review_signal","value":"reviewed"}),
    );
    let mut entries = vec![a, revoke.clone(), b, grant, review];
    let mut expected = None;
    permutations(&mut entries, 0, &mut |order| {
        let mut dag = Dag::new();
        for e in order {
            assert!(dag.insert(e.clone()).unwrap());
            assert!(!dag.insert(e.clone()).unwrap());
        }
        dag.verify().unwrap();
        let state = FieldState::fold(&dag, &order[0].topic, now()).unwrap();
        assert_eq!(
            state.fields[&Field::Permissions].winner.write.digest,
            revoke.digest
        );
        assert_eq!(
            state.fields[&Field::Permissions]
                .conflict
                .as_ref()
                .unwrap()
                .candidates
                .len(),
            2
        );
        if let Some(ref expected) = expected {
            assert_eq!(expected, &state);
        } else {
            expected = Some(state);
        }
        let mut left = Dag::new();
        let mut right = Dag::new();
        for e in &order[..2] {
            left.insert(e.clone()).unwrap();
        }
        for e in &order[2..] {
            right.insert(e.clone()).unwrap();
        }
        let mut lr = left.clone();
        lr.merge(&right).unwrap();
        right.merge(&left).unwrap();
        assert_eq!(lr, right);
        lr.merge(&lr.clone()).unwrap();
        assert_eq!(lr, dag);
        let top = dag.topological().unwrap();
        for (i, e) in top.iter().enumerate() {
            for p in &e.parents {
                assert!(top[..i].iter().any(|e| &e.digest == p));
            }
        }
    });
}
#[test]
fn explicit_causal_resolution_and_no_timestamp_winner() {
    let a = entry(1, 1, &[], "field.set", permissions(true));
    let b = entry(2, 1, &[], "field.set", permissions(false));
    let mut resolved = entry(1, 2, &[&a, &b], "field.set", permissions(false));
    resolved.at = "1970-01-01T00:00:00Z".into();
    resolved = resolved.seal().unwrap();
    let mut d = Dag::new();
    for e in [a, b, resolved.clone()] {
        d.insert(e).unwrap();
    }
    let state = FieldState::fold(&d, &resolved.topic, now()).unwrap();
    let p = &state.fields[&Field::Permissions];
    assert_eq!(p.winner.write.digest, resolved.digest);
    assert!(p.conflict.is_none());
}
#[test]
fn missing_parents_sequence_gaps_forks_clocks_and_topic_boundaries() {
    let a = entry(1, 1, &[], "comment.add", json!({}));
    let b = entry(1, 2, &[&a], "comment.add", json!({}));
    let mut d = Dag::new();
    d.insert(b.clone()).unwrap();
    assert!(d.missing_parents().contains(&a.digest));
    assert_eq!(d.verify(), Err(Error::Incomplete));
    assert_eq!(
        FieldState::fold(&d, &b.topic, now()),
        Err(Error::Incomplete)
    );
    d.insert(a.clone()).unwrap();
    d.verify().unwrap();
    assert_eq!(d.heads(&a.topic), [b.digest.clone()].into());
    let gap = entry(2, 2, &[], "comment.add", json!({}));
    d.insert(gap).unwrap();
    assert_eq!(d.verify_sequences(), Err(Error::SequenceGap));
    let fork = entry(1, 1, &[], "comment.add", json!({"different":true}));
    let mut d = Dag::new();
    d.insert(a.clone()).unwrap();
    d.insert(fork).unwrap();
    assert_eq!(d.verify(), Err(Error::SequenceFork));
    let mut wrong = b.clone();
    wrong.lamport += 1;
    wrong = wrong.seal().unwrap();
    let mut d = Dag::new();
    d.insert(a.clone()).unwrap();
    d.insert(wrong).unwrap();
    assert_eq!(d.verify(), Err(Error::InvalidClock));
    let mut wrong = b;
    wrong.topic = "room:abcd/comments".into();
    wrong.seq = 1;
    wrong = wrong.seal().unwrap();
    let mut d = Dag::new();
    d.insert(a).unwrap();
    d.insert(wrong).unwrap();
    assert_eq!(d.verify(), Err(Error::InvalidEntry));
}
#[test]
fn every_single_byte_tamper_is_detected() {
    let e = entry(
        1,
        1,
        &[],
        "comment.add",
        json!({"text":"synthetic tamper fixture"}),
    );
    for (bytes, binary) in [(e.to_json().unwrap(), false), (e.to_cbor().unwrap(), true)] {
        for i in 0..bytes.len() {
            let mut tampered = bytes.clone();
            tampered[i] ^= 1;
            assert!(
                if binary {
                    Entry::from_cbor(&tampered)
                } else {
                    Entry::from_json(&tampered)
                }
                .is_err(),
                "byte {i}"
            );
        }
    }
}
#[test]
fn generated_restricted_values_round_trip_and_keep_identity() {
    for i in 0..200u64 {
        let body = json!({"nested":[null,true,false,{"α":format!("synthetic 雪 😀 {i}"),"n":i*1_000_003,"negative":-(i as i64)}],"limit":u64::MAX,"minimum":i64::MIN});
        let e = entry(1, 1, &[], "comment.add", body);
        let decoded = Entry::from_cbor(&e.to_cbor().unwrap()).unwrap();
        assert_eq!(decoded.to_json().unwrap(), e.to_json().unwrap());
        assert_eq!(decoded.digest, e.digest);
    }
}
#[test]
fn rejects_noncanonical_and_unsupported_representations() {
    let e = entry(1, 1, &[], "comment.add", json!({"n":24,"f":false}));
    let bytes = e.to_cbor().unwrap();
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(Entry::from_cbor(&trailing).is_err());
    // Top-level map has ten fields: non-minimal map length is forbidden.
    assert_eq!(bytes[0], 0xaa);
    let mut long = vec![0xb8, 10];
    long.extend_from_slice(&bytes[1..]);
    assert_eq!(Entry::from_cbor(&long), Err(Error::NonCanonical));
    for invalid in [
        vec![0xbf, 0xff],
        vec![0xc0, 0xaa],
        vec![0xfa, 0, 0, 0, 0],
        vec![0xa1, 0, 0],
        vec![0x5a, 0xff, 0xff, 0xff, 0xff],
    ] {
        assert!(Entry::from_cbor(&invalid).is_err());
    }
    let mut float = e.clone();
    float.body = json!({"n":1.0});
    assert_eq!(float.seal(), Err(Error::InvalidJson));
    let mut invalid = e.clone();
    invalid.parents = vec!["a".repeat(64), "a".repeat(64)];
    assert_eq!(invalid.seal(), Err(Error::InvalidEntry));
    let pretty = serde_json::to_vec_pretty(&e).unwrap();
    assert_eq!(Entry::from_json(&pretty), Err(Error::NonCanonical));
    let mut v = Value::Null;
    for _ in 0..66 {
        v = json!([v]);
    }
    assert_eq!(canonical_json(&v), Err(Error::TooDeep));
}
#[test]
fn redaction_and_bearer_material_rejection() {
    for prefix in ["rbm_", "rbs_"] {
        let token = format!("{prefix}{}", "a".repeat(64));
        let mut e = entry(1, 1, &[], "comment.add", json!({}));
        e.body = json!({"nested":[{"text":token}]});
        assert!(!format!("{e:?}").contains(&token));
        let error = e.seal().unwrap_err();
        assert_eq!(error, Error::SecretMaterial);
        assert!(!format!("{error:?} {error}").contains(&token));
        let lww = Lww {
            lamport: 1,
            author: token.clone(),
            digest: token.clone(),
            value: token.clone(),
        };
        assert!(!format!("{lww:?}").contains(&token));
    }
}
#[test]
fn presence_uses_lamport_selected_heartbeat_and_caller_time() {
    let a = entry(
        1,
        1,
        &[],
        "presence.heartbeat",
        json!({"value":"editing","ttl_ms":2000}),
    );
    let mut b = entry(
        1,
        2,
        &[&a],
        "presence.heartbeat",
        json!({"value":"idle","ttl_ms":1000}),
    );
    b.at = "2026-12-26T11:59:58Z".into();
    b = b.seal().unwrap();
    let mut d = Dag::new();
    d.insert(a.clone()).unwrap();
    assert!(FieldState::fold(&d, &a.topic, now()).unwrap().presence[&a.author].active);
    d.insert(b.clone()).unwrap();
    let state = FieldState::fold(&d, &a.topic, now()).unwrap();
    assert!(!state.presence[&a.author].active);
    assert_eq!(state.presence[&a.author].heartbeat.digest, b.digest);
    assert!(
        FieldState::fold(&Dag::new(), &a.topic, now())
            .unwrap()
            .presence
            .is_empty()
    );
}
#[test]
fn lww_merge_and_nda_monotonic_model() {
    let a = Lww {
        lamport: 1,
        author: "a".into(),
        digest: "b".into(),
        value: false,
    };
    let b = Lww {
        lamport: 1,
        author: "b".into(),
        digest: "a".into(),
        value: true,
    };
    let mut left = a.clone();
    left.merge(b.clone());
    let mut right = b;
    right.merge(a);
    assert_eq!(left, right);
    let e = entry(
        1,
        1,
        &[],
        "field.set",
        json!({"field":"nda_state","value":"pending"}),
    );
    let mut d = Dag::new();
    d.insert(e.clone()).unwrap();
    assert_eq!(
        FieldState::fold(&d, &e.topic, now()),
        Err(Error::InvalidField)
    );
}
#[test]
fn bounded_packs_round_trip_and_verify_every_entry() {
    let entries: Vec<_> = (1..=16)
        .map(|a| {
            entry(
                a,
                1,
                &[],
                "comment.add",
                json!({"text":"Synthetic repeated text for pack compression measurement."}),
            )
        })
        .collect();
    for encoding in [Encoding::Identity, Encoding::Zstd, Encoding::Gzip] {
        let pack = Pack::encode(&entries, encoding).unwrap();
        assert_eq!(pack.encoding, encoding);
        let decoded = pack.decode(MAX_BYTES).unwrap();
        assert_eq!(decoded.len(), entries.len());
        assert_eq!(Pack::encode(&decoded, encoding).unwrap(), pack);
        assert_eq!(pack.decode(1), Err(Error::TooLarge));
        let mut bad = pack.clone();
        bad.uncompressed_size = 1;
        assert!(bad.decode(MAX_BYTES).is_err());
        let mut bad = pack.clone();
        bad.sha256 = "a".repeat(64);
        assert_eq!(bad.decode(MAX_BYTES), Err(Error::MetadataMismatch));
        let mut bad = pack;
        bad.count += 1;
        assert_eq!(bad.decode(MAX_BYTES), Err(Error::MetadataMismatch));
    }
    let empty = Pack::encode(&[], Encoding::Zstd).unwrap();
    assert_eq!(empty.encoding, Encoding::Identity);
    assert!(empty.decode(0).unwrap().is_empty());
}
#[test]
fn storage_keys_use_existing_core_validator() {
    let e = entry(1, 1, &[], "comment.add", json!({}));
    assert_eq!(
        e.storage_key().unwrap().as_str(),
        format!("chain/piece_3a9f3a2c71_2fcomments/{}", e.digest)
    );
}
#[test]
fn measured_sizes() {
    for (name, body) in [
        (
            "comment",
            json!({"text":"Synthetic comment for chain interop."}),
        ),
        ("permission", permissions(true)),
        ("presence", json!({"value":"editing","ttl_ms":30000})),
    ] {
        let kind = match name {
            "permission" => "field.set",
            "presence" => "presence.heartbeat",
            _ => "comment.add",
        };
        let e = entry(1, 1, &[], kind, body);
        let json = e.to_json().unwrap();
        let cbor = e.to_cbor().unwrap();
        let zstd = zstd::stream::encode_all(cbor.as_slice(), 3).unwrap();
        println!(
            "SIZE {name}: JSON={} CBOR={} CBOR+zstd={}",
            json.len(),
            cbor.len(),
            zstd.len()
        );
    }
    let entries: Vec<_> = (1..=100)
        .map(|a| {
            entry(
                a,
                1,
                &[],
                "comment.add",
                json!({"text":"Synthetic comment for chain interop."}),
            )
        })
        .collect();
    let json: usize = entries.iter().map(|e| e.to_json().unwrap().len()).sum();
    let plain = Pack::encode(&entries, Encoding::Identity).unwrap();
    let packed = Pack::encode(&entries, Encoding::Zstd).unwrap();
    println!(
        "SIZE 100-comment segment: JSON={json} CBOR={} CBOR+zstd={}",
        plain.data.len(),
        packed.data.len()
    );
}
