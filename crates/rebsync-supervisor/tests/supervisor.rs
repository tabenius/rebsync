//! All identities, credentials, entries and payloads here are synthetic fixtures.
use rebsync_core::storage::{MemoryObjectStorage, ObjectStorage};
use rebsync_supervisor::{
    chain::{Entry, canonical, cbor, decode_cbor, entry_key, hash},
    *,
};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
const ID: &str = "00000000-0000-0000-0000-000000000001";
const DET: &str = "00000000-0000-0000-0000-000000000002";
const TOPIC: &str = "piece:9f3a2c71/comments";
fn token(n: char) -> String {
    format!("rbs_{}", n.to_string().repeat(64))
}
fn entry(seq: u64, parent: Option<&Entry>) -> Entry {
    let mut v = json!({"schema":"rbq.chain-entry.v1","topic":TOPIC,"author":format!("replica:{}","a".repeat(16)),"seq":seq,"lamport":seq,"parents":parent.map(|e|vec![e.digest.clone()]).unwrap_or_default(),"kind":"comment.add","at":"2026-12-26T12:00:00.000Z","body":{"text":"Synthetic test comment: naïve 🐸; offline review of a local document."}});
    let digest = hash(&canonical(&v).unwrap());
    v["digest"] = digest.into();
    serde_json::from_value(v).unwrap()
}
fn resign(e: &mut Entry) {
    let mut v = e.value();
    v.as_object_mut().unwrap().remove("digest");
    e.digest = hash(&canonical(&v).unwrap());
}
fn supervisor(store: Arc<dyn ObjectStorage>) -> Arc<Supervisor> {
    Supervisor::new(
        Credential::parse(&token('0')).unwrap(),
        vec![
            Grant {
                credential: Credential::parse(&token('1')).unwrap(),
                instance: ID.into(),
                write: false,
            },
            Grant {
                credential: Credential::parse(&token('2')).unwrap(),
                instance: ID.into(),
                write: true,
            },
        ],
        vec![
            Instance {
                id: ID.into(),
                kind: InstanceType::Rebekah,
                observe_only: false,
                store,
            },
            Instance {
                id: DET.into(),
                kind: InstanceType::Detcordon,
                observe_only: false,
                store: Arc::new(MemoryObjectStorage::new()),
            },
        ],
    )
    .unwrap()
}
struct Server {
    url: String,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
}
impl Server {
    async fn start(s: Arc<Supervisor>) -> Self {
        let listener = bind("127.0.0.1:0".parse().unwrap(), false).await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (stop, rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(serve(listener, s, async {
            let _ = rx.await;
        }));
        Self {
            url,
            stop: Some(stop),
            task,
        }
    }
    async fn stop(mut self) {
        self.stop.take().unwrap().send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(3), &mut self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        self.task.abort();
    }
}
fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(4))
        .build()
        .unwrap()
}
fn post(c: &reqwest::Client, s: &Server, id: &str, e: &Entry) -> reqwest::RequestBuilder {
    c.post(format!("{}/api/substrate/topics/{TOPIC}/events", s.url))
        .bearer_auth(token('0'))
        .header("x-rbq-instance", id)
        .json(&e.value())
}
#[tokio::test]
async fn offline_repository_sync_sse_scopes_and_immutability() {
    let s = Server::start(supervisor(Arc::new(MemoryObjectStorage::new()))).await;
    let c = client();
    let base = format!("{}/api/rbq/{ID}", s.url);
    let status: Value = c
        .get(format!("{}/api/substrate/status", s.url))
        .bearer_auth(token('0'))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["cloud"]["state"], "unreachable");
    assert_eq!(status["cloud"]["last_good_at"], Value::Null);
    let descriptor: Value = c
        .get(&base)
        .bearer_auth(token('0'))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(descriptor["schema"], "ragbaz.rbq-repository.v1");
    let mut tail = c
        .get(format!("{}/api/substrate/topics/{TOPIC}/events", s.url))
        .bearer_auth(token('1'))
        .send()
        .await
        .unwrap();
    assert_eq!(tail.status(), 200);
    let e = entry(1, None);
    assert_eq!(post(&c, &s, ID, &e).send().await.unwrap().status(), 201);
    let chunk = String::from_utf8(tail.chunk().await.unwrap().unwrap().to_vec()).unwrap();
    assert!(chunk.contains(&e.digest));
    let cursor = chunk
        .lines()
        .find_map(|l| l.strip_prefix("id: "))
        .unwrap()
        .to_owned();
    drop(tail);
    assert_eq!(post(&c, &s, ID, &e).send().await.unwrap().status(), 200);
    let child = entry(2, Some(&e));
    assert_eq!(post(&c, &s, ID, &child).send().await.unwrap().status(), 201);
    let mut tail = c
        .get(format!("{}/api/substrate/topics/{TOPIC}/events", s.url))
        .query(&[("since", &cursor)])
        .bearer_auth(token('1'))
        .send()
        .await
        .unwrap();
    let chunk = String::from_utf8(tail.chunk().await.unwrap().unwrap().to_vec()).unwrap();
    assert!(chunk.contains(&child.digest));
    assert_eq!(chunk.matches("event: entry").count(), 1);
    drop(tail);
    assert_eq!(
        post(&c, &s, DET, &e)
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()["error"],
        "observe_only"
    );
    assert_eq!(
        c.put(format!("{}/api/rbq/{DET}/objects/test", s.url))
            .bearer_auth(token('0'))
            .body("hello")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        c.put(format!("{base}/objects/test"))
            .bearer_auth(token('1'))
            .body("hello")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        c.get(format!("{}/api/rbq/{DET}", s.url))
            .bearer_auth(token('1'))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(c.get(&base).send().await.unwrap().status(), 401);
    assert_eq!(
        c.get(&base)
            .bearer_auth(token('0'))
            .header("origin", "https://untrusted.invalid")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    let listing: Value = c
        .get(format!("{base}/objects"))
        .bearer_auth(token('0'))
        .query(&[("limit", "1")])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(listing["objects"].as_array().unwrap().len(), 1);
    assert!(listing["next_after"].is_string());
    // Replicate using exactly the repository list/read/append protocol, offline.
    let dst = Server::start(supervisor(Arc::new(MemoryObjectStorage::new()))).await;
    for e in [&e, &child] {
        let key = entry_key(e);
        let response = c
            .get(format!("{base}/objects/{key}"))
            .bearer_auth(token('0'))
            .send()
            .await
            .unwrap();
        let digest = response.headers()["x-content-sha256"]
            .to_str()
            .unwrap()
            .to_owned();
        let bytes = response.bytes().await.unwrap();
        assert_eq!(hash(&bytes), digest);
        let target = format!("{}/api/rbq/{ID}/objects/{key}", dst.url);
        assert_eq!(
            c.put(&target)
                .bearer_auth(token('0'))
                .header("x-content-sha256", digest)
                .body(bytes.clone())
                .send()
                .await
                .unwrap()
                .status(),
            201
        );
        assert_eq!(
            c.put(&target)
                .bearer_auth(token('0'))
                .body(bytes)
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
    }
    let key = format!("{base}/objects/notes/test");
    assert_eq!(
        c.put(&key)
            .bearer_auth(token('0'))
            .body("hello")
            .send()
            .await
            .unwrap()
            .status(),
        201
    );
    assert_eq!(
        c.put(&key)
            .bearer_auth(token('0'))
            .body("changed")
            .send()
            .await
            .unwrap()
            .status(),
        409
    );
    assert_eq!(
        c.put(&key)
            .bearer_auth(token('0'))
            .header("x-content-sha256", "bad")
            .body("hello")
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    dst.stop().await;
    s.stop().await;
}
#[tokio::test]
async fn binary_tail_and_bounded_compression() {
    let s = Server::start(supervisor(Arc::new(MemoryObjectStorage::new()))).await;
    let c = client();
    let e = entry(1, None);
    let bytes = cbor(&e.value()).unwrap();
    assert_eq!(decode_cbor(&bytes).unwrap(), e.value());
    let compressed = zstd::stream::encode_all(bytes.as_slice(), 3).unwrap();
    assert_eq!(
        c.post(format!("{}/api/substrate/topics/{TOPIC}/events", s.url))
            .bearer_auth(token('2'))
            .header("content-type", "application/cbor")
            .header("content-encoding", "zstd")
            .body(compressed)
            .send()
            .await
            .unwrap()
            .status(),
        201
    );
    let mut tail = c
        .get(format!("{}/api/substrate/topics/{TOPIC}/events", s.url))
        .bearer_auth(token('1'))
        .header("accept", "application/cbor-seq")
        .header("accept-encoding", "zstd")
        .send()
        .await
        .unwrap();
    assert_eq!(tail.headers()["content-encoding"], "zstd");
    let chunk = tail.chunk().await.unwrap().unwrap();
    assert_eq!(zstd::stream::decode_all(chunk.as_ref()).unwrap(), bytes);
    drop(tail);
    let bomb = zstd::stream::encode_all(vec![b'x'; 262145].as_slice(), 3).unwrap();
    assert_eq!(
        c.put(format!("{}/api/rbq/{ID}/objects/bomb", s.url))
            .bearer_auth(token('0'))
            .header("content-encoding", "zstd")
            .body(bomb)
            .send()
            .await
            .unwrap()
            .status(),
        413
    );
    s.stop().await;
}
#[tokio::test]
async fn validation_failures_never_append() {
    let s = Server::start(supervisor(Arc::new(MemoryObjectStorage::new()))).await;
    let c = client();
    let first = entry(1, None);
    let child = entry(2, Some(&first));
    assert_eq!(
        post(&c, &s, ID, &child)
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()["error"],
        "incomplete_missing_parent"
    );
    let mut bad = first.clone();
    bad.digest = "0".repeat(64);
    assert_eq!(post(&c, &s, ID, &bad).send().await.unwrap().status(), 400);
    let mut secret = first.clone();
    secret.body.insert("text".into(), token('5').into());
    // Refuse the credential before considering its digest.
    assert_eq!(
        post(&c, &s, ID, &secret)
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()["error"],
        "secret_material_refused"
    );
    assert_eq!(
        c.put(format!("{}/api/rbq/{ID}/objects/raw", s.url))
            .bearer_auth(token('0'))
            .body(token('5'))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    let listing: Value = c
        .get(format!("{}/api/rbq/{ID}/objects", s.url))
        .bearer_auth(token('0'))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(listing["objects"], json!([]));
    s.stop().await;
}
#[tokio::test]
async fn bind_guard_and_cloud_failure() {
    assert_eq!(
        bind("0.0.0.0:0".parse().unwrap(), false).await.unwrap_err(),
        Error::NonLoopback
    );
    assert_eq!(
        bind("[::]:0".parse().unwrap(), false).await.unwrap_err(),
        Error::NonLoopback
    );
    let host = supervisor(Arc::new(MemoryObjectStorage::new()));
    let now = chrono::Utc::now();
    host.cloud_result(true, now).unwrap();
    host.cloud_result(false, now).unwrap();
    let s = Server::start(host).await;
    let v: Value = client()
        .get(format!("{}/api/substrate/status", s.url))
        .bearer_auth(token('1'))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["instances"].as_array().unwrap().len(), 1);
    assert_eq!(v["cloud"]["state"], "unreachable");
    assert!(v["cloud"]["last_good_at"].is_string());
    s.stop().await;
}
#[test]
fn canonical_cbor_and_chain_invariants() {
    assert_eq!(
        String::from_utf8(canonical(&json!({"z":"é🐸\u{7f}","a":1})).unwrap()).unwrap(),
        r#"{"a":1,"z":"\u00e9\ud83d\udc38\u007f"}"#
    );
    assert!(canonical(&json!({"float":1.5})).is_err());
    let first = entry(1, None);
    let second = entry(2, Some(&first));
    second.verify_parents(std::slice::from_ref(&first)).unwrap();
    let mut bad = second.clone();
    bad.lamport = 9;
    resign(&mut bad);
    assert_eq!(
        bad.verify_parents(std::slice::from_ref(&first)),
        Err(Error::InvalidEntry)
    );
    let mut bad = second.clone();
    bad.seq = 3;
    resign(&mut bad);
    assert_eq!(bad.verify_parents(&[first]), Err(Error::SequenceConflict));
    for v in [
        json!({"long":0,"b":-1}),
        json!([u64::MAX, i64::MIN, true, null, "🐸"]),
    ] {
        let bytes = cbor(&v).unwrap();
        assert_eq!(decode_cbor(&bytes).unwrap(), v);
        let mut trailing = bytes;
        trailing.push(0);
        assert!(decode_cbor(&trailing).is_err());
    }
    assert!(decode_cbor(&[0x18, 0x01]).is_err()); // non-minimal integer
    assert!(decode_cbor(&[0xc0, 0x01]).is_err()); // tags
    assert!(decode_cbor(&[0x9f, 0x01, 0xff]).is_err()); // indefinite array
}
#[test]
fn redaction_and_file_permissions() {
    let raw = token('3');
    let credential = Credential::parse(&raw).unwrap();
    assert!(!format!("{credential:?} {credential}").contains(&raw));
    assert!(
        !format!(
            "{:?}",
            Grant {
                credential,
                instance: ID.into(),
                write: true
            }
        )
        .contains(&raw)
    );
    assert_eq!(
        Credential::parse("private invalid secret")
            .unwrap_err()
            .to_string(),
        "credential_unavailable"
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("token");
    std::fs::write(&path, raw).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Credential::from_file(&path).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(Credential::from_file(&path).is_ok());
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(Credential::from_file(&link).is_err());
    }
}
#[test]
fn measure_synthetic_burst() {
    let mut entries = Vec::new();
    for i in 1..=64 {
        entries.push(entry(i, entries.last()));
    }
    let mut json_bytes = Vec::new();
    let mut cbor_bytes = Vec::new();
    for e in &entries {
        json_bytes.extend(canonical(&e.value()).unwrap());
        json_bytes.push(b'\n');
        cbor_bytes.extend(cbor(&e.value()).unwrap());
    }
    let compressed = zstd::stream::encode_all(cbor_bytes.as_slice(), 3).unwrap();
    assert_eq!(
        zstd::stream::decode_all(compressed.as_slice()).unwrap(),
        cbor_bytes
    );
    println!(
        "SYNTHETIC 64-event burst: JSONL={} CBOR-seq={} CBOR-seq+zstd={}",
        json_bytes.len(),
        cbor_bytes.len(),
        compressed.len()
    );
}
