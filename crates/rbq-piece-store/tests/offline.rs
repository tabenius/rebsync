//! All content in this file is synthetic. No network, credentials or users.
use rbq_piece_store::{representation::*, *};
use rebsync_core::cas::ChunkRef;
use serde_json::json;
use sha2::{Digest, Sha256};
const DOMAIN: &str = "0123456789abcdef0123456789abcdef";
const ID: &str = "00000000-0000-0000-0000-000000000001";
fn hash(b: &[u8]) -> String {
    format!("{:x}", Sha256::digest(b))
}
fn repo(dir: &tempfile::TempDir) -> LocalRepository {
    LocalRepository::open(dir.path(), ID, false).unwrap()
}
fn inventory(repo: &dyn Repository) -> Vec<Object> {
    let mut out = vec![];
    let mut after = None;
    loop {
        let page = repo.list("", after.as_deref(), 100).unwrap();
        out.extend(page.objects);
        after = page.next_after;
        if after.is_none() {
            break;
        }
    }
    out
}
fn copy(from: &dyn Repository, to: &dyn Repository, reverse: bool) {
    let mut objects = inventory(from);
    if reverse {
        objects.reverse();
    }
    for o in objects {
        to.append(&o.key, &from.read(&o.key).unwrap(), &o.sha256)
            .unwrap();
    }
}
#[test]
fn offline_reopen_recipe_and_conflicting_replicas() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    let ra = repo(&a);
    let rb = repo(&b);
    let sa = PieceStore::new(&ra, DOMAIN).unwrap();
    let sb = PieceStore::new(&rb, DOMAIN).unwrap();
    let root = sa.put_draft("piece:ab", b"synthetic root", None).unwrap();
    copy(&ra, &rb, true);
    let left = sa
        .put_draft("piece:ab", b"synthetic left", Some(&root))
        .unwrap();
    let right = sb
        .put_draft("piece:ab", b"synthetic right", Some(&root))
        .unwrap();
    let data = vec![42; 262145];
    let att = sa.put_attachment("att:cd", &data, None).unwrap();
    let binding: serde_json::Value =
        serde_json::from_slice(&ra.read(att.key().unwrap().as_str()).unwrap()).unwrap();
    assert!(binding.get("recipe").is_some());
    assert_eq!(binding["payload"]["sha256"], hash(&data));
    assert_eq!(sa.get("att:cd", &att).unwrap(), data);
    sa.link_inline_ref("piece:ab", &left, "att:cd", &att)
        .unwrap();
    assert!(sa.check_inline_refs(&left).unwrap().dangling.is_empty());
    copy(&ra, &rb, false);
    copy(&rb, &ra, true);
    let before = inventory(&ra);
    copy(&ra, &rb, true);
    copy(&rb, &ra, false);
    assert_eq!(before, inventory(&ra));
    assert_eq!(
        inventory(&ra)
            .iter()
            .map(|o| (&o.key, &o.sha256))
            .collect::<Vec<_>>(),
        inventory(&rb)
            .iter()
            .map(|o| (&o.key, &o.sha256))
            .collect::<Vec<_>>()
    );
    let h = sa.history("piece:ab").unwrap();
    assert!(h.complete);
    assert_eq!(h.heads.len(), 2);
    assert!(h.heads.contains(&left));
    assert!(h.heads.contains(&right));
    assert_eq!(h.heads, sb.history("piece:ab").unwrap().heads);
    drop(sa);
    drop(ra);
    let reopened = repo(&a);
    let s = PieceStore::new(&reopened, DOMAIN).unwrap();
    assert_eq!(s.get("piece:ab", &root).unwrap(), b"synthetic root");
    assert_eq!(s.get("att:cd", &att).unwrap(), data);
}
#[test]
fn missing_parent_and_dangling_target_are_explicit() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    let ra = repo(&a);
    let rb = repo(&b);
    let sa = PieceStore::new(&ra, DOMAIN).unwrap();
    let sb = PieceStore::new(&rb, DOMAIN).unwrap();
    let root = sa.put_draft("draft:ab", b"synthetic root", None).unwrap();
    let child = sa
        .put_draft("draft:ab", b"synthetic child", Some(&root))
        .unwrap();
    // Transfer everything except the parent's index: history must be incomplete.
    for o in inventory(&ra) {
        if o.key.starts_with("pieces/") && o.key.ends_with(root.sha256()) {
            continue;
        }
        rb.append(&o.key, &ra.read(&o.key).unwrap(), &o.sha256)
            .unwrap();
    }
    assert!(!sb.history("draft:ab").unwrap().complete);
    let missing = ChunkRef::new(DOMAIN, &hash(b"synthetic absent binding"), 24).unwrap();
    sb.link_inline_ref("draft:ab", &child, "att:beef", &missing)
        .unwrap();
    assert_eq!(sb.check_inline_refs(&child).unwrap().dangling.len(), 1);
    assert_eq!(sb.get("att:beef", &missing).unwrap_err(), Error::NotFound);
}
#[test]
fn limits_secrets_and_observe_only_before_any_write() {
    let dir = tempfile::tempdir().unwrap();
    let r = repo(&dir);
    let s = PieceStore::new(&r, DOMAIN).unwrap();
    assert_eq!(
        s.put_attachment("att:ab", &vec![0; 64 * 1024 * 1024 + 1], None)
            .unwrap_err(),
        Error::TooLarge
    );
    for prefix in ["rbm_", "rbs_"] {
        let token = format!("{prefix}{}", "0".repeat(64));
        let err = s.put_draft("draft:ab", token.as_bytes(), None).unwrap_err();
        assert_eq!(err, Error::Secret);
        assert!(!format!("{err} {err:?}").contains(&token));
        assert!(err.to_string().contains("REDACTED"));
        assert!(r.append(&token, b"x", &hash(b"x")).is_err());
        let mut crossing = vec![b'x'; 262142];
        crossing.extend_from_slice(token.as_bytes());
        assert_eq!(
            s.put_attachment("att:ab", &crossing, None).unwrap_err(),
            Error::Secret
        );
    }
    assert!(inventory(&r).is_empty());
    assert_eq!(std::fs::read_dir(dir.path().join(ID)).unwrap().count(), 0);
    let pin = s.put_draft("draft:ab", b"synthetic", None).unwrap();
    let ro = LocalRepository::open(dir.path(), ID, true).unwrap();
    let so = PieceStore::new(&ro, DOMAIN).unwrap();
    assert_eq!(so.get("draft:ab", &pin).unwrap(), b"synthetic");
    assert_eq!(
        so.put_draft("draft:ab", b"write", None).unwrap_err(),
        Error::ObserveOnly
    );
    assert_eq!(
        ro.append("a", b"x", &hash(b"x")).unwrap_err(),
        Error::ObserveOnly
    );
    assert!(!ro.describe().unwrap().capabilities.contains(&"append"));
}
#[test]
fn logical_routes_pagination_conflict_and_unreachable() {
    let dir = tempfile::tempdir().unwrap();
    let r = repo(&dir);
    assert_eq!(r.describe().unwrap().schema, "ragbaz.rbq-repository.v1");
    assert!(r.append("a", b"x", &hash(b"x")).unwrap().created);
    assert!(!r.append("a", b"x", &hash(b"x")).unwrap().created);
    assert_eq!(
        r.append("a", b"y", &hash(b"y")).unwrap_err(),
        Error::Conflict
    );
    assert_eq!(
        r.append("b", b"x", &hash(b"y")).unwrap_err(),
        Error::Corrupt
    );
    r.append("a/b", b"y", &hash(b"y")).unwrap();
    let p = r.list("a", None, 1).unwrap();
    assert_eq!(p.objects.len(), 1);
    assert_eq!(p.next_after.as_deref(), Some("a"));
    assert_eq!(
        r.list("a", p.next_after.as_deref(), 1).unwrap().objects[0].key,
        "a/b"
    );
    assert!(r.list("", None, 0).is_err());
    assert!(r.list("../", None, 20).is_err());
    let last_good = r.last_good_at();
    assert!(last_good.is_some());
    std::fs::rename(dir.path().join(ID), dir.path().join("offline")).unwrap();
    assert_eq!(r.list("", None, 20).unwrap_err(), Error::Unreachable);
    assert_eq!(r.read("a").unwrap_err(), Error::Unreachable);
    assert_eq!(r.last_good_at(), last_good);
}
fn header_files(dir: &tempfile::TempDir) -> Vec<(std::path::PathBuf, serde_json::Value, Vec<u8>)> {
    std::fs::read_dir(dir.path().join(ID))
        .unwrap()
        .map(|e| {
            let p = e.unwrap().path();
            let b = std::fs::read(&p).unwrap();
            let n = b.iter().position(|b| *b == b'\n').unwrap();
            (
                p,
                serde_json::from_slice(&b[..n]).unwrap(),
                b[n + 1..].to_vec(),
            )
        })
        .collect()
}
#[test]
fn compression_identity_and_corruption_guard() {
    let dir = tempfile::tempdir().unwrap();
    let r = repo(&dir);
    let bytes = vec![b'a'; 262144];
    r.append("compressible", &bytes, &hash(&bytes)).unwrap();
    r.append("tiny", b"synthetic", &hash(b"synthetic")).unwrap();
    let noise: Vec<u8> = (0u64..8192)
        .flat_map(|i| Sha256::digest(i.to_be_bytes()).to_vec())
        .collect();
    r.append("incompressible", &noise, &hash(&noise)).unwrap();
    for (_, h, _) in header_files(&dir) {
        assert_eq!(
            h["encoding"],
            if h["object"]["key"] == "compressible" {
                "zstd"
            } else {
                "identity"
            }
        );
    }
    assert_eq!(r.read("compressible").unwrap(), bytes);
    assert_eq!(r.read("incompressible").unwrap(), noise);
    let (path, mut h, _) = header_files(&dir)
        .into_iter()
        .find(|(_, h, _)| h["object"]["key"] == "compressible")
        .unwrap();
    // A forged compressed stream cannot expand beyond the logical object ceiling.
    h["object"]["size_bytes"] = json!(10);
    let mut bad = serde_json::to_vec(&h).unwrap();
    bad.push(b'\n');
    bad.extend(zstd::stream::encode_all(&vec![0; 2 * 1024 * 1024][..], 3).unwrap());
    std::fs::write(path, bad).unwrap();
    assert_eq!(r.read("compressible").unwrap_err(), Error::Corrupt);
}
#[test]
fn sealed_templates_use_existing_validator_and_identity_path() {
    let dir = tempfile::tempdir().unwrap();
    let r = repo(&dir);
    let s = PieceStore::new(&r, DOMAIN).unwrap();
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../contracts/sealed-template.v1.vectors.json"
    ))
    .unwrap();
    for case in vectors["cases"].as_array().unwrap() {
        let bytes = case["text"].as_str().unwrap().as_bytes();
        if case["expect"] == "ok" {
            let o = s.put_template_instance(bytes).unwrap();
            assert_eq!(r.read(&o.key).unwrap(), bytes);
            assert!(s.put_draft("draft:ab", bytes, None).is_err());
        } else {
            assert!(s.put_template_instance(bytes).is_err());
        }
    }
    for (_, h, _) in header_files(&dir) {
        assert_eq!(h["encoding"], "identity");
        assert_eq!(h["representation"], "bytes");
    }
}
#[test]
fn cbor_strict_roundtrip_and_canonical_json() {
    let value = json!({"longer": [null, true, -9223372036854775808i64, u64::MAX], "ä":"😀\u{7f}"});
    let bytes = encode_cbor(&value).unwrap();
    assert_eq!(decode_cbor(&bytes).unwrap(), value);
    assert_eq!(
        String::from_utf8(canonical_json(&json!({"ä":"😀\u{7f}"})).unwrap()).unwrap(),
        "{\"\\u00e4\":\"\\ud83d\\ude00\\u007f\"}"
    );
    for invalid in [
        vec![0x18, 1],
        vec![0x9f, 1, 0xff],
        vec![0xc0, 1],
        vec![0x41, 0],
        vec![1, 2],
        vec![0xa2, 0x61, b'a', 1, 0x61, b'a', 2],
        vec![0xfa, 0x3f, 0x80, 0, 0],
    ] {
        assert!(decode_cbor(&invalid).is_err(), "{invalid:?}");
    }
    assert!(encode_cbor(&json!(1.5)).is_err());
    let dir = tempfile::tempdir().unwrap();
    let r = repo(&dir);
    let logical = canonical_json(&value).unwrap();
    r.append_cbor("record", &bytes, &hash(&logical)).unwrap();
    assert_eq!(r.read("record").unwrap(), logical);
    assert_eq!(r.read_cbor("record").unwrap(), bytes);
}
#[test]
fn inline_cbor_at_rest_and_missing_payload() {
    let dir = tempfile::tempdir().unwrap();
    let r = repo(&dir);
    let s = PieceStore::new(&r, DOMAIN).unwrap();
    let a = s.put_draft("draft:ab", b"synthetic source", None).unwrap();
    let b = s
        .put_attachment("att:cd", b"synthetic target", None)
        .unwrap();
    s.link_inline_ref("draft:ab", &a, "att:cd", &b).unwrap();
    let all = header_files(&dir);
    let (_, h, _) = all
        .iter()
        .find(|(_, h, _)| h["object"]["key"].as_str().unwrap().starts_with("inline/"))
        .unwrap();
    assert_eq!(h["representation"], "cbor");
    let binding: serde_json::Value =
        serde_json::from_slice(&r.read(b.key().unwrap().as_str()).unwrap()).unwrap();
    let payload: ChunkRef = serde_json::from_value(binding["payload"].clone()).unwrap();
    let key = payload.key().unwrap();
    let (p, _, _) = all
        .iter()
        .find(|(_, h, _)| h["object"]["key"] == key.as_str())
        .unwrap();
    std::fs::remove_file(p).unwrap(); // synthetic incomplete replica
    assert_eq!(s.check_inline_refs(&a).unwrap().dangling.len(), 1);
}
#[test]
fn concurrent_append_never_overwrites() {
    let dir = tempfile::tempdir().unwrap();
    let r = repo(&dir);
    std::thread::scope(|scope| {
        let a = scope.spawn(|| r.append("race", b"left", &hash(b"left")));
        let b = scope.spawn(|| r.append("race", b"right", &hash(b"right")));
        let results = [a.join().unwrap(), b.join().unwrap()];
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|r| matches!(r, Err(Error::Conflict)))
                .count(),
            1
        );
    });
}
#[test]
fn measured_synthetic_payload_sizes() {
    let dir = tempfile::tempdir().unwrap();
    let r = repo(&dir);
    let s = PieceStore::new(&r, DOMAIN).unwrap();
    let draft = json!({"title":"Synthetic design draft", "body":"Offline editing retains each revision and its attachment references.\n".repeat(80)});
    let attachment: Vec<u8> = (0u64..16384)
        .flat_map(|i| Sha256::digest(i.to_be_bytes()).to_vec())
        .collect();
    let att = s.put_attachment("att:cd", &attachment, None).unwrap();
    let binding: serde_json::Value =
        serde_json::from_slice(&r.read(att.key().unwrap().as_str()).unwrap()).unwrap();
    let recipe: ChunkRef = serde_json::from_value(binding["recipe"].clone()).unwrap();
    let recipe: serde_json::Value =
        serde_json::from_slice(&r.read(recipe.key().unwrap().as_str()).unwrap()).unwrap();
    let pin = s
        .put_draft("draft:ab", &canonical_json(&draft).unwrap(), None)
        .unwrap();
    s.link_inline_ref("draft:ab", &pin, "att:cd", &att).unwrap();
    let obj = r.list("inline/", None, 20).unwrap().objects.remove(0);
    let inline: serde_json::Value = serde_json::from_slice(&r.read(&obj.key).unwrap()).unwrap();
    for (name, value) in [
        ("draft", draft),
        ("attachment recipe (512 KiB)", recipe),
        ("inline reference", inline),
    ] {
        let json = canonical_json(&value).unwrap();
        let cbor = encode_cbor(&value).unwrap();
        let zstd = zstd::stream::encode_all(&cbor[..], 3).unwrap();
        println!(
            "{name}: JSON={} CBOR={} CBOR+zstd={} JSON+zstd={}",
            json.len(),
            cbor.len(),
            zstd.len(),
            zstd::stream::encode_all(&json[..], 3).unwrap().len()
        );
    }
    println!(
        "binary attachment: raw={} zstd={}",
        attachment.len(),
        zstd::stream::encode_all(&attachment[..], 3).unwrap().len()
    );
}

#[test]
fn transport_compression_fallback_and_bounds() {
    let bytes = vec![b'x'; 2000];
    for encoding in [Encoding::Identity, Encoding::Gzip, Encoding::Zstd] {
        let (actual, encoded) = compress(&bytes, encoding).unwrap();
        assert_eq!(decompress(&encoded, actual).unwrap(), bytes);
        assert_eq!(compress(b"tiny", encoding).unwrap().0, Encoding::Identity);
    }
    let bomb = zstd::stream::encode_all(&vec![0; 262145][..], 3).unwrap();
    assert_eq!(
        decompress(&bomb, Encoding::Zstd).unwrap_err(),
        Error::TooLarge
    );
    use std::io::Write;
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(&vec![0; 262145]).unwrap();
    assert_eq!(
        decompress(&gzip.finish().unwrap(), Encoding::Gzip).unwrap_err(),
        Error::TooLarge
    );
}

#[test]
fn proposed_contract_vectors() {
    fn unhex(text: &str) -> Vec<u8> {
        text.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect()
    }
    let inline: serde_json::Value = serde_json::from_str(include_str!(
        "../../../contracts/proposed/rbq-inline-ref.v1.vectors.json"
    ))
    .unwrap();
    let canonical = canonical_json(&inline["record"]).unwrap();
    assert_eq!(
        canonical,
        inline["canonical_json"].as_str().unwrap().as_bytes()
    );
    assert_eq!(hash(&canonical), inline["sha256"]);
    let cbor = unhex(inline["cbor_hex"].as_str().unwrap());
    assert_eq!(encode_cbor(&inline["record"]).unwrap(), cbor);
    assert_eq!(decode_cbor(&cbor).unwrap(), inline["record"]);
    let local: serde_json::Value = serde_json::from_str(include_str!(
        "../../../contracts/proposed/rbq-local-object.v1.vectors.json"
    ))
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let r = repo(&dir);
    std::fs::write(
        dir.path()
            .join(ID)
            .join(local["file_name"].as_str().unwrap()),
        unhex(local["file_hex"].as_str().unwrap()),
    )
    .unwrap();
    assert_eq!(
        r.read("test/synthetic.txt").unwrap(),
        unhex(local["payload_hex"].as_str().unwrap())
    );
}
