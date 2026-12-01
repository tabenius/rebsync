//! Transport-neutral bounded read protocol, usable with stdio, socket pairs,
//! or host-mediated WASM streams. No files, network, credentials or runtime.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};

pub const BLOCK: usize = 64 * 1024;
pub const MAX_RANGE: u64 = 16 * 1024 * 1024;
const MAX_HEADER: usize = 4096;
const MAX_SAFE: u64 = 9_007_199_254_740_991;

/// Host-selected limits for the u32-length framed JSON transport. Both
/// peers must agree out of band; not part of the WIT or range identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FramePolicy {
    pub metadata_bytes: usize,
    pub data_bytes: usize,
    pub range_bytes: u64,
}

impl Default for FramePolicy {
    fn default() -> Self {
        Self {
            metadata_bytes: MAX_HEADER,
            data_bytes: BLOCK,
            range_bytes: MAX_RANGE,
        }
    }
}

impl FramePolicy {
    pub fn validate(self) -> io::Result<()> {
        check(
            self.metadata_bytes > 0
                && self.metadata_bytes <= u32::MAX as usize
                && self.data_bytes > 0
                && self.data_bytes <= u32::MAX as usize
                && self.range_bytes <= MAX_SAFE,
            "invalid framing policy",
        )
    }

    pub fn validate_request(self, req: &Request) -> io::Result<()> {
        self.validate()?;
        validate_range(req)?;
        check(
            req.length <= self.range_bytes && req.offset + req.length <= MAX_SAFE,
            "request outside selected framing policy",
        )
    }
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}
fn check(ok: bool, msg: &str) -> io::Result<()> {
    if ok { Ok(()) } else { Err(invalid(msg)) }
}
fn hex(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub schema: String,
    pub grant: String,
    pub offset: u64,
    pub length: u64,
}

impl Request {
    pub fn validate(&self) -> io::Result<()> {
        check(
            self.schema == "rbq.stream-read.v1" && hex(&self.grant, 32),
            "invalid request identity",
        )?;
        check(
            self.length <= MAX_RANGE
                && self.offset <= MAX_SAFE
                && self
                    .offset
                    .checked_add(self.length)
                    .is_some_and(|end| end <= MAX_SAFE),
            "invalid range",
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub schema: String,
    pub grant: String,
    pub offset: u64,
    pub length: u64,
    pub sha256: String,
}

/// Expected grant ID is established by the host, not chosen by the client.
/// Source must be bound to the exact authorized immutable object.
pub trait Source {
    fn size(&self) -> u64;
    fn read_at(&mut self, offset: u64, length: usize) -> io::Result<Vec<u8>>;
}

// Each frame = one byte type, four byte unsigned big-endian length, payload.
// 1 request JSON, 2 begin JSON (request echo), 3 bytes, 4 final report JSON,
// 5 fixed generic failure. Any malformed/unknown frame aborts the connection.
fn write_frame(out: &mut impl Write, kind: u8, bytes: &[u8]) -> io::Result<()> {
    let len = u32::try_from(bytes.len()).map_err(io::Error::other)?;
    out.write_all(&[kind])?;
    out.write_all(&len.to_be_bytes())?;
    out.write_all(bytes)?;
    out.flush()
}
fn read_frame(input: &mut impl Read, metadata: usize, data: usize) -> io::Result<(u8, Vec<u8>)> {
    let mut hdr = [0; 5];
    input.read_exact(&mut hdr)?;
    let len = u32::from_be_bytes(hdr[1..].try_into().unwrap()) as usize;
    let max = if hdr[0] == 3 { data } else { metadata };
    check(len <= max, "frame exceeds selected policy")?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(len).map_err(io::Error::other)?;
    bytes.resize(len, 0);
    input.read_exact(&mut bytes)?;
    Ok((hdr[0], bytes))
}
fn json_frame<T: Serialize>(
    out: &mut impl Write,
    kind: u8,
    value: &T,
    max: usize,
) -> io::Result<()> {
    let bytes = serde_json::to_vec(value).map_err(io::Error::other)?;
    check(bytes.len() <= max, "header exceeds policy")?;
    write_frame(out, kind, &bytes)
}
fn decode_with_limit<T: serde::de::DeserializeOwned>(bytes: &[u8], max: usize) -> io::Result<T> {
    check(bytes.len() <= max, "header exceeds policy")?;
    serde_json::from_slice(bytes).map_err(|_| invalid("invalid JSON frame"))
}
#[cfg(all(feature = "wasm", target_arch = "wasm32"))]
fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> io::Result<T> {
    decode_with_limit(bytes, MAX_HEADER)
}
pub fn send_request(out: &mut impl Write, request: &Request) -> io::Result<()> {
    send_request_with_policy(out, request, FramePolicy::default())
}
pub fn send_request_with_policy(
    out: &mut impl Write,
    request: &Request,
    policy: FramePolicy,
) -> io::Result<()> {
    policy.validate_request(request)?;
    json_frame(out, 1, request, policy.metadata_bytes)
}

pub fn serve_one(
    input: &mut impl Read,
    out: &mut impl Write,
    grant: &str,
    source: &mut impl Source,
) -> io::Result<Report> {
    serve_one_with_policy(input, out, grant, source, FramePolicy::default())
}

/// Host must establish trusted IPC and independently agree on framing policy.
pub fn serve_one_with_policy(
    input: &mut impl Read,
    out: &mut impl Write,
    grant: &str,
    source: &mut impl Source,
    policy: FramePolicy,
) -> io::Result<Report> {
    let result = (|| {
        policy.validate()?;
        let (kind, bytes) = read_frame(input, policy.metadata_bytes, policy.metadata_bytes)?;
        check(kind == 1, "expected request")?;
        let req: Request = decode_with_limit(&bytes, policy.metadata_bytes)?;
        policy.validate_request(&req)?;
        check(
            req.grant == grant && req.offset + req.length <= source.size(),
            "range or grant denied",
        )?;
        json_frame(out, 2, &req, policy.metadata_bytes)?;
        let mut hash = Sha256::new();
        let mut done = 0;
        while done < req.length {
            let count = (req.length - done).min(policy.data_bytes as u64) as usize;
            let block = source.read_at(req.offset + done, count)?;
            check(block.len() == count, "short source read")?;
            hash.update(&block);
            write_frame(out, 3, &block)?;
            done += count as u64;
        }
        let report = Report {
            schema: "rbq.stream-report.v1".into(),
            grant: req.grant,
            offset: req.offset,
            length: done,
            sha256: format!("{:x}", hash.finalize()),
        };
        json_frame(out, 4, &report, policy.metadata_bytes)?;
        Ok(report)
    })();
    if result.is_err() {
        let _ = write_frame(out, 5, b"stream failed");
    }
    result
}

/// Transport-independent range semantics. The legacy JSON/framing profile
/// has separate bounds; no frame length is a semantic invariant.
pub fn validate_range(req: &Request) -> io::Result<()> {
    check(
        req.schema == "rbq.stream-read.v1" && hex(&req.grant, 32),
        "invalid request identity",
    )?;
    check(
        req.offset.checked_add(req.length).is_some(),
        "range overflow",
    )
}

/// Incremental verifier shared by native readers and host-mediated WASM.
pub struct Verifier {
    req: Request,
    expected: Option<String>,
    hash: Sha256,
    done: u64,
    begun: bool,
    report: Option<Report>,
    failed: bool,
}

impl Verifier {
    /// Compatibility constructor for legacy framed JSON v1.
    pub fn new(req: Request, expected_sha256: Option<&str>) -> io::Result<Self> {
        req.validate()?;
        Self::new_semantic(req, expected_sha256)
    }

    /// Typed transport-independent entry point. Hosts control allocations,
    /// budgets, timeouts, backpressure and negotiated framing.
    pub fn new_semantic(req: Request, expected_sha256: Option<&str>) -> io::Result<Self> {
        validate_range(&req)?;
        check(
            expected_sha256.is_none_or(|s| hex(s, 64)),
            "invalid expected digest",
        )?;
        Ok(Self {
            req,
            expected: expected_sha256.map(str::to_owned),
            hash: Sha256::new(),
            done: 0,
            begun: false,
            report: None,
            failed: false,
        })
    }

    fn active(&self) -> io::Result<()> {
        check(
            !self.failed && self.report.is_none(),
            "stream already ended or failed",
        )
    }

    fn poison<T>(&mut self, result: io::Result<T>) -> io::Result<T> {
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    pub fn begin(&mut self, echo: &Request) -> io::Result<()> {
        let result = (|| {
            self.active()?;
            check(!self.begun && *echo == self.req, "stream identity mismatch")?;
            self.begun = true;
            Ok(())
        })();
        self.poison(result)
    }

    /// Segmentation-independent, including empty input. Data supplied by
    /// the host must already be in accessible memory; no allocation here.
    pub fn data(&mut self, bytes: &[u8], staging: &mut impl Write) -> io::Result<()> {
        let result = (|| {
            self.active()?;
            check(
                self.begun && bytes.len() as u64 <= self.req.length - self.done,
                "invalid data length",
            )?;
            staging.write_all(bytes)?;
            self.hash.update(bytes);
            self.done += bytes.len() as u64;
            Ok(())
        })();
        self.poison(result)
    }

    pub fn end(&mut self, report: Report, staging: &mut impl Write) -> io::Result<()> {
        let result = (|| {
            self.active()?;
            let digest = format!("{:x}", self.hash.clone().finalize());
            check(
                self.begun
                    && report.schema == "rbq.stream-report.v1"
                    && report.grant == self.req.grant
                    && report.offset == self.req.offset
                    && report.length == self.req.length
                    && self.done == self.req.length
                    && report.sha256 == digest
                    && self.expected.as_ref().is_none_or(|s| s == &digest),
                "stream verification failed",
            )?;
            staging.flush()?;
            self.report = Some(report);
            Ok(())
        })();
        self.poison(result)
    }

    pub fn progress(&self) -> u64 {
        self.done
    }

    pub fn abort(&mut self) {
        self.failed = true;
    }

    /// Legacy framing adapter; only this profile has the historical bounds.
    pub fn accept(&mut self, kind: u8, bytes: &[u8], staging: &mut impl Write) -> io::Result<()> {
        self.accept_with_policy(kind, bytes, staging, FramePolicy::default())
    }

    pub fn accept_with_policy(
        &mut self,
        kind: u8,
        bytes: &[u8],
        staging: &mut impl Write,
        policy: FramePolicy,
    ) -> io::Result<()> {
        let result = (|| {
            policy.validate_request(&self.req)?;
            match kind {
                2 => self.begin(&decode_with_limit::<Request>(bytes, policy.metadata_bytes)?),
                3 => {
                    check(
                        !bytes.is_empty() && bytes.len() <= policy.data_bytes,
                        "data frame exceeds policy",
                    )?;
                    self.data(bytes, staging)
                }
                4 => self.end(
                    decode_with_limit::<Report>(bytes, policy.metadata_bytes)?,
                    staging,
                ),
                _ => Err(invalid("unexpected or failed stream frame")),
            }
        })();
        self.poison(result)
    }

    pub fn terminal(&self) -> bool {
        !self.failed && self.report.is_some()
    }

    pub fn finish(self) -> io::Result<Report> {
        check(!self.failed, "stream failed")?;
        self.report.ok_or_else(|| invalid("stream truncated"))
    }
}

/// Stage bytes in a caller-controlled temporary sink. Do not publish until
/// this function succeeds and the transport confirms clean termination.
/// A matching trailer is not source authenticity; use a trusted expected
/// range digest or verify the assembled whole representation separately.
pub fn receive(
    input: &mut impl Read,
    staging: &mut impl Write,
    req: &Request,
    expected_sha256: Option<&str>,
) -> io::Result<Report> {
    receive_with_policy(input, staging, req, expected_sha256, FramePolicy::default())
}

pub fn receive_with_policy(
    input: &mut impl Read,
    staging: &mut impl Write,
    req: &Request,
    expected_sha256: Option<&str>,
    policy: FramePolicy,
) -> io::Result<Report> {
    policy.validate_request(req)?;
    let mut verifier = Verifier::new_semantic(req.clone(), expected_sha256)?;
    while !verifier.terminal() {
        let (kind, bytes) = read_frame(input, policy.metadata_bytes, policy.data_bytes)?;
        verifier.accept_with_policy(kind, &bytes, staging, policy)?;
    }
    verifier.finish()
}

#[cfg(all(feature = "wasm", target_arch = "wasm32"))]
mod browser {
    use super::*;
    use wasm_bindgen::prelude::*;

    /// One bounded range staged in memory. The host frames the byte stream,
    /// calls accept_frame, then finish after clean EOF. No credentials,
    /// network or OS capabilities are acquired by the WASM module.
    #[wasm_bindgen]
    pub struct WasmRangeVerifier {
        verifier: Option<Verifier>,
        stage: Vec<u8>,
        finished: bool,
    }

    fn js_error(_: io::Error) -> JsValue {
        JsValue::from_str("invalid or incomplete RBQ stream")
    }

    #[wasm_bindgen]
    impl WasmRangeVerifier {
        #[wasm_bindgen(constructor)]
        pub fn new(
            request_json: &str,
            expected_sha256: &str,
        ) -> Result<WasmRangeVerifier, JsValue> {
            let req: Request = decode(request_json.as_bytes()).map_err(js_error)?;
            let verifier = Verifier::new(req, Some(expected_sha256)).map_err(js_error)?;
            Ok(Self {
                verifier: Some(verifier),
                stage: Vec::new(),
                finished: false,
            })
        }

        pub fn accept_frame(&mut self, kind: u8, payload: &[u8]) -> Result<(), JsValue> {
            let verifier = self
                .verifier
                .as_mut()
                .ok_or_else(|| JsValue::from_str("stream closed"))?;
            verifier
                .accept(kind, payload, &mut self.stage)
                .map_err(js_error)
        }

        /// Returns exact verified bytes only after host-confirmed EOF.
        pub fn finish(&mut self) -> Result<Vec<u8>, JsValue> {
            let verifier = self
                .verifier
                .take()
                .ok_or_else(|| JsValue::from_str("stream closed"))?;
            if let Err(err) = verifier.finish() {
                self.stage.clear();
                return Err(js_error(err));
            }
            self.finished = true;
            Ok(std::mem::take(&mut self.stage))
        }

        pub fn is_finished(&self) -> bool {
            self.finished
        }
    }

    #[wasm_bindgen]
    pub fn encode_request(request_json: &str) -> Result<Vec<u8>, JsValue> {
        let req: Request = decode(request_json.as_bytes()).map_err(js_error)?;
        let mut bytes = Vec::new();
        send_request(&mut bytes, &req).map_err(js_error)?;
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Bytes(Vec<u8>);
    impl Source for Bytes {
        fn size(&self) -> u64 {
            self.0.len() as u64
        }
        fn read_at(&mut self, offset: u64, length: usize) -> io::Result<Vec<u8>> {
            assert!(length <= BLOCK);
            Ok(self.0[offset as usize..offset as usize + length].to_vec())
        }
    }
    fn request() -> Request {
        Request {
            schema: "rbq.stream-read.v1".into(),
            grant: "a".repeat(32),
            offset: 3,
            length: BLOCK as u64 + 4,
        }
    }
    #[test]
    fn bounded_stream_and_truncation() -> io::Result<()> {
        let req = request();
        let mut source = Bytes(vec![7; BLOCK + 7]);
        let mut request_bytes = vec![];
        send_request(&mut request_bytes, &req)?;
        let mut response = vec![];
        let report = serve_one(
            &mut &request_bytes[..],
            &mut response,
            &req.grant,
            &mut source,
        )?;
        let mut stage = vec![];
        assert_eq!(
            receive(&mut &response[..], &mut stage, &req, Some(&report.sha256))?,
            report
        );
        assert_eq!(stage, vec![7; BLOCK + 4]);
        assert!(
            receive(
                &mut &response[..response.len() - 1],
                &mut vec![],
                &req,
                None
            )
            .is_err()
        );
        assert!(receive(&mut &response[..], &mut vec![], &req, Some(&"f".repeat(64))).is_err());
        assert!(
            serve_one(
                &mut &request_bytes[..],
                &mut vec![],
                &"b".repeat(32),
                &mut source
            )
            .is_err()
        );
        Ok(())
    }
    #[cfg(unix)]
    #[test]
    fn inherited_unix_socket_pair_stream() -> io::Result<()> {
        use std::net::Shutdown;
        use std::os::unix::net::UnixStream;
        use std::time::Duration;
        let req = request();
        let (mut client, mut server) = UnixStream::pair()?;
        for socket in [&client, &server] {
            socket.set_read_timeout(Some(Duration::from_secs(5)))?;
            socket.set_write_timeout(Some(Duration::from_secs(5)))?;
        }
        let grant = req.grant.clone();
        let mut server_in = server.try_clone()?;
        let worker = std::thread::spawn(move || {
            serve_one(
                &mut server_in,
                &mut server,
                &grant,
                &mut Bytes(vec![7; BLOCK + 7]),
            )
        });
        send_request(&mut client, &req)?;
        client.shutdown(Shutdown::Write)?;
        let mut stage = vec![];
        let expected = format!("{:x}", Sha256::digest(vec![7; BLOCK + 4]));
        receive(&mut client, &mut stage, &req, Some(&expected))?;
        let mut tail = [0; 1];
        assert_eq!(client.read(&mut tail)?, 0);
        worker.join().unwrap()?;
        assert_eq!(stage, vec![7; BLOCK + 4]);
        Ok(())
    }

    #[test]
    fn incremental_verifier_refuses_post_terminal_and_truncated_frames() -> io::Result<()> {
        let req = Request {
            length: 0,
            ..request()
        };
        let mut verifier = Verifier::new(req.clone(), None)?;
        verifier.accept(2, &serde_json::to_vec(&req).unwrap(), &mut vec![])?;
        assert!(!verifier.terminal());
        let report = Report {
            schema: "rbq.stream-report.v1".into(),
            grant: req.grant.clone(),
            offset: req.offset,
            length: 0,
            sha256: format!("{:x}", Sha256::digest([])),
        };
        verifier.accept(4, &serde_json::to_vec(&report).unwrap(), &mut vec![])?;
        assert!(verifier.terminal());
        assert!(verifier.accept(3, b"trailing", &mut vec![]).is_err());
        assert!(verifier.finish().is_err());
        assert!(Verifier::new(req, None)?.finish().is_err());
        Ok(())
    }

    #[test]
    fn semantic_verification_is_independent_of_frame_and_range_limits() -> io::Result<()> {
        let data = vec![42; BLOCK * 3 + 17];
        let req = Request {
            length: data.len() as u64,
            ..request()
        };
        let digest = format!("{:x}", Sha256::digest(&data));
        let report = Report {
            schema: "rbq.stream-report.v1".into(),
            grant: req.grant.clone(),
            offset: req.offset,
            length: req.length,
            sha256: digest.clone(),
        };
        for stride in [1, 333, BLOCK * 2, data.len()] {
            let mut verifier = Verifier::new_semantic(req.clone(), Some(&digest))?;
            let mut stage = vec![];
            verifier.begin(&req)?;
            for frame in data.chunks(stride) {
                verifier.data(frame, &mut stage)?;
            }
            verifier.end(report.clone(), &mut stage)?;
            assert_eq!(verifier.progress(), req.length);
            assert_eq!(verifier.finish()?, report);
            assert_eq!(stage, data);
        }
        let wide = Request {
            offset: u64::MAX - 100,
            length: 100,
            ..req.clone()
        };
        assert!(wide.validate().is_err());
        assert!(Verifier::new_semantic(wide, None).is_ok());
        let huge = Request {
            length: MAX_RANGE + 1,
            ..req.clone()
        };
        assert!(Verifier::new_semantic(huge, None).is_ok());
        let overflow = Request {
            offset: u64::MAX,
            length: 1,
            ..req
        };
        assert!(Verifier::new_semantic(overflow, None).is_err());
        Ok(())
    }

    #[test]
    fn caller_selected_frame_policy_interoperates() -> io::Result<()> {
        struct Flexible(Vec<u8>);
        impl Source for Flexible {
            fn size(&self) -> u64 {
                self.0.len() as u64
            }
            fn read_at(&mut self, offset: u64, length: usize) -> io::Result<Vec<u8>> {
                Ok(self.0[offset as usize..offset as usize + length].to_vec())
            }
        }
        let data = vec![3; BLOCK * 3 + 17];
        let req = Request {
            offset: 0,
            length: data.len() as u64,
            ..request()
        };
        let expected = format!("{:x}", Sha256::digest(&data));
        for data_bytes in [127, BLOCK * 2, data.len()] {
            let policy = FramePolicy {
                metadata_bytes: 4096,
                data_bytes,
                range_bytes: req.length,
            };
            let mut request_bytes = vec![];
            send_request_with_policy(&mut request_bytes, &req, policy)?;
            let mut response = vec![];
            serve_one_with_policy(
                &mut &request_bytes[..],
                &mut response,
                &req.grant,
                &mut Flexible(data.clone()),
                policy,
            )?;
            let mut stage = vec![];
            receive_with_policy(
                &mut &response[..],
                &mut stage,
                &req,
                Some(&expected),
                policy,
            )?;
            assert_eq!(stage, data);
            if data_bytes > BLOCK {
                assert!(receive(&mut &response[..], &mut vec![], &req, Some(&expected)).is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn oversized_header_rejected_before_allocation() {
        let mut raw = vec![1];
        raw.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(
            serve_one(
                &mut &raw[..],
                &mut vec![],
                &"a".repeat(32),
                &mut Bytes(vec![])
            )
            .is_err()
        );
    }
}
