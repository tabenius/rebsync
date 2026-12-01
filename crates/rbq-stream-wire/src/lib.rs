//! Transport-neutral bounded read protocol, usable with stdio, socket pairs,
//! or host-mediated WASM streams. No files, network, credentials or runtime.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};

pub const BLOCK: usize = 64 * 1024;
pub const MAX_RANGE: u64 = 16 * 1024 * 1024;
const MAX_HEADER: usize = 4096;
const MAX_SAFE: u64 = 9_007_199_254_740_991;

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
fn read_frame(input: &mut impl Read, max: usize) -> io::Result<(u8, Vec<u8>)> {
    let mut hdr = [0; 5];
    input.read_exact(&mut hdr)?;
    let len = u32::from_be_bytes(hdr[1..].try_into().unwrap()) as usize;
    check(len <= max, "frame exceeds limit")?;
    let mut bytes = vec![0; len];
    input.read_exact(&mut bytes)?;
    Ok((hdr[0], bytes))
}
fn json_frame<T: Serialize>(out: &mut impl Write, kind: u8, value: &T) -> io::Result<()> {
    let bytes = serde_json::to_vec(value).map_err(io::Error::other)?;
    check(bytes.len() <= MAX_HEADER, "header exceeds limit")?;
    write_frame(out, kind, &bytes)
}
fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> io::Result<T> {
    check(bytes.len() <= MAX_HEADER, "header exceeds limit")?;
    serde_json::from_slice(bytes).map_err(|_| invalid("invalid JSON frame"))
}
pub fn send_request(out: &mut impl Write, request: &Request) -> io::Result<()> {
    request.validate()?;
    json_frame(out, 1, request)
}

/// One request per connection. No authorization by possession of a grant ID
/// alone: the caller must establish a trusted IPC channel first.
pub fn serve_one(
    input: &mut impl Read,
    out: &mut impl Write,
    grant: &str,
    source: &mut impl Source,
) -> io::Result<Report> {
    let result = (|| {
        let (kind, bytes) = read_frame(input, MAX_HEADER)?;
        check(kind == 1, "expected request")?;
        let req: Request = decode(&bytes)?;
        req.validate()?;
        check(
            req.grant == grant && req.offset + req.length <= source.size(),
            "range or grant denied",
        )?;
        json_frame(out, 2, &req)?;
        let mut hash = Sha256::new();
        let mut done = 0;
        while done < req.length {
            let count = (req.length - done).min(BLOCK as u64) as usize;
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
        json_frame(out, 4, &report)?;
        Ok(report)
    })();
    if result.is_err() {
        let _ = write_frame(out, 5, b"stream failed");
    }
    result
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
    pub fn new(req: Request, expected_sha256: Option<&str>) -> io::Result<Self> {
        req.validate()?;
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

    /// The caller stages accepted data; failure permanently invalidates the
    /// verifier. Call finish only after the transport has ended cleanly.
    pub fn accept(&mut self, kind: u8, bytes: &[u8], staging: &mut impl Write) -> io::Result<()> {
        let result = self.accept_inner(kind, bytes, staging);
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    fn accept_inner(&mut self, kind: u8, bytes: &[u8], staging: &mut impl Write) -> io::Result<()> {
        check(
            !self.failed && self.report.is_none(),
            "stream already ended or failed",
        )?;
        if !self.begun {
            check(
                kind == 2 && decode::<Request>(bytes)? == self.req,
                "stream identity mismatch",
            )?;
            self.begun = true;
            return Ok(());
        }
        match kind {
            3 => {
                check(
                    !bytes.is_empty()
                        && bytes.len() <= BLOCK
                        && bytes.len() as u64 <= self.req.length - self.done,
                    "invalid data length",
                )?;
                staging.write_all(bytes)?;
                self.hash.update(bytes);
                self.done += bytes.len() as u64;
            }
            4 => {
                let report: Report = decode(bytes)?;
                let digest = format!("{:x}", self.hash.clone().finalize());
                check(
                    report.schema == "rbq.stream-report.v1"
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
            }
            _ => return Err(invalid("unexpected or failed stream frame")),
        }
        Ok(())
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
    let mut verifier = Verifier::new(req.clone(), expected_sha256)?;
    while !verifier.terminal() {
        let (kind, bytes) = read_frame(input, BLOCK)?;
        verifier.accept(kind, &bytes, staging)?;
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
