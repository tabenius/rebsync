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

/// Stage bytes in a caller-controlled temporary sink. Do not publish until
/// this function succeeds. A matching trailer checks transmission integrity,
/// not source authenticity; pass an independently trusted expected range
/// digest if available, or verify the assembled whole object separately.
pub fn receive(
    input: &mut impl Read,
    staging: &mut impl Write,
    req: &Request,
    expected_sha256: Option<&str>,
) -> io::Result<Report> {
    req.validate()?;
    check(
        expected_sha256.is_none_or(|s| hex(s, 64)),
        "invalid expected digest",
    )?;
    let (kind, bytes) = read_frame(input, MAX_HEADER)?;
    check(
        kind == 2 && decode::<Request>(&bytes)? == *req,
        "stream identity mismatch",
    )?;
    let mut hash = Sha256::new();
    let mut done = 0_u64;
    loop {
        let (kind, bytes) = read_frame(input, BLOCK)?;
        match kind {
            3 => {
                check(
                    !bytes.is_empty() && bytes.len() as u64 <= req.length - done,
                    "invalid data length",
                )?;
                staging.write_all(&bytes)?;
                hash.update(&bytes);
                done += bytes.len() as u64;
            }
            4 => {
                let report: Report = decode(&bytes)?;
                let digest = format!("{:x}", hash.finalize());
                check(
                    report.schema == "rbq.stream-report.v1"
                        && report.grant == req.grant
                        && report.offset == req.offset
                        && report.length == req.length
                        && done == req.length
                        && report.sha256 == digest
                        && expected_sha256.is_none_or(|s| s == digest),
                    "stream verification failed",
                )?;
                staging.flush()?;
                return Ok(report);
            }
            _ => return Err(invalid("unexpected or failed stream frame")),
        }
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
