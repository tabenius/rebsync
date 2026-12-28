use crate::codec::{self, CompressionPolicy};
use crate::*;
use serde_json::{Value, json};
use std::{
    cell::{Cell, RefCell},
    time::Duration,
};

pub struct Token(String);
impl Token {
    pub fn from_env(name: &str) -> Result<Self> {
        let token = std::env::var(name).map_err(|_| Failure::Protocol)?;
        Self::from_keystore(token)
    }
    /// Value returned by the host keystore; never pass via CLI argv.
    pub fn from_keystore(token: String) -> Result<Self> {
        ensure!(valid_token(&token), Failure::Protocol);
        Ok(Self(token))
    }
}
impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Token([REDACTED])")
    }
}
impl std::fmt::Display for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Encoded HTTP entity bytes only (not headers, TLS, or TCP); counts retries.
#[derive(Debug, Clone, Copy, Default)]
pub struct WireBytes {
    pub sent: u64,
    pub received: u64,
}
pub struct HttpReplica {
    endpoint: url::Url,
    token: Token,
    agent: ureq::Agent,
    writable: bool,
    compression: CompressionPolicy,
    capabilities: RefCell<Capabilities>,
    sent: Cell<u64>,
    received: Cell<u64>,
}
impl std::fmt::Debug for HttpReplica {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HttpReplica { credentials: [REDACTED] }")
    }
}
impl HttpReplica {
    pub fn connect(
        endpoint: &str,
        token: Token,
        writable: bool,
        compression: CompressionPolicy,
    ) -> Result<Self> {
        let mut endpoint = url::Url::parse(endpoint).map_err(|_| Failure::Protocol)?;
        let loopback = match endpoint.host() {
            Some(url::Host::Domain("localhost")) => true,
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            _ => false,
        };
        ensure!(
            (endpoint.scheme() == "https" || (endpoint.scheme() == "http" && loopback))
                && endpoint.host().is_some()
                && endpoint.username().is_empty()
                && endpoint.password().is_none()
                && endpoint.query().is_none()
                && endpoint.fragment().is_none(),
            Failure::Protocol
        );
        let path = endpoint.path().trim_end_matches('/').to_owned();
        ensure!(
            valid_endpoint_id(path.strip_prefix(ENDPOINT_PATH_PREFIX).unwrap_or("")),
            Failure::Protocol
        );
        endpoint.set_path(&path);
        Ok(Self {
            endpoint,
            token,
            writable,
            compression,
            capabilities: RefCell::new(Capabilities::default()),
            agent: ureq::AgentBuilder::new()
                .redirects(0)
                .timeout_connect(Duration::from_secs(5))
                .timeout_read(Duration::from_secs(10))
                .timeout_write(Duration::from_secs(10))
                .timeout(Duration::from_secs(20))
                .build(),
            sent: Cell::new(0),
            received: Cell::new(0),
        })
    }
    pub fn wire_bytes(&self) -> WireBytes {
        WireBytes {
            sent: self.sent.get(),
            received: self.received.get(),
        }
    }
    fn request(&self, method: &str, suffix: &str) -> ureq::Request {
        self.agent
            .request(method, &format!("{}{suffix}", self.endpoint))
            .set("Authorization", &format!("Bearer {}", self.token.0))
            .set("Accept", "application/json")
            .set(
                "Accept-Encoding",
                if self.compression == CompressionPolicy::PublicData {
                    "zstd, gzip, identity"
                } else {
                    "identity"
                },
            )
    }
    fn response(
        result: std::result::Result<ureq::Response, ureq::Error>,
    ) -> Result<ureq::Response> {
        match result {
            Ok(r) if (200..300).contains(&r.status()) => Ok(r),
            Err(ureq::Error::Transport(_)) | Err(ureq::Error::Status(429 | 500..=599, _)) => {
                bail!(Failure::Unreachable)
            }
            Err(ureq::Error::Status(401 | 403, _)) => bail!(Failure::Unauthorized),
            Err(ureq::Error::Status(404, _)) => bail!(Failure::Missing),
            Err(ureq::Error::Status(409, _)) => bail!(Failure::Conflict),
            _ => bail!(Failure::Protocol),
        }
    }
    fn body(&self, r: ureq::Response, max: usize) -> Result<Vec<u8>> {
        let encoding = r
            .header("Content-Encoding")
            .unwrap_or("identity")
            .to_owned();
        let bytes = rebsync_core::wire::read_bounded(r.into_reader(), (max + 65536) as u64)
            .map_err(|_| Failure::Unreachable)?
            .ok_or(Failure::Protocol)?;
        self.received.set(self.received.get() + bytes.len() as u64);
        codec::decompress(&bytes, &encoding, max)
    }
    fn json(&self, r: ureq::Response) -> Result<Value> {
        serde_json::from_slice(&self.body(r, MAX_OBJECT_BYTES)?)
            .map_err(|_| Failure::Protocol.into())
    }
    fn encoding(&self, size: usize) -> &'static str {
        if size < 256 || self.compression == CompressionPolicy::Disabled {
            return "identity";
        }
        let caps = self.capabilities.borrow();
        if caps.zstd {
            "zstd"
        } else if caps.gzip {
            "gzip"
        } else {
            "identity"
        }
    }
    fn send(
        &self,
        method: &str,
        suffix: &str,
        bytes: &[u8],
        content_type: &str,
    ) -> Result<ureq::Response> {
        let mut encoding = self.encoding(bytes.len());
        let mut encoded = codec::compress(bytes, encoding)?;
        if encoded.len() >= bytes.len() {
            encoding = "identity";
            encoded = bytes.to_vec();
        }
        let request = |encoding: &str, data: &[u8]| {
            self.sent.set(self.sent.get() + data.len() as u64);
            self.request(method, suffix)
                .set("Content-Type", content_type)
                .set("Content-Encoding", encoding)
                .set(CONTENT_SHA256_HEADER, &sha256_hex(bytes))
                .send_bytes(data)
                .map_err(Box::new)
        };
        let response = request(encoding, &encoded);
        // Unsupported request encoding: retry unchanged logical bytes once.
        if matches!(
            response.as_ref().err().map(Box::as_ref),
            Some(ureq::Error::Status(415, _))
        ) && encoding != "identity"
        {
            return Self::response(request("identity", bytes).map_err(|e| *e));
        }
        Self::response(response.map_err(|e| *e))
    }
    fn use_packs(&self, count: usize) -> bool {
        count > 1
            && count <= 8
            && self.compression == CompressionPolicy::PublicData
            && self.capabilities.borrow().packs
    }
}
impl Replica for HttpReplica {
    fn writable(&self) -> bool {
        self.writable
    }
    fn describe(&self) -> Result<Capabilities> {
        let v = self.json(Self::response(self.request("GET", "").call())?)?;
        ensure!(
            v["schema"] == SCHEMA
                && v["private"] == true
                && v["repository_id"].as_str()
                    == self.endpoint.path().strip_prefix(ENDPOINT_PATH_PREFIX)
                && v["endpoint"].is_string()
                && v["capabilities"].is_object()
                && v["limits"].is_object(),
            Failure::Protocol
        );
        let caps = &v["capabilities"];
        let encodings = caps["content_encodings"].as_array();
        let has = |s: &str| encodings.is_some_and(|a| a.iter().any(|v| v == s));
        let result = Capabilities {
            packs: caps[PACK_CAPABILITY] == true,
            zstd: has("zstd"),
            gzip: has("gzip"),
        };
        *self.capabilities.borrow_mut() = result.clone();
        Ok(result)
    }
    fn list(&self, after: Option<&str>, limit: usize) -> Result<Page> {
        ensure!((1..=LIST_LIMIT_MAX).contains(&limit), Failure::Protocol);
        let mut req = self
            .request("GET", "/objects")
            .query("prefix", "")
            .query("limit", &limit.to_string());
        if let Some(after) = after {
            key(after)?;
            req = req.query("after", after);
        }
        let value = self.json(Self::response(req.call())?)?;
        ensure!(value.get("next_after").is_some(), Failure::Protocol);
        serde_json::from_value(value).map_err(|_| Failure::Protocol.into())
    }
    fn read(&self, name: &str) -> Result<Vec<u8>> {
        key(name)?;
        let r = Self::response(
            self.request("GET", &format!("/objects/{name}"))
                .set("Accept", "application/octet-stream")
                .call(),
        )?;
        let digest = r
            .header(CONTENT_SHA256_HEADER)
            .ok_or(Failure::Protocol)?
            .to_owned();
        let bytes = self.body(r, MAX_OBJECT_BYTES)?;
        ensure!(
            digest_valid(&digest) && sha256_hex(&bytes) == digest,
            Failure::Integrity
        );
        Ok(bytes)
    }
    fn append(&self, name: &str, bytes: &[u8]) -> Result<()> {
        ensure!(self.writable, Failure::ReadOnly);
        key(name)?;
        ensure!(bytes.len() <= MAX_OBJECT_BYTES, Failure::Protocol);
        let response = self.send(
            "PUT",
            &format!("/objects/{name}"),
            bytes,
            "application/octet-stream",
        )?;
        ensure!(matches!(response.status(), 200 | 201), Failure::Protocol);
        let v = self.json(response)?;
        ensure!(
            v["key"] == name
                && v["sha256"] == sha256_hex(bytes)
                && v["size_bytes"].as_u64() == Some(bytes.len() as u64)
                && v["created"].is_boolean(),
            Failure::Integrity
        );
        Ok(())
    }
    fn read_many(&self, keys: &[String]) -> Result<Vec<Object>> {
        if !self.use_packs(keys.len()) {
            return keys
                .iter()
                .map(|key| {
                    Ok(Object {
                        key: key.clone(),
                        bytes: self.read(key)?,
                    })
                })
                .collect();
        }
        for k in keys {
            key(k)?;
        }
        let body = serde_json::to_vec(&json!({"keys":keys})).map_err(|_| Failure::Protocol)?;
        let r = self.send("POST", "/replica-packs/read", &body, "application/json")?;
        let digest = r
            .header(CONTENT_SHA256_HEADER)
            .ok_or(Failure::Protocol)?
            .to_owned();
        let media = r
            .header("Content-Type")
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_owned();
        let bytes = self.body(r, MAX_PACK_BYTES)?;
        ensure!(sha256_hex(&bytes) == digest, Failure::Integrity);
        let value = match media.as_str() {
            "application/cbor" => codec::cbor_decode(&bytes)?,
            "application/json" => serde_json::from_slice(&bytes).map_err(|_| Failure::Protocol)?,
            _ => bail!(Failure::Protocol),
        };
        let objects = codec::unpack(value)?;
        ensure!(
            objects.iter().map(|o| &o.key).eq(keys.iter()),
            Failure::Protocol
        );
        Ok(objects)
    }
    fn append_many(&self, objects: &[Object]) -> Result<()> {
        ensure!(self.writable, Failure::ReadOnly);
        if !self.use_packs(objects.len()) {
            for o in objects {
                self.append(&o.key, &o.bytes)?;
            }
            return Ok(());
        }
        let bytes = codec::cbor_encode(&codec::pack_value(objects)?)?;
        let response = self.send("PUT", "/replica-packs", &bytes, "application/cbor")?;
        let v = self.json(response)?;
        let acknowledgements = v["objects"].as_array().ok_or(Failure::Protocol)?;
        ensure!(acknowledgements.len() == objects.len(), Failure::Protocol);
        for (ack, o) in acknowledgements.iter().zip(objects) {
            ensure!(
                ack["key"] == o.key
                    && ack["sha256"] == sha256_hex(&o.bytes)
                    && ack["size_bytes"].as_u64() == Some(o.bytes.len() as u64)
                    && ack["created"].is_boolean(),
                Failure::Integrity
            );
        }
        Ok(())
    }
}
