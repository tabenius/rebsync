//! `rbq-peer/1` over QUIC (`quic://HOST:PORT`).
//!
//! The TCP transport is token-protected but plaintext: anyone on the path
//! reads the token and every object. QUIC carries the same requests inside
//! TLS 1.3 to a server whose key the client has pinned:
//!
//! * **The server is a key, not a name.** `rbq peer serve` keeps a long-term
//!   [`Identity`] (a self-signed certificate and its private key, owner-only
//!   files) and prints its peer id: the hex SHA-256 of the certificate's
//!   public key. A connection string carries it as `&peer=...`; a server
//!   presenting any other key fails the TLS handshake. There is no CA and no
//!   hostname check: the pin is the trust decision.
//! * **The token still authorises.** TLS proves who the server is and hides
//!   the traffic; the shared token, now never on the wire in clear, decides
//!   which clients may read and create objects, exactly as on TCP.
//! * **One QUIC stream per request**, with the same length-prefixed frames as
//!   the stream transport, so a lost packet stalls one request, not the link.
//!   Requests are bounded the same way: [`super::MAX_REQUEST`] before the
//!   token is checked, an authentication deadline per connection, the
//!   declared size for a `put` body, and [`super::MAX_CONNECTIONS`].
//!
//! Over a mesh or a lossy relay, QUIC also brings what the datagram transport
//! lacks: retransmission, congestion control and connection migration.

use super::{
    AUTH_DEADLINE, Body, IO_TIMEOUT, Link, ListingPage, MAX_CONNECTIONS, MAX_CONTROL, MAX_LIST,
    MAX_OBJECT, MAX_REQUEST, PROTOCOL, PeerError, Request, RequestEnvelope, Response,
    ResponseEnvelope, STREAM_WINDOW, Scopes, Server, Service, Status, Target, error_response,
};
use anyhow::{Context, Result, bail, ensure};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};
use std::{
    fs,
    io::Write,
    net::{SocketAddr, ToSocketAddrs},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};

/// TLS needs a server name; the key pin makes its value irrelevant.
const SERVER_NAME: &str = "rbq";
/// Requests one connection may have in flight. A client sends one at a
/// time, and each request may hold a 64 MiB object in memory, so one stream
/// per connection keeps the server's worst case at the stream transport's:
/// [`MAX_CONNECTIONS`] objects.
const MAX_STREAMS: u32 = 1;
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const KEEP_ALIVE: Duration = Duration::from_secs(15);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const CERT_FILE: &str = "cert.der";
const KEY_FILE: &str = "key.pkcs8.der";

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn alpn() -> Vec<Vec<u8>> {
    vec![PROTOCOL.as_bytes().to_vec()]
}

/// The peer id of whoever presents this certificate: the lowercase hex
/// SHA-256 of its DER SubjectPublicKeyInfo. Reissuing a certificate for the
/// same key keeps the id.
pub fn peer_id_of_certificate(der: &[u8]) -> Result<String> {
    let certificate = CertificateDer::from(der);
    let parsed = webpki::EndEntityCert::try_from(&certificate)
        .map_err(|error| anyhow::anyhow!("unreadable certificate: {error}"))?;
    Ok(crate::wire::sha256_hex(
        parsed.subject_public_key_info().as_ref(),
    ))
}

/// A peer id is 64 hexadecimal characters.
pub fn validate_peer_id(id: &str) -> Result<()> {
    ensure!(
        id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()),
        "a peer id is 64 hexadecimal characters"
    );
    Ok(())
}

/// Where `rbq peer serve` keeps its QUIC identity unless told otherwise:
/// `quic-identity/` under rbq's state directory.
pub fn default_identity_dir(config: &crate::Config) -> Result<std::path::PathBuf> {
    Ok(crate::sync::state_dir(config)?.join("quic-identity"))
}

/// A server's long-term QUIC identity.
pub struct Identity {
    certificate: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
    peer: String,
}

impl Clone for Identity {
    fn clone(&self) -> Self {
        Self {
            certificate: self.certificate.clone(),
            key: self.key.clone_key(),
            peer: self.peer.clone(),
        }
    }
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the key.
        f.debug_struct("Identity")
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

impl Identity {
    /// A fresh identity (ECDSA P-256), not stored anywhere.
    pub fn generate() -> Result<Self> {
        let generated = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_owned()])
            .context("generate a QUIC identity")?;
        Self::from_der(
            generated.cert.der().to_vec(),
            generated.signing_key.serialize_der(),
        )
    }

    /// Restore from a DER certificate and a PKCS#8 DER key; the pair is
    /// checked by building a TLS configuration from it.
    pub fn from_der(certificate: Vec<u8>, pkcs8_key: Vec<u8>) -> Result<Self> {
        let identity = Self {
            peer: peer_id_of_certificate(&certificate)?,
            certificate: CertificateDer::from(certificate),
            key: PrivatePkcs8KeyDer::from(pkcs8_key),
        };
        tls_server(&identity).context("certificate and key do not match")?;
        Ok(identity)
    }

    /// Load the identity kept in `dir`, creating it on first use. The
    /// directory is owner-only, the key file is refused if group- or
    /// world-readable, and an existing identity is never replaced.
    pub fn load_or_create(dir: &Path) -> Result<Self> {
        let (cert_path, key_path) = (dir.join(CERT_FILE), dir.join(KEY_FILE));
        if cert_path.exists() || key_path.exists() {
            let key_file = fs::File::open(&key_path)
                .with_context(|| format!("open QUIC key {}", key_path.display()))?;
            crate::wire::ensure_private_file(&key_path, &key_file.metadata()?)?;
            let key = crate::wire::read_bounded(key_file, 16 * 1024)?
                .context("QUIC key file is too large")?;
            let certificate = crate::wire::read_bounded(fs::File::open(&cert_path)?, 64 * 1024)?
                .context("QUIC certificate file is too large")?;
            return Self::from_der(certificate, key);
        }
        fs::create_dir_all(dir)
            .with_context(|| format!("create QUIC identity directory {}", dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        let identity = Self::generate()?;
        write_new(&key_path, identity.private_key_der(), true)?;
        write_new(&cert_path, identity.certificate_der(), false)?;
        Ok(identity)
    }

    pub fn peer_id(&self) -> &str {
        &self.peer
    }

    pub fn certificate_der(&self) -> &[u8] {
        &self.certificate
    }

    /// The private key. Store it owner-only.
    pub fn private_key_der(&self) -> &[u8] {
        self.key.secret_pkcs8_der()
    }

    fn key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(self.key.clone_key())
    }

    /// The certificate as PEM, for TLS servers that take PEM (HTTPS).
    pub fn certificate_pem(&self) -> String {
        pem("CERTIFICATE", &self.certificate)
    }

    /// The private key as PKCS#8 PEM. Keep it owner-only.
    pub fn private_key_pem(&self) -> String {
        pem("PRIVATE KEY", self.key.secret_pkcs8_der())
    }

    /// Sign `message` with this identity's key. Returns the TLS 1.3
    /// signature scheme's name and the signature; [`verify_signature`]
    /// checks it against the certificate.
    pub fn sign(&self, message: &[u8]) -> Result<(String, Vec<u8>)> {
        let key = rustls::crypto::ring::sign::any_supported_type(&self.key())
            .map_err(|error| anyhow::anyhow!("unusable identity key: {error}"))?;
        let schemes = provider()
            .signature_verification_algorithms
            .supported_schemes();
        let signer = key
            .choose_scheme(&schemes)
            .context("identity key supports no TLS 1.3 signature scheme")?;
        let signature = signer
            .sign(message)
            .map_err(|error| anyhow::anyhow!("sign: {error}"))?;
        Ok((format!("{:?}", signer.scheme()), signature))
    }
}

fn pem(label: &str, der: &[u8]) -> String {
    use base64::Engine;
    let body = base64::engine::general_purpose::STANDARD.encode(der);
    let mut text = format!("-----BEGIN {label}-----\n");
    for line in body.as_bytes().chunks(64) {
        text.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        text.push('\n');
    }
    text.push_str(&format!("-----END {label}-----\n"));
    text
}

/// A TLS 1.3 client configuration that accepts exactly the server key whose
/// peer id is `pin`, with no CA and no hostname check: the pin is the trust
/// decision. Used for QUIC and for HTTPS to Rebeqah.
pub fn pinned_tls_client(pin: &str) -> Result<rustls::ClientConfig> {
    validate_peer_id(pin)?;
    Ok(rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedServer {
            expected: pin.to_ascii_lowercase(),
            seen: Mutex::new(None),
            algorithms: provider().signature_verification_algorithms,
        }))
        .with_no_client_auth())
}

/// Check that `signature` over `message` was made with the key in
/// `certificate_der`, using the named TLS 1.3 signature scheme.
pub fn verify_signature(
    certificate_der: &[u8],
    scheme: &str,
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    let algorithms = provider().signature_verification_algorithms;
    let (_, candidates) = algorithms
        .mapping
        .iter()
        .find(|(known, _)| format!("{known:?}") == scheme)
        .with_context(|| format!("unsupported signature scheme {scheme:?}"))?;
    let certificate = CertificateDer::from(certificate_der);
    let parsed = webpki::EndEntityCert::try_from(&certificate)
        .map_err(|error| anyhow::anyhow!("unreadable certificate: {error}"))?;
    ensure!(
        candidates.iter().any(|algorithm| parsed
            .verify_signature(*algorithm, message, signature)
            .is_ok()),
        "signature does not verify"
    );
    Ok(())
}

/// Create a file that must not exist yet; private files are 0600 from the
/// first byte rather than restricted after writing.
fn write_new(path: &Path, bytes: &[u8], private: bool) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if private { 0o600 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut file = options
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn transport_config() -> Arc<quinn::TransportConfig> {
    let mut config = quinn::TransportConfig::default();
    config
        .max_concurrent_bidi_streams(quinn::VarInt::from_u32(MAX_STREAMS))
        .max_concurrent_uni_streams(quinn::VarInt::from_u32(0))
        .keep_alive_interval(Some(KEEP_ALIVE))
        .max_idle_timeout(Some(
            quinn::IdleTimeout::try_from(IDLE_TIMEOUT).expect("60 s fits a QUIC idle timeout"),
        ));
    Arc::new(config)
}

fn tls_server(identity: &Identity) -> Result<rustls::ServerConfig> {
    let mut tls = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(Arc::new(ClientKeys {
            algorithms: provider().signature_verification_algorithms,
        }))
        .with_single_cert(vec![identity.certificate.clone()], identity.key())?;
    tls.alpn_protocols = alpn();
    Ok(tls)
}

/// Asks clients for a certificate without requiring one. Any self-signed key
/// is accepted at the TLS layer, and its handshake signature is checked, so
/// the key a client presents is proven; whether that key is *trusted* is
/// decided per request against the server's signed pairings. Clients without
/// a key fall back to the token.
#[derive(Debug)]
struct ClientKeys {
    algorithms: WebPkiSupportedAlgorithms,
}

impl ClientCertVerifier for ClientKeys {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        peer_id_of_certificate(end_entity).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// The peer id proven by the far side's certificate, if it presented one.
fn proven_peer(conn: &quinn::Connection) -> Option<String> {
    let certificates = conn
        .peer_identity()?
        .downcast::<Vec<CertificateDer<'static>>>()
        .ok()?;
    peer_id_of_certificate(certificates.first()?).ok()
}

/// Accepts exactly the pinned server key, and checks the handshake signature,
/// which proves the server holds that key.
#[derive(Debug)]
struct PinnedServer {
    expected: String,
    seen: Mutex<Option<String>>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedServer {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let presented = peer_id_of_certificate(end_entity).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        if let Ok(mut seen) = self.seen.lock() {
            *seen = Some(presented.clone());
        }
        if presented == self.expected {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

// ---------------------------------------------------------------------------
// Framing over QUIC streams (the same frames as the stream transport)
// ---------------------------------------------------------------------------

async fn read_frame(recv: &mut quinn::RecvStream, max: usize) -> Result<Option<Vec<u8>>> {
    let mut header = [0_u8; 4];
    match recv.read_exact(&mut header).await {
        Ok(()) => {}
        Err(quinn::ReadExactError::FinishedEarly(0)) => return Ok(None),
        Err(quinn::ReadExactError::FinishedEarly(_)) => bail!("truncated frame header"),
        Err(error) => return Err(error.into()),
    }
    let length = u32::from_be_bytes(header) as usize;
    ensure!(
        length <= max,
        "frame of {length} bytes exceeds the {max} byte limit"
    );
    let mut body = vec![0_u8; length];
    recv.read_exact(&mut body)
        .await
        .context("truncated frame")?;
    Ok(Some(body))
}

async fn write_frame(send: &mut quinn::SendStream, bytes: &[u8], max: usize) -> Result<()> {
    ensure!(
        bytes.len() <= max && bytes.len() <= u32::MAX as usize,
        "frame of {} bytes exceeds the {max} byte limit",
        bytes.len()
    );
    send.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
    send.write_all(bytes).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

/// A client link. It owns a small runtime so the synchronous [`Link`] API
/// (used by push and pull) can drive QUIC.
pub struct QuicLink {
    runtime: tokio::runtime::Runtime,
    endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    token: String,
    description: String,
}

impl QuicLink {
    pub fn connect(host: &str, port: u16, peer: &str, token: String) -> Result<Self> {
        Self::connect_as(host, port, peer, token, None)
    }

    /// Connect presenting `identity`'s key. A server that has paired with
    /// that key serves it without a token (`token` may then be empty).
    pub fn connect_as(
        host: &str,
        port: u16,
        peer: &str,
        token: String,
        identity: Option<&Identity>,
    ) -> Result<Self> {
        validate_peer_id(peer)?;
        let addresses: Vec<SocketAddr> = (host, port)
            .to_socket_addrs()
            .with_context(|| format!("resolve {host}:{port}"))?
            .collect();
        ensure!(!addresses.is_empty(), "no address for {host}:{port}");
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("rbq-quic")
            .enable_all()
            .build()
            .context("start the QUIC runtime")?;
        let verifier = Arc::new(PinnedServer {
            expected: peer.to_ascii_lowercase(),
            seen: Mutex::new(None),
            algorithms: provider().signature_verification_algorithms,
        });
        let builder = rustls::ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(verifier.clone());
        let mut tls = match identity {
            Some(identity) => {
                builder.with_client_auth_cert(vec![identity.certificate.clone()], identity.key())?
            }
            None => builder.with_no_client_auth(),
        };
        tls.alpn_protocols = alpn();
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)?;
        let mut config = quinn::ClientConfig::new(Arc::new(crypto));
        config.transport_config(transport_config());

        let (endpoint, conn) = runtime
            .block_on(async {
                let mut last = None;
                for address in addresses {
                    let local: SocketAddr = if address.is_ipv6() {
                        "[::]:0".parse().expect("valid address")
                    } else {
                        "0.0.0.0:0".parse().expect("valid address")
                    };
                    let endpoint = quinn::Endpoint::client(local).context("open a UDP socket")?;
                    let attempt = async {
                        endpoint
                            .connect_with(config.clone(), address, SERVER_NAME)?
                            .await
                            .map_err(anyhow::Error::from)
                    };
                    match tokio::time::timeout(CONNECT_TIMEOUT, attempt).await {
                        Ok(Ok(conn)) => return Ok((endpoint, conn)),
                        Ok(Err(error)) => last = Some(error),
                        Err(_) => {
                            last = Some(anyhow::anyhow!(
                                "no QUIC handshake within {CONNECT_TIMEOUT:?}"
                            ))
                        }
                    }
                }
                Err(last.unwrap_or_else(|| anyhow::anyhow!("cannot connect")))
            })
            .map_err(|error| {
                // Say why the handshake failed when it was the pin.
                match verifier.seen.lock().ok().and_then(|seen| seen.clone()) {
                    Some(seen) if seen != verifier.expected => anyhow::anyhow!(
                        "quic://{host}:{port} presented peer {seen}, not the pinned {}; refusing",
                        verifier.expected
                    ),
                    _ => error.context(format!("connect quic://{host}:{port}")),
                }
            })?;
        Ok(Self {
            runtime,
            endpoint,
            conn,
            token,
            description: Target::Quic {
                host: host.into(),
                port,
                peer: None,
            }
            .describe(),
        })
    }

    fn exchange(
        &mut self,
        request: Request,
        body: Option<&[u8]>,
    ) -> Result<(Response, Option<Vec<u8>>)> {
        let envelope = serde_json::to_vec(&RequestEnvelope {
            schema: PROTOCOL.into(),
            token: self.token.clone(),
            request,
        })?;
        let conn = self.conn.clone();
        self.runtime.block_on(async move {
            tokio::time::timeout(IO_TIMEOUT, async {
                let (mut send, mut recv) = conn.open_bi().await?;
                write_frame(&mut send, &envelope, MAX_REQUEST).await?;
                if let Some(body) = body {
                    write_frame(&mut send, body, MAX_OBJECT as usize).await?;
                }
                send.finish()?;
                let frame = read_frame(&mut recv, MAX_CONTROL)
                    .await?
                    .context("peer closed the stream without a response")?;
                let envelope: ResponseEnvelope =
                    serde_json::from_slice(&frame).context("malformed response frame")?;
                ensure!(
                    envelope.schema == PROTOCOL,
                    "peer speaks {:?}, not {PROTOCOL}",
                    envelope.schema
                );
                match envelope.response {
                    Response::Object { size, total } => {
                        ensure!(size <= MAX_OBJECT, "peer announced an oversized object");
                        let body = read_frame(&mut recv, size as usize)
                            .await?
                            .context("peer closed before sending the object body")?;
                        ensure!(body.len() as u64 == size, "object body length mismatch");
                        Ok((Response::Object { size, total }, Some(body)))
                    }
                    Response::Error { code, message } => Err(PeerError { code, message }.into()),
                    other => Ok((other, None)),
                }
            })
            .await
            .map_err(|_| anyhow::anyhow!("peer did not answer within {IO_TIMEOUT:?}"))?
        })
    }
}

impl QuicLink {
    /// Redeem a one-time pairing secret with this device's `card`; returns
    /// the server's card. The link must have been opened with
    /// [`QuicLink::connect_as`] for the same identity.
    pub fn pair(&mut self, secret: &str, card: serde_json::Value) -> Result<serde_json::Value> {
        match self
            .exchange(
                Request::Pair {
                    secret: secret.to_owned(),
                    card,
                },
                None,
            )?
            .0
        {
            Response::Paired { card } => Ok(card),
            _ => bail!("peer returned an unexpected pairing reply"),
        }
    }
}

impl Drop for QuicLink {
    fn drop(&mut self) {
        self.conn.close(quinn::VarInt::from_u32(0), b"done");
        // Let the close frame leave before the runtime goes away.
        let endpoint = self.endpoint.clone();
        self.runtime.block_on(async move {
            let _ = tokio::time::timeout(Duration::from_secs(1), endpoint.wait_idle()).await;
        });
    }
}

impl Link for QuicLink {
    fn describe(&self) -> String {
        self.description.clone()
    }

    fn list_limit(&self, requested: usize) -> usize {
        requested.clamp(1, MAX_LIST)
    }

    fn status(&mut self) -> Result<Status> {
        match self.exchange(Request::Status, None)?.0 {
            Response::Status(status) => Ok(status),
            _ => bail!("peer returned an unexpected status reply"),
        }
    }

    fn list(&mut self, prefix: &str, after: &str, limit: usize) -> Result<ListingPage> {
        match self
            .exchange(
                Request::List {
                    prefix: prefix.into(),
                    after: after.into(),
                    limit,
                },
                None,
            )?
            .0
        {
            Response::Listing {
                items,
                truncated,
                next,
            } => Ok(ListingPage {
                items,
                truncated,
                next,
            }),
            _ => bail!("peer returned an unexpected listing reply"),
        }
    }

    fn get(&mut self, key: &str) -> Result<Vec<u8>> {
        match self.exchange(Request::Get { key: key.into() }, None)? {
            (Response::Object { .. }, Some(body)) => Ok(body),
            _ => bail!("peer returned no object body"),
        }
    }

    fn get_range(&mut self, key: &str, offset: u64, length: u64) -> Result<(Vec<u8>, u64)> {
        let reply = self.exchange(
            Request::GetRange {
                key: key.into(),
                offset,
                length,
            },
            None,
        )?;
        super::range_reply(reply, offset)
    }

    fn call(&mut self, request: Request, body: Option<&[u8]>) -> Result<Response> {
        Ok(self.exchange(request, body)?.0)
    }

    fn put(&mut self, key: &str, bytes: &[u8]) -> Result<bool> {
        match self
            .exchange(
                Request::Put {
                    key: key.into(),
                    size: bytes.len() as u64,
                },
                Some(bytes),
            )?
            .0
        {
            Response::Stored { created, size } => {
                ensure!(size == bytes.len() as u64, "peer stored a different size");
                Ok(created)
            }
            _ => bail!("peer returned an unexpected put reply"),
        }
    }
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

impl Server {
    /// Serve `service` on `quic://host:port` as `identity`. The returned
    /// target carries the peer id clients must pin.
    pub fn bind_quic(host: &str, port: u16, service: Service, identity: &Identity) -> Result<Self> {
        let address = (host, port)
            .to_socket_addrs()
            .with_context(|| format!("resolve {host}:{port}"))?
            .next()
            .with_context(|| format!("no address for {host}:{port}"))?;
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls_server(identity)?)?;
        let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        config.transport_config(transport_config());
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("rbq-quic-serve")
            .enable_all()
            .build()
            .context("start the QUIC runtime")?;
        let endpoint = {
            let _entered = runtime.enter();
            quinn::Endpoint::server(config, address)
                .with_context(|| format!("listen quic://{host}:{port}"))?
        };
        let bound = endpoint.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let join = {
            let stop = stop.clone();
            thread::spawn(move || {
                // Storage may own a runtime of its own (object_store), and a
                // runtime must never be dropped inside async code. Keep the
                // last reference here, on a plain thread, until the QUIC
                // runtime and every task holding a clone are gone.
                let keep = service.clone();
                runtime.block_on(serve(endpoint, service, stop));
                drop(runtime);
                drop(keep);
            })
        };
        Ok(Self {
            stop,
            joins: vec![join],
            cleanup: Vec::new(),
            target: Target::Quic {
                host: bound.ip().to_string(),
                port: bound.port(),
                peer: Some(identity.peer_id().to_owned()),
            },
        })
    }
}

async fn serve(endpoint: quinn::Endpoint, service: Service, stop: Arc<AtomicBool>) {
    let active = Arc::new(AtomicUsize::new(0));
    let mut ticker = tokio::time::interval(Duration::from_millis(100));
    loop {
        tokio::select! {
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break };
                let peer = incoming.remote_address().ip().to_string();
                if !service.admit(&peer) {
                    incoming.refuse();
                    continue;
                }
                if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                    active.fetch_sub(1, Ordering::SeqCst);
                    incoming.refuse();
                    continue;
                }
                let (service, active) = (service.clone(), active.clone());
                tokio::spawn(async move {
                    if let Ok(Ok(conn)) = tokio::time::timeout(AUTH_DEADLINE, incoming).await {
                        serve_connection(conn, service, Arc::from(peer.as_str())).await;
                    }
                    active.fetch_sub(1, Ordering::SeqCst);
                });
            }
            _ = ticker.tick() => {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
            }
        }
    }
    endpoint.close(quinn::VarInt::from_u32(0), b"server stopping");
    let _ = tokio::time::timeout(Duration::from_secs(1), endpoint.wait_idle()).await;
}

/// Serve one connection's requests. A connection must authenticate within
/// [`AUTH_DEADLINE`] of the handshake, and one bad token ends it.
async fn serve_connection(conn: quinn::Connection, service: Service, peer: Arc<str>) {
    let authenticated = Arc::new(AtomicBool::new(false));
    let key: Option<Arc<str>> = proven_peer(&conn).map(Arc::from);
    {
        let (conn, authenticated) = (conn.clone(), authenticated.clone());
        tokio::spawn(async move {
            tokio::time::sleep(AUTH_DEADLINE).await;
            if !authenticated.load(Ordering::SeqCst) {
                conn.close(quinn::VarInt::from_u32(1), b"no authenticated request");
            }
        });
    }
    while let Ok((send, recv)) = conn.accept_bi().await {
        let (conn, service, authenticated, peer, key) = (
            conn.clone(),
            service.clone(),
            authenticated.clone(),
            peer.clone(),
            key.clone(),
        );
        tokio::spawn(async move {
            match serve_stream(send, recv, service, &authenticated, &peer, key.as_deref()).await {
                Ok(true) => {}
                Ok(false) => conn.close(quinn::VarInt::from_u32(2), b"not authorised"),
                Err(_) => {}
            }
        });
    }
}

/// One request. `Ok(false)` means the caller is not authorised (wrong token
/// and no trusted key) and the connection should end. `key` is the peer id
/// the client's certificate proved, if it presented one.
async fn serve_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    service: Service,
    authenticated: &AtomicBool,
    peer: &str,
    key: Option<&str>,
) -> Result<bool> {
    let deadline = if authenticated.load(Ordering::SeqCst) {
        IO_TIMEOUT
    } else {
        AUTH_DEADLINE
    };
    let Some(frame) = tokio::time::timeout(deadline, read_frame(&mut recv, MAX_REQUEST))
        .await
        .context("request deadline passed")??
    else {
        return Ok(true);
    };
    let envelope: RequestEnvelope = match serde_json::from_slice(&frame) {
        Ok(envelope) => envelope,
        Err(error) => {
            respond(
                &mut send,
                error_response(400, format!("malformed request: {error}")),
                None,
            )
            .await?;
            return Ok(true);
        }
    };
    if envelope.schema != PROTOCOL {
        respond(
            &mut send,
            error_response(400, format!("expected schema {PROTOCOL}")),
            None,
        )
        .await?;
        return Ok(true);
    }
    if let Request::Pair { secret, card } = &envelope.request {
        // First contact: no token or pairing yet. The secret is single-use
        // and 256-bit; a wrong one ends the connection and counts towards the
        // observer's throttle like a wrong token.
        let outcome = match key {
            Some(key) => service.redeem(secret, key, card),
            None => Err(anyhow::anyhow!("pairing needs this device's key")),
        };
        let (response, paired) = match outcome {
            Ok(card) => (Response::Paired { card }, true),
            Err(error) => (
                error_response(401, format!("pairing refused: {error:#}")),
                false,
            ),
        };
        let sent = respond(&mut send, response, None).await.unwrap_or(0);
        service.observe(
            peer,
            "quic",
            Some(&envelope.request),
            paired,
            !paired,
            frame.len() as u64,
            sent,
        );
        if paired {
            authenticated.store(true, Ordering::SeqCst);
        }
        return Ok(paired);
    }
    let scopes = if service.authorize(&envelope.token) {
        Some(Scopes::ALL)
    } else {
        key.and_then(|key| service.trusted(key))
    };
    let Some(scopes) = scopes else {
        let message = if key.is_some() {
            "invalid token, and this device's key is not paired"
        } else {
            "invalid token"
        };
        let sent = respond(&mut send, error_response(401, message), None)
            .await
            .unwrap_or(0);
        service.observe(
            peer,
            "quic",
            Some(&envelope.request),
            false,
            true,
            frame.len() as u64,
            sent,
        );
        return Ok(false);
    };
    authenticated.store(true, Ordering::SeqCst);
    if !scopes.allows(&envelope.request) {
        let sent = respond(
            &mut send,
            error_response(403, "this pairing does not allow that request"),
            None,
        )
        .await?;
        service.observe(
            peer,
            "quic",
            Some(&envelope.request),
            true,
            false,
            frame.len() as u64,
            sent,
        );
        return Ok(true);
    }
    let body = match super::body_length(&envelope.request) {
        Some(size) => {
            if size > super::body_limit(&envelope.request) {
                respond(&mut send, error_response(413, "body too large"), None).await?;
                return Ok(true);
            }
            match tokio::time::timeout(IO_TIMEOUT, read_frame(&mut recv, size as usize)).await {
                Ok(Ok(Some(body))) => Some(body),
                _ => {
                    respond(
                        &mut send,
                        error_response(400, "missing or oversized body"),
                        None,
                    )
                    .await?;
                    return Ok(true);
                }
            }
        }
        None => None,
    };
    let received = (frame.len() + body.as_ref().map_or(0, Vec::len)) as u64;
    let request = envelope.request;
    // Storage is blocking I/O; keep it off the runtime's workers.
    let (request, response, out, service) = tokio::task::spawn_blocking(move || {
        let (response, out) = service.handle(&request, body.as_deref());
        (request, response, out, service)
    })
    .await?;
    let sent = match out {
        Some(body) => respond_body(&mut send, response, body, &service).await?,
        None => respond(&mut send, response, None).await?,
    };
    service.observe(peer, "quic", Some(&request), true, false, received, sent);
    Ok(true)
}

/// Send a response with an object body read from storage one window at a
/// time (off the runtime's workers), so serving a 64 MiB object holds about
/// [`STREAM_WINDOW`] in memory. Each window must be written within
/// [`IO_TIMEOUT`]; a slow but live peer is fine, a stalled one is dropped.
async fn respond_body(
    send: &mut quinn::SendStream,
    response: Response,
    body: Body,
    service: &Service,
) -> Result<u64> {
    let envelope = serde_json::to_vec(&ResponseEnvelope {
        schema: PROTOCOL.into(),
        response,
    })?;
    let length = body.len();
    ensure!(length <= MAX_OBJECT, "object body exceeds the limit");
    tokio::time::timeout(IO_TIMEOUT, async {
        write_frame(send, &envelope, MAX_CONTROL).await?;
        send.write_all(&(length as u32).to_be_bytes()).await?;
        Ok::<(), anyhow::Error>(())
    })
    .await
    .context("peer did not read the reply in time")??;
    match body {
        Body::Bytes(bytes) => {
            tokio::time::timeout(IO_TIMEOUT, send.write_all(&bytes))
                .await
                .context("peer did not read the reply in time")??;
        }
        Body::Stored {
            key,
            offset,
            length,
        } => {
            let end = offset + length;
            let mut at = offset;
            while at < end {
                let next = (at + STREAM_WINDOW).min(end);
                let (service, window_key) = (service.clone(), key.clone());
                let window = tokio::task::spawn_blocking(move || {
                    service.storage().get_range(&window_key, at..next)
                })
                .await??;
                ensure!(
                    window.len() as u64 == next - at,
                    "object changed size while it was read"
                );
                tokio::time::timeout(IO_TIMEOUT, send.write_all(&window))
                    .await
                    .context("peer did not read the reply in time")??;
                at = next;
            }
        }
    }
    send.finish()?;
    let _ = tokio::time::timeout(IO_TIMEOUT, send.stopped()).await;
    Ok(4 + envelope.len() as u64 + 4 + length)
}

/// Send a response; returns the bytes written, frame headers included.
async fn respond(
    send: &mut quinn::SendStream,
    response: Response,
    body: Option<Vec<u8>>,
) -> Result<u64> {
    let envelope = serde_json::to_vec(&ResponseEnvelope {
        schema: PROTOCOL.into(),
        response,
    })?;
    tokio::time::timeout(IO_TIMEOUT, async {
        write_frame(send, &envelope, MAX_CONTROL).await?;
        let mut sent = 4 + envelope.len() as u64;
        if let Some(body) = body {
            write_frame(send, &body, MAX_OBJECT as usize).await?;
            sent += 4 + body.len() as u64;
        }
        send.finish()?;
        // Wait until the peer has the whole reply (or gave up), so dropping
        // the stream cannot cut it short.
        let _ = send.stopped().await;
        Ok::<u64, anyhow::Error>(sent)
    })
    .await
    .context("peer did not read the reply in time")?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token() -> String {
        "quicToken42".into()
    }

    fn server(root: &Path) -> (Server, String) {
        let storage = crate::FsObjectStorage::open(root.join("store")).unwrap();
        let service = Service::new(Arc::new(storage), token(), Arc::new(AtomicBool::new(false)));
        let identity = Identity::generate().unwrap();
        let server = Server::bind_quic("127.0.0.1", 0, service, &identity).unwrap();
        (server, identity.peer_id().to_owned())
    }

    fn port(server: &Server) -> u16 {
        match &server.target {
            Target::Quic { port, .. } => *port,
            _ => unreachable!(),
        }
    }

    #[test]
    fn identities_persist_owner_only_and_ids_are_key_hashes() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("quic");
        let first = Identity::load_or_create(&dir).unwrap();
        let again = Identity::load_or_create(&dir).unwrap();
        assert_eq!(first.peer_id(), again.peer_id());
        validate_peer_id(first.peer_id()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.join(KEY_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0, "key file must be owner-only");
            // A readable key is refused rather than used.
            fs::set_permissions(dir.join(KEY_FILE), fs::Permissions::from_mode(0o644)).unwrap();
            assert!(Identity::load_or_create(&dir).is_err());
        }
        // The id is the key's: a reissued certificate keeps it.
        let key = rcgen::KeyPair::try_from(first.private_key_der()).unwrap();
        let reissued = rcgen::CertificateParams::new(vec!["elsewhere".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        assert_eq!(
            peer_id_of_certificate(reissued.der()).unwrap(),
            first.peer_id()
        );
        assert!(!format!("{first:?}").contains("key:"));
        assert!(validate_peer_id("abc").is_err());
    }

    #[test]
    fn status_put_get_and_list_over_quic() {
        let root = tempfile::tempdir().unwrap();
        let (server, peer) = server(root.path());
        let mut link = QuicLink::connect("127.0.0.1", port(&server), &peer, token()).unwrap();
        assert_eq!(link.status().unwrap().protocol, PROTOCOL);
        let digest = crate::wire::sha256_hex(b"hello");
        let key = format!("mneme/v1/chunks/sha256/{}/{digest}", &digest[..2]);
        assert!(link.put(&key, b"hello").unwrap());
        assert!(!link.put(&key, b"hello").unwrap(), "create-if-absent");
        assert_eq!(link.get(&key).unwrap(), b"hello");
        let page = link.list("mneme/", "", 10).unwrap();
        assert_eq!(page.items.len(), 1);
        assert!(
            link.put(&key.replace(&digest, &"0".repeat(64)), b"hello")
                .is_err()
        );
        drop(link);
        assert!(server.shutdown(), "the QUIC server thread must not panic");
    }

    #[test]
    fn a_server_with_another_key_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let (server, _) = server(root.path());
        let impostor = Identity::generate().unwrap();
        let error = QuicLink::connect("127.0.0.1", port(&server), impostor.peer_id(), token())
            .err()
            .expect("a wrong pin must fail the handshake");
        assert!(format!("{error:#}").contains("not the pinned"), "{error:#}");
        assert!(server.shutdown(), "the QUIC server thread must not panic");
    }

    #[test]
    fn a_wrong_token_is_refused_and_ends_the_connection() {
        let root = tempfile::tempdir().unwrap();
        let (server, peer) = server(root.path());
        let mut link =
            QuicLink::connect("127.0.0.1", port(&server), &peer, "wrong".into()).unwrap();
        let error = link.status().expect_err("bad token");
        assert!(format!("{error:#}").contains("401"), "{error:#}");
        assert!(
            link.status().is_err(),
            "the connection is closed after a bad token"
        );
        drop(link);
        assert!(server.shutdown(), "the QUIC server thread must not panic");
    }

    #[test]
    fn an_idle_unauthenticated_connection_is_closed_at_the_deadline() {
        let root = tempfile::tempdir().unwrap();
        let (server, peer) = server(root.path());
        let link = QuicLink::connect("127.0.0.1", port(&server), &peer, token()).unwrap();
        let conn = link.conn.clone();
        let closed = link.runtime.block_on(async {
            tokio::time::timeout(AUTH_DEADLINE + Duration::from_secs(3), conn.closed()).await
        });
        assert!(
            closed.is_ok(),
            "the server must close a connection that never authenticates"
        );
        drop(link);
        assert!(server.shutdown(), "the QUIC server thread must not panic");
    }

    #[test]
    fn the_selftest_path_pushes_and_pulls_over_quic() {
        let check = super::super::run_check(
            "quic",
            Target::Quic {
                host: "127.0.0.1".into(),
                port: 0,
                peer: None,
            },
        );
        assert!(check.ok, "{:?}", check.error);
        assert!(check.verified > 0);
    }

    /// peer, transport, request, authorized, rejected, bytes in, bytes out
    type Seen = (String, &'static str, String, bool, bool, u64, u64);

    /// Records what the server reports and turns away listed peers.
    #[derive(Default)]
    struct Recorder {
        seen: Mutex<Vec<Seen>>,
        banned: Mutex<Vec<String>>,
    }

    impl super::super::Observer for Recorder {
        fn request(&self, r: &super::super::RequestRecord<'_>) {
            self.seen.lock().unwrap().push((
                r.peer.to_owned(),
                r.transport,
                r.request.clone(),
                r.authorized,
                r.rejected,
                r.bytes_in,
                r.bytes_out,
            ));
        }

        fn admit(&self, peer: &str) -> bool {
            !self
                .banned
                .lock()
                .unwrap()
                .iter()
                .any(|banned| banned == peer)
        }
    }

    #[test]
    fn requests_are_reported_and_turned_away_peers_cannot_connect() {
        let root = tempfile::tempdir().unwrap();
        let storage = crate::FsObjectStorage::open(root.path().join("store")).unwrap();
        let recorder = Arc::new(Recorder::default());
        let service = Service::new(Arc::new(storage), token(), Arc::new(AtomicBool::new(false)))
            .with_observer(recorder.clone());
        let identity = Identity::generate().unwrap();
        let server = Server::bind_quic("127.0.0.1", 0, service, &identity).unwrap();
        let port = port(&server);

        let mut link = QuicLink::connect("127.0.0.1", port, identity.peer_id(), token()).unwrap();
        let digest = crate::wire::sha256_hex(b"hello");
        let key = format!("mneme/v1/chunks/sha256/{}/{digest}", &digest[..2]);
        link.put(&key, b"hello").unwrap();
        link.get(&key).unwrap();
        drop(link);
        let mut bad =
            QuicLink::connect("127.0.0.1", port, identity.peer_id(), "wrong".into()).unwrap();
        assert!(bad.status().is_err());
        drop(bad);

        let seen = recorder.seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 3, "{seen:?}");
        let (peer, transport, request, authorized, rejected, bytes_in, _) = &seen[0];
        assert_eq!((peer.as_str(), *transport), ("127.0.0.1", "quic"));
        assert!(request.starts_with("put mneme/") && *authorized && !rejected);
        assert!(*bytes_in > 5, "the body is counted");
        assert!(seen[1].2.starts_with("get ") && seen[1].6 > 5, "{seen:?}");
        assert!(
            seen[2].4 && !seen[2].3,
            "a wrong token is recorded as rejected"
        );
        assert!(
            seen.iter().all(|r| !r.2.contains("quicToken42")),
            "never the token"
        );

        // A peer the observer turns away cannot even complete a handshake.
        recorder.banned.lock().unwrap().push("127.0.0.1".into());
        assert!(QuicLink::connect("127.0.0.1", port, identity.peer_id(), token()).is_err());
        assert!(server.shutdown(), "the QUIC server thread must not panic");
    }

    #[test]
    fn paired_keys_need_no_token_and_are_held_to_their_scopes() {
        use super::super::pairing::{Role, TrustStore, card};
        let root = tempfile::tempdir().unwrap();
        let storage = crate::FsObjectStorage::open(root.path().join("store")).unwrap();
        let server_identity = Arc::new(Identity::generate().unwrap());
        let trust = Arc::new(
            TrustStore::open(&root.path().join("paired"), server_identity.clone()).unwrap(),
        );
        let reader = Identity::generate().unwrap();
        let writer = Identity::generate().unwrap();
        let stranger = Identity::generate().unwrap();
        let read_only = Scopes {
            read: true,
            write: false,
        };
        trust
            .add(
                &card(&reader, None, vec![]).unwrap(),
                Role::Client,
                Some(read_only),
                None,
                None,
                None,
            )
            .unwrap();
        trust
            .add(
                &card(&writer, None, vec![]).unwrap(),
                Role::Client,
                None,
                None,
                None,
                None,
            )
            .unwrap();
        // No token at all: only paired keys get in.
        let service = Service::without_token(Arc::new(storage), Arc::new(AtomicBool::new(false)))
            .with_trust(trust.clone());
        let server = Server::bind_quic("127.0.0.1", 0, service, &server_identity).unwrap();
        let (port, pin) = (port(&server), server_identity.peer_id().to_owned());
        let digest = crate::wire::sha256_hex(b"hello");
        let key = format!("mneme/v1/chunks/sha256/{}/{digest}", &digest[..2]);

        let mut write =
            QuicLink::connect_as("127.0.0.1", port, &pin, String::new(), Some(&writer)).unwrap();
        assert!(write.put(&key, b"hello").unwrap());
        let mut read =
            QuicLink::connect_as("127.0.0.1", port, &pin, String::new(), Some(&reader)).unwrap();
        assert_eq!(read.get(&key).unwrap(), b"hello");
        let error = read
            .put(&key.replace(&digest[..2], "zz"), b"x")
            .unwrap_err();
        assert!(format!("{error:#}").contains("403"), "{error:#}");
        assert!(
            read.status().is_ok(),
            "a refused write does not end the link"
        );

        // An unpaired key, and no key at all, are refused.
        let mut unknown =
            QuicLink::connect_as("127.0.0.1", port, &pin, String::new(), Some(&stranger)).unwrap();
        let error = unknown.status().unwrap_err();
        assert!(format!("{error:#}").contains("not paired"), "{error:#}");
        let mut anonymous = QuicLink::connect("127.0.0.1", port, &pin, String::new()).unwrap();
        assert!(anonymous.status().is_err());

        // Revoking the pairing takes effect on the next connection.
        trust.remove(writer.peer_id()).unwrap();
        let mut revoked =
            QuicLink::connect_as("127.0.0.1", port, &pin, String::new(), Some(&writer)).unwrap();
        assert!(revoked.status().is_err());
        drop((write, read, unknown, anonymous, revoked));
        assert!(server.shutdown(), "the QUIC server thread must not panic");
    }

    #[test]
    fn a_paired_server_is_reached_over_whichever_path_answers() {
        use super::super::pairing::{Role, TrustStore, card};
        let root = tempfile::tempdir().unwrap();
        let storage = crate::FsObjectStorage::open(root.path().join("store")).unwrap();
        let server_identity = Arc::new(Identity::generate().unwrap());
        let trust = Arc::new(
            TrustStore::open(&root.path().join("paired"), server_identity.clone()).unwrap(),
        );
        let laptop = Identity::generate().unwrap();
        trust
            .add(
                &card(&laptop, None, vec![]).unwrap(),
                Role::Client,
                None,
                None,
                None,
                None,
            )
            .unwrap();
        let service = Service::without_token(Arc::new(storage), Arc::new(AtomicBool::new(false)))
            .with_trust(trust);
        let server = Server::bind_quic("127.0.0.1", 0, service, &server_identity).unwrap();
        // An impostor answers QUIC on another port with a different key.
        let impostor_storage = crate::FsObjectStorage::open(root.path().join("impostor")).unwrap();
        let impostor = Server::bind_quic(
            "127.0.0.1",
            0,
            Service::new(
                Arc::new(impostor_storage),
                "impostorToken1".into(),
                Arc::new(AtomicBool::new(false)),
            ),
            &Identity::generate().unwrap(),
        )
        .unwrap();
        // A path that swallows packets: a bound UDP socket nobody reads.
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let pin = server_identity.peer_id().to_owned();
        let at = |port: u16| Target::Quic {
            host: "127.0.0.1".into(),
            port,
            peer: Some(pin.clone()),
        };
        let targets = vec![
            at(silent.local_addr().unwrap().port()),
            at(port(&impostor)),
            at(port(&server)),
        ];
        let started = std::time::Instant::now();
        let (peer, index) =
            super::super::TransportPeer::connect_paired_any(targets.clone(), None, &laptop)
                .unwrap();
        assert_eq!(index, 2, "only the server holding the pinned key counts");
        assert!(
            started.elapsed() < CONNECT_TIMEOUT,
            "a dead first path must not cost a whole connect timeout: {:?}",
            started.elapsed()
        );
        drop(peer);
        // With no live path every attempt's failure is reported.
        let error = super::super::connect_first(
            &targets[..2],
            super::super::PATH_STAGGER,
            Arc::new(move |target: &Target| super::super::connect_paired(target, None, &laptop)),
        )
        .err()
        .expect("no path answers");
        let message = format!("{error:#}");
        assert!(message.contains("no path answered"), "{message}");
        assert_eq!(message.matches("quic://127.0.0.1:").count(), 2, "{message}");
        drop(silent);
        assert!(impostor.shutdown() && server.shutdown());
    }

    #[test]
    fn a_one_time_secret_pairs_both_sides_exactly_once() {
        use super::super::pairing::{Role, TrustStore, card, join};
        let root = tempfile::tempdir().unwrap();
        let storage = crate::FsObjectStorage::open(root.path().join("store")).unwrap();
        let server_identity = Arc::new(Identity::generate().unwrap());
        let server_trust = Arc::new(
            TrustStore::open(&root.path().join("server-paired"), server_identity.clone()).unwrap(),
        );
        let service = Service::without_token(Arc::new(storage), Arc::new(AtomicBool::new(false)))
            .with_trust(server_trust.clone())
            .with_pairing(server_trust.clone());
        let server = Server::bind_quic("127.0.0.1", 0, service, &server_identity).unwrap();
        let target = Target::Quic {
            host: "127.0.0.1".into(),
            port: port(&server),
            peer: Some(server_identity.peer_id().to_owned()),
        };
        let laptop = TrustStore::open(
            &root.path().join("laptop-paired"),
            Arc::new(Identity::generate().unwrap()),
        )
        .unwrap();
        let read_write = Scopes::ALL;
        let secret = server_trust
            .invite(read_write, 600, Some("phone".into()))
            .unwrap();

        // A client trying to pair a key it did not present is refused, and
        // that does not burn the invitation.
        let impostor = Identity::generate().unwrap();
        let mut link = QuicLink::connect_as(
            "127.0.0.1",
            port(&server),
            server_identity.peer_id(),
            String::new(),
            Some(&impostor),
        )
        .unwrap();
        let someone_else = card(laptop.identity(), None, vec![]).unwrap();
        let error = link
            .pair(&secret, serde_json::to_value(&someone_else).unwrap())
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("not for the key"),
            "{error:#}"
        );
        drop(link);

        // The real client pairs; both sides now hold signed records.
        let paired = join(&target, &secret, &laptop, None).unwrap();
        assert_eq!(paired.peer, server_identity.peer_id());
        assert_eq!(paired.name.as_deref(), Some("phone"));
        assert_eq!(laptop.server("phone").unwrap().addresses.len(), 1);
        let recorded = server_trust.list();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].role, Role::Client);
        assert_eq!(recorded[0].peer, laptop.identity().peer_id());

        // The key alone now works, with no token.
        let peer =
            super::super::TransportPeer::connect_paired(&target, None, laptop.identity()).unwrap();
        let digest = crate::wire::sha256_hex(b"hello");
        let key = format!("mneme/v1/chunks/sha256/{}/{digest}", &digest[..2]);
        assert!(crate::peer::PeerApi::put(&peer, &key, b"hello").unwrap());
        drop(peer);

        // The secret worked once. Reuse, a wrong secret and an expired one fail.
        let other = TrustStore::open(
            &root.path().join("other-paired"),
            Arc::new(Identity::generate().unwrap()),
        )
        .unwrap();
        assert!(join(&target, &secret, &other, None).is_err());
        assert!(join(&target, &"0".repeat(64), &other, None).is_err());
        let short = server_trust.invite(read_write, 1, None).unwrap();
        std::thread::sleep(Duration::from_millis(2100));
        assert!(join(&target, &short, &other, None).is_err());
        assert!(other.list().is_empty() && server_trust.list().len() == 1);
        assert!(server.shutdown(), "the QUIC server thread must not panic");
    }

    #[test]
    fn connection_strings_require_a_pin() {
        let peer = "ab".repeat(32);
        let (target, token) = crate::transport::parse_connection(
            &format!("rbq+quic://10.0.0.2:7000?token=t0k&peer={peer}"),
            None,
        )
        .unwrap();
        assert_eq!(token, "t0k");
        assert_eq!(
            target,
            Target::Quic {
                host: "10.0.0.2".into(),
                port: 7000,
                peer: Some(peer),
            }
        );
        assert!(
            crate::transport::parse_connection("quic://10.0.0.2:7000?token=t0k", None).is_err()
        );
        assert!(
            crate::transport::parse_connection("quic://10.0.0.2:7000?token=t0k&peer=xyz", None)
                .is_err()
        );
        assert!(!target.is_public());
    }
}
