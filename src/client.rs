/* This file is part of Nighthawk Apps (https://nighthawkapps.com)
 *
 * Copyright (C) 2026 Nighthawk Apps
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

use std::error::Error;
use std::sync::Arc;
use tonic::transport::Channel;

pub mod proto {
    #![allow(clippy::result_large_err)]
    tonic::include_proto!("darkfi.lightwallet");
}

use proto::dark_fi_light_wallet_client::DarkFiLightWalletClient;

type LwdService = Channel;

/// Moonshine's lightwallet proto. Major mismatches are fatal: 4.x has UnifOMR v4
/// (range counts, sessions, CompactPir, and the snapshot clue-key directory).
pub const CLIENT_PROTO_VERSION: &str = "4.0.0";

/// True when the server version is missing or its major differs from this wallet.
pub fn proto_major_mismatch(server: &str, client: &str) -> bool {
    if server.is_empty() {
        return true;
    }
    let server_major = server.split('.').next().unwrap_or("0");
    let client_major = client.split('.').next().unwrap_or("0");
    server_major != client_major
}

/// UnifOMR v4 session keys are 32,606,986 bytes on the wire (detection key +
/// CompactPir evaluation key). Keep headroom for gRPC responses.
const MAX_GRPC_MESSAGE_BYTES: usize = 64 * 1024 * 1024;

/// gRPC request timeout. UnifOMR v4 session upload (~31.1 MiB) and FHE rounds
/// over Tor can exceed tonic's short defaults.
const GRPC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1800);
const GRPC_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const GRPC_TOR_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(90);

/// Fast RPC timeout for capability, range-count, and directory-info calls.
const FAST_RPC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
/// Server closes an upload after 300 seconds.
const SESSION_UPLOAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(330);
/// Workers can keep a Round-1/Round-2 request waiting for 30 seconds before starting.
const ROUND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

/// Bytes a session upload holds: detection key followed by evaluation key.
pub const SESSION_KEYS_LEN: usize =
    blackhawk_unifomr::DETECTION_KEY_WIRE_LEN + blackhawk_unifomr::PIR_EVAL_KEY_WIRE_LEN;
/// Recommended size of one upload chunk.
const SESSION_CHUNK_BYTES: usize = 1024 * 1024;
/// Digest of 32,768 messages is 327,685 bytes; slot heights add 8,196 bytes.
const MAX_DIGEST_RESPONSE_BYTES: usize = 1024 * 1024;
/// 24 ciphertexts of 36,896 bytes plus framing.
const MAX_PIR_RESPONSE_BYTES: usize = 1024 * 1024;
/// Most closed ranges returned in one `GetOmrRangeCounts` answer.
pub(crate) const MAX_RANGE_COUNTS: usize = 512;
/// 512 ranges listing 1,024 blocks each at 5 bytes per varint.
const MAX_RANGE_COUNTS_BYTES: usize = 4 * 1024 * 1024;
/// Each clue-key entry takes ~2,750 bytes.
const MAX_DIRECTORY_BYTES: usize = blackhawk_unifomr::MAX_DIRECTORY_ENTRIES * 4 * 1024;
/// Delays before retrying an identical unary UnifOMR request on busy/unavailable servers.
const OMR_RETRY_DELAYS_SECS: [u64; 4] = if cfg!(test) { [0; 4] } else { [1, 5, 20, 40] };

/// What went wrong with a UnifOMR v4 request, grouped by client recovery action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OmrErrorKind {
    /// `NOT_FOUND`: the session is unknown or expired. Register again.
    SessionLost,
    /// `ABORTED`: the window's blocks changed. Restart the window at Round 1.
    WindowChanged,
    /// `FAILED_PRECONDITION`: not a published window, pruned range, or directory full.
    Refused,
    /// `ALREADY_EXISTS`: another clue key, or a newer version, is already listed.
    KeyConflict,
    /// The server is busy, rate-limiting, or unreachable. Try again later.
    Unavailable,
    /// Any other failure, including malformed responses.
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OmrRpcError {
    pub kind: OmrErrorKind,
    pub message: String,
}

impl OmrRpcError {
    pub(crate) fn new(kind: OmrErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    fn from_status(label: &str, status: &tonic::Status) -> Self {
        use tonic::Code;
        let kind = match status.code() {
            Code::NotFound => OmrErrorKind::SessionLost,
            Code::Aborted => OmrErrorKind::WindowChanged,
            Code::FailedPrecondition => OmrErrorKind::Refused,
            Code::AlreadyExists => OmrErrorKind::KeyConflict,
            Code::ResourceExhausted
            | Code::Unavailable
            | Code::DeadlineExceeded
            | Code::Cancelled => OmrErrorKind::Unavailable,
            _ => OmrErrorKind::Failed,
        };
        Self::new(kind, format!("{label}: {status}"))
    }
}

impl std::fmt::Display for OmrRpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error for OmrRpcError {}

impl From<blackhawk_unifomr::OmrError> for OmrRpcError {
    fn from(error: blackhawk_unifomr::OmrError) -> Self {
        Self::new(OmrErrorKind::Failed, error.to_string())
    }
}

impl From<String> for OmrRpcError {
    fn from(message: String) -> Self {
        Self::new(OmrErrorKind::Failed, message)
    }
}

/// Registered UnifOMR v4 session handle on the server.
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct OmrSessionHandle {
    pub handle: [u8; 32],
    /// Unix seconds when the server drops the session.
    pub expires_unix: u64,
}

/// Round 1 output for one published window.
#[derive(Debug, Clone)]
pub struct OmrDigest {
    pub encrypted_digest: Vec<u8>,
    /// Encoded [`blackhawk_unifomr::SlotHeights`].
    pub slot_heights: Vec<u8>,
    pub window_end_hash: [u8; 32],
}

/// `GetOmrCapabilities`.
#[derive(Debug, Clone)]
pub struct OmrServerCapabilities {
    pub enabled: bool,
    pub scheme: String,
}

/// `GetClueDirectoryInfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClueDirectoryInfo {
    pub mode: u32,
    pub epoch_id: [u8; 32],
}

/// Downloaded clue-key directory snapshot (validated by the caller).
#[derive(Debug, Clone)]
pub struct ClueDirectory {
    pub epoch_id: [u8; 32],
    pub entries: Vec<blackhawk_unifomr::DirectoryEntry>,
}

fn bytes32(what: &str, bytes: &[u8]) -> Result<[u8; 32], OmrRpcError> {
    bytes
        .try_into()
        .map_err(|_| format!("{what} is {} bytes (expected 32)", bytes.len()).into())
}

/// Decode `GetOmrRangeCounts` entries with strict bounds.
pub(crate) fn range_counts_from_wire(
    ranges: Vec<proto::OmrRangeCount>,
) -> Result<Vec<blackhawk_unifomr::RangeCount>, OmrRpcError> {
    if ranges.len() > MAX_RANGE_COUNTS {
        return Err(format!(
            "GetOmrRangeCounts returned {} ranges (max {MAX_RANGE_COUNTS})",
            ranges.len()
        )
        .into());
    }
    ranges
        .into_iter()
        .map(|range| {
            let blocks = match range.blocks.len() {
                0 => None,
                n if n == blackhawk_unifomr::RANGE_BLOCKS as usize => Some(range.blocks),
                n => return Err(format!("GetOmrRangeCounts lists {n} blocks in a range").into()),
            };
            Ok(blackhawk_unifomr::RangeCount {
                total: range.total,
                blocks,
            })
        })
        .collect()
}

/// Decode `GetClueDirectorySnapshot` entries with strict bounds.
pub(crate) fn directory_entries_from_wire(
    entries: Vec<proto::ClueKeyEntry>,
) -> Result<Vec<blackhawk_unifomr::DirectoryEntry>, OmrRpcError> {
    let max = blackhawk_unifomr::MAX_DIRECTORY_ENTRIES;
    if entries.len() > max {
        return Err(format!(
            "GetClueDirectorySnapshot returned {} entries (max {max})",
            entries.len()
        )
        .into());
    }
    let pk_wire = blackhawk_unifomr::CLUE_PK_WIRE_LEN;
    let proof_wire = blackhawk_unifomr::OWNERSHIP_PROOF_LEN;
    entries
        .into_iter()
        .enumerate()
        .map(|(i, entry)| {
            let payment_pubkey = bytes32(
                &format!("directory entry {i} payment_pubkey"),
                &entry.payment_pubkey,
            )?;
            if entry.key_version == 0 {
                return Err(format!("directory entry {i} has key_version 0").into());
            }
            if entry.clue_public_key.len() != pk_wire {
                return Err(format!(
                    "directory entry {i} clue_public_key is {} bytes (expected {pk_wire})",
                    entry.clue_public_key.len()
                )
                .into());
            }
            if entry.ownership_proof.len() != proof_wire {
                return Err(format!(
                    "directory entry {i} ownership_proof is {} bytes (expected {proof_wire})",
                    entry.ownership_proof.len()
                )
                .into());
            }
            Ok(blackhawk_unifomr::DirectoryEntry {
                payment_pubkey,
                key_version: entry.key_version,
                clue_public_key: entry.clue_public_key,
                ownership_proof: entry.ownership_proof,
            })
        })
        .collect()
}

/// Connect timeout for lightwalletd gRPC dials.
///
/// Tor dials get a longer budget so circuit construction and TLS handshakes
/// over Tor are not aborted by the 30-second direct-TCP connect timeout.
pub(crate) fn grpc_connect_timeout(use_tor: bool) -> std::time::Duration {
    if use_tor {
        GRPC_TOR_CONNECT_TIMEOUT
    } else {
        GRPC_CONNECT_TIMEOUT
    }
}

/// Maximum total bytes accepted across all chunks of `GetCheckpointSnapshot`
/// (prevents OOM DoS from a malicious or misbehaving server).
pub const MAX_CHECKPOINT_SNAPSHOT_BYTES: usize = 64 * 1024 * 1024;
const MAX_CHECKPOINT_CHUNKS: usize = 4096;

/// Update running checkpoint byte/chunk budget; fails closed when exceeded.
pub(crate) fn check_checkpoint_chunk_budget(
    total_bytes: &mut usize,
    chunk_count: &mut usize,
    chunk: &proto::CheckpointSnapshot,
) -> Result<(), String> {
    *chunk_count = chunk_count.saturating_add(1);
    if *chunk_count > MAX_CHECKPOINT_CHUNKS {
        return Err(format!(
            "checkpoint snapshot exceeded max chunk count ({MAX_CHECKPOINT_CHUNKS})"
        ));
    }
    let chunk_bytes = chunk
        .tree_data
        .len()
        .saturating_add(chunk.nullifier_index.len())
        .saturating_add(chunk.block_hash.len())
        .saturating_add(chunk.state_root.len())
        .saturating_add(chunk.snapshot_hash.len());
    *total_bytes = total_bytes.saturating_add(chunk_bytes);
    if *total_bytes > MAX_CHECKPOINT_SNAPSHOT_BYTES {
        return Err(format!(
            "checkpoint snapshot exceeded max size cap ({MAX_CHECKPOINT_SNAPSHOT_BYTES} bytes)"
        ));
    }
    Ok(())
}

/// Exact-host loopback check using RFC 3986 URI authority parsing.
/// Rejects userinfo (`@`), query tricks (`?@localhost`), and subdomain lookalikes.
pub fn host_is_loopback(server_url: &str) -> bool {
    let Ok(uri) = server_url.trim().parse::<tonic::transport::Uri>() else {
        return false;
    };
    let Some(authority) = uri.authority() else {
        return false;
    };
    if authority.as_str().contains('@') {
        return false;
    }
    let Some(raw_host) = uri.host() else {
        return false;
    };
    let host = raw_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw_host);
    matches!(host, "127.0.0.1" | "::1" | "0:0:0:0:0:0:0:1")
        || host.eq_ignore_ascii_case("localhost")
}

fn new_lwd_client(channel: Channel) -> DarkFiLightWalletClient<LwdService> {
    DarkFiLightWalletClient::new(channel)
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
}

/// Boxed async byte stream: either a direct TCP stream or a Tor `DataStream`.
/// TLS (with the pinned verifier) runs on top of whichever transport is used.
trait AsyncIo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> AsyncIo for T {}
type BoxedIo = Box<dyn AsyncIo>;

/// The `*ring*`-backed rustls provider without post-quantum groups.
///
/// rustls deprecated `ring::default_provider` because `*ring*` has no ML-KEM.
/// Moonshine stays on `*ring*` (like blackhawk) so builds need no CMake/C
/// toolchain for `aws-lc-rs`. Lightwalletd handshakes use
/// [`blackhawk_pq::tls::arc_provider`], which adds X25519MLKEM768; this plain
/// provider is the process default for Arti and verifies signatures.
#[allow(deprecated)]
pub(crate) fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// Signature algorithms used to check the pinned server's handshake signature.
static SIGNATURE_ALGORITHMS: std::sync::LazyLock<rustls::crypto::WebPkiSupportedAlgorithms> =
    std::sync::LazyLock::new(|| ring_provider().signature_verification_algorithms);

/// SHA-256 of leaf certificate DER — rejects certs that match none of the
/// 1 to 4 configured pins (S8). More than one pin lets a client carry the
/// current pin plus a backup pin during rotation.
#[derive(Debug)]
struct PinnedVerifier {
    pinned_sha256: Vec<[u8; 32]>,
}

impl rustls::client::danger::ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        use sha2::{Digest, Sha256};
        let hash = Sha256::digest(end_entity.as_ref());
        if self
            .pinned_sha256
            .iter()
            .any(|pin| hash.as_slice() == pin.as_slice())
        {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &SIGNATURE_ALGORITHMS)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &SIGNATURE_ALGORITHMS)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        SIGNATURE_ALGORITHMS.supported_schemes()
    }
}

/// Parse 1 to 4 concatenated hex SHA-256 pins (64 hex chars each, 64 to 256
/// hex chars in total) into 32-byte pins. ':' separators and whitespace (as
/// printed by openssl and print_tls_pin.sh) are allowed; any other
/// character is an error rather than being silently dropped. Duplicate pins
/// are kept once.
pub fn parse_tls_pin_hex(hex_str: &str) -> Result<Vec<[u8; 32]>, Box<dyn Error>> {
    if let Some(bad) = hex_str
        .chars()
        .find(|c| !c.is_ascii_hexdigit() && *c != ':' && !c.is_whitespace())
    {
        return Err(format!("tls_pin_sha256 contains a non-hex character '{bad}'").into());
    }
    let cleaned: String = hex_str.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if cleaned.is_empty() || !cleaned.len().is_multiple_of(64) || cleaned.len() > 256 {
        return Err(format!(
            "tls_pin_sha256 must be 1 to 4 concatenated 64-hex-char SHA-256 pins, got {} hex chars",
            cleaned.len()
        )
        .into());
    }
    let bytes = hex::decode(&cleaned)?;
    let mut pins: Vec<[u8; 32]> = Vec::new();
    for chunk in bytes.as_chunks::<32>().0 {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(chunk);
        if !pins.contains(&arr) {
            pins.push(arr);
        }
    }
    Ok(pins)
}

/// Client to manage interaction with `lightwalletd` gRPC server.
pub struct LightwalletClient {
    pub server_url: String,
    pub(crate) client: Option<DarkFiLightWalletClient<LwdService>>,
    /// SHA-256 hex of the expected leaf certificate DER.
    pub tls_pin_sha256: Option<String>,
    /// Route remote traffic through the embedded Tor client (default ON).
    /// Localhost endpoints always connect directly.
    pub use_tor: bool,
}

impl LightwalletClient {
    /// Create a client. `tls_pin` is the hex SHA-256 of the leaf cert DER
    /// (from config `tls_pin_sha256`). Required for remote HTTPS.
    ///
    /// Remote traffic is routed through the embedded Tor client by default;
    /// use [`Self::with_tor`] with `config.use_tor` to honor the user's config.
    pub fn new(server_url: &str, tls_pin: Option<String>) -> Self {
        Self {
            server_url: server_url.to_string(),
            client: None,
            tls_pin_sha256: tls_pin,
            use_tor: true,
        }
    }

    /// Set whether remote traffic is routed through the embedded Tor client.
    pub fn with_tor(mut self, use_tor: bool) -> Self {
        self.use_tor = use_tor;
        self
    }

    /// True if the server URL host is loopback (exact host, not a substring).
    fn is_localhost(&self) -> bool {
        host_is_loopback(&self.server_url)
    }

    /// Establish gRPC connection if not already connected.
    /// Enforces TLS + pin for non-localhost HTTPS (fail-closed).
    pub async fn connect(&mut self) -> Result<(), Box<dyn Error>> {
        if self.client.is_some() {
            return Ok(());
        }

        let parsed_uri = self.server_url.trim().parse::<tonic::transport::Uri>().ok();
        let is_https = parsed_uri
            .as_ref()
            .and_then(|u| u.scheme_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("https"));

        // S8: Enforce TLS for non-localhost connections
        if !self.is_localhost() {
            if !is_https {
                return Err(format!(
                    "Security: non-localhost server '{}' requires TLS (https://). \
                     Cleartext gRPC to remote servers is not allowed.",
                    self.server_url
                )
                .into());
            }
            // Fail closed: remote HTTPS without pin is refused.
            if self.tls_pin_sha256.is_none() {
                return Err(format!(
                    "Security: remote HTTPS server '{}' requires tls_pin_sha256 in config \
                     (SHA-256 of leaf cert DER). Refusing system-roots-only connect.",
                    self.server_url
                )
                .into());
            }
        }

        let client = if is_https {
            // Leaf-cert SHA-256 pin required for all HTTPS (working verifier).
            let pin_hex = self.tls_pin_sha256.as_ref().ok_or_else(|| {
                format!(
                    "HTTPS endpoint '{}' requires tls_pin_sha256 in config",
                    self.server_url
                )
            })?;
            let pin_hashes = parse_tls_pin_hex(pin_hex)?;
            self.connect_with_pin(pin_hashes).await?
        } else {
            let endpoint = tonic::transport::Endpoint::from_shared(self.server_url.clone())?
                .connect_timeout(GRPC_CONNECT_TIMEOUT)
                .timeout(GRPC_TIMEOUT);
            let channel = endpoint.connect().await?;
            new_lwd_client(channel)
        };

        self.client = Some(client);
        Ok(())
    }

    /// Connected gRPC handle. Tonic clients share the underlying channel, so
    /// the clone is cheap.
    async fn rpc(&mut self) -> Result<DarkFiLightWalletClient<LwdService>, Box<dyn Error>> {
        self.connect().await?;
        self.client
            .clone()
            .ok_or_else(|| "lightwalletd client missing after connect".into())
    }

    async fn connect_with_pin(
        &self,
        pin_hashes: Vec<[u8; 32]>,
    ) -> Result<DarkFiLightWalletClient<LwdService>, Box<dyn Error>> {
        let uri = self.server_url.clone();
        let use_tor = self.use_tor && !self.is_localhost();
        if use_tor {
            // Pre-bootstrap Arti before entering tonic's connect deadline so a
            // cold directory consensus fetch is never aborted mid-bootstrap.
            // `tor_client` has its own, longer limit.
            crate::tor::tor_client().await?;
        }
        let connector = tower::service_fn(move |dst: tonic::transport::Uri| {
            let pin_hashes = pin_hashes.clone();
            async move {
                let raw_host = dst.host().ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing host")
                })?;
                let host = raw_host
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or(raw_host)
                    .to_string();
                let port = dst.port_u16().unwrap_or(443);

                // PRIVACY: dial through the embedded Tor client (fail-closed —
                // a Tor failure is an error, never a direct-connect downgrade).
                let tcp: BoxedIo = if use_tor {
                    let stream = crate::tor::connect(&host, port).await.map_err(|e| {
                        std::io::Error::new(std::io::ErrorKind::ConnectionRefused, e)
                    })?;
                    Box::new(stream)
                } else {
                    Box::new(tokio::net::TcpStream::connect((host.as_str(), port)).await?)
                };

                let verifier = Arc::new(PinnedVerifier {
                    pinned_sha256: pin_hashes,
                });
                // Post-quantum X25519MLKEM768 first, falling back to X25519
                // (same provider as the Nighthawk apps).
                let mut rustls_config =
                    rustls::ClientConfig::builder_with_provider(blackhawk_pq::tls::arc_provider())
                        .with_safe_default_protocol_versions()
                        .map_err(std::io::Error::other)?
                        .dangerous()
                        .with_custom_certificate_verifier(verifier)
                        .with_no_client_auth();
                rustls_config.alpn_protocols = vec![b"h2".to_vec()];

                let tls = tokio_rustls::TlsConnector::from(Arc::new(rustls_config));
                let server_name = host.try_into().map_err(|e| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("Invalid TLS server name: {e}"),
                    )
                })?;
                let tls_stream = tls.connect(server_name, tcp).await.map_err(|e| {
                    std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!("TLS handshake / pin check failed: {e}"),
                    )
                })?;
                Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(tls_stream))
            }
        });

        // Connector already wraps TLS + ALPN h2. Tonic must see `http://` or it
        // applies TLS again and fails with a generic "transport error".
        let origin = if let Some(rest) = uri.strip_prefix("https://") {
            format!("http://{rest}")
        } else {
            uri
        };
        let channel = tonic::transport::Endpoint::from_shared(origin)?
            .connect_timeout(grpc_connect_timeout(use_tor))
            .timeout(GRPC_TIMEOUT)
            .connect_with_connector(connector)
            .await?;
        Ok(new_lwd_client(channel))
    }

    /// Fetch server information and check status.
    pub async fn get_status(&mut self) -> Result<(), Box<dyn Error>> {
        println!(
            "Connecting to lightwalletd service at {}...",
            self.server_url
        );
        let info = self.get_light_info().await?;
        println!("Connected to lightwalletd server.");
        println!("  Version:       {}", info.version);
        println!("  Chain Name:    {}", info.chain_name);
        println!("  Block Height:  {}", info.block_height);
        println!("  OMR Supported: {}", info.omr_supported);
        Ok(())
    }

    /// Fetch `GetLightInfo` (chain_name used for network guard).
    ///
    /// Fails closed when the server does not advertise 4-part DAO vote
    /// payloads (`dao_vote_commitments`). A missing flag means an older
    /// lightwalletd that still sends 2-part votes without commitments.
    pub async fn get_light_info(&mut self) -> Result<proto::LightInfo, Box<dyn Error>> {
        let mut client = self.rpc().await?;
        let response = client.get_light_info(proto::Empty {}).await?;
        let info = response.into_inner();
        if proto_major_mismatch(&info.proto_version, CLIENT_PROTO_VERSION) {
            return Err(format!(
                "lightwalletd proto_version '{}' major mismatch (Moonshine client {})",
                info.proto_version, CLIENT_PROTO_VERSION
            )
            .into());
        }
        if !info.dao_vote_commitments {
            return Err(
                "lightwalletd does not advertise DAO vote commitment support \
                 (requires darkfi-lightwalletd >= 0.3.28); update the server before syncing"
                    .into(),
            );
        }
        Ok(info)
    }

    /// Fetch chain tip.
    pub async fn get_chain_tip(&mut self) -> Result<proto::ChainTip, Box<dyn Error>> {
        let mut client = self.rpc().await?;
        let response = client.get_chain_tip(proto::Empty {}).await?;
        Ok(response.into_inner())
    }

    /// Fetch the Merkle tree state snapshot at a given block height.
    pub async fn get_tree_state(
        &mut self,
        height: u32,
    ) -> Result<proto::TreeState, Box<dyn Error>> {
        let mut client = self.rpc().await?;
        let response = client.get_tree_state(proto::BlockHeight { height }).await?;
        Ok(response.into_inner())
    }

    /// Stream checkpoint snapshot chunks from lightwalletd for instant restore.
    /// Enforces a hard total byte and chunk cap to prevent OOM DoS.
    pub async fn get_checkpoint_snapshot(
        &mut self,
        preferred_height: u32,
    ) -> Result<Vec<proto::CheckpointSnapshot>, Box<dyn Error>> {
        let mut client = self.rpc().await?;
        let req = proto::CheckpointRequest { preferred_height };
        let response = client.get_checkpoint_snapshot(req).await?;
        let mut stream = response.into_inner();
        let mut chunks = Vec::new();
        let mut total_bytes = 0usize;
        let mut chunk_count = 0usize;
        while let Some(chunk) = futures::StreamExt::next(&mut stream).await {
            let chunk = chunk?;
            check_checkpoint_chunk_budget(&mut total_bytes, &mut chunk_count, &chunk)?;
            chunks.push(chunk);
        }
        Ok(chunks)
    }

    /// Send raw transaction with an optional UnifOMR clue.
    pub async fn send_transaction(
        &mut self,
        raw_tx: Vec<u8>,
        omr_clue: Vec<u8>,
        omr_metadata_enc: Vec<u8>,
        extra_omr_clues: Vec<proto::OutputOmrClue>,
        omr_clue_output_index: u32,
    ) -> Result<proto::SendResponse, SendError> {
        let mut client = self.rpc().await.map_err(|e| SendError {
            message: e.to_string(),
            may_have_landed: false,
        })?;
        let req = proto::RawTransaction {
            data: raw_tx,
            omr_clue,
            omr_clue_output_index,
            omr_metadata_enc,
            extra_omr_clues,
        };
        match client.send_transaction(req).await {
            Ok(response) => Ok(response.into_inner()),
            Err(status) => Err(SendError {
                may_have_landed: status_may_follow_a_broadcast(&status),
                message: status.to_string(),
            }),
        }
    }

    /// Fetch a raw serialized transaction by hash (mempool or mined chain).
    pub async fn get_transaction(
        &mut self,
        tx_hash: &[u8],
    ) -> Result<Option<Vec<u8>>, Box<dyn Error>> {
        if tx_hash.len() != 32 {
            return Err(format!("tx_hash must be 32 bytes, got {}", tx_hash.len()).into());
        }
        let mut client = self.rpc().await?;
        match client
            .get_transaction(proto::TxHash {
                hash: tx_hash.to_vec(),
            })
            .await
        {
            Ok(resp) => {
                let data = resp.into_inner().data;
                if data.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(data))
                }
            }
            Err(status) if status.code() == tonic::Code::NotFound => Ok(None),
            Err(status) => Err(format!("GetTransaction RPC: {status}").into()),
        }
    }

    /// Confirm `tx_hash` landed in lightwalletd's mempool or chain before reporting Broadcasted.
    pub async fn confirm_transaction_in_mempool(
        &mut self,
        tx_hash: &[u8],
    ) -> Result<(), Box<dyn Error>> {
        let mut last_err = "transaction not found in lightwalletd mempool".to_string();
        let delays: &[u64] = if self.use_tor && !self.is_localhost() {
            &[0, 500, 1000, 2000, 3000, 4000]
        } else {
            &[0, 400, 800, 1200]
        };
        for (attempt, &delay_ms) in delays.iter().enumerate() {
            if attempt > 0 && delay_ms > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
            }
            match self.get_transaction(tx_hash).await {
                Ok(Some(_)) => return Ok(()),
                Ok(None) => {
                    last_err = "transaction not found in lightwalletd mempool".to_string();
                }
                Err(e) => {
                    last_err = e.to_string();
                }
            }
        }
        Err(last_err.into())
    }

    /// Stream compact blocks over a contiguous range.
    pub async fn get_block_range(
        &mut self,
        start: u32,
        end: u32,
    ) -> Result<tonic::Streaming<proto::CompactBlock>, Box<dyn Error>> {
        let mut client = self.rpc().await?;
        let req = proto::BlockRange {
            start_height: start,
            end_height: end,
            omit_omr_clues: false,
        };
        let response = client.get_block_range(req).await?;
        Ok(response.into_inner())
    }

    /// Stream note commitments for building a local Merkle tree.
    pub async fn get_note_commitments(
        &mut self,
        start: u32,
        end: u32,
    ) -> Result<tonic::Streaming<proto::NoteCommitmentUpdate>, Box<dyn Error>> {
        let mut client = self.rpc().await?;
        let req = proto::BlockRange {
            start_height: start,
            end_height: end,
            omit_omr_clues: false,
        };
        let response = client.get_note_commitments(req).await?;
        Ok(response.into_inner())
    }

    /// Stream nullifiers revealed in a block range.
    pub async fn get_nullifiers(
        &mut self,
        start: u32,
        end: u32,
    ) -> Result<tonic::Streaming<proto::NullifierUpdate>, Box<dyn Error>> {
        let mut client = self.rpc().await?;
        let req = proto::BlockRange {
            start_height: start,
            end_height: end,
            omit_omr_clues: false,
        };
        let response = client.get_nullifiers(req).await?;
        Ok(response.into_inner())
    }

    /// Lookup ZKAS bincodes from the server.
    pub async fn lookup_zkas(
        &mut self,
        contract_id: &str,
    ) -> Result<proto::ZkasResponse, Box<dyn Error>> {
        let mut client = self.rpc().await?;
        let req = proto::ContractId {
            id: contract_id.to_string(),
        };
        let response = client.lookup_zkas(req).await?;
        Ok(response.into_inner())
    }

    /// Execute one unary UnifOMR v4 request, retrying identical bytes on
    /// `Unavailable` or `ResourceExhausted`. Never changes request shape.
    async fn omr_unary<Req, Resp>(
        &mut self,
        label: &str,
        timeout: std::time::Duration,
        max_response: usize,
        request: Req,
        call: impl AsyncFn(
            DarkFiLightWalletClient<LwdService>,
            tonic::Request<Req>,
        ) -> Result<tonic::Response<Resp>, tonic::Status>,
    ) -> Result<Resp, OmrRpcError>
    where
        Req: Clone,
    {
        let mut delays = OMR_RETRY_DELAYS_SECS.iter();
        loop {
            let attempt = async {
                let client = self
                    .rpc()
                    .await
                    .map_err(|e| {
                        (
                            false,
                            OmrRpcError::new(OmrErrorKind::Unavailable, e.to_string()),
                        )
                    })?
                    .max_decoding_message_size(max_response);
                let mut req = tonic::Request::new(request.clone());
                req.set_timeout(timeout);
                match call(client, req).await {
                    Ok(response) => Ok(response.into_inner()),
                    Err(status) => {
                        if matches!(
                            status.code(),
                            tonic::Code::Unavailable
                                | tonic::Code::DeadlineExceeded
                                | tonic::Code::Cancelled
                        ) {
                            self.client = None;
                        }
                        let again = matches!(
                            status.code(),
                            tonic::Code::Unavailable | tonic::Code::ResourceExhausted
                        );
                        Err((again, OmrRpcError::from_status(label, &status)))
                    }
                }
            }
            .await;
            let error = match attempt {
                Ok(response) => return Ok(response),
                Err((true, error)) => error,
                Err((false, error)) => return Err(error),
            };
            let Some(&secs) = delays.next() else {
                return Err(error);
            };
            tracing::debug!("{label} is busy; retrying in {secs} s");
            let jitter_ms = rand::random::<u64>() % 500;
            tokio::time::sleep(std::time::Duration::from_millis(secs * 1000 + jitter_ms)).await;
        }
    }

    /// Fetch UnifOMR capabilities from the server.
    pub async fn get_omr_capabilities(&mut self) -> Result<OmrServerCapabilities, OmrRpcError> {
        let caps = self
            .omr_unary(
                "GetOmrCapabilities",
                FAST_RPC_TIMEOUT,
                64 * 1024,
                proto::Empty {},
                async |mut client, req| client.get_omr_capabilities(req).await,
            )
            .await?;
        Ok(OmrServerCapabilities {
            enabled: caps.enabled,
            scheme: caps.scheme,
        })
    }

    /// Tip height the counts belong to, and up to [`MAX_RANGE_COUNTS`] closed
    /// range counts starting at `first_range`.
    pub async fn get_omr_range_counts(
        &mut self,
        first_range: u32,
    ) -> Result<(u32, Vec<blackhawk_unifomr::RangeCount>), OmrRpcError> {
        let counts = self
            .omr_unary(
                "GetOmrRangeCounts",
                FAST_RPC_TIMEOUT,
                MAX_RANGE_COUNTS_BYTES,
                proto::OmrRangeCountsRequest { first_range },
                async |mut client, req| client.get_omr_range_counts(req).await,
            )
            .await?;
        Ok((counts.tip_height, range_counts_from_wire(counts.ranges)?))
    }

    /// Upload session keys (detection key || evaluation key). The handle is
    /// never logged. Does not auto-retry on error.
    pub async fn register_omr_session(
        &mut self,
        keys: Vec<u8>,
    ) -> Result<OmrSessionHandle, OmrRpcError> {
        if keys.len() != SESSION_KEYS_LEN {
            return Err(format!(
                "session keys are {} bytes (expected {SESSION_KEYS_LEN})",
                keys.len()
            )
            .into());
        }
        let client = self
            .rpc()
            .await
            .map_err(|e| OmrRpcError::new(OmrErrorKind::Unavailable, e.to_string()))?;
        let stream = async_stream::stream! {
            for chunk in keys.chunks(SESSION_CHUNK_BYTES) {
                yield proto::OmrSessionKeyChunk { data: chunk.to_vec() };
            }
        };
        let mut req = tonic::Request::new(stream);
        req.set_timeout(SESSION_UPLOAD_TIMEOUT);
        let session = client
            .clone()
            .register_omr_session(req)
            .await
            .map_err(|status| OmrRpcError::from_status("RegisterOmrSession", &status))?
            .into_inner();
        if session.expires_unix == 0 {
            return Err(String::from("RegisterOmrSession returned no expiry time").into());
        }
        Ok(OmrSessionHandle {
            handle: bytes32("session handle", &session.handle)?,
            expires_unix: session.expires_unix,
        })
    }

    /// Round 1 of one published window.
    pub async fn get_omr_digest(
        &mut self,
        handle: &[u8; 32],
        window: &blackhawk_unifomr::Segment,
    ) -> Result<OmrDigest, OmrRpcError> {
        let digest = self
            .omr_unary(
                "GetOmrDigest",
                ROUND_TIMEOUT,
                MAX_DIGEST_RESPONSE_BYTES,
                proto::OmrDigestRequest {
                    handle: handle.to_vec(),
                    start_height: window.start_height,
                    end_height: window.end_height,
                },
                async |mut client, req| client.get_omr_digest(req).await,
            )
            .await?;
        Ok(OmrDigest {
            window_end_hash: bytes32("window_end_hash", &digest.window_end_hash)?,
            encrypted_digest: digest.encrypted_digest,
            slot_heights: digest.slot_heights,
        })
    }

    /// Round 2 of the same window. `end_hash` is the Round-1 `window_end_hash`.
    pub async fn fetch_compact_pir(
        &mut self,
        handle: &[u8; 32],
        window: &blackhawk_unifomr::Segment,
        end_hash: &[u8; 32],
        request: &blackhawk_unifomr::CompactPirRequest,
    ) -> Result<Vec<Vec<u8>>, OmrRpcError> {
        let response = self
            .omr_unary(
                "FetchCompactPir",
                ROUND_TIMEOUT,
                MAX_PIR_RESPONSE_BYTES,
                proto::CompactPirRequest {
                    handle: handle.to_vec(),
                    start_height: window.start_height,
                    end_height: window.end_height,
                    expected_end_hash: end_hash.to_vec(),
                    query_ciphertexts: request.ciphertexts().to_vec(),
                },
                async |mut client, req| client.fetch_compact_pir(req).await,
            )
            .await?;
        Ok(response.bucket_ciphertexts)
    }

    /// Stream compact output bodies for a padded block range (trial decrypt / PIR fallback).
    pub async fn get_compact_output_bodies(
        &mut self,
        start: u32,
        end: u32,
    ) -> Result<tonic::Streaming<proto::CompactOutputBody>, Box<dyn Error>> {
        let mut client = self.rpc().await?;
        let req = proto::BlockRange {
            start_height: start,
            end_height: end,
            omit_omr_clues: true,
        };
        let response = client.get_compact_output_bodies(req).await?;
        Ok(response.into_inner())
    }

    /// Money outputs whose function code matches. Proto 2.1 servers only.
    pub async fn get_compact_outputs_by_func(
        &mut self,
        start: u32,
        end: u32,
        func_code: u32,
    ) -> Result<tonic::Streaming<proto::CompactOutputBody>, Box<dyn Error>> {
        let mut client = self.rpc().await?;
        let response = client
            .get_compact_outputs_by_func(proto::FuncBlockRange {
                start_height: start,
                end_height: end,
                func_code,
            })
            .await?;
        Ok(response.into_inner())
    }

    /// DAO calls with proofs removed. Proto 2.1 servers only.
    pub async fn get_compact_dao_calls(
        &mut self,
        start: u32,
        end: u32,
    ) -> Result<tonic::Streaming<proto::CompactDaoCall>, Box<dyn Error>> {
        let mut client = self.rpc().await?;
        let response = client
            .get_compact_dao_calls(proto::BlockRange {
                start_height: start,
                end_height: end,
                omit_omr_clues: false,
            })
            .await?;
        Ok(response.into_inner())
    }

    /// Publish this wallet's UnifOMR v4 clue public key for senders.
    ///
    /// `ownership_proof` is a 64-byte Schnorr signature over
    /// `blackhawk_unifomr::clue_pk_ownership_message`.
    pub async fn register_clue_public_key(
        &mut self,
        entry: &blackhawk_unifomr::DirectoryEntry,
    ) -> Result<(), OmrRpcError> {
        let mut client = self
            .rpc()
            .await
            .map_err(|e| OmrRpcError::new(OmrErrorKind::Unavailable, e.to_string()))?;
        let mut req = tonic::Request::new(proto::CluePublicKeyRegistration {
            payment_pubkey: entry.payment_pubkey.to_vec(),
            clue_public_key: entry.clue_public_key.clone(),
            ownership_proof: entry.ownership_proof.clone(),
            key_version: entry.key_version,
        });
        req.set_timeout(FAST_RPC_TIMEOUT);
        client
            .register_clue_public_key(req)
            .await
            .map(|_| ())
            .map_err(|status| OmrRpcError::from_status("RegisterCluePublicKey", &status))
    }

    pub async fn get_clue_directory_info(&mut self) -> Result<ClueDirectoryInfo, OmrRpcError> {
        let info = self
            .omr_unary(
                "GetClueDirectoryInfo",
                FAST_RPC_TIMEOUT,
                64 * 1024,
                proto::Empty {},
                async |mut client, req| client.get_clue_directory_info(req).await,
            )
            .await?;
        Ok(ClueDirectoryInfo {
            mode: info.mode,
            epoch_id: bytes32("directory epoch_id", &info.epoch_id)?,
        })
    }

    pub async fn get_clue_directory_snapshot(&mut self) -> Result<ClueDirectory, OmrRpcError> {
        let snapshot = self
            .omr_unary(
                "GetClueDirectorySnapshot",
                std::time::Duration::from_secs(60),
                MAX_DIRECTORY_BYTES,
                proto::Empty {},
                async |mut client, req| client.get_clue_directory_snapshot(req).await,
            )
            .await?;
        Ok(ClueDirectory {
            epoch_id: bytes32("directory epoch_id", &snapshot.epoch_id)?,
            entries: directory_entries_from_wire(snapshot.entries)?,
        })
    }
}

/// A `SendTransaction` call without an answer from darkfid.
#[derive(Debug)]
pub struct SendError {
    message: String,
    may_have_landed: bool,
}

impl SendError {
    /// Whether the network may hold the transaction anyway. Its inputs must then
    /// stay reserved, or a retry pays twice.
    pub fn may_have_landed(&self) -> bool {
        self.may_have_landed
    }
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error for SendError {}

/// lightwalletd answers these codes before it hands the transaction to darkfid.
/// Every other one, such as a lost connection or a timeout, can follow a
/// broadcast that worked, whatever its message says.
fn status_may_follow_a_broadcast(status: &tonic::Status) -> bool {
    use tonic::Code;
    !matches!(
        status.code(),
        Code::InvalidArgument
            | Code::ResourceExhausted
            | Code::Unimplemented
            | Code::Unauthenticated
            | Code::PermissionDenied
            | Code::FailedPrecondition
            | Code::OutOfRange
            | Code::NotFound
    )
}

/// What to tell the user when [`SendError::may_have_landed`] is true.
pub(crate) fn lost_answer_message(tx_hash: &str, reason: &str) -> String {
    format!(
        "lightwalletd did not confirm the broadcast ({reason}). The transaction may have been sent, \
         so its coins stay reserved for {} blocks. Sync and look for {tx_hash} before you send again.",
        crate::db::WalletDb::RESERVATION_GRACE_BLOCKS
    )
}

/// Check `SendTransaction` RPC error string (`""` and `"0"` mean accepted).
pub(crate) fn check_send_response_error(resp: &proto::SendResponse) -> Result<(), String> {
    if !resp.error.is_empty() && resp.error != "0" {
        return Err(resp.error.clone());
    }
    Ok(())
}

/// Fail closed when any UnifOMR clue (primary or in `extra_omr_clues`) was
/// attached to `SendTransaction` and lightwalletd reported `clue_accepted=false`.
pub(crate) fn check_send_clue_accepted(
    resp: &proto::SendResponse,
    omr_clue: &[u8],
    extra_omr_clues: &[proto::OutputOmrClue],
) -> Result<(), String> {
    if (!omr_clue.is_empty() || !extra_omr_clues.is_empty()) && !resp.clue_accepted {
        return Err(
            "lightwalletd accepted the tx but rejected the UnifOMR clue \
             (clue_accepted=false). Refusing to treat this as success."
                .into(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A lost answer and a refusal need opposite handling: after the first the
    /// coins of the transaction must stay reserved.
    #[tokio::test]
    async fn a_lost_answer_is_not_a_rejection() {
        use tokio::io::AsyncReadExt;

        async fn send(port: u16) -> SendError {
            LightwalletClient::new(&format!("http://127.0.0.1:{port}"), None)
                .send_transaction(vec![1], vec![], vec![], vec![], 0)
                .await
                .unwrap_err()
        }
        // The server takes the request and hangs up before it answers.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut seen = [0u8; 4096];
            assert!(socket.read(&mut seen).await.unwrap() > 0);
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        });
        assert!(send(port).await.may_have_landed());
        server.await.unwrap();
        // Nothing listens there any more, so nothing was sent.
        assert!(!send(port).await.may_have_landed());

        let landed = |code, message: &str| {
            status_may_follow_a_broadcast(&tonic::Status::new(code, message.to_string()))
        };
        assert!(landed(tonic::Code::Unavailable, "backend unavailable"));
        assert!(landed(tonic::Code::DeadlineExceeded, "timeout after 30s"));
        assert!(!landed(tonic::Code::InvalidArgument, "empty"));
        assert!(!landed(tonic::Code::ResourceExhausted, "too many requests"));
        assert!(landed(
            tonic::Code::Unavailable,
            "SendTransaction pre-broadcast server busy"
        ));
        assert!(landed(
            tonic::Code::DeadlineExceeded,
            "SendTransaction pre-broadcast timeout"
        ));
        assert!(landed(
            tonic::Code::Internal,
            "SendTransaction pre-broadcast internal error"
        ));
        assert!(landed(
            tonic::Code::Unknown,
            "SendTransaction pre-broadcast unknown error"
        ));
    }

    #[test]
    fn proto_version_major_lockstep() {
        assert!(!proto_major_mismatch("4.0.0", CLIENT_PROTO_VERSION));
        assert!(!proto_major_mismatch("4.1.4", CLIENT_PROTO_VERSION));
        assert!(proto_major_mismatch("", CLIENT_PROTO_VERSION));
        assert!(proto_major_mismatch("3.0.0", CLIENT_PROTO_VERSION));
        assert!(proto_major_mismatch("5.0.0", CLIENT_PROTO_VERSION));
        assert_eq!(CLIENT_PROTO_VERSION, "4.0.0");
    }

    #[test]
    fn localhost_is_exact_host_not_substring() {
        assert!(host_is_loopback("http://127.0.0.1:9067"));
        assert!(host_is_loopback("http://localhost:9067"));
        assert!(host_is_loopback("http://[::1]:9067"));
        assert!(host_is_loopback("https://[::1]:9067"));
        assert!(!host_is_loopback("http://evil.com?@localhost"));
        assert!(!host_is_loopback("http://evil.com#@localhost"));
        assert!(!host_is_loopback("http://localhost@evil.com:9067"));
        assert!(!host_is_loopback("https://localhost.evil.com:443"));
        assert!(!host_is_loopback("https://lwd.example:9067"));

        let ipv6_sni: Result<rustls::pki_types::ServerName<'_>, _> = "::1".try_into();
        assert!(ipv6_sni.is_ok());
    }

    #[test]
    fn parse_tls_pin_hex_accepts_one_to_four_concatenated_pins() {
        let p1 = "83d425ec954124cfc9e52e4d81068f63a696c817e591cae7361ef8d07f3513b1";
        let p2 = "929013608829dd48731021e49e08c09dfe8dbfed1d9022a14d4548799b6b2ff2";
        let pins = parse_tls_pin_hex(&format!("{p1}{p2}")).unwrap();
        assert_eq!(pins.len(), 2);
        assert_eq!(pins[0], parse_tls_pin_hex(p1).unwrap()[0]);
        assert_eq!(pins[1], parse_tls_pin_hex(p2).unwrap()[0]);
        // Duplicates are kept once.
        assert_eq!(parse_tls_pin_hex(&format!("{p1}{p1}")).unwrap().len(), 1);
        // Four pins are the limit.
        let four: String = (1..=4).map(|i| format!("{i:064x}")).collect();
        assert_eq!(parse_tls_pin_hex(&four).unwrap().len(), 4);
        let five: String = (1..=5).map(|i| format!("{i:064x}")).collect();
        assert!(parse_tls_pin_hex(&five).is_err());
        assert!(parse_tls_pin_hex("").is_err());
    }

    #[test]
    fn pinned_verifier_accepts_current_or_backup_and_rejects_wrong_pin() {
        use rustls::client::danger::ServerCertVerifier;
        use sha2::{Digest, Sha256};
        let cert_bytes = b"synthetic-leaf-der-bytes-for-moonshine-pin-test".to_vec();
        let live_pin: [u8; 32] = Sha256::digest(&cert_bytes).into();
        let backup_pin = [0x11u8; 32];
        let wrong_pin = [0x22u8; 32];
        let cert_der = rustls::pki_types::CertificateDer::from(cert_bytes);
        let server = rustls::pki_types::ServerName::try_from("testnet.lightwalletd.com").unwrap();
        let now = rustls::pki_types::UnixTime::now();
        for pins in [vec![live_pin, backup_pin], vec![backup_pin, live_pin]] {
            let v = PinnedVerifier {
                pinned_sha256: pins,
            };
            assert!(
                v.verify_server_cert(&cert_der, &[], &server, &[], now)
                    .is_ok()
            );
        }
        let v_wrong = PinnedVerifier {
            pinned_sha256: vec![wrong_pin, backup_pin],
        };
        let err = v_wrong
            .verify_server_cert(&cert_der, &[], &server, &[], now)
            .unwrap_err();
        assert_eq!(
            err,
            rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)
        );
    }

    #[test]
    fn parse_tls_pin_hex_validates_length_and_chars() {
        let valid = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";
        let pins = parse_tls_pin_hex(valid).unwrap();
        assert_eq!(pins.len(), 1);
        let bytes = pins[0];
        assert_eq!(bytes[0], 0xaa);
        assert_eq!(bytes[31], 0x99);
        let colon_fmt = "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99";
        assert_eq!(parse_tls_pin_hex(colon_fmt).unwrap(), vec![bytes]);
        assert!(parse_tls_pin_hex("short").is_err());
        assert!(parse_tls_pin_hex(&format!("{valid}00")).is_err());
        // A stray character is an error, not silently dropped.
        assert!(parse_tls_pin_hex(&format!("{valid}z")).is_err());
        assert!(parse_tls_pin_hex(&format!("sha256={valid}")).is_err());
    }

    #[test]
    fn checkpoint_chunk_budget_rejects_oversized_stream() {
        let mut total = 0usize;
        let mut count = 0usize;
        let small = proto::CheckpointSnapshot {
            tree_data: vec![0u8; 1024],
            ..Default::default()
        };
        assert!(check_checkpoint_chunk_budget(&mut total, &mut count, &small).is_ok());
        assert_eq!(total, 1024);
        assert_eq!(count, 1);

        let huge = proto::CheckpointSnapshot {
            tree_data: vec![0u8; MAX_CHECKPOINT_SNAPSHOT_BYTES],
            ..Default::default()
        };
        assert!(
            check_checkpoint_chunk_budget(&mut total, &mut count, &huge).is_err(),
            "oversized checkpoint snapshot stream must be rejected"
        );
    }

    #[test]
    fn range_counts_wire_bounds_are_enforced() {
        let one = |blocks| proto::OmrRangeCount { total: 1, blocks };
        assert_eq!(
            range_counts_from_wire(vec![one(vec![]), one(vec![0; 1024])])
                .unwrap()
                .len(),
            2
        );
        let too_many = vec![one(vec![]); MAX_RANGE_COUNTS + 1];
        assert!(range_counts_from_wire(too_many).is_err());
        assert!(range_counts_from_wire(vec![one(vec![1; 10])]).is_err());
        assert!(range_counts_from_wire(vec![one(vec![1; 1023])]).is_err());
        assert!(range_counts_from_wire(vec![one(vec![1; 1025])]).is_err());
    }

    #[test]
    fn directory_entries_wire_bounds_are_enforced() {
        let pk_wire = blackhawk_unifomr::CLUE_PK_WIRE_LEN;
        let proof_wire = blackhawk_unifomr::OWNERSHIP_PROOF_LEN;
        let good = |n: u8| proto::ClueKeyEntry {
            payment_pubkey: vec![n; 32],
            clue_public_key: vec![0x5A; pk_wire],
            key_version: 1,
            ownership_proof: vec![0x01; proof_wire],
        };
        assert_eq!(directory_entries_from_wire(vec![good(1)]).unwrap().len(), 1);
        let max = blackhawk_unifomr::MAX_DIRECTORY_ENTRIES;
        assert!(directory_entries_from_wire(vec![good(1); max + 1]).is_err());
        let mut bad = good(1);
        bad.key_version = 0;
        assert!(directory_entries_from_wire(vec![bad]).is_err());
        let mut bad = good(1);
        bad.payment_pubkey.pop();
        assert!(directory_entries_from_wire(vec![bad]).is_err());
        let mut bad = good(1);
        bad.clue_public_key.pop();
        assert!(directory_entries_from_wire(vec![bad]).is_err());
        let mut bad = good(1);
        bad.ownership_proof.pop();
        assert!(directory_entries_from_wire(vec![bad]).is_err());
        let mut bad = good(1);
        bad.ownership_proof.push(0);
        assert!(directory_entries_from_wire(vec![bad]).is_err());
    }

    #[test]
    fn grpc_connect_timeout_extends_for_tor() {
        assert_eq!(grpc_connect_timeout(false), GRPC_CONNECT_TIMEOUT);
        assert_eq!(grpc_connect_timeout(true), GRPC_TOR_CONNECT_TIMEOUT);
        assert!(grpc_connect_timeout(true) >= std::time::Duration::from_secs(90));
        assert!(grpc_connect_timeout(true) > grpc_connect_timeout(false));
    }

    #[test]
    fn send_response_checks_error_and_clue_accepted_for_primary_and_extra() {
        let ok_resp = proto::SendResponse {
            tx_hash: vec![0x11; 32],
            error: String::new(),
            clue_accepted: true,
        };
        check_send_response_error(&ok_resp).unwrap();
        check_send_clue_accepted(&ok_resp, &[1, 2], &[]).unwrap();

        let zero_err = proto::SendResponse {
            error: "0".into(),
            ..ok_resp.clone()
        };
        check_send_response_error(&zero_err).unwrap();

        let rpc_err = proto::SendResponse {
            error: "bad proof".into(),
            ..ok_resp.clone()
        };
        assert_eq!(
            check_send_response_error(&rpc_err).unwrap_err(),
            "bad proof"
        );

        let rejected = proto::SendResponse {
            clue_accepted: false,
            ..ok_resp
        };
        // No clues attached -> clue_accepted=false is fine.
        check_send_clue_accepted(&rejected, &[], &[]).unwrap();
        // Primary clue attached -> rejected.
        let err = check_send_clue_accepted(&rejected, &[0xAA], &[]).unwrap_err();
        assert!(err.contains("clue_accepted=false"), "{err}");
        // Only extra_omr_clues attached (e.g. self change when recipient unregistered) -> rejected.
        let extra = vec![proto::OutputOmrClue {
            output_index: 1,
            omr_clue: vec![0xBB],
        }];
        let err = check_send_clue_accepted(&rejected, &[], &extra).unwrap_err();
        assert!(err.contains("clue_accepted=false"), "{err}");
        // Both primary and extra attached with clue_accepted=true -> accepted.
        let accepted = proto::SendResponse {
            clue_accepted: true,
            ..rejected
        };
        check_send_clue_accepted(&accepted, &[0xAA], &extra).unwrap();
    }
}
