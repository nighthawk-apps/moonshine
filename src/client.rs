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

/// Moonshine's lightwallet proto. Major mismatches are fatal: 3.x has the
/// bucketed clue-key directory and fixed-shape message PIR.
pub const CLIENT_PROTO_VERSION: &str = "3.0.0";

/// True when the server version is missing or its major differs from this wallet.
pub fn proto_major_mismatch(server: &str, client: &str) -> bool {
    if server.is_empty() {
        return true;
    }
    let server_major = server.split('.').next().unwrap_or("0");
    let client_major = client.split('.').next().unwrap_or("0");
    server_major != client_major
}

/// UnifOMR detection keys are ~30.03 MiB on the wire (D=4096, n=1024,
/// single 60-bit Q_0). Keep headroom for digest responses.
const MAX_GRPC_MESSAGE_BYTES: usize = 160 * 1024 * 1024;

/// gRPC request timeout. Param2 v2 det-key upload (~30 MiB) + server-side FHE
/// detection + fixed-shape message PIR over Tor easily exceed tonic's default.
const GRPC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1800);
const GRPC_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const GRPC_TOR_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(90);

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

/// Chunk detection-key bytes the way `RegisterDetectionKey` expects. The
/// scan range travels later on `PoolDigestRequest`.
fn detection_key_chunks(
    detection_keys: Vec<Vec<u8>>,
) -> impl futures::Stream<Item = proto::DetectionKeyChunk> {
    let chunk_size = 1024 * 1024;
    let num_keys = detection_keys.len() as u32;
    async_stream::stream! {
        yield proto::DetectionKeyChunk {
            num_keys,
            data: vec![],
            key_done: false,
        };

        for key in detection_keys {
            let mut offset = 0;
            while offset < key.len() {
                let end_offset = std::cmp::min(offset + chunk_size, key.len());
                let chunk_data = key[offset..end_offset].to_vec();
                offset = end_offset;
                let is_last = offset == key.len();
                yield proto::DetectionKeyChunk {
                    num_keys: 0,
                    data: chunk_data,
                    key_done: is_last,
                };
            }
            if key.is_empty() {
                yield proto::DetectionKeyChunk {
                    num_keys: 0,
                    data: vec![],
                    key_done: true,
                };
            }
        }
    }
}

fn with_large_messages(
    client: DarkFiLightWalletClient<LwdService>,
) -> DarkFiLightWalletClient<LwdService> {
    client
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
}

fn new_lwd_client(channel: Channel) -> DarkFiLightWalletClient<LwdService> {
    with_large_messages(DarkFiLightWalletClient::new(channel))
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

/// SHA-256 of leaf certificate DER — rejects non-matching certs (S8).
#[derive(Debug)]
struct PinnedVerifier {
    pinned_sha256: [u8; 32],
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
        if hash.as_slice() == self.pinned_sha256 {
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

/// Parse a hex SHA-256 pin (64 hex chars) into 32 bytes. `:` separators and
/// whitespace (as printed by `openssl` and `print_tls_pin.sh`) are allowed;
/// any other character is an error rather than being silently dropped.
pub fn parse_tls_pin_hex(hex_str: &str) -> Result<[u8; 32], Box<dyn Error>> {
    if let Some(bad) = hex_str
        .chars()
        .find(|c| !c.is_ascii_hexdigit() && *c != ':' && !c.is_whitespace())
    {
        return Err(format!("tls_pin_sha256 contains a non-hex character '{bad}'").into());
    }
    let cleaned: String = hex_str.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if cleaned.len() != 64 {
        return Err(format!(
            "tls_pin_sha256 must be 64 hex chars (SHA-256), got {}",
            cleaned.len()
        )
        .into());
    }
    let bytes = hex::decode(&cleaned)?;
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(arr)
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
            let pin_hash = parse_tls_pin_hex(pin_hex)?;
            self.connect_with_pin(pin_hash).await?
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
        pin_hash: [u8; 32],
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
            let pin_hash = pin_hash;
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
                    pinned_sha256: pin_hash,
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

    /// Fetch OMR capabilities from the server.
    pub async fn get_omr_capabilities(&mut self) -> Result<proto::OmrCapabilities, Box<dyn Error>> {
        let mut client = self.rpc().await?;
        let response = client.get_omr_capabilities(proto::Empty {}).await?;
        Ok(response.into_inner())
    }

    /// Upload detection key(s) once per process. Height fields on the chunks
    /// are zero; the scan range is sent later on `PoolDigestRequest`.
    /// The handle is returned to the caller and must not be logged.
    pub async fn register_detection_key(
        &mut self,
        detection_keys: Vec<Vec<u8>>,
    ) -> Result<proto::DetectionKeyHandle, Box<dyn Error>> {
        let mut client = self.rpc().await?;
        let stream = detection_key_chunks(detection_keys);
        let response = client
            .register_detection_key(tonic::Request::new(stream))
            .await?;
        Ok(response.into_inner())
    }

    /// Digest over a padded window using a previously registered handle.
    pub async fn get_unif_omr_digest_from_pool(
        &mut self,
        handle: &[u8],
        start: u32,
        end: u32,
    ) -> Result<proto::OmrDigestResponse, Box<dyn Error>> {
        let mut client = self.rpc().await?;
        let response = client
            .get_unif_omr_digest_from_pool(proto::PoolDigestRequest {
                handle: handle.to_vec(),
                start_height: start,
                end_height: end,
            })
            .await?;
        Ok(response.into_inner())
    }

    /// UnifOMR Round 2: fixed-shape PIR over the digest window's messages.
    /// Returns every limb's stripe responses (`[limb][stripe]`), always
    /// `PIR_MESSAGE_LIMBS` of them, in order, with one bounded ciphertext per
    /// query stripe. `expected_end_hash` is the Round-1 `window_end_hash`:
    /// lightwalletd answers ABORTED if the window's chain changed since.
    pub async fn fetch_pir_messages(
        &mut self,
        query_ciphertexts: Vec<Vec<u8>>,
        start: u32,
        end: u32,
        expected_end_hash: Option<[u8; 32]>,
    ) -> Result<Vec<Vec<Vec<u8>>>, Box<dyn Error>> {
        let stripes = query_ciphertexts.len();
        check_pir_stripe_count(stripes)?;
        let mut client = self.rpc().await?;
        client = client.max_decoding_message_size(pir_chunk_max_bytes(stripes));
        let mut stream = client
            .fetch_pir_messages(proto::PirMessagesRequest {
                start_height: start,
                end_height: end,
                query_ciphertexts,
                expected_end_hash: expected_end_hash.map(|h| h.to_vec()).unwrap_or_default(),
            })
            .await?
            .into_inner();
        let limbs = darkfi_lightwalletd::unifomr::PIR_MESSAGE_LIMBS;
        let mut chunks = Vec::with_capacity(limbs);
        while let Some(chunk) = futures::StreamExt::next(&mut stream).await {
            if chunks.len() >= limbs {
                return Err(format!("FetchPirMessages sent more than {limbs} limbs").into());
            }
            chunks.push(chunk?);
        }
        assemble_pir_responses(&chunks, stripes).map_err(Into::into)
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

    /// Publish this wallet's UnifOMR clue public key for senders.
    ///
    /// `ownership_proof` is a Schnorr signature (darkfi-serial) over
    /// `b"DarkFi-UnifOMR-CluePK" || network || key_version (u64 LE)`
    ///  || payment_pubkey || clue_public_key` under the payment
    /// [`darkfi_sdk::crypto::SecretKey`] (binds network + monotonic version
    /// against replay).
    pub async fn register_clue_public_key(
        &mut self,
        payment_pubkey: Vec<u8>,
        clue_public_key: Vec<u8>,
        ownership_proof: Vec<u8>,
        key_version: u64,
    ) -> Result<(), Box<dyn Error>> {
        let mut client = self.rpc().await?;
        client
            .register_clue_public_key(proto::CluePublicKeyRegistration {
                payment_pubkey,
                clue_public_key,
                ownership_proof,
                key_version,
            })
            .await?;
        Ok(())
    }

    /// A recipient's clue-key registration, fetched privately: the server
    /// sees only the recipient's directory bucket. `None` when unregistered.
    /// The caller verifies the entry's ownership proof.
    pub async fn lookup_clue_key(
        &mut self,
        payment_pubkey: &[u8; 32],
    ) -> Result<Option<proto::ClueKeyEntry>, Box<dyn Error>> {
        let mut client = self.rpc().await?;
        client = client.max_decoding_message_size(clue_bucket_max_bytes());
        let bucket = darkfi_lightwalletd::unifomr::clue_key_bucket(payment_pubkey);
        let response = client
            .get_clue_key_bucket(proto::ClueKeyBucketRequest { bucket })
            .await?
            .into_inner();
        select_clue_key_entry(bucket, response.entries, payment_pubkey).map_err(Into::into)
    }
}

/// `FetchPirMessages` sends one query per stripe, and at most
/// [`darkfi_lightwalletd::unifomr::MAX_PIR_STRIPES`].
pub(crate) fn check_pir_stripe_count(stripes: usize) -> Result<(), String> {
    let max = darkfi_lightwalletd::unifomr::MAX_PIR_STRIPES;
    if stripes == 0 || stripes > max {
        return Err(format!(
            "FetchPirMessages needs 1..={max} stripe queries, got {stripes}"
        ));
    }
    Ok(())
}

/// gRPC decode cap for one `PirMessagesChunk` of `stripes` ciphertexts.
pub(crate) fn pir_chunk_max_bytes(stripes: usize) -> usize {
    let max = darkfi_lightwalletd::unifomr::MAX_PIR_RESPONSE_CIPHERTEXT_BYTES;
    stripes.saturating_mul(max + 8) + 16
}

/// One streamed `FetchPirMessages` chunk: the next limb, exactly one
/// ciphertext per query stripe, none empty and none over
/// [`darkfi_lightwalletd::unifomr::MAX_PIR_RESPONSE_CIPHERTEXT_BYTES`].
pub(crate) fn validate_pir_chunk(
    chunk: &proto::PirMessagesChunk,
    have: usize,
    stripes: usize,
) -> Result<(), String> {
    let limbs = darkfi_lightwalletd::unifomr::PIR_MESSAGE_LIMBS;
    if have >= limbs {
        return Err(format!("FetchPirMessages sent more than {limbs} limbs"));
    }
    if chunk.limb_index as usize != have {
        return Err(format!(
            "FetchPirMessages sent limb {} out of order (expected {have})",
            chunk.limb_index
        ));
    }
    if chunk.payload_ciphertexts.len() != stripes {
        return Err(format!(
            "FetchPirMessages limb {have} has {} ciphertexts (expected {stripes})",
            chunk.payload_ciphertexts.len()
        ));
    }
    let max = darkfi_lightwalletd::unifomr::MAX_PIR_RESPONSE_CIPHERTEXT_BYTES;
    if let Some(ct) = chunk
        .payload_ciphertexts
        .iter()
        .find(|ct| ct.is_empty() || ct.len() > max)
    {
        return Err(format!(
            "FetchPirMessages limb {have} ciphertext is {} bytes (1..={max})",
            ct.len()
        ));
    }
    Ok(())
}

/// Assemble a finished limb stream. Fewer or more than
/// [`darkfi_lightwalletd::unifomr::PIR_MESSAGE_LIMBS`] chunks is an error.
pub(crate) fn assemble_pir_responses(
    chunks: &[proto::PirMessagesChunk],
    stripes: usize,
) -> Result<Vec<Vec<Vec<u8>>>, String> {
    check_pir_stripe_count(stripes)?;
    let limbs = darkfi_lightwalletd::unifomr::PIR_MESSAGE_LIMBS;
    let mut responses = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        validate_pir_chunk(chunk, responses.len(), stripes)?;
        responses.push(chunk.payload_ciphertexts.clone());
    }
    if responses.len() != limbs {
        return Err(format!(
            "FetchPirMessages ended after {} of {limbs} limbs",
            responses.len()
        ));
    }
    Ok(responses)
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
/// broadcast that worked.
fn status_may_follow_a_broadcast(status: &tonic::Status) -> bool {
    use tonic::Code;
    let is_definitive_pre_broadcast = matches!(
        status.code(),
        Code::InvalidArgument
            | Code::ResourceExhausted
            | Code::Unimplemented
            | Code::Unauthenticated
            | Code::PermissionDenied
            | Code::FailedPrecondition
            | Code::OutOfRange
            | Code::NotFound
    );
    if is_definitive_pre_broadcast {
        return false;
    }
    // Only honor the "pre-broadcast" message substring on explicit pre-broadcast
    // codes — never on Unavailable, DeadlineExceeded, Internal, or Unknown.
    let allows_pre_broadcast_msg = matches!(
        status.code(),
        Code::InvalidArgument
            | Code::FailedPrecondition
            | Code::PermissionDenied
            | Code::Unauthenticated
            | Code::ResourceExhausted
            | Code::NotFound
    );
    !(allows_pre_broadcast_msg && status.message().contains("pre-broadcast"))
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

/// Most bytes one serialized clue-key entry may take on the wire, rounded up.
const MAX_CLUE_KEY_ENTRY_WIRE_BYTES: usize = 4 * 1024;

/// Maximum accepted byte length of a Schnorr `ownership_proof` in a clue-key entry.
pub(crate) const MAX_CLUE_OWNERSHIP_PROOF_BYTES: usize = 4096;

/// gRPC decode cap for `GetClueKeyBucket`.
pub(crate) fn clue_bucket_max_bytes() -> usize {
    darkfi_lightwalletd::unifomr::MAX_CLUE_BUCKET_ENTRIES * MAX_CLUE_KEY_ENTRY_WIRE_BYTES
}

/// `GetClueKeyBucket` before a sender uses an entry: at most
/// [`darkfi_lightwalletd::unifomr::MAX_CLUE_BUCKET_ENTRIES`] rows, each a
/// 32-byte payment key in `bucket`, a fixed-length clue key, `key_version >= 1`,
/// and no payment key twice.
pub(crate) fn validate_clue_key_bucket(
    bucket: u32,
    entries: &[proto::ClueKeyEntry],
) -> Result<(), String> {
    use std::collections::HashSet;

    let max = darkfi_lightwalletd::unifomr::MAX_CLUE_BUCKET_ENTRIES;
    if entries.len() > max {
        return Err(format!(
            "GetClueKeyBucket returned {} entries (max {max})",
            entries.len()
        ));
    }
    let wire = darkfi_lightwalletd::unifomr::CLUE_PK_WIRE_LEN;
    let mut seen: HashSet<[u8; 32]> = HashSet::with_capacity(entries.len());
    for (i, entry) in entries.iter().enumerate() {
        let pk = <[u8; 32]>::try_from(entry.payment_pubkey.as_slice()).map_err(|_| {
            format!(
                "GetClueKeyBucket entry {i}: payment_pubkey is {} bytes (expected 32)",
                entry.payment_pubkey.len()
            )
        })?;
        if entry.key_version == 0 {
            return Err(format!("GetClueKeyBucket entry {i}: key_version is 0"));
        }
        if entry.clue_public_key.len() != wire {
            return Err(format!(
                "GetClueKeyBucket entry {i}: clue_public_key is {} bytes (expected {wire})",
                entry.clue_public_key.len()
            ));
        }
        if entry.ownership_proof.len() > MAX_CLUE_OWNERSHIP_PROOF_BYTES {
            return Err(format!(
                "GetClueKeyBucket entry {i}: ownership_proof is {} bytes (max {MAX_CLUE_OWNERSHIP_PROOF_BYTES})",
                entry.ownership_proof.len()
            ));
        }
        if darkfi_lightwalletd::unifomr::clue_key_bucket(&pk) != bucket {
            return Err(format!(
                "GetClueKeyBucket entry {i} belongs to another bucket"
            ));
        }
        if !seen.insert(pk) {
            return Err(format!(
                "GetClueKeyBucket entry {i} repeats a payment_pubkey"
            ));
        }
    }
    Ok(())
}

/// The entry for `payment_pubkey` after [`validate_clue_key_bucket`].
pub(crate) fn select_clue_key_entry(
    bucket: u32,
    entries: Vec<proto::ClueKeyEntry>,
    payment_pubkey: &[u8; 32],
) -> Result<Option<proto::ClueKeyEntry>, String> {
    validate_clue_key_bucket(bucket, &entries)?;
    Ok(entries
        .into_iter()
        .find(|e| e.payment_pubkey.as_slice() == payment_pubkey.as_slice()))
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
        assert!(!proto_major_mismatch("3.0.0", CLIENT_PROTO_VERSION));
        assert!(!proto_major_mismatch("3.1.4", CLIENT_PROTO_VERSION));
        assert!(proto_major_mismatch("", CLIENT_PROTO_VERSION));
        assert!(proto_major_mismatch("2.2.0", CLIENT_PROTO_VERSION));
        assert!(proto_major_mismatch("4.0.0", CLIENT_PROTO_VERSION));
        assert_eq!(CLIENT_PROTO_VERSION, "3.0.0");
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
    fn parse_tls_pin_hex_validates_length_and_chars() {
        let valid = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";
        let bytes = parse_tls_pin_hex(valid).unwrap();
        assert_eq!(bytes[0], 0xaa);
        assert_eq!(bytes[31], 0x99);
        let colon_fmt = "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99";
        assert_eq!(parse_tls_pin_hex(colon_fmt).unwrap(), bytes);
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

    fn pir_chunk(limb_index: u32, stripes: usize, ct_len: usize) -> proto::PirMessagesChunk {
        proto::PirMessagesChunk {
            limb_index,
            payload_ciphertexts: vec![vec![0x11; ct_len]; stripes],
        }
    }

    #[test]
    fn pir_stream_rejects_bad_limb_truncation_and_oversize() {
        let max = darkfi_lightwalletd::unifomr::MAX_PIR_RESPONSE_CIPHERTEXT_BYTES;
        let limbs = darkfi_lightwalletd::unifomr::PIR_MESSAGE_LIMBS;
        assert!(check_pir_stripe_count(0).is_err());
        assert!(check_pir_stripe_count(darkfi_lightwalletd::unifomr::MAX_PIR_STRIPES + 1).is_err());
        check_pir_stripe_count(1).unwrap();

        let err = validate_pir_chunk(&pir_chunk(1, 1, 8), 0, 1).unwrap_err();
        assert!(err.contains("out of order"), "{err}");
        let err = validate_pir_chunk(&pir_chunk(0, 3, 8), 0, 1).unwrap_err();
        assert!(err.contains("3 ciphertexts"), "{err}");
        let err = validate_pir_chunk(&pir_chunk(0, 1, max + 1), 0, 1).unwrap_err();
        assert!(err.contains("ciphertext is"), "{err}");
        let err = validate_pir_chunk(&pir_chunk(0, 1, 0), 0, 1).unwrap_err();
        assert!(err.contains("ciphertext is 0"), "{err}");

        let err = assemble_pir_responses(&[pir_chunk(0, 1, 4)], 1).unwrap_err();
        assert!(err.contains("ended after 1"), "{err}");

        let full: Vec<_> = (0..limbs).map(|i| pir_chunk(i as u32, 1, 4)).collect();
        assert_eq!(assemble_pir_responses(&full, 1).unwrap().len(), limbs);
        let mut extra = full.clone();
        extra.push(pir_chunk(limbs as u32, 1, 4));
        assert!(assemble_pir_responses(&extra, 1).is_err());
    }

    fn payment_keys_in_bucket(bucket: u32, n: usize) -> Vec<[u8; 32]> {
        let mut out = Vec::with_capacity(n);
        let mut i = 0u32;
        while out.len() < n {
            let mut pk = [0u8; 32];
            pk[..4].copy_from_slice(&i.to_le_bytes());
            if darkfi_lightwalletd::unifomr::clue_key_bucket(&pk) == bucket {
                out.push(pk);
            }
            i += 1;
        }
        out
    }

    fn clue_entry(payment_pubkey: [u8; 32]) -> proto::ClueKeyEntry {
        proto::ClueKeyEntry {
            payment_pubkey: payment_pubkey.to_vec(),
            clue_public_key: vec![0x5A; darkfi_lightwalletd::unifomr::CLUE_PK_WIRE_LEN],
            key_version: 1,
            ownership_proof: vec![0x01; 64],
        }
    }

    #[test]
    fn clue_bucket_rejects_over_cap_duplicate_and_version_zero() {
        let bucket = 3u32;
        let max = darkfi_lightwalletd::unifomr::MAX_CLUE_BUCKET_ENTRIES;
        assert_eq!(max, 1024);
        let keys = payment_keys_in_bucket(bucket, max + 1);
        let mut entries: Vec<_> = keys.into_iter().map(clue_entry).collect();
        let err = validate_clue_key_bucket(bucket, &entries).unwrap_err();
        assert!(err.contains("1025 entries"), "{err}");
        entries.pop();
        validate_clue_key_bucket(bucket, &entries).unwrap();

        let dup_keys = payment_keys_in_bucket(bucket, 2);
        let mut substitute = clue_entry(dup_keys[0]);
        substitute.key_version = 2;
        let err = validate_clue_key_bucket(
            bucket,
            &[clue_entry(dup_keys[0]), clue_entry(dup_keys[1]), substitute],
        )
        .unwrap_err();
        assert!(err.contains("repeats a payment_pubkey"), "{err}");

        let mut zero = clue_entry(dup_keys[1]);
        zero.key_version = 0;
        let err = validate_clue_key_bucket(bucket, &[clue_entry(dup_keys[0]), zero]).unwrap_err();
        assert!(err.contains("key_version is 0"), "{err}");

        let found = select_clue_key_entry(
            bucket,
            vec![clue_entry(dup_keys[0]), clue_entry(dup_keys[1])],
            &dup_keys[1],
        )
        .unwrap()
        .unwrap();
        assert_eq!(found.payment_pubkey, dup_keys[1]);
    }

    #[test]
    fn clue_bucket_rejects_wrong_bucket_bad_clue_key_and_short_payment_key() {
        let bucket = 3u32;
        let keys = payment_keys_in_bucket(bucket, 1);
        let other = payment_keys_in_bucket(bucket.wrapping_add(1), 1);
        let err = validate_clue_key_bucket(bucket, &[clue_entry(other[0])]).unwrap_err();
        assert!(err.contains("another bucket"), "{err}");

        let mut bad_len = clue_entry(keys[0]);
        bad_len.clue_public_key.pop();
        let err = validate_clue_key_bucket(bucket, &[bad_len]).unwrap_err();
        assert!(err.contains("clue_public_key"), "{err}");
        assert!(err.contains("expected"), "{err}");

        let mut short_pay = clue_entry(keys[0]);
        short_pay.payment_pubkey.pop();
        let err = validate_clue_key_bucket(bucket, &[short_pay]).unwrap_err();
        assert!(err.contains("payment_pubkey"), "{err}");
        assert!(err.contains("31 bytes"), "{err}");

        let mut long_pay = clue_entry(keys[0]);
        long_pay.payment_pubkey.push(0xFF);
        let err = validate_clue_key_bucket(bucket, &[long_pay]).unwrap_err();
        assert!(err.contains("payment_pubkey"), "{err}");
        assert!(err.contains("33 bytes"), "{err}");
    }

    #[test]
    fn clue_bucket_rejects_oversized_ownership_proof() {
        let bucket = 3u32;
        let keys = payment_keys_in_bucket(bucket, 1);

        let mut at_cap = clue_entry(keys[0]);
        at_cap.ownership_proof = vec![0x01; MAX_CLUE_OWNERSHIP_PROOF_BYTES];
        validate_clue_key_bucket(bucket, &[at_cap]).unwrap();

        let mut over_cap = clue_entry(keys[0]);
        over_cap.ownership_proof = vec![0x01; MAX_CLUE_OWNERSHIP_PROOF_BYTES + 1];
        let err = validate_clue_key_bucket(bucket, &[over_cap]).unwrap_err();
        assert!(err.contains("ownership_proof"), "{err}");
        assert!(err.contains("4097 bytes"), "{err}");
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
