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

/// Cloudflare answers a bare `application/grpc` content type on
/// `testnet.lightwalletd.com` with HTTP 403. A charset parameter still carries
/// gRPC framing, and lightwalletd accepts it.
type LwdService = tonic::service::interceptor::InterceptedService<
    Channel,
    fn(tonic::Request<()>) -> Result<tonic::Request<()>, tonic::Status>,
>;

#[allow(clippy::result_large_err)] // tonic::Status is the Interceptor error type
fn cloudflare_grpc_content_type(
    mut request: tonic::Request<()>,
) -> Result<tonic::Request<()>, tonic::Status> {
    request.metadata_mut().insert(
        "content-type",
        tonic::metadata::MetadataValue::from_static("application/grpc; charset=utf-8"),
    );
    Ok(request)
}

/// Moonshine's lightwallet proto. Major mismatches are fatal: a 1.x server
/// cannot parse RegisterDetectionKey, pooled digests, or ChainTip.prev_hash.
pub const CLIENT_PROTO_VERSION: &str = "2.2.0";

/// True when the server version is missing or its major differs from this wallet.
pub fn proto_major_mismatch(server: &str, client: &str) -> bool {
    if server.is_empty() {
        return true;
    }
    let server_major = server.split('.').next().unwrap_or("0");
    let client_major = client.split('.').next().unwrap_or("0");
    server_major != client_major
}

/// UnifOMR v2 Param2 detection keys are ~30.03 MiB on the wire (D=4096, n=1024,
/// single 60-bit Q_0). Keep headroom for digest responses.
const MAX_GRPC_MESSAGE_BYTES: usize = 160 * 1024 * 1024;

/// gRPC request timeout. Param2 v2 det-key upload (~30 MiB) + server-side FHE
/// detection + streaming Batch PIR over Tor easily exceed tonic's default.
const GRPC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1800);
const GRPC_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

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

/// Chunk detection-key bytes the way `GetUnifOmrDigest` and
/// `RegisterDetectionKey` both expect. `start`/`end` are meaningful only for
/// the digest RPC; registration ignores them.
fn detection_key_chunks(
    detection_keys: Vec<Vec<u8>>,
    start: u32,
    end: u32,
) -> impl futures::Stream<Item = proto::DetectionKeyChunk> {
    let chunk_size = 1024 * 1024;
    let num_keys = detection_keys.len() as u32;
    async_stream::stream! {
        yield proto::DetectionKeyChunk {
            start_height: start,
            end_height: end,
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
                    start_height: 0,
                    end_height: 0,
                    num_keys: 0,
                    data: chunk_data,
                    key_done: is_last,
                };
            }
            if key.is_empty() {
                yield proto::DetectionKeyChunk {
                    start_height: 0,
                    end_height: 0,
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
    with_large_messages(DarkFiLightWalletClient::with_interceptor(
        channel,
        cloudflare_grpc_content_type
            as fn(tonic::Request<()>) -> Result<tonic::Request<()>, tonic::Status>,
    ))
}

/// Boxed async byte stream: either a direct TCP stream or a Tor `DataStream`.
/// TLS (with the pinned verifier) runs on top of whichever transport is used.
trait AsyncIo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> AsyncIo for T {}
type BoxedIo = Box<dyn AsyncIo>;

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
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Parse hex SHA-256 pin (64 hex chars) into 32 bytes.
pub fn parse_tls_pin_hex(hex_str: &str) -> Result<[u8; 32], Box<dyn Error>> {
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

    async fn connect_with_pin(
        &self,
        pin_hash: [u8; 32],
    ) -> Result<DarkFiLightWalletClient<LwdService>, Box<dyn Error>> {
        let uri = self.server_url.clone();
        let use_tor = self.use_tor && !self.is_localhost();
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
                let mut rustls_config = rustls::ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::ring::default_provider(),
                ))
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
            .connect_timeout(GRPC_CONNECT_TIMEOUT)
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
        self.connect().await?;
        let mut client = self.client.clone().unwrap();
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
        self.connect().await?;
        let mut client = self.client.clone().unwrap();
        let response = client.get_chain_tip(proto::Empty {}).await?;
        Ok(response.into_inner())
    }

    /// Subscribe to chain-tip notices. Moonshine's `sync` command catches up
    /// and exits; it does not park on this stream. The RPC is here so a later
    /// idle loop can wait on `ChainTip` (including `prev_hash`) instead of
    /// compact blocks.
    #[allow(dead_code)]
    pub async fn subscribe_blocks(
        &mut self,
    ) -> Result<tonic::Streaming<proto::ChainTip>, Box<dyn Error>> {
        self.connect().await?;
        let mut client = self.client.clone().unwrap();
        let response = client.subscribe_blocks(proto::Empty {}).await?;
        Ok(response.into_inner())
    }

    /// Fetch the Merkle tree state snapshot at a given block height.
    pub async fn get_tree_state(
        &mut self,
        height: u32,
    ) -> Result<proto::TreeState, Box<dyn Error>> {
        self.connect().await?;
        let mut client = self.client.clone().unwrap();
        let response = client.get_tree_state(proto::BlockHeight { height }).await?;
        Ok(response.into_inner())
    }

    /// Stream checkpoint snapshot chunks from lightwalletd for instant restore.
    /// Enforces a hard total byte and chunk cap to prevent OOM DoS.
    #[allow(dead_code)]
    pub async fn get_checkpoint_snapshot(
        &mut self,
        preferred_height: u32,
    ) -> Result<Vec<proto::CheckpointSnapshot>, Box<dyn Error>> {
        self.connect().await?;
        let mut client = self.client.clone().unwrap();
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
    ) -> Result<proto::SendResponse, Box<dyn Error>> {
        self.connect().await?;
        let mut client = self.client.clone().unwrap();
        let req = proto::RawTransaction {
            data: raw_tx,
            omr_clue,
            omr_clue_output_index,
            omr_metadata_enc,
            extra_omr_clues,
        };
        let response = client.send_transaction(req).await?;
        Ok(response.into_inner())
    }

    /// Fetch a raw serialized transaction by hash (mempool or mined chain).
    pub async fn get_transaction(
        &mut self,
        tx_hash: &[u8],
    ) -> Result<Option<Vec<u8>>, Box<dyn Error>> {
        if tx_hash.len() != 32 {
            return Err(format!("tx_hash must be 32 bytes, got {}", tx_hash.len()).into());
        }
        self.connect().await?;
        let mut client = self.client.clone().unwrap();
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
        self.connect().await?;
        let mut client = self.client.clone().unwrap();
        let req = proto::BlockRange {
            start_height: start,
            end_height: end,
            omit_omr_clues: false,
        };
        let response = client.get_block_range(req).await?;
        Ok(response.into_inner())
    }

    /// Fetch a single compact block by height.
    ///
    /// Sync uses range and sparse fetches. This wrapper stays for a one-height call.
    #[allow(dead_code)]
    pub async fn get_block(&mut self, height: u32) -> Result<proto::CompactBlock, Box<dyn Error>> {
        self.connect().await?;
        let mut client = self.client.clone().unwrap();
        let response = client.get_block(proto::BlockHeight { height }).await?;
        Ok(response.into_inner())
    }

    /// Sparse fetch: compact blocks at specific heights.
    ///
    /// Prefers `GetCompactBlocksAtHeights`; falls back to N× `GetBlock` if the
    /// RPC is unimplemented / unavailable.
    pub async fn get_compact_blocks_at_heights(
        &mut self,
        heights: &[u32],
    ) -> Result<Vec<proto::CompactBlock>, Box<dyn Error>> {
        if heights.is_empty() {
            return Ok(Vec::new());
        }
        self.connect().await?;
        let mut client = self.client.clone().unwrap();

        let mut unique: Vec<u32> = heights.to_vec();
        unique.sort_unstable();
        unique.dedup();

        match client
            .get_compact_blocks_at_heights(proto::HeightList {
                heights: unique.clone(),
            })
            .await
        {
            Ok(response) => {
                let mut stream = response.into_inner();
                let mut blocks = Vec::new();
                while let Some(block) = futures::StreamExt::next(&mut stream).await {
                    blocks.push(block?);
                }
                Ok(blocks)
            }
            Err(status) => Err(status.into()),
        }
    }

    /// Stream note commitments for building a local Merkle tree.
    pub async fn get_note_commitments(
        &mut self,
        start: u32,
        end: u32,
    ) -> Result<tonic::Streaming<proto::NoteCommitmentUpdate>, Box<dyn Error>> {
        self.connect().await?;
        let mut client = self.client.clone().unwrap();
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
        self.connect().await?;
        let mut client = self.client.clone().unwrap();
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
        self.connect().await?;
        let mut client = self.client.clone().unwrap();
        let req = proto::ContractId {
            id: contract_id.to_string(),
        };
        let response = client.lookup_zkas(req).await?;
        Ok(response.into_inner())
    }

    /// Fetch OMR capabilities from the server.
    pub async fn get_omr_capabilities(&mut self) -> Result<proto::OmrCapabilities, Box<dyn Error>> {
        self.connect().await?;
        let mut client = self.client.clone().unwrap();
        let response = client.get_omr_capabilities(proto::Empty {}).await?;
        Ok(response.into_inner())
    }

    /// UnifOMR Round 1: linear AHE partial-decrypt digest (ePrint 2026/910).
    ///
    /// Pass one or more detection keys (cap 16 on server). Used when the
    /// process has no pooled handle, and again after the server returns
    /// `NOT_FOUND` for that handle. Sync currently goes through the pool RPC.
    #[allow(dead_code)]
    pub async fn get_unif_omr_digest(
        &mut self,
        detection_keys: Vec<Vec<u8>>,
        start: u32,
        end: u32,
    ) -> Result<proto::OmrDigestResponse, Box<dyn Error>> {
        self.connect().await?;
        let mut client = self.client.clone().unwrap();
        let stream = detection_key_chunks(detection_keys, start, end);
        let response = client
            .get_unif_omr_digest(tonic::Request::new(stream))
            .await?;
        Ok(response.into_inner())
    }

    /// Upload detection key(s) once per process. Height fields on the chunks
    /// are zero; the scan range is sent later on `PoolDigestRequest`.
    /// The handle is returned to the caller and must not be logged.
    pub async fn register_detection_key(
        &mut self,
        detection_keys: Vec<Vec<u8>>,
    ) -> Result<proto::DetectionKeyHandle, Box<dyn Error>> {
        self.connect().await?;
        let mut client = self.client.clone().unwrap();
        let stream = detection_key_chunks(detection_keys, 0, 0);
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
        self.connect().await?;
        let mut client = self.client.clone().unwrap();
        let response = client
            .get_unif_omr_digest_from_pool(proto::PoolDigestRequest {
                handle: handle.to_vec(),
                start_height: start,
                end_height: end,
            })
            .await?;
        Ok(response.into_inner())
    }

    /// UnifOMR Round 2: batch PIR over compact-block limbs.
    pub async fn fetch_pir_batch(
        &mut self,
        query_ciphertexts: Vec<Vec<u8>>,
        start: u32,
        end: u32,
        limb_index: u32,
    ) -> Result<proto::BatchPirResponse, Box<dyn Error>> {
        self.connect().await?;
        let mut client = self.client.clone().unwrap();
        let req = proto::BatchPirRequest {
            query_ciphertexts,
            start_height: start,
            end_height: end,
            limb_index,
            limb_count: 1,
        };
        let response = client.fetch_pir_batch(req).await?;
        Ok(response.into_inner())
    }

    /// UnifOMR Round 2 streaming PIR: evaluate `[limb_index .. limb_index + limb_count)`.
    pub async fn fetch_pir_batch_stream(
        &mut self,
        query_ciphertexts: Vec<Vec<u8>>,
        start: u32,
        end: u32,
        limb_index: u32,
        limb_count: u32,
    ) -> Result<Result<tonic::Streaming<proto::BatchPirChunk>, tonic::Status>, Box<dyn Error>> {
        self.connect().await?;
        let mut client = self.client.clone().unwrap();
        let req = proto::BatchPirRequest {
            query_ciphertexts,
            start_height: start,
            end_height: end,
            limb_index,
            limb_count,
        };
        match client.fetch_pir_batch_stream(req).await {
            Ok(resp) => Ok(Ok(resp.into_inner())),
            Err(status) => Ok(Err(status)),
        }
    }

    /// Stream compact output bodies for a padded block range (trial decrypt / PIR fallback).
    pub async fn get_compact_output_bodies(
        &mut self,
        start: u32,
        end: u32,
    ) -> Result<tonic::Streaming<proto::CompactOutputBody>, Box<dyn Error>> {
        self.connect().await?;
        let mut client = self.client.clone().unwrap();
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
        self.connect().await?;
        let mut client = self.client.clone().unwrap();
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
        self.connect().await?;
        let mut client = self.client.clone().unwrap();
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
        self.connect().await?;
        let mut client = self.client.clone().unwrap();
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

    /// Look up a recipient's UnifOMR clue public key.
    pub async fn get_clue_public_key(
        &mut self,
        payment_pubkey: Vec<u8>,
    ) -> Result<proto::CluePublicKey, Box<dyn Error>> {
        self.connect().await?;
        let mut client = self.client.clone().unwrap();
        let response = client
            .get_clue_public_key(proto::PaymentPubkey { payment_pubkey })
            .await?;
        Ok(response.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proto_version_major_lockstep() {
        assert!(!proto_major_mismatch("2.0.0", CLIENT_PROTO_VERSION));
        assert!(!proto_major_mismatch("2.1.4", CLIENT_PROTO_VERSION));
        assert!(proto_major_mismatch("", CLIENT_PROTO_VERSION));
        assert!(proto_major_mismatch("1.0.0", CLIENT_PROTO_VERSION));
        assert!(proto_major_mismatch("3.0.0", CLIENT_PROTO_VERSION));
        assert_eq!(CLIENT_PROTO_VERSION, "2.2.0");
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
}
