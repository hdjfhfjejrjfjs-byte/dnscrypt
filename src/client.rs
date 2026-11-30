use std::io;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use sing::{CancelToken, Dialer, PacketBuf, Socksaddr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

use crate::cert::{CERT_SERIALIZED_LEN, Cert, unpack_txt_string};
use crate::crypto::{compute_shared_key, generate_x25519_keypair};
use crate::dns_wire::{build_txt_query, parse_txt_answers};
use crate::error::{
    DNS_DEFAULT_UDP_SIZE, DNS_MAX_MSG_SIZE, DNS_MIN_MSG_SIZE, DnsCryptError, KEY_SIZE,
};
use crate::packet::{EncryptedQuery, EncryptedResponse};
use crate::stamp::{ServerStamp, StampProtoType};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TransportProtocol {
    #[default]
    Udp,
    Tcp,
}

#[derive(Debug, Clone)]
pub struct ResolverInfo {
    pub secret_key: [u8; KEY_SIZE],
    pub public_key: [u8; KEY_SIZE],
    pub server_public_key: Vec<u8>,
    pub server_address: String,
    pub provider_name: String,
    pub resolver_cert: Cert,
    pub shared_key: [u8; KEY_SIZE],
}

#[derive(Clone)]
pub struct Client {
    pub proto: TransportProtocol,
    pub timeout_duration: Duration,
    pub udp_size: usize,
    pub dialer: Option<Arc<dyn Dialer>>,
}

impl Default for Client {
    fn default() -> Self {
        Self {
            proto: TransportProtocol::Udp,
            timeout_duration: Duration::from_secs(10),
            udp_size: 0,
            dialer: None,
        }
    }
}

impl Client {
    pub fn new(proto: TransportProtocol, timeout_duration: Duration) -> Self {
        Self {
            proto,
            timeout_duration,
            udp_size: 0,
            dialer: None,
        }
    }

    pub fn with_dialer(mut self, dialer: Arc<dyn Dialer>) -> Self {
        self.dialer = Some(dialer);
        self
    }

    pub fn with_udp_size(mut self, udp_size: usize) -> Self {
        self.udp_size = udp_size;
        self
    }

    pub async fn dial(&self, stamp_str: &str) -> Result<ResolverInfo, DnsCryptError> {
        let stamp = ServerStamp::parse(stamp_str)?;
        if stamp.proto != StampProtoType::DnsCrypt {
            return Err(DnsCryptError::InvalidDnsStamp(format!(
                "expected DNSCrypt stamp, got {}",
                stamp.proto
            )));
        }
        self.dial_stamp(&stamp).await
    }

    pub async fn dial_stamp(&self, stamp: &ServerStamp) -> Result<ResolverInfo, DnsCryptError> {
        if stamp.proto != StampProtoType::DnsCrypt {
            return Err(DnsCryptError::InvalidDnsStamp(format!(
                "expected DNSCrypt stamp, got {}",
                stamp.proto
            )));
        }
        let (secret_key, public_key) = generate_x25519_keypair();
        let cert = self.fetch_cert(stamp).await?;
        let shared_key = compute_shared_key(cert.es_version, &secret_key, &cert.resolver_pk)?;
        Ok(ResolverInfo {
            secret_key,
            public_key,
            server_public_key: stamp.server_pk.clone(),
            server_address: stamp.dial_address(),
            provider_name: stamp.provider_name.clone(),
            resolver_cert: cert,
            shared_key,
        })
    }

    pub async fn exchange(
        &self,
        dns_query: &[u8],
        resolver_info: &ResolverInfo,
    ) -> Result<Vec<u8>, DnsCryptError> {
        let encrypted = self.encrypt_query(dns_query, resolver_info)?;
        let raw_resp = timeout(
            self.effective_timeout(),
            self.send_and_recv(&resolver_info.server_address, &encrypted, self.effective_udp_size()),
        )
        .await
        .map_err(|_| DnsCryptError::Io(io::Error::new(io::ErrorKind::TimedOut, "exchange timeout")))??;

        self.decrypt_response(&raw_resp, resolver_info)
    }

    pub async fn exchange_stream<S>(
        &self,
        stream: &mut S,
        dns_query: &[u8],
        resolver_info: &ResolverInfo,
    ) -> Result<Vec<u8>, DnsCryptError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let encrypted = self.encrypt_query(dns_query, resolver_info)?;
        let raw_resp = timeout(self.effective_timeout(), async {
            write_tcp_prefixed(stream, &encrypted).await?;
            read_tcp_prefixed(stream).await
        })
        .await
        .map_err(|_| DnsCryptError::Io(io::Error::new(io::ErrorKind::TimedOut, "exchange timeout")))??;
        self.decrypt_response(&raw_resp, resolver_info)
    }

    pub fn encrypt_query(
        &self,
        dns_query: &[u8],
        resolver_info: &ResolverInfo,
    ) -> Result<Vec<u8>, DnsCryptError> {
        let mut eq = EncryptedQuery::new(
            resolver_info.resolver_cert.es_version,
            resolver_info.resolver_cert.client_magic,
            resolver_info.public_key,
        );
        let wire = eq.encrypt(dns_query, &resolver_info.shared_key)?;
        if wire.len() > self.max_query_size() {
            return Err(DnsCryptError::QueryTooLarge);
        }
        Ok(wire)
    }

    pub fn decrypt_response(
        &self,
        wire_response: &[u8],
        resolver_info: &ResolverInfo,
    ) -> Result<Vec<u8>, DnsCryptError> {
        let mut er = EncryptedResponse::new(resolver_info.resolver_cert.es_version, [0u8; 24]);
        er.decrypt(wire_response, &resolver_info.shared_key)
    }

    async fn fetch_cert(&self, stamp: &ServerStamp) -> Result<Cert, DnsCryptError> {
        let provider_fqdn = if stamp.provider_name.ends_with('.') {
            stamp.provider_name.clone()
        } else {
            format!("{}.", stamp.provider_name)
        };
        let txt_query = build_txt_query(&provider_fqdn, DNS_DEFAULT_UDP_SIZE as u16)?;
        let dial_addr = stamp.dial_address();

        let raw_resp = timeout(
            self.effective_timeout(),
            self.send_and_recv(&dial_addr, &txt_query, DNS_DEFAULT_UDP_SIZE),
        )
        .await
        .map_err(|_| DnsCryptError::Io(io::Error::new(io::ErrorKind::TimedOut, "cert fetch timeout")))??;

        let txt_records = parse_txt_answers(&raw_resp)?;
        let mut best_cert: Option<Cert> = None;
        let mut last_err: Option<DnsCryptError> = None;

        for raw_txt in txt_records {
            let candidate_bytes = if raw_txt.len() >= CERT_SERIALIZED_LEN
                && &raw_txt[..4] == b"DNSC"
            {
                raw_txt
            } else if let Ok(s) = std::str::from_utf8(&raw_txt) {
                unpack_txt_string(s)
            } else {
                raw_txt
            };

            let cert = match Cert::deserialize(&candidate_bytes) {
                Ok(c) => c,
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            };
            if !cert.verify_date() {
                last_err = Some(DnsCryptError::InvalidDate);
                continue;
            }
            if !cert.verify_signature(&stamp.server_pk) {
                last_err = Some(DnsCryptError::InvalidCertSignature);
                continue;
            }

            if let Some(ref cur) = best_cert {
                if cert.serial < cur.serial {
                    continue;
                }
                if cert.serial == cur.serial && cert.es_version <= cur.es_version {
                    continue;
                }
            }
            best_cert = Some(cert);
        }

        if let Some(cert) = best_cert {
            Ok(cert)
        } else if let Some(err) = last_err {
            Err(err)
        } else {
            Err(DnsCryptError::FailedToFetchCert(format!(
                "no valid TXT records for provider {provider_fqdn}"
            )))
        }
    }

    async fn send_and_recv(
        &self,
        server_addr: &str,
        payload: &[u8],
        udp_buf_size: usize,
    ) -> Result<Vec<u8>, DnsCryptError> {
        let dest = Socksaddr::parse(server_addr);
        let cancel = CancelToken::new();

        match self.proto {
            TransportProtocol::Udp => {
                if let Some(ref dialer) = self.dialer {
                    let pkt_conn = dialer.listen_packet(&cancel, &dest).await?;
                    let out_pkt = PacketBuf::from_slice_with_headroom(
                        pkt_conn.front_headroom(),
                        payload,
                        pkt_conn.rear_headroom(),
                    );
                    pkt_conn.write_packet(out_pkt, &dest).await?;
                    let mut in_pkt = PacketBuf::with_size(udp_buf_size.max(DNS_DEFAULT_UDP_SIZE));
                    let _peer = pkt_conn.read_packet(&mut in_pkt).await?;
                    let _ = pkt_conn.close().await;
                    Ok(in_pkt.bytes().to_vec())
                } else {
                    let bind_addr = if server_addr.starts_with('[') {
                        "[::]:0"
                    } else {
                        "0.0.0.0:0"
                    };
                    let sock = UdpSocket::bind(bind_addr).await?;
                    sock.connect(server_addr).await?;
                    sock.send(payload).await?;
                    let mut buf = vec![0u8; udp_buf_size.max(DNS_MIN_MSG_SIZE)];
                    let n = sock.recv(&mut buf).await?;
                    buf.truncate(n);
                    Ok(buf)
                }
            }
            TransportProtocol::Tcp => {
                if let Some(ref dialer) = self.dialer {
                    let mut stream = dialer.dial_stream(&cancel, &dest).await?;
                    write_tcp_prefixed(&mut stream, payload).await?;
                    read_tcp_prefixed(&mut stream).await
                } else {
                    let mut stream = TcpStream::connect(server_addr).await?;
                    write_tcp_prefixed(&mut stream, payload).await?;
                    read_tcp_prefixed(&mut stream).await
                }
            }
        }
    }

    fn effective_timeout(&self) -> Duration {
        if self.timeout_duration.is_zero() {
            Duration::from_secs(10)
        } else {
            self.timeout_duration
        }
    }

    fn effective_udp_size(&self) -> usize {
        if self.udp_size > 0 {
            self.udp_size
        } else {
            DNS_MIN_MSG_SIZE
        }
    }

    fn max_query_size(&self) -> usize {
        match self.proto {
            TransportProtocol::Tcp => DNS_MAX_MSG_SIZE,
            TransportProtocol::Udp => self.effective_udp_size(),
        }
    }
}

/// High-level caching DNSCrypt resolver transport (`dns/transport/sdns.go` parity)
/// that caches the resolver certificate until `not_after`, forgets it on exchange failure
/// (handling certificate rotation), and supports network reset.
pub struct CachedClient {
    client: Client,
    stamp: ServerStamp,
    cached: Mutex<Option<Arc<ResolverInfo>>>,
    dial_lock: tokio::sync::Mutex<()>,
}

impl CachedClient {
    pub fn new(client: Client, stamp_str: &str) -> Result<Self, DnsCryptError> {
        let stamp = ServerStamp::parse(stamp_str)?;
        if stamp.proto != StampProtoType::DnsCrypt {
            return Err(DnsCryptError::InvalidDnsStamp(format!(
                "sdns: only DNSCrypt stamps are supported, this one is {}",
                stamp.proto
            )));
        }
        Ok(Self {
            client,
            stamp,
            cached: Mutex::new(None),
            dial_lock: tokio::sync::Mutex::new(()),
        })
    }

    pub async fn exchange(&self, dns_query: &[u8]) -> Result<Vec<u8>, DnsCryptError> {
        let info = self.resolver_info().await?;
        let res = self.client.exchange(dns_query, &info).await;
        if res.is_err() {
            self.forget(&info);
        }
        res
    }

    pub fn reset(&self) {
        *self.cached.lock() = None;
    }

    fn forget(&self, target: &Arc<ResolverInfo>) {
        let mut guard = self.cached.lock();
        if let Some(ref cur) = *guard
            && Arc::ptr_eq(cur, target)
        {
            *guard = None;
        }
    }

    async fn resolver_info(&self) -> Result<Arc<ResolverInfo>, DnsCryptError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as u32;

        if let Some(cur) = self.cached.lock().clone()
            && now < cur.resolver_cert.not_after
        {
            return Ok(cur);
        }

        let _guard = self.dial_lock.lock().await;
        if let Some(cur) = self.cached.lock().clone()
            && now < cur.resolver_cert.not_after
        {
            return Ok(cur);
        }

        let fresh = Arc::new(self.client.dial_stamp(&self.stamp).await?);
        *self.cached.lock() = Some(Arc::clone(&fresh));
        Ok(fresh)
    }
}

pub async fn write_tcp_prefixed<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &[u8],
) -> Result<(), DnsCryptError> {
    if msg.len() > DNS_MAX_MSG_SIZE {
        return Err(DnsCryptError::QueryTooLarge);
    }
    let mut frame = Vec::with_capacity(2 + msg.len());
    frame.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    frame.extend_from_slice(msg);
    writer.write_all(&frame).await?;
    Ok(())
}

pub async fn read_tcp_prefixed<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Vec<u8>, DnsCryptError> {
    let mut len_buf = [0u8; 2];
    reader.read_exact(&mut len_buf).await?;
    let pkt_len = u16::from_be_bytes(len_buf) as usize;
    let mut buf = vec![0u8; pkt_len];
    reader.read_exact(&mut buf).await?;
    Ok(buf)
}
