use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Notify;
use tokio::time::timeout;

use crate::cert::{CERT_SERIALIZED_LEN, Cert};
use crate::client::{read_tcp_prefixed, write_tcp_prefixed};
use crate::crypto::compute_shared_key;
use crate::dns_wire::{
    DNS_TYPE_TXT, build_servfail_reply, build_txt_cert_reply, fqdn_lowercase,
    normalize_udp_response, parse_single_question,
};
use crate::error::{
    CLIENT_MAGIC_SIZE, DNS_DEFAULT_UDP_SIZE, DnsCryptError, KEY_SIZE, MIN_DNS_PACKET_SIZE,
};
use crate::packet::{EncryptedQuery, EncryptedResponse};

const DEFAULT_FIRST_READ_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(8);

#[async_trait]
pub trait DnsHandler: Send + Sync + 'static {
    async fn handle_dns(&self, query: &[u8], peer: SocketAddr) -> Result<Vec<u8>, DnsCryptError>;
}

pub struct Server {
    pub provider_name: String,
    pub resolver_cert: Cert,
    pub udp_size: usize,
    pub handler: Arc<dyn DnsHandler>,
    started: AtomicBool,
    shutdown_notify: Notify,
}

impl Server {
    pub fn new(
        provider_name: impl Into<String>,
        resolver_cert: Cert,
        handler: Arc<dyn DnsHandler>,
    ) -> Self {
        Self {
            provider_name: provider_name.into(),
            resolver_cert,
            udp_size: DNS_DEFAULT_UDP_SIZE,
            handler,
            started: AtomicBool::new(false),
            shutdown_notify: Notify::new(),
        }
    }

    pub fn validate(&self) -> Result<[u8; CERT_SERIALIZED_LEN], DnsCryptError> {
        if self.provider_name.is_empty() {
            return Err(DnsCryptError::ServerConfig(
                "ProviderName must be set".to_string(),
            ));
        }
        if !self.resolver_cert.verify_date() {
            return Err(DnsCryptError::ServerConfig(
                "ResolverCert date is not valid".to_string(),
            ));
        }
        self.resolver_cert.serialize()
    }

    pub fn shutdown(&self) -> Result<(), DnsCryptError> {
        if !self.started.swap(false, Ordering::SeqCst) {
            return Err(DnsCryptError::ServerNotStarted);
        }
        self.shutdown_notify.notify_waiters();
        Ok(())
    }

    pub async fn serve_udp(self: &Arc<Self>, socket: Arc<UdpSocket>) -> Result<(), DnsCryptError> {
        let cert_bytes = self.validate()?;
        self.started.store(true, Ordering::SeqCst);
        let buf_len = self.udp_size.max(DNS_DEFAULT_UDP_SIZE);
        let mut buf = vec![0u8; buf_len];

        loop {
            if !self.started.load(Ordering::SeqCst) {
                return Ok(());
            }
            let shutdown_fut = self.shutdown_notify.notified();
            let recv_res = tokio::select! {
                _ = shutdown_fut => return Ok(()),
                res = socket.recv_from(&mut buf) => res,
            };

            let (n, peer) = match recv_res {
                Ok(pair) => pair,
                Err(e) if !self.started.load(Ordering::SeqCst) => {
                    let _ = e;
                    return Ok(());
                }
                Err(e) => return Err(DnsCryptError::Io(e)),
            };

            if n < MIN_DNS_PACKET_SIZE {
                continue;
            }
            let pkt = buf[..n].to_vec();
            let srv = Arc::clone(self);
            let sock = Arc::clone(&socket);
            tokio::spawn(async move {
                if let Ok(Some(reply)) = srv.process_message(&pkt, peer, true, &cert_bytes).await {
                    let _ = sock.send_to(&reply, peer).await;
                }
            });
        }
    }

    pub async fn serve_tcp(self: &Arc<Self>, listener: TcpListener) -> Result<(), DnsCryptError> {
        let cert_bytes = self.validate()?;
        self.started.store(true, Ordering::SeqCst);

        loop {
            if !self.started.load(Ordering::SeqCst) {
                return Ok(());
            }
            let shutdown_fut = self.shutdown_notify.notified();
            let accept_res = tokio::select! {
                _ = shutdown_fut => return Ok(()),
                res = listener.accept() => res,
            };

            let (stream, peer) = match accept_res {
                Ok(pair) => pair,
                Err(e) if !self.started.load(Ordering::SeqCst) => {
                    let _ = e;
                    return Ok(());
                }
                Err(e) => return Err(DnsCryptError::Io(e)),
            };

            let srv = Arc::clone(self);
            tokio::spawn(async move {
                let _ = srv.handle_tcp_conn(stream, peer, &cert_bytes).await;
            });
        }
    }

    async fn handle_tcp_conn(
        self: &Arc<Self>,
        mut stream: TcpStream,
        peer: SocketAddr,
        cert_bytes: &[u8; CERT_SERIALIZED_LEN],
    ) -> Result<(), DnsCryptError> {
        let mut read_timeout = DEFAULT_FIRST_READ_TIMEOUT;
        while self.started.load(Ordering::SeqCst) {
            let shutdown_fut = self.shutdown_notify.notified();
            let msg = tokio::select! {
                _ = shutdown_fut => return Ok(()),
                res = timeout(read_timeout, read_tcp_prefixed(&mut stream)) => {
                    match res {
                        Ok(Ok(m)) => m,
                        Ok(Err(e)) => return Err(e),
                        Err(_) => return Err(DnsCryptError::Io(io::Error::new(io::ErrorKind::TimedOut, "tcp read timeout"))),
                    }
                }
            };

            if msg.len() < MIN_DNS_PACKET_SIZE {
                return Err(DnsCryptError::TooShort);
            }
            if let Some(reply) = self.process_message(&msg, peer, false, cert_bytes).await? {
                write_tcp_prefixed(&mut stream, &reply).await?;
            }
            read_timeout = DEFAULT_TCP_IDLE_TIMEOUT;
        }
        Ok(())
    }

    async fn process_message(
        &self,
        wire: &[u8],
        peer: SocketAddr,
        is_udp: bool,
        cert_bytes: &[u8; CERT_SERIALIZED_LEN],
    ) -> Result<Option<Vec<u8>>, DnsCryptError> {
        if wire[..CLIENT_MAGIC_SIZE] != self.resolver_cert.client_magic {
            let reply = self.handle_handshake(wire, cert_bytes)?;
            return Ok(Some(reply));
        }

        let mut eq = EncryptedQuery::new(
            self.resolver_cert.es_version,
            self.resolver_cert.client_magic,
            [0u8; KEY_SIZE],
        );
        let plain_query = eq.decrypt(wire, &self.resolver_cert.resolver_sk)?;
        // Validate single-question query header
        let _ = parse_single_question(&plain_query)?;

        let raw_reply = match self.handler.handle_dns(&plain_query, peer).await {
            Ok(resp) => resp,
            Err(_) => match build_servfail_reply(&plain_query) {
                Some(sf) => sf,
                None => return Ok(None),
            },
        };

        let normalized = if is_udp {
            normalize_udp_response(&plain_query, &raw_reply)
        } else {
            raw_reply
        };

        let shared_key = compute_shared_key(
            eq.es_version,
            &self.resolver_cert.resolver_sk,
            &eq.client_pk,
        )?;
        let mut er = EncryptedResponse::new(eq.es_version, eq.nonce);
        let encrypted_reply = er.encrypt(&normalized, &shared_key)?;
        Ok(Some(encrypted_reply))
    }

    fn handle_handshake(
        &self,
        wire: &[u8],
        cert_bytes: &[u8; CERT_SERIALIZED_LEN],
    ) -> Result<Vec<u8>, DnsCryptError> {
        let (_txid, _qname_wire, qname_str, qtype) = parse_single_question(wire)?;
        let expected_provider = fqdn_lowercase(&self.provider_name);
        if qtype != DNS_TYPE_TXT || qname_str.to_ascii_lowercase() != expected_provider {
            return Err(DnsCryptError::InvalidQuery);
        }
        build_txt_cert_reply(wire, cert_bytes)
    }
}
