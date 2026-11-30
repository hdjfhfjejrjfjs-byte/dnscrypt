#![forbid(unsafe_code)]

pub mod cert;
pub mod client;
pub mod crypto;
pub mod dns_wire;
pub mod error;
pub mod packet;
pub mod server;
pub mod stamp;

pub use cert::{
    CERT_SERIALIZED_LEN, Cert, DNSCRYPT_V2_PREFIX, ResolverConfig, hex_decode_key,
    hex_encode_upper, pack_txt_string, unpack_txt_string,
};
pub use client::{
    CachedClient, Client, ResolverInfo, TransportProtocol, read_tcp_prefixed, write_tcp_prefixed,
};
pub use crypto::{
    compute_shared_key, generate_x25519_keypair, hchacha20, hsalsa20, pad_packet, secretbox_open,
    secretbox_seal, unpad_packet,
};
pub use error::{
    CERT_MAGIC, CLIENT_MAGIC_SIZE, CryptoConstruction, DNS_DEFAULT_UDP_SIZE, DNS_MAX_MSG_SIZE,
    DNS_MIN_MSG_SIZE, DnsCryptError, HALF_NONCE_SIZE, KEY_SIZE, MIN_DNS_PACKET_SIZE,
    MIN_UDP_QUESTION_SIZE, NONCE_SIZE, RESOLVER_MAGIC, RESOLVER_MAGIC_SIZE, SHARED_KEY_SIZE,
    TAG_SIZE,
};
pub use packet::{EncryptedQuery, EncryptedResponse};
pub use server::{DnsHandler, Server};
pub use stamp::{ServerStamp, StampProtoType};

#[cfg(test)]
mod tests {
    use std::io;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use async_trait::async_trait;
    use sing::{ArcPacketConn, BoxStream, CancelToken, Dialer, Socksaddr};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};

    use super::*;

    fn build_a_query(qname: &str, edns_udp_size: Option<u16>) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0x1234u16.to_be_bytes());
        out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
        out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&(u16::from(edns_udp_size.is_some())).to_be_bytes());

        for label in qname.trim_end_matches('.').split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0x00);
        out.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A
        out.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN

        if let Some(sz) = edns_udp_size {
            out.push(0x00);
            out.extend_from_slice(&41u16.to_be_bytes()); // OPT
            out.extend_from_slice(&sz.to_be_bytes());
            out.extend_from_slice(&0u32.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
        }
        out
    }

    fn build_a_response(query: &[u8], ips: &[Ipv4Addr]) -> Vec<u8> {
        let (txid, qname_wire, _, qtype) = dns_wire::parse_single_question(query).unwrap();
        let mut out = Vec::new();
        out.extend_from_slice(&txid.to_be_bytes());
        out.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&(ips.len() as u16).to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());

        out.extend_from_slice(&qname_wire);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());

        for ip in ips {
            out.extend_from_slice(&0xC00Cu16.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
            out.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
            out.extend_from_slice(&300u32.to_be_bytes()); // TTL
            out.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
            out.extend_from_slice(&ip.octets());
        }
        out
    }

    #[test]
    fn test_dns_stamp_roundtrip_and_opendns_cert_verification() {
        // 1. Google DoH stamp
        let doh_str = "sdns://AgUAAAAAAAAAAAAOZG5zLmdvb2dsZS5jb20NL2V4cGVyaW1lbnRhbA";
        let doh = ServerStamp::parse(doh_str).unwrap();
        assert_eq!(doh.to_string(), doh_str);
        assert_eq!(doh.proto, StampProtoType::DoH);
        assert_eq!(doh.provider_name, "dns.google.com");
        assert_eq!(doh.path, "/experimental");

        // 2. AdGuard DNSCrypt stamp
        let adg_str = "sdns://AQMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zkSV2LFsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20";
        let adg = ServerStamp::parse(adg_str).unwrap();
        assert_eq!(adg.to_string(), adg_str);
        assert_eq!(adg.proto, StampProtoType::DnsCrypt);
        assert_eq!(adg.provider_name, "2.dnscrypt.default.ns1.adguard.com");
        assert_eq!(adg.server_addr_str, "94.140.14.14:5443");
        assert_eq!(adg.dial_address(), "94.140.14.14:5443");
        assert_eq!(adg.server_pk.len(), 32);

        // 3. Real Cisco OpenDNS certificate deserialization & Ed25519 signature verification!
        let opendns_stamp_str = "sdns://AQAAAAAAAAAADjIwOC42Ny4yMjAuMjIwILc1EUAgbyJdPivYItf9aR6hwzzI1maNDL4Ev6vKQ_t5GzIuZG5zY3J5cHQtY2VydC5vcGVuZG5zLmNvbQ";
        let opendns_stamp = ServerStamp::parse(opendns_stamp_str).unwrap();
        assert_eq!(opendns_stamp.dial_address(), "208.67.220.220:443");

        let txt_raw = std::fs::read_to_string("testdata/dnscrypt-cert.opendns.txt").unwrap();
        let cert_bytes = unpack_txt_string(&txt_raw);
        assert_eq!(pack_txt_string(&cert_bytes), txt_raw);

        let cert = Cert::deserialize(&cert_bytes).unwrap();
        assert_eq!(cert.serial, 1_574_811_744);
        assert_eq!(cert.es_version, CryptoConstruction::XSalsa20Poly1305);
        assert_eq!(cert.not_before, 1_574_811_744);
        assert_eq!(cert.not_after, 1_606_347_744);
        assert!(cert.verify_date_at(1_580_000_000));
        assert!(cert.verify_signature(&opendns_stamp.server_pk));
    }

    #[test]
    fn test_secretbox_and_xsecretbox_roundtrip_and_tamper() {
        for construction in [
            CryptoConstruction::XSalsa20Poly1305,
            CryptoConstruction::XChacha20Poly1305,
        ] {
            let (sk_a, pk_a) = generate_x25519_keypair();
            let (sk_b, pk_b) = generate_x25519_keypair();
            let shared_a = compute_shared_key(construction, &sk_a, &pk_b).unwrap();
            let shared_b = compute_shared_key(construction, &sk_b, &pk_a).unwrap();
            assert_eq!(shared_a, shared_b);

            let mut nonce = [0u8; 24];
            for (i, b) in nonce.iter_mut().enumerate() {
                *b = (23 - i) as u8;
            }
            // Test multi-block (> 96 bytes) payload to cover block 0 + counter >= 1
            let plaintext: Vec<u8> = (0..300).map(|i| (i & 0xff) as u8).collect();
            let mut boxed = secretbox_seal(construction, &plaintext, &nonce, &shared_a).unwrap();
            let opened = secretbox_open(construction, &boxed, &nonce, &shared_b).unwrap();
            assert_eq!(opened, plaintext);

            boxed[0] ^= 0x01;
            assert!(secretbox_open(construction, &boxed, &nonce, &shared_b).is_err());
        }
    }

    struct FixedDnsHandler {
        ips: Vec<Ipv4Addr>,
    }

    #[async_trait]
    impl DnsHandler for FixedDnsHandler {
        async fn handle_dns(
            &self,
            query: &[u8],
            _peer: SocketAddr,
        ) -> Result<Vec<u8>, DnsCryptError> {
            Ok(build_a_response(query, &self.ips))
        }
    }

    struct CountingLocalDialer {
        stream_dials: AtomicUsize,
        packet_dials: AtomicUsize,
    }

    #[async_trait]
    impl Dialer for CountingLocalDialer {
        async fn dial_stream(
            &self,
            _cancel: &CancelToken,
            destination: &Socksaddr,
        ) -> io::Result<BoxStream> {
            self.stream_dials.fetch_add(1, Ordering::SeqCst);
            let sa = destination.socket_addr().unwrap();
            let tcp = TcpStream::connect(sa).await?;
            Ok(Box::new(tcp))
        }

        async fn listen_packet(
            &self,
            _cancel: &CancelToken,
            _destination: &Socksaddr,
        ) -> io::Result<ArcPacketConn> {
            self.packet_dials.fetch_add(1, Ordering::SeqCst);
            let udp = UdpSocket::bind("127.0.0.1:0").await?;
            Ok(Arc::new(udp))
        }
    }

    #[tokio::test]
    async fn test_dnscrypt_e2e_udp_and_tcp_both_ciphers_and_custom_dialer() {
        for es_version in [
            CryptoConstruction::XSalsa20Poly1305,
            CryptoConstruction::XChacha20Poly1305,
        ] {
            let rc = ResolverConfig::generate("example.org", es_version);
            let cert = rc.create_cert().unwrap();
            let handler = Arc::new(FixedDnsHandler {
                ips: vec![Ipv4Addr::new(8, 8, 8, 8)],
            });
            let srv = Arc::new(Server::new(&rc.provider_name, cert, handler));

            let udp_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let udp_addr = udp_sock.local_addr().unwrap();
            let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let tcp_addr = tcp_listener.local_addr().unwrap();

            let srv_udp = Arc::clone(&srv);
            let udp_task = tokio::spawn(async move { srv_udp.serve_udp(udp_sock).await });
            let srv_tcp = Arc::clone(&srv);
            let tcp_task = tokio::spawn(async move { srv_tcp.serve_tcp(tcp_listener).await });

            let dialer = Arc::new(CountingLocalDialer {
                stream_dials: AtomicUsize::new(0),
                packet_dials: AtomicUsize::new(0),
            });

            // 1. UDP E2E via CachedClient + custom sing::Dialer
            let udp_stamp = rc.create_stamp(&udp_addr.to_string()).unwrap().to_string();
            let udp_client = Client::new(TransportProtocol::Udp, Duration::from_secs(2))
                .with_dialer(Arc::clone(&dialer) as Arc<dyn Dialer>);
            let cached_udp = CachedClient::new(udp_client, &udp_stamp).unwrap();

            let query = build_a_query("google-public-dns-a.google.com.", None);
            for _ in 0..3 {
                let resp = cached_udp.exchange(&query).await.unwrap();
                assert_eq!(&resp[resp.len() - 4..], &[8, 8, 8, 8]);
            }
            // 1 cert fetch + 3 encrypted queries = 4 packet_dials (cert was cached!)
            assert_eq!(dialer.packet_dials.load(Ordering::SeqCst), 4);

            // 2. TCP E2E (including persistent connection reuse via exchange_stream)
            let tcp_stamp = rc.create_stamp(&tcp_addr.to_string()).unwrap();
            let tcp_client = Client::new(TransportProtocol::Tcp, Duration::from_secs(2))
                .with_dialer(Arc::clone(&dialer) as Arc<dyn Dialer>);
            let ri = tcp_client.dial_stamp(&tcp_stamp).await.unwrap();
            let mut tcp_conn = TcpStream::connect(tcp_addr).await.unwrap();
            for _ in 0..5 {
                let resp = tcp_client
                    .exchange_stream(&mut tcp_conn, &query, &ri)
                    .await
                    .unwrap();
                assert_eq!(&resp[resp.len() - 4..], &[8, 8, 8, 8]);
            }
            drop(tcp_conn);

            srv.shutdown().unwrap();
            let _ = udp_task.await;
            let _ = tcp_task.await;
        }
    }

    #[tokio::test]
    async fn test_server_udp_truncation_and_edns0() {
        let rc = ResolverConfig::generate("large.example", CryptoConstruction::XChacha20Poly1305);
        let cert = rc.create_cert().unwrap();
        let many_ips: Vec<Ipv4Addr> = (0..64).map(|i| Ipv4Addr::new(127, 0, 0, i)).collect();
        let srv = Arc::new(Server::new(
            &rc.provider_name,
            cert,
            Arc::new(FixedDnsHandler { ips: many_ips }),
        ));

        let udp_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let udp_addr = udp_sock.local_addr().unwrap();
        let srv_udp = Arc::clone(&srv);
        let udp_task = tokio::spawn(async move { srv_udp.serve_udp(udp_sock).await });

        let stamp = rc.create_stamp(&udp_addr.to_string()).unwrap();

        // Without EDNS0 -> response is truncated (TC bit = 1, ANCOUNT = 0)
        let client_small = Client::new(TransportProtocol::Udp, Duration::from_secs(2));
        let ri = client_small.dial_stamp(&stamp).await.unwrap();
        let q_no_edns = build_a_query("big.example.com.", None);
        let resp_trunc = client_small.exchange(&q_no_edns, &ri).await.unwrap();
        let flags_trunc = u16::from_be_bytes([resp_trunc[2], resp_trunc[3]]);
        let an_trunc = u16::from_be_bytes([resp_trunc[6], resp_trunc[7]]);
        assert_ne!(flags_trunc & 0x0200, 0, "expected TC bit set");
        assert_eq!(an_trunc, 0);

        // With EDNS0 = 4096 -> full 64 answers returned without truncation
        let client_edns =
            Client::new(TransportProtocol::Udp, Duration::from_secs(2)).with_udp_size(4096);
        let q_edns = build_a_query("big.example.com.", Some(4096));
        let resp_full = client_edns.exchange(&q_edns, &ri).await.unwrap();
        let flags_full = u16::from_be_bytes([resp_full[2], resp_full[3]]);
        let an_full = u16::from_be_bytes([resp_full[6], resp_full[7]]);
        assert_eq!(flags_full & 0x0200, 0, "expected TC bit clear");
        assert_eq!(an_full, 64);

        srv.shutdown().unwrap();
        let _ = udp_task.await;
    }
}
