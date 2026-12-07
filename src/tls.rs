use std::error::Error;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;

use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use rustls::server::NoServerSessionStorage;
use tokio_rustls::TlsAcceptor;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TlsPolicy {
    #[default]
    PreferPq,
    RequirePq,
    Classical,
}

impl FromStr for TlsPolicy {
    type Err = std::io::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "prefer-pq" => Ok(Self::PreferPq),
            "require-pq" => Ok(Self::RequirePq),
            "classical" => Ok(Self::Classical),
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Invalid TLS policy. Expected prefer-pq, require-pq, or classical",
            )),
        }
    }
}

impl TlsPolicy {
    fn crypto_provider(self) -> CryptoProvider {
        let mut provider = aws_lc_rs::default_provider();

        provider.kx_groups = match self {
            Self::PreferPq => vec![
                aws_lc_rs::kx_group::X25519MLKEM768,
                aws_lc_rs::kx_group::X25519,
            ],
            Self::RequirePq => vec![aws_lc_rs::kx_group::X25519MLKEM768],
            Self::Classical => vec![aws_lc_rs::kx_group::X25519],
        };

        provider
    }
}

pub fn create_acceptor(
    cert_path: &Path,
    key_path: &Path,
    policy: TlsPolicy,
) -> Result<TlsAcceptor, Box<dyn Error>> {
    let certificates = CertificateDer::pem_file_iter(cert_path)?.collect::<Result<Vec<_>, _>>()?;

    let private_key = PrivateKeyDer::from_pem_file(key_path)?;

    let config = build_server_config(certificates, private_key, policy)?;

    Ok(TlsAcceptor::from(Arc::new(config)))
}

fn build_server_config(
    certificates: Vec<CertificateDer<'static>>,
    private_key: PrivateKeyDer<'static>,
    policy: TlsPolicy,
) -> Result<ServerConfig, rustls::Error> {
    let provider = policy.crypto_provider();

    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certificates, private_key)?;

    config.max_early_data_size = 0;
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(NoServerSessionStorage {});

    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{TestUpstream, UPSTREAM_RESPONSE};

    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::{Semaphore, watch};

    use rcgen::generate_simple_self_signed;
    use rustls::crypto::SupportedKxGroup;
    use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
    use rustls::{ClientConfig, NamedGroup, RootCertStore};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::mpsc;
    use tokio::time::timeout;
    use tokio_rustls::TlsConnector;

    use http_body_util::{BodyExt, Full};
    use hyper::body::{Body, Bytes, Frame};
    use hyper::client::conn::http2;
    use hyper::{Request, StatusCode, Version};
    use hyper_util::rt::{TokioExecutor, TokioIo};

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);

    fn test_server_with_policy(policy: TlsPolicy) -> (TlsAcceptor, CertificateDer<'static>) {
        let certified_key = generate_simple_self_signed(vec!["localhost".into()]).unwrap();

        let certificate = certified_key.cert.der().clone();

        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified_key.signing_key.serialize_der(),
        ));

        let config = build_server_config(vec![certificate.clone()], private_key, policy).unwrap();

        (TlsAcceptor::from(Arc::new(config)), certificate)
    }

    fn test_server() -> (TlsAcceptor, CertificateDer<'static>) {
        test_server_with_policy(TlsPolicy::default())
    }

    fn test_client(
        roots: RootCertStore,
        groups: Vec<&'static dyn SupportedKxGroup>,
    ) -> TlsConnector {
        test_client_with_alpn(roots, groups, vec![])
    }

    fn test_client_with_alpn(
        roots: RootCertStore,
        groups: Vec<&'static dyn SupportedKxGroup>,
        alpn: Vec<Vec<u8>>,
    ) -> TlsConnector {
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = groups;

        let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();

        config.alpn_protocols = alpn;

        TlsConnector::from(Arc::new(config))
    }

    fn trusted_roots(certificate: CertificateDer<'static>) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(certificate).unwrap();
        roots
    }

    async fn handshake(
        acceptor: TlsAcceptor,
        connector: TlsConnector,
        hostname: &'static str,
    ) -> (
        io::Result<tokio_rustls::server::TlsStream<TcpStream>>,
        io::Result<tokio_rustls::client::TlsStream<TcpStream>>,
    ) {
        timeout(TEST_TIMEOUT, async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();

            let address = listener.local_addr().unwrap();

            let server = async {
                let (stream, _) = listener.accept().await.unwrap();
                acceptor.accept(stream).await
            };

            let client = async {
                let stream = TcpStream::connect(address).await.unwrap();
                let name = ServerName::try_from(hostname).unwrap();

                connector.connect(name, stream).await
            };

            tokio::join!(server, client)
        })
        .await
        .expect("TLS handshake exceeded test deadline")
    }

    struct ControlledBody {
        receiver: mpsc::Receiver<Bytes>,
    }

    impl Body for ControlledBody {
        type Data = Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
            match self.get_mut().receiver.poll_recv(cx) {
                Poll::Ready(Some(data)) => Poll::Ready(Some(Ok(Frame::data(data)))),
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            }
        }
    }

    async fn wait_for_available_permits(semaphore: &Semaphore, expected: usize) {
        timeout(TEST_TIMEOUT, async {
            loop {
                if semaphore.available_permits() == expected {
                    break;
                }

                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("Semaphore did not reach expected capacity");
    }

    #[tokio::test]
    async fn tls13_x25519_handshake_succeeds() {
        let (acceptor, certificate) = test_server();

        let connector = test_client(
            trusted_roots(certificate),
            vec![aws_lc_rs::kx_group::X25519],
        );

        let (server, client) = handshake(acceptor, connector, "localhost").await;

        let server = server.unwrap();
        let client = client.unwrap();

        assert_eq!(
            server.get_ref().1.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3),
        );

        assert_eq!(
            server
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(NamedGroup::X25519),
        );

        assert_eq!(
            client
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(NamedGroup::X25519),
        );
    }

    #[tokio::test]
    async fn untrusted_certificate_is_rejected() {
        let (acceptor, _) = test_server();

        let connector = test_client(RootCertStore::empty(), vec![aws_lc_rs::kx_group::X25519]);

        let (server, client) = handshake(acceptor, connector, "localhost").await;

        let error = client.expect_err("untrusted certificate must be rejected");

        assert!(matches!(
            error
                .get_ref()
                .and_then(|e| e.downcast_ref::<rustls::Error>()),
            Some(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer
            ))
        ));

        assert!(server.is_err());
    }

    #[tokio::test]
    async fn incorrect_hostname_is_rejected() {
        let (acceptor, certificate) = test_server();

        let connector = test_client(
            trusted_roots(certificate),
            vec![aws_lc_rs::kx_group::X25519],
        );

        let (server, client) = handshake(acceptor, connector, "invalid.example.com").await;

        let error = client.expect_err("incorrect hostname must be rejected");

        assert!(matches!(
            error
                .get_ref()
                .and_then(|e| e.downcast_ref::<rustls::Error>()),
            Some(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForName
                    | rustls::CertificateError::NotValidForNameContext { .. }
            ))
        ));

        assert!(server.is_err());
    }

    #[tokio::test]
    async fn incompatible_key_exchange_is_rejected() {
        let (acceptor, certificate) = test_server();

        let connector = test_client(
            trusted_roots(certificate),
            vec![aws_lc_rs::kx_group::SECP256R1],
        );

        let (server, client) = handshake(acceptor, connector, "localhost").await;

        let error = server.expect_err("incompatible key exchange must be rejected");

        assert!(matches!(
            error
                .get_ref()
                .and_then(|e| e.downcast_ref::<rustls::Error>()),
            Some(rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::NoKxGroupsInCommon
            ))
        ));

        assert!(client.is_err());
    }

    #[tokio::test]
    async fn idle_tls_handshake_times_out() {
        let test_upstream = TestUpstream::start().await;
        let (acceptor, _) = test_server();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();

        let _client = TcpStream::connect(address).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();

        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let error = crate::handle_tls_connection(
            server,
            acceptor,
            Duration::from_millis(100),
            std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
            shutdown_rx,
            test_upstream.upstream(),
        )
        .await
        .expect_err("idle TLS handshake must time out");

        assert_eq!(error.kind(), io::ErrorKind::TimedOut);

        assert_eq!(test_upstream.request_count(), 0);
    }

    #[tokio::test]
    async fn plaintext_connection_is_rejected() {
        let test_upstream = TestUpstream::start().await;
        use tokio::io::AsyncWriteExt;

        let (acceptor, _) = test_server();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();

        let mut client = TcpStream::connect(address).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();

        client
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();

        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let error = crate::handle_tls_connection(
            server,
            acceptor,
            TEST_TIMEOUT,
            std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
            shutdown_rx,
            test_upstream.upstream(),
        )
        .await
        .expect_err("plaintext connection must be rejected");

        assert_eq!(error.kind(), io::ErrorKind::InvalidData);

        assert!(
            error
                .get_ref()
                .and_then(|e| e.downcast_ref::<rustls::Error>())
                .is_some()
        );

        assert_eq!(test_upstream.request_count(), 0);
    }

    #[tokio::test]
    async fn tls13_hybrid_handshake_succeeds() {
        let (acceptor, certificate) = test_server();

        let connector = test_client(
            trusted_roots(certificate),
            vec![aws_lc_rs::kx_group::X25519MLKEM768],
        );

        let (server, client) = handshake(acceptor, connector, "localhost").await;

        let server = server.unwrap();
        let client = client.unwrap();

        assert_eq!(
            server.get_ref().1.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3),
        );

        assert_eq!(
            server
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(NamedGroup::X25519MLKEM768),
        );

        assert_eq!(
            client
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(NamedGroup::X25519MLKEM768),
        );
    }

    #[tokio::test]
    async fn hybrid_key_exchange_is_preferred() {
        let (acceptor, certificate) = test_server();

        let connector = test_client(
            trusted_roots(certificate),
            vec![
                aws_lc_rs::kx_group::X25519MLKEM768,
                aws_lc_rs::kx_group::X25519,
            ],
        );

        let (server, client) = handshake(acceptor, connector, "localhost").await;

        let server = server.unwrap();
        let client = client.unwrap();

        assert_eq!(
            server
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(NamedGroup::X25519MLKEM768),
        );

        assert_eq!(
            client
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(NamedGroup::X25519MLKEM768),
        );
    }

    #[test]
    fn prefer_pq_allows_both_groups() {
        let provider = TlsPolicy::default().crypto_provider();

        let groups: Vec<_> = provider
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect();

        assert_eq!(
            groups,
            vec![NamedGroup::X25519MLKEM768, NamedGroup::X25519,]
        );
    }

    #[test]
    fn require_pq_allows_only_hybrid() {
        let provider = TlsPolicy::RequirePq.crypto_provider();

        assert_eq!(provider.kx_groups.len(), 1);
        assert_eq!(provider.kx_groups[0].name(), NamedGroup::X25519MLKEM768,);
    }

    #[test]
    fn classical_allows_only_x25519() {
        let provider = TlsPolicy::Classical.crypto_provider();

        assert_eq!(provider.kx_groups.len(), 1);
        assert_eq!(provider.kx_groups[0].name(), NamedGroup::X25519,);
    }

    #[test]
    fn valid_tls_policies_are_parsed() {
        assert_eq!(
            "prefer-pq".parse::<TlsPolicy>().unwrap(),
            TlsPolicy::PreferPq,
        );

        assert_eq!(
            "require-pq".parse::<TlsPolicy>().unwrap(),
            TlsPolicy::RequirePq,
        );

        assert_eq!(
            "classical".parse::<TlsPolicy>().unwrap(),
            TlsPolicy::Classical,
        );
    }

    #[test]
    fn invalid_tls_policies_are_rejected() {
        for value in ["", "invalid", "require_pq", "REQUIRE-PQ"] {
            assert_eq!(
                value.parse::<TlsPolicy>().unwrap_err().kind(),
                io::ErrorKind::InvalidInput,
            );
        }
    }

    #[tokio::test]
    async fn require_pq_accepts_hybrid_client() {
        let (acceptor, certificate) = test_server_with_policy(TlsPolicy::RequirePq);

        let connector = test_client(
            trusted_roots(certificate),
            vec![aws_lc_rs::kx_group::X25519MLKEM768],
        );

        let (server, client) = handshake(acceptor, connector, "localhost").await;

        let server = server.unwrap();
        let client = client.unwrap();

        assert_eq!(
            server
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(NamedGroup::X25519MLKEM768),
        );

        assert_eq!(
            client
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(NamedGroup::X25519MLKEM768),
        );
    }

    #[tokio::test]
    async fn require_pq_rejects_classical_client() {
        let (acceptor, certificate) = test_server_with_policy(TlsPolicy::RequirePq);

        let connector = test_client(
            trusted_roots(certificate),
            vec![aws_lc_rs::kx_group::X25519],
        );

        let (server, client) = handshake(acceptor, connector, "localhost").await;

        let error = server.expect_err("strict PQ policy must reject classical clients");

        assert!(matches!(
            error
                .get_ref()
                .and_then(|e| e.downcast_ref::<rustls::Error>()),
            Some(rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::NoKxGroupsInCommon
            ))
        ));

        assert!(client.is_err());
    }

    #[tokio::test]
    async fn require_pq_negotiates_hybrid_with_classical_first_client() {
        let (acceptor, certificate) = test_server_with_policy(TlsPolicy::RequirePq);

        let connector = test_client(
            trusted_roots(certificate),
            vec![
                aws_lc_rs::kx_group::X25519,
                aws_lc_rs::kx_group::X25519MLKEM768,
            ],
        );

        let (server, client) = handshake(acceptor, connector, "localhost").await;

        let server = server.unwrap();
        let client = client.unwrap();

        assert_eq!(
            server
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(NamedGroup::X25519MLKEM768),
        );

        assert_eq!(
            client
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(NamedGroup::X25519MLKEM768),
        );
    }

    #[tokio::test]
    async fn classical_policy_accepts_classical_client() {
        let (acceptor, certificate) = test_server_with_policy(TlsPolicy::Classical);

        let connector = test_client(
            trusted_roots(certificate),
            vec![aws_lc_rs::kx_group::X25519],
        );

        let (server, client) = handshake(acceptor, connector, "localhost").await;

        let server = server.unwrap();
        let client = client.unwrap();

        assert_eq!(
            server
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(NamedGroup::X25519),
        );

        assert_eq!(
            client
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(NamedGroup::X25519),
        );
    }

    #[tokio::test]
    async fn classical_policy_rejects_hybrid_only_client() {
        let (acceptor, certificate) = test_server_with_policy(TlsPolicy::Classical);

        let connector = test_client(
            trusted_roots(certificate),
            vec![aws_lc_rs::kx_group::X25519MLKEM768],
        );

        let (server, client) = handshake(acceptor, connector, "localhost").await;

        let error = server.expect_err("classical policy must reject hybrid-only clients");

        assert!(matches!(
            error
                .get_ref()
                .and_then(|e| e.downcast_ref::<rustls::Error>()),
            Some(rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::NoKxGroupsInCommon
            ))
        ));

        assert!(client.is_err());
    }

    #[tokio::test]
    async fn prefer_pq_allows_classical_first_client() {
        let (acceptor, certificate) = test_server_with_policy(TlsPolicy::PreferPq);

        let connector = test_client(
            trusted_roots(certificate),
            vec![
                aws_lc_rs::kx_group::X25519,
                aws_lc_rs::kx_group::X25519MLKEM768,
            ],
        );

        let (server, client) = handshake(acceptor, connector, "localhost").await;

        let server = server.unwrap();
        let client = client.unwrap();

        let server_group = server
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|group| group.name());

        let client_group = client
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|group| group.name());

        assert_eq!(server_group, client_group);

        assert!(matches!(
            server_group,
            Some(NamedGroup::X25519) | Some(NamedGroup::X25519MLKEM768)
        ));
    }

    #[tokio::test]
    async fn hybrid_tls_serves_http1_request() {
        let test_upstream = TestUpstream::start().await;
        let (acceptor, certificate) = test_server_with_policy(TlsPolicy::RequirePq);

        let connector = test_client_with_alpn(
            trusted_roots(certificate),
            vec![aws_lc_rs::kx_group::X25519MLKEM768],
            vec![b"http/1.1".to_vec()],
        );

        let (server, client) = handshake(acceptor, connector, "localhost").await;

        let server = server.unwrap();
        let mut client = client.unwrap();

        assert_eq!(
            client.get_ref().1.alpn_protocol(),
            Some(b"http/1.1".as_slice()),
        );

        assert_eq!(
            client
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(NamedGroup::X25519MLKEM768),
        );

        let requests = Arc::new(Semaphore::new(1));

        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let server_task = crate::http::serve_with_deadline(
            server,
            Arc::clone(&requests),
            TEST_TIMEOUT,
            shutdown_rx,
            test_upstream.upstream(),
        );

        let client_task = async {
            client
                .write_all(
                    b"GET / HTTP/1.1\r\n\
                  Host: localhost\r\n\
                  Connection: close\r\n\
                  \r\n",
                )
                .await
                .unwrap();

            client.flush().await.unwrap();

            let mut response = Vec::new();

            client.read_to_end(&mut response).await.unwrap();

            response
        };

        let (server_result, response) = timeout(TEST_TIMEOUT, async {
            tokio::join!(server_task, client_task)
        })
        .await
        .expect("HTTPS request exceeded test deadline");

        server_result.unwrap();

        let response = String::from_utf8(response).unwrap();

        assert!(response.starts_with("HTTP/1.1 200 "));
        let (_, response_body) = response
            .split_once("\r\n\r\n")
            .expect("Missing HTTP response header boundary");

        assert_eq!(response_body.as_bytes(), UPSTREAM_RESPONSE,);

        assert_eq!(test_upstream.request_count(), 1);
    }

    #[tokio::test]
    async fn hybrid_tls_rejects_oversized_http1_body() {
        let test_upstream = TestUpstream::start().await;
        let (acceptor, certificate) = test_server_with_policy(TlsPolicy::RequirePq);

        let connector = test_client_with_alpn(
            trusted_roots(certificate),
            vec![aws_lc_rs::kx_group::X25519MLKEM768],
            vec![b"http/1.1".to_vec()],
        );

        let (server, client) = handshake(acceptor, connector, "localhost").await;

        let server = server.unwrap();
        let mut client = client.unwrap();

        let requests = Arc::new(Semaphore::new(1));

        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let server_task = crate::http::serve_with_deadline(
            server,
            Arc::clone(&requests),
            TEST_TIMEOUT,
            shutdown_rx,
            test_upstream.upstream(),
        );

        let client_task = async {
            client
                .write_all(
                    b"POST / HTTP/1.1\r\n\
                  Host: localhost\r\n\
                  Content-Length: 1048577\r\n\
                  Connection: close\r\n\
                  \r\n",
                )
                .await
                .unwrap();

            client.flush().await.unwrap();

            let mut response = Vec::new();

            client.read_to_end(&mut response).await.unwrap();

            response
        };

        let (server_result, response) = timeout(TEST_TIMEOUT, async {
            tokio::join!(server_task, client_task)
        })
        .await
        .expect("Oversized request exceeded test deadline");

        server_result.unwrap();

        let response = String::from_utf8(response).unwrap();

        assert!(response.starts_with("HTTP/1.1 413 "));
        assert_eq!(requests.available_permits(), 1);
        assert_eq!(test_upstream.request_count(), 0);
    }

    #[tokio::test]
    async fn idle_http2_connection_expires_and_releases_permit() {
        let test_upstream = TestUpstream::start().await;
        let (acceptor, certificate) = test_server_with_policy(TlsPolicy::RequirePq);

        let connector = test_client_with_alpn(
            trusted_roots(certificate),
            vec![aws_lc_rs::kx_group::X25519MLKEM768],
            vec![b"h2".to_vec()],
        );

        let (server, client) = handshake(acceptor, connector, "localhost").await;

        let server = server.unwrap();
        let client = client.unwrap();

        assert_eq!(client.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()),);

        let connections = Arc::new(Semaphore::new(1));

        let permit = Arc::clone(&connections).try_acquire_owned().unwrap();

        let requests = Arc::new(Semaphore::new(1));

        let upstream = test_upstream.upstream();

        let connection_task = async move {
            let _permit = permit;

            let (_shutdown_tx, shutdown_rx) = watch::channel(false);

            crate::http::serve_with_deadline(
                server,
                requests,
                Duration::from_millis(100),
                shutdown_rx,
                upstream,
            )
            .await
        };

        assert_eq!(connections.available_permits(), 0);

        let error = timeout(TEST_TIMEOUT, connection_task)
            .await
            .expect("Connection did not expire")
            .expect_err("Idle connection should time out");

        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(error.to_string(), "HTTP connection lifetime exceeded",);

        assert_eq!(connections.available_permits(), 1);
        assert_eq!(test_upstream.request_count(), 0);

        drop(client);
    }

    #[tokio::test]
    async fn alpn_prefers_http2_over_http1() {
        let (acceptor, certificate) = test_server_with_policy(TlsPolicy::RequirePq);

        let connector = test_client_with_alpn(
            trusted_roots(certificate),
            vec![aws_lc_rs::kx_group::X25519MLKEM768],
            vec![b"http/1.1".to_vec(), b"h2".to_vec()],
        );

        let (server, client) = handshake(acceptor, connector, "localhost").await;

        let server = server.unwrap();
        let client = client.unwrap();

        assert_eq!(server.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()),);

        assert_eq!(client.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()),);
    }

    #[tokio::test]
    async fn unsupported_alpn_is_rejected() {
        let (acceptor, certificate) = test_server_with_policy(TlsPolicy::RequirePq);

        let connector = test_client_with_alpn(
            trusted_roots(certificate),
            vec![aws_lc_rs::kx_group::X25519MLKEM768],
            vec![b"unsupported".to_vec()],
        );

        let (server, client) = handshake(acceptor, connector, "localhost").await;

        let error = server.expect_err("Unsupported ALPN must be rejected");

        assert!(matches!(
            error
                .get_ref()
                .and_then(|e| e.downcast_ref::<rustls::Error>()),
            Some(rustls::Error::NoApplicationProtocol)
        ));

        assert!(client.is_err());
    }

    #[tokio::test]
    async fn shutdown_cancels_incomplete_tls_handshake() {
        let test_upstream = TestUpstream::start().await;
        let (acceptor, _) = test_server_with_policy(TlsPolicy::RequirePq);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();

        let address = listener.local_addr().unwrap();

        let client = TcpStream::connect(address).await.unwrap();

        let (server, _) = listener.accept().await.unwrap();

        let requests = Arc::new(Semaphore::new(1));

        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let mut connection = Box::pin(crate::handle_tls_connection(
            server,
            acceptor,
            Duration::from_secs(60),
            requests,
            shutdown_rx,
            test_upstream.upstream(),
        ));

        std::future::poll_fn(|cx| {
            use std::future::Future;
            use std::task::Poll;

            assert!(matches!(connection.as_mut().poll(cx), Poll::Pending,));

            Poll::Ready(())
        })
        .await;

        shutdown_tx.send_replace(true);

        timeout(TEST_TIMEOUT, connection)
            .await
            .expect("Shutdown did not cancel TLS handshake")
            .expect("TLS shutdown should complete successfully");

        assert_eq!(test_upstream.request_count(), 0);

        drop(client);
    }

    #[tokio::test]
    async fn hybrid_tls_serves_http2_request() {
        let test_upstream = TestUpstream::start().await;
        let (acceptor, certificate) = test_server_with_policy(TlsPolicy::RequirePq);

        let connector = test_client_with_alpn(
            trusted_roots(certificate),
            vec![aws_lc_rs::kx_group::X25519MLKEM768],
            vec![b"h2".to_vec()],
        );

        let (server, client) = handshake(acceptor, connector, "localhost").await;

        let server = server.unwrap();
        let client = client.unwrap();

        assert_eq!(client.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()),);

        assert_eq!(
            client
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(NamedGroup::X25519MLKEM768),
        );

        let requests = Arc::new(Semaphore::new(1));

        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let server_task = tokio::spawn(crate::http::serve_with_deadline(
            server,
            Arc::clone(&requests),
            TEST_TIMEOUT,
            shutdown_rx,
            test_upstream.upstream(),
        ));

        let (mut sender, connection) =
            http2::handshake::<_, _, Full<Bytes>>(TokioExecutor::new(), TokioIo::new(client))
                .await
                .unwrap();

        let client_task = tokio::spawn(connection);

        let exchange = async {
            let request = Request::builder()
                .method("GET")
                .uri("https://localhost/")
                .body(Full::new(Bytes::new()))
                .unwrap();

            let response = sender
                .send_request(request)
                .await
                .expect("HTTP/2 request failed");

            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.version(), Version::HTTP_2);

            let body = response
                .into_body()
                .collect()
                .await
                .expect("HTTP/2 response body failed")
                .to_bytes();

            assert_eq!(body, Bytes::from_static(UPSTREAM_RESPONSE));

            assert_eq!(requests.available_permits(), 1);
        };

        timeout(TEST_TIMEOUT, exchange)
            .await
            .expect("HTTP/2 exchange exceeded deadline");

        assert!(!server_task.is_finished());
        assert!(!client_task.is_finished());

        // Explicit test teardown, not a graceful shutdown test.
        server_task.abort();
        client_task.abort();

        assert!(server_task.await.unwrap_err().is_cancelled());
        assert!(client_task.await.unwrap_err().is_cancelled());
        assert_eq!(test_upstream.request_count(), 1);

        drop(sender);
        drop(shutdown_tx);
    }

    #[tokio::test]
    async fn http2_multiplexing_enforces_request_budget() {
        let test_upstream = TestUpstream::start().await;
        let (acceptor, certificate) = test_server_with_policy(TlsPolicy::RequirePq);

        let connector = test_client_with_alpn(
            trusted_roots(certificate),
            vec![aws_lc_rs::kx_group::X25519MLKEM768],
            vec![b"h2".to_vec()],
        );

        let (server, client) = handshake(acceptor, connector, "localhost").await;

        let server = server.unwrap();
        let client = client.unwrap();

        assert_eq!(client.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()),);

        assert_eq!(
            client
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(NamedGroup::X25519MLKEM768),
        );

        let requests = Arc::new(Semaphore::new(1));

        let (_shutdown_tx, shutdown_rx) = watch::channel(false);

        let server_task = tokio::spawn(crate::http::serve_with_deadline(
            server,
            Arc::clone(&requests),
            TEST_TIMEOUT * 2,
            shutdown_rx,
            test_upstream.upstream(),
        ));

        let (mut sender, connection) = timeout(
            TEST_TIMEOUT,
            http2::handshake::<_, _, ControlledBody>(TokioExecutor::new(), TokioIo::new(client)),
        )
        .await
        .expect("HTTP/2 handshake timed out")
        .unwrap();

        let client_task = tokio::spawn(connection);

        let scenario = async {
            // Stream A: incomplete request body.
            let (body_tx, body_rx) = mpsc::channel(1);

            let first_request = Request::builder()
                .method("POST")
                .uri("https://localhost/")
                .body(ControlledBody { receiver: body_rx })
                .unwrap();

            let mut first_sender = sender.clone();

            let first_task =
                tokio::spawn(async move { first_sender.send_request(first_request).await });

            body_tx.send(Bytes::from_static(b"partial")).await.unwrap();

            // Wait until Stream A holds the only permit.
            wait_for_available_permits(&requests, 0).await;

            // Stream B: concurrent request.
            let (second_tx, second_rx) = mpsc::channel(1);
            drop(second_tx);

            let second_request = Request::builder()
                .method("GET")
                .uri("https://localhost/")
                .body(ControlledBody {
                    receiver: second_rx,
                })
                .unwrap();

            let rejected = sender
                .send_request(second_request)
                .await
                .expect("Second request failed");

            assert_eq!(rejected.status(), StatusCode::SERVICE_UNAVAILABLE,);

            assert_eq!(rejected.version(), Version::HTTP_2);

            let rejected_body = rejected.into_body().collect().await.unwrap().to_bytes();

            assert_eq!(rejected_body, Bytes::from_static(b"Service unavailable\n"),);

            assert_eq!(requests.available_permits(), 0);

            // Complete Stream A.
            drop(body_tx);

            let first_response = first_task
                .await
                .expect("First request task failed")
                .expect("First HTTP/2 request failed");

            assert_eq!(first_response.status(), StatusCode::OK,);

            let first_body = first_response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes();

            assert_eq!(first_body, Bytes::from_static(UPSTREAM_RESPONSE));

            wait_for_available_permits(&requests, 1).await;

            // Stream C: admission after recovery.
            let (third_tx, third_rx) = mpsc::channel(1);
            drop(third_tx);

            let third_request = Request::builder()
                .method("GET")
                .uri("https://localhost/")
                .body(ControlledBody { receiver: third_rx })
                .unwrap();

            let recovered = sender
                .send_request(third_request)
                .await
                .expect("Recovery request failed");

            assert_eq!(recovered.status(), StatusCode::OK);
            assert_eq!(recovered.version(), Version::HTTP_2);

            let recovered_body = recovered.into_body().collect().await.unwrap().to_bytes();

            assert_eq!(recovered_body, Bytes::from_static(UPSTREAM_RESPONSE));

            assert_eq!(requests.available_permits(), 1);
        };

        timeout(TEST_TIMEOUT, scenario)
            .await
            .expect("Multiplexing scenario exceeded deadline");

        assert!(!server_task.is_finished());
        assert!(!client_task.is_finished());

        // Explicit test teardown.
        server_task.abort();
        client_task.abort();

        assert!(server_task.await.unwrap_err().is_cancelled());
        assert!(client_task.await.unwrap_err().is_cancelled());
        assert_eq!(test_upstream.request_count(), 2);

        drop(sender);
    }

    #[tokio::test]
    async fn http2_shutdown_drains_active_request() {
        let test_upstream = TestUpstream::start().await;
        let (acceptor, certificate) = test_server_with_policy(TlsPolicy::RequirePq);

        let connector = test_client_with_alpn(
            trusted_roots(certificate),
            vec![aws_lc_rs::kx_group::X25519MLKEM768],
            vec![b"h2".to_vec()],
        );

        let (server, client) = handshake(acceptor, connector, "localhost").await;

        let server = server.unwrap();
        let client = client.unwrap();

        let requests = Arc::new(Semaphore::new(1));

        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let mut server_task = tokio::spawn(crate::http::serve_with_deadline(
            server,
            Arc::clone(&requests),
            Duration::from_secs(30),
            shutdown_rx,
            test_upstream.upstream(),
        ));

        let (mut sender, connection) = timeout(
            TEST_TIMEOUT,
            http2::handshake::<_, _, ControlledBody>(TokioExecutor::new(), TokioIo::new(client)),
        )
        .await
        .expect("HTTP/2 handshake timed out")
        .unwrap();

        let mut client_task = tokio::spawn(connection);

        let scenario = async {
            let (body_tx, body_rx) = mpsc::channel(1);

            let request = Request::builder()
                .method("POST")
                .uri("https://localhost/")
                .body(ControlledBody { receiver: body_rx })
                .unwrap();

            let response_future = sender.send_request(request);

            tokio::pin!(response_future);

            body_tx.send(Bytes::from_static(b"partial")).await.unwrap();

            wait_for_available_permits(&requests, 0).await;

            // Initiate shutdown while a request is active.
            shutdown_tx.send_replace(true);

            tokio::task::yield_now().await;

            assert!(!server_task.is_finished());
            assert_eq!(requests.available_permits(), 0);

            // Complete the already-admitted request.
            body_tx
                .send(Bytes::from_static(b"remaining"))
                .await
                .unwrap();

            drop(body_tx);

            let response = response_future
                .await
                .expect("Active request failed during shutdown");

            assert_eq!(response.status(), StatusCode::OK);

            let body = response.into_body().collect().await.unwrap().to_bytes();

            assert_eq!(body, Bytes::from_static(UPSTREAM_RESPONSE));

            assert_eq!(requests.available_permits(), 1);
        };

        let scenario_result = timeout(TEST_TIMEOUT * 2, scenario).await;

        if scenario_result.is_err() {
            server_task.abort();
            client_task.abort();

            let _ = server_task.await;
            let _ = client_task.await;

            panic!("HTTP/2 shutdown scenario timed out");
        }

        let (server_result, client_result) = timeout(TEST_TIMEOUT, async {
            tokio::join!(&mut server_task, &mut client_task,)
        })
        .await
        .expect("HTTP/2 connection termination timed out");

        server_result
            .expect("Server task failed")
            .expect("Server graceful shutdown failed");

        client_result
            .expect("Client task failed")
            .expect("Client graceful shutdown failed");

        assert_eq!(test_upstream.request_count(), 1);

        drop(sender);
    }
}
