use std::error::Error;
use std::path::Path;
use std::sync::Arc;

use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use rustls::server::NoServerSessionStorage;
use tokio_rustls::TlsAcceptor;

pub fn create_acceptor(cert_path: &Path, key_path: &Path) -> Result<TlsAcceptor, Box<dyn Error>> {
    let certificates = CertificateDer::pem_file_iter(cert_path)?.collect::<Result<Vec<_>, _>>()?;

    let private_key = PrivateKeyDer::from_pem_file(key_path)?;

    let config = build_server_config(certificates, private_key)?;

    Ok(TlsAcceptor::from(Arc::new(config)))
}

fn build_server_config(
    certificates: Vec<CertificateDer<'static>>,
    private_key: PrivateKeyDer<'static>,
) -> Result<ServerConfig, rustls::Error> {
    let mut provider = aws_lc_rs::default_provider();

    provider.kx_groups = vec![
        aws_lc_rs::kx_group::X25519MLKEM768,
        aws_lc_rs::kx_group::X25519,
    ];

    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certificates, private_key)?;

    config.max_early_data_size = 0;
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(NoServerSessionStorage {});

    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    use rcgen::generate_simple_self_signed;
    use rustls::crypto::SupportedKxGroup;
    use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
    use rustls::{ClientConfig, NamedGroup, RootCertStore};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::timeout;
    use tokio_rustls::TlsConnector;

    use std::io;
    use std::time::Duration;

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);

    fn test_server() -> (TlsAcceptor, CertificateDer<'static>) {
        let certified_key = generate_simple_self_signed(vec!["localhost".into()]).unwrap();

        let certificate = certified_key.cert.der().clone();

        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified_key.signing_key.serialize_der(),
        ));

        let config = build_server_config(vec![certificate.clone()], private_key).unwrap();

        (TlsAcceptor::from(Arc::new(config)), certificate)
    }

    fn test_client(
        roots: RootCertStore,
        groups: Vec<&'static dyn SupportedKxGroup>,
    ) -> TlsConnector {
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = groups;

        let config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();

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
        let (acceptor, _) = test_server();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();

        let _client = TcpStream::connect(address).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();

        let error = crate::handle_tls_connection(server, acceptor, Duration::from_millis(100))
            .await
            .expect_err("idle TLS handshake must time out");

        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn plaintext_connection_is_rejected() {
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

        let error = crate::handle_tls_connection(server, acceptor, TEST_TIMEOUT)
            .await
            .expect_err("plaintext connection must be rejected");

        assert_eq!(error.kind(), io::ErrorKind::InvalidData);

        assert!(
            error
                .get_ref()
                .and_then(|e| e.downcast_ref::<rustls::Error>())
                .is_some()
        );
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
}
