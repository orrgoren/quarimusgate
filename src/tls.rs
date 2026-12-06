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

    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519];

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
    use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
    use rustls::{ClientConfig, NamedGroup, RootCertStore};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::timeout;
    use tokio_rustls::TlsConnector;

    use std::time::Duration;

    #[tokio::test]
    async fn tls13_x25519_handshake_succeeds() {
        let certified_key = generate_simple_self_signed(vec!["localhost".into()]).unwrap();

        let certificate = certified_key.cert.der().clone();

        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified_key.signing_key.serialize_der(),
        ));

        let server_config = build_server_config(vec![certificate.clone()], private_key).unwrap();

        let acceptor = TlsAcceptor::from(Arc::new(server_config));

        let mut roots = RootCertStore::empty();
        roots.add(certificate).unwrap();

        let mut provider = aws_lc_rs::default_provider();

        provider.kx_groups = vec![aws_lc_rs::kx_group::X25519];

        let client_config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();

        let connector = TlsConnector::from(Arc::new(client_config));

        timeout(Duration::from_secs(5), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();

            let address = listener.local_addr().unwrap();

            let server = async {
                let (stream, _) = listener.accept().await.unwrap();
                acceptor.accept(stream).await.unwrap()
            };

            let client = async {
                let stream = TcpStream::connect(address).await.unwrap();

                let server_name = ServerName::try_from("localhost").unwrap();

                connector.connect(server_name, stream).await.unwrap()
            };

            let (server_stream, client_stream) = tokio::join!(server, client);

            let server_connection = server_stream.get_ref().1;
            let client_connection = client_stream.get_ref().1;

            assert_eq!(
                server_connection.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_3),
            );

            assert_eq!(
                server_connection
                    .negotiated_key_exchange_group()
                    .map(|group| group.name()),
                Some(NamedGroup::X25519),
            );

            assert_eq!(
                client_connection
                    .negotiated_key_exchange_group()
                    .map(|group| group.name()),
                Some(NamedGroup::X25519),
            );
        })
        .await
        .expect("TLS handshake exceeded test deadline");
    }
}
