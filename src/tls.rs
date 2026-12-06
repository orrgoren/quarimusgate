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
