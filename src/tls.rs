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
mod tests;
