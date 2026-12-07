use std::env;
use std::io;

use hyper::Uri;

use crate::tls::TlsPolicy;

#[derive(Debug)]
pub struct Config {
    pub tls_policy: TlsPolicy,
    pub upstream: Uri,
}

impl Config {
    pub fn from_env() -> io::Result<Self> {
        let tls_policy = match env::var("QUARIMUSGATE_TLS_POLICY") {
            Ok(value) => value.parse::<TlsPolicy>()?,
            Err(env::VarError::NotPresent) => TlsPolicy::default(),
            Err(_) => {
                return Err(invalid_config("Invalid QUARIMUSGATE_TLS_POLICY encoding"));
            }
        };

        let upstream = env::var("QUARIMUSGATE_UPSTREAM")
            .map_err(|_| invalid_config("QUARIMUSGATE_UPSTREAM must be configured"))?;

        let allow_plaintext = match env::var("QUARIMUSGATE_ALLOW_PLAINTEXT_UPSTREAM") {
            Ok(value) => parse_boolean(&value)?,
            Err(env::VarError::NotPresent) => false,
            Err(_) => {
                return Err(invalid_config(
                    "Invalid plaintext upstream configuration encoding",
                ));
            }
        };

        Ok(Self {
            tls_policy,
            upstream: parse_upstream(&upstream, allow_plaintext)?,
        })
    }
}

fn parse_boolean(value: &str) -> io::Result<bool> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(invalid_config("Expected boolean value: true or false")),
    }
}

fn parse_upstream(value: &str, allow_plaintext: bool) -> io::Result<Uri> {
    if value.contains('#') {
        return Err(invalid_config("Upstream URI must not contain a fragment"));
    }

    let uri = value
        .parse::<Uri>()
        .map_err(|_| invalid_config("Invalid upstream URI"))?;

    match uri.scheme_str() {
        Some("http") if allow_plaintext => {}
        Some("http") => {
            return Err(invalid_config(
                "Plaintext upstream requires explicit authorization",
            ));
        }
        Some("https") => {
            return Err(invalid_config(
                "HTTPS upstream transport is not supported yet",
            ));
        }
        _ => {
            return Err(invalid_config("Unsupported upstream URI scheme"));
        }
    }

    let authority = uri
        .authority()
        .ok_or_else(|| invalid_config("Upstream URI must contain an authority"))?;

    if authority.as_str().contains('@') {
        return Err(invalid_config("Upstream URI must not contain credentials"));
    }

    if authority.host().is_empty() {
        return Err(invalid_config("Upstream URI must contain a host"));
    }

    let host = authority.host();

    let port_suffix = authority
        .as_str()
        .strip_prefix(host)
        .ok_or_else(|| invalid_config("Invalid upstream authority"))?;

    if !port_suffix.is_empty() {
        let port = port_suffix
            .strip_prefix(':')
            .ok_or_else(|| invalid_config("Invalid upstream port"))?;

        if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(invalid_config("Invalid upstream port"));
        }

        let port = port
            .parse::<u16>()
            .map_err(|_| invalid_config("Invalid upstream port"))?;

        if port == 0 {
            return Err(invalid_config("Upstream port must not be zero"));
        }
    }

    if uri.path() != "/" || uri.query().is_some() {
        return Err(invalid_config(
            "Upstream URI must not contain a path prefix or query",
        ));
    }

    Ok(uri)
}

fn invalid_config(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_plaintext_upstream_is_accepted() {
        let uri = parse_upstream("http://127.0.0.1:8080", true).unwrap();

        assert_eq!(uri.scheme_str(), Some("http"));
        assert_eq!(uri.host(), Some("127.0.0.1"));
        assert_eq!(uri.port_u16(), Some(8080));
    }

    #[test]
    fn plaintext_requires_explicit_authorization() {
        assert!(parse_upstream("http://localhost:8080", false,).is_err());
    }

    #[test]
    fn https_is_rejected_until_supported() {
        for allow_plaintext in [true, false] {
            assert!(parse_upstream("https://api.example.com", allow_plaintext,).is_err());
        }
    }

    #[test]
    fn unsupported_schemes_are_rejected() {
        for value in ["ftp://localhost", "file:///etc/passwd", "ws://localhost"] {
            assert!(
                parse_upstream(value, true).is_err(),
                "Unexpectedly accepted {value}",
            );
        }
    }

    #[test]
    fn invalid_upstream_origins_are_rejected() {
        for value in [
            "",
            "localhost:8080",
            "/relative",
            "http://",
            "http://localhost:0",
            "http://localhost:65536",
            "http://localhost:999999999999",
            "http://localhost:-1",
            "http://localhost:+80",
            "http://localhost:abc",
            "http://localhost:",
            "http://[::1]:65536",
            "http://[::1]:0",
            "http://[::1]:",
        ] {
            assert!(
                parse_upstream(value, true).is_err(),
                "Unexpectedly accepted {value}",
            );
        }
    }

    #[test]
    fn upstream_credentials_are_rejected() {
        assert!(parse_upstream("http://user:password@localhost", true,).is_err());
    }

    #[test]
    fn upstream_path_query_and_fragment_are_rejected() {
        for value in [
            "http://localhost/api",
            "http://localhost?key=value",
            "http://localhost#fragment",
        ] {
            assert!(
                parse_upstream(value, true).is_err(),
                "Unexpectedly accepted {value}",
            );
        }
    }

    #[test]
    fn ipv6_upstream_is_accepted() {
        let uri = parse_upstream("http://[::1]:8080", true).unwrap();

        assert_eq!(uri.port_u16(), Some(8080));
    }

    #[test]
    fn boolean_configuration_is_strict() {
        assert!(parse_boolean("true").unwrap());
        assert!(!parse_boolean("false").unwrap());

        for value in ["", "TRUE", "yes", "1", "invalid"] {
            assert!(parse_boolean(value).is_err());
        }
    }

    #[test]
    fn valid_upstream_port_boundaries_are_accepted() {
        for (value, expected_port) in [
            ("http://localhost", None),
            ("http://localhost:1", Some(1)),
            ("http://localhost:80", Some(80)),
            ("http://localhost:65535", Some(65535)),
            ("http://[::1]", None),
            ("http://[::1]:65535", Some(65535)),
        ] {
            let uri = parse_upstream(value, true).unwrap();

            assert_eq!(uri.port_u16(), expected_port, "Unexpected port for {value}",);
        }
    }
}
