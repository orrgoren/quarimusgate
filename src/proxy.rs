use std::io;
use std::time::Duration;

use http_body_util::{BodyExt, Full, LengthLimitError, Limited};

use hyper::Uri;
use hyper::body::Body;
use hyper::body::Bytes;
use hyper::client::conn::http1;
use hyper::header::{self, HeaderName, HeaderValue};
use hyper::{HeaderMap, Method, Request, Response, StatusCode, Version};
use hyper_util::rt::TokioIo;

use tokio::net::TcpStream;
use tokio::time::timeout;

const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const UPSTREAM_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_UPSTREAM_RESPONSE_SIZE: usize = 1024 * 1024;

#[derive(Debug)]
pub struct Upstream {
    host: String,
    port: u16,
    authority: HeaderValue,
}

impl Upstream {
    pub fn new(uri: &Uri) -> io::Result<Self> {
        if uri.scheme_str() != Some("http") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Unsupported upstream transport",
            ));
        }

        let host = uri
            .host()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Missing upstream host"))?;

        // Remove IPv6 URI brackets for socket resolution.
        let host = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host);

        let authority = uri.authority().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "Missing upstream authority")
        })?;

        let authority = HeaderValue::from_str(authority.as_str()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "Invalid upstream authority")
        })?;

        Ok(Self {
            host: host.to_owned(),
            port: uri.port_u16().unwrap_or(80),
            authority,
        })
    }

    pub async fn connect<B>(
        &self,
    ) -> io::Result<(
        http1::SendRequest<B>,
        http1::Connection<TokioIo<TcpStream>, B>,
    )>
    where
        B: Body + 'static,
        B::Data: Send,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        timeout(UPSTREAM_CONNECT_TIMEOUT, async {
            let stream = TcpStream::connect((self.host.as_str(), self.port)).await?;

            stream.set_nodelay(true)?;

            http1::handshake(TokioIo::new(stream))
                .await
                .map_err(io::Error::other)
        })
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "Upstream connection deadline exceeded",
            )
        })?
    }

    pub async fn forward<B>(
        &self,
        request: Request<B>,
        max_request_size: usize,
        request_timeout: Duration,
    ) -> Result<Response<Full<Bytes>>, ProxyError>
    where
        B: Body<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let (mut parts, body) = request.into_parts();

        if parts.method == Method::CONNECT || parts.headers.contains_key(header::UPGRADE) {
            return Err(ProxyError::UnsupportedRequest);
        }

        let target = parts
            .uri
            .path_and_query()
            .ok_or(ProxyError::InvalidRequest)?;

        if !target.as_str().starts_with('/') || target.as_str().starts_with("//") {
            return Err(ProxyError::InvalidRequest);
        }

        parts.uri = target
            .as_str()
            .parse()
            .map_err(|_| ProxyError::InvalidRequest)?;

        parts.version = Version::HTTP_11;

        sanitize_headers(&mut parts.headers)?;
        remove_forwarding_headers(&mut parts.headers);

        parts.headers.remove(header::EXPECT);
        parts.headers.remove(header::CONTENT_LENGTH);

        parts.headers.insert(header::HOST, self.authority.clone());

        parts
            .headers
            .insert(header::CONNECTION, HeaderValue::from_static("close"));

        let body = collect_request_body(body, max_request_size, request_timeout).await?;

        let request_method = parts.method.clone();

        let request = Request::from_parts(parts, Full::new(body));

        let (mut sender, connection) = self.connect::<Full<Bytes>>().await.map_err(|error| {
            if error.kind() == io::ErrorKind::TimedOut {
                ProxyError::UpstreamTimeout
            } else {
                ProxyError::UpstreamFailure
            }
        })?;

        let exchange = async {
            let response = sender
                .send_request(request)
                .await
                .map_err(|_| ProxyError::UpstreamFailure)?;

            let (mut parts, body) = response.into_parts();

            if parts.status == StatusCode::SWITCHING_PROTOCOLS {
                return Err(ProxyError::UpstreamFailure);
            }

            sanitize_headers(&mut parts.headers).map_err(|_| ProxyError::UpstreamFailure)?;

            let collected = Limited::new(body, MAX_UPSTREAM_RESPONSE_SIZE)
                .collect()
                .await
                .map_err(|error| {
                    if error.is::<LengthLimitError>() {
                        ProxyError::UpstreamResponseTooLarge
                    } else {
                        ProxyError::UpstreamFailure
                    }
                })?;

            if collected.trailers().is_some() {
                return Err(ProxyError::UpstreamFailure);
            }

            let body = collected.to_bytes();

            if request_method != Method::HEAD && parts.status != StatusCode::NOT_MODIFIED {
                parts.headers.remove(header::CONTENT_LENGTH);
            }

            parts.version = Version::HTTP_11;
            parts.extensions.clear();

            Ok(Response::from_parts(parts, Full::new(body)))
        };

        tokio::pin!(connection);
        tokio::pin!(exchange);

        timeout(UPSTREAM_EXCHANGE_TIMEOUT, async {
            tokio::select! {
                biased;

                response = exchange.as_mut() => response,

                result = connection.as_mut() => {
                    result.map_err(|_| {
                        ProxyError::UpstreamFailure
                    })?;

                    exchange.await
                }
            }
        })
        .await
        .map_err(|_| ProxyError::UpstreamTimeout)?
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyError {
    InvalidRequest,
    UnsupportedRequest,
    RequestTooLarge,
    RequestTimeout,
    UpstreamTimeout,
    UpstreamFailure,
    UpstreamResponseTooLarge,
}

impl ProxyError {
    pub fn status_code(self) -> StatusCode {
        match self {
            Self::InvalidRequest => StatusCode::BAD_REQUEST,

            Self::UnsupportedRequest => StatusCode::NOT_IMPLEMENTED,

            Self::RequestTooLarge => StatusCode::PAYLOAD_TOO_LARGE,

            Self::RequestTimeout => StatusCode::REQUEST_TIMEOUT,

            Self::UpstreamTimeout => StatusCode::GATEWAY_TIMEOUT,

            Self::UpstreamFailure | Self::UpstreamResponseTooLarge => StatusCode::BAD_GATEWAY,
        }
    }
}

fn sanitize_headers(headers: &mut HeaderMap) -> Result<(), ProxyError> {
    let mut nominated_headers = Vec::new();

    for value in headers.get_all(header::CONNECTION) {
        let value = value.to_str().map_err(|_| ProxyError::InvalidRequest)?;

        for token in value.split(',') {
            let name = HeaderName::from_bytes(token.trim().as_bytes())
                .map_err(|_| ProxyError::InvalidRequest)?;

            nominated_headers.push(name);
        }
    }

    for name in nominated_headers {
        headers.remove(name);
    }

    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }

    Ok(())
}

fn remove_forwarding_headers(headers: &mut HeaderMap) {
    for name in [
        "forwarded",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-forwarded-port",
        "x-real-ip",
    ] {
        headers.remove(name);
    }
}

pub(crate) async fn collect_request_body<B>(
    body: B,
    max_size: usize,
    read_timeout: Duration,
) -> Result<Bytes, ProxyError>
where
    B: Body<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    if body.size_hint().lower() > max_size as u64 {
        return Err(ProxyError::RequestTooLarge);
    }

    let collected = timeout(read_timeout, Limited::new(body, max_size).collect())
        .await
        .map_err(|_| ProxyError::RequestTimeout)?
        .map_err(|error| {
            if error.is::<LengthLimitError>() {
                ProxyError::RequestTooLarge
            } else {
                ProxyError::InvalidRequest
            }
        })?;

    if collected.trailers().is_some() {
        return Err(ProxyError::UnsupportedRequest);
    }

    Ok(collected.to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::convert::Infallible;

    use http_body_util::{BodyExt, Full};
    use hyper::body::{Bytes, Incoming};
    use hyper::server::conn::http1 as server_http1;
    use hyper::service::service_fn;
    use hyper::{Request, Response, StatusCode};
    use tokio::net::TcpListener;

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);

    #[test]
    fn upstream_uses_default_http_port() {
        let uri: Uri = "http://localhost".parse().unwrap();

        let upstream = Upstream::new(&uri).unwrap();

        assert_eq!(upstream.host, "localhost");
        assert_eq!(upstream.port, 80);
    }

    #[test]
    fn upstream_preserves_explicit_port() {
        let uri: Uri = "http://127.0.0.1:8080".parse().unwrap();

        let upstream = Upstream::new(&uri).unwrap();

        assert_eq!(upstream.host, "127.0.0.1");
        assert_eq!(upstream.port, 8080);
    }

    #[test]
    fn upstream_normalizes_ipv6_host() {
        let uri: Uri = "http://[::1]:8080".parse().unwrap();

        let upstream = Upstream::new(&uri).unwrap();

        assert_eq!(upstream.host, "::1");
        assert_eq!(upstream.port, 8080);
    }

    #[test]
    fn upstream_rejects_unsupported_transport() {
        let uri: Uri = "https://localhost".parse().unwrap();

        assert!(Upstream::new(&uri).is_err());
    }

    #[tokio::test]
    async fn upstream_client_completes_http_exchange() {
        timeout(TEST_TIMEOUT, async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();

            let address = listener.local_addr().unwrap();

            let uri: Uri = format!("http://{address}").parse().unwrap();

            let upstream = Upstream::new(&uri).unwrap();

            let server_task = async {
                let (stream, _) = listener.accept().await.unwrap();

                let service = service_fn(|request: Request<Incoming>| async move {
                    assert_eq!(request.method(), "GET");
                    assert_eq!(request.uri().path(), "/");

                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                        b"Upstream response\n",
                    ))))
                });

                server_http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(TokioIo::new(stream), service)
                    .await
                    .unwrap();
            };

            let client_task = async {
                let (mut sender, connection) = upstream.connect::<Full<Bytes>>().await.unwrap();

                let exchange = async {
                    let request = Request::builder()
                        .method("GET")
                        .uri("/")
                        .header(hyper::header::HOST, address.to_string())
                        .body(Full::new(Bytes::new()))
                        .unwrap();

                    let response = sender.send_request(request).await.unwrap();

                    assert_eq!(response.status(), StatusCode::OK,);

                    let body = response.into_body().collect().await.unwrap().to_bytes();

                    assert_eq!(body, Bytes::from_static(b"Upstream response\n",),);

                    drop(sender);
                };

                let (_, result) = tokio::join!(exchange, connection);

                result.unwrap();
            };

            tokio::join!(server_task, client_task);
        })
        .await
        .expect("Upstream exchange exceeded test deadline");
    }
}
