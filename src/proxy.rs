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

        validate_framing(&parts.headers, parts.version)?;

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

            validate_framing(&parts.headers, parts.version)
                .map_err(|_| ProxyError::UpstreamFailure)?;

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

fn validate_framing(headers: &HeaderMap, version: Version) -> Result<(), ProxyError> {
    let mut content_lengths = headers.get_all(header::CONTENT_LENGTH).iter();

    let content_length = content_lengths.next();

    if content_lengths.next().is_some() {
        return Err(ProxyError::InvalidRequest);
    }

    if let Some(value) = content_length {
        let value = value.as_bytes();

        if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
            return Err(ProxyError::InvalidRequest);
        }

        let value = std::str::from_utf8(value).map_err(|_| ProxyError::InvalidRequest)?;

        value
            .parse::<u64>()
            .map_err(|_| ProxyError::InvalidRequest)?;
    }

    let mut transfer_encodings = headers.get_all(header::TRANSFER_ENCODING).iter();

    if let Some(value) = transfer_encodings.next() {
        if content_length.is_some()
            || version != Version::HTTP_11
            || transfer_encodings.next().is_some()
        {
            return Err(ProxyError::InvalidRequest);
        }

        let value = value.to_str().map_err(|_| ProxyError::InvalidRequest)?;

        if !value
            .trim_matches([' ', '\t'])
            .eq_ignore_ascii_case("chunked")
        {
            return Err(ProxyError::InvalidRequest);
        }
    }

    Ok(())
}

fn sanitize_headers(headers: &mut HeaderMap) -> Result<(), ProxyError> {
    let mut nominated_headers = Vec::new();

    for value in headers.get_all(header::CONNECTION) {
        let value = value.to_str().map_err(|_| ProxyError::InvalidRequest)?;

        for token in value.split(',') {
            let token = token.trim_matches([' ', '\t']);

            if token.is_empty() {
                continue;
            }

            let name =
                HeaderName::from_bytes(token.as_bytes()).map_err(|_| ProxyError::InvalidRequest)?;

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

    #[test]
    fn standard_hop_by_hop_headers_are_removed() {
        let mut headers = HeaderMap::new();

        let names = [
            "connection",
            "keep-alive",
            "proxy-connection",
            "proxy-authenticate",
            "proxy-authorization",
            "te",
            "trailer",
            "transfer-encoding",
            "upgrade",
        ];

        for name in names {
            headers.insert(name, HeaderValue::from_static("test"));
        }

        sanitize_headers(&mut headers).unwrap();

        for name in names {
            assert!(
                !headers.contains_key(name),
                "Hop-by-hop header survived: {name}",
            );
        }
    }

    #[test]
    fn end_to_end_headers_are_preserved() {
        let mut headers = HeaderMap::new();

        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer test-token"),
        );

        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );

        headers.insert("x-request-id", HeaderValue::from_static("request-123"));

        let expected = headers.clone();

        sanitize_headers(&mut headers).unwrap();

        assert_eq!(headers, expected);
    }

    #[test]
    fn connection_nominated_headers_are_removed() {
        let mut headers = HeaderMap::new();

        headers.insert(
            header::CONNECTION,
            HeaderValue::from_static("x-internal, x-debug"),
        );

        headers.insert("x-internal", HeaderValue::from_static("internal-value"));

        headers.insert("x-debug", HeaderValue::from_static("debug-value"));

        headers.insert("x-request-id", HeaderValue::from_static("request-123"));

        sanitize_headers(&mut headers).unwrap();

        assert!(!headers.contains_key(header::CONNECTION));
        assert!(!headers.contains_key("x-internal"));
        assert!(!headers.contains_key("x-debug"));

        assert_eq!(headers.get("x-request-id").unwrap(), "request-123",);
    }

    #[test]
    fn multiple_connection_values_are_processed() {
        let mut headers = HeaderMap::new();

        headers.append(header::CONNECTION, HeaderValue::from_static("x-first"));

        headers.append(
            header::CONNECTION,
            HeaderValue::from_static("x-second, x-third"),
        );

        for name in ["x-first", "x-second", "x-third"] {
            headers.append(name, HeaderValue::from_static("first"));

            headers.append(name, HeaderValue::from_static("second"));
        }

        sanitize_headers(&mut headers).unwrap();

        assert!(headers.is_empty());
    }

    #[test]
    fn connection_tokens_are_case_insensitive() {
        let mut headers = HeaderMap::new();

        headers.insert(
            header::CONNECTION,
            HeaderValue::from_static("X-Internal,\tX-DeBuG , KEEP-ALIVE"),
        );

        headers.insert("x-internal", HeaderValue::from_static("internal"));

        headers.insert("x-debug", HeaderValue::from_static("debug"));

        headers.insert("keep-alive", HeaderValue::from_static("timeout=5"));

        sanitize_headers(&mut headers).unwrap();

        assert!(headers.is_empty());
    }

    #[test]
    fn empty_connection_list_elements_are_ignored() {
        let mut headers = HeaderMap::new();

        headers.insert(
            header::CONNECTION,
            HeaderValue::from_static(", x-internal, , x-debug,"),
        );

        headers.insert("x-internal", HeaderValue::from_static("internal"));

        headers.insert("x-debug", HeaderValue::from_static("debug"));

        sanitize_headers(&mut headers).unwrap();

        assert!(headers.is_empty());
    }

    #[test]
    fn malformed_connection_tokens_are_rejected() {
        for value in [
            "x-valid, invalid header",
            "x-valid, invalid:name",
            "x-valid, \"quoted\"",
            "x-valid, invalid=value",
        ] {
            let mut headers = HeaderMap::new();

            headers.insert(header::CONNECTION, HeaderValue::from_str(value).unwrap());

            headers.insert("x-valid", HeaderValue::from_static("test"));

            let original = headers.clone();

            assert_eq!(
                sanitize_headers(&mut headers),
                Err(ProxyError::InvalidRequest),
                "Unexpectedly accepted {value}",
            );

            assert_eq!(headers, original, "Headers partially modified for {value}",);
        }
    }

    #[test]
    fn absent_framing_headers_are_accepted() {
        assert_eq!(
            validate_framing(&HeaderMap::new(), Version::HTTP_11,),
            Ok(()),
        );
    }

    #[test]
    fn valid_content_lengths_are_accepted() {
        for value in ["0", "1", "1024", "1048576"] {
            let mut headers = HeaderMap::new();

            headers.insert(
                header::CONTENT_LENGTH,
                HeaderValue::from_str(value).unwrap(),
            );

            assert_eq!(validate_framing(&headers, Version::HTTP_11,), Ok(()),);
        }
    }

    #[test]
    fn invalid_content_lengths_are_rejected() {
        for value in [
            "",
            "-1",
            "+1",
            "abc",
            "1.5",
            "10, 10",
            "10, 20",
            "18446744073709551616",
        ] {
            let mut headers = HeaderMap::new();

            headers.insert(
                header::CONTENT_LENGTH,
                HeaderValue::from_str(value).unwrap(),
            );

            assert_eq!(
                validate_framing(&headers, Version::HTTP_11,),
                Err(ProxyError::InvalidRequest),
                "Unexpectedly accepted {value:?}",
            );
        }
    }

    #[test]
    fn duplicate_content_lengths_are_rejected() {
        for second in ["10", "20"] {
            let mut headers = HeaderMap::new();

            headers.append(header::CONTENT_LENGTH, HeaderValue::from_static("10"));

            headers.append(
                header::CONTENT_LENGTH,
                HeaderValue::from_str(second).unwrap(),
            );

            assert_eq!(
                validate_framing(&headers, Version::HTTP_11,),
                Err(ProxyError::InvalidRequest),
            );
        }
    }

    #[test]
    fn conflicting_framing_headers_are_rejected() {
        let mut headers = HeaderMap::new();

        headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("10"));

        headers.insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );

        assert_eq!(
            validate_framing(&headers, Version::HTTP_11,),
            Err(ProxyError::InvalidRequest),
        );
    }

    #[test]
    fn chunked_framing_is_accepted_for_http1() {
        for value in ["chunked", "Chunked", "CHUNKED"] {
            let mut headers = HeaderMap::new();

            headers.insert(
                header::TRANSFER_ENCODING,
                HeaderValue::from_str(value).unwrap(),
            );

            assert_eq!(validate_framing(&headers, Version::HTTP_11,), Ok(()),);
        }
    }

    #[test]
    fn unsupported_transfer_encodings_are_rejected() {
        for value in [
            "",
            "gzip",
            "identity",
            "gzip, chunked",
            "chunked, gzip",
            "chunked, chunked",
        ] {
            let mut headers = HeaderMap::new();

            headers.insert(
                header::TRANSFER_ENCODING,
                HeaderValue::from_str(value).unwrap(),
            );

            assert_eq!(
                validate_framing(&headers, Version::HTTP_11,),
                Err(ProxyError::InvalidRequest),
            );
        }

        let mut headers = HeaderMap::new();

        headers.append(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );

        headers.append(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );

        assert_eq!(
            validate_framing(&headers, Version::HTTP_11,),
            Err(ProxyError::InvalidRequest),
        );
    }

    #[test]
    fn transfer_encoding_requires_http11() {
        let mut headers = HeaderMap::new();

        headers.insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );

        for version in [Version::HTTP_10, Version::HTTP_2] {
            assert_eq!(
                validate_framing(&headers, version),
                Err(ProxyError::InvalidRequest),
            );
        }
    }
}
