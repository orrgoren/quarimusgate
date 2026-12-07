use std::convert::Infallible;
use std::io;
use std::time::Duration;

use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::{Body, Bytes, Incoming};
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::server::TlsStream;

const HTTP1_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP1_MAX_BUFFER_SIZE: usize = 32 * 1024;
const HTTP2_MAX_CONCURRENT_STREAMS: u32 = 32;
const HTTP2_MAX_HEADER_LIST_SIZE: u32 = 16 * 1024;
const HTTP_CONNECTION_MAX_LIFETIME: Duration = Duration::from_secs(300);
const HTTP2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(30);
const HTTP2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_REQUEST_BODY_SIZE: usize = 1024 * 1024;
const REQUEST_BODY_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestBodyError {
    TooLarge,
    Timeout,
    InvalidBody,
}

impl RequestBodyError {
    fn status_code(self) -> StatusCode {
        match self {
            Self::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Timeout => StatusCode::REQUEST_TIMEOUT,
            Self::InvalidBody => StatusCode::BAD_REQUEST,
        }
    }

    fn message(self) -> &'static [u8] {
        match self {
            Self::TooLarge => b"Request body too large\n",
            Self::Timeout => b"Request body timeout\n",
            Self::InvalidBody => b"Invalid request body\n",
        }
    }
}

pub async fn serve(stream: TlsStream<TcpStream>) -> io::Result<()> {
    serve_with_deadline(stream, HTTP_CONNECTION_MAX_LIFETIME).await
}

async fn serve_with_deadline(
    stream: TlsStream<TcpStream>,
    max_lifetime: Duration,
) -> io::Result<()> {
    timeout(max_lifetime, serve_connection(stream))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP connection lifetime exceeded"))?
}

async fn serve_connection(stream: TlsStream<TcpStream>) -> io::Result<()> {
    let use_http2 = match stream.get_ref().1.alpn_protocol() {
        Some(b"h2") => true,
        Some(b"http/1.1") | None => false,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Unsupported application protocol",
            ));
        }
    };

    let io = TokioIo::new(stream);
    let service = service_fn(handle_request);

    let result = if use_http2 {
        http2::Builder::new(TokioExecutor::new())
            .timer(TokioTimer::new())
            .max_concurrent_streams(HTTP2_MAX_CONCURRENT_STREAMS)
            .max_header_list_size(HTTP2_MAX_HEADER_LIST_SIZE)
            .keep_alive_interval(HTTP2_KEEP_ALIVE_INTERVAL)
            .keep_alive_timeout(HTTP2_KEEP_ALIVE_TIMEOUT)
            .serve_connection(io, service)
            .await
    } else {
        http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(HTTP1_HEADER_TIMEOUT)
            .max_buf_size(HTTP1_MAX_BUFFER_SIZE)
            .keep_alive(false)
            .serve_connection(io, service)
            .await
    };

    result.map_err(io::Error::other)
}

async fn validate_body<B>(
    body: B,
    max_size: usize,
    read_timeout: Duration,
) -> Result<(), RequestBodyError>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    if body.size_hint().lower() > max_size as u64 {
        return Err(RequestBodyError::TooLarge);
    }

    let mut body = Limited::new(body, max_size);

    let read_body = async {
        while let Some(frame) = body.frame().await {
            match frame {
                Ok(_) => {}
                Err(error) => {
                    if error.is::<LengthLimitError>() {
                        return Err(RequestBodyError::TooLarge);
                    }

                    return Err(RequestBodyError::InvalidBody);
                }
            }
        }

        Ok(())
    };

    timeout(read_timeout, read_body)
        .await
        .map_err(|_| RequestBodyError::Timeout)?
}

async fn handle_request(request: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    let result = validate_body(
        request.into_body(),
        MAX_REQUEST_BODY_SIZE,
        REQUEST_BODY_TIMEOUT,
    )
    .await;

    let response = match result {
        Ok(()) => text_response(StatusCode::OK, b"QuarimusGate\n"),
        Err(error) => text_response(error.status_code(), error.message()),
    };

    Ok(response)
}

fn text_response(status: StatusCode, message: &'static [u8]) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from_static(message)));

    *response.status_mut() = status;

    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("text/plain; charset=utf-8"),
    );

    response
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_TIMEOUT: Duration = Duration::from_secs(1);

    #[tokio::test]
    async fn empty_request_body_is_accepted() {
        let body = Full::new(Bytes::new());

        assert_eq!(validate_body(body, 1024, TEST_TIMEOUT).await, Ok(()),);
    }

    #[tokio::test]
    async fn request_body_under_limit_is_accepted() {
        let body = Full::new(Bytes::from_static(b"hello"));

        assert_eq!(validate_body(body, 1024, TEST_TIMEOUT).await, Ok(()),);
    }

    #[tokio::test]
    async fn request_body_at_exact_limit_is_accepted() {
        let body = Full::new(Bytes::from(vec![0; 1024]));

        assert_eq!(validate_body(body, 1024, TEST_TIMEOUT).await, Ok(()),);
    }

    #[tokio::test]
    async fn oversized_request_body_is_rejected() {
        let body = Full::new(Bytes::from(vec![0; 1025]));

        assert_eq!(
            validate_body(body, 1024, TEST_TIMEOUT).await,
            Err(RequestBodyError::TooLarge),
        );
    }

    #[test]
    fn request_body_errors_map_to_http_status_codes() {
        assert_eq!(
            RequestBodyError::TooLarge.status_code(),
            StatusCode::PAYLOAD_TOO_LARGE,
        );

        assert_eq!(
            RequestBodyError::Timeout.status_code(),
            StatusCode::REQUEST_TIMEOUT,
        );

        assert_eq!(
            RequestBodyError::InvalidBody.status_code(),
            StatusCode::BAD_REQUEST,
        );
    }
}
