use std::convert::Infallible;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::{Body, Bytes, Incoming};
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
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
const HTTP2_INITIAL_STREAM_WINDOW_SIZE: u32 = 64 * 1024;
const HTTP2_INITIAL_CONNECTION_WINDOW_SIZE: u32 = 256 * 1024;
const HTTP2_MAX_FRAME_SIZE: u32 = 16 * 1024;
const HTTP2_MAX_SEND_BUFFER_SIZE: usize = 64 * 1024;
const HTTP2_HEADER_TABLE_SIZE: u32 = 4096;
const HTTP2_MAX_PENDING_ACCEPT_RESET_STREAMS: usize = 20;
const HTTP2_MAX_LOCAL_ERROR_RESET_STREAMS: usize = 128;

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

pub async fn serve(stream: TlsStream<TcpStream>, requests: Arc<Semaphore>) -> io::Result<()> {
    serve_with_deadline(stream, requests, HTTP_CONNECTION_MAX_LIFETIME).await
}

async fn serve_with_deadline(
    stream: TlsStream<TcpStream>,
    requests: Arc<Semaphore>,
    max_lifetime: Duration,
) -> io::Result<()> {
    timeout(max_lifetime, serve_connection(stream, requests))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP connection lifetime exceeded"))?
}

async fn serve_connection(
    stream: TlsStream<TcpStream>,
    requests: Arc<Semaphore>,
) -> io::Result<()> {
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
    let service = service_fn(move |request| handle_request(request, Arc::clone(&requests)));

    let result = if use_http2 {
        http2::Builder::new(TokioExecutor::new())
            .timer(TokioTimer::new())
            .adaptive_window(false)
            .initial_stream_window_size(HTTP2_INITIAL_STREAM_WINDOW_SIZE)
            .initial_connection_window_size(HTTP2_INITIAL_CONNECTION_WINDOW_SIZE)
            .max_frame_size(HTTP2_MAX_FRAME_SIZE)
            .max_concurrent_streams(HTTP2_MAX_CONCURRENT_STREAMS)
            .max_header_list_size(HTTP2_MAX_HEADER_LIST_SIZE)
            .header_table_size(HTTP2_HEADER_TABLE_SIZE)
            .max_send_buf_size(HTTP2_MAX_SEND_BUFFER_SIZE)
            .max_pending_accept_reset_streams(HTTP2_MAX_PENDING_ACCEPT_RESET_STREAMS)
            .max_local_error_reset_streams(HTTP2_MAX_LOCAL_ERROR_RESET_STREAMS)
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

async fn handle_request(
    request: Request<Incoming>,
    requests: Arc<Semaphore>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    Ok(process_request(
        request.into_body(),
        requests,
        MAX_REQUEST_BODY_SIZE,
        REQUEST_BODY_TIMEOUT,
    )
    .await)
}

async fn process_request<B>(
    body: B,
    requests: Arc<Semaphore>,
    max_body_size: usize,
    body_timeout: Duration,
) -> Response<Full<Bytes>>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let Ok(_permit) = requests.try_acquire_owned() else {
        return text_response(StatusCode::SERVICE_UNAVAILABLE, b"Service unavailable\n");
    };

    match validate_body(body, max_body_size, body_timeout).await {
        Ok(()) => text_response(StatusCode::OK, b"QuarimusGate\n"),
        Err(error) => text_response(error.status_code(), error.message()),
    }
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

    #[tokio::test]
    async fn request_is_admitted_when_capacity_is_available() {
        let requests = Arc::new(Semaphore::new(1));

        let response = process_request(
            Full::new(Bytes::new()),
            Arc::clone(&requests),
            1024,
            TEST_TIMEOUT,
        )
        .await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(requests.available_permits(), 1);
    }

    #[tokio::test]
    async fn request_is_rejected_when_capacity_is_exhausted() {
        let requests = Arc::new(Semaphore::new(1));

        let permit = Arc::clone(&requests).try_acquire_owned().unwrap();

        let response = process_request(
            Full::new(Bytes::new()),
            Arc::clone(&requests),
            1024,
            TEST_TIMEOUT,
        )
        .await;

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE,);

        assert_eq!(requests.available_permits(), 0);

        drop(permit);

        assert_eq!(requests.available_permits(), 1);
    }

    #[tokio::test]
    async fn request_is_admitted_after_capacity_recovers() {
        let requests = Arc::new(Semaphore::new(1));

        let permit = Arc::clone(&requests).try_acquire_owned().unwrap();

        let rejected = process_request(
            Full::new(Bytes::new()),
            Arc::clone(&requests),
            1024,
            TEST_TIMEOUT,
        )
        .await;

        assert_eq!(rejected.status(), StatusCode::SERVICE_UNAVAILABLE,);

        drop(permit);

        let accepted = process_request(
            Full::new(Bytes::new()),
            Arc::clone(&requests),
            1024,
            TEST_TIMEOUT,
        )
        .await;

        assert_eq!(accepted.status(), StatusCode::OK);
        assert_eq!(requests.available_permits(), 1);
    }

    #[tokio::test]
    async fn invalid_request_releases_admission_permit() {
        let requests = Arc::new(Semaphore::new(1));

        let response = process_request(
            Full::new(Bytes::from(vec![0; 1025])),
            Arc::clone(&requests),
            1024,
            TEST_TIMEOUT,
        )
        .await;

        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE,);

        assert_eq!(requests.available_permits(), 1);
    }
}
