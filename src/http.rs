use crate::proxy::Upstream;
use crate::wait_for_shutdown;

use std::convert::Infallible;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::Full;
use hyper::body::{Body, Bytes, Incoming};
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, watch};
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

pub async fn serve(
    stream: TlsStream<TcpStream>,
    requests: Arc<Semaphore>,
    shutdown: watch::Receiver<bool>,
    upstream: Arc<Upstream>,
) -> io::Result<()> {
    serve_with_deadline(
        stream,
        requests,
        HTTP_CONNECTION_MAX_LIFETIME,
        shutdown,
        upstream,
    )
    .await
}

pub(crate) async fn serve_with_deadline(
    stream: TlsStream<TcpStream>,
    requests: Arc<Semaphore>,
    max_lifetime: Duration,
    shutdown: watch::Receiver<bool>,
    upstream: Arc<Upstream>,
) -> io::Result<()> {
    timeout(
        max_lifetime,
        serve_connection(stream, requests, shutdown, upstream),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP connection lifetime exceeded"))?
}

async fn serve_connection(
    stream: TlsStream<TcpStream>,
    requests: Arc<Semaphore>,
    mut shutdown: watch::Receiver<bool>,
    upstream: Arc<Upstream>,
) -> io::Result<()> {
    if *shutdown.borrow() {
        return Ok(());
    }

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

    let service = service_fn(move |request| {
        handle_request(request, Arc::clone(&requests), Arc::clone(&upstream))
    });

    let result = if use_http2 {
        let connection = http2::Builder::new(TokioExecutor::new())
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
            .serve_connection(io, service);

        tokio::pin!(connection);

        tokio::select! {
            biased;

            _ = wait_for_shutdown(&mut shutdown) => {
                connection.as_mut().graceful_shutdown();
                connection.await
            }

            result = connection.as_mut() => result,
        }
    } else {
        let connection = http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(HTTP1_HEADER_TIMEOUT)
            .max_buf_size(HTTP1_MAX_BUFFER_SIZE)
            .keep_alive(false)
            .serve_connection(io, service);

        tokio::pin!(connection);

        tokio::select! {
            biased;

            _ = wait_for_shutdown(&mut shutdown) => {
                connection.as_mut().graceful_shutdown();
                connection.await
            }

            result = connection.as_mut() => result,
        }
    };

    result.map_err(io::Error::other)
}

async fn handle_request(
    request: Request<Incoming>,
    requests: Arc<Semaphore>,
    upstream: Arc<Upstream>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    process_request(
        request,
        requests,
        upstream,
        MAX_REQUEST_BODY_SIZE,
        REQUEST_BODY_TIMEOUT,
    )
    .await
}

async fn process_request<B>(
    request: Request<B>,
    requests: Arc<Semaphore>,
    upstream: Arc<Upstream>,
    max_request_size: usize,
    request_timeout: Duration,
) -> Result<Response<Full<Bytes>>, Infallible>
where
    B: Body<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let Ok(_permit) = requests.try_acquire_owned() else {
        return Ok(text_response(
            StatusCode::SERVICE_UNAVAILABLE,
            b"Service unavailable\n",
        ));
    };

    let response = match upstream
        .forward(request, max_request_size, request_timeout)
        .await
    {
        Ok(response) => response,

        Err(error) => {
            eprintln!("Proxy request failed: {error:?}");

            text_response(error.status_code(), b"Gateway request failed\n")
        }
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
    use crate::proxy::{ProxyError, collect_request_body};
    use crate::test_support::TestUpstream;

    use std::collections::VecDeque;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use hyper::body::{Frame, SizeHint};

    const TEST_TIMEOUT: Duration = Duration::from_secs(1);

    struct TestBody {
        frames: VecDeque<Result<Frame<Bytes>, io::Error>>,
        stall: bool,
    }

    impl Body for TestBody {
        type Data = Bytes;
        type Error = io::Error;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            let body = self.get_mut();

            if let Some(frame) = body.frames.pop_front() {
                return Poll::Ready(Some(frame));
            }

            if body.stall {
                Poll::Pending
            } else {
                Poll::Ready(None)
            }
        }

        fn size_hint(&self) -> SizeHint {
            SizeHint::default()
        }
    }

    #[tokio::test]
    async fn empty_request_body_is_accepted() {
        let body = Full::new(Bytes::new());

        assert_eq!(
            collect_request_body(body, 1024, TEST_TIMEOUT).await,
            Ok(Bytes::new()),
        );
    }

    #[tokio::test]
    async fn request_body_under_limit_is_accepted() {
        let payload = Bytes::from_static(b"hello");
        let body = Full::new(payload.clone());

        assert_eq!(
            collect_request_body(body, 1024, TEST_TIMEOUT).await,
            Ok(payload),
        );
    }

    #[tokio::test]
    async fn request_body_at_exact_limit_is_accepted() {
        let payload = Bytes::from(vec![0u8; 1024]);
        let body = Full::new(payload.clone());

        assert_eq!(
            collect_request_body(body, 1024, TEST_TIMEOUT).await,
            Ok(payload),
        );
    }

    #[tokio::test]
    async fn oversized_request_body_is_rejected() {
        let body = Full::new(Bytes::from(vec![0; 1025]));

        assert_eq!(
            collect_request_body(body, 1024, TEST_TIMEOUT).await,
            Err(ProxyError::RequestTooLarge),
        );
    }

    #[test]
    fn request_body_errors_map_to_http_status_codes() {
        assert_eq!(
            ProxyError::RequestTooLarge.status_code(),
            StatusCode::PAYLOAD_TOO_LARGE,
        );

        assert_eq!(
            ProxyError::RequestTimeout.status_code(),
            StatusCode::REQUEST_TIMEOUT,
        );

        assert_eq!(
            ProxyError::InvalidRequest.status_code(),
            StatusCode::BAD_REQUEST,
        );
    }

    #[tokio::test]
    async fn request_is_admitted_when_capacity_is_available() {
        let test_upstream = TestUpstream::start().await;
        let requests = Arc::new(Semaphore::new(1));

        let response = process_request(
            Request::new(Full::new(Bytes::new())),
            Arc::clone(&requests),
            test_upstream.upstream(),
            MAX_REQUEST_BODY_SIZE,
            REQUEST_BODY_TIMEOUT,
        )
        .await
        .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(requests.available_permits(), 1);
    }

    #[tokio::test]
    async fn request_is_rejected_when_capacity_is_exhausted() {
        let test_upstream = TestUpstream::start().await;
        let requests = Arc::new(Semaphore::new(1));

        let permit = Arc::clone(&requests).try_acquire_owned().unwrap();

        let response = process_request(
            Request::new(Full::new(Bytes::new())),
            Arc::clone(&requests),
            test_upstream.upstream(),
            MAX_REQUEST_BODY_SIZE,
            REQUEST_BODY_TIMEOUT,
        )
        .await
        .unwrap();

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE,);

        assert_eq!(requests.available_permits(), 0);

        drop(permit);

        assert_eq!(requests.available_permits(), 1);
    }

    #[tokio::test]
    async fn request_is_admitted_after_capacity_recovers() {
        let test_upstream = TestUpstream::start().await;
        let requests = Arc::new(Semaphore::new(1));

        let permit = Arc::clone(&requests).try_acquire_owned().unwrap();

        let rejected = process_request(
            Request::new(Full::new(Bytes::new())),
            Arc::clone(&requests),
            test_upstream.upstream(),
            MAX_REQUEST_BODY_SIZE,
            REQUEST_BODY_TIMEOUT,
        )
        .await
        .unwrap();

        assert_eq!(rejected.status(), StatusCode::SERVICE_UNAVAILABLE,);

        drop(permit);

        let accepted = process_request(
            Request::new(Full::new(Bytes::new())),
            Arc::clone(&requests),
            test_upstream.upstream(),
            MAX_REQUEST_BODY_SIZE,
            REQUEST_BODY_TIMEOUT,
        )
        .await
        .unwrap();

        assert_eq!(accepted.status(), StatusCode::OK);
        assert_eq!(requests.available_permits(), 1);
    }

    #[tokio::test]
    async fn invalid_request_releases_admission_permit() {
        let test_upstream = TestUpstream::start().await;
        let requests = Arc::new(Semaphore::new(1));

        let max_size = 1024;

        let request = Request::builder()
            .method("POST")
            .uri("/")
            .body(Full::new(Bytes::from(vec![0u8; max_size + 1])))
            .unwrap();

        let response = process_request(
            request,
            Arc::clone(&requests),
            test_upstream.upstream(),
            max_size,
            TEST_TIMEOUT,
        )
        .await
        .unwrap();

        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE,);

        assert_eq!(requests.available_permits(), 1);
        assert_eq!(test_upstream.request_count(), 0);

        // Verify that a subsequent valid request succeeds.
        let response = process_request(
            Request::new(Full::new(Bytes::new())),
            Arc::clone(&requests),
            test_upstream.upstream(),
            max_size,
            TEST_TIMEOUT,
        )
        .await
        .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(requests.available_permits(), 1);
        assert_eq!(test_upstream.request_count(), 1);
    }

    #[tokio::test]
    async fn fragmented_body_at_exact_limit_is_accepted() {
        let body = TestBody {
            frames: VecDeque::from([
                Ok(Frame::data(Bytes::from(vec![0; 512]))),
                Ok(Frame::data(Bytes::from(vec![0; 512]))),
            ]),
            stall: false,
        };

        assert_eq!(
            collect_request_body(body, 1024, TEST_TIMEOUT).await,
            Ok(Bytes::from(vec![0u8; 1024]))
        );
    }

    #[tokio::test]
    async fn fragmented_body_over_limit_is_rejected() {
        let body = TestBody {
            frames: VecDeque::from([
                Ok(Frame::data(Bytes::from(vec![0; 512]))),
                Ok(Frame::data(Bytes::from(vec![0; 512]))),
                Ok(Frame::data(Bytes::from_static(b"x"))),
            ]),
            stall: false,
        };

        assert_eq!(
            collect_request_body(body, 1024, TEST_TIMEOUT).await,
            Err(ProxyError::RequestTooLarge),
        );
    }

    #[tokio::test]
    async fn request_body_transport_error_is_rejected() {
        let body = TestBody {
            frames: VecDeque::from([
                Ok(Frame::data(Bytes::from_static(b"hello"))),
                Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "simulated connection reset",
                )),
            ]),
            stall: false,
        };

        assert_eq!(
            collect_request_body(body, 1024, TEST_TIMEOUT).await,
            Err(ProxyError::InvalidRequest),
        );
    }

    #[tokio::test]
    async fn incomplete_request_body_times_out() {
        let body = TestBody {
            frames: VecDeque::from([Ok(Frame::data(Bytes::from_static(b"partial")))]),
            stall: true,
        };

        let result = collect_request_body(body, 1024, Duration::from_millis(50)).await;

        assert_eq!(result, Err(ProxyError::RequestTimeout),);
    }

    #[tokio::test]
    async fn body_timeout_releases_request_permit() {
        let test_upstream = TestUpstream::start().await;
        let requests = Arc::new(Semaphore::new(1));

        let body = TestBody {
            frames: VecDeque::new(),
            stall: true,
        };

        let response = process_request(
            Request::new(body),
            Arc::clone(&requests),
            test_upstream.upstream(),
            MAX_REQUEST_BODY_SIZE,
            REQUEST_BODY_TIMEOUT,
        )
        .await
        .unwrap();

        assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT,);

        assert_eq!(requests.available_permits(), 1);
    }

    #[tokio::test]
    async fn cancelling_active_request_restores_capacity() {
        let test_upstream = TestUpstream::start().await;
        let requests = Arc::new(Semaphore::new(1));

        let body = TestBody {
            frames: VecDeque::new(),
            stall: true,
        };

        let active_request = process_request(
            Request::new(body),
            Arc::clone(&requests),
            test_upstream.upstream(),
            MAX_REQUEST_BODY_SIZE,
            REQUEST_BODY_TIMEOUT,
        );

        let mut active_request = Box::pin(active_request);

        std::future::poll_fn(|cx| {
            use std::future::Future;

            assert!(matches!(active_request.as_mut().poll(cx), Poll::Pending,));

            Poll::Ready(())
        })
        .await;

        assert_eq!(requests.available_permits(), 0);

        let rejected = process_request(
            Request::new(Full::new(Bytes::new())),
            Arc::clone(&requests),
            test_upstream.upstream(),
            MAX_REQUEST_BODY_SIZE,
            REQUEST_BODY_TIMEOUT,
        )
        .await
        .unwrap();

        assert_eq!(rejected.status(), StatusCode::SERVICE_UNAVAILABLE,);

        drop(active_request);

        assert_eq!(requests.available_permits(), 1);

        let accepted = process_request(
            Request::new(Full::new(Bytes::new())),
            Arc::clone(&requests),
            test_upstream.upstream(),
            MAX_REQUEST_BODY_SIZE,
            REQUEST_BODY_TIMEOUT,
        )
        .await
        .unwrap();

        assert_eq!(accepted.status(), StatusCode::OK);
        assert_eq!(requests.available_permits(), 1);
    }

    #[tokio::test]
    async fn repeated_invalid_requests_do_not_leak_permits() {
        let test_upstream = TestUpstream::start().await;
        let requests = Arc::new(Semaphore::new(1));

        let max_size = 1024;

        for iteration in 0..100 {
            let request = Request::builder()
                .method("POST")
                .uri("/")
                .body(Full::new(Bytes::from(vec![0u8; max_size + 1])))
                .unwrap();

            let response = process_request(
                request,
                Arc::clone(&requests),
                test_upstream.upstream(),
                max_size,
                TEST_TIMEOUT,
            )
            .await
            .unwrap();

            assert_eq!(
                response.status(),
                StatusCode::PAYLOAD_TOO_LARGE,
                "Unexpected status at iteration {iteration}",
            );

            assert_eq!(
                requests.available_permits(),
                1,
                "Permit leaked at iteration {iteration}",
            );
        }

        assert_eq!(test_upstream.request_count(), 0);

        let response = process_request(
            Request::new(Full::new(Bytes::new())),
            Arc::clone(&requests),
            test_upstream.upstream(),
            max_size,
            TEST_TIMEOUT,
        )
        .await
        .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(requests.available_permits(), 1);
        assert_eq!(test_upstream.request_count(), 1);
    }
}
