use std::convert::Infallible;
use std::io;
use std::time::Duration;

use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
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

async fn handle_request(_request: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    let mut response = Response::new(Full::new(Bytes::from_static(b"QuarimusGate\n")));

    *response.status_mut() = StatusCode::OK;

    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("text/plain; charset=utf-8"),
    );

    Ok(response)
}
