use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::proxy::Upstream;

pub(crate) const UPSTREAM_RESPONSE: &[u8] = b"Test upstream response\n";

pub(crate) struct TestUpstream {
    upstream: Arc<Upstream>,
    task: JoinHandle<()>,
    request_count: Arc<AtomicUsize>,
}

impl TestUpstream {
    pub(crate) async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();

        let address = listener.local_addr().unwrap();

        let uri: Uri = format!("http://{address}").parse().unwrap();

        let upstream = Arc::new(Upstream::new(&uri).unwrap());

        let request_count = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&request_count);

        let task = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();

                let counter = Arc::clone(&counter);

                let service = service_fn(move |request: Request<Incoming>| {
                    let counter = Arc::clone(&counter);

                    async move {
                        counter.fetch_add(1, Ordering::SeqCst);

                        let response = match Limited::new(request.into_body(), 1024 * 1024)
                            .collect()
                            .await
                        {
                            Ok(_) => {
                                Response::new(Full::new(Bytes::from_static(UPSTREAM_RESPONSE)))
                            }

                            Err(_) => Response::builder()
                                .status(StatusCode::BAD_REQUEST)
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        };

                        Ok::<_, Infallible>(response)
                    }
                });

                timeout(
                    Duration::from_secs(5),
                    http1::Builder::new()
                        .keep_alive(false)
                        .serve_connection(TokioIo::new(stream), service),
                )
                .await
                .expect("Test upstream connection timed out")
                .expect("Test upstream connection failed");
            }
        });

        Self {
            upstream,
            task,
            request_count,
        }
    }

    pub(crate) fn upstream(&self) -> Arc<Upstream> {
        Arc::clone(&self.upstream)
    }

    pub(crate) fn request_count(&self) -> usize {
        self.request_count.load(Ordering::SeqCst)
    }
}

impl Drop for TestUpstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}
