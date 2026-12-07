mod config;
mod http;
mod proxy;
mod tls;

#[cfg(test)]
mod test_support;

use std::error::Error;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout};
use tokio_rustls::TlsAcceptor;

const LISTEN_ADDR: &str = "127.0.0.1:8443";
const MAX_CONNECTIONS: usize = 128;
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);
const MAX_CONCURRENT_REQUESTS: usize = 32;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sigterm = signal(SignalKind::terminate())?;

    let config = config::Config::from_env()?;

    let upstream = Arc::new(proxy::Upstream::new(&config.upstream)?);

    let acceptor = tls::create_acceptor(
        Path::new("certs/server.crt"),
        Path::new("certs/server.key"),
        config.tls_policy,
    )?;

    println!(
        "TLS 1.3 configuration loaded: policy={:?}",
        config.tls_policy
    );

    println!("Upstream configuration loaded: {}", config.upstream);

    eprintln!("WARNING: upstream transport is plaintext HTTP");

    let listener = TcpListener::bind(LISTEN_ADDR).await?;

    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let requests = Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let mut tasks = JoinSet::new();

    println!("QuarimusGate listening on {}", listener.local_addr()?);

    let mut accept_retry_at = Instant::now();

    loop {
        let can_accept = Instant::now() >= accept_retry_at;
        tokio::select! {
            biased;

            _ = sigint.recv() => {
                println!("Received SIGINT");
                break;
            }

            _ = sigterm.recv() => {
                println!("Received SIGTERM");
                break;
            }

            _ = tokio::time::sleep_until(accept_retry_at),
                if !can_accept => {}

            Some(result) = tasks.join_next() => {
                if let Err(error) = result {
                    eprintln!("Connection task failed: {error}");
                }
            }

            result = listener.accept(), if can_accept => {
                let (stream, peer_addr) = match result {
                    Ok(connection) => connection,
                    Err(error) => {
                        eprintln!("TCP accept failed: {error}");
                        accept_retry_at = Instant::now() + ACCEPT_RETRY_DELAY;
                        continue;
                    }
                };

                let Ok(permit) =
                    Arc::clone(&connections).try_acquire_owned()
                else {
                    drop(stream);
                    continue;
                };

                let acceptor = acceptor.clone();
                let requests = Arc::clone(&requests);
                let shutdown = shutdown_rx.clone();
                let upstream = Arc::clone(&upstream);

                tasks.spawn(async move {
                    let _permit = permit;

                    if let Err(error) = handle_tls_connection(
                        stream,
                        acceptor,
                        CONNECTION_TIMEOUT,
                        requests,
                        shutdown,
                        upstream
                    )
                    .await
                    {
                        eprintln!("Connection {peer_addr} failed: {error}");
                    }
                });
            }
        }
    }

    drop(listener);

    shutdown_tx.send_replace(true);

    println!("Draining active connections...");

    drain_connections(&mut tasks, SHUTDOWN_TIMEOUT).await;

    println!("QuarimusGate stopped.");

    Ok(())
}

pub(crate) async fn wait_for_shutdown(shutdown: &mut watch::Receiver<bool>) {
    let _ = shutdown.wait_for(|value| *value).await;
}

async fn drain_connections(tasks: &mut JoinSet<()>, shutdown_timeout: Duration) {
    let drain = async {
        while let Some(result) = tasks.join_next().await {
            if let Err(error) = result {
                eprintln!("Connection task failed: {error}");
            }
        }
    };

    if timeout(shutdown_timeout, drain).await.is_err() {
        eprintln!("Shutdown deadline exceeded. Aborting remaining tasks.");
        tasks.shutdown().await;
    }
}

async fn handle_tls_connection(
    stream: TcpStream,
    acceptor: TlsAcceptor,
    handshake_timeout: Duration,
    requests: Arc<Semaphore>,
    mut shutdown: watch::Receiver<bool>,
    upstream: Arc<proxy::Upstream>,
) -> io::Result<()> {
    let stream = tokio::select! {
        biased;

        _ = wait_for_shutdown(&mut shutdown) => {
            return Ok(());
        }

        result = timeout(
            handshake_timeout,
            acceptor.accept(stream),
        ) => {
            result??
        }
    };

    let connection = stream.get_ref().1;

    println!(
        "TLS handshake completed: version={:?}, group={:?}, cipher={:?}, alpn={:?}",
        connection.protocol_version(),
        connection
            .negotiated_key_exchange_group()
            .map(|group| group.name()),
        connection
            .negotiated_cipher_suite()
            .map(|suite| suite.suite()),
        connection.alpn_protocol().map(String::from_utf8_lossy),
    );

    http::serve(stream, requests, shutdown, upstream).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn connection_permit_is_released_after_task_completion() {
        let connections = Arc::new(Semaphore::new(1));

        let permit = Arc::clone(&connections)
            .try_acquire_owned()
            .expect("first connection should be admitted");

        assert!(connections.try_acquire().is_err());

        let task = tokio::spawn(async move {
            let _permit = permit;
        });

        task.await.expect("connection task should complete");

        assert_eq!(connections.available_permits(), 1);
        assert!(connections.try_acquire().is_ok());
    }

    #[tokio::test]
    async fn shutdown_drains_active_tasks() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let mut tasks = JoinSet::new();
        let completed = Arc::new(AtomicBool::new(false));
        let task_completed = Arc::clone(&completed);

        tasks.spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            task_completed.store(true, Ordering::SeqCst);
        });

        drain_connections(&mut tasks, Duration::from_secs(1)).await;

        assert!(completed.load(Ordering::SeqCst));
        assert!(tasks.is_empty());
    }

    #[tokio::test]
    async fn shutdown_aborts_tasks_after_deadline() {
        let mut tasks = JoinSet::new();
        let connections = Arc::new(Semaphore::new(1));

        let permit = Arc::clone(&connections)
            .try_acquire_owned()
            .expect("connection should be admitted");

        tasks.spawn(async move {
            let _permit = permit;

            std::future::pending::<()>().await;
        });

        assert_eq!(connections.available_permits(), 0);

        drain_connections(&mut tasks, Duration::from_millis(50)).await;

        assert!(tasks.is_empty());
        assert_eq!(connections.available_permits(), 1);
    }
}
