mod tls;

use std::error::Error;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout};
use tokio_rustls::TlsAcceptor;

const LISTEN_ADDR: &str = "127.0.0.1:8443";
const MAX_CONNECTIONS: usize = 128;
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sigterm = signal(SignalKind::terminate())?;

    let acceptor =
        tls::create_acceptor(Path::new("certs/server.crt"), Path::new("certs/server.key"))?;

    println!("TLS 1.3 configuration loaded");

    let listener = TcpListener::bind(LISTEN_ADDR).await?;
    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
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
                tasks.spawn(async move {
                    let _permit = permit;

                    if let Err(error) =
                        handle_tls_connection(stream, acceptor, CONNECTION_TIMEOUT).await
                    {
                        eprintln!("Connection {peer_addr} failed: {error}");
                    }
                });
            }
        }
    }

    drop(listener);

    println!("Draining active connections...");

    drain_connections(&mut tasks, SHUTDOWN_TIMEOUT).await;

    println!("QuarimusGate stopped.");

    Ok(())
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
) -> io::Result<()> {
    let mut stream = timeout(handshake_timeout, acceptor.accept(stream)).await??;

    let connection = stream.get_ref().1;

    println!(
        "TLS handshake completed: version={:?}, group={:?}, cipher={:?}",
        connection.protocol_version(),
        connection
            .negotiated_key_exchange_group()
            .map(|group| group.name()),
        connection
            .negotiated_cipher_suite()
            .map(|suite| suite.suite()),
    );

    timeout(handshake_timeout, stream.shutdown()).await??;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn handle_connection(
        mut stream: TcpStream,
        connection_timeout: Duration,
    ) -> io::Result<()> {
        let mut buffer = [0u8; 1024];

        timeout(connection_timeout, stream.read(&mut buffer)).await??;

        Ok(())
    }

    #[tokio::test]
    async fn connection_closes_after_receiving_data() -> io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;

        let mut client = TcpStream::connect(address).await?;
        let (server, _) = listener.accept().await?;

        client.write_all(b"hello").await?;

        handle_connection(server, CONNECTION_TIMEOUT).await?;

        let mut buffer = [0u8; 1];
        let bytes_read = timeout(Duration::from_secs(1), client.read(&mut buffer)).await??;

        assert_eq!(bytes_read, 0);

        Ok(())
    }

    #[tokio::test]
    async fn idle_connection_times_out() -> io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;

        let _client = TcpStream::connect(address).await?;
        let (server, _) = listener.accept().await?;

        let error = handle_connection(server, Duration::from_millis(100))
            .await
            .expect_err("idle connection should time out");

        assert_eq!(error.kind(), io::ErrorKind::TimedOut);

        Ok(())
    }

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
