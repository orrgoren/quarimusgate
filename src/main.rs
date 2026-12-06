use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout};

const LISTEN_ADDR: &str = "127.0.0.1:8443";
const MAX_CONNECTIONS: usize = 128;
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);

#[tokio::main]
async fn main() -> io::Result<()> {
    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sigterm = signal(SignalKind::terminate())?;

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

                tasks.spawn(async move {
                    let _permit = permit;

                    if let Err(error) = handle_connection(stream, CONNECTION_TIMEOUT).await {
                        eprintln!("Connection {peer_addr} failed: {error}");
                    }
                });
            }
        }
    }

    drop(listener);

    println!("Draining active connections...");

    let drain = async {
        while let Some(result) = tasks.join_next().await {
            if let Err(error) = result {
                eprintln!("Connection task failed: {error}");
            }
        }
    };

    if timeout(SHUTDOWN_TIMEOUT, drain).await.is_err() {
        eprintln!("Shutdown deadline exceeded. Aborting remaining tasks.");
        tasks.shutdown().await;
    }

    println!("QuarimusGate stopped.");

    Ok(())
}

async fn handle_connection(mut stream: TcpStream, connection_timeout: Duration) -> io::Result<()> {
    let mut buffer = [0u8; 1024];

    timeout(connection_timeout, stream.read(&mut buffer)).await??;

    Ok(())
}
