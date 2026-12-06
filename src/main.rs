use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;

const LISTEN_ADDR: &str = "127.0.0.1:8443";
const MAX_CONNECTIONS: usize = 128;
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);

#[tokio::main]
async fn main() -> io::Result<()> {
    let listener = TcpListener::bind(LISTEN_ADDR).await?;
    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));

    println!("QuarimusGate listening on {}", listener.local_addr()?);

    loop {
        let (stream, peer_addr) = listener.accept().await?;

        let Ok(permit) = Arc::clone(&connections).try_acquire_owned() else {
            drop(stream);
            continue;
        };

        tokio::spawn(async move {
            if let Err(error) = handle_connection(stream).await {
                eprintln!("Connection {peer_addr} failed: {error}");
            }

            drop(permit);
        });
    }
}

async fn handle_connection(mut stream: TcpStream) -> io::Result<()> {
    let mut buffer = [0u8; 1024];

    timeout(CONNECTION_TIMEOUT, stream.read(&mut buffer)).await??;

    Ok(())
}
