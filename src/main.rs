use std::io;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:8443").await?;

    println!("QuarimusGate listening on {}", listener.local_addr()?);

    loop {
        let (stream, peer_addr) = listener.accept().await?;

        println!("Accepted connection from {peer_addr}");

        drop(stream);
    }
}
