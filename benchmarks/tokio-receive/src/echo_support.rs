//! Shared echo handlers for the blocking-client and asynchronous-client benchmarks.
use async_lattice::io::{AsyncRead, write_all};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use transport_lattice_backend_native::TcpConnection as NativeSocket;

pub async fn native_echo(mut socket: NativeSocket, size: usize, exchanges: usize) {
    let mut buffer = Vec::with_capacity(size);
    assert_eq!(buffer.capacity(), size);
    for _ in 0..exchanges {
        while buffer.len() < size {
            assert_ne!(socket.read_append(&mut buffer).await.unwrap(), 0);
        }
        assert_eq!(buffer.len(), size);
        write_all(&mut socket, &buffer).await.unwrap();
        buffer.clear();
    }
}

pub async fn tokio_echo(mut socket: tokio::net::TcpStream, size: usize, exchanges: usize) {
    let mut buffer = vec![0; size];
    for _ in 0..exchanges {
        socket.read_exact(&mut buffer).await.unwrap();
        socket.write_all(&buffer).await.unwrap();
    }
}
