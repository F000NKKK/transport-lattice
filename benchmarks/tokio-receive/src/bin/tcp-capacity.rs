//! Compare equal-size receive buffers and record successful TCP read counts.
use std::{
    io::Write,
    net::{SocketAddr, TcpStream},
    sync::mpsc::{self, Receiver, Sender},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use async_lattice::io::AsyncRead;
use tokio::io::AsyncReadExt;
use transport_lattice_backend_native::{NativeProvider, Reactor};
use transport_lattice_platform::{TcpBind, TcpConnection, TcpListener};

const CHUNKS: usize = 256;
const DEADLINE: Duration = Duration::from_secs(20);

fn sender(address: SocketAddr, size: usize) -> (Sender<()>, Receiver<()>, JoinHandle<()>) {
    let (start, wait) = mpsc::channel();
    let (ready, prepared) = mpsc::channel();
    let handle = thread::spawn(move || {
        let mut socket = TcpStream::connect(address).unwrap();
        socket.set_nodelay(true).unwrap();
        socket.set_write_timeout(Some(DEADLINE)).unwrap();
        let payload = vec![42; size];
        ready.send(()).unwrap();
        wait.recv().unwrap();
        for _ in 0..CHUNKS {
            socket.write_all(&payload).unwrap();
        }
    });
    (start, prepared, handle)
}

#[derive(Default)]
struct Stats {
    bytes: usize,
    reads: usize,
    max_read: usize,
    ns_per_byte: f64,
}

impl Stats {
    fn record(&mut self, count: usize, buffer: &[u8]) {
        assert_eq!(buffer.len(), count);
        assert!(buffer.iter().all(|&byte| byte == 42));
        self.bytes += count;
        self.reads += 1;
        self.max_read = self.max_read.max(count);
    }

    fn finish(mut self, start: Instant, size: usize, handle: JoinHandle<()>) -> Self {
        let elapsed = start.elapsed();
        handle.join().unwrap();
        assert_eq!(self.bytes, size * CHUNKS);
        self.ns_per_byte = elapsed.as_secs_f64() * 1e9 / self.bytes as f64;
        self
    }
}

async fn native_receive(
    mut reader: impl AsyncRead,
    size: usize,
    capacity: usize,
    gate: Sender<()>,
    ready: Receiver<()>,
    handle: JoinHandle<()>,
) -> Stats {
    let mut buffer = Vec::with_capacity(capacity);
    assert_eq!(buffer.capacity(), capacity);
    let pointer = buffer.as_ptr();
    let mut stats = Stats::default();
    ready.recv_timeout(DEADLINE).unwrap();
    let start = Instant::now();
    gate.send(()).unwrap();
    loop {
        let count = reader.read_append(&mut buffer).await.unwrap();
        if count == 0 {
            break;
        }
        stats.record(count, &buffer);
        assert_eq!(buffer.as_ptr(), pointer);
        buffer.clear();
    }
    stats.finish(start, size, handle)
}

fn native_sample(size: usize, capacity: usize, direct: bool) -> Stats {
    let reactor = Reactor::new().unwrap();
    let provider: NativeProvider = NativeProvider::new(reactor.clone());
    reactor
        .block_on_until(Instant::now() + DEADLINE, async {
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let (gate, ready, handle) = sender(listener.local_addr().unwrap(), size);
            let connection = listener.accept().await.unwrap();
            if direct {
                native_receive(connection, size, capacity, gate, ready, handle).await
            } else {
                let (reader, _) = connection.split();
                native_receive(reader, size, capacity, gate, ready, handle).await
            }
        })
        .unwrap()
}

fn tokio_sample(size: usize, capacity: usize) -> Stats {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        tokio::time::timeout(DEADLINE, async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (gate, ready, handle) = sender(listener.local_addr().unwrap(), size);
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.set_nodelay(true).unwrap();
            let mut buffer = Vec::with_capacity(capacity);
            assert_eq!(buffer.capacity(), capacity);
            let pointer = buffer.as_ptr();
            let mut stats = Stats::default();
            ready.recv_timeout(DEADLINE).unwrap();
            let start = Instant::now();
            gate.send(()).unwrap();
            loop {
                let count = socket.read_buf(&mut buffer).await.unwrap();
                if count == 0 {
                    break;
                }
                stats.record(count, &buffer);
                assert_eq!(buffer.as_ptr(), pointer);
                buffer.clear();
            }
            stats.finish(start, size, handle)
        })
        .await
        .unwrap()
    })
}

fn main() {
    println!("write_bytes,capacity,round,implementation,ns_per_byte,reads,max_read_bytes");
    let modes = [
        (8192, "lattice"),
        (8192, "lattice-direct"),
        (8192, "tokio"),
        (65536, "lattice"),
        (65536, "lattice-direct"),
        (65536, "tokio"),
    ];
    for size in [8192, 65536] {
        for round in 0..12 {
            for index in 0..modes.len() {
                let (capacity, implementation) = modes[(round + index) % modes.len()];
                let sample = match implementation {
                    "lattice" => native_sample(size, capacity, false),
                    "lattice-direct" => native_sample(size, capacity, true),
                    _ => tokio_sample(size, capacity),
                };
                println!(
                    "{size},{capacity},{round},{implementation},{:.6},{},{}",
                    sample.ns_per_byte, sample.reads, sample.max_read
                );
            }
        }
    }
}
