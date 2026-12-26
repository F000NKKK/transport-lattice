//! One asynchronous echo server worker, with identical blocking client drivers.
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    num::NonZeroUsize,
    sync::{Arc, Barrier, mpsc},
    thread,
    time::{Duration, Instant},
};

use async_lattice::{
    executor::TaskSpawner,
    io::{AsyncRead, write_all},
    native::ThreadPool,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use transport_lattice_backend_native::{NativeProvider, TcpConnection as NativeSocket};
use transport_lattice_platform::{TcpBind, TcpListener};

const WARMUP: usize = 50;
const MESSAGES: usize = 300;
const DEADLINE: Duration = Duration::from_secs(60);
const IO_TIMEOUT: Duration = Duration::from_secs(10);

struct Measurement {
    elapsed: Duration,
    samples: Vec<u64>,
}

fn connect(address: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect_timeout(&address, IO_TIMEOUT).unwrap();
    stream.set_nodelay(true).unwrap();
    stream.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
    stream.set_write_timeout(Some(IO_TIMEOUT)).unwrap();
    stream
}

fn clients(sockets: Vec<TcpStream>, size: usize) -> Measurement {
    let count = sockets.len();
    let barrier = Arc::new(Barrier::new(count + 1));
    let (ready, prepared) = mpsc::channel();
    let mut handles = Vec::with_capacity(count);
    for (client_id, mut socket) in sockets.into_iter().enumerate() {
        let barrier = Arc::clone(&barrier);
        let ready = ready.clone();
        handles.push(thread::spawn(move || {
            let mut payload = vec![42; size];
            let mut reply = vec![0; size];
            let mut times = Vec::with_capacity(MESSAGES);
            payload[..8].copy_from_slice(&(client_id as u64).to_le_bytes());

            for index in 0..WARMUP + MESSAGES {
                if index == WARMUP {
                    ready.send(()).unwrap();
                    barrier.wait();
                }
                payload[8..16].copy_from_slice(&(index as u64).to_le_bytes());
                let start = Instant::now();
                socket.write_all(&payload).unwrap();
                socket.read_exact(&mut reply).unwrap();
                let elapsed = start.elapsed();
                assert_eq!(reply, payload);
                if index >= WARMUP {
                    times.push(u64::try_from(elapsed.as_nanos()).unwrap());
                }
            }
            (Instant::now(), times)
        }));
    }
    drop(ready);
    for _ in 0..count {
        prepared.recv_timeout(DEADLINE).unwrap();
    }
    let started = Instant::now();
    barrier.wait();
    let mut samples = Vec::with_capacity(count * MESSAGES);
    let mut finished = started;
    for handle in handles {
        let (completed, mut times) = handle.join().unwrap();
        finished = finished.max(completed);
        samples.append(&mut times);
    }
    assert_eq!(samples.len(), count * MESSAGES);
    assert!(samples.iter().all(|&sample| sample > 0));
    Measurement {
        elapsed: finished.duration_since(started),
        samples,
    }
}

async fn native_echo(mut socket: NativeSocket, size: usize) {
    let mut buffer = Vec::with_capacity(size);
    assert_eq!(buffer.capacity(), size);
    for _ in 0..WARMUP + MESSAGES {
        while buffer.len() < size {
            assert_ne!(socket.read_append(&mut buffer).await.unwrap(), 0);
        }
        assert_eq!(buffer.len(), size);
        write_all(&mut socket, &buffer).await.unwrap();
        buffer.clear();
    }
}

fn native_sample(count: usize, size: usize) -> Measurement {
    let owner = ThreadPool::new(NonZeroUsize::new(1).unwrap()).unwrap();
    let pool = owner.handle();
    let worker = pool.next_worker().unwrap();
    let provider: NativeProvider = NativeProvider::new(worker.reactor().clone());
    let (address, bound) = mpsc::channel();
    let (accepted, incoming) = mpsc::channel();
    worker.spawn_task(async move {
        let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        address.send(listener.local_addr().unwrap()).unwrap();
        for _ in 0..count {
            accepted.send(listener.accept().await.unwrap()).unwrap();
        }
    });

    let address = bound.recv_timeout(DEADLINE).unwrap();
    let (done, completed) = mpsc::channel();
    let mut sockets = Vec::with_capacity(count);
    for _ in 0..count {
        sockets.push(connect(address));
        let socket = incoming.recv_timeout(DEADLINE).unwrap();
        let done = done.clone();
        worker.spawn_task(async move {
            native_echo(socket, size).await;
            done.send(()).unwrap();
        });
    }
    drop(done);
    let measurement = clients(sockets, size);
    for _ in 0..count {
        completed.recv_timeout(DEADLINE).unwrap();
    }
    owner.shutdown().unwrap();
    measurement
}

async fn tokio_echo(mut socket: tokio::net::TcpStream, size: usize) {
    let mut buffer = vec![0; size];
    for _ in 0..WARMUP + MESSAGES {
        socket.read_exact(&mut buffer).await.unwrap();
        socket.write_all(&buffer).await.unwrap();
    }
}

fn tokio_sample(count: usize, size: usize) -> Measurement {
    let (address, bound) = mpsc::channel();
    let (accepted, incoming) = mpsc::channel();
    let server = thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            tokio::time::timeout(DEADLINE, async {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                address.send(listener.local_addr().unwrap()).unwrap();
                let mut tasks = Vec::with_capacity(count);
                for _ in 0..count {
                    let (socket, _) = listener.accept().await.unwrap();
                    socket.set_nodelay(true).unwrap();
                    tasks.push(tokio::spawn(tokio_echo(socket, size)));
                    accepted.send(()).unwrap();
                }
                for task in tasks {
                    task.await.unwrap();
                }
            })
            .await
            .unwrap();
        });
    });

    let address = bound.recv_timeout(DEADLINE).unwrap();
    let mut sockets = Vec::with_capacity(count);
    for _ in 0..count {
        sockets.push(connect(address));
        incoming.recv_timeout(DEADLINE).unwrap();
    }
    let measurement = clients(sockets, size);
    server.join().unwrap();
    measurement
}

fn percentile(sorted: &[u64], percent: usize) -> u64 {
    // Nearest rank over all completed round trips in this sample.
    sorted[(sorted.len() * percent).div_ceil(100) - 1]
}

fn main() {
    println!(
        "connections,payload_bytes,round,implementation,completed,elapsed_ns,p50_ns,p95_ns,p99_ns"
    );
    for count in [1, 8, 32, 64] {
        for size in [64, 1200] {
            for round in 0..6 {
                for index in [round % 2, 1 - round % 2] {
                    let (mode, mut measurement) = if index == 0 {
                        ("lattice", native_sample(count, size))
                    } else {
                        ("tokio", tokio_sample(count, size))
                    };
                    measurement.samples.sort_unstable();
                    println!(
                        "{count},{size},{round},{mode},{},{},{},{},{}",
                        measurement.samples.len(),
                        measurement.elapsed.as_nanos(),
                        percentile(&measurement.samples, 50),
                        percentile(&measurement.samples, 95),
                        percentile(&measurement.samples, 99)
                    );
                }
            }
        }
    }
}
