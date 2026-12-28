//! Scalable TCP echo with one shared asynchronous client driver.
use std::{
    io::Write,
    net::SocketAddr,
    num::NonZeroUsize,
    sync::{Arc, mpsc},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use async_lattice::{executor::TaskSpawner, native::ThreadPool};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::Barrier,
};
use transport_lattice_backend_native::NativeProvider;
use transport_lattice_platform::{TcpBind, TcpListener};

#[path = "../echo_support.rs"]
mod echo_support;
use echo_support::{native_echo, tokio_echo};

const WARMUP: usize = 20;
const MESSAGES: usize = 100;
const DEADLINE: Duration = Duration::from_secs(90);

struct Server {
    address: SocketAddr,
    handle: JoinHandle<()>,
}

fn native_server(count: usize, size: usize) -> Server {
    let (address, bound) = mpsc::channel();
    let handle = thread::spawn(move || {
        let owner = ThreadPool::new(NonZeroUsize::new(1).unwrap()).unwrap();
        let pool = owner.handle();
        let worker = pool.next_worker().unwrap();
        let provider: NativeProvider = NativeProvider::new(worker.reactor().clone());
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
        let (done, completed) = mpsc::channel();
        for _ in 0..count {
            let socket = incoming.recv_timeout(DEADLINE).unwrap();
            let done = done.clone();
            worker.spawn_task(async move {
                native_echo(socket, size, WARMUP + MESSAGES).await;
                done.send(()).unwrap();
            });
        }
        drop(done);
        for _ in 0..count {
            completed.recv_timeout(DEADLINE).unwrap();
        }
        owner.shutdown().unwrap();
    });
    Server {
        address: bound.recv_timeout(DEADLINE).unwrap(),
        handle,
    }
}

fn tokio_server(count: usize, size: usize) -> Server {
    let (address, bound) = mpsc::channel();
    let handle = thread::spawn(move || {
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
                    tasks.push(tokio::spawn(tokio_echo(socket, size, WARMUP + MESSAGES)));
                }
                for task in tasks {
                    task.await.unwrap();
                }
            })
            .await
            .unwrap();
        });
    });
    Server {
        address: bound.recv_timeout(DEADLINE).unwrap(),
        handle,
    }
}

struct Measurement {
    elapsed: Duration,
    samples: Vec<u64>,
}

fn clients(address: SocketAddr, count: usize, size: usize, pause: Duration) -> Measurement {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        tokio::time::timeout(DEADLINE, async {
            let ready = Arc::new(Barrier::new(count + 1));
            let go = Arc::new(Barrier::new(count + 1));
            let mut tasks = Vec::with_capacity(count);
            for client in 0..count {
                // Establish sequentially to avoid benchmarking listener backlog.
                let mut socket = tokio::net::TcpStream::connect(address).await.unwrap();
                socket.set_nodelay(true).unwrap();
                let ready = Arc::clone(&ready);
                let go = Arc::clone(&go);
                tasks.push(tokio::spawn(async move {
                    let mut payload = vec![42; size];
                    let mut reply = vec![0; size];
                    let mut times = Vec::with_capacity(MESSAGES);
                    payload[..8].copy_from_slice(&(client as u64).to_le_bytes());
                    for index in 0..WARMUP + MESSAGES {
                        if index == WARMUP {
                            ready.wait().await;
                            go.wait().await;
                        }
                        if !pause.is_zero() {
                            tokio::time::sleep(pause).await;
                        }
                        payload[8..16].copy_from_slice(&(index as u64).to_le_bytes());
                        let start = Instant::now();
                        socket.write_all(&payload).await.unwrap();
                        socket.read_exact(&mut reply).await.unwrap();
                        let elapsed = start.elapsed();
                        assert_eq!(reply, payload);
                        if index >= WARMUP {
                            times.push(u64::try_from(elapsed.as_nanos()).unwrap());
                        }
                    }
                    (Instant::now(), times)
                }));
            }
            ready.wait().await;
            let started = Instant::now();
            go.wait().await;
            let mut samples = Vec::with_capacity(count * MESSAGES);
            let mut finished = started;
            for task in tasks {
                let (completed, mut times) = task.await.unwrap();
                finished = finished.max(completed);
                samples.append(&mut times);
            }
            assert_eq!(samples.len(), count * MESSAGES);
            assert!(samples.iter().all(|&sample| sample > 0));
            Measurement {
                elapsed: finished.duration_since(started),
                samples,
            }
        })
        .await
        .unwrap()
    })
}

fn percentile(sorted: &[u64], percent: usize) -> u64 {
    sorted[(sorted.len() * percent).div_ceil(100) - 1]
}

// These modes let the Linux profiler trace only the server process, not the
// client runtime. Normal paired runs keep their original workload.
fn profile_mode() -> bool {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return false;
    }
    let [flag, target, workload] = args.as_slice() else {
        panic!("expected --profile-server|--profile-client TARGET dense|sparse|cpu");
    };
    let (count, pause) = match workload.as_str() {
        "dense" => (100, Duration::ZERO),
        "sparse" => (1, Duration::from_millis(5)),
        "cpu" => (1000, Duration::ZERO),
        _ => panic!("unknown profile workload"),
    };
    const SIZE: usize = 64;
    match flag.as_str() {
        "--profile-server" => {
            let server = match target.as_str() {
                "lattice" => native_server(count, SIZE),
                "tokio" => tokio_server(count, SIZE),
                _ => panic!("unknown server implementation"),
            };
            println!("{}", server.address);
            std::io::stdout().flush().unwrap();
            server.handle.join().unwrap();
        }
        "--profile-client" => {
            let measurement = clients(target.parse().unwrap(), count, SIZE, pause);
            println!("completed={}", measurement.samples.len());
        }
        _ => panic!("unknown profile mode"),
    }
    true
}

fn main() {
    if profile_mode() {
        return;
    }
    println!(
        "connections,payload_bytes,round,implementation,completed,elapsed_ns,p50_ns,p95_ns,p99_ns"
    );
    for count in [100, 500, 1000] {
        for size in [64, 1200] {
            for round in 0..4 {
                for index in [round % 2, 1 - round % 2] {
                    let (mode, server) = if index == 0 {
                        ("lattice", native_server(count, size))
                    } else {
                        ("tokio", tokio_server(count, size))
                    };
                    let mut measurement = clients(server.address, count, size, Duration::ZERO);
                    server.handle.join().unwrap();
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
