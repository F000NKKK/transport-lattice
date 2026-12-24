use std::{
    io::Write,
    net::TcpStream,
    thread,
    time::{Duration, Instant},
};
use tokio::{io::AsyncReadExt, net::TcpListener};

fn main() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    println!("payload_bytes,mode,ns_per_byte");
    runtime.block_on(async {
        for size in [64, 512, 8192, 65536] {
            let mut samples = [0.0; 5];
            for sample in &mut samples {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let address = listener.local_addr().unwrap();
                let sender = thread::spawn(move || {
                    let mut socket = TcpStream::connect(address).unwrap();
                    socket.set_nodelay(true).unwrap();
                    let payload = vec![42; size];
                    for _ in 0..1000 {
                        socket.write_all(&payload).unwrap();
                    }
                });
                let (mut socket, _) = listener.accept().await.unwrap();
                socket.set_nodelay(true).unwrap();
                let mut buffer = Vec::with_capacity(8192);
                let mut total = 0;
                let start = Instant::now();
                tokio::time::timeout(Duration::from_secs(30), async {
                    loop {
                        let count = socket.read_buf(&mut buffer).await.unwrap();
                        if count == 0 {
                            break;
                        }
                        assert!(buffer.iter().all(|&byte| byte == 42));
                        total += count;
                        buffer.clear();
                    }
                })
                .await
                .unwrap();
                *sample = start.elapsed().as_secs_f64() * 1e9 / total as f64;
                sender.join().unwrap();
                assert_eq!(total, size * 1000);
            }
            samples.sort_by(f64::total_cmp);
            println!("{size},tokio,{:.6}", samples[2]);
        }
    });
}
