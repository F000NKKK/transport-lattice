//! Run with cargo run --release -p transport-lattice-tcp --example reorder_bench.
use std::{hint::black_box, time::Instant};
use transport_lattice_tcp::{Sequence, reorder::ReceiveQueue};

fn run<const N: usize>(name: &str, order: &[usize]) {
    const CHUNK: usize = 64;
    const COUNT: usize = 16;
    const ITERATIONS: usize = 50_000;
    let base = Sequence(u32::MAX - 127);
    let payload = [42; CHUNK];
    let mut samples = [0.0; 7];
    for sample in &mut samples {
        let start = Instant::now();
        for _ in 0..ITERATIONS {
            let mut queue = ReceiveQueue::<N>::new(base, (COUNT * CHUNK) as u32).unwrap();
            let mut storage = [0; COUNT * CHUNK];
            for &index in black_box(order) {
                let seq = base.advance((index * CHUNK) as u32);
                let block = queue
                    .plan(seq, black_box(&payload), |position, bytes| {
                        let offset = base.distance_to(position) as usize;
                        storage[offset..offset + bytes.len()].copy_from_slice(bytes);
                    })
                    .unwrap();
                queue.commit(block).unwrap();
            }
            assert_eq!(queue.next(), base.advance((COUNT * CHUNK) as u32));
            assert_eq!(queue.buffered(), (COUNT * CHUNK) as u32);
            black_box(&storage);
        }
        *sample = start.elapsed().as_secs_f64() * 1e9 / (ITERATIONS * COUNT) as f64;
    }
    samples.sort_by(f64::total_cmp);
    println!("capacity={N} pattern={name} ns/segment={:.2}", samples[3]);
}

fn main() {
    let forward: Vec<_> = (0..16).collect();
    let reverse: Vec<_> = (0..16).rev().collect();
    let interleaved: Vec<_> = (1..16).step_by(2).chain((0..16).step_by(2)).collect();
    for (name, order) in [
        ("forward", forward.as_slice()),
        ("reverse", reverse.as_slice()),
        ("interleaved", interleaved.as_slice()),
    ] {
        run::<8>(name, order);
        run::<32>(name, order);
        run::<128>(name, order);
    }
}
