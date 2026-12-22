//! Run with cargo run --release -p transport-lattice-tcp --example sender_bench.
use std::{hint::black_box, time::Instant};
use transport_lattice_tcp::{Sequence, sender::Sender};

fn run<const N: usize>(segments: u32, loss: bool) {
    const ITERATIONS: usize = 100_000;
    const MSS: u32 = 1000;
    let mut samples = [0.0; 7];
    for sample in &mut samples {
        let start = Instant::now();
        for _ in 0..ITERATIONS {
            let base = black_box(Sequence(u32::MAX - 499));
            let mut sender = Sender::<N>::new(base, 16_000, MSS as u16).unwrap();
            for index in 0..segments {
                assert_eq!(
                    sender.sent(MSS, u64::from(index)),
                    Some(base.advance(index * MSS))
                );
            }
            let now = if loss {
                assert_eq!(sender.poll_timeout(1000), Some((base, MSS)));
                1100
            } else {
                50
            };
            let result = sender.acknowledge(base.advance(segments * MSS), now);
            assert_eq!(result.map(|ack| ack.0), Some(segments * MSS));
            assert_eq!(sender.deadline(), None);
            black_box(&sender);
        }
        *sample = start.elapsed().as_secs_f64() * 1e9 / ITERATIONS as f64;
    }
    samples.sort_by(f64::total_cmp);
    println!(
        "capacity={N} segments={segments} loss={loss} ns/flight={:.2} ns/segment={:.2}",
        samples[3],
        samples[3] / f64::from(segments)
    );
}

fn main() {
    for segments in [1, 4, 8] {
        for loss in [false, true] {
            run::<8>(segments, loss);
            run::<32>(segments, loss);
            run::<128>(segments, loss);
        }
    }
}
