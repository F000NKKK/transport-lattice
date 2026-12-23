//! Run with cargo run --release -p transport-lattice-tcp --example scoreboard_bench.
use std::{hint::black_box, time::Instant};
use transport_lattice_tcp::{SackBlock, Sequence, scoreboard::Scoreboard};

fn measure(mut operation: impl FnMut() -> bool) -> f64 {
    const ITERATIONS: u32 = 1_000_000;
    let start = Instant::now();
    for _ in 0..ITERATIONS {
        black_box(operation());
    }
    start.elapsed().as_secs_f64() * 1e9 / f64::from(ITERATIONS)
}

fn compare<const N: usize>(used: usize) {
    let base = Sequence(u32::MAX - 127);
    let mut board = Scoreboard::<N>::new(base);
    let block = |start, end| SackBlock {
        left: base.advance(start),
        right: base.advance(end),
    };
    for index in 0..used as u32 {
        assert!(board.insert(block(index * 4, index * 4 + 2), 4096));
    }
    for (name, candidate) in [
        ("merge", block(1, 3)),
        ("append", block(2048, 2050)),
        ("invalid", block(4096, 4097)),
    ] {
        let mut trial = board;
        assert_eq!(
            board.can_insert(candidate, 4096),
            trial.insert(candidate, 4096)
        );
        let mut direct = [0.0; 8];
        let mut copy = [0.0; 8];
        let mut check = || black_box(&board).can_insert(black_box(candidate), 4096);
        let mut insert = || {
            let mut trial = *black_box(&board);
            let accepted = trial.insert(black_box(candidate), 4096);
            black_box(&trial);
            accepted
        };
        for round in 0..8 {
            if round % 2 == 0 {
                direct[round] = measure(&mut check);
                copy[round] = measure(&mut insert);
            } else {
                copy[round] = measure(&mut insert);
                direct[round] = measure(&mut check);
            }
        }
        direct.sort_by(f64::total_cmp);
        copy.sort_by(f64::total_cmp);
        let direct = (direct[3] + direct[4]) / 2.0;
        let copy = (copy[3] + copy[4]) / 2.0;
        println!(
            "capacity={N} used={used} case={name} check={direct:.2} ns copy_insert={copy:.2} ns ratio={:.2}",
            copy / direct
        );
    }
}

fn main() {
    compare::<8>(4);
    compare::<8>(8);
    compare::<32>(16);
    compare::<32>(32);
    compare::<128>(64);
    compare::<128>(128);
}
