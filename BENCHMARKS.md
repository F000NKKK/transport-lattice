# Transport comparison policy

Compare equivalent work, not unrelated layers. Competitors are benchmark-only dependencies.

| Reference | Scope |
| --- | --- |
| [etherparse](https://github.com/JulianSchmid/etherparse) | TCP/UDP wire codecs and checksums |
| [pnet_packet](https://docs.rs/pnet_packet/) | Packet views and field access |
| [smoltcp](https://github.com/smoltcp-rs/smoltcp) | Wire codecs, TCP state, retransmission, congestion |
| [xarxa](https://github.com/embassy-rs/xarxa) | Buffer ownership and shared memory architecture |
| [tcpip](https://docs.rs/crate/tcpip/0.2.0) | Userspace transport, sharding, loss recovery |
| Linux TCP/UDP | Native socket baseline, separately measured |

## Planned experiments

- Wire: TCP and UDP, IPv4/IPv6, payloads 0, 64, 512, 1460 and 8192 bytes; parse, field access, encode, checksum separately; valid and malformed inputs; TCP option mixes.
- Scatter/gather: identical bytes with odd/even split positions, 1/2/4/8 slices.
- TCP state: handshake, cumulative ACK, sequence wrap, receive window, reordered segments, loss, retransmission, zero-window probes, close.
- End-to-end: deterministic simulated link with matched MTU, RTT, loss, buffers and congestion algorithm; then separate native loopback experiments.
- Scaling: 1/2/4/8/16 workers, independent connections and shared-resource contention.
- Efficiency: ns/operation, packets/s, application goodput, allocations, copied payload bytes, state bytes per connection, peak memory, latency percentiles.

Pin competitor versions and record features, compiler, CPU, runner and workload. Use identical input and equivalent validation, consume outputs, warm up, rotate execution order, and report repeated measurements with dispersion. Record unsupported scenarios rather than treating missing functionality as zero cost. Distinguish memory throughput from network throughput and published competitor claims from locally reproduced results.

## Feature tracking

Track codec validation, MSS, window scaling, SACK negotiation and recovery, timestamps, RTT/RTO, Reno/CUBIC/BBR, ECN, pacing, PMTU, buffer ownership and cancellation separately. A decoded option is not a negotiated or implemented TCP behavior.

## Measured native UDP improvements

These are internal, paired loopback comparisons, not comparisons against
external libraries or physical-network throughput. Each percentage is the
median of the six per-scenario reductions in median time, covering IPv4/IPv6
and 64/512/1200-byte payloads. A reduction is
`100 * (old_median - new_median) / old_median`.

| Path | Runner | Send | Borrowed receive | Owned receive |
| --- | --- | ---: | ---: | ---: |
| Singleton direct vs mmsg | Linux x86-64 | 6.5% | 21.6% | 21.3% |
| Singleton direct vs mmsg | Linux ARM64 | 6.7% | 11.6% | 11.6% |
| Connected async cached vs decoded | Linux x86-64 | — | 25.1% | 23.4% |
| Connected async cached vs decoded | Linux ARM64 | — | 11.6% | 11.8% |
| Connected async cached vs decoded | Windows x86-64 | — | 12.0% | 12.3% |

Sources: [singleton run](https://github.com/F000NKKK/transport-lattice/actions/runs/51886442535),
[Linux connected run](https://github.com/F000NKKK/transport-lattice/actions/runs/51945303674),
[Windows connected job](https://github.com/F000NKKK/transport-lattice/actions/runs/51945883681/job/160606634405).
The connected benchmark uses the same registered socket and reactor, rotates
four modes over eight rounds of 1000 operations each, validates payload and
metadata, and checks that owned reception preserves the original allocation.
Allocation setup and send are excluded from the receive timing. The logs
contain the median and range of per-round means, not packet-latency
percentiles. No Darwin improvement or external competitor result is claimed
until its measurements are available.

## External UDP receive comparison

The standalone `benchmarks/udp-receive` program compares the shared native
provider (without offload) using Async Lattice against Tokio 1.55.0 on Linux
x86-64/ARM64, Windows and macOS. Tokio is benchmark-only.
It covers IPv4/IPv6, 64/512/1200-byte payloads, and connected/unconnected
borrowed receive into 2048 initialized bytes. A common standard UDP sender
sends exactly one datagram before each timed receive; setup, send and
validation are outside the timed interval. Each sample warms up for 100
operations, then measures 1000; eight paired rounds alternate the order.
Payload sequence, exact length and peer are checked, and Lattice's
truncation flag is checked. Tokio's connected API returns only a length;
the known sender and larger buffer avoid truncation in this workload.

Run:
```sh
cargo run --release --manifest-path benchmarks/udp-receive/Cargo.toml > udp-receive-rounds.csv
python benchmarks/udp-receive/summarize.py udp-receive-rounds.csv udp-receive-summary.csv
```

The summary rejects missing, duplicate, nonfinite or invalid rows and reports
the median and range of per-round means plus median paired time reduction.
This is receive-after-send cost (including readiness if needed), not
packet-latency percentiles, transmit throughput, a saturation benchmark or
a complete runtime comparison. Baseline: [Performance run 51946975935](https://github.com/F000NKKK/transport-lattice/actions/runs/51946975935)
at commit `417a3a9`. All 48 scenario comparisons completed. The table
shows the range of median paired time reductions over six scenarios
per socket mode (positive means less receive time for Lattice).

| Runner | Unconnected | Connected |
| --- | ---: | ---: |
| Linux x86-64 | -13.8% to -10.8% | +3.9% to +5.2% |
| Linux ARM64 | -4.8% to -2.2% | +3.4% to +6.2% |
| Windows x86-64 | +8.1% to +14.1% | +3.0% to +8.7% |
| macOS | -18.1% to -2.5% | -29.7% to -4.9% |

These are single-datagram receive-after-send results from one CI run, not
general runtime or end-to-end throughput claims.

## Linux unconnected receive syscall experiment

Linux now uses `recvfrom(MSG_TRUNC)` instead of preparing a single-iovec
`recvmsg` on the ordinary native UDP path. The full datagram length reported
by Linux is bounded by the destination length before returning metadata.
The source endpoint and truncation indication are preserved, including
zero-length buffers. Darwin and Windows keep their existing syscall paths.
A same-socket, same-reactor A/B test compares both Linux paths over eight
alternating rounds of 1000 operations with 100 warmup operations per round.
CI validates all 96 rows and reports paired median time reductions. No
speedup is claimed until the experiment completes.
