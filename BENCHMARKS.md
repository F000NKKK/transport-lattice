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
CI validates all 96 rows and reports paired median time reductions.
The [x86-64 job](https://github.com/F000NKKK/transport-lattice/actions/runs/51947604838/job/160611989215)
measured 13.6–14.1% lower receive time across six scenarios; the
[ARM64 job](https://github.com/F000NKKK/transport-lattice/actions/runs/51947604838/job/160611989195)
measured 7.9–9.2%. Both parity tests and all paired measurements completed.

### Post-change Linux results against Tokio

The external receive benchmark at commit `44111ad` completed all 24 Linux
scenarios in [Performance run 51947604838](https://github.com/F000NKKK/transport-lattice/actions/runs/51947604838).
The median paired time reduction was positive in every scenario:

| Runner | Unconnected | Connected |
| --- | ---: | ---: |
| Linux x86-64 | +5.0% to +6.1% | +1.6% to +3.4% |
| Linux ARM64 | +5.3% to +9.2% | +3.1% to +5.3% |

This is a new runner sample, not the same-socket before/after measurement.

## TCP receive capacity

Native TCP appends directly into the caller's full spare allocation, bounded
by the native syscall length, rather than imposing an 8192-byte chunk limit.
An individual read may still return a short prefix. No growth or implicit
allocation is performed by the provider; callers control the maximum
requested size through buffer capacity.

The `tcp-capacity` comparison uses the same standard sender and 256 writes of
8192 or 65536 bytes, with reusable receive capacities of 8192 or 65536 bytes
for both Lattice and Tokio 1.55.0. The socket setup and sender preparation
are excluded; the timed region starts before the common sender gate and
ends at EOF, including payload validation. Twelve rounds rotate all six
mode combinations (split Lattice, direct Lattice and Tokio at both capacities). It records successful nonempty read operations and
maximum bytes returned in one read, not syscall counts (readiness retries
may perform additional syscalls). Allocation identity and payload contents
are checked. Results are loopback stream measurements, not physical network
throughput or scheduler-wide results.

```sh
cargo run --release --manifest-path benchmarks/tokio-receive/Cargo.toml --bin tcp-capacity > tcp-capacity-rounds.csv
python benchmarks/tokio-receive/summarize_capacity.py tcp-capacity-rounds.csv tcp-capacity-summary.csv
```

All 144 round rows are checked before summarization. The original split-only
comparison at commit `ba3f1d2` completed on both Linux runners in
[Performance run 51948121124](https://github.com/F000NKKK/transport-lattice/actions/runs/51948121124).
For 65536-byte writes, increasing receive capacity from 8192 to 65536 bytes
reduced the median successful nonempty read count from 2114 to 288 on x86-64
and to 296 on ARM64. At matched 65536-byte capacity, Lattice's median paired
time reduction relative to Tokio was 2.6% and 5.8%, respectively.

The native direct mode now uses the concrete TCP connection's AsyncRead and
AsyncWrite implementations without calling split. This omits the split
owner allocation; both modes use the same receive and write helpers.
The benchmark times steady-state receive, not split construction or memory
allocation. The direct-vs-split comparison completed on all four targets in
[Performance run 51948567864](https://github.com/F000NKKK/transport-lattice/actions/runs/51948567864).
The ranges of median paired time reduction across four buffer/write-size
combinations were:

| Runner | Direct vs split | Direct vs Tokio |
| --- | ---: | ---: |
| Linux x86-64 | +17.6% to +36.8% | +29.8% to +40.0% |
| Linux ARM64 | -2.3% to +1.8% | -8.0% to +6.2% |
| Windows | -2.1% to +1.4% | approximately 0% to +2.0% |
| macOS | -2.9% to +5.5% | -11.1% to +15.1% |

These are single-stream loopback results from one CI run, not an attribution
of all differences to removing the shared allocation.

## Concurrent TCP echo

The `tcp-concurrency` experiment uses one server executor worker for each
implementation: Async Lattice ThreadPool with the native unsplit TCP
connection, versus a Tokio current-thread runtime. Both use IPv4 loopback,
TCP_NODELAY, and identical standard-library blocking clients. Each of 1, 8,
32 or 64 client connections has one outstanding request at a time; payloads
are 64 or 1200 bytes, with client/sequence identifiers checked in the reply.
All connections complete 50 warmup exchanges before the common start
barrier; each performs 300 measured exchanges. Six rounds alternate runtime
order. Connection establishment is excluded. End-to-end RTT includes client
send and read; aggregate rate includes all completed measured echoes from
immediately before the common barrier release through the last client completion.

The raw CSV includes exact exchange count, elapsed time, nearest-rank p50,
p95 and p99 RTT per round. The summary validates all 96 rows and reports the
median of round rates/percentiles and paired throughput/p99 changes.
This workload includes client thread scheduling, kernel I/O and both
directions of traffic. It is not a pure executor benchmark, a multi-worker
scaling test, a real-network test or a 1000-connection stress test.
Baseline results are recorded below.

```sh
cargo run --release --manifest-path benchmarks/tokio-receive/Cargo.toml --bin tcp-concurrency > tcp-concurrency-rounds.csv
python benchmarks/tokio-receive/summarize_concurrency.py tcp-concurrency-rounds.csv tcp-concurrency-summary.csv
```

### Concurrent echo baseline

The [four-platform run 51949952144](https://github.com/F000NKKK/transport-lattice/actions/runs/51949952144)
completed all 32 comparisons. For 64 connections the paired throughput gains
(Lattice versus Tokio) were:

| Runner | 64-byte echo | 1200-byte echo |
| --- | ---: | ---: |
| Linux x86-64 | -17.6% | -14.8% |
| Linux ARM64 | -19.8% | -19.0% |
| Windows | -26.5% | -25.5% |
| macOS | +1.9% | -14.0% |

These results include blocking client thread scheduling. They identify a
throughput regression relative to Tokio under this workload, not its cause.

## TCP scale: asynchronous client driver

The separate `tcp-scale` benchmark reuses the same server echo handlers,
runs 100, 500 and 1000 established connections using a single Tokio
current-thread client driver for both server implementations, and eliminates
one OS thread per client. Each client warms up 20 exchanges and measures
100 sequential exchanges after a two-stage asynchronous barrier. Four
rounds alternate the server order for both 64 and 1200 byte messages.
The same CSV summaries validate 48 raw rows. Both servers use one worker;
the shared client may itself become the bottleneck, so results are
end-to-end echo throughput/RTT, not pure server capacity. Initially the
CI matrix covers Linux x86-64/ARM64 with an explicit 8192 descriptor limit.
Windows and Darwin scale results remain unmeasured.

```sh
ulimit -n 8192
cargo run --release --manifest-path benchmarks/tokio-receive/Cargo.toml --bin tcp-scale > tcp-scale-rounds.csv
python benchmarks/tokio-receive/summarize_concurrency.py tcp-scale-rounds.csv tcp-scale-summary.csv --scale
```

### Scale baseline

Both Linux jobs in [run 51955220275](https://github.com/F000NKKK/transport-lattice/actions/runs/51955220275)
completed all six scenarios per architecture. Median paired throughput
changes versus Tokio, for 1000 simultaneous connections:

| Runner | Payload | Lattice echoes/s (median) | Tokio echoes/s (median) | Paired throughput gain |
| --- | ---: | ---: | ---: | ---: |
| Linux x86-64 | 64 | 99,736 | 129,882 | -23.1% |
| Linux x86-64 | 1200 | 88,809 | 114,105 | -21.5% |
| Linux ARM64 | 64 | 188,398 | 266,547 | -29.4% |
| Linux ARM64 | 1200 | 180,609 | 250,653 | -27.8% |

All six scenarios on each architecture had lower throughput than Tokio.
No cause is inferred from these end-to-end timings.

### Linux server syscall audit

The `tcp-syscalls` CI job separates the server and client into different
processes and traces only server threads via `strace -f -c`. Both runtimes
receive 100 connections with 64-byte echoes, 20 warmup and 100 measured
exchanges per connection. The client verifies 10,000 measured replies;
the server must finish all 12,000 exchanges successfully.

The audit checks the hypothesis of excessive epoll interest changes in the
Async Lattice reactor. It reports syscall counts normalized per total echo
(including warmup); setup, teardown and wake-fd activity are included.
This is a diagnostic count, not the untraced timing benchmark. Traced
timings are not compared, and traced scheduling can change syscall counts.
The [initial run](https://github.com/F000NKKK/transport-lattice/actions/runs/52359807334)
reported 211 vs 203 epoll_ctl calls on x86-64 and 209 vs 203 on ARM64
(Lattice vs Tokio). This dense traced workload does not establish that
interest churn explains the untraced throughput gap.

```sh
cargo build --release --manifest-path benchmarks/tokio-receive/Cargo.toml --bin tcp-scale
python benchmarks/tokio-receive/profile_tcp_scale.py benchmarks/tokio-receive/target/release/tcp-scale tcp-profile
```

The next audit adds a sparse workload (one connection, 5 ms client pause
before each request, 120 exchanges with warmup) to encourage actual readiness
waits. It also measures untraced CPU usage for 1000 connections and 120,000
total exchanges per sample using GNU time on the server only. Four rounds
alternate the server order and report user/system CPU seconds, voluntary
and involuntary context switches, and total server CPU ns per echo.
Setup, warmup and teardown are included. CPU usage is not wall time, and
the timed client runs in a separate process. Results from [run 52360391946](https://github.com/F000NKKK/transport-lattice/actions/runs/52360391946):

| Linux runner | Dense epoll_ctl (Lattice / Tokio) | Sparse epoll_ctl (Lattice / Tokio) | Untraced server CPU ns/echo (Lattice / Tokio) |
| --- | ---: | ---: | ---: |
| x86-64 | 217 / 203 | 243 / 5 | 11875 / 8750 |
| ARM64 | 213 / 203 | 243 / 5 | 5541.667 / 3791.667 |

Sparse interest churn is established for this workload; the dense throughput
shortfall is not explained by traced syscall counts alone.

### Isolating an Async revision

The `Async revision comparison` workflow builds the unchanged Transport
benchmark against two pinned Async Lattice source revisions (before and after
the waiter lock optimization) using command-line Cargo patches in this
standalone benchmark only. Transport and the two Async revisions are checked
out as sibling workspaces, not nested, so Cargo resolves each Async crate's
inherited dependencies against its own workspace root. Every resolved Async package must come from the
selected checkout at version 0.5.0; the shared benchmark lockfile must remain
identical. Production manifests and release pins are unchanged.
Both variants run on each Linux runner (reversed order across architectures),
with the same benchmark code and profiling parameters. The artifacts retain
revision IDs, environment, both lockfiles, metadata, throughput and RTT rounds,
server-only syscall counts and untraced CPU data. Tokio serves as a control in
each variant; separate sequential runs remain subject to scheduling noise.
The [completed run 52685301960](https://github.com/F000NKKK/transport-lattice/actions/runs/52685301960)
compared baseline `dbc8c5e` and candidate `7715f57` (lock optimization plus
non-production test cleanup). Both jobs passed origin/lockfile checks and
all measurements. At 1,000 connections:

| Runner | Payload bytes | Lattice baseline echoes/s | Candidate echoes/s | Lattice change | Tokio control change | Control-normalized change | Lattice p99 change |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| x86-64 | 64 | 156724 | 155780 | -0.60% | -0.60% | -0.01% | +6.48% |
| x86-64 | 1200 | 143388 | 141496 | -1.32% | +3.83% | -4.96% | +10.74% |
| ARM64 | 64 | 120898 | 121898 | +0.83% | +0.02% | +0.81% | -2.16% |
| ARM64 | 1200 | 110779 | 113570 | +2.52% | +0.34% | +2.18% | -2.74% |

Untraced Lattice server CPU ns/echo changed from 6458.333 to 6666.667
on x86-64 and 8208.333 to 8000 on ARM64. Tokio changed from 4916.667
to 5083.333 and 6166.667 to 6083.333. The sparse epoll_ctl count was
243 vs 5 (Lattice/Tokio) in both revisions on both runners. The lock-only
change does not establish a consistent throughput or CPU improvement.

The automatic `revision-summary.csv` compares the medians of both revisions
and the concurrent benchmark's Tokio control; it also validates and reports
raw server CPU and syscall counts. The control-normalized delta is
`100 * ((candidate_lattice / baseline_lattice) / (candidate_tokio / baseline_tokio) - 1)`.
Positive values mean higher metric values (better for throughput, worse for
latency/CPU/syscall counts). The ratio-of-ratios is a diagnostic for shared
runner drift, not a significance test or proof of causation. Both variants
remain sequential; more repeated blocks are needed to bound variance.

```sh
python3 benchmarks/tokio-receive/compare_async_revisions.py async-comparison revision-summary.csv
```

