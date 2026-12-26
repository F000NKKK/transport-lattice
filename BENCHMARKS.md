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
