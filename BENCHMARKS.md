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

No comparative Transport Lattice performance results have been established by this document.
