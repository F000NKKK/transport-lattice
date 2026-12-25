# Linux UDP microbenchmarks

## Descriptor stack specialization

The Linux UDP syscall adapter uses separate non-inlined descriptor arrays for
batch capacities 8, 32 and 64 (and now 1). The goal is bounded stack usage,
especially for small batches, rather than a guaranteed throughput improvement.

Evidence from [90bb281](https://github.com/F000NKKK/transport-lattice/commit/90bb2814954779c372b6c30f3866579cc265e9cf),
[Performance run 51744124005](https://github.com/F000NKKK/transport-lattice/actions/runs/51744124005):
ARM64 object disassembly, including saved registers and the 16-byte dispatcher
frame, shows these send-side stack sizes (excluding the libc/syscall callee):

| Batch length | Send dispatcher + selected specialization |
| --- | ---: |
| 1 | 128 B |
| 2–8 | 688 B |
| 9–32 | 2640 B |
| 33–64 | 5200 B |

The previous inlined dispatcher reserved 5184 B for nonempty sends.
On the same revision, both borrowed and owned receive used 704 B for batches
of 1–8. The receive singleton specialization must be measured independently
on a subsequent build.

The paired send experiment compared the original inline descriptor path and
the isolated path (also including the singleton change for batch length 1).
Each architecture covered IPv4 and IPv6, 64/512/1200-byte payloads, and batch
lengths 1/3/8/9/17/32/33/64: 48 paired median comparisons, eight alternating
rounds of 500 iterations per mode. Timing excluded receiver drain and payload
validation. Mean percentage reduction in median ns/datagram, giving each
scenario equal weight:

| Runner | All 48 scenarios | Singleton only |
| --- | ---: | ---: |
| Ubuntu ARM64 | +0.039% | +0.747% |
| Ubuntu x86-64 | -0.049% | -0.021% |

These are single hosted-runner observations, not confidence intervals or
evidence of a meaningful speedup. The isolated path is retained for its
verified stack footprint, and the duplicate experimental implementation is
removed. The permanent send-only benchmark now compares ordinary nonblocking
UDP sends against native batch sends with the same paired sampling and
payload validation.

Reproduce on Linux:

```sh
cargo test --release -p transport-lattice-backend-linux udp_batch_send_benchmark -- --ignored --nocapture
cargo test --release -p transport-lattice-backend-linux udp_batch_receive_benchmark -- --ignored --nocapture
```

The Performance workflow publishes the CSV and compiler/disassembly artifacts
on both Linux architectures. Measurements are loopback-only, not NIC or
end-to-end production throughput claims.
