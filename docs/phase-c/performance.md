# C5–C6 · Measured performance

[Raw samples](../../benchmarks/results/phase-c/samples.csv) · [Case statistics](../../benchmarks/results/phase-c/summary.csv) · [Machine and versions](../../benchmarks/results/phase-c/environment.json) · [Reproduce](reproduce.md)

## Measurement design

The 15 December 2026 run took 60.48 s for 97 cases and 679 recorded samples. Intel Core i5-1235U,
10 cores / 12 logical processors, 20,675,640 KiB visible RAM, Windows 11 IoT Enterprise build 26300
(CIM product name, despite Python's Windows-10 compatibility string), CPython 3.11.9, PyCryptodome
4.7.0. Charts used Matplotlib 3.11.2. No regression suite ran alongside these measurements.

- benchmarks/phase_c.py reuses Member 4's bench_hashing.time_operation, hash and RSA case builders
  and bench_aes.direct_batch. It measures the actual SecureClient and start_server in place of the older
  synthetic message estimate. Existing benchmark results are preserved in their original location.
- One warm-up, calibration toward 45 ms per sample, then seven measured repetitions with time.perf_counter.
  Key generation, key storage, password checks and verified connections use one warm-up and seven individual calls.
  Each CSV sample is an entire measured interval divided by its loop count. No outliers removed.
  Arithmetic mean, median and sample standard deviation use the seven per-call times in milliseconds.
  No confidence interval, percentile target or universal performance guarantee is implied.
- Payloads are random bytes created outside timing or ASCII for messages. A fixed input is reused per case.
  AES and hybrid cover 64 B, 1 KiB, 16 KiB, 256 KiB, 1 MiB and 10 MiB. File tests include staging,
  reading and publishing temporary files. Operating system caches were not flushed.
- RSA-2048 OAEP encrypts a 32-byte key, under the SHA-256 OAEP limit of 190 bytes. PSS signs a 1 KiB document.
  PEM parsing is included. Hybrid tests wrap a fresh symmetric key. Key-management operations use a
  separate temporary store. Zero payload size means a setup or management operation, with no byte rate.
- One call in the threading comparison encrypts the same eight independent records sequentially or in a
  reused pool of two or four threads. Each record gets a fresh GCM nonce. Record sizes through 1 MiB were
  compared. Pool startup is excluded. Speedup = sequential median divided by threaded median at equal work.
- Connection timing includes TCP setup, pin verification, OAEP exchange, transcript confirmation and the encrypted
  welcome. It excludes account operations, disconnect and persistent identity loading. The server and clients
  share one process on IPv4 loopback. Echo latency includes one full verified request/reply and comparison.
  Single-client timing uses one active client, with other connections idle. Concurrent timing dispatches 12
  synchronous 1 KiB echoes per active client per batch via a thread pool. Worker counts mean active clients
  for these rows. The client and server share the CPU. This is not an external network capacity measurement.
- units_s = units per call / median seconds. MiB/s = units_s × payload bytes / 1,048,576. For echoes this
  counts request payload only, excluding replies, headers, Base64 and TCP overhead. For RSA it is document
  or key bytes, not bulk bandwidth. Timing series are categorical by input size. Log axes are labeled.

## Results

| Operation | Payload | Median | Observation |
|---|---:|---:|---|
| AES encrypt / decrypt | 10 MiB | 6.356 / 6.097 ms | 1,573 / 1,640 MiB/s |
| File encrypt / decrypt | 10 MiB | 19.386 / 21.406 ms | 516 / 467 MiB/s |
| SHA-256 memory / file | 10 MiB | 12.943 / 18.481 ms | 773 / 541 MiB/s |
| HMAC generate / verify | 1 KiB | 35.9 / 38.6 µs | 27.2 / 25.3 MiB/s |
| RSA key generation | 2048 bits | 106.927 ms | Sample SD 46.863 ms |
| OAEP encrypt / decrypt | 32 B | 0.258 / 13.136 ms | Public and private operations include key parsing |
| PSS sign / verify | 1 KiB | 27.104 / 0.539 ms | RSA is outside the chat path |
| Hybrid encrypt / decrypt | 10 MiB | 6.283 / 17.652 ms | Private-key work adds a fixed component |
| Save / load / rotate | 256-bit key | 20.206 / 16.713 / 84.360 ms | Rotation SD 56.155 ms |
| Local password verification | 200,000 rounds | 33.486 ms | Single-user measurement, excludes server lock waits |
| Verified connection | One new socket | 34.429 ms | SD 3.031 ms |
| Authenticated echo | 1 KiB | 2.073 ms | 0.471 MiB/s |
| Authenticated echo | 16 KiB | 1.275 ms | 12.26 MiB/s |

### What the numbers support

**Threading did not accelerate these batches.** For eight 1 KiB records, sequential encryption took 0.362 ms
versus 1.093 and 1.229 ms for two and four workers. At 1 MiB per record, sequential took 6.606 ms versus
7.456 and 7.184 ms. The best measured ratio was 0.920×. Submission, synchronization and allocation overhead
are plausible contributors. Larger records spread those costs over more work. The measurements do not isolate
the interpreter lock or prove that other hardware or larger batches cannot benefit. Background UI work still
serves responsiveness.

**More clients did not improve aggregate throughput.** The 1, 2, 4 and 8 active-client runs measured
1,440, 954, 631 and 627 echoes/s. Concurrency provides independent sessions. Scheduling and shared-process
contention may reduce throughput. The batch test uses a different loop and occurred later than the isolated
1 KiB echo case. Do not combine their rates into one scaling curve.

**Variation matters.** The 8 KiB echo median was 1.004 ms, below the 1 KiB median. Measured 10 MiB hybrid
encryption was slightly faster than AES alone even though it adds key wrapping. The difference was smaller
than either sample SD. Separately measured PEM import also exceeded some combined operations. These are
independent short runs in fixed order, subject to power state, caching and background activity. They do not
establish a faster hybrid algorithm, negative overhead or a causal advantage for larger packets.
The storage and key generation distributions are especially variable. Preserve the samples and repeat under
controlled load before drawing stronger conclusions.

## Figures

All 13 PNGs are 300 dpi. Charts use summary.csv except connection samples (samples.csv) and coverage
(coverage.csv). Each link opens a full-resolution image.

| Topic | Figures |
|---|---|
| Symmetric | [AES](../../benchmarks/results/phase-c/aes.png), [file](../../benchmarks/results/phase-c/file.png), [batch times](../../benchmarks/results/phase-c/parallel.png), [speedup](../../benchmarks/results/phase-c/speedup.png) |
| Integrity | [SHA-256](../../benchmarks/results/phase-c/hash.png), [HMAC](../../benchmarks/results/phase-c/hmac.png) |
| Public key | [RSA](../../benchmarks/results/phase-c/rsa.png), [hybrid](../../benchmarks/results/phase-c/hybrid.png) |
| TCP | [Connection](../../benchmarks/results/phase-c/handshake.png), [latency](../../benchmarks/results/phase-c/latency.png), [throughput](../../benchmarks/results/phase-c/throughput.png), [concurrency](../../benchmarks/results/phase-c/clients.png) |
| Quality | [Coverage](../../benchmarks/results/phase-c/coverage.png), [coverage data](../../benchmarks/results/phase-c/coverage.csv) |
