Median time per call and throughput, `hashing_module`.

| Input | SHA-256 (bytes) | SHA-256 (file) | HMAC-SHA256 generate | HMAC-SHA256 verify |
|---|---|---|---|---|
| 64 B | 5.1 µs (12 MB/s) | 87.8 µs (0.7 MB/s) | 23.5 µs (2.6 MB/s) | 24.5 µs (2.5 MB/s) |
| 1 KB | 5.7 µs (171 MB/s) | 89.7 µs (11 MB/s) | 24.5 µs (40 MB/s) | 24.9 µs (39 MB/s) |
| 16 KB | 14.1 µs (1,112 MB/s) | 97.6 µs (160 MB/s) | 32.3 µs (484 MB/s) | 33.2 µs (471 MB/s) |
| 256 KB | 146.5 µs (1,707 MB/s) | 249.8 µs (1,001 MB/s) | 166.2 µs (1,504 MB/s) | 166.5 µs (1,501 MB/s) |
| 1 MB | 572.3 µs (1,747 MB/s) | 768.5 µs (1,301 MB/s) | 588.4 µs (1,700 MB/s) | 591.6 µs (1,690 MB/s) |
| 10 MB | 5.67 ms (1,762 MB/s) | 8.78 ms (1,139 MB/s) | 5.73 ms (1,747 MB/s) | 5.73 ms (1,744 MB/s) |

Median of 7 runs. Python 3.12.10, PyCryptodome 4.7.0, Windows 11, AMD64 Family 23 Model 96 Stepping 1, AuthenticAMD.
