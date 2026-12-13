Median time per call and throughput.

| Input | AES-GCM encrypt | AES-GCM decrypt | Encrypt file | Decrypt file | Hybrid encrypt | Hybrid decrypt |
|---|---|---|---|---|---|---|
| 64 B | 51.3 µs (1.2 MB/s) | 51.7 µs (1.2 MB/s) | 2.09 ms (<0.1 MB/s) | 1.49 ms (<0.1 MB/s) | 337.2 µs (0.2 MB/s) | 12.99 ms (<0.1 MB/s) |
| 1 KB | 52.5 µs (19 MB/s) | 53.2 µs (18 MB/s) | 2.20 ms (0.4 MB/s) | 1.37 ms (0.7 MB/s) | 342.2 µs (2.9 MB/s) | 13.06 ms (<0.1 MB/s) |
| 16 KB | 60.7 µs (258 MB/s) | 61.0 µs (256 MB/s) | 2.55 ms (6.1 MB/s) | 1.57 ms (9.9 MB/s) | 355.1 µs (44 MB/s) | 13.29 ms (1.2 MB/s) |
| 256 KB | 163.2 µs (1,532 MB/s) | 163.2 µs (1,532 MB/s) | 4.53 ms (55 MB/s) | 1.93 ms (129 MB/s) | 453.9 µs (551 MB/s) | 13.20 ms (19 MB/s) |
| 1 MB | 745.3 µs (1,342 MB/s) | 751.0 µs (1,331 MB/s) | 4.33 ms (231 MB/s) | 3.60 ms (278 MB/s) | 1.10 ms (908 MB/s) | 14.94 ms (67 MB/s) |
| 10 MB | 7.00 ms (1,428 MB/s) | 7.19 ms (1,391 MB/s) | 21.93 ms (456 MB/s) | 22.20 ms (450 MB/s) | 7.30 ms (1,371 MB/s) | 20.08 ms (498 MB/s) |

One 1 KB chat message, built from the agreed parts:

| Step | Median time |
|---|---|
| Send: encrypt, encode, HMAC | 100.2 µs |
| Receive: check HMAC, decode, decrypt | 101.7 µs |
| AES-GCM encryption | 53.0 µs |
| Base64 and JSON | 10.8 µs |
| HMAC-SHA256 | 24.2 µs |

Encrypting a batch of 1 KB messages, per message:

| Method | Median time |
|---|---|
| `encrypt()` called directly | 53.3 µs |
| Through `EncryptionWorker` | 61.9 µs |

Median of 7 runs. Python 3.12.10, PyCryptodome 4.7.0, Windows 11, AMD64 Family 23 Model 96 Stepping 1, AuthenticAMD.
