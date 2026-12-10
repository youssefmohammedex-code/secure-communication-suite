RSA-2048 from `rsa_module`. Times are medians; key generation also shows its range.

| Operation | Input | Median time | Per second |
|---|---|---|---|
| Generate key pair | | 172.6 ms (range 26 to 730 ms, 30 keys) | 5.8 |
| Encrypt | 32 B | 0.29 ms | 3,497 |
| Verify | 1 KB | 0.27 ms | 3,774 |
| Decrypt | 32 B | 14.3 ms | 70 |
| Sign | 1 KB | 14.1 ms | 71 |
| Parse public key | 450 B | 0.13 ms | 7,886 |
| Parse private key | 1 KB | 12.8 ms | 78 |

Python 3.12.10, PyCryptodome 4.7.0, Windows 11, AMD64 Family 23 Model 96 Stepping 1, AuthenticAMD.
