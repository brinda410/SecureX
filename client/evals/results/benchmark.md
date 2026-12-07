Measured on Intel(R) Xeon(R) Processor @ 2.30GHz (4 cores), linux x64, Node v22.23.5, 2026-12-07.

**Message encryption (AES-256-GCM, encrypt → decrypt)**

| Message size | Encrypt p50 | Encrypt p95 | Decrypt p50 | Decrypt p95 | Round trips / s (1 core) |
|---|---:|---:|---:|---:|---:|
| 100 B | 0.049 ms | 0.088 ms | 0.044 ms | 0.069 ms | 9,539 |
| 1 KB | 0.062 ms | 0.122 ms | 0.042 ms | 0.068 ms | 8,289 |
| 16 KB | 0.488 ms | 0.760 ms | 0.072 ms | 0.126 ms | 1,606 |
| 256 KB | 9.89 ms | 10.46 ms | 0.909 ms | 1.12 ms | 91 |
| 1 MB | 40.92 ms | 43.49 ms | 3.55 ms | 4.79 ms | 22 |

Size overhead per message: 28 bytes (12-byte IV + 16-byte tag), before Base64.

**Key operations (RSA-OAEP-3072, PBKDF2)**

| Operation | p50 | When it happens |
|---|---:|---|
| RSA-3072 key pair generation | 178 ms | Once, at registration |
| Private-key unlock (PBKDF2-SHA256, 600k iterations) | 79.58 ms | Once per login |
| Wrap AES key for one recipient | 0.105 ms | Per recipient, per message key |
| Unwrap AES key | 1.01 ms | Per received message key |

**Group send cost (new AES key + encrypt + wrap for every member)**

| Members | p50 | p95 |
|---:|---:|---:|
| 2 | 0.231 ms | 0.324 ms |
| 5 | 0.337 ms | 0.466 ms |
| 10 | 0.533 ms | 0.841 ms |
| 25 | 1.16 ms | 2.07 ms |
| 50 | 2.48 ms | 3.96 ms |

**Encrypted attachments**

| File size | Encrypt p50 | Decrypt p50 | Throughput |
|---|---:|---:|---:|
| 1 MB | 2.86 ms | 2.48 ms | 187 MB/s |
| 10 MB | 13.99 ms | 18.56 ms | 307 MB/s |
