Measured on Intel(R) Xeon(R) Processor @ 2.30GHz (4 cores), linux x64, Node v22.23.5, 2026-12-07.

**Message encryption (AES-256-GCM, encrypt → decrypt)**

| Message size | Encrypt p50 | Encrypt p95 | Decrypt p50 | Decrypt p95 | Round trips / s (1 core) |
|---|---:|---:|---:|---:|---:|
| 100 B | 0.053 ms | 0.121 ms | 0.049 ms | 0.076 ms | 8,361 |
| 1 KB | 0.066 ms | 0.147 ms | 0.046 ms | 0.074 ms | 7,679 |
| 16 KB | 0.531 ms | 0.955 ms | 0.075 ms | 0.130 ms | 1,408 |
| 256 KB | 9.06 ms | 10.53 ms | 0.896 ms | 1.65 ms | 98 |
| 1 MB | 36.75 ms | 41.35 ms | 3.38 ms | 4.68 ms | 25 |

Size overhead per message: 28 bytes (12-byte IV + 16-byte tag), before Base64.

**Key operations (RSA-OAEP-3072, PBKDF2)**

| Operation | p50 | When it happens |
|---|---:|---|
| RSA-3072 key pair generation | 101 ms | Once, at registration |
| Private-key unlock (PBKDF2-SHA256, 600k iterations) | 79.78 ms | Once per login |
| Wrap AES key for one recipient | 0.108 ms | Per recipient, per message key |
| Unwrap AES key | 0.887 ms | Per received message key |

**Group send cost (new AES key + encrypt + wrap for every member)**

| Members | p50 | p95 |
|---:|---:|---:|
| 2 | 0.232 ms | 0.333 ms |
| 5 | 0.370 ms | 0.938 ms |
| 10 | 0.492 ms | 0.865 ms |
| 25 | 0.945 ms | 1.20 ms |
| 50 | 1.77 ms | 2.72 ms |

**Encrypted attachments**

| File size | Encrypt p50 | Decrypt p50 | Throughput |
|---|---:|---:|---:|
| 1 MB | 2.45 ms | 2.09 ms | 220 MB/s |
| 10 MB | 10.22 ms | 18.70 ms | 346 MB/s |

**Forward-secrecy protocol (X3DH + Double Ratchet, X25519 / HKDF / AES-GCM)**

| Operation | p50 | When it happens |
|---|---:|---|
| X3DH handshake (prekeys + both sides) | 1.67 ms | Once per new conversation |
| Ratchet message, encrypt + decrypt | 0.444 ms | Every message in a run from one sender |
| Ratchet message with a DH ratchet step | 0.773 ms | First message after the other person replied |
| Safety number (5,200 × SHA-512 per side) | 206 ms | When a user opens "Verify" |
