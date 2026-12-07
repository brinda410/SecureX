# SecureX evaluation suite

These evals import the production crypto module (`../src/utils/crypto.js`) unchanged and run it on
Node's Web Crypto implementation, which exposes the same `crypto.subtle` API as browsers.

| File | What it does |
|---|---|
| `crypto.test.js` | 30 correctness and security checks, in 6 groups: AES-GCM round trips, OpenSSL interoperability, tamper detection, RSA-OAEP key wrapping, password-protected private keys, multi-recipient attachments |
| `protocol.test.js` | 17 checks for the forward-secrecy protocol and safety numbers: X3DH agreement and forged-prekey rejection, Double Ratchet correctness (1,000-message conversation, out-of-order), forward secrecy, post-compromise security, replay/tamper rejection, skipped-key DoS cap, safety-number consistency |
| `benchmark.js` | Latency (p50/p95) for messages, key operations, group fan-out and attachments. Writes `results/benchmark.json` and `results/benchmark.md` |
| `helpers.js` | Base64 helpers, bit-flipping for tamper tests, silencing expected error logs |

## Method

- **Tamper detection** flips one bit in every byte of the ciphertext and tag (one test per byte) and
  all 96 bits of the IV, and counts how many decryptions are rejected. Anything below 100% fails.
- **IV uniqueness** encrypts 100,000 messages under one key and checks that no 96-bit IV repeats.
  Reusing an IV under AES-GCM leaks plaintext XORs and the authentication key, so this is the most
  important property of the scheme.
- **Interoperability** decrypts SecureX output with OpenSSL (`node:crypto`) and the other way round,
  which shows the format is standard AES-256-GCM (`ciphertext ‖ 16-byte tag`) and not home-made.
- **Benchmark** does warm-up runs first, then 1,000 iterations for small messages and 10–200 for heavy
  operations, and reports p50/p95 so one slow run (GC, scheduling) doesn't skew the numbers.
  `--quick` runs far fewer iterations and is used in CI as a smoke test.

## Run

```bash
npm test
npm run bench
```
