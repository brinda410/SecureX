# SecureX threat model

This document lists what SecureX protects, who it protects it from, and where the protection stops.
Each mitigation links to the automated test or eval that checks it. Section numbers such as "§3"
refer to the groups in [`client/evals/`](../client/evals/).

## 1. Assets

| Asset | Where it lives | Why it matters |
|---|---|---|
| Message and attachment contents | Browser (plaintext), MongoDB (ciphertext) | The thing users want kept private |
| RSA-3072 private key | Browser memory; MongoDB as a password-encrypted blob | Decrypts every message key sent to the user |
| Account password | Typed into the browser only; bcrypt hash on the server | Unlocks the private key and the account |
| Session tokens (JWT) | Browser storage | Lets a client act as the user |
| Metadata: who, when, which conversation | Server and MongoDB | Reveals social graph and activity |

## 2. Trust boundaries and attackers

```
 [Browser A] ──TLS──> [Express API + Socket.IO] ──> [MongoDB, Redis]
      ▲                         │
      └──────────TLS────────────┴──> [Browser B]
```

| # | Attacker | Capability assumed |
|---|---|---|
| A1 | Network eavesdropper | Reads and modifies traffic (defeated by TLS, and by E2EE if TLS fails) |
| A2 | Database thief | Full copy of MongoDB and Redis |
| A3 | Malicious or compromised server | Runs modified server code: can drop, reorder, replay or forge messages and swap public keys |
| A4 | Account attacker | Guesses passwords, steals or forges tokens |
| A5 | Group insider | A former member of a group conversation |
| A6 | Device thief | Gets a snapshot of one device's memory at one point in time |

## 3. Threats and mitigations (STRIDE)

| Threat | Attacker | Mitigation | Evidence |
|---|---|---|---|
| **Information disclosure:** read messages from the database | A2 | Messages are AES-256-GCM encrypted in the browser; the schema has no plaintext field | `server/tests/models.test.js`; client evals §1 |
| **Information disclosure:** read messages by running the server | A3 | Keys are wrapped with each recipient's RSA-OAEP-3072 key; the server never holds a private key in the clear | client evals §4 "Eve can't read it" |
| **Information disclosure:** crack the stored private-key blob | A2 | PBKDF2-SHA256 with 600,000 iterations and a 16-byte random salt, so each guess costs about 80 ms | client evals §5, benchmark |
| **Tampering:** modify a stored or in-flight message | A1, A3 | GCM authentication tag; every 1-bit change to the ciphertext, tag or IV is rejected | client evals §3 (100% of flips rejected) |
| **Tampering:** reuse an IV to break GCM | – | 96-bit random IV per message; 0 repeats in 100,000 | client evals §1 |
| **Spoofing:** server swaps Bob's public key (MITM) | A3 | SHA-256 fingerprints plus a 60-digit **safety number** shown in the chat's security panel, which changes if any key changes | client evals §10 |
| **Spoofing:** forge a JWT | A4 | HS256 pinned; `alg:none`, algorithm swap, foreign secret and edited payload are all rejected; issuer and audience checked | `server/tests/auth.test.js` |
| **Spoofing:** reuse a stolen token after logout | A4 | Per-device sessions plus token versioning; revoked devices and "log out everywhere" invalidate tokens at once | `server/tests/auth.test.js` |
| **Elevation of privilege:** read another user's conversation | A4 | Controllers check that the user is a participant before reading or writing a conversation | Code review only; integration tests on the roadmap |
| **Group insider** reads new messages after removal | A5 | Group key rotation flag on membership change; new key envelopes only for current members | Manual review |
| **Denial of service:** flood login or sockets | A4 | Redis-backed rate limits (HTTP) and an atomic Lua per-user, per-event limiter (sockets) | Manual review |
| **Denial of service:** ratchet memory blow-up | A3 | Skipped message keys capped at 1,000 | client evals §9 |
| **Past messages** exposed by a device or key theft | A6 | **Double Ratchet protocol module:** per-message keys deleted after use | client evals §9 "forward secrecy" (0/20 past messages readable) |
| **Future messages** exposed after a device theft | A6 | Double Ratchet DH step: the session heals after one round trip | client evals §9 "post-compromise security" (0/10 readable after healing) |

## 4. Accepted risks and known gaps

| Gap | Impact | Plan |
|---|---|---|
| **Forward secrecy is not yet on the live message path.** Live chat still uses the RSA-wrapped AES design, and the X3DH + Double Ratchet module is implemented and tested but not wired in. | A leaked RSA private key plus a database dump reveals past messages | Phase 1: upload X3DH prekey bundles. Phase 2: 1:1 chats on the ratchet. Phase 3: Sender Keys for groups |
| **Metadata is visible** to the server | Who talks to whom, and when, is known | Out of scope (would need sealed sender or mixnets) |
| **Safety numbers must be compared by users** | A key swap goes unnoticed if nobody checks | Planned: QR-code scan and a warning banner when a verified key changes (fingerprint-change warning exists today) |
| **Compromised browser or extensions** | Can read plaintext after decryption | Out of scope for any web app; mitigated by CSP and Helmet headers |
| **Server ships the JavaScript** | A malicious server could ship modified crypto code | Inherent to web E2EE; mitigations include reproducible builds and Subresource Integrity |
| **No independent audit** | Unknown unknowns | Student project; the evals are a substitute for, not equal to, an audit |

## 5. How to check the claims yourself

```bash
cd client && npm test       # crypto, protocol and safety-number evals
cd client && npm run bench  # performance numbers
cd server && npm test       # JWT and schema security tests
```
