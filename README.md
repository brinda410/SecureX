<div align="center">

<img src="client/public/SecureX-logo.png" alt="SecureX logo" width="96" />

# SecureX

**End-to-end encrypted real-time messaging. The server stores only ciphertext.**

[![CI](https://github.com/brinda410/SecureX/actions/workflows/ci.yml/badge.svg)](https://github.com/brinda410/SecureX/actions/workflows/ci.yml)
![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)
![Node.js](https://img.shields.io/badge/Node.js-22-339933?logo=nodedotjs&logoColor=white)
![Socket.IO](https://img.shields.io/badge/Socket.IO-4-010101?logo=socketdotio)
![MongoDB](https://img.shields.io/badge/MongoDB-Atlas-47A248?logo=mongodb&logoColor=white)
![Redis](https://img.shields.io/badge/Redis-pub%2Fsub-DC382D?logo=redis&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-blue)

### [Live demo → secure-x-silk.vercel.app](https://secure-x-silk.vercel.app/)

<sub>API on Render's free tier: the first request after a quiet period can take ~30–50 s.</sub>

</div>

---

## Contents

- [What it does](#what-it-does)
- [Screenshots](#screenshots)
- [How the encryption works](#how-the-encryption-works)
- [Evaluation](#evaluation)
- [Forward secrecy and safety numbers](#forward-secrecy-and-safety-numbers)
- [Security model](#security-model)
- [Architecture](#architecture)
- [Run it locally](#run-it-locally)
- [Deployment](#deployment)
- [Project structure](#project-structure)
- [Limitations and roadmap](#limitations-and-roadmap)

---

## What it does

SecureX is a WhatsApp-style chat app where **encryption happens in the browser**. Messages and files are encrypted with keys the server never sees, so a database leak exposes only ciphertext.

- **1:1 and group chats** in real time over Socket.IO, scaled across instances with a Redis adapter.
- **Hybrid encryption**: AES-256-GCM per message, with the AES key wrapped by each recipient's RSA-OAEP-3072 public key.
- **Encrypted attachments** (images, documents, audio, video). File contents *and* file names are encrypted.
- **Group key rotation** when members change, using a per-member key envelope.
- **Password-protected private keys**: the RSA private key is stored encrypted with a key derived from your password (PBKDF2-SHA256, 600,000 iterations).
- **Device sessions**: each login is a device. Revoke one device or "log out everywhere" and old tokens stop working immediately.
- **Safety numbers**: a Signal-style 60-digit number in each private chat that both people compare to rule out a key swap.
- **Forward-secrecy protocol**: X3DH + Double Ratchet module with per-message keys and self-healing sessions, fully tested and being rolled out to the live chat ([details](#forward-secrecy-and-safety-numbers)).
- **Security panel**: key fingerprints, safety numbers, a live tamper-detection demo, and a security event log.
- Replies, edits, deletes, read receipts, typing indicators and presence.

---

## Screenshots

| Login | Registration |
|---|---|
| <img src="https://github.com/user-attachments/assets/8ddcab99-ba75-4351-849c-395b9a0433fa" alt="Login" /> | <img src="https://github.com/user-attachments/assets/4a6ba665-097a-480a-aa97-c62f14db5e10" alt="Registration" /> |

| Chat | Group conversation |
|---|---|
| <img src="https://github.com/user-attachments/assets/6e48b254-8fd9-432d-9d4c-06c3f1c6cea6" alt="Main chat" /> | <img src="https://github.com/user-attachments/assets/187f8ba2-2a12-40a9-8e40-aca9ad8e0554" alt="Group chat" /> |

| Security panel | Architecture |
|---|---|
| <img src="https://github.com/user-attachments/assets/acd8d7a5-26c9-4088-96d4-5980e57b596f" alt="Security panel" /> | <img src="https://github.com/user-attachments/assets/00925646-0457-4f86-8bb0-c18da2a9b298" alt="Architecture infographic" /> |

---

## How the encryption works

| Primitive | Parameters | Used for |
|---|---|---|
| AES-GCM | 256-bit key, 96-bit random IV, 128-bit tag | Messages, attachments, file metadata, private-key protection |
| RSA-OAEP | 3072-bit modulus, e = 65537, SHA-256 | Wrapping AES keys for each recipient |
| PBKDF2 | SHA-256, 600,000 iterations, 16-byte salt | Turning the password into a key that protects the RSA private key |
| SHA-256 / SHA-512 | 5,200 iterations for safety numbers | Key fingerprints and safety numbers |
| X25519, Ed25519, HKDF-SHA256, HMAC-SHA256 | | X3DH key agreement and the Double Ratchet (protocol module) |

All of it uses the browser's built-in **Web Crypto API**, with no third-party crypto libraries. Private keys are created as Web Crypto key objects and never leave the device unencrypted.

```mermaid
sequenceDiagram
    participant A as Alice's browser
    participant S as SecureX server
    participant B as Bob's browser

    Note over A,B: Registration (once)
    A->>A: generate RSA-3072 key pair
    A->>A: encrypt private key with PBKDF2(password)
    A->>S: public key + encrypted private key

    Note over A,B: Sending a message
    A->>S: fetch Bob's public key
    A->>A: new AES-256 key, encrypt text (AES-GCM)
    A->>A: wrap AES key for Bob and for Alice (RSA-OAEP)
    A->>S: ciphertext, IV, key envelopes
    S-->>B: real-time delivery (Socket.IO)
    B->>B: unwrap AES key with private key
    B->>B: decrypt and verify tag (tamper check)
```

**What the server stores for a message:** `ciphertext`, `iv`, `recipientKeyEnvelopes[] = { userId, wrappedAESKey }`, algorithm labels, sender, conversation and timestamps. There is no plaintext field in the schema, and a test enforces this.

---

## Evaluation

Every claim above is backed by an automated test or a measurement. The suites run the **real** client crypto module (`client/src/utils/crypto.js`) and the real server middleware, and **GitHub Actions runs them on every push**.

```bash
cd client && npm test        # 47 evals: crypto, X3DH + Double Ratchet, safety numbers
cd client && npm run bench   # performance benchmark → client/evals/results/
cd server && npm test        # 20 authentication + schema security tests
```

### Results summary

| Area | What was tested | Result |
|---|---|---|
| Correctness | Round-trip of empty, ASCII, Unicode/emoji, 64 KB and 1 MB messages | **5 / 5** decrypt exactly |
| Interoperability | SecureX ⇄ OpenSSL (`node:crypto` AES-256-GCM) in both directions | **Pass**: standard format, no custom crypto |
| IV uniqueness | 100,000 encryptions under one key | **0** repeated IVs |
| Semantic security | Same plaintext encrypted twice | Different ciphertext and IV every time |
| Ciphertext tampering | Flip 1 bit in every byte of ciphertext + tag | **100%** rejected |
| IV tampering | Every one of the 96 single-bit IV changes | **96 / 96** rejected |
| Other attacks | Truncated tag, wrong key, ciphertext spliced onto another IV | All rejected |
| Key isolation | Third party (Eve) unwraps a key meant for Bob | Rejected, for messages and attachments |
| Key parameters | RSA modulus, exponent, hash; PBKDF2 iterations, salt and IV sizes | 3072 / 65537 / SHA-256; 600k / 16 B / 12 B |
| Private-key protection | Wrong password, tampered blob, salt reuse | Rejected / rejected / fresh salt every time |
| JWT forgery | `alg: none`, HS512 swap, foreign secret, edited payload | **4 / 4** rejected |
| Token lifecycle | Expired token, wrong issuer, wrong audience, missing device | **4 / 4** rejected |
| Revocation | Deleted user, "log out everywhere" (token version), revoked device | **3 / 3** rejected |
| Server config | JWT secret shorter than 32 characters | API refuses to authenticate |
| Zero-knowledge storage | Message schema plaintext fields; plaintext smuggled into a save | None exist; silently dropped |
| X3DH | Same key on both sides; forged signed prekey; reused one-time prekey | Match; **rejected**; **rejected** |
| Ratchet correctness | 1,000-message random conversation; 100 shuffled messages; delays across ratchet steps | **All** decrypt in order and out of order |
| Forward secrecy | Steal Bob's current state, try the 20 earlier messages | **0 / 20** readable |
| Post-compromise security | Attacker keeps a stolen state and reads along | Readable until the next round trip, then **0 / 10** readable |
| Ratchet integrity | Flip every ciphertext byte; edit header `n`, `pn`, ratchet key; replay; wrong identities | **All** rejected; session state unchanged |
| Ratchet DoS | Header claims 1,050 skipped messages | Rejected (cap 1,000); no memory used |
| Safety numbers | Both devices; key swapped by server; 3 different pairs | Identical; **changes**; all distinct |

**67 / 67 tests pass** (47 client evals + 20 server tests).

### Performance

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

**What the numbers mean**

- **Chat feels instant.** A normal message (≤ 1 KB) takes about 0.1 ms to encrypt and decrypt, far below the ~100 ms where people notice delay. One core handles about 8,000 round trips a second.
- **Groups scale linearly and cheaply.** Each extra member costs one RSA wrap (~0.1 ms), so a 50-member group send stays around 2–3 ms.
- **Login is deliberately slow.** About 80 ms of PBKDF2 per password guess is invisible to the user but makes offline brute-forcing of a stolen key blob expensive.
- **Forward secrecy is cheap.** A Double Ratchet message costs under 1 ms including the per-reply X25519 exchange, and a full X3DH handshake about 2 ms.
- **The benchmark found a bottleneck.** For large *text* messages, encryption is ~10× slower than decryption. Profiling showed ~95% of that time is Base64 encoding of the ciphertext, not AES. Attachments skip Base64 and run at hundreds of MB/s. The encoder now uses the browser's native \`Uint8Array.toBase64()\` where available (Chrome 140+, Firefox 133+, Safari 18.2+) and falls back otherwise.

Your numbers will differ by machine. \`npm run bench\` writes fresh results to [\`client/evals/results/\`](client/evals/results/). Methodology: warm-up runs, then 1,000 iterations for small messages and 10–200 for the heavier operations, reporting p50/p95.

---

## Forward secrecy and safety numbers

### Safety numbers (live)

Each private chat's security panel shows a **60-digit safety number** computed from both people's public keys and user IDs, after Signal's numeric fingerprint: 5,200 rounds of SHA-512 per side, sorted so both phones show the same digits. If the server ever hands out a different key, the number changes. Compare it in person or on a call. Code: [`safetyNumber.js`](client/src/utils/protocol/safetyNumber.js), UI: [`SafetyNumberCard.jsx`](client/src/components/SafetyNumberCard.jsx).

### X3DH + Double Ratchet (protocol module, being rolled out)

Today's live design wraps a fresh AES key per message with the recipient's long-term RSA key. That's secure against a database thief, but if a private key ever leaks, past messages can be decrypted. SecureX now includes a full implementation of the protocol Signal uses to fix this, built only on Web Crypto:

| Piece | What it does |
|---|---|
| [`x3dh.js`](client/src/utils/protocol/x3dh.js) | Offline key agreement from a prekey bundle (identity key, Ed25519-signed prekey, one-time prekeys) |
| [`doubleRatchet.js`](client/src/utils/protocol/doubleRatchet.js) | New key for every message (HMAC chain) plus a new X25519 exchange on every reply (DH ratchet); skipped-key handling for out-of-order delivery; transactional state so bad messages can't corrupt a session |
| [`primitives.js`](client/src/utils/protocol/primitives.js) | X25519, Ed25519, HKDF, HMAC, AES-256-GCM with the header bound as associated data |

```mermaid
sequenceDiagram
    participant A as Alice
    participant S as Server
    participant B as Bob
    B->>S: prekey bundle (IK, signed SPK, one-time keys)
    A->>S: fetch bundle
    A->>A: verify signature, X3DH → shared key
    A->>B: header(ratchet key A1) + message 1
    B->>B: X3DH → same key, DH ratchet
    B->>A: header(ratchet key B1) + reply
    Note over A,B: every reply = new DH step → old keys deleted, stolen state goes stale
```

**Status:** the module and its 17 evals are complete. It isn't yet the live message path, because switching means new message formats, a prekey API and migrating existing chats. Rollout plan: (1) upload prekey bundles at login, (2) move 1:1 chats to the ratchet, (3) move groups to Sender Keys. See [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

---

## Security model

**What SecureX protects against**

| Threat | Protection |
|---|---|
| Database breach or curious server operator | Only ciphertext and wrapped keys are stored; private keys are stored encrypted with the user's password. |
| Message modification in transit or at rest | AES-GCM authentication tag: any change is detected and the message is refused. |
| Stolen or forged session tokens | HS256 pinned, issuer/audience checked, 1-day expiry, per-device sessions, token versioning for instant revocation. |
| Brute-force login | Rate limits on auth routes (Redis-backed so they hold across instances), bcrypt cost 12. |
| Message flooding over WebSockets | Per-user, per-event Socket.IO rate limits using an atomic Redis Lua script. |
| Common web attacks | Helmet headers, strict CORS allow-list, request size limits, ObjectId and type checks on inputs. |

**What it does not protect against (honestly)**

- **Metadata.** The server knows who talks to whom and when.
- **Key authenticity.** The server hands out public keys. Safety numbers defeat a key swap, but only if users actually compare them.
- **Forward secrecy isn't live yet.** On today's message path, a leaked RSA private key plus a database dump reveals past messages. The tested Double Ratchet module above fixes this once it's rolled out.
- **A compromised device or browser extension** can read messages after decryption.

The full threat model, with attackers, STRIDE table and accepted risks, is in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md). This is a student/internship project and has not had an independent audit.

---

## Architecture

```mermaid
flowchart LR
    subgraph Browser["Browser (React 19 + Vite)"]
        UI["Chat UI"] --> WC["Web Crypto layer<br/>AES-GCM · RSA-OAEP · PBKDF2"]
    end

    WC -- "HTTPS REST (JWT)" --> API
    WC <-- "Socket.IO (JWT)" --> RT

    subgraph Server["Node.js + Express 5 (Render)"]
        API["REST API<br/>auth · conversations · messages<br/>group keys · devices · security"]
        RT["Socket.IO<br/>delivery · typing · presence"]
    end

    API --> DB[("MongoDB Atlas<br/>ciphertext only")]
    RT --> DB
    API <--> R[("Redis<br/>rate limits · presence · pub/sub")]
    RT <--> R
```

| Layer | Tech |
|---|---|
| Frontend | React 19, Vite, Bootstrap 5, Socket.IO client, Web Crypto API |
| Backend | Node.js 22, Express 5, Socket.IO 4 with Redis adapter |
| Data | MongoDB Atlas (Mongoose 9), Redis (ioredis) |
| Security | jsonwebtoken, bcryptjs, Helmet, express-rate-limit + rate-limit-redis |
| Hosting | Vercel (client), Render (API), all on free tiers |

---

## Run it locally

**Prerequisites:** Node.js 20.19+, MongoDB (local or free Atlas), Redis with a password (free Upstash or Aiven works).

```bash
git clone https://github.com/brinda410/SecureX.git
cd SecureX

# API
cd server
cp .env.example .env      # fill in MONGODB_URI, JWT_SECRET, REDIS_URL
npm install
npm run check:redis       # optional: confirms Redis is reachable
npm run dev               # http://localhost:5000

# Web app (new terminal)
cd client
cp .env.example .env
npm install
npm run dev               # http://localhost:5173
```

Or run everything with Docker: `docker compose up --build`.

| Variable | Where | Purpose |
|---|---|---|
| `MONGODB_URI` | server | MongoDB connection string |
| `JWT_SECRET` | server | At least 32 random characters, or auth refuses to work |
| `REDIS_URL` | server | `rediss://` URL with password |
| `CLIENT_URL` | server | Allowed CORS origin |
| `VITE_API_URL` | client | API base, e.g. `http://localhost:5000/api` |
| `VITE_SOCKET_URL` | client | Socket.IO server URL |

---

## Deployment

| Component | Platform | Link |
|---|---|---|
| Web app | Vercel | [secure-x-silk.vercel.app](https://secure-x-silk.vercel.app/) |
| API | Render | [securex-oiae.onrender.com](https://securex-oiae.onrender.com/) |

Set the variables above in each platform's dashboard. Never commit `.env` files.

---

## Project structure

```text
SecureX/
├── client/
│   ├── src/
│   │   ├── components/      # ChatLayout, group management, security panel
│   │   ├── services/        # REST + Socket.IO clients, attachment workflow
│   │   └── utils/           # crypto.js (core primitives), message/attachment encryption,
│   │       │                # crypto session, key fingerprints
│   │       └── protocol/    # X3DH, Double Ratchet, safety numbers
│   ├── evals/               # crypto correctness + security evals, benchmark, results/
│   └── nginx.conf, Dockerfile
├── server/
│   ├── controllers/         # auth, conversations, messages, attachments, group keys, devices
│   ├── middleware/          # JWT auth, admin checks, socket rate limiter
│   ├── models/              # User, Device, Conversation, Message, GroupKeyState, …
│   ├── routes/
│   ├── socket/              # Socket.IO auth + handlers
│   ├── config/              # MongoDB + Redis
│   ├── scripts/             # Redis connectivity checks
│   └── tests/               # JWT + schema security tests
├── docs/THREAT_MODEL.md     # attackers, STRIDE table, accepted risks
├── docker-compose.yml
└── .github/workflows/ci.yml
```

---

## Limitations and roadmap

- **Roll the Double Ratchet out** to the live 1:1 chats, then Sender Keys for groups.
- **QR-code scanning** for safety numbers.
- **Multi-device key sync** without exposing the private key to the server.
- **Integration tests** against a real MongoDB + Redis in CI (Docker services).
- Split the large `ChatLayout.jsx` into smaller components.

---

## License

[MIT](LICENSE) © Brindashree R
