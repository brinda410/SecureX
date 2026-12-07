// SecureX performance benchmark.
// Measures the real client crypto code on this machine's Web Crypto engine.
// Run: npm run bench   (from client/)  → writes evals/results/benchmark.{json,md}

import os from "node:os";
import { writeFileSync, mkdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

import {
    generateAESKey,
    encryptMessage,
    decryptMessage,
    generateRSAKeyPair,
    wrapAESKey,
    unwrapAESKey,
    protectPrivateKey,
    unlockPrivateKey,
    encryptFileForRecipients,
    decryptFile
} from "../src/utils/crypto.js";
import { createIdentity, createPreKeys, initiate, respond } from "../src/utils/protocol/x3dh.js";
import { initAlice, initBob, encrypt as ratchetEncrypt, decrypt as ratchetDecrypt } from "../src/utils/protocol/doubleRatchet.js";
import { computeSafetyNumber } from "../src/utils/protocol/safetyNumber.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const quick = process.argv.includes("--quick");

const percentile = (values, p) => {
    const sorted = [...values].sort((a, b) => a - b);
    const index = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1);
    return sorted[Math.max(0, index)];
};

const measure = async (runs, fn, warmup = Math.min(5, runs)) => {
    for (let i = 0; i < warmup; i++) await fn();

    const times = [];
    for (let i = 0; i < runs; i++) {
        const start = process.hrtime.bigint();
        await fn();
        times.push(Number(process.hrtime.bigint() - start) / 1e6);
    }

    return {
        runs,
        p50: percentile(times, 50),
        p95: percentile(times, 95),
        mean: times.reduce((a, b) => a + b, 0) / times.length
    };
};

const ms = (value) => (value < 1 ? value.toFixed(3) : value < 100 ? value.toFixed(2) : value.toFixed(0));
const fmtSize = (bytes) => (bytes >= 1024 * 1024 ? `${bytes / 1024 / 1024} MB` : bytes >= 1024 ? `${bytes / 1024} KB` : `${bytes} B`);

const results = {
    machine: {
        cpu: os.cpus()[0]?.model?.trim() || "unknown",
        cores: os.cpus().length,
        platform: `${os.platform()} ${os.arch()}`,
        node: process.version,
        date: new Date().toISOString().slice(0, 10)
    },
    messages: [],
    rsa: {},
    groupFanOut: [],
    attachments: [],
    protocol: {}
};

console.log(`SecureX benchmark on ${results.machine.cpu} (${results.machine.cores} cores), Node ${process.version}\n`);

// 1. Message encryption round trip
const aesKey = await generateAESKey();
for (const size of [100, 1024, 16 * 1024, 256 * 1024, 1024 * 1024]) {
    const text = "a".repeat(size);
    const runs = quick ? 20 : size >= 256 * 1024 ? 100 : 1000;
    let sample;

    const encrypt = await measure(runs, async () => {
        sample = await encryptMessage(text, aesKey);
    });
    const decrypt = await measure(runs, () => decryptMessage(sample.ciphertext, sample.iv, aesKey));

    const row = {
        size,
        encryptP50: encrypt.p50,
        encryptP95: encrypt.p95,
        decryptP50: decrypt.p50,
        decryptP95: decrypt.p95,
        roundTripsPerSec: 1000 / (encrypt.mean + decrypt.mean),
        overheadBytes: Buffer.from(sample.ciphertext, "base64").length - size + 12
    };
    results.messages.push(row);
    console.log(`message ${fmtSize(size).padEnd(7)} encrypt p50 ${ms(row.encryptP50)} ms, decrypt p50 ${ms(row.decryptP50)} ms`);
}

// 2. RSA key operations
const keyGen = await measure(quick ? 3 : 10, () => generateRSAKeyPair(), 1);
const pair = await generateRSAKeyPair();
let wrapped;
const wrap = await measure(quick ? 20 : 200, async () => {
    wrapped = await wrapAESKey(aesKey, pair.publicKey);
});
const unwrap = await measure(quick ? 20 : 200, () => unwrapAESKey(wrapped, pair.privateKey));

const protectedKey = await protectPrivateKey(pair.privateKey, "benchmark-password");
const unlock = await measure(quick ? 2 : 5, () => unlockPrivateKey(protectedKey, "benchmark-password"), 1);

results.rsa = {
    keyGenP50: keyGen.p50,
    keyGenP95: keyGen.p95,
    wrapP50: wrap.p50,
    unwrapP50: unwrap.p50,
    unlockP50: unlock.p50
};
console.log(`RSA-3072 keygen p50 ${ms(keyGen.p50)} ms, wrap ${ms(wrap.p50)} ms, unwrap ${ms(unwrap.p50)} ms`);
console.log(`Private-key unlock (PBKDF2 600k) p50 ${ms(unlock.p50)} ms`);

// 3. Group send: encrypt once, wrap the key for every member
const members = await Promise.all(Array.from({ length: 50 }, () => generateRSAKeyPair()));
for (const n of [2, 5, 10, 25, 50]) {
    const keys = members.slice(0, n).map((m) => m.publicKey);
    const fanOut = await measure(quick ? 5 : 30, async () => {
        const messageKey = await generateAESKey();
        await encryptMessage("group hello", messageKey);
        await Promise.all(keys.map((k) => wrapAESKey(messageKey, k)));
    });
    results.groupFanOut.push({ members: n, p50: fanOut.p50, p95: fanOut.p95 });
    console.log(`group send to ${String(n).padStart(2)} members p50 ${ms(fanOut.p50)} ms`);
}

// 4. Attachments
for (const size of [1024 * 1024, 10 * 1024 * 1024]) {
    const file = new File([new Uint8Array(size).fill(7)], "file.bin", { type: "application/octet-stream" });
    let encrypted;

    const enc = await measure(quick ? 2 : 10, async () => {
        encrypted = await encryptFileForRecipients(file, [{ userId: "me", publicKey: pair.publicKey }]);
    }, 1);
    const dec = await measure(quick ? 2 : 10, () => decryptFile({
        ...encrypted,
        wrappedAESKey: encrypted.recipientKeyEnvelopes[0].wrappedAESKey
    }, pair.privateKey), 1);

    results.attachments.push({
        size,
        encryptP50: enc.p50,
        decryptP50: dec.p50,
        throughputMBs: (size / 1024 / 1024) / ((enc.p50 + dec.p50) / 1000)
    });
    console.log(`attachment ${fmtSize(size)} encrypt p50 ${ms(enc.p50)} ms, decrypt p50 ${ms(dec.p50)} ms`);
}

// 5. Forward-secrecy protocol
{
    const alice = await createIdentity();
    const bob = await createIdentity();
    let session;

    const handshake = await measure(quick ? 5 : 50, async () => {
        const { store, bundle } = await createPreKeys(bob, 1);
        const a = await initiate(alice, bundle);
        const b = await respond(bob, store, a.initialMessage);
        session = {
            alice: await initAlice(a.sharedKey, bundle.signedPreKey),
            bob: initBob(b.sharedKey, store.signedPreKey),
            adA: a.associatedData,
            adB: b.associatedData
        };
    });

    const sameChain = await measure(quick ? 50 : 1000, async () => {
        const packet = await ratchetEncrypt(session.alice, "hello there", session.adA);
        await ratchetDecrypt(session.bob, packet, session.adB);
    });

    const withDhStep = await measure(quick ? 20 : 300, async () => {
        await ratchetDecrypt(session.alice, await ratchetEncrypt(session.bob, "ping", session.adB), session.adA);
        await ratchetDecrypt(session.bob, await ratchetEncrypt(session.alice, "pong", session.adA), session.adB);
    });

    const safety = await measure(quick ? 2 : 10, () => computeSafetyNumber(
        { userId: "a", publicKey: alice.identityKey.publicKey },
        { userId: "b", publicKey: bob.identityKey.publicKey }
    ), 1);

    results.protocol = {
        handshakeP50: handshake.p50,
        ratchetMessageP50: sameChain.p50,
        ratchetMessageP95: sameChain.p95,
        roundTripWithDhP50: withDhStep.p50 / 2,
        safetyNumberP50: safety.p50
    };
    console.log(`X3DH handshake p50 ${ms(handshake.p50)} ms, ratchet message p50 ${ms(sameChain.p50)} ms, safety number ${ms(safety.p50)} ms`);
}

// Write results
const md = [
    `Measured on ${results.machine.cpu} (${results.machine.cores} cores), ${results.machine.platform}, Node ${results.machine.node}, ${results.machine.date}.`,
    "",
    "**Message encryption (AES-256-GCM, encrypt → decrypt)**",
    "",
    "| Message size | Encrypt p50 | Encrypt p95 | Decrypt p50 | Decrypt p95 | Round trips / s (1 core) |",
    "|---|---:|---:|---:|---:|---:|",
    ...results.messages.map((r) => `| ${fmtSize(r.size)} | ${ms(r.encryptP50)} ms | ${ms(r.encryptP95)} ms | ${ms(r.decryptP50)} ms | ${ms(r.decryptP95)} ms | ${Math.round(r.roundTripsPerSec).toLocaleString("en-US")} |`),
    "",
    `Size overhead per message: ${results.messages[0].overheadBytes} bytes (12-byte IV + 16-byte tag), before Base64.`,
    "",
    "**Key operations (RSA-OAEP-3072, PBKDF2)**",
    "",
    "| Operation | p50 | When it happens |",
    "|---|---:|---|",
    `| RSA-3072 key pair generation | ${ms(results.rsa.keyGenP50)} ms | Once, at registration |`,
    `| Private-key unlock (PBKDF2-SHA256, 600k iterations) | ${ms(results.rsa.unlockP50)} ms | Once per login |`,
    `| Wrap AES key for one recipient | ${ms(results.rsa.wrapP50)} ms | Per recipient, per message key |`,
    `| Unwrap AES key | ${ms(results.rsa.unwrapP50)} ms | Per received message key |`,
    "",
    "**Group send cost (new AES key + encrypt + wrap for every member)**",
    "",
    "| Members | p50 | p95 |",
    "|---:|---:|---:|",
    ...results.groupFanOut.map((r) => `| ${r.members} | ${ms(r.p50)} ms | ${ms(r.p95)} ms |`),
    "",
    "**Encrypted attachments**",
    "",
    "| File size | Encrypt p50 | Decrypt p50 | Throughput |",
    "|---|---:|---:|---:|",
    ...results.attachments.map((r) => `| ${fmtSize(r.size)} | ${ms(r.encryptP50)} ms | ${ms(r.decryptP50)} ms | ${r.throughputMBs.toFixed(0)} MB/s |`),
    "",
    "**Forward-secrecy protocol (X3DH + Double Ratchet, X25519 / HKDF / AES-GCM)**",
    "",
    "| Operation | p50 | When it happens |",
    "|---|---:|---|",
    `| X3DH handshake (prekeys + both sides) | ${ms(results.protocol.handshakeP50)} ms | Once per new conversation |`,
    `| Ratchet message, encrypt + decrypt | ${ms(results.protocol.ratchetMessageP50)} ms | Every message in a run from one sender |`,
    `| Ratchet message with a DH ratchet step | ${ms(results.protocol.roundTripWithDhP50)} ms | First message after the other person replied |`,
    `| Safety number (5,200 × SHA-512 per side) | ${ms(results.protocol.safetyNumberP50)} ms | When a user opens "Verify" |`,
    ""
].join("\n");

mkdirSync(path.join(here, "results"), { recursive: true });
writeFileSync(path.join(here, "results", "benchmark.json"), JSON.stringify(results, null, 2) + "\n");
writeFileSync(path.join(here, "results", "benchmark.md"), md);
console.log("\nWrote evals/results/benchmark.json and benchmark.md");
