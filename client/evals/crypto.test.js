// SecureX cryptographic correctness and security evaluation.
// Run: npm run test:crypto   (from client/)

import { describe, it, before } from "node:test";
import assert from "node:assert/strict";
import nodeCrypto from "node:crypto";

import { b64ToBytes, bytesToB64, flipBit, rejects } from "./helpers.js";

import {
    generateAESKey,
    encryptMessage,
    decryptMessage,
    generateRSAKeyPair,
    exportPublicKey,
    importPublicKey,
    wrapAESKey,
    unwrapAESKey,
    protectPrivateKey,
    unlockPrivateKey,
    encryptFileForRecipients,
    decryptFile
} from "../src/utils/crypto.js";
import { generateKeyFingerprint } from "../src/utils/keyFingerprint.js";

const subtle = globalThis.crypto.subtle;
const rawKey = async (key) => new Uint8Array(await subtle.exportKey("raw", key));

describe("1. AES-256-GCM message encryption", () => {
    let key;

    before(async () => {
        key = await generateAESKey();
    });

    it("uses a 256-bit key, 96-bit IV and 128-bit tag", async () => {
        assert.equal((await rawKey(key)).length, 32);

        const encrypted = await encryptMessage("hello", key);
        assert.equal(b64ToBytes(encrypted.iv).length, 12);
        // ciphertext = plaintext (5 bytes) + 16-byte tag
        assert.equal(b64ToBytes(encrypted.ciphertext).length, 5 + 16);
        assert.equal(encrypted.algorithm, "AES-256-GCM");
    });

    const samples = {
        "empty string": "",
        "ASCII": "Meet at 6pm near gate 3",
        "Unicode + emoji": "नमस्ते 👋 こんにちは — ¿qué tal? 🔐",
        "64 KB message": "x".repeat(64 * 1024),
        "1 MB message": "SecureX".repeat(150_000)
    };

    for (const [name, plaintext] of Object.entries(samples)) {
        it(`round-trips: ${name}`, async () => {
            const { ciphertext, iv } = await encryptMessage(plaintext, key);
            assert.equal(await decryptMessage(ciphertext, iv, key), plaintext);
        });
    }

    it("ciphertext never contains the plaintext", async () => {
        const secret = "TOP-SECRET-LAUNCH-CODE-4471";
        const { ciphertext } = await encryptMessage(secret, key);

        assert.ok(!Buffer.from(b64ToBytes(ciphertext)).includes(secret));
        assert.ok(!ciphertext.includes(secret));
    });

    it("same message encrypted twice gives different ciphertexts", async () => {
        const a = await encryptMessage("same text", key);
        const b = await encryptMessage("same text", key);

        assert.notEqual(a.ciphertext, b.ciphertext);
        assert.notEqual(a.iv, b.iv);
    });

    it("never repeats an IV across 100,000 encryptions", async () => {
        const seen = new Set();
        const batch = 2_000;

        for (let i = 0; i < 100_000; i += batch) {
            const ivs = await Promise.all(
                Array.from({ length: batch }, () => encryptMessage("n", key).then((e) => e.iv))
            );
            ivs.forEach((iv) => seen.add(iv));
        }

        assert.equal(seen.size, 100_000);
    });
});

describe("2. Interoperability with OpenSSL (node:crypto)", () => {
    it("OpenSSL decrypts what SecureX encrypts", async () => {
        const key = await generateAESKey();
        const plaintext = "Interop check ✔";
        const { ciphertext, iv } = await encryptMessage(plaintext, key);

        const bytes = b64ToBytes(ciphertext);
        const decipher = nodeCrypto.createDecipheriv("aes-256-gcm", await rawKey(key), b64ToBytes(iv));
        decipher.setAuthTag(bytes.subarray(bytes.length - 16));

        const out = Buffer.concat([
            decipher.update(bytes.subarray(0, bytes.length - 16)),
            decipher.final()
        ]).toString("utf8");

        assert.equal(out, plaintext);
    });

    it("SecureX decrypts what OpenSSL encrypts", async () => {
        const key = await generateAESKey();
        const iv = nodeCrypto.randomBytes(12);
        const cipher = nodeCrypto.createCipheriv("aes-256-gcm", await rawKey(key), iv);
        const body = Buffer.concat([cipher.update("from openssl", "utf8"), cipher.final()]);
        const ciphertext = bytesToB64(Buffer.concat([body, cipher.getAuthTag()]));

        assert.equal(await decryptMessage(ciphertext, bytesToB64(iv), key), "from openssl");
    });
});

describe("3. Tamper detection (integrity)", () => {
    let key;
    let message;

    before(async () => {
        key = await generateAESKey();
        message = await encryptMessage("Transfer ₹500 to account 1234", key);
    });

    it("rejects a single flipped bit at every ciphertext and tag byte", async () => {
        const length = b64ToBytes(message.ciphertext).length;
        let rejected = 0;

        for (let i = 0; i < length; i++) {
            if (await rejects(() => decryptMessage(flipBit(message.ciphertext, i, i % 8), message.iv, key))) {
                rejected++;
            }
        }

        assert.equal(rejected, length, `${rejected}/${length} tampered ciphertexts rejected`);
    });

    it("rejects every single-bit change to the IV", async () => {
        let rejected = 0;

        for (let i = 0; i < 12; i++) {
            for (let bit = 0; bit < 8; bit++) {
                if (await rejects(() => decryptMessage(message.ciphertext, flipBit(message.iv, i, bit), key))) {
                    rejected++;
                }
            }
        }

        assert.equal(rejected, 96);
    });

    it("rejects a truncated authentication tag", async () => {
        const bytes = b64ToBytes(message.ciphertext);
        const truncated = bytesToB64(bytes.subarray(0, bytes.length - 4));

        assert.ok(await rejects(() => decryptMessage(truncated, message.iv, key)));
    });

    it("rejects decryption with the wrong key", async () => {
        const otherKey = await generateAESKey();

        assert.ok(await rejects(() => decryptMessage(message.ciphertext, message.iv, otherKey)));
    });

    it("rejects a ciphertext moved to another message's IV (replay/splice)", async () => {
        const other = await encryptMessage("Transfer ₹500 to account 9999", key);

        assert.ok(await rejects(() => decryptMessage(message.ciphertext, other.iv, key)));
    });
});

describe("4. RSA-OAEP key wrapping", () => {
    let alice;
    let bob;
    let eve;

    before(async () => {
        [alice, bob, eve] = await Promise.all([
            generateRSAKeyPair(),
            generateRSAKeyPair(),
            generateRSAKeyPair()
        ]);
    });

    it("generates RSA-3072 keys with e = 65537 and SHA-256", () => {
        const { algorithm } = alice.publicKey;

        assert.equal(algorithm.name, "RSA-OAEP");
        assert.equal(algorithm.modulusLength, 3072);
        assert.deepEqual([...algorithm.publicExponent], [1, 0, 1]);
        assert.equal(algorithm.hash.name, "SHA-256");
    });

    it("public keys survive export → import (as sent to the server)", async () => {
        const exported = await exportPublicKey(bob.publicKey);
        const imported = await importPublicKey(exported);

        assert.equal(await exportPublicKey(imported), exported);
    });

    it("full hybrid flow: Alice → Bob works, Eve can't read it", async () => {
        const bobPublic = await importPublicKey(await exportPublicKey(bob.publicKey));

        const messageKey = await generateAESKey();
        const { ciphertext, iv } = await encryptMessage("only for Bob", messageKey);
        const wrapped = await wrapAESKey(messageKey, bobPublic);

        const bobKey = await unwrapAESKey(wrapped, bob.privateKey);
        assert.equal(await decryptMessage(ciphertext, iv, bobKey), "only for Bob");

        assert.ok(await rejects(() => unwrapAESKey(wrapped, eve.privateKey)));
    });

    it("rejects a tampered wrapped key", async () => {
        const wrapped = await wrapAESKey(await generateAESKey(), bob.publicKey);

        assert.ok(await rejects(() => unwrapAESKey(flipBit(wrapped, 10), bob.privateKey)));
    });

    it("wrapping the same key twice gives different envelopes (randomised OAEP)", async () => {
        const messageKey = await generateAESKey();

        assert.notEqual(
            await wrapAESKey(messageKey, bob.publicKey),
            await wrapAESKey(messageKey, bob.publicKey)
        );
    });

    it("fingerprints are stable per key and differ between keys", async () => {
        const alicePub = await exportPublicKey(alice.publicKey);
        const bobPub = await exportPublicKey(bob.publicKey);

        const f1 = await generateKeyFingerprint(alicePub);
        const f2 = await generateKeyFingerprint(alicePub);
        const f3 = await generateKeyFingerprint(bobPub);

        assert.equal(f1, f2);
        assert.notEqual(f1, f3);
        assert.match(f1, /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);
    });
});

describe("5. Password-protected private key (PBKDF2-SHA256 → AES-GCM)", () => {
    let keyPair;
    let protectedKey;

    before(async () => {
        keyPair = await generateRSAKeyPair();
        protectedKey = await protectPrivateKey(keyPair.privateKey, "correct horse battery staple");
    });

    it("uses 600,000 PBKDF2 iterations (OWASP 2023 minimum) and a 16-byte salt", () => {
        assert.equal(protectedKey.kdf, "PBKDF2-SHA256");
        assert.ok(protectedKey.iterations >= 600_000);
        assert.equal(b64ToBytes(protectedKey.salt).length, 16);
        assert.equal(b64ToBytes(protectedKey.iv).length, 12);
    });

    it("unlocks with the right password and the key still works", async () => {
        const unlocked = await unlockPrivateKey(protectedKey, "correct horse battery staple");
        const messageKey = await generateAESKey();
        const wrapped = await wrapAESKey(messageKey, keyPair.publicKey);
        const unwrapped = await unwrapAESKey(wrapped, unlocked);

        assert.deepEqual(await rawKey(unwrapped), await rawKey(messageKey));
    });

    it("rejects a wrong password", async () => {
        assert.ok(await rejects(() => unlockPrivateKey(protectedKey, "Correct horse battery staple")));
    });

    it("rejects a tampered encrypted key blob", async () => {
        const tampered = {
            ...protectedKey,
            encryptedPrivateKey: flipBit(protectedKey.encryptedPrivateKey, 100)
        };

        assert.ok(await rejects(() => unlockPrivateKey(tampered, "correct horse battery staple")));
    });

    it("uses a fresh salt every time, so equal passwords give different blobs", async () => {
        const again = await protectPrivateKey(keyPair.privateKey, "correct horse battery staple");

        assert.notEqual(again.salt, protectedKey.salt);
        assert.notEqual(again.encryptedPrivateKey, protectedKey.encryptedPrivateKey);
    });

    it("the encrypted blob does not contain the raw private key", async () => {
        const pkcs8 = Buffer.from(await subtle.exportKey("pkcs8", keyPair.privateKey));
        const blob = Buffer.from(b64ToBytes(protectedKey.encryptedPrivateKey));

        assert.ok(!blob.includes(pkcs8.subarray(40, 80)));
    });
});

describe("6. Encrypted attachments for multiple recipients", () => {
    let alice;
    let bob;
    let eve;

    before(async () => {
        [alice, bob, eve] = await Promise.all([
            generateRSAKeyPair(),
            generateRSAKeyPair(),
            generateRSAKeyPair()
        ]);
    });

    it("each recipient decrypts the same file and metadata; outsiders can't", async () => {
        const content = nodeCrypto.randomBytes(256 * 1024);
        const file = new File([content], "report.pdf", { type: "application/pdf" });

        const encrypted = await encryptFileForRecipients(file, [
            { userId: "alice", publicKey: alice.publicKey },
            { userId: "bob", publicKey: bob.publicKey }
        ]);

        const encryptedBytes = Buffer.from(await encrypted.encryptedBlob.arrayBuffer());
        assert.ok(!encryptedBytes.includes(content.subarray(0, 64)));

        for (const [userId, keyPair] of [["alice", alice], ["bob", bob]]) {
            const envelope = encrypted.recipientKeyEnvelopes.find((e) => e.userId === userId);
            const result = await decryptFile({ ...encrypted, wrappedAESKey: envelope.wrappedAESKey }, keyPair.privateKey);

            const bytes = Buffer.from(await result.blob.arrayBuffer());
            assert.ok(bytes.equals(content), `${userId} got the original bytes`);
            assert.equal(result.fileName, "report.pdf");
            assert.equal(result.mimeType, "application/pdf");
        }

        const bobEnvelope = encrypted.recipientKeyEnvelopes.find((e) => e.userId === "bob");
        assert.ok(await rejects(() => decryptFile({ ...encrypted, wrappedAESKey: bobEnvelope.wrappedAESKey }, eve.privateKey)));
    });

    it("refuses duplicate recipients", async () => {
        const file = new File(["x"], "x.txt");

        assert.ok(await rejects(() => encryptFileForRecipients(file, [
            { userId: "bob", publicKey: bob.publicKey },
            { userId: "BOB", publicKey: bob.publicKey }
        ])));
    });
});
