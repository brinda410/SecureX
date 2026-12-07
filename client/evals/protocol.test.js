// Evals for the forward-secrecy protocol (X3DH + Double Ratchet) and
// safety numbers. Run: npm test   (from client/)

import { describe, it, before } from "node:test";
import assert from "node:assert/strict";

import { createIdentity, createPreKeys, initiate, respond } from "../src/utils/protocol/x3dh.js";
import { initAlice, initBob, encrypt, decrypt, MAX_SKIP } from "../src/utils/protocol/doubleRatchet.js";
import { computeSafetyNumber, formatSafetyNumber } from "../src/utils/protocol/safetyNumber.js";
import { generateRSAKeyPair, exportPublicKey } from "../src/utils/crypto.js";

const text = (bytes) => new TextDecoder().decode(bytes);

const fails = async (fn) => {
    try {
        await fn();
        return false;
    } catch {
        return true;
    }
};

// Deep-enough copy of a session: what an attacker gets by dumping device memory.
const steal = (session) => ({ ...session, skipped: new Map(session.skipped) });

/** Full handshake: returns live Alice and Bob sessions plus their shared AD. */
const handshake = async ({ useOneTimePreKey = true } = {}) => {
    const alice = await createIdentity();
    const bob = await createIdentity();
    const { store, bundle } = await createPreKeys(bob);

    const a = await initiate(alice, bundle, { useOneTimePreKey });
    const b = await respond(bob, store, a.initialMessage);

    return {
        alice: await initAlice(a.sharedKey, bundle.signedPreKey),
        bob: initBob(b.sharedKey, store.signedPreKey),
        adA: a.associatedData,
        adB: b.associatedData,
        keysMatch: Buffer.from(a.sharedKey).equals(Buffer.from(b.sharedKey)),
        store,
        bobIdentity: bob,
        initialMessage: a.initialMessage
    };
};

describe("7. X3DH key agreement", () => {
    it("both sides derive the same 256-bit key, with and without a one-time prekey", async () => {
        for (const useOneTimePreKey of [true, false]) {
            const s = await handshake({ useOneTimePreKey });
            assert.ok(s.keysMatch);
            assert.deepEqual(s.adA, s.adB);
        }
    });

    it("rejects a bundle whose signed prekey was swapped by the server", async () => {
        const alice = await createIdentity();
        const bob = await createIdentity();
        const { bundle } = await createPreKeys(bob);
        const mallory = await createPreKeys(await createIdentity());

        const forged = { ...bundle, signedPreKey: mallory.bundle.signedPreKey };
        assert.ok(await fails(() => initiate(alice, forged)));
    });

    it("a one-time prekey can only be used once (replayed handshake rejected)", async () => {
        const s = await handshake();
        assert.ok(await fails(() => respond(s.bobIdentity, s.store, s.initialMessage)));
    });

    it("every session gets a different key, even between the same two people", async () => {
        const alice = await createIdentity();
        const bob = await createIdentity();
        const { bundle } = await createPreKeys(bob);

        const one = await initiate(alice, bundle, { useOneTimePreKey: false });
        const two = await initiate(alice, bundle, { useOneTimePreKey: false });
        assert.ok(!Buffer.from(one.sharedKey).equals(Buffer.from(two.sharedKey)));
    });
});

describe("8. Double Ratchet: correctness", () => {
    it("1,000 messages in a random back-and-forth conversation all decrypt", async () => {
        const s = await handshake();
        let random = 42;
        const next = () => (random = (random * 1103515245 + 12345) % 2 ** 31) / 2 ** 31;

        // Alice must speak first.
        const first = await encrypt(s.alice, "hi", s.adA);
        assert.equal(text(await decrypt(s.bob, first, s.adB)), "hi");

        for (let i = 0; i < 1000; i++) {
            const fromAlice = next() < 0.5;
            const [sender, receiver, adS, adR] = fromAlice ? [s.alice, s.bob, s.adA, s.adB] : [s.bob, s.alice, s.adB, s.adA];
            const message = `message ${i} ${"🔐".repeat(i % 3)}`;
            const packet = await encrypt(sender, message, adS);
            assert.equal(text(await decrypt(receiver, packet, adR)), message);
        }
    });

    it("handles out-of-order delivery (100 messages shuffled)", async () => {
        const s = await handshake();
        const packets = [];
        for (let i = 0; i < 100; i++) packets.push([i, await encrypt(s.alice, `m${i}`, s.adA)]);

        packets.sort(() => Math.random() - 0.5);
        for (const [i, packet] of packets) {
            assert.equal(text(await decrypt(s.bob, packet, s.adB)), `m${i}`);
        }
    });

    it("handles messages delayed across a ratchet step", async () => {
        const s = await handshake();
        const late = await encrypt(s.alice, "sent before the reply", s.adA);
        const onTime = await encrypt(s.alice, "first", s.adA);

        await decrypt(s.bob, onTime, s.adB);
        await decrypt(s.alice, await encrypt(s.bob, "reply", s.adB), s.adA);
        await decrypt(s.bob, await encrypt(s.alice, "after reply", s.adA), s.adB);

        assert.equal(text(await decrypt(s.bob, late, s.adB)), "sent before the reply");
    });

    it("every message key is unique (no two ciphertexts share a key)", async () => {
        const s = await handshake();
        const seen = new Set();
        for (let i = 0; i < 200; i++) {
            const { ciphertext } = await encrypt(s.alice, "same text", s.adA);
            seen.add(Buffer.from(ciphertext).toString("hex"));
        }
        assert.equal(seen.size, 200);
    });
});

describe("9. Double Ratchet: security properties", () => {
    it("forward secrecy: a stolen current state cannot decrypt earlier messages", async () => {
        const s = await handshake();
        const old = [];
        for (let i = 0; i < 20; i++) {
            const packet = await encrypt(s.alice, `old ${i}`, s.adA);
            old.push(packet);
            await decrypt(s.bob, packet, s.adB);
        }
        await decrypt(s.alice, await encrypt(s.bob, "reply", s.adB), s.adA);

        const stolen = steal(s.bob);
        let readable = 0;
        for (const packet of old) {
            if (!(await fails(() => decrypt(steal(stolen), packet, s.adB)))) readable++;
        }
        assert.equal(readable, 0, `${readable}/20 past messages readable`);
    });

    it("post-compromise security: a stolen state stops working after one round trip", async () => {
        const s = await handshake();
        await decrypt(s.bob, await encrypt(s.alice, "hello", s.adA), s.adB);
        await decrypt(s.alice, await encrypt(s.bob, "hi", s.adB), s.adA);

        // Attacker copies Bob's whole state and passively reads everything it can.
        const attacker = steal(s.bob);

        // Messages still using the compromised ratchet key are readable (expected).
        const exposed = await encrypt(s.alice, "sent right after the theft", s.adA);
        await decrypt(s.bob, exposed, s.adB);
        assert.equal(text(await decrypt(attacker, exposed, s.adB)), "sent right after the theft");

        // Bob replies with a brand-new ratchet key the attacker never saw...
        await decrypt(s.alice, await encrypt(s.bob, "reply", s.adB), s.adA);

        // ...so everything Alice sends from now on is locked again.
        let readable = 0;
        for (let i = 0; i < 10; i++) {
            const healed = await encrypt(s.alice, `secret ${i}`, s.adA);
            assert.equal(text(await decrypt(s.bob, healed, s.adB)), `secret ${i}`);
            if (!(await fails(() => decrypt(steal(attacker), healed, s.adB)))) readable++;
        }
        assert.equal(readable, 0);
    });

    it("replayed messages are rejected and leave the session unharmed", async () => {
        const s = await handshake();
        const packet = await encrypt(s.alice, "pay ₹500", s.adA);
        await decrypt(s.bob, packet, s.adB);

        assert.ok(await fails(() => decrypt(s.bob, packet, s.adB)));
        assert.equal(text(await decrypt(s.bob, await encrypt(s.alice, "next", s.adA), s.adB)), "next");
    });

    it("tampering with any ciphertext byte or header field is rejected", async () => {
        const s = await handshake();
        const packet = await encrypt(s.alice, "integrity check", s.adA);
        let rejected = 0;
        let attempts = 0;

        for (let i = 0; i < packet.ciphertext.length; i++) {
            const ciphertext = packet.ciphertext.slice();
            ciphertext[i] ^= 0x01;
            attempts++;
            if (await fails(() => decrypt(steal(s.bob), { header: packet.header, ciphertext }, s.adB))) rejected++;
        }
        for (const header of [
            { ...packet.header, n: packet.header.n + 1 },
            { ...packet.header, pn: packet.header.pn + 1 },
            { ...packet.header, dh: packet.header.dh.map((b, i) => (i === 0 ? b ^ 1 : b)) }
        ]) {
            attempts++;
            if (await fails(() => decrypt(steal(s.bob), { header, ciphertext: packet.ciphertext }, s.adB))) rejected++;
        }

        assert.equal(rejected, attempts);
        assert.equal(text(await decrypt(s.bob, packet, s.adB)), "integrity check");
    });

    it("messages are bound to the two identities (wrong associated data rejected)", async () => {
        const s = await handshake();
        const packet = await encrypt(s.alice, "for Bob only", s.adA);
        const wrongAd = s.adB.slice();
        wrongAd[0] ^= 1;

        assert.ok(await fails(() => decrypt(s.bob, packet, wrongAd)));
    });

    it(`limits skipped-message keys to ${MAX_SKIP} (memory-exhaustion DoS)`, async () => {
        const s = await handshake();
        await decrypt(s.bob, await encrypt(s.alice, "start", s.adA), s.adB);
        const packet = await encrypt(s.alice, "far future", s.adA);
        const forged = { header: { ...packet.header, n: MAX_SKIP + 50 }, ciphertext: packet.ciphertext };

        assert.ok(await fails(() => decrypt(s.bob, forged, s.adB)));
        assert.equal(s.bob.skipped.size, 0);
    });
});

describe("10. Safety numbers", () => {
    let alice;
    let bob;
    let mallory;

    before(async () => {
        const keys = await Promise.all([generateRSAKeyPair(), generateRSAKeyPair(), generateRSAKeyPair()]);
        [alice, bob, mallory] = await Promise.all(keys.map(async (k, i) => ({
            userId: ["alice-id", "bob-id", "mallory-id"][i],
            publicKey: await exportPublicKey(k.publicKey)
        })));
    });

    it("is 60 digits and identical on both devices", async () => {
        const onAlice = await computeSafetyNumber(alice, bob);
        const onBob = await computeSafetyNumber(bob, alice);

        assert.equal(onAlice, onBob);
        assert.match(onAlice, /^\d{60}$/);
        assert.match(formatSafetyNumber(onAlice), /^(\d{5} ){11}\d{5}$/);
    });

    it("changes if the server swaps in an attacker's key (MITM)", async () => {
        const real = await computeSafetyNumber(alice, bob);
        const attacked = await computeSafetyNumber(alice, { ...mallory, userId: "bob-id" });

        assert.notEqual(real, attacked);
    });

    it("differs for every pair of users", async () => {
        const ab = await computeSafetyNumber(alice, bob);
        const am = await computeSafetyNumber(alice, mallory);
        const bm = await computeSafetyNumber(bob, mallory);

        assert.equal(new Set([ab, am, bm]).size, 3);
    });
});
