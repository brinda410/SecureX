/*
 * Double Ratchet (after the Signal specification).
 *
 * Every message gets its own key. Keys are deleted after use, so stealing a
 * device's current state does not reveal earlier messages (forward secrecy).
 * Each reply carries a new X25519 ratchet key; once a fresh DH exchange
 * happens, an attacker who stole an old state is locked out again
 * (post-compromise security, "self-healing").
 *
 * State changes are transactional: a message that fails to decrypt (tampered,
 * replayed, forged) leaves the session exactly as it was.
 */

import {
    aeadDecrypt,
    aeadEncrypt,
    concat,
    dh,
    equalBytes,
    generateDHKeyPair,
    hkdf,
    hmac,
    toHex,
    utf8
} from "./primitives.js";

export const MAX_SKIP = 1000;

const kdfRootKey = async (rootKey, dhOutput) => {
    const out = await hkdf(dhOutput, rootKey, "SecureX-Ratchet", 64);
    return [out.slice(0, 32), out.slice(32, 64)];
};

const kdfChainKey = async (chainKey) => [
    await hmac(chainKey, new Uint8Array([0x02])),     // next chain key
    await hmac(chainKey, new Uint8Array([0x01]))      // message key
];

const encodeHeader = ({ dh: ratchetKey, pn, n }) => {
    const out = new Uint8Array(40);
    out.set(ratchetKey, 0);
    new DataView(out.buffer).setUint32(32, pn);
    new DataView(out.buffer).setUint32(36, n);
    return out;
};

const clone = (state) => ({ ...state, skipped: new Map(state.skipped) });

/** Alice (initiator) after X3DH; bobRatchetKey is Bob's signed prekey. */
export const initAlice = async (sharedKey, bobRatchetKey) => {
    const dhs = await generateDHKeyPair();
    const [rootKey, sendChain] = await kdfRootKey(sharedKey, await dh(dhs.privateKey, bobRatchetKey));
    return { dhs, dhr: bobRatchetKey, rootKey, sendChain, recvChain: null, ns: 0, nr: 0, pn: 0, skipped: new Map() };
};

/** Bob (responder) after X3DH; his first ratchet key pair is his signed prekey. */
export const initBob = (sharedKey, signedPreKeyPair) => ({
    dhs: signedPreKeyPair, dhr: null, rootKey: sharedKey, sendChain: null, recvChain: null,
    ns: 0, nr: 0, pn: 0, skipped: new Map()
});

export const encrypt = async (session, plaintext, associatedData) => {
    if (!session.sendChain) {
        throw new Error("Double Ratchet: cannot send before receiving the first message.");
    }
    const [nextChain, messageKey] = await kdfChainKey(session.sendChain);
    const header = { dh: session.dhs.publicKey, pn: session.pn, n: session.ns };

    session.sendChain = nextChain;
    session.ns += 1;

    const bytes = typeof plaintext === "string" ? utf8(plaintext) : plaintext;
    const ciphertext = await aeadEncrypt(messageKey, bytes, concat(associatedData, encodeHeader(header)));
    return { header, ciphertext };
};

const skipMessageKeys = async (state, until) => {
    if (state.nr + MAX_SKIP < until) {
        throw new Error("Double Ratchet: too many skipped messages.");
    }
    if (!state.recvChain) return;
    while (state.nr < until) {
        const [nextChain, messageKey] = await kdfChainKey(state.recvChain);
        state.recvChain = nextChain;
        state.skipped.set(`${toHex(state.dhr)}:${state.nr}`, messageKey);
        state.nr += 1;
    }
};

const dhRatchet = async (state, header) => {
    state.pn = state.ns;
    state.ns = 0;
    state.nr = 0;
    state.dhr = header.dh;
    [state.rootKey, state.recvChain] = await kdfRootKey(state.rootKey, await dh(state.dhs.privateKey, state.dhr));
    state.dhs = await generateDHKeyPair();
    [state.rootKey, state.sendChain] = await kdfRootKey(state.rootKey, await dh(state.dhs.privateKey, state.dhr));
};

export const decrypt = async (session, { header, ciphertext }, associatedData) => {
    const ad = concat(associatedData, encodeHeader(header));
    const state = clone(session);

    let plaintext;
    const skippedId = `${toHex(header.dh)}:${header.n}`;

    if (state.skipped.has(skippedId)) {
        const messageKey = state.skipped.get(skippedId);
        plaintext = await aeadDecrypt(messageKey, ciphertext, ad);
        state.skipped.delete(skippedId);
    } else {
        if (!state.dhr || !equalBytes(header.dh, state.dhr)) {
            await skipMessageKeys(state, header.pn);
            await dhRatchet(state, header);
        }
        await skipMessageKeys(state, header.n);
        const [nextChain, messageKey] = await kdfChainKey(state.recvChain);
        plaintext = await aeadDecrypt(messageKey, ciphertext, ad);
        state.recvChain = nextChain;
        state.nr += 1;
    }

    Object.assign(session, state);       // commit only after successful decryption
    return plaintext;
};
