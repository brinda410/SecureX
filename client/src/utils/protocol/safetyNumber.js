/*
 * Safety numbers (after Signal's numeric fingerprint).
 *
 * Each user's half: SHA-512 iterated 5,200 times over
 *   version || identity public key || stable user id
 * then the first 30 bytes become six 5-digit groups. Both halves are sorted,
 * so Alice and Bob see the same 60 digits. If anyone swaps a key, it changes.
 */

import { concat, sha512, utf8 } from "./primitives.js";

const ITERATIONS = 5200;
const VERSION = new Uint8Array([0, 0]);

const toKeyBytes = (publicKey) =>
    typeof publicKey === "string"
        ? Uint8Array.from(atob(publicKey.trim()), (c) => c.charCodeAt(0))
        : publicKey;

const half = async (publicKey, userId) => {
    const key = toKeyBytes(publicKey);
    let hash = concat(VERSION, key, utf8(String(userId)));
    for (let i = 0; i < ITERATIONS; i++) {
        hash = await sha512(concat(hash, key));
    }

    let digits = "";
    for (let chunk = 0; chunk < 6; chunk++) {
        const bytes = hash.subarray(chunk * 5, chunk * 5 + 5);
        const value = bytes.reduce((acc, byte) => acc * 256 + byte, 0);
        digits += String(value % 100000).padStart(5, "0");
    }
    return digits;
};

/** 60-digit safety number for a pair of users; identical on both devices. */
export const computeSafetyNumber = async (mine, theirs) => {
    const [a, b] = await Promise.all([half(mine.publicKey, mine.userId), half(theirs.publicKey, theirs.userId)]);
    return a < b ? a + b : b + a;
};

/** "12345 67890 ..." in 12 groups of 5, as shown to users. */
export const formatSafetyNumber = (digits) => digits.match(/.{5}/g).join(" ");
