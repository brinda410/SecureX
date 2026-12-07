// Shared helpers for the SecureX evaluation suite.
// The suite imports the *real* client crypto module (src/utils/crypto.js)
// and runs it on Node's Web Crypto implementation, which exposes the same
// SubtleCrypto API as the browser.

export const b64ToBytes = (value) => Uint8Array.from(Buffer.from(value, "base64"));
export const bytesToB64 = (bytes) => Buffer.from(bytes).toString("base64");

// Flip one bit of one byte and return a new Base64 string.
export const flipBit = (base64, index, bit = 0) => {
    const bytes = b64ToBytes(base64);
    bytes[index] ^= 1 << bit;
    return bytesToB64(bytes);
};

// The crypto module logs every failed decrypt with console.error.
// Tamper tests trigger thousands of those on purpose, so silence them.
export const quietly = async (fn) => {
    const original = console.error;
    console.error = () => {};
    try {
        return await fn();
    } finally {
        console.error = original;
    }
};

export const rejects = async (promiseFactory) =>
    quietly(async () => {
        try {
            await promiseFactory();
            return false;
        } catch {
            return true;
        }
    });

// keyFingerprint.js uses window.crypto; point it at Node's Web Crypto.
if (typeof globalThis.window === "undefined") {
    globalThis.window = globalThis;
}
