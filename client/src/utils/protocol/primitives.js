/*
 * SecureX protocol primitives (Web Crypto only, no third-party crypto).
 *
 *   X25519        Diffie-Hellman for X3DH and the Double Ratchet
 *   Ed25519       signatures on signed prekeys
 *   HKDF-SHA256   root-key and message-key derivation
 *   HMAC-SHA256   symmetric-key (chain) ratchet
 *   AES-256-GCM   message encryption, header authenticated as AAD
 *
 * Browser support for X25519/Ed25519 in Web Crypto: Chrome 137+,
 * Firefox 130+, Safari 17+. Node.js 22+.
 */

const subtle = () => {
    if (!globalThis.crypto?.subtle) {
        throw new Error("Web Crypto API is unavailable. Use HTTPS.");
    }
    return globalThis.crypto.subtle;
};

const encoder = new TextEncoder();

export const utf8 = (text) => encoder.encode(text);

export const concat = (...parts) => {
    const total = parts.reduce((sum, part) => sum + part.length, 0);
    const out = new Uint8Array(total);
    let offset = 0;
    for (const part of parts) {
        out.set(part, offset);
        offset += part.length;
    }
    return out;
};

export const equalBytes = (a, b) => {
    if (!a || !b || a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
};

export const toHex = (bytes) =>
    Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");

export const toBase64 = (bytes) => {
    let binary = "";
    for (let i = 0; i < bytes.length; i += 0x8000) {
        binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    }
    return btoa(binary);
};

export const fromBase64 = (value) => {
    const binary = atob(value);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
};

/* ---------- X25519 ---------- */

export const generateDHKeyPair = async () => {
    const pair = await subtle().generateKey({ name: "X25519" }, true, ["deriveBits"]);
    const publicKey = new Uint8Array(await subtle().exportKey("raw", pair.publicKey));
    return { privateKey: pair.privateKey, publicKey };
};

export const dh = async (privateKey, publicKeyBytes) => {
    if (!(publicKeyBytes instanceof Uint8Array) || publicKeyBytes.length !== 32) {
        throw new Error("Invalid X25519 public key.");
    }
    const publicKey = await subtle().importKey("raw", publicKeyBytes, { name: "X25519" }, false, []);
    return new Uint8Array(
        await subtle().deriveBits({ name: "X25519", public: publicKey }, privateKey, 256)
    );
};

/* ---------- Ed25519 ---------- */

export const generateSigningKeyPair = async () => {
    const pair = await subtle().generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    const publicKey = new Uint8Array(await subtle().exportKey("raw", pair.publicKey));
    return { privateKey: pair.privateKey, publicKey };
};

export const sign = async (privateKey, data) =>
    new Uint8Array(await subtle().sign({ name: "Ed25519" }, privateKey, data));

export const verify = async (publicKeyBytes, signature, data) => {
    const publicKey = await subtle().importKey("raw", publicKeyBytes, { name: "Ed25519" }, false, ["verify"]);
    return subtle().verify({ name: "Ed25519" }, publicKey, signature, data);
};

/* ---------- KDFs ---------- */

export const hkdf = async (inputKeyMaterial, salt, info, length) => {
    const key = await subtle().importKey("raw", inputKeyMaterial, "HKDF", false, ["deriveBits"]);
    return new Uint8Array(
        await subtle().deriveBits({ name: "HKDF", hash: "SHA-256", salt, info: utf8(info) }, key, length * 8)
    );
};

export const hmac = async (keyBytes, data) => {
    const key = await subtle().importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return new Uint8Array(await subtle().sign("HMAC", key, data));
};

export const sha512 = async (data) => new Uint8Array(await subtle().digest("SHA-512", data));

/* ---------- AEAD ---------- */

// A message key is used exactly once, so deriving the IV from it is safe.
const messageKeyMaterial = async (messageKey) => {
    const okm = await hkdf(messageKey, new Uint8Array(32), "SecureX-MessageKeys", 44);
    const key = await subtle().importKey("raw", okm.subarray(0, 32), "AES-GCM", false, ["encrypt", "decrypt"]);
    return { key, iv: okm.slice(32, 44) };
};

export const aeadEncrypt = async (messageKey, plaintext, associatedData) => {
    const { key, iv } = await messageKeyMaterial(messageKey);
    return new Uint8Array(
        await subtle().encrypt({ name: "AES-GCM", iv, additionalData: associatedData, tagLength: 128 }, key, plaintext)
    );
};

export const aeadDecrypt = async (messageKey, ciphertext, associatedData) => {
    const { key, iv } = await messageKeyMaterial(messageKey);
    return new Uint8Array(
        await subtle().decrypt({ name: "AES-GCM", iv, additionalData: associatedData, tagLength: 128 }, key, ciphertext)
    );
};
