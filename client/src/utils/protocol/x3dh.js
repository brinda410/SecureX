/*
 * X3DH key agreement (after the Signal specification), so two users can
 * start a forward-secret session even when the recipient is offline.
 *
 * Bob publishes a prekey bundle:
 *   identityKey      long-term X25519 key (IK_B)
 *   signingKey       long-term Ed25519 key that signs the prekey
 *   signedPreKey     medium-term X25519 key (SPK_B) + Ed25519 signature
 *   oneTimePreKey    optional single-use X25519 key (OPK_B)
 *
 * Alice computes, with a fresh ephemeral key EK_A:
 *   DH1 = DH(IK_A, SPK_B)   DH2 = DH(EK_A, IK_B)
 *   DH3 = DH(EK_A, SPK_B)   DH4 = DH(EK_A, OPK_B)  (if present)
 *   SK  = HKDF(0xFF*32 || DH1 || DH2 || DH3 [|| DH4])
 */

import { concat, dh, equalBytes, generateDHKeyPair, generateSigningKeyPair, hkdf, sign, toHex, verify } from "./primitives.js";

const PREFIX = new Uint8Array(32).fill(0xff);
const INFO = "SecureX-X3DH";

const deriveSharedKey = (dhOutputs) => hkdf(concat(PREFIX, ...dhOutputs), new Uint8Array(32), INFO, 32);

export const createIdentity = async () => ({
    identityKey: await generateDHKeyPair(),
    signingKey: await generateSigningKeyPair()
});

/** Creates Bob's private prekey store and the public bundle he uploads. */
export const createPreKeys = async (identity, oneTimeCount = 5) => {
    const signedPreKey = await generateDHKeyPair();
    const signature = await sign(identity.signingKey.privateKey, signedPreKey.publicKey);

    const oneTimePreKeys = new Map();
    for (let i = 0; i < oneTimeCount; i++) {
        const key = await generateDHKeyPair();
        oneTimePreKeys.set(toHex(key.publicKey), key);
    }

    return {
        store: { signedPreKey, oneTimePreKeys },
        bundle: {
            identityKey: identity.identityKey.publicKey,
            signingKey: identity.signingKey.publicKey,
            signedPreKey: signedPreKey.publicKey,
            signedPreKeySignature: signature,
            oneTimePreKeys: [...oneTimePreKeys.values()].map((k) => k.publicKey)
        }
    };
};

/** Alice: start a session from Bob's bundle. Throws if the prekey signature is forged. */
export const initiate = async (aliceIdentity, bundle, { useOneTimePreKey = true } = {}) => {
    const valid = await verify(bundle.signingKey, bundle.signedPreKeySignature, bundle.signedPreKey);
    if (!valid) {
        throw new Error("X3DH: signed prekey signature is invalid.");
    }

    const ephemeral = await generateDHKeyPair();
    const oneTimePreKey = useOneTimePreKey && bundle.oneTimePreKeys?.length ? bundle.oneTimePreKeys[0] : null;

    const outputs = [
        await dh(aliceIdentity.identityKey.privateKey, bundle.signedPreKey),
        await dh(ephemeral.privateKey, bundle.identityKey),
        await dh(ephemeral.privateKey, bundle.signedPreKey)
    ];
    if (oneTimePreKey) {
        outputs.push(await dh(ephemeral.privateKey, oneTimePreKey));
    }

    return {
        sharedKey: await deriveSharedKey(outputs),
        // Binds the session to both identities (used as AEAD associated data).
        associatedData: concat(aliceIdentity.identityKey.publicKey, bundle.identityKey),
        initialMessage: {
            identityKey: aliceIdentity.identityKey.publicKey,
            ephemeralKey: ephemeral.publicKey,
            oneTimePreKey
        }
    };
};

/** Bob: accept Alice's first message. Each one-time prekey works only once. */
export const respond = async (bobIdentity, store, initialMessage) => {
    const outputs = [
        await dh(store.signedPreKey.privateKey, initialMessage.identityKey),
        await dh(bobIdentity.identityKey.privateKey, initialMessage.ephemeralKey),
        await dh(store.signedPreKey.privateKey, initialMessage.ephemeralKey)
    ];

    if (initialMessage.oneTimePreKey) {
        const id = toHex(initialMessage.oneTimePreKey);
        const oneTime = store.oneTimePreKeys.get(id);
        if (!oneTime || !equalBytes(oneTime.publicKey, initialMessage.oneTimePreKey)) {
            throw new Error("X3DH: one-time prekey unknown or already used.");
        }
        store.oneTimePreKeys.delete(id);
        outputs.push(await dh(oneTime.privateKey, initialMessage.ephemeralKey));
    }

    return {
        sharedKey: await deriveSharedKey(outputs),
        associatedData: concat(initialMessage.identityKey, bobIdentity.identityKey.publicKey)
    };
};
