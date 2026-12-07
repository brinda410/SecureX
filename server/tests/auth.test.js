// Security tests for the JWT authentication middleware.
// The database models are replaced with in-memory stubs, so these run
// without MongoDB or Redis. Run: npm test   (from server/)

import { describe, it, beforeEach } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import jwt from "jsonwebtoken";

process.env.JWT_SECRET = crypto.randomBytes(48).toString("hex");

const { default: protect } = await import("../middleware/authMiddleware.js");
const { default: User } = await import("../models/User.js");
const { default: Device } = await import("../models/Device.js");

const SECRET = process.env.JWT_SECRET;
const USER_ID = "64b000000000000000000001";
const DEVICE_ID = "device-abc";

let db;

beforeEach(() => {
    db = {
        user: { _id: USER_ID, username: "alice", tokenVersion: 3 },
        device: { deviceId: DEVICE_ID, userId: USER_ID, revokedAt: null, save: async () => {} }
    };

    User.findById = (id) => ({
        select: async () => (String(id) === String(db.user?._id) ? db.user : null)
    });

    Device.findOne = async (query) =>
        db.device &&
        query.deviceId === db.device.deviceId &&
        db.device.revokedAt === null
            ? db.device
            : null;
});

const sign = (overrides = {}, options = {}) =>
    jwt.sign(
        { id: USER_ID, deviceId: DEVICE_ID, tokenVersion: 3, ...overrides },
        options.secret || SECRET,
        {
            algorithm: options.algorithm || "HS256",
            expiresIn: options.expiresIn || "1d",
            issuer: options.issuer || "securex-api",
            audience: options.audience || "securex-client"
        }
    );

const run = async (authorization) => {
    const req = { headers: authorization === undefined ? {} : { authorization } };
    const res = {
        statusCode: 200,
        body: null,
        status(code) { this.statusCode = code; return this; },
        json(body) { this.body = body; return this; }
    };
    let nextCalled = false;

    await protect(req, res, () => { nextCalled = true; });

    return { req, res, nextCalled };
};

const expectRejected = async (authorization) => {
    const { res, nextCalled } = await run(authorization);

    assert.equal(nextCalled, false, "request must not reach the route");
    assert.equal(res.statusCode, 401);
};

describe("JWT authentication middleware", () => {
    it("accepts a valid token and attaches the user and device", async () => {
        const { req, nextCalled } = await run(`Bearer ${sign()}`);

        assert.equal(nextCalled, true);
        assert.equal(req.user.username, "alice");
        assert.equal(req.deviceId, DEVICE_ID);
    });

    it("rejects a missing Authorization header", () => expectRejected(undefined));

    it("rejects a non-Bearer scheme", () => expectRejected(`Basic ${sign()}`));

    it("rejects an empty token", () => expectRejected("Bearer "));

    it("rejects garbage", () => expectRejected("Bearer not.a.jwt"));

    it("rejects a token signed with another secret", () =>
        expectRejected(`Bearer ${sign({}, { secret: "x".repeat(64) })}`));

    it("rejects a tampered payload (privilege escalation attempt)", async () => {
        const [header, , signature] = sign().split(".");
        const forgedPayload = Buffer.from(JSON.stringify({
            id: "64b000000000000000000999",
            deviceId: DEVICE_ID,
            tokenVersion: 3,
            iss: "securex-api",
            aud: "securex-client"
        })).toString("base64url");

        await expectRejected(`Bearer ${header}.${forgedPayload}.${signature}`);
    });

    it('rejects the "alg: none" attack', async () => {
        const header = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url");
        const payload = Buffer.from(JSON.stringify({
            id: USER_ID, deviceId: DEVICE_ID, tokenVersion: 3, iss: "securex-api", aud: "securex-client"
        })).toString("base64url");

        await expectRejected(`Bearer ${header}.${payload}.`);
    });

    it("rejects an HS512 token (algorithm pinned to HS256)", () =>
        expectRejected(`Bearer ${sign({}, { algorithm: "HS512" })}`));

    it("rejects an expired token", () =>
        expectRejected(`Bearer ${sign({}, { expiresIn: -10 })}`));

    it("rejects the wrong issuer", () =>
        expectRejected(`Bearer ${sign({}, { issuer: "evil-api" })}`));

    it("rejects the wrong audience", () =>
        expectRejected(`Bearer ${sign({}, { audience: "other-app" })}`));

    it("rejects tokens missing the device id", () =>
        expectRejected(`Bearer ${sign({ deviceId: undefined })}`));

    it("rejects tokens for deleted users", async () => {
        db.user = null;
        await expectRejected(`Bearer ${sign()}`);
    });

    it("rejects old tokens after logout-everywhere (token version bumped)", async () => {
        const oldToken = sign();
        db.user.tokenVersion = 4;

        await expectRejected(`Bearer ${oldToken}`);
    });

    it("rejects tokens from a revoked device", async () => {
        db.device.revokedAt = new Date();
        await expectRejected(`Bearer ${sign()}`);
    });

    it("refuses to run with a weak server secret (< 32 chars)", async () => {
        const strong = process.env.JWT_SECRET;
        process.env.JWT_SECRET = "short-secret";

        try {
            await expectRejected(`Bearer ${sign({}, { secret: "short-secret" })}`);
        } finally {
            process.env.JWT_SECRET = strong;
        }
    });
});
