// Checks that the database schema can only hold encrypted message data.
// Uses Mongoose validation only, so no database connection is needed.

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import mongoose from "mongoose";

const { default: Message } = await import("../models/Message.js");
const { default: User } = await import("../models/User.js");

const id = () => new mongoose.Types.ObjectId();

describe("Message schema (zero-knowledge storage)", () => {
    it("has no plaintext content field", () => {
        const paths = Object.keys(Message.schema.paths);

        for (const forbidden of ["text", "content", "body", "plaintext", "message"]) {
            assert.ok(!paths.includes(forbidden), `unexpected plaintext field "${forbidden}"`);
        }
    });

    it("drops plaintext fields a client tries to sneak in", () => {
        const message = new Message({
            conversationId: id(),
            sender: id(),
            ciphertext: "q1w2e3==",
            iv: "AAAAAAAAAAAAAAAA",
            text: "hello in plaintext"
        });

        assert.equal(message.get("text"), undefined);
        assert.equal(message.toObject().text, undefined);
    });
});

describe("User schema", () => {
    it("does not return the password hash by default", () => {
        const password = User.schema.path("password");

        assert.ok(password, "password field exists");
        assert.equal(password.options.select, false);
    });
});
