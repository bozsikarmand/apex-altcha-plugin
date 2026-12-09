// Node tests for the browser solver (node --test tests/solver.test.mjs).
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, createHmac } from "node:crypto";
import { readFileSync } from "node:fs";
import vm from "node:vm";

globalThis.window = globalThis;
vm.runInThisContext(readFileSync(new URL("../src/altcha.js", import.meta.url), "utf8"));
const { solve, payload } = globalThis.dev_armands_altcha;

const sha = (s) => createHash("sha256").update(s, "utf8").digest("hex");

function challenge(number, salt = "0a1b2c3d4e5f60718293a4b5?expires=1999999999") {
    const c = sha(salt + number);
    return { algorithm: "SHA-256", challenge: c, maxnumber: 5000, salt,
             signature: createHmac("sha256", "test-secret-0123456789").update(c).digest("hex") };
}

test("finds the number", async () => {
    const c = challenge(1234);
    assert.equal(await solve(c.challenge, c.salt, c.maxnumber, 0), 1234);
});

test("accepts upper-case challenge hex", async () => {
    const c = challenge(7);
    assert.equal(await solve(c.challenge.toUpperCase(), c.salt, c.maxnumber, 0), 7);
});

test("returns null beyond maxnumber", async () => {
    const c = challenge(4000);
    assert.equal(await solve(c.challenge, c.salt, 100, 0), null);
});

test("stops when cancelled", async () => {
    const c = challenge(4999);
    assert.equal(await solve(c.challenge, c.salt, c.maxnumber, 0, () => true), null);
});

test("payload is base64 JSON in the ALTCHA v1 shape", () => {
    const c = challenge(42);
    const p = JSON.parse(Buffer.from(payload(c, 42, 15), "base64").toString("utf8"));
    assert.deepEqual(p, { algorithm: "SHA-256", challenge: c.challenge, number: 42,
                          salt: c.salt, signature: c.signature, took: 15 });
});
