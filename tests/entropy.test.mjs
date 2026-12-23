import assert from "node:assert/strict";
import test from "node:test";

import { analyze, normalize } from "../dist/entropy.js";

test("empty password", () => {
  const r = analyze("");
  assert.equal(r.entropyBits, 0);
  assert.equal(r.score, 0);
});

test("common passwords score 0", () => {
  for (const pw of ["123456", "password", "qwerty", "iloveyou"]) {
    assert.equal(analyze(pw).score, 0, pw);
    assert.equal(analyze(pw).checks.notCommon, false, pw);
  }
});

test("leet-obfuscated common password detected", () => {
  assert.equal(normalize("P@SSW0RD"), "password");
  assert.equal(analyze("P@ssw0rd").score, 0);
});

test("strong random password scores 4", () => {
  const r = analyze("Xk9#mQ2$vL8!pR5&zN3@wY");
  assert.ok(r.entropyBits >= 90, `bits=${r.entropyBits}`);
  assert.equal(r.score, 4);
});

test("long passphrase-ish password is decent", () => {
  const r = analyze("Correct-Horse-Battery!");
  assert.ok(r.score >= 2, `score=${r.score} bits=${r.entropyBits}`);
});

test("sequence penalty applies", () => {
  const seq = analyze("abcd1234ABCD!");
  const rand = analyze("aZ3xY9kQ2mW!e");
  assert.ok(seq.entropyBits < rand.entropyBits);
  assert.equal(seq.checks.noSequence, false);
});

test("repeats are weak", () => {
  const r = analyze("aaaaaaaaaaaa");
  assert.ok(r.entropyBits < 20, `bits=${r.entropyBits}`);
});

test("checks flags", () => {
  const r = analyze("abc");
  assert.equal(r.checks.lengthOk, false);
  assert.equal(r.checks.hasDigit, false);
  assert.equal(r.checks.hasSymbol, false);
  assert.ok(r.tips.length > 0);
});
