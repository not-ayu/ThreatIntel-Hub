import assert from "node:assert/strict";
import test from "node:test";
import { IocValidationError, normalizeIoc } from "../src/modules/validation/ioc.ts";

test("normalizes public IPv4, domain, URL, and SHA-256 indicators", () => {
  assert.deepEqual(normalizeIoc("185.220.101.1"), {
    type: "IP",
    value: "185.220.101.1",
    displayValue: "185.220.101.1",
  });
  assert.deepEqual(normalizeIoc("  Example.COM. "), {
    type: "DOMAIN",
    value: "example.com",
    displayValue: "example.com",
  });
  assert.deepEqual(normalizeIoc("https://user:secret@Example.com/path?q=1#fragment"), {
    type: "URL",
    value: "https://example.com/path?q=1",
    displayValue: "https://example.com/path?q=1",
  });
  assert.equal(
    normalizeIoc("275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F").value,
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
  );
});

test("rejects private and documentation-reserved IPv4 ranges", () => {
  for (const value of ["10.0.0.1", "127.0.0.1", "169.254.1.1", "192.168.1.1", "203.0.113.10"]) {
    assert.throws(
      () => normalizeIoc(value),
      (error) => error instanceof IocValidationError && error.code === "PRIVATE_RANGE",
      `${value} should be rejected`,
    );
  }
});

test("rejects unsupported email, non-HTTP URL schemes, malformed inputs, and oversized values", () => {
  assert.throws(() => normalizeIoc("analyst@example.com"), { code: "UNSUPPORTED_IOC_TYPE" });
  assert.throws(() => normalizeIoc("ftp://example.com/file"), { code: "INVALID_IOC" });
  assert.throws(() => normalizeIoc("not a domain"), { code: "INVALID_IOC" });
  assert.throws(() => normalizeIoc("x".repeat(2049)), { code: "INPUT_TOO_LONG" });
});
