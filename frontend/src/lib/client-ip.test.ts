import assert from "node:assert/strict";
import { test } from "node:test";

import { pickClientIp } from "./client-ip.ts";

test("first entry by default (headers the platform sets itself)", () => {
  assert.equal(pickClientIp("203.0.113.7", undefined), "203.0.113.7");
  assert.equal(pickClientIp("203.0.113.7, 10.0.0.1", "first"), "203.0.113.7");
});

test("behind an AWS load balancer, a forged first entry is ignored", () => {
  // The client sent "X-Forwarded-For: 1.2.3.4"; the load balancer appended what it saw.
  assert.equal(pickClientIp("1.2.3.4, 198.51.100.9", "last"), "198.51.100.9");
  assert.equal(pickClientIp("198.51.100.9", "last"), "198.51.100.9");
});

test("missing or empty values give no IP", () => {
  assert.equal(pickClientIp(null, "last"), null);
  assert.equal(pickClientIp(" , ", "first"), null);
});
