"use strict";
const test = require("node:test");
const assert = require("node:assert");
const { tested } = require("./calc.js");

test("tested", () => {
  assert.strictEqual(tested(1), 9);
});
