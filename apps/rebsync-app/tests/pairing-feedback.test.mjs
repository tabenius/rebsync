// Run with: node --test apps/rebsync-app/tests/pairing-feedback.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const page = readFileSync(new URL("../dist/index.html", import.meta.url), "utf8");
const start = page.indexOf("const pairIssues =");
const end = page.indexOf("let diagnosticEvent", start);
assert.ok(start > 0 && end > start);

function setup() {
  const events = [];
  const nodes = new Map();
  const element = selector => {
    if (!nodes.has(selector)) nodes.set(selector, { hidden: true });
    return nodes.get(selector);
  };
  const display = new Function("$", "recordDiagnostic",
    page.slice(start, end) + "\nreturn showPairFailure;")(element, (...args) => events.push(args));
  return { display, element, events };
}

test("begin failures display a persistent status and a useful next action", () => {
  for (const [reason, title] of [
    ["transport", "Couldn’t reach Dash"],
    ["endpoint_unavailable", "Pairing endpoint not found"],
    ["server_unavailable", "Dash can’t process pairing right now"],
    ["rate_limited", "Dash asked this device to slow down"],
    ["invalid_reply", "Dash sent an incompatible reply"],
  ]) {
    const { display, element, events } = setup();
    assert.equal(display(reason, "begin"), reason);
    assert.deepEqual(events, [["pair_begin_failed", "begin", reason]]);
    assert.equal(element("#dash-feedback").hidden, false);
    assert.equal(element("#dash-feedback-title").textContent, title);
    assert.ok(element("#dash-feedback-action").textContent.length > 10);
  }
});

test("unknown errors never enter the status or copyable diagnostic", () => {
  const { display, element, events } = setup();
  for (const value of ["https://example.invalid/?secret=hidden", "constructor", null, {token:"hidden"}]) {
    assert.equal(display(value, "begin"), "unexpected");
  }
  assert.ok(events.every(e => e[2] === "unexpected"));
  assert.doesNotMatch(JSON.stringify([...events, element("#dash-feedback-action")]), /secret|hidden\"\}/);
});

test("local storage failure distinguishes unconfirmed cancellation", () => {
  const { display, element, events } = setup();
  display("pending_store_unconfirmed", "begin");
  assert.deepEqual(events, [["pair_pending_store_failed", "begin", "pending_store_unconfirmed"]]);
  assert.match(element("#dash-feedback-action").textContent, /Do not approve/);
});
