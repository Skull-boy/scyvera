import assert from "node:assert/strict";
import test from "node:test";

import { ContractEnforcer } from "../src/enforcer.js";
import { baseContract, tempDir, writeContract } from "./helpers.js";

function loaded(overrides: Record<string, unknown> = {}): ContractEnforcer {
  const directory = tempDir("scyvera-ts-security-");
  return ContractEnforcer.load(
    writeContract(directory, baseContract(overrides)),
  );
}

test("a side effect never authorizes by description substring", () => {
  const enforcer = loaded({
    side_effects: [
      {
        resource: "workspace",
        type: "notify",
        description: "delete the repository",
      },
    ],
  });

  assert.equal(
    enforcer.decide("delete", "side_effect").decision,
    "DENIED",
  );
  assert.equal(
    enforcer.decide("notify", "side_effect").decision,
    "ALLOWED",
  );
});

test("bare permission actions never authorize a structured entry", () => {
  const enforcer = loaded({
    permissions: [{ resource: "mail.send", actions: ["send"] }],
  });

  assert.equal(
    enforcer.decide("send", "permission").decision,
    "DENIED",
  );
  assert.equal(
    enforcer.decide("mail.send", "permission").decision,
    "DENIED",
  );
  assert.equal(
    enforcer.decide("mail.send:send", "permission").decision,
    "ALLOWED",
  );
  assert.equal(
    enforcer.decide("mail.send.send", "permission").decision,
    "ALLOWED",
  );
});

test("bare v1 service keys and values never authorize alone", () => {
  const enforcer = loaded({
    permissions: [{ github: "issues:write" }],
  });

  assert.equal(
    enforcer.decide("github", "permission").decision,
    "DENIED",
  );
  assert.equal(
    enforcer.decide("issues:write", "permission").decision,
    "DENIED",
  );
  assert.equal(
    enforcer.decide("github:issues:write", "permission").decision,
    "ALLOWED",
  );
});

test("an approval binds to the declaration across side-effect spellings", () => {
  const enforcer = loaded({
    side_effects: [{ resource: "mailbox", type: "notify" }],
    approvals: [{ action: "mailbox:notify", required: true }],
  });
  const spellings = ["notify", "mailbox", "mailbox:notify", "mailbox.notify"];

  for (const spelling of spellings) {
    assert.equal(
      enforcer.decide(spelling, "side_effect").decision,
      "PENDING",
      spelling,
    );
  }

  enforcer.approve("notify");

  for (const spelling of spellings) {
    assert.equal(
      enforcer.decide(spelling, "side_effect").decision,
      "ALLOWED",
      spelling,
    );
  }
});

test("a permission approval matches separator spellings", () => {
  const enforcer = loaded({
    permissions: [{ resource: "qdrant", actions: ["search"] }],
    approvals: [{ action: "qdrant:search", required: true }],
  });

  assert.equal(
    enforcer.decide("qdrant.search", "permission").decision,
    "PENDING",
  );
  assert.equal(
    enforcer.decide("qdrant:search", "permission").decision,
    "PENDING",
  );

  enforcer.approve("qdrant.search");

  assert.equal(
    enforcer.decide("qdrant:search", "permission").decision,
    "ALLOWED",
  );
});

test("an unrelated approval does not bind another action", () => {
  const enforcer = loaded({
    side_effects: [{ resource: "scope", type: "a" }],
    approvals: [{ action: "mailbox:notify", required: true }],
  });

  assert.equal(
    enforcer.decide("a", "side_effect").decision,
    "ALLOWED",
  );
});
