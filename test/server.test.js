const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const {
  ingestPacket,
  encryptPayment,
  accounts,
  idempotencyCache
} = require("../server");

test("three simultaneous deliveries settle exactly once", async () => {
  idempotencyCache.clear();
  const aliceBefore = Number(accounts.get("alice@demo").balance);
  const bobBefore = Number(accounts.get("bob@demo").balance);
  const packet = {
    packetId: crypto.randomUUID(),
    ttl: 5,
    createdAt: Date.now(),
    ciphertext: encryptPayment({
      senderVpa: "alice@demo",
      receiverVpa: "bob@demo",
      amount: 100,
      pinHash: crypto.createHash("sha256").update("1234").digest("hex"),
      nonce: crypto.randomUUID(),
      signedAt: Date.now()
    })
  };

  const results = await Promise.all([
    ingestPacket(packet, "bridge-0", 1),
    ingestPacket(packet, "bridge-1", 1),
    ingestPacket(packet, "bridge-2", 1)
  ]);

  assert.equal(results.filter(result => result.outcome === "SETTLED").length, 1);
  assert.equal(results.filter(result => result.outcome === "DUPLICATE_DROPPED").length, 2);
  assert.equal(Number(accounts.get("alice@demo").balance), aliceBefore - 100);
  assert.equal(Number(accounts.get("bob@demo").balance), bobBefore + 100);
});

test("tampered ciphertext is rejected", () => {
  idempotencyCache.clear();
  const ciphertext = encryptPayment({
    senderVpa: "alice@demo",
    receiverVpa: "bob@demo",
    amount: 50,
    pinHash: crypto.createHash("sha256").update("1234").digest("hex"),
    nonce: crypto.randomUUID(),
    signedAt: Date.now()
  });
  const chars = ciphertext.split("");
  const index = Math.floor(chars.length / 2);
  chars[index] = chars[index] === "A" ? "B" : "A";

  const result = ingestPacket({
    packetId: crypto.randomUUID(),
    ttl: 5,
    ciphertext: chars.join("")
  }, "bridge-x", 1);

  assert.equal(result.outcome, "INVALID");
  assert.equal(result.reason, "decryption_failed");
});
