const crypto = require("node:crypto");
const path = require("node:path");
const express = require("express");

const app = express();
app.use(express.json());

const PORT = Number(process.env.PORT || 8080);
const MAX_AGE_SECONDS = Number(process.env.UPI_PACKET_MAX_AGE_SECONDS || 86400);
const RSA_KEY_BYTES = 256;
const GCM_IV_BYTES = 12;
const GCM_TAG_BYTES = 16;

const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
  modulusLength: 2048,
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" }
});

const publicKeyBase64 = crypto.createPublicKey(publicKey)
  .export({ type: "spki", format: "der" })
  .toString("base64");

const accounts = new Map([
  ["alice@demo", { vpa: "alice@demo", holderName: "Alice", balance: "5000.00" }],
  ["bob@demo", { vpa: "bob@demo", holderName: "Bob", balance: "1000.00" }],
  ["carol@demo", { vpa: "carol@demo", holderName: "Carol", balance: "2500.00" }],
  ["dave@demo", { vpa: "dave@demo", holderName: "Dave", balance: "500.00" }]
]);

const devices = new Map([
  ["phone-alice", { deviceId: "phone-alice", hasInternet: false, packets: new Map() }],
  ["phone-stranger1", { deviceId: "phone-stranger1", hasInternet: false, packets: new Map() }],
  ["phone-stranger2", { deviceId: "phone-stranger2", hasInternet: false, packets: new Map() }],
  ["phone-stranger3", { deviceId: "phone-stranger3", hasInternet: false, packets: new Map() }],
  ["phone-bridge", { deviceId: "phone-bridge", hasInternet: true, packets: new Map() }]
]);

const idempotencyCache = new Set();
let transactions = [];
let nextTransactionId = 1;

function encryptPayment(instruction) {
  const aesKey = crypto.randomBytes(32);
  const iv = crypto.randomBytes(GCM_IV_BYTES);
  const cipher = crypto.createCipheriv("aes-256-gcm", aesKey, iv);
  const plaintext = Buffer.from(JSON.stringify(instruction));
  const encryptedPayload = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();
  const aesPayload = Buffer.concat([encryptedPayload, authTag]);
  const encryptedAesKey = crypto.publicEncrypt(
    { key: publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" },
    aesKey
  );
  return Buffer.concat([encryptedAesKey, iv, aesPayload]).toString("base64");
}

function decryptPayment(ciphertext) {
  const all = Buffer.from(ciphertext, "base64");
  if (all.length < RSA_KEY_BYTES + GCM_IV_BYTES + GCM_TAG_BYTES) {
    throw new Error("Ciphertext too short");
  }
  const encryptedAesKey = all.subarray(0, RSA_KEY_BYTES);
  const iv = all.subarray(RSA_KEY_BYTES, RSA_KEY_BYTES + GCM_IV_BYTES);
  const aesPayload = all.subarray(RSA_KEY_BYTES + GCM_IV_BYTES);
  const aesKey = crypto.privateDecrypt(
    { key: privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" },
    encryptedAesKey
  );
  const authTag = aesPayload.subarray(aesPayload.length - GCM_TAG_BYTES);
  const encryptedPayload = aesPayload.subarray(0, aesPayload.length - GCM_TAG_BYTES);
  const decipher = crypto.createDecipheriv("aes-256-gcm", aesKey, iv);
  decipher.setAuthTag(authTag);
  const plaintext = Buffer.concat([decipher.update(encryptedPayload), decipher.final()]);
  return JSON.parse(plaintext.toString("utf8"));
}

function hashCiphertext(ciphertext) {
  return crypto.createHash("sha256").update(ciphertext).digest("hex");
}

function ingestPacket(packet, bridgeNodeId = "unknown", hopCount = 0) {
  let packetHash;
  try {
    packetHash = hashCiphertext(packet.ciphertext);
  } catch {
    return { outcome: "INVALID", packetHash: "?", reason: "internal_error", transactionId: null };
  }

  if (idempotencyCache.has(packetHash)) {
    return { outcome: "DUPLICATE_DROPPED", packetHash, reason: null, transactionId: null };
  }
  idempotencyCache.add(packetHash);

  let instruction;
  try {
    instruction = decryptPayment(packet.ciphertext);
  } catch {
    return { outcome: "INVALID", packetHash, reason: "decryption_failed", transactionId: null };
  }

  const ageSeconds = (Date.now() - instruction.signedAt) / 1000;
  if (ageSeconds > MAX_AGE_SECONDS) {
    return { outcome: "INVALID", packetHash, reason: "stale_packet", transactionId: null };
  }
  if (ageSeconds < -300) {
    return { outcome: "INVALID", packetHash, reason: "future_dated", transactionId: null };
  }

  const sender = accounts.get(instruction.senderVpa);
  const receiver = accounts.get(instruction.receiverVpa);
  const amount = Number(instruction.amount);
  if (!sender || !receiver) {
    return { outcome: "INVALID", packetHash, reason: "unknown_vpa", transactionId: null };
  }
  if (!Number.isFinite(amount) || amount <= 0) {
    return { outcome: "INVALID", packetHash, reason: "invalid_amount", transactionId: null };
  }

  const settledAt = new Date().toISOString();
  let status = "SETTLED";
  let transactionId = null;

  if (Number(sender.balance) >= amount) {
    sender.balance = (Number(sender.balance) - amount).toFixed(2);
    receiver.balance = (Number(receiver.balance) + amount).toFixed(2);
    transactionId = nextTransactionId++;
  } else {
    status = "REJECTED";
    transactionId = nextTransactionId++;
  }

  transactions.unshift({
    id: transactionId,
    packetHash,
    senderVpa: instruction.senderVpa,
    receiverVpa: instruction.receiverVpa,
    amount: amount.toFixed(2),
    signedAt: new Date(instruction.signedAt).toISOString(),
    settledAt,
    bridgeNodeId,
    hopCount,
    status
  });

  return { outcome: status === "SETTLED" ? "SETTLED" : "INVALID", packetHash, reason: status === "SETTLED" ? null : "insufficient_balance", transactionId };
}

app.use(express.static(path.join(__dirname, "public")));
app.get("/", (_req, res) => {
  res.sendFile(path.join(__dirname, "public", "dashboard.html"));
});

app.get("/api/server-key", (_req, res) => {
  res.json({
    publicKey: publicKeyBase64,
    algorithm: "RSA-2048 / OAEP-SHA256",
    hybridScheme: "RSA-OAEP encrypts an AES-256-GCM session key"
  });
});

app.post("/api/demo/send", (req, res) => {
  const ttl = req.body.ttl ?? 5;
  const startDevice = req.body.startDevice || "phone-alice";
  if (!devices.has(startDevice)) {
    return res.status(400).json({ error: "Unknown device" });
  }

  const pinHash = crypto.createHash("sha256").update(req.body.pin || "").digest("hex");
  const instruction = {
    senderVpa: req.body.senderVpa,
    receiverVpa: req.body.receiverVpa,
    amount: req.body.amount,
    pinHash,
    nonce: crypto.randomUUID(),
    signedAt: Date.now()
  };
  const packet = {
    packetId: crypto.randomUUID(),
    ttl,
    createdAt: Date.now(),
    ciphertext: encryptPayment(instruction)
  };
  devices.get(startDevice).packets.set(packet.packetId, packet);

  res.json({
    packetId: packet.packetId,
    ciphertextPreview: packet.ciphertext.substring(0, 64) + "...",
    ttl: packet.ttl,
    injectedAt: startDevice
  });
});

app.get("/api/mesh/state", (_req, res) => {
  res.json({
    devices: [...devices.values()].map(device => ({
      deviceId: device.deviceId,
      hasInternet: device.hasInternet,
      packetCount: device.packets.size,
      packetIds: [...device.packets.values()].map(packet => packet.packetId.substring(0, 8))
    })),
    idempotencyCacheSize: idempotencyCache.size
  });
});

app.post("/api/mesh/gossip", (_req, res) => {
  const snapshot = new Map();
  for (const [id, device] of devices) {
    snapshot.set(id, [...device.packets.values()]);
  }
  let transfers = 0;
  for (const [sourceId, source] of devices) {
    for (const packet of snapshot.get(sourceId)) {
      if (packet.ttl <= 0) continue;
      for (const [targetId, target] of devices) {
        if (sourceId === targetId || target.packets.has(packet.packetId)) continue;
        target.packets.set(packet.packetId, {
          ...packet,
          ttl: packet.ttl - 1
        });
        transfers++;
      }
    }
  }
  const deviceCounts = {};
  for (const [id, device] of devices) deviceCounts[id] = device.packets.size;
  res.json({ transfers, deviceCounts });
});

app.post("/api/mesh/flush", async (_req, res) => {
  const uploads = [];
  for (const device of devices.values()) {
    if (!device.hasInternet) continue;
    for (const packet of device.packets.values()) {
      uploads.push({ bridgeNodeId: device.deviceId, packet });
    }
  }

  const results = await Promise.all(uploads.map(async upload => {
    await Promise.resolve();
    const result = ingestPacket(upload.packet, upload.bridgeNodeId, 5 - upload.packet.ttl);
    return {
      bridgeNode: upload.bridgeNodeId,
      packetId: upload.packet.packetId.substring(0, 8),
      outcome: result.outcome,
      reason: result.reason || "",
      transactionId: result.transactionId ?? -1
    };
  }));
  res.json({ uploadsAttempted: uploads.length, results });
});

app.post("/api/mesh/reset", (_req, res) => {
  for (const device of devices.values()) device.packets.clear();
  idempotencyCache.clear();
  res.json({ status: "mesh and idempotency cache cleared" });
});

app.post("/api/bridge/ingest", (req, res) => {
  const bridgeNodeId = req.header("X-Bridge-Node-Id") || "unknown";
  const hopCount = Number(req.header("X-Hop-Count") || 0);
  res.json(ingestPacket(req.body, bridgeNodeId, hopCount));
});

app.get("/api/accounts", (_req, res) => {
  res.json([...accounts.values()]);
});

app.get("/api/transactions", (_req, res) => {
  res.json(transactions.slice(0, 20));
});

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`UPI Offline Mesh Node server listening on port ${PORT}`);
  });
}

module.exports = { app, ingestPacket, encryptPayment, decryptPayment, accounts, idempotencyCache };
