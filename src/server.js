require("dotenv").config();
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const archiver = require("archiver");
const admin = require("firebase-admin");
const { getFirestore, FieldValue } = require("firebase-admin/firestore");
const crypto = require("crypto");
const famgateway = require("./famgateway");

// ---- Initialize Firebase Admin (Supports Render env var JSON or base64) ----
let firebaseCredentialLoaded = false;
let firebaseInitError = "";

function buildFirebaseCredential() {
  const raw = String(process.env.FIREBASE_SERVICE_ACCOUNT_JSON || "").trim();
  if (!raw) {
    firebaseInitError = "FIREBASE_SERVICE_ACCOUNT_JSON env var is not set on Render.";
    return null;
  }
  try {
    const jsonStr = raw.startsWith("{") ? raw : Buffer.from(raw, "base64").toString("utf8");
    const parsed = JSON.parse(jsonStr);
    if (typeof parsed.private_key === "string") {
      parsed.private_key = parsed.private_key.replace(/\\n/g, "\n");
    }
    const cred = admin.credential.cert(parsed);
    firebaseCredentialLoaded = true;
    return cred;
  } catch (err) {
    firebaseInitError = `Invalid FIREBASE_SERVICE_ACCOUNT_JSON: ${err.message}`;
    console.error(firebaseInitError);
    return null;
  }
}

const firebaseConfig = {
  projectId: process.env.FIREBASE_PROJECT_ID || "gen-lang-client-0598175570",
  storageBucket: process.env.FIREBASE_STORAGE_BUCKET || "gen-lang-client-0598175570.firebasestorage.app",
};
const certCred = buildFirebaseCredential();
if (certCred) {
  firebaseConfig.credential = certCred;
}
admin.initializeApp(firebaseConfig);

const DATABASE_ID = process.env.FIRESTORE_DATABASE_ID || "ai-studio-android-pointtoc-6fbf20fa-9eca-46ab-ad25-75c99d2240c1";
const db = getFirestore(DATABASE_ID);

const LIVE_MONEY_MOVEMENT = String(process.env.LIVE_MONEY_MOVEMENT_ENABLED || "false").toLowerCase() === "true";
const DEFAULT_FEE_PERCENT = Number(process.env.DEFAULT_APPLICATION_FEE_PERCENT || 5);
const MIN_FUNDING_PAISE = Number(process.env.MIN_FUNDING_PAISE || 10000);
const MIN_WITHDRAWAL_PAISE = Number(process.env.MIN_WITHDRAWAL_PAISE || 10000);

// ---- AES-256-GCM Helpers for Admin-managed FamGateway Secrets (server-only) ----
function deriveConfigKey() {
  const raw = String(process.env.CONFIG_ENCRYPTION_KEY || "").trim();
  if (raw.length < 16) return null;
  return crypto.createHash("sha256").update(raw, "utf8").digest();
}

function encryptSecret(plaintext) {
  const key = deriveConfigKey();
  if (!key) {
    throw Object.assign(
      new Error("CONFIG_ENCRYPTION_KEY (min 16 chars) must be set on the backend before saving API keys from Admin Panel."),
      { status: 503, code: "CONFIG_ENCRYPTION_KEY_MISSING" }
    );
  }
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([cipher.update(String(plaintext), "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString("base64")}:${tag.toString("base64")}:${encrypted.toString("base64")}`;
}

function decryptSecret(payload) {
  const key = deriveConfigKey();
  if (!key || typeof payload !== "string") return "";
  const parts = payload.split(":");
  if (parts.length !== 3) return "";
  try {
    const [ivB64, tagB64, dataB64] = parts;
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(ivB64, "base64"));
    decipher.setAuthTag(Buffer.from(tagB64, "base64"));
    return Buffer.concat([decipher.update(Buffer.from(dataB64, "base64")), decipher.final()]).toString("utf8");
  } catch {
    return "";
  }
}

famgateway.setConfigLoader(async () => {
  if (!firebaseCredentialLoaded && !process.env.GOOGLE_APPLICATION_CREDENTIALS) return null;
  const snap = await db.collection("admin_secrets").doc("famgateway").get();
  if (!snap.exists) return null;
  const data = snap.data() || {};
  return {
    apiKey: data.encryptedApiKey ? decryptSecret(data.encryptedApiKey) : "",
    baseUrl: data.baseUrl || "",
    expectedMerchantUpi: data.expectedMerchantUpi || "",
    redirectUrl: data.redirectUrl || "",
    webhookUrl: data.webhookUrl || "",
  };
});

const app = express();
app.set("trust proxy", 1); // Required behind Render / reverse proxy for express-rate-limit
app.use(helmet());

const allowedOrigins = (process.env.CORS_ORIGIN || "")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);
app.use(
  cors({
    origin: (origin, cb) => {
      if (!origin || allowedOrigins.includes(origin)) return cb(null, true);
      return cb(new Error("CORS origin not permitted"));
    },
  })
);

const apiLimiter = rateLimit({ windowMs: 60 * 1000, max: 120, standardHeaders: true, legacyHeaders: false });
app.use("/api", apiLimiter);

// ---- Webhook MUST receive raw body BEFORE express.json() ----
app.post("/api/webhooks/famgateway", express.raw({ type: "*/*", limit: "256kb" }), async (req, res) => {
  const sigHeader = req.get("X-FamGateway-Signature") || "";
  const rawBody = req.body;

  if (!(await famgateway.verifyWebhookSignature(rawBody, sigHeader))) {
    await logAudit("WEBHOOK_INVALID_SIGNATURE", null, { sigPresent: Boolean(sigHeader) });
    return res.status(401).json({ error: "Invalid webhook signature" });
  }

  let event;
  try {
    event = JSON.parse(rawBody.toString("utf8"));
  } catch {
    return res.status(400).json({ error: "Invalid JSON webhook payload" });
  }

  const orderId = String(event.order_id || "").trim();
  const utr = String(event.utr || "").trim();
  const eventKey = crypto
    .createHash("sha256")
    .update(`${orderId}|${event.event || ""}|${utr}|${event.timestamp || ""}`)
    .digest("hex");

  if (!orderId) {
    return res.status(400).json({ error: "Missing order_id in webhook" });
  }

  // Duplicate event check
  const eventRef = db.collection("webhook_events").doc(eventKey);
  const existingEvent = await eventRef.get();
  if (existingEvent.exists) {
    return res.status(200).json({ status: "duplicate_ignored" });
  }

  await eventRef.set({
    orderId,
    utr,
    event: String(event.event || ""),
    status: String(event.status || ""),
    receivedAt: FieldValue.serverTimestamp(),
  });

  // Never credit from webhook payload alone — independently call verify-order.php!
  try {
    const verificationResult = await reconcileAndCreditPayment(orderId, { source: "webhook", webhookPayload: event });
    return res.status(200).json({ status: "processed", outcome: verificationResult.status });
  } catch (err) {
    await logAudit("WEBHOOK_RECONCILE_ERROR", null, { orderId, error: err.message });
    return res.status(500).json({ error: "Verification temporarily unavailable; retry scheduled." });
  }
});

// ---- Authenticated Binary File Upload (MUST be mounted BEFORE express.json()) ----
function inferFolderCategory(mimeType, fileName, explicitCategory) {
  const allowed = ["Images", "Videos", "Documents", "Reference_Files"];
  if (allowed.includes(explicitCategory)) return explicitCategory;
  const m = String(mimeType || "").toLowerCase();
  const n = String(fileName || "").toLowerCase();
  if (m.startsWith("image/") || /\.(png|jpe?g|webp|gif|bmp|heic)$/.test(n)) return "Images";
  if (m.startsWith("video/") || /\.(mp4|mov|mkv|webm|avi)$/.test(n)) return "Videos";
  if (m.includes("pdf") || m.includes("word") || m.includes("document") || m.includes("text") || m.includes("sheet") || /\.(pdf|docx?|txt|csv|xlsx?|pptx?)$/.test(n)) {
    return "Documents";
  }
  return "Reference_Files";
}

function sanitizeFileName(raw) {
  let decoded = String(raw || "file");
  try {
    decoded = decodeURIComponent(decoded);
  } catch {
    // Keep original if not URI-encoded
  }
  const clean = decoded.replace(/[\\/\r\n\t<>:"|?*]+/g, "_").trim();
  return (clean || "attachment").slice(0, 160);
}

const CHUNK_BYTES = 600 * 1024; // 600 KB binary -> ~800 KB base64 (< 1 MB Firestore doc limit)
const MAX_FALLBACK_BYTES = 15 * 1024 * 1024; // 15 MB max when Firebase Storage bucket is not enabled

async function saveFirestoreChunkedBlob(fileId, uploaderId, fileName, mimeType, buffer) {
  const totalChunks = Math.max(1, Math.ceil(buffer.length / CHUNK_BYTES));
  const blobDocRef = db.collection("uploaded_file_blobs").doc(fileId);
  await blobDocRef.set({
    fileId,
    uploaderId,
    fileName,
    mimeType,
    sizeBytes: buffer.length,
    chunked: true,
    chunkCount: totalChunks,
    createdAt: FieldValue.serverTimestamp(),
  });

  const BATCH_CONCURRENCY = 4;
  for (let start = 0; start < totalChunks; start += BATCH_CONCURRENCY) {
    const end = Math.min(totalChunks, start + BATCH_CONCURRENCY);
    const ops = [];
    for (let idx = start; idx < end; idx++) {
      const slice = buffer.subarray(idx * CHUNK_BYTES, Math.min(buffer.length, (idx + 1) * CHUNK_BYTES));
      const chunkDocId = String(idx).padStart(4, "0");
      ops.push(
        blobDocRef.collection("chunks").doc(chunkDocId).set({
          chunkIndex: idx,
          dataBase64: slice.toString("base64"),
        })
      );
    }
    await Promise.all(ops);
  }
}

async function readFirestoreBlobBuffer(fileId) {
  const blobRef = db.collection("uploaded_file_blobs").doc(fileId);
  const blobSnap = await blobRef.get();
  if (!blobSnap.exists) return null;
  const data = blobSnap.data() || {};
  if (data.chunked === true) {
    const chunksSnap = await blobRef.collection("chunks").orderBy("chunkIndex", "asc").get();
    if (chunksSnap.empty) return null;
    const buffers = chunksSnap.docs.map((d) => Buffer.from(String(d.data().dataBase64 || ""), "base64"));
    return Buffer.concat(buffers);
  }
  return Buffer.from(String(data.dataBase64 || ""), "base64");
}

app.post("/api/files/upload", requireAuth, express.raw({ type: "*/*", limit: "20mb" }), async (req, res) => {
  try {
    const buffer = Buffer.isBuffer(req.body) ? req.body : Buffer.from(req.body || "");
    if (!buffer || buffer.length === 0) {
      return res.status(400).json({ error: "Empty file payload." });
    }
    if (buffer.length > 20 * 1024 * 1024) {
      return res.status(413).json({ error: "File size must be 20 MB or smaller." });
    }

    const rawName = req.get("X-File-Name") || "attachment";
    const fileName = sanitizeFileName(rawName);
    const mimeType = String(req.get("X-Mime-Type") || "application/octet-stream").trim().slice(0, 120) || "application/octet-stream";
    const scope = String(req.get("X-Upload-Scope") || "PROJECT").trim().toUpperCase();
    const projectId = String(req.get("X-Project-Id") || "").trim();
    const folderCategory = inferFolderCategory(mimeType, fileName, String(req.get("X-Folder-Category") || "").trim());

    if (!["PROJECT", "SAMPLE", "SUBMISSION", "CHAT"].includes(scope)) {
      return res.status(400).json({ error: "Invalid upload scope." });
    }

    let authorizedUids = [req.user.uid];
    if (projectId) {
      if (!isValidId(projectId)) return res.status(400).json({ error: "Invalid projectId." });
      const pSnap = await db.collection("projects").doc(projectId).get();
      if (!pSnap.exists) return res.status(404).json({ error: "Project not found." });
      const project = pSnap.data();
      const isParticipant = project.clientId === req.user.uid || project.selectedWorkerId === req.user.uid;
      if (!isParticipant && scope !== "SAMPLE") {
        return res.status(403).json({ error: "Only project participants can upload files to this project." });
      }
      authorizedUids = Array.from(new Set([project.clientId, project.selectedWorkerId, req.user.uid].filter(Boolean)));
    } else if (scope === "PROJECT" || scope === "SUBMISSION" || scope === "CHAT") {
      return res.status(400).json({ error: "projectId is required for project uploads." });
    }

    const fileId = `file_${crypto.randomBytes(8).toString("hex")}`;
    let storagePath = projectId
      ? `projects/${projectId}/${folderCategory}/${fileId}_${fileName}`
      : `samples/${req.user.uid}/${fileId}_${fileName}`;
    let storageMode = "FIREBASE_STORAGE";

    try {
      const bucket = admin.storage().bucket();
      await bucket.file(storagePath).save(buffer, {
        metadata: {
          contentType: mimeType,
          metadata: { uploaderId: req.user.uid, projectId: projectId || "", scope },
        },
        resumable: false,
      });
    } catch (storageErr) {
      console.warn("Firebase Storage upload unavailable, using chunked Firestore storage:", storageErr.message);
      if (buffer.length <= MAX_FALLBACK_BYTES) {
        storageMode = "FIRESTORE_CHUNKED";
        storagePath = `firestore_blob:${fileId}`;
        await saveFirestoreChunkedBlob(fileId, req.user.uid, fileName, mimeType, buffer);
      } else {
        return res.status(413).json({
          error: "File 15 MB se badi hai. Maximum 15 MB tak ki file upload karein.",
        });
      }
    }

    const origin = `https://${req.get("host")}`;
    const downloadUrl = `${origin}/api/files/${fileId}/download`;

    await db.collection("uploaded_files").doc(fileId).set({
      fileId,
      projectId: projectId || "",
      scope,
      uploaderId: req.user.uid,
      authorizedUids,
      fileName,
      folderCategory,
      mimeType,
      sizeBytes: buffer.length,
      storagePath,
      storageMode,
      downloadUrl,
      createdAt: FieldValue.serverTimestamp(),
    });

    if (scope === "PROJECT" && projectId) {
      await db.collection("project_files").doc(fileId).set({
        projectId,
        uploaderId: req.user.uid,
        authorizedUids,
        fileName,
        folderCategory,
        mimeType,
        sizeBytes: buffer.length,
        storagePath,
        downloadUrl,
        createdAt: FieldValue.serverTimestamp(),
      });
    }

    await logAudit("FILE_UPLOADED", req.user.uid, { fileId, scope, projectId, sizeBytes: buffer.length, storageMode });
    return res.status(201).json({
      fileId,
      fileName,
      folderCategory,
      mimeType,
      sizeBytes: buffer.length,
      storagePath,
      downloadUrl,
    });
  } catch (err) {
    console.error("File upload error:", err.message);
    return res.status(500).json({ error: err.message || "File upload failed." });
  }
});

app.use(express.json({ limit: "1mb" }));

// ---- Helpers ----
function roundPaise(amountInr) {
  return Math.round(Number(amountInr) * 100);
}

function isValidId(value) {
  return typeof value === "string" && /^[a-zA-Z0-9_\-]{1,128}$/.test(value);
}

async function logAudit(action, actorId, metadata = {}) {
  await db.collection("audit_logs").add({
    action,
    actorId: actorId || "SYSTEM",
    metadata,
    createdAt: FieldValue.serverTimestamp(),
  });
}

async function notifyUser(userId, title, body, type, referenceId = "") {
  if (!userId) return;
  await db.collection("users").doc(userId).collection("notifications").add({
    userId,
    title,
    body,
    type,
    referenceId,
    seen: false,
    createdAt: FieldValue.serverTimestamp(),
  });
}

async function getPlatformConfig() {
  const doc = await db.collection("platform_config").doc("app_settings").get();
  if (!doc.exists) {
    return {
      applicationFeePercent: DEFAULT_FEE_PERCENT,
      minFundingPaise: MIN_FUNDING_PAISE,
      minWithdrawalPaise: MIN_WITHDRAWAL_PAISE,
      liveMoneyMovementEnabled: LIVE_MONEY_MOVEMENT,
      merchantUpiDisplay: famgateway.getExpectedMerchantUpi(),
      supportPhone: process.env.PTC_SUPPORT_PHONE || "8707641344",
      supportEmail: process.env.PTC_SUPPORT_EMAIL || "business.gauravstudio@gmail.com",
    };
  }
  return doc.data();
}

function maskDestination(method, raw) {
  const val = String(raw || "").trim();
  if (method === "UPI") {
    const [handle, domain] = val.split("@");
    if (!domain) return "****";
    const vis = handle.slice(0, Math.min(2, handle.length));
    return `${vis}***@${domain}`;
  }
  const digits = val.replace(/\D/g, "");
  return digits.length >= 4 ? `XXXX-${digits.slice(-4)}` : "XXXX";
}

// ---- Auth Middleware ----
async function requireAuth(req, res, next) {
  const authHeader = req.get("Authorization") || "";
  if (!authHeader.startsWith("Bearer ")) {
    return res.status(401).json({ error: "Missing Firebase ID token" });
  }
  try {
    const token = authHeader.slice(7).trim();
    const decoded = await admin.auth().verifyIdToken(token);
    req.user = decoded;
    return next();
  } catch {
    return res.status(401).json({ error: "Invalid or expired Firebase ID token" });
  }
}

async function requireAuthOrQueryToken(req, res, next) {
  const authHeader = req.get("Authorization") || "";
  const queryToken = typeof req.query.token === "string" ? req.query.token.trim() : "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : queryToken;
  if (!token) {
    return res.status(401).json({ error: "Missing Firebase ID token" });
  }
  try {
    req.user = await admin.auth().verifyIdToken(token);
    return next();
  } catch {
    return res.status(401).json({ error: "Invalid or expired Firebase ID token" });
  }
}

async function requireAdmin(req, res, next) {
  try {
    if (!req.user?.uid) return res.status(401).json({ error: "Unauthenticated" });
    const [adminDoc, bootstrapDoc] = await Promise.all([
      db.collection("admins").doc(req.user.uid).get(),
      db.collection("platform_meta").doc("admin_bootstrap").get(),
    ]);
    const ownerUid = bootstrapDoc.exists ? String(bootstrapDoc.data()?.ownerAdminUid || "") : "";
    if (!adminDoc.exists || !ownerUid || ownerUid !== req.user.uid) {
      return res.status(403).json({ error: "Sole Owner Admin authorization required" });
    }
    return next();
  } catch (err) {
    console.error("requireAdmin Firestore error:", err.message);
    return res.status(503).json({ error: "Firestore unavailable: check FIREBASE_SERVICE_ACCOUNT_JSON on Render." });
  }
}

// ---- Root & Health / Readiness (Never crashes with 502) ----
app.get("/", (_req, res) => {
  res.json({
    ok: true,
    service: "point-to-client-backend",
    healthCheck: "/api/health",
  });
});

app.get("/api/health", async (_req, res) => {
  let firestoreOk = false;
  let firestoreError = "";
  let cfg = {
    applicationFeePercent: DEFAULT_FEE_PERCENT,
    liveMoneyMovementEnabled: false,
  };

  if (firebaseCredentialLoaded || process.env.GOOGLE_APPLICATION_CREDENTIALS) {
    try {
      cfg = await getPlatformConfig();
      firestoreOk = true;
    } catch (err) {
      firestoreError = err.message || "Firestore connection failed";
      console.error("Health check Firestore error:", firestoreError);
    }
  } else {
    firestoreError = firebaseInitError || "Firebase credentials not configured on Render.";
  }

  let fgStatus = {
    configured: false,
    source: "none",
    expectedMerchantUpi: famgateway.getExpectedMerchantUpi(),
  };
  try {
    fgStatus = await famgateway.getRuntimeStatus();
  } catch (err) {
    console.error("Health check FamGateway status error:", err.message);
  }

  res.status(200).json({
    ok: true,
    firestoreOk,
    firebaseCredentialLoaded,
    encryptionKeyReady: Boolean(deriveConfigKey()),
    famgatewayConfigured: fgStatus.configured,
    configSource: fgStatus.source,
    liveMoneyMovementEnabled: Boolean(LIVE_MONEY_MOVEMENT && cfg.liveMoneyMovementEnabled),
    applicationFeePercent: cfg.applicationFeePercent,
    merchantUpiExpected: fgStatus.expectedMerchantUpi,
    ...(firestoreError ? { firestoreError } : {}),
  });
});

// ---- Core Authoritative Payment Verification & Atomic Wallet Credit ----
async function reconcileAndCreditPayment(orderId, { source, webhookPayload = null } = {}) {
  const orderRef = db.collection("payment_orders").doc(orderId);
  const orderSnap = await orderRef.get();
  if (!orderSnap.exists) {
    return { status: "NOT_FOUND" };
  }
  const orderData = orderSnap.data();

  if (orderData.credited === true && orderData.status === "SUCCESS") {
    return { status: "ALREADY_CREDITED", order: orderData };
  }

  let verifyPayload;
  try {
    verifyPayload = await famgateway.verifyOrder(orderId);
  } catch (err) {
    await orderRef.update({
      verificationStatus: "UNAVAILABLE",
      status: "VERIFICATION_REQUIRED",
      updatedAt: FieldValue.serverTimestamp(),
    });
    return { status: "VERIFICATION_REQUIRED", error: err.message };
  }

  const verifiedData = verifyPayload.data || verifyPayload;
  const rawStatus = String(verifiedData.status || verifyPayload.status || "").toUpperCase();
  const isPaid = Boolean(verifiedData.is_paid) || rawStatus === "SUCCESS" || rawStatus === "PAID";
  const isExpired = Boolean(verifiedData.is_expired) || rawStatus === "EXPIRED";
  const isFailed = rawStatus === "FAILED" || rawStatus === "REJECTED";

  if (isExpired) {
    await orderRef.update({
      status: "EXPIRED",
      verificationStatus: "EXPIRED",
      updatedAt: FieldValue.serverTimestamp(),
    });
    return { status: "EXPIRED" };
  }
  if (isFailed) {
    await orderRef.update({
      status: "FAILED",
      verificationStatus: "FAILED",
      updatedAt: FieldValue.serverTimestamp(),
    });
    return { status: "FAILED" };
  }
  if (!isPaid) {
    await orderRef.update({
      status: "PENDING",
      verificationStatus: "PENDING",
      updatedAt: FieldValue.serverTimestamp(),
    });
    return { status: "PENDING" };
  }

  const providerUpi = String(verifiedData.upi_id || orderData.upiId || "").trim().toLowerCase();
  const expectedUpi = await famgateway.getExpectedMerchantUpiAsync();
  if (providerUpi && providerUpi !== expectedUpi) {
    await orderRef.update({
      status: "REJECTED",
      verificationStatus: "MERCHANT_UPI_MISMATCH",
      updatedAt: FieldValue.serverTimestamp(),
    });
    await logAudit("PAYMENT_MERCHANT_MISMATCH", orderData.clientId, { orderId, providerUpi });
    return { status: "REJECTED" };
  }

  const verifiedPayablePaise = verifiedData.payable_amount != null
    ? roundPaise(verifiedData.payable_amount)
    : orderData.payableAmountPaise;
  const verifiedAmountPaise = verifiedData.amount != null
    ? roundPaise(verifiedData.amount)
    : orderData.expectedAmountPaise;

  if (verifiedAmountPaise !== orderData.expectedAmountPaise) {
    await orderRef.update({
      status: "AMOUNT_MISMATCH",
      verificationStatus: "AMOUNT_MISMATCH",
      updatedAt: FieldValue.serverTimestamp(),
    });
    await logAudit("PAYMENT_AMOUNT_MISMATCH", orderData.clientId, {
      orderId,
      expected: orderData.expectedAmountPaise,
      verified: verifiedAmountPaise,
    });
    return { status: "AMOUNT_MISMATCH" };
  }

  const utr = String(verifiedData.utr || webhookPayload?.utr || "").trim();
  const providerTxId = String(verifiedData.transaction_id || webhookPayload?.transaction_id || "").trim();
  if (!utr) {
    await orderRef.update({
      status: "VERIFICATION_REQUIRED",
      verificationStatus: "MISSING_UTR",
      updatedAt: FieldValue.serverTimestamp(),
    });
    return { status: "VERIFICATION_REQUIRED" };
  }

  // Atomic transaction: enforce UTR uniqueness + single ledger credit + wallet balance increment
  const utrRef = db.collection("used_utrs").doc(utr.replace(/[^a-zA-Z0-9_\-]/g, "_"));
  const walletRef = db.collection("wallets").doc(orderData.clientId);
  const ledgerRef = db.collection("ledger_entries").doc(`funding_${orderId}`);

  const txResult = await db.runTransaction(async (tx) => {
    const freshOrder = await tx.get(orderRef);
    if (freshOrder.data().credited === true) {
      return { status: "ALREADY_CREDITED" };
    }
    const utrSnap = await tx.get(utrRef);
    if (utrSnap.exists && utrSnap.data().orderId !== orderId) {
      tx.update(orderRef, {
        status: "REJECTED",
        verificationStatus: "DUPLICATE_UTR",
        utr,
        updatedAt: FieldValue.serverTimestamp(),
      });
      return { status: "DUPLICATE_UTR" };
    }

    const walletSnap = await tx.get(walletRef);
    const currentWallet = walletSnap.exists
      ? walletSnap.data()
      : {
          userId: orderData.clientId,
          role: "CLIENT",
          availablePaise: 0,
          reservedPaise: 0,
          pendingEarningsPaise: 0,
          totalFundedPaise: 0,
          totalSpentPaise: 0,
          totalRefundedPaise: 0,
          totalEarnedPaise: 0,
          totalWithdrawnPaise: 0,
          totalFeesPaise: 0,
          currency: "INR",
        };

    const creditPaise = orderData.expectedAmountPaise;
    tx.set(utrRef, { orderId, clientId: orderData.clientId, utr, createdAt: FieldValue.serverTimestamp() });
    tx.update(orderRef, {
      status: "SUCCESS",
      credited: true,
      utr,
      providerTxId,
      payableAmountPaise: verifiedPayablePaise,
      webhookStatus: source === "webhook" ? "VERIFIED" : orderData.webhookStatus || "NONE",
      verificationStatus: "VERIFIED",
      updatedAt: FieldValue.serverTimestamp(),
    });
    tx.set(
      walletRef,
      {
        ...currentWallet,
        availablePaise: (currentWallet.availablePaise || 0) + creditPaise,
        totalFundedPaise: (currentWallet.totalFundedPaise || 0) + creditPaise,
        updatedAt: FieldValue.serverTimestamp(),
      },
      { merge: true }
    );
    tx.set(ledgerRef, {
      userId: orderData.clientId,
      entryType: "FUNDING",
      direction: "CREDIT",
      grossPaise: creditPaise,
      feePaise: 0,
      netPaise: creditPaise,
      currency: "INR",
      orderId,
      referenceId: utr,
      description: `UPI Wallet Funding verified (${orderId}, UTR ${utr})`,
      createdAt: FieldValue.serverTimestamp(),
    });
    return { status: "SUCCESS", creditedPaise: creditPaise };
  });

  if (txResult.status === "SUCCESS") {
    await notifyUser(
      orderData.clientId,
      "Payment Verified",
      `₹${(txResult.creditedPaise / 100).toFixed(2)} credited to your available wallet balance.`,
      "PAYMENT_VERIFIED",
      orderId
    );
    await logAudit("WALLET_FUNDING_CREDITED", orderData.clientId, { orderId, utr, amountPaise: txResult.creditedPaise, source });
  }
  return txResult;
}

// ---- Client Wallet Funding Routes ----
app.post("/api/wallet/funding-orders", requireAuth, async (req, res) => {
  const uid = req.user.uid;
  const amountPaise = Math.round(Number(req.body.amountPaise || 0));
  if (!Number.isFinite(amountPaise) || amountPaise < MIN_FUNDING_PAISE || amountPaise > 50000000) {
    return res.status(400).json({ error: `Funding amount must be between ₹${MIN_FUNDING_PAISE / 100} and ₹5,00,000.` });
  }
  if (!LIVE_MONEY_MOVEMENT) {
    return res.status(503).json({
      error: "Live money movement is currently disabled pending authorization, adult oversight, and live FamGateway verification.",
      code: "LIVE_PAYMENTS_DISABLED",
    });
  }
  if (!(await famgateway.isConfiguredAsync())) {
    return res.status(503).json({
      error: "FamGateway merchant API credentials are not configured by the administrator.",
      code: "PAYMENT_CONFIG_MISSING",
    });
  }

  const userSnap = await db.collection("users").doc(uid).get();
  if (!userSnap.exists || userSnap.data().role !== "CLIENT") {
    return res.status(403).json({ error: "Only Client accounts can fund a wallet." });
  }
  const user = userSnap.data();
  const internalTxId = `ptc_${crypto.randomBytes(8).toString("hex")}`;

  try {
    const order = await famgateway.createOrder({
      amountInr: amountPaise / 100,
      customerName: user.fullName,
      customerEmail: user.email,
      customerPhone: user.phoneNumber || "",
    });

    const docData = {
      internalTxId,
      orderId: order.orderId,
      clientId: uid,
      expectedAmountPaise: amountPaise,
      payableAmountPaise: roundPaise(order.payableAmount),
      upiId: order.upiId,
      qrUrl: order.qrUrl,
      checkoutUrl: order.checkoutUrl,
      upiIntent: order.upiIntent,
      status: "CREATED",
      providerTxId: "",
      utr: "",
      webhookStatus: "PENDING",
      verificationStatus: "PENDING",
      createdAtIst: order.createdAtIst,
      expiresAtIst: order.expiresAtIst,
      credited: false,
      createdAt: FieldValue.serverTimestamp(),
      updatedAt: FieldValue.serverTimestamp(),
    };
    await db.collection("payment_orders").doc(order.orderId).set(docData);
    await logAudit("PAYMENT_ORDER_CREATED", uid, { orderId: order.orderId, amountPaise });
    return res.status(201).json(docData);
  } catch (err) {
    await logAudit("PAYMENT_ORDER_ERROR", uid, { code: err.code, error: err.message });
    const statusCode = err.code === "MERCHANT_UPI_MISMATCH" || err.code === "PAYMENT_CONFIG_MISSING" ? 503 : 502;
    return res.status(statusCode).json({ error: err.message, code: err.code || "ORDER_FAILED" });
  }
});

app.get("/api/wallet/funding-orders/:orderId/status", requireAuth, async (req, res) => {
  const { orderId } = req.params;
  if (!isValidId(orderId)) return res.status(400).json({ error: "Invalid orderId" });
  const orderSnap = await db.collection("payment_orders").doc(orderId).get();
  if (!orderSnap.exists || orderSnap.data().clientId !== req.user.uid) {
    return res.status(404).json({ error: "Order not found" });
  }
  try {
    const status = await famgateway.getCheckoutStatus(orderId);
    return res.json({ orderId, preliminaryStatus: status, note: "Preliminary polling only; wallet credits require verify-order.php." });
  } catch (err) {
    return res.status(502).json({ error: err.message });
  }
});

app.post("/api/wallet/funding-orders/:orderId/verify", requireAuth, async (req, res) => {
  const { orderId } = req.params;
  if (!isValidId(orderId)) return res.status(400).json({ error: "Invalid orderId" });
  const orderSnap = await db.collection("payment_orders").doc(orderId).get();
  if (!orderSnap.exists || orderSnap.data().clientId !== req.user.uid) {
    return res.status(404).json({ error: "Order not found" });
  }
  const result = await reconcileAndCreditPayment(orderId, { source: "client_verify_request" });
  return res.json(result);
});

// ---- Project Publishing (NO Escrow Hold — Direct Pay on Work Approval) ----
app.post("/api/projects/:projectId/publish", requireAuth, async (req, res) => {
  const { projectId } = req.params;
  if (!isValidId(projectId)) return res.status(400).json({ error: "Invalid projectId" });

  const projectRef = db.collection("projects").doc(projectId);

  try {
    const outcome = await db.runTransaction(async (tx) => {
      const pSnap = await tx.get(projectRef);
      if (!pSnap.exists) throw Object.assign(new Error("Project not found"), { status: 404 });
      const project = pSnap.data();
      if (project.clientId !== req.user.uid) throw Object.assign(new Error("Forbidden"), { status: 403 });
      if (project.status !== "DRAFT") throw Object.assign(new Error("Only draft projects can be published"), { status: 409 });

      tx.update(projectRef, {
        status: "PUBLISHED",
        reservedPaise: 0,
        updatedAt: FieldValue.serverTimestamp(),
      });
      return { projectId, reservedPaise: 0 };
    });

    await logAudit("PROJECT_PUBLISHED_NO_ESCROW", req.user.uid, outcome);
    return res.json({ status: "PUBLISHED", ...outcome });
  } catch (err) {
    return res.status(err.status || 500).json({ error: err.message, code: err.code });
  }
});

// ---- Worker Selection & Server-Side Agreement Generation ----
app.post("/api/projects/:projectId/select-worker", requireAuth, async (req, res) => {
  const { projectId } = req.params;
  const applicationId = String(req.body.applicationId || "").trim();
  const revisionConditions = String(req.body.revisionConditions || "Up to 2 reasonable revisions included.").trim().slice(0, 500);
  if (!isValidId(projectId) || !isValidId(applicationId)) {
    return res.status(400).json({ error: "Invalid projectId or applicationId" });
  }

  const projectRef = db.collection("projects").doc(projectId);
  const appRef = db.collection("applications").doc(applicationId);
  const agreementRef = db.collection("agreements").doc(projectId);
  const convRef = db.collection("conversations").doc(projectId);

  try {
    const appsSnap = await db.collection("applications").where("projectId", "==", projectId).get();
    const result = await db.runTransaction(async (tx) => {
      const pSnap = await tx.get(projectRef);
      const aSnap = await tx.get(appRef);
      if (!pSnap.exists || !aSnap.exists) throw Object.assign(new Error("Project or application not found"), { status: 404 });
      const project = pSnap.data();
      const application = aSnap.data();
      if (project.clientId !== req.user.uid) throw Object.assign(new Error("Forbidden"), { status: 403 });
      if (!["PUBLISHED", "APPLICATIONS_RECEIVED"].includes(project.status)) {
        throw Object.assign(new Error("Project is no longer accepting worker selection"), { status: 409 });
      }
      if (application.projectId !== projectId || application.status !== "PENDING") {
        throw Object.assign(new Error("Invalid or non-pending application"), { status: 409 });
      }

      tx.update(appRef, { status: "ACCEPTED", updatedAt: FieldValue.serverTimestamp() });
      for (const otherDoc of appsSnap.docs) {
        if (otherDoc.id !== applicationId && otherDoc.data().status === "PENDING") {
          tx.update(otherDoc.ref, { status: "REJECTED", updatedAt: FieldValue.serverTimestamp() });
        }
      }

      tx.update(projectRef, {
        selectedWorkerId: application.workerId,
        selectedWorkerName: application.workerName,
        status: "IN_PROGRESS",
        updatedAt: FieldValue.serverTimestamp(),
      });

      const agreement = {
        projectId,
        clientId: project.clientId,
        workerId: application.workerId,
        agreedPricePaise: Number(application.proposedPricePaise || project.budgetPaise || project.reservedPaise || 0),
        scope: project.description,
        deadline: project.deadline,
        revisionConditions,
        status: "ACTIVE",
        createdAt: FieldValue.serverTimestamp(),
        updatedAt: FieldValue.serverTimestamp(),
      };
      tx.set(agreementRef, agreement);
      tx.set(convRef, {
        projectId,
        projectTitle: project.title,
        participantUids: [project.clientId, application.workerId],
        lastMessageText: "Agreement created — project started.",
        lastSenderId: req.user.uid,
        updatedAt: FieldValue.serverTimestamp(),
      });

      return { workerId: application.workerId, projectTitle: project.title };
    });

    // Grant newly selected worker download access to any files Client uploaded earlier
    try {
      const [pfSnap, ufSnap] = await Promise.all([
        db.collection("project_files").where("projectId", "==", projectId).get(),
        db.collection("uploaded_files").where("projectId", "==", projectId).get(),
      ]);
      const batch = db.batch();
      pfSnap.docs.forEach((d) => batch.update(d.ref, { authorizedUids: FieldValue.arrayUnion(result.workerId) }));
      ufSnap.docs.forEach((d) => batch.update(d.ref, { authorizedUids: FieldValue.arrayUnion(result.workerId) }));
      if (!pfSnap.empty || !ufSnap.empty) await batch.commit();
    } catch (syncErr) {
      console.warn("Failed syncing project file permissions for worker:", syncErr.message);
    }

    await notifyUser(result.workerId, "Application Accepted", `You were selected for "${result.projectTitle}".`, "APPLICATION_ACCEPTED", projectId);
    await logAudit("WORKER_SELECTED_AGREEMENT_CREATED", req.user.uid, { projectId, applicationId, workerId: result.workerId });
    return res.json({ status: "IN_PROGRESS", agreementId: projectId });
  } catch (err) {
    return res.status(err.status || 500).json({ error: err.message });
  }
});

// ---- Work Approval & Direct Wallet Transfer (Client -> Worker Available Balance, NO Escrow) ----
app.post("/api/projects/:projectId/confirm-completion", requireAuth, async (req, res) => {
  const { projectId } = req.params;
  const step = String(req.body.step || "").toUpperCase(); // CLIENT_ACCEPT (approves & pays worker directly), WORKER_CONFIRM, FINAL_CONFIRM
  if (!isValidId(projectId)) return res.status(400).json({ error: "Invalid projectId" });

  const projectRef = db.collection("projects").doc(projectId);
  const agreementRef = db.collection("agreements").doc(projectId);

  try {
    const outcome = await db.runTransaction(async (tx) => {
      const pSnap = await tx.get(projectRef);
      if (!pSnap.exists) throw Object.assign(new Error("Project not found"), { status: 404 });
      const project = pSnap.data();
      if (project.hasOpenDispute) {
        throw Object.assign(new Error("Cannot pay while an unresolved dispute is active."), { status: 409 });
      }
      const isClient = project.clientId === req.user.uid;
      const isWorker = project.selectedWorkerId === req.user.uid;
      if (!isClient && !isWorker) throw Object.assign(new Error("Forbidden"), { status: 403 });
      if (project.status === "COMPLETED") return { status: "ALREADY_COMPLETED" };

      const updates = { updatedAt: FieldValue.serverTimestamp() };
      if (step === "WORKER_CONFIRM" && isWorker) {
        updates.workerConfirmedCompletion = true;
        updates.status = "DELIVERED";
        tx.update(projectRef, updates);
        return { status: "CONFIRMATION_RECORDED", step, clientId: project.clientId, title: project.title };
      }

      if ((step === "CLIENT_ACCEPT" || step === "FINAL_CONFIRM") && isClient) {
        if (!project.selectedWorkerId) {
          throw Object.assign(new Error("No worker is assigned to this project."), { status: 409 });
        }
        const aSnap = await tx.get(agreementRef);
        const agreementData = aSnap.exists ? aSnap.data() : null;
        const payPaise = Number(agreementData?.agreedPricePaise || project.reservedPaise || project.budgetPaise || 0);
        if (payPaise <= 0) {
          throw Object.assign(new Error("Invalid payout amount for this project."), { status: 400 });
        }

        const clientWalletRef = db.collection("wallets").doc(project.clientId);
        const workerWalletRef = db.collection("wallets").doc(project.selectedWorkerId);
        const cwSnap = await tx.get(clientWalletRef);
        const wwSnap = await tx.get(workerWalletRef);
        const cw = cwSnap.data() || {};
        const ww = wwSnap.data() || {
          userId: project.selectedWorkerId,
          role: "WORKER",
          availablePaise: 0,
          reservedPaise: 0,
          pendingEarningsPaise: 0,
          totalFundedPaise: 0,
          totalSpentPaise: 0,
          totalRefundedPaise: 0,
          totalEarnedPaise: 0,
          totalWithdrawnPaise: 0,
          totalFeesPaise: 0,
          currency: "INR",
        };

        // Support legacy reserved projects cleanly; otherwise debit straight from availablePaise
        const legacyReserved = Math.min(Number(project.reservedPaise || 0), Number(cw.reservedPaise || 0));
        const fromReserved = Math.min(payPaise, legacyReserved);
        const fromAvailable = payPaise - fromReserved;
        const clientAvailable = Number(cw.availablePaise || 0);

        if (clientAvailable < fromAvailable) {
          throw Object.assign(
            new Error(`Insufficient wallet balance to approve & pay. Needed ₹${(fromAvailable / 100).toFixed(2)}, available ₹${(clientAvailable / 100).toFixed(2)}.`),
            { status: 402, code: "INSUFFICIENT_FUNDS" }
          );
        }

        tx.set(
          clientWalletRef,
          {
            ...cw,
            userId: project.clientId,
            role: cw.role || "CLIENT",
            availablePaise: clientAvailable - fromAvailable,
            reservedPaise: Math.max(0, Number(cw.reservedPaise || 0) - fromReserved),
            totalSpentPaise: Number(cw.totalSpentPaise || 0) + payPaise,
            currency: "INR",
            updatedAt: FieldValue.serverTimestamp(),
          },
          { merge: true }
        );
        tx.set(
          workerWalletRef,
          {
            ...ww,
            userId: project.selectedWorkerId,
            role: ww.role || "WORKER",
            availablePaise: Number(ww.availablePaise || 0) + payPaise,
            totalEarnedPaise: Number(ww.totalEarnedPaise || 0) + payPaise,
            currency: "INR",
            updatedAt: FieldValue.serverTimestamp(),
          },
          { merge: true }
        );
        tx.set(db.collection("ledger_entries").doc(`pay_out_${projectId}`), {
          userId: project.clientId,
          entryType: "PROJECT_PAYMENT",
          direction: "DEBIT",
          grossPaise: payPaise,
          feePaise: 0,
          netPaise: payPaise,
          currency: "INR",
          projectId,
          description: `Paid worker directly on approval: ${project.title}`,
          createdAt: FieldValue.serverTimestamp(),
        });
        tx.set(db.collection("ledger_entries").doc(`earn_${projectId}`), {
          userId: project.selectedWorkerId,
          entryType: "WORKER_EARNING",
          direction: "CREDIT",
          grossPaise: payPaise,
          feePaise: 0,
          netPaise: payPaise,
          currency: "INR",
          projectId,
          description: `Direct payment received on work approval: ${project.title}`,
          createdAt: FieldValue.serverTimestamp(),
        });
        if (aSnap.exists) {
          tx.update(agreementRef, {
            status: "MUTUALLY_CONFIRMED",
            clientConfirmedAt: FieldValue.serverTimestamp(),
            workerConfirmedAt: FieldValue.serverTimestamp(),
            updatedAt: FieldValue.serverTimestamp(),
          });
        }
        updates.clientAcceptedWork = true;
        updates.clientFinalConfirmed = true;
        updates.workerConfirmedCompletion = true;
        updates.workerFinalConfirmed = true;
        updates.status = "COMPLETED";
        updates.reservedPaise = 0;
        tx.update(projectRef, updates);
        return {
          status: "COMPLETED",
          paidPaise: payPaise,
          workerId: project.selectedWorkerId,
          clientId: project.clientId,
          title: project.title,
        };
      }

      if (step === "FINAL_CONFIRM" && isWorker) {
        updates.workerFinalConfirmed = true;
        tx.update(projectRef, updates);
        return { status: "CONFIRMATION_RECORDED", step };
      }

      throw Object.assign(new Error("Invalid confirmation step for your role"), { status: 400 });
    });

    if (outcome.status === "COMPLETED") {
      const amtInr = ((outcome.paidPaise || 0) / 100).toFixed(2);
      await notifyUser(outcome.workerId, "Payment Received", `₹${amtInr} added directly to your wallet for "${outcome.title}".`, "PAYMENT_RECEIVED", projectId);
      await notifyUser(outcome.clientId, "Work Approved & Paid", `₹${amtInr} transferred to worker for "${outcome.title}".`, "PROJECT_COMPLETED", projectId);
    } else if (outcome.status === "CONFIRMATION_RECORDED" && step === "WORKER_CONFIRM") {
      await notifyUser(outcome.clientId, "Work Ready for Approval", `Worker marked "${outcome.title}" completed. Review & approve to pay.`, "PROJECT_UPDATE", projectId);
    }
    await logAudit("PROJECT_COMPLETION_STEP", req.user.uid, { projectId, step, outcome: outcome.status });
    return res.json(outcome);
  } catch (err) {
    return res.status(err.status || 500).json({ error: err.message });
  }
});

// ---- Manual Worker Withdrawal Request (5% Platform Application Fee) ----
app.post("/api/withdrawals", requireAuth, async (req, res) => {
  const uid = req.user.uid;
  const { accountHolderName, payoutMethod, destination, grossPaise, confirmedByWorker } = req.body;
  const gross = Math.round(Number(grossPaise || 0));

  const normalizedMethod = payoutMethod === "BANK_TRANSFER" ? "BANK" : payoutMethod;
  if (!confirmedByWorker) return res.status(400).json({ error: "Confirmation checkbox is required." });
  if (!["UPI", "BANK"].includes(normalizedMethod)) return res.status(400).json({ error: "Invalid payoutMethod" });
  if (!accountHolderName || String(accountHolderName).trim().length < 2) {
    return res.status(400).json({ error: "Account holder name is required." });
  }
  if (!destination || String(destination).trim().length < 4) {
    return res.status(400).json({ error: "Valid UPI ID or bank account reference is required." });
  }

  const cfg = await getPlatformConfig();
  if (gross < (cfg.minWithdrawalPaise || MIN_WITHDRAWAL_PAISE)) {
    return res.status(400).json({ error: `Minimum withdrawal is ₹${(cfg.minWithdrawalPaise || MIN_WITHDRAWAL_PAISE) / 100}.` });
  }

  const feePercent = Number(cfg.applicationFeePercent ?? DEFAULT_FEE_PERCENT);
  const feePaise = Math.round((gross * feePercent) / 100);
  const netPaise = gross - feePaise;

  const walletRef = db.collection("wallets").doc(uid);
  const withdrawalRef = db.collection("withdrawals").doc();
  const payoutSecretRef = db.collection("withdrawal_payout_details").doc(withdrawalRef.id);

  try {
    await db.runTransaction(async (tx) => {
      const wSnap = await tx.get(walletRef);
      const avail = wSnap.exists ? Number(wSnap.data().availablePaise || 0) : 0;
      if (avail < gross) {
        throw Object.assign(new Error("Insufficient available earnings for withdrawal."), { status: 402 });
      }
      tx.set(walletRef, {
        userId: uid,
        availablePaise: avail - gross,
        totalFeesPaise: Number(wSnap.data().totalFeesPaise || 0) + feePaise,
        currency: "INR",
        updatedAt: FieldValue.serverTimestamp(),
      }, { merge: true });
      // Non-sensitive display record readable by Worker
      tx.set(withdrawalRef, {
        workerId: uid,
        accountHolderName: String(accountHolderName).trim().slice(0, 80),
        payoutMethod: normalizedMethod,
        maskedDestination: maskDestination(normalizedMethod, destination),
        grossPaise: gross,
        feePercentSnapshot: feePercent,
        feePaise,
        netPaise,
        status: "REQUESTED",
        confirmedByWorker: true,
        createdAt: FieldValue.serverTimestamp(),
        updatedAt: FieldValue.serverTimestamp(),
      });
      // Keep raw payout destination strictly isolated for admin-only processing
      tx.set(payoutSecretRef, {
        withdrawalId: withdrawalRef.id,
        workerId: uid,
        payoutMethod: normalizedMethod,
        destination: String(destination).trim().slice(0, 180),
        createdAt: FieldValue.serverTimestamp(),
      });
      tx.set(db.collection("ledger_entries").doc(`wreq_${withdrawalRef.id}`), {
        userId: uid,
        entryType: "WITHDRAWAL_REQUEST",
        direction: "DEBIT",
        grossPaise: gross,
        feePaise,
        netPaise,
        currency: "INR",
        withdrawalId: withdrawalRef.id,
        description: `Manual withdrawal requested (${feePercent}% platform fee: ₹${(feePaise / 100).toFixed(2)})`,
        createdAt: FieldValue.serverTimestamp(),
      });
    });

    await notifyUser(uid, "Withdrawal Requested", `₹${(gross / 100).toFixed(2)} requested. Net payable: ₹${(netPaise / 100).toFixed(2)} after ${feePercent}% platform fee.`, "WITHDRAWAL_UPDATE", withdrawalRef.id);
    await logAudit("WITHDRAWAL_REQUESTED", uid, { withdrawalId: withdrawalRef.id, gross, feePercent, feePaise, netPaise });
    return res.status(201).json({
      withdrawalId: withdrawalRef.id,
      grossPaise: gross,
      feePercentSnapshot: feePercent,
      feePaise,
      netPaise,
      status: "REQUESTED",
    });
  } catch (err) {
    return res.status(err.status || 500).json({ error: err.message });
  }
});

// ---- Authenticated Single File Download ----
app.get("/api/files/:fileId/download", requireAuthOrQueryToken, async (req, res) => {
  const { fileId } = req.params;
  if (!isValidId(fileId)) return res.status(400).json({ error: "Invalid fileId" });

  let snap = await db.collection("uploaded_files").doc(fileId).get();
  if (!snap.exists) {
    snap = await db.collection("project_files").doc(fileId).get();
  }
  if (!snap.exists) return res.status(404).json({ error: "File not found." });

  const meta = snap.data();
  const uid = req.user.uid;
  let allowed = meta.uploaderId === uid ||
    meta.scope === "SAMPLE" ||
    (Array.isArray(meta.authorizedUids) && meta.authorizedUids.includes(uid));

  if (!allowed && meta.projectId) {
    const pSnap = await db.collection("projects").doc(meta.projectId).get();
    if (pSnap.exists) {
      const p = pSnap.data();
      if (p.clientId === uid || p.selectedWorkerId === uid) allowed = true;
    }
  }
  if (!allowed) {
    const [adminDoc, bootstrapDoc] = await Promise.all([
      db.collection("admins").doc(uid).get(),
      db.collection("platform_meta").doc("admin_bootstrap").get(),
    ]);
    if (adminDoc.exists && bootstrapDoc.exists && bootstrapDoc.data()?.ownerAdminUid === uid) {
      allowed = true;
    }
  }
  if (!allowed) return res.status(403).json({ error: "Not authorized to download this file." });

  const safeName = sanitizeFileName(meta.fileName || "download");
  res.setHeader("Content-Type", meta.mimeType || "application/octet-stream");
  res.setHeader("Content-Disposition", `attachment; filename="${safeName}"`);

  if (
    String(meta.storagePath || "").startsWith("firestore_blob:") ||
    meta.storageMode === "FIRESTORE_FALLBACK" ||
    meta.storageMode === "FIRESTORE_CHUNKED"
  ) {
    const buf = await readFirestoreBlobBuffer(fileId);
    if (!buf) return res.status(404).json({ error: "File content not found." });
    return res.send(buf);
  }

  try {
    const fileRef = admin.storage().bucket().file(meta.storagePath);
    const [exists] = await fileRef.exists();
    if (!exists) return res.status(404).json({ error: "Stored file object not found." });
    return fileRef.createReadStream()
      .on("error", (err) => {
        console.error("Download stream error:", err.message);
        if (!res.headersSent) res.status(500).json({ error: "Failed streaming file." });
      })
      .pipe(res);
  } catch (err) {
    return res.status(500).json({ error: err.message || "Download failed." });
  }
});

// ---- Authorized Project ZIP Download ----
app.get("/api/projects/:projectId/files/zip", requireAuthOrQueryToken, async (req, res) => {
  const { projectId } = req.params;
  if (!isValidId(projectId)) return res.status(400).json({ error: "Invalid projectId" });

  const projectSnap = await db.collection("projects").doc(projectId).get();
  if (!projectSnap.exists) return res.status(404).json({ error: "Project not found" });
  const project = projectSnap.data();
  let isAllowed = project.clientId === req.user.uid || project.selectedWorkerId === req.user.uid;
  if (!isAllowed) {
    const [adminDoc, bootstrapDoc] = await Promise.all([
      db.collection("admins").doc(req.user.uid).get(),
      db.collection("platform_meta").doc("admin_bootstrap").get(),
    ]);
    if (adminDoc.exists && bootstrapDoc.exists && bootstrapDoc.data()?.ownerAdminUid === req.user.uid) {
      isAllowed = true;
    }
  }
  if (!isAllowed) return res.status(403).json({ error: "Not authorized to download project files." });

  const filesSnap = await db.collection("project_files")
    .where("projectId", "==", projectId)
    .get();

  const safeProjectName = project.title.replace(/[^a-zA-Z0-9_\- ]/g, "").trim().replace(/\s+/g, "_") || "Project";
  res.setHeader("Content-Type", "application/zip");
  res.setHeader("Content-Disposition", `attachment; filename="${safeProjectName}.zip"`);

  const archive = archiver("zip", { zlib: { level: 6 } });
  archive.pipe(res);

  for (const doc of filesSnap.docs) {
    const f = doc.data();
    const category = ["Images", "Videos", "Documents", "Reference_Files"].includes(f.folderCategory)
      ? f.folderCategory
      : "Reference_Files";
    const safeFile = String(f.fileName || "file").replace(/[\\/]/g, "_");
    const entryPath = `Point To Client/${safeProjectName}/${category}/${safeFile}`;
    try {
      if (String(f.storagePath || "").startsWith("firestore_blob:")) {
        const blobId = String(f.storagePath).replace("firestore_blob:", "");
        const buf = await readFirestoreBlobBuffer(blobId);
        if (buf) {
          archive.append(buf, { name: entryPath });
        }
      } else {
        const fileRef = admin.storage().bucket().file(f.storagePath);
        const [exists] = await fileRef.exists();
        if (exists) {
          archive.append(fileRef.createReadStream(), { name: entryPath });
        }
      }
    } catch {
      // Skip missing storage objects safely
    }
  }
  await archive.finalize();
});

// ---- Separately Authenticated Admin API (For future standalone Admin App) ----
app.get("/api/admin/withdrawals", requireAuth, requireAdmin, async (_req, res) => {
  const snap = await db.collection("withdrawals").orderBy("createdAt", "desc").limit(100).get();
  return res.json({ withdrawals: snap.docs.map((d) => ({ id: d.id, ...d.data() })) });
});

app.patch("/api/admin/withdrawals/:withdrawalId", requireAuth, requireAdmin, async (req, res) => {
  const { withdrawalId } = req.params;
  if (!isValidId(withdrawalId)) return res.status(400).json({ error: "Invalid withdrawalId" });
  const { status, adminNote, bankReferenceUtr } = req.body || {};
  const allowed = ["REQUESTED", "UNDER_REVIEW", "APPROVED", "PROCESSING", "PAID", "REJECTED"];
  if (!allowed.includes(status)) return res.status(400).json({ error: "Invalid withdrawal status" });
  const cleanUtr = String(bankReferenceUtr || "").trim().slice(0, 64);
  if (status === "PAID" && cleanUtr.length < 6) {
    return res.status(400).json({ error: "A real bank/UPI payment reference UTR (min 6 chars) is required before marking Paid." });
  }

  const ref = db.collection("withdrawals").doc(withdrawalId);
  try {
    const result = await db.runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      if (!snap.exists) throw Object.assign(new Error("Withdrawal not found"), { status: 404 });
      const w = snap.data();
      const prevStatus = String(w.status || "REQUESTED");
      const nextUtr = cleanUtr || String(w.bankReferenceUtr || "");

      if (prevStatus === "REJECTED" && status !== "REJECTED") {
        throw Object.assign(new Error("Rejected withdrawal was already refunded to worker wallet."), { status: 409 });
      }
      if (prevStatus === "PAID" && status !== "PAID") {
        throw Object.assign(new Error("Already Paid withdrawal cannot be moved back to non-Paid status."), { status: 409 });
      }

      const walletRef = db.collection("wallets").doc(w.workerId);
      const walletSnap = await tx.get(walletRef);
      const wallet = walletSnap.exists
        ? walletSnap.data()
        : {
            userId: w.workerId,
            role: "WORKER",
            availablePaise: 0,
            reservedPaise: 0,
            pendingEarningsPaise: 0,
            totalFundedPaise: 0,
            totalSpentPaise: 0,
            totalRefundedPaise: 0,
            totalEarnedPaise: 0,
            totalWithdrawnPaise: 0,
            totalFeesPaise: 0,
            currency: "INR",
          };

      tx.update(ref, {
        status,
        adminNote: String(adminNote || w.adminNote || "").slice(0, 500),
        bankReferenceUtr: nextUtr,
        updatedAt: FieldValue.serverTimestamp(),
      });

      if (status === "PAID") {
        if (prevStatus !== "PAID") {
          tx.set(
            walletRef,
            {
              ...wallet,
              userId: w.workerId,
              totalWithdrawnPaise: Number(wallet.totalWithdrawnPaise || 0) + Number(w.netPaise || 0),
              currency: "INR",
              updatedAt: FieldValue.serverTimestamp(),
            },
            { merge: true }
          );
        }
        tx.set(
          db.collection("ledger_entries").doc(`wpay_${withdrawalId}`),
          {
            userId: w.workerId,
            entryType: "WITHDRAWAL_PAYMENT",
            direction: "DEBIT",
            grossPaise: Number(w.grossPaise || 0),
            feePaise: Number(w.feePaise || 0),
            netPaise: Number(w.netPaise || 0),
            currency: "INR",
            withdrawalId,
            referenceId: nextUtr,
            description: `Manual payout confirmed (UTR: ${nextUtr})`,
            createdAt: FieldValue.serverTimestamp(),
          },
          { merge: true }
        );
      } else if (status === "REJECTED" && prevStatus !== "REJECTED") {
        tx.set(
          walletRef,
          {
            ...wallet,
            userId: w.workerId,
            availablePaise: Number(wallet.availablePaise || 0) + Number(w.grossPaise || 0),
            currency: "INR",
            updatedAt: FieldValue.serverTimestamp(),
          },
          { merge: true }
        );
        tx.set(
          db.collection("ledger_entries").doc(`wrej_${withdrawalId}`),
          {
            userId: w.workerId,
            entryType: "WITHDRAWAL_REFUND",
            direction: "CREDIT",
            grossPaise: Number(w.grossPaise || 0),
            feePaise: 0,
            netPaise: Number(w.grossPaise || 0),
            currency: "INR",
            withdrawalId,
            description: `Withdrawal rejected — refunded ₹${(Number(w.grossPaise || 0) / 100).toFixed(2)} to wallet`,
            createdAt: FieldValue.serverTimestamp(),
          },
          { merge: true }
        );
      }

      return { workerId: w.workerId, netPaise: Number(w.netPaise || 0), nextUtr };
    });

    await notifyUser(
      result.workerId,
      "Withdrawal Update",
      status === "PAID"
        ? `₹${(result.netPaise / 100).toFixed(2)} paid! UTR: ${result.nextUtr}`
        : `Your withdrawal status is now ${status}.`,
      "WITHDRAWAL_UPDATE",
      withdrawalId
    );
    await logAudit("ADMIN_WITHDRAWAL_UPDATED", req.user.uid, { withdrawalId, status, utrSet: Boolean(result.nextUtr) });
    return res.json({ ok: true, status, bankReferenceUtr: result.nextUtr });
  } catch (err) {
    return res.status(err.status || 500).json({ error: err.message || "Failed updating withdrawal." });
  }
});

app.post("/api/admin/workers/:workerId/release-earnings", requireAuth, requireAdmin, async (req, res) => {
  const { workerId } = req.params;
  const amountPaise = Math.round(Number(req.body.amountPaise || 0));
  if (!isValidId(workerId) || amountPaise <= 0) return res.status(400).json({ error: "Invalid request" });

  const walletRef = db.collection("wallets").doc(workerId);
  await db.runTransaction(async (tx) => {
    const snap = await tx.get(walletRef);
    const pending = Number(snap.data()?.pendingEarningsPaise || 0);
    if (pending < amountPaise) throw Object.assign(new Error("Insufficient pending earnings"), { status: 400 });
    tx.update(walletRef, {
      pendingEarningsPaise: pending - amountPaise,
      availablePaise: Number(snap.data()?.availablePaise || 0) + amountPaise,
      updatedAt: FieldValue.serverTimestamp(),
    });
    tx.set(db.collection("ledger_entries").doc(), {
      userId: workerId,
      entryType: "EARNINGS_RELEASE",
      direction: "RELEASE",
      grossPaise: amountPaise,
      feePaise: 0,
      netPaise: amountPaise,
      currency: "INR",
      description: "Eligible earnings released for withdrawal",
      createdAt: FieldValue.serverTimestamp(),
    });
  });
  await logAudit("ADMIN_EARNINGS_RELEASED", req.user.uid, { workerId, amountPaise });
  return res.json({ ok: true });
});

app.put("/api/admin/config/fee", requireAuth, requireAdmin, async (req, res) => {
  const feePercent = Number(req.body.applicationFeePercent);
  if (!Number.isFinite(feePercent) || feePercent < 0 || feePercent > 30) {
    return res.status(400).json({ error: "Fee percent must be between 0 and 30." });
  }
  await db.collection("platform_config").doc("app_settings").set(
    {
      applicationFeePercent: feePercent,
      updatedAt: FieldValue.serverTimestamp(),
    },
    { merge: true }
  );
  await logAudit("ADMIN_FEE_CONFIG_UPDATED", req.user.uid, { feePercent });
  return res.json({ ok: true, applicationFeePercent: feePercent });
});

// ---- Admin-Only Dynamic FamGateway & Public Backend URL Configuration ----
app.get("/api/admin/config/famgateway", requireAuth, requireAdmin, async (_req, res) => {
  const [fgStatus, platformCfg] = await Promise.all([famgateway.getRuntimeStatus(), getPlatformConfig()]);
  return res.json({
    configured: fgStatus.configured,
    source: fgStatus.source,
    keyPreview: fgStatus.keyPreview,
    encryptionReady: Boolean(deriveConfigKey()),
    baseUrl: fgStatus.baseUrl,
    expectedMerchantUpi: fgStatus.expectedMerchantUpi,
    redirectUrl: fgStatus.redirectUrl,
    webhookUrl: fgStatus.webhookUrl,
    backendBaseUrl: platformCfg.backendBaseUrl || "",
    liveMoneyMovementEnabled: Boolean(LIVE_MONEY_MOVEMENT && platformCfg.liveMoneyMovementEnabled),
  });
});

app.put("/api/admin/config/famgateway", requireAuth, requireAdmin, async (req, res) => {
  const apiKey = typeof req.body.apiKey === "string" ? req.body.apiKey.trim() : "";
  const backendBaseUrl = typeof req.body.backendBaseUrl === "string" ? req.body.backendBaseUrl.trim().replace(/\/+$/, "") : undefined;
  const baseUrl = typeof req.body.baseUrl === "string" ? req.body.baseUrl.trim().replace(/\/+$/, "") : undefined;
  const expectedMerchantUpi = typeof req.body.expectedMerchantUpi === "string" ? req.body.expectedMerchantUpi.trim().toLowerCase() : undefined;
  const redirectUrl = typeof req.body.redirectUrl === "string" ? req.body.redirectUrl.trim() : undefined;
  const webhookUrl = typeof req.body.webhookUrl === "string" ? req.body.webhookUrl.trim() : undefined;
  const liveEnabled = typeof req.body.liveMoneyMovementEnabled === "boolean" ? req.body.liveMoneyMovementEnabled : undefined;

  const isHttps = (val) => !val || /^https:\/\/[^\s]+$/i.test(val);
  if (!isHttps(backendBaseUrl) || !isHttps(baseUrl) || !isHttps(redirectUrl) || !isHttps(webhookUrl)) {
    return res.status(400).json({ error: "All configured URLs must use HTTPS." });
  }
  if (expectedMerchantUpi !== undefined && expectedMerchantUpi && !expectedMerchantUpi.includes("@")) {
    return res.status(400).json({ error: "Invalid merchant UPI ID." });
  }

  const secretUpdates = { updatedAt: FieldValue.serverTimestamp(), updatedBy: req.user.uid };
  if (apiKey) {
    if (apiKey.length < 8 || apiKey.length > 256) {
      return res.status(400).json({ error: "Invalid FamGateway API key length." });
    }
    try {
      secretUpdates.encryptedApiKey = encryptSecret(apiKey);
    } catch (err) {
      return res.status(err.status || 503).json({ error: err.message, code: err.code });
    }
  }
  if (baseUrl !== undefined) secretUpdates.baseUrl = baseUrl;
  if (expectedMerchantUpi !== undefined) secretUpdates.expectedMerchantUpi = expectedMerchantUpi;
  if (redirectUrl !== undefined) {
    secretUpdates.redirectUrl = redirectUrl;
  }
  if (webhookUrl !== undefined) {
    secretUpdates.webhookUrl = webhookUrl;
  } else if (backendBaseUrl) {
    secretUpdates.webhookUrl = `${backendBaseUrl}/api/webhooks/famgateway`;
  }

  try {
    await db.collection("admin_secrets").doc("famgateway").set(secretUpdates, { merge: true });
    famgateway.invalidateConfigCache();
    const updatedStatus = await famgateway.getRuntimeStatus();

    // Mirror ONLY non-secret public fields to platform_config/app_settings for live User App updates
    const publicUpdates = {
      famgatewayConfigured: updatedStatus.configured,
      merchantUpiDisplay: updatedStatus.expectedMerchantUpi,
      supportPhone: process.env.PTC_SUPPORT_PHONE || "8707641344",
      supportEmail: process.env.PTC_SUPPORT_EMAIL || "business.gauravstudio@gmail.com",
      updatedAt: FieldValue.serverTimestamp(),
    };
    if (backendBaseUrl !== undefined) publicUpdates.backendBaseUrl = backendBaseUrl;
    if (liveEnabled !== undefined) publicUpdates.liveMoneyMovementEnabled = liveEnabled;

    await db.collection("platform_config").doc("app_settings").set(publicUpdates, { merge: true });

    // NEVER log the API key value
    await logAudit("ADMIN_FAMGATEWAY_CONFIG_UPDATED", req.user.uid, {
      keyRotated: Boolean(apiKey),
      backendBaseUrlSet: backendBaseUrl !== undefined,
      expectedMerchantUpi: updatedStatus.expectedMerchantUpi,
      liveEnabled,
    });

    return res.json({
      ok: true,
      configured: updatedStatus.configured,
      source: updatedStatus.source,
      keyPreview: updatedStatus.keyPreview,
      backendBaseUrl: publicUpdates.backendBaseUrl,
      merchantUpiDisplay: updatedStatus.expectedMerchantUpi,
    });
  } catch (err) {
    console.error("Failed saving FamGateway config:", err.message);
    return res.status(500).json({ error: err.message || "Failed to save encrypted config." });
  }
});

// ---- Global Error & Process Safety Nets (Prevent silent 502 crashes) ----
app.use((err, _req, res, _next) => {
  console.error("Unhandled Express error:", err?.message || err);
  res.status(err?.status || 500).json({ error: err?.message || "Internal server error" });
});

process.on("unhandledRejection", (reason) => {
  console.error("Unhandled Rejection:", reason?.message || reason);
});

const PORT = Number(process.env.PORT || 8080);
app.listen(PORT, "0.0.0.0", () => {
  console.log(
    `Point To Client backend listening on 0.0.0.0:${PORT} (firebaseCred=${firebaseCredentialLoaded}, encryptionReady=${Boolean(deriveConfigKey())}, liveMoneyMovement=${LIVE_MONEY_MOVEMENT})`
  );
});
