const crypto = require("crypto");

const DEFAULT_BASE_URL = (process.env.FAMGATEWAY_BASE_URL || "https://famgateway.in/api").replace(/\/+$/, "");

let dynamicConfigLoader = null;
let cachedRuntimeConfig = null;
let cacheExpiresAt = 0;
const CACHE_TTL_MS = 30 * 1000;

/**
 * Registers an async loader that fetches Admin-managed FamGateway config
 * (e.g., decrypted from server-only Firestore `/admin_secrets/famgateway`).
 */
function setConfigLoader(loaderFn) {
  dynamicConfigLoader = typeof loaderFn === "function" ? loaderFn : null;
  invalidateConfigCache();
}

function invalidateConfigCache() {
  cachedRuntimeConfig = null;
  cacheExpiresAt = 0;
}

async function resolveConfig() {
  const now = Date.now();
  if (cachedRuntimeConfig && now < cacheExpiresAt) {
    return cachedRuntimeConfig;
  }

  let remote = null;
  if (dynamicConfigLoader) {
    try {
      remote = await dynamicConfigLoader();
    } catch {
      remote = null;
    }
  }

  const envKey = (process.env.FAMGATEWAY_API_KEY || "").trim();
  const remoteKey = (remote?.apiKey || "").trim();
  const apiKey = remoteKey || envKey;
  const source = remoteKey ? "admin_panel_encrypted" : envKey ? "env" : "none";

  const baseUrl = String(remote?.baseUrl || DEFAULT_BASE_URL)
    .trim()
    .replace(/\/+$/, "");
  const expectedMerchantUpi = String(
    remote?.expectedMerchantUpi || process.env.FAMGATEWAY_EXPECTED_UPI_ID || "8707641344@fam"
  )
    .trim()
    .toLowerCase();
  const redirectUrl = String(remote?.redirectUrl || process.env.FAMGATEWAY_REDIRECT_URL || "").trim();
  const webhookUrl = String(remote?.webhookUrl || process.env.FAMGATEWAY_WEBHOOK_URL || "").trim();

  cachedRuntimeConfig = {
    apiKey,
    source,
    baseUrl,
    expectedMerchantUpi,
    redirectUrl,
    webhookUrl,
  };
  cacheExpiresAt = now + CACHE_TTL_MS;
  return cachedRuntimeConfig;
}

function getExpectedMerchantUpi() {
  if (cachedRuntimeConfig?.expectedMerchantUpi) {
    return cachedRuntimeConfig.expectedMerchantUpi;
  }
  return (process.env.FAMGATEWAY_EXPECTED_UPI_ID || "8707641344@fam").trim().toLowerCase();
}

function isConfigured() {
  if (cachedRuntimeConfig) {
    return cachedRuntimeConfig.apiKey.length > 0 && cachedRuntimeConfig.expectedMerchantUpi.length > 0;
  }
  return (process.env.FAMGATEWAY_API_KEY || "").trim().length > 0 && getExpectedMerchantUpi().length > 0;
}

async function isConfiguredAsync() {
  const cfg = await resolveConfig();
  return cfg.apiKey.length > 0 && cfg.expectedMerchantUpi.length > 0;
}

async function getExpectedMerchantUpiAsync() {
  const cfg = await resolveConfig();
  return cfg.expectedMerchantUpi;
}

/**
 * Safe, masked metadata only — NEVER returns the raw API key.
 */
async function getRuntimeStatus() {
  const cfg = await resolveConfig();
  const key = cfg.apiKey;
  return {
    configured: key.length > 0 && cfg.expectedMerchantUpi.length > 0,
    source: cfg.source,
    keyPreview: key.length >= 4 ? `****${key.slice(-4)}` : "",
    baseUrl: cfg.baseUrl,
    expectedMerchantUpi: cfg.expectedMerchantUpi,
    redirectUrl: cfg.redirectUrl,
    webhookUrl: cfg.webhookUrl,
  };
}

/**
 * Create a dynamic UPI payment order via FamGateway REST API.
 * Official endpoint: POST https://famgateway.in/api/create-order.php
 */
async function createOrder({ amountInr, customerName, customerEmail, customerPhone, redirectUrl, webhookUrl }) {
  const cfg = await resolveConfig();
  if (!cfg.apiKey) {
    const err = new Error("FAMGATEWAY_API_KEY is not configured by the administrator.");
    err.code = "PAYMENT_CONFIG_MISSING";
    throw err;
  }

  const response = await fetch(`${cfg.baseUrl}/create-order.php`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Api-Key": cfg.apiKey,
    },
    body: JSON.stringify({
      amount: Number(amountInr.toFixed(2)),
      customer_name: customerName || "Point To Client User",
      customer_email: customerEmail || process.env.PTC_SUPPORT_EMAIL || "",
      customer_phone: customerPhone || "",
      redirect_url: redirectUrl || cfg.redirectUrl || "",
      webhook_url: webhookUrl || cfg.webhookUrl || "",
    }),
  });

  const payload = await response.json().catch(() => null);
  if (!response.ok || !payload || !payload.data || !payload.data.order_id) {
    const msg = payload?.message || payload?.error || `FamGateway order creation failed (HTTP ${response.status})`;
    const err = new Error(msg);
    err.code = "FAMGATEWAY_CREATE_FAILED";
    err.providerPayload = payload;
    throw err;
  }

  const data = payload.data;
  const returnedUpi = String(data.upi_id || "").trim().toLowerCase();
  if (!returnedUpi || returnedUpi !== cfg.expectedMerchantUpi) {
    const err = new Error(
      `Merchant UPI ID mismatch. Expected ${cfg.expectedMerchantUpi}, received ${returnedUpi || "empty"}. Checkout halted.`
    );
    err.code = "MERCHANT_UPI_MISMATCH";
    throw err;
  }

  return {
    status: String(payload.status || "success"),
    orderId: String(data.order_id),
    amount: Number(data.amount),
    payableAmount: Number(data.payable_amount ?? data.amount),
    upiId: String(data.upi_id),
    qrUrl: String(data.qr_url || ""),
    checkoutUrl: String(data.checkout_url || ""),
    upiIntent: String(data.upi_intent || ""),
    createdAtIst: String(data.created_at_ist || ""),
    expiresAtIst: String(data.expires_at_ist || ""),
  };
}

/**
 * Preliminary public payment status check. NEVER treat this as final wallet-credit authority.
 * Official endpoint: GET https://famgateway.in/api/checkout-status.php?order_id={order_id}
 */
async function getCheckoutStatus(orderId) {
  const cfg = await resolveConfig();
  const url = `${cfg.baseUrl}/checkout-status.php?order_id=${encodeURIComponent(orderId)}`;
  const response = await fetch(url, { method: "GET" });
  const payload = await response.json().catch(() => null);
  if (!response.ok || !payload) {
    const err = new Error(`Failed to fetch preliminary checkout status (HTTP ${response.status})`);
    err.code = "FAMGATEWAY_POLL_FAILED";
    throw err;
  }
  return payload;
}

/**
 * Authoritative server-side payment verification.
 * Official endpoint: GET https://famgateway.in/api/verify-order.php?order_id={order_id}
 */
async function verifyOrder(orderId) {
  const cfg = await resolveConfig();
  if (!cfg.apiKey) {
    const err = new Error("FAMGATEWAY_API_KEY is not configured by the administrator.");
    err.code = "PAYMENT_CONFIG_MISSING";
    throw err;
  }

  const url = `${cfg.baseUrl}/verify-order.php?order_id=${encodeURIComponent(orderId)}`;
  const response = await fetch(url, {
    method: "GET",
    headers: { "X-Api-Key": cfg.apiKey },
  });
  const payload = await response.json().catch(() => null);
  if (!response.ok || !payload) {
    const err = new Error(`FamGateway authoritative verification failed (HTTP ${response.status})`);
    err.code = "FAMGATEWAY_VERIFY_FAILED";
    throw err;
  }
  return payload;
}

/**
 * Constant-time HMAC-SHA256 verification of X-FamGateway-Signature over the raw HTTP body.
 */
async function verifyWebhookSignature(rawBodyBuffer, signatureHeader) {
  const cfg = await resolveConfig();
  const apiKey = cfg.apiKey;
  if (!apiKey || !signatureHeader || !Buffer.isBuffer(rawBodyBuffer)) {
    return false;
  }
  const cleanHeader = String(signatureHeader).trim().replace(/^sha256=/i, "");
  const expectedHex = crypto.createHmac("sha256", apiKey).update(rawBodyBuffer).digest("hex");
  const expectedBuf = Buffer.from(expectedHex, "utf8");
  const providedBuf = Buffer.from(cleanHeader, "utf8");
  if (expectedBuf.length !== providedBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(expectedBuf, providedBuf);
}

module.exports = {
  setConfigLoader,
  invalidateConfigCache,
  isConfigured,
  isConfiguredAsync,
  getExpectedMerchantUpi,
  getExpectedMerchantUpiAsync,
  getRuntimeStatus,
  createOrder,
  getCheckoutStatus,
  verifyOrder,
  verifyWebhookSignature,
};
