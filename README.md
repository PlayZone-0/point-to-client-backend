# Point To Client — Render Deployment Guide

Is `render/` folder ko seedha ek **new private GitHub repository** me upload karke **Render.com** par deploy kar sakte ho.

## Files Included
- `package.json` — Dependencies & start script (`npm start`)
- `src/server.js` — Main backend API (Express + Firebase Admin + AES-256-GCM key encryption)
- `src/famgateway.js` — FamGateway payment verification & HMAC webhook helper
- `render.yaml` — Ready-made Render Blueprint config
- `.env.example` — Required environment variables reference
- `.gitignore` — Secrets aur `node_modules` ko GitHub par upload hone se rokta hai

## Step 1: GitHub Par Upload Karo
1. GitHub par ek **Private repository** banao (e.g. `ptc-backend`).
2. Sirf is **`render/` folder ke andar ki saari files** (`package.json`, `render.yaml`, `.gitignore`, `.env.example`, `README.md`, `src/server.js`, `src/famgateway.js`) us repo ke root me upload/push karo.
3. **Warning:** `.env` ya Firebase service account `.json` file kabhi GitHub par upload mat karna.

## Step 2: Render Par Deploy Karo
1. [render.com](https://render.com) login karo → **New + → Web Service** (ya **Blueprint** choose karo agar `render.yaml` use karna hai).
2. Apna `ptc-backend` GitHub repo connect karo.
3. Settings check karo:
   - **Runtime:** `Node`
   - **Build Command:** `npm install`
   - **Start Command:** `npm start`
   - **Health Check Path:** `/api/health`
4. **Environment Variables** add karo:
   - `FIREBASE_PROJECT_ID` = `gen-lang-client-0598175570`
   - `FIRESTORE_DATABASE_ID` = `ai-studio-android-pointtoc-6fbf20fa-9eca-46ab-ad25-75c99d2240c1`
   - `FIREBASE_STORAGE_BUCKET` = `gen-lang-client-0598175570.firebasestorage.app`
   - `FIREBASE_SERVICE_ACCOUNT_JSON` = Firebase Console → Project Settings → Service Accounts → **Generate new private key** se download hui JSON ka poora content (raw JSON ya base64)
   - `CONFIG_ENCRYPTION_KEY` = Koi bhi 24+ random characters (Blueprint auto-generate karega)
   - `FAMGATEWAY_EXPECTED_UPI_ID` = `8707641344@fam`
   - `FAMGATEWAY_BASE_URL` = `https://famgateway.in/api`
   - `LIVE_MONEY_MOVEMENT_ENABLED` = `false` (testing ke baad `true` karo)
   - `DEFAULT_APPLICATION_FEE_PERCENT` = `5`
   - `PTC_SUPPORT_PHONE` = `8707641344`
   - `PTC_SUPPORT_EMAIL` = `business.gauravstudio@gmail.com`
5. **Create Web Service** dabao aur live URL copy karo (e.g. `https://ptc-backend.onrender.com`).

## Step 3: Admin Panel Me Connect Karo
1. Browser me `https://your-service.onrender.com/api/health` khol kar verify karo (`"ok": true`).
2. **PTC Admin App → Settings** kholo:
   - **Backend HTTPS URL** me apna Render HTTPS URL paste karke **Save Live Settings** dabao.
   - Ab **FamGateway API Key (Encrypted)** button enable ho jayega — apni API key daal kar **Encrypt & Update API Key on Server** dabao!
   - Webhook URL backend apne aap `<your-render-url>/api/webhooks/famgateway` set kar lega.
