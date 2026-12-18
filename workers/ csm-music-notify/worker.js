/**
 * CSM Music — push notification Worker (browser-only setup, কোনো npm/wrangler লাগে না)
 * -----------------------------------------------------------------------------
 * Admin dashboard এখানে POST করে। এই Worker Google-এর service account key দিয়ে:
 *   1) caller সত্যিই Admin কিনা যাচাই করে (Firebase ID token + Firestore "admins" collection)
 *   2) আসল FCM push পাঠায় — "all" হলে all_users topic-এ, নাহলে ঐ user-এর token-এ
 *
 * body: { idToken, target: "all" | "<uid>", title, body }
 *
 * সেটআপ: এই পুরো ফাইলটা Cloudflare dashboard-এর Worker code editor-এ পেস্ট করে Save/Deploy করুন।
 * README.md-এ ধাপে ধাপে লেখা আছে।
 */

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type"
};

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json", ...CORS_HEADERS }
  });
}

// ---------- base64url helpers (কোনো লাইব্রেরি ছাড়াই, শুধু ব্রাউজার/Workers-এর নিজস্ব API দিয়ে) ----------
function b64urlEncode(buf) {
  const bytes = buf instanceof ArrayBuffer ? new Uint8Array(buf) : buf;
  let str = "";
  for (const b of bytes) str += String.fromCharCode(b);
  return btoa(str).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64urlDecodeToBuf(str) {
  str = str.replace(/-/g, "+").replace(/_/g, "/");
  while (str.length % 4) str += "=";
  const bin = atob(str);
  const buf = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
  return buf.buffer;
}
function decodeJwtPart(part) {
  return JSON.parse(new TextDecoder().decode(b64urlDecodeToBuf(part)));
}

/** PEM (-----BEGIN PRIVATE KEY----- ইত্যাদি) থেকে raw bytes বের করে — standard base64, url-safe না */
function pemToArrayBuffer(pem) {
  const b64 = pem
    .replace(/-----BEGIN [^-]+-----/, "")
    .replace(/-----END [^-]+-----/, "")
    .replace(/\s+/g, "");
  const bin = atob(b64);
  const buf = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
  return buf.buffer;
}

/** Cloudflare dashboard-এ paste করার সময় আসল newline থাকতে পারে, অথবা "\n" লেখা অক্ষর — দুটোই handle করে */
function normalizePem(key) {
  return key.includes("\\n") ? key.replace(/\\n/g, "\n") : key;
}

// ---------- নিজের service-account দিয়ে Google OAuth2 access token বানানো ----------
async function getGoogleAccessToken(env) {
  const header = { alg: "RS256", typ: "JWT" };
  const now = Math.floor(Date.now() / 1000);
  const claims = {
    iss: env.FCM_CLIENT_EMAIL,
    scope: "https://www.googleapis.com/auth/firebase.messaging https://www.googleapis.com/auth/datastore",
    aud: "https://oauth2.googleapis.com/token",
    iat: now,
    exp: now + 3600
  };
  const encHeader = b64urlEncode(new TextEncoder().encode(JSON.stringify(header)));
  const encClaims = b64urlEncode(new TextEncoder().encode(JSON.stringify(claims)));
  const signingInput = `${encHeader}.${encClaims}`;

  const keyBuf = pemToArrayBuffer(normalizePem(env.FCM_PRIVATE_KEY));
  const cryptoKey = await crypto.subtle.importKey(
    "pkcs8",
    keyBuf,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuf = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    cryptoKey,
    new TextEncoder().encode(signingInput)
  );
  const assertion = `${signingInput}.${b64urlEncode(sigBuf)}`;

  const resp = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion
    })
  });
  const data = await resp.json();
  if (!data.access_token) throw new Error("Google token exchange ব্যর্থ: " + JSON.stringify(data));
  return data.access_token;
}

// ---------- Admin dashboard থেকে আসা Firebase ID token যাচাই (Google-এর পাবলিক key দিয়ে, কোনো Admin SDK ছাড়াই) ----------
async function verifyFirebaseIdToken(idToken, projectId) {
  const parts = idToken.split(".");
  if (parts.length !== 3) throw new Error("ID token ফরম্যাট ঠিক না");
  const header = decodeJwtPart(parts[0]);
  const payload = decodeJwtPart(parts[1]);

  const now = Math.floor(Date.now() / 1000);
  if (payload.aud !== projectId) throw new Error("Token-এর project id মিলছে না");
  if (payload.iss !== `https://securetoken.google.com/${projectId}`) throw new Error("Token issuer ঠিক না");
  if (payload.exp < now) throw new Error("Token-এর মেয়াদ শেষ — আবার login করে চেষ্টা করুন");

  const jwkResp = await fetch(
    "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com"
  );
  const jwkSet = await jwkResp.json();
  const jwk = (jwkSet.keys || []).find(k => k.kid === header.kid);
  if (!jwk) throw new Error("Token যাচাই করার key পাওয়া যায়নি");

  const publicKey = await crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"]
  );
  const signingInput = `${parts[0]}.${parts[1]}`;
  const valid = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    publicKey,
    b64urlDecodeToBuf(parts[2]),
    new TextEncoder().encode(signingInput)
  );
  if (!valid) throw new Error("Token-এর signature ঠিক না (জাল/ভুল token)");

  return payload.sub || payload.user_id;
}

async function firestoreGet(env, accessToken, path) {
  const url = `https://firestore.googleapis.com/v1/projects/${env.FCM_PROJECT_ID}/databases/(default)/documents/${path}`;
  const r = await fetch(url, { headers: { Authorization: `Bearer ${accessToken}` } });
  if (r.status === 404) return null;
  if (!r.ok) throw new Error(`Firestore থেকে ${path} পড়া যায়নি (${r.status})`);
  return r.json();
}

function stringField(doc, name) {
  return doc?.fields?.[name]?.stringValue || null;
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") return new Response(null, { headers: CORS_HEADERS });
    if (request.method !== "POST") return json({ error: "শুধু POST সাপোর্ট করে" }, 405);

    let payload;
    try {
      payload = await request.json();
    } catch {
      return json({ error: "Body-টা valid JSON না" }, 400);
    }

    const { idToken, target, title, body, videoId, button, image, nid } = payload || {};
    if (!idToken || !target || !title || !body) {
      return json({ error: "idToken, target, title, body — সবগুলোই লাগবে" }, 400);
    }
    if (!env.FCM_PROJECT_ID || !env.FCM_CLIENT_EMAIL || !env.FCM_PRIVATE_KEY) {
      return json(
        { error: "Worker-এ FCM_PROJECT_ID / FCM_CLIENT_EMAIL / FCM_PRIVATE_KEY variable সেট করা নেই (Settings → Variables)" },
        500
      );
    }

    try {
      const callerUid = await verifyFirebaseIdToken(idToken, env.FCM_PROJECT_ID);
      const accessToken = await getGoogleAccessToken(env);

      const adminDoc = await firestoreGet(env, accessToken, `admins/${callerUid}`);
      if (!adminDoc) return json({ error: "এই account Admin না — notification পাঠানোর অনুমতি নেই" }, 403);

      // FCM data এর সব value অবশ্যই string
      const data = { title: String(title), body: String(body) };
      if (videoId) data.videoId = String(videoId);
      if (button) data.button = String(button);
      if (image) data.image = String(image);
      if (nid) data.nid = String(nid);

      let message;
      if (target === "all") {
        message = { topic: "all_users", data };
      } else {
        const userDoc = await firestoreGet(env, accessToken, `users/${target}`);
        const token = stringField(userDoc, "fcmToken");
        if (!token) {
          return json(
            { error: "এই user কখনো app-এ login করেননি, অথবা এখনো notification token সেভ হয়নি" },
            404
          );
        }
        message = { token, data };
      }

      const sendResp = await fetch(
        `https://fcm.googleapis.com/v1/projects/${env.FCM_PROJECT_ID}/messages:send`,
        {
          method: "POST",
          headers: { Authorization: `Bearer ${accessToken}`, "content-type": "application/json" },
          body: JSON.stringify({ message })
        }
      );
      const sendJson = await sendResp.json();
      if (!sendResp.ok) {
        return json({ error: sendJson.error?.message || "FCM পাঠানো ব্যর্থ হয়েছে" }, 500);
      }

      return json({ ok: true, name: sendJson.name });
    } catch (e) {
      return json({ error: e.message || String(e) }, 500);
    }
  }
};
