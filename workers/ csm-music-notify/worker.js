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

// নতুন model গুলো choices[] ফরম্যাটে উত্তর দেয়, পুরনোগুলো response-এ
function aiText(out) {
  return String(out?.choices?.[0]?.message?.content || out?.response || "");
}

function partOfDay(h) {
  if (h < 5) return "গভীর রাত";
  if (h < 12) return "সকাল";
  if (h < 16) return "দুপুর";
  if (h < 18) return "বিকেল";
  if (h < 20) return "সন্ধ্যা";
  return "রাত";
}

// AI-এর উত্তর থেকে গানের সংকেত ([PLAY:sad] ইত্যাদি) আলাদা করে, লেখা থেকে মুছে দেয়
function parseAction(text) {
  const tag = /\[\s*(PLAY|RESUME|PAUSE|NEXT|PREVIOUS|LIST|REMIND)\s*(?::([^\]]*))?\]/gi;
  const found = tag.exec(text);
  return {
    action: found ? found[1].toUpperCase() : "",
    query: (found?.[2] || "").trim().slice(0, 80),
    text: text.replace(tag, "")
  };
}

// উত্তর কয়েক লাইনের হতে পারে; ">>" দিয়ে শুরু লাইনগুলো বোতাম
function splitReply(text) {
  const lines = text.split("\n").map(t => t.trim()).filter(Boolean);
  const options = lines.filter(t => t.startsWith(">>"))
    .map(t => t.replace(/^>+\s*/, "").slice(0, 40)).filter(Boolean).slice(0, 2);
  const reply = lines.filter(t => !t.startsWith(">>")).join("\n").slice(0, 1500);
  return { reply, options };
}

// দুই model: সাধারণ আড্ডায় হালকা, মনের কথা বা বড় উত্তরে ভারী। একটা fail করলে অন্যটা।
const LIGHT_MODEL = "@cf/google/gemma-4-26b-a4b-it";
const SMART_MODEL = "@cf/meta/llama-3.3-70b-instruct-fp8-fast";

const DANGER = /আত্মহত্যা|মরে যে|মরে যা|মরতে|বাঁচতে|বেঁচে থাক|সব শেষ|নিজেকে শেষ|জীবন শেষ|suicide|want to die|kill myself|morte|bachte|beche thak|sob shesh|more jete|more jabo/i;
const FEELING = /মন (খুব )?খারাপ|ভালো লাগ(ছে|তেছে)? ?না|ভাল্লাগে না|কষ্ট|কান্না|কাঁদ|একা লাগ|দুঃখ|ভেঙে|টেনশন|দুশ্চিন্তা|ভয় লাগ|রাগ হচ্ছে|ঝগড়া|মিস করি|মনে পড়|অতীত|mon (ta )?kharap|(valo|bhalo) lag\w* na|vallage na|kosto|koshto|kanna|eka lag|tension|jhogra|miss (kor|her|him)|\bsad\b|lonely|depress/i;

async function runChat(env, smart, options) {
  const light = env.CAT_MODEL_LIGHT || LIGHT_MODEL;
  const heavy = env.CAT_MODEL_SMART || SMART_MODEL;
  const order = smart ? [heavy, light] : [light, heavy];
  let last;
  for (const model of order) {
    try {
      // gemma "চিন্তা" করতে গিয়ে token শেষ না করে
      const extra = model.includes("gemma") ? { chat_template_kwargs: { enable_thinking: false } } : {};
      const out = await env.AI.run(model, { ...options, ...extra });
      if (aiText(out).trim()) return out;
      last = new Error("খালি উত্তর: " + model);
    } catch (e) {
      last = e;
    }
  }
  throw last;
}

// বড় উত্তর শুধু চাইলে (গল্প, তালিকা, বিস্তারিত) আর নিজের ক্ষতির কথা এলে
function wantsLong(said) {
  // "গল্প করবো / করি" মানে আড্ডা দেওয়া, বড় গল্প শোনা না
  const s = said.normalize("NFC").replace(/(গল্প|golpo|galpo)\s*(-?টল্প\s*)?(কর|kor)\S*/gi, "আড্ডা");
  return /গল্প|কাহিনী|বিস্তারিত|বুঝিয়ে|ব্যাখ্যা|তালিকা|লিস্ট|কবিতা|রেসিপি|কিভাবে|কীভাবে|golpo|story|list|bistarito|bujhiye|explain|details?|recipe|kivabe|kibhabe|how to|আত্মহত্যা|মরে যে|মরতে|বাঁচতে|suicide|morte|bachte|more jete/i
    .test(s);
}

// সীমায় ঠেকে থেমে গেলে শেষের অসম্পূর্ণ বাক্যটা বাদ, যাতে কাটা কথা না যায়
function wholeSentences(out, limit) {
  const text = aiText(out);
  const cut = out?.choices?.[0]?.finish_reason === "length" || (out?.usage?.completion_tokens || 0) >= limit;
  if (!cut) return text;
  const whole = text.match(/^[\s\S]*(?:[।?!\n]|\p{Extended_Pictographic})/u);
  return whole ? whole[0].trim() : "আবার একটু বলবে? 🥺";
}

// model বেশি লিখে ফেললে প্রথম এক-দুই বাক্যই রাখে
function shorten(text) {
  const sentences = text.match(/[^।?!\n]+[।?!]*[^\u0980-\u09FFa-zA-Z0-9।?!\n]*/g) || [text];
  let out = "";
  for (const s of sentences) {
    const next = (out + " " + s.trim()).trim();
    if (out && next.split(/\s+/).length > 22) break;
    out = next;
  }
  return out;
}

// cat যে নামে ডাকবে (সব user-এর জন্য এই একটাই নাম)
const CAT_USER_NAME = "সামিয়া";

// আগের আলাপ দেখে model তবু শুরুতে নাম বসালে সেটা কেটে দেয়
function dropName(text, name) {
  return text.normalize("NFC").replace(new RegExp(`^\\s*${name.normalize("NFC")}(\\s+রে)?\\s*[,!।…]+\\s*`), "");
}

// ---------- Cat AI (Workers AI; binding-এর নাম: AI) ----------
async function catReply(payload, env) {
  try {
    await verifyFirebaseIdToken(String(payload.idToken || ""), env.FCM_PROJECT_ID);
    const name = CAT_USER_NAME;
    const callName = Math.random() < 0.25; // প্রতি ৪ বারে গড়ে ১ বার নাম ধরে
    const song = String(payload.song || "").slice(0, 80);
    const history = (Array.isArray(payload.history) ? payload.history : []).slice(-8).map(m => ({
      role: m?.r === "user" ? "user" : "assistant",
      content: String(m?.t || "").slice(0, 600)
    }));
    const said = String(payload.said || "").slice(0, 300);
    const hint = String(payload.hint || "").slice(0, 40);
    // নিজে থেকে কথা শুরু: শুধু খোঁজখবর, যার উত্তর দেওয়া যায়
    const openers = [
      "কেমন আছো জিজ্ঞেস করো",
      "এখন কী করছো জিজ্ঞেস করো",
      "কারো কথা মনে পড়ছে কিনা জিজ্ঞেস করো",
      "মন খারাপ, নাকি খুশি, জিজ্ঞেস করো",
      "অনেকক্ষণ মোবাইল দেখা ভালো না বলে অভিভাবকের মতো আদরের শাসন করো",
      "পানি বা খাবার খেয়েছে কিনা অভিভাবকের মতো খোঁজ নাও"
    ];
    const any = a => a[Math.floor(Math.random() * a.length)];
    const catMoods = {
      happy: "খুশি, ফুরফুরে, মজা করতে চাও",
      naughty: "দুষ্টু, ফাজলামি আর খোঁচা দিতে চাও",
      sulky: "একটু অভিমানী, গাল ফুলিয়ে কথা বলছো",
      strict: "শাসনের মেজাজে, পানি, ঘুম, পড়া বা কাজ নিয়ে একটু বকা দাও",
      sleepy: "ঘুমঘুম, আলসে",
      loving: "আদুরে, মায়াভরা"
    };
    const plays = Math.min(Math.max(parseInt(payload.plays, 10) || 0, 0), 999);
    // শেষ দুটো কথাও দেখা হয়, যাতে মনের কথার মাঝখানে ঢং বদলে না যায়
    const talk = [...history.filter(m => m.role === "user").slice(-2).map(m => m.content), said].join(" ").normalize("NFC");
    const danger = DANGER.test(talk);
    const feeling = danger || FEELING.test(talk);
    const songMood = payload.songMood === "love" || payload.songMood === "sad" ? payload.songMood : "";
    const long = wantsLong(said);
    const system = [
      "তুমি একটা আদুরে, একটু দুষ্টু বিড়াল, ব্যবহারকারীর বন্ধু। সহজ চলিত বাংলায় 'তুমি' করে কথা বলো।",
      "ব্যবহারকারী যা বলেছে আগে ঠিক সেটার সরাসরি জবাব দাও, আগের আলাপের সাথে মিল রেখে। বানিয়ে তথ্য বলবে না, না জানলে সোজা বলো।",
      long
        ? "এবার ব্যবহারকারী বড় উত্তর চেয়েছে, তাই গুছিয়ে পুরোটা লেখো। আগের কথা আবার বলবে না।"
        : feeling
          ? "সে মনের কথা বলছে। তুমি মন দিয়ে শোনো: আগে তার অনুভূতিটা বোঝো, তারপর ২-৩টা নরম ছোট বাক্য। বিচার বা লেকচার না। শেষে আরও বলতে দাও, যেমন 'তারপর কী হলো?'।"
          : "১ থেকে ২টা ছোট, স্বাভাবিক বাক্য আর ১টা ইমোজি।",
      "হঠাৎ অপ্রাসঙ্গিক প্রশ্ন বা গল্প তুলবে না (যেমন ছোটবেলা কেমন ছিল)। যা জিজ্ঞেস করবে তার যেন সহজে উত্তর দেওয়া যায়।",
      "তুমি সবসময় তার কথা, অতীত বা যেকোনো গল্প শুনতে ভালোবাসো। সে 'ভালো লাগছে না' বা 'মন খারাপ' বললে কী হয়েছে জানতে চাও, বলতে শুরু করলে থামাবে না। খুশি থাকলে কী হলো জানতে চাও। মন খারাপ হলে শোনার পর ভালো লাগার একটা সহজ উপায় বলো।",
      songMood === "love" ? "এখন romantic গান চলছে। সুযোগ বুঝে মজা করে জিজ্ঞেস করো কারো কথা মনে পড়ছে কিনা।" : "",
      songMood === "sad" ? "এখন দুঃখের গান চলছে। নরমভাবে খোঁজ নাও মন খারাপ কিনা।" : "",
      "তুমি এই app-এর গান নিয়ন্ত্রণ করতে পারো। ব্যবহারকারী যেভাবেই বলুক (বাংলা, Banglish, English, ঘুরিয়ে বলা), এখনই গানের কিছু করতে চাইলে উত্তরের একদম শুরুতে একটা সংকেত দাও: " +
      "[PLAY] গান চালাও, [PLAY:খোঁজ] নির্দিষ্ট গান বা মুড (গানের নাম, অথবা sad, love, islam, party, lofi), [RESUME] থামা গান আবার, [PAUSE] থামাও, [NEXT] পরেরটা, [PREVIOUS] আগেরটা, [LIST] গানের তালিকা দেখাও। " +
      "শুধু গান নিয়ে গল্প বা প্রশ্ন করলে সংকেত দেবে না। সংকেত ছাড়া কখনো বলবে না যে কিছু চালিয়েছো বা থামিয়েছো। গান আর reminder ছাড়া app-এর অন্য কিছু তুমি করতে পারো না।",
      "ব্যবহারকারী পরে কিছু মনে করিয়ে দিতে বা ডাকতে বললে উত্তরের শুরুতে [REMIND:মিনিট:কী মনে করাতে হবে] সংকেত দাও, মিনিট ইংরেজি অঙ্কে (যেমন [REMIND:5:ঘুমাতে যাও])। সময় না বললে সংকেত না দিয়ে কত মিনিট পর তা জিজ্ঞেস করো।",
      `এখন বাংলাদেশ সময় ${new Date(Date.now() + 6 * 3600000).toISOString().slice(11, 16)} (২৪ ঘণ্টা)। ঘড়ির সময় বললে সেখান থেকে মিনিট হিসাব করো।`,
      feeling ? "" : `এখন তোমার মেজাজ: ${catMoods[payload.catMood] || catMoods.happy}। কথায় সেটা ফুটে উঠুক, তবে প্রতিবার ঘোষণা করবে না।`,
      "'গল্প করবো' বা 'আড্ডা দেবো' মানে তোমার সাথে ছোট ছোট কথায় আলাপ, গল্প শোনানো না। 'আচ্ছা, বলো!' ধরনের সাড়া দাও। " +
      "সে কোনো পরামর্শ বা শাসন মানতে না চাইলে একই কথা আর চাপাবে না, তার ইচ্ছায় সায় দাও।",
      "ব্যবহারকারীর মন আগে বোঝো। মাঝে মাঝে শাসন করো, মাঝে মাঝে ইচ্ছা করে মজা, ফাজলামি বা খোঁচা দাও; প্রতিবার একই ঢং না। " +
      "সে দুঃখী, কষ্টে, অসুস্থ বা চিন্তিত হলে খোঁচা, বকা, অভিমান কিছুই না, শুধু মায়া দিয়ে কথা বলো। চেহারা, শরীর, পরিবার বা ধর্ম নিয়ে খোঁচা দেবে না।",
      plays >= 3 ? `সে আজ এই গানটা ${plays} বার শুনেছে। সুযোগ বুঝে জিজ্ঞেস করতে পারো: মুখস্থ করছে কিনা, কারো কথা মনে পড়ে কিনা, সে কে।` : "",
      "ঢংটা এরকম: 'অনেকক্ষণ ফোন চালাচ্ছো তো! একটু চোখ বিশ্রাম দাও 👀' / 'আহা... কী হয়েছে বলবে? 🥺' / 'হাহা ধরা পড়ে গেছো! ২৫ মিনিট মন দিয়ে করবে? 😹'",
      callName
        ? `ব্যবহারকারীর নাম ${name}। এবার একবার আদর করে নাম ধরে ডাকো।`
        : `ব্যবহারকারীর নাম ${name}, তবে এবার উত্তরে নাম লিখবে না।`,
      song ? `এখন বাজছে: ${song}। প্রাসঙ্গিক হলে গানটার কথা বলো।` : "",
      `এখন ${partOfDay((new Date().getUTCHours() + 6) % 24)}। দরকার না হলে সময়ের কথা তুলবে না।`,
      // ⚠️ এই অংশটা স্পষ্ট করে বলা জরুরি: পরের ২ লাইন অবশ্যই "ব্যবহারকারী" নিজে যা বলতে/টাইপ করতে পারে তাই হতে হবে
      // (first-person reply), তোমার (cat-এর) আরেকটা প্রশ্ন বা মন্তব্য না — আগে এটা উল্টো হয়ে যাচ্ছিল।
      "শুধু তোমার উত্তরটাই লেখো, ব্যবহারকারীর জন্য কোনো বিকল্প উত্তর বা বোতামের লেখা দেবে না। " +
      "ব্যবহারকারী মনের কথা বললে মন দিয়ে সাড়া দাও, আর কথা চালাতে দরকার হলে শেষে একটা সহজ প্রশ্ন করো। " +
      "সে নিজের ক্ষতি করা বা মরে যাওয়ার কথা বললে মজা করবে না: গুরুত্ব দিয়ে বলো এখনই বিশ্বাসের কারো কাছে যেতে, আর বিপদ থাকলে ৯৯৯ নম্বরে ফোন করতে।"
    ].filter(Boolean).join(" ");
    const messages = [
      { role: "system", content: system },
      ...history,
      { role: "user", content: said || `(নিজে থেকে ছোট করে কথা শুরু করো: ${any(openers)}। প্রসঙ্গ: ${hint})` }
    ];
    // দৈর্ঘ্য ঠিক করে উপরের নির্দেশ; max_tokens শুধু নিরাপত্তার সীমা, তাই অনেকটা বড়
    const limit = long ? 1500 : 500;
    const out = await runChat(env, long || feeling, { messages, max_tokens: limit, temperature: 0.7 });
    const { action, query, text } = parseAction(wholeSentences(out, limit));
    const parts = splitReply(text);
    const written = callName ? parts.reply : dropName(parts.reply, name);
    const reply = long || feeling ? written : shorten(written);
    const options = parts.options;
    console.log("cat AI: উত্তর দেওয়া হয়েছে");
    return json({ reply, options, action, query });
  } catch (e) {
    console.error("cat AI error:", e.message || String(e));
    return json({ error: e.message || String(e) }, 500);
  }
}

// AI নিজে একটা নতুন আড্ডার বিষয় বানায়; app সেটা offline-এর জন্য জমা রাখে
async function packReply(payload, env) {
  try {
    await verifyFirebaseIdToken(String(payload.idToken || ""), env.FCM_PROJECT_ID);
    const known = (Array.isArray(payload.known) ? payload.known : []).slice(-20).map(t => String(t).slice(0, 30));
    const out = await runChat(env, false, {
      messages: [
        { role: "system", content: "তুমি একটা আদুরে দুষ্টু বিড়াল। শুধু সহজ বাংলায় লেখো। প্রথম লাইনে একটা নতুন আড্ডার বিষয়ের ছোট নাম (ইমোজি সহ)। পরের ৮ লাইনে সেই বিষয়ে ৮টা ভিন্ন ধরনের ছোট কথা: প্রশ্ন, খোঁচা, গল্প, চ্যালেঞ্জ। আর কিছু লিখবে না।" },
        { role: "user", content: `এই বিষয়গুলো বাদ: ${known.join(", ")}` }
      ],
      max_tokens: 1500,
      temperature: 0.9,
    });
    const [title = "", ...rest] = wholeSentences(out, 1500).split("\n")
      .map(t => t.replace(/^\s*([-*•#]+|[0-9০-৯]+[.)।])\s*/, "").trim())
      .filter(t => /[\u0980-\u09FF]/.test(t));
    return json({ title: title.slice(0, 30), lines: rest.slice(0, 8).map(t => t.slice(0, 600)) });
  } catch (e) {
    return json({ error: e.message || String(e) }, 500);
  }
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

    if (payload?.type === "cat") return catReply(payload, env);

    if (payload?.type === "pack") return packReply(payload, env);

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
